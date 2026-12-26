//! Integration tests for `krait-ipc`: framing safety, strict serde, OS ACL transport,
//! server/client roundtrip + clean shutdown, and `DaemonElevationLauncher` fallback.

use std::io::Cursor;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use krait_common::elevation::{ElevatedRequest, ElevatedResponse};
use krait_common::error::{KraitError, KraitResult};
use krait_common::guard::{DaemonMode, DaemonStatus, SmartProfile, TamperSeverity};
use krait_common::i18n::LocalizedText;
use krait_common::models::SmartHealth;
use krait_common::privacy::{
    ConnectionProtocol, ConnectionState, NetworkAuditFinding, NetworkAuditKind, NetworkConnection,
    NetworkRiskKind,
};
use krait_ipc::client::{DaemonElevationLauncher, IpcClient};
use krait_ipc::protocol::{
    IpcRequest, IpcResponse, MAX_IPC_FRAME_BYTES, decode_response, encode_response, read_frame,
    write_frame,
};
use krait_ipc::server::{IpcHandler, IpcServer};
use krait_ipc::transport::default_ipc_endpoint;
use krait_platform::traits::ElevationLauncher;

fn unique_test_id(label: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{label}-{}-{:x}", std::process::id(), nanos & 0xffff_ffff)
}

fn test_endpoint(label: &str) -> (Option<PathBuf>, String) {
    let id = unique_test_id(label);
    #[cfg(unix)]
    {
        // Keep path concise to stay safely below macOS's 104-byte `sun_path` limit on CI.
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("kipc-{id}"));
        let endpoint = default_ipc_endpoint(&dir);
        (Some(dir), endpoint)
    }
    #[cfg(windows)]
    {
        let endpoint = format!(r"\\.\pipe\kraitd-test-{id}");
        (None, endpoint)
    }
}

struct MockHandler {
    endpoint: String,
    profile: Mutex<SmartProfile>,
    return_safety_error_on_elevated: AtomicBool,
}

impl MockHandler {
    fn new(endpoint: String) -> Self {
        Self {
            endpoint,
            profile: Mutex::new(SmartProfile::Standard),
            return_safety_error_on_elevated: AtomicBool::new(false),
        }
    }

    fn current_status(&self) -> DaemonStatus {
        let profile = self
            .profile
            .lock()
            .map(|p| *p)
            .unwrap_or(SmartProfile::Standard);
        DaemonStatus {
            mode: DaemonMode::Session,
            running: true,
            service_installed: false,
            pid: Some(std::process::id()),
            profile,
            ipc_endpoint: self.endpoint.clone(),
            uptime_secs: 42,
        }
    }
}

impl IpcHandler for MockHandler {
    fn handle(&self, req: IpcRequest) -> IpcResponse {
        match req {
            IpcRequest::Ping => IpcResponse::Pong {
                status: self.current_status(),
            },
            IpcRequest::GetStatus => IpcResponse::Status {
                status: self.current_status(),
            },
            IpcRequest::SetProfile { profile } => {
                if let Ok(mut guard) = self.profile.lock() {
                    *guard = profile;
                }
                IpcResponse::Ack
            }
            IpcRequest::GetTimeline { .. } => IpcResponse::Timeline {
                samples: Vec::new(),
                spikes: Vec::new(),
            },
            IpcRequest::ListIdleTrapFindings { .. } => IpcResponse::IdleTrapFindings {
                findings: Vec::new(),
            },
            IpcRequest::AuditTampering => IpcResponse::TamperFindings {
                findings: Vec::new(),
            },
            IpcRequest::ListConnections => IpcResponse::Connections {
                connections: Vec::new(),
            },
            IpcRequest::AuditNetwork => IpcResponse::NetworkAudit {
                findings: Vec::new(),
            },
            IpcRequest::RunElevated { request } => {
                if self.return_safety_error_on_elevated.load(Ordering::Acquire) {
                    return IpcResponse::Error {
                        code: "safety_violation".to_string(),
                        message: "protected system process".to_string(),
                    };
                }
                match request {
                    ElevatedRequest::QuerySmart => IpcResponse::Elevated {
                        response: ElevatedResponse::Smart {
                            items: vec![SmartHealth {
                                device_id: "daemon-nvme0".to_string(),
                                model: "Daemon SMART Disk".to_string(),
                                healthy: true,
                                temperature_celsius: Some(36),
                                wear_percent_used: Some(4),
                                power_on_hours: Some(120),
                                media_errors: Some(0),
                            }],
                        },
                    },
                    _ => IpcResponse::Elevated {
                        response: ElevatedResponse::ProcessControlled,
                    },
                }
            }
            IpcRequest::Shutdown => IpcResponse::Ack,
        }
    }
}

struct MockFallbackElevation {
    calls: AtomicUsize,
}

impl MockFallbackElevation {
    fn new() -> Self {
        Self {
            calls: AtomicUsize::new(0),
        }
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::Acquire)
    }
}

impl ElevationLauncher for MockFallbackElevation {
    fn run_elevated(&self, _req: &ElevatedRequest) -> KraitResult<ElevatedResponse> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        Ok(ElevatedResponse::Smart {
            items: vec![SmartHealth {
                device_id: "fallback-nvme0".to_string(),
                model: "Fallback Sidecar Disk".to_string(),
                healthy: true,
                temperature_celsius: Some(39),
                wear_percent_used: Some(7),
                power_on_hours: Some(250),
                media_errors: Some(0),
            }],
        })
    }
}

#[test]
fn test_frame_protocol_rejects_oversized_and_truncated_frames_without_allocating() {
    // Length prefix u32::MAX must be rejected before allocating (no OOM/panic).
    let mut max_u32_reader = Cursor::new(u32::MAX.to_be_bytes().to_vec());
    let err = read_frame(&mut max_u32_reader).expect_err("u32::MAX length must be rejected");
    assert!(
        matches!(err, KraitError::InvalidInput(_)),
        "expected InvalidInput, got {err:?}"
    );

    // Length prefix MAX_IPC_FRAME_BYTES + 1 must be rejected before allocating.
    let over_limit = (MAX_IPC_FRAME_BYTES as u32) + 1;
    let mut over_limit_reader = Cursor::new(over_limit.to_be_bytes().to_vec());
    let err =
        read_frame(&mut over_limit_reader).expect_err("MAX_IPC_FRAME_BYTES + 1 must be rejected");
    assert!(
        matches!(err, KraitError::InvalidInput(_)),
        "expected InvalidInput, got {err:?}"
    );

    // Zero-length frame must be rejected on both read and write.
    let mut zero_reader = Cursor::new(0u32.to_be_bytes().to_vec());
    assert!(matches!(
        read_frame(&mut zero_reader),
        Err(KraitError::InvalidInput(_))
    ));
    let mut out = Vec::new();
    assert!(matches!(
        write_frame(&mut out, &[]),
        Err(KraitError::InvalidInput(_))
    ));
    let oversized_payload = vec![b'x'; MAX_IPC_FRAME_BYTES + 1];
    assert!(matches!(
        write_frame(&mut out, &oversized_payload),
        Err(KraitError::InvalidInput(_))
    ));

    // Truncated payload must return clean InvalidInput without panic.
    let mut truncated_payload = Vec::new();
    truncated_payload.extend_from_slice(&128u32.to_be_bytes());
    truncated_payload.extend_from_slice(b"short");
    let mut truncated_reader = Cursor::new(truncated_payload);
    let err = read_frame(&mut truncated_reader).expect_err("truncated payload must fail");
    assert!(
        matches!(err, KraitError::InvalidInput(_)),
        "expected InvalidInput, got {err:?}"
    );

    // Truncated header must also return clean InvalidInput.
    let mut short_header_reader = Cursor::new(vec![0u8, 1u8]);
    let err = read_frame(&mut short_header_reader).expect_err("truncated header must fail");
    assert!(
        matches!(err, KraitError::InvalidInput(_)),
        "expected InvalidInput, got {err:?}"
    );

    // Valid roundtrip must succeed verbatim.
    let payload = br#"{"method":"Ping"}"#;
    let mut wire = Vec::new();
    write_frame(&mut wire, payload).expect("valid frame write must succeed");
    let mut valid_reader = Cursor::new(wire);
    let decoded = read_frame(&mut valid_reader).expect("valid frame read must succeed");
    assert_eq!(decoded, payload);
}

#[test]
fn test_ipc_request_strict_serde_rejects_unknown_fields_on_unit_and_struct_variants() {
    let invalid_cases = [
        r#"{"method":"Ping","extra":1}"#,
        r#"{"method":"GetStatus","extra":true}"#,
        r#"{"method":"AuditTampering","unknown":"val"}"#,
        r#"{"method":"ListConnections","extra":1}"#,
        r#"{"method":"AuditNetwork","extra":true}"#,
        r#"{"method":"Shutdown","force":true}"#,
        r#"{"method":"SetProfile","profile":"AfkGuard","extra":1}"#,
        r#"{"method":"GetTimeline","window_secs":3600,"extra":1}"#,
        r#"{"method":"ListIdleTrapFindings","limit":10,"extra":1}"#,
        r#"{"method":"RunElevated","request":{"type":"QuerySmart"},"extra":1}"#,
        r#"{"method":"RunElevated","request":{"type":"QuerySmart","extra":1}}"#,
        r#"{"method":"Ping","method":"Ping"}"#,
        r#"{"method":"ListConnections","method":"ListConnections"}"#,
        r#"{"method":"AuditNetwork","method":"AuditNetwork"}"#,
        r#"{"method":"SetProfile","profile":"Standard","profile":"AfkGuard"}"#,
        r#"{"method":"RunElevated","request":{"type":"QuerySmart","type":"QuerySmart"}}"#,
        r#"{"method":"UnknownMethod"}"#,
        r#"{}"#,
    ];

    for raw in invalid_cases {
        let parsed: Result<IpcRequest, _> = serde_json::from_str(raw);
        assert!(
            parsed.is_err(),
            "expected strict IpcRequest deserialization to reject: {raw}"
        );
    }

    // Valid roundtrips for unit and struct variants.
    let valid_cases = [
        IpcRequest::Ping,
        IpcRequest::GetStatus,
        IpcRequest::SetProfile {
            profile: SmartProfile::AfkGuard,
        },
        IpcRequest::GetTimeline { window_secs: 86400 },
        IpcRequest::ListIdleTrapFindings { limit: 25 },
        IpcRequest::AuditTampering,
        IpcRequest::ListConnections,
        IpcRequest::AuditNetwork,
        IpcRequest::RunElevated {
            request: ElevatedRequest::QuerySmart,
        },
        IpcRequest::Shutdown,
    ];

    for req in valid_cases {
        let encoded = serde_json::to_string(&req).expect("IpcRequest serialization must work");
        let decoded: IpcRequest =
            serde_json::from_str(&encoded).expect("valid IpcRequest must deserialize");
        assert_eq!(decoded, req);
    }

    // Valid roundtrips for Wave 3B network responses.
    let net_responses = [
        IpcResponse::Connections {
            connections: vec![NetworkConnection {
                pid: 1337,
                process_name: "miner.exe".to_string(),
                exe_path: Some(PathBuf::from("C:\\Temp\\miner.exe")),
                protocol: ConnectionProtocol::Tcp,
                local_addr: "192.168.1.10".to_string(),
                local_port: 55100,
                remote_addr: Some("198.51.100.42".to_string()),
                remote_port: Some(3333),
                state: ConnectionState::Established,
                risk: Some(NetworkRiskKind::MiningPoolPort),
                risk_summary: Some(
                    LocalizedText::new("netwatch.summary_mining_pool_port")
                        .with_param("process", "miner.exe")
                        .with_param("remote", "198.51.100.42")
                        .with_param("port", "3333"),
                ),
            }],
        },
        IpcResponse::NetworkAudit {
            findings: vec![NetworkAuditFinding {
                id: "net_audit:proxy:0".to_string(),
                kind: NetworkAuditKind::SystemProxy,
                severity: TamperSeverity::Warning,
                target: "http://proxy.example.invalid:8080".to_string(),
                summary: LocalizedText::new("net_audit.summary_system_proxy")
                    .with_param("proxy", "http://proxy.example.invalid:8080"),
                technical_detail: "manual proxy".to_string(),
            }],
        },
    ];
    for resp in net_responses {
        let wire = encode_response(&resp).expect("encode network IpcResponse");
        let decoded = decode_response(&wire).expect("decode network IpcResponse");
        assert_eq!(decoded, resp);
    }
}

#[test]
fn test_ipc_server_client_roundtrip_and_clean_shutdown() {
    let (temp_dir, endpoint) = test_endpoint("roundtrip");

    // Verify default_ipc_endpoint produces a valid local endpoint.
    let sample_dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("krait-ipc-default-check");
    let default_ep = default_ipc_endpoint(&sample_dir);
    #[cfg(windows)]
    assert!(
        default_ep.starts_with(r"\\.\pipe\kraitd-"),
        "unexpected Windows default endpoint: {default_ep}"
    );
    #[cfg(unix)]
    assert!(
        default_ep.ends_with("kraitd.sock"),
        "unexpected Unix default endpoint: {default_ep}"
    );

    let server = IpcServer::bind(&endpoint).expect("IpcServer::bind must succeed");

    // Second bind on an active endpoint must fail (anti-squatting / exclusive bind).
    assert!(
        IpcServer::bind(&endpoint).is_err(),
        "second bind on active endpoint must fail"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let sock_meta = std::fs::symlink_metadata(&endpoint).expect("socket must exist");
        assert_eq!(sock_meta.permissions().mode() & 0o777, 0o600);
        if let Some(dir) = &temp_dir {
            let dir_meta = std::fs::symlink_metadata(dir).expect("parent dir must exist");
            assert_eq!(dir_meta.permissions().mode() & 0o777, 0o700);
        }
    }

    let handler = Arc::new(MockHandler::new(endpoint.clone()));
    let shutdown = Arc::new(AtomicBool::new(false));
    let server_shutdown = Arc::clone(&shutdown);
    let server_handle =
        thread::spawn(move || server.serve_until_shutdown(handler, server_shutdown));

    let client = IpcClient::new(endpoint.clone()).with_timeout(Duration::from_secs(5));

    // Ping
    let pong = client
        .call(&IpcRequest::Ping)
        .expect("Ping call must succeed");
    match pong {
        IpcResponse::Pong { status } => {
            assert!(status.running);
            assert_eq!(status.profile, SmartProfile::Standard);
        }
        other => panic!("expected Pong, got {other:?}"),
    }

    // SetProfile -> GetStatus reflects change
    let ack = client
        .call(&IpcRequest::SetProfile {
            profile: SmartProfile::AfkGuard,
        })
        .expect("SetProfile call must succeed");
    assert_eq!(ack, IpcResponse::Ack);

    let status_resp = client
        .call(&IpcRequest::GetStatus)
        .expect("GetStatus call must succeed");
    match status_resp {
        IpcResponse::Status { status } => assert_eq!(status.profile, SmartProfile::AfkGuard),
        other => panic!("expected Status, got {other:?}"),
    }

    // RunElevated
    let elevated_resp = client
        .call(&IpcRequest::RunElevated {
            request: ElevatedRequest::QuerySmart,
        })
        .expect("RunElevated call must succeed");
    match elevated_resp {
        IpcResponse::Elevated {
            response: ElevatedResponse::Smart { items },
        } => {
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].device_id, "daemon-nvme0");
        }
        other => panic!("expected Elevated::Smart, got {other:?}"),
    }

    // Shutdown
    let shutdown_resp = client
        .call(&IpcRequest::Shutdown)
        .expect("Shutdown call must succeed");
    assert_eq!(shutdown_resp, IpcResponse::Ack);

    server_handle
        .join()
        .expect("server thread must not panic")
        .expect("server must exit cleanly");
    assert!(shutdown.load(Ordering::Acquire));

    #[cfg(unix)]
    {
        assert!(
            !std::path::Path::new(&endpoint).exists(),
            "Unix socket file must be removed on clean shutdown"
        );
    }

    if let Some(dir) = temp_dir {
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[test]
fn test_ipc_server_exits_promptly_on_external_shutdown_flag() {
    let (temp_dir, endpoint) = test_endpoint("extstop");
    let server = IpcServer::bind(&endpoint).expect("IpcServer::bind must succeed");
    let handler = Arc::new(MockHandler::new(endpoint.clone()));
    let shutdown = Arc::new(AtomicBool::new(false));
    let server_shutdown = Arc::clone(&shutdown);
    let server_handle =
        thread::spawn(move || server.serve_until_shutdown(handler, server_shutdown));

    // Give the server a brief moment to enter the accept wait, then trigger external shutdown.
    thread::sleep(Duration::from_millis(50));
    let started = std::time::Instant::now();
    shutdown.store(true, Ordering::Release);

    server_handle
        .join()
        .expect("server thread must not panic")
        .expect("server must exit cleanly on external shutdown");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "server should exit promptly on external shutdown flag"
    );

    #[cfg(unix)]
    assert!(
        !std::path::Path::new(&endpoint).exists(),
        "Unix socket file must be cleaned up on drop"
    );

    if let Some(dir) = temp_dir {
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[test]
fn test_daemon_elevation_launcher_uses_ipc_when_up_and_falls_back_when_offline() {
    let (temp_dir, endpoint) = test_endpoint("elev");

    let server = IpcServer::bind(&endpoint).expect("IpcServer::bind must succeed");
    let handler = Arc::new(MockHandler::new(endpoint.clone()));
    let handler_ref = Arc::clone(&handler);
    let shutdown = Arc::new(AtomicBool::new(false));
    let server_shutdown = Arc::clone(&shutdown);
    let server_handle =
        thread::spawn(move || server.serve_until_shutdown(handler_ref, server_shutdown));

    let fallback = Arc::new(MockFallbackElevation::new());
    let launcher = DaemonElevationLauncher::new(
        endpoint.clone(),
        Arc::clone(&fallback) as Arc<dyn ElevationLauncher>,
    );

    // 1. Daemon is UP -> dispatches via IPC, fallback is NOT invoked.
    let resp = launcher
        .run_elevated(&ElevatedRequest::QuerySmart)
        .expect("elevated call via running daemon must succeed");
    match resp {
        ElevatedResponse::Smart { items } => {
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].device_id, "daemon-nvme0");
        }
        other => panic!("expected daemon SMART response, got {other:?}"),
    }
    assert_eq!(
        fallback.call_count(),
        0,
        "fallback must NOT run while daemon is reachable"
    );

    // 2. Daemon returns a valid SafetyViolation error -> MUST NOT fall back!
    handler
        .return_safety_error_on_elevated
        .store(true, Ordering::Release);
    let err = launcher
        .run_elevated(&ElevatedRequest::QuerySmart)
        .expect_err("SafetyViolation from daemon must propagate as error");
    assert!(
        matches!(err, KraitError::SafetyViolation { .. }),
        "expected SafetyViolation, got {err:?}"
    );
    assert_eq!(
        fallback.call_count(),
        0,
        "fallback must NOT run on valid daemon SafetyViolation error"
    );

    // 3. Shut down daemon cleanly -> subsequent call MUST fall back to sidecar launcher.
    let client = IpcClient::new(endpoint.clone());
    assert_eq!(
        client
            .call(&IpcRequest::Shutdown)
            .expect("Shutdown must succeed"),
        IpcResponse::Ack
    );
    server_handle
        .join()
        .expect("server thread must not panic")
        .expect("server must shut down cleanly");

    let fallback_resp = launcher
        .run_elevated(&ElevatedRequest::QuerySmart)
        .expect("offline daemon must cleanly fall back to sidecar launcher");
    match fallback_resp {
        ElevatedResponse::Smart { items } => {
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].device_id, "fallback-nvme0");
        }
        other => panic!("expected fallback SMART response, got {other:?}"),
    }
    assert_eq!(fallback.call_count(), 1);

    if let Some(dir) = temp_dir {
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[test]
fn test_ipc_server_survives_immediate_client_disconnect_without_bytes() {
    let (temp_dir, endpoint) = test_endpoint("abrupt");
    let server = IpcServer::bind(&endpoint).expect("IpcServer::bind must succeed");
    let handler = Arc::new(MockHandler::new(endpoint.clone()));
    let shutdown = Arc::new(AtomicBool::new(false));
    let server_shutdown = Arc::clone(&shutdown);
    let server_handle =
        thread::spawn(move || server.serve_until_shutdown(handler, server_shutdown));

    // Repeatedly connect and immediately drop the raw handle without writing a single byte.
    for _ in 0..5 {
        #[cfg(unix)]
        {
            let stream = std::os::unix::net::UnixStream::connect(&endpoint)
                .expect("raw Unix connect must succeed");
            drop(stream);
        }
        #[cfg(windows)]
        {
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            loop {
                match std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&endpoint)
                {
                    Ok(pipe) => {
                        drop(pipe);
                        break;
                    }
                    Err(_) if std::time::Instant::now() < deadline => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(err) => panic!("raw Windows pipe connect failed: {err}"),
                }
            }
        }
    }

    // Server must still be alive and handle a valid Ping + Shutdown cleanly.
    let client = IpcClient::new(endpoint.clone()).with_timeout(Duration::from_secs(5));
    let pong = client
        .call(&IpcRequest::Ping)
        .expect("Ping must still succeed after abrupt client disconnects");
    match pong {
        IpcResponse::Pong { status } => assert!(status.running),
        other => panic!("expected Pong, got {other:?}"),
    }

    assert_eq!(
        client
            .call(&IpcRequest::Shutdown)
            .expect("Shutdown must succeed"),
        IpcResponse::Ack
    );
    server_handle
        .join()
        .expect("server thread must not panic")
        .expect("server must exit cleanly after abrupt client disconnects");

    if let Some(dir) = temp_dir {
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[test]
fn test_daemon_elevation_launcher_with_endpoints_probes_second_live_endpoint() {
    let (offline_dir, offline_ep) = test_endpoint("offline-session");
    let (service_dir, service_ep) = test_endpoint("live-service");

    let server = IpcServer::bind(&service_ep).expect("bind live second endpoint");
    let handler = Arc::new(MockHandler::new(service_ep.clone()));
    let shutdown = Arc::new(AtomicBool::new(false));
    let server_shutdown = Arc::clone(&shutdown);
    let server_handle =
        thread::spawn(move || server.serve_until_shutdown(handler, server_shutdown));

    // IpcClient::call_first_available skips offline first endpoint and hits live second endpoint.
    let (used_ep, pong) = IpcClient::call_first_available(
        &[offline_ep.clone(), service_ep.clone()],
        Duration::from_secs(5),
        &IpcRequest::Ping,
    )
    .expect("call_first_available must succeed via second endpoint");
    assert_eq!(used_ep, service_ep);
    assert!(matches!(pong, IpcResponse::Pong { .. }));

    // DaemonElevationLauncher::with_endpoints skips offline Session endpoint and uses live SystemService endpoint.
    let fallback = Arc::new(MockFallbackElevation::new());
    let launcher = DaemonElevationLauncher::with_endpoints(
        vec![offline_ep, service_ep.clone()],
        Arc::clone(&fallback) as Arc<dyn ElevationLauncher>,
    );

    let resp = launcher
        .run_elevated(&ElevatedRequest::QuerySmart)
        .expect("with_endpoints must dispatch to live second endpoint");
    match resp {
        ElevatedResponse::Smart { items } => {
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].device_id, "daemon-nvme0");
        }
        other => panic!("expected daemon SMART response, got {other:?}"),
    }
    assert_eq!(
        fallback.call_count(),
        0,
        "fallback must NOT run when second candidate endpoint is live"
    );

    assert_eq!(
        IpcClient::new(service_ep)
            .call(&IpcRequest::Shutdown)
            .expect("Shutdown must succeed"),
        IpcResponse::Ack
    );
    server_handle
        .join()
        .expect("server thread must not panic")
        .expect("server must exit cleanly");

    if let Some(dir) = offline_dir {
        let _ = std::fs::remove_dir_all(dir);
    }
    if let Some(dir) = service_dir {
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[test]
fn test_system_service_paths_and_authorized_peer_file_roundtrip() {
    use krait_ipc::transport::{
        AllowedPeer, candidate_ipc_endpoints, read_authorized_peer_file,
        remove_authorized_peer_file, system_service_data_dir, system_service_ipc_endpoint,
        write_authorized_peer_file,
    };

    let sys_dir = system_service_data_dir();
    assert!(!sys_dir.as_os_str().is_empty());
    let sys_ep = system_service_ipc_endpoint();
    #[cfg(windows)]
    {
        use krait_ipc::transport::validate_windows_pipe_endpoint;
        assert_eq!(sys_ep, r"\\.\pipe\kraitd-system");
        assert!(validate_windows_pipe_endpoint(&sys_ep).is_ok());
    }
    #[cfg(unix)]
    {
        assert!(
            sys_ep.len() < 104,
            "Unix system service socket path must stay below 104 bytes: {sys_ep}"
        );
        assert!(sys_ep.ends_with("kraitd.sock"));
    }

    let user_dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("krait-candidate-ep");
    let candidates = candidate_ipc_endpoints(&user_dir);
    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates[1], sys_ep);
    assert_ne!(candidates[0], candidates[1]);

    let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("krait-auth-peer-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);

    let sid_peer =
        AllowedPeer::WindowsSid("S-1-5-21-3623811015-3361044348-30300820-1001".to_string());
    write_authorized_peer_file(&base, &sid_peer).expect("write SID peer");
    assert_eq!(read_authorized_peer_file(&base), Some(sid_peer));

    let uid_peer = AllowedPeer::UnixUid(1000);
    write_authorized_peer_file(&base, &uid_peer).expect("write UID peer");
    assert_eq!(read_authorized_peer_file(&base), Some(uid_peer));

    assert!(write_authorized_peer_file(&base, &AllowedPeer::WindowsSid("WD".to_string())).is_err());

    remove_authorized_peer_file(&base).expect("remove peer file");
    assert_eq!(read_authorized_peer_file(&base), None);
    remove_authorized_peer_file(&base).expect("second remove is no-op");

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn test_authorized_peer_nested_daemon_dir_preserves_traversable_ancestor() {
    use krait_ipc::transport::{
        AllowedPeer, read_authorized_peer_file, write_authorized_peer_file,
    };

    let root =
        std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(unique_test_id("nested-peer"));
    let ancestor = root.join("Krait");
    let daemon_dir = ancestor.join("daemon");
    let _ = std::fs::remove_dir_all(&root);

    let peer = AllowedPeer::UnixUid(501);
    write_authorized_peer_file(&daemon_dir, &peer).expect("create nested daemon dir and peer file");
    assert_eq!(read_authorized_peer_file(&daemon_dir), Some(peer));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let ancestor_mode = std::fs::symlink_metadata(&ancestor)
            .expect("ancestor metadata")
            .permissions()
            .mode()
            & 0o777;
        let leaf_mode = std::fs::symlink_metadata(&daemon_dir)
            .expect("daemon dir metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            ancestor_mode, 0o755,
            "intermediate Krait directory must remain traversable (0755) on clean Unix/macOS installs"
        );
        assert_eq!(leaf_mode, 0o700, "leaf daemon dir starts at 0700");

        // Binding with an allowed peer widens ONLY the leaf dir to 0711 when running as root
        // (and preserves 0700 when unprivileged) while always keeping the ancestor at 0755.
        let sock_path = daemon_dir.join("kraitd.sock");
        let server = IpcServer::bind_with_allowed_peer(
            sock_path.to_str().expect("utf8 sock"),
            Some(AllowedPeer::UnixUid(501)),
        )
        .expect("bind with allowed peer");
        let ancestor_after = std::fs::symlink_metadata(&ancestor)
            .expect("ancestor metadata after bind")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(ancestor_after, 0o755);
        let leaf_after = std::fs::symlink_metadata(&daemon_dir)
            .expect("daemon dir metadata after bind")
            .permissions()
            .mode()
            & 0o777;
        let expected_leaf_after = if krait_ipc::transport::current_user_allowed_peer().is_none() {
            0o711
        } else {
            0o700
        };
        assert_eq!(leaf_after, expected_leaf_after);
        drop(server);
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn test_validate_windows_sid_accepts_entra_id_and_rejects_malformed() {
    use krait_ipc::transport::{
        AllowedPeer, build_pipe_sddl, read_authorized_peer_file, validate_windows_sid,
        write_authorized_peer_file,
    };

    let entra_sid = "S-1-12-1-2716254107-1123456789-3214567890-987654321";
    assert!(validate_windows_sid(entra_sid));
    assert!(validate_windows_sid(
        "S-1-12-1-2716254107-1123456789-3214567890-987654321-1001"
    ));
    assert!(validate_windows_sid(
        "S-1-5-21-3623811015-3361044348-30300820-1001"
    ));

    // Entra ID SIDs with fewer than 4 sub-authorities or malformed syntax must be rejected.
    assert!(!validate_windows_sid("S-1-12-1-"));
    assert!(!validate_windows_sid("S-1-12-1-12345-67890-11111"));
    assert!(!validate_windows_sid("S-1-12-0-1-2-3-4"));
    assert!(!validate_windows_sid("S-1-12-1-1--2-3-4"));
    assert!(!validate_windows_sid("S-1-12-1-1-2-3-4-"));
    assert!(!validate_windows_sid("S-1-12-1-1-2-3-4)(A;;GA;;;WD)"));
    assert!(!validate_windows_sid("S-1-1-0"));

    assert_eq!(
        build_pipe_sddl(Some(entra_sid)).expect("Entra SID SDDL"),
        format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;OW)(A;;GRGW;;;{entra_sid})")
    );
    assert!(build_pipe_sddl(Some("S-1-12-1-1-2-3")).is_err());

    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(unique_test_id("entra-sid-peer"));
    let _ = std::fs::remove_dir_all(&dir);
    let peer = AllowedPeer::WindowsSid(entra_sid.to_string());
    write_authorized_peer_file(&dir, &peer).expect("write Entra SID peer");
    assert_eq!(read_authorized_peer_file(&dir), Some(peer));
    let _ = std::fs::remove_dir_all(&dir);
}
