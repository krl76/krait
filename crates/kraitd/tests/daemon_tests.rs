use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::thread;
use std::time::{Duration, Instant};

use krait_common::elevation::{ElevatedRequest, ElevatedResponse};
use krait_common::guard::{
    DaemonMode, GpuMetrics, SmartProfile, TamperFinding, TamperKind, TamperSeverity,
};
use krait_common::i18n::LocalizedText;
use krait_common::models::{ProcessControlAction, ProcessInfo, SmartHealth};
use krait_common::store::LocalStore;
use krait_ipc::client::IpcClient;
use krait_ipc::protocol::{IpcRequest, IpcResponse};
use krait_ipc::transport::default_ipc_endpoint;
use krait_platform::mock::MockPlatform;
use kraitd::KraitDaemon;
use tempfile::TempDir;

fn test_tempdir() -> TempDir {
    let base = Path::new(env!("CARGO_TARGET_TMPDIR"));
    fs::create_dir_all(base).expect("create target tmpdir");
    let dir = tempfile::Builder::new()
        .prefix("kraitd-test-")
        .tempdir_in(base)
        .expect("create tempdir in CARGO_TARGET_TMPDIR");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))
            .expect("chmod 0700 test tempdir");
    }
    dir
}

fn wait_for_daemon_ping(client: &IpcClient) -> IpcResponse {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match client.call(&IpcRequest::Ping) {
            Ok(resp) => return resp,
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(25)),
            Err(err) => panic!("daemon did not become reachable before timeout: {err}"),
        }
    }
}

#[test]
fn test_kraitd_ipc_lifecycle_profile_switch_timeline_and_shutdown() {
    let dir = test_tempdir();
    let data_dir = dir.path().to_path_buf();
    let endpoint = default_ipc_endpoint(&data_dir);
    let lock_path = data_dir.join("kraitd.lock");

    let mock = MockPlatform::new();
    mock.configure(|state| {
        state.is_elevated = true;
        state.user_idle_secs = 0;
        state.processes = vec![ProcessInfo {
            pid: 4242,
            parent_pid: Some(1),
            name: "sample-app".to_string(),
            exe_path: None,
            cpu_percent: 12.5,
            memory_bytes: 128 * 1024 * 1024,
            disk_write_bytes_per_sec: 1024,
            disk_written_total_bytes: 4096,
            is_frozen: false,
            is_throttled: false,
            is_protected: false,
            hogs: Vec::new(),
        }];
        state.gpus = vec![GpuMetrics {
            name: "Mock GPU 0".to_string(),
            vendor: "Mock".to_string(),
            utilization_percent: Some(18.0),
            memory_used_bytes: Some(512 * 1024 * 1024),
            memory_total_bytes: Some(4 * 1024 * 1024 * 1024),
            temperature_celsius: Some(48),
        }];
        state.smart = vec![SmartHealth {
            device_id: "mock-nvme0".to_string(),
            model: "Mock NVMe SSD".to_string(),
            healthy: true,
            temperature_celsius: Some(37),
            wear_percent_used: Some(3),
            power_on_hours: Some(1200),
            media_errors: Some(0),
        }];
        state.tamper_findings = vec![TamperFinding {
            id: "tamper:hosts:example".to_string(),
            kind: TamperKind::HostsHijack,
            severity: TamperSeverity::Critical,
            target: "127.0.0.1 www.virustotal.com".to_string(),
            repairable: true,
            summary: LocalizedText::new("tamper.hosts_hijack")
                .with_param("domain", "www.virustotal.com")
                .with_param("ip", "127.0.0.1"),
            technical_detail: "127.0.0.1 www.virustotal.com".to_string(),
        }];
    });

    let daemon = KraitDaemon::new(
        mock.clone().into_bundle(),
        data_dir.clone(),
        endpoint.clone(),
        DaemonMode::Session,
    )
    .expect("construct KraitDaemon");

    assert!(
        lock_path.is_file(),
        "lockfile must exist while daemon is live"
    );

    // Second instance on same data_dir must be rejected while the first holds the lock.
    let duplicate = KraitDaemon::new(
        mock.clone().into_bundle(),
        data_dir.clone(),
        endpoint.clone(),
        DaemonMode::Session,
    );
    assert!(
        duplicate.is_err(),
        "second KraitDaemon instance on same data_dir must fail single-instance lock"
    );

    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_clone = Arc::clone(&shutdown);
    let handle = thread::spawn(move || daemon.run(shutdown_clone));

    let client = IpcClient::new(endpoint.clone()).with_timeout(Duration::from_secs(5));

    // 1. Ping
    let pong = wait_for_daemon_ping(&client);
    match pong {
        IpcResponse::Pong { status } => {
            assert!(status.running);
            assert_eq!(status.mode, DaemonMode::Session);
            assert_eq!(status.profile, SmartProfile::Standard);
            assert_eq!(status.pid, Some(std::process::id()));
            assert_eq!(status.ipc_endpoint, endpoint);
        }
        other => panic!("expected Pong, got {other:?}"),
    }

    // 2. GetStatus
    match client.call(&IpcRequest::GetStatus).expect("GetStatus") {
        IpcResponse::Status { status } => {
            assert!(status.running);
            assert_eq!(status.profile, SmartProfile::Standard);
        }
        other => panic!("expected Status, got {other:?}"),
    }

    // 3. SetProfile(AfkGuard)
    match client
        .call(&IpcRequest::SetProfile {
            profile: SmartProfile::AfkGuard,
        })
        .expect("SetProfile")
    {
        IpcResponse::Status { status } => {
            assert_eq!(status.profile, SmartProfile::AfkGuard);
        }
        other => panic!("expected Status after SetProfile, got {other:?}"),
    }

    // Verify persisted in LocalStore.
    let store = LocalStore::open(&data_dir.join("krait.db")).expect("open LocalStore");
    let guard_settings = store.load_guard_settings().expect("load guard settings");
    assert_eq!(guard_settings.active_profile, SmartProfile::AfkGuard);

    // 4. GetTimeline (wait briefly for initial sample persisted by background sampler thread)
    let mut got_samples = false;
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        match client
            .call(&IpcRequest::GetTimeline { window_secs: 3600 })
            .expect("GetTimeline")
        {
            IpcResponse::Timeline { samples, .. } => {
                if !samples.is_empty() {
                    got_samples = true;
                    break;
                }
            }
            other => panic!("expected Timeline, got {other:?}"),
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(
        got_samples,
        "background sampler must persist at least one timeline sample"
    );

    // 5. ListIdleTrapFindings
    match client
        .call(&IpcRequest::ListIdleTrapFindings { limit: 20 })
        .expect("ListIdleTrapFindings")
    {
        IpcResponse::IdleTrapFindings { findings } => {
            assert!(findings.is_empty());
        }
        other => panic!("expected IdleTrapFindings, got {other:?}"),
    }

    // 6. AuditTampering
    match client
        .call(&IpcRequest::AuditTampering)
        .expect("AuditTampering")
    {
        IpcResponse::TamperFindings { findings } => {
            assert_eq!(findings.len(), 1);
            assert_eq!(findings[0].kind, TamperKind::HostsHijack);
        }
        other => panic!("expected TamperFindings, got {other:?}"),
    }

    // 7. RunElevated(QuerySmart) — delegated directly to krait_elevate::dispatch::handle_request
    match client
        .call(&IpcRequest::RunElevated {
            request: ElevatedRequest::QuerySmart,
        })
        .expect("RunElevated(QuerySmart)")
    {
        IpcResponse::Elevated {
            response: ElevatedResponse::Smart { items },
        } => {
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].device_id, "mock-nvme0");
            assert!(items[0].healthy);
        }
        other => panic!("expected Elevated(Smart), got {other:?}"),
    }

    // 8. RunElevated safety re-validation (protected process must be rejected via krait-elevate)
    match client
        .call(&IpcRequest::RunElevated {
            request: ElevatedRequest::ControlProcess {
                pid: 4,
                name: "System".to_string(),
                action: ProcessControlAction::Terminate,
            },
        })
        .expect("RunElevated(protected ControlProcess)")
    {
        IpcResponse::Elevated {
            response: ElevatedResponse::Error { code, .. },
        } => {
            assert_eq!(code, "safety_violation");
        }
        other => panic!("expected safety_violation for protected process, got {other:?}"),
    }

    // 9. Shutdown
    match client.call(&IpcRequest::Shutdown).expect("Shutdown") {
        IpcResponse::Ack => {}
        other => panic!("expected Ack on Shutdown, got {other:?}"),
    }

    handle
        .join()
        .expect("daemon thread panicked")
        .expect("daemon run exited cleanly");

    assert!(
        !lock_path.exists(),
        "lockfile must be removed on clean shutdown: {}",
        lock_path.display()
    );
    #[cfg(unix)]
    assert!(
        !Path::new(&endpoint).exists(),
        "Unix socket file must be removed on clean shutdown: {endpoint}"
    );

    // 10. Stale lockfile recovery (simulates leftover lock file after an unclean crash)
    fs::write(&lock_path, "999999\n").expect("write stale lockfile");
    let recovered = KraitDaemon::new(mock.into_bundle(), data_dir, endpoint, DaemonMode::Session);
    assert!(
        recovered.is_ok(),
        "KraitDaemon must recover cleanly from an unlocked stale lockfile"
    );
    drop(recovered);
    assert!(!lock_path.exists(), "lockfile must be cleaned up on drop");
}

#[test]
fn test_kraitd_routes_daemon_elevation_launcher_without_fallback() {
    use krait_ipc::client::DaemonElevationLauncher;
    use krait_platform::traits::ElevationLauncher;

    let dir = test_tempdir();
    let data_dir = dir.path().to_path_buf();
    let endpoint = default_ipc_endpoint(&data_dir);

    let daemon_mock = MockPlatform::new();
    daemon_mock.configure(|state| {
        state.is_elevated = true;
        state.smart = vec![SmartHealth {
            device_id: "nvme-elevated-0".to_string(),
            model: "NVMe Direct".to_string(),
            healthy: true,
            temperature_celsius: Some(41),
            wear_percent_used: Some(1),
            power_on_hours: Some(500),
            media_errors: Some(0),
        }];
    });

    let fallback_mock = MockPlatform::new();

    let daemon = KraitDaemon::new(
        daemon_mock.into_bundle(),
        data_dir,
        endpoint.clone(),
        DaemonMode::SystemService,
    )
    .expect("construct KraitDaemon");

    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_clone = Arc::clone(&shutdown);
    let handle = thread::spawn(move || daemon.run(shutdown_clone));

    let client = IpcClient::new(endpoint.clone()).with_timeout(Duration::from_secs(5));
    let _ = wait_for_daemon_ping(&client);

    let launcher = DaemonElevationLauncher::new(endpoint, Arc::new(fallback_mock.clone()));

    let resp = launcher
        .run_elevated(&ElevatedRequest::QuerySmart)
        .expect("DaemonElevationLauncher should succeed via kraitd");
    match resp {
        ElevatedResponse::Smart { items } => {
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].device_id, "nvme-elevated-0");
        }
        other => panic!("expected ElevatedResponse::Smart, got {other:?}"),
    }
    assert!(
        fallback_mock.snapshot().elevated_requests.is_empty(),
        "fallback elevation launcher must not be called while kraitd is reachable"
    );

    let _ = client.call(&IpcRequest::Shutdown).expect("Shutdown");
    handle
        .join()
        .expect("daemon thread panicked")
        .expect("daemon exited cleanly");
}

#[test]
fn test_kraitd_instance_lock_rejects_symlink_or_reparse_point() {
    let dir = test_tempdir();
    let data_dir = dir.path().join("data");
    fs::create_dir_all(&data_dir).expect("create data dir");
    let lock_path = data_dir.join("kraitd.lock");

    #[cfg(unix)]
    {
        let target = dir.path().join("real-target.txt");
        fs::write(&target, b"target").expect("write target");
        std::os::unix::fs::symlink(&target, &lock_path).expect("create symlink lock");
    }
    #[cfg(windows)]
    {
        let target_dir = dir.path().join("real-dir");
        fs::create_dir_all(&target_dir).expect("create target dir");
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&lock_path)
            .arg(&target_dir)
            .status()
            .expect("create junction at kraitd.lock");
        assert!(status.success(), "mklink /J failed");
    }

    let endpoint = default_ipc_endpoint(&data_dir);
    let err = KraitDaemon::new(
        MockPlatform::new().into_bundle(),
        data_dir,
        endpoint,
        DaemonMode::Session,
    )
    .err()
    .expect("KraitDaemon must reject symlink/reparse point at kraitd.lock");
    assert!(
        matches!(err, krait_common::error::KraitError::SafetyViolation { .. }),
        "expected SafetyViolation for symlink/reparse lockfile, got: {err:?}"
    );
}

#[test]
fn test_kraitd_binary_service_flag_falls_back_cleanly_from_console_and_shuts_down() {
    use std::process::{Command, Stdio};

    let dir = test_tempdir();
    let data_dir = dir.path().to_path_buf();
    let endpoint = default_ipc_endpoint(&data_dir);
    let lock_path = data_dir.join("kraitd.lock");

    let bin = env!("CARGO_BIN_EXE_kraitd");
    let child = Command::new(bin)
        .args(["--service", "--data-dir"])
        .arg(&data_dir)
        .args(["--endpoint", &endpoint])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn kraitd --service");

    let client = IpcClient::new(endpoint.clone()).with_timeout(Duration::from_secs(5));
    let pong = wait_for_daemon_ping(&client);
    match pong {
        IpcResponse::Pong { status } => {
            assert!(status.running);
            assert_eq!(status.mode, DaemonMode::SystemService);
            assert_eq!(status.pid, Some(child.id()));
        }
        other => panic!("expected Pong from kraitd --service, got {other:?}"),
    }

    assert!(
        lock_path.is_file(),
        "lockfile should exist while kraitd --service is running"
    );

    match client.call(&IpcRequest::Shutdown).expect("Shutdown kraitd") {
        IpcResponse::Ack => {}
        other => panic!("expected Ack on Shutdown, got {other:?}"),
    }

    let output = child.wait_with_output().expect("wait for kraitd --service");
    assert!(
        output.status.success(),
        "kraitd --service failed to exit cleanly: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !lock_path.exists(),
        "lockfile must be removed on clean shutdown"
    );
    #[cfg(unix)]
    assert!(
        !Path::new(&endpoint).exists(),
        "Unix socket must be removed on clean shutdown"
    );
}

#[test]
fn test_shutdown_signal_guard_installs_and_drops_cleanly() {
    let shutdown = Arc::new(AtomicBool::new(false));
    let guard =
        kraitd::os_runtime::ShutdownSignalGuard::install(Arc::clone(&shutdown)).expect("install");
    assert!(!shutdown.load(std::sync::atomic::Ordering::Acquire));
    drop(guard);
}

#[test]
fn test_kraitd_focus_game_profile_short_circuits_idle_trap_polling() {
    use krait_common::error::KraitResult;
    use krait_common::guard::GuardSettings;
    use krait_platform::traits::IdleBackend;
    use std::sync::atomic::AtomicUsize;

    struct CountingIdleBackend {
        calls: Arc<AtomicUsize>,
    }

    impl IdleBackend for CountingIdleBackend {
        fn user_idle_secs(&self) -> KraitResult<u64> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            Ok(300)
        }
    }

    let dir = test_tempdir();
    let data_dir = dir.path().to_path_buf();
    let endpoint = default_ipc_endpoint(&data_dir);

    // Pre-persist FocusGame profile so Idle-Trap polling is suppressed from startup.
    let store = LocalStore::open(&data_dir.join("krait.db")).expect("open store");
    store
        .save_guard_settings(&GuardSettings {
            active_profile: SmartProfile::FocusGame,
            ..GuardSettings::default()
        })
        .expect("save FocusGame settings");
    drop(store);

    let idle_calls = Arc::new(AtomicUsize::new(0));
    let mut bundle = MockPlatform::new().into_bundle();
    bundle.idle = Arc::new(CountingIdleBackend {
        calls: Arc::clone(&idle_calls),
    });

    // Long timeline interval (so only the 1 baseline sample runs), fast idle poll (50ms).
    let daemon = KraitDaemon::new(bundle, data_dir, endpoint.clone(), DaemonMode::Session)
        .expect("construct KraitDaemon")
        .with_intervals(Duration::from_secs(60), Duration::from_millis(50));

    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_clone = Arc::clone(&shutdown);
    let handle = thread::spawn(move || daemon.run(shutdown_clone));

    let client = IpcClient::new(endpoint).with_timeout(Duration::from_secs(5));
    let _ = wait_for_daemon_ping(&client);

    // Wait across several 50ms idle poll ticks.
    thread::sleep(Duration::from_millis(350));

    let _ = client.call(&IpcRequest::Shutdown).expect("Shutdown");
    handle
        .join()
        .expect("daemon thread panicked")
        .expect("daemon exited cleanly");

    // Only the single initial baseline timeline sample may have called user_idle_secs (<= 1);
    // the 50ms Idle-Trap poll loop must have short-circuited completely in FocusGame mode.
    assert!(
        idle_calls.load(std::sync::atomic::Ordering::Acquire) <= 1,
        "FocusGame must short-circuit Idle-Trap polling; saw {} idle calls",
        idle_calls.load(std::sync::atomic::Ordering::Acquire)
    );
}

#[test]
fn test_kraitd_list_connections_and_audit_network_over_live_ipc() {
    use std::path::PathBuf;

    use krait_common::privacy::{
        ConnectionProtocol, ConnectionState, NetworkAuditFinding, NetworkAuditKind,
        NetworkConnection, NetworkRiskKind,
    };

    let dir = test_tempdir();
    let data_dir = dir.path().to_path_buf();
    let endpoint = default_ipc_endpoint(&data_dir);

    let mock = MockPlatform::new();
    mock.configure(|state| {
        state.processes = vec![ProcessInfo {
            pid: 7777,
            parent_pid: Some(1),
            name: "stealth-worker.exe".to_string(),
            exe_path: Some(PathBuf::from("C:\\Temp\\stealth-worker.exe")),
            cpu_percent: 45.0,
            memory_bytes: 64 * 1024 * 1024,
            disk_write_bytes_per_sec: 0,
            disk_written_total_bytes: 0,
            is_frozen: false,
            is_throttled: false,
            is_protected: false,
            hogs: Vec::new(),
        }];
        state.network_connections = vec![
            NetworkConnection {
                pid: 7777,
                process_name: String::new(),
                exe_path: None,
                protocol: ConnectionProtocol::Tcp,
                local_addr: "192.168.1.50".to_string(),
                local_port: 51000,
                remote_addr: Some("198.51.100.10".to_string()),
                remote_port: Some(3333),
                state: ConnectionState::Established,
                risk: None,
                risk_summary: None,
            },
            NetworkConnection {
                pid: 8888,
                process_name: "open-daemon".to_string(),
                exe_path: None,
                protocol: ConnectionProtocol::Tcp,
                local_addr: "0.0.0.0".to_string(),
                local_port: 9090,
                remote_addr: None,
                remote_port: None,
                state: ConnectionState::Listen,
                risk: None,
                risk_summary: None,
            },
            NetworkConnection {
                pid: 8889,
                process_name: "local-dev".to_string(),
                exe_path: None,
                protocol: ConnectionProtocol::Tcp,
                local_addr: "127.0.0.1".to_string(),
                local_port: 8080,
                remote_addr: None,
                remote_port: None,
                state: ConnectionState::Listen,
                risk: None,
                risk_summary: None,
            },
        ];
        state.network_audit_findings = vec![NetworkAuditFinding {
            id: "net_audit:system_proxy:http".to_string(),
            kind: NetworkAuditKind::SystemProxy,
            severity: TamperSeverity::Warning,
            target: "http://proxy.example.invalid:8080".to_string(),
            summary: LocalizedText::new("net_audit.summary_system_proxy")
                .with_param("proxy", "http://proxy.example.invalid:8080"),
            technical_detail: "manual proxy configured".to_string(),
        }];
    });

    let daemon = KraitDaemon::new(
        mock.into_bundle(),
        data_dir,
        endpoint.clone(),
        DaemonMode::Session,
    )
    .expect("construct KraitDaemon");

    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_clone = Arc::clone(&shutdown);
    let handle = thread::spawn(move || daemon.run(shutdown_clone));

    let client = IpcClient::new(endpoint).with_timeout(Duration::from_secs(5));
    let _ = wait_for_daemon_ping(&client);

    // 1. ListConnections must enrich PID 7777 and classify Stratum port + 0.0.0.0 listener.
    match client
        .call(&IpcRequest::ListConnections)
        .expect("ListConnections call must succeed")
    {
        IpcResponse::Connections { connections } => {
            assert_eq!(connections.len(), 3);
            let miner = connections
                .iter()
                .find(|c| c.pid == 7777)
                .expect("enriched miner connection");
            assert_eq!(miner.process_name, "stealth-worker.exe");
            assert_eq!(
                miner.exe_path,
                Some(PathBuf::from("C:\\Temp\\stealth-worker.exe"))
            );
            assert_eq!(miner.risk, Some(NetworkRiskKind::MiningPoolPort));

            let exposed = connections
                .iter()
                .find(|c| c.pid == 8888)
                .expect("exposed listener connection");
            assert_eq!(exposed.risk, Some(NetworkRiskKind::ExposedListener));

            let loopback = connections
                .iter()
                .find(|c| c.pid == 8889)
                .expect("loopback listener connection");
            assert_eq!(loopback.risk, None);
        }
        other => panic!("expected IpcResponse::Connections, got {other:?}"),
    }

    // 2. AuditNetwork must combine OS config findings with 0.0.0.0 exposed listening ports.
    match client
        .call(&IpcRequest::AuditNetwork)
        .expect("AuditNetwork call must succeed")
    {
        IpcResponse::NetworkAudit { findings } => {
            assert!(
                findings
                    .iter()
                    .any(|f| f.kind == NetworkAuditKind::SystemProxy),
                "expected SystemProxy finding, got {findings:?}"
            );
            assert!(
                findings
                    .iter()
                    .any(|f| f.kind == NetworkAuditKind::ExposedListeningPort
                        && f.target.contains("9090")),
                "expected ExposedListeningPort finding for port 9090, got {findings:?}"
            );
            assert!(
                !findings.iter().any(|f| f.target.contains("8080")
                    && f.kind == NetworkAuditKind::ExposedListeningPort),
                "loopback 127.0.0.1:8080 must never produce ExposedListeningPort"
            );
        }
        other => panic!("expected IpcResponse::NetworkAudit, got {other:?}"),
    }

    let _ = client.call(&IpcRequest::Shutdown).expect("Shutdown");
    handle
        .join()
        .expect("daemon thread panicked")
        .expect("daemon exited cleanly");
}
