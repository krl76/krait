use std::fs;
use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use krait_common::elevation::{ElevatedRequest, ElevatedResponse};
use krait_common::error::KraitResult;
use krait_common::guard::{ServiceAction, TamperFinding, TamperKind, TamperSeverity};
use krait_common::i18n::LocalizedText;
use krait_common::models::{
    ProcessControlAction, SleepBlocker, SmartHealth, StartupEntry, StartupImpact, StartupOrigin,
    StartupScope,
};
use krait_elevate::dispatch::{
    MAX_REQUEST_BYTES, handle_request, handle_request_with_daemon_path, parse_request_bytes,
    run_file_exchange,
};
use krait_platform::mock::MockPlatform;
use krait_platform::traits::{MemoryChunk, StartupBackend};
use tempfile::TempDir;

fn test_tempdir() -> TempDir {
    let base = Path::new(env!("CARGO_TARGET_TMPDIR"));
    fs::create_dir_all(base).expect("create target tmpdir");
    let dir = tempfile::Builder::new()
        .prefix("krait-elevate-test-")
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

fn write_secure_file(path: &Path, bytes: &[u8]) {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;

        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .expect("create secure unix test file");
        file.write_all(bytes).expect("write test bytes");
        file.sync_all().expect("sync test file");
    }
    #[cfg(not(unix))]
    {
        fs::write(path, bytes).expect("write test file");
    }
}

fn sample_registry_entry(
    scope: StartupScope,
    source_kind: &str,
    source_location: &str,
) -> StartupEntry {
    StartupEntry {
        id: "reg:system:HKLM:registry_run:Example".to_string(),
        name: "Example".to_string(),
        command: r"C:\Program Files\Example\example.exe".to_string(),
        executable_path: Some(PathBuf::from(r"C:\Program Files\Example\example.exe")),
        declared_publisher: Some("Example Corp".to_string()),
        verified_signature: true, // Helper MUST force this back to false.
        signature_status: krait_common::security::SignatureStatus::Verified {
            publisher: Some("Spoofed".to_string()),
            authority: "Fake CA".to_string(),
        }, // Helper MUST force this back to Unknown.
        origin: StartupOrigin::StandardInstallDir,
        impact: StartupImpact::Low,
        impact_is_estimate: false, // Helper MUST force this back to true.
        scope,
        source_kind: source_kind.to_string(),
        source_location: source_location.to_string(),
        enabled: true,
        requires_elevation: matches!(scope, StartupScope::System),
    }
}

#[test]
fn test_elevate_rejects_unknown_fields_and_oversized_payload() {
    let invalid_payloads = [
        // Unknown top-level field on unit variant.
        r#"{"type":"QuerySmart","extra":"boom"}"#,
        // Unknown top-level field on struct variant.
        r#"{"type":"ControlProcess","pid":4242,"name":"worker","action":"Freeze","shell":"id"}"#,
        // Unknown nested field inside SetStartupEnabled.entry.
        r#"{"type":"SetStartupEnabled","entry":{"id":"1","name":"a","command":"b","executable_path":null,"declared_publisher":null,"verified_signature":false,"origin":"Unknown","impact":"Low","impact_is_estimate":true,"scope":"System","source_kind":"registry_run","source_location":"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run","enabled":true,"requires_elevation":true,"rogue":"inject"},"enabled":false}"#,
        // Unknown variant tag.
        r#"{"type":"RunShell","command":"whoami"}"#,
        // Duplicate top-level key.
        r#"{"type":"QuerySmart","type":"QuerySleepBlockers"}"#,
        // Trailing garbage after valid JSON.
        r#"{"type":"QuerySmart"} trailing"#,
        // Malformed JSON.
        r#"{"type": "#,
    ];

    for payload in invalid_payloads {
        let resp = parse_request_bytes(payload.as_bytes())
            .expect_err(&format!("expected invalid payload rejected: {payload}"));
        match resp {
            ElevatedResponse::Error { code, .. } => assert_eq!(code, "invalid_input"),
            other => panic!("expected Error(invalid_input) for {payload}, got {other:?}"),
        }
    }

    let oversized = vec![b' '; MAX_REQUEST_BYTES + 1];
    let resp = parse_request_bytes(&oversized).expect_err("expected >64 KiB payload rejected");
    match resp {
        ElevatedResponse::Error { code, .. } => assert_eq!(code, "invalid_input"),
        other => panic!("expected Error(invalid_input) for oversized payload, got {other:?}"),
    }
}

#[test]
fn test_elevate_rejects_critical_pid_and_disallowed_startup() {
    let mock = MockPlatform::new();
    let bundle = mock.clone().into_bundle();

    // Critical OS PID 4 ("System") must return safety_violation without invoking backend.
    let resp = handle_request(
        ElevatedRequest::ControlProcess {
            pid: 4,
            name: "System".to_string(),
            action: ProcessControlAction::Terminate,
        },
        &bundle,
    );
    match resp {
        ElevatedResponse::Error { code, message } => {
            assert_eq!(code, "safety_violation");
            assert_eq!(message.key, "safety.protected_process");
        }
        other => panic!("expected safety_violation, got {other:?}"),
    }
    assert!(mock.snapshot().applied_controls.is_empty());

    // Traversal, out-of-root, scope-confusion, unsupported kind, empty/control-char startup entries.
    let bad_entries = [
        sample_registry_entry(
            StartupScope::System,
            "registry_run",
            r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run\..\..\Evil",
        ),
        sample_registry_entry(StartupScope::System, "xdg_autostart", "/etc/passwd"),
        sample_registry_entry(
            StartupScope::System,
            "launchd_daemon",
            "/Library/LaunchDaemons/../../etc/evil.plist",
        ),
        sample_registry_entry(
            StartupScope::System,
            "registry_run",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
        ),
        sample_registry_entry(StartupScope::System, "systemd_unit", "../evil.service"),
        sample_registry_entry(StartupScope::System, "scheduled_task", r"\..\Evil"),
        sample_registry_entry(StartupScope::System, "arbitrary_shell", "/bin/sh"),
        StartupEntry {
            id: "   ".to_string(),
            ..sample_registry_entry(
                StartupScope::System,
                "registry_run",
                r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
            )
        },
        StartupEntry {
            name: "bad\nname".to_string(),
            ..sample_registry_entry(
                StartupScope::System,
                "registry_run",
                r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
            )
        },
    ];

    for entry in bad_entries {
        let resp = handle_request(
            ElevatedRequest::SetStartupEnabled {
                entry: entry.clone(),
                enabled: false,
            },
            &bundle,
        );
        match resp {
            ElevatedResponse::Error { code, .. } => {
                assert_eq!(code, "invalid_input", "entry: {entry:?}");
            }
            other => panic!("expected invalid_input for {entry:?}, got {other:?}"),
        }
    }
    assert!(mock.snapshot().startup_updates.is_empty());
}

#[test]
fn test_elevate_dispatches_valid_requests_via_mock_platform_and_file_exchange() {
    let smart_item = SmartHealth {
        device_id: "nvme0".to_string(),
        model: "Test NVMe".to_string(),
        healthy: true,
        temperature_celsius: Some(38),
        wear_percent_used: Some(3),
        power_on_hours: Some(120),
        media_errors: Some(0),
    };
    let blocker = SleepBlocker {
        category: "SYSTEM".to_string(),
        process_or_source: "video-player".to_string(),
        reason: "Playing media".to_string(),
    };
    let startup = sample_registry_entry(
        StartupScope::System,
        "registry_run",
        r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
    );

    let mock = MockPlatform::new();
    mock.configure(|state| {
        state.is_elevated = true;
        state.smart = vec![smart_item.clone()];
        state.sleep_blockers = vec![blocker.clone()];
        state.startup_entries = vec![startup.clone()];
    });
    let bundle = mock.clone().into_bundle();

    assert_eq!(
        handle_request(ElevatedRequest::QuerySmart, &bundle),
        ElevatedResponse::Smart {
            items: vec![smart_item.clone()]
        }
    );
    assert_eq!(
        handle_request(ElevatedRequest::QuerySleepBlockers, &bundle),
        ElevatedResponse::SleepBlockers {
            items: vec![blocker]
        }
    );
    match handle_request(
        ElevatedRequest::SetStartupEnabled {
            entry: startup.clone(),
            enabled: false,
        },
        &bundle,
    ) {
        ElevatedResponse::StartupUpdated {
            entry,
            undo_payload,
        } => {
            assert!(!entry.enabled);
            assert!(!entry.verified_signature);
            assert_eq!(
                entry.signature_status,
                krait_common::security::SignatureStatus::Unknown
            );
            assert!(entry.impact_is_estimate);
            assert!(!undo_payload.is_empty());
        }
        other => panic!("expected StartupUpdated, got {other:?}"),
    }
    assert_eq!(
        handle_request(
            ElevatedRequest::ControlProcess {
                pid: 4242,
                name: "worker-app".to_string(),
                action: ProcessControlAction::EcoThrottle,
            },
            &bundle,
        ),
        ElevatedResponse::ProcessControlled
    );
    assert_eq!(
        mock.snapshot().applied_controls,
        vec![(
            4242,
            "worker-app".to_string(),
            ProcessControlAction::EcoThrottle
        )]
    );

    // launchd_agent/daemon scope alignment.
    {
        let bad_entry = sample_registry_entry(
            StartupScope::System,
            "launchd_agent",
            "/Library/LaunchAgents/com.example.agent.plist",
        );
        let resp = handle_request(
            ElevatedRequest::SetStartupEnabled {
                entry: bad_entry,
                enabled: false,
            },
            &bundle,
        );
        assert!(matches!(
            resp,
            ElevatedResponse::Error { ref code, .. } if code == "invalid_input"
        ));

        let bad_daemon = sample_registry_entry(
            StartupScope::User,
            "launchd_daemon",
            "/Library/LaunchDaemons/com.example.daemon.plist",
        );
        let resp = handle_request(
            ElevatedRequest::SetStartupEnabled {
                entry: bad_daemon,
                enabled: false,
            },
            &bundle,
        );
        assert!(matches!(
            resp,
            ElevatedResponse::Error { ref code, .. } if code == "invalid_input"
        ));

        let ok_global_agent = sample_registry_entry(
            StartupScope::User,
            "launchd_agent",
            "/Library/LaunchAgents/com.example.agent.plist",
        );
        assert!(matches!(
            handle_request(
                ElevatedRequest::SetStartupEnabled {
                    entry: ok_global_agent,
                    enabled: false,
                },
                &bundle,
            ),
            ElevatedResponse::StartupUpdated { .. }
        ));
    }

    // Valid file exchange with pre-created empty response file (matches krait-platform).
    let dir = test_tempdir();
    let req_path = dir.path().join("request.json");
    let resp_path = dir.path().join("response.json");
    let req_bytes = serde_json::to_vec(&ElevatedRequest::QuerySmart).expect("serialize request");
    write_secure_file(&req_path, &req_bytes);
    write_secure_file(&resp_path, &[]);

    run_file_exchange(&req_path, &resp_path, &bundle).expect("valid file exchange");
    let resp_bytes = fs::read(&resp_path).expect("read response");
    let parsed: ElevatedResponse = serde_json::from_slice(&resp_bytes).expect("parse response");
    assert_eq!(
        parsed,
        ElevatedResponse::Smart {
            items: vec![smart_item]
        }
    );

    // Malformed request JSON writes structured invalid_input response instead of crashing.
    let bad_req_path = dir.path().join("bad_request.json");
    let bad_resp_path = dir.path().join("bad_response.json");
    write_secure_file(&bad_req_path, br#"{"type":"RunShell"}"#);
    write_secure_file(&bad_resp_path, &[]);
    run_file_exchange(&bad_req_path, &bad_resp_path, &bundle)
        .expect("malformed request returns structured error response");
    let bad_resp: ElevatedResponse =
        serde_json::from_slice(&fs::read(&bad_resp_path).expect("read bad response"))
            .expect("parse bad response");
    match bad_resp {
        ElevatedResponse::Error { code, .. } => assert_eq!(code, "invalid_input"),
        other => panic!("expected Error(invalid_input), got {other:?}"),
    }

    // Oversized file exchange must write structured invalid_input JSON without crashing.
    let big_req_path = dir.path().join("big_request.json");
    let big_resp_path = dir.path().join("big_response.json");
    write_secure_file(&big_req_path, &vec![b' '; MAX_REQUEST_BYTES + 128]);
    write_secure_file(&big_resp_path, &[]);
    run_file_exchange(&big_req_path, &big_resp_path, &bundle)
        .expect("oversized request returns structured error response");
    let big_resp: ElevatedResponse =
        serde_json::from_slice(&fs::read(&big_resp_path).expect("read big response"))
            .expect("parse big response");
    match big_resp {
        ElevatedResponse::Error { code, .. } => assert_eq!(code, "invalid_input"),
        other => panic!("expected Error(invalid_input), got {other:?}"),
    }

    // Identical request/response paths must be rejected.
    assert!(run_file_exchange(&req_path, &req_path, &bundle).is_err());

    // Directory path must be rejected.
    assert!(run_file_exchange(dir.path(), &resp_path, &bundle).is_err());

    // Mismatched parent directories must be rejected without touching response file.
    let other_dir = test_tempdir();
    let other_resp = other_dir.path().join("response.json");
    write_secure_file(&other_resp, &[]);
    assert!(run_file_exchange(&req_path, &other_resp, &bundle).is_err());
    assert!(fs::read(&other_resp).expect("read other resp").is_empty());

    // Missing (non-precreated) response file must be rejected without creating it.
    let missing_resp = dir.path().join("missing_response.json");
    assert!(run_file_exchange(&req_path, &missing_resp, &bundle).is_err());
    assert!(!missing_resp.exists());

    // Symlinked parent directory must be rejected (always on Unix; when symlink privilege exists on Windows).
    let link_dir = other_dir.path().join("linked_dir");
    #[cfg(unix)]
    let dir_symlink_created = {
        std::os::unix::fs::symlink(dir.path(), &link_dir).expect("symlink dir");
        true
    };
    #[cfg(windows)]
    let dir_symlink_created = std::os::windows::fs::symlink_dir(dir.path(), &link_dir).is_ok();
    #[cfg(not(any(unix, windows)))]
    let dir_symlink_created = false;
    if dir_symlink_created {
        let link_dir_req = link_dir.join("request.json");
        let link_dir_resp = link_dir.join("response.json");
        assert!(run_file_exchange(&link_dir_req, &link_dir_resp, &bundle).is_err());
        assert!(run_file_exchange(&link_dir_req, &resp_path, &bundle).is_err());
        assert!(run_file_exchange(&req_path, &link_dir_resp, &bundle).is_err());
    }

    // Symlink request/response files must be rejected (always on Unix; when symlink privilege exists on Windows).
    let link_req = dir.path().join("link_request.json");
    let link_resp = dir.path().join("link_response.json");
    #[cfg(unix)]
    let symlink_created = {
        std::os::unix::fs::symlink(&req_path, &link_req).expect("symlink req");
        std::os::unix::fs::symlink(&resp_path, &link_resp).expect("symlink resp");
        true
    };
    #[cfg(windows)]
    let symlink_created = std::os::windows::fs::symlink_file(&req_path, &link_req).is_ok()
        && std::os::windows::fs::symlink_file(&resp_path, &link_resp).is_ok();
    #[cfg(not(any(unix, windows)))]
    let symlink_created = false;
    if symlink_created {
        assert!(run_file_exchange(&link_req, &resp_path, &bundle).is_err());
        assert!(run_file_exchange(&req_path, &link_resp, &bundle).is_err());
    }

    // On Unix, reject group/world-accessible parent directories and files.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let loose_req = dir.path().join("loose_request.json");
        fs::write(&loose_req, &req_bytes).expect("write loose req");
        fs::set_permissions(&loose_req, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
        assert!(run_file_exchange(&loose_req, &resp_path, &bundle).is_err());

        let loose_resp = dir.path().join("loose_response.json");
        fs::write(&loose_resp, []).expect("write loose resp");
        fs::set_permissions(&loose_resp, fs::Permissions::from_mode(0o660)).expect("chmod 0660");
        assert!(run_file_exchange(&req_path, &loose_resp, &bundle).is_err());

        let loose_dir = test_tempdir();
        let loose_dir_req = loose_dir.path().join("request.json");
        let loose_dir_resp = loose_dir.path().join("response.json");
        write_secure_file(&loose_dir_req, &req_bytes);
        write_secure_file(&loose_dir_resp, &[]);
        fs::set_permissions(loose_dir.path(), fs::Permissions::from_mode(0o755))
            .expect("chmod 0755");
        assert!(run_file_exchange(&loose_dir_req, &loose_dir_resp, &bundle).is_err());
    }
}

#[test]
fn test_elevate_binary_rejects_arbitrary_flags_and_handles_invalid_json() {
    let bin = env!("CARGO_BIN_EXE_krait-elevate");

    // Arbitrary shell-like flags must be rejected by CLI parser.
    let bad_flag = Command::new(bin)
        .args(["--shell", "whoami"])
        .output()
        .expect("run krait-elevate with bad flag");
    assert!(!bad_flag.status.success());

    // Valid --request-file / --response-file flags must write structured error JSON for invalid request.
    let dir = test_tempdir();
    let req_path = dir.path().join("req.json");
    let resp_path = dir.path().join("resp.json");
    write_secure_file(&req_path, br#"{"type":"QuerySmart","extra":1}"#);
    write_secure_file(&resp_path, &[]);

    let output = Command::new(bin)
        .arg("--request-file")
        .arg(&req_path)
        .arg("--response-file")
        .arg(&resp_path)
        .output()
        .expect("run krait-elevate");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let parsed: ElevatedResponse =
        serde_json::from_slice(&fs::read(&resp_path).expect("read resp")).expect("parse resp");
    match parsed {
        ElevatedResponse::Error { code, .. } => assert_eq!(code, "invalid_input"),
        other => panic!("expected Error(invalid_input), got {other:?}"),
    }
}

struct StubStartupFolderBackend {
    suffix: &'static str,
}

impl StartupBackend for StubStartupFolderBackend {
    fn list_startup_entries(&self) -> KraitResult<Vec<StartupEntry>> {
        Ok(Vec::new())
    }

    fn set_startup_enabled(&self, entry: &StartupEntry, enabled: bool) -> KraitResult<String> {
        let base = entry
            .source_location
            .strip_suffix(self.suffix)
            .unwrap_or(&entry.source_location);
        let new_path = if enabled {
            base.to_string()
        } else {
            format!("{base}{}", self.suffix)
        };
        Ok(serde_json::json!({
            "kind": "startup_folder",
            "previous_path": entry.source_location,
            "new_path": new_path,
        })
        .to_string())
    }
}

#[test]
fn test_elevate_updates_startup_folder_source_location_from_undo_payload() {
    let Some(base_dir) = std::env::var_os("APPDATA") else {
        return;
    };
    let startup_dir = PathBuf::from(base_dir)
        .join("Microsoft")
        .join("Windows")
        .join("Start Menu")
        .join("Programs")
        .join("Startup");
    let orig = startup_dir
        .join("Example.lnk")
        .to_string_lossy()
        .into_owned();
    let disabled_expected = format!("{orig}.krait-disabled");

    let mut bundle = MockPlatform::new().into_bundle();
    bundle.startup = Arc::new(StubStartupFolderBackend {
        suffix: ".krait-disabled",
    });

    let entry = StartupEntry {
        id: "folder:user:Example.lnk".to_string(),
        name: "Example.lnk".to_string(),
        command: orig.clone(),
        executable_path: Some(PathBuf::from(&orig)),
        declared_publisher: None,
        verified_signature: false,
        signature_status: krait_common::security::SignatureStatus::Unknown,
        origin: StartupOrigin::UserProfile,
        impact: StartupImpact::Medium,
        impact_is_estimate: true,
        scope: StartupScope::User,
        source_kind: "startup_folder".to_string(),
        source_location: orig.clone(),
        enabled: true,
        requires_elevation: false,
    };

    let disabled_entry = match handle_request(
        ElevatedRequest::SetStartupEnabled {
            entry,
            enabled: false,
        },
        &bundle,
    ) {
        ElevatedResponse::StartupUpdated { entry, .. } => entry,
        other => panic!("expected StartupUpdated on disable, got {other:?}"),
    };
    assert!(!disabled_entry.enabled);
    assert_eq!(disabled_entry.source_location, disabled_expected);

    let reenabled_entry = match handle_request(
        ElevatedRequest::SetStartupEnabled {
            entry: disabled_entry,
            enabled: true,
        },
        &bundle,
    ) {
        ElevatedResponse::StartupUpdated { entry, .. } => entry,
        other => panic!("expected StartupUpdated on re-enable, got {other:?}"),
    };
    assert!(reenabled_entry.enabled);
    assert_eq!(reenabled_entry.source_location, orig);
}

fn assemble_eicar_test_bytes() -> Vec<u8> {
    let chunks: [&[u8]; 7] = [
        b"X5O!P%@AP",
        b"[4\\PZX54(P^)",
        b"7CC)7}$EICAR",
        b"-STANDARD-",
        b"ANTIVIRUS-",
        b"TEST-FILE!",
        b"$H+H*",
    ];
    let mut out = Vec::with_capacity(68);
    for chunk in chunks {
        out.extend_from_slice(black_box(chunk));
    }
    out
}

#[test]
fn test_elevate_scan_process_memory_bounds_and_yara_match() {
    const MAX_REGION: usize = 8 * 1024 * 1024;
    const MAX_TOTAL: usize = 64 * 1024 * 1024;

    let mock = MockPlatform::new();
    let eicar = assemble_eicar_test_bytes();
    let benign = b"ordinary heap allocation without any malicious indicators".to_vec();
    let total_len = (eicar.len() + benign.len()) as u64;

    mock.configure(|state| {
        state.is_elevated = true;
        state.memory_chunks.insert(
            4242,
            vec![
                MemoryChunk {
                    base_address: 0x1000_0000,
                    bytes: eicar.clone(),
                },
                MemoryChunk {
                    base_address: 0x2000_0000,
                    bytes: benign,
                },
            ],
        );
    });
    let bundle = mock.clone().into_bundle();

    // Invalid bounds and process names must be rejected before invoking platform memory backend.
    let overlong_name = "a".repeat(261);
    let invalid_requests = [
        ElevatedRequest::ScanProcessMemory {
            pid: 0,
            name: "worker.exe".to_string(),
            max_region_bytes: 4096,
            max_total_bytes: 8192,
        },
        ElevatedRequest::ScanProcessMemory {
            pid: 4242,
            name: "worker.exe".to_string(),
            max_region_bytes: 0,
            max_total_bytes: 8192,
        },
        ElevatedRequest::ScanProcessMemory {
            pid: 4242,
            name: "worker.exe".to_string(),
            max_region_bytes: MAX_REGION + 1,
            max_total_bytes: MAX_TOTAL,
        },
        ElevatedRequest::ScanProcessMemory {
            pid: 4242,
            name: "worker.exe".to_string(),
            max_region_bytes: 4096,
            max_total_bytes: 0,
        },
        ElevatedRequest::ScanProcessMemory {
            pid: 4242,
            name: "worker.exe".to_string(),
            max_region_bytes: 4096,
            max_total_bytes: MAX_TOTAL + 1,
        },
        ElevatedRequest::ScanProcessMemory {
            pid: 4242,
            name: "   ".to_string(),
            max_region_bytes: 4096,
            max_total_bytes: 8192,
        },
        ElevatedRequest::ScanProcessMemory {
            pid: 4242,
            name: "bad\nname".to_string(),
            max_region_bytes: 4096,
            max_total_bytes: 8192,
        },
        ElevatedRequest::ScanProcessMemory {
            pid: 4242,
            name: overlong_name,
            max_region_bytes: 4096,
            max_total_bytes: 8192,
        },
    ];

    for req in invalid_requests {
        let resp = handle_request(req.clone(), &bundle);
        match resp {
            ElevatedResponse::Error { code, .. } => {
                assert_eq!(code, "invalid_input", "request: {req:?}");
            }
            other => panic!("expected invalid_input for {req:?}, got {other:?}"),
        }
    }
    assert!(mock.snapshot().read_memory_pids.is_empty());

    // Valid in-process RAM scan matches Krait_Test_EICAR without returning raw memory bytes.
    let valid_req = ElevatedRequest::ScanProcessMemory {
        pid: 4242,
        name: "worker.exe".to_string(),
        max_region_bytes: MAX_REGION,
        max_total_bytes: MAX_TOTAL,
    };
    let resp = handle_request(valid_req.clone(), &bundle);
    match &resp {
        ElevatedResponse::ProcessMemoryMatches {
            matches,
            scanned_bytes,
            regions_scanned,
        } => {
            assert_eq!(*regions_scanned, 2);
            assert_eq!(*scanned_bytes, total_len);
            let eicar_hit = matches
                .iter()
                .find(|m| m.rule_name == "Krait_Test_EICAR")
                .expect("expected Krait_Test_EICAR match");
            assert_eq!(eicar_hit.severity_weight, 100);
            assert_eq!(eicar_hit.region_address, 0x1000_0000);
            assert_eq!(eicar_hit.region_size, eicar.len() as u64);
        }
        other => panic!("expected ProcessMemoryMatches, got {other:?}"),
    }

    let serialized = serde_json::to_vec(&resp).expect("serialize response");
    assert!(
        !serialized
            .windows(eicar.len())
            .any(|window| window == eicar.as_slice()),
        "serialized ProcessMemoryMatches response must never contain raw memory bytes"
    );

    // Ensure file exchange also round-trips ScanProcessMemory without leaking raw bytes.
    let dir = test_tempdir();
    let req_path = dir.path().join("ram_req.json");
    let resp_path = dir.path().join("ram_resp.json");
    write_secure_file(
        &req_path,
        &serde_json::to_vec(&valid_req).expect("serialize valid request"),
    );
    write_secure_file(&resp_path, &[]);
    run_file_exchange(&req_path, &resp_path, &bundle).expect("ram file exchange");
    let disk_resp = fs::read(&resp_path).expect("read ram response");
    assert!(
        !disk_resp
            .windows(eicar.len())
            .any(|window| window == eicar.as_slice()),
        "written response file must never contain raw memory bytes"
    );
    let parsed: ElevatedResponse = serde_json::from_slice(&disk_resp).expect("parse ram response");
    assert_eq!(parsed, resp);
}

#[test]
fn test_elevate_service_management_and_tamper_repair_validation() {
    // 1. Unknown fields on ManageDaemonService (including arbitrary binary_path injection)
    //    and RepairTampering must be rejected strictly at parse time.
    let bad_json_payloads = [
        r#"{"type":"ManageDaemonService","action":"InstallAndStart","binary_path":"C:\\evil.exe"}"#,
        r#"{"type":"ManageDaemonService","action":"StopAndUninstall","extra":true}"#,
        r#"{"type":"RepairTampering","kind":"HostsHijack","target":"0.0.0.0 virustotal.com","extra":1}"#,
    ];
    for payload in bad_json_payloads {
        let resp = parse_request_bytes(payload.as_bytes())
            .expect_err(&format!("expected unknown field rejected: {payload}"));
        match resp {
            ElevatedResponse::Error { code, .. } => assert_eq!(code, "invalid_input"),
            other => panic!("expected invalid_input for {payload}, got {other:?}"),
        }
    }

    let mock = MockPlatform::new();
    let finding = TamperFinding {
        id: "tamper:hosts:virustotal.com:0.0.0.0".to_string(),
        kind: TamperKind::HostsHijack,
        severity: TamperSeverity::Critical,
        target: "0.0.0.0 virustotal.com".to_string(),
        repairable: true,
        summary: LocalizedText::new("tamper.hosts_hijack")
            .with_param("domain", "virustotal.com")
            .with_param("ip", "0.0.0.0"),
        technical_detail: "0.0.0.0 virustotal.com".to_string(),
    };
    mock.configure(|state| {
        state.is_elevated = true;
        state.tamper_findings = vec![finding.clone()];
    });
    let bundle = mock.clone().into_bundle();

    // 2. RepairTampering rejects invalid targets (empty, overlong, control chars).
    let overlong = "x".repeat(4097);
    for bad_target in ["", "   ", overlong.as_str(), "0.0.0.0\nvirustotal.com"] {
        let resp = handle_request(
            ElevatedRequest::RepairTampering {
                kind: TamperKind::HostsHijack,
                target: bad_target.to_string(),
            },
            &bundle,
        );
        match resp {
            ElevatedResponse::Error { code, .. } => assert_eq!(code, "invalid_input"),
            other => panic!("expected invalid_input for {bad_target:?}, got {other:?}"),
        }
    }

    // 3. RepairTampering rejects HostsHijack targeting localhost / ip6-localhost / ip6-loopback
    //    as SafetyViolation without invoking the platform backend.
    for protected_target in [
        "127.0.0.1 localhost",
        "::1 ip6-localhost",
        "::1 ip6-loopback",
        "LOCALHOST",
    ] {
        let resp = handle_request(
            ElevatedRequest::RepairTampering {
                kind: TamperKind::HostsHijack,
                target: protected_target.to_string(),
            },
            &bundle,
        );
        match resp {
            ElevatedResponse::Error { code, .. } => assert_eq!(code, "safety_violation"),
            other => panic!("expected safety_violation for {protected_target}, got {other:?}"),
        }
    }
    assert!(mock.snapshot().tamper_repairs.is_empty());

    // 4. Valid RepairTampering dispatches cleanly to MockPlatform.
    let repair_resp = handle_request(
        ElevatedRequest::RepairTampering {
            kind: TamperKind::HostsHijack,
            target: "0.0.0.0 virustotal.com".to_string(),
        },
        &bundle,
    );
    match repair_resp {
        ElevatedResponse::TamperingRepaired { result } => {
            assert!(result.repaired);
            assert_eq!(result.finding_id, finding.id);
        }
        other => panic!("expected TamperingRepaired, got {other:?}"),
    }
    assert_eq!(
        mock.snapshot().tamper_repairs,
        vec![(
            TamperKind::HostsHijack,
            "0.0.0.0 virustotal.com".to_string()
        )]
    );

    // 5. ManageDaemonService dispatches InstallAndStart and StopAndUninstall cleanly against MockPlatform.
    let dir = test_tempdir();
    let missing_daemon = dir.path().join("does_not_exist.exe");
    let missing_resp = handle_request_with_daemon_path(
        ElevatedRequest::ManageDaemonService {
            action: ServiceAction::InstallAndStart,
        },
        &bundle,
        Some(&missing_daemon),
    );
    assert!(matches!(
        missing_resp,
        ElevatedResponse::Error { ref code, .. } if code == "not_found"
    ));

    let fake_daemon = dir.path().join(if cfg!(windows) {
        "kraitd.exe"
    } else {
        "kraitd"
    });
    fs::write(&fake_daemon, b"synthetic-kraitd-stub").expect("write synthetic daemon stub");

    let install_resp = handle_request_with_daemon_path(
        ElevatedRequest::ManageDaemonService {
            action: ServiceAction::InstallAndStart,
        },
        &bundle,
        Some(&fake_daemon),
    );
    assert_eq!(
        install_resp,
        ElevatedResponse::ServiceManaged {
            installed: true,
            running: true,
        }
    );
    assert_eq!(mock.snapshot().service_installed_binary, Some(fake_daemon));

    let uninstall_resp = handle_request_with_daemon_path(
        ElevatedRequest::ManageDaemonService {
            action: ServiceAction::StopAndUninstall,
        },
        &bundle,
        None,
    );
    assert_eq!(
        uninstall_resp,
        ElevatedResponse::ServiceManaged {
            installed: false,
            running: false,
        }
    );
    assert_eq!(mock.snapshot().service_installed_binary, None);

    // 6. ManageDaemonService persists authorized_client.txt on InstallAndStart and removes it on StopAndUninstall.
    let sys_data_dir = dir.path().join("sys-daemon-data");
    let peer = if cfg!(windows) {
        krait_ipc::transport::AllowedPeer::WindowsSid(
            "S-1-5-21-3623811015-3361044348-30300820-1001".to_string(),
        )
    } else {
        krait_ipc::transport::AllowedPeer::UnixUid(1000)
    };
    let fake_daemon_2 = dir.path().join(if cfg!(windows) {
        "kraitd2.exe"
    } else {
        "kraitd2"
    });
    fs::write(&fake_daemon_2, b"synthetic-kraitd-stub-2").expect("write stub 2");

    let install_with_peer = krait_elevate::dispatch::handle_request_with_context(
        ElevatedRequest::ManageDaemonService {
            action: ServiceAction::InstallAndStart,
        },
        &bundle,
        Some(&fake_daemon_2),
        Some(&peer),
        Some(&sys_data_dir),
    );
    assert_eq!(
        install_with_peer,
        ElevatedResponse::ServiceManaged {
            installed: true,
            running: true,
        }
    );
    assert_eq!(
        krait_ipc::transport::read_authorized_peer_file(&sys_data_dir),
        Some(peer)
    );

    let uninstall_with_peer = krait_elevate::dispatch::handle_request_with_context(
        ElevatedRequest::ManageDaemonService {
            action: ServiceAction::StopAndUninstall,
        },
        &bundle,
        None,
        None,
        Some(&sys_data_dir),
    );
    assert_eq!(
        uninstall_with_peer,
        ElevatedResponse::ServiceManaged {
            installed: false,
            running: false,
        }
    );
    assert_eq!(
        krait_ipc::transport::read_authorized_peer_file(&sys_data_dir),
        None
    );

    // Verify extract_request_owner_peer returns a valid peer for a real user-created request file.
    let req_owner_path = dir.path().join("owner_req.json");
    write_secure_file(&req_owner_path, br#"{"type":"QuerySmart"}"#);
    let req_owner_file = fs::File::open(&req_owner_path).expect("open owner req");
    let extracted =
        krait_elevate::dispatch::extract_request_owner_peer(&req_owner_path, &req_owner_file);
    assert!(
        extracted.is_some(),
        "expected valid owner peer extracted from request file"
    );
}
