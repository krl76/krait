use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use krait_app_lib::commands::{
    add_allowlist_entry_core, add_exclusion_core, audit_system_tampering_core,
    control_process_core, delete_quarantine_core, execute_atomic_remediation_core,
    execute_user_file_cleanup_core, get_daemon_status_core, get_guard_settings_core,
    get_hardware_health_core, get_macos_fda_status_core, get_overview_summary_core,
    get_performance_timeline_core, get_rule_db_status_core, get_security_settings_core,
    get_settings_core, list_allowlist_core, list_cleanup_history_core, list_exclusions_core,
    list_frozen_pids_core, list_idle_trap_findings_core, list_quarantine_core,
    list_startup_entries_core, lookup_cloud_hash_core, preview_atomic_remediation_core,
    quarantine_threat_core, refresh_download_usb_guard_if_running, remove_allowlist_entry_core,
    remove_exclusion_core, repair_tampering_finding_core, restore_quarantine_core,
    sample_processes_core, save_guard_settings_core, save_security_settings_core,
    save_settings_core, scan_processes_deep_core, set_daemon_mode_core,
    set_download_usb_guard_core, set_smart_profile_core, set_virustotal_api_key_core,
    start_security_scan_core, unfreeze_all_core, uninstall_daemon_service_core,
};
use krait_app_lib::state::AppState;
use krait_common::elevation::{ElevatedRequest, ElevatedResponse};
use krait_common::guard::{
    AtomicRemediationStep, DaemonMode, DaemonStatus, GpuMetrics, GuardSettings, IdleTrapFinding,
    ServiceAction, SmartProfile, TamperFinding, TamperKind, TamperRepairResult, TamperSeverity,
    TimelineProcessEntry, TimelineSample,
};
use krait_common::i18n::{LocaleCode, LocalizedText};
use krait_common::models::{
    AppSettings, BatteryInfo, CleanupActionMode, DriveInfo, ProcessControlAction, ProcessInfo,
    SmartHealth, StartupEntry, StartupImpact, StartupOrigin, StartupScope, ThemeMode,
};
use krait_common::security::{AllowlistKind, ScanMode, SecuritySettings, VerdictKind};
use krait_ipc::client::IpcClient;
use krait_ipc::protocol::{IpcRequest, IpcResponse};
use krait_ipc::server::{IpcHandler, IpcServer};
use krait_platform::mock::MockPlatform;
use serde_json::Value;

#[test]
fn test_tauri_config_and_capabilities_are_hardened() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));

    let conf_raw =
        fs::read_to_string(manifest_dir.join("tauri.conf.json")).expect("read tauri.conf.json");
    let conf: Value = serde_json::from_str(&conf_raw).expect("parse tauri.conf.json");

    assert_eq!(conf["identifier"].as_str(), Some("io.github.krl76.krait"));
    assert_eq!(conf["productName"].as_str(), Some("Krait"));
    assert_eq!(conf["version"].as_str(), Some("0.1.0"));

    let external_bins = conf["bundle"]["externalBin"]
        .as_array()
        .expect("bundle.externalBin array");
    assert!(
        external_bins
            .iter()
            .any(|v| v.as_str() == Some("binaries/krait-elevate")),
        "externalBin must include binaries/krait-elevate"
    );
    assert!(
        external_bins
            .iter()
            .any(|v| v.as_str() == Some("binaries/kraitd")),
        "externalBin must include binaries/kraitd"
    );

    let csp = conf["app"]["security"]["csp"]
        .as_str()
        .expect("app.security.csp string");
    assert!(
        !csp.contains("unsafe-eval"),
        "CSP must not allow unsafe-eval"
    );
    assert!(!csp.contains('*'), "CSP must not use wildcard origins");

    let mut has_default_src = false;
    let mut has_script_src = false;
    let mut has_connect_src = false;
    for directive in csp.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        let mut parts = directive.split_whitespace();
        let name = parts.next().unwrap_or("");
        let values: Vec<&str> = parts.collect();
        match name {
            "default-src" => {
                has_default_src = true;
                assert_eq!(values, vec!["'self'"]);
            }
            "script-src" => {
                has_script_src = true;
                assert_eq!(values, vec!["'self'"]);
            }
            "connect-src" => {
                has_connect_src = true;
                for val in values {
                    assert!(
                        matches!(
                            val,
                            "'self'" | "ipc:" | "http://ipc.localhost" | "https://ipc.localhost"
                        ),
                        "unexpected connect-src origin: {val}"
                    );
                }
            }
            _ => {}
        }
    }
    assert!(has_default_src && has_script_src && has_connect_src);

    let cap_raw = fs::read_to_string(manifest_dir.join("capabilities/default.json"))
        .expect("read capabilities/default.json");
    let cap: Value = serde_json::from_str(&cap_raw).expect("parse capabilities/default.json");

    let perms = cap["permissions"].as_array().expect("permissions array");
    assert!(!perms.is_empty());
    for perm in perms {
        let id = perm.as_str().expect("permission string identifier");
        assert!(
            !id.starts_with("shell:"),
            "unrestricted shell permission forbidden: {id}"
        );
        assert!(
            !id.starts_with("fs:"),
            "unrestricted fs permission forbidden: {id}"
        );
        assert!(!id.contains('*'), "wildcard permission forbidden: {id}");
    }
}

#[test]
fn test_command_core_handlers_with_mock_platform() {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
    let store_path = tmp.path().join("krait-data").join("krait.db");

    let mock = MockPlatform::new();
    mock.configure(|s| {
        s.macos_fda = Some(false);
        s.processes = vec![
            ProcessInfo {
                pid: 1,
                parent_pid: None,
                name: "init".to_string(),
                exe_path: Some(PathBuf::from("/sbin/init")),
                cpu_percent: 0.1,
                memory_bytes: 1024,
                disk_write_bytes_per_sec: 0,
                disk_written_total_bytes: 0,
                is_frozen: false,
                is_throttled: false,
                is_protected: false,
                hogs: Vec::new(),
            },
            ProcessInfo {
                pid: 4242,
                parent_pid: Some(1),
                name: "demo-worker.exe".to_string(),
                exe_path: Some(PathBuf::from(r"C:\Apps\demo-worker.exe")),
                cpu_percent: 12.5,
                memory_bytes: 256 * 1024 * 1024,
                disk_write_bytes_per_sec: 2048,
                disk_written_total_bytes: 1024 * 1024,
                is_frozen: false,
                is_throttled: false,
                is_protected: false,
                hogs: Vec::new(),
            },
        ];
        s.startup_entries = vec![StartupEntry {
            id: "user-run-demo".to_string(),
            name: "Demo Helper".to_string(),
            command: r"C:\Apps\demo.exe".to_string(),
            executable_path: Some(PathBuf::from(r"C:\Apps\demo.exe")),
            declared_publisher: Some("Example Corp".to_string()),
            verified_signature: true,
            signature_status: krait_common::security::SignatureStatus::Unknown,
            origin: StartupOrigin::Unknown,
            impact: StartupImpact::Low,
            impact_is_estimate: false,
            scope: StartupScope::User,
            source_kind: "mock".to_string(),
            source_location: "HKCU\\Run".to_string(),
            enabled: true,
            requires_elevation: false,
        }];
        s.drives = vec![DriveInfo {
            name: "System SSD".to_string(),
            mount_point: PathBuf::from("/"),
            file_system: "ext4".to_string(),
            total_bytes: 500_000_000_000,
            available_bytes: 250_000_000_000,
            is_removable: false,
            basic_health: "ok".to_string(),
        }];
        s.smart = vec![SmartHealth {
            device_id: "nvme0".to_string(),
            model: "Mock NVMe".to_string(),
            healthy: true,
            temperature_celsius: Some(38),
            wear_percent_used: Some(2),
            power_on_hours: Some(120),
            media_errors: Some(0),
        }];
        s.smart_requires_elevation = true;
        s.battery = Some(BatteryInfo {
            charge_percent: 84.0,
            is_charging: false,
            health_percent: Some(96.0),
            cycle_count: Some(42),
            design_capacity_mwh: Some(60_000),
            full_charge_capacity_mwh: Some(57_600),
        });
    });

    let state = AppState::new_with_platform(mock.clone().into_bundle(), &store_path)
        .expect("build AppState");

    assert_eq!(get_macos_fda_status_core(&state), Some(false));

    let snapshot = sample_processes_core(&state).expect("sample processes");
    assert_eq!(snapshot.raw.len(), 2);
    assert!(snapshot.raw.iter().any(|p| p.pid == 1 && p.is_protected));

    // Critical PID must be refused cleanly.
    let crit_err = control_process_core(
        &state,
        1,
        "init".into(),
        ProcessControlAction::Terminate,
        false,
    )
    .expect_err("critical PID must be blocked");
    assert_eq!(crit_err.code, "safety_violation");
    assert_eq!(crit_err.message.key, "safety.protected_process");

    // Freeze tracks PID, unfreeze_all clears it.
    control_process_core(
        &state,
        4242,
        "demo-worker.exe".into(),
        ProcessControlAction::Freeze,
        false,
    )
    .expect("freeze demo worker");
    assert_eq!(
        list_frozen_pids_core(&state).expect("frozen pids"),
        vec![4242]
    );

    let unfrozen = unfreeze_all_core(&state, false).expect("unfreeze all");
    assert_eq!(unfrozen, vec![4242]);
    assert!(
        list_frozen_pids_core(&state)
            .expect("frozen pids")
            .is_empty()
    );

    // Startup audit enforces Wave 1 unverified metadata honesty.
    let startups = list_startup_entries_core(&state).expect("list startup");
    assert_eq!(startups.len(), 1);
    assert!(!startups[0].verified_signature);
    assert!(startups[0].impact_is_estimate);

    // Hardware health with include_smart = false must NOT invoke elevation.
    let health = get_hardware_health_core(&state, false, true).expect("hardware health");
    assert_eq!(health.drives.len(), 1);
    assert!(health.smart.is_empty());
    assert!(health.smart_requires_elevation);
    assert!(mock.snapshot().elevated_requests.is_empty());

    // Settings round-trip.
    let initial = get_settings_core(&state).expect("get default settings");
    assert_eq!(initial.locale, LocaleCode::En);

    let updated = AppSettings {
        locale: LocaleCode::Ru,
        theme: ThemeMode::Dark,
        stale_days_threshold: 45,
        large_file_min_mb: 250,
        duplicate_min_mb: 5,
    };
    save_settings_core(&state, updated.clone()).expect("save settings");
    assert_eq!(get_settings_core(&state).expect("reload settings"), updated);

    // Exclusions round-trip.
    let excl = tmp.path().join("keep-me");
    add_exclusion_core(&state, excl.clone()).expect("add exclusion");
    assert_eq!(
        list_exclusions_core(&state).expect("list exclusions"),
        vec![excl.clone()]
    );
    remove_exclusion_core(&state, excl).expect("remove exclusion");
    assert!(
        list_exclusions_core(&state)
            .expect("list exclusions")
            .is_empty()
    );

    // Cleanup protects app_data_dir and records history for allowed targets.
    let blocked = execute_user_file_cleanup_core(
        &state,
        vec![state.app_data_dir.join("krait.db")],
        CleanupActionMode::Trash,
        "stale_files".into(),
    )
    .expect_err("app_data_dir must be protected");
    assert_eq!(blocked.code, "safety_violation");

    let target_file = tmp.path().join("old-archive.zip");
    fs::write(&target_file, vec![7u8; 64]).expect("write temp file");
    let summary = execute_user_file_cleanup_core(
        &state,
        vec![target_file.clone()],
        CleanupActionMode::Trash,
        "stale_files".into(),
    )
    .expect("trash temp file");
    assert_eq!(summary.removed_count, 1);
    assert_eq!(summary.moved_to_trash_bytes, 64);

    let history = list_cleanup_history_core(&state, Some(10)).expect("list history");
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].kind, "stale_files");
    assert_eq!(history[0].mode, CleanupActionMode::Trash);
    assert_eq!(history[0].removed_count, 1);

    // User exclusions must be enforced by execute_user_file_cleanup_core.
    let excluded_dir = tmp.path().join("excluded-folder");
    fs::create_dir_all(&excluded_dir).expect("create excluded dir");
    let excluded_file = excluded_dir.join("keep.txt");
    fs::write(&excluded_file, b"important").expect("write excluded file");
    add_exclusion_core(&state, excluded_dir.clone()).expect("add excluded dir");

    let excl_err = execute_user_file_cleanup_core(
        &state,
        vec![excluded_file.clone()],
        CleanupActionMode::Trash,
        "stale_files".into(),
    )
    .expect_err("excluded file must be blocked from cleanup");
    assert_eq!(excl_err.code, "safety_violation");
    assert!(excluded_file.exists());
}

#[test]
fn test_security_scan_quarantine_restore_allowlist_and_secret_privacy() {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
    let store_path = tmp.path().join("krait-data").join("krait.db");
    let scan_dir = tmp.path().join("scan-target");
    fs::create_dir_all(&scan_dir).expect("create scan dir");

    let synthetic_fixture = scan_dir.join("miner-config.json");
    let fixture_bytes = br#"{"donate-level":1,"pools":[{"url":"stratum+tcp://pool.example.invalid:3333","user":"synthetic-wallet"}]}"#;
    fs::write(&synthetic_fixture, fixture_bytes).expect("write synthetic xmrig fixture");

    let mock = MockPlatform::new();
    let state = AppState::new_with_platform(mock.into_bundle(), &store_path)
        .expect("build AppState with security state");

    // Starter DB status is populated offline without external bundles.
    let db_status = get_rule_db_status_core(&state).expect("rule db status");
    assert!(db_status.using_bundled_starter);
    assert!(db_status.rule_count > 0);

    // Overview includes Wave 2 security summary fields.
    let overview = get_overview_summary_core(&state).expect("overview summary");
    assert_eq!(overview.security_rule_count, db_status.rule_count);
    assert!(overview.security_using_bundled_starter);
    assert!(overview.download_usb_guard_enabled);
    assert_eq!(overview.quarantine_count, 0);

    // Custom scan finds the synthetic XMRig config fixture.
    let progress_seen = std::sync::atomic::AtomicBool::new(false);
    let report = start_security_scan_core(
        &state,
        ScanMode::Custom,
        vec![scan_dir.clone()],
        |done, _total| {
            if done > 0 {
                progress_seen.store(true, std::sync::atomic::Ordering::Release);
            }
        },
    )
    .expect("run custom security scan");
    assert!(progress_seen.load(std::sync::atomic::Ordering::Acquire));
    assert!(!report.cancelled);
    assert_eq!(report.findings.len(), 1);
    let finding = &report.findings[0];
    assert_eq!(finding.verdict, VerdictKind::Malicious);
    assert!(finding.score >= 65);
    assert!(finding.sha256.as_ref().is_some_and(|h| h.len() == 64));

    // Quarantine removes original, persists encrypted entry, and refuses protected app_data_dir.
    let protected_err =
        quarantine_threat_core(&state, state.app_data_dir.join("krait.db"), finding.clone())
            .expect_err("app_data_dir must be protected from quarantine");
    assert_eq!(protected_err.code, "safety_violation");

    let q_entry = quarantine_threat_core(&state, synthetic_fixture.clone(), finding.clone())
        .expect("quarantine synthetic fixture");
    assert!(!synthetic_fixture.exists());
    assert_eq!(q_entry.score, finding.score);

    let listed = list_quarantine_core(&state).expect("list quarantine");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, q_entry.id);

    // Restore brings back exact fixture bytes cleanly.
    let restored =
        restore_quarantine_core(&state, q_entry.id.clone(), None).expect("restore quarantine");
    assert_eq!(fs::read(&restored).expect("read restored"), fixture_bytes);
    assert!(list_quarantine_core(&state).expect("list empty").is_empty());

    // Delete permanently works cleanly after re-quarantining.
    let q_entry2 = quarantine_threat_core(&state, synthetic_fixture.clone(), finding.clone())
        .expect("re-quarantine synthetic fixture");
    delete_quarantine_core(&state, q_entry2.id).expect("delete quarantine");
    assert!(
        list_quarantine_core(&state)
            .expect("list empty 2")
            .is_empty()
    );

    // Allowlist validates SHA-256 and round-trips entries.
    assert!(
        add_allowlist_entry_core(&state, AllowlistKind::Sha256, "not-a-hash".into(), None).is_err()
    );
    let sha = finding.sha256.clone().expect("sha256 present");
    let allow_entry = add_allowlist_entry_core(
        &state,
        AllowlistKind::Sha256,
        sha.clone(),
        Some("synthetic test".into()),
    )
    .expect("add allowlist entry");
    assert_eq!(
        list_allowlist_core(&state).expect("list allowlist").len(),
        1
    );
    remove_allowlist_entry_core(&state, allow_entry.id).expect("remove allowlist entry");
    assert!(
        list_allowlist_core(&state)
            .expect("empty allowlist")
            .is_empty()
    );

    // Cloud lookup fails closed when disabled by default.
    let initial_sec = get_security_settings_core(&state).expect("initial security settings");
    assert!(!initial_sec.cloud_lookup_enabled);
    assert!(!initial_sec.virustotal_api_key_configured);
    let cloud_err =
        lookup_cloud_hash_core(&state, sha.clone()).expect_err("cloud lookup must fail closed");
    assert_eq!(cloud_err.code, "invalid_input");

    // VirusTotal API key is stored encrypted and never exposed in plaintext.
    let secret_value = "vt-super-secret-contract-test-key";
    let after_key =
        set_virustotal_api_key_core(&state, secret_value.into()).expect("save encrypted VT key");
    assert!(after_key.virustotal_api_key_configured);
    let serialized = serde_json::to_string(&after_key).expect("serialize security settings");
    assert!(!serialized.contains(secret_value));

    let reloaded = get_security_settings_core(&state).expect("reload security settings");
    assert!(reloaded.virustotal_api_key_configured);
    assert!(
        !serde_json::to_string(&reloaded)
            .expect("serialize reloaded")
            .contains(secret_value)
    );

    // save_security_settings cannot spoof virustotal_api_key_configured to false while key exists.
    let spoofed = save_security_settings_core(
        &state,
        SecuritySettings {
            download_usb_guard_enabled: true,
            cloud_lookup_enabled: false,
            malwarebazaar_enabled: true,
            virustotal_api_key_configured: false,
        },
    )
    .expect("save settings");
    assert!(spoofed.virustotal_api_key_configured);

    // Clearing key resets flag to false.
    let cleared = set_virustotal_api_key_core(&state, "   ".into()).expect("clear VT key");
    assert!(!cleared.virustotal_api_key_configured);

    // Guard toggle persists and stops cleanly without lingering threads.
    let guard_off = set_download_usb_guard_core(&state, false, |_| {}).expect("disable guard");
    assert!(!guard_off.download_usb_guard_enabled);
    state.stop_guard();

    // Refreshing when stopped must be a no-op.
    refresh_download_usb_guard_if_running(&state, |_| {}).expect("refresh while stopped");
    assert!(!state.is_guard_running());

    // USB scan with no removable drives returns clean empty report.
    let usb_report =
        start_security_scan_core(&state, ScanMode::Usb, Vec::new(), |_, _| {}).expect("usb scan");
    assert_eq!(usb_report.mode, ScanMode::Usb);
    assert_eq!(usb_report.scanned_files, 0);
    assert!(usb_report.findings.is_empty());

    // When managed by the desktop runtime and the guard is not actually running,
    // get_security_settings_core & get_overview_summary_core must truthfully report false,
    // and save_security_settings_core must preserve the persisted preference.
    let persisted_true = set_download_usb_guard_core(&state, true, |_| {}).expect("enable guard");
    assert!(persisted_true.download_usb_guard_enabled);
    assert!(state.is_guard_running());
    refresh_download_usb_guard_if_running(&state, |_| {}).expect("refresh while running");
    assert!(state.is_guard_running());
    state.signal_guard_stop();
    assert!(!state.is_guard_running());
    state.stop_guard();

    state.mark_guard_managed();
    assert!(
        !get_security_settings_core(&state)
            .expect("reconciled settings")
            .download_usb_guard_enabled
    );
    assert!(
        !get_overview_summary_core(&state)
            .expect("reconciled overview")
            .download_usb_guard_enabled
    );
    let saved_cloud = save_security_settings_core(
        &state,
        SecuritySettings {
            download_usb_guard_enabled: false,
            cloud_lookup_enabled: true,
            malwarebazaar_enabled: true,
            virustotal_api_key_configured: false,
        },
    )
    .expect("save cloud setting while guard stopped");
    assert!(!saved_cloud.download_usb_guard_enabled);
    assert!(saved_cloud.cloud_lookup_enabled);

    // Concurrent enable/disable transitions serialize cleanly and match persisted state.
    let shared_state = std::sync::Arc::new(state);
    let mut handles = Vec::new();
    for idx in 0..4 {
        let st = std::sync::Arc::clone(&shared_state);
        handles.push(std::thread::spawn(move || {
            set_download_usb_guard_core(&st, idx % 2 == 0, |_| {})
        }));
    }
    for h in handles {
        let _ = h.join().expect("guard thread join");
    }
    let final_persisted = shared_state
        .store
        .lock()
        .expect("store lock")
        .load_security_settings()
        .expect("persisted settings")
        .download_usb_guard_enabled;
    assert_eq!(shared_state.is_guard_running(), final_persisted);
    shared_state.stop_guard();
    assert!(!shared_state.is_guard_running());

    // Deep process scan report surfaces RAM elevation skips even for clean-on-disk processes.
    let clean_exe = tmp.path().join("clean-proc.exe");
    fs::write(&clean_exe, b"ordinary clean bytes").expect("write clean exe");
    let mock_ram = MockPlatform::new();
    mock_ram.configure(|s| {
        s.default_signature_status = krait_common::security::SignatureStatus::Unsigned;
        s.processes = vec![ProcessInfo {
            pid: 7777,
            parent_pid: Some(1),
            name: "clean-proc.exe".to_string(),
            exe_path: Some(clean_exe.clone()),
            cpu_percent: 0.1,
            memory_bytes: 4096,
            disk_write_bytes_per_sec: 0,
            disk_written_total_bytes: 0,
            is_frozen: false,
            is_throttled: false,
            is_protected: false,
            hogs: Vec::new(),
        }];
        s.memory_requires_elevation = true;
    });
    let ram_store_path = tmp.path().join("ram-test").join("krait.db");
    let ram_state = AppState::new_with_platform(mock_ram.into_bundle(), &ram_store_path)
        .expect("build ram state");
    let deep_report = scan_processes_deep_core(&ram_state, true, false).expect("deep report");
    assert!(deep_report.findings.is_empty());
    assert_eq!(deep_report.ram_skipped_elevation_count, 1);
}

#[test]
fn test_wave3a_guard_timeline_tamper_and_atomic_remediation_handlers() {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
    let store_path = tmp.path().join("krait-wave3a").join("krait.db");
    let malware_bin = tmp.path().join("stealth-miner.bin");
    fs::write(&malware_bin, b"synthetic benign miner payload").expect("write synthetic binary");

    let mock = MockPlatform::new();
    mock.configure(|s| {
        s.service_installed = false;
        s.service_running = false;
        s.gpus = vec![GpuMetrics {
            name: "Mock GPU 4090".to_string(),
            vendor: "MockVendor".to_string(),
            utilization_percent: Some(42.5),
            memory_used_bytes: Some(2 * 1024 * 1024 * 1024),
            memory_total_bytes: Some(16 * 1024 * 1024 * 1024),
            temperature_celsius: Some(58),
        }];
        s.tamper_findings = vec![
            TamperFinding {
                id: "hosts-1".to_string(),
                kind: TamperKind::HostsHijack,
                severity: TamperSeverity::Critical,
                target: "127.0.0.1 virustotal.com".to_string(),
                repairable: true,
                summary: LocalizedText::new("tamper.hosts_hijack")
                    .with_param("domain", "virustotal.com")
                    .with_param("ip", "127.0.0.1"),
                technical_detail: "line=127.0.0.1 virustotal.com".to_string(),
            },
            TamperFinding {
                id: "sip-1".to_string(),
                kind: TamperKind::SipDisabled,
                severity: TamperSeverity::Warning,
                target: "csrutil".to_string(),
                repairable: false,
                summary: LocalizedText::new("tamper.sip_disabled"),
                technical_detail: "SIP disabled".to_string(),
            },
        ];
        s.tamper_repair_requires_elevation = true;
        s.processes = vec![
            ProcessInfo {
                pid: 8801,
                parent_pid: Some(1),
                name: "stealth-miner.bin".to_string(),
                exe_path: Some(malware_bin.clone()),
                cpu_percent: 88.0,
                memory_bytes: 128 * 1024 * 1024,
                disk_write_bytes_per_sec: 0,
                disk_written_total_bytes: 0,
                is_frozen: false,
                is_throttled: false,
                is_protected: false,
                hogs: Vec::new(),
            },
            ProcessInfo {
                pid: 8802,
                parent_pid: Some(8801),
                name: "stealth-watchdog.bin".to_string(),
                exe_path: Some(malware_bin.clone()),
                cpu_percent: 2.0,
                memory_bytes: 16 * 1024 * 1024,
                disk_write_bytes_per_sec: 0,
                disk_written_total_bytes: 0,
                is_frozen: false,
                is_throttled: false,
                is_protected: false,
                hogs: Vec::new(),
            },
        ];
        s.startup_entries = vec![StartupEntry {
            id: "hkcu-miner".to_string(),
            name: "Stealth Miner Persist".to_string(),
            command: format!("\"{}\" --quiet", malware_bin.display()),
            executable_path: Some(malware_bin.clone()),
            declared_publisher: None,
            verified_signature: false,
            signature_status: krait_common::security::SignatureStatus::Unsigned,
            origin: StartupOrigin::UserTempOrDownloads,
            impact: StartupImpact::High,
            impact_is_estimate: true,
            scope: StartupScope::User,
            source_kind: "mock".to_string(),
            source_location: "HKCU\\Run".to_string(),
            enabled: true,
            requires_elevation: false,
        }];
    });

    let state = AppState::new_with_platform(mock.clone().into_bundle(), &store_path)
        .expect("build Wave 3A AppState");

    // Zero-background-by-default invariant.
    let guard_settings = get_guard_settings_core(&state).expect("default guard settings");
    assert_eq!(guard_settings.daemon_mode, DaemonMode::Off);
    assert_eq!(guard_settings.active_profile, SmartProfile::Standard);

    let daemon_status = get_daemon_status_core(&state).expect("initial daemon status");
    assert_eq!(daemon_status.mode, DaemonMode::Off);
    assert!(!daemon_status.running);
    assert!(!daemon_status.service_installed);
    assert_eq!(daemon_status.profile, SmartProfile::Standard);

    // Smart profile switching persists to SQLite and reflects in DaemonStatus.
    let updated_status =
        set_smart_profile_core(&state, SmartProfile::AfkGuard).expect("switch profile");
    assert_eq!(updated_status.profile, SmartProfile::AfkGuard);
    assert_eq!(
        get_guard_settings_core(&state)
            .expect("reloaded guard settings")
            .active_profile,
        SmartProfile::AfkGuard
    );

    // Validation rejects non-positive/non-finite guard settings.
    let invalid = GuardSettings {
        idle_threshold_secs: 0,
        ..GuardSettings::default()
    };
    assert!(save_guard_settings_core(&state, invalid).is_err());

    let valid_guard = GuardSettings {
        daemon_mode: DaemonMode::Off,
        active_profile: SmartProfile::FocusGame,
        idle_trap_enabled: true,
        idle_threshold_secs: 90,
        idle_cpu_threshold: 55.0,
        idle_gpu_threshold: 45.0,
        focus_throttle_hogs: true,
    };
    let saved_guard =
        save_guard_settings_core(&state, valid_guard.clone()).expect("save valid guard settings");
    assert_eq!(saved_guard, valid_guard);

    // Seed timeline samples and an Idle-Trap finding into LocalStore, then query via core handlers.
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("unix now")
        .as_secs() as i64;
    {
        let store = state.store.lock().expect("store lock");
        store
            .insert_timeline_sample(&TimelineSample {
                timestamp_unix_secs: now_secs - 60,
                cpu_percent: 92.0,
                memory_used_bytes: 8 * 1024 * 1024 * 1024,
                memory_total_bytes: 16 * 1024 * 1024 * 1024,
                disk_write_bytes_per_sec: 1024,
                gpu_utilization_percent: Some(85.0),
                user_idle_secs: 180,
                top_processes: vec![TimelineProcessEntry {
                    pid: 8801,
                    name: "stealth-miner.bin".to_string(),
                    cpu_percent: 88.0,
                    memory_bytes: 128 * 1024 * 1024,
                    disk_write_bytes_per_sec: 0,
                }],
            })
            .expect("insert timeline sample");
        store
            .insert_idle_trap_finding(&IdleTrapFinding {
                id: "idle-trap-8801".to_string(),
                pid: 8801,
                process_name: "stealth-miner.bin".to_string(),
                exe_path: Some(malware_bin.clone()),
                cmdline: vec!["--donate-level=1".to_string()],
                parent_pid: Some(1),
                sha256: Some("c".repeat(64)),
                idle_secs_before_drop: 180,
                peak_cpu_percent: 88.0,
                peak_gpu_percent: Some(85.0),
                post_input_cpu_percent: 0.5,
                drop_percent: 87.5,
                drop_latency_secs: 2,
                ram_matches: Vec::new(),
                detected_unix_secs: now_secs - 30,
                score: 90,
                verdict: VerdictKind::Malicious,
                evidence: Vec::new(),
            })
            .expect("insert idle trap finding");
    }

    let timeline = get_performance_timeline_core(&state, 3600).expect("get timeline report");
    assert_eq!(timeline.samples.len(), 1);
    assert_eq!(timeline.spikes.len(), 1);
    assert_eq!(timeline.spikes[0].primary_process_name, "stealth-miner.bin");
    assert_eq!(timeline.gpus.len(), 1);
    assert_eq!(timeline.gpus[0].name, "Mock GPU 4090");

    let idle_findings = list_idle_trap_findings_core(&state).expect("list idle trap findings");
    assert_eq!(idle_findings.len(), 1);
    assert_eq!(idle_findings[0].id, "idle-trap-8801");

    // Tamper audit & elevation-gated repair (plus at-most-once fallback when elevation fails/cancels).
    let tamper = audit_system_tampering_core(&state).expect("audit tampering");
    assert_eq!(tamper.len(), 2);

    let needs_elev = repair_tampering_finding_core(
        &state,
        TamperKind::HostsHijack,
        "127.0.0.1 virustotal.com".to_string(),
        false,
    )
    .expect_err("repair should require elevation when allow_elevation=false");
    assert_eq!(needs_elev.code, "elevation_required");

    // Simulate cancelled UAC when kraitd is offline -> fallback must be invoked AT MOST ONCE.
    mock.configure(|s| {
        s.elevation_error = Some("cancelled".to_string());
    });
    let cancelled = repair_tampering_finding_core(
        &state,
        TamperKind::HostsHijack,
        "127.0.0.1 virustotal.com".to_string(),
        true,
    )
    .expect_err("cancelled elevation should fail cleanly");
    assert_eq!(cancelled.code, "elevation_required");
    assert_eq!(
        mock.snapshot().elevated_requests.len(),
        1,
        "offline daemon + cancelled elevation must never double-prompt"
    );

    // Queue successful elevated repair response and verify repair succeeds.
    mock.configure(|s| {
        s.elevation_error = None;
        s.elevation_responses
            .push_back(ElevatedResponse::TamperingRepaired {
                result: TamperRepairResult {
                    finding_id: "hosts-1".to_string(),
                    repaired: true,
                    detail: LocalizedText::new("tamper.repaired_hosts_line"),
                },
            });
    });
    let repaired = repair_tampering_finding_core(
        &state,
        TamperKind::HostsHijack,
        "127.0.0.1 virustotal.com".to_string(),
        true,
    )
    .expect("repaired via elevation");
    assert!(repaired.repaired);

    // Preview & execute 5-step atomic remediation.
    let plan = preview_atomic_remediation_core(&state, 8801).expect("preview atomic plan");
    assert_eq!(plan.process_tree.len(), 2);
    assert_eq!(plan.matching_startup_entries.len(), 1);
    assert_eq!(plan.binaries_to_quarantine.len(), 1);

    let report = execute_atomic_remediation_core(&state, 8801, false).expect("execute atomic plan");
    assert_eq!(
        report.steps_executed,
        vec![
            AtomicRemediationStep::FreezeTree,
            AtomicRemediationStep::RemovePersistence,
            AtomicRemediationStep::QuarantineBinaries,
            AtomicRemediationStep::TerminateTree,
            AtomicRemediationStep::AuditTampering,
        ]
    );
    assert_eq!(report.frozen_pids, vec![8801, 8802]);
    assert_eq!(report.disabled_startup_ids, vec!["hkcu-miner".to_string()]);
    assert_eq!(report.quarantined_ids.len(), 1);
    assert_eq!(report.terminated_pids, vec![8801, 8802]);
    assert!(!malware_bin.exists());

    // Uninstall daemon service when installed routes ManageDaemonService::StopAndUninstall via elevation.
    mock.configure(|s| {
        s.service_installed = true;
        s.service_running = true;
        s.elevation_responses
            .push_back(ElevatedResponse::ServiceManaged {
                installed: false,
                running: false,
            });
    });
    let after_uninstall = uninstall_daemon_service_core(&state).expect("uninstall service");
    assert_eq!(after_uninstall.mode, DaemonMode::Off);
    assert!(!after_uninstall.running);
    assert!(mock.snapshot().elevated_requests.iter().any(|req| matches!(
        req,
        ElevatedRequest::ManageDaemonService {
            action: ServiceAction::StopAndUninstall
        }
    )));
}

struct MockIpcDaemon {
    status: DaemonStatus,
    shutdown_delay: Duration,
    shutdown_seen: Arc<AtomicBool>,
}

impl IpcHandler for MockIpcDaemon {
    fn handle(&self, req: IpcRequest) -> IpcResponse {
        match req {
            IpcRequest::Ping => IpcResponse::Pong {
                status: self.status.clone(),
            },
            IpcRequest::GetStatus | IpcRequest::SetProfile { .. } => IpcResponse::Status {
                status: self.status.clone(),
            },
            IpcRequest::Shutdown => {
                self.shutdown_seen.store(true, Ordering::SeqCst);
                if !self.shutdown_delay.is_zero() {
                    std::thread::sleep(self.shutdown_delay);
                }
                IpcResponse::Ack
            }
            _ => IpcResponse::Ack,
        }
    }
}

#[test]
fn test_daemon_mode_session_uninstalls_existing_system_service_and_waits_for_shutdown() {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
    let store_path = tmp.path().join("krait-mode-switch").join("krait.db");

    let mock = MockPlatform::new();
    let state = AppState::new_with_platform(mock.clone().into_bundle(), &store_path)
        .expect("build AppState");

    // 1. Verify stop_session_daemon waits for external daemon shutdown even when session_daemon is None.
    let shutdown_seen_1 = Arc::new(AtomicBool::new(false));
    let server_1 = IpcServer::bind(&state.ipc_endpoint).expect("bind mock daemon 1");
    let flag_1 = Arc::new(AtomicBool::new(false));
    let handler_1 = Arc::new(MockIpcDaemon {
        status: DaemonStatus {
            mode: DaemonMode::Session,
            running: true,
            service_installed: false,
            pid: Some(4444),
            profile: SmartProfile::Standard,
            ipc_endpoint: state.ipc_endpoint.clone(),
            uptime_secs: 5,
        },
        shutdown_delay: Duration::from_millis(120),
        shutdown_seen: Arc::clone(&shutdown_seen_1),
    });
    let flag_1_thread = Arc::clone(&flag_1);
    let handle_1 = std::thread::spawn(move || {
        let _ = server_1.serve_until_shutdown(handler_1, flag_1_thread);
    });

    state.stop_session_daemon();
    assert!(shutdown_seen_1.load(Ordering::Acquire));
    assert!(
        IpcClient::new(state.ipc_endpoint.clone())
            .with_timeout(Duration::from_millis(200))
            .call(&IpcRequest::Ping)
            .is_err(),
        "stop_session_daemon must wait until IPC endpoint is no longer reachable"
    );
    handle_1.join().expect("join mock daemon 1");

    // 2. Verify SystemService -> Session stops/uninstalls the system service first
    // and never accepts a running SystemService Pong as already_running for Session mode.
    let shutdown_seen_2 = Arc::new(AtomicBool::new(false));
    let server_2 = IpcServer::bind(&state.ipc_endpoint).expect("bind mock system service");
    let flag_2 = Arc::new(AtomicBool::new(false));
    let handler_2 = Arc::new(MockIpcDaemon {
        status: DaemonStatus {
            mode: DaemonMode::SystemService,
            running: true,
            service_installed: true,
            pid: Some(5555),
            profile: SmartProfile::Standard,
            ipc_endpoint: state.ipc_endpoint.clone(),
            uptime_secs: 60,
        },
        shutdown_delay: Duration::from_millis(50),
        shutdown_seen: Arc::clone(&shutdown_seen_2),
    });
    let flag_2_thread = Arc::clone(&flag_2);
    let handle_2 = std::thread::spawn(move || {
        let _ = server_2.serve_until_shutdown(handler_2, flag_2_thread);
    });

    mock.configure(|s| {
        s.service_installed = true;
        s.service_running = true;
        s.elevation_responses
            .push_back(ElevatedResponse::ServiceManaged {
                installed: false,
                running: false,
            });
    });

    // Spawning a new bundled kraitd is not available in the unit-test deps dir, so the
    // transition returns NotFound AFTER shutting down and uninstalling the SystemService.
    let transition = set_daemon_mode_core(&state, DaemonMode::Session);
    assert!(
        transition.is_err(),
        "running SystemService must not be mistaken for an already-running Session daemon"
    );
    assert!(shutdown_seen_2.load(Ordering::Acquire));
    assert!(
        mock.snapshot().elevated_requests.iter().any(|req| matches!(
            req,
            ElevatedRequest::ManageDaemonService {
                action: ServiceAction::StopAndUninstall
            }
        )),
        "SystemService -> Session must uninstall the existing system service first"
    );
    handle_2.join().expect("join mock daemon 2");

    // 3. When an actual Session daemon is running and no system service is installed,
    // set_daemon_mode_core(Session) succeeds without triggering StopAndUninstall.
    let shutdown_seen_3 = Arc::new(AtomicBool::new(false));
    let server_3 = IpcServer::bind(&state.ipc_endpoint).expect("bind mock session daemon");
    let flag_3 = Arc::new(AtomicBool::new(false));
    let handler_3 = Arc::new(MockIpcDaemon {
        status: DaemonStatus {
            mode: DaemonMode::Session,
            running: true,
            service_installed: false,
            pid: Some(6666),
            profile: SmartProfile::Standard,
            ipc_endpoint: state.ipc_endpoint.clone(),
            uptime_secs: 10,
        },
        shutdown_delay: Duration::ZERO,
        shutdown_seen: Arc::clone(&shutdown_seen_3),
    });
    let flag_3_thread = Arc::clone(&flag_3);
    let handle_3 = std::thread::spawn(move || {
        let _ = server_3.serve_until_shutdown(handler_3, flag_3_thread);
    });

    mock.configure(|s| {
        s.service_installed = false;
        s.service_running = false;
        s.elevated_requests.clear();
    });

    let session_status =
        set_daemon_mode_core(&state, DaemonMode::Session).expect("reuse running Session daemon");
    assert_eq!(session_status.mode, DaemonMode::Session);
    assert!(session_status.running);
    assert!(!session_status.service_installed);
    assert!(mock.snapshot().elevated_requests.is_empty());

    state.stop_session_daemon();
    handle_3.join().expect("join mock daemon 3");
}

#[test]
fn test_cancelled_service_uninstall_never_sends_ipc_shutdown_and_sidecar_prefers_host_triple() {
    use krait_app_lib::commands::find_daemon_binary_in_dir;

    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
    let store_path = tmp.path().join("krait-cancel-svc").join("krait.db");

    let mock = MockPlatform::new();
    let state = AppState::new_with_platform(mock.clone().into_bundle(), &store_path)
        .expect("build AppState");

    let shutdown_seen = Arc::new(AtomicBool::new(false));
    let server = IpcServer::bind(&state.ipc_endpoint).expect("bind mock system service");
    let flag = Arc::new(AtomicBool::new(false));
    let handler = Arc::new(MockIpcDaemon {
        status: DaemonStatus {
            mode: DaemonMode::SystemService,
            running: true,
            service_installed: true,
            pid: Some(7777),
            profile: SmartProfile::Standard,
            ipc_endpoint: state.ipc_endpoint.clone(),
            uptime_secs: 90,
        },
        shutdown_delay: Duration::ZERO,
        shutdown_seen: Arc::clone(&shutdown_seen),
    });
    let flag_thread = Arc::clone(&flag);
    let handle = std::thread::spawn(move || {
        let _ = server.serve_until_shutdown(handler, flag_thread);
    });

    // User cancels UAC/pkexec/osascript during uninstall -> running SystemService must NOT receive Shutdown!
    mock.configure(|s| {
        s.service_installed = true;
        s.service_running = true;
        s.elevation_error = Some("uac_cancelled".to_string());
    });

    assert!(uninstall_daemon_service_core(&state).is_err());
    assert!(
        !shutdown_seen.load(Ordering::Acquire),
        "cancelling elevated uninstall must NEVER send Shutdown to running SystemService"
    );
    assert!(set_daemon_mode_core(&state, DaemonMode::Off).is_err());
    assert!(
        !shutdown_seen.load(Ordering::Acquire),
        "cancelling Off transition must NEVER send Shutdown to running SystemService"
    );
    assert!(set_daemon_mode_core(&state, DaemonMode::Session).is_err());
    assert!(
        !shutdown_seen.load(Ordering::Acquire),
        "cancelling Session transition must NEVER send Shutdown to running SystemService"
    );

    // Also verify stop_session_daemon itself never shuts down a SystemService daemon.
    state.stop_session_daemon();
    assert!(
        !shutdown_seen.load(Ordering::Acquire),
        "stop_session_daemon must never send Shutdown to a SystemService daemon"
    );

    // Tear down mock server cleanly.
    flag.store(true, Ordering::SeqCst);
    let _ = IpcClient::new(state.ipc_endpoint.clone()).call(&IpcRequest::Shutdown);
    handle.join().expect("join mock system service");

    // Verify find_daemon_binary_in_dir prefers the exact host target-triple sidecar over an
    // alphabetically earlier foreign sidecar (e.g. aarch64 before x86_64).
    let bin_dir = tmp.path().join("sidecar-pref");
    std::fs::create_dir_all(&bin_dir).expect("create bin_dir");
    let foreign = if cfg!(windows) {
        "kraitd-aaa-unknown-foreign.exe"
    } else {
        "kraitd-aaa-unknown-foreign"
    };
    let host_triple = {
        let arch = std::env::consts::ARCH;
        if cfg!(target_os = "windows") {
            format!("kraitd-{arch}-pc-windows-msvc.exe")
        } else if cfg!(target_os = "macos") {
            format!("kraitd-{arch}-apple-darwin")
        } else {
            format!("kraitd-{arch}-unknown-linux-gnu")
        }
    };
    std::fs::write(bin_dir.join(foreign), b"foreign-stub").expect("write foreign");
    std::fs::write(bin_dir.join(&host_triple), b"host-stub").expect("write host");

    let chosen = find_daemon_binary_in_dir(&bin_dir).expect("must find host sidecar");
    assert_eq!(
        chosen.file_name().and_then(|n| n.to_str()),
        Some(host_triple.as_str()),
        "must prefer exact host target-triple sidecar over alphabetically earlier foreign sidecar"
    );

    // Verify execute_atomic_remediation_core reconciles state.process_controller and does not hold state.store.
    let bin_file = tmp.path().join("reconcile-miner.bin");
    std::fs::write(&bin_file, b"synthetic-miner").expect("write miner");
    mock.configure(|s| {
        s.elevation_error = None;
        s.processes = vec![
            ProcessInfo {
                pid: 9901,
                parent_pid: Some(1),
                name: "reconcile-miner.bin".to_string(),
                exe_path: Some(bin_file.clone()),
                cpu_percent: 40.0,
                memory_bytes: 1024 * 1024,
                disk_write_bytes_per_sec: 0,
                disk_written_total_bytes: 0,
                is_frozen: false,
                is_throttled: false,
                is_protected: false,
                hogs: Vec::new(),
            },
            ProcessInfo {
                pid: 9902,
                parent_pid: Some(9901),
                name: "reconcile-watchdog.bin".to_string(),
                exe_path: Some(bin_file.clone()),
                cpu_percent: 5.0,
                memory_bytes: 1024 * 1024,
                disk_write_bytes_per_sec: 0,
                disk_written_total_bytes: 0,
                is_frozen: false,
                is_throttled: false,
                is_protected: false,
                hogs: Vec::new(),
            },
        ];
        s.startup_entries.clear();
    });
    control_process_core(
        &state,
        9901,
        "reconcile-miner.bin".to_string(),
        ProcessControlAction::Freeze,
        false,
    )
    .expect("pre-freeze 9901");
    assert_eq!(list_frozen_pids_core(&state).expect("frozen"), vec![9901]);

    // Hold state.store lock across execute_atomic_remediation_core to prove it uses a short-lived WAL handle.
    let _held_store = state.store.lock().expect("lock store");
    let report =
        execute_atomic_remediation_core(&state, 9901, false).expect("atomic remediation succeeds");
    drop(_held_store);
    assert_eq!(report.terminated_pids, vec![9901, 9902]);
    assert!(
        list_frozen_pids_core(&state)
            .expect("frozen after remediation")
            .is_empty(),
        "terminated PIDs must be cleared from AppState.process_controller"
    );
}

#[test]
fn test_wave3b_netwatch_privacy_and_leftovers_handlers() {
    use krait_app_lib::commands::{
        PrivacyAlertEvent, audit_network_config_core, clean_leftover_items_core,
        get_privacy_settings_core, inspect_app_footprint_core, list_media_usage_core,
        list_network_connections_core, list_privacy_alerts_core, save_privacy_settings_core,
        scan_orphaned_leftovers_core,
    };
    use krait_common::privacy::{
        ConnectionProtocol, ConnectionState, InstalledAppInfo, MediaDeviceKind, MediaUsageEntry,
        NetworkAuditFinding, NetworkAuditKind, NetworkConnection, NetworkRiskKind, PrivacySettings,
    };

    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
    let store_path = tmp.path().join("krait-wave3b").join("krait.db");
    let data_root = tmp.path().join("app-data-root");
    let installed_dir = data_root.join("AcmeEditor");
    let orphan_dir = data_root.join("OldUninstalledTool");
    let watched_dir = tmp.path().join("sensitive-vault");
    fs::create_dir_all(&installed_dir).expect("create installed app data dir");
    fs::create_dir_all(&orphan_dir).expect("create orphan app data dir");
    fs::create_dir_all(&watched_dir).expect("create watched dir");
    fs::write(installed_dir.join("prefs.json"), vec![1u8; 48]).expect("write installed data");
    fs::write(orphan_dir.join("cache.bin"), vec![2u8; 128]).expect("write orphan data");

    let mock = MockPlatform::new();
    mock.configure(|s| {
        s.processes = vec![ProcessInfo {
            pid: 5150,
            parent_pid: Some(1),
            name: "pool-worker.exe".to_string(),
            exe_path: Some(PathBuf::from(r"C:\Temp\pool-worker.exe")),
            cpu_percent: 22.0,
            memory_bytes: 32 * 1024 * 1024,
            disk_write_bytes_per_sec: 0,
            disk_written_total_bytes: 0,
            is_frozen: false,
            is_throttled: false,
            is_protected: false,
            hogs: Vec::new(),
        }];
        s.network_connections = vec![
            NetworkConnection {
                pid: 5150,
                process_name: String::new(),
                exe_path: None,
                protocol: ConnectionProtocol::Tcp,
                local_addr: "192.168.1.10".to_string(),
                local_port: 51000,
                remote_addr: Some("xmr.nanopool.org".to_string()),
                remote_port: Some(14444),
                state: ConnectionState::Established,
                risk: None,
                risk_summary: None,
            },
            NetworkConnection {
                pid: 5150,
                process_name: "pool-worker.exe".to_string(),
                exe_path: None,
                protocol: ConnectionProtocol::Tcp,
                local_addr: "0.0.0.0".to_string(),
                local_port: 8443,
                remote_addr: None,
                remote_port: None,
                state: ConnectionState::Listen,
                risk: None,
                risk_summary: None,
            },
        ];
        s.network_audit_findings = vec![NetworkAuditFinding {
            id: "proxy-1".to_string(),
            kind: NetworkAuditKind::SystemProxy,
            severity: TamperSeverity::Warning,
            target: "http://127.0.0.1:8080".to_string(),
            summary: LocalizedText::new("net_audit.summary_system_proxy")
                .with_param("proxy", "http://127.0.0.1:8080"),
            technical_detail: "ProxyEnable=1 ProxyServer=http://127.0.0.1:8080".to_string(),
        }];
        s.media_usage = vec![MediaUsageEntry {
            device: MediaDeviceKind::Camera,
            pid: Some(2200),
            app_name: "MeetApp".to_string(),
            exe_path: Some(PathBuf::from(r"C:\Apps\MeetApp.exe")),
            active: true,
            detail: "Active webcam stream".to_string(),
        }];
        s.installed_apps = vec![InstalledAppInfo {
            id: "acme-editor".to_string(),
            display_name: "Acme Editor".to_string(),
            publisher: Some("Acme Corp".to_string()),
            install_location: Some(PathBuf::from(r"C:\Program Files\AcmeEditor")),
            bundle_id: None,
        }];
        s.startup_entries = vec![StartupEntry {
            id: "acme-startup".to_string(),
            name: "Acme Editor Helper".to_string(),
            command: r"C:\Program Files\AcmeEditor\acme.exe --tray".to_string(),
            executable_path: Some(PathBuf::from(r"C:\Program Files\AcmeEditor\acme.exe")),
            declared_publisher: Some("Acme Corp".to_string()),
            verified_signature: false,
            signature_status: krait_common::security::SignatureStatus::Unsigned,
            origin: StartupOrigin::StandardInstallDir,
            impact: StartupImpact::Low,
            impact_is_estimate: true,
            scope: StartupScope::User,
            source_kind: "mock".to_string(),
            source_location: "HKCU\\Run".to_string(),
            enabled: true,
            requires_elevation: false,
        }];
    });

    let state = AppState::new_with_platform(mock.clone().into_bundle(), &store_path)
        .expect("build Wave 3B AppState");

    // 1. Default PrivacySettings must be strictly opt-in OFF with zero active watchers.
    let initial_privacy = get_privacy_settings_core(&state).expect("get default privacy settings");
    assert_eq!(initial_privacy, PrivacySettings::default());
    assert!(!initial_privacy.clipper_guard_enabled);
    assert!(!initial_privacy.sensitive_folder_watch_enabled);
    assert!(!state.is_clipper_guard_running());
    assert!(!state.is_sensitive_folder_watcher_running());

    // 2. Enabling opt-in privacy watchers persists settings and starts/stops cleanly.
    // Pre-populate the initial BTC address BEFORE starting the clipper polling thread so the
    // very first tick deterministically observes `orig_btc` even under busy CI schedulers.
    let orig_btc = "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh";
    let evil_btc = "bc1q9vza2e8x572nky63000000000000000000e2m9";
    mock.configure(|s| {
        s.clipboard_text = Some(orig_btc.to_string());
    });

    let events_seen = Arc::new(std::sync::Mutex::new(Vec::<PrivacyAlertEvent>::new()));
    let events_cb = Arc::clone(&events_seen);
    let enabled_privacy = PrivacySettings {
        clipper_guard_enabled: true,
        sensitive_folder_watch_enabled: true,
        watched_folders: vec![watched_dir.clone()],
    };
    let saved_privacy = save_privacy_settings_core(&state, enabled_privacy.clone(), move |evt| {
        if let Ok(mut guard) = events_cb.lock() {
            guard.push(evt);
        }
    })
    .expect("save enabled privacy settings");
    assert_eq!(saved_privacy, enabled_privacy);
    assert!(state.is_clipper_guard_running());
    assert!(state.is_sensitive_folder_watcher_running());

    // Simulate a fast BTC wallet swap in clipboard and confirm ONLY redacted addresses are emitted/stored.
    std::thread::sleep(Duration::from_millis(500));
    mock.configure(|s| {
        s.clipboard_text = Some(evil_btc.to_string());
    });
    let mut alert_received = false;
    for _ in 0..30 {
        if !list_privacy_alerts_core(&state)
            .expect("list privacy alerts")
            .clipper_alerts
            .is_empty()
        {
            alert_received = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(
        alert_received,
        "opt-in Clipper polling thread must detect rapid wallet swap"
    );

    let alerts_snapshot = list_privacy_alerts_core(&state).expect("list privacy alerts");
    assert_eq!(alerts_snapshot.clipper_alerts.len(), 1);
    let alert_json =
        serde_json::to_string(&alerts_snapshot.clipper_alerts[0]).expect("serialize clipper alert");
    assert!(
        !alert_json.contains(orig_btc) && !alert_json.contains(evil_btc),
        "ClipperAlert must NEVER contain raw clipboard addresses"
    );
    assert!(
        events_seen
            .lock()
            .expect("events lock")
            .iter()
            .any(|e| matches!(e, PrivacyAlertEvent::Clipper(_)))
    );

    // Invalid watched_folder must be rejected BEFORE tearing down active watchers or mutating SQLite.
    let invalid_privacy = PrivacySettings {
        clipper_guard_enabled: false,
        sensitive_folder_watch_enabled: true,
        watched_folders: vec![PathBuf::from("   ")],
    };
    let invalid_err = save_privacy_settings_core(&state, invalid_privacy, |_| {})
        .expect_err("blank watched folder must be rejected");
    assert_eq!(invalid_err.code, "invalid_input");
    assert_eq!(
        get_privacy_settings_core(&state).expect("settings preserved"),
        enabled_privacy
    );
    assert!(state.is_clipper_guard_running());
    assert!(state.is_sensitive_folder_watcher_running());

    // Toggling both OFF stops both watchers immediately with zero lingering threads.
    let disabled_privacy = PrivacySettings::default();
    let saved_off = save_privacy_settings_core(&state, disabled_privacy.clone(), |_| {})
        .expect("disable privacy watchers");
    assert_eq!(saved_off, disabled_privacy);
    assert!(!state.is_clipper_guard_running());
    assert!(!state.is_sensitive_folder_watcher_running());
    state.signal_privacy_watchers_stop();
    state.stop_privacy_watchers();

    // 3. NetWatch & Network Audit local fallback (when kraitd is offline).
    let conns = list_network_connections_core(&state).expect("list network connections");
    assert_eq!(conns.len(), 2);
    assert!(
        conns
            .iter()
            .any(|c| c.pid == 5150 && c.risk == Some(NetworkRiskKind::MiningPoolHost))
    );
    assert!(
        conns
            .iter()
            .any(|c| c.local_port == 8443 && c.risk == Some(NetworkRiskKind::ExposedListener))
    );

    let audit = audit_network_config_core(&state).expect("audit network config");
    assert!(
        audit
            .iter()
            .any(|f| f.kind == NetworkAuditKind::SystemProxy)
    );
    assert!(
        audit
            .iter()
            .any(|f| f.kind == NetworkAuditKind::ExposedListeningPort)
    );

    // 4. Camera / Microphone usage listing.
    let media = list_media_usage_core(&state).expect("list media usage");
    assert_eq!(media.len(), 1);
    assert_eq!(media[0].app_name, "MeetApp");
    assert!(media[0].active);

    // 5. Orphaned leftovers scan, per-app footprint inspector, and Trash-first cleanup.
    let scan_report = scan_orphaned_leftovers_core(&state, Some(vec![data_root.clone()]))
        .expect("scan orphaned leftovers");
    assert_eq!(scan_report.installed_apps.len(), 1);
    assert_eq!(scan_report.orphaned_items.len(), 1);
    assert_eq!(scan_report.orphaned_items[0].app_name, "OldUninstalledTool");
    assert_eq!(scan_report.total_orphaned_bytes, 128);

    let footprint = inspect_app_footprint_core(
        &state,
        "acme-editor".to_string(),
        Some(vec![data_root.clone()]),
    )
    .expect("inspect app footprint");
    assert_eq!(footprint.app.display_name, "Acme Editor");
    assert_eq!(footprint.data_items.len(), 1);
    assert_eq!(footprint.startup_entries.len(), 1);
    assert_eq!(footprint.total_bytes, 48);

    let cleanup =
        clean_leftover_items_core(&state, vec![orphan_dir.clone()], CleanupActionMode::Trash)
            .expect("clean orphaned leftover via Trash");
    assert_eq!(cleanup.removed_count, 1);
    assert!(mock.snapshot().trashed_paths.contains(&orphan_dir));

    let history = list_cleanup_history_core(&state, Some(10)).expect("cleanup history");
    assert!(history.iter().any(|h| h.kind == "app_leftovers"));
}

#[test]
fn test_clipper_sequence_gating_canonical_privacy_dedup_and_poisoned_lock_no_leak() {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, AtomicUsize};

    use krait_app_lib::commands::{
        get_privacy_settings_core, list_privacy_alerts_core, save_privacy_settings_core,
        sync_privacy_watchers,
    };
    use krait_common::error::KraitResult;
    use krait_common::privacy::{MediaUsageEntry, PrivacySettings};
    use krait_platform::traits::PrivacyBackend;

    struct CountingSeqPrivacyBackend {
        seq: Arc<AtomicU64>,
        read_calls: Arc<AtomicUsize>,
        text: Arc<Mutex<Option<String>>>,
    }

    impl PrivacyBackend for CountingSeqPrivacyBackend {
        fn list_media_usage(&self) -> KraitResult<Vec<MediaUsageEntry>> {
            Ok(Vec::new())
        }

        fn clipboard_sequence_number(&self) -> Option<u64> {
            let v = self.seq.load(Ordering::Acquire);
            (v != 0).then_some(v)
        }

        fn read_clipboard_text_transient(&self) -> KraitResult<Option<String>> {
            self.read_calls.fetch_add(1, Ordering::AcqRel);
            Ok(self.text.lock().ok().and_then(|g| g.clone()))
        }
    }

    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
    let store_path = tmp.path().join("krait-clipper-seq").join("krait.db");

    let seq = Arc::new(AtomicU64::new(100));
    let read_calls = Arc::new(AtomicUsize::new(0));
    let orig_btc = "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh";
    let evil_btc = "bc1q9vza2e8x572nky63000000000000000000e2m9";
    let text = Arc::new(Mutex::new(Some(orig_btc.to_string())));

    let mut bundle = MockPlatform::new().into_bundle();
    bundle.privacy = Arc::new(CountingSeqPrivacyBackend {
        seq: Arc::clone(&seq),
        read_calls: Arc::clone(&read_calls),
        text: Arc::clone(&text),
    });

    let state = AppState::new_with_platform(bundle, &store_path).expect("build AppState");

    // 1. Canonicalized deduplication: submitting Windows path variants must return the single
    // deduplicated entry persisted in SQLite.
    let dedup_input = PrivacySettings {
        clipper_guard_enabled: false,
        sensitive_folder_watch_enabled: false,
        watched_folders: vec![PathBuf::from(r"C:\foo"), PathBuf::from("c:/foo")],
    };
    let saved_dedup =
        save_privacy_settings_core(&state, dedup_input, |_| {}).expect("save deduped privacy");
    let reloaded_dedup = get_privacy_settings_core(&state).expect("reload deduped privacy");
    assert_eq!(saved_dedup.watched_folders.len(), 1);
    assert_eq!(saved_dedup, reloaded_dedup);
    assert_eq!(saved_dedup.watched_folders, vec![PathBuf::from(r"C:\foo")]);

    // 2. Clipboard sequence gating: while seq remains 100, read_clipboard_text_transient must be
    // called ONLY ONCE across multiple polling ticks.
    save_privacy_settings_core(
        &state,
        PrivacySettings {
            clipper_guard_enabled: true,
            sensitive_folder_watch_enabled: false,
            watched_folders: Vec::new(),
        },
        |_| {},
    )
    .expect("enable clipper guard");

    for _ in 0..20 {
        if read_calls.load(Ordering::Acquire) >= 1 {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(read_calls.load(Ordering::Acquire), 1);

    // Wait >2 full polling ticks (each tick = 350ms) with unchanged sequence number.
    std::thread::sleep(Duration::from_millis(900));
    assert_eq!(
        read_calls.load(Ordering::Acquire),
        1,
        "unchanged clipboard sequence number must skip read_clipboard_text_transient"
    );

    // Advance sequence number and swap wallet address -> triggers second read and ClipperAlert.
    *text.lock().expect("text lock") = Some(evil_btc.to_string());
    seq.store(101, Ordering::Release);

    let mut alert_received = false;
    for _ in 0..20 {
        if !list_privacy_alerts_core(&state)
            .expect("list alerts")
            .clipper_alerts
            .is_empty()
        {
            alert_received = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(alert_received, "sequence bump must trigger read & alert");
    assert_eq!(read_calls.load(Ordering::Acquire), 2);

    state.stop_privacy_watchers();
    assert!(!state.is_clipper_guard_running());

    // 3. Poisoning clipper_thread lock after thread spawn must stop & join the thread (no leak).
    let state_arc = Arc::new(state);
    let poison_target = Arc::clone(&state_arc);
    let _ = std::thread::spawn(move || {
        let _guard = poison_target.clipper_thread.lock().expect("lock to poison");
        panic!("intentional poison for clipper_thread leak test");
    })
    .join();

    let calls_before = read_calls.load(Ordering::Acquire);
    seq.store(0, Ordering::Release); // force None so any leaked thread would keep reading every tick
    let err = sync_privacy_watchers(
        &state_arc,
        &PrivacySettings {
            clipper_guard_enabled: true,
            sensitive_folder_watch_enabled: false,
            watched_folders: Vec::new(),
        },
        |_| {},
    )
    .expect_err("poisoned clipper_thread lock must return Err");
    assert_eq!(err.code, "io");
    assert!(!state_arc.is_clipper_guard_running());

    let calls_after_err = read_calls.load(Ordering::Acquire);
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(
        read_calls.load(Ordering::Acquire),
        calls_after_err,
        "clipper thread must be stopped & joined on lock failure, never leaked (before={calls_before}, after_err={calls_after_err})"
    );
}
