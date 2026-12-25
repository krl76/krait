use std::fs;
use std::path::PathBuf;

use krait_app_lib::commands::{
    add_exclusion_core, control_process_core, execute_user_file_cleanup_core,
    get_hardware_health_core, get_macos_fda_status_core, get_settings_core,
    list_cleanup_history_core, list_exclusions_core, list_frozen_pids_core,
    list_startup_entries_core, remove_exclusion_core, sample_processes_core, save_settings_core,
    unfreeze_all_core,
};
use krait_app_lib::state::AppState;
use krait_common::i18n::LocaleCode;
use krait_common::models::{
    AppSettings, BatteryInfo, CleanupActionMode, DriveInfo, ProcessControlAction, ProcessInfo,
    SmartHealth, StartupEntry, StartupImpact, StartupOrigin, StartupScope, ThemeMode,
};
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
