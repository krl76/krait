use std::path::Path;

use krait_common::elevation::{ElevatedRequest, ElevatedResponse};
use krait_common::error::KraitError;
use krait_common::guard::{GpuMetrics, TamperFinding, TamperKind, TamperSeverity};
use krait_common::i18n::LocalizedText;
use krait_common::models::{
    ProcessControlAction, StartupEntry, StartupImpact, StartupOrigin, StartupScope,
};
use krait_common::security::SignatureStatus;
use krait_platform::mock::MockPlatform;
use krait_platform::native_platform;
use krait_platform::parsers::{
    LINUX_SYSTEMD_UNIT, MACOS_LAUNCHD_LABEL, WINDOWS_SERVICE_NAME, classify_startup_origin,
    classify_wintrust_status, decode_windows_cmd_output, defender_ps_param_for_category,
    defender_tamper_finding_id, extract_executable_path, hosts_tamper_finding_id,
    launchd_domain_for_entry, ld_so_preload_finding_id, merge_xdg_desktop_entries,
    parse_ata_smart_return_status, parse_btm_dump, parse_codesign_output,
    parse_defender_exclusions, parse_gnome_idle_ms, parse_hosts_tampering,
    parse_ioreg_battery_plist, parse_ioreg_hid_idle_secs, parse_launchd_plist, parse_ld_so_preload,
    parse_linux_amdgpu_sysfs, parse_linux_battery_sysfs, parse_linux_pkg_verify,
    parse_macos_gpu_plist, parse_nvidia_smi_csv, parse_nvme_health_log, parse_pmset_assertions,
    parse_powercfg_requests, parse_proc_maps_readable_regions, parse_schtasks_xml,
    parse_smartctl_json, parse_spctl_and_csrutil, parse_systemd_inhibit, parse_windows_sc_query,
    parse_xdg_desktop_entry, parse_xprintidle_ms, remove_hosts_hijack_line,
    remove_ld_so_preload_entry, render_linux_systemd_unit, render_macos_launchd_plist,
    render_windows_service_bin_path, resolve_defender_exclusion_categories,
    update_xdg_desktop_enabled, validate_daemon_binary_path, validate_scheduled_task_uri,
    validate_startup_file_in_roots, validate_startup_label, validate_systemd_unit_name,
};

#[test]
fn test_parse_powercfg_requests_extracts_blockers_and_handles_access_denied() {
    let sample = "\
DISPLAY:
[PROCESS] \\Device\\HarddiskVolume3\\Program Files\\VideoPlayer\\player.exe
Playing video

SYSTEM:
[DRIVER] High Definition Audio Device (HDAUDIO\\FUNC_01)
An audio stream is currently in use.
[SERVICE] \\Device\\HarddiskVolume3\\Windows\\System32\\svchost.exe (CryptSvc)
Installing update

AWAYMODE:
None.

EXECUTION:
[PROCESS] \\Device\\HarddiskVolume3\\Users\\alice\\AppData\\Local\\Backup\\backup.exe
Nightly backup running

PERFBOOST:
None.

ACTIVELOCKSCREEN:
None.
";

    let blockers = parse_powercfg_requests(sample).expect("valid powercfg output should parse");
    assert_eq!(blockers.len(), 4);
    assert_eq!(blockers[0].category, "DISPLAY");
    assert!(blockers[0].process_or_source.contains("player.exe"));
    assert_eq!(blockers[0].reason, "Playing video");
    assert_eq!(blockers[1].category, "SYSTEM");
    assert!(blockers[1].process_or_source.contains("Audio Device"));
    assert_eq!(blockers[2].category, "SYSTEM");
    assert!(blockers[2].process_or_source.contains("CryptSvc"));
    assert_eq!(blockers[3].category, "EXECUTION");
    assert!(blockers[3].process_or_source.contains("backup.exe"));

    let denied_samples = [
        "This command requires administrator privileges and must be executed from an elevated command prompt.",
        "Для выполнения этой команды требуются права администратора.",
        "Acceso denegado. Se requieren privilegios de administrador.",
        "此命令需要管理员权限，拒绝访问。",
    ];
    for denied in denied_samples {
        let err = parse_powercfg_requests(denied).expect_err("denied output must error");
        assert!(
            matches!(err, KraitError::ElevationRequired { .. }),
            "expected ElevationRequired for {denied:?}, got {err:?}"
        );
    }
}

#[test]
fn test_parse_pmset_and_systemd_inhibit() {
    let pmset_sample = "\
2026-12-25 10:00:00 +0000
Assertion status system-wide:
   PreventUserIdleDisplaySleep    1
   PreventUserIdleSystemSleep     1
Listed by owning process:
   pid 412(caffeinate): [0x0000123400018001] 00:12:34 PreventUserIdleSystemSleep named: \"Keeping Mac awake\"
   pid 518(vlc): [0x0000123400058002] 00:05:10 PreventUserIdleDisplaySleep named: \"Playing movie\"
";
    let mac_blockers = parse_pmset_assertions(pmset_sample);
    assert_eq!(mac_blockers.len(), 2);
    assert_eq!(mac_blockers[0].category, "PreventUserIdleSystemSleep");
    assert!(mac_blockers[0].process_or_source.contains("caffeinate"));
    assert_eq!(mac_blockers[0].reason, "Keeping Mac awake");
    assert_eq!(mac_blockers[1].category, "PreventUserIdleDisplaySleep");
    assert!(mac_blockers[1].process_or_source.contains("vlc"));
    assert_eq!(mac_blockers[1].reason, "Playing movie");

    let systemd_sample = "\
WHO            UID  USER  PID  COMM           WHAT                   WHY                          MODE
NetworkManager 0    root  712  NetworkManager sleep                  NetworkManager needs to turn off networks delay
Backup Tool    1000 alice 2401 backup-cli     sleep:idle             Nightly snapshot running     block

2 inhibitors listed.
";
    let linux_blockers = parse_systemd_inhibit(systemd_sample);
    assert_eq!(linux_blockers.len(), 2);
    assert_eq!(linux_blockers[0].category, "sleep");
    assert!(
        linux_blockers[0]
            .process_or_source
            .contains("NetworkManager")
    );
    assert!(linux_blockers[0].reason.contains("turn off networks"));
    assert_eq!(linux_blockers[1].category, "sleep:idle");
    assert!(linux_blockers[1].process_or_source.contains("Backup Tool"));
    assert!(linux_blockers[1].reason.contains("Nightly snapshot"));
}

#[test]
fn test_parse_xdg_launchd_and_btm_startup_entries() {
    let xdg_hidden = "\
[Desktop Entry]
Type=Application
Name=My Helper
Exec=\"/opt/my helper/bin\" --tray
Hidden=true
";
    let xdg_entry = parse_xdg_desktop_entry(
        Path::new("/home/alice/.config/autostart/my-helper.desktop"),
        StartupScope::User,
        xdg_hidden,
    )
    .expect("desktop entry should parse");
    assert_eq!(xdg_entry.name, "My Helper");
    assert!(!xdg_entry.enabled);
    assert!(!xdg_entry.verified_signature);
    assert!(xdg_entry.impact_is_estimate);
    assert_eq!(
        xdg_entry.executable_path.as_deref(),
        Some(Path::new("/opt/my helper/bin"))
    );

    let xdg_enabled = "\
[Desktop Entry]
Type=Application
Name=Enabled App
Exec=/usr/bin/enabled-app --silent
X-GNOME-Autostart-enabled=true
";
    let xdg_on = parse_xdg_desktop_entry(
        Path::new("/etc/xdg/autostart/enabled.desktop"),
        StartupScope::System,
        xdg_enabled,
    )
    .expect("enabled desktop entry should parse");
    assert!(xdg_on.enabled);
    assert!(!xdg_on.requires_elevation);
    assert!(!xdg_on.verified_signature);
    assert!(xdg_on.impact_is_estimate);

    let plist_sample = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.example.syncagent</string>
  <key>ProgramArguments</key>
  <array>
    <string>/Applications/SyncAgent.app/Contents/MacOS/SyncAgent</string>
    <string>--background</string>
  </array>
  <key>Disabled</key>
  <true/>
</dict>
</plist>
"#;
    let plist_entry = parse_launchd_plist(
        Path::new("/Users/alice/Library/LaunchAgents/com.example.syncagent.plist"),
        StartupScope::User,
        plist_sample,
    )
    .expect("launchd plist should parse");
    assert_eq!(plist_entry.name, "com.example.syncagent");
    assert!(!plist_entry.enabled);
    assert!(!plist_entry.verified_signature);
    assert!(plist_entry.impact_is_estimate);
    assert_eq!(
        plist_entry.executable_path.as_deref(),
        Some(Path::new(
            "/Applications/SyncAgent.app/Contents/MacOS/SyncAgent"
        ))
    );

    let btm_sample = "\
========================
 Records for UID 501 : E5F12345-0000-0000-0000-000000000000
========================

 Items:

 #1:
                 UUID: 11111111-2222-3333-4444-555555555555
                 Name: Example Tray
       Developer Name: Example Corp
      Team Identifier: ABCDE12345
                 Type: app (0x2)
          Disposition: [enabled, allowed, visible, notified] (11)
           Identifier: com.example.tray
                  URL: file:///Applications/ExampleTray.app/

 #2:
                 UUID: 66666666-7777-8888-9999-000000000000
                 Name: Old Updater
       Developer Name: Legacy Vendor
                 Type: agent (0x8)
          Disposition: [disabled, allowed, visible, not notified] (1)
           Identifier: com.legacy.updater
                  URL: file:///Library/LaunchAgents/com.legacy.updater.plist
";
    let btm_entries = parse_btm_dump(btm_sample);
    assert_eq!(btm_entries.len(), 2);
    assert_eq!(btm_entries[0].name, "Example Tray");
    assert!(btm_entries[0].enabled);
    assert_eq!(
        btm_entries[0].declared_publisher.as_deref(),
        Some("Example Corp")
    );
    assert!(!btm_entries[0].verified_signature);
    assert!(btm_entries[0].impact_is_estimate);
    assert_eq!(btm_entries[1].name, "Old Updater");
    assert!(!btm_entries[1].enabled);
    assert!(!btm_entries[1].verified_signature);
    assert!(btm_entries[1].impact_is_estimate);
}

#[test]
fn test_parse_smartctl_and_ioreg_battery_helpers() {
    let smart_json = r#"{
  "device": { "name": "/dev/nvme0", "type": "nvme" },
  "model_name": "Example NVMe 1TB",
  "smart_status": { "passed": true },
  "temperature": { "current": 37 },
  "power_on_time": { "hours": 1420 },
  "nvme_smart_health_information_log": {
    "percentage_used": 6,
    "media_errors": 0
  }
}"#;
    let items = parse_smartctl_json(smart_json);
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].device_id, "/dev/nvme0");
    assert_eq!(items[0].model, "Example NVMe 1TB");
    assert!(items[0].healthy);
    assert_eq!(items[0].temperature_celsius, Some(37));
    assert_eq!(items[0].wear_percent_used, Some(6));
    assert_eq!(items[0].power_on_hours, Some(1420));
    assert_eq!(items[0].media_errors, Some(0));

    let ioreg_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<array>
  <dict>
    <key>CurrentCapacity</key><integer>75</integer>
    <key>MaxCapacity</key><integer>100</integer>
    <key>DesignCapacity</key><integer>5000</integer>
    <key>AppleRawMaxCapacity</key><integer>4500</integer>
    <key>CycleCount</key><integer>120</integer>
    <key>IsCharging</key><true/>
  </dict>
</array>
</plist>
"#;
    let bat = parse_ioreg_battery_plist(ioreg_plist).expect("battery plist should parse");
    assert!((bat.charge_percent - 75.0).abs() < 0.01);
    assert!(bat.is_charging);
    assert_eq!(bat.cycle_count, Some(120));
    assert_eq!(bat.design_capacity_mwh, Some(5000));
    assert_eq!(bat.full_charge_capacity_mwh, Some(4500));
    assert!((bat.health_percent.expect("health percent") - 90.0).abs() < 0.01);
}

#[test]
fn test_native_platform_list_processes_and_drives_do_not_panic() {
    let platform = native_platform();
    let procs = platform
        .processes
        .list_processes()
        .expect("list_processes should succeed on host");
    assert!(!procs.is_empty(), "expected at least one running process");
    assert!(procs.iter().any(|p| p.pid == std::process::id()));

    let drives = platform
        .hardware
        .list_drives()
        .expect("list_drives should succeed on host");
    assert!(!drives.is_empty(), "expected at least one mounted drive");
    assert!(drives.iter().any(|d| d.total_bytes > 0));
}

#[test]
fn test_process_control_rejects_critical_pid_before_os_call() {
    let platform = native_platform();
    let err1 = platform
        .processes
        .apply_control(4, "System", ProcessControlAction::Terminate)
        .expect_err("PID 4 must be rejected");
    assert!(matches!(err1, KraitError::SafetyViolation { .. }));

    let err2 = platform
        .processes
        .apply_control(1, "launchd", ProcessControlAction::Freeze)
        .expect_err("PID 1 must be rejected");
    assert!(matches!(err2, KraitError::SafetyViolation { .. }));
}

#[test]
fn test_trash_rejects_protected_path_before_os_call() {
    let platform = native_platform();
    let err_win = platform
        .trash
        .move_to_trash(Path::new(r"C:\Windows\System32"))
        .expect_err("System32 must be rejected");
    assert!(matches!(err_win, KraitError::SafetyViolation { .. }));

    let err_unix = platform
        .trash
        .move_to_trash(Path::new("/etc/passwd"))
        .expect_err("/etc/passwd must be rejected");
    assert!(matches!(err_unix, KraitError::SafetyViolation { .. }));
}

#[test]
fn test_parse_schtasks_xml_and_linux_battery_and_origin_helpers() {
    let schtasks_xml = r#"<?xml version="1.0" encoding="UTF-16"?>
<Tasks>
  <Task version="1.2">
    <RegistrationInfo>
      <Author>ExampleVendor</Author>
      <URI>\CustomUpdater</URI>
    </RegistrationInfo>
    <Triggers>
      <LogonTrigger>
        <Enabled>true</Enabled>
      </LogonTrigger>
    </Triggers>
    <Settings>
      <Enabled>false</Enabled>
    </Settings>
    <Actions>
      <Exec>
        <Command>"C:\Users\alice\Downloads\updater.exe"</Command>
        <Arguments>--silent</Arguments>
      </Exec>
    </Actions>
  </Task>
  <Task version="1.2">
    <RegistrationInfo>
      <URI>\Microsoft\Windows\SystemTask</URI>
    </RegistrationInfo>
    <Triggers>
      <BootTrigger><Enabled>true</Enabled></BootTrigger>
    </Triggers>
    <Actions>
      <Exec><Command>C:\Windows\System32\task.exe</Command></Exec>
    </Actions>
  </Task>
</Tasks>"#;

    let tasks = parse_schtasks_xml(schtasks_xml);
    assert_eq!(tasks.len(), 1);
    assert_eq!(tasks[0].name, "CustomUpdater");
    assert!(!tasks[0].enabled);
    assert!(!tasks[0].verified_signature);
    assert!(tasks[0].impact_is_estimate);
    assert_eq!(tasks[0].origin, StartupOrigin::UserTempOrDownloads);
    assert_eq!(
        extract_executable_path(&tasks[0].command).as_deref(),
        Some(Path::new(r"C:\Users\alice\Downloads\updater.exe"))
    );

    assert_eq!(
        classify_startup_origin(Some(Path::new(r"C:\Program Files\App\app.exe"))),
        StartupOrigin::StandardInstallDir
    );
    assert_eq!(
        classify_startup_origin(Some(Path::new("/usr/bin/helper"))),
        StartupOrigin::SystemLocation
    );
    assert_eq!(classify_startup_origin(None), StartupOrigin::Unknown);

    let bat = parse_linux_battery_sysfs(
        Some("82\n"),
        Some("Charging\n"),
        Some("145\n"),
        Some("45000000\n"),
        Some("50000000\n"),
        None,
        None,
        None,
    )
    .expect("linux battery should parse");
    assert!((bat.charge_percent - 82.0).abs() < 0.01);
    assert!(bat.is_charging);
    assert_eq!(bat.cycle_count, Some(145));
    assert_eq!(bat.full_charge_capacity_mwh, Some(45_000));
    assert_eq!(bat.design_capacity_mwh, Some(50_000));
    assert!((bat.health_percent.expect("health") - 90.0).abs() < 0.01);

    let encoded_btm = "\
 #1:
                 Name: Space App
                 Type: app (0x2)
          Disposition: [enabled, allowed] (3)
           Identifier: com.example.space
                  URL: file:///Applications/My%20Space%20App.app/
";
    let decoded = parse_btm_dump(encoded_btm);
    assert_eq!(decoded.len(), 1);
    assert_eq!(
        decoded[0].executable_path.as_deref(),
        Some(Path::new("/Applications/My Space App.app/"))
    );
}

#[test]
fn test_mock_platform_records_calls_and_enforces_safety() {
    let mock = MockPlatform::new();
    mock.configure(|s| {
        s.is_elevated = false;
        s.smart_requires_elevation = true;
        s.elevation_responses
            .push_back(ElevatedResponse::Smart { items: Vec::new() });
    });
    let bundle = mock.clone().into_bundle();

    assert!(matches!(
        bundle.hardware.query_smart(),
        Err(KraitError::ElevationRequired { .. })
    ));
    let resp = bundle
        .elevation
        .run_elevated(&ElevatedRequest::QuerySmart)
        .expect("queued mock response");
    assert!(matches!(resp, ElevatedResponse::Smart { .. }));

    assert!(matches!(
        bundle
            .processes
            .apply_control(0, "System Idle Process", ProcessControlAction::Terminate),
        Err(KraitError::SafetyViolation { .. })
    ));
    assert!(matches!(
        bundle
            .trash
            .move_to_trash(Path::new("/home/alice/.ssh/id_rsa")),
        Err(KraitError::SafetyViolation { .. })
    ));

    bundle
        .processes
        .apply_control(4242, "demo-worker", ProcessControlAction::Freeze)
        .expect("safe pid should succeed on mock");
    let snap = mock.snapshot();
    assert_eq!(snap.applied_controls.len(), 1);
    assert_eq!(snap.elevated_requests.len(), 1);
}

#[test]
fn test_native_hardware_battery_and_permissions_do_not_panic() {
    let platform = native_platform();
    let _battery = platform
        .hardware
        .query_battery()
        .expect("query_battery should not fail unexpectedly");
    if cfg!(any(target_os = "windows", target_os = "linux")) {
        assert_eq!(platform.permissions.has_macos_full_disk_access(), None);
    }
    let _entries = platform
        .startup
        .list_startup_entries()
        .expect("list_startup_entries should succeed");
    match platform.hardware.query_sleep_blockers() {
        Ok(_) | Err(KraitError::ElevationRequired { .. }) => {}
        Err(other) => panic!("unexpected sleep blocker error: {other:?}"),
    }
}

#[test]
fn test_startup_validation_rejects_traversal_symlinks_out_of_root_and_leading_dash() {
    let dir = tempfile::tempdir().expect("temp dir");
    let root = dir.path().join("autostart");
    let outside = dir.path().join("outside");
    let nested = root.join("nested");
    std::fs::create_dir_all(&nested).expect("create nested");
    std::fs::create_dir_all(&outside).expect("create outside");

    let good = root.join("app.desktop");
    std::fs::write(&good, "[Desktop Entry]\nHidden=true\n").expect("write good");
    assert!(
        validate_startup_file_in_roots(
            &good,
            &[root.as_path()],
            Some("desktop"),
            true,
            cfg!(windows)
        )
        .is_ok()
    );

    let traversal = root.join("..").join("outside").join("app.desktop");
    assert!(
        validate_startup_file_in_roots(
            &traversal,
            &[root.as_path()],
            Some("desktop"),
            true,
            cfg!(windows)
        )
        .is_err()
    );

    let out_of_root = outside.join("app.desktop");
    std::fs::write(&out_of_root, "x").expect("write outside");
    assert!(
        validate_startup_file_in_roots(
            &out_of_root,
            &[root.as_path()],
            Some("desktop"),
            true,
            cfg!(windows)
        )
        .is_err()
    );

    let nested_file = nested.join("app.desktop");
    assert!(
        validate_startup_file_in_roots(
            &nested_file,
            &[root.as_path()],
            Some("desktop"),
            true,
            cfg!(windows)
        )
        .is_err()
    );

    let dash_file = root.join("-evil.desktop");
    assert!(
        validate_startup_file_in_roots(
            &dash_file,
            &[root.as_path()],
            Some("desktop"),
            true,
            cfg!(windows)
        )
        .is_err()
    );

    let wrong_ext = root.join("app.plist");
    assert!(
        validate_startup_file_in_roots(
            &wrong_ext,
            &[root.as_path()],
            Some("desktop"),
            true,
            cfg!(windows)
        )
        .is_err()
    );

    #[cfg(unix)]
    {
        let link = root.join("link.desktop");
        std::os::unix::fs::symlink(&out_of_root, &link).expect("create symlink");
        assert!(
            validate_startup_file_in_roots(&link, &[root.as_path()], Some("desktop"), true, false)
                .is_err()
        );
    }

    assert!(validate_startup_label("com.example.agent").is_ok());
    assert!(validate_startup_label("-force").is_err());
    assert!(validate_startup_label("../escape").is_err());
    assert!(validate_startup_label("bad/name").is_err());

    assert!(validate_systemd_unit_name("backup.service").is_ok());
    assert!(validate_systemd_unit_name("backup.timer").is_ok());
    assert!(validate_systemd_unit_name("--root").is_err());
    assert!(validate_systemd_unit_name("foo/bar.service").is_err());
    assert!(validate_systemd_unit_name("not-a-unit").is_err());

    assert!(validate_scheduled_task_uri(r"\Vendor\Updater").is_ok());
    assert!(validate_scheduled_task_uri("-delete").is_err());
    assert!(validate_scheduled_task_uri(r"\..\evil").is_err());
    assert!(validate_scheduled_task_uri("relative").is_err());

    // Ensure native startup backend rejects out-of-root startup_folder mutation on Windows.
    if cfg!(windows) {
        let bad_entry = StartupEntry {
            id: "folder:user:evil".to_string(),
            name: "evil.lnk".to_string(),
            command: out_of_root.to_string_lossy().into_owned(),
            executable_path: Some(out_of_root.clone()),
            declared_publisher: None,
            verified_signature: false,
            signature_status: krait_common::security::SignatureStatus::Unknown,
            origin: StartupOrigin::Unknown,
            impact: StartupImpact::High,
            impact_is_estimate: true,
            scope: StartupScope::User,
            source_kind: "startup_folder".to_string(),
            source_location: out_of_root.to_string_lossy().into_owned(),
            enabled: true,
            requires_elevation: false,
        };
        assert!(matches!(
            native_platform()
                .startup
                .set_startup_enabled(&bad_entry, false),
            Err(KraitError::InvalidInput(_))
        ));
    }
}

#[test]
fn test_xdg_minimal_override_shadows_system_entry_and_reenable_clears_gnome_flag() {
    let sys_raw = "\
[Desktop Entry]
Type=Application
Name=System Helper
Exec=/usr/bin/sys-helper
";
    let user_override_raw = "\
[Desktop Entry]
Hidden = true
";
    let sys_entry = parse_xdg_desktop_entry(
        Path::new("/etc/xdg/autostart/sys-helper.desktop"),
        StartupScope::System,
        sys_raw,
    )
    .expect("system entry parses");
    let user_override = parse_xdg_desktop_entry(
        Path::new("/home/alice/.config/autostart/sys-helper.desktop"),
        StartupScope::User,
        user_override_raw,
    )
    .expect("minimal Hidden=true override must not be dropped");
    assert!(!user_override.enabled);

    let merged = merge_xdg_desktop_entries(vec![sys_entry], vec![user_override]);
    assert_eq!(merged.len(), 1);
    assert_eq!(merged[0].name, "System Helper");
    assert_eq!(merged[0].command, "/usr/bin/sys-helper");
    assert!(!merged[0].enabled);
    assert!(!merged[0].requires_elevation);

    let disabled_gnome = "\
[Desktop Entry]
Name=Gnome Tool
Exec=/usr/bin/gnome-tool
Hidden = true
X-GNOME-Autostart-enabled = false
";
    let reenabled = update_xdg_desktop_enabled(disabled_gnome, true);
    let reparsed = parse_xdg_desktop_entry(
        Path::new("/home/alice/.config/autostart/gnome-tool.desktop"),
        StartupScope::User,
        &reenabled,
    )
    .expect("reenabled entry parses");
    assert!(reparsed.enabled);
    assert!(reenabled.contains("Hidden=false"));
    assert!(reenabled.contains("X-GNOME-Autostart-enabled=true"));
}

#[test]
fn test_honest_smart_and_nvme_and_windows_cmd_decoding() {
    let missing_status_json = r#"{
  "device": { "name": "/dev/sda", "type": "sat" },
  "model_name": "USB Bridge Drive",
  "temperature": { "current": 33 }
}"#;
    assert!(
        parse_smartctl_json(missing_status_json).is_empty(),
        "missing smart_status.passed must not report healthy: false"
    );

    assert!(parse_nvme_health_log(&[]).is_none());
    assert!(parse_nvme_health_log(&[0u8; 100]).is_none());

    let mut nvme_buf = vec![0u8; 168];
    nvme_buf[0] = 0; // no critical warning
    nvme_buf[1] = 0x39; // 313 K = 40 C
    nvme_buf[2] = 0x01;
    nvme_buf[5] = 12; // 12% used
    nvme_buf[128] = 100; // 100 power-on hours
    nvme_buf[160] = 2; // 2 media errors
    let parsed_nvme = parse_nvme_health_log(&nvme_buf).expect("valid 168-byte NVMe log");
    assert!(parsed_nvme.healthy);
    assert_eq!(parsed_nvme.temperature_celsius, Some(40));
    assert_eq!(parsed_nvme.wear_percent_used, Some(12));
    assert_eq!(parsed_nvme.power_on_hours, Some(100));
    assert_eq!(parsed_nvme.media_errors, Some(2));

    let sample_xml = "<Tasks><Task/></Tasks>";
    let mut utf16le_bom = vec![0xFF, 0xFE];
    for unit in sample_xml.encode_utf16() {
        utf16le_bom.extend_from_slice(&unit.to_le_bytes());
    }
    assert_eq!(decode_windows_cmd_output(&utf16le_bom), sample_xml);

    let mut utf16le_nobom = Vec::new();
    for unit in sample_xml.encode_utf16() {
        utf16le_nobom.extend_from_slice(&unit.to_le_bytes());
    }
    assert_eq!(decode_windows_cmd_output(&utf16le_nobom), sample_xml);

    let mut utf8_bom = vec![0xEF, 0xBB, 0xBF];
    utf8_bom.extend_from_slice(sample_xml.as_bytes());
    assert_eq!(decode_windows_cmd_output(&utf8_bom), sample_xml);
}

#[test]
fn test_parse_ata_smart_return_status() {
    assert_eq!(
        parse_ata_smart_return_status(&[0, 0, 0, 0x4F, 0xC2, 0, 0x50, 0]),
        Some(true)
    );
    assert_eq!(
        parse_ata_smart_return_status(&[0, 0, 0, 0xF4, 0x2C, 0, 0x50, 0]),
        Some(false)
    );
    // Unchanged input task file (Status still holds command byte 0xB0 with BSY bit set).
    assert_eq!(
        parse_ata_smart_return_status(&[0xDA, 0, 0, 0x4F, 0xC2, 0, 0xB0, 0]),
        None
    );
    // ERR bit set (0x01) even when cylinder bytes still read 0x4F/0xC2.
    assert_eq!(
        parse_ata_smart_return_status(&[0, 0, 0, 0x4F, 0xC2, 0, 0x51, 0]),
        None
    );
    // DF bit set (0x20).
    assert_eq!(
        parse_ata_smart_return_status(&[0, 0, 0, 0x4F, 0xC2, 0, 0x70, 0]),
        None
    );
    assert!(parse_ata_smart_return_status(&[0, 0, 0, 0x4F, 0xC2, 0, 0xD0, 0]).is_none());
}

#[test]
fn test_launchd_global_agents_use_user_scope_and_gui_domain() {
    let plist_sample = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.example.global</string>
  <key>ProgramArguments</key>
  <array>
    <string>/Applications/Global.app/Contents/MacOS/Global</string>
  </array>
</dict>
</plist>
"#;
    let global_agent = parse_launchd_plist(
        Path::new("/Library/LaunchAgents/com.example.global.plist"),
        StartupScope::System,
        plist_sample,
    )
    .expect("global LaunchAgent plist parses");
    assert_eq!(global_agent.scope, StartupScope::User);
    assert_eq!(global_agent.source_kind, "launchd_agent");
    assert!(!global_agent.requires_elevation);
    assert_eq!(global_agent.id, "launchd:user:com.example.global");
    assert_eq!(
        launchd_domain_for_entry(&global_agent.source_kind, global_agent.scope, 501)
            .expect("global agent domain"),
        "gui/501"
    );

    let daemon = parse_launchd_plist(
        Path::new("/Library/LaunchDaemons/com.example.daemon.plist"),
        StartupScope::System,
        plist_sample,
    )
    .expect("LaunchDaemon plist parses");
    assert_eq!(daemon.scope, StartupScope::System);
    assert_eq!(daemon.source_kind, "launchd_daemon");
    assert!(daemon.requires_elevation);
    assert_eq!(daemon.id, "launchd:system:com.example.global");
    assert_eq!(
        launchd_domain_for_entry(&daemon.source_kind, daemon.scope, 501).expect("daemon domain"),
        "system"
    );

    assert!(launchd_domain_for_entry("launchd_agent", StartupScope::System, 501).is_err());
    assert!(launchd_domain_for_entry("launchd_daemon", StartupScope::User, 501).is_err());
}

#[test]
fn test_startup_validation_rejects_ntfs_ads_colon() {
    let dir = tempfile::tempdir().expect("temp dir");
    let root = dir.path().join("startup");
    std::fs::create_dir_all(&root).expect("create root");
    let ads_path = root.join("app.lnk:evil");
    assert!(
        validate_startup_file_in_roots(&ads_path, &[root.as_path()], None, true, cfg!(windows))
            .is_err()
    );
}

#[test]
fn test_parse_codesign_and_linux_pkg_and_proc_maps() {
    let valid_codesign_stderr = "\
/Applications/Acme.app: valid on disk
/Applications/Acme.app: satisfies its Designated Requirement
Authority=Developer ID Application: Acme Corp (ABCDE12345)
Authority=Developer ID Certification Authority
Authority=Apple Root CA
";
    assert_eq!(
        parse_codesign_output(true, "", valid_codesign_stderr),
        SignatureStatus::Verified {
            publisher: Some("Developer ID Application: Acme Corp (ABCDE12345)".to_string()),
            authority: "Apple Root CA".to_string(),
        }
    );

    let adhoc_codesign_stderr = "\
/tmp/tool: valid on disk
Signature=adhoc
";
    assert_eq!(
        parse_codesign_output(true, "", adhoc_codesign_stderr),
        SignatureStatus::Unsigned
    );

    assert_eq!(
        parse_codesign_output(false, "", "/tmp/raw: code object is not signed at all\n"),
        SignatureStatus::Unsigned
    );

    match parse_codesign_output(
        false,
        "",
        "/tmp/bad.app: invalid signature (code or signature have been modified)\n",
    ) {
        SignatureStatus::InvalidOrTampered { reason } => {
            assert!(reason.to_ascii_lowercase().contains("invalid signature"));
        }
        other => panic!("expected InvalidOrTampered, got {other:?}"),
    }

    match parse_codesign_output(
        false,
        "",
        "/tmp/sealed.app: a sealed resource is missing or invalid\n",
    ) {
        SignatureStatus::InvalidOrTampered { reason } => {
            assert!(reason.to_ascii_lowercase().contains("sealed resource"));
        }
        other => panic!("expected InvalidOrTampered, got {other:?}"),
    }

    assert_eq!(
        parse_codesign_output(false, "", "unexpected tool output"),
        SignatureStatus::Unknown
    );

    // Linux package integrity parsing.
    assert_eq!(
        parse_linux_pkg_verify("dpkg", "coreutils", "", true),
        SignatureStatus::Verified {
            publisher: Some("coreutils".to_string()),
            authority: "dpkg".to_string(),
        }
    );
    match parse_linux_pkg_verify("dpkg", "coreutils", "??5??????   /usr/bin/ls\n", false) {
        SignatureStatus::InvalidOrTampered { reason } => {
            assert!(reason.contains("/usr/bin/ls"));
        }
        other => panic!("expected InvalidOrTampered for dpkg digest mismatch, got {other:?}"),
    }
    match parse_linux_pkg_verify("rpm", "coreutils", "S.5....T.  /usr/bin/ls\n", false) {
        SignatureStatus::InvalidOrTampered { reason } => {
            assert!(reason.contains("/usr/bin/ls"));
        }
        other => panic!("expected InvalidOrTampered for rpm digest mismatch, got {other:?}"),
    }
    match parse_linux_pkg_verify(
        "pacman",
        "coreutils",
        "warning: coreutils: /usr/bin/ls (MODIFIED)\n",
        false,
    ) {
        SignatureStatus::InvalidOrTampered { reason } => {
            assert!(reason.contains("MODIFIED"));
        }
        other => panic!("expected InvalidOrTampered for pacman MODIFIED, got {other:?}"),
    }
    assert_eq!(
        parse_linux_pkg_verify(
            "pacman",
            "coreutils",
            "coreutils: 120 total files, 0 altered files\n",
            true
        ),
        SignatureStatus::Verified {
            publisher: Some("coreutils".to_string()),
            authority: "pacman".to_string(),
        }
    );
    assert_eq!(
        parse_linux_pkg_verify(
            "dpkg",
            "",
            "dpkg-query: no path found matching pattern",
            false
        ),
        SignatureStatus::Unsigned
    );

    // Linux /proc/<pid>/maps readable region extraction.
    let maps = "\
00400000-00401000 r--p 00000000 08:01 100 /usr/bin/demo
00401000-00403000 r-xp 00001000 08:01 100 /usr/bin/demo
00403000-00404000 ---p 00003000 08:01 100 /usr/bin/demo
00404000-00406000 rw-p 00004000 00:00 0
00406000-00406000 rw-p 00000000 00:00 0
7ffd00000000-7ffd00004000 r--p 00000000 00:00 0 [vvar]
7ffd00004000-7ffd00006000 r-xp 00000000 00:00 0 [vdso]
ffffffffff600000-ffffffffff601000 --xp 00000000 00:00 0 [vsyscall]
7ffd00010000-7ffd00011000 r-xp 00000000 00:00 0 [vsyscall]
";
    let regions = parse_proc_maps_readable_regions(maps);
    assert_eq!(
        regions,
        vec![
            (0x0040_0000, 0x1000),
            (0x0040_1000, 0x2000),
            (0x0040_4000, 0x2000),
        ]
    );
}

#[test]
fn test_native_signature_verification_on_windows_system_binary_and_unsigned_temp_file() {
    let platform = native_platform();
    let tmp_base = env!("CARGO_TARGET_TMPDIR");
    std::fs::create_dir_all(tmp_base).expect("create CARGO_TARGET_TMPDIR");
    let dir = tempfile::Builder::new()
        .prefix("krait-sig-")
        .tempdir_in(tmp_base)
        .expect("tempdir in CARGO_TARGET_TMPDIR");
    let unsigned_path = dir.path().join("unsigned-sample.exe");
    std::fs::write(&unsigned_path, b"MZ-synthetic-unsigned-fixture").expect("write unsigned");

    let unsigned_status = platform
        .signatures
        .verify_file_signature(&unsigned_path)
        .expect("unsigned check should succeed");
    assert_eq!(unsigned_status, SignatureStatus::Unsigned);

    #[cfg(windows)]
    {
        let cmd_path = Path::new(r"C:\Windows\System32\cmd.exe");
        let cmd_status = platform
            .signatures
            .verify_file_signature(cmd_path)
            .expect("cmd.exe signature check should succeed");
        match cmd_status {
            SignatureStatus::Verified {
                publisher,
                authority,
            } => {
                assert!(!authority.is_empty());
                assert!(
                    publisher
                        .as_deref()
                        .is_some_and(|p| p.to_ascii_lowercase().contains("microsoft")),
                    "expected Microsoft publisher for cmd.exe, got {publisher:?}"
                );
            }
            other => panic!("expected Verified for C:\\Windows\\System32\\cmd.exe, got {other:?}"),
        }
    }

    assert!(matches!(
        platform
            .signatures
            .verify_file_signature(&dir.path().join("does-not-exist.exe")),
        Err(KraitError::NotFound(_))
    ));
}

#[test]
fn test_native_secret_protection_roundtrip() {
    let platform = native_platform();
    let plaintext: [u8; 32] = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc,
        0xfe, 0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe, 0x42, 0x99, 0x11, 0x22, 0x33, 0x44,
        0x55, 0x66,
    ];
    let ciphertext = platform
        .secrets
        .protect_secret(&plaintext)
        .expect("protect_secret should succeed");
    #[cfg(windows)]
    assert_ne!(
        ciphertext.as_slice(),
        plaintext.as_slice(),
        "DPAPI ciphertext must differ from plaintext"
    );
    let recovered = platform
        .secrets
        .unprotect_secret(&ciphertext)
        .expect("unprotect_secret should succeed");
    assert_eq!(recovered.as_slice(), plaintext.as_slice());
}

#[test]
fn test_native_memory_backend_reads_own_process_with_bounds_and_rejects_pid_zero() {
    let platform = native_platform();
    let err = platform
        .memory
        .read_process_memory_regions(0, 64 * 1024, 64 * 1024)
        .expect_err("pid 0 must be rejected");
    assert!(matches!(err, KraitError::InvalidInput(_)));

    let max_region = 16 * 1024;
    let max_total = 64 * 1024;
    let chunks = platform
        .memory
        .read_process_memory_regions(std::process::id(), max_region, max_total)
        .expect("reading own process memory should succeed");
    assert!(!chunks.is_empty(), "expected readable memory chunks");
    let total_bytes: usize = chunks.iter().map(|c| c.bytes.len()).sum();
    assert!(total_bytes > 0);
    assert!(total_bytes <= max_total);
    assert!(chunks.iter().all(|c| c.bytes.len() <= max_region));
}

#[test]
fn test_classify_wintrust_status_maps_locked_unsigned_and_tamper_codes() {
    const ERROR_SHARING_VIOLATION_HRESULT: i32 = 0x8007_0020_u32 as i32;
    const ERROR_ACCESS_DENIED_HRESULT: i32 = 0x8007_0005_u32 as i32;
    const CRYPT_E_REVOCATION_OFFLINE: i32 = 0x8009_2013_u32 as i32;
    const CRYPT_E_FILE_ERROR: i32 = 0x8009_2003_u32 as i32;
    const TRUST_E_PROVIDER_UNKNOWN: i32 = 0x800B_0001_u32 as i32;
    const TRUST_E_SUBJECT_FORM_UNKNOWN: i32 = 0x800B_0003_u32 as i32;
    const TRUST_E_SUBJECT_NOT_TRUSTED: i32 = 0x800B_0004_u32 as i32;
    const TRUST_E_NOSIGNATURE: i32 = 0x800B_0100_u32 as i32;
    const TRUST_E_BAD_DIGEST: i32 = 0x8009_6010_u32 as i32;
    const TRUST_E_EXPLICIT_DISTRUST: i32 = 0x800B_0111_u32 as i32;
    const CERT_E_REVOKED: i32 = 0x800B_010C_u32 as i32;
    const CERT_E_UNTRUSTEDROOT: i32 = 0x800B_0109_u32 as i32;
    const CRYPT_E_SECURITY_SETTINGS: i32 = 0x8009_2026_u32 as i32;
    const TRUST_E_TIME_STAMP: i32 = 0x8009_6005_u32 as i32;
    const CERT_E_EXPIRED: i32 = 0x800B_0101_u32 as i32;
    const CERT_E_CHAINING: i32 = 0x800B_010A_u32 as i32;
    const TRUST_E_COUNTER_SIGNER: i32 = 0x8009_6003_u32 as i32;

    assert_eq!(
        classify_wintrust_status(ERROR_SHARING_VIOLATION_HRESULT),
        SignatureStatus::Unknown
    );
    assert_eq!(
        classify_wintrust_status(ERROR_ACCESS_DENIED_HRESULT),
        SignatureStatus::Unknown
    );
    assert_eq!(
        classify_wintrust_status(CRYPT_E_REVOCATION_OFFLINE),
        SignatureStatus::Unknown
    );
    assert_eq!(
        classify_wintrust_status(CRYPT_E_FILE_ERROR),
        SignatureStatus::Unknown
    );
    assert_eq!(
        classify_wintrust_status(TRUST_E_PROVIDER_UNKNOWN),
        SignatureStatus::Unknown
    );
    assert_eq!(
        classify_wintrust_status(TRUST_E_SUBJECT_FORM_UNKNOWN),
        SignatureStatus::Unsigned
    );
    assert_eq!(
        classify_wintrust_status(TRUST_E_NOSIGNATURE),
        SignatureStatus::Unsigned
    );

    let tamper_cases = [
        (TRUST_E_BAD_DIGEST, "TRUST_E_BAD_DIGEST"),
        (TRUST_E_EXPLICIT_DISTRUST, "TRUST_E_EXPLICIT_DISTRUST"),
        (TRUST_E_SUBJECT_NOT_TRUSTED, "TRUST_E_SUBJECT_NOT_TRUSTED"),
        (CERT_E_REVOKED, "CERT_E_REVOKED"),
        (CERT_E_UNTRUSTEDROOT, "CERT_E_UNTRUSTEDROOT"),
        (CRYPT_E_SECURITY_SETTINGS, "CRYPT_E_SECURITY_SETTINGS"),
        (TRUST_E_TIME_STAMP, "TRUST_E_TIME_STAMP"),
        (CERT_E_EXPIRED, "CERT_E_EXPIRED"),
        (CERT_E_CHAINING, "CERT_E_CHAINING"),
        (TRUST_E_COUNTER_SIGNER, "TRUST_E_COUNTER_SIGNER"),
    ];
    for (code, expected_name) in tamper_cases {
        match classify_wintrust_status(code) {
            SignatureStatus::InvalidOrTampered { reason } => {
                assert!(
                    reason.contains(expected_name),
                    "expected {expected_name} in reason {reason:?}"
                );
            }
            other => panic!("expected InvalidOrTampered for {expected_name}, got {other:?}"),
        }
    }

    match classify_wintrust_status(0x800B_9999_u32 as i32) {
        SignatureStatus::InvalidOrTampered { reason } => {
            assert!(reason.contains("0x800b9999"), "unexpected reason: {reason}");
        }
        other => panic!("expected InvalidOrTampered for unknown code, got {other:?}"),
    }
}

#[cfg(windows)]
#[test]
fn test_windows_exclusively_locked_file_never_reports_invalid_or_tampered() {
    use std::io::Write;
    use std::os::windows::fs::OpenOptionsExt;

    let tmp_base = env!("CARGO_TARGET_TMPDIR");
    std::fs::create_dir_all(tmp_base).expect("create CARGO_TARGET_TMPDIR");
    let dir = tempfile::Builder::new()
        .prefix("krait-locked-sig-")
        .tempdir_in(tmp_base)
        .expect("tempdir in CARGO_TARGET_TMPDIR");
    let locked_path = dir.path().join("locked.exe");

    let mut locked_handle = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .share_mode(0)
        .open(&locked_path)
        .expect("open exclusively locked file");
    locked_handle
        .write_all(b"MZ-synthetic-exclusively-locked-fixture")
        .expect("write locked fixture");
    locked_handle.flush().expect("flush locked fixture");

    let platform = native_platform();
    let status = platform
        .signatures
        .verify_file_signature(&locked_path)
        .expect("verify_file_signature should not fail on locked file");
    assert_eq!(
        status,
        SignatureStatus::Unknown,
        "exclusively locked file must map to Unknown, never InvalidOrTampered"
    );

    drop(locked_handle);
}

#[test]
fn test_hosts_parser_detects_security_domain_hijack_and_preserves_localhost_on_repair() {
    assert_eq!(WINDOWS_SERVICE_NAME, "KraitGuard");
    assert_eq!(MACOS_LAUNCHD_LABEL, "io.github.krl76.kraitd");
    assert_eq!(LINUX_SYSTEMD_UNIT, "kraitd.service");

    let hosts = "\
# System hosts comment
127.0.0.1 localhost
::1 localhost
192.168.1.50 dev.internal
0.0.0.0 virustotal.com
127.0.0.1 windowsupdate.com # injected
";

    let findings = parse_hosts_tampering(hosts);
    assert_eq!(findings.len(), 2);

    let vt = findings
        .iter()
        .find(|f| f.target.contains("virustotal.com"))
        .expect("virustotal.com hijack should be flagged");
    assert_eq!(vt.kind, TamperKind::HostsHijack);
    assert_eq!(vt.severity, TamperSeverity::Critical);
    assert!(vt.repairable);
    assert_eq!(vt.summary.key, "tamper.hosts_hijack");
    assert_eq!(
        vt.summary.params.get("domain").map(String::as_str),
        Some("virustotal.com")
    );
    assert_eq!(
        vt.summary.params.get("ip").map(String::as_str),
        Some("0.0.0.0")
    );

    let wu = findings
        .iter()
        .find(|f| f.target.contains("windowsupdate.com"))
        .expect("windowsupdate.com hijack should be flagged");
    assert_eq!(wu.kind, TamperKind::HostsHijack);
    assert!(wu.repairable);

    // Repair removes ONLY the matching hijacked line while preserving comments, localhost, and custom entries.
    let (after_vt, removed_vt) = remove_hosts_hijack_line(hosts, &vt.target);
    assert!(removed_vt);
    assert!(!after_vt.contains("virustotal.com"));
    assert!(after_vt.contains("# System hosts comment"));
    assert!(after_vt.contains("127.0.0.1 localhost"));
    assert!(after_vt.contains("::1 localhost"));
    assert!(after_vt.contains("192.168.1.50 dev.internal"));
    assert!(after_vt.contains("127.0.0.1 windowsupdate.com"));

    let (after_wu, removed_wu) = remove_hosts_hijack_line(&after_vt, &wu.target);
    assert!(removed_wu);
    assert!(!after_wu.contains("windowsupdate.com"));
    assert!(after_wu.contains("127.0.0.1 localhost"));
    assert!(after_wu.contains("::1 localhost"));
    assert!(after_wu.contains("192.168.1.50 dev.internal"));

    // Attempting to remove localhost or unrelated user lines MUST be refused.
    let (unchanged_localhost, removed_localhost) =
        remove_hosts_hijack_line(&after_wu, "127.0.0.1 localhost");
    assert!(!removed_localhost);
    assert_eq!(unchanged_localhost, after_wu);

    let (unchanged_v6, removed_v6) = remove_hosts_hijack_line(&after_wu, "::1 localhost");
    assert!(!removed_v6);
    assert_eq!(unchanged_v6, after_wu);

    let (unchanged_custom, removed_custom) =
        remove_hosts_hijack_line(&after_wu, "192.168.1.50 dev.internal");
    assert!(!removed_custom);
    assert_eq!(unchanged_custom, after_wu);
}

#[test]
fn test_defender_spctl_csrutil_and_ld_preload_parsers() {
    let defender_entries = vec![
        ("Paths".to_string(), r"C:\".to_string()),
        (
            "Paths".to_string(),
            r"C:\Users\alice\AppData\Local\Temp".to_string(),
        ),
        (
            "Paths".to_string(),
            r"C:\Dev\my-safe-workspace\target".to_string(),
        ),
        ("Extensions".to_string(), ".exe".to_string()),
        ("Extensions".to_string(), ".log".to_string()),
    ];
    let def_findings = parse_defender_exclusions(&defender_entries);
    assert_eq!(def_findings.len(), 3);
    assert!(def_findings.iter().all(|f| {
        f.kind == TamperKind::DefenderExclusion
            && f.repairable
            && f.summary.key == "tamper.defender_exclusion"
    }));
    assert!(def_findings.iter().any(|f| f.target == r"C:\"));
    assert!(
        def_findings
            .iter()
            .any(|f| f.target == r"C:\Users\alice\AppData\Local\Temp")
    );
    assert!(def_findings.iter().any(|f| f.target == ".exe"));

    let mac_disabled = parse_spctl_and_csrutil(
        Some("assessments disabled\n"),
        Some("System Integrity Protection status: disabled.\n"),
    );
    assert_eq!(mac_disabled.len(), 2);
    let gk = mac_disabled
        .iter()
        .find(|f| f.kind == TamperKind::GatekeeperDisabled)
        .expect("Gatekeeper disabled finding expected");
    assert_eq!(gk.severity, TamperSeverity::Critical);
    assert!(!gk.repairable);
    assert_eq!(gk.summary.key, "tamper.gatekeeper_disabled");

    let sip = mac_disabled
        .iter()
        .find(|f| f.kind == TamperKind::SipDisabled)
        .expect("SIP disabled finding expected");
    assert_eq!(sip.severity, TamperSeverity::Critical);
    assert!(!sip.repairable);
    assert_eq!(sip.summary.key, "tamper.sip_disabled");

    let mac_enabled = parse_spctl_and_csrutil(
        Some("assessments enabled\n"),
        Some("System Integrity Protection status: enabled.\n"),
    );
    assert!(mac_enabled.is_empty());

    let ld_preload = "\
# comment line
/usr/local/lib/libevil_hook.so
/tmp/inject.so
";
    let ld_findings = parse_ld_so_preload(ld_preload);
    assert_eq!(ld_findings.len(), 2);
    assert_eq!(ld_findings[0].kind, TamperKind::LdSoPreload);
    assert_eq!(ld_findings[0].severity, TamperSeverity::Critical);
    assert!(ld_findings[0].repairable);
    assert_eq!(ld_findings[0].target, "/usr/local/lib/libevil_hook.so");
    assert_eq!(ld_findings[0].summary.key, "tamper.ld_so_preload");
    assert_eq!(
        ld_findings[0]
            .summary
            .params
            .get("target")
            .map(String::as_str),
        Some("/usr/local/lib/libevil_hook.so")
    );
    assert_eq!(ld_findings[1].target, "/tmp/inject.so");
}

#[test]
fn test_nvidia_smi_csv_parser_handles_malformed_and_valid_rows() {
    let raw = "\
name, utilization.gpu [%], memory.used [MiB], memory.total [MiB], temperature.gpu
NVIDIA GeForce RTX 4080, 67, 4096, 16384, 64
NVIDIA GeForce RTX 3060, [N/A], 512, 12288, [Not Supported]
malformed line without enough columns
garbage, nope, bad, invalid, text
NVIDIA RTX A2000, 12 %, 1024 MiB, 6144 MiB, 49 C
";
    let gpus = parse_nvidia_smi_csv(raw);
    assert_eq!(gpus.len(), 3);

    assert_eq!(gpus[0].name, "NVIDIA GeForce RTX 4080");
    assert_eq!(gpus[0].vendor, "NVIDIA");
    assert_eq!(gpus[0].utilization_percent, Some(67.0));
    assert_eq!(gpus[0].memory_used_bytes, Some(4096 * 1024 * 1024));
    assert_eq!(gpus[0].memory_total_bytes, Some(16384 * 1024 * 1024));
    assert_eq!(gpus[0].temperature_celsius, Some(64));

    assert_eq!(gpus[1].name, "NVIDIA GeForce RTX 3060");
    assert_eq!(gpus[1].utilization_percent, None);
    assert_eq!(gpus[1].memory_used_bytes, Some(512 * 1024 * 1024));
    assert_eq!(gpus[1].memory_total_bytes, Some(12288 * 1024 * 1024));
    assert_eq!(gpus[1].temperature_celsius, None);

    assert_eq!(gpus[2].name, "NVIDIA RTX A2000");
    assert_eq!(gpus[2].utilization_percent, Some(12.0));
    assert_eq!(gpus[2].memory_used_bytes, Some(1024 * 1024 * 1024));
    assert_eq!(gpus[2].memory_total_bytes, Some(6144 * 1024 * 1024));
    assert_eq!(gpus[2].temperature_celsius, Some(49));

    assert!(parse_nvidia_smi_csv("").is_empty());
    assert!(
        parse_nvidia_smi_csv("NVIDIA-SMI has failed because it couldn't communicate").is_empty()
    );
}

#[test]
fn test_mock_platform_wave3a_backends_roundtrip() {
    let mock = MockPlatform::new();
    let sample_finding = TamperFinding {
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
    mock.configure(|s| {
        s.user_idle_secs = 185;
        s.gpus = vec![GpuMetrics {
            name: "Mock GPU".to_string(),
            vendor: "NVIDIA".to_string(),
            utilization_percent: Some(72.5),
            memory_used_bytes: Some(2 * 1024 * 1024 * 1024),
            memory_total_bytes: Some(8 * 1024 * 1024 * 1024),
            temperature_celsius: Some(61),
        }];
        s.tamper_findings = vec![sample_finding.clone()];
        s.tamper_repair_requires_elevation = true;
        s.service_requires_elevation = true;
        s.is_elevated = false;
    });
    let bundle = mock.clone().into_bundle();

    // Idle & GPU
    assert_eq!(bundle.idle.user_idle_secs().expect("idle secs"), 185);
    let gpus = bundle.gpu.query_gpus().expect("query gpus");
    assert_eq!(gpus.len(), 1);
    assert_eq!(gpus[0].name, "Mock GPU");

    // Tamper audit & elevation-gated repair
    let audited = bundle.tamper.audit_tampering().expect("audit tampering");
    assert_eq!(audited.len(), 1);
    assert!(matches!(
        bundle
            .tamper
            .repair_tampering(TamperKind::HostsHijack, "0.0.0.0 virustotal.com"),
        Err(KraitError::ElevationRequired { .. })
    ));

    // Service status & elevation-gated install
    assert_eq!(
        bundle.service.service_status().expect("service status"),
        (false, false)
    );
    assert!(matches!(
        bundle
            .service
            .install_and_start_service(Path::new("/opt/krait/kraitd")),
        Err(KraitError::ElevationRequired { .. })
    ));

    // Elevate and verify repair + service install/uninstall transitions
    mock.configure(|s| s.is_elevated = true);

    let repair_res = bundle
        .tamper
        .repair_tampering(TamperKind::HostsHijack, "0.0.0.0 virustotal.com")
        .expect("elevated repair should succeed");
    assert!(repair_res.repaired);
    assert_eq!(repair_res.detail.key, "tamper.repaired_hosts_line");
    assert!(
        bundle
            .tamper
            .audit_tampering()
            .expect("audit after repair")
            .is_empty()
    );

    bundle
        .service
        .install_and_start_service(Path::new("/opt/krait/kraitd"))
        .expect("elevated install should succeed");
    assert_eq!(
        bundle
            .service
            .service_status()
            .expect("status after install"),
        (true, true)
    );
    assert_eq!(
        mock.snapshot().service_installed_binary.as_deref(),
        Some(Path::new("/opt/krait/kraitd"))
    );

    bundle
        .service
        .stop_and_uninstall_service()
        .expect("elevated uninstall should succeed");
    assert_eq!(
        bundle
            .service
            .service_status()
            .expect("status after uninstall"),
        (false, false)
    );
    assert!(mock.snapshot().service_installed_binary.is_none());
}

#[test]
fn test_wave3a_auxiliary_parsers_service_manifest_validation_and_native_smoke() {
    // Co-located localhost + hijack line preserves localhost while removing only the hijack.
    let colocated = "127.0.0.1 localhost virustotal.com\n";
    let (cleaned, removed) = remove_hosts_hijack_line(colocated, "127.0.0.1 virustotal.com");
    assert!(removed);
    assert_eq!(cleaned, "127.0.0.1 localhost\n");

    // ld.so.preload targeted removal preserves comments and other entries.
    let preload = "# comment\n/tmp/a.so\n/tmp/b.so\n";
    let (after_ld, ld_removed) = remove_ld_so_preload_entry(preload, "/tmp/a.so");
    assert!(ld_removed);
    assert_eq!(after_ld, "# comment\n/tmp/b.so\n");
    assert!(!remove_ld_so_preload_entry(preload, "/tmp/missing.so").1);

    // Idle parsers for macOS and Linux.
    assert_eq!(
        parse_ioreg_hid_idle_secs("      \"HIDIdleTime\" = 145000000000\n"),
        Some(145)
    );
    assert_eq!(parse_xprintidle_ms("62500\n"), Some(62));
    assert_eq!(parse_gnome_idle_ms("(uint64 91234,)\n"), Some(91));

    // macOS IOAccelerator GPU plist and Linux AMD sysfs parsers.
    let mac_gpu_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<array>
  <dict>
    <key>model</key><string>Apple M3 Pro</string>
    <key>PerformanceStatistics</key>
    <dict>
      <key>Device Utilization %</key><integer>42</integer>
      <key>In use system memory</key><integer>1073741824</integer>
      <key>Alloc system memory</key><integer>4294967296</integer>
    </dict>
  </dict>
</array>
</plist>
"#;
    let mac_gpus = parse_macos_gpu_plist(mac_gpu_plist);
    assert_eq!(mac_gpus.len(), 1);
    assert_eq!(mac_gpus[0].vendor, "Apple");
    assert_eq!(mac_gpus[0].utilization_percent, Some(42.0));

    let amd_gpu = parse_linux_amdgpu_sysfs(
        "AMD (card0)",
        "AMD",
        Some("55\n"),
        Some("2147483648\n"),
        Some("8589934592\n"),
        Some("63000\n"),
    )
    .expect("amdgpu sysfs should parse");
    assert_eq!(amd_gpu.utilization_percent, Some(55.0));
    assert_eq!(amd_gpu.temperature_celsius, Some(63));

    // Windows sc.exe query parser (English, Russian, Spanish, and 1060 missing service).
    assert_eq!(
        parse_windows_sc_query(
            "SERVICE_NAME: KraitGuard\n        STATE              : 4  RUNNING\n",
            Some(0)
        ),
        (true, true)
    );
    assert_eq!(
        parse_windows_sc_query(
            "ИМЯ_СЛУЖБЫ: KraitGuard\n        СОСТОЯНИЕ          : 4  RUNNING\n",
            Some(0)
        ),
        (true, true)
    );
    assert_eq!(
        parse_windows_sc_query(
            "ИМЯ_СЛУЖБЫ: KraitGuard\n        СОСТОЯНИЕ          : 1  STOPPED\n",
            Some(0)
        ),
        (true, false)
    );
    assert_eq!(
        parse_windows_sc_query(
            "NOMBRE_SERVICIO: KraitGuard\n        ESTADO             : 4  RUNNING\n",
            Some(0)
        ),
        (true, true)
    );
    assert_eq!(
        parse_windows_sc_query(
            "SERVICE_NAME: KraitGuard\n        STATE              : 1  STOPPED\n",
            Some(0)
        ),
        (true, false)
    );
    assert_eq!(
        parse_windows_sc_query(
            "[SC] EnumQueryServicesStatus:OpenService FAILED 1060:",
            Some(1060)
        ),
        (false, false)
    );
    assert_eq!(parse_windows_sc_query("", Some(0)), (false, false));

    // Defender exclusion category resolution avoids misclassifying dotless extensions,
    // full-path processes, and wildcard entries.
    let def_entries = vec![
        ("Extensions".to_string(), "exe".to_string()),
        (
            "Processes".to_string(),
            r"C:\Windows\System32\powershell.exe".to_string(),
        ),
        ("Extensions".to_string(), "*".to_string()),
        ("Paths".to_string(), r"C:\".to_string()),
    ];
    let resolved_ext = resolve_defender_exclusion_categories(&def_entries, "", "exe");
    assert_eq!(
        resolved_ext,
        vec![("Extensions".to_string(), "exe".to_string())]
    );
    assert_eq!(
        defender_ps_param_for_category(&resolved_ext[0].0),
        Some("-ExclusionExtension")
    );

    let resolved_proc = resolve_defender_exclusion_categories(
        &def_entries,
        "",
        r"c:\windows\system32\powershell.exe",
    );
    assert_eq!(
        resolved_proc,
        vec![(
            "Processes".to_string(),
            r"C:\Windows\System32\powershell.exe".to_string()
        )]
    );
    assert_eq!(
        defender_ps_param_for_category(&resolved_proc[0].0),
        Some("-ExclusionProcess")
    );

    let resolved_star = resolve_defender_exclusion_categories(&def_entries, "", "*");
    assert_eq!(
        resolved_star,
        vec![("Extensions".to_string(), "*".to_string())]
    );
    assert!(resolve_defender_exclusion_categories(&def_entries, "", r"D:\missing").is_empty());

    // Deterministic finding ID parity between parsers and repair_tampering.
    let hosts_findings = parse_hosts_tampering("0.0.0.0 virustotal.com\n");
    assert_eq!(hosts_findings.len(), 1);
    assert_eq!(
        hosts_findings[0].id,
        hosts_tamper_finding_id(&hosts_findings[0].target)
    );

    let def_findings = parse_defender_exclusions(&def_entries);
    let drive_finding = def_findings
        .iter()
        .find(|f| f.target == r"C:\")
        .expect("drive root finding");
    assert_eq!(
        drive_finding.id,
        defender_tamper_finding_id("Paths", &drive_finding.target)
    );

    let ld_findings = parse_ld_so_preload("/usr/local/lib/libevil_hook.so\n");
    assert_eq!(ld_findings.len(), 1);
    assert_eq!(
        ld_findings[0].id,
        ld_so_preload_finding_id(&ld_findings[0].target)
    );

    // Native hosts repair on an absent hijack entry returns matching finding_id and repaired=false.
    let no_op_repair = native_platform()
        .tamper
        .repair_tampering(TamperKind::HostsHijack, "0.0.0.0 virustotal.com")
        .expect("absent hosts hijack repair should succeed cleanly as no-op");
    if !no_op_repair.repaired {
        assert_eq!(no_op_repair.finding_id, hosts_findings[0].id);
    }

    // Service manifest rendering & path validation reject injection/relative/missing/%/\ paths.
    assert!(validate_daemon_binary_path(Path::new("relative/kraitd")).is_err());
    assert!(validate_daemon_binary_path(Path::new("/opt/%TEMP%/kraitd")).is_err());
    assert!(validate_daemon_binary_path(Path::new(r"C:\Users\%USERNAME%\kraitd.exe")).is_err());
    assert!(render_macos_launchd_plist(Path::new("/opt/krait/<evil>")).is_err());
    assert!(render_macos_launchd_plist(Path::new("/opt/krait/%i/kraitd")).is_err());
    assert!(render_linux_systemd_unit(Path::new("/opt/krait/bad;cmd")).is_err());
    assert!(render_linux_systemd_unit(Path::new("/opt/krait/%n/kraitd")).is_err());
    assert!(render_linux_systemd_unit(Path::new(r"/opt/krait\evil/kraitd")).is_err());

    let tmp_base = env!("CARGO_TARGET_TMPDIR");
    std::fs::create_dir_all(tmp_base).expect("create CARGO_TARGET_TMPDIR");
    let dir = tempfile::Builder::new()
        .prefix("krait-svc-")
        .tempdir_in(tmp_base)
        .expect("tempdir in CARGO_TARGET_TMPDIR");
    let fake_bin = dir.path().join("kraitd");
    std::fs::write(&fake_bin, b"synthetic-daemon-stub").expect("write stub");
    assert!(validate_daemon_binary_path(&fake_bin).is_ok());

    let plist_xml =
        render_macos_launchd_plist(Path::new("/Applications/Krait.app/Contents/MacOS/kraitd"))
            .expect("valid plist");
    assert!(plist_xml.contains(MACOS_LAUNCHD_LABEL));
    assert!(plist_xml.contains("--service"));

    let unit = render_linux_systemd_unit(Path::new("/usr/lib/krait/kraitd")).expect("valid unit");
    assert!(unit.contains(LINUX_SYSTEMD_UNIT));
    assert!(unit.contains("--service"));

    let win_bin_path =
        render_windows_service_bin_path(Path::new(r"C:\Program Files\Krait\kraitd.exe"))
            .expect("valid windows service binPath");
    assert_eq!(
        win_bin_path,
        r#""C:\Program Files\Krait\kraitd.exe" --service"#
    );
    assert!(render_windows_service_bin_path(Path::new(r#"C:\bad"path\kraitd.exe"#)).is_err());
    assert!(render_windows_service_bin_path(Path::new(r"C:\Users\%TEMP%\kraitd.exe")).is_err());

    // Native host smoke checks: idle, gpu, tamper audit, and service status must not panic.
    let platform = native_platform();
    let _idle = platform.idle.user_idle_secs();
    let _gpus = platform
        .gpu
        .query_gpus()
        .expect("query_gpus should not fail");
    let _findings = platform
        .tamper
        .audit_tampering()
        .expect("audit_tampering should not fail");
    let _svc_status = platform
        .service
        .service_status()
        .expect("service_status should not fail");
}

#[test]
fn test_proc_net_and_lsof_parsers_handle_ipv4_ipv6_and_malformed_rows() {
    use krait_common::privacy::{ConnectionProtocol, ConnectionState};
    use krait_platform::parsers::{parse_lsof_network_output, parse_proc_net_table};

    let proc_tcp_v4 = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345 1 0000000000000000 100 0 0 10 0
   1: 0100007F:D431 0A01A8C0:0D05 01 00000000:00000000 00:00000000 00000000  1000        0 67890 1 0000000000000000 20 4 0 10 -1
   2: TRUNCATED_ROW
   3: ZZZZZZZZ:0050 00000000:0000 0A 00:00 00:00 00 1000 0 99999
";
    let tcp_v4 = parse_proc_net_table(proc_tcp_v4, ConnectionProtocol::Tcp, false);
    assert_eq!(tcp_v4.len(), 2);
    assert_eq!(tcp_v4[0].0, 12345);
    assert_eq!(tcp_v4[0].1.protocol, ConnectionProtocol::Tcp);
    assert_eq!(tcp_v4[0].1.local_addr, "0.0.0.0");
    assert_eq!(tcp_v4[0].1.local_port, 8080);
    assert_eq!(tcp_v4[0].1.remote_addr, None);
    assert_eq!(tcp_v4[0].1.remote_port, None);
    assert_eq!(tcp_v4[0].1.state, ConnectionState::Listen);

    assert_eq!(tcp_v4[1].0, 67890);
    assert_eq!(tcp_v4[1].1.local_addr, "127.0.0.1");
    assert_eq!(tcp_v4[1].1.local_port, 54321);
    assert_eq!(tcp_v4[1].1.remote_addr.as_deref(), Some("192.168.1.10"));
    assert_eq!(tcp_v4[1].1.remote_port, Some(3333));
    assert_eq!(tcp_v4[1].1.state, ConnectionState::Established);

    let proc_tcp_v6 = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 55555 1
   1: 00000000000000000000000001000000:C738 00000000000000000000000001000000:20FB 06 00000000:00000000 00:00000000 00000000  1000        0 55556 1
   2: 0000:01BB 0000:0000 0A 0:0 0:0 0 0 0 77777
";
    let tcp_v6 = parse_proc_net_table(proc_tcp_v6, ConnectionProtocol::Tcp, true);
    assert_eq!(tcp_v6.len(), 2);
    assert_eq!(tcp_v6[0].0, 55555);
    assert_eq!(tcp_v6[0].1.local_addr, "::");
    assert_eq!(tcp_v6[0].1.local_port, 443);
    assert_eq!(tcp_v6[0].1.state, ConnectionState::Listen);

    assert_eq!(tcp_v6[1].0, 55556);
    assert_eq!(tcp_v6[1].1.local_addr, "::1");
    assert_eq!(tcp_v6[1].1.local_port, 51000);
    assert_eq!(tcp_v6[1].1.remote_addr.as_deref(), Some("::1"));
    assert_eq!(tcp_v6[1].1.remote_port, Some(8443));
    assert_eq!(tcp_v6[1].1.state, ConnectionState::TimeWait);

    let proc_udp_v4 = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   0: 00000000:14E9 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 88888 2 0000000000000000 0
";
    let udp_v4 = parse_proc_net_table(proc_udp_v4, ConnectionProtocol::Udp, false);
    assert_eq!(udp_v4.len(), 1);
    assert_eq!(udp_v4[0].0, 88888);
    assert_eq!(udp_v4[0].1.protocol, ConnectionProtocol::Udp);
    assert_eq!(udp_v4[0].1.local_addr, "0.0.0.0");
    assert_eq!(udp_v4[0].1.local_port, 5353);
    assert_eq!(udp_v4[0].1.state, ConnectionState::Listen);

    let lsof_sample = "\
COMMAND     PID   USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
rapportd    512  alice    4u  IPv4 0x1234567890abcdef      0t0  TCP *:49152 (LISTEN)
curl       1234  alice    5u  IPv4 0xabcdef1234567890      0t0  TCP 192.168.1.5:54321->93.184.216.34:443 (ESTABLISHED)
mDNSRespo   310 _mdnsr   12u  IPv6 0x1122334455667788      0t0  UDP [::]:5353
ssh        2000  alice    3u  IPv6 0x9988776655443322      0t0  TCP [::1]:51234->[::1]:22 (ESTABLISHED)
Chrome\\x20H 900  alice   10u  IPv4 0x5544332211009988      0t0  TCP 127.0.0.1:9222 (LISTEN)
badline    notapid
short      444  alice    1u  IPv4 0x1 0t0 TCP *:*
";
    let lsof_conns = parse_lsof_network_output(lsof_sample);
    assert_eq!(lsof_conns.len(), 5);
    assert_eq!(lsof_conns[0].pid, 512);
    assert_eq!(lsof_conns[0].process_name, "rapportd");
    assert_eq!(lsof_conns[0].local_addr, "0.0.0.0");
    assert_eq!(lsof_conns[0].local_port, 49152);
    assert_eq!(lsof_conns[0].state, ConnectionState::Listen);

    assert_eq!(lsof_conns[1].pid, 1234);
    assert_eq!(lsof_conns[1].local_addr, "192.168.1.5");
    assert_eq!(lsof_conns[1].local_port, 54321);
    assert_eq!(lsof_conns[1].remote_addr.as_deref(), Some("93.184.216.34"));
    assert_eq!(lsof_conns[1].remote_port, Some(443));
    assert_eq!(lsof_conns[1].state, ConnectionState::Established);

    assert_eq!(lsof_conns[2].protocol, ConnectionProtocol::Udp);
    assert_eq!(lsof_conns[2].local_addr, "::");
    assert_eq!(lsof_conns[2].local_port, 5353);
    assert_eq!(lsof_conns[2].state, ConnectionState::Listen);

    assert_eq!(lsof_conns[3].local_addr, "::1");
    assert_eq!(lsof_conns[3].remote_addr.as_deref(), Some("::1"));
    assert_eq!(lsof_conns[3].remote_port, Some(22));

    assert_eq!(lsof_conns[4].process_name, "Chrome H");
    assert_eq!(lsof_conns[4].local_addr, "127.0.0.1");
    assert_eq!(lsof_conns[4].local_port, 9222);
}

#[test]
fn test_network_audit_parsers_detect_proxy_custom_dns_and_user_root_ca() {
    use krait_common::privacy::NetworkAuditKind;
    use krait_platform::parsers::{
        parse_resolv_conf_custom_dns, parse_scutil_proxy_and_dns, parse_user_root_ca_names,
        parse_windows_proxy_setting,
    };

    assert!(parse_windows_proxy_setting(0, Some("127.0.0.1:8080")).is_none());
    assert!(parse_windows_proxy_setting(1, Some("   ")).is_none());
    let win_proxy = parse_windows_proxy_setting(1, Some("127.0.0.1:8888"))
        .expect("enabled Windows proxy must produce finding");
    assert_eq!(win_proxy.kind, NetworkAuditKind::SystemProxy);
    assert_eq!(win_proxy.target, "127.0.0.1:8888");
    assert_eq!(win_proxy.summary.key, "net_audit.summary_system_proxy");
    assert_eq!(
        win_proxy.summary.params.get("proxy").map(String::as_str),
        Some("127.0.0.1:8888")
    );

    let scutil_proxy = "\
<dictionary> {
  HTTPEnable : 1
  HTTPPort : 8080
  HTTPProxy : 10.10.0.5
  HTTPSEnable : 0
  SOCKSEnable : 1
  SOCKSPort : 1080
  SOCKSProxy : 127.0.0.1
  ProxyAutoConfigEnable : 1
  ProxyAutoConfigURLString : http://proxy.invalid/corp.pac
}
";
    let scutil_dns = "\
DNS configuration

resolver #1
  nameserver[0] : 192.168.1.1
  nameserver[1] : 1.1.1.1
  nameserver[2] : 198.51.100.53
  nameserver[3] : 127.0.0.1
";
    let mac_findings = parse_scutil_proxy_and_dns(Some(scutil_proxy), Some(scutil_dns));
    let proxy_findings: Vec<_> = mac_findings
        .iter()
        .filter(|f| f.kind == NetworkAuditKind::SystemProxy)
        .collect();
    assert_eq!(proxy_findings.len(), 3);
    assert!(
        proxy_findings
            .iter()
            .any(|f| f.target.contains("10.10.0.5:8080"))
    );
    assert!(
        proxy_findings
            .iter()
            .any(|f| f.target.contains("127.0.0.1:1080"))
    );
    assert!(
        proxy_findings
            .iter()
            .any(|f| f.target.contains("http://proxy.invalid/corp.pac"))
    );

    let mac_dns: Vec<_> = mac_findings
        .iter()
        .filter(|f| f.kind == NetworkAuditKind::CustomDns)
        .collect();
    assert_eq!(mac_dns.len(), 1);
    assert_eq!(mac_dns[0].target, "198.51.100.53");
    assert_eq!(mac_dns[0].summary.key, "net_audit.summary_custom_dns");
    assert_eq!(
        mac_dns[0].summary.params.get("server").map(String::as_str),
        Some("198.51.100.53")
    );

    let resolv = "\
# Generated by systemd-resolved
nameserver 127.0.0.53
nameserver 192.168.1.1
nameserver 10.0.0.1
nameserver 8.8.8.8
nameserver 203.0.113.53 # suspicious custom dns
nameserver 203.0.113.53
";
    let linux_dns = parse_resolv_conf_custom_dns(resolv);
    assert_eq!(linux_dns.len(), 1);
    assert_eq!(linux_dns[0].kind, NetworkAuditKind::CustomDns);
    assert_eq!(linux_dns[0].target, "203.0.113.53");

    let ca_subjects = vec![
        "Microsoft Root Certificate Authority 2011".to_string(),
        "DO_NOT_TRUST_FiddlerRoot".to_string(),
        "Rogue MITM Proxy Root".to_string(),
        "Rogue MITM Proxy Root".to_string(),
        "   ".to_string(),
    ];
    let ca_findings = parse_user_root_ca_names(&ca_subjects, "Windows CurrentUser Root Store");
    assert_eq!(ca_findings.len(), 2);
    assert!(ca_findings.iter().all(|f| {
        f.kind == NetworkAuditKind::UserRootCa
            && f.severity == TamperSeverity::Critical
            && f.summary.key == "net_audit.summary_user_root_ca"
    }));
    assert_eq!(
        ca_findings[0]
            .summary
            .params
            .get("subject")
            .map(String::as_str),
        Some("DO_NOT_TRUST_FiddlerRoot")
    );
}

#[test]
fn test_media_usage_and_app_inventory_parsers() {
    use krait_common::privacy::MediaDeviceKind;
    use krait_platform::parsers::{
        parse_linux_desktop_app, parse_macos_app_plist_bytes,
        parse_windows_capability_media_entries,
    };

    let media_raw = vec![
        (
            MediaDeviceKind::Camera,
            r"C:#Program Files#Zoom#bin#Zoom.exe".to_string(),
            133_500_000_000_000_000u64,
            0u64,
        ),
        (
            MediaDeviceKind::Microphone,
            "Microsoft.WindowsSoundRecorder_8wekyb3d8bbwe".to_string(),
            133_400_000_000_000_000u64,
            133_400_005_000_000_000u64,
        ),
        (
            MediaDeviceKind::Camera,
            "NeverUsed.App_12345".to_string(),
            0u64,
            0u64,
        ),
    ];
    let media = parse_windows_capability_media_entries(&media_raw);
    assert_eq!(media.len(), 2);
    assert_eq!(media[0].device, MediaDeviceKind::Camera);
    assert!(media[0].active);
    assert_eq!(media[0].app_name, "Zoom");
    assert_eq!(
        media[0].exe_path.as_deref(),
        Some(Path::new(r"C:\Program Files\Zoom\bin\Zoom.exe"))
    );
    assert_eq!(media[1].device, MediaDeviceKind::Microphone);
    assert!(!media[1].active);
    assert_eq!(media[1].app_name, "Microsoft.WindowsSoundRecorder");

    let info_plist = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDisplayName</key>
  <string>Example Editor</string>
  <key>CFBundleIdentifier</key>
  <string>com.example.editor</string>
</dict>
</plist>
"#;
    let mac_app = parse_macos_app_plist_bytes(info_plist, Path::new("/Applications/Example.app"))
        .expect("valid macOS Info.plist should parse");
    assert_eq!(mac_app.display_name, "Example Editor");
    assert_eq!(mac_app.bundle_id.as_deref(), Some("com.example.editor"));
    assert_eq!(
        mac_app.install_location.as_deref(),
        Some(Path::new("/Applications/Example.app"))
    );
    assert!(
        parse_macos_app_plist_bytes(b"not a plist", Path::new("/Applications/Bad.app")).is_none()
    );

    let desktop_good = "\
[Desktop Entry]
Type=Application
Name=Obsidian
Exec=\"/opt/Obsidian/obsidian\" %U
";
    let linux_app = parse_linux_desktop_app(
        desktop_good,
        Path::new("/usr/share/applications/md.obsidian.Obsidian.desktop"),
    )
    .expect("valid .desktop app should parse");
    assert_eq!(linux_app.display_name, "Obsidian");
    assert_eq!(linux_app.bundle_id.as_deref(), Some("md.obsidian.Obsidian"));
    assert_eq!(
        linux_app.install_location.as_deref(),
        Some(Path::new("/opt/Obsidian/obsidian"))
    );

    let desktop_hidden = "[Desktop Entry]\nType=Application\nName=Hidden\nHidden=true\n";
    assert!(
        parse_linux_desktop_app(
            desktop_hidden,
            Path::new("/usr/share/applications/h.desktop")
        )
        .is_none()
    );
}

#[test]
fn test_mock_platform_wave3b_backends_roundtrip() {
    use krait_common::privacy::{
        ConnectionProtocol, ConnectionState, InstalledAppInfo, MediaDeviceKind, MediaUsageEntry,
        NetworkAuditFinding, NetworkAuditKind, NetworkConnection,
    };
    use krait_platform::parsers::MAX_CLIPBOARD_TRANSIENT_BYTES;

    let mock = MockPlatform::new();
    let oversized = "A".repeat(MAX_CLIPBOARD_TRANSIENT_BYTES + 512);
    mock.configure(|s| {
        s.network_connections.push(NetworkConnection {
            pid: 4242,
            process_name: "worker.exe".to_string(),
            exe_path: None,
            protocol: ConnectionProtocol::Tcp,
            local_addr: "192.168.1.5".to_string(),
            local_port: 51000,
            remote_addr: Some("198.51.100.20".to_string()),
            remote_port: Some(3333),
            state: ConnectionState::Established,
            risk: None,
            risk_summary: None,
        });
        s.network_audit_findings.push(NetworkAuditFinding {
            id: "net_audit:proxy:mock".to_string(),
            kind: NetworkAuditKind::SystemProxy,
            severity: TamperSeverity::Warning,
            target: "127.0.0.1:8080".to_string(),
            summary: LocalizedText::new("net_audit.summary_system_proxy")
                .with_param("proxy", "127.0.0.1:8080"),
            technical_detail: "mock proxy".to_string(),
        });
        s.media_usage.push(MediaUsageEntry {
            device: MediaDeviceKind::Camera,
            pid: Some(4242),
            app_name: "CameraApp".to_string(),
            exe_path: None,
            active: true,
            detail: "mock active".to_string(),
        });
        s.clipboard_text = Some(oversized);
        s.installed_apps.push(InstalledAppInfo {
            id: "app:mock".to_string(),
            display_name: "Mock App".to_string(),
            publisher: Some("Mock Inc".to_string()),
            install_location: None,
            bundle_id: None,
        });
    });

    let bundle = mock.into_bundle();
    assert_eq!(bundle.network.list_connections().expect("conns").len(), 1);
    assert_eq!(
        bundle.network.audit_network_config().expect("audit").len(),
        1
    );
    assert_eq!(bundle.privacy.list_media_usage().expect("media").len(), 1);

    let clip = bundle
        .privacy
        .read_clipboard_text_transient()
        .expect("clipboard")
        .expect("clipboard text present");
    assert_eq!(clip.len(), MAX_CLIPBOARD_TRANSIENT_BYTES);

    let apps = bundle.apps.list_installed_apps().expect("apps");
    assert_eq!(apps.len(), 1);
    assert_eq!(apps[0].display_name, "Mock App");

    // Native host smoke checks for Wave 3B backends must never panic.
    let native = native_platform();
    let _conns = native
        .network
        .list_connections()
        .expect("native list_connections should succeed");
    let net_audit = native
        .network
        .audit_network_config()
        .expect("native audit_network_config should succeed");
    let user_ca_count = net_audit
        .iter()
        .filter(|f| f.kind == NetworkAuditKind::UserRootCa)
        .count();
    // Physical HKCU Root store (CERT_STORE_PROV_SYSTEM_REGISTRY_W) must NOT merge
    // the ~70+ built-in HKLM\Root / AuthRoot certificates on Windows.
    assert!(
        user_ca_count < 30,
        "expected physical user root CA store without merged OS roots, got {user_ca_count} findings"
    );

    let _media = native
        .privacy
        .list_media_usage()
        .expect("native list_media_usage should succeed");
    let _clip = native
        .privacy
        .read_clipboard_text_transient()
        .expect("native read_clipboard_text_transient should succeed");
    if let Some(ref txt) = _clip {
        assert!(txt.len() <= MAX_CLIPBOARD_TRANSIENT_BYTES);
    }
    let _apps = native
        .apps
        .list_installed_apps()
        .expect("native list_installed_apps should succeed");

    // Multi-byte UTF-8 boundary truncation must never split a codepoint or exceed 4096 bytes.
    use krait_platform::parsers::truncate_clipboard_transient;
    let multibyte = format!("{}🔒{}", "a".repeat(MAX_CLIPBOARD_TRANSIENT_BYTES - 2), "z");
    let truncated = truncate_clipboard_transient(&multibyte).expect("truncated utf8");
    assert_eq!(truncated.len(), MAX_CLIPBOARD_TRANSIENT_BYTES - 2);
    assert!(truncate_clipboard_transient("").is_none());
}

#[test]
fn test_parse_macos_pmset_media_assertions_excludes_playback_and_detects_capture() {
    use krait_common::privacy::MediaDeviceKind;
    use krait_platform::parsers::parse_macos_pmset_media_assertions;

    let playback_only = "\
2026-12-26 00:00:00 +0000
Assertion status system-wide:
   PreventUserIdleSystemSleep     1
Listed by owning process:
   pid 185(coreaudiod): [0x0000001000018001] 00:05:12 PreventUserIdleSystemSleep named: \"com.apple.audio.AppleHDAEngineOutput:1B,0,1,1:0.context.preventuseridlesleep\"
   pid 185(coreaudiod): [0x0000001000018002] 00:02:10 NoIdleSleepAssertion named: \"com.apple.audio.context99.preventuseridlesleep\"
   pid 512(Spotify): [0x0000001000018003] 00:15:00 NoDisplaySleepAssertion named: \"Audio playback active\"
   pid 620(Google Chrome): [0x0000001000018004] 00:03:00 PreventUserIdleSystemSleep named: \"CoreAudio AudioOutput stream\"
";
    let playback_entries = parse_macos_pmset_media_assertions(playback_only);
    assert!(
        playback_entries.is_empty(),
        "speaker playback / generic coreaudio assertions must produce zero media entries, got: {playback_entries:?}"
    );

    let mixed_capture = "\
2026-12-26 00:05:00 +0000
Listed by owning process:
   pid 185(coreaudiod): [0x0000001000018001] 00:05:12 PreventUserIdleSystemSleep named: \"com.apple.audio.AppleHDAEngineOutput:1B,0,1,1:0.context.preventuseridlesleep\"
   pid 185(coreaudiod): [0x0000001000018005] 00:01:22 PreventUserIdleSystemSleep named: \"com.apple.audio.AppleHDAEngineInput:1B,0,1,0:1.context.preventuseridlesleep\"
   pid 310(VDCAssistant): [0x0000001000018006] 00:00:45 PreventUserIdleSystemSleep named: \"VDCAssistant camera stream\"
   pid 412(FaceTime): [0x0000001000018007] 00:00:30 PreventUserIdleSystemSleep named: \"VoiceChat audio capture\"
";
    let entries = parse_macos_pmset_media_assertions(mixed_capture);
    assert_eq!(entries.len(), 3);

    assert_eq!(entries[0].device, MediaDeviceKind::Microphone);
    assert_eq!(entries[0].pid, Some(185));
    assert_eq!(entries[0].app_name, "coreaudiod");
    assert!(entries[0].active);

    assert_eq!(entries[1].device, MediaDeviceKind::Camera);
    assert_eq!(entries[1].pid, Some(310));
    assert_eq!(entries[1].app_name, "VDCAssistant");
    assert!(entries[1].active);

    assert_eq!(entries[2].device, MediaDeviceKind::Microphone);
    assert_eq!(entries[2].pid, Some(412));
    assert_eq!(entries[2].app_name, "FaceTime");
    assert!(entries[2].active);
}

#[test]
fn test_parse_macos_pmset_camera_preview_with_playback_still_detects_camera() {
    use krait_common::privacy::MediaDeviceKind;
    use krait_platform::parsers::parse_macos_pmset_media_assertions;

    let sample = "\
2026-12-26 00:10:00 +0000
Listed by owning process:
   pid 450(OBS): [0x0000001000018010] 00:01:00 PreventUserIdleDisplaySleep named: \"camera preview and playback\"
   pid 185(coreaudiod): [0x0000001000018011] 00:02:00 PreventUserIdleSystemSleep named: \"com.apple.audio.AppleHDAEngineOutput AudioInput mixed\"
   pid 512(Spotify): [0x0000001000018012] 00:03:00 NoDisplaySleepAssertion named: \"Audio playback microphone test\"
";
    let entries = parse_macos_pmset_media_assertions(sample);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].device, MediaDeviceKind::Camera);
    assert_eq!(entries[0].pid, Some(450));
    assert_eq!(entries[0].app_name, "OBS");
}

#[test]
fn test_parse_and_remove_hosts_tampering_handles_utf8_bom() {
    // Case 1: Hijacked entry on BOM-prefixed line 1 is detected and removed cleanly.
    let bom_first_line = "\u{feff}0.0.0.0 virustotal.com\n127.0.0.1 localhost\n";
    let findings = parse_hosts_tampering(bom_first_line);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].target, "0.0.0.0 virustotal.com");
    assert!(!findings[0].technical_detail.starts_with('\u{feff}'));

    let (cleaned, removed) = remove_hosts_hijack_line(bom_first_line, "0.0.0.0 virustotal.com");
    assert!(removed);
    assert_eq!(cleaned, "127.0.0.1 localhost\n");

    // Case 2: BOM on untouched line 1 is preserved when removing a later hijacked line.
    let bom_untouched_header =
        "\u{feff}# Windows hosts\r\n127.0.0.1 localhost\r\n0.0.0.0 update.microsoft.com\r\n";
    let findings2 = parse_hosts_tampering(bom_untouched_header);
    assert_eq!(findings2.len(), 1);
    assert_eq!(findings2[0].target, "0.0.0.0 update.microsoft.com");

    let (cleaned2, removed2) =
        remove_hosts_hijack_line(bom_untouched_header, "0.0.0.0 update.microsoft.com");
    assert!(removed2);
    assert_eq!(
        cleaned2,
        "\u{feff}# Windows hosts\r\n127.0.0.1 localhost\r\n"
    );

    // Case 3: Co-located localhost + hijack on BOM-prefixed line 1 preserves localhost and BOM.
    let bom_colocated = "\u{feff}127.0.0.1 localhost virustotal.com # note\n";
    let findings3 = parse_hosts_tampering(bom_colocated);
    assert_eq!(findings3.len(), 1);
    let (cleaned3, removed3) = remove_hosts_hijack_line(bom_colocated, "127.0.0.1 virustotal.com");
    assert!(removed3);
    assert_eq!(cleaned3, "\u{feff}127.0.0.1 localhost # note\n");
}

#[test]
fn test_privacy_clipboard_sequence_number_default_and_native() {
    let mock = MockPlatform::new().into_bundle();
    assert_eq!(mock.privacy.clipboard_sequence_number(), None);

    let native = native_platform();
    let seq = native.privacy.clipboard_sequence_number();
    #[cfg(not(target_os = "windows"))]
    assert_eq!(seq, None);
    #[cfg(target_os = "windows")]
    {
        if let Some(val) = seq {
            assert!(val > 0);
        }
    }
}
