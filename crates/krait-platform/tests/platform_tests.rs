use std::path::Path;

use krait_common::elevation::{ElevatedRequest, ElevatedResponse};
use krait_common::error::KraitError;
use krait_common::models::{
    ProcessControlAction, StartupEntry, StartupImpact, StartupOrigin, StartupScope,
};
use krait_common::security::SignatureStatus;
use krait_platform::mock::MockPlatform;
use krait_platform::native_platform;
use krait_platform::parsers::{
    classify_startup_origin, classify_wintrust_status, decode_windows_cmd_output,
    extract_executable_path, launchd_domain_for_entry, merge_xdg_desktop_entries,
    parse_ata_smart_return_status, parse_btm_dump, parse_codesign_output,
    parse_ioreg_battery_plist, parse_launchd_plist, parse_linux_battery_sysfs,
    parse_linux_pkg_verify, parse_nvme_health_log, parse_pmset_assertions, parse_powercfg_requests,
    parse_proc_maps_readable_regions, parse_schtasks_xml, parse_smartctl_json,
    parse_systemd_inhibit, parse_xdg_desktop_entry, update_xdg_desktop_enabled,
    validate_scheduled_task_uri, validate_startup_file_in_roots, validate_startup_label,
    validate_systemd_unit_name,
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
