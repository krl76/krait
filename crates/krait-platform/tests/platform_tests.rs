use std::path::Path;

use krait_common::elevation::{ElevatedRequest, ElevatedResponse};
use krait_common::error::KraitError;
use krait_common::models::{ProcessControlAction, StartupOrigin, StartupScope};
use krait_platform::mock::MockPlatform;
use krait_platform::native_platform;
use krait_platform::parsers::{
    classify_startup_origin, extract_executable_path, parse_btm_dump, parse_ioreg_battery_plist,
    parse_launchd_plist, parse_linux_battery_sysfs, parse_pmset_assertions,
    parse_powercfg_requests, parse_schtasks_xml, parse_smartctl_json, parse_systemd_inhibit,
    parse_xdg_desktop_entry,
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
    assert!(xdg_on.requires_elevation);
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
