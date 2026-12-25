use std::collections::HashSet;
use std::path::PathBuf;

use krait_common::elevation::{ElevatedRequest, ElevatedResponse};
use krait_common::models::{DriveInfo, HogKind, ProcessInfo, SleepBlocker, SmartHealth};
use krait_platform::mock::MockPlatform;
use krait_telemetry::hardware::collect_hardware_health;
use krait_telemetry::processes::{HogThresholds, ProcessMonitor};

const MIB: u64 = 1024 * 1024;

fn make_proc(
    pid: u32,
    name: &str,
    exe_path: Option<&str>,
    cpu_percent: f32,
    memory_bytes: u64,
    disk_write_bytes_per_sec: u64,
    disk_written_total_bytes: u64,
) -> ProcessInfo {
    ProcessInfo {
        pid,
        parent_pid: Some(100),
        name: name.to_string(),
        exe_path: exe_path.map(PathBuf::from),
        cpu_percent,
        memory_bytes,
        disk_write_bytes_per_sec,
        disk_written_total_bytes,
        is_frozen: false,
        is_throttled: false,
        is_protected: false,
        hogs: Vec::new(),
    }
}

#[test]
fn test_process_grouping_and_sustained_resource_hog_detection() {
    let mock = MockPlatform::new();
    let thresholds = HogThresholds {
        heavy_disk_writers_limit: 3,
        ..HogThresholds::default()
    };
    let mut monitor = ProcessMonitor::with_thresholds(thresholds);

    let frozen: HashSet<u32> = [1002].into_iter().collect();
    let throttled: HashSet<u32> = [1003].into_iter().collect();

    // Sample 1:
    // - 3 chrome.exe processes sharing normalized exe path (mixed case & separators)
    // - 2 builder processes without exe_path (case-insensitive name grouping, stripping .exe)
    // - System (PID 4) protected
    // - transient.exe spikes CPU once (must NOT trigger HogKind::Cpu)
    // - sustained.exe hits high CPU (sample 1 of 3)
    // - ephemeral.exe hits high CPU (sample 1, then disappears on sample 2 -> pruned!)
    // - writer.exe hits disk write threshold
    mock.configure(|state| {
        state.processes = vec![
            make_proc(
                1001,
                "chrome.exe",
                Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
                20.0,
                600 * MIB,
                MIB,
                10 * MIB,
            ),
            make_proc(
                1002,
                "Chrome.exe",
                Some("c:/program files/google/chrome/application/chrome.exe"),
                25.0,
                1600 * MIB,
                2 * MIB,
                20 * MIB,
            ),
            make_proc(
                1003,
                "chrome.exe",
                Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
                10.0,
                300 * MIB,
                3 * MIB,
                30 * MIB,
            ),
            make_proc(2001, "Builder.EXE", None, 10.0, 200 * MIB, 0, 50 * MIB),
            make_proc(2002, "builder.exe", None, 5.0, 100 * MIB, 0, 0),
            make_proc(4, "System", None, 1.0, 50 * MIB, 0, 0),
            make_proc(3001, "transient.exe", None, 95.0, 100 * MIB, 0, 0),
            make_proc(3002, "sustained.exe", None, 80.0, 100 * MIB, 0, 0),
            make_proc(3003, "ephemeral.exe", None, 85.0, 100 * MIB, 0, 0),
            make_proc(
                4001,
                "writer.exe",
                None,
                5.0,
                100 * MIB,
                15 * MIB,
                100 * MIB,
            ),
            make_proc(4002, "idle.exe", None, 0.0, 10 * MIB, 0, 0),
        ];
    });

    let snap1 = monitor
        .sample(&mock, &frozen, &throttled)
        .unwrap_or_else(|e| panic!("sample 1 failed: {e}"));

    // Chrome group aggregates all 3 child processes.
    let chrome = snap1
        .groups
        .iter()
        .find(|g| g.app_name.eq_ignore_ascii_case("chrome"))
        .unwrap_or_else(|| panic!("missing chrome group: {:?}", snap1.groups));
    assert_eq!(chrome.app_name, "chrome");
    assert_eq!(chrome.pids, vec![1001, 1002, 1003]);
    assert!((chrome.total_cpu_percent - 55.0).abs() < 0.01);
    assert_eq!(chrome.total_memory_bytes, 2500 * MIB);
    assert_eq!(chrome.total_disk_write_bytes_per_sec, 6 * MIB);
    assert!(chrome.any_frozen);
    assert!(chrome.any_throttled);
    assert!(!chrome.is_protected);
    assert_eq!(chrome.hogs, vec![HogKind::Memory]);

    // Builder group merges case-insensitively with .exe stripped.
    let builder = snap1
        .groups
        .iter()
        .find(|g| g.app_name.eq_ignore_ascii_case("builder"))
        .unwrap_or_else(|| panic!("missing builder group: {:?}", snap1.groups));
    assert_eq!(builder.pids, vec![2001, 2002]);
    assert!((builder.total_cpu_percent - 15.0).abs() < 0.01);
    assert_eq!(builder.total_memory_bytes, 300 * MIB);

    // System PID 4 is marked protected even when backend left is_protected false.
    let system = snap1
        .groups
        .iter()
        .find(|g| g.app_name == "System")
        .unwrap_or_else(|| panic!("missing System group: {:?}", snap1.groups));
    assert!(system.is_protected);

    // Single CPU spike must NOT trigger HogKind::Cpu.
    for pid in [3001, 3002, 3003] {
        let proc_info = snap1
            .raw
            .iter()
            .find(|p| p.pid == pid)
            .unwrap_or_else(|| panic!("missing pid {pid}"));
        assert!(
            !proc_info.hogs.contains(&HogKind::Cpu),
            "pid {pid} flagged on first spike"
        );
    }

    // Memory and disk-write hogs trigger immediately at threshold.
    let writer = snap1
        .raw
        .iter()
        .find(|p| p.pid == 4001)
        .unwrap_or_else(|| panic!("missing writer"));
    assert_eq!(writer.hogs, vec![HogKind::DiskWrite]);

    // Heavy disk writers sorted descending by (rate, total), excluding zero-write idle.exe,
    // and capped at heavy_disk_writers_limit (3).
    let writer_pids: Vec<u32> = snap1.heavy_disk_writers.iter().map(|p| p.pid).collect();
    assert_eq!(writer_pids, vec![4001, 1003, 1002]);

    // Groups sorted by (total_cpu_percent desc, total_memory_bytes desc, app_name asc).
    assert_eq!(snap1.groups[0].app_name, "transient");
    assert_eq!(snap1.groups[1].app_name, "ephemeral");
    assert_eq!(snap1.groups[2].app_name, "sustained");
    assert_eq!(snap1.groups[3].app_name, "chrome");

    // Sample 2: transient drops, sustained stays high (2/3), ephemeral exits (must be pruned).
    mock.configure(|state| {
        state.processes = vec![
            make_proc(3001, "transient.exe", None, 5.0, 100 * MIB, 0, 0),
            make_proc(3002, "sustained.exe", None, 80.0, 100 * MIB, 0, 0),
        ];
    });
    let snap2 = monitor
        .sample(&mock, &HashSet::new(), &HashSet::new())
        .unwrap_or_else(|e| panic!("sample 2 failed: {e}"));
    let sustained2 = snap2
        .raw
        .iter()
        .find(|p| p.pid == 3002)
        .unwrap_or_else(|| panic!("missing sustained"));
    assert!(!sustained2.hogs.contains(&HogKind::Cpu));

    // Sample 3: sustained hits 3/3 -> flagged; transient spikes again (1/3) -> NOT flagged;
    // ephemeral reappears (1/3 because pruned in sample 2) -> NOT flagged.
    mock.configure(|state| {
        state.processes = vec![
            make_proc(3001, "transient.exe", None, 95.0, 100 * MIB, 0, 0),
            make_proc(3002, "sustained.exe", None, 80.0, 100 * MIB, 0, 0),
            make_proc(3003, "ephemeral.exe", None, 85.0, 100 * MIB, 0, 0),
        ];
    });
    let snap3 = monitor
        .sample(&mock, &HashSet::new(), &HashSet::new())
        .unwrap_or_else(|e| panic!("sample 3 failed: {e}"));
    assert!(
        snap3
            .raw
            .iter()
            .find(|p| p.pid == 3002)
            .is_some_and(|p| p.hogs.contains(&HogKind::Cpu))
    );
    assert!(
        snap3
            .groups
            .iter()
            .find(|g| g.app_name == "sustained")
            .is_some_and(|g| g.hogs == vec![HogKind::Cpu])
    );
    assert!(
        snap3
            .raw
            .iter()
            .find(|p| p.pid == 3001)
            .is_some_and(|p| !p.hogs.contains(&HogKind::Cpu))
    );
    assert!(
        snap3
            .raw
            .iter()
            .find(|p| p.pid == 3003)
            .is_some_and(|p| !p.hogs.contains(&HogKind::Cpu))
    );

    // Sample 4: ephemeral streak 2 -> still not flagged.
    let snap4 = monitor
        .sample(&mock, &HashSet::new(), &HashSet::new())
        .unwrap_or_else(|e| panic!("sample 4 failed: {e}"));
    assert!(
        snap4
            .raw
            .iter()
            .find(|p| p.pid == 3003)
            .is_some_and(|p| !p.hogs.contains(&HogKind::Cpu))
    );

    // Sample 5: ephemeral streak 3 -> now flagged.
    let snap5 = monitor
        .sample(&mock, &HashSet::new(), &HashSet::new())
        .unwrap_or_else(|e| panic!("sample 5 failed: {e}"));
    assert!(
        snap5
            .raw
            .iter()
            .find(|p| p.pid == 3003)
            .is_some_and(|p| p.hogs.contains(&HogKind::Cpu))
    );
}

#[test]
fn test_hardware_health_handles_unprivileged_smart_and_desktop_no_battery() {
    let mock = MockPlatform::new();
    let drive = DriveInfo {
        name: "NVMe OS".to_string(),
        mount_point: PathBuf::from("C:\\"),
        file_system: "NTFS".to_string(),
        total_bytes: 512 * 1024 * MIB,
        available_bytes: 200 * 1024 * MIB,
        is_removable: false,
        basic_health: "ok".to_string(),
    };
    let heavy_writers = vec![make_proc(
        4001,
        "writer.exe",
        None,
        2.0,
        50 * MIB,
        12 * MIB,
        200 * MIB,
    )];

    mock.configure(|state| {
        state.drives = vec![drive.clone()];
        state.battery = None;
        state.smart_requires_elevation = true;
        state.sleep_blockers_requires_elevation = true;
    });

    // Unprivileged passive check without elevation launcher.
    let report = collect_hardware_health(&mock, heavy_writers.clone(), false, None)
        .unwrap_or_else(|e| panic!("unprivileged report failed: {e}"));
    assert_eq!(report.drives, vec![drive.clone()]);
    assert_eq!(report.heavy_disk_writers, heavy_writers);
    assert!(report.battery.is_none());
    assert!(report.smart.is_empty());
    assert!(report.smart_requires_elevation);
    assert!(report.sleep_blockers.is_empty());
    assert!(report.sleep_blockers_require_elevation);
    assert!(mock.snapshot().elevated_requests.is_empty());

    // include_smart: false MUST NOT invoke ElevationLauncher for QuerySmart even when provided.
    let blocker = SleepBlocker {
        category: "SYSTEM".to_string(),
        process_or_source: "obs64.exe".to_string(),
        reason: "Recording".to_string(),
    };
    mock.configure(|state| {
        state
            .elevation_responses
            .push_back(ElevatedResponse::SleepBlockers {
                items: vec![blocker.clone()],
            });
    });
    let no_smart_prompt = collect_hardware_health(&mock, Vec::new(), false, Some(&mock))
        .unwrap_or_else(|e| panic!("no-smart-prompt report failed: {e}"));
    assert!(no_smart_prompt.smart.is_empty());
    assert!(no_smart_prompt.smart_requires_elevation);
    assert_eq!(no_smart_prompt.sleep_blockers, vec![blocker.clone()]);
    assert!(!no_smart_prompt.sleep_blockers_require_elevation);
    assert_eq!(
        mock.snapshot().elevated_requests,
        vec![ElevatedRequest::QuerySleepBlockers]
    );

    // include_smart: true with ElevationLauncher fetches Smart and SleepBlockers honestly.
    let smart_item = SmartHealth {
        device_id: "nvme0".to_string(),
        model: "Test NVMe".to_string(),
        healthy: true,
        temperature_celsius: Some(38),
        wear_percent_used: Some(4),
        power_on_hours: Some(1200),
        media_errors: Some(0),
    };
    mock.configure(|state| {
        state.elevated_requests.clear();
        state
            .elevation_responses
            .push_back(ElevatedResponse::SleepBlockers {
                items: vec![blocker.clone()],
            });
        state
            .elevation_responses
            .push_back(ElevatedResponse::Smart {
                items: vec![smart_item.clone()],
            });
    });
    let elevated_report = collect_hardware_health(&mock, Vec::new(), true, Some(&mock))
        .unwrap_or_else(|e| panic!("elevated report failed: {e}"));
    assert_eq!(elevated_report.smart, vec![smart_item]);
    assert!(!elevated_report.smart_requires_elevation);
    assert_eq!(elevated_report.sleep_blockers, vec![blocker]);
    assert!(!elevated_report.sleep_blockers_require_elevation);
    assert_eq!(
        mock.snapshot().elevated_requests,
        vec![
            ElevatedRequest::QuerySleepBlockers,
            ElevatedRequest::QuerySmart,
        ]
    );
}
