use std::cell::Cell;
use std::fs;
use std::path::PathBuf;

use krait_common::error::{KraitError, KraitResult};
use krait_common::guard::{
    GpuMetrics, GuardSettings, SmartProfile, TimelineProcessEntry, TimelineSample,
};
use krait_common::models::ProcessInfo;
use krait_common::security::{DetectionLayer, RamRuleMatch, VerdictKind};
use krait_platform::mock::MockPlatform;
use krait_platform::traits::{GpuBackend, IdleBackend};
use krait_telemetry::idle_trap::{IdleObservation, IdleTrapCorrelator};
use krait_telemetry::timeline::{
    SPIKE_CPU_THRESHOLD, SPIKE_DISK_WRITE_BPS, SPIKE_GPU_THRESHOLD, capture_timeline_sample,
    detect_timeline_spikes,
};

const MIB: u64 = 1024 * 1024;

fn make_proc(
    pid: u32,
    name: &str,
    exe_path: Option<PathBuf>,
    cpu_percent: f32,
    memory_bytes: u64,
    disk_write_bytes_per_sec: u64,
) -> ProcessInfo {
    ProcessInfo {
        pid,
        parent_pid: Some(420),
        name: name.to_string(),
        exe_path,
        cpu_percent,
        memory_bytes,
        disk_write_bytes_per_sec,
        disk_written_total_bytes: disk_write_bytes_per_sec.saturating_mul(10),
        is_frozen: false,
        is_throttled: false,
        is_protected: false,
        hogs: Vec::new(),
    }
}

struct FailingGpuAndIdleBackend;

impl GpuBackend for FailingGpuAndIdleBackend {
    fn query_gpus(&self) -> KraitResult<Vec<GpuMetrics>> {
        Err(KraitError::Io(std::io::Error::other("gpu unavailable")))
    }
}

impl IdleBackend for FailingGpuAndIdleBackend {
    fn user_idle_secs(&self) -> KraitResult<u64> {
        Err(KraitError::Io(std::io::Error::other("idle unavailable")))
    }
}

#[test]
fn test_idle_trap_flags_stealth_miner_dropping_load_on_user_input() {
    let dir = tempfile::Builder::new()
        .prefix("krait-idle-trap-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|e| panic!("tempdir failed: {e}"));
    let temp_dir = dir.path().join("Temp");
    fs::create_dir_all(&temp_dir).unwrap_or_else(|e| panic!("mkdir failed: {e}"));
    let fake_miner = temp_dir.join("miner_sim.exe");
    fs::write(&fake_miner, b"benign synthetic miner fixture bytes")
        .unwrap_or_else(|e| panic!("write fixture failed: {e}"));

    let settings = GuardSettings::default();
    let mut correlator = IdleTrapCorrelator::new(settings);
    let ram_inspections = Cell::new(0_u32);

    let mut inspect_ram = |proc_info: &ProcessInfo| -> Vec<RamRuleMatch> {
        ram_inspections.set(ram_inspections.get().saturating_add(1));
        assert_eq!(proc_info.pid, 7777);
        vec![RamRuleMatch {
            rule_name: "krait_sim_stratum_pool".to_string(),
            severity_weight: 30,
            region_address: 0x0040_1000,
            region_size: 4096,
        }]
    };

    // Idle tick 1 at t=1000 (idle=130s): tracked, not armed yet.
    let f1 = correlator.observe(
        &IdleObservation {
            now_unix_secs: 1000,
            user_idle_secs: 130,
            gpu_utilization_percent: Some(12.0),
            processes: vec![make_proc(
                7777,
                "miner_sim.exe",
                Some(fake_miner.clone()),
                82.0,
                256 * MIB,
                0,
            )],
        },
        &mut inspect_ram,
    );
    assert!(f1.is_empty());
    assert_eq!(ram_inspections.get(), 0);

    // Idle tick 2 at t=1012 (span=12s >= 10s, idle=142s): arms and captures forensic snapshot once.
    let f2 = correlator.observe(
        &IdleObservation {
            now_unix_secs: 1012,
            user_idle_secs: 142,
            gpu_utilization_percent: Some(15.0),
            processes: vec![make_proc(
                7777,
                "miner_sim.exe",
                Some(fake_miner.clone()),
                84.0,
                260 * MIB,
                0,
            )],
        },
        &mut inspect_ram,
    );
    assert!(f2.is_empty());
    assert_eq!(ram_inspections.get(), 1);

    // Idle tick 3 at t=1020 (idle=150s): stays armed, does NOT re-inspect RAM.
    let f3 = correlator.observe(
        &IdleObservation {
            now_unix_secs: 1020,
            user_idle_secs: 150,
            gpu_utilization_percent: Some(14.0),
            processes: vec![make_proc(
                7777,
                "miner_sim.exe",
                Some(fake_miner.clone()),
                82.0,
                260 * MIB,
                0,
            )],
        },
        &mut inspect_ram,
    );
    assert!(f3.is_empty());
    assert_eq!(ram_inspections.get(), 1);

    // Active input at t=1022 (+2s <= 6s, idle=0s): CPU drops from peak 84% to 2%.
    let findings = correlator.observe(
        &IdleObservation {
            now_unix_secs: 1022,
            user_idle_secs: 0,
            gpu_utilization_percent: Some(2.0),
            processes: vec![make_proc(
                7777,
                "miner_sim.exe",
                Some(fake_miner.clone()),
                2.0,
                260 * MIB,
                0,
            )],
        },
        &mut inspect_ram,
    );

    assert_eq!(findings.len(), 1);
    let finding = &findings[0];
    assert!(!finding.id.is_empty());
    assert_eq!(finding.pid, 7777);
    assert_eq!(finding.process_name, "miner_sim.exe");
    assert_eq!(finding.exe_path.as_deref(), Some(fake_miner.as_path()));
    assert_eq!(finding.parent_pid, Some(420));
    assert!(
        finding
            .sha256
            .as_deref()
            .is_some_and(|h| h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit())),
        "expected valid 64-char sha256, got {:?}",
        finding.sha256
    );
    assert_eq!(finding.idle_secs_before_drop, 150);
    assert!((finding.peak_cpu_percent - 84.0).abs() < 0.01);
    assert!((finding.post_input_cpu_percent - 2.0).abs() < 0.01);
    assert!(finding.drop_percent > 95.0);
    assert_eq!(finding.drop_latency_secs, 2);
    assert_eq!(finding.detected_unix_secs, 1022);
    assert!(finding.score >= 65);
    assert_eq!(finding.verdict, VerdictKind::Malicious);
    assert_eq!(finding.ram_matches.len(), 1);
    assert_eq!(finding.ram_matches[0].rule_name, "krait_sim_stratum_pool");

    let idle_ev = finding
        .evidence
        .iter()
        .find(|e| {
            e.layer == DetectionLayer::IdleTrap && e.summary.key == "evidence.idle_trap_evasion"
        })
        .unwrap_or_else(|| panic!("missing idle_trap_evasion evidence: {:?}", finding.evidence));
    assert_eq!(idle_ev.weight, 65);
    assert!(idle_ev.summary.params.contains_key("peak_cpu"));
    assert!(idle_ev.summary.params.contains_key("idle_secs"));
    assert!(idle_ev.summary.params.contains_key("drop_percent"));
    assert!(idle_ev.summary.params.contains_key("latency_secs"));

    assert!(finding.evidence.iter().any(|e| {
        e.layer == DetectionLayer::ProcessRam && e.summary.key == "evidence.idle_trap_ram_match"
    }));
    assert!(finding.evidence.iter().any(|e| {
        e.layer == DetectionLayer::IdleTrap && e.summary.key == "evidence.idle_trap_untrusted_path"
    }));

    // Must not double-fire on a subsequent active tick at t=1023 (+3s).
    let repeat = correlator.observe(
        &IdleObservation {
            now_unix_secs: 1023,
            user_idle_secs: 0,
            gpu_utilization_percent: Some(1.0),
            processes: vec![make_proc(
                7777,
                "miner_sim.exe",
                Some(fake_miner),
                1.0,
                260 * MIB,
                0,
            )],
        },
        &mut inspect_ram,
    );
    assert!(repeat.is_empty());
}

#[test]
fn test_idle_trap_flags_stealth_miner_exiting_immediately_on_user_input() {
    let mut correlator = IdleTrapCorrelator::new(GuardSettings::default());

    let proc_hot = make_proc(
        8888,
        "stealth_exit.exe",
        Some(PathBuf::from(
            r"C:\Users\alice\AppData\Local\Programs\stealth_exit.exe",
        )),
        85.0,
        180 * MIB,
        0,
    );

    // Arm across two idle ticks spanning 15s.
    assert!(
        correlator
            .observe(
                &IdleObservation {
                    now_unix_secs: 2000,
                    user_idle_secs: 125,
                    gpu_utilization_percent: None,
                    processes: vec![proc_hot.clone()],
                },
                |_| Vec::new(),
            )
            .is_empty()
    );
    assert!(
        correlator
            .observe(
                &IdleObservation {
                    now_unix_secs: 2015,
                    user_idle_secs: 140,
                    gpu_utilization_percent: None,
                    processes: vec![proc_hot],
                },
                |_| Vec::new(),
            )
            .is_empty()
    );

    // User returns 1s later and process vanished completely.
    let findings = correlator.observe(
        &IdleObservation {
            now_unix_secs: 2016,
            user_idle_secs: 0,
            gpu_utilization_percent: None,
            processes: Vec::new(),
        },
        |_| Vec::new(),
    );

    assert_eq!(findings.len(), 1);
    let finding = &findings[0];
    assert_eq!(finding.pid, 8888);
    assert_eq!(finding.process_name, "stealth_exit.exe");
    assert!((finding.post_input_cpu_percent - 0.0).abs() < 0.01);
    assert!((finding.drop_percent - 100.0).abs() < 0.01);
    assert_eq!(finding.drop_latency_secs, 1);
    assert!(finding.score >= 65);
    assert_eq!(finding.verdict, VerdictKind::Malicious);
}

#[test]
fn test_idle_trap_ignores_daytime_heavy_workload_and_natural_idle_finish() {
    let mut correlator = IdleTrapCorrelator::new(GuardSettings::default());

    // (a) Heavy 85% CPU while active (idle=0s), then drops to 2% -> never fires.
    let daytime_hot = make_proc(9001, "video_encode.exe", None, 85.0, 512 * MIB, 0);
    let daytime_cool = make_proc(9001, "video_encode.exe", None, 2.0, 512 * MIB, 0);
    for (ts, proc_info) in [
        (3000, daytime_hot.clone()),
        (3015, daytime_hot),
        (3016, daytime_cool),
    ] {
        let out = correlator.observe(
            &IdleObservation {
                now_unix_secs: ts,
                user_idle_secs: 0,
                gpu_utilization_percent: None,
                processes: vec![proc_info],
            },
            |_| Vec::new(),
        );
        assert!(
            out.is_empty(),
            "daytime workload must never trigger Idle-Trap"
        );
    }

    // (b) Scheduled job runs at 80% during idle, arms, then naturally drops to 5% while STILL idle (180s).
    let job_hot = make_proc(9002, "indexer.exe", None, 80.0, 200 * MIB, 0);
    let job_done = make_proc(9002, "indexer.exe", None, 5.0, 200 * MIB, 0);
    assert!(
        correlator
            .observe(
                &IdleObservation {
                    now_unix_secs: 4000,
                    user_idle_secs: 130,
                    gpu_utilization_percent: None,
                    processes: vec![job_hot.clone()],
                },
                |_| Vec::new(),
            )
            .is_empty()
    );
    assert!(
        correlator
            .observe(
                &IdleObservation {
                    now_unix_secs: 4015,
                    user_idle_secs: 145,
                    gpu_utilization_percent: None,
                    processes: vec![job_hot],
                },
                |_| Vec::new(),
            )
            .is_empty()
    );
    // Drops to 5% while user is still idle at 180s -> must disarm.
    assert!(
        correlator
            .observe(
                &IdleObservation {
                    now_unix_secs: 4050,
                    user_idle_secs: 180,
                    gpu_utilization_percent: None,
                    processes: vec![job_done.clone()],
                },
                |_| Vec::new(),
            )
            .is_empty()
    );
    // User returns 1s later -> must NOT fire because job disarmed naturally while idle.
    assert!(
        correlator
            .observe(
                &IdleObservation {
                    now_unix_secs: 4051,
                    user_idle_secs: 0,
                    gpu_utilization_percent: None,
                    processes: vec![job_done],
                },
                |_| Vec::new(),
            )
            .is_empty()
    );

    // (c) Protected OS processes are never tracked or flagged.
    let system_hot = make_proc(4, "System", None, 90.0, 100 * MIB, 0);
    assert!(
        correlator
            .observe(
                &IdleObservation {
                    now_unix_secs: 5000,
                    user_idle_secs: 130,
                    gpu_utilization_percent: None,
                    processes: vec![system_hot.clone()],
                },
                |_| Vec::new(),
            )
            .is_empty()
    );
    assert!(
        correlator
            .observe(
                &IdleObservation {
                    now_unix_secs: 5015,
                    user_idle_secs: 145,
                    gpu_utilization_percent: None,
                    processes: vec![system_hot],
                },
                |_| Vec::new(),
            )
            .is_empty()
    );
    assert!(
        correlator
            .observe(
                &IdleObservation {
                    now_unix_secs: 5016,
                    user_idle_secs: 0,
                    gpu_utilization_percent: None,
                    processes: Vec::new(),
                },
                |_| Vec::new(),
            )
            .is_empty()
    );

    // (d) FocusGame profile suppresses alerts completely.
    let mut focus_correlator = IdleTrapCorrelator::new(GuardSettings {
        active_profile: SmartProfile::FocusGame,
        ..GuardSettings::default()
    });
    let miner = make_proc(9003, "miner.exe", None, 88.0, 128 * MIB, 0);
    assert!(
        focus_correlator
            .observe(
                &IdleObservation {
                    now_unix_secs: 6000,
                    user_idle_secs: 200,
                    gpu_utilization_percent: None,
                    processes: vec![miner.clone()],
                },
                |_| Vec::new(),
            )
            .is_empty()
    );
    assert!(
        focus_correlator
            .observe(
                &IdleObservation {
                    now_unix_secs: 6015,
                    user_idle_secs: 215,
                    gpu_utilization_percent: None,
                    processes: vec![miner],
                },
                |_| Vec::new(),
            )
            .is_empty()
    );
    assert!(
        focus_correlator
            .observe(
                &IdleObservation {
                    now_unix_secs: 6016,
                    user_idle_secs: 0,
                    gpu_utilization_percent: None,
                    processes: Vec::new(),
                },
                |_| Vec::new(),
            )
            .is_empty()
    );
}

#[test]
fn test_afk_guard_profile_uses_60s_threshold() {
    let mut standard = IdleTrapCorrelator::new(GuardSettings::default());
    let mut afk = IdleTrapCorrelator::new(GuardSettings {
        active_profile: SmartProfile::AfkGuard,
        ..GuardSettings::default()
    });

    assert_eq!(standard.effective_idle_threshold_secs(), 120);
    assert_eq!(afk.effective_idle_threshold_secs(), 60);

    let miner = make_proc(9100, "afk_miner.exe", None, 80.0, 100 * MIB, 0);
    let obs1 = IdleObservation {
        now_unix_secs: 7000,
        user_idle_secs: 65,
        gpu_utilization_percent: None,
        processes: vec![miner.clone()],
    };
    let obs2 = IdleObservation {
        now_unix_secs: 7015,
        user_idle_secs: 80,
        gpu_utilization_percent: None,
        processes: vec![miner],
    };
    let obs_return = IdleObservation {
        now_unix_secs: 7017,
        user_idle_secs: 0,
        gpu_utilization_percent: None,
        processes: Vec::new(),
    };

    assert!(standard.observe(&obs1, |_| Vec::new()).is_empty());
    assert!(standard.observe(&obs2, |_| Vec::new()).is_empty());
    assert!(
        standard.observe(&obs_return, |_| Vec::new()).is_empty(),
        "Standard profile must not arm below 120s idle"
    );

    assert!(afk.observe(&obs1, |_| Vec::new()).is_empty());
    assert!(afk.observe(&obs2, |_| Vec::new()).is_empty());
    let afk_findings = afk.observe(&obs_return, |_| Vec::new());
    assert_eq!(afk_findings.len(), 1, "AFK Guard must arm at 65s idle");
    assert_eq!(afk_findings[0].pid, 9100);
}

#[test]
fn test_timeline_capture_and_spike_detection_clusters_contiguous_minutes() {
    let mock = MockPlatform::new();
    mock.configure(|state| {
        state.user_idle_secs = 240;
        state.gpus = vec![
            GpuMetrics {
                name: "iGPU".to_string(),
                vendor: "Intel".to_string(),
                utilization_percent: Some(14.0),
                memory_used_bytes: Some(512 * MIB),
                memory_total_bytes: Some(2048 * MIB),
                temperature_celsius: Some(44),
            },
            GpuMetrics {
                name: "RTX Sim".to_string(),
                vendor: "NVIDIA".to_string(),
                utilization_percent: Some(78.5),
                memory_used_bytes: Some(3072 * MIB),
                memory_total_bytes: Some(8192 * MIB),
                temperature_celsius: Some(71),
            },
        ];
        state.processes = vec![
            make_proc(101, "p1.exe", None, 40.0, 200 * MIB, 0),
            make_proc(102, "p2.exe", None, 35.0, 150 * MIB, 0),
            make_proc(103, "p3.exe", None, 20.0, 100 * MIB, 0),
            make_proc(104, "p4.exe", None, 15.0, 90 * MIB, 0),
            make_proc(105, "p5.exe", None, 10.0, 80 * MIB, 0),
            make_proc(106, "disk_heavy.exe", None, 5.0, 50 * MIB, 60 * MIB),
        ];
    });

    let (sample, gpus) = capture_timeline_sample(&mock, &mock, &mock, 1_800_000_000)
        .unwrap_or_else(|e| panic!("capture_timeline_sample failed: {e}"));
    assert_eq!(gpus.len(), 2);
    assert_eq!(sample.timestamp_unix_secs, 1_800_000_000);
    assert!(
        (sample.cpu_percent - 100.0).abs() < 0.01,
        "total CPU must clamp to 100%"
    );
    assert_eq!(sample.gpu_utilization_percent, Some(78.5));
    assert_eq!(sample.user_idle_secs, 240);
    assert_eq!(sample.disk_write_bytes_per_sec, 60 * MIB);
    assert_eq!(sample.top_processes.len(), 5, "must keep top 5 processes");
    assert!(
        sample.top_processes.iter().any(|p| p.pid == 106),
        "heavy disk writer must be retained in top 5"
    );

    // Graceful degradation when GPU and idle backends error.
    let failing = FailingGpuAndIdleBackend;
    let (degraded_sample, degraded_gpus) =
        capture_timeline_sample(&mock, &failing, &failing, 1_800_000_060)
            .unwrap_or_else(|e| panic!("degraded capture failed: {e}"));
    assert!(degraded_gpus.is_empty());
    assert_eq!(degraded_sample.gpu_utilization_percent, None);
    assert_eq!(degraded_sample.user_idle_secs, 0);

    // Feed 10 synthetic samples with a 3-minute 90% CPU spike during idle.
    let base: i64 = 1_800_000_000;
    let mut samples = Vec::new();
    for i in 0..10_i64 {
        let is_spike = (3..=5).contains(&i);
        let cpu = if is_spike { 90.0 } else { 15.0 };
        let idle = if is_spike { 180 + (i - 3) * 60 } else { 0 };
        let top = if is_spike {
            vec![TimelineProcessEntry {
                pid: 4242,
                name: "idle_miner.exe".to_string(),
                cpu_percent: 88.0,
                memory_bytes: 300 * MIB,
                disk_write_bytes_per_sec: 0,
            }]
        } else {
            vec![TimelineProcessEntry {
                pid: 100,
                name: "browser.exe".to_string(),
                cpu_percent: 12.0,
                memory_bytes: 400 * MIB,
                disk_write_bytes_per_sec: 0,
            }]
        };
        samples.push(TimelineSample {
            timestamp_unix_secs: base + i * 60,
            cpu_percent: cpu,
            memory_used_bytes: 2048 * MIB,
            memory_total_bytes: 8192 * MIB,
            disk_write_bytes_per_sec: 0,
            gpu_utilization_percent: None,
            user_idle_secs: u64::try_from(idle).unwrap_or(0),
            top_processes: top,
        });
    }

    let spikes = detect_timeline_spikes(&samples);
    assert_eq!(spikes.len(), 1);
    let spike = &spikes[0];
    assert_eq!(spike.start_unix_secs, base + 180);
    assert_eq!(spike.end_unix_secs, base + 300);
    assert!((spike.peak_cpu_percent - 90.0).abs() < 0.01);
    assert!(spike.during_idle);
    assert_eq!(spike.primary_pid, 4242);
    assert_eq!(spike.primary_process_name, "idle_miner.exe");
    assert_eq!(spike.summary.key, "timeline.spike_summary_idle_cpu");
    assert_eq!(
        spike.summary.params.get("process").map(String::as_str),
        Some("idle_miner.exe")
    );
    assert_eq!(
        spike.summary.params.get("duration").map(String::as_str),
        Some("2m")
    );

    // Also verify GPU-only and disk-only spikes emit their dedicated localized summary keys.
    let gpu_and_disk_samples = vec![
        TimelineSample {
            timestamp_unix_secs: base + 1_000,
            cpu_percent: 20.0,
            memory_used_bytes: 1024 * MIB,
            memory_total_bytes: 8192 * MIB,
            disk_write_bytes_per_sec: 0,
            gpu_utilization_percent: Some(SPIKE_GPU_THRESHOLD + 12.0),
            user_idle_secs: 0,
            top_processes: vec![TimelineProcessEntry {
                pid: 5100,
                name: "blender.exe".to_string(),
                cpu_percent: 18.0,
                memory_bytes: 1024 * MIB,
                disk_write_bytes_per_sec: 0,
            }],
        },
        TimelineSample {
            timestamp_unix_secs: base + 1_500,
            cpu_percent: SPIKE_CPU_THRESHOLD - 40.0,
            memory_used_bytes: 1024 * MIB,
            memory_total_bytes: 8192 * MIB,
            disk_write_bytes_per_sec: SPIKE_DISK_WRITE_BPS + 20 * MIB,
            gpu_utilization_percent: Some(5.0),
            user_idle_secs: 0,
            top_processes: vec![TimelineProcessEntry {
                pid: 5200,
                name: "backup.exe".to_string(),
                cpu_percent: 12.0,
                memory_bytes: 256 * MIB,
                disk_write_bytes_per_sec: SPIKE_DISK_WRITE_BPS + 20 * MIB,
            }],
        },
    ];
    let extra_spikes = detect_timeline_spikes(&gpu_and_disk_samples);
    assert_eq!(extra_spikes.len(), 2);
    assert_eq!(extra_spikes[0].summary.key, "timeline.spike_summary_gpu");
    assert_eq!(extra_spikes[0].primary_process_name, "blender.exe");
    assert_eq!(extra_spikes[1].summary.key, "timeline.spike_summary_disk");
    assert_eq!(extra_spikes[1].primary_process_name, "backup.exe");
    assert!(extra_spikes[1].summary.params.contains_key("rate"));
}

#[test]
fn test_idle_trap_gpu_evasion_and_stale_window_expiry() {
    let mut correlator = IdleTrapCorrelator::new(GuardSettings::default());
    let gpu_miner = make_proc(
        9300,
        "gpu_miner.exe",
        Some(PathBuf::from("/home/user/Downloads/gpu_miner")),
        18.0,
        400 * MIB,
        0,
    );

    assert!(
        correlator
            .observe(
                &IdleObservation {
                    now_unix_secs: 8000,
                    user_idle_secs: 130,
                    gpu_utilization_percent: Some(82.0),
                    processes: vec![gpu_miner.clone()],
                },
                |_| Vec::new(),
            )
            .is_empty()
    );
    assert!(
        correlator
            .observe(
                &IdleObservation {
                    now_unix_secs: 8012,
                    user_idle_secs: 142,
                    gpu_utilization_percent: Some(88.0),
                    processes: vec![gpu_miner.clone()],
                },
                |_| Vec::new(),
            )
            .is_empty()
    );

    // GPU drops from 88% to 3% within 2s of user input returning.
    let findings = correlator.observe(
        &IdleObservation {
            now_unix_secs: 8014,
            user_idle_secs: 0,
            gpu_utilization_percent: Some(3.0),
            processes: vec![make_proc(
                9300,
                "gpu_miner.exe",
                Some(PathBuf::from("/home/user/Downloads/gpu_miner")),
                14.0,
                400 * MIB,
                0,
            )],
        },
        |_| Vec::new(),
    );
    assert_eq!(findings.len(), 1);
    let finding = &findings[0];
    assert_eq!(finding.verdict, VerdictKind::Malicious);
    assert!(finding.score >= 65);
    assert!(finding.evidence.iter().any(|e| {
        e.layer == DetectionLayer::IdleTrap && e.summary.key == "evidence.idle_trap_gpu_evasion"
    }));
    assert!(finding.evidence.iter().any(|e| {
        e.layer == DetectionLayer::IdleTrap && e.summary.key == "evidence.idle_trap_untrusted_path"
    }));

    // Verify latency within <= 6s fires (accounting for 2s polling + inspection jitter).
    let jitter_proc = make_proc(9305, "jitter_miner.exe", None, 86.0, 200 * MIB, 0);
    assert!(
        correlator
            .observe(
                &IdleObservation {
                    now_unix_secs: 8500,
                    user_idle_secs: 130,
                    gpu_utilization_percent: None,
                    processes: vec![jitter_proc.clone()],
                },
                |_| Vec::new(),
            )
            .is_empty()
    );
    assert!(
        correlator
            .observe(
                &IdleObservation {
                    now_unix_secs: 8512,
                    user_idle_secs: 142,
                    gpu_utilization_percent: None,
                    processes: vec![jitter_proc],
                },
                |_| Vec::new(),
            )
            .is_empty()
    );
    let within_six = correlator.observe(
        &IdleObservation {
            now_unix_secs: 8518, // +6s == 6s window
            user_idle_secs: 0,
            gpu_utilization_percent: None,
            processes: Vec::new(),
        },
        |_| Vec::new(),
    );
    assert_eq!(
        within_six.len(),
        1,
        "drops within <= 6s latency window must fire"
    );
    assert_eq!(within_six[0].drop_latency_secs, 6);

    // Verify stale evasion window (> 6s after last idle tick) does NOT fire.
    let late_proc = make_proc(9301, "late_worker.exe", None, 85.0, 200 * MIB, 0);
    assert!(
        correlator
            .observe(
                &IdleObservation {
                    now_unix_secs: 9000,
                    user_idle_secs: 130,
                    gpu_utilization_percent: None,
                    processes: vec![late_proc.clone()],
                },
                |_| Vec::new(),
            )
            .is_empty()
    );
    assert!(
        correlator
            .observe(
                &IdleObservation {
                    now_unix_secs: 9012,
                    user_idle_secs: 142,
                    gpu_utilization_percent: None,
                    processes: vec![late_proc],
                },
                |_| Vec::new(),
            )
            .is_empty()
    );
    let expired = correlator.observe(
        &IdleObservation {
            now_unix_secs: 9019, // +7s > 6s window
            user_idle_secs: 0,
            gpu_utilization_percent: None,
            processes: Vec::new(),
        },
        |_| Vec::new(),
    );
    assert!(
        expired.is_empty(),
        "drops outside <= 6s latency window must not fire"
    );

    // Verify switching to FocusGame via update_settings clears any armed candidate.
    let mid_idle_proc = make_proc(9302, "mid_idle.exe", None, 85.0, 200 * MIB, 0);
    assert!(
        correlator
            .observe(
                &IdleObservation {
                    now_unix_secs: 9500,
                    user_idle_secs: 130,
                    gpu_utilization_percent: None,
                    processes: vec![mid_idle_proc.clone()],
                },
                |_| Vec::new(),
            )
            .is_empty()
    );
    assert!(
        correlator
            .observe(
                &IdleObservation {
                    now_unix_secs: 9515,
                    user_idle_secs: 145,
                    gpu_utilization_percent: None,
                    processes: vec![mid_idle_proc],
                },
                |_| Vec::new(),
            )
            .is_empty()
    );
    correlator.update_settings(GuardSettings {
        active_profile: SmartProfile::FocusGame,
        ..GuardSettings::default()
    });
    correlator.update_settings(GuardSettings::default());
    assert!(
        correlator
            .observe(
                &IdleObservation {
                    now_unix_secs: 9516,
                    user_idle_secs: 0,
                    gpu_utilization_percent: None,
                    processes: Vec::new(),
                },
                |_| Vec::new(),
            )
            .is_empty(),
        "update_settings to FocusGame must clear previously armed candidates"
    );
}

#[test]
fn test_idle_trap_missing_gpu_telemetry_on_active_return_does_not_false_positive() {
    let mut correlator = IdleTrapCorrelator::new(GuardSettings::default());
    let gpu_workload = make_proc(9400, "render_gpu.exe", None, 18.0, 500 * MIB, 0);

    // Arm GPU-only workload while idle.
    assert!(
        correlator
            .observe(
                &IdleObservation {
                    now_unix_secs: 10_000,
                    user_idle_secs: 130,
                    gpu_utilization_percent: Some(85.0),
                    processes: vec![gpu_workload.clone()],
                },
                |_| Vec::new(),
            )
            .is_empty()
    );
    assert!(
        correlator
            .observe(
                &IdleObservation {
                    now_unix_secs: 10_012,
                    user_idle_secs: 142,
                    gpu_utilization_percent: Some(86.0),
                    processes: vec![gpu_workload.clone()],
                },
                |_| Vec::new(),
            )
            .is_empty()
    );

    // User returns, process is still running, but GPU query transiently fails (`None`).
    let findings = correlator.observe(
        &IdleObservation {
            now_unix_secs: 10_014,
            user_idle_secs: 0,
            gpu_utilization_percent: None,
            processes: vec![gpu_workload],
        },
        |_| Vec::new(),
    );
    assert!(
        findings.is_empty(),
        "transient missing GPU telemetry (None) must not falsely flag a live GPU workload"
    );
}

#[test]
fn test_idle_trap_gpu_only_cpu_dip_while_gpu_stays_high_does_not_trigger() {
    let mut correlator = IdleTrapCorrelator::new(GuardSettings::default());
    let gpu_workload = make_proc(9401, "cuda_train.exe", None, 20.0, 600 * MIB, 0);

    assert!(
        correlator
            .observe(
                &IdleObservation {
                    now_unix_secs: 11_000,
                    user_idle_secs: 130,
                    gpu_utilization_percent: Some(90.0),
                    processes: vec![gpu_workload.clone()],
                },
                |_| Vec::new(),
            )
            .is_empty()
    );
    assert!(
        correlator
            .observe(
                &IdleObservation {
                    now_unix_secs: 11_012,
                    user_idle_secs: 142,
                    gpu_utilization_percent: Some(92.0),
                    processes: vec![gpu_workload],
                },
                |_| Vec::new(),
            )
            .is_empty()
    );

    // CPU dips from 20% to 2% (>70% CPU dip), but GPU stays high at 88%.
    let findings = correlator.observe(
        &IdleObservation {
            now_unix_secs: 11_014,
            user_idle_secs: 0,
            gpu_utilization_percent: Some(88.0),
            processes: vec![make_proc(9401, "cuda_train.exe", None, 2.0, 600 * MIB, 0)],
        },
        |_| Vec::new(),
    );
    assert!(
        findings.is_empty(),
        "minor CPU dip on a GPU-only candidate while GPU remains high must not emit a finding"
    );
}

#[test]
fn test_idle_trap_dual_cpu_gpu_evidence_accuracy_and_raised_threshold_vanish() {
    // Case A: Dual-hot candidate where ONLY GPU drops while CPU stays high.
    let mut correlator = IdleTrapCorrelator::new(GuardSettings::default());
    let dual_proc = make_proc(9402, "dual_miner.exe", None, 84.0, 500 * MIB, 0);

    assert!(
        correlator
            .observe(
                &IdleObservation {
                    now_unix_secs: 12_000,
                    user_idle_secs: 130,
                    gpu_utilization_percent: Some(86.0),
                    processes: vec![dual_proc.clone()],
                },
                |_| Vec::new(),
            )
            .is_empty()
    );
    assert!(
        correlator
            .observe(
                &IdleObservation {
                    now_unix_secs: 12_012,
                    user_idle_secs: 142,
                    gpu_utilization_percent: Some(88.0),
                    processes: vec![dual_proc],
                },
                |_| Vec::new(),
            )
            .is_empty()
    );

    let gpu_only_drop = correlator.observe(
        &IdleObservation {
            now_unix_secs: 12_014,
            user_idle_secs: 0,
            gpu_utilization_percent: Some(2.0),
            processes: vec![make_proc(9402, "dual_miner.exe", None, 80.0, 500 * MIB, 0)],
        },
        |_| Vec::new(),
    );
    assert_eq!(gpu_only_drop.len(), 1);
    let f_gpu = &gpu_only_drop[0];
    assert_eq!(f_gpu.verdict, VerdictKind::Malicious);
    assert_eq!(f_gpu.score, 65);
    assert!(
        !f_gpu
            .evidence
            .iter()
            .any(|e| e.summary.key == "evidence.idle_trap_evasion"),
        "must not emit CPU evasion evidence when CPU remained at 80%"
    );
    let gpu_ev = f_gpu
        .evidence
        .iter()
        .find(|e| e.summary.key == "evidence.idle_trap_gpu_evasion")
        .unwrap_or_else(|| panic!("missing GPU evasion evidence: {:?}", f_gpu.evidence));
    assert_eq!(gpu_ev.layer, DetectionLayer::IdleTrap);
    assert_eq!(gpu_ev.weight, 65);

    // Case B: Dual-hot candidate where ONLY CPU drops while GPU stays high.
    let dual_proc_b = make_proc(9403, "dual_cpu_drop.exe", None, 85.0, 500 * MIB, 0);
    assert!(
        correlator
            .observe(
                &IdleObservation {
                    now_unix_secs: 13_000,
                    user_idle_secs: 130,
                    gpu_utilization_percent: Some(84.0),
                    processes: vec![dual_proc_b.clone()],
                },
                |_| Vec::new(),
            )
            .is_empty()
    );
    assert!(
        correlator
            .observe(
                &IdleObservation {
                    now_unix_secs: 13_012,
                    user_idle_secs: 142,
                    gpu_utilization_percent: Some(86.0),
                    processes: vec![dual_proc_b],
                },
                |_| Vec::new(),
            )
            .is_empty()
    );
    let cpu_only_drop = correlator.observe(
        &IdleObservation {
            now_unix_secs: 13_014,
            user_idle_secs: 0,
            gpu_utilization_percent: Some(82.0),
            processes: vec![make_proc(
                9403,
                "dual_cpu_drop.exe",
                None,
                4.0,
                500 * MIB,
                0,
            )],
        },
        |_| Vec::new(),
    );
    assert_eq!(cpu_only_drop.len(), 1);
    let f_cpu = &cpu_only_drop[0];
    assert_eq!(f_cpu.verdict, VerdictKind::Malicious);
    assert_eq!(f_cpu.score, 65);
    assert!(
        !f_cpu
            .evidence
            .iter()
            .any(|e| e.summary.key == "evidence.idle_trap_gpu_evasion"),
        "must not emit GPU evasion evidence when GPU stayed at 82%"
    );
    assert!(
        f_cpu
            .evidence
            .iter()
            .any(|e| e.summary.key == "evidence.idle_trap_evasion" && e.weight == 65)
    );

    // Case C: Thresholds raised after arming, then armed process vanishes on user input.
    let mut raised_correlator = IdleTrapCorrelator::new(GuardSettings::default());
    let armed_proc = make_proc(9404, "raised_vanish.exe", None, 70.0, 200 * MIB, 0);
    assert!(
        raised_correlator
            .observe(
                &IdleObservation {
                    now_unix_secs: 14_000,
                    user_idle_secs: 130,
                    gpu_utilization_percent: None,
                    processes: vec![armed_proc.clone()],
                },
                |_| Vec::new(),
            )
            .is_empty()
    );
    assert!(
        raised_correlator
            .observe(
                &IdleObservation {
                    now_unix_secs: 14_012,
                    user_idle_secs: 142,
                    gpu_utilization_percent: None,
                    processes: vec![armed_proc],
                },
                |_| Vec::new(),
            )
            .is_empty()
    );
    raised_correlator.update_settings(GuardSettings {
        idle_cpu_threshold: 95.0,
        idle_gpu_threshold: 95.0,
        ..GuardSettings::default()
    });
    let vanished_after_raise = raised_correlator.observe(
        &IdleObservation {
            now_unix_secs: 14_014,
            user_idle_secs: 0,
            gpu_utilization_percent: None,
            processes: Vec::new(),
        },
        |_| Vec::new(),
    );
    assert_eq!(vanished_after_raise.len(), 1);
    let f_vanish = &vanished_after_raise[0];
    assert_eq!(f_vanish.verdict, VerdictKind::Malicious);
    assert!(f_vanish.score >= 65);
    assert!(
        f_vanish
            .evidence
            .iter()
            .any(|e| e.layer == DetectionLayer::IdleTrap && e.weight == 65),
        "every emitted finding must carry a +65 IdleTrap evidence item"
    );
}

#[test]
fn test_idle_trap_detects_pid_reuse_on_active_return_as_vanished() {
    // Subcase 1: Armed miner exits and OS reuses the exact same PID for a different process name.
    let mut correlator = IdleTrapCorrelator::new(GuardSettings::default());
    let miner = make_proc(
        9500,
        "stealth_miner.exe",
        Some(PathBuf::from(
            r"C:\Users\alice\AppData\Local\stealth_miner.exe",
        )),
        85.0,
        256 * MIB,
        0,
    );
    assert!(
        correlator
            .observe(
                &IdleObservation {
                    now_unix_secs: 15_000,
                    user_idle_secs: 130,
                    gpu_utilization_percent: None,
                    processes: vec![miner.clone()],
                },
                |_| Vec::new(),
            )
            .is_empty()
    );
    assert!(
        correlator
            .observe(
                &IdleObservation {
                    now_unix_secs: 15_012,
                    user_idle_secs: 142,
                    gpu_utilization_percent: None,
                    processes: vec![miner],
                },
                |_| Vec::new(),
            )
            .is_empty()
    );

    // Same PID 9500 is now occupied by a completely different process running at 70% CPU.
    let findings = correlator.observe(
        &IdleObservation {
            now_unix_secs: 15_014,
            user_idle_secs: 0,
            gpu_utilization_percent: None,
            processes: vec![make_proc(
                9500,
                "notepad.exe",
                Some(PathBuf::from(r"C:\Windows\System32\notepad.exe")),
                70.0,
                64 * MIB,
                0,
            )],
        },
        |_| Vec::new(),
    );
    assert_eq!(findings.len(), 1);
    let f1 = &findings[0];
    assert_eq!(f1.pid, 9500);
    assert_eq!(f1.process_name, "stealth_miner.exe");
    assert!((f1.post_input_cpu_percent - 0.0).abs() < 0.01);
    assert!((f1.drop_percent - 100.0).abs() < 0.01);
    assert_eq!(f1.verdict, VerdictKind::Malicious);

    // Subcase 2: Same PID and same process name, but different executable path -> also PID reuse.
    let miner_b = make_proc(
        9501,
        "worker.exe",
        Some(PathBuf::from(r"C:\Users\alice\Downloads\worker.exe")),
        82.0,
        200 * MIB,
        0,
    );
    assert!(
        correlator
            .observe(
                &IdleObservation {
                    now_unix_secs: 16_000,
                    user_idle_secs: 130,
                    gpu_utilization_percent: None,
                    processes: vec![miner_b.clone()],
                },
                |_| Vec::new(),
            )
            .is_empty()
    );
    assert!(
        correlator
            .observe(
                &IdleObservation {
                    now_unix_secs: 16_012,
                    user_idle_secs: 142,
                    gpu_utilization_percent: None,
                    processes: vec![miner_b],
                },
                |_| Vec::new(),
            )
            .is_empty()
    );

    let findings_b = correlator.observe(
        &IdleObservation {
            now_unix_secs: 16_013,
            user_idle_secs: 0,
            gpu_utilization_percent: None,
            processes: vec![make_proc(
                9501,
                "worker.exe",
                Some(PathBuf::from(r"C:\Program Files\LegitApp\worker.exe")),
                75.0,
                100 * MIB,
                0,
            )],
        },
        |_| Vec::new(),
    );
    assert_eq!(findings_b.len(), 1);
    assert_eq!(findings_b[0].pid, 9501);
    assert!((findings_b[0].post_input_cpu_percent - 0.0).abs() < 0.01);
    assert!((findings_b[0].drop_percent - 100.0).abs() < 0.01);
    assert_eq!(findings_b[0].verdict, VerdictKind::Malicious);
}
