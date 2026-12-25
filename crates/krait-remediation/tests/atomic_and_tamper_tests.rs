use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use krait_common::elevation::{ElevatedRequest, ElevatedResponse};
use krait_common::error::{KraitError, KraitResult};
use krait_common::guard::{
    AtomicRemediationPlan, AtomicRemediationStep, AtomicRemediationTarget, TamperFinding,
    TamperKind, TamperRepairResult, TamperSeverity,
};
use krait_common::i18n::LocalizedText;
use krait_common::models::{
    ProcessControlAction, ProcessInfo, StartupEntry, StartupImpact, StartupOrigin, StartupScope,
};
use krait_common::security::SignatureStatus;
use krait_common::store::LocalStore;
use krait_engine::quarantine::QuarantineVault;
use krait_platform::PlatformBundle;
use krait_platform::mock::MockPlatform;
use krait_platform::traits::{ProcessBackend, StartupBackend, TamperBackend};
use krait_remediation::atomic::{build_atomic_remediation_plan, execute_atomic_remediation};
use krait_remediation::tamper::TamperAuditor;
use tempfile::TempDir;

fn test_tempdir() -> TempDir {
    let base = Path::new(env!("CARGO_TARGET_TMPDIR"));
    fs::create_dir_all(base).expect("create target tmpdir");
    tempfile::Builder::new()
        .prefix("krait-atomic-tamper-")
        .tempdir_in(base)
        .expect("create tempdir in CARGO_TARGET_TMPDIR")
}

fn sample_process(
    pid: u32,
    parent_pid: Option<u32>,
    name: &str,
    exe: Option<PathBuf>,
) -> ProcessInfo {
    ProcessInfo {
        pid,
        parent_pid,
        name: name.to_string(),
        exe_path: exe,
        cpu_percent: 25.0,
        memory_bytes: 32 * 1024 * 1024,
        disk_write_bytes_per_sec: 0,
        disk_written_total_bytes: 0,
        is_frozen: false,
        is_throttled: false,
        is_protected: false,
        hogs: Vec::new(),
    }
}

fn sample_startup(id: &str, name: &str, exe: &Path, enabled: bool) -> StartupEntry {
    StartupEntry {
        id: id.to_string(),
        name: name.to_string(),
        command: format!("\"{}\" --hidden", exe.display()),
        executable_path: Some(exe.to_path_buf()),
        declared_publisher: None,
        verified_signature: false,
        signature_status: SignatureStatus::Unsigned,
        origin: StartupOrigin::UserTempOrDownloads,
        impact: StartupImpact::High,
        impact_is_estimate: true,
        scope: StartupScope::User,
        source_kind: "registry_run".to_string(),
        source_location: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".to_string(),
        enabled,
        requires_elevation: false,
    }
}

struct RecordingPlatform {
    events: Arc<Mutex<Vec<String>>>,
    watched_binary: PathBuf,
    tamper_findings: Vec<TamperFinding>,
    exited_pids: Vec<u32>,
}

impl RecordingPlatform {
    fn record(&self, event: impl Into<String>) {
        if let Ok(mut guard) = self.events.lock() {
            guard.push(event.into());
        }
    }
}

impl ProcessBackend for RecordingPlatform {
    fn list_processes(&self) -> KraitResult<Vec<ProcessInfo>> {
        Ok(Vec::new())
    }

    fn apply_control(
        &self,
        pid: u32,
        _name: &str,
        action: ProcessControlAction,
    ) -> KraitResult<()> {
        if self.exited_pids.contains(&pid) {
            return Err(KraitError::NotFound(format!("pid {pid} exited")));
        }
        let binary_present = self.watched_binary.exists();
        match action {
            ProcessControlAction::Freeze => {
                self.record(format!("freeze:{pid}:binary_present={binary_present}"));
            }
            ProcessControlAction::Terminate => {
                self.record(format!("terminate:{pid}:binary_present={binary_present}"));
            }
            other => {
                self.record(format!("control:{pid}:{other:?}"));
            }
        }
        Ok(())
    }

    fn reveal_path(&self, _path: &Path) -> KraitResult<()> {
        Ok(())
    }
}

impl StartupBackend for RecordingPlatform {
    fn list_startup_entries(&self) -> KraitResult<Vec<StartupEntry>> {
        Ok(Vec::new())
    }

    fn set_startup_enabled(&self, entry: &StartupEntry, enabled: bool) -> KraitResult<String> {
        let binary_present = self.watched_binary.exists();
        self.record(format!(
            "startup:{}:enabled={enabled}:binary_present={binary_present}",
            entry.id
        ));
        Ok(serde_json::json!({ "kind": "mock", "id": entry.id, "enabled": enabled }).to_string())
    }
}

impl TamperBackend for RecordingPlatform {
    fn audit_tampering(&self) -> KraitResult<Vec<TamperFinding>> {
        let binary_present = self.watched_binary.exists();
        self.record(format!("tamper_audit:binary_present={binary_present}"));
        Ok(self.tamper_findings.clone())
    }

    fn repair_tampering(&self, kind: TamperKind, target: &str) -> KraitResult<TamperRepairResult> {
        self.record(format!("tamper_repair:{kind:?}:{target}"));
        Ok(TamperRepairResult {
            finding_id: target.to_string(),
            repaired: true,
            detail: LocalizedText::new("tamper.repaired_hosts_line"),
        })
    }
}

fn bundle_with_recording(recording: Arc<RecordingPlatform>) -> PlatformBundle {
    let mut bundle = MockPlatform::new().into_bundle();
    bundle.processes = recording.clone();
    bundle.startup = recording.clone();
    bundle.tamper = recording;
    bundle
}

#[test]
fn test_atomic_remediation_executes_exact_five_step_order_for_watchdog_pair() {
    let dir = test_tempdir();
    let binary_path = dir.path().join("synthetic_miner_watchdog.bin");
    let unrelated_path = dir.path().join("innocent_editor.bin");
    fs::write(
        &binary_path,
        b"synthetic-benign-miner-payload-for-atomic-test",
    )
    .expect("write synthetic binary");
    fs::write(&unrelated_path, b"benign-editor").expect("write unrelated binary");

    let processes = vec![
        sample_process(
            2000,
            Some(500),
            "miner_parent.exe",
            Some(binary_path.clone()),
        ),
        sample_process(
            2001,
            Some(2000),
            "miner_child.exe",
            Some(binary_path.clone()),
        ),
        sample_process(
            2002,
            Some(777),
            "miner_watchdog.exe",
            Some(binary_path.clone()),
        ),
        sample_process(3000, Some(500), "editor.exe", Some(unrelated_path.clone())),
        // Critical OS child under root must be excluded from plan automatically.
        sample_process(4, Some(2000), "System", None),
    ];

    let matching_startup = sample_startup("run:miner", "MinerAutostart", &binary_path, true);
    let already_disabled_startup =
        sample_startup("run:miner_disabled", "MinerDisabled", &binary_path, false);
    let unrelated_startup = sample_startup("run:editor", "EditorAutostart", &unrelated_path, true);

    let plan = build_atomic_remediation_plan(
        2000,
        &processes,
        &[
            matching_startup.clone(),
            already_disabled_startup,
            unrelated_startup,
        ],
    )
    .expect("build atomic plan");

    let planned_pids: Vec<u32> = plan.process_tree.iter().map(|t| t.pid).collect();
    assert_eq!(planned_pids, vec![2000, 2001, 2002]);
    assert_eq!(plan.matching_startup_entries.len(), 1);
    assert_eq!(plan.matching_startup_entries[0].id, "run:miner");
    assert_eq!(plan.binaries_to_quarantine.len(), 1);

    let tamper_finding = TamperFinding {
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

    let events = Arc::new(Mutex::new(Vec::new()));
    let recording = Arc::new(RecordingPlatform {
        events: events.clone(),
        watched_binary: binary_path.clone(),
        tamper_findings: vec![tamper_finding.clone()],
        exited_pids: Vec::new(),
    });
    let bundle = bundle_with_recording(recording);

    let store = LocalStore::open(&dir.path().join("krait.db")).expect("open store");
    let vault =
        QuarantineVault::open(&dir.path().join("vault"), bundle.secrets.clone()).expect("vault");

    let report = execute_atomic_remediation(&plan, &bundle, None, &vault, &store)
        .expect("execute atomic remediation");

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
    assert_eq!(report.frozen_pids, vec![2000, 2001, 2002]);
    assert_eq!(report.disabled_startup_ids, vec!["run:miner".to_string()]);
    assert_eq!(report.quarantined_ids.len(), 1);
    assert_eq!(report.terminated_pids, vec![2000, 2001, 2002]);
    assert_eq!(report.tamper_findings, vec![tamper_finding]);
    assert!(report.warnings.is_empty());

    // Original binary must have been removed into encrypted quarantine; unrelated binary untouched.
    assert!(!binary_path.exists());
    assert!(unrelated_path.exists());
    assert_eq!(
        store
            .list_quarantine_entries()
            .expect("list quarantine")
            .len(),
        1
    );
    assert!(
        store
            .take_startup_undo("run:miner")
            .expect("startup undo")
            .is_some()
    );

    // Exact causal ordering check:
    // 1) ALL 3 PIDs frozen while binary still exists
    // 2) Startup entry disabled while binary still exists
    // 3) Binary quarantined BEFORE any PID is terminated (binary_present=false at terminate!)
    // 4) ALL 3 PIDs terminated
    // 5) Tamper audit runs strictly last
    let log = events.lock().expect("events lock").clone();
    assert_eq!(
        log,
        vec![
            "freeze:2000:binary_present=true",
            "freeze:2001:binary_present=true",
            "freeze:2002:binary_present=true",
            "startup:run:miner:enabled=false:binary_present=true",
            "terminate:2000:binary_present=false",
            "terminate:2001:binary_present=false",
            "terminate:2002:binary_present=false",
            "tamper_audit:binary_present=false",
        ]
    );
}

#[test]
fn test_atomic_remediation_refuses_critical_os_process_before_touching_anything() {
    let dir = test_tempdir();
    let binary_path = dir.path().join("should_not_be_touched.bin");
    fs::write(&binary_path, b"untouched").expect("write binary");

    let store = LocalStore::open(&dir.path().join("krait.db")).expect("open store");
    let events = Arc::new(Mutex::new(Vec::new()));
    let recording = Arc::new(RecordingPlatform {
        events: events.clone(),
        watched_binary: binary_path.clone(),
        tamper_findings: Vec::new(),
        exited_pids: Vec::new(),
    });
    let bundle = bundle_with_recording(recording);
    let vault =
        QuarantineVault::open(&dir.path().join("vault"), bundle.secrets.clone()).expect("vault");

    // 1. Planning against critical OS PIDs/names must immediately fail closed with SafetyViolation.
    let critical_procs = vec![
        sample_process(1, None, "init", None),
        sample_process(600, Some(4), "lsass.exe", None),
        sample_process(601, Some(4), "csrss.exe", None),
    ];
    for pid in [1_u32, 600, 601] {
        let err = build_atomic_remediation_plan(pid, &critical_procs, &[])
            .expect_err("critical OS root must fail");
        assert!(
            matches!(err, KraitError::SafetyViolation { .. }),
            "expected SafetyViolation for pid {pid}, got {err:?}"
        );
    }

    // 2. Executing a hand-crafted plan containing ANY critical OS target must fail with ZERO side effects.
    for (crit_pid, crit_name) in [(1_u32, "init"), (600, "lsass.exe"), (601, "csrss.exe")] {
        let plan = AtomicRemediationPlan {
            root_pid: 2000,
            process_tree: vec![
                AtomicRemediationTarget {
                    pid: 2000,
                    name: "miner.exe".to_string(),
                    exe_path: Some(binary_path.clone()),
                },
                AtomicRemediationTarget {
                    pid: crit_pid,
                    name: crit_name.to_string(),
                    exe_path: None,
                },
            ],
            matching_startup_entries: vec![sample_startup(
                "run:miner",
                "Miner",
                &binary_path,
                true,
            )],
            binaries_to_quarantine: vec![binary_path.clone()],
        };

        let err = execute_atomic_remediation(&plan, &bundle, None, &vault, &store)
            .expect_err("critical OS target in plan must be rejected");
        assert!(
            matches!(err, KraitError::SafetyViolation { .. }),
            "expected SafetyViolation for ({crit_pid}, {crit_name}), got {err:?}"
        );
    }

    // 3. Empty process_tree must fail with InvalidInput and zero side effects.
    let empty_plan = AtomicRemediationPlan {
        root_pid: 2000,
        process_tree: Vec::new(),
        matching_startup_entries: vec![sample_startup("run:miner", "Miner", &binary_path, true)],
        binaries_to_quarantine: vec![binary_path.clone()],
    };
    let err = execute_atomic_remediation(&empty_plan, &bundle, None, &vault, &store)
        .expect_err("empty plan must be rejected");
    assert!(matches!(err, KraitError::InvalidInput(_)));

    // Verify ZERO side effects happened across all rejected calls.
    assert!(events.lock().expect("events").is_empty());
    assert!(binary_path.exists());
    assert!(
        store
            .list_quarantine_entries()
            .expect("list quarantine")
            .is_empty()
    );
}

#[test]
fn test_tamper_auditor_routes_elevation_required_through_launcher() {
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
    let expected_result = TamperRepairResult {
        finding_id: finding.id.clone(),
        repaired: true,
        detail: LocalizedText::new("tamper.repaired_hosts_line"),
    };

    mock.configure(|state| {
        state.is_elevated = false;
        state.tamper_repair_requires_elevation = true;
        state.tamper_findings = vec![finding.clone()];
        state
            .elevation_responses
            .push_back(ElevatedResponse::TamperingRepaired {
                result: expected_result.clone(),
            });
    });

    let bundle = mock.clone().into_bundle();

    // Audit returns findings cleanly.
    let audited = TamperAuditor::audit(&bundle).expect("audit tampering");
    assert_eq!(audited, vec![finding]);

    // Validation rejects empty, overlong, and control-char targets before touching backend/launcher.
    assert!(matches!(
        TamperAuditor::repair(
            &bundle,
            Some(&*bundle.elevation),
            TamperKind::HostsHijack,
            "   "
        ),
        Err(KraitError::InvalidInput(_))
    ));
    let overlong = "a".repeat(4097);
    assert!(matches!(
        TamperAuditor::repair(
            &bundle,
            Some(&*bundle.elevation),
            TamperKind::HostsHijack,
            &overlong
        ),
        Err(KraitError::InvalidInput(_))
    ));
    assert!(matches!(
        TamperAuditor::repair(
            &bundle,
            Some(&*bundle.elevation),
            TamperKind::HostsHijack,
            "0.0.0.0\nvirustotal.com"
        ),
        Err(KraitError::InvalidInput(_))
    ));
    assert!(mock.snapshot().elevated_requests.is_empty());

    // Without launcher, ElevationRequired propagates.
    let err = TamperAuditor::repair(
        &bundle,
        None,
        TamperKind::HostsHijack,
        "0.0.0.0 virustotal.com",
    )
    .expect_err("must require elevation when launcher is None");
    assert!(matches!(err, KraitError::ElevationRequired { .. }));

    // With launcher, routes through ElevatedRequest::RepairTampering.
    let repaired = TamperAuditor::repair(
        &bundle,
        Some(&*bundle.elevation),
        TamperKind::HostsHijack,
        "0.0.0.0 virustotal.com",
    )
    .expect("elevated tamper repair");
    assert_eq!(repaired, expected_result);
    assert_eq!(
        mock.snapshot().elevated_requests,
        vec![ElevatedRequest::RepairTampering {
            kind: TamperKind::HostsHijack,
            target: "0.0.0.0 virustotal.com".to_string(),
        }]
    );

    // Localhost entries must fail closed with SafetyViolation before touching backend/launcher.
    let localhost_err = TamperAuditor::repair(
        &bundle,
        Some(&*bundle.elevation),
        TamperKind::HostsHijack,
        "127.0.0.1 localhost",
    )
    .expect_err("localhost hosts repair must fail closed");
    assert!(matches!(localhost_err, KraitError::SafetyViolation { .. }));
    assert_eq!(mock.snapshot().elevated_requests.len(), 1);
}

#[test]
fn test_atomic_remediation_ignores_exited_child_and_warns_on_protected_binary_without_leaving_frozen_tree()
 {
    let dir = test_tempdir();
    let binary_path = dir.path().join("miner_payload.bin");
    fs::write(&binary_path, b"synthetic-miner-bytes").expect("write payload");

    let protected_path = if cfg!(windows) {
        PathBuf::from(r"C:\Windows\System32\cmd.exe")
    } else {
        PathBuf::from("/usr/bin/env")
    };

    let plan = AtomicRemediationPlan {
        root_pid: 4100,
        process_tree: vec![
            AtomicRemediationTarget {
                pid: 4100,
                name: "miner.exe".to_string(),
                exe_path: Some(binary_path.clone()),
            },
            AtomicRemediationTarget {
                pid: 4101,
                name: "miner_exited_child.exe".to_string(),
                exe_path: Some(binary_path.clone()),
            },
        ],
        matching_startup_entries: Vec::new(),
        binaries_to_quarantine: vec![protected_path, binary_path.clone()],
    };

    let events = Arc::new(Mutex::new(Vec::new()));
    let recording = Arc::new(RecordingPlatform {
        events: events.clone(),
        watched_binary: binary_path.clone(),
        tamper_findings: Vec::new(),
        exited_pids: vec![4101],
    });
    let bundle = bundle_with_recording(recording);
    let store = LocalStore::open(&dir.path().join("krait.db")).expect("open store");
    let vault =
        QuarantineVault::open(&dir.path().join("vault"), bundle.secrets.clone()).expect("vault");

    let report = execute_atomic_remediation(&plan, &bundle, None, &vault, &store)
        .expect("execute atomic remediation");

    assert_eq!(report.steps_executed.len(), 5);
    assert_eq!(report.frozen_pids, vec![4100]);
    assert_eq!(report.terminated_pids, vec![4100]);
    assert_eq!(report.quarantined_ids.len(), 1);
    assert!(!binary_path.exists());
    // Protected binary was refused safely with a step-3 warning, without aborting Step 4 TerminateTree.
    assert_eq!(report.warnings.len(), 1);
    assert_eq!(report.warnings[0].key, "atomic.warning_step_partial");
    assert_eq!(
        report.warnings[0].params.get("step").map(String::as_str),
        Some("3")
    );
}

#[cfg(windows)]
#[test]
fn test_atomic_remediation_windows_locked_binary_retries_after_terminate() {
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;

    struct LockReleasingPlatform {
        lock_handle: Arc<Mutex<Option<fs::File>>>,
        events: Arc<Mutex<Vec<String>>>,
    }

    impl ProcessBackend for LockReleasingPlatform {
        fn list_processes(&self) -> KraitResult<Vec<ProcessInfo>> {
            Ok(Vec::new())
        }

        fn apply_control(
            &self,
            pid: u32,
            _name: &str,
            action: ProcessControlAction,
        ) -> KraitResult<()> {
            if let Ok(mut ev) = self.events.lock() {
                ev.push(format!("{action:?}:{pid}"));
            }
            if action == ProcessControlAction::Terminate
                && let Ok(mut guard) = self.lock_handle.lock()
            {
                // Simulates Windows releasing the executable image lock on process termination.
                guard.take();
            }
            Ok(())
        }

        fn reveal_path(&self, _path: &Path) -> KraitResult<()> {
            Ok(())
        }
    }

    let dir = test_tempdir();
    let binary_path = dir.path().join("locked_miner.exe");
    fs::write(&binary_path, b"synthetic-locked-windows-binary").expect("write locked binary");

    // Open with FILE_SHARE_READ | FILE_SHARE_WRITE (omitting FILE_SHARE_DELETE) so `remove_file`
    // fails with ERROR_SHARING_VIOLATION while frozen, then succeeds once Terminate drops it.
    let lock_file = OpenOptions::new()
        .read(true)
        .share_mode(0x1 | 0x2)
        .open(&binary_path)
        .expect("lock binary against delete");

    let events = Arc::new(Mutex::new(Vec::new()));
    let proc_backend = Arc::new(LockReleasingPlatform {
        lock_handle: Arc::new(Mutex::new(Some(lock_file))),
        events: events.clone(),
    });
    let mut bundle = MockPlatform::new().into_bundle();
    bundle.processes = proc_backend;

    let store = LocalStore::open(&dir.path().join("krait.db")).expect("open store");
    let vault =
        QuarantineVault::open(&dir.path().join("vault"), bundle.secrets.clone()).expect("vault");

    let plan = AtomicRemediationPlan {
        root_pid: 5100,
        process_tree: vec![AtomicRemediationTarget {
            pid: 5100,
            name: "locked_miner.exe".to_string(),
            exe_path: Some(binary_path.clone()),
        }],
        matching_startup_entries: Vec::new(),
        binaries_to_quarantine: vec![binary_path.clone()],
    };

    let report = execute_atomic_remediation(&plan, &bundle, None, &vault, &store)
        .expect("execute atomic remediation with locked Windows binary");

    assert_eq!(report.steps_executed.len(), 5);
    assert_eq!(report.frozen_pids, vec![5100]);
    assert_eq!(report.terminated_pids, vec![5100]);
    assert_eq!(report.quarantined_ids.len(), 1);
    assert!(report.warnings.is_empty());
    assert!(!binary_path.exists());
    assert_eq!(
        store
            .list_quarantine_entries()
            .expect("list quarantine")
            .len(),
        1
    );
}

#[test]
fn test_atomic_remediation_plan_excludes_generic_interpreters_from_siblings_startup_and_quarantine()
{
    let dir = test_tempdir();
    let user_python = dir.path().join("python.exe");
    let homebrew_python312 = dir.path().join("python3.12");
    let custom_child_binary = dir.path().join("dropped_miner_helper.bin");
    fs::write(&user_python, b"synthetic-python-interpreter").expect("write python stub");
    fs::write(&homebrew_python312, b"synthetic-python312-interpreter")
        .expect("write python3.12 stub");
    fs::write(&custom_child_binary, b"synthetic-custom-child-miner")
        .expect("write custom child binary");

    // Root is a user-installed `python.exe` running a malicious script, with one direct child
    // running a custom binary and one direct child running `python.exe`, PLUS an unrelated
    // sibling `python.exe` process and an unrelated enabled startup entry using `python.exe`.
    let processes = vec![
        sample_process(6000, Some(500), "python.exe", Some(user_python.clone())),
        sample_process(6001, Some(6000), "python.exe", Some(user_python.clone())),
        sample_process(
            6002,
            Some(6000),
            "dropped_miner_helper.bin",
            Some(custom_child_binary.clone()),
        ),
        // Unrelated sibling sharing the exact same user-profile python.exe binary:
        sample_process(6099, Some(500), "python.exe", Some(user_python.clone())),
        // Versioned Unix interpreter case:
        sample_process(
            6100,
            Some(500),
            "python3.12",
            Some(homebrew_python312.clone()),
        ),
        sample_process(
            6199,
            Some(500),
            "python3.12",
            Some(homebrew_python312.clone()),
        ),
    ];

    let unrelated_python_startup =
        sample_startup("run:jupyter", "JupyterHelper", &user_python, true);
    let custom_child_startup = sample_startup(
        "run:dropped_miner",
        "DroppedMiner",
        &custom_child_binary,
        true,
    );

    let plan = build_atomic_remediation_plan(
        6000,
        &processes,
        &[unrelated_python_startup, custom_child_startup],
    )
    .expect("build plan for python root");

    // Targeted root (6000) and its direct descendants (6001, 6002) are included,
    // while unrelated sibling python.exe (6099) is strictly excluded.
    let planned_pids: Vec<u32> = plan.process_tree.iter().map(|t| t.pid).collect();
    assert_eq!(planned_pids, vec![6000, 6001, 6002]);
    // Only the non-interpreter custom child binary is queued for quarantine, never python.exe.
    assert_eq!(plan.binaries_to_quarantine, vec![custom_child_binary]);
    // Only the startup entry matching the custom child binary is matched, never the python.exe entry.
    assert_eq!(plan.matching_startup_entries.len(), 1);
    assert_eq!(plan.matching_startup_entries[0].id, "run:dropped_miner");

    // Versioned Unix interpreter (`python3.12`) also skips sibling sweep, startup, and quarantine.
    let versioned_startup = sample_startup("run:py312", "Py312Task", &homebrew_python312, true);
    let versioned_plan = build_atomic_remediation_plan(6100, &processes, &[versioned_startup])
        .expect("build plan for python3.12 root");
    let versioned_pids: Vec<u32> = versioned_plan.process_tree.iter().map(|t| t.pid).collect();
    assert_eq!(versioned_pids, vec![6100]);
    assert!(versioned_plan.binaries_to_quarantine.is_empty());
    assert!(versioned_plan.matching_startup_entries.is_empty());

    // Defense-in-depth: even a hand-crafted plan placing `python.exe` in `binaries_to_quarantine`
    // must refuse to quarantine the interpreter binary and leave it intact on disk.
    let hand_crafted = AtomicRemediationPlan {
        root_pid: 6000,
        process_tree: vec![AtomicRemediationTarget {
            pid: 6000,
            name: "python.exe".to_string(),
            exe_path: Some(user_python.clone()),
        }],
        matching_startup_entries: Vec::new(),
        binaries_to_quarantine: vec![user_python.clone()],
    };
    let bundle = MockPlatform::new().into_bundle();
    let store = LocalStore::open(&dir.path().join("krait.db")).expect("open store");
    let vault =
        QuarantineVault::open(&dir.path().join("vault"), bundle.secrets.clone()).expect("vault");

    let report = execute_atomic_remediation(&hand_crafted, &bundle, None, &vault, &store)
        .expect("execute hand-crafted plan");
    assert!(user_python.exists(), "python.exe must never be quarantined");
    assert!(report.quarantined_ids.is_empty());
    assert_eq!(report.warnings.len(), 1);
    assert_eq!(
        report.warnings[0].params.get("step").map(String::as_str),
        Some("3")
    );
}

#[test]
fn test_atomic_remediation_step1_elevation_required_rolls_back_frozen_pids_without_side_effects() {
    struct Step1ElevationPlatform {
        events: Arc<Mutex<Vec<String>>>,
        elevated_pid: u32,
    }

    impl ProcessBackend for Step1ElevationPlatform {
        fn list_processes(&self) -> KraitResult<Vec<ProcessInfo>> {
            Ok(Vec::new())
        }

        fn apply_control(
            &self,
            pid: u32,
            _name: &str,
            action: ProcessControlAction,
        ) -> KraitResult<()> {
            if action == ProcessControlAction::Freeze && pid == self.elevated_pid {
                if let Ok(mut ev) = self.events.lock() {
                    ev.push(format!("freeze_elevation_required:{pid}"));
                }
                return Err(KraitError::ElevationRequired {
                    action: "control_process".to_string(),
                });
            }
            if let Ok(mut ev) = self.events.lock() {
                ev.push(format!("{action:?}:{pid}"));
            }
            Ok(())
        }

        fn reveal_path(&self, _path: &Path) -> KraitResult<()> {
            Ok(())
        }
    }

    impl StartupBackend for Step1ElevationPlatform {
        fn list_startup_entries(&self) -> KraitResult<Vec<StartupEntry>> {
            Ok(Vec::new())
        }

        fn set_startup_enabled(&self, entry: &StartupEntry, enabled: bool) -> KraitResult<String> {
            if let Ok(mut ev) = self.events.lock() {
                ev.push(format!("startup:{}:{enabled}", entry.id));
            }
            Ok("{}".to_string())
        }
    }

    impl TamperBackend for Step1ElevationPlatform {
        fn audit_tampering(&self) -> KraitResult<Vec<TamperFinding>> {
            if let Ok(mut ev) = self.events.lock() {
                ev.push("tamper_audit".to_string());
            }
            Ok(Vec::new())
        }

        fn repair_tampering(
            &self,
            _kind: TamperKind,
            target: &str,
        ) -> KraitResult<TamperRepairResult> {
            Ok(TamperRepairResult {
                finding_id: target.to_string(),
                repaired: false,
                detail: LocalizedText::new("error.not_found"),
            })
        }
    }

    let dir = test_tempdir();
    let binary_path = dir.path().join("watchdog_miner.bin");
    fs::write(&binary_path, b"synthetic-watchdog-payload").expect("write watchdog binary");

    let plan = AtomicRemediationPlan {
        root_pid: 7000,
        process_tree: vec![
            AtomicRemediationTarget {
                pid: 7000,
                name: "miner_peer.exe".to_string(),
                exe_path: Some(binary_path.clone()),
            },
            AtomicRemediationTarget {
                pid: 7001,
                name: "miner_elevated_watchdog.exe".to_string(),
                exe_path: Some(binary_path.clone()),
            },
        ],
        matching_startup_entries: vec![sample_startup("run:miner", "Miner", &binary_path, true)],
        binaries_to_quarantine: vec![binary_path.clone()],
    };

    let events = Arc::new(Mutex::new(Vec::new()));
    let backend = Arc::new(Step1ElevationPlatform {
        events: events.clone(),
        elevated_pid: 7001,
    });
    let mut bundle = MockPlatform::new().into_bundle();
    bundle.processes = backend.clone();
    bundle.startup = backend.clone();
    bundle.tamper = backend;

    let store = LocalStore::open(&dir.path().join("krait.db")).expect("open store");
    let vault =
        QuarantineVault::open(&dir.path().join("vault"), bundle.secrets.clone()).expect("vault");

    let err = execute_atomic_remediation(&plan, &bundle, None, &vault, &store)
        .expect_err("Step 1 ElevationRequired must propagate to caller");
    assert!(
        matches!(err, KraitError::ElevationRequired { .. }),
        "expected ElevationRequired, got {err:?}"
    );

    // PID 7000 was frozen, PID 7001 demanded elevation, PID 7000 was immediately unfrozen,
    // and ZERO persistence/quarantine/terminate/tamper actions occurred.
    assert_eq!(
        *events.lock().expect("events lock"),
        vec![
            "Freeze:7000".to_string(),
            "freeze_elevation_required:7001".to_string(),
            "Unfreeze:7000".to_string(),
        ]
    );
    assert!(binary_path.exists());
    assert!(
        store
            .list_quarantine_entries()
            .expect("list quarantine")
            .is_empty()
    );
    assert!(
        store
            .take_startup_undo("run:miner")
            .expect("startup undo")
            .is_none()
    );
}

#[test]
fn test_atomic_remediation_step1_rollback_never_reprompts_elevation_and_reconciles_controller() {
    use krait_platform::traits::ElevationLauncher;
    use krait_remediation::processes::ProcessController;

    struct AlwaysElevatePlatform;

    impl ProcessBackend for AlwaysElevatePlatform {
        fn list_processes(&self) -> KraitResult<Vec<ProcessInfo>> {
            Ok(Vec::new())
        }

        fn apply_control(
            &self,
            _pid: u32,
            _name: &str,
            _action: ProcessControlAction,
        ) -> KraitResult<()> {
            Err(KraitError::ElevationRequired {
                action: "process_control".to_string(),
            })
        }

        fn reveal_path(&self, _path: &Path) -> KraitResult<()> {
            Ok(())
        }
    }

    struct CountingCancelLauncher {
        calls: Arc<Mutex<Vec<(u32, ProcessControlAction)>>>,
        fail_pid: u32,
    }

    impl ElevationLauncher for CountingCancelLauncher {
        fn run_elevated(&self, req: &ElevatedRequest) -> KraitResult<ElevatedResponse> {
            if let ElevatedRequest::ControlProcess { pid, action, .. } = req {
                if let Ok(mut guard) = self.calls.lock() {
                    guard.push((*pid, *action));
                }
                if *pid == self.fail_pid {
                    return Err(KraitError::ElevationRequired {
                        action: "uac_cancelled".to_string(),
                    });
                }
                return Ok(ElevatedResponse::ProcessControlled);
            }
            Ok(ElevatedResponse::ProcessControlled)
        }
    }

    let dir = test_tempdir();
    let plan = AtomicRemediationPlan {
        root_pid: 7100,
        process_tree: vec![
            AtomicRemediationTarget {
                pid: 7100,
                name: "elev_peer_1.exe".to_string(),
                exe_path: None,
            },
            AtomicRemediationTarget {
                pid: 7101,
                name: "elev_peer_2.exe".to_string(),
                exe_path: None,
            },
        ],
        matching_startup_entries: Vec::new(),
        binaries_to_quarantine: Vec::new(),
    };

    let mut bundle = MockPlatform::new().into_bundle();
    bundle.processes = Arc::new(AlwaysElevatePlatform);
    let calls = Arc::new(Mutex::new(Vec::new()));
    let launcher = CountingCancelLauncher {
        calls: Arc::clone(&calls),
        fail_pid: 7101,
    };

    let store = LocalStore::open(&dir.path().join("krait.db")).expect("open store");
    let vault =
        QuarantineVault::open(&dir.path().join("vault"), bundle.secrets.clone()).expect("vault");

    let err = execute_atomic_remediation(&plan, &bundle, Some(&launcher), &vault, &store)
        .expect_err("cancelled elevation must propagate");
    assert!(matches!(err, KraitError::ElevationRequired { .. }));

    // Rollback must pass `None` for elevation so cancelling PID 7101 NEVER triggers a 3rd UAC
    // prompt to unfreeze PID 7100.
    let recorded = calls.lock().expect("calls lock").clone();
    assert_eq!(
        recorded,
        vec![
            (7100, ProcessControlAction::Freeze),
            (7101, ProcessControlAction::Freeze),
        ],
        "rollback must never re-invoke elevation launcher"
    );

    // Verify ProcessController::reconcile_remediation clears terminated PIDs and retains unfrozen.
    let mock = MockPlatform::new();
    let mut ctrl = ProcessController::new();
    ctrl.control(&mock, None, 8100, "a.exe", ProcessControlAction::Freeze)
        .expect("freeze 8100");
    ctrl.control(
        &mock,
        None,
        8101,
        "b.exe",
        ProcessControlAction::EcoThrottle,
    )
    .expect("throttle 8101");

    ctrl.reconcile_remediation(&[8100, 8101, 8102], &[8100, 8101]);
    assert!(!ctrl.frozen_pids().contains(&8100));
    assert!(!ctrl.throttled_pids().contains(&8101));
    assert!(
        ctrl.frozen_pids().contains(&8102),
        "frozen PID that failed to terminate stays tracked"
    );
}

#[test]
fn test_atomic_remediation_excludes_exe_shells_and_normalized_dot_interpreter_paths() {
    let dir = test_tempdir();
    let bash_exe = dir.path().join("bash.exe");
    let sh_exe = dir.path().join("sh.exe");
    let zsh_exe = dir.path().join("zsh.exe");
    let javaw = dir.path().join("javaw");
    let python_exe = dir.path().join("python.exe");
    let python_dot_trick = python_exe.join(".");

    for path in [&bash_exe, &sh_exe, &zsh_exe, &javaw, &python_exe] {
        fs::write(path, b"synthetic-interpreter-stub").expect("write interpreter stub");
    }

    let processes = vec![
        sample_process(9000, Some(500), "bash.exe", Some(bash_exe.clone())),
        sample_process(9001, Some(500), "bash.exe", Some(bash_exe.clone())),
        sample_process(9010, Some(500), "sh.exe", Some(sh_exe.clone())),
        sample_process(9011, Some(500), "sh.exe", Some(sh_exe.clone())),
        sample_process(9020, Some(500), "zsh.exe", Some(zsh_exe.clone())),
        sample_process(9030, Some(500), "javaw", Some(javaw.clone())),
        sample_process(
            9040,
            Some(500),
            "python.exe",
            Some(python_dot_trick.clone()),
        ),
        sample_process(9041, Some(500), "python.exe", Some(python_exe.clone())),
    ];

    let startups = vec![
        sample_startup("run:bash", "GitBashTask", &bash_exe, true),
        sample_startup("run:sh", "ShellTask", &sh_exe, true),
        sample_startup("run:py", "PythonTask", &python_exe, true),
    ];

    for (root_pid, label) in [
        (9000_u32, "bash.exe"),
        (9010, "sh.exe"),
        (9020, "zsh.exe"),
        (9030, "javaw"),
        (9040, "python.exe/."),
    ] {
        let plan = build_atomic_remediation_plan(root_pid, &processes, &startups)
            .unwrap_or_else(|e| panic!("plan for {label} failed: {e}"));
        let pids: Vec<u32> = plan.process_tree.iter().map(|t| t.pid).collect();
        assert_eq!(
            pids,
            vec![root_pid],
            "interpreter {label} must not pull in unrelated sibling processes"
        );
        assert!(
            plan.binaries_to_quarantine.is_empty(),
            "interpreter {label} must never be queued for quarantine: {:?}",
            plan.binaries_to_quarantine
        );
        assert!(
            plan.matching_startup_entries.is_empty(),
            "interpreter {label} must not match unrelated startup entries"
        );
    }

    // Defense-in-depth in Step 3: hand-crafted plan containing `bash.exe`, `sh.exe`, and
    // `python.exe/.` must refuse to quarantine all of them and keep them intact on disk.
    let hand_crafted = AtomicRemediationPlan {
        root_pid: 9000,
        process_tree: vec![AtomicRemediationTarget {
            pid: 9000,
            name: "bash.exe".to_string(),
            exe_path: Some(bash_exe.clone()),
        }],
        matching_startup_entries: Vec::new(),
        binaries_to_quarantine: vec![bash_exe.clone(), sh_exe.clone(), python_dot_trick],
    };
    let bundle = MockPlatform::new().into_bundle();
    let store = LocalStore::open(&dir.path().join("krait.db")).expect("open store");
    let vault =
        QuarantineVault::open(&dir.path().join("vault"), bundle.secrets.clone()).expect("vault");

    let report = execute_atomic_remediation(&hand_crafted, &bundle, None, &vault, &store)
        .expect("execute hand-crafted interpreter plan");
    assert!(report.quarantined_ids.is_empty());
    assert_eq!(report.warnings.len(), 3);
    assert!(bash_exe.exists(), "bash.exe must remain untouched");
    assert!(sh_exe.exists(), "sh.exe must remain untouched");
    assert!(python_exe.exists(), "python.exe must remain untouched");
}
