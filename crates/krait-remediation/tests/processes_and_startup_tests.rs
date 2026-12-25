use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use krait_common::elevation::{ElevatedRequest, ElevatedResponse};
use krait_common::error::{KraitError, KraitResult};
use krait_common::models::{
    ProcessControlAction, ProcessInfo, StartupEntry, StartupImpact, StartupOrigin, StartupScope,
};
use krait_common::store::LocalStore;
use krait_platform::mock::MockPlatform;
use krait_platform::traits::ProcessBackend;
use krait_remediation::processes::ProcessController;
use krait_remediation::startup::StartupAuditor;
use tempfile::TempDir;

fn store_tempdir() -> TempDir {
    let base = env!("CARGO_TARGET_TMPDIR");
    fs::create_dir_all(base).unwrap_or_else(|e| panic!("create CARGO_TARGET_TMPDIR failed: {e}"));
    tempfile::Builder::new()
        .prefix("krait-startup-store-")
        .tempdir_in(base)
        .unwrap_or_else(|e| panic!("tempdir_in failed: {e}"))
}

struct StubProcessBackend {
    inner: MockPlatform,
    not_found_pids: HashSet<u32>,
    elev_required_pids: HashSet<u32>,
}

impl ProcessBackend for StubProcessBackend {
    fn list_processes(&self) -> KraitResult<Vec<ProcessInfo>> {
        self.inner.list_processes()
    }

    fn apply_control(&self, pid: u32, name: &str, action: ProcessControlAction) -> KraitResult<()> {
        if self.not_found_pids.contains(&pid) && action == ProcessControlAction::Unfreeze {
            return Err(KraitError::NotFound(format!("pid {pid} exited")));
        }
        if self.elev_required_pids.contains(&pid) {
            return Err(KraitError::ElevationRequired {
                action: "apply_control".to_string(),
            });
        }
        self.inner.apply_control(pid, name, action)
    }

    fn reveal_path(&self, path: &Path) -> KraitResult<()> {
        self.inner.reveal_path(path)
    }
}

#[test]
fn test_process_controller_freeze_tracking_unfreeze_all_and_critical_pid_guard() {
    let mock = MockPlatform::new();
    let mut controller = ProcessController::new();

    // Critical PID 4 ("System") must always be rejected before touching backend or elevation.
    let freeze_sys = controller.control(
        &mock,
        Some(&mock),
        4,
        "System",
        ProcessControlAction::Freeze,
    );
    assert!(matches!(
        freeze_sys,
        Err(KraitError::SafetyViolation { .. })
    ));
    let term_sys = controller.control(
        &mock,
        Some(&mock),
        4,
        "System",
        ProcessControlAction::Terminate,
    );
    assert!(matches!(term_sys, Err(KraitError::SafetyViolation { .. })));
    assert!(mock.snapshot().applied_controls.is_empty());
    assert!(mock.snapshot().elevated_requests.is_empty());
    assert!(controller.frozen_pids().is_empty());

    // Freeze and throttle PID 5001, freeze PID 5002.
    controller
        .control(
            &mock,
            None,
            5001,
            "worker.exe",
            ProcessControlAction::Freeze,
        )
        .unwrap_or_else(|e| panic!("freeze 5001 failed: {e}"));
    controller
        .control(
            &mock,
            None,
            5001,
            "worker.exe",
            ProcessControlAction::EcoThrottle,
        )
        .unwrap_or_else(|e| panic!("throttle 5001 failed: {e}"));
    controller
        .control(
            &mock,
            None,
            5002,
            "exited.exe",
            ProcessControlAction::Freeze,
        )
        .unwrap_or_else(|e| panic!("freeze 5002 failed: {e}"));

    assert_eq!(controller.frozen_pids(), [5001, 5002].into_iter().collect());
    assert_eq!(controller.throttled_pids(), [5001].into_iter().collect());

    // RestoreNormal removes PID 5001 from throttled set only.
    controller
        .control(
            &mock,
            None,
            5001,
            "worker.exe",
            ProcessControlAction::RestoreNormal,
        )
        .unwrap_or_else(|e| panic!("restore 5001 failed: {e}"));
    assert!(controller.throttled_pids().is_empty());
    assert_eq!(controller.frozen_pids(), [5001, 5002].into_iter().collect());

    // unfreeze_all resumes 5001 and drops exited 5002 cleanly on NotFound.
    let stub = StubProcessBackend {
        inner: mock.clone(),
        not_found_pids: [5002].into_iter().collect(),
        elev_required_pids: [6001].into_iter().collect(),
    };
    let resumed = controller
        .unfreeze_all(&stub, None)
        .unwrap_or_else(|e| panic!("unfreeze_all failed: {e}"));
    assert_eq!(resumed, vec![5001]);
    assert!(controller.frozen_pids().is_empty());

    // ElevationRequired propagates when elev is None and routes through ElevationLauncher otherwise.
    let no_elev = controller.control(
        &stub,
        None,
        6001,
        "admin_worker.exe",
        ProcessControlAction::Freeze,
    );
    assert!(matches!(no_elev, Err(KraitError::ElevationRequired { .. })));
    assert!(controller.frozen_pids().is_empty());

    mock.configure(|state| {
        state
            .elevation_responses
            .push_back(ElevatedResponse::ProcessControlled);
    });
    controller
        .control(
            &stub,
            Some(&mock),
            6001,
            "admin_worker.exe",
            ProcessControlAction::Freeze,
        )
        .unwrap_or_else(|e| panic!("elevated freeze failed: {e}"));
    assert_eq!(controller.frozen_pids(), [6001].into_iter().collect());
    assert_eq!(
        mock.snapshot().elevated_requests,
        vec![ElevatedRequest::ControlProcess {
            pid: 6001,
            name: "admin_worker.exe".to_string(),
            action: ProcessControlAction::Freeze,
        }]
    );

    // Terminate clears both frozen and throttled tracking.
    controller
        .control(
            &mock,
            None,
            6001,
            "admin_worker.exe",
            ProcessControlAction::EcoThrottle,
        )
        .unwrap_or_else(|e| panic!("throttle 6001 failed: {e}"));
    controller
        .control(
            &mock,
            None,
            6001,
            "admin_worker.exe",
            ProcessControlAction::Terminate,
        )
        .unwrap_or_else(|e| panic!("terminate 6001 failed: {e}"));
    assert!(controller.frozen_pids().is_empty());
    assert!(controller.throttled_pids().is_empty());
}

fn make_entry(
    id: &str,
    name: &str,
    command: &str,
    exe_path: Option<&str>,
    scope: StartupScope,
    requires_elevation: bool,
) -> StartupEntry {
    StartupEntry {
        id: id.to_string(),
        name: name.to_string(),
        command: command.to_string(),
        executable_path: exe_path.map(PathBuf::from),
        declared_publisher: Some("Declared Co".to_string()),
        verified_signature: true, // poisoned on purpose to ensure auditor resets it to false
        origin: StartupOrigin::Unknown,
        impact: StartupImpact::Low,
        impact_is_estimate: false, // poisoned on purpose to ensure auditor resets it to true
        scope,
        source_kind: "run_key".to_string(),
        source_location: "HKCU\\Run".to_string(),
        enabled: true,
        requires_elevation,
    }
}

#[test]
fn test_startup_auditor_labels_unverified_metadata_and_roundtrips_sqlite_undo() {
    let dir = store_tempdir();
    let store = LocalStore::open(&dir.path().join("krait.db"))
        .unwrap_or_else(|e| panic!("open store failed: {e}"));
    let mock = MockPlatform::new();

    let temp_entry = make_entry(
        "user:temp",
        "TempHelper",
        r"%TEMP%\helper.exe --bg",
        None,
        StartupScope::User,
        false,
    );
    let install_entry = make_entry(
        "user:app",
        "AppMain",
        r#""C:\Program Files\App\app.exe" --startup"#,
        Some(r"C:\Program Files\App\app.exe"),
        StartupScope::User,
        false,
    );
    let sys_entry = make_entry(
        "sys:svc",
        "SystemSvc",
        r"C:\Windows\System32\svc.exe",
        Some(r"C:\Windows\System32\svc.exe"),
        StartupScope::System,
        true,
    );

    mock.configure(|state| {
        state.startup_entries = vec![sys_entry.clone(), temp_entry.clone(), install_entry.clone()];
    });

    let auditor = StartupAuditor::new();
    let entries = auditor
        .audit(&mock)
        .unwrap_or_else(|e| panic!("audit failed: {e}"));
    assert_eq!(entries.len(), 3);

    // Every entry explicitly carries unverified signature & estimated impact metadata.
    for entry in &entries {
        assert!(!entry.verified_signature);
        assert!(entry.impact_is_estimate);
    }

    // Deterministic order: User entries sorted by name before System entries.
    assert_eq!(entries[0].id, "user:app");
    assert_eq!(entries[0].origin, StartupOrigin::StandardInstallDir);
    assert_eq!(entries[0].impact, StartupImpact::Medium);

    assert_eq!(entries[1].id, "user:temp");
    assert_eq!(entries[1].origin, StartupOrigin::UserTempOrDownloads);
    assert_eq!(entries[1].impact, StartupImpact::High);

    assert_eq!(entries[2].id, "sys:svc");
    assert_eq!(entries[2].origin, StartupOrigin::SystemLocation);
    assert_eq!(entries[2].impact, StartupImpact::Low);

    // Disabling saves undo payload to LocalStore; inspect directly via take_startup_undo.
    let disabled_temp = auditor
        .toggle(&mock, None, &store, &entries[1], false)
        .unwrap_or_else(|e| panic!("disable temp failed: {e}"));
    assert!(!disabled_temp.enabled);
    assert!(!disabled_temp.verified_signature);
    assert!(disabled_temp.impact_is_estimate);

    let saved_undo = store
        .take_startup_undo(&disabled_temp.id)
        .unwrap_or_else(|e| panic!("take_startup_undo failed: {e}"));
    assert!(saved_undo.is_some());
    assert!(
        store
            .take_startup_undo(&disabled_temp.id)
            .unwrap_or_else(|e| panic!("second take failed: {e}"))
            .is_none()
    );

    // Disabling then re-enabling consumes the stored undo record.
    let disabled_app = auditor
        .toggle(&mock, None, &store, &entries[0], false)
        .unwrap_or_else(|e| panic!("disable app failed: {e}"));
    assert!(!disabled_app.enabled);
    let reenabled_app = auditor
        .toggle(&mock, None, &store, &disabled_app, true)
        .unwrap_or_else(|e| panic!("reenable app failed: {e}"));
    assert!(reenabled_app.enabled);
    assert!(
        store
            .take_startup_undo(&reenabled_app.id)
            .unwrap_or_else(|e| panic!("take after reenable failed: {e}"))
            .is_none()
    );

    // System-wide entry returns ElevationRequired when elev is None (no undo saved).
    let no_elev = auditor.toggle(&mock, None, &store, &entries[2], false);
    assert!(matches!(no_elev, Err(KraitError::ElevationRequired { .. })));
    assert!(
        store
            .take_startup_undo(&entries[2].id)
            .unwrap_or_else(|e| panic!("take sys undo failed: {e}"))
            .is_none()
    );

    // With ElevationLauncher, routes through SetStartupEnabled and saves undo metadata.
    let mut elevated_updated = entries[2].clone();
    elevated_updated.enabled = false;
    elevated_updated.verified_signature = true; // ensure auditor resets it back to false
    elevated_updated.impact_is_estimate = false; // ensure auditor resets it back to true
    mock.configure(|state| {
        state
            .elevation_responses
            .push_back(ElevatedResponse::StartupUpdated {
                entry: elevated_updated.clone(),
                undo_payload: r#"{"kind":"mock-elev","previous_enabled":true}"#.to_string(),
            });
    });
    let sys_disabled = auditor
        .toggle(&mock, Some(&mock), &store, &entries[2], false)
        .unwrap_or_else(|e| panic!("elevated disable failed: {e}"));
    assert!(!sys_disabled.enabled);
    assert!(!sys_disabled.verified_signature);
    assert!(sys_disabled.impact_is_estimate);
    assert_eq!(
        mock.snapshot().elevated_requests,
        vec![ElevatedRequest::SetStartupEnabled {
            entry: entries[2].clone(),
            enabled: false,
        }]
    );
    let sys_undo = store
        .take_startup_undo(&sys_disabled.id)
        .unwrap_or_else(|e| panic!("take elevated undo failed: {e}"));
    assert_eq!(
        sys_undo.as_deref(),
        Some(r#"{"kind":"mock-elev","previous_enabled":true}"#)
    );
}
