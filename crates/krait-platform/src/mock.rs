//! Deterministic configurable mock platform for downstream unit and UI tests.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use krait_common::elevation::{ElevatedRequest, ElevatedResponse};
use krait_common::error::{KraitError, KraitResult};
use krait_common::models::{
    BatteryInfo, DriveInfo, ProcessControlAction, ProcessInfo, SleepBlocker, SmartHealth,
    StartupEntry,
};
use krait_common::safety::{validate_cleanable_path, validate_controllable_process};

use crate::PlatformBundle;
use crate::traits::{
    ElevationLauncher, HardwareBackend, PermissionBackend, ProcessBackend, StartupBackend,
    TrashBackend,
};

/// Recorded invocation log exposed by [`MockPlatform`].
#[derive(Debug, Clone, Default)]
pub struct MockState {
    pub processes: Vec<ProcessInfo>,
    pub startup_entries: Vec<StartupEntry>,
    pub drives: Vec<DriveInfo>,
    pub smart: Vec<SmartHealth>,
    pub smart_requires_elevation: bool,
    pub battery: Option<BatteryInfo>,
    pub sleep_blockers: Vec<SleepBlocker>,
    pub sleep_blockers_requires_elevation: bool,
    pub is_elevated: bool,
    pub macos_fda: Option<bool>,
    pub elevation_responses: VecDeque<ElevatedResponse>,
    pub elevation_error: Option<String>,
    pub applied_controls: Vec<(u32, String, ProcessControlAction)>,
    pub revealed_paths: Vec<PathBuf>,
    pub trashed_paths: Vec<PathBuf>,
    pub startup_updates: Vec<(String, bool)>,
    pub elevated_requests: Vec<ElevatedRequest>,
    pub fda_settings_opened: bool,
}

/// Thread-safe configurable mock implementing all six platform traits.
#[derive(Clone, Default)]
pub struct MockPlatform {
    state: Arc<Mutex<MockState>>,
}

impl MockPlatform {
    /// Creates an empty mock platform.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Mutates the internal mock state via closure `f`.
    pub fn configure<F>(&self, f: F)
    where
        F: FnOnce(&mut MockState),
    {
        if let Ok(mut guard) = self.state.lock() {
            f(&mut guard);
        }
    }

    /// Returns a cloned snapshot of the current mock state and recorded calls.
    #[must_use]
    pub fn snapshot(&self) -> MockState {
        self.state
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    /// Converts this mock into a [`PlatformBundle`].
    #[must_use]
    pub fn into_bundle(self) -> PlatformBundle {
        let arc = Arc::new(self);
        PlatformBundle {
            processes: arc.clone(),
            startup: arc.clone(),
            hardware: arc.clone(),
            trash: arc.clone(),
            permissions: arc.clone(),
            elevation: arc,
        }
    }
}

impl ProcessBackend for MockPlatform {
    fn list_processes(&self) -> KraitResult<Vec<ProcessInfo>> {
        let guard = self
            .state
            .lock()
            .map_err(|_| KraitError::Io(std::io::Error::other("mock lock poisoned")))?;
        Ok(guard.processes.clone())
    }

    fn apply_control(&self, pid: u32, name: &str, action: ProcessControlAction) -> KraitResult<()> {
        validate_controllable_process(pid, name)?;
        let mut guard = self
            .state
            .lock()
            .map_err(|_| KraitError::Io(std::io::Error::other("mock lock poisoned")))?;
        guard.applied_controls.push((pid, name.to_string(), action));
        if let Some(proc_info) = guard.processes.iter_mut().find(|p| p.pid == pid) {
            match action {
                ProcessControlAction::Freeze => proc_info.is_frozen = true,
                ProcessControlAction::Unfreeze => proc_info.is_frozen = false,
                ProcessControlAction::EcoThrottle => proc_info.is_throttled = true,
                ProcessControlAction::RestoreNormal => proc_info.is_throttled = false,
                ProcessControlAction::Terminate => {}
            }
        }
        Ok(())
    }

    fn reveal_path(&self, path: &Path) -> KraitResult<()> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| KraitError::Io(std::io::Error::other("mock lock poisoned")))?;
        guard.revealed_paths.push(path.to_path_buf());
        Ok(())
    }
}

impl StartupBackend for MockPlatform {
    fn list_startup_entries(&self) -> KraitResult<Vec<StartupEntry>> {
        let guard = self
            .state
            .lock()
            .map_err(|_| KraitError::Io(std::io::Error::other("mock lock poisoned")))?;
        Ok(guard.startup_entries.clone())
    }

    fn set_startup_enabled(&self, entry: &StartupEntry, enabled: bool) -> KraitResult<String> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| KraitError::Io(std::io::Error::other("mock lock poisoned")))?;
        if entry.requires_elevation && !guard.is_elevated {
            return Err(KraitError::ElevationRequired {
                action: "set_startup_enabled".to_string(),
            });
        }
        let previous = guard
            .startup_entries
            .iter()
            .find(|e| e.id == entry.id)
            .map_or(entry.enabled, |e| e.enabled);
        if let Some(target) = guard.startup_entries.iter_mut().find(|e| e.id == entry.id) {
            target.enabled = enabled;
        }
        guard.startup_updates.push((entry.id.clone(), enabled));
        Ok(serde_json::json!({
            "kind": "mock",
            "id": entry.id,
            "previous_enabled": previous,
        })
        .to_string())
    }
}

impl HardwareBackend for MockPlatform {
    fn list_drives(&self) -> KraitResult<Vec<DriveInfo>> {
        let guard = self
            .state
            .lock()
            .map_err(|_| KraitError::Io(std::io::Error::other("mock lock poisoned")))?;
        Ok(guard.drives.clone())
    }

    fn query_smart(&self) -> KraitResult<Vec<SmartHealth>> {
        let guard = self
            .state
            .lock()
            .map_err(|_| KraitError::Io(std::io::Error::other("mock lock poisoned")))?;
        if guard.smart_requires_elevation && !guard.is_elevated {
            return Err(KraitError::ElevationRequired {
                action: "query_smart".to_string(),
            });
        }
        Ok(guard.smart.clone())
    }

    fn query_battery(&self) -> KraitResult<Option<BatteryInfo>> {
        let guard = self
            .state
            .lock()
            .map_err(|_| KraitError::Io(std::io::Error::other("mock lock poisoned")))?;
        Ok(guard.battery.clone())
    }

    fn query_sleep_blockers(&self) -> KraitResult<Vec<SleepBlocker>> {
        let guard = self
            .state
            .lock()
            .map_err(|_| KraitError::Io(std::io::Error::other("mock lock poisoned")))?;
        if guard.sleep_blockers_requires_elevation && !guard.is_elevated {
            return Err(KraitError::ElevationRequired {
                action: "query_sleep_blockers".to_string(),
            });
        }
        Ok(guard.sleep_blockers.clone())
    }
}

impl TrashBackend for MockPlatform {
    fn move_to_trash(&self, path: &Path) -> KraitResult<()> {
        validate_cleanable_path(path, &[])?;
        let mut guard = self
            .state
            .lock()
            .map_err(|_| KraitError::Io(std::io::Error::other("mock lock poisoned")))?;
        guard.trashed_paths.push(path.to_path_buf());
        Ok(())
    }
}

impl PermissionBackend for MockPlatform {
    fn is_elevated(&self) -> bool {
        self.state.lock().is_ok_and(|g| g.is_elevated)
    }

    fn has_macos_full_disk_access(&self) -> Option<bool> {
        self.state.lock().ok().and_then(|g| g.macos_fda)
    }

    fn open_macos_fda_settings(&self) -> KraitResult<()> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| KraitError::Io(std::io::Error::other("mock lock poisoned")))?;
        guard.fda_settings_opened = true;
        Ok(())
    }
}

impl ElevationLauncher for MockPlatform {
    fn run_elevated(&self, req: &ElevatedRequest) -> KraitResult<ElevatedResponse> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| KraitError::Io(std::io::Error::other("mock lock poisoned")))?;
        guard.elevated_requests.push(req.clone());
        if let Some(action) = guard.elevation_error.clone() {
            return Err(KraitError::ElevationRequired { action });
        }
        guard
            .elevation_responses
            .pop_front()
            .ok_or_else(|| KraitError::InvalidInput("no mock elevation response queued".into()))
    }
}
