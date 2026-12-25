//! Traits defining Krait's cross-platform OS abstraction boundary.

use std::path::Path;

use krait_common::elevation::{ElevatedRequest, ElevatedResponse};
use krait_common::error::KraitResult;
use krait_common::models::{
    BatteryInfo, DriveInfo, ProcessControlAction, ProcessInfo, SleepBlocker, SmartHealth,
    StartupEntry,
};

/// Process inspection, safe control, and file-manager reveal operations.
pub trait ProcessBackend: Send + Sync {
    /// Lists live processes with current resource usage metrics.
    fn list_processes(&self) -> KraitResult<Vec<ProcessInfo>>;

    /// Applies a control action to a process after validating safety invariants.
    fn apply_control(&self, pid: u32, name: &str, action: ProcessControlAction) -> KraitResult<()>;

    /// Reveals a file or directory in the OS file manager.
    fn reveal_path(&self, path: &Path) -> KraitResult<()>;
}

/// Startup entry discovery and reversible enable/disable control.
pub trait StartupBackend: Send + Sync {
    /// Lists startup entries across user and system scopes.
    fn list_startup_entries(&self) -> KraitResult<Vec<StartupEntry>>;

    /// Enables or disables a startup entry and returns serialized undo metadata.
    fn set_startup_enabled(&self, entry: &StartupEntry, enabled: bool) -> KraitResult<String>;
}

/// Drive, S.M.A.R.T., battery, and sleep-blocker inspection.
pub trait HardwareBackend: Send + Sync {
    /// Lists mounted storage drives without requiring elevation.
    fn list_drives(&self) -> KraitResult<Vec<DriveInfo>>;

    /// Queries detailed S.M.A.R.T. health attributes when supported and permitted.
    fn query_smart(&self) -> KraitResult<Vec<SmartHealth>>;

    /// Queries battery status and wear info, returning `Ok(None)` when absent.
    fn query_battery(&self) -> KraitResult<Option<BatteryInfo>>;

    /// Queries active OS sleep and display wake blockers.
    fn query_sleep_blockers(&self) -> KraitResult<Vec<SleepBlocker>>;
}

/// Guarded Trash / Recycle Bin removal backend.
pub trait TrashBackend: Send + Sync {
    /// Moves `path` to the OS Trash/Recycle Bin after validating safety invariants.
    fn move_to_trash(&self, path: &Path) -> KraitResult<()>;
}

/// Privilege and OS-specific permission status checks.
pub trait PermissionBackend: Send + Sync {
    /// Returns `true` when the current process runs with administrator/root privileges.
    fn is_elevated(&self) -> bool;

    /// Returns macOS Full Disk Access status, or `None` on Windows and Linux.
    fn has_macos_full_disk_access(&self) -> Option<bool>;

    /// Opens macOS Privacy & Security Full Disk Access settings.
    fn open_macos_fda_settings(&self) -> KraitResult<()>;
}

/// One-shot launcher for the strictly allowlisted `krait-elevate` sidecar.
pub trait ElevationLauncher: Send + Sync {
    /// Executes a single privileged request via `krait-elevate` and returns its response.
    fn run_elevated(&self, req: &ElevatedRequest) -> KraitResult<ElevatedResponse>;
}
