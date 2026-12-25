//! Traits defining Krait's cross-platform OS abstraction boundary.

use std::path::Path;

use krait_common::elevation::{ElevatedRequest, ElevatedResponse};
use krait_common::error::KraitResult;
use krait_common::guard::{GpuMetrics, TamperFinding, TamperKind, TamperRepairResult};
use krait_common::models::{
    BatteryInfo, DriveInfo, ProcessControlAction, ProcessInfo, SleepBlocker, SmartHealth,
    StartupEntry,
};
use krait_common::privacy::{
    InstalledAppInfo, MediaUsageEntry, NetworkAuditFinding, NetworkConnection,
};
use krait_common::security::SignatureStatus;

/// Bounded readable chunk extracted from a live process address space.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryChunk {
    pub base_address: u64,
    pub bytes: Vec<u8>,
}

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

/// Real OS cryptographic signature or package-manager integrity verification backend.
pub trait SignatureBackend: Send + Sync {
    /// Verifies the cryptographic signature or package integrity of `path`.
    fn verify_file_signature(&self, path: &Path) -> KraitResult<SignatureStatus>;
}

/// Bounded read-only inspector for live process virtual memory regions.
pub trait MemoryBackend: Send + Sync {
    /// Reads readable memory regions for `pid`, clamping each chunk to `max_region_bytes`
    /// and total returned bytes to `max_total_bytes` (hard-capped at 8 MiB / 64 MiB).
    fn read_process_memory_regions(
        &self,
        pid: u32,
        max_region_bytes: usize,
        max_total_bytes: usize,
    ) -> KraitResult<Vec<MemoryChunk>>;
}

/// OS-appropriate protection wrapper for small local secrets (e.g. DPAPI on Windows).
pub trait SecretProtectionBackend: Send + Sync {
    /// Protects `plaintext` for storage on disk under the current user account.
    fn protect_secret(&self, plaintext: &[u8]) -> KraitResult<Vec<u8>>;

    /// Recovers plaintext bytes from a blob previously returned by [`Self::protect_secret`].
    fn unprotect_secret(&self, ciphertext: &[u8]) -> KraitResult<Vec<u8>>;
}

/// User keyboard/mouse idle duration backend used by the Idle-Trap correlator.
pub trait IdleBackend: Send + Sync {
    /// Returns elapsed seconds since the last user input event.
    fn user_idle_secs(&self) -> KraitResult<u64>;
}

/// GPU adapter utilization, VRAM, and temperature inspection backend.
pub trait GpuBackend: Send + Sync {
    /// Queries available GPU telemetry, returning an empty list when unavailable.
    fn query_gpus(&self) -> KraitResult<Vec<GpuMetrics>>;
}

/// OS tampering audit and targeted safe repair backend.
pub trait TamperBackend: Send + Sync {
    /// Audits OS-level tampering indicators (hosts hijacks, Defender exclusions,
    /// macOS Gatekeeper/SIP status, Linux `/etc/ld.so.preload`).
    fn audit_tampering(&self) -> KraitResult<Vec<TamperFinding>>;

    /// Performs a targeted safe repair for a specific tamper finding kind and target.
    fn repair_tampering(&self, kind: TamperKind, target: &str) -> KraitResult<TamperRepairResult>;
}

/// Fixed-identity OS system service management backend for `kraitd`.
pub trait ServiceBackend: Send + Sync {
    /// Returns `(installed, running)` for Krait's fixed-identity OS service.
    fn service_status(&self) -> KraitResult<(bool, bool)>;

    /// Installs and starts Krait's fixed-identity OS service pointing to `daemon_binary`.
    fn install_and_start_service(&self, daemon_binary: &Path) -> KraitResult<()>;

    /// Stops and completely uninstalls Krait's fixed-identity OS service.
    fn stop_and_uninstall_service(&self) -> KraitResult<()>;
}

/// Live per-process network socket enumeration and OS network configuration audit.
pub trait NetworkBackend: Send + Sync {
    /// Lists live per-process TCP and UDP connections without requiring elevation.
    fn list_connections(&self) -> KraitResult<Vec<NetworkConnection>>;

    /// Audits OS-level network configuration for manual proxies, custom DNS,
    /// and user-installed root CA certificates.
    fn audit_network_config(&self) -> KraitResult<Vec<NetworkAuditFinding>>;
}

/// Camera/microphone usage inspection and transient, zero-logging clipboard reads.
pub trait PrivacyBackend: Send + Sync {
    /// Lists applications currently or recently accessing camera or microphone hardware.
    fn list_media_usage(&self) -> KraitResult<Vec<MediaUsageEntry>>;

    /// Returns an OS clipboard sequence counter without opening or locking the clipboard
    /// when supported by the platform (e.g. Win32 `GetClipboardSequenceNumber()`).
    /// Returns `None` when unsupported or unavailable.
    fn clipboard_sequence_number(&self) -> Option<u64> {
        None
    }

    /// Performs a transient, in-memory-only read of UTF-8 text currently in the OS clipboard,
    /// hard-capped at [`crate::parsers::MAX_CLIPBOARD_TRANSIENT_BYTES`] (4096 bytes).
    /// Returns `Ok(None)` when the clipboard is empty, non-text, or unavailable.
    fn read_clipboard_text_transient(&self) -> KraitResult<Option<String>>;
}

/// Installed application inventory used by Clean Uninstaller / App Leftovers.
pub trait AppInventoryBackend: Send + Sync {
    /// Lists installed applications discovered from OS registries, app bundles, or desktop manifests.
    fn list_installed_apps(&self) -> KraitResult<Vec<InstalledAppInfo>>;
}
