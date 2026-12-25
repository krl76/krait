//! Shared serializable data transfer objects for Krait Wave 1+.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::i18n::{LocaleCode, LocalizedText};
use crate::security::SignatureStatus;

/// Categories of allowlisted regenerable caches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CacheCategory {
    OsTemp,
    CrashDumps,
    BrowserCache,
    AppCache,
    DevCache,
    DockerBuildCache,
}

/// Dry-run preview of a single cleanable cache target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachePreview {
    pub id: String,
    pub category: CacheCategory,
    pub label: LocalizedText,
    pub description: LocalizedText,
    pub is_dev_cache: bool,
    pub is_docker_prune: bool,
    pub file_count: u64,
    pub total_bytes: u64,
    pub sample_paths: Vec<PathBuf>,
}

/// Removal mode applied during cleanup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CleanupActionMode {
    Trash,
    Permanent,
}

/// Post-cleanup summary statistics returned to the UI and CLI.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CleanupSummary {
    pub removed_count: u64,
    pub freed_bytes: u64,
    pub moved_to_trash_bytes: u64,
    pub skipped_count: u64,
    pub skipped_reasons: Vec<LocalizedText>,
}

/// Node in the disk usage tree map.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskNode {
    pub name: String,
    pub path: PathBuf,
    pub total_bytes: u64,
    pub file_count: u64,
    pub is_dir: bool,
    pub children: Vec<DiskNode>,
}

/// Smart classification for stale or large user files (based on `mtime`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum StaleCategory {
    OldInstallerOrArchive,
    LargeUntouched,
    AbandonedBuildDir,
}

/// Candidate stale or large file/directory surfaced for user review.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaleFileItem {
    pub path: PathBuf,
    pub name: String,
    pub size_bytes: u64,
    pub modified_unix_secs: i64,
    pub category: StaleCategory,
    pub is_dir: bool,
}

/// Single member inside an exact duplicate group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateFileEntry {
    pub path: PathBuf,
    pub modified_unix_secs: i64,
}

/// Group of byte-identical files sharing the same full hash and size.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateGroup {
    pub hash: String,
    pub size_bytes: u64,
    pub files: Vec<DuplicateFileEntry>,
}

/// Kind of sustained resource consumption flagged on a process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HogKind {
    Cpu,
    Memory,
    DiskWrite,
}

/// Live snapshot for a single OS process.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub parent_pid: Option<u32>,
    pub name: String,
    pub exe_path: Option<PathBuf>,
    pub cpu_percent: f32,
    pub memory_bytes: u64,
    pub disk_write_bytes_per_sec: u64,
    pub disk_written_total_bytes: u64,
    pub is_frozen: bool,
    pub is_throttled: bool,
    pub is_protected: bool,
    pub hogs: Vec<HogKind>,
}

/// Application-grouped aggregate of one or more processes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AppProcessGroup {
    pub app_name: String,
    pub exe_path: Option<PathBuf>,
    pub pids: Vec<u32>,
    pub total_cpu_percent: f32,
    pub total_memory_bytes: u64,
    pub total_disk_write_bytes_per_sec: u64,
    pub any_frozen: bool,
    pub any_throttled: bool,
    pub is_protected: bool,
    pub hogs: Vec<HogKind>,
}

/// Non-destructive and destructive controls applicable to a process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProcessControlAction {
    Freeze,
    Unfreeze,
    EcoThrottle,
    RestoreNormal,
    Terminate,
}

/// Location classification for a startup executable path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum StartupOrigin {
    StandardInstallDir,
    SystemLocation,
    UserProfile,
    UserTempOrDownloads,
    Unknown,
}

/// Estimated boot/login resource impact for a startup item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum StartupImpact {
    Low,
    Medium,
    High,
}

/// Scope of a startup persistence item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum StartupScope {
    User,
    System,
}

/// Cross-platform startup entry with explicit unverified metadata in Wave 1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartupEntry {
    pub id: String,
    pub name: String,
    pub command: String,
    pub executable_path: Option<PathBuf>,
    pub declared_publisher: Option<String>,
    pub verified_signature: bool,
    #[serde(default)]
    pub signature_status: SignatureStatus,
    pub origin: StartupOrigin,
    pub impact: StartupImpact,
    pub impact_is_estimate: bool,
    pub scope: StartupScope,
    pub source_kind: String,
    pub source_location: String,
    pub enabled: bool,
    pub requires_elevation: bool,
}

/// Basic mounted drive information visible without elevation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriveInfo {
    pub name: String,
    pub mount_point: PathBuf,
    pub file_system: String,
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub is_removable: bool,
    pub basic_health: String,
}

/// Detailed S.M.A.R.T. health attributes for a storage device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartHealth {
    pub device_id: String,
    pub model: String,
    pub healthy: bool,
    pub temperature_celsius: Option<i32>,
    pub wear_percent_used: Option<u8>,
    pub power_on_hours: Option<u64>,
    pub media_errors: Option<u64>,
}

/// Battery status and wear telemetry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BatteryInfo {
    pub charge_percent: f32,
    pub is_charging: bool,
    pub health_percent: Option<f32>,
    pub cycle_count: Option<u32>,
    pub design_capacity_mwh: Option<u32>,
    pub full_charge_capacity_mwh: Option<u32>,
}

/// Active sleep or display wake blocker reported by the OS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SleepBlocker {
    pub category: String,
    pub process_or_source: String,
    pub reason: String,
}

/// Aggregated hardware, storage, battery, and sleep-blocker snapshot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HardwareHealthReport {
    pub drives: Vec<DriveInfo>,
    pub smart: Vec<SmartHealth>,
    pub smart_requires_elevation: bool,
    pub heavy_disk_writers: Vec<ProcessInfo>,
    pub battery: Option<BatteryInfo>,
    pub sleep_blockers: Vec<SleepBlocker>,
    pub sleep_blockers_require_elevation: bool,
}

/// Visual theme preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum ThemeMode {
    #[default]
    System,
    Light,
    Dark,
}

/// Persisted user preferences for Wave 1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSettings {
    pub locale: LocaleCode,
    pub theme: ThemeMode,
    pub stale_days_threshold: u32,
    pub large_file_min_mb: u64,
    pub duplicate_min_mb: u64,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            locale: LocaleCode::En,
            theme: ThemeMode::System,
            stale_days_threshold: 30,
            large_file_min_mb: 100,
            duplicate_min_mb: 1,
        }
    }
}

/// Historical record of a completed cleanup operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupHistoryEntry {
    pub id: i64,
    pub timestamp_unix_secs: i64,
    pub kind: String,
    pub mode: CleanupActionMode,
    pub removed_count: u64,
    pub freed_bytes: u64,
    pub moved_to_trash_bytes: u64,
    pub skipped_count: u64,
}
