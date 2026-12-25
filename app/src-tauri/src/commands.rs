//! Typed Tauri IPC commands and pure testable core handlers.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use krait_common::elevation::{ElevatedRequest, ElevatedResponse, map_elevated_error};
use krait_common::error::KraitError;
use krait_common::guard::{
    AtomicRemediationPlan, AtomicRemediationReport, DaemonMode, DaemonStatus, GpuMetrics,
    GuardSettings, IdleTrapFinding, ServiceAction, SmartProfile, TamperFinding, TamperKind,
    TamperRepairResult, TimelineSample, TimelineSpike,
};
use krait_common::i18n::LocalizedText;
use krait_common::models::{
    AppProcessGroup, AppSettings, BatteryInfo, CachePreview, CleanupActionMode,
    CleanupHistoryEntry, CleanupSummary, DiskNode, DriveInfo, DuplicateGroup, HardwareHealthReport,
    ProcessControlAction, ProcessInfo, StaleFileItem, StartupEntry,
};
use krait_common::privacy::{
    AppFootprintReport, ClipperAlert, LeftoverScanReport, MediaUsageEntry, NetworkAuditFinding,
    NetworkConnection, PrivacySettings, SensitiveFolderAlert,
};
use krait_common::security::{
    AllowlistEntry, AllowlistKind, CloudHashReport, QuarantineEntry, RuleDbStatus, ScanMode,
    SecurityScanReport, SecuritySettings, ThreatVerdict,
};
use krait_common::store::LocalStore;
use krait_engine::cloud_lookup::{CloudLookupClient, validate_sha256_hex};
use krait_engine::guard::DownloadUsbGuard;
use krait_engine::scanner::ProcessDeepScanReport;
use krait_engine::updater::SignedDbUpdater;
use krait_engine::yara_engine::{BUNDLED_STARTER_VERSION, YaraEngine};
use krait_ipc::client::IpcClient;
use krait_ipc::protocol::{IpcRequest, IpcResponse};
use krait_platform::parsers::validate_daemon_binary_path;
use krait_remediation::atomic::{
    build_atomic_remediation_plan, execute_atomic_remediation as remediate_execute_atomic,
};
use krait_remediation::caches::{
    CacheTargetConfig, apply_safe_caches as remediate_apply_safe_caches,
    preview_safe_caches as remediate_preview_safe_caches,
};
use krait_remediation::delete::execute_user_file_cleanup as remediate_execute_user_file_cleanup;
use krait_remediation::disk::{DiskScanOptions, DiskScanReport, scan_disk_and_stale};
use krait_remediation::duplicates::{DuplicateOptions, find_exact_duplicates};
use krait_remediation::leftovers::{
    default_app_data_roots, inspect_app_footprint as remediate_inspect_app_footprint,
    scan_orphaned_leftovers as remediate_scan_orphaned_leftovers,
};
use krait_remediation::startup::StartupAuditor;
use krait_remediation::tamper::TamperAuditor;
use krait_telemetry::hardware::collect_hardware_health;
use krait_telemetry::netwatch::{inspect_network_connections, run_network_audit};
use krait_telemetry::privacy_guard::{ClipperDetector, SensitiveFolderWatcher};
use krait_telemetry::processes::ProcessSnapshot;
use krait_telemetry::timeline::detect_timeline_spikes;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, State};
use zeroize::Zeroizing;

pub use crate::state::PrivacyAlertsSnapshot;
use crate::state::{AppState, is_real_directory};

const MIB: u64 = 1024 * 1024;
const DEFAULT_HISTORY_LIMIT: usize = 50;
const MAX_HISTORY_LIMIT: usize = 500;
const MAX_KIND_LEN: usize = 64;
const VT_API_KEY_SECRET: &str = "virustotal_api_key";
const EVENT_DISK_SCAN_PROGRESS: &str = "krait://disk-scan-progress";
const EVENT_DUPLICATE_SCAN_PROGRESS: &str = "krait://duplicate-scan-progress";
pub const EVENT_SECURITY_SCAN_PROGRESS: &str = "krait://security-scan-progress";
pub const EVENT_GUARD_ALERT: &str = "krait://guard-alert";
pub const EVENT_PRIVACY_ALERT: &str = "krait://privacy-alert";
const CLIPPER_POLL_STEP: Duration = Duration::from_millis(50);
const CLIPPER_POLL_STEPS_PER_TICK: usize = 7;

/// Tagged event payload emitted on `krait://privacy-alert` for live UI updates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "alert")]
pub enum PrivacyAlertEvent {
    Clipper(ClipperAlert),
    SensitiveFolder(SensitiveFolderAlert),
}

/// Structured, localized error payload returned by all Tauri commands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiError {
    pub code: String,
    pub message: LocalizedText,
}

impl ApiError {
    fn invalid_input(detail: impl Into<String>) -> Self {
        Self {
            code: "invalid_input".to_string(),
            message: LocalizedText::new("error.invalid_input").with_param("detail", detail),
        }
    }

    fn internal(detail: impl Into<String>) -> Self {
        Self {
            code: "io".to_string(),
            message: LocalizedText::new("error.io").with_param("detail", detail),
        }
    }
}

impl From<KraitError> for ApiError {
    fn from(err: KraitError) -> Self {
        match err {
            KraitError::SafetyViolation { reason } => Self {
                code: "safety_violation".to_string(),
                message: reason,
            },
            KraitError::ElevationRequired { action } => Self {
                code: "elevation_required".to_string(),
                message: LocalizedText::new("error.elevation_required")
                    .with_param("detail", action),
            },
            KraitError::PermissionDenied {
                path,
                macos_fda_hint,
            } => Self {
                code: "permission_denied".to_string(),
                message: LocalizedText::new("error.permission_denied")
                    .with_param("target", path.to_string_lossy())
                    .with_param("macos_fda_hint", macos_fda_hint.to_string()),
            },
            KraitError::NotFound(target) => Self {
                code: "not_found".to_string(),
                message: LocalizedText::new("error.not_found").with_param("target", target),
            },
            KraitError::Io(io_err) => Self {
                code: "io".to_string(),
                message: LocalizedText::new("error.io").with_param("detail", io_err.to_string()),
            },
            KraitError::Store(detail) => Self {
                code: "store".to_string(),
                message: LocalizedText::new("error.store").with_param("detail", detail),
            },
            KraitError::InvalidInput(detail) => Self::invalid_input(detail),
        }
    }
}

/// Calm summary returned for the Overview screen and Quick Health Check.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OverviewSummary {
    pub reclaimable_cache_bytes: u64,
    pub cache_categories_count: usize,
    pub active_startup_count: usize,
    pub total_processes: usize,
    pub resource_hog_count: usize,
    pub cpu_usage_percent: f32,
    pub memory_used_bytes: u64,
    pub memory_total_bytes: u64,
    pub drives: Vec<DriveInfo>,
    pub battery: Option<BatteryInfo>,
    pub has_critical_issue: bool,
    pub security_rule_count: u64,
    pub security_using_bundled_starter: bool,
    pub download_usb_guard_enabled: bool,
    pub quarantine_count: usize,
}

/// Serializable DTO mirroring [`DiskScanReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskScanReportDto {
    pub root_tree: DiskNode,
    pub stale_items: Vec<StaleFileItem>,
    pub total_scanned_files: u64,
    pub total_scanned_bytes: u64,
    pub skipped_entries: u64,
    pub cancelled: bool,
}

impl From<DiskScanReport> for DiskScanReportDto {
    fn from(report: DiskScanReport) -> Self {
        Self {
            root_tree: report.root_tree,
            stale_items: report.stale_items,
            total_scanned_files: report.total_scanned_files,
            total_scanned_bytes: report.total_scanned_bytes,
            skipped_entries: report.skipped_entries,
            cancelled: report.cancelled,
        }
    }
}

/// Serializable DTO mirroring [`ProcessSnapshot`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessSnapshotDto {
    pub raw: Vec<ProcessInfo>,
    pub groups: Vec<AppProcessGroup>,
    pub heavy_disk_writers: Vec<ProcessInfo>,
}

impl From<ProcessSnapshot> for ProcessSnapshotDto {
    fn from(snapshot: ProcessSnapshot) -> Self {
        Self {
            raw: snapshot.raw,
            groups: snapshot.groups,
            heavy_disk_writers: snapshot.heavy_disk_writers,
        }
    }
}

/// Local storage metadata displayed in Settings -> About & Uninstall Info.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppDataInfo {
    pub data_dir: PathBuf,
    pub version: String,
    pub background_service_installed: bool,
}

/// 24-hour performance timeline payload combining samples, high-load spikes, and live GPU telemetry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TimelineReport {
    pub samples: Vec<TimelineSample>,
    pub spikes: Vec<TimelineSpike>,
    pub gpus: Vec<GpuMetrics>,
}

/// Progress event payload emitted during disk and duplicate scans.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanProgressPayload {
    pub scanned_files: u64,
    pub scanned_bytes: u64,
}

/// Progress event payload emitted during security malware scans.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityScanProgressPayload {
    pub scanned_files: u64,
    pub scanned_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_files: Option<u64>,
}

/// Event payload emitted when the user tries to close the window with frozen processes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrozenExitPayload {
    pub pids: Vec<u32>,
}

fn lock_mutex<'a, T>(mutex: &'a Mutex<T>, label: &str) -> Result<MutexGuard<'a, T>, ApiError> {
    mutex
        .lock()
        .map_err(|_| ApiError::internal(format!("{label} lock poisoned")))
}

fn validate_non_empty_path(path: &Path, field: &str) -> Result<(), ApiError> {
    let raw = path.to_string_lossy();
    if raw.trim().is_empty() || raw.contains('\0') {
        return Err(ApiError::invalid_input(format!(
            "{field} must be a non-empty path without null bytes"
        )));
    }
    Ok(())
}

fn validate_settings(settings: &AppSettings) -> Result<(), ApiError> {
    if settings.stale_days_threshold == 0 {
        return Err(ApiError::invalid_input(
            "stale_days_threshold must be at least 1",
        ));
    }
    if settings.large_file_min_mb == 0 {
        return Err(ApiError::invalid_input(
            "large_file_min_mb must be at least 1",
        ));
    }
    if settings.duplicate_min_mb == 0 {
        return Err(ApiError::invalid_input(
            "duplicate_min_mb must be at least 1",
        ));
    }
    Ok(())
}

fn sanitize_kind(kind: &str) -> Result<String, ApiError> {
    let trimmed = kind.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_KIND_LEN {
        return Err(ApiError::invalid_input(
            "cleanup kind must be between 1 and 64 characters",
        ));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(ApiError::invalid_input(
            "cleanup kind may contain only ASCII letters, digits, '_' or '-'",
        ));
    }
    Ok(trimmed.to_string())
}

fn sample_system_cpu_and_memory(state: &AppState) -> (f32, u64, u64) {
    let Ok(mut guard) = state.sys_metrics.lock() else {
        return (0.0, 0, 0);
    };
    let Some(system) = guard.as_mut() else {
        return (0.0, 0, 0);
    };
    system.refresh_cpu_usage();
    system.refresh_memory();
    let cpu = system.global_cpu_usage();
    let cpu_safe = if cpu.is_finite() {
        cpu.clamp(0.0, 100.0)
    } else {
        0.0
    };
    (cpu_safe, system.used_memory(), system.total_memory())
}

fn drive_has_critical_issue(drive: &DriveInfo) -> bool {
    let low_space =
        drive.total_bytes > 0 && (drive.available_bytes as f64 / drive.total_bytes as f64) < 0.05;
    let health = drive.basic_health.trim().to_ascii_lowercase();
    let unhealthy = matches!(
        health.as_str(),
        "failing" | "unhealthy" | "bad" | "critical" | "error"
    );
    low_space || unhealthy
}

async fn run_blocking<T, F>(f: F) -> Result<T, ApiError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, ApiError> + Send + 'static,
{
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|err| ApiError::internal(err.to_string()))?
}

// -----------------------------------------------------------------------------
// Pure core handlers (directly testable without launching a WebView)
// -----------------------------------------------------------------------------

pub fn get_overview_summary_core(state: &AppState) -> Result<OverviewSummary, ApiError> {
    let caches = preview_safe_caches_core(state)?;
    let reclaimable_cache_bytes = caches
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.total_bytes));
    let cache_categories_count = caches.len();

    let startups = list_startup_entries_core(state)?;
    let active_startup_count = startups.iter().filter(|entry| entry.enabled).count();

    let processes = sample_processes_core(state)?;
    let total_processes = processes.raw.len();
    let resource_hog_count = processes
        .raw
        .iter()
        .filter(|proc_info| !proc_info.hogs.is_empty())
        .count();

    let (cpu_usage_percent, memory_used_bytes, memory_total_bytes) =
        sample_system_cpu_and_memory(state);
    let drives = state.platform.hardware.list_drives()?;
    let battery = state.platform.hardware.query_battery()?;
    let has_critical_issue = drives.iter().any(drive_has_critical_issue);
    let rule_status = get_rule_db_status_core(state)?;
    let sec_settings = get_security_settings_core(state)?;
    let quarantine_count = list_quarantine_core(state)?.len();

    Ok(OverviewSummary {
        reclaimable_cache_bytes,
        cache_categories_count,
        active_startup_count,
        total_processes,
        resource_hog_count,
        cpu_usage_percent,
        memory_used_bytes,
        memory_total_bytes,
        drives,
        battery,
        has_critical_issue,
        security_rule_count: rule_status.rule_count,
        security_using_bundled_starter: rule_status.using_bundled_starter,
        download_usb_guard_enabled: sec_settings.download_usb_guard_enabled,
        quarantine_count,
    })
}

pub fn preview_safe_caches_core(state: &AppState) -> Result<Vec<CachePreview>, ApiError> {
    let exclusions = {
        let store = lock_mutex(&state.store, "store")?;
        store.list_exclusions()?
    };
    let cfg = CacheTargetConfig::detect_native(state.platform.permissions.as_ref());
    Ok(remediate_preview_safe_caches(&cfg, &exclusions)?)
}

pub fn apply_safe_caches_core(
    state: &AppState,
    selected_ids: Vec<String>,
    include_docker_prune: bool,
) -> Result<CleanupSummary, ApiError> {
    let exclusions = {
        let store = lock_mutex(&state.store, "store")?;
        store.list_exclusions()?
    };
    let cfg = CacheTargetConfig::detect_native(state.platform.permissions.as_ref());
    let summary =
        remediate_apply_safe_caches(&cfg, &selected_ids, include_docker_prune, &exclusions)?;

    let store = lock_mutex(&state.store, "store")?;
    let _ = store.record_cleanup("safe_caches", CleanupActionMode::Permanent, &summary)?;
    Ok(summary)
}

pub fn start_disk_scan_core<F>(
    state: &AppState,
    roots: Vec<PathBuf>,
    stale_days: Option<u32>,
    large_min_mb: Option<u64>,
    on_progress: F,
) -> Result<DiskScanReportDto, ApiError>
where
    F: Fn(u64, u64) + Send + Sync,
{
    for root in &roots {
        validate_non_empty_path(root, "root")?;
    }
    let (settings, exclusions) = {
        let store = lock_mutex(&state.store, "store")?;
        (store.load_settings()?, store.list_exclusions()?)
    };

    state.disk_scan_cancel.store(false, Ordering::Release);

    let effective_stale_days = stale_days.unwrap_or(settings.stale_days_threshold).max(1);
    let effective_large_mb = large_min_mb.unwrap_or(settings.large_file_min_mb).max(1);
    let opts = DiskScanOptions {
        stale_days_threshold: effective_stale_days,
        large_file_min_bytes: effective_large_mb.saturating_mul(MIB),
        exclusions,
        protected_extra: vec![state.app_data_dir.clone()],
        ..DiskScanOptions::default()
    };

    let report = scan_disk_and_stale(&roots, &opts, &state.disk_scan_cancel, on_progress)?;
    Ok(DiskScanReportDto::from(report))
}

pub fn cancel_disk_scan_core(state: &AppState) {
    state.disk_scan_cancel.store(true, Ordering::Release);
}

pub fn start_duplicate_scan_core<F>(
    state: &AppState,
    roots: Vec<PathBuf>,
    min_mb: Option<u64>,
    on_progress: F,
) -> Result<Vec<DuplicateGroup>, ApiError>
where
    F: Fn(u64, u64) + Send + Sync,
{
    for root in &roots {
        validate_non_empty_path(root, "root")?;
    }
    let (settings, exclusions) = {
        let store = lock_mutex(&state.store, "store")?;
        (store.load_settings()?, store.list_exclusions()?)
    };

    state.dup_scan_cancel.store(false, Ordering::Release);

    let effective_min_mb = min_mb.unwrap_or(settings.duplicate_min_mb).max(1);
    let opts = DuplicateOptions {
        min_bytes: effective_min_mb.saturating_mul(MIB),
        exclusions,
        protected_extra: vec![state.app_data_dir.clone()],
        ..DuplicateOptions::default()
    };

    Ok(find_exact_duplicates(
        &roots,
        &opts,
        &state.dup_scan_cancel,
        on_progress,
    )?)
}

pub fn cancel_duplicate_scan_core(state: &AppState) {
    state.dup_scan_cancel.store(true, Ordering::Release);
}

pub fn execute_user_file_cleanup_core(
    state: &AppState,
    paths: Vec<PathBuf>,
    mode: CleanupActionMode,
    kind: String,
) -> Result<CleanupSummary, ApiError> {
    let clean_kind = sanitize_kind(&kind)?;
    let mut protected_extra = {
        let store = lock_mutex(&state.store, "store")?;
        store.list_exclusions()?
    };
    protected_extra.push(state.app_data_dir.clone());
    let summary = remediate_execute_user_file_cleanup(
        &paths,
        mode,
        state.platform.trash.as_ref(),
        &protected_extra,
    )?;

    let store = lock_mutex(&state.store, "store")?;
    let _ = store.record_cleanup(&clean_kind, mode, &summary)?;
    Ok(summary)
}

pub fn sample_processes_core(state: &AppState) -> Result<ProcessSnapshotDto, ApiError> {
    let (frozen_pids, throttled_pids): (HashSet<u32>, HashSet<u32>) = {
        let controller = lock_mutex(&state.process_controller, "process_controller")?;
        (controller.frozen_pids(), controller.throttled_pids())
    };
    let mut monitor = lock_mutex(&state.process_monitor, "process_monitor")?;
    let snapshot = monitor.sample(
        state.platform.processes.as_ref(),
        &frozen_pids,
        &throttled_pids,
    )?;
    Ok(ProcessSnapshotDto::from(snapshot))
}

pub fn control_process_core(
    state: &AppState,
    pid: u32,
    name: String,
    action: ProcessControlAction,
    allow_elevation: bool,
) -> Result<(), ApiError> {
    let elev = allow_elevation.then_some(state.platform.elevation.as_ref());
    let mut controller = lock_mutex(&state.process_controller, "process_controller")?;
    controller.control(state.platform.processes.as_ref(), elev, pid, &name, action)?;
    Ok(())
}

pub fn list_frozen_pids_core(state: &AppState) -> Result<Vec<u32>, ApiError> {
    let controller = lock_mutex(&state.process_controller, "process_controller")?;
    let mut pids: Vec<u32> = controller.frozen_pids().into_iter().collect();
    pids.sort_unstable();
    Ok(pids)
}

pub fn unfreeze_all_core(state: &AppState, allow_elevation: bool) -> Result<Vec<u32>, ApiError> {
    let elev = allow_elevation.then_some(state.platform.elevation.as_ref());
    let mut controller = lock_mutex(&state.process_controller, "process_controller")?;
    Ok(controller.unfreeze_all(state.platform.processes.as_ref(), elev)?)
}

pub fn reveal_path_core(state: &AppState, path: PathBuf) -> Result<(), ApiError> {
    validate_non_empty_path(&path, "path")?;
    state.platform.processes.reveal_path(&path)?;
    Ok(())
}

pub fn list_startup_entries_core(state: &AppState) -> Result<Vec<StartupEntry>, ApiError> {
    let auditor = StartupAuditor::new();
    Ok(auditor.audit(
        state.platform.startup.as_ref(),
        state.platform.signatures.as_ref(),
    )?)
}

pub fn toggle_startup_entry_core(
    state: &AppState,
    entry: StartupEntry,
    enabled: bool,
    allow_elevation: bool,
) -> Result<StartupEntry, ApiError> {
    let auditor = StartupAuditor::new();
    let elev = allow_elevation.then_some(state.platform.elevation.as_ref());
    let store = lock_mutex(&state.store, "store")?;
    Ok(auditor.toggle(
        state.platform.startup.as_ref(),
        state.platform.signatures.as_ref(),
        elev,
        &store,
        &entry,
        enabled,
    )?)
}

pub fn get_hardware_health_core(
    state: &AppState,
    include_smart: bool,
    allow_elevation: bool,
) -> Result<HardwareHealthReport, ApiError> {
    let snapshot = sample_processes_core(state)?;
    let elev = allow_elevation.then_some(state.platform.elevation.as_ref());
    Ok(collect_hardware_health(
        state.platform.hardware.as_ref(),
        snapshot.heavy_disk_writers,
        include_smart,
        elev,
    )?)
}

pub fn get_macos_fda_status_core(state: &AppState) -> Option<bool> {
    state.platform.permissions.has_macos_full_disk_access()
}

pub fn open_macos_fda_settings_core(state: &AppState) -> Result<(), ApiError> {
    state.platform.permissions.open_macos_fda_settings()?;
    Ok(())
}

pub fn get_settings_core(state: &AppState) -> Result<AppSettings, ApiError> {
    let store = lock_mutex(&state.store, "store")?;
    Ok(store.load_settings()?)
}

pub fn save_settings_core(state: &AppState, settings: AppSettings) -> Result<(), ApiError> {
    validate_settings(&settings)?;
    let store = lock_mutex(&state.store, "store")?;
    store.save_settings(&settings)?;
    Ok(())
}

pub fn list_exclusions_core(state: &AppState) -> Result<Vec<PathBuf>, ApiError> {
    let store = lock_mutex(&state.store, "store")?;
    Ok(store.list_exclusions()?)
}

pub fn add_exclusion_core(state: &AppState, path: PathBuf) -> Result<(), ApiError> {
    validate_non_empty_path(&path, "exclusion path")?;
    let store = lock_mutex(&state.store, "store")?;
    store.add_exclusion(&path)?;
    Ok(())
}

pub fn remove_exclusion_core(state: &AppState, path: PathBuf) -> Result<(), ApiError> {
    validate_non_empty_path(&path, "exclusion path")?;
    let store = lock_mutex(&state.store, "store")?;
    store.remove_exclusion(&path)?;
    Ok(())
}

pub fn list_cleanup_history_core(
    state: &AppState,
    limit: Option<usize>,
) -> Result<Vec<CleanupHistoryEntry>, ApiError> {
    let effective_limit = limit
        .unwrap_or(DEFAULT_HISTORY_LIMIT)
        .clamp(1, MAX_HISTORY_LIMIT);
    let store = lock_mutex(&state.store, "store")?;
    Ok(store.list_cleanup_history(effective_limit)?)
}

pub fn get_app_data_info_core(state: &AppState) -> AppDataInfo {
    let background_service_installed = state
        .platform
        .service
        .service_status()
        .map(|(installed, _)| installed)
        .unwrap_or(false);
    AppDataInfo {
        data_dir: state.app_data_dir.clone(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        background_service_installed,
    }
}

fn parse_pubkey_hex(raw: &str) -> Result<[u8; 32], ApiError> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ApiError::invalid_input(
            "Ed25519 public key must be exactly 64 hexadecimal characters",
        ));
    }
    let decoded = hex::decode(trimmed)
        .map_err(|err| ApiError::invalid_input(format!("invalid public key hex: {err}")))?;
    let bytes: [u8; 32] = decoded
        .as_slice()
        .try_into()
        .map_err(|_| ApiError::invalid_input("Ed25519 public key must decode to 32 bytes"))?;
    Ok(bytes)
}

fn resolve_guard_watch_dirs() -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    #[cfg(target_os = "windows")]
    {
        if let Some(profile) = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
            let base = PathBuf::from(profile);
            candidates.push(base.join("Downloads"));
            candidates.push(base.join("Desktop"));
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            let base = PathBuf::from(home);
            candidates.push(base.join("Downloads"));
            candidates.push(base.join("Desktop"));
        }
    }

    let mut seen = HashSet::new();
    candidates
        .into_iter()
        .filter(|dir| is_real_directory(dir) && seen.insert(dir.clone()))
        .collect()
}

fn resolve_quick_scan_roots() -> Vec<PathBuf> {
    let mut candidates = resolve_guard_watch_dirs();
    #[cfg(target_os = "windows")]
    {
        if let Some(appdata) = std::env::var_os("APPDATA").filter(|v| !v.is_empty()) {
            candidates.push(
                PathBuf::from(appdata)
                    .join("Microsoft")
                    .join("Windows")
                    .join("Start Menu")
                    .join("Programs")
                    .join("Startup"),
            );
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            candidates.push(PathBuf::from(home).join("Library").join("LaunchAgents"));
        }
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            candidates.push(PathBuf::from(home).join(".config").join("autostart"));
        }
    }

    let mut seen = HashSet::new();
    candidates
        .into_iter()
        .filter(|dir| is_real_directory(dir) && seen.insert(dir.clone()))
        .collect()
}

fn resolve_drive_scan_roots(
    state: &AppState,
    removable_only: bool,
) -> Result<Vec<PathBuf>, ApiError> {
    let drives = state.platform.hardware.list_drives()?;
    let mut seen = HashSet::new();
    Ok(drives
        .into_iter()
        .filter(|d| d.is_removable == removable_only)
        .map(|d| d.mount_point)
        .filter(|path| !path.as_os_str().is_empty() && path.exists() && seen.insert(path.clone()))
        .collect())
}

pub fn start_security_scan_core<F>(
    state: &AppState,
    mode: ScanMode,
    roots: Vec<PathBuf>,
    on_progress: F,
) -> Result<SecurityScanReport, ApiError>
where
    F: Fn(u64, u64) + Send + Sync,
{
    let effective_roots = match mode {
        ScanMode::Custom => {
            if roots.is_empty() {
                return Err(ApiError::invalid_input(
                    "custom security scan requires at least one path",
                ));
            }
            for root in &roots {
                validate_non_empty_path(root, "root")?;
            }
            roots
        }
        ScanMode::Quick => resolve_quick_scan_roots(),
        ScanMode::Full => resolve_drive_scan_roots(state, false)?,
        ScanMode::Usb => resolve_drive_scan_roots(state, true)?,
    };

    if effective_roots.is_empty() {
        return Ok(SecurityScanReport {
            mode,
            scanned_files: 0,
            skipped_files: 0,
            cached_clean_files: 0,
            findings: Vec::new(),
            duration_ms: 0,
            cancelled: false,
        });
    }

    state.security_scan_cancel.store(false, Ordering::Release);

    // Open a short-lived WAL handle so long filesystem walks never hold `state.store`.
    let scan_store = LocalStore::open(&state.store_path)?;
    let scanner = state.build_scanner(&scan_store)?;
    Ok(scanner.scan_paths(
        &effective_roots,
        mode,
        Some(&scan_store),
        &state.security_scan_cancel,
        on_progress,
    )?)
}

pub fn cancel_security_scan_core(state: &AppState) {
    state.security_scan_cancel.store(true, Ordering::Release);
}

pub fn scan_processes_deep_core(
    state: &AppState,
    include_ram: bool,
    allow_elevation: bool,
) -> Result<ProcessDeepScanReport, ApiError> {
    let scan_store = LocalStore::open(&state.store_path)?;
    let scanner = state.build_scanner(&scan_store)?;
    let elev = allow_elevation.then_some(state.platform.elevation.as_ref());
    Ok(scanner.scan_processes_deep_report(
        state.platform.processes.as_ref(),
        Some(&scan_store),
        include_ram,
        elev,
    )?)
}

pub fn quarantine_threat_core(
    state: &AppState,
    path: PathBuf,
    verdict: ThreatVerdict,
) -> Result<QuarantineEntry, ApiError> {
    validate_non_empty_path(&path, "path")?;
    let store = lock_mutex(&state.store, "store")?;
    let mut protected_extra = store.list_exclusions()?;
    protected_extra.push(state.app_data_dir.clone());
    Ok(state
        .quarantine_vault
        .quarantine_file(&path, &verdict, &store, &protected_extra)?)
}

pub fn list_quarantine_core(state: &AppState) -> Result<Vec<QuarantineEntry>, ApiError> {
    let store = lock_mutex(&state.store, "store")?;
    Ok(store.list_quarantine_entries()?)
}

pub fn restore_quarantine_core(
    state: &AppState,
    id: String,
    dest_override: Option<PathBuf>,
) -> Result<PathBuf, ApiError> {
    if let Some(ref dest) = dest_override {
        validate_non_empty_path(dest, "dest_override")?;
    }
    let store = lock_mutex(&state.store, "store")?;
    Ok(state
        .quarantine_vault
        .restore_file(&id, dest_override.as_deref(), &store)?)
}

pub fn delete_quarantine_core(state: &AppState, id: String) -> Result<(), ApiError> {
    let store = lock_mutex(&state.store, "store")?;
    Ok(state.quarantine_vault.delete_entry(&id, &store)?)
}

pub fn list_allowlist_core(state: &AppState) -> Result<Vec<AllowlistEntry>, ApiError> {
    let store = lock_mutex(&state.store, "store")?;
    Ok(store.list_allowlist()?)
}

pub fn add_allowlist_entry_core(
    state: &AppState,
    kind: AllowlistKind,
    value: String,
    note: Option<String>,
) -> Result<AllowlistEntry, ApiError> {
    let normalized_value = match kind {
        AllowlistKind::Sha256 => validate_sha256_hex(&value)?,
        AllowlistKind::Path => {
            let trimmed = value.trim();
            validate_non_empty_path(Path::new(trimmed), "allowlist path")?;
            trimmed.to_owned()
        }
    };
    let store = lock_mutex(&state.store, "store")?;
    Ok(store.add_allowlist(kind, &normalized_value, note.as_deref())?)
}

pub fn remove_allowlist_entry_core(state: &AppState, id: i64) -> Result<(), ApiError> {
    let store = lock_mutex(&state.store, "store")?;
    Ok(store.remove_allowlist(id)?)
}

pub fn get_rule_db_status_core(state: &AppState) -> Result<RuleDbStatus, ApiError> {
    let stored = {
        let store = lock_mutex(&state.store, "store")?;
        store.load_rule_db_status()?
    };
    let hash_count = lock_mutex(&state.hash_db, "hash_db")?.hash_count();
    if let Some(mut status) = stored {
        status.hash_count = hash_count;
        return Ok(status);
    }
    let rule_count = lock_mutex(&state.yara_engine, "yara_engine")?.rule_count();
    Ok(RuleDbStatus {
        version: BUNDLED_STARTER_VERSION.to_owned(),
        rule_count,
        hash_count,
        signed_by_key_id: None,
        updated_unix_secs: 0,
        using_bundled_starter: true,
    })
}

pub fn apply_signed_db_bundle_core(
    state: &AppState,
    bundle_dir: PathBuf,
    trusted_pubkey_hex: String,
) -> Result<RuleDbStatus, ApiError> {
    validate_non_empty_path(&bundle_dir, "bundle_dir")?;
    let pubkey = parse_pubkey_hex(&trusted_pubkey_hex)?;

    let current_version = {
        let store = lock_mutex(&state.store, "store")?;
        store
            .load_rule_db_status()?
            .filter(|s| !s.using_bundled_starter && s.version != BUNDLED_STARTER_VERSION)
            .map(|s| s.version)
    };

    let rules_dir = state.rules_dir();
    let updated = {
        let mut hash_db = lock_mutex(&state.hash_db, "hash_db")?;
        SignedDbUpdater::verify_and_apply_bundle(
            &bundle_dir,
            &pubkey,
            current_version.as_deref(),
            &rules_dir,
            &mut hash_db,
        )?
    };

    let extra_dir = is_real_directory(&rules_dir).then_some(rules_dir.as_path());
    let recompiled = Arc::new(YaraEngine::compile_with_extra_dir(extra_dir)?);
    {
        let mut engine_slot = lock_mutex(&state.yara_engine, "yara_engine")?;
        *engine_slot = recompiled;
    }

    let store = lock_mutex(&state.store, "store")?;
    store.save_rule_db_status(&updated)?;
    Ok(updated)
}

fn reconcile_guard_setting(state: &AppState, persisted_enabled: bool) -> bool {
    if state.is_guard_managed() {
        state.is_guard_running()
    } else {
        persisted_enabled
    }
}

pub fn get_security_settings_core(state: &AppState) -> Result<SecuritySettings, ApiError> {
    let mut settings = {
        let store = lock_mutex(&state.store, "store")?;
        store.load_security_settings()?
    };
    settings.download_usb_guard_enabled =
        reconcile_guard_setting(state, settings.download_usb_guard_enabled);
    settings.virustotal_api_key_configured = state
        .quarantine_vault
        .load_encrypted_secret(VT_API_KEY_SECRET)?
        .is_some();
    Ok(settings)
}

pub fn save_security_settings_core(
    state: &AppState,
    mut settings: SecuritySettings,
) -> Result<SecuritySettings, ApiError> {
    let key_configured = state
        .quarantine_vault
        .load_encrypted_secret(VT_API_KEY_SECRET)?
        .is_some();
    let persisted_guard_enabled = {
        let store = lock_mutex(&state.store, "store")?;
        let current = store.load_security_settings()?;
        settings.download_usb_guard_enabled = current.download_usb_guard_enabled;
        settings.virustotal_api_key_configured = key_configured;
        store.save_security_settings(&settings)?;
        current.download_usb_guard_enabled
    };
    settings.download_usb_guard_enabled = reconcile_guard_setting(state, persisted_guard_enabled);
    Ok(settings)
}

pub fn set_virustotal_api_key_core(
    state: &AppState,
    api_key: String,
) -> Result<SecuritySettings, ApiError> {
    let secret = Zeroizing::new(api_key);
    let trimmed = secret.trim();
    let configured = if trimmed.is_empty() {
        state
            .quarantine_vault
            .delete_encrypted_secret(VT_API_KEY_SECRET)?;
        false
    } else {
        state
            .quarantine_vault
            .save_encrypted_secret(VT_API_KEY_SECRET, trimmed)?;
        true
    };

    let (mut settings, persisted_guard_enabled) = {
        let store = lock_mutex(&state.store, "store")?;
        let mut settings = store.load_security_settings()?;
        let persisted_guard = settings.download_usb_guard_enabled;
        settings.virustotal_api_key_configured = configured;
        store.save_security_settings(&settings)?;
        (settings, persisted_guard)
    };
    settings.download_usb_guard_enabled = reconcile_guard_setting(state, persisted_guard_enabled);
    Ok(settings)
}

pub fn lookup_cloud_hash_core(
    state: &AppState,
    sha256: String,
) -> Result<Vec<CloudHashReport>, ApiError> {
    let settings = get_security_settings_core(state)?;
    if !settings.cloud_lookup_enabled {
        return Err(ApiError::invalid_input(
            "cloud hash lookup is disabled in security settings",
        ));
    }
    let vt_key = state
        .quarantine_vault
        .load_encrypted_secret(VT_API_KEY_SECRET)?;
    let client = CloudLookupClient::new();
    Ok(client.lookup_hash(&sha256, &settings, vt_key.as_deref().map(String::as_str))?)
}

fn start_download_usb_guard_unlocked<F>(state: &AppState, on_alert: F) -> Result<(), ApiError>
where
    F: Fn(ThreatVerdict) + Send + Sync + 'static,
{
    state.stop_guard_unlocked();
    let scan_store = LocalStore::open(&state.store_path)?;
    let scanner = Arc::new(state.build_scanner(&scan_store)?);
    drop(scan_store);

    let watch_dirs = resolve_guard_watch_dirs();
    let guard = DownloadUsbGuard::start(watch_dirs, true, scanner, on_alert)?;
    let mut slot = lock_mutex(&state.download_guard, "download_guard")?;
    *slot = Some(guard);
    state.guard_running.store(true, Ordering::Release);
    Ok(())
}

pub fn refresh_download_usb_guard_if_running<F>(
    state: &AppState,
    on_alert: F,
) -> Result<(), ApiError>
where
    F: Fn(ThreatVerdict) + Send + Sync + 'static,
{
    let _lifecycle = lock_mutex(&state.guard_lifecycle_lock, "guard_lifecycle_lock")?;
    if !state.is_guard_running() {
        return Ok(());
    }
    start_download_usb_guard_unlocked(state, on_alert)
}

pub fn start_download_usb_guard<F>(state: &AppState, on_alert: F) -> Result<(), ApiError>
where
    F: Fn(ThreatVerdict) + Send + Sync + 'static,
{
    let _lifecycle = lock_mutex(&state.guard_lifecycle_lock, "guard_lifecycle_lock")?;
    start_download_usb_guard_unlocked(state, on_alert)
}

pub fn set_download_usb_guard_core<F>(
    state: &AppState,
    enabled: bool,
    on_alert: F,
) -> Result<SecuritySettings, ApiError>
where
    F: Fn(ThreatVerdict) + Send + Sync + 'static,
{
    let _lifecycle = lock_mutex(&state.guard_lifecycle_lock, "guard_lifecycle_lock")?;

    let key_configured = state
        .quarantine_vault
        .load_encrypted_secret(VT_API_KEY_SECRET)?
        .is_some();
    let mut settings = {
        let store = lock_mutex(&state.store, "store")?;
        let mut s = store.load_security_settings()?;
        s.virustotal_api_key_configured = key_configured;
        s.download_usb_guard_enabled = enabled;
        store.save_security_settings(&s)?;
        s
    };

    if !enabled {
        state.stop_guard_unlocked();
        return Ok(settings);
    }

    if let Err(err) = start_download_usb_guard_unlocked(state, on_alert) {
        settings.download_usb_guard_enabled = false;
        if let Ok(store) = state.store.lock() {
            let _ = store.save_security_settings(&settings);
        }
        return Err(err);
    }

    Ok(settings)
}

// -----------------------------------------------------------------------------
// Wave 3A: Background Guard (`kraitd`), 24h Timeline, Tamper Audit & Atomic Remediation
// -----------------------------------------------------------------------------

const IPC_UI_TIMEOUT: Duration = Duration::from_secs(2);
const SESSION_SPAWN_WAIT: Duration = Duration::from_secs(2);
const TIMELINE_MIN_WINDOW_SECS: u64 = 60;
const TIMELINE_MAX_WINDOW_SECS: u64 = 86_400;
const IDLE_TRAP_DEFAULT_LIMIT: usize = 100;

fn ipc_session_client(state: &AppState) -> IpcClient {
    IpcClient::new(state.ipc_endpoint.clone()).with_timeout(IPC_UI_TIMEOUT)
}

fn ipc_call_any(
    state: &AppState,
    req: &IpcRequest,
) -> krait_common::error::KraitResult<(String, IpcResponse)> {
    IpcClient::call_first_available(&state.ipc_endpoints, IPC_UI_TIMEOUT, req)
}

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn validate_guard_settings(settings: &GuardSettings) -> Result<(), ApiError> {
    if settings.idle_threshold_secs < 10 || settings.idle_threshold_secs > TIMELINE_MAX_WINDOW_SECS
    {
        return Err(ApiError::invalid_input(
            "idle_threshold_secs must be between 10 and 86400",
        ));
    }
    if !settings.idle_cpu_threshold.is_finite()
        || !(1.0..=100.0).contains(&settings.idle_cpu_threshold)
    {
        return Err(ApiError::invalid_input(
            "idle_cpu_threshold must be a finite percentage between 1 and 100",
        ));
    }
    if !settings.idle_gpu_threshold.is_finite()
        || !(1.0..=100.0).contains(&settings.idle_gpu_threshold)
    {
        return Err(ApiError::invalid_input(
            "idle_gpu_threshold must be a finite percentage between 1 and 100",
        ));
    }
    Ok(())
}

fn preferred_host_sidecar_names() -> Vec<String> {
    let arch = std::env::consts::ARCH;
    #[cfg(target_os = "windows")]
    {
        vec![
            format!("kraitd-{arch}-pc-windows-msvc.exe"),
            format!("kraitd-{arch}-pc-windows-gnu.exe"),
        ]
    }
    #[cfg(target_os = "macos")]
    {
        vec![format!("kraitd-{arch}-apple-darwin")]
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        vec![
            format!("kraitd-{arch}-unknown-linux-gnu"),
            format!("kraitd-{arch}-unknown-linux-musl"),
        ]
    }
}

/// Searches `dir` for a validated `kraitd` binary, preferring the exact binary name, then the
/// exact host target-triple sidecar name, before falling back to other validated sidecars.
#[must_use]
pub fn find_daemon_binary_in_dir(dir: &Path) -> Option<PathBuf> {
    let exact_name = if cfg!(windows) {
        "kraitd.exe"
    } else {
        "kraitd"
    };
    let exact = dir.join(exact_name);
    if fs::symlink_metadata(&exact).is_ok() {
        return validate_daemon_binary_path(&exact).ok();
    }

    for preferred in preferred_host_sidecar_names() {
        let candidate = dir.join(preferred);
        if fs::symlink_metadata(&candidate).is_ok()
            && let Ok(valid) = validate_daemon_binary_path(&candidate)
        {
            return Some(valid);
        }
    }

    let entries = fs::read_dir(dir).ok()?;
    let mut candidates = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let stem = if cfg!(windows) {
            name.strip_prefix("kraitd-")
                .and_then(|rest| rest.strip_suffix(".exe"))
        } else {
            name.strip_prefix("kraitd-")
        };
        let is_sidecar = stem.is_some_and(|triple| {
            triple.split('-').count() >= 3
                && triple
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        });
        if is_sidecar && validate_daemon_binary_path(&path).is_ok() {
            candidates.push(path);
        }
    }
    candidates.sort();
    candidates.into_iter().next()
}

fn resolve_bundled_daemon_binary() -> Result<PathBuf, KraitError> {
    let exe = std::env::current_exe()?;
    let exe_dir = exe
        .parent()
        .ok_or_else(|| KraitError::NotFound("current executable has no parent directory".into()))?;

    let mut search_dirs = vec![exe_dir.to_path_buf(), exe_dir.join("binaries")];
    // Only probe parent workspace build folders (`../binaries`, `../../binaries`) in debug builds;
    // release binaries must strictly resolve sidecars from the application's own bundle directory.
    if cfg!(debug_assertions)
        && let Some(parent) = exe_dir.parent()
    {
        search_dirs.push(parent.join("binaries"));
        if let Some(grandparent) = parent.parent() {
            search_dirs.push(grandparent.join("binaries"));
        }
    }

    for dir in search_dirs {
        if let Some(found) = find_daemon_binary_in_dir(&dir) {
            return Ok(found);
        }
    }

    Err(KraitError::NotFound(format!(
        "bundled kraitd binary not found near {}",
        exe_dir.display()
    )))
}

fn run_elevated_service_action(
    state: &AppState,
    action: ServiceAction,
) -> Result<(bool, bool), ApiError> {
    // Always invoke `krait-elevate` directly (`state.direct_elevation`), NEVER over `kraitd` IPC,
    // so service install/uninstall never asks the daemon to terminate itself mid-response.
    match state
        .direct_elevation
        .run_elevated(&ElevatedRequest::ManageDaemonService { action })?
    {
        ElevatedResponse::ServiceManaged { installed, running } => Ok((installed, running)),
        ElevatedResponse::Error { code, message } => Err(map_elevated_error(&code, message).into()),
        other => Err(ApiError::invalid_input(format!(
            "unexpected response to ManageDaemonService: {other:?}"
        ))),
    }
}

pub fn get_daemon_status_core(state: &AppState) -> Result<DaemonStatus, ApiError> {
    let settings = {
        let store = lock_mutex(&state.store, "store")?;
        store.load_guard_settings()?
    };
    let (service_installed, service_running) = state
        .platform
        .service
        .service_status()
        .unwrap_or((false, false));

    if let Ok((_, IpcResponse::Status { mut status })) = ipc_call_any(state, &IpcRequest::GetStatus)
    {
        status.service_installed = service_installed;
        return Ok(status);
    }

    if let Ok(mut slot) = state.session_daemon.lock()
        && let Some(child) = slot.as_mut()
        && child.try_wait().ok().flatten().is_some()
    {
        *slot = None;
    }

    Ok(DaemonStatus {
        mode: settings.daemon_mode,
        running: service_running,
        service_installed,
        pid: None,
        profile: settings.active_profile,
        ipc_endpoint: state.ipc_endpoint.clone(),
        uptime_secs: 0,
    })
}

pub fn set_daemon_mode_core(state: &AppState, mode: DaemonMode) -> Result<DaemonStatus, ApiError> {
    let mut settings = {
        let store = lock_mutex(&state.store, "store")?;
        store.load_guard_settings()?
    };

    let mut service_override: Option<(bool, bool)> = None;

    match mode {
        DaemonMode::Off => {
            // Check OS service FIRST and uninstall via direct elevation BEFORE touching IPC,
            // so cancelling elevation never leaves a running SystemService broken/stopped.
            let (service_installed, service_running) = state
                .platform
                .service
                .service_status()
                .unwrap_or((false, false));
            if service_installed || service_running {
                service_override = Some(run_elevated_service_action(
                    state,
                    ServiceAction::StopAndUninstall,
                )?);
                state.stop_daemon_after_service_uninstall();
            } else {
                state.stop_session_daemon();
            }
            settings.daemon_mode = DaemonMode::Off;
            let store = lock_mutex(&state.store, "store")?;
            store.save_guard_settings(&settings)?;
        }
        DaemonMode::Session => {
            // Check OS service FIRST and uninstall via direct elevation BEFORE sending IPC Shutdown.
            let (service_installed, service_running) = state
                .platform
                .service
                .service_status()
                .unwrap_or((false, false));
            if service_installed || service_running {
                service_override = Some(run_elevated_service_action(
                    state,
                    ServiceAction::StopAndUninstall,
                )?);
                state.stop_daemon_after_service_uninstall();
            }

            let client = ipc_session_client(state);
            let already_running = matches!(
                client.call(&IpcRequest::Ping),
                Ok(IpcResponse::Pong { status })
                    if status.running && status.mode == DaemonMode::Session
            );
            if !already_running {
                state.stop_session_daemon();

                let daemon_bin = resolve_bundled_daemon_binary()?;
                let mut cmd = Command::new(&daemon_bin);
                cmd.arg("--foreground")
                    .arg("--data-dir")
                    .arg(&state.app_data_dir)
                    .arg("--endpoint")
                    .arg(&state.ipc_endpoint)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());

                #[cfg(windows)]
                {
                    use std::os::windows::process::CommandExt;
                    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                    cmd.creation_flags(CREATE_NO_WINDOW);
                }

                let mut child = cmd.spawn().map_err(KraitError::Io)?;
                let deadline = Instant::now() + SESSION_SPAWN_WAIT;
                let mut ready = false;
                while Instant::now() < deadline {
                    if let Ok(Some(exit_status)) = child.try_wait() {
                        return Err(ApiError::internal(format!(
                            "kraitd session process exited early ({exit_status})"
                        )));
                    }
                    if matches!(client.call(&IpcRequest::Ping), Ok(IpcResponse::Pong { .. })) {
                        ready = true;
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                if !ready {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(ApiError::internal(
                        "timed out waiting for kraitd session IPC readiness",
                    ));
                }

                let mut slot = lock_mutex(&state.session_daemon, "session_daemon")?;
                *slot = Some(child);
            }

            settings.daemon_mode = DaemonMode::Session;
            {
                let store = lock_mutex(&state.store, "store")?;
                store.save_guard_settings(&settings)?;
            }
            let _ = client.call(&IpcRequest::SetProfile {
                profile: settings.active_profile,
            });
        }
        DaemonMode::SystemService => {
            state.stop_session_daemon();
            service_override = Some(run_elevated_service_action(
                state,
                ServiceAction::InstallAndStart,
            )?);
            settings.daemon_mode = DaemonMode::SystemService;
            {
                let store = lock_mutex(&state.store, "store")?;
                store.save_guard_settings(&settings)?;
            }
            let _ = ipc_call_any(
                state,
                &IpcRequest::SetProfile {
                    profile: settings.active_profile,
                },
            );
        }
    }

    let mut status = get_daemon_status_core(state)?;
    if let Some((installed, running)) = service_override {
        status.service_installed = installed;
        if status.pid.is_none() {
            status.running = running;
        }
    }
    Ok(status)
}

pub fn uninstall_daemon_service_core(state: &AppState) -> Result<DaemonStatus, ApiError> {
    // Check OS service FIRST and uninstall via direct elevation BEFORE stopping any daemon,
    // so cancelling elevation never leaves a running SystemService broken/stopped.
    let (service_installed, service_running) = state
        .platform
        .service
        .service_status()
        .unwrap_or((false, false));
    let mut service_override = None;
    if service_installed || service_running {
        service_override = Some(run_elevated_service_action(
            state,
            ServiceAction::StopAndUninstall,
        )?);
        state.stop_daemon_after_service_uninstall();
    } else {
        state.stop_session_daemon();
    }

    {
        let store = lock_mutex(&state.store, "store")?;
        let mut settings = store.load_guard_settings()?;
        settings.daemon_mode = DaemonMode::Off;
        store.save_guard_settings(&settings)?;
    }

    let mut status = get_daemon_status_core(state)?;
    if let Some((installed, running)) = service_override {
        status.service_installed = installed;
        if status.pid.is_none() {
            status.running = running;
        }
    }
    Ok(status)
}

pub fn get_guard_settings_core(state: &AppState) -> Result<GuardSettings, ApiError> {
    let store = lock_mutex(&state.store, "store")?;
    Ok(store.load_guard_settings()?)
}

pub fn save_guard_settings_core(
    state: &AppState,
    settings: GuardSettings,
) -> Result<GuardSettings, ApiError> {
    validate_guard_settings(&settings)?;
    {
        let store = lock_mutex(&state.store, "store")?;
        store.save_guard_settings(&settings)?;
    }
    let _ = ipc_call_any(
        state,
        &IpcRequest::SetProfile {
            profile: settings.active_profile,
        },
    );
    Ok(settings)
}

pub fn set_smart_profile_core(
    state: &AppState,
    profile: SmartProfile,
) -> Result<DaemonStatus, ApiError> {
    {
        let store = lock_mutex(&state.store, "store")?;
        let mut settings = store.load_guard_settings()?;
        settings.active_profile = profile;
        store.save_guard_settings(&settings)?;
    }
    let _ = ipc_call_any(state, &IpcRequest::SetProfile { profile });
    get_daemon_status_core(state)
}

pub fn get_performance_timeline_core(
    state: &AppState,
    window_secs: u64,
) -> Result<TimelineReport, ApiError> {
    let clamped = window_secs.clamp(TIMELINE_MIN_WINDOW_SECS, TIMELINE_MAX_WINDOW_SECS);
    let gpus = state.platform.gpu.query_gpus().unwrap_or_default();

    if let Ok((_, IpcResponse::Timeline { samples, spikes })) = ipc_call_any(
        state,
        &IpcRequest::GetTimeline {
            window_secs: clamped,
        },
    ) {
        return Ok(TimelineReport {
            samples,
            spikes,
            gpus,
        });
    }

    let since = unix_now_secs().saturating_sub(i64::try_from(clamped).unwrap_or(86_400));
    let samples = {
        let store = lock_mutex(&state.store, "store")?;
        store.list_timeline_samples(since)?
    };
    let spikes = detect_timeline_spikes(&samples);
    Ok(TimelineReport {
        samples,
        spikes,
        gpus,
    })
}

pub fn list_idle_trap_findings_core(state: &AppState) -> Result<Vec<IdleTrapFinding>, ApiError> {
    if let Ok((_, IpcResponse::IdleTrapFindings { findings })) = ipc_call_any(
        state,
        &IpcRequest::ListIdleTrapFindings {
            limit: IDLE_TRAP_DEFAULT_LIMIT,
        },
    ) {
        return Ok(findings);
    }

    let store = lock_mutex(&state.store, "store")?;
    Ok(store.list_idle_trap_findings(IDLE_TRAP_DEFAULT_LIMIT)?)
}

pub fn audit_system_tampering_core(state: &AppState) -> Result<Vec<TamperFinding>, ApiError> {
    if let Ok((_, IpcResponse::TamperFindings { findings })) =
        ipc_call_any(state, &IpcRequest::AuditTampering)
    {
        return Ok(findings);
    }
    Ok(TamperAuditor::audit(&state.platform)?)
}

pub fn repair_tampering_finding_core(
    state: &AppState,
    kind: TamperKind,
    target: String,
    allow_elevation: bool,
) -> Result<TamperRepairResult, ApiError> {
    let elev = allow_elevation.then_some(state.platform.elevation.as_ref());
    Ok(TamperAuditor::repair(&state.platform, elev, kind, &target)?)
}

pub fn preview_atomic_remediation_core(
    state: &AppState,
    root_pid: u32,
) -> Result<AtomicRemediationPlan, ApiError> {
    let processes = state.platform.processes.list_processes()?;
    let startup_entries = state.platform.startup.list_startup_entries()?;
    Ok(build_atomic_remediation_plan(
        root_pid,
        &processes,
        &startup_entries,
    )?)
}

pub fn execute_atomic_remediation_core(
    state: &AppState,
    root_pid: u32,
    allow_elevation: bool,
) -> Result<AtomicRemediationReport, ApiError> {
    let plan = preview_atomic_remediation_core(state, root_pid)?;
    let elev = allow_elevation.then_some(state.platform.elevation.as_ref());
    // Open a short-lived WAL handle so full 5-step remediation (freeze, UAC prompts,
    // quarantine encryption, termination, tamper audit) never holds `state.store`.
    let remediation_store = LocalStore::open(&state.store_path)?;
    let report = remediate_execute_atomic(
        &plan,
        &state.platform,
        elev,
        &state.quarantine_vault,
        &remediation_store,
    )?;
    if let Ok(mut controller) = state.process_controller.lock() {
        controller.reconcile_remediation(&report.frozen_pids, &report.terminated_pids);
    }
    Ok(report)
}

// -----------------------------------------------------------------------------
// Wave 3B: NetWatch, Network Audit, Privacy & Clipper Guard, Clean Uninstaller
// -----------------------------------------------------------------------------

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn sanitize_privacy_settings(settings: PrivacySettings) -> Result<PrivacySettings, ApiError> {
    let mut watched_folders = Vec::new();
    let mut seen = HashSet::new();
    for folder in settings.watched_folders {
        validate_non_empty_path(&folder, "watched_folder")?;
        let trimmed = PathBuf::from(folder.to_string_lossy().trim());
        validate_non_empty_path(&trimmed, "watched_folder")?;
        if seen.insert(trimmed.clone()) {
            watched_folders.push(trimmed);
        }
    }
    Ok(PrivacySettings {
        clipper_guard_enabled: settings.clipper_guard_enabled,
        sensitive_folder_watch_enabled: settings.sensitive_folder_watch_enabled,
        watched_folders,
    })
}

fn sync_privacy_watchers_unlocked(
    state: &AppState,
    settings: &PrivacySettings,
    on_event: Arc<dyn Fn(PrivacyAlertEvent) + Send + Sync>,
) -> Result<(), ApiError> {
    state.stop_privacy_watchers_unlocked();

    if !settings.clipper_guard_enabled
        && (!settings.sensitive_folder_watch_enabled || settings.watched_folders.is_empty())
    {
        return Ok(());
    }

    if settings.clipper_guard_enabled {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        let privacy_backend = Arc::clone(&state.platform.privacy);
        let alerts_buf = Arc::clone(&state.privacy_alerts);
        let event_cb = Arc::clone(&on_event);

        let handle = std::thread::Builder::new()
            .name("krait-clipper-guard".to_owned())
            .spawn(move || {
                let mut detector = ClipperDetector::new();
                let mut last_seq: Option<u64> = None;
                while !stop_thread.load(Ordering::Acquire) {
                    let seq = privacy_backend.clipboard_sequence_number();
                    let unchanged =
                        matches!((seq, last_seq), (Some(cur), Some(prev)) if cur == prev);
                    if !unchanged {
                        last_seq = seq;
                        if let Ok(text) = privacy_backend.read_clipboard_text_transient()
                            && let Some(alert) = detector.observe_owned(text, unix_now_ms())
                        {
                            if let Ok(mut buf) = alerts_buf.lock() {
                                buf.push_clipper(alert.clone());
                            }
                            event_cb(PrivacyAlertEvent::Clipper(alert));
                        }
                    }

                    for _ in 0..CLIPPER_POLL_STEPS_PER_TICK {
                        if stop_thread.load(Ordering::Acquire) {
                            break;
                        }
                        std::thread::sleep(CLIPPER_POLL_STEP);
                    }
                }
            })
            .map_err(KraitError::Io)?;

        match lock_mutex(&state.clipper_stop, "clipper_stop") {
            Ok(mut slot) => *slot = Some(Arc::clone(&stop)),
            Err(err) => {
                stop.store(true, Ordering::Release);
                let _ = handle.join();
                return Err(err);
            }
        }
        match lock_mutex(&state.clipper_thread, "clipper_thread") {
            Ok(mut slot) => *slot = Some(handle),
            Err(err) => {
                stop.store(true, Ordering::Release);
                if let Ok(mut slot) = state.clipper_stop.lock() {
                    let _ = slot.take();
                }
                let _ = handle.join();
                return Err(err);
            }
        }
        state.clipper_running.store(true, Ordering::Release);
    }

    if settings.sensitive_folder_watch_enabled && !settings.watched_folders.is_empty() {
        let alerts_buf = Arc::clone(&state.privacy_alerts);
        let event_cb = Arc::clone(&on_event);
        match SensitiveFolderWatcher::start(settings.watched_folders.clone(), move |alert| {
            if let Ok(mut buf) = alerts_buf.lock() {
                buf.push_folder(alert.clone());
            }
            event_cb(PrivacyAlertEvent::SensitiveFolder(alert));
        }) {
            Ok(watcher) => {
                if watcher.is_active() {
                    match lock_mutex(&state.sensitive_folder_watcher, "sensitive_folder_watcher") {
                        Ok(mut slot) => {
                            *slot = Some(watcher);
                            state
                                .sensitive_folder_running
                                .store(true, Ordering::Release);
                        }
                        Err(err) => {
                            watcher.stop();
                            state.stop_privacy_watchers_unlocked();
                            return Err(err);
                        }
                    }
                }
            }
            Err(err) => {
                state.stop_privacy_watchers_unlocked();
                return Err(err.into());
            }
        }
    }

    Ok(())
}

/// Synchronizes in-app opt-in privacy watchers with persisted `PrivacySettings`.
/// Spawns zero threads when both `clipper_guard_enabled` and `sensitive_folder_watch_enabled`
/// are disabled.
pub fn sync_privacy_watchers<F>(
    state: &AppState,
    settings: &PrivacySettings,
    on_event: F,
) -> Result<(), ApiError>
where
    F: Fn(PrivacyAlertEvent) + Send + Sync + 'static,
{
    let _lifecycle = lock_mutex(&state.privacy_lifecycle_lock, "privacy_lifecycle_lock")?;
    sync_privacy_watchers_unlocked(state, settings, Arc::new(on_event))
}

pub fn list_network_connections_core(state: &AppState) -> Result<Vec<NetworkConnection>, ApiError> {
    if let Ok((_, IpcResponse::Connections { connections })) =
        ipc_call_any(state, &IpcRequest::ListConnections)
    {
        return Ok(connections);
    }
    let processes = state
        .platform
        .processes
        .list_processes()
        .unwrap_or_default();
    Ok(inspect_network_connections(
        state.platform.network.as_ref(),
        &processes,
    )?)
}

pub fn audit_network_config_core(state: &AppState) -> Result<Vec<NetworkAuditFinding>, ApiError> {
    if let Ok((_, IpcResponse::NetworkAudit { findings })) =
        ipc_call_any(state, &IpcRequest::AuditNetwork)
    {
        return Ok(findings);
    }
    let processes = state
        .platform
        .processes
        .list_processes()
        .unwrap_or_default();
    let connections = inspect_network_connections(state.platform.network.as_ref(), &processes)?;
    Ok(run_network_audit(
        state.platform.network.as_ref(),
        &connections,
    )?)
}

pub fn list_media_usage_core(state: &AppState) -> Result<Vec<MediaUsageEntry>, ApiError> {
    Ok(state.platform.privacy.list_media_usage()?)
}

pub fn get_privacy_settings_core(state: &AppState) -> Result<PrivacySettings, ApiError> {
    let store = lock_mutex(&state.store, "store")?;
    Ok(store.load_privacy_settings()?)
}

fn save_privacy_settings_with_sync<S>(
    state: &AppState,
    settings: PrivacySettings,
    on_event: Arc<dyn Fn(PrivacyAlertEvent) + Send + Sync>,
    sync_new: S,
) -> Result<PrivacySettings, ApiError>
where
    S: FnOnce(
        &AppState,
        &PrivacySettings,
        Arc<dyn Fn(PrivacyAlertEvent) + Send + Sync>,
    ) -> Result<(), ApiError>,
{
    let sanitized = sanitize_privacy_settings(settings)?;
    let _lifecycle = lock_mutex(&state.privacy_lifecycle_lock, "privacy_lifecycle_lock")?;

    let (previous, persisted) = {
        let store = lock_mutex(&state.store, "store")?;
        let prev = store.load_privacy_settings()?;
        store.save_privacy_settings(&sanitized)?;
        let loaded = store.load_privacy_settings()?;
        (prev, loaded)
    };

    if let Err(err) = sync_new(state, &persisted, Arc::clone(&on_event)) {
        if let Ok(store) = state.store.lock() {
            let _ = store.save_privacy_settings(&previous);
        }
        let _ = sync_privacy_watchers_unlocked(state, &previous, on_event);
        return Err(err);
    }

    Ok(persisted)
}

pub fn save_privacy_settings_core<F>(
    state: &AppState,
    settings: PrivacySettings,
    on_event: F,
) -> Result<PrivacySettings, ApiError>
where
    F: Fn(PrivacyAlertEvent) + Send + Sync + 'static,
{
    save_privacy_settings_with_sync(
        state,
        settings,
        Arc::new(on_event),
        sync_privacy_watchers_unlocked,
    )
}

pub fn list_privacy_alerts_core(state: &AppState) -> Result<PrivacyAlertsSnapshot, ApiError> {
    Ok(state.snapshot_privacy_alerts())
}

pub fn scan_orphaned_leftovers_core(
    state: &AppState,
    roots_override: Option<Vec<PathBuf>>,
) -> Result<LeftoverScanReport, ApiError> {
    let mut exclusions = {
        let store = lock_mutex(&state.store, "store")?;
        store.list_exclusions()?
    };
    exclusions.push(state.app_data_dir.clone());
    let apps = state.platform.apps.list_installed_apps()?;
    let roots = roots_override.unwrap_or_else(default_app_data_roots);
    Ok(remediate_scan_orphaned_leftovers(
        &apps,
        &roots,
        &exclusions,
    )?)
}

pub fn inspect_app_footprint_core(
    state: &AppState,
    app_id: String,
    roots_override: Option<Vec<PathBuf>>,
) -> Result<AppFootprintReport, ApiError> {
    let trimmed = app_id.trim();
    if trimmed.is_empty() {
        return Err(ApiError::invalid_input("app_id must not be empty"));
    }
    let mut exclusions = {
        let store = lock_mutex(&state.store, "store")?;
        store.list_exclusions()?
    };
    exclusions.push(state.app_data_dir.clone());

    let apps = state.platform.apps.list_installed_apps()?;
    let app = apps
        .into_iter()
        .find(|item| item.id == trimmed)
        .ok_or_else(|| KraitError::NotFound(format!("installed app '{trimmed}'")))?;

    let startup_entries = state.platform.startup.list_startup_entries()?;
    let roots = roots_override.unwrap_or_else(default_app_data_roots);
    Ok(remediate_inspect_app_footprint(
        &app,
        &roots,
        &startup_entries,
        &exclusions,
    )?)
}

pub fn clean_leftover_items_core(
    state: &AppState,
    paths: Vec<PathBuf>,
    mode: CleanupActionMode,
) -> Result<CleanupSummary, ApiError> {
    execute_user_file_cleanup_core(state, paths, mode, "app_leftovers".to_string())
}

// -----------------------------------------------------------------------------
// Tauri IPC command wrappers
// -----------------------------------------------------------------------------

#[tauri::command]
pub async fn get_overview_summary(
    state: State<'_, Arc<AppState>>,
) -> Result<OverviewSummary, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || get_overview_summary_core(&shared)).await
}

#[tauri::command]
pub async fn preview_safe_caches(
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<CachePreview>, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || preview_safe_caches_core(&shared)).await
}

#[tauri::command]
pub async fn apply_safe_caches(
    state: State<'_, Arc<AppState>>,
    selected_ids: Vec<String>,
    include_docker_prune: bool,
) -> Result<CleanupSummary, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || apply_safe_caches_core(&shared, selected_ids, include_docker_prune)).await
}

#[tauri::command]
pub async fn start_disk_scan(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    roots: Vec<PathBuf>,
    stale_days: Option<u32>,
    large_min_mb: Option<u64>,
) -> Result<DiskScanReportDto, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || {
        start_disk_scan_core(
            &shared,
            roots,
            stale_days,
            large_min_mb,
            move |scanned_files, scanned_bytes| {
                let _ = app.emit(
                    EVENT_DISK_SCAN_PROGRESS,
                    ScanProgressPayload {
                        scanned_files,
                        scanned_bytes,
                    },
                );
            },
        )
    })
    .await
}

#[tauri::command]
pub fn cancel_disk_scan(state: State<'_, Arc<AppState>>) {
    cancel_disk_scan_core(state.inner());
}

#[tauri::command]
pub async fn start_duplicate_scan(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    roots: Vec<PathBuf>,
    min_mb: Option<u64>,
) -> Result<Vec<DuplicateGroup>, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || {
        start_duplicate_scan_core(
            &shared,
            roots,
            min_mb,
            move |scanned_files, scanned_bytes| {
                let _ = app.emit(
                    EVENT_DUPLICATE_SCAN_PROGRESS,
                    ScanProgressPayload {
                        scanned_files,
                        scanned_bytes,
                    },
                );
            },
        )
    })
    .await
}

#[tauri::command]
pub fn cancel_duplicate_scan(state: State<'_, Arc<AppState>>) {
    cancel_duplicate_scan_core(state.inner());
}

#[tauri::command]
pub async fn execute_user_file_cleanup(
    state: State<'_, Arc<AppState>>,
    paths: Vec<PathBuf>,
    mode: CleanupActionMode,
    kind: String,
) -> Result<CleanupSummary, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || execute_user_file_cleanup_core(&shared, paths, mode, kind)).await
}

#[tauri::command]
pub async fn sample_processes(
    state: State<'_, Arc<AppState>>,
) -> Result<ProcessSnapshotDto, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || sample_processes_core(&shared)).await
}

#[tauri::command]
pub async fn control_process(
    state: State<'_, Arc<AppState>>,
    pid: u32,
    name: String,
    action: ProcessControlAction,
    allow_elevation: bool,
) -> Result<(), ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || control_process_core(&shared, pid, name, action, allow_elevation)).await
}

#[tauri::command]
pub fn list_frozen_pids(state: State<'_, Arc<AppState>>) -> Result<Vec<u32>, ApiError> {
    list_frozen_pids_core(state.inner())
}

#[tauri::command]
pub async fn unfreeze_all_processes(
    state: State<'_, Arc<AppState>>,
    allow_elevation: bool,
) -> Result<Vec<u32>, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || unfreeze_all_core(&shared, allow_elevation)).await
}

#[tauri::command]
pub async fn reveal_path(state: State<'_, Arc<AppState>>, path: PathBuf) -> Result<(), ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || reveal_path_core(&shared, path)).await
}

#[tauri::command]
pub async fn list_startup_entries(
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<StartupEntry>, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || list_startup_entries_core(&shared)).await
}

#[tauri::command]
pub async fn toggle_startup_entry(
    state: State<'_, Arc<AppState>>,
    entry: StartupEntry,
    enabled: bool,
    allow_elevation: bool,
) -> Result<StartupEntry, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || toggle_startup_entry_core(&shared, entry, enabled, allow_elevation)).await
}

#[tauri::command]
pub async fn get_hardware_health(
    state: State<'_, Arc<AppState>>,
    include_smart: bool,
    allow_elevation: bool,
) -> Result<HardwareHealthReport, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || get_hardware_health_core(&shared, include_smart, allow_elevation)).await
}

#[tauri::command]
pub fn get_macos_fda_status(state: State<'_, Arc<AppState>>) -> Option<bool> {
    get_macos_fda_status_core(state.inner())
}

#[tauri::command]
pub fn open_macos_fda_settings(state: State<'_, Arc<AppState>>) -> Result<(), ApiError> {
    open_macos_fda_settings_core(state.inner())
}

#[tauri::command]
pub async fn get_settings(state: State<'_, Arc<AppState>>) -> Result<AppSettings, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || get_settings_core(&shared)).await
}

#[tauri::command]
pub async fn save_settings(
    state: State<'_, Arc<AppState>>,
    settings: AppSettings,
) -> Result<(), ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || save_settings_core(&shared, settings)).await
}

#[tauri::command]
pub async fn list_exclusions(state: State<'_, Arc<AppState>>) -> Result<Vec<PathBuf>, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || list_exclusions_core(&shared)).await
}

#[tauri::command]
pub async fn add_exclusion(state: State<'_, Arc<AppState>>, path: PathBuf) -> Result<(), ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || add_exclusion_core(&shared, path)).await
}

#[tauri::command]
pub async fn remove_exclusion(
    state: State<'_, Arc<AppState>>,
    path: PathBuf,
) -> Result<(), ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || remove_exclusion_core(&shared, path)).await
}

#[tauri::command]
pub async fn list_cleanup_history(
    state: State<'_, Arc<AppState>>,
    limit: Option<usize>,
) -> Result<Vec<CleanupHistoryEntry>, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || list_cleanup_history_core(&shared, limit)).await
}

#[tauri::command]
pub fn get_app_data_info(state: State<'_, Arc<AppState>>) -> AppDataInfo {
    get_app_data_info_core(state.inner())
}

#[tauri::command]
pub async fn start_security_scan(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    mode: ScanMode,
    roots: Vec<PathBuf>,
) -> Result<SecurityScanReport, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || {
        start_security_scan_core(&shared, mode, roots, move |scanned_files, total_files| {
            let _ = app.emit(
                EVENT_SECURITY_SCAN_PROGRESS,
                SecurityScanProgressPayload {
                    scanned_files,
                    scanned_bytes: 0,
                    total_files: Some(total_files),
                },
            );
        })
    })
    .await
}

#[tauri::command]
pub fn cancel_security_scan(state: State<'_, Arc<AppState>>) {
    cancel_security_scan_core(state.inner());
}

#[tauri::command]
pub async fn scan_processes_deep(
    state: State<'_, Arc<AppState>>,
    include_ram: bool,
    allow_elevation: bool,
) -> Result<ProcessDeepScanReport, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || scan_processes_deep_core(&shared, include_ram, allow_elevation)).await
}

#[tauri::command]
pub async fn quarantine_threat(
    state: State<'_, Arc<AppState>>,
    path: PathBuf,
    verdict: ThreatVerdict,
) -> Result<QuarantineEntry, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || quarantine_threat_core(&shared, path, verdict)).await
}

#[tauri::command]
pub async fn list_quarantine(
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<QuarantineEntry>, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || list_quarantine_core(&shared)).await
}

#[tauri::command]
pub async fn restore_quarantine(
    state: State<'_, Arc<AppState>>,
    id: String,
    dest_override: Option<PathBuf>,
) -> Result<PathBuf, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || restore_quarantine_core(&shared, id, dest_override)).await
}

#[tauri::command]
pub async fn delete_quarantine(
    state: State<'_, Arc<AppState>>,
    id: String,
) -> Result<(), ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || delete_quarantine_core(&shared, id)).await
}

#[tauri::command]
pub async fn list_allowlist(
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<AllowlistEntry>, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || list_allowlist_core(&shared)).await
}

#[tauri::command]
pub async fn add_allowlist_entry(
    state: State<'_, Arc<AppState>>,
    kind: AllowlistKind,
    value: String,
    note: Option<String>,
) -> Result<AllowlistEntry, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || add_allowlist_entry_core(&shared, kind, value, note)).await
}

#[tauri::command]
pub async fn remove_allowlist_entry(
    state: State<'_, Arc<AppState>>,
    id: i64,
) -> Result<(), ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || remove_allowlist_entry_core(&shared, id)).await
}

#[tauri::command]
pub async fn get_rule_db_status(state: State<'_, Arc<AppState>>) -> Result<RuleDbStatus, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || get_rule_db_status_core(&shared)).await
}

#[tauri::command]
pub async fn apply_signed_db_bundle(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    bundle_dir: PathBuf,
    trusted_pubkey_hex: String,
) -> Result<RuleDbStatus, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || {
        let updated = apply_signed_db_bundle_core(&shared, bundle_dir, trusted_pubkey_hex)?;
        if shared.is_guard_running() {
            let handle = app.clone();
            if let Err(err) = refresh_download_usb_guard_if_running(&shared, move |verdict| {
                let _ = handle.emit(EVENT_GUARD_ALERT, verdict);
            }) {
                eprintln!(
                    "warning: failed to refresh Download & USB Guard after rule update: {}",
                    err.message.key
                );
            }
        }
        Ok(updated)
    })
    .await
}

#[tauri::command]
pub async fn get_security_settings(
    state: State<'_, Arc<AppState>>,
) -> Result<SecuritySettings, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || get_security_settings_core(&shared)).await
}

#[tauri::command]
pub async fn save_security_settings(
    state: State<'_, Arc<AppState>>,
    settings: SecuritySettings,
) -> Result<SecuritySettings, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || save_security_settings_core(&shared, settings)).await
}

#[tauri::command]
pub async fn set_virustotal_api_key(
    state: State<'_, Arc<AppState>>,
    api_key: String,
) -> Result<SecuritySettings, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || set_virustotal_api_key_core(&shared, api_key)).await
}

#[tauri::command]
pub async fn lookup_cloud_hash(
    state: State<'_, Arc<AppState>>,
    sha256: String,
) -> Result<Vec<CloudHashReport>, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || lookup_cloud_hash_core(&shared, sha256)).await
}

#[tauri::command]
pub async fn set_download_usb_guard(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    enabled: bool,
) -> Result<SecuritySettings, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || {
        set_download_usb_guard_core(&shared, enabled, move |verdict| {
            let _ = app.emit(EVENT_GUARD_ALERT, verdict);
        })
    })
    .await
}

#[tauri::command]
pub async fn unfreeze_all_and_quit(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    allow_elevation: bool,
) -> Result<Vec<u32>, ApiError> {
    let shared = Arc::clone(state.inner());
    let unfrozen = run_blocking(move || unfreeze_all_core(&shared, allow_elevation)).await?;
    state.signal_guard_stop();
    state.signal_privacy_watchers_stop();
    let stop_shared = Arc::clone(state.inner());
    let _ = run_blocking(move || {
        stop_shared.stop_guard();
        stop_shared.stop_privacy_watchers();
        Ok(())
    })
    .await;
    state.allow_close.store(true, Ordering::Release);
    app.exit(0);
    Ok(unfrozen)
}

#[tauri::command]
pub async fn force_quit_app(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<(), ApiError> {
    state.signal_guard_stop();
    state.signal_privacy_watchers_stop();
    let stop_shared = Arc::clone(state.inner());
    let _ = run_blocking(move || {
        stop_shared.stop_guard();
        stop_shared.stop_privacy_watchers();
        Ok(())
    })
    .await;
    state.allow_close.store(true, Ordering::Release);
    app.exit(0);
    Ok(())
}

#[tauri::command]
pub async fn get_daemon_status(state: State<'_, Arc<AppState>>) -> Result<DaemonStatus, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || get_daemon_status_core(&shared)).await
}

#[tauri::command]
pub async fn set_daemon_mode(
    state: State<'_, Arc<AppState>>,
    mode: DaemonMode,
) -> Result<DaemonStatus, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || set_daemon_mode_core(&shared, mode)).await
}

#[tauri::command]
pub async fn uninstall_daemon_service(
    state: State<'_, Arc<AppState>>,
) -> Result<DaemonStatus, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || uninstall_daemon_service_core(&shared)).await
}

#[tauri::command]
pub async fn get_guard_settings(
    state: State<'_, Arc<AppState>>,
) -> Result<GuardSettings, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || get_guard_settings_core(&shared)).await
}

#[tauri::command]
pub async fn save_guard_settings(
    state: State<'_, Arc<AppState>>,
    settings: GuardSettings,
) -> Result<GuardSettings, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || save_guard_settings_core(&shared, settings)).await
}

#[tauri::command]
pub async fn set_smart_profile(
    state: State<'_, Arc<AppState>>,
    profile: SmartProfile,
) -> Result<DaemonStatus, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || set_smart_profile_core(&shared, profile)).await
}

#[tauri::command]
pub async fn get_performance_timeline(
    state: State<'_, Arc<AppState>>,
    window_secs: u64,
) -> Result<TimelineReport, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || get_performance_timeline_core(&shared, window_secs)).await
}

#[tauri::command]
pub async fn list_idle_trap_findings(
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<IdleTrapFinding>, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || list_idle_trap_findings_core(&shared)).await
}

#[tauri::command]
pub async fn audit_system_tampering(
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<TamperFinding>, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || audit_system_tampering_core(&shared)).await
}

#[tauri::command]
pub async fn repair_tampering_finding(
    state: State<'_, Arc<AppState>>,
    kind: TamperKind,
    target: String,
    allow_elevation: bool,
) -> Result<TamperRepairResult, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || repair_tampering_finding_core(&shared, kind, target, allow_elevation))
        .await
}

#[tauri::command]
pub async fn preview_atomic_remediation(
    state: State<'_, Arc<AppState>>,
    root_pid: u32,
) -> Result<AtomicRemediationPlan, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || preview_atomic_remediation_core(&shared, root_pid)).await
}

#[tauri::command]
pub async fn execute_atomic_remediation(
    state: State<'_, Arc<AppState>>,
    root_pid: u32,
    allow_elevation: bool,
) -> Result<AtomicRemediationReport, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || execute_atomic_remediation_core(&shared, root_pid, allow_elevation)).await
}

#[tauri::command]
pub async fn list_network_connections(
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<NetworkConnection>, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || list_network_connections_core(&shared)).await
}

#[tauri::command]
pub async fn audit_network_config(
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<NetworkAuditFinding>, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || audit_network_config_core(&shared)).await
}

#[tauri::command]
pub async fn list_media_usage(
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<MediaUsageEntry>, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || list_media_usage_core(&shared)).await
}

#[tauri::command]
pub async fn get_privacy_settings(
    state: State<'_, Arc<AppState>>,
) -> Result<PrivacySettings, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || get_privacy_settings_core(&shared)).await
}

#[tauri::command]
pub async fn save_privacy_settings(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    settings: PrivacySettings,
) -> Result<PrivacySettings, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || {
        save_privacy_settings_core(&shared, settings, move |event| {
            let _ = app.emit(EVENT_PRIVACY_ALERT, event);
        })
    })
    .await
}

#[tauri::command]
pub fn list_privacy_alerts(
    state: State<'_, Arc<AppState>>,
) -> Result<PrivacyAlertsSnapshot, ApiError> {
    list_privacy_alerts_core(state.inner())
}

#[tauri::command]
pub async fn scan_orphaned_leftovers(
    state: State<'_, Arc<AppState>>,
) -> Result<LeftoverScanReport, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || scan_orphaned_leftovers_core(&shared, None)).await
}

#[tauri::command]
pub async fn inspect_app_footprint(
    state: State<'_, Arc<AppState>>,
    app_id: String,
) -> Result<AppFootprintReport, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || inspect_app_footprint_core(&shared, app_id, None)).await
}

#[tauri::command]
pub async fn clean_leftover_items(
    state: State<'_, Arc<AppState>>,
    paths: Vec<PathBuf>,
    mode: CleanupActionMode,
) -> Result<CleanupSummary, ApiError> {
    let shared = Arc::clone(state.inner());
    run_blocking(move || clean_leftover_items_core(&shared, paths, mode)).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use krait_platform::mock::MockPlatform;

    #[test]
    fn test_save_privacy_settings_rollback_restarts_previous_watchers() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store_path = tmp.path().join("krait-rollback").join("krait.db");
        let mock = MockPlatform::new();
        let state =
            AppState::new_with_platform(mock.into_bundle(), &store_path).expect("build AppState");

        let previous = PrivacySettings {
            clipper_guard_enabled: true,
            sensitive_folder_watch_enabled: false,
            watched_folders: Vec::new(),
        };
        save_privacy_settings_core(&state, previous.clone(), |_| {})
            .expect("enable previous clipper guard");
        assert!(state.is_clipper_guard_running());

        let next = PrivacySettings {
            clipper_guard_enabled: true,
            sensitive_folder_watch_enabled: true,
            watched_folders: vec![tmp.path().join("sensitive")],
        };

        let err =
            save_privacy_settings_with_sync(&state, next, Arc::new(|_| {}), |st, _cfg, _cb| {
                // Simulate partial teardown before failure inside watcher sync.
                st.stop_privacy_watchers_unlocked();
                Err(ApiError::internal("simulated watcher start failure"))
            })
            .expect_err("simulated sync failure must return Err");
        assert_eq!(err.code, "io");

        // SQLite and live watcher state must both be rolled back to `previous`.
        assert_eq!(
            get_privacy_settings_core(&state).expect("reloaded settings"),
            previous
        );
        assert!(
            state.is_clipper_guard_running(),
            "rollback must restart previously running Clipper Guard watcher"
        );
        assert!(!state.is_sensitive_folder_watcher_running());

        state.stop_privacy_watchers();
    }
}
