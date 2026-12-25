//! Typed Tauri IPC commands and pure testable core handlers.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard};

use krait_common::error::KraitError;
use krait_common::i18n::LocalizedText;
use krait_common::models::{
    AppProcessGroup, AppSettings, BatteryInfo, CachePreview, CleanupActionMode,
    CleanupHistoryEntry, CleanupSummary, DiskNode, DriveInfo, DuplicateGroup, HardwareHealthReport,
    ProcessControlAction, ProcessInfo, StaleFileItem, StartupEntry,
};
use krait_remediation::caches::{
    CacheTargetConfig, apply_safe_caches as remediate_apply_safe_caches,
    preview_safe_caches as remediate_preview_safe_caches,
};
use krait_remediation::delete::execute_user_file_cleanup as remediate_execute_user_file_cleanup;
use krait_remediation::disk::{DiskScanOptions, DiskScanReport, scan_disk_and_stale};
use krait_remediation::duplicates::{DuplicateOptions, find_exact_duplicates};
use krait_remediation::startup::StartupAuditor;
use krait_telemetry::hardware::collect_hardware_health;
use krait_telemetry::processes::ProcessSnapshot;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, State};

use crate::state::AppState;

const MIB: u64 = 1024 * 1024;
const DEFAULT_HISTORY_LIMIT: usize = 50;
const MAX_HISTORY_LIMIT: usize = 500;
const MAX_KIND_LEN: usize = 64;
const EVENT_DISK_SCAN_PROGRESS: &str = "krait://disk-scan-progress";
const EVENT_DUPLICATE_SCAN_PROGRESS: &str = "krait://duplicate-scan-progress";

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

/// Progress event payload emitted during disk and duplicate scans.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanProgressPayload {
    pub scanned_files: u64,
    pub scanned_bytes: u64,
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
    AppDataInfo {
        data_dir: state.app_data_dir.clone(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        background_service_installed: false,
    }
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
pub async fn unfreeze_all_and_quit(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    allow_elevation: bool,
) -> Result<Vec<u32>, ApiError> {
    let shared = Arc::clone(state.inner());
    let unfrozen = run_blocking(move || unfreeze_all_core(&shared, allow_elevation)).await?;
    state.allow_close.store(true, Ordering::Release);
    app.exit(0);
    Ok(unfrozen)
}

#[tauri::command]
pub fn force_quit_app(app: AppHandle, state: State<'_, Arc<AppState>>) {
    state.allow_close.store(true, Ordering::Release);
    app.exit(0);
}
