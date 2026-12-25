//! Managed application state shared across Tauri IPC commands.

use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use krait_common::elevation::{ElevatedRequest, ElevatedResponse};
use krait_common::error::{KraitError, KraitResult};
use krait_common::guard::DaemonMode;
use krait_common::privacy::{ClipperAlert, SensitiveFolderAlert};
use krait_common::store::LocalStore;
use krait_engine::guard::DownloadUsbGuard;
use krait_engine::hash_db::HashIocDb;
use krait_engine::quarantine::QuarantineVault;
use krait_engine::scanner::{ScanOptions, SecurityScanner};
use krait_engine::yara_engine::{BUNDLED_STARTER_VERSION, YaraEngine};
use krait_ipc::client::{DaemonElevationLauncher, IpcClient};
use krait_ipc::protocol::{IpcRequest, IpcResponse};
use krait_ipc::transport::{candidate_ipc_endpoints, default_ipc_endpoint};
use krait_platform::traits::ElevationLauncher;
use krait_platform::{PlatformBundle, native_platform};
use krait_remediation::processes::ProcessController;
use krait_telemetry::privacy_guard::SensitiveFolderWatcher;
use krait_telemetry::processes::ProcessMonitor;
use serde::{Deserialize, Serialize};
use sysinfo::System;

pub const HASH_DB_FILE_NAME: &str = "hash_ioc.redb";
pub const RULES_DIR_NAME: &str = "rules";
pub const QUARANTINE_DIR_NAME: &str = "quarantine";
pub const MAX_PRIVACY_ALERTS: usize = 50;

/// Snapshot of recent in-memory privacy alerts emitted while Krait is open.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyAlertsSnapshot {
    pub clipper_alerts: Vec<ClipperAlert>,
    pub folder_alerts: Vec<SensitiveFolderAlert>,
}

/// Bounded in-memory ring buffers holding the latest privacy watcher alerts.
#[derive(Debug, Default)]
pub struct PrivacyAlertsBuffer {
    clipper_alerts: VecDeque<ClipperAlert>,
    folder_alerts: VecDeque<SensitiveFolderAlert>,
}

impl PrivacyAlertsBuffer {
    pub fn push_clipper(&mut self, alert: ClipperAlert) {
        self.clipper_alerts.push_front(alert);
        while self.clipper_alerts.len() > MAX_PRIVACY_ALERTS {
            let _ = self.clipper_alerts.pop_back();
        }
    }

    pub fn push_folder(&mut self, alert: SensitiveFolderAlert) {
        self.folder_alerts.push_front(alert);
        while self.folder_alerts.len() > MAX_PRIVACY_ALERTS {
            let _ = self.folder_alerts.pop_back();
        }
    }

    #[must_use]
    pub fn snapshot(&self) -> PrivacyAlertsSnapshot {
        PrivacyAlertsSnapshot {
            clipper_alerts: self.clipper_alerts.iter().cloned().collect(),
            folder_alerts: self.folder_alerts.iter().cloned().collect(),
        }
    }
}

struct TrackingFallbackLauncher {
    inner: Arc<dyn ElevationLauncher>,
    invoked: Arc<AtomicBool>,
}

impl ElevationLauncher for TrackingFallbackLauncher {
    fn run_elevated(&self, req: &ElevatedRequest) -> KraitResult<ElevatedResponse> {
        self.invoked.store(true, Ordering::SeqCst);
        self.inner.run_elevated(req)
    }
}

/// Elevation launcher that routes privileged requests to `kraitd` over local IPC when
/// active (probing Session first, then SystemService), falling back to `krait-elevate` at
/// most once when all daemon endpoints are offline OR when an unprivileged Session-mode
/// `kraitd` reports `elevation_required`.
pub struct SmartElevationLauncher {
    pub ipc_endpoints: Vec<String>,
    pub fallback: Arc<dyn ElevationLauncher>,
}

impl SmartElevationLauncher {
    #[must_use]
    pub fn with_endpoints(
        ipc_endpoints: Vec<String>,
        fallback: Arc<dyn ElevationLauncher>,
    ) -> Self {
        Self {
            ipc_endpoints,
            fallback,
        }
    }
}

impl ElevationLauncher for SmartElevationLauncher {
    fn run_elevated(&self, req: &ElevatedRequest) -> KraitResult<ElevatedResponse> {
        let fallback_invoked = Arc::new(AtomicBool::new(false));
        let daemon_launcher = DaemonElevationLauncher::with_endpoints(
            self.ipc_endpoints.clone(),
            Arc::new(TrackingFallbackLauncher {
                inner: Arc::clone(&self.fallback),
                invoked: Arc::clone(&fallback_invoked),
            }),
        );

        match daemon_launcher.run_elevated(req) {
            Ok(ElevatedResponse::Error { ref code, .. })
                if code == "elevation_required" && !fallback_invoked.load(Ordering::Acquire) =>
            {
                self.fallback.run_elevated(req)
            }
            Err(KraitError::ElevationRequired { .. })
                if !fallback_invoked.load(Ordering::Acquire) =>
            {
                self.fallback.run_elevated(req)
            }
            other => other,
        }
    }
}

/// Thread-safe application state managed by Tauri.
pub struct AppState {
    pub platform: PlatformBundle,
    pub direct_elevation: Arc<dyn ElevationLauncher>,
    pub store: Mutex<LocalStore>,
    pub store_path: PathBuf,
    pub ipc_endpoint: String,
    pub ipc_endpoints: Vec<String>,
    pub session_daemon: Mutex<Option<Child>>,
    pub process_monitor: Mutex<ProcessMonitor>,
    pub process_controller: Mutex<ProcessController>,
    pub sys_metrics: Mutex<Option<System>>,
    pub disk_scan_cancel: Arc<AtomicBool>,
    pub dup_scan_cancel: Arc<AtomicBool>,
    pub security_scan_cancel: Arc<AtomicBool>,
    pub hash_db: Arc<Mutex<HashIocDb>>,
    pub yara_engine: Arc<Mutex<Arc<YaraEngine>>>,
    pub quarantine_vault: Arc<QuarantineVault>,
    pub guard_lifecycle_lock: Mutex<()>,
    pub download_guard: Mutex<Option<DownloadUsbGuard>>,
    pub guard_running: AtomicBool,
    pub guard_managed: AtomicBool,
    pub privacy_lifecycle_lock: Mutex<()>,
    pub privacy_alerts: Arc<Mutex<PrivacyAlertsBuffer>>,
    pub clipper_stop: Mutex<Option<Arc<AtomicBool>>>,
    pub clipper_thread: Mutex<Option<JoinHandle<()>>>,
    pub clipper_running: AtomicBool,
    pub sensitive_folder_watcher: Mutex<Option<SensitiveFolderWatcher>>,
    pub sensitive_folder_running: AtomicBool,
    pub allow_close: AtomicBool,
    pub app_data_dir: PathBuf,
}

impl AppState {
    /// Initializes [`AppState`] with an explicit platform bundle and SQLite store path
    /// for deterministic unit and contract testing.
    ///
    /// # Errors
    ///
    /// Returns [`KraitError`] if opening or migrating the local SQLite store, IOC database,
    /// YARA-X ruleset, or encrypted quarantine vault fails.
    pub fn new_with_platform(mut platform: PlatformBundle, store_path: &Path) -> KraitResult<Self> {
        let store = LocalStore::open(store_path)?;
        let app_data_dir = store_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));

        let ipc_endpoint = default_ipc_endpoint(&app_data_dir);
        let ipc_endpoints = candidate_ipc_endpoints(&app_data_dir);
        let direct_elevation = Arc::clone(&platform.elevation);
        platform.elevation = Arc::new(SmartElevationLauncher::with_endpoints(
            ipc_endpoints.clone(),
            Arc::clone(&direct_elevation),
        ));

        let hash_db = HashIocDb::open(&app_data_dir.join(HASH_DB_FILE_NAME))?;
        let rules_dir = app_data_dir.join(RULES_DIR_NAME);
        let extra_rules_dir = is_real_directory(&rules_dir).then_some(rules_dir.as_path());
        let yara_engine = Arc::new(YaraEngine::compile_with_extra_dir(extra_rules_dir)?);
        let quarantine_vault = Arc::new(QuarantineVault::open(
            &app_data_dir.join(QUARANTINE_DIR_NAME),
            Arc::clone(&platform.secrets),
        )?);

        Ok(Self {
            platform,
            direct_elevation,
            store: Mutex::new(store),
            store_path: store_path.to_path_buf(),
            ipc_endpoint,
            ipc_endpoints,
            session_daemon: Mutex::new(None),
            process_monitor: Mutex::new(ProcessMonitor::new()),
            process_controller: Mutex::new(ProcessController::new()),
            sys_metrics: Mutex::new(System::new().ok()),
            disk_scan_cancel: Arc::new(AtomicBool::new(false)),
            dup_scan_cancel: Arc::new(AtomicBool::new(false)),
            security_scan_cancel: Arc::new(AtomicBool::new(false)),
            hash_db: Arc::new(Mutex::new(hash_db)),
            yara_engine: Arc::new(Mutex::new(yara_engine)),
            quarantine_vault,
            guard_lifecycle_lock: Mutex::new(()),
            download_guard: Mutex::new(None),
            guard_running: AtomicBool::new(false),
            guard_managed: AtomicBool::new(false),
            privacy_lifecycle_lock: Mutex::new(()),
            privacy_alerts: Arc::new(Mutex::new(PrivacyAlertsBuffer::default())),
            clipper_stop: Mutex::new(None),
            clipper_thread: Mutex::new(None),
            clipper_running: AtomicBool::new(false),
            sensitive_folder_watcher: Mutex::new(None),
            sensitive_folder_running: AtomicBool::new(false),
            allow_close: AtomicBool::new(false),
            app_data_dir,
        })
    }

    /// Initializes [`AppState`] using the host OS platform bundle and the canonical
    /// per-user local data directory (`%LOCALAPPDATA%\Krait`,
    /// `~/Library/Application Support/Krait`, or `~/.local/share/krait`).
    ///
    /// # Errors
    ///
    /// Returns [`KraitError`] if the local data directory cannot be resolved or local
    /// stores fail to initialize.
    pub fn native() -> KraitResult<Self> {
        let data_dir = resolve_app_data_dir()?;
        let store_path = data_dir.join("krait.db");
        Self::new_with_platform(native_platform(), &store_path)
    }

    /// Returns the path to Krait's local external YARA-X rules directory.
    #[must_use]
    pub fn rules_dir(&self) -> PathBuf {
        self.app_data_dir.join(RULES_DIR_NAME)
    }

    /// Returns the path to Krait's encrypted quarantine vault directory.
    #[must_use]
    pub fn quarantine_dir(&self) -> PathBuf {
        self.app_data_dir.join(QUARANTINE_DIR_NAME)
    }

    /// Builds a [`SecurityScanner`] that excludes Krait's quarantine vault, rules directory,
    /// and all user-configured storage exclusions.
    ///
    /// # Errors
    ///
    /// Returns [`KraitError`] if loading rule metadata or exclusions fails, or if the
    /// compiled YARA-X engine lock is poisoned.
    pub fn build_scanner(&self, store: &LocalStore) -> KraitResult<SecurityScanner> {
        let db_version = store
            .load_rule_db_status()?
            .map_or_else(|| BUNDLED_STARTER_VERSION.to_owned(), |s| s.version);
        let yara = self
            .yara_engine
            .lock()
            .map_err(|_| KraitError::Store("yara_engine lock poisoned".to_owned()))?
            .clone();

        let mut exclusions = store.list_exclusions()?;
        exclusions.push(self.quarantine_dir());
        exclusions.push(self.rules_dir());

        let options = ScanOptions {
            exclusions,
            ..ScanOptions::default()
        };
        Ok(SecurityScanner::new(
            yara,
            Arc::clone(&self.hash_db),
            Arc::clone(&self.platform.signatures),
            Arc::clone(&self.platform.memory),
            db_version,
            options,
        ))
    }

    /// Marks that this `AppState` is managed by the desktop runtime, so reported
    /// `download_usb_guard_enabled` status reflects actual live watcher state.
    pub fn mark_guard_managed(&self) {
        self.guard_managed.store(true, Ordering::Release);
    }

    /// Returns `true` when `get_security_settings` should reflect live guard state.
    #[must_use]
    pub fn is_guard_managed(&self) -> bool {
        self.guard_managed.load(Ordering::Acquire)
    }

    /// Returns `true` when the foreground Download & USB Guard is currently running.
    #[must_use]
    pub fn is_guard_running(&self) -> bool {
        self.guard_running.load(Ordering::Acquire)
    }

    /// Signals the active Download & USB Guard to stop without blocking or joining threads.
    /// Safe to invoke on the window event-loop thread during `CloseRequested`.
    pub fn signal_guard_stop(&self) {
        self.guard_running.store(false, Ordering::Release);
        if let Ok(slot) = self.download_guard.try_lock()
            && let Some(guard) = slot.as_ref()
        {
            guard.signal_stop();
        }
    }

    /// Stops and joins the active Download & USB Guard while holding `guard_lifecycle_lock`
    /// so concurrent start/stop transitions never interleave or race.
    pub fn stop_guard(&self) {
        let _lifecycle = match self.guard_lifecycle_lock.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        self.stop_guard_unlocked();
    }

    /// Internal helper: caller must hold `guard_lifecycle_lock`.
    pub(crate) fn stop_guard_unlocked(&self) {
        self.guard_running.store(false, Ordering::Release);
        let active = match self.download_guard.lock() {
            Ok(mut slot) => slot.take(),
            Err(poisoned) => poisoned.into_inner().take(),
        };
        if let Some(guard) = active {
            guard.stop();
        }
    }

    /// Returns `true` when the opt-in in-app Clipboard Crypto-Clipper Guard polling thread is active.
    #[must_use]
    pub fn is_clipper_guard_running(&self) -> bool {
        self.clipper_running.load(Ordering::Acquire)
    }

    /// Returns `true` when the opt-in in-app Sensitive Folder Watcher is active.
    #[must_use]
    pub fn is_sensitive_folder_watcher_running(&self) -> bool {
        self.sensitive_folder_running.load(Ordering::Acquire)
    }

    /// Returns a bounded snapshot of recent in-memory Clipper and Sensitive Folder alerts.
    #[must_use]
    pub fn snapshot_privacy_alerts(&self) -> PrivacyAlertsSnapshot {
        match self.privacy_alerts.lock() {
            Ok(guard) => guard.snapshot(),
            Err(poisoned) => poisoned.into_inner().snapshot(),
        }
    }

    /// Signals opt-in in-app privacy watchers (Clipper thread + SensitiveFolderWatcher) to stop
    /// without blocking or joining threads. Safe to invoke on the UI thread during `CloseRequested`.
    pub fn signal_privacy_watchers_stop(&self) {
        self.clipper_running.store(false, Ordering::Release);
        self.sensitive_folder_running
            .store(false, Ordering::Release);
        if let Ok(slot) = self.clipper_stop.try_lock()
            && let Some(flag) = slot.as_ref()
        {
            flag.store(true, Ordering::Release);
        }
        if let Ok(slot) = self.sensitive_folder_watcher.try_lock()
            && let Some(watcher) = slot.as_ref()
        {
            watcher.signal_stop();
        }
    }

    /// Stops and joins all opt-in in-app privacy watchers while holding `privacy_lifecycle_lock`.
    pub fn stop_privacy_watchers(&self) {
        let _lifecycle = match self.privacy_lifecycle_lock.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        self.stop_privacy_watchers_unlocked();
    }

    /// Internal helper: caller must hold `privacy_lifecycle_lock`.
    pub(crate) fn stop_privacy_watchers_unlocked(&self) {
        self.clipper_running.store(false, Ordering::Release);
        self.sensitive_folder_running
            .store(false, Ordering::Release);

        let stop_flag = match self.clipper_stop.lock() {
            Ok(mut slot) => slot.take(),
            Err(poisoned) => poisoned.into_inner().take(),
        };
        if let Some(flag) = stop_flag {
            flag.store(true, Ordering::Release);
        }

        let clipper_handle = match self.clipper_thread.lock() {
            Ok(mut slot) => slot.take(),
            Err(poisoned) => poisoned.into_inner().take(),
        };
        if let Some(handle) = clipper_handle {
            let _ = handle.join();
        }

        let folder_watcher = match self.sensitive_folder_watcher.lock() {
            Ok(mut slot) => slot.take(),
            Err(poisoned) => poisoned.into_inner().take(),
        };
        if let Some(watcher) = folder_watcher {
            watcher.stop();
        }
    }

    /// Gracefully stops and reaps any running **Session-mode** `kraitd` daemon tracked by
    /// this app or reachable on `self.ipc_endpoint`, waiting until the IPC endpoint is
    /// released. Never sends `Shutdown` to a `DaemonMode::SystemService` daemon.
    pub fn stop_session_daemon(&self) {
        self.stop_daemon_endpoint(false);
    }

    /// Stops any lingering daemon bound on `self.ipc_endpoint` **after** elevated OS service
    /// uninstallation (`ServiceAction::StopAndUninstall`) has already succeeded.
    pub(crate) fn stop_daemon_after_service_uninstall(&self) {
        self.stop_daemon_endpoint(true);
    }

    fn stop_daemon_endpoint(&self, allow_service_shutdown: bool) {
        let client =
            IpcClient::new(self.ipc_endpoint.clone()).with_timeout(Duration::from_millis(800));
        let should_send_shutdown = match client.call(&IpcRequest::Ping) {
            Ok(IpcResponse::Pong { status }) => {
                allow_service_shutdown || status.mode == DaemonMode::Session
            }
            _ => false,
        };
        let shutdown_sent = should_send_shutdown && client.call(&IpcRequest::Shutdown).is_ok();

        let mut child = match self.session_daemon.lock() {
            Ok(mut slot) => slot.take(),
            Err(poisoned) => poisoned.into_inner().take(),
        };
        if let Some(ref mut proc_child) = child {
            let mut exited = false;
            for _ in 0..10 {
                if proc_child.try_wait().ok().flatten().is_some() {
                    exited = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            if !exited {
                let _ = proc_child.kill();
                let _ = proc_child.wait();
            }
        }

        if shutdown_sent || child.is_some() {
            let probe =
                IpcClient::new(self.ipc_endpoint.clone()).with_timeout(Duration::from_millis(150));
            for _ in 0..30 {
                if probe.call(&IpcRequest::Ping).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

impl Drop for AppState {
    fn drop(&mut self) {
        self.stop_privacy_watchers();
    }
}

/// Returns `true` only when `path` is an existing real directory (not a symlink or reparse point).
#[must_use]
pub fn is_real_directory(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        return false;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return false;
        }
    }
    meta.file_type().is_dir()
}

/// Resolves the canonical single user-local data directory for Krait.
fn resolve_app_data_dir() -> KraitResult<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        let base = std::env::var_os("LOCALAPPDATA")
            .filter(|v| !v.is_empty())
            .ok_or_else(|| KraitError::NotFound("LOCALAPPDATA environment variable".to_string()))?;
        Ok(PathBuf::from(base).join("Krait"))
    }
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .ok_or_else(|| KraitError::NotFound("HOME environment variable".to_string()))?;
        Ok(PathBuf::from(home)
            .join("Library")
            .join("Application Support")
            .join("Krait"))
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(xdg).join("krait"));
        }
        let home = std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .ok_or_else(|| KraitError::NotFound("HOME environment variable".to_string()))?;
        Ok(PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("krait"))
    }
}
