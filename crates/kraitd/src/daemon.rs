//! Opt-in local-first background guard daemon (`kraitd`) runtime, single-instance lock,
//! background 24h timeline / Idle-Trap sampler, and ACL-protected IPC handler.

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{ErrorKind, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use krait_common::error::{KraitError, KraitResult};
use krait_common::guard::{DaemonMode, DaemonStatus, GuardSettings, SmartProfile};
use krait_common::i18n::LocalizedText;
use krait_common::security::RamRuleMatch;
use krait_common::store::LocalStore;
use krait_engine::yara_engine::YaraEngine;
use krait_ipc::protocol::{IpcRequest, IpcResponse};
use krait_ipc::server::{IpcHandler, IpcServer};
use krait_ipc::transport::read_authorized_peer_file;
use krait_platform::PlatformBundle;
use krait_remediation::tamper::TamperAuditor;
use krait_telemetry::idle_trap::{IdleObservation, IdleTrapCorrelator};
use krait_telemetry::netwatch::{inspect_network_connections, run_network_audit};
use krait_telemetry::timeline::{capture_timeline_sample, detect_timeline_spikes};

const STORE_FILE_NAME: &str = "krait.db";
const LOCK_FILE_NAME: &str = "kraitd.lock";
const RULES_DIR_NAME: &str = "rules";

const DEFAULT_TIMELINE_INTERVAL: Duration = Duration::from_secs(60);
const DEFAULT_IDLE_POLL_INTERVAL: Duration = Duration::from_secs(2);
const SAMPLER_WAKE_TICK: Duration = Duration::from_millis(100);

const MIN_TIMELINE_WINDOW_SECS: u64 = 1;
const MAX_TIMELINE_WINDOW_SECS: u64 = 86_400;
const MIN_IDLE_TRAP_LIMIT: usize = 1;
const MAX_IDLE_TRAP_LIMIT: usize = 200;

const IDLE_RAM_MAX_REGION_BYTES: usize = 4 * 1024 * 1024;
const IDLE_RAM_MAX_TOTAL_BYTES: usize = 32 * 1024 * 1024;
const IDLE_RAM_YARA_TIMEOUT: Duration = Duration::from_secs(2);

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

/// Exclusive single-instance lockfile guard for `kraitd`.
///
/// Uses OS kernel file locks (`File::try_lock`) so a crashed daemon's leftover lockfile
/// never blocks restart, while a live daemon reliably rejects duplicate instances.
/// Rejects symlinks and Windows reparse points on both pre-open and opened-handle checks
/// (`O_NOFOLLOW` on Unix, `FILE_FLAG_OPEN_REPARSE_POINT` on Windows).
struct InstanceLock {
    path: PathBuf,
    file: Option<File>,
}

fn reject_symlink_or_reparse(meta: &fs::Metadata, target: &Path) -> KraitResult<()> {
    if meta.file_type().is_symlink() {
        return Err(KraitError::SafetyViolation {
            reason: LocalizedText::new("safety.protected_path")
                .with_param("target", target.display().to_string()),
        });
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(KraitError::SafetyViolation {
                reason: LocalizedText::new("safety.protected_path")
                    .with_param("target", target.display().to_string()),
            });
        }
    }
    Ok(())
}

impl InstanceLock {
    fn acquire(data_dir: &Path) -> KraitResult<Self> {
        if let Ok(dir_meta) = fs::symlink_metadata(data_dir) {
            reject_symlink_or_reparse(&dir_meta, data_dir)?;
            if !dir_meta.is_dir() {
                return Err(KraitError::InvalidInput(format!(
                    "daemon data_dir is not a directory: {}",
                    data_dir.display()
                )));
            }
        } else {
            #[cfg(unix)]
            {
                use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
                if let Some(ancestor) = data_dir.parent()
                    && !ancestor.as_os_str().is_empty()
                    && !ancestor.exists()
                {
                    fs::DirBuilder::new()
                        .recursive(true)
                        .mode(0o755)
                        .create(ancestor)?;
                    if let Ok(meta) = fs::symlink_metadata(ancestor)
                        && !meta.file_type().is_symlink()
                        && meta.is_dir()
                    {
                        let _ = fs::set_permissions(ancestor, fs::Permissions::from_mode(0o755));
                    }
                }
                match fs::DirBuilder::new().mode(0o700).create(data_dir) {
                    Ok(()) => {
                        if let Ok(meta) = fs::symlink_metadata(data_dir)
                            && !meta.file_type().is_symlink()
                            && meta.is_dir()
                        {
                            let _ =
                                fs::set_permissions(data_dir, fs::Permissions::from_mode(0o700));
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(err) => return Err(KraitError::Io(err)),
                }
            }
            #[cfg(not(unix))]
            {
                fs::create_dir_all(data_dir)?;
            }
        }

        let dir_meta = fs::symlink_metadata(data_dir)?;
        reject_symlink_or_reparse(&dir_meta, data_dir)?;

        let path = data_dir.join(LOCK_FILE_NAME);

        if let Ok(meta) = fs::symlink_metadata(&path) {
            reject_symlink_or_reparse(&meta, &path)?;
            if !meta.is_file() {
                return Err(KraitError::InvalidInput(format!(
                    "daemon lock path is not a regular file: {}",
                    path.display()
                )));
            }
        }

        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }

        let mut file = opts.open(&path)?;
        let open_meta = file.metadata()?;
        reject_symlink_or_reparse(&open_meta, &path)?;
        if !open_meta.is_file() {
            return Err(KraitError::InvalidInput(format!(
                "opened daemon lock path is not a regular file: {}",
                path.display()
            )));
        }

        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                return Err(KraitError::Io(std::io::Error::new(
                    ErrorKind::AddrInUse,
                    format!(
                        "another kraitd instance is already running (lock: {})",
                        path.display()
                    ),
                )));
            }
            Err(TryLockError::Error(err)) => return Err(KraitError::Io(err)),
        }

        file.set_len(0)?;
        file.seek(SeekFrom::Start(0))?;
        writeln!(file, "{}", std::process::id())?;
        file.flush()?;

        Ok(Self {
            path,
            file: Some(file),
        })
    }
}

impl Drop for InstanceLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            let _ = fs::remove_file(&self.path);
            let _ = self.file.take();
        }
        #[cfg(not(unix))]
        {
            // Release the OS handle before unlinking so Windows removes the file immediately.
            let _ = self.file.take();
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Opt-in Krait background guard daemon coordinating local IPC, 24h performance timeline
/// persistence, Idle-Trap stealth miner correlation, and delegated elevated operations.
pub struct KraitDaemon {
    platform: PlatformBundle,
    data_dir: PathBuf,
    endpoint: String,
    mode: DaemonMode,
    started_at: Instant,
    settings: Arc<Mutex<GuardSettings>>,
    correlator: Arc<Mutex<IdleTrapCorrelator>>,
    timeline_interval: Duration,
    idle_poll_interval: Duration,
    _lock: InstanceLock,
}

impl KraitDaemon {
    /// Initializes a new [`KraitDaemon`], acquires `<data_dir>/kraitd.lock`, and loads
    /// persisted [`GuardSettings`] from `<data_dir>/krait.db`.
    ///
    /// # Errors
    ///
    /// Returns an error if `endpoint` is empty, another daemon already holds the lockfile,
    /// or the local SQLite store cannot be opened.
    pub fn new(
        platform: PlatformBundle,
        data_dir: PathBuf,
        endpoint: String,
        mode: DaemonMode,
    ) -> KraitResult<Self> {
        if endpoint.trim().is_empty() {
            return Err(KraitError::InvalidInput(
                "daemon IPC endpoint must not be empty".to_string(),
            ));
        }

        let lock = InstanceLock::acquire(&data_dir)?;
        let store = LocalStore::open(&data_dir.join(STORE_FILE_NAME))?;
        let guard_settings = store.load_guard_settings()?;
        let correlator = IdleTrapCorrelator::new(guard_settings.clone());

        Ok(Self {
            platform,
            data_dir,
            endpoint,
            mode,
            started_at: Instant::now(),
            settings: Arc::new(Mutex::new(guard_settings)),
            correlator: Arc::new(Mutex::new(correlator)),
            timeline_interval: DEFAULT_TIMELINE_INTERVAL,
            idle_poll_interval: DEFAULT_IDLE_POLL_INTERVAL,
            _lock: lock,
        })
    }

    /// Overrides the background timeline and Idle-Trap polling intervals (primarily for tests).
    #[must_use]
    pub fn with_intervals(
        mut self,
        timeline_interval: Duration,
        idle_poll_interval: Duration,
    ) -> Self {
        self.timeline_interval = timeline_interval.max(Duration::from_millis(50));
        self.idle_poll_interval = idle_poll_interval.max(Duration::from_millis(50));
        self
    }

    /// Returns the configured local IPC endpoint.
    #[must_use]
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Returns the daemon's local data directory.
    #[must_use]
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Binds the ACL-protected local [`IpcServer`], starts the background timeline and
    /// Idle-Trap sampling thread, and serves requests until `shutdown` is triggered.
    ///
    /// Cleanly joins the sampler thread and removes the IPC socket and lockfile on exit.
    ///
    /// # Errors
    ///
    /// Propagates IPC binding/serving errors or thread-spawn failures.
    pub fn run(self, shutdown: Arc<AtomicBool>) -> KraitResult<()> {
        self.run_with_ready_hook(shutdown, || {})
    }

    /// Runs the daemon like [`Self::run`], invoking `on_ready` immediately after binding the
    /// IPC server and spawning the background sampler thread (used by Windows SCM to report
    /// `SERVICE_RUNNING` only once the daemon is ready to accept connections).
    ///
    /// # Errors
    ///
    /// Propagates IPC binding/serving errors or thread-spawn failures.
    pub fn run_with_ready_hook<F>(self, shutdown: Arc<AtomicBool>, on_ready: F) -> KraitResult<()>
    where
        F: FnOnce(),
    {
        let allowed_peer = if self.mode == DaemonMode::SystemService {
            read_authorized_peer_file(&self.data_dir)
        } else {
            None
        };
        let server = IpcServer::bind_with_allowed_peer(&self.endpoint, allowed_peer)?;

        let sampler_platform = self.platform.clone();
        let sampler_data_dir = self.data_dir.clone();
        let sampler_correlator = Arc::clone(&self.correlator);
        let sampler_shutdown = Arc::clone(&shutdown);
        let timeline_interval = self.timeline_interval;
        let idle_poll_interval = self.idle_poll_interval;

        let sampler_handle = thread::Builder::new()
            .name("kraitd-sampler".to_string())
            .spawn(move || {
                run_sampler_loop(
                    sampler_platform,
                    sampler_data_dir,
                    sampler_correlator,
                    sampler_shutdown,
                    timeline_interval,
                    idle_poll_interval,
                );
            })?;

        on_ready();

        let handler = Arc::new(DaemonIpcHandler {
            platform: self.platform,
            data_dir: self.data_dir,
            endpoint: self.endpoint,
            mode: self.mode,
            started_at: self.started_at,
            settings: self.settings,
            correlator: self.correlator,
            shutdown: Arc::clone(&shutdown),
        });

        let serve_result = server.serve_until_shutdown(handler, Arc::clone(&shutdown));

        // Always signal and join the sampler thread before dropping the instance lock.
        shutdown.store(true, Ordering::SeqCst);
        let _ = sampler_handle.join();
        drop(self._lock);

        serve_result
    }
}

struct DaemonIpcHandler {
    platform: PlatformBundle,
    data_dir: PathBuf,
    endpoint: String,
    mode: DaemonMode,
    started_at: Instant,
    settings: Arc<Mutex<GuardSettings>>,
    correlator: Arc<Mutex<IdleTrapCorrelator>>,
    shutdown: Arc<AtomicBool>,
}

impl DaemonIpcHandler {
    fn build_status(&self) -> DaemonStatus {
        let profile = self
            .settings
            .lock()
            .map(|g| g.active_profile)
            .unwrap_or(SmartProfile::Standard);
        let service_installed = self
            .platform
            .service
            .service_status()
            .map(|(installed, _)| installed)
            .unwrap_or(false);

        DaemonStatus {
            mode: self.mode,
            running: true,
            service_installed,
            pid: Some(std::process::id()),
            profile,
            ipc_endpoint: self.endpoint.clone(),
            uptime_secs: self.started_at.elapsed().as_secs(),
        }
    }

    fn handle_set_profile(&self, profile: SmartProfile) -> IpcResponse {
        let store = match LocalStore::open(&self.data_dir.join(STORE_FILE_NAME)) {
            Ok(store) => store,
            Err(err) => return ipc_error_from_krait(err),
        };
        let mut updated_settings = match store.load_guard_settings() {
            Ok(settings) => settings,
            Err(err) => return ipc_error_from_krait(err),
        };
        updated_settings.active_profile = profile;

        if let Err(err) = store.save_guard_settings(&updated_settings) {
            return ipc_error_from_krait(err);
        }

        if let Ok(mut guard) = self.settings.lock() {
            *guard = updated_settings.clone();
        }
        if let Ok(mut corr) = self.correlator.lock() {
            corr.update_settings(updated_settings);
        }

        IpcResponse::Status {
            status: self.build_status(),
        }
    }

    fn handle_get_timeline(&self, window_secs: u64) -> IpcResponse {
        let clamped_window = window_secs.clamp(MIN_TIMELINE_WINDOW_SECS, MAX_TIMELINE_WINDOW_SECS);
        let now = unix_now_secs();
        let since = now.saturating_sub(i64::try_from(clamped_window).unwrap_or(86_400));

        let store = match LocalStore::open(&self.data_dir.join(STORE_FILE_NAME)) {
            Ok(store) => store,
            Err(err) => return ipc_error_from_krait(err),
        };
        let samples = match store.list_timeline_samples(since) {
            Ok(samples) => samples,
            Err(err) => return ipc_error_from_krait(err),
        };
        let spikes = detect_timeline_spikes(&samples);
        IpcResponse::Timeline { samples, spikes }
    }

    fn handle_list_idle_trap_findings(&self, limit: usize) -> IpcResponse {
        let clamped_limit = limit.clamp(MIN_IDLE_TRAP_LIMIT, MAX_IDLE_TRAP_LIMIT);
        let store = match LocalStore::open(&self.data_dir.join(STORE_FILE_NAME)) {
            Ok(store) => store,
            Err(err) => return ipc_error_from_krait(err),
        };
        match store.list_idle_trap_findings(clamped_limit) {
            Ok(findings) => IpcResponse::IdleTrapFindings { findings },
            Err(err) => ipc_error_from_krait(err),
        }
    }

    fn handle_audit_tampering(&self) -> IpcResponse {
        match TamperAuditor::audit(&self.platform) {
            Ok(findings) => IpcResponse::TamperFindings { findings },
            Err(err) => ipc_error_from_krait(err),
        }
    }

    fn handle_list_connections(&self) -> IpcResponse {
        let processes = self.platform.processes.list_processes().unwrap_or_default();
        match inspect_network_connections(self.platform.network.as_ref(), &processes) {
            Ok(connections) => IpcResponse::Connections { connections },
            Err(err) => ipc_error_from_krait(err),
        }
    }

    fn handle_audit_network(&self) -> IpcResponse {
        let processes = self.platform.processes.list_processes().unwrap_or_default();
        let connections =
            match inspect_network_connections(self.platform.network.as_ref(), &processes) {
                Ok(connections) => connections,
                Err(err) => return ipc_error_from_krait(err),
            };
        match run_network_audit(self.platform.network.as_ref(), &connections) {
            Ok(findings) => IpcResponse::NetworkAudit { findings },
            Err(err) => ipc_error_from_krait(err),
        }
    }
}

impl IpcHandler for DaemonIpcHandler {
    fn handle(&self, req: IpcRequest) -> IpcResponse {
        match req {
            IpcRequest::Ping => IpcResponse::Pong {
                status: self.build_status(),
            },
            IpcRequest::GetStatus => IpcResponse::Status {
                status: self.build_status(),
            },
            IpcRequest::SetProfile { profile } => self.handle_set_profile(profile),
            IpcRequest::GetTimeline { window_secs } => self.handle_get_timeline(window_secs),
            IpcRequest::ListIdleTrapFindings { limit } => {
                self.handle_list_idle_trap_findings(limit)
            }
            IpcRequest::AuditTampering => self.handle_audit_tampering(),
            IpcRequest::ListConnections => self.handle_list_connections(),
            IpcRequest::AuditNetwork => self.handle_audit_network(),
            IpcRequest::RunElevated { request } => {
                // Delegate directly to krait-elevate's strict validator and dispatcher so
                // elevation safety rules are never duplicated.
                let response = krait_elevate::dispatch::handle_request(request, &self.platform);
                IpcResponse::Elevated { response }
            }
            IpcRequest::Shutdown => {
                self.shutdown.store(true, Ordering::SeqCst);
                IpcResponse::Ack
            }
        }
    }
}

fn run_sampler_loop(
    platform: PlatformBundle,
    data_dir: PathBuf,
    correlator: Arc<Mutex<IdleTrapCorrelator>>,
    shutdown: Arc<AtomicBool>,
    timeline_interval: Duration,
    idle_poll_interval: Duration,
) {
    let Ok(store) = LocalStore::open(&data_dir.join(STORE_FILE_NAME)) else {
        return;
    };

    let rules_dir = data_dir.join(RULES_DIR_NAME);
    let yara =
        YaraEngine::compile_with_extra_dir(rules_dir.is_dir().then_some(rules_dir.as_path()))
            .or_else(|_| YaraEngine::compile_bundled_starter())
            .ok();

    // Capture an immediate baseline timeline sample so fresh sessions have data right away.
    record_timeline_sample(&platform, &store);

    let mut next_timeline = Instant::now() + timeline_interval;
    let mut next_idle_poll = Instant::now() + idle_poll_interval;

    while !shutdown.load(Ordering::Acquire) {
        let tick_start = Instant::now();
        if tick_start >= next_timeline {
            next_timeline = tick_start + timeline_interval;
            record_timeline_sample(&platform, &store);
        }

        if tick_start >= next_idle_poll {
            next_idle_poll = tick_start + idle_poll_interval;
            poll_idle_trap(&platform, &store, &correlator, yara.as_ref());
        }

        thread::sleep(SAMPLER_WAKE_TICK);
    }
}

fn record_timeline_sample(platform: &PlatformBundle, store: &LocalStore) {
    let now = unix_now_secs();
    if let Ok((sample, _gpus)) = capture_timeline_sample(
        platform.processes.as_ref(),
        platform.gpu.as_ref(),
        platform.idle.as_ref(),
        now,
    ) {
        let _ = store.insert_timeline_sample(&sample);
    }
}

fn poll_idle_trap(
    platform: &PlatformBundle,
    store: &LocalStore,
    correlator: &Arc<Mutex<IdleTrapCorrelator>>,
    yara: Option<&YaraEngine>,
) {
    // Short-circuit immediately when Idle-Trap is disabled or FocusGame is active so we skip
    // process enumeration, GPU queries, and user-idle checks completely.
    let active = correlator
        .lock()
        .map(|corr| corr.is_active())
        .unwrap_or(false);
    if !active {
        return;
    }

    let Ok(processes) = platform.processes.list_processes() else {
        return;
    };
    let gpus = platform.gpu.query_gpus().unwrap_or_default();
    let user_idle_secs = platform.idle.user_idle_secs().unwrap_or(0);
    let gpu_utilization_percent = gpus
        .iter()
        .filter_map(|adapter| adapter.utilization_percent)
        .filter(|util| util.is_finite() && *util >= 0.0)
        .map(|util| util.clamp(0.0, 100.0))
        .fold(None, |acc: Option<f32>, util| {
            Some(acc.map_or(util, |prev| prev.max(util)))
        });

    let obs = IdleObservation {
        now_unix_secs: unix_now_secs(),
        user_idle_secs,
        gpu_utilization_percent,
        processes,
    };

    let findings = match correlator.lock() {
        Ok(mut corr) => corr.observe(&obs, |proc_info| {
            scan_process_ram_bounded(platform, yara, proc_info.pid)
        }),
        Err(_) => return,
    };

    for finding in &findings {
        let _ = store.insert_idle_trap_finding(finding);
    }
}

fn scan_process_ram_bounded(
    platform: &PlatformBundle,
    yara: Option<&YaraEngine>,
    pid: u32,
) -> Vec<RamRuleMatch> {
    let Some(engine) = yara else {
        return Vec::new();
    };
    let Ok(chunks) = platform.memory.read_process_memory_regions(
        pid,
        IDLE_RAM_MAX_REGION_BYTES,
        IDLE_RAM_MAX_TOTAL_BYTES,
    ) else {
        return Vec::new();
    };

    let mut remaining = IDLE_RAM_MAX_TOTAL_BYTES;
    let mut matches = Vec::new();
    let mut seen: HashSet<(String, u64)> = HashSet::new();

    for chunk in &chunks {
        if remaining == 0 {
            break;
        }
        let take = chunk
            .bytes
            .len()
            .min(IDLE_RAM_MAX_REGION_BYTES)
            .min(remaining);
        let Some(slice) = chunk.bytes.get(..take) else {
            continue;
        };
        if slice.is_empty() {
            continue;
        }
        remaining = remaining.saturating_sub(take);
        let region_size = u64::try_from(take).unwrap_or(u64::MAX);

        if let Ok(hits) = engine.scan_bytes(slice, IDLE_RAM_YARA_TIMEOUT) {
            for hit in hits {
                if seen.insert((hit.rule_name.clone(), chunk.base_address)) {
                    matches.push(RamRuleMatch {
                        rule_name: hit.rule_name,
                        severity_weight: hit.severity_weight,
                        region_address: chunk.base_address,
                        region_size,
                    });
                }
            }
        }
    }

    matches
}

fn unix_now_secs() -> i64 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    i64::try_from(secs).unwrap_or(i64::MAX)
}

fn ipc_error_from_krait(err: KraitError) -> IpcResponse {
    let code = match &err {
        KraitError::SafetyViolation { .. } => "safety_violation",
        KraitError::ElevationRequired { .. } => "elevation_required",
        KraitError::PermissionDenied { .. } => "permission_denied",
        KraitError::NotFound(_) => "not_found",
        KraitError::Store(_) => "store_error",
        KraitError::Io(_) => "io_error",
        KraitError::InvalidInput(_) => "invalid_input",
    };
    IpcResponse::Error {
        code: code.to_string(),
        message: err.to_string(),
    }
}
