//! Foreground-only Download & USB Guard with clean shutdown (`0%` background footprint).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use krait_common::error::{KraitError, KraitResult};
use krait_common::security::{ThreatVerdict, VerdictKind};
use notify::{Config, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use sysinfo::Disks;

use crate::quarantine::is_symlink_or_reparse;
use crate::scanner::SecurityScanner;

const DEBOUNCE_DURATION: Duration = Duration::from_millis(250);
const WORKER_POLL_INTERVAL: Duration = Duration::from_millis(50);
const USB_POLL_INTERVAL: Duration = Duration::from_secs(3);
const USB_SLEEP_SLICE: Duration = Duration::from_millis(100);
const USB_SCAN_MAX_DEPTH: usize = 2;
const USB_SCAN_MAX_FILES: usize = 200;

/// Watches download folders and newly mounted removable volumes while active, emitting alerts
/// for `Suspicious` or `Malicious` verdicts without ever deleting or modifying files.
///
/// All threads exit and join cleanly on [`Self::stop`] or [`Drop`].
pub struct DownloadUsbGuard {
    stop: Arc<AtomicBool>,
    watcher: Option<RecommendedWatcher>,
    fs_worker: Option<JoinHandle<()>>,
    usb_worker: Option<JoinHandle<()>>,
}

impl DownloadUsbGuard {
    /// Starts watching `watch_dirs` and optionally polling `sysinfo::Disks` for new USB drives.
    pub fn start<F>(
        watch_dirs: Vec<PathBuf>,
        poll_removable_drives: bool,
        scanner: Arc<SecurityScanner>,
        on_alert: F,
    ) -> KraitResult<Self>
    where
        F: Fn(ThreatVerdict) + Send + Sync + 'static,
    {
        let on_alert: Arc<dyn Fn(ThreatVerdict) + Send + Sync> = Arc::new(on_alert);
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel::<PathBuf>();

        let mut watcher = RecommendedWatcher::new(
            move |res: notify::Result<notify::Event>| {
                let Ok(event) = res else {
                    return;
                };
                if matches!(event.kind, EventKind::Create(_) | EventKind::Modify(_)) {
                    for path in event.paths {
                        let _ = tx.send(path);
                    }
                }
            },
            Config::default(),
        )
        .map_err(|err| {
            KraitError::Io(std::io::Error::other(format!(
                "failed to initialize filesystem watcher: {err}"
            )))
        })?;

        for dir in &watch_dirs {
            let Ok(meta) = fs::symlink_metadata(dir) else {
                continue;
            };
            if is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
                continue;
            }
            if let Err(err) = watcher.watch(dir, RecursiveMode::Recursive) {
                return Err(KraitError::Io(std::io::Error::other(format!(
                    "failed to watch directory {}: {err}",
                    dir.display()
                ))));
            }
        }

        let fs_stop = stop.clone();
        let fs_scanner = scanner.clone();
        let fs_alert = on_alert.clone();
        let fs_worker = thread::Builder::new()
            .name("krait-guard-fs".to_owned())
            .spawn(move || {
                run_fs_worker(&rx, &fs_stop, &fs_scanner, &*fs_alert);
            })
            .map_err(KraitError::Io)?;

        let mut guard = Self {
            stop: stop.clone(),
            watcher: Some(watcher),
            fs_worker: Some(fs_worker),
            usb_worker: None,
        };

        if poll_removable_drives {
            let usb_stop = stop;
            let usb_scanner = scanner;
            let usb_alert = on_alert;
            let usb_worker = thread::Builder::new()
                .name("krait-guard-usb".to_owned())
                .spawn(move || {
                    run_usb_worker(&usb_stop, &usb_scanner, &*usb_alert);
                })
                .map_err(KraitError::Io)?;
            guard.usb_worker = Some(usb_worker);
        }

        Ok(guard)
    }

    /// Non-blocking signal telling background watcher threads to exit promptly.
    ///
    /// Call [`Self::stop`] (or drop the guard) off the UI thread to release the OS watcher
    /// and join worker threads.
    pub fn signal_stop(&self) {
        self.stop.store(true, Ordering::Release);
    }

    /// Signals all guard threads to stop, releases the OS watcher, and joins worker threads.
    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Release);
        // Dropping the watcher closes the event channel sender so `fs_worker` wakes promptly.
        self.watcher.take();
        if let Some(handle) = self.fs_worker.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.usb_worker.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for DownloadUsbGuard {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn run_fs_worker(
    rx: &mpsc::Receiver<PathBuf>,
    stop: &AtomicBool,
    scanner: &SecurityScanner,
    on_alert: &(dyn Fn(ThreatVerdict) + Send + Sync),
) {
    let mut pending: HashMap<PathBuf, Instant> = HashMap::new();

    loop {
        if stop.load(Ordering::Acquire) {
            break;
        }
        match rx.recv_timeout(WORKER_POLL_INTERVAL) {
            Ok(path) => {
                pending.insert(path, Instant::now());
                while let Ok(more) = rx.try_recv() {
                    pending.insert(more, Instant::now());
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }

        let now = Instant::now();
        let ready: Vec<PathBuf> = pending
            .iter()
            .filter_map(|(path, seen_at)| {
                (now.saturating_duration_since(*seen_at) >= DEBOUNCE_DURATION)
                    .then_some(path.clone())
            })
            .collect();

        for path in ready {
            pending.remove(&path);
            if stop.load(Ordering::Acquire) {
                return;
            }
            scan_and_alert_if_regular(&path, scanner, on_alert);
        }
    }
}

fn run_usb_worker(
    stop: &AtomicBool,
    scanner: &SecurityScanner,
    on_alert: &(dyn Fn(ThreatVerdict) + Send + Sync),
) {
    let mut known_mounts = list_removable_mounts();

    loop {
        if !sleep_interruptible(USB_POLL_INTERVAL, stop) {
            break;
        }
        let current_mounts = list_removable_mounts();
        known_mounts.retain(|mount| current_mounts.contains(mount));

        for mount in current_mounts {
            if stop.load(Ordering::Acquire) {
                return;
            }
            if known_mounts.insert(mount.clone()) {
                scan_removable_root_bounded(&mount, stop, scanner, on_alert);
            }
        }
    }
}

fn list_removable_mounts() -> HashSet<PathBuf> {
    let Ok(disks) = Disks::new_with_refreshed_list() else {
        return HashSet::new();
    };
    let mut mounts = HashSet::new();
    for disk in &disks {
        if disk.is_removable() {
            mounts.insert(disk.mount_point().to_path_buf());
        }
    }
    mounts
}

fn scan_removable_root_bounded(
    root: &Path,
    stop: &AtomicBool,
    scanner: &SecurityScanner,
    on_alert: &(dyn Fn(ThreatVerdict) + Send + Sync),
) {
    let mut stack = vec![(root.to_path_buf(), 0_usize)];
    let mut scanned = 0_usize;

    while let Some((dir, depth)) = stack.pop() {
        if stop.load(Ordering::Acquire) || scanned >= USB_SCAN_MAX_FILES {
            break;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if stop.load(Ordering::Acquire) || scanned >= USB_SCAN_MAX_FILES {
                break;
            }
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if is_symlink_or_reparse(&meta) {
                continue;
            }
            if meta.file_type().is_dir() {
                if depth < USB_SCAN_MAX_DEPTH {
                    stack.push((path, depth.saturating_add(1)));
                }
                continue;
            }
            if meta.file_type().is_file() {
                scanned = scanned.saturating_add(1);
                scan_and_alert_if_regular(&path, scanner, on_alert);
            }
        }
    }
}

fn scan_and_alert_if_regular(
    path: &Path,
    scanner: &SecurityScanner,
    on_alert: &(dyn Fn(ThreatVerdict) + Send + Sync),
) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
        return;
    }
    if let Ok(verdict) = scanner.scan_file(path, None)
        && matches!(
            verdict.verdict,
            VerdictKind::Suspicious | VerdictKind::Malicious
        )
    {
        on_alert(verdict);
    }
}

fn sleep_interruptible(total: Duration, stop: &AtomicBool) -> bool {
    let mut remaining = total;
    while !remaining.is_zero() {
        if stop.load(Ordering::Acquire) {
            return false;
        }
        let slice = remaining.min(USB_SLEEP_SLICE);
        thread::sleep(slice);
        remaining = remaining.saturating_sub(slice);
    }
    !stop.load(Ordering::Acquire)
}
