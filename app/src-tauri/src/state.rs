//! Managed application state shared across Tauri IPC commands.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;

use krait_common::error::{KraitError, KraitResult};
use krait_common::store::LocalStore;
use krait_platform::{PlatformBundle, native_platform};
use krait_remediation::processes::ProcessController;
use krait_telemetry::processes::ProcessMonitor;
use sysinfo::System;

/// Thread-safe application state managed by Tauri.
pub struct AppState {
    pub platform: PlatformBundle,
    pub store: Mutex<LocalStore>,
    pub process_monitor: Mutex<ProcessMonitor>,
    pub process_controller: Mutex<ProcessController>,
    pub sys_metrics: Mutex<Option<System>>,
    pub disk_scan_cancel: std::sync::Arc<AtomicBool>,
    pub dup_scan_cancel: std::sync::Arc<AtomicBool>,
    pub allow_close: AtomicBool,
    pub app_data_dir: PathBuf,
}

impl AppState {
    /// Initializes [`AppState`] with an explicit platform bundle and SQLite store path
    /// for deterministic unit and contract testing.
    ///
    /// # Errors
    ///
    /// Returns [`KraitError`] if opening or migrating the local SQLite store fails.
    pub fn new_with_platform(platform: PlatformBundle, store_path: &Path) -> KraitResult<Self> {
        let store = LocalStore::open(store_path)?;
        let app_data_dir = store_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));

        Ok(Self {
            platform,
            store: Mutex::new(store),
            process_monitor: Mutex::new(ProcessMonitor::new()),
            process_controller: Mutex::new(ProcessController::new()),
            sys_metrics: Mutex::new(System::new().ok()),
            disk_scan_cancel: std::sync::Arc::new(AtomicBool::new(false)),
            dup_scan_cancel: std::sync::Arc::new(AtomicBool::new(false)),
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
    /// Returns [`KraitError`] if the local data directory cannot be resolved or the
    /// SQLite store cannot be opened.
    pub fn native() -> KraitResult<Self> {
        let data_dir = resolve_app_data_dir()?;
        let store_path = data_dir.join("krait.db");
        Self::new_with_platform(native_platform(), &store_path)
    }
}

/// Resolves the canonical single user-local data directory for Krait Wave 1.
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
