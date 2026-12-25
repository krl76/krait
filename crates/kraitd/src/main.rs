//! Opt-in background guard daemon (`kraitd`) binary entrypoint.
//!
//! Strictly opt-in: never auto-started unless invoked explicitly in Session Mode
//! (`--foreground`) or installed as an OS service (`--service`).
//!
//! Note on Windows Session 0 services: Win32 `GetLastInputInfo` is session-local, so
//! interactive user idle tracking is only observable in user Session Mode (`--foreground`).
//! System service mode runs the same headless IPC + timeline + elevation dispatcher loop
//! safely without unsafe or panicking SCM stubs.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use anyhow::Context;
use clap::Parser;
use krait_common::guard::DaemonMode;
use krait_ipc::transport::default_ipc_endpoint;
use krait_platform::native_platform;
use kraitd::KraitDaemon;

#[derive(Debug, Parser)]
#[command(
    name = "kraitd",
    version,
    about = "Opt-in local-first background guard daemon for Krait"
)]
struct DaemonCli {
    /// Run in foreground (Session mode, launchd/systemd/Windows service wrapper, or testing).
    #[arg(long = "foreground", conflicts_with = "service")]
    foreground: bool,

    /// Run in OS background service mode.
    #[arg(long = "service", conflicts_with = "foreground")]
    service: bool,

    /// Optional local IPC endpoint override.
    #[arg(long = "endpoint")]
    endpoint: Option<String>,

    /// Optional local data directory override (also respects KRAIT_DATA_DIR).
    #[arg(long = "data-dir")]
    data_dir: Option<PathBuf>,
}

fn main() -> anyhow::Result<()> {
    let args = DaemonCli::parse();
    let data_dir = resolve_data_dir(args.data_dir)?;
    let endpoint = args
        .endpoint
        .unwrap_or_else(|| default_ipc_endpoint(&data_dir));
    let mode = if args.service {
        DaemonMode::SystemService
    } else {
        DaemonMode::Session
    };

    let platform = native_platform();
    let daemon = KraitDaemon::new(platform, data_dir, endpoint, mode)
        .context("failed to initialize kraitd")?;

    let shutdown = Arc::new(AtomicBool::new(false));
    daemon.run(shutdown).context("kraitd exited with error")
}

fn resolve_data_dir(explicit: Option<PathBuf>) -> anyhow::Result<PathBuf> {
    if let Some(path) = explicit {
        return Ok(path);
    }
    if let Some(env_dir) = std::env::var_os("KRAIT_DATA_DIR").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(env_dir));
    }

    #[cfg(target_os = "windows")]
    {
        let base = std::env::var_os("LOCALAPPDATA")
            .filter(|v| !v.is_empty())
            .context("LOCALAPPDATA environment variable is unavailable")?;
        Ok(PathBuf::from(base).join("Krait"))
    }
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .context("HOME environment variable is unavailable")?;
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
            .context("HOME environment variable is unavailable")?;
        Ok(PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("krait"))
    }
}
