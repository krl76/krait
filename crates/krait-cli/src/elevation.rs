//! Smart elevation routing and hardened sibling `kraitd` binary resolution for `krait-cli`.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::Context;
use krait_common::elevation::{ElevatedRequest, ElevatedResponse};
use krait_common::error::{KraitError, KraitResult};
use krait_ipc::client::DaemonElevationLauncher;
use krait_platform::parsers::validate_daemon_binary_path;
use krait_platform::traits::ElevationLauncher;

/// Elevation launcher that routes privileged requests to `kraitd` over local IPC when
/// available, falling back to `krait-elevate` when `kraitd` is offline OR when a connected
/// unprivileged Session-mode `kraitd` reports `elevation_required`.
///
/// Never falls back on `safety_violation`, `invalid_input`, `permission_denied`, or other
/// policy/validation errors returned by the daemon.
pub struct SmartElevationLauncher {
    pub ipc_endpoint: String,
    pub fallback: Arc<dyn ElevationLauncher>,
}

impl ElevationLauncher for SmartElevationLauncher {
    fn run_elevated(&self, req: &ElevatedRequest) -> KraitResult<ElevatedResponse> {
        let daemon_launcher = DaemonElevationLauncher {
            ipc_endpoint: self.ipc_endpoint.clone(),
            fallback: Arc::clone(&self.fallback),
        };

        match daemon_launcher.run_elevated(req) {
            Ok(ElevatedResponse::Error { ref code, .. }) if code == "elevation_required" => {
                self.fallback.run_elevated(req)
            }
            Err(KraitError::ElevationRequired { .. }) => self.fallback.run_elevated(req),
            other => other,
        }
    }
}

/// Locates and validates the sibling `kraitd` binary inside `dir`, rejecting missing files,
/// symlinks, Windows reparse points, and non-regular files via [`validate_daemon_binary_path`].
///
/// # Errors
///
/// Returns an error if `kraitd` is missing or fails strict path/symlink/reparse validation.
pub fn validate_sibling_daemon_binary_in_dir(dir: &Path) -> anyhow::Result<PathBuf> {
    let name = if cfg!(windows) {
        "kraitd.exe"
    } else {
        "kraitd"
    };
    let candidate = dir.join(name);
    validate_daemon_binary_path(&candidate).with_context(|| {
        format!(
            "invalid or missing sibling kraitd binary at {}",
            candidate.display()
        )
    })
}
