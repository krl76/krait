//! Smart elevation routing and hardened sibling `kraitd` binary resolution for `krait-cli`.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::Context;
use krait_common::elevation::{ElevatedRequest, ElevatedResponse};
use krait_common::error::{KraitError, KraitResult};
use krait_ipc::client::{DaemonElevationLauncher, IpcClient};
use krait_ipc::protocol::{IpcRequest, IpcResponse};
use krait_platform::parsers::validate_daemon_binary_path;
use krait_platform::traits::ElevationLauncher;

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

struct UnavailableChameleonFallback;

impl ElevationLauncher for UnavailableChameleonFallback {
    fn run_elevated(&self, _req: &ElevatedRequest) -> KraitResult<ElevatedResponse> {
        Err(KraitError::ElevationRequired {
            action: "chameleon_offline_kraitd".to_string(),
        })
    }
}

/// Elevation launcher that routes privileged requests to `kraitd` over local IPC when
/// available (probing candidate endpoints in order, e.g. Session then SystemService),
/// falling back to `krait-elevate` at most once when all daemon endpoints are offline OR
/// when a connected unprivileged Session-mode `kraitd` reports `elevation_required`.
///
/// Never falls back on `safety_violation`, `invalid_input`, `permission_denied`, or other
/// policy/validation errors returned by the daemon, and never re-prompts when the user
/// cancels elevation on an offline fallback.
pub struct SmartElevationLauncher {
    pub ipc_endpoints: Vec<String>,
    pub fallback: Arc<dyn ElevationLauncher>,
}

impl SmartElevationLauncher {
    /// Creates a launcher targeting a single local IPC endpoint before falling back.
    #[must_use]
    pub fn new(ipc_endpoint: impl Into<String>, fallback: Arc<dyn ElevationLauncher>) -> Self {
        Self::with_endpoints(vec![ipc_endpoint.into()], fallback)
    }

    /// Creates a launcher probing multiple candidate IPC endpoints in order before falling back.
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

/// Selects an IPC-only elevation launcher for Chameleon child rescue runs (`--chameleon --ram --elevate`).
///
/// Because a Chameleon child runs from an ephemeral temp directory without a sibling
/// `krait-elevate` binary, this probes candidate `kraitd` IPC endpoints first and NEVER
/// attempts to spawn `krait-elevate`. Returns `None` when `kraitd` is offline so the caller
/// can warn cleanly and continue with unprivileged RAM inspection.
#[must_use]
pub fn select_chameleon_ram_elevation(endpoints: &[String]) -> Option<Box<dyn ElevationLauncher>> {
    match IpcClient::call_first_available(endpoints, Duration::from_secs(2), &IpcRequest::Ping) {
        Ok((endpoint, IpcResponse::Pong { status })) if status.running => Some(Box::new(
            DaemonElevationLauncher::new(endpoint, Arc::new(UnavailableChameleonFallback)),
        )),
        _ => None,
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
