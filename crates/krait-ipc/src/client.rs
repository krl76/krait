//! Local IPC client with bounded timeouts and transparent [`DaemonElevationLauncher`].

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use krait_common::elevation::{ElevatedRequest, ElevatedResponse};
use krait_common::error::{KraitError, KraitResult};
use krait_common::i18n::LocalizedText;
use krait_platform::traits::ElevationLauncher;

use crate::protocol::{
    IpcRequest, IpcResponse, decode_response, encode_request, read_frame, write_frame,
};
use crate::transport::{ConnectError, connect};

/// Default bounded connect/read/write timeout for IPC calls.
pub const DEFAULT_IPC_TIMEOUT: Duration = Duration::from_secs(5);

/// Synchronous client for calling `kraitd` over local ACL-protected IPC.
#[derive(Debug, Clone)]
pub struct IpcClient {
    endpoint: String,
    timeout: Duration,
}

impl IpcClient {
    /// Creates a new client targeting `endpoint` with [`DEFAULT_IPC_TIMEOUT`].
    #[must_use]
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            timeout: DEFAULT_IPC_TIMEOUT,
        }
    }

    /// Overrides the bounded connect/read/write timeout for this client.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sends one [`IpcRequest`] over the local endpoint and awaits its [`IpcResponse`].
    pub fn call(&self, req: &IpcRequest) -> KraitResult<IpcResponse> {
        let mut stream = connect(&self.endpoint, self.timeout).map_err(KraitError::from)?;
        self.exchange(&mut stream, req)
    }

    /// Probes `endpoints` in order (typically Session first, then SystemService),
    /// sending `req` to the first reachable daemon and returning `(endpoint_used, response)`.
    ///
    /// Advances to the next candidate ONLY when the previous endpoint is offline/unavailable;
    /// validation or permission errors fail closed immediately.
    pub fn call_first_available(
        endpoints: &[String],
        timeout: Duration,
        req: &IpcRequest,
    ) -> KraitResult<(String, IpcResponse)> {
        let mut last_unavailable: Option<std::io::Error> = None;
        for endpoint in endpoints {
            if endpoint.trim().is_empty() {
                continue;
            }
            let client = Self::new(endpoint.clone()).with_timeout(timeout);
            match connect(endpoint, timeout) {
                Ok(mut stream) => {
                    let resp = client.exchange(&mut stream, req)?;
                    return Ok((endpoint.clone(), resp));
                }
                Err(ConnectError::Unavailable(err)) => {
                    last_unavailable = Some(err);
                }
                Err(ConnectError::Other(err)) => return Err(err),
            }
        }
        Err(KraitError::Io(last_unavailable.unwrap_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "no local kraitd IPC endpoint is reachable",
            )
        })))
    }

    fn exchange(
        &self,
        stream: &mut crate::transport::LocalStream,
        req: &IpcRequest,
    ) -> KraitResult<IpcResponse> {
        let encoded = encode_request(req)?;
        write_frame(stream, &encoded)?;
        let resp_bytes = read_frame(stream)?;
        decode_response(&resp_bytes)
    }
}

/// Transparent [`ElevationLauncher`] that routes privileged requests to `kraitd` over
/// local IPC when reachable (probing candidate endpoints in order, e.g. Session then
/// SystemService) and falls back to `krait-elevate` ONLY when all configured daemon
/// endpoints are unavailable/offline.
pub struct DaemonElevationLauncher {
    ipc_endpoints: Vec<String>,
    fallback: Arc<dyn ElevationLauncher>,
}

impl DaemonElevationLauncher {
    /// Creates a launcher probing a single local IPC endpoint before falling back.
    #[must_use]
    pub fn new(ipc_endpoint: impl Into<String>, fallback: Arc<dyn ElevationLauncher>) -> Self {
        Self::with_endpoints(vec![ipc_endpoint.into()], fallback)
    }

    /// Creates a launcher probing `endpoints` in order (deduplicated) before falling back.
    #[must_use]
    pub fn with_endpoints(endpoints: Vec<String>, fallback: Arc<dyn ElevationLauncher>) -> Self {
        let mut deduped = Vec::new();
        for ep in endpoints {
            if !ep.trim().is_empty() && !deduped.contains(&ep) {
                deduped.push(ep);
            }
        }
        Self {
            ipc_endpoints: deduped,
            fallback,
        }
    }
}

impl ElevationLauncher for DaemonElevationLauncher {
    fn run_elevated(&self, req: &ElevatedRequest) -> KraitResult<ElevatedResponse> {
        let mut connected: Option<(IpcClient, crate::transport::LocalStream)> = None;
        for endpoint in &self.ipc_endpoints {
            let client = IpcClient::new(endpoint.clone());
            match connect(endpoint, client.timeout) {
                Ok(stream) => {
                    connected = Some((client, stream));
                    break;
                }
                Err(ConnectError::Unavailable(_)) => continue,
                Err(ConnectError::Other(err)) => return Err(err),
            }
        }

        let Some((client, mut stream)) = connected else {
            return self.fallback.run_elevated(req);
        };

        let ipc_req = IpcRequest::RunElevated {
            request: req.clone(),
        };
        match client.exchange(&mut stream, &ipc_req)? {
            IpcResponse::Elevated { response } => Ok(response),
            IpcResponse::Error { code, message } => Err(map_ipc_error(&code, message)),
            other => Err(KraitError::InvalidInput(format!(
                "unexpected IPC response to RunElevated: {other:?}"
            ))),
        }
    }
}

fn map_ipc_error(code: &str, message: String) -> KraitError {
    match code {
        "safety_violation" => KraitError::SafetyViolation {
            reason: LocalizedText::new("ipc.error.safety_violation").with_param("detail", message),
        },
        "elevation_required" => KraitError::ElevationRequired { action: message },
        "permission_denied" => KraitError::PermissionDenied {
            path: PathBuf::from(message),
            macos_fda_hint: false,
        },
        "not_found" => KraitError::NotFound(message),
        "store_error" => KraitError::Store(message),
        "io_error" => KraitError::Io(std::io::Error::other(message)),
        _ => KraitError::InvalidInput(message),
    }
}
