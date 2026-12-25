//! Local ACL-protected IPC server loop for `kraitd`.

use std::io::{Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use krait_common::error::KraitResult;

use crate::protocol::{
    IpcRequest, IpcResponse, decode_request, encode_response, read_frame, write_frame,
};
use crate::transport::{AllowedPeer, LocalListener};

/// Bounded per-connection read/write timeout on the server side so a stalled client
/// cannot wedge the daemon accept loop.
const SERVER_IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Request handler implemented by `kraitd` or tests.
pub trait IpcHandler: Send + Sync {
    /// Handles a single decoded [`IpcRequest`] and produces an [`IpcResponse`].
    fn handle(&self, req: IpcRequest) -> IpcResponse;
}

/// Bound local IPC server listening on an ACL-protected endpoint.
pub struct IpcServer {
    endpoint: String,
    listener: LocalListener,
}

impl IpcServer {
    /// Binds a new ACL-protected local IPC endpoint allowing only the current user
    /// (`SYSTEM`/Administrators/Owner on Windows; `euid`/`root` on Unix).
    pub fn bind(endpoint: &str) -> KraitResult<Self> {
        Self::bind_with_allowed_peer(endpoint, None)
    }

    /// Binds a new ACL-protected local IPC endpoint, optionally authorizing a single
    /// additional installing user (`AllowedPeer`) for `DaemonMode::SystemService`.
    pub fn bind_with_allowed_peer(
        endpoint: &str,
        allowed_peer: Option<AllowedPeer>,
    ) -> KraitResult<Self> {
        let listener = LocalListener::bind_with_allowed_peer(endpoint, allowed_peer)?;
        Ok(Self {
            endpoint: endpoint.to_string(),
            listener,
        })
    }

    /// Returns the bound endpoint identifier.
    #[must_use]
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Serves incoming IPC requests until `shutdown` is set or a `Shutdown` request succeeds.
    ///
    /// Uses bounded accept/read/write timeouts so shutdown is observed promptly without hanging,
    /// and cleans up the Unix socket file automatically when the server exits/drops.
    pub fn serve_until_shutdown(
        mut self,
        handler: Arc<dyn IpcHandler>,
        shutdown: Arc<AtomicBool>,
    ) -> KraitResult<()> {
        while !shutdown.load(Ordering::Acquire) {
            let handler_ref = Arc::clone(&handler);
            let shutdown_ref = Arc::clone(&shutdown);
            self.listener
                .accept_and_handle(&shutdown, SERVER_IO_TIMEOUT, move |stream| {
                    handle_connection(stream, &*handler_ref, &shutdown_ref);
                })?;
        }
        Ok(())
    }
}

fn handle_connection<S: Read + Write>(
    stream: &mut S,
    handler: &dyn IpcHandler,
    shutdown: &AtomicBool,
) {
    let payload = match read_frame(stream) {
        Ok(bytes) => bytes,
        Err(err) => {
            let resp = IpcResponse::Error {
                code: "invalid_frame".to_string(),
                message: err.to_string(),
            };
            if let Ok(encoded) = encode_response(&resp) {
                let _ = write_frame(stream, &encoded);
            }
            return;
        }
    };

    let request = match decode_request(&payload) {
        Ok(req) => req,
        Err(err) => {
            let resp = IpcResponse::Error {
                code: "invalid_request".to_string(),
                message: err.to_string(),
            };
            if let Ok(encoded) = encode_response(&resp) {
                let _ = write_frame(stream, &encoded);
            }
            return;
        }
    };

    let is_shutdown = matches!(request, IpcRequest::Shutdown);
    let response = handler.handle(request);
    let shutdown_accepted = is_shutdown && !matches!(response, IpcResponse::Error { .. });

    if let Ok(encoded) = encode_response(&response) {
        let _ = write_frame(stream, &encoded);
    }

    if shutdown_accepted {
        shutdown.store(true, Ordering::Release);
    }
}
