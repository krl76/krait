//! ACL-protected local IPC transport, framed JSON-RPC protocol, server, client,
//! and transparent [`client::DaemonElevationLauncher`] for Krait's opt-in `kraitd` daemon.

pub mod client;
pub mod protocol;
pub mod server;
pub mod transport;
