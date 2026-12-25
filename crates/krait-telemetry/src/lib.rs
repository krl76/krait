//! Live process telemetry, sustained resource hog detection, 24h performance timeline,
//! Idle-Trap stealth miner correlation, NetWatch connection risk correlation,
//! opt-in Privacy/Clipper/Sensitive-Folder guard, and hardware health aggregation for Krait.

pub mod hardware;
pub mod idle_trap;
pub mod netwatch;
pub mod privacy_guard;
pub mod processes;
pub mod timeline;
