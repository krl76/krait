//! Opt-in local-first background guard daemon library for Krait.

pub mod daemon;
pub mod os_runtime;

pub use daemon::KraitDaemon;
