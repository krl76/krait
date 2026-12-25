//! Typed errors for Krait libraries.

use std::path::PathBuf;

use thiserror::Error;

use crate::i18n::LocalizedText;

/// Unified error type returned across Krait core crates.
#[derive(Debug, Error)]
pub enum KraitError {
    /// Operation was blocked by a built-in safety invariant.
    #[error("safety violation: {reason}")]
    SafetyViolation { reason: LocalizedText },
    /// Operation requires administrator or root elevation.
    #[error("elevation required for action: {action}")]
    ElevationRequired { action: String },
    /// OS denied access to a path, optionally hinting at macOS Full Disk Access.
    #[error("permission denied for path: {}", path.display())]
    PermissionDenied { path: PathBuf, macos_fda_hint: bool },
    /// Requested resource was not found.
    #[error("not found: {0}")]
    NotFound(String),
    /// Filesystem or OS I/O failure.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    /// Local SQLite store failure.
    #[error("store error: {0}")]
    Store(String),
    /// Caller supplied malformed or unsupported input.
    #[error("invalid input: {0}")]
    InvalidInput(String),
}

/// Convenience result alias using [`KraitError`].
pub type KraitResult<T> = Result<T, KraitError>;
