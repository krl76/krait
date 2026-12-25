//! Cross-platform OS abstraction layer and isolated unsafe FFI adapters for Krait.

use std::sync::Arc;

pub mod mock;
pub mod parsers;
mod shared;
pub mod traits;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "windows")]
mod windows;

use crate::traits::{
    ElevationLauncher, HardwareBackend, MemoryBackend, PermissionBackend, ProcessBackend,
    SecretProtectionBackend, SignatureBackend, StartupBackend, TrashBackend,
};

/// Bundle of trait objects representing all OS backends required by Krait crates.
#[derive(Clone)]
pub struct PlatformBundle {
    pub processes: Arc<dyn ProcessBackend>,
    pub startup: Arc<dyn StartupBackend>,
    pub hardware: Arc<dyn HardwareBackend>,
    pub trash: Arc<dyn TrashBackend>,
    pub permissions: Arc<dyn PermissionBackend>,
    pub elevation: Arc<dyn ElevationLauncher>,
    pub signatures: Arc<dyn SignatureBackend>,
    pub memory: Arc<dyn MemoryBackend>,
    pub secrets: Arc<dyn SecretProtectionBackend>,
}

/// Constructs the native [`PlatformBundle`] for the host operating system.
#[must_use]
pub fn native_platform() -> PlatformBundle {
    #[cfg(target_os = "windows")]
    {
        windows::native_platform()
    }
    #[cfg(target_os = "macos")]
    {
        macos::native_platform()
    }
    #[cfg(target_os = "linux")]
    {
        linux::native_platform()
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        mock::MockPlatform::new().into_bundle()
    }
}
