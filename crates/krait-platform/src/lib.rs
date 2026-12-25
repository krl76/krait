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
    AppInventoryBackend, ElevationLauncher, GpuBackend, HardwareBackend, IdleBackend,
    MemoryBackend, NetworkBackend, PermissionBackend, PrivacyBackend, ProcessBackend,
    SecretProtectionBackend, ServiceBackend, SignatureBackend, StartupBackend, TamperBackend,
    TrashBackend,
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
    pub idle: Arc<dyn IdleBackend>,
    pub gpu: Arc<dyn GpuBackend>,
    pub tamper: Arc<dyn TamperBackend>,
    pub service: Arc<dyn ServiceBackend>,
    pub network: Arc<dyn NetworkBackend>,
    pub privacy: Arc<dyn PrivacyBackend>,
    pub apps: Arc<dyn AppInventoryBackend>,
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
