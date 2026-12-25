//! Shared Wave 3B NetWatch, network tampering audit, privacy & clipper guard,
//! and clean uninstaller (app leftovers) DTOs.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::guard::TamperSeverity;
use crate::i18n::LocalizedText;
use crate::models::StartupEntry;

/// Transport protocol for a live per-process network socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ConnectionProtocol {
    Tcp,
    Udp,
}

/// Lifecycle state of a live per-process network socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ConnectionState {
    Established,
    Listen,
    SynSent,
    TimeWait,
    CloseWait,
    Other,
}

/// Local-only risk classification attached to a [`NetworkConnection`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NetworkRiskKind {
    MiningPoolPort,
    MiningPoolHost,
    SuspiciousPort,
    ExposedListener,
}

/// Single live per-process TCP/UDP socket surfaced by NetWatch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkConnection {
    pub pid: u32,
    pub process_name: String,
    pub exe_path: Option<PathBuf>,
    pub protocol: ConnectionProtocol,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: Option<String>,
    pub remote_port: Option<u16>,
    pub state: ConnectionState,
    pub risk: Option<NetworkRiskKind>,
    pub risk_summary: Option<LocalizedText>,
}

/// Category of suspicious network configuration discovered by the network tampering audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NetworkAuditKind {
    SystemProxy,
    CustomDns,
    UserRootCa,
    ExposedListeningPort,
}

/// Single finding emitted by the Wave 3B network tampering audit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkAuditFinding {
    pub id: String,
    pub kind: NetworkAuditKind,
    pub severity: TamperSeverity,
    pub target: String,
    pub summary: LocalizedText,
    pub technical_detail: String,
}

/// Local media capture hardware monitored by the privacy dashboard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MediaDeviceKind {
    Camera,
    Microphone,
}

/// Point-in-time camera or microphone usage entry reported by the OS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaUsageEntry {
    pub device: MediaDeviceKind,
    pub pid: Option<u32>,
    pub app_name: String,
    pub exe_path: Option<PathBuf>,
    pub active: bool,
    pub detail: String,
}

/// Cryptocurrency address family recognized by the opt-in in-memory clipboard clipper guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CryptoAssetKind {
    Bitcoin,
    Ethereum,
    Solana,
    TronUsdt,
    Monero,
}

/// Alert emitted when the opt-in clipboard guard detects a rapid wallet address swap.
///
/// Structurally stores ONLY redacted prefix/suffix values (`original_redacted`,
/// `replaced_redacted`) — never full clipboard contents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipperAlert {
    pub id: String,
    pub asset: CryptoAssetKind,
    pub original_redacted: String,
    pub replaced_redacted: String,
    pub swap_latency_ms: u64,
    pub detected_unix_secs: i64,
    pub summary: LocalizedText,
}

/// Alert emitted when the opt-in sensitive folder watcher observes a filesystem event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SensitiveFolderAlert {
    pub id: String,
    pub watched_root: PathBuf,
    pub touched_path: PathBuf,
    pub event_kind: String,
    pub detected_unix_secs: i64,
    pub summary: LocalizedText,
}

/// Persisted Wave 3B privacy watcher settings.
///
/// Strictly opt-in by default: both `clipper_guard_enabled` and
/// `sensitive_folder_watch_enabled` default to `false` with no watched folders.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacySettings {
    pub clipper_guard_enabled: bool,
    pub sensitive_folder_watch_enabled: bool,
    pub watched_folders: Vec<PathBuf>,
}

#[allow(clippy::derivable_impls)]
impl Default for PrivacySettings {
    fn default() -> Self {
        Self {
            clipper_guard_enabled: false,
            sensitive_folder_watch_enabled: false,
            watched_folders: Vec::new(),
        }
    }
}

/// Normalized metadata for an installed application discovered from the OS inventory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledAppInfo {
    pub id: String,
    pub display_name: String,
    pub publisher: Option<String>,
    pub install_location: Option<PathBuf>,
    pub bundle_id: Option<String>,
}

/// Classification of a clean-uninstaller leftover or per-app footprint artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LeftoverKind {
    OrphanedAppData,
    AppCache,
    AppConfig,
    AppStartupEntry,
}

/// Single previewable leftover folder or app-associated footprint item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeftoverItem {
    pub id: String,
    pub app_name: String,
    pub kind: LeftoverKind,
    pub path: PathBuf,
    pub size_bytes: u64,
    pub orphaned: bool,
    pub summary: LocalizedText,
}

/// Dry-run preview report of installed apps and orphaned user app-data leftovers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeftoverScanReport {
    pub installed_apps: Vec<InstalledAppInfo>,
    pub orphaned_items: Vec<LeftoverItem>,
    pub total_orphaned_bytes: u64,
    pub scanned_roots: Vec<PathBuf>,
    pub warnings: Vec<LocalizedText>,
}

/// Dry-run preview of all user data folders and startup entries belonging to a single app.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppFootprintReport {
    pub app: InstalledAppInfo,
    pub data_items: Vec<LeftoverItem>,
    pub startup_entries: Vec<StartupEntry>,
    pub total_bytes: u64,
}
