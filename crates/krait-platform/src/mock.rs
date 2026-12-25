//! Deterministic configurable mock platform for downstream unit and UI tests.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use krait_common::elevation::{ElevatedRequest, ElevatedResponse};
use krait_common::error::{KraitError, KraitResult};
use krait_common::guard::{GpuMetrics, TamperFinding, TamperKind, TamperRepairResult};
use krait_common::i18n::LocalizedText;
use krait_common::models::{
    BatteryInfo, DriveInfo, ProcessControlAction, ProcessInfo, SleepBlocker, SmartHealth,
    StartupEntry,
};
use krait_common::privacy::{
    InstalledAppInfo, MediaUsageEntry, NetworkAuditFinding, NetworkConnection,
};
use krait_common::safety::{validate_cleanable_path, validate_controllable_process};
use krait_common::security::SignatureStatus;

use crate::PlatformBundle;
use crate::parsers::truncate_clipboard_transient;
use crate::shared::clamp_memory_limits;
use crate::traits::{
    AppInventoryBackend, ElevationLauncher, GpuBackend, HardwareBackend, IdleBackend,
    MemoryBackend, MemoryChunk, NetworkBackend, PermissionBackend, PrivacyBackend, ProcessBackend,
    SecretProtectionBackend, ServiceBackend, SignatureBackend, StartupBackend, TamperBackend,
    TrashBackend,
};

/// Recorded invocation log exposed by [`MockPlatform`].
#[derive(Debug, Clone, Default)]
pub struct MockState {
    pub processes: Vec<ProcessInfo>,
    pub startup_entries: Vec<StartupEntry>,
    pub drives: Vec<DriveInfo>,
    pub smart: Vec<SmartHealth>,
    pub smart_requires_elevation: bool,
    pub battery: Option<BatteryInfo>,
    pub sleep_blockers: Vec<SleepBlocker>,
    pub sleep_blockers_requires_elevation: bool,
    pub is_elevated: bool,
    pub macos_fda: Option<bool>,
    pub elevation_responses: VecDeque<ElevatedResponse>,
    pub elevation_error: Option<String>,
    pub signature_responses: HashMap<PathBuf, SignatureStatus>,
    pub default_signature_status: SignatureStatus,
    pub memory_chunks: HashMap<u32, Vec<MemoryChunk>>,
    pub memory_requires_elevation: bool,
    pub secret_xor_key: Option<u8>,
    pub applied_controls: Vec<(u32, String, ProcessControlAction)>,
    pub revealed_paths: Vec<PathBuf>,
    pub trashed_paths: Vec<PathBuf>,
    pub startup_updates: Vec<(String, bool)>,
    pub elevated_requests: Vec<ElevatedRequest>,
    pub verified_paths: Vec<PathBuf>,
    pub read_memory_pids: Vec<u32>,
    pub fda_settings_opened: bool,
    pub user_idle_secs: u64,
    pub gpus: Vec<GpuMetrics>,
    pub tamper_findings: Vec<TamperFinding>,
    pub tamper_repair_requires_elevation: bool,
    pub tamper_repairs: Vec<(TamperKind, String)>,
    pub service_installed: bool,
    pub service_running: bool,
    pub service_requires_elevation: bool,
    pub service_installed_binary: Option<PathBuf>,
    pub network_connections: Vec<NetworkConnection>,
    pub network_audit_findings: Vec<NetworkAuditFinding>,
    pub media_usage: Vec<MediaUsageEntry>,
    pub clipboard_text: Option<String>,
    pub installed_apps: Vec<InstalledAppInfo>,
}

/// Thread-safe configurable mock implementing all sixteen platform traits.
#[derive(Clone, Default)]
pub struct MockPlatform {
    state: Arc<Mutex<MockState>>,
}

impl MockPlatform {
    /// Creates an empty mock platform.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Mutates the internal mock state via closure `f`.
    pub fn configure<F>(&self, f: F)
    where
        F: FnOnce(&mut MockState),
    {
        if let Ok(mut guard) = self.state.lock() {
            f(&mut guard);
        }
    }

    /// Returns a cloned snapshot of the current mock state and recorded calls.
    #[must_use]
    pub fn snapshot(&self) -> MockState {
        self.state
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    /// Converts this mock into a [`PlatformBundle`].
    #[must_use]
    pub fn into_bundle(self) -> PlatformBundle {
        let arc = Arc::new(self);
        PlatformBundle {
            processes: arc.clone(),
            startup: arc.clone(),
            hardware: arc.clone(),
            trash: arc.clone(),
            permissions: arc.clone(),
            elevation: arc.clone(),
            signatures: arc.clone(),
            memory: arc.clone(),
            secrets: arc.clone(),
            idle: arc.clone(),
            gpu: arc.clone(),
            tamper: arc.clone(),
            service: arc.clone(),
            network: arc.clone(),
            privacy: arc.clone(),
            apps: arc,
        }
    }
}

impl ProcessBackend for MockPlatform {
    fn list_processes(&self) -> KraitResult<Vec<ProcessInfo>> {
        let guard = self
            .state
            .lock()
            .map_err(|_| KraitError::Io(std::io::Error::other("mock lock poisoned")))?;
        Ok(guard.processes.clone())
    }

    fn apply_control(&self, pid: u32, name: &str, action: ProcessControlAction) -> KraitResult<()> {
        validate_controllable_process(pid, name)?;
        let mut guard = self
            .state
            .lock()
            .map_err(|_| KraitError::Io(std::io::Error::other("mock lock poisoned")))?;
        guard.applied_controls.push((pid, name.to_string(), action));
        if let Some(proc_info) = guard.processes.iter_mut().find(|p| p.pid == pid) {
            match action {
                ProcessControlAction::Freeze => proc_info.is_frozen = true,
                ProcessControlAction::Unfreeze => proc_info.is_frozen = false,
                ProcessControlAction::EcoThrottle => proc_info.is_throttled = true,
                ProcessControlAction::RestoreNormal => proc_info.is_throttled = false,
                ProcessControlAction::Terminate => {}
            }
        }
        Ok(())
    }

    fn reveal_path(&self, path: &Path) -> KraitResult<()> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| KraitError::Io(std::io::Error::other("mock lock poisoned")))?;
        guard.revealed_paths.push(path.to_path_buf());
        Ok(())
    }
}

impl StartupBackend for MockPlatform {
    fn list_startup_entries(&self) -> KraitResult<Vec<StartupEntry>> {
        let guard = self
            .state
            .lock()
            .map_err(|_| KraitError::Io(std::io::Error::other("mock lock poisoned")))?;
        Ok(guard.startup_entries.clone())
    }

    fn set_startup_enabled(&self, entry: &StartupEntry, enabled: bool) -> KraitResult<String> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| KraitError::Io(std::io::Error::other("mock lock poisoned")))?;
        if entry.requires_elevation && !guard.is_elevated {
            return Err(KraitError::ElevationRequired {
                action: "set_startup_enabled".to_string(),
            });
        }
        let previous = guard
            .startup_entries
            .iter()
            .find(|e| e.id == entry.id)
            .map_or(entry.enabled, |e| e.enabled);
        if let Some(target) = guard.startup_entries.iter_mut().find(|e| e.id == entry.id) {
            target.enabled = enabled;
        }
        guard.startup_updates.push((entry.id.clone(), enabled));
        Ok(serde_json::json!({
            "kind": "mock",
            "id": entry.id,
            "previous_enabled": previous,
        })
        .to_string())
    }
}

impl HardwareBackend for MockPlatform {
    fn list_drives(&self) -> KraitResult<Vec<DriveInfo>> {
        let guard = self
            .state
            .lock()
            .map_err(|_| KraitError::Io(std::io::Error::other("mock lock poisoned")))?;
        Ok(guard.drives.clone())
    }

    fn query_smart(&self) -> KraitResult<Vec<SmartHealth>> {
        let guard = self
            .state
            .lock()
            .map_err(|_| KraitError::Io(std::io::Error::other("mock lock poisoned")))?;
        if guard.smart_requires_elevation && !guard.is_elevated {
            return Err(KraitError::ElevationRequired {
                action: "query_smart".to_string(),
            });
        }
        Ok(guard.smart.clone())
    }

    fn query_battery(&self) -> KraitResult<Option<BatteryInfo>> {
        let guard = self
            .state
            .lock()
            .map_err(|_| KraitError::Io(std::io::Error::other("mock lock poisoned")))?;
        Ok(guard.battery.clone())
    }

    fn query_sleep_blockers(&self) -> KraitResult<Vec<SleepBlocker>> {
        let guard = self
            .state
            .lock()
            .map_err(|_| KraitError::Io(std::io::Error::other("mock lock poisoned")))?;
        if guard.sleep_blockers_requires_elevation && !guard.is_elevated {
            return Err(KraitError::ElevationRequired {
                action: "query_sleep_blockers".to_string(),
            });
        }
        Ok(guard.sleep_blockers.clone())
    }
}

impl TrashBackend for MockPlatform {
    fn move_to_trash(&self, path: &Path) -> KraitResult<()> {
        validate_cleanable_path(path, &[])?;
        let mut guard = self
            .state
            .lock()
            .map_err(|_| KraitError::Io(std::io::Error::other("mock lock poisoned")))?;
        guard.trashed_paths.push(path.to_path_buf());
        Ok(())
    }
}

impl PermissionBackend for MockPlatform {
    fn is_elevated(&self) -> bool {
        self.state.lock().is_ok_and(|g| g.is_elevated)
    }

    fn has_macos_full_disk_access(&self) -> Option<bool> {
        self.state.lock().ok().and_then(|g| g.macos_fda)
    }

    fn open_macos_fda_settings(&self) -> KraitResult<()> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| KraitError::Io(std::io::Error::other("mock lock poisoned")))?;
        guard.fda_settings_opened = true;
        Ok(())
    }
}

impl ElevationLauncher for MockPlatform {
    fn run_elevated(&self, req: &ElevatedRequest) -> KraitResult<ElevatedResponse> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| KraitError::Io(std::io::Error::other("mock lock poisoned")))?;
        guard.elevated_requests.push(req.clone());
        if let Some(action) = guard.elevation_error.clone() {
            return Err(KraitError::ElevationRequired { action });
        }
        guard
            .elevation_responses
            .pop_front()
            .ok_or_else(|| KraitError::InvalidInput("no mock elevation response queued".into()))
    }
}

impl SignatureBackend for MockPlatform {
    fn verify_file_signature(&self, path: &Path) -> KraitResult<SignatureStatus> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| KraitError::Io(std::io::Error::other("mock lock poisoned")))?;
        guard.verified_paths.push(path.to_path_buf());
        Ok(guard
            .signature_responses
            .get(path)
            .cloned()
            .unwrap_or_else(|| guard.default_signature_status.clone()))
    }
}

impl MemoryBackend for MockPlatform {
    fn read_process_memory_regions(
        &self,
        pid: u32,
        max_region_bytes: usize,
        max_total_bytes: usize,
    ) -> KraitResult<Vec<MemoryChunk>> {
        let (max_region, max_total) = clamp_memory_limits(pid, max_region_bytes, max_total_bytes)?;
        let mut guard = self
            .state
            .lock()
            .map_err(|_| KraitError::Io(std::io::Error::other("mock lock poisoned")))?;
        guard.read_memory_pids.push(pid);
        if guard.memory_requires_elevation && !guard.is_elevated {
            return Err(KraitError::ElevationRequired {
                action: "read_process_memory".to_string(),
            });
        }
        if max_region == 0 || max_total == 0 {
            return Ok(Vec::new());
        }
        let mut remaining = max_total;
        let mut out = Vec::new();
        if let Some(chunks) = guard.memory_chunks.get(&pid) {
            for chunk in chunks {
                if remaining == 0 {
                    break;
                }
                let take = chunk.bytes.len().min(max_region).min(remaining);
                if take == 0 {
                    continue;
                }
                out.push(MemoryChunk {
                    base_address: chunk.base_address,
                    bytes: chunk.bytes.get(..take).unwrap_or(&[]).to_vec(),
                });
                remaining = remaining.saturating_sub(take);
            }
        }
        Ok(out)
    }
}

impl SecretProtectionBackend for MockPlatform {
    fn protect_secret(&self, plaintext: &[u8]) -> KraitResult<Vec<u8>> {
        let guard = self
            .state
            .lock()
            .map_err(|_| KraitError::Io(std::io::Error::other("mock lock poisoned")))?;
        Ok(match guard.secret_xor_key {
            Some(key) => plaintext.iter().map(|b| b ^ key).collect(),
            None => plaintext.to_vec(),
        })
    }

    fn unprotect_secret(&self, ciphertext: &[u8]) -> KraitResult<Vec<u8>> {
        let guard = self
            .state
            .lock()
            .map_err(|_| KraitError::Io(std::io::Error::other("mock lock poisoned")))?;
        Ok(match guard.secret_xor_key {
            Some(key) => ciphertext.iter().map(|b| b ^ key).collect(),
            None => ciphertext.to_vec(),
        })
    }
}

impl IdleBackend for MockPlatform {
    fn user_idle_secs(&self) -> KraitResult<u64> {
        let guard = self
            .state
            .lock()
            .map_err(|_| KraitError::Io(std::io::Error::other("mock lock poisoned")))?;
        Ok(guard.user_idle_secs)
    }
}

impl GpuBackend for MockPlatform {
    fn query_gpus(&self) -> KraitResult<Vec<GpuMetrics>> {
        let guard = self
            .state
            .lock()
            .map_err(|_| KraitError::Io(std::io::Error::other("mock lock poisoned")))?;
        Ok(guard.gpus.clone())
    }
}

impl TamperBackend for MockPlatform {
    fn audit_tampering(&self) -> KraitResult<Vec<TamperFinding>> {
        let guard = self
            .state
            .lock()
            .map_err(|_| KraitError::Io(std::io::Error::other("mock lock poisoned")))?;
        Ok(guard.tamper_findings.clone())
    }

    fn repair_tampering(&self, kind: TamperKind, target: &str) -> KraitResult<TamperRepairResult> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| KraitError::Io(std::io::Error::other("mock lock poisoned")))?;
        if guard.tamper_repair_requires_elevation && !guard.is_elevated {
            return Err(KraitError::ElevationRequired {
                action: "repair_tampering".to_string(),
            });
        }
        guard.tamper_repairs.push((kind, target.to_string()));

        let pos = guard
            .tamper_findings
            .iter()
            .position(|f| f.kind == kind && f.target == target);

        let Some(idx) = pos else {
            return Ok(TamperRepairResult {
                finding_id: target.to_string(),
                repaired: false,
                detail: LocalizedText::new("error.not_found").with_param("target", target),
            });
        };

        let Some(finding) = guard.tamper_findings.get(idx).cloned() else {
            return Ok(TamperRepairResult {
                finding_id: target.to_string(),
                repaired: false,
                detail: LocalizedText::new("error.not_found").with_param("target", target),
            });
        };
        if !finding.repairable {
            let detail = match kind {
                TamperKind::SipDisabled => LocalizedText::new("tamper.manual_sip_hint"),
                TamperKind::GatekeeperDisabled => {
                    LocalizedText::new("tamper.manual_gatekeeper_hint")
                }
                _ => LocalizedText::new("tamper.repair_manual_only"),
            };
            return Ok(TamperRepairResult {
                finding_id: finding.id,
                repaired: false,
                detail,
            });
        }

        guard.tamper_findings.remove(idx);
        let detail = match kind {
            TamperKind::HostsHijack => LocalizedText::new("tamper.repaired_hosts_line"),
            TamperKind::DefenderExclusion => {
                LocalizedText::new("tamper.repaired_defender_exclusion")
                    .with_param("target", target)
            }
            TamperKind::LdSoPreload => {
                LocalizedText::new("tamper.repaired_ld_so_preload").with_param("target", target)
            }
            TamperKind::SipDisabled => LocalizedText::new("tamper.manual_sip_hint"),
            TamperKind::GatekeeperDisabled => LocalizedText::new("tamper.manual_gatekeeper_hint"),
        };

        Ok(TamperRepairResult {
            finding_id: finding.id,
            repaired: true,
            detail,
        })
    }
}

impl ServiceBackend for MockPlatform {
    fn service_status(&self) -> KraitResult<(bool, bool)> {
        let guard = self
            .state
            .lock()
            .map_err(|_| KraitError::Io(std::io::Error::other("mock lock poisoned")))?;
        Ok((guard.service_installed, guard.service_running))
    }

    fn install_and_start_service(&self, daemon_binary: &Path) -> KraitResult<()> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| KraitError::Io(std::io::Error::other("mock lock poisoned")))?;
        if guard.service_requires_elevation && !guard.is_elevated {
            return Err(KraitError::ElevationRequired {
                action: "install_and_start_service".to_string(),
            });
        }
        guard.service_installed = true;
        guard.service_running = true;
        guard.service_installed_binary = Some(daemon_binary.to_path_buf());
        Ok(())
    }

    fn stop_and_uninstall_service(&self) -> KraitResult<()> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| KraitError::Io(std::io::Error::other("mock lock poisoned")))?;
        if guard.service_requires_elevation && !guard.is_elevated {
            return Err(KraitError::ElevationRequired {
                action: "stop_and_uninstall_service".to_string(),
            });
        }
        guard.service_installed = false;
        guard.service_running = false;
        guard.service_installed_binary = None;
        Ok(())
    }
}

impl NetworkBackend for MockPlatform {
    fn list_connections(&self) -> KraitResult<Vec<NetworkConnection>> {
        let guard = self
            .state
            .lock()
            .map_err(|_| KraitError::Io(std::io::Error::other("mock lock poisoned")))?;
        Ok(guard.network_connections.clone())
    }

    fn audit_network_config(&self) -> KraitResult<Vec<NetworkAuditFinding>> {
        let guard = self
            .state
            .lock()
            .map_err(|_| KraitError::Io(std::io::Error::other("mock lock poisoned")))?;
        Ok(guard.network_audit_findings.clone())
    }
}

impl PrivacyBackend for MockPlatform {
    fn list_media_usage(&self) -> KraitResult<Vec<MediaUsageEntry>> {
        let guard = self
            .state
            .lock()
            .map_err(|_| KraitError::Io(std::io::Error::other("mock lock poisoned")))?;
        Ok(guard.media_usage.clone())
    }

    fn read_clipboard_text_transient(&self) -> KraitResult<Option<String>> {
        let guard = self
            .state
            .lock()
            .map_err(|_| KraitError::Io(std::io::Error::other("mock lock poisoned")))?;
        Ok(guard
            .clipboard_text
            .as_deref()
            .and_then(truncate_clipboard_transient))
    }
}

impl AppInventoryBackend for MockPlatform {
    fn list_installed_apps(&self) -> KraitResult<Vec<InstalledAppInfo>> {
        let guard = self
            .state
            .lock()
            .map_err(|_| KraitError::Io(std::io::Error::other("mock lock poisoned")))?;
        Ok(guard.installed_apps.clone())
    }
}
