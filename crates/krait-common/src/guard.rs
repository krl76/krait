//! Shared Wave 3A opt-in background guard, timeline, GPU, Idle-Trap, tamper audit,
//! and 5-step atomic remediation DTOs.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::i18n::LocalizedText;
use crate::models::StartupEntry;
use crate::security::{EvidenceItem, RamRuleMatch, VerdictKind};

/// Operating profile controlling Idle-Trap sensitivity and background workload behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum SmartProfile {
    /// Balanced everyday protection (`120s` default idle threshold).
    #[default]
    Standard,
    /// Faster Idle-Trap sensitivity (`60s` idle threshold) when stepping away.
    AfkGuard,
    /// Pauses Idle-Trap alerts and optional background scans during gaming or presentations.
    FocusGame,
}

/// Lifecycle mode for the opt-in `kraitd` background guard.
///
/// Defaults strictly to [`DaemonMode::Off`] (0% background footprint on install).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum DaemonMode {
    /// No background daemon or OS service is installed or running.
    #[default]
    Off,
    /// Runs `kraitd` only for the current user session without installing a system service.
    Session,
    /// Installs and runs `kraitd` as an OS system service via one-shot elevation.
    SystemService,
}

/// Allowlisted OS service lifecycle action executed by `krait-elevate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ServiceAction {
    /// Install the fixed-identity Krait daemon service and start it.
    InstallAndStart,
    /// Stop and completely uninstall the fixed-identity Krait daemon service.
    StopAndUninstall,
}

/// Current runtime and installation state of `kraitd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub mode: DaemonMode,
    pub running: bool,
    pub service_installed: bool,
    pub pid: Option<u32>,
    pub profile: SmartProfile,
    pub ipc_endpoint: String,
    pub uptime_secs: u64,
}

/// Point-in-time telemetry for a single GPU adapter.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GpuMetrics {
    pub name: String,
    pub vendor: String,
    pub utilization_percent: Option<f32>,
    pub memory_used_bytes: Option<u64>,
    pub memory_total_bytes: Option<u64>,
    pub temperature_celsius: Option<i16>,
}

/// Top resource-consuming process recorded inside a [`TimelineSample`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TimelineProcessEntry {
    pub pid: u32,
    pub name: String,
    pub cpu_percent: f32,
    pub memory_bytes: u64,
    pub disk_write_bytes_per_sec: u64,
}

/// Single sample in the local 24-hour performance timeline ring buffer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TimelineSample {
    pub timestamp_unix_secs: i64,
    pub cpu_percent: f32,
    pub memory_used_bytes: u64,
    pub memory_total_bytes: u64,
    pub disk_write_bytes_per_sec: u64,
    pub gpu_utilization_percent: Option<f32>,
    pub user_idle_secs: u64,
    pub top_processes: Vec<TimelineProcessEntry>,
}

/// Contiguous high-load episode summarized for the "Why was my PC loud/slow?" timeline view.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TimelineSpike {
    pub start_unix_secs: i64,
    pub end_unix_secs: i64,
    pub peak_cpu_percent: f32,
    pub peak_gpu_percent: Option<f32>,
    pub peak_disk_write_bytes_per_sec: u64,
    pub primary_process_name: String,
    pub primary_pid: u32,
    pub during_idle: bool,
    pub summary: LocalizedText,
}

/// Forensic finding emitted when the Idle-Trap correlator observes stealth evasion on user input.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IdleTrapFinding {
    pub id: String,
    pub pid: u32,
    pub process_name: String,
    pub exe_path: Option<PathBuf>,
    pub cmdline: Vec<String>,
    pub parent_pid: Option<u32>,
    pub sha256: Option<String>,
    pub idle_secs_before_drop: u64,
    pub peak_cpu_percent: f32,
    pub peak_gpu_percent: Option<f32>,
    pub post_input_cpu_percent: f32,
    pub drop_percent: f32,
    pub drop_latency_secs: u64,
    pub ram_matches: Vec<RamRuleMatch>,
    pub detected_unix_secs: i64,
    pub score: u8,
    pub verdict: VerdictKind,
    pub evidence: Vec<EvidenceItem>,
}

/// Category of OS security tampering or evasion configuration detected by the system auditor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TamperKind {
    HostsHijack,
    DefenderExclusion,
    GatekeeperDisabled,
    SipDisabled,
    LdSoPreload,
}

/// Severity classification for a [`TamperFinding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TamperSeverity {
    Warning,
    Critical,
}

/// Single OS tampering or security weakening finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TamperFinding {
    pub id: String,
    pub kind: TamperKind,
    pub severity: TamperSeverity,
    pub target: String,
    pub repairable: bool,
    pub summary: LocalizedText,
    pub technical_detail: String,
}

/// Outcome of a targeted safe repair for a [`TamperFinding`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TamperRepairResult {
    pub finding_id: String,
    pub repaired: bool,
    pub detail: LocalizedText,
}

/// Canonical 5-step sequence enforced during atomic watchdog remediation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AtomicRemediationStep {
    FreezeTree,
    RemovePersistence,
    QuarantineBinaries,
    TerminateTree,
    AuditTampering,
}

/// Process target included in an [`AtomicRemediationPlan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AtomicRemediationTarget {
    pub pid: u32,
    pub name: String,
    pub exe_path: Option<PathBuf>,
}

/// Previewable plan describing every process, startup entry, and binary affected by atomic remediation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AtomicRemediationPlan {
    pub root_pid: u32,
    pub process_tree: Vec<AtomicRemediationTarget>,
    pub matching_startup_entries: Vec<StartupEntry>,
    pub binaries_to_quarantine: Vec<PathBuf>,
}

/// Execution report returned after running the 5-step atomic remediation pipeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AtomicRemediationReport {
    pub steps_executed: Vec<AtomicRemediationStep>,
    pub frozen_pids: Vec<u32>,
    pub disabled_startup_ids: Vec<String>,
    pub quarantined_ids: Vec<String>,
    pub terminated_pids: Vec<u32>,
    pub tamper_findings: Vec<TamperFinding>,
    pub warnings: Vec<LocalizedText>,
}

/// Persisted Wave 3A background guard and Idle-Trap preferences.
///
/// Enforces zero-background-by-default (`daemon_mode = DaemonMode::Off`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GuardSettings {
    pub daemon_mode: DaemonMode,
    pub active_profile: SmartProfile,
    pub idle_trap_enabled: bool,
    pub idle_threshold_secs: u64,
    pub idle_cpu_threshold: f32,
    pub idle_gpu_threshold: f32,
    pub focus_throttle_hogs: bool,
}

impl Default for GuardSettings {
    fn default() -> Self {
        Self {
            daemon_mode: DaemonMode::Off,
            active_profile: SmartProfile::Standard,
            idle_trap_enabled: true,
            idle_threshold_secs: 120,
            idle_cpu_threshold: 60.0,
            idle_gpu_threshold: 50.0,
            focus_throttle_hogs: false,
        }
    }
}
