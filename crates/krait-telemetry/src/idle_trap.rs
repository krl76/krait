//! Idle-Trap behavioral stealth cryptominer correlator.
//!
//! Tracks sustained high CPU/GPU usage while the user is idle, captures a single
//! bounded forensic snapshot (including optional RAM YARA-X matches) while the process
//! is still active in idle, disarms naturally when a legitimate job finishes during idle,
//! and emits explainable [`IdleTrapFinding`] alerts when an armed process drops load
//! abruptly (`> 70%`) or vanishes within `<= 6s` of user input resuming.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use krait_common::guard::{GuardSettings, IdleTrapFinding, SmartProfile};
use krait_common::i18n::LocalizedText;
use krait_common::models::ProcessInfo;
use krait_common::safety::validate_controllable_process;
use krait_common::security::{DetectionLayer, EvidenceItem, RamRuleMatch, ThreatVerdict};
use sha2::{Digest, Sha256};

const AFK_GUARD_IDLE_THRESHOLD_SECS: u64 = 60;
const MIN_ARM_OBSERVATIONS: u32 = 2;
const MIN_ARM_SPAN_SECS: i64 = 10;
const GPU_ASSIST_MIN_CPU_PERCENT: f32 = 10.0;
const ACTIVE_INPUT_IDLE_SECS: u64 = 5;
const EVASION_MAX_LATENCY_SECS: i64 = 6;
const IDLE_DISARM_RATIO: f32 = 0.50;
const EVASION_POST_CPU_RATIO: f32 = 0.30;
const MAX_EXE_HASH_BYTES: u64 = 64 * 1024 * 1024;
const HASH_READ_CHUNK_BYTES: usize = 64 * 1024;
const MAX_TRACKED_CANDIDATES: usize = 256;
const STALE_CANDIDATE_EXPIRY_SECS: i64 = 300;

const IDLE_TRAP_PRIMARY_WEIGHT: i16 = 65;
const IDLE_TRAP_SECONDARY_GPU_WEIGHT: i16 = 15;
const IDLE_TRAP_UNTRUSTED_PATH_WEIGHT: i16 = 15;

/// Single point-in-time observation fed into [`IdleTrapCorrelator::observe`].
#[derive(Debug, Clone, PartialEq)]
pub struct IdleObservation {
    pub now_unix_secs: i64,
    pub user_idle_secs: u64,
    pub gpu_utilization_percent: Option<f32>,
    pub processes: Vec<ProcessInfo>,
}

#[derive(Debug, Clone)]
struct ForensicSnapshot {
    exe_path: Option<PathBuf>,
    cmdline: Vec<String>,
    parent_pid: Option<u32>,
    sha256: Option<String>,
    ram_matches: Vec<RamRuleMatch>,
}

#[derive(Debug, Clone)]
struct Candidate {
    pid: u32,
    process_name: String,
    exe_path: Option<PathBuf>,
    parent_pid: Option<u32>,
    first_seen_unix_secs: i64,
    last_idle_seen_unix_secs: i64,
    last_idle_secs: u64,
    observations: u32,
    peak_cpu_percent: f32,
    peak_gpu_percent: Option<f32>,
    triggered_by_gpu: bool,
    armed: bool,
    forensic: Option<ForensicSnapshot>,
}

/// Stateful behavioral state machine correlating idle load spikes with abrupt input evasion.
#[derive(Debug, Clone)]
pub struct IdleTrapCorrelator {
    settings: GuardSettings,
    candidates: HashMap<u32, Candidate>,
}

impl IdleTrapCorrelator {
    /// Creates a new correlator configured with `settings`.
    #[must_use]
    pub fn new(settings: GuardSettings) -> Self {
        Self {
            settings,
            candidates: HashMap::new(),
        }
    }

    /// Replaces the active [`GuardSettings`]. Clears tracked candidates if Idle-Trap is disabled
    /// or [`SmartProfile::FocusGame`] is active.
    pub fn update_settings(&mut self, settings: GuardSettings) {
        self.settings = settings;
        if !self.is_active() {
            self.candidates.clear();
        }
    }

    /// Returns the active idle duration threshold in seconds for the current [`SmartProfile`].
    ///
    /// Uses `60s` for [`SmartProfile::AfkGuard`] and `settings.idle_threshold_secs` otherwise.
    #[must_use]
    pub const fn effective_idle_threshold_secs(&self) -> u64 {
        match self.settings.active_profile {
            SmartProfile::AfkGuard => AFK_GUARD_IDLE_THRESHOLD_SECS,
            SmartProfile::Standard | SmartProfile::FocusGame => self.settings.idle_threshold_secs,
        }
    }

    /// Advances the Idle-Trap state machine with a new observation and returns any newly
    /// emitted [`IdleTrapFinding`] alerts.
    ///
    /// `inspect_ram` is invoked at most once per candidate at the moment it arms while idle.
    pub fn observe<F>(&mut self, obs: &IdleObservation, mut inspect_ram: F) -> Vec<IdleTrapFinding>
    where
        F: FnMut(&ProcessInfo) -> Vec<RamRuleMatch>,
    {
        if !self.is_active() {
            self.candidates.clear();
            return Vec::new();
        }

        self.prune_stale(obs.now_unix_secs);

        let sys_gpu = sanitize_optional_percent(obs.gpu_utilization_percent);
        let live_by_pid = index_live_processes(&obs.processes);

        if obs.user_idle_secs >= self.effective_idle_threshold_secs() {
            self.observe_idle(obs, sys_gpu, &live_by_pid, &mut inspect_ram);
            return Vec::new();
        }

        if obs.user_idle_secs < ACTIVE_INPUT_IDLE_SECS {
            return self.observe_active_input(obs, sys_gpu, &live_by_pid);
        }

        // Between active input (<5s) and idle threshold: drop unarmed candidates and expire
        // armed candidates whose evasion latency window has elapsed.
        self.candidates.retain(|_, cand| {
            cand.armed
                && obs
                    .now_unix_secs
                    .checked_sub(cand.last_idle_seen_unix_secs)
                    .is_some_and(|delta| (0..=EVASION_MAX_LATENCY_SECS).contains(&delta))
        });

        Vec::new()
    }

    /// Returns `true` when Idle-Trap monitoring is enabled and not suppressed by `FocusGame`.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.settings.idle_trap_enabled
            && !matches!(self.settings.active_profile, SmartProfile::FocusGame)
    }

    fn cpu_threshold(&self) -> f32 {
        let raw = self.settings.idle_cpu_threshold;
        if raw.is_finite() {
            raw.clamp(1.0, 100.0)
        } else {
            GuardSettings::default().idle_cpu_threshold
        }
    }

    fn gpu_threshold(&self) -> f32 {
        let raw = self.settings.idle_gpu_threshold;
        if raw.is_finite() {
            raw.clamp(1.0, 100.0)
        } else {
            GuardSettings::default().idle_gpu_threshold
        }
    }

    fn observe_idle<F>(
        &mut self,
        obs: &IdleObservation,
        sys_gpu: Option<f32>,
        live_by_pid: &HashMap<u32, &ProcessInfo>,
        inspect_ram: &mut F,
    ) where
        F: FnMut(&ProcessInfo) -> Vec<RamRuleMatch>,
    {
        let cpu_threshold = self.cpu_threshold();
        let gpu_threshold = self.gpu_threshold();
        let gpu_high = sys_gpu.is_some_and(|g| g >= gpu_threshold);

        let mut to_remove: Vec<u32> = Vec::new();

        for (&pid, cand) in &mut self.candidates {
            let Some(&proc_info) = live_by_pid.get(&pid) else {
                // Process exited naturally while the user was still idle -> disarm.
                to_remove.push(pid);
                continue;
            };

            if proc_info.is_protected
                || validate_controllable_process(proc_info.pid, &proc_info.name).is_err()
                || !matches_candidate_identity(cand, proc_info)
            {
                to_remove.push(pid);
                continue;
            }

            let cpu = sanitize_non_negative_f32(proc_info.cpu_percent);
            let cpu_still_hot = cpu >= cpu_threshold;
            let gpu_still_hot = gpu_high && cpu >= GPU_ASSIST_MIN_CPU_PERCENT;

            if cand.armed {
                let gpu_only_candidate =
                    cand.triggered_by_gpu && cand.peak_cpu_percent < cpu_threshold;
                let dropped_in_idle = if gpu_only_candidate {
                    match (cand.peak_gpu_percent, sys_gpu) {
                        (Some(peak_g), Some(curr_g)) => curr_g <= peak_g * IDLE_DISARM_RATIO,
                        (Some(_), None) => true,
                        _ => {
                            cand.peak_cpu_percent > 0.0
                                && cpu <= cand.peak_cpu_percent * IDLE_DISARM_RATIO
                        }
                    }
                } else {
                    cand.peak_cpu_percent > 0.0 && cpu <= cand.peak_cpu_percent * IDLE_DISARM_RATIO
                };

                if dropped_in_idle {
                    // Normal scheduled job finished on its own while still idle -> disarm.
                    to_remove.push(pid);
                    continue;
                }
            } else if !cpu_still_hot && !gpu_still_hot {
                // Unarmed transient spike dropped before arming -> clear.
                to_remove.push(pid);
                continue;
            }

            cand.observations = cand.observations.saturating_add(1);
            cand.last_idle_seen_unix_secs = obs.now_unix_secs;
            cand.last_idle_secs = obs.user_idle_secs;
            cand.peak_cpu_percent = cand.peak_cpu_percent.max(cpu);
            if let Some(g) = sys_gpu {
                cand.peak_gpu_percent = Some(cand.peak_gpu_percent.map_or(g, |prev| prev.max(g)));
            }
            if gpu_still_hot {
                cand.triggered_by_gpu = true;
            }
            if cand.exe_path.is_none() && proc_info.exe_path.is_some() {
                cand.exe_path.clone_from(&proc_info.exe_path);
            }
            if cand.parent_pid.is_none() && proc_info.parent_pid.is_some() {
                cand.parent_pid = proc_info.parent_pid;
            }

            let span_secs = obs.now_unix_secs.saturating_sub(cand.first_seen_unix_secs);
            if !cand.armed
                && cand.observations >= MIN_ARM_OBSERVATIONS
                && span_secs >= MIN_ARM_SPAN_SECS
            {
                let sha256 = proc_info.exe_path.as_deref().and_then(hash_file_bounded);
                let ram_matches = inspect_ram(proc_info);
                cand.armed = true;
                cand.forensic = Some(ForensicSnapshot {
                    exe_path: proc_info.exe_path.clone(),
                    cmdline: Vec::new(),
                    parent_pid: proc_info.parent_pid,
                    sha256,
                    ram_matches,
                });
            }
        }

        for pid in to_remove {
            self.candidates.remove(&pid);
        }

        for (&pid, &proc_info) in live_by_pid {
            if self.candidates.contains_key(&pid) {
                continue;
            }
            if proc_info.is_protected
                || validate_controllable_process(proc_info.pid, &proc_info.name).is_err()
            {
                continue;
            }

            let cpu = sanitize_non_negative_f32(proc_info.cpu_percent);
            let cpu_high = cpu >= cpu_threshold;
            let gpu_candidate = gpu_high && cpu >= GPU_ASSIST_MIN_CPU_PERCENT;
            if !cpu_high && !gpu_candidate {
                continue;
            }

            self.candidates.insert(
                pid,
                Candidate {
                    pid,
                    process_name: proc_info.name.clone(),
                    exe_path: proc_info.exe_path.clone(),
                    parent_pid: proc_info.parent_pid,
                    first_seen_unix_secs: obs.now_unix_secs,
                    last_idle_seen_unix_secs: obs.now_unix_secs,
                    last_idle_secs: obs.user_idle_secs,
                    observations: 1,
                    peak_cpu_percent: cpu,
                    peak_gpu_percent: sys_gpu,
                    triggered_by_gpu: gpu_candidate,
                    armed: false,
                    forensic: None,
                },
            );
        }

        self.enforce_candidate_cap();
    }

    fn observe_active_input(
        &mut self,
        obs: &IdleObservation,
        sys_gpu: Option<f32>,
        live_by_pid: &HashMap<u32, &ProcessInfo>,
    ) -> Vec<IdleTrapFinding> {
        let cpu_threshold = self.cpu_threshold();
        let gpu_threshold = self.gpu_threshold();

        let mut findings: Vec<IdleTrapFinding> = Vec::new();
        let mut to_remove: Vec<u32> = Vec::new();

        for (&pid, cand) in &self.candidates {
            if !cand.armed {
                to_remove.push(pid);
                continue;
            }

            let Some(latency_i64) = obs.now_unix_secs.checked_sub(cand.last_idle_seen_unix_secs)
            else {
                to_remove.push(pid);
                continue;
            };
            if !(0..=EVASION_MAX_LATENCY_SECS).contains(&latency_i64) {
                to_remove.push(pid);
                continue;
            }

            let latency_secs = u64::try_from(latency_i64).unwrap_or(0);
            let live_proc = live_by_pid
                .get(&pid)
                .copied()
                .filter(|proc_info| matches_candidate_identity(cand, proc_info));
            let vanished = live_proc.is_none();
            let post_cpu = live_proc.map_or(0.0, |p| sanitize_non_negative_f32(p.cpu_percent));

            let cpu_qualified = cand.peak_cpu_percent >= cpu_threshold;
            let cpu_evaded = !vanished
                && cpu_qualified
                && cand.peak_cpu_percent > 0.0
                && post_cpu <= cand.peak_cpu_percent * EVASION_POST_CPU_RATIO;

            let gpu_drop_percent = match (cand.peak_gpu_percent, sys_gpu) {
                (Some(peak_g), Some(curr_g)) if peak_g > 0.0 => {
                    (((peak_g - curr_g) / peak_g) * 100.0).clamp(0.0, 100.0)
                }
                _ => 0.0,
            };
            let gpu_evaded = !vanished
                && cand.triggered_by_gpu
                && cand.peak_gpu_percent.is_some_and(|peak_g| {
                    peak_g >= gpu_threshold
                        && sys_gpu.is_some_and(|curr_g| curr_g <= peak_g * EVASION_POST_CPU_RATIO)
                });

            if !vanished && !cpu_evaded && !gpu_evaded {
                continue;
            }

            let cpu_drop_percent = if vanished {
                100.0
            } else if cand.peak_cpu_percent > 0.0 {
                (((cand.peak_cpu_percent - post_cpu) / cand.peak_cpu_percent) * 100.0)
                    .clamp(0.0, 100.0)
            } else {
                0.0
            };
            let drop_percent = if vanished {
                100.0
            } else if cpu_evaded {
                cpu_drop_percent
            } else {
                gpu_drop_percent
            };

            findings.push(build_finding(
                cand,
                obs.now_unix_secs,
                post_cpu,
                drop_percent,
                cpu_drop_percent,
                latency_secs,
                cpu_threshold,
                cpu_evaded,
                gpu_evaded,
                vanished,
            ));
            to_remove.push(pid);
        }

        for pid in to_remove {
            self.candidates.remove(&pid);
        }

        findings.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then_with(|| b.peak_cpu_percent.total_cmp(&a.peak_cpu_percent))
                .then_with(|| a.pid.cmp(&b.pid))
        });

        findings
    }

    fn prune_stale(&mut self, now_unix_secs: i64) {
        self.candidates.retain(|_, cand| {
            now_unix_secs
                .checked_sub(cand.last_idle_seen_unix_secs)
                .is_some_and(|age| (0..=STALE_CANDIDATE_EXPIRY_SECS).contains(&age))
        });
    }

    fn enforce_candidate_cap(&mut self) {
        if self.candidates.len() <= MAX_TRACKED_CANDIDATES {
            return;
        }
        let excess = self.candidates.len().saturating_sub(MAX_TRACKED_CANDIDATES);
        let mut victims: Vec<(u32, bool, i64, f32)> = self
            .candidates
            .values()
            .map(|c| {
                (
                    c.pid,
                    c.armed,
                    c.last_idle_seen_unix_secs,
                    c.peak_cpu_percent,
                )
            })
            .collect();
        // Evict unarmed candidates first, then oldest, then lowest peak CPU.
        victims.sort_by(|a, b| {
            a.1.cmp(&b.1)
                .then_with(|| a.2.cmp(&b.2))
                .then_with(|| a.3.total_cmp(&b.3))
                .then_with(|| a.0.cmp(&b.0))
        });
        for (pid, _, _, _) in victims.into_iter().take(excess) {
            self.candidates.remove(&pid);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_finding(
    cand: &Candidate,
    detected_unix_secs: i64,
    post_input_cpu_percent: f32,
    drop_percent: f32,
    cpu_drop_percent: f32,
    drop_latency_secs: u64,
    cpu_threshold: f32,
    cpu_evaded: bool,
    gpu_evaded: bool,
    vanished: bool,
) -> IdleTrapFinding {
    let forensic = cand.forensic.as_ref();
    let exe_path = forensic
        .and_then(|f| f.exe_path.clone())
        .or_else(|| cand.exe_path.clone());
    let cmdline = forensic.map_or_else(Vec::new, |f| f.cmdline.clone());
    let parent_pid = forensic.and_then(|f| f.parent_pid).or(cand.parent_pid);
    let sha256 = forensic.and_then(|f| f.sha256.clone());
    let ram_matches = forensic.map_or_else(Vec::new, |f| f.ram_matches.clone());

    let mut evidence: Vec<EvidenceItem> = Vec::new();
    let emit_gpu_evidence =
        cand.peak_gpu_percent.is_some() && (gpu_evaded || (vanished && cand.triggered_by_gpu));
    let emit_cpu_evidence =
        cpu_evaded || (vanished && (cand.peak_cpu_percent >= cpu_threshold || !emit_gpu_evidence));

    if emit_cpu_evidence {
        evidence.push(EvidenceItem {
            layer: DetectionLayer::IdleTrap,
            weight: IDLE_TRAP_PRIMARY_WEIGHT,
            summary: LocalizedText::new("evidence.idle_trap_evasion")
                .with_param("peak_cpu", format!("{:.1}", cand.peak_cpu_percent))
                .with_param("idle_secs", cand.last_idle_secs.to_string())
                .with_param("drop_percent", format!("{cpu_drop_percent:.1}"))
                .with_param("latency_secs", drop_latency_secs.to_string()),
            technical_detail: format!(
                "pid={} name={} peak_cpu={:.1}% post_cpu={:.1}% drop={:.1}% latency={}s vanished={}",
                cand.pid,
                cand.process_name,
                cand.peak_cpu_percent,
                post_input_cpu_percent,
                cpu_drop_percent,
                drop_latency_secs,
                vanished
            ),
        });
    }

    if emit_gpu_evidence && let Some(peak_gpu) = cand.peak_gpu_percent {
        let weight = if emit_cpu_evidence {
            IDLE_TRAP_SECONDARY_GPU_WEIGHT
        } else {
            IDLE_TRAP_PRIMARY_WEIGHT
        };
        evidence.push(EvidenceItem {
            layer: DetectionLayer::IdleTrap,
            weight,
            summary: LocalizedText::new("evidence.idle_trap_gpu_evasion")
                .with_param("peak_gpu", format!("{peak_gpu:.1}"))
                .with_param("idle_secs", cand.last_idle_secs.to_string()),
            technical_detail: format!(
                "pid={} name={} peak_gpu={:.1}% idle_secs={} latency={}s vanished={}",
                cand.pid,
                cand.process_name,
                peak_gpu,
                cand.last_idle_secs,
                drop_latency_secs,
                vanished
            ),
        });
    }

    for ram_match in &ram_matches {
        let addr_hex = format!("0x{:x}", ram_match.region_address);
        evidence.push(EvidenceItem {
            layer: DetectionLayer::ProcessRam,
            weight: ram_match.severity_weight,
            summary: LocalizedText::new("evidence.idle_trap_ram_match")
                .with_param("rule", &ram_match.rule_name)
                .with_param("address", &addr_hex),
            technical_detail: format!(
                "rule={} address={} size={}",
                ram_match.rule_name, addr_hex, ram_match.region_size
            ),
        });
    }

    if let Some(ref path) = exe_path
        && is_temp_or_downloads_path(path)
    {
        let display_path = path.display().to_string();
        evidence.push(EvidenceItem {
            layer: DetectionLayer::IdleTrap,
            weight: IDLE_TRAP_UNTRUSTED_PATH_WEIGHT,
            summary: LocalizedText::new("evidence.idle_trap_untrusted_path")
                .with_param("path", &display_path),
            technical_detail: format!("untrusted_idle_path={display_path}"),
        });
    }

    let (score, verdict) = ThreatVerdict::compute_score_and_verdict(&evidence, false);
    let id = deterministic_finding_id(
        detected_unix_secs,
        cand.pid,
        &cand.process_name,
        exe_path.as_deref(),
        cand.peak_cpu_percent,
    );

    IdleTrapFinding {
        id,
        pid: cand.pid,
        process_name: cand.process_name.clone(),
        exe_path,
        cmdline,
        parent_pid,
        sha256,
        idle_secs_before_drop: cand.last_idle_secs,
        peak_cpu_percent: cand.peak_cpu_percent,
        peak_gpu_percent: cand.peak_gpu_percent,
        post_input_cpu_percent,
        drop_percent,
        drop_latency_secs,
        ram_matches,
        detected_unix_secs,
        score,
        verdict,
        evidence,
    }
}

fn deterministic_finding_id(
    detected_unix_secs: i64,
    pid: u32,
    process_name: &str,
    exe_path: Option<&Path>,
    peak_cpu_percent: f32,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(detected_unix_secs.to_le_bytes());
    hasher.update(pid.to_le_bytes());
    hasher.update(process_name.as_bytes());
    hasher.update(b"\0");
    if let Some(path) = exe_path {
        hasher.update(path.to_string_lossy().as_bytes());
    }
    hasher.update(peak_cpu_percent.to_bits().to_le_bytes());
    let digest = hex::encode(hasher.finalize());
    let short = digest.get(..12).unwrap_or(&digest);
    format!("idle-{detected_unix_secs}-{pid}-{short}")
}

fn hash_file_bounded(path: &Path) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_EXE_HASH_BYTES {
        return None;
    }

    let file = File::open(path).ok()?;
    let mut reader = file.take(MAX_EXE_HASH_BYTES.saturating_add(1));
    let mut hasher = Sha256::new();
    let mut buf = vec![0_u8; HASH_READ_CHUNK_BYTES];
    let mut total_read = 0_u64;

    loop {
        let read = reader.read(&mut buf).ok()?;
        if read == 0 {
            break;
        }
        total_read = total_read.saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
        if total_read > MAX_EXE_HASH_BYTES {
            return None;
        }
        if let Some(slice) = buf.get(..read) {
            hasher.update(slice);
        }
    }

    Some(hex::encode(hasher.finalize()))
}

fn is_temp_or_downloads_path(path: &Path) -> bool {
    let normalized = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    let segments: Vec<&str> = normalized.split('/').filter(|s| !s.is_empty()).collect();

    if segments
        .iter()
        .any(|seg| matches!(*seg, "temp" | "tmp" | "downloads"))
    {
        return true;
    }

    segments
        .windows(2)
        .any(|pair| matches!(pair, ["dev", "shm"]))
}

fn matches_candidate_identity(cand: &Candidate, proc_info: &ProcessInfo) -> bool {
    if !cand.process_name.eq_ignore_ascii_case(&proc_info.name) {
        return false;
    }
    match (cand.exe_path.as_deref(), proc_info.exe_path.as_deref()) {
        (Some(cand_exe), Some(live_exe)) => {
            normalize_exe_identity(cand_exe) == normalize_exe_identity(live_exe)
        }
        _ => true,
    }
}

fn normalize_exe_identity(path: &Path) -> String {
    let normalized = path
        .to_string_lossy()
        .trim()
        .replace('\\', "/")
        .to_ascii_lowercase();
    let trimmed = normalized.trim_end_matches('/');
    if trimmed.is_empty() {
        normalized
    } else {
        trimmed.to_string()
    }
}

fn index_live_processes(processes: &[ProcessInfo]) -> HashMap<u32, &ProcessInfo> {
    let mut map: HashMap<u32, &ProcessInfo> = HashMap::with_capacity(processes.len());
    for proc_info in processes {
        map.entry(proc_info.pid)
            .and_modify(|existing| {
                if sanitize_non_negative_f32(proc_info.cpu_percent)
                    > sanitize_non_negative_f32(existing.cpu_percent)
                {
                    *existing = proc_info;
                }
            })
            .or_insert(proc_info);
    }
    map
}

fn sanitize_non_negative_f32(value: f32) -> f32 {
    if value.is_finite() && value > 0.0 {
        value
    } else {
        0.0
    }
}

fn sanitize_optional_percent(value: Option<f32>) -> Option<f32> {
    value
        .filter(|v| v.is_finite() && *v >= 0.0)
        .map(|v| v.clamp(0.0, 100.0))
}
