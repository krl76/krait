//! Live process sampling, app-level grouping, and sustained resource-hog detection.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use krait_common::error::KraitResult;
use krait_common::models::{AppProcessGroup, HogKind, ProcessInfo};
use krait_common::safety::validate_controllable_process;
use krait_platform::traits::ProcessBackend;

const MIB: u64 = 1024 * 1024;

/// Configurable thresholds governing sustained resource-hog detection and heavy-writer limits.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HogThresholds {
    /// CPU usage percentage above which a sample counts toward a sustained CPU streak.
    pub cpu_percent: f32,
    /// Number of consecutive high-CPU samples required before flagging [`HogKind::Cpu`].
    pub sustained_samples: u32,
    /// Resident memory threshold in bytes for flagging [`HogKind::Memory`].
    pub memory_bytes: u64,
    /// Disk write rate threshold in bytes/sec for flagging [`HogKind::DiskWrite`].
    pub disk_write_bytes_per_sec: u64,
    /// Maximum number of entries returned in [`ProcessSnapshot::heavy_disk_writers`].
    pub heavy_disk_writers_limit: usize,
}

impl Default for HogThresholds {
    fn default() -> Self {
        Self {
            cpu_percent: 50.0,
            sustained_samples: 3,
            memory_bytes: 1_500 * MIB,
            disk_write_bytes_per_sec: 10 * MIB,
            heavy_disk_writers_limit: 10,
        }
    }
}

/// Aggregated snapshot produced by a single [`ProcessMonitor::sample`] call.
#[derive(Debug, Clone, PartialEq)]
pub struct ProcessSnapshot {
    pub raw: Vec<ProcessInfo>,
    pub groups: Vec<AppProcessGroup>,
    pub heavy_disk_writers: Vec<ProcessInfo>,
}

/// Stateful live process monitor tracking consecutive high-CPU streaks per PID.
#[derive(Debug, Clone)]
pub struct ProcessMonitor {
    thresholds: HogThresholds,
    cpu_streaks: HashMap<u32, u32>,
}

impl Default for ProcessMonitor {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessMonitor {
    /// Creates a new monitor using [`HogThresholds::default`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_thresholds(HogThresholds::default())
    }

    /// Creates a new monitor with custom [`HogThresholds`].
    #[must_use]
    pub fn with_thresholds(thresholds: HogThresholds) -> Self {
        Self {
            thresholds,
            cpu_streaks: HashMap::new(),
        }
    }

    /// Captures a live process snapshot, detects sustained resource hogs, aggregates
    /// application groups, and extracts top heavy disk writers.
    ///
    /// PIDs missing from the latest sample are pruned from internal CPU-streak tracking.
    ///
    /// # Errors
    ///
    /// Propagates errors returned by [`ProcessBackend::list_processes`].
    pub fn sample(
        &mut self,
        backend: &dyn ProcessBackend,
        frozen_pids: &HashSet<u32>,
        throttled_pids: &HashSet<u32>,
    ) -> KraitResult<ProcessSnapshot> {
        let mut raw = backend.list_processes()?;
        let required_samples = self.thresholds.sustained_samples.max(1);
        let mut next_streaks: HashMap<u32, u32> = HashMap::with_capacity(raw.len());

        for proc_info in &mut raw {
            proc_info.is_frozen = proc_info.is_frozen || frozen_pids.contains(&proc_info.pid);
            proc_info.is_throttled =
                proc_info.is_throttled || throttled_pids.contains(&proc_info.pid);
            proc_info.is_protected = proc_info.is_protected
                || validate_controllable_process(proc_info.pid, &proc_info.name).is_err();

            let mut hogs = Vec::new();
            if proc_info.cpu_percent.is_finite()
                && proc_info.cpu_percent > self.thresholds.cpu_percent
            {
                let streak = self
                    .cpu_streaks
                    .get(&proc_info.pid)
                    .copied()
                    .unwrap_or(0)
                    .saturating_add(1);
                next_streaks.insert(proc_info.pid, streak);
                if streak >= required_samples {
                    hogs.push(HogKind::Cpu);
                }
            }
            if proc_info.memory_bytes >= self.thresholds.memory_bytes {
                hogs.push(HogKind::Memory);
            }
            if proc_info.disk_write_bytes_per_sec >= self.thresholds.disk_write_bytes_per_sec {
                hogs.push(HogKind::DiskWrite);
            }
            proc_info.hogs = hogs;
        }

        // Replace streak map strictly with active high-CPU PIDs so exited processes never leak.
        self.cpu_streaks = next_streaks;

        let groups = aggregate_groups(&raw);
        let heavy_disk_writers =
            select_heavy_disk_writers(&raw, self.thresholds.heavy_disk_writers_limit);

        Ok(ProcessSnapshot {
            raw,
            groups,
            heavy_disk_writers,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum GroupKey {
    Exe(String),
    Name(String),
}

fn aggregate_groups(raw: &[ProcessInfo]) -> Vec<AppProcessGroup> {
    let mut grouped: HashMap<GroupKey, AppProcessGroup> = HashMap::new();

    for proc_info in raw {
        let key = match proc_info.exe_path.as_deref().and_then(normalize_exe_key) {
            Some(exe_key) => GroupKey::Exe(exe_key),
            None => GroupKey::Name(normalize_name_key(&proc_info.name)),
        };

        let cpu_contribution = if proc_info.cpu_percent.is_finite() {
            proc_info.cpu_percent.max(0.0)
        } else {
            0.0
        };

        let entry = grouped.entry(key).or_insert_with(|| AppProcessGroup {
            app_name: display_app_name(&proc_info.name, proc_info.exe_path.as_deref()),
            exe_path: proc_info.exe_path.clone(),
            pids: Vec::new(),
            total_cpu_percent: 0.0,
            total_memory_bytes: 0,
            total_disk_write_bytes_per_sec: 0,
            any_frozen: false,
            any_throttled: false,
            is_protected: false,
            hogs: Vec::new(),
        });

        if entry.exe_path.is_none() && proc_info.exe_path.is_some() {
            entry.exe_path.clone_from(&proc_info.exe_path);
        }
        entry.pids.push(proc_info.pid);
        entry.total_cpu_percent += cpu_contribution;
        entry.total_memory_bytes = entry
            .total_memory_bytes
            .saturating_add(proc_info.memory_bytes);
        entry.total_disk_write_bytes_per_sec = entry
            .total_disk_write_bytes_per_sec
            .saturating_add(proc_info.disk_write_bytes_per_sec);
        entry.any_frozen |= proc_info.is_frozen;
        entry.any_throttled |= proc_info.is_throttled;
        entry.is_protected |= proc_info.is_protected;
        for &hog in &proc_info.hogs {
            if !entry.hogs.contains(&hog) {
                entry.hogs.push(hog);
            }
        }
    }

    let mut groups: Vec<AppProcessGroup> = grouped
        .into_values()
        .map(|mut group| {
            group.pids.sort_unstable();
            group.hogs.sort_by_key(|&hog| hog_sort_rank(hog));
            group
        })
        .collect();

    groups.sort_by(|a, b| {
        b.total_cpu_percent
            .total_cmp(&a.total_cpu_percent)
            .then_with(|| b.total_memory_bytes.cmp(&a.total_memory_bytes))
            .then_with(|| a.app_name.cmp(&b.app_name))
    });
    groups
}

fn select_heavy_disk_writers(raw: &[ProcessInfo], limit: usize) -> Vec<ProcessInfo> {
    if limit == 0 {
        return Vec::new();
    }
    let mut writers: Vec<ProcessInfo> = raw
        .iter()
        .filter(|p| p.disk_write_bytes_per_sec > 0 || p.disk_written_total_bytes > 0)
        .cloned()
        .collect();
    writers.sort_by(|a, b| {
        b.disk_write_bytes_per_sec
            .cmp(&a.disk_write_bytes_per_sec)
            .then_with(|| b.disk_written_total_bytes.cmp(&a.disk_written_total_bytes))
            .then_with(|| a.pid.cmp(&b.pid))
    });
    writers.truncate(limit);
    writers
}

fn normalize_exe_key(path: &Path) -> Option<String> {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let normalized = trimmed.replace('\\', "/").to_ascii_lowercase();
    let without_trailing = normalized.trim_end_matches('/');
    if without_trailing.is_empty() {
        Some(normalized)
    } else {
        Some(without_trailing.to_string())
    }
}

fn normalize_name_key(name: &str) -> String {
    strip_exe_suffix(name.trim()).to_ascii_lowercase()
}

fn display_app_name(name: &str, exe_path: Option<&Path>) -> String {
    let trimmed = name.trim();
    if !trimmed.is_empty() {
        return strip_exe_suffix(trimmed).to_string();
    }
    if let Some(stem) = exe_path
        .and_then(Path::file_stem)
        .and_then(|s| s.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return stem.to_string();
    }
    "unknown".to_string()
}

fn strip_exe_suffix(name: &str) -> &str {
    if let Some(split_at) = name.len().checked_sub(4)
        && split_at > 0
        && name
            .get(split_at..)
            .is_some_and(|tail| tail.eq_ignore_ascii_case(".exe"))
    {
        name.get(..split_at).unwrap_or(name)
    } else {
        name
    }
}

const fn hog_sort_rank(hog: HogKind) -> u8 {
    match hog {
        HogKind::Cpu => 0,
        HogKind::Memory => 1,
        HogKind::DiskWrite => 2,
    }
}
