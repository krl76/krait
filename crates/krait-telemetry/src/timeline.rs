//! 24-hour performance timeline sample capture and contiguous high-load spike analysis.

use std::collections::HashMap;

use krait_common::error::KraitResult;
use krait_common::guard::{GpuMetrics, TimelineProcessEntry, TimelineSample, TimelineSpike};
use krait_common::i18n::LocalizedText;
use krait_platform::traits::{GpuBackend, IdleBackend, ProcessBackend};

/// CPU utilization threshold (%) above which a timeline sample qualifies as a load spike.
pub const SPIKE_CPU_THRESHOLD: f32 = 75.0;

/// GPU utilization threshold (%) above which a timeline sample qualifies as a load spike.
pub const SPIKE_GPU_THRESHOLD: f32 = 70.0;

/// Disk write rate threshold (50 MiB/s) above which a timeline sample qualifies as a load spike.
pub const SPIKE_DISK_WRITE_BPS: u64 = 50 * 1024 * 1024;

const MAX_TOP_PROCESSES: usize = 5;
const SPIKE_MERGE_GAP_SECS: i64 = 120;
const IDLE_SPIKE_MIN_SECS: u64 = 120;

const KIB: f64 = 1024.0;
const MIB: f64 = 1024.0 * 1024.0;
const GIB: f64 = 1024.0 * 1024.0 * 1024.0;

/// Captures a single point-in-time [`TimelineSample`] and current [`GpuMetrics`].
///
/// Aggregates top 5 processes ranked by CPU and disk write load, clamps total CPU to
/// `0.0..=100.0`, computes peak GPU utilization across adapters, sums disk write rates,
/// and records user idle seconds. Gracefully degrades if `gpu` or `idle` queries fail.
///
/// # Errors
///
/// Propagates errors returned by [`ProcessBackend::list_processes`].
pub fn capture_timeline_sample(
    processes: &dyn ProcessBackend,
    gpu: &dyn GpuBackend,
    idle: &dyn IdleBackend,
    now_unix_secs: i64,
) -> KraitResult<(TimelineSample, Vec<GpuMetrics>)> {
    let raw_processes = processes.list_processes()?;
    let gpus = gpu.query_gpus().unwrap_or_default();
    let user_idle_secs = idle.user_idle_secs().unwrap_or(0);

    let mut total_cpu = 0.0_f32;
    let mut memory_used_bytes = 0_u64;
    let mut disk_write_bytes_per_sec = 0_u64;

    let mut top_processes: Vec<TimelineProcessEntry> = Vec::with_capacity(raw_processes.len());
    for proc_info in &raw_processes {
        let cpu = sanitize_non_negative_f32(proc_info.cpu_percent);
        total_cpu += cpu;
        memory_used_bytes = memory_used_bytes.saturating_add(proc_info.memory_bytes);
        disk_write_bytes_per_sec =
            disk_write_bytes_per_sec.saturating_add(proc_info.disk_write_bytes_per_sec);

        top_processes.push(TimelineProcessEntry {
            pid: proc_info.pid,
            name: proc_info.name.clone(),
            cpu_percent: cpu,
            memory_bytes: proc_info.memory_bytes,
            disk_write_bytes_per_sec: proc_info.disk_write_bytes_per_sec,
        });
    }

    top_processes.sort_by(|a, b| {
        process_load_rank(b)
            .total_cmp(&process_load_rank(a))
            .then_with(|| b.cpu_percent.total_cmp(&a.cpu_percent))
            .then_with(|| b.disk_write_bytes_per_sec.cmp(&a.disk_write_bytes_per_sec))
            .then_with(|| b.memory_bytes.cmp(&a.memory_bytes))
            .then_with(|| a.pid.cmp(&b.pid))
    });
    top_processes.truncate(MAX_TOP_PROCESSES);

    let gpu_utilization_percent = gpus
        .iter()
        .filter_map(|adapter| adapter.utilization_percent)
        .filter(|util| util.is_finite() && *util >= 0.0)
        .map(|util| util.clamp(0.0, 100.0))
        .fold(None, |acc: Option<f32>, util| {
            Some(acc.map_or(util, |prev| prev.max(util)))
        });

    let sample = TimelineSample {
        timestamp_unix_secs: now_unix_secs,
        cpu_percent: sanitize_non_negative_f32(total_cpu).clamp(0.0, 100.0),
        memory_used_bytes,
        memory_total_bytes: 0,
        disk_write_bytes_per_sec,
        gpu_utilization_percent,
        user_idle_secs,
        top_processes,
    };

    Ok((sample, gpus))
}

#[derive(Debug, Default)]
struct ProcessAggregate {
    pid: u32,
    name: String,
    total_cpu: f64,
    peak_cpu: f32,
    total_disk_bps: u128,
    peak_disk_bps: u64,
    peak_memory_bytes: u64,
}

struct SpikeCluster<'a> {
    start_unix_secs: i64,
    end_unix_secs: i64,
    peak_cpu_percent: f32,
    peak_gpu_percent: Option<f32>,
    peak_disk_write_bytes_per_sec: u64,
    during_idle: bool,
    samples: Vec<&'a TimelineSample>,
}

/// Clusters high-load [`TimelineSample`] entries within `<= 120s` gaps into explainable
/// [`TimelineSpike`] episodes for the 24-hour performance timeline view.
#[must_use]
pub fn detect_timeline_spikes(samples: &[TimelineSample]) -> Vec<TimelineSpike> {
    if samples.is_empty() {
        return Vec::new();
    }

    let mut ordered: Vec<&TimelineSample> = samples.iter().collect();
    ordered.sort_by_key(|sample| sample.timestamp_unix_secs);

    let mut clusters: Vec<SpikeCluster<'_>> = Vec::new();
    for sample in ordered {
        if !is_high_load_sample(sample) {
            continue;
        }

        let cpu = sanitize_non_negative_f32(sample.cpu_percent);
        let gpu = sanitize_optional_percent(sample.gpu_utilization_percent);
        let during_idle = sample.user_idle_secs >= IDLE_SPIKE_MIN_SECS;

        let can_merge = clusters.last().is_some_and(|last| {
            sample
                .timestamp_unix_secs
                .checked_sub(last.end_unix_secs)
                .is_some_and(|gap| (0..=SPIKE_MERGE_GAP_SECS).contains(&gap))
        });

        if can_merge && let Some(last) = clusters.last_mut() {
            last.end_unix_secs = sample.timestamp_unix_secs;
            last.peak_cpu_percent = last.peak_cpu_percent.max(cpu);
            if let Some(gpu_val) = gpu {
                last.peak_gpu_percent =
                    Some(last.peak_gpu_percent.map_or(gpu_val, |p| p.max(gpu_val)));
            }
            last.peak_disk_write_bytes_per_sec = last
                .peak_disk_write_bytes_per_sec
                .max(sample.disk_write_bytes_per_sec);
            last.during_idle |= during_idle;
            last.samples.push(sample);
        } else {
            clusters.push(SpikeCluster {
                start_unix_secs: sample.timestamp_unix_secs,
                end_unix_secs: sample.timestamp_unix_secs,
                peak_cpu_percent: cpu,
                peak_gpu_percent: gpu,
                peak_disk_write_bytes_per_sec: sample.disk_write_bytes_per_sec,
                during_idle,
                samples: vec![sample],
            });
        }
    }

    clusters.into_iter().map(finalize_cluster).collect()
}

fn finalize_cluster(cluster: SpikeCluster<'_>) -> TimelineSpike {
    let cpu_triggered = cluster.peak_cpu_percent >= SPIKE_CPU_THRESHOLD;
    let gpu_triggered = cluster
        .peak_gpu_percent
        .is_some_and(|gpu| gpu >= SPIKE_GPU_THRESHOLD);
    let disk_triggered = cluster.peak_disk_write_bytes_per_sec >= SPIKE_DISK_WRITE_BPS;

    let (primary_pid, primary_process_name) = select_primary_process(
        &cluster.samples,
        !cpu_triggered && !gpu_triggered && disk_triggered,
    );

    let duration_secs = u64::try_from(
        cluster
            .end_unix_secs
            .saturating_sub(cluster.start_unix_secs)
            .max(0),
    )
    .unwrap_or(0);
    let duration_label = format_duration(duration_secs);

    let summary = if cpu_triggered && cluster.during_idle {
        LocalizedText::new("timeline.spike_summary_idle_cpu")
            .with_param("process", &primary_process_name)
            .with_param("cpu", format!("{:.1}", cluster.peak_cpu_percent))
            .with_param("duration", duration_label)
    } else if cpu_triggered {
        LocalizedText::new("timeline.spike_summary_cpu")
            .with_param("process", &primary_process_name)
            .with_param("cpu", format!("{:.1}", cluster.peak_cpu_percent))
            .with_param("duration", duration_label)
    } else if let Some(peak_gpu) = cluster.peak_gpu_percent
        && gpu_triggered
    {
        LocalizedText::new("timeline.spike_summary_gpu")
            .with_param("process", &primary_process_name)
            .with_param("gpu", format!("{peak_gpu:.1}"))
            .with_param("duration", duration_label)
    } else {
        LocalizedText::new("timeline.spike_summary_disk")
            .with_param("process", &primary_process_name)
            .with_param("rate", format_bytes(cluster.peak_disk_write_bytes_per_sec))
            .with_param("duration", duration_label)
    };

    TimelineSpike {
        start_unix_secs: cluster.start_unix_secs,
        end_unix_secs: cluster.end_unix_secs,
        peak_cpu_percent: cluster.peak_cpu_percent,
        peak_gpu_percent: cluster.peak_gpu_percent,
        peak_disk_write_bytes_per_sec: cluster.peak_disk_write_bytes_per_sec,
        primary_process_name,
        primary_pid,
        during_idle: cluster.during_idle,
        summary,
    }
}

fn select_primary_process(samples: &[&TimelineSample], prefer_disk: bool) -> (u32, String) {
    let mut totals: HashMap<u32, ProcessAggregate> = HashMap::new();

    for sample in samples {
        for proc_entry in &sample.top_processes {
            let cpu = sanitize_non_negative_f32(proc_entry.cpu_percent);
            let agg = totals
                .entry(proc_entry.pid)
                .or_insert_with(|| ProcessAggregate {
                    pid: proc_entry.pid,
                    name: proc_entry.name.clone(),
                    ..ProcessAggregate::default()
                });
            if agg.name.is_empty() && !proc_entry.name.is_empty() {
                agg.name.clone_from(&proc_entry.name);
            }
            agg.total_cpu += f64::from(cpu);
            agg.peak_cpu = agg.peak_cpu.max(cpu);
            agg.total_disk_bps = agg
                .total_disk_bps
                .saturating_add(u128::from(proc_entry.disk_write_bytes_per_sec));
            agg.peak_disk_bps = agg.peak_disk_bps.max(proc_entry.disk_write_bytes_per_sec);
            agg.peak_memory_bytes = agg.peak_memory_bytes.max(proc_entry.memory_bytes);
        }
    }

    let mut ranked: Vec<ProcessAggregate> = totals.into_values().collect();
    ranked.sort_by(|a, b| {
        if prefer_disk {
            b.total_disk_bps
                .cmp(&a.total_disk_bps)
                .then_with(|| b.peak_disk_bps.cmp(&a.peak_disk_bps))
                .then_with(|| b.total_cpu.total_cmp(&a.total_cpu))
                .then_with(|| a.pid.cmp(&b.pid))
        } else {
            b.total_cpu
                .total_cmp(&a.total_cpu)
                .then_with(|| b.peak_cpu.total_cmp(&a.peak_cpu))
                .then_with(|| b.peak_memory_bytes.cmp(&a.peak_memory_bytes))
                .then_with(|| a.pid.cmp(&b.pid))
        }
    });

    match ranked.into_iter().next() {
        Some(winner) => {
            let name = if winner.name.trim().is_empty() {
                "unknown".to_string()
            } else {
                winner.name
            };
            (winner.pid, name)
        }
        None => (0, "unknown".to_string()),
    }
}

fn is_high_load_sample(sample: &TimelineSample) -> bool {
    let cpu_high = sanitize_non_negative_f32(sample.cpu_percent) >= SPIKE_CPU_THRESHOLD;
    let gpu_high = sanitize_optional_percent(sample.gpu_utilization_percent)
        .is_some_and(|gpu| gpu >= SPIKE_GPU_THRESHOLD);
    let disk_high = sample.disk_write_bytes_per_sec >= SPIKE_DISK_WRITE_BPS;
    cpu_high || gpu_high || disk_high
}

fn process_load_rank(entry: &TimelineProcessEntry) -> f32 {
    let cpu_score = sanitize_non_negative_f32(entry.cpu_percent);
    let disk_ratio = (entry.disk_write_bytes_per_sec as f64 / SPIKE_DISK_WRITE_BPS as f64) as f32;
    let disk_score = sanitize_non_negative_f32(disk_ratio * SPIKE_CPU_THRESHOLD);
    cpu_score.max(disk_score)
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

fn format_duration(secs: u64) -> String {
    if secs == 0 {
        "<1m".to_string()
    } else if secs < 60 {
        format!("{secs}s")
    } else if secs < 3_600 {
        let mins = secs / 60;
        let rem = secs % 60;
        if rem == 0 {
            format!("{mins}m")
        } else {
            format!("{mins}m {rem}s")
        }
    } else {
        let hours = secs / 3_600;
        let mins = (secs % 3_600) / 60;
        if mins == 0 {
            format!("{hours}h")
        } else {
            format!("{hours}h {mins}m")
        }
    }
}

fn format_bytes(bytes: u64) -> String {
    let value = bytes as f64;
    if value >= GIB {
        format!("{:.1} GiB", value / GIB)
    } else if value >= MIB {
        format!("{:.1} MiB", value / MIB)
    } else if value >= KIB {
        format!("{:.1} KiB", value / KIB)
    } else {
        format!("{bytes} B")
    }
}
