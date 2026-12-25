//! Thin cross-platform CLI for Krait Wave 1.

mod i18n;

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use anyhow::Context;
use clap::{ArgGroup, Args, Parser, Subcommand};
use krait_common::i18n::{LocaleCode, LocalizedText};
use krait_common::models::{
    CacheCategory, CachePreview, CleanupSummary, DiskNode, HardwareHealthReport, HogKind,
    StaleCategory, StaleFileItem, StartupOrigin,
};
use krait_platform::native_platform;
use krait_remediation::caches::{
    CacheTargetConfig, CacheTargetEntry, DEV_CACHE_MIN_BYTES, NativeDockerProbe, apply_safe_caches,
    preview_safe_caches,
};
use krait_remediation::disk::{DiskScanOptions, scan_disk_and_stale};
use krait_remediation::duplicates::{DuplicateOptions, find_exact_duplicates};
use krait_remediation::startup::StartupAuditor;
use krait_telemetry::hardware::collect_hardware_health;
use krait_telemetry::processes::{ProcessMonitor, ProcessSnapshot};
use serde::Serialize;

use crate::i18n::{Bundle, format_bytes};

const MIB: u64 = 1024 * 1024;

#[derive(Debug, Parser)]
#[command(
    name = "krait",
    version,
    about = "Calm, local-first PC care with zero background footprint"
)]
struct Cli {
    /// Emit structured JSON output.
    #[arg(long = "json", global = true)]
    json: bool,

    /// Output language (en, ru, es, zh-CN).
    #[arg(long = "lang", global = true, default_value = "en")]
    lang: LocaleCode,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Preview (default) or clean allowlisted safe caches.
    Clean(CleanArgs),
    /// Analyze stale/large files or exact duplicate files.
    Disk(DiskArgs),
    /// Show a live process snapshot with grouped apps and resource-hog flags.
    Processes,
    /// Audit cross-platform startup entries.
    Startup(StartupArgs),
    /// Inspect drives, battery, sleep blockers, heavy writers, and optional S.M.A.R.T.
    Health(HealthArgs),
}

#[derive(Debug, Args)]
struct CleanArgs {
    /// Dry-run preview only (default; deletes nothing).
    #[arg(long = "preview", conflicts_with = "apply")]
    preview: bool,

    /// Apply cleanup to selected/discovered safe cache targets.
    #[arg(long = "apply", conflicts_with = "preview")]
    apply: bool,

    /// Include permanent Docker build cache prune (effective only with --apply).
    #[arg(long = "docker")]
    docker: bool,

    /// Optional custom cache root override(s) instead of host OS defaults.
    #[arg(long = "root")]
    roots: Vec<PathBuf>,
}

#[derive(Debug, Args)]
#[command(group(
    ArgGroup::new("disk_mode")
        .args(["stale", "duplicates"])
        .required(true)
))]
struct DiskArgs {
    /// Scan path(s) for stale installers, large untouched files, and abandoned build dirs.
    #[arg(long = "stale", num_args = 1.., conflicts_with = "duplicates")]
    stale: Option<Vec<PathBuf>>,

    /// Scan path(s) for byte-identical duplicate files.
    #[arg(long = "duplicates", num_args = 1.., conflicts_with = "stale")]
    duplicates: Option<Vec<PathBuf>>,

    /// Stale file age threshold in days (based on mtime).
    #[arg(long = "stale-days", default_value_t = 30)]
    stale_days: u32,

    /// Minimum size in MiB for large untouched files.
    #[arg(long = "large-mb", default_value_t = 100)]
    large_mb: u64,

    /// Minimum size in MiB for duplicate detection.
    #[arg(long = "min-mb", default_value_t = 1)]
    min_mb: u64,
}

#[derive(Debug, Args)]
struct StartupArgs {
    #[command(subcommand)]
    command: StartupCommand,
}

#[derive(Debug, Subcommand)]
enum StartupCommand {
    /// List audited startup entries with unverified Wave 1 metadata.
    List,
}

#[derive(Debug, Args)]
struct HealthArgs {
    /// Inspect detailed S.M.A.R.T. metrics (may prompt via krait-elevate if unprivileged).
    #[arg(long = "smart")]
    smart: bool,
}

#[derive(Debug, Serialize)]
#[serde(tag = "mode")]
enum CleanJsonOutput {
    #[serde(rename = "preview")]
    Preview { targets: Vec<CachePreview> },
    #[serde(rename = "apply")]
    Apply { summary: CleanupSummary },
}

#[derive(Debug, Serialize)]
struct DiskStaleJsonOutput {
    root_tree: DiskNode,
    stale_items: Vec<StaleFileItem>,
    total_scanned_files: u64,
    total_scanned_bytes: u64,
    skipped_entries: u64,
    cancelled: bool,
}

#[derive(Debug, Serialize)]
struct ProcessesJsonOutput {
    raw: Vec<krait_common::models::ProcessInfo>,
    groups: Vec<krait_common::models::AppProcessGroup>,
    heavy_disk_writers: Vec<krait_common::models::ProcessInfo>,
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let bundle = Bundle::load(cli.lang)?;

    match cli.command {
        Commands::Clean(args) => run_clean(args, cli.json, &bundle),
        Commands::Disk(args) => run_disk(args, cli.json, &bundle),
        Commands::Processes => run_processes(cli.json, &bundle),
        Commands::Startup(args) => match args.command {
            StartupCommand::List => run_startup_list(cli.json, &bundle),
        },
        Commands::Health(args) => run_health(args, cli.json, &bundle),
    }
}

fn build_clean_config(args: &CleanArgs) -> CacheTargetConfig {
    if args.roots.is_empty() {
        let platform = native_platform();
        return CacheTargetConfig::detect_native(platform.permissions.as_ref());
    }

    let mut targets = vec![CacheTargetEntry {
        id: "custom-root".to_string(),
        category: CacheCategory::AppCache,
        label: LocalizedText::new("cache.app.label"),
        description: LocalizedText::new("cache.app.desc"),
        is_dev_cache: false,
        is_docker_prune: false,
        roots: args.roots.clone(),
    }];

    let docker_probe = if args.apply && args.docker {
        targets.push(CacheTargetEntry {
            id: "docker-build-cache".to_string(),
            category: CacheCategory::DockerBuildCache,
            label: LocalizedText::new("cache.docker.label"),
            description: LocalizedText::new("cache.docker.desc"),
            is_dev_cache: true,
            is_docker_prune: true,
            roots: Vec::new(),
        });
        Some(Arc::new(NativeDockerProbe) as Arc<dyn krait_remediation::caches::DockerProbe>)
    } else {
        None
    };

    CacheTargetConfig {
        targets,
        docker_probe,
        dev_cache_min_bytes: DEV_CACHE_MIN_BYTES,
    }
}

fn run_clean(args: CleanArgs, json: bool, bundle: &Bundle) -> anyhow::Result<()> {
    let cfg = build_clean_config(&args);
    let previews = preview_safe_caches(&cfg, &[]).context("failed to preview safe caches")?;

    if !args.apply {
        if json {
            print_json(&CleanJsonOutput::Preview { targets: previews })?;
        } else {
            println!("{}", bundle.t("storage.preview_first"));
            for item in &previews {
                println!(
                    "- {} ({} files, {})",
                    bundle.render(&item.label),
                    item.file_count,
                    format_bytes(item.total_bytes)
                );
                println!("  {}", bundle.render(&item.description));
            }
        }
        return Ok(());
    }

    let selected_ids: Vec<String> = previews
        .iter()
        .filter(|p| !p.is_docker_prune || args.docker)
        .map(|p| p.id.clone())
        .collect();
    let summary = apply_safe_caches(&cfg, &selected_ids, args.docker, &[])
        .context("failed to apply safe cache cleanup")?;

    if json {
        print_json(&CleanJsonOutput::Apply { summary })?;
    } else {
        let count_str = summary.removed_count.to_string();
        let freed_str = format_bytes(summary.freed_bytes);
        let trashed_str = format_bytes(summary.moved_to_trash_bytes);
        let skipped_str = summary.skipped_count.to_string();

        println!("{}", bundle.t("storage.summary_title"));
        println!(
            "  {}",
            bundle.format("storage.summary_removed_count", &[("count", &count_str)])
        );
        println!(
            "  {}",
            bundle.format("storage.summary_freed", &[("size", &freed_str)])
        );
        println!(
            "  {}",
            bundle.format("storage.summary_trashed", &[("size", &trashed_str)])
        );
        println!(
            "  {}",
            bundle.format("storage.summary_skipped_count", &[("count", &skipped_str)])
        );
        for reason in &summary.skipped_reasons {
            println!("  - {}", bundle.render(reason));
        }
    }
    Ok(())
}

fn run_disk(args: DiskArgs, json: bool, bundle: &Bundle) -> anyhow::Result<()> {
    let cancel = AtomicBool::new(false);

    if let Some(paths) = args.stale {
        let opts = DiskScanOptions {
            stale_days_threshold: args.stale_days,
            large_file_min_bytes: args.large_mb.saturating_mul(MIB),
            ..DiskScanOptions::default()
        };
        let report = scan_disk_and_stale(&paths, &opts, &cancel, |_, _| {})
            .context("failed to scan disk and stale files")?;

        if json {
            let output = DiskStaleJsonOutput {
                root_tree: report.root_tree,
                stale_items: report.stale_items,
                total_scanned_files: report.total_scanned_files,
                total_scanned_bytes: report.total_scanned_bytes,
                skipped_entries: report.skipped_entries,
                cancelled: report.cancelled,
            };
            print_json(&output)?;
        } else {
            println!("{}", bundle.t("storage.mtime_note"));
            println!(
                "{}: {} ({})",
                bundle.t("storage.disk_map"),
                report.total_scanned_files,
                format_bytes(report.total_scanned_bytes)
            );
            for item in &report.stale_items {
                let category_key = match item.category {
                    StaleCategory::OldInstallerOrArchive => "storage.stale_installers",
                    StaleCategory::LargeUntouched => "storage.stale_large",
                    StaleCategory::AbandonedBuildDir => "storage.stale_build_dirs",
                };
                println!(
                    "- [{}] {} ({})",
                    bundle.t(category_key),
                    item.path.display(),
                    format_bytes(item.size_bytes)
                );
            }
        }
        return Ok(());
    }

    if let Some(paths) = args.duplicates {
        let opts = DuplicateOptions {
            min_bytes: args.min_mb.saturating_mul(MIB),
            ..DuplicateOptions::default()
        };
        let groups = find_exact_duplicates(&paths, &opts, &cancel, |_, _| {})
            .context("failed to scan duplicate files")?;

        if json {
            print_json(&groups)?;
        } else {
            println!("{}", bundle.t("storage.tab_duplicates"));
            for group in &groups {
                println!(
                    "- {} ({}x {})",
                    group.hash,
                    group.files.len(),
                    format_bytes(group.size_bytes)
                );
                for file in &group.files {
                    println!("  {}", file.path.display());
                }
            }
        }
    }

    Ok(())
}

fn run_processes(json: bool, bundle: &Bundle) -> anyhow::Result<()> {
    let platform = native_platform();
    let mut monitor = ProcessMonitor::new();
    let empty = HashSet::new();
    let snapshot: ProcessSnapshot = monitor
        .sample(platform.processes.as_ref(), &empty, &empty)
        .context("failed to sample processes")?;

    if json {
        let output = ProcessesJsonOutput {
            raw: snapshot.raw,
            groups: snapshot.groups,
            heavy_disk_writers: snapshot.heavy_disk_writers,
        };
        print_json(&output)?;
    } else {
        println!("{}", bundle.t("processes.group_by_app"));
        for group in &snapshot.groups {
            let mut badges = Vec::new();
            if group.is_protected {
                badges.push(bundle.t("processes.protected_badge"));
            }
            if group.any_frozen {
                badges.push(bundle.t("processes.frozen_badge"));
            }
            if group.any_throttled {
                badges.push(bundle.t("processes.throttled_badge"));
            }
            for &hog in &group.hogs {
                let key = match hog {
                    HogKind::Cpu => "processes.hog_cpu",
                    HogKind::Memory => "processes.hog_memory",
                    HogKind::DiskWrite => "processes.hog_disk_write",
                };
                badges.push(bundle.t(key));
            }
            let badge_str = if badges.is_empty() {
                String::new()
            } else {
                format!(" [{}]", badges.join(", "))
            };
            println!(
                "- {} ({} PIDs | CPU {:.1}% | RAM {} | IO {}/s){}",
                group.app_name,
                group.pids.len(),
                group.total_cpu_percent,
                format_bytes(group.total_memory_bytes),
                format_bytes(group.total_disk_write_bytes_per_sec),
                badge_str
            );
        }
    }

    Ok(())
}

fn run_startup_list(json: bool, bundle: &Bundle) -> anyhow::Result<()> {
    let platform = native_platform();
    let auditor = StartupAuditor::new();
    let entries = auditor
        .audit(platform.startup.as_ref(), platform.signatures.as_ref())
        .context("failed to audit startup entries")?;

    if json {
        print_json(&entries)?;
    } else {
        println!("{}", bundle.t("startup.unverified_metadata"));
        for entry in &entries {
            let origin_key = match entry.origin {
                StartupOrigin::StandardInstallDir => "startup.origin_standard",
                StartupOrigin::SystemLocation => "startup.origin_system",
                StartupOrigin::UserProfile => "startup.origin_user",
                StartupOrigin::UserTempOrDownloads => "startup.origin_temp",
                StartupOrigin::Unknown => "startup.origin_unknown",
            };
            let impact_label = format!("{:?}", entry.impact);
            println!(
                "- {} [{}] ({}) | {} | {}",
                entry.name,
                if entry.enabled { "on" } else { "off" },
                bundle.t(origin_key),
                bundle.format("startup.impact_estimate", &[("impact", &impact_label)]),
                entry.source_location
            );
            if entry.requires_elevation {
                println!("  {}", bundle.t("startup.requires_elevation"));
            }
        }
    }

    Ok(())
}

fn run_health(args: HealthArgs, json: bool, bundle: &Bundle) -> anyhow::Result<()> {
    let platform = native_platform();
    let mut monitor = ProcessMonitor::new();
    let empty = HashSet::new();
    let snapshot = monitor
        .sample(platform.processes.as_ref(), &empty, &empty)
        .context("failed to sample heavy disk writers")?;

    let elev = args.smart.then_some(platform.elevation.as_ref());
    let report: HardwareHealthReport = collect_hardware_health(
        platform.hardware.as_ref(),
        snapshot.heavy_disk_writers,
        args.smart,
        elev,
    )
    .context("failed to collect hardware health")?;

    if json {
        print_json(&report)?;
    } else {
        println!("{}", bundle.t("health.drives_title"));
        for drive in &report.drives {
            println!(
                "- {} ({}) {} / {}",
                drive.mount_point.display(),
                drive.file_system,
                format_bytes(drive.available_bytes),
                format_bytes(drive.total_bytes)
            );
        }

        println!("{}", bundle.t("health.smart_title"));
        if report.smart.is_empty() {
            println!("  {}", bundle.t("health.smart_unavailable"));
        } else {
            for smart in &report.smart {
                let temp = smart
                    .temperature_celsius
                    .map_or_else(|| "-".to_string(), |c| format!("{c}C"));
                let wear = smart
                    .wear_percent_used
                    .map_or_else(|| "-".to_string(), |w| format!("{w}%"));
                println!(
                    "- {} ({}) healthy={} temp={} wear={}",
                    smart.device_id, smart.model, smart.healthy, temp, wear
                );
            }
        }

        println!("{}", bundle.t("health.battery_title"));
        if let Some(ref battery) = report.battery {
            let health = battery
                .health_percent
                .map_or_else(|| "-".to_string(), |h| format!("{h:.0}%"));
            let cycles = battery
                .cycle_count
                .map_or_else(|| "-".to_string(), |c| c.to_string());
            println!(
                "- {:.0}% charging={} health={} cycles={}",
                battery.charge_percent, battery.is_charging, health, cycles
            );
        } else {
            println!("  {}", bundle.t("health.battery_unavailable"));
        }

        println!("{}", bundle.t("health.sleep_blockers_title"));
        if report.sleep_blockers_require_elevation {
            println!("  {}", bundle.t("health.sleep_blockers_elevation"));
        } else if report.sleep_blockers.is_empty() {
            println!("  {}", bundle.t("health.sleep_blockers_none"));
        } else {
            for blocker in &report.sleep_blockers {
                println!(
                    "- [{}] {} {}",
                    blocker.category, blocker.process_or_source, blocker.reason
                );
            }
        }

        println!("{}", bundle.t("health.heavy_writers_title"));
        for writer in &report.heavy_disk_writers {
            println!(
                "- {} (PID {}) {}/s",
                writer.name,
                writer.pid,
                format_bytes(writer.disk_write_bytes_per_sec)
            );
        }
    }

    Ok(())
}

fn print_json<T: Serialize>(value: &T) -> anyhow::Result<()> {
    let serialized = serde_json::to_string_pretty(value).context("failed to serialize JSON")?;
    println!("{serialized}");
    Ok(())
}
