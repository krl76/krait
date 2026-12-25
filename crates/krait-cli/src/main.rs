//! Thin cross-platform CLI for Krait safe cleanup, disk analysis, processes,
//! startup, hardware health, and Wave 2 local-first anti-malware workflows.

mod i18n;

use std::collections::HashSet;
use std::collections::hash_map::RandomState;
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use anyhow::{Context, bail};
use clap::{ArgGroup, Args, Parser, Subcommand};
use krait_common::i18n::{LocaleCode, LocalizedText};
use krait_common::models::{
    CacheCategory, CachePreview, CleanupSummary, DiskNode, HardwareHealthReport, HogKind,
    StaleCategory, StaleFileItem, StartupOrigin,
};
use krait_common::security::{
    DetectionLayer, RuleDbStatus, ScanMode, SignatureStatus, ThreatVerdict, VerdictKind,
};
use krait_common::store::LocalStore;
use krait_engine::hash_db::HashIocDb;
use krait_engine::quarantine::QuarantineVault;
use krait_engine::scanner::{ScanOptions, SecurityScanner};
use krait_engine::updater::SignedDbUpdater;
use krait_engine::yara_engine::{BUNDLED_STARTER_VERSION, YaraEngine};
use krait_platform::native_platform;
use krait_platform::traits::HardwareBackend;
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
const STORE_FILE_NAME: &str = "krait.db";
const HASH_DB_FILE_NAME: &str = "hash_ioc.redb";
const RULES_DIR_NAME: &str = "rules";
const QUARANTINE_DIR_NAME: &str = "quarantine";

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
    /// Show a live process snapshot with optional deep security and RAM inspection.
    Processes(ProcessesArgs),
    /// Audit cross-platform startup entries.
    Startup(StartupArgs),
    /// Inspect drives, battery, sleep blockers, heavy writers, and optional S.M.A.R.T.
    Health(HealthArgs),
    /// Run a local-first multi-layer malware scan.
    Scan(ScanArgs),
    /// Inspect, restore, or delete items inside the encrypted quarantine vault.
    Quarantine(QuarantineArgs),
    /// Check rule database status or verify/apply Ed25519-signed update bundles.
    Rules(RulesArgs),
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
struct ProcessesArgs {
    /// Run deep 6-layer security inspection on running processes.
    #[arg(long = "deep")]
    deep: bool,

    /// Include bounded in-process RAM YARA-X scanning (requires --deep).
    #[arg(long = "ram", requires = "deep")]
    ram: bool,

    /// Allow invoking krait-elevate when RAM scanning requires elevation (requires --ram).
    #[arg(long = "elevate", requires = "ram")]
    elevate: bool,

    /// Override Krait's local data directory (used with --deep).
    #[arg(long = "data-dir")]
    data_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct StartupArgs {
    #[command(subcommand)]
    command: StartupCommand,
}

#[derive(Debug, Subcommand)]
enum StartupCommand {
    /// List audited startup entries with OS cryptographic signature status.
    List,
}

#[derive(Debug, Args)]
struct HealthArgs {
    /// Inspect detailed S.M.A.R.T. metrics (may prompt via krait-elevate if unprivileged).
    #[arg(long = "smart")]
    smart: bool,
}

#[derive(Debug, Args)]
struct ScanArgs {
    /// Scan common user-writable risk locations (default).
    #[arg(long = "quick", conflicts_with = "full")]
    quick: bool,

    /// Scan all mounted local drives.
    #[arg(long = "full", conflicts_with = "quick")]
    full: bool,

    /// Explicit file or directory path(s) to scan.
    #[arg(value_name = "PATH", conflicts_with_all = ["quick", "full"])]
    paths: Vec<PathBuf>,

    /// Override Krait's local data directory.
    #[arg(long = "data-dir")]
    data_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct QuarantineArgs {
    #[command(subcommand)]
    command: QuarantineCommand,
}

#[derive(Debug, Subcommand)]
enum QuarantineCommand {
    /// List metadata for encrypted quarantine entries.
    List {
        /// Override Krait's local data directory.
        #[arg(long = "data-dir")]
        data_dir: Option<PathBuf>,
    },
    /// Decrypt and restore a quarantined item without overwriting existing files.
    Restore {
        /// Quarantine entry ID.
        id: String,

        /// Optional destination path instead of original location.
        #[arg(long = "dest")]
        dest: Option<PathBuf>,

        /// Override Krait's local data directory.
        #[arg(long = "data-dir")]
        data_dir: Option<PathBuf>,
    },
    /// Permanently delete a quarantined blob and its metadata record.
    Delete {
        /// Quarantine entry ID.
        id: String,

        /// Override Krait's local data directory.
        #[arg(long = "data-dir")]
        data_dir: Option<PathBuf>,
    },
}

#[derive(Debug, Args)]
struct RulesArgs {
    #[command(subcommand)]
    command: RulesCommand,
}

#[derive(Debug, Subcommand)]
enum RulesCommand {
    /// Show active YARA-X and SHA-256 rule database status.
    Status {
        /// Override Krait's local data directory.
        #[arg(long = "data-dir")]
        data_dir: Option<PathBuf>,
    },
    /// Verify an Ed25519-signed rule update bundle and optionally apply it.
    Verify {
        /// Path to the signed update bundle directory.
        bundle_dir: PathBuf,

        /// Trusted Ed25519 public key (64 ASCII hex characters).
        #[arg(long = "pubkey")]
        pubkey: String,

        /// Apply the verified update into data_dir instead of dry-run verification.
        #[arg(long = "apply")]
        apply: bool,

        /// Override Krait's local data directory.
        #[arg(long = "data-dir")]
        data_dir: Option<PathBuf>,
    },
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
    #[serde(skip_serializing_if = "Option::is_none")]
    security_findings: Option<Vec<ThreatVerdict>>,
}

#[derive(Debug, Serialize)]
struct QuarantineRestoreJsonOutput {
    id: String,
    restored_path: PathBuf,
}

#[derive(Debug, Serialize)]
struct QuarantineDeleteJsonOutput {
    id: String,
    deleted: bool,
}

#[derive(Debug, Serialize)]
struct RulesVerifyJsonOutput {
    applied: bool,
    status: RuleDbStatus,
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn create() -> anyhow::Result<Self> {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        for attempt in 0..32_u32 {
            let mut hasher = RandomState::new().build_hasher();
            hasher.write_u32(pid);
            hasher.write_u32(attempt);
            let candidate = base.join(format!("krait-verify-{:016x}", hasher.finish()));
            #[cfg_attr(not(unix), allow(unused_mut))]
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&candidate) {
                Ok(()) => return Ok(Self(candidate)),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!(
                            "failed to create temporary verification directory: {}",
                            candidate.display()
                        )
                    });
                }
            }
        }
        bail!("failed to allocate unique temporary directory for rule verification")
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let bundle = Bundle::load(cli.lang)?;

    match cli.command {
        Commands::Clean(args) => run_clean(args, cli.json, &bundle),
        Commands::Disk(args) => run_disk(args, cli.json, &bundle),
        Commands::Processes(args) => run_processes(args, cli.json, &bundle),
        Commands::Startup(args) => match args.command {
            StartupCommand::List => run_startup_list(cli.json, &bundle),
        },
        Commands::Health(args) => run_health(args, cli.json, &bundle),
        Commands::Scan(args) => run_scan(args, cli.json, &bundle),
        Commands::Quarantine(args) => run_quarantine(args, cli.json, &bundle),
        Commands::Rules(args) => run_rules(args, cli.json, &bundle),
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

fn run_processes(args: ProcessesArgs, json: bool, bundle: &Bundle) -> anyhow::Result<()> {
    let platform = native_platform();
    let mut monitor = ProcessMonitor::new();
    let empty = HashSet::new();
    let snapshot: ProcessSnapshot = monitor
        .sample(platform.processes.as_ref(), &empty, &empty)
        .context("failed to sample processes")?;

    let security_findings = if args.deep {
        let data_dir = resolve_data_dir(args.data_dir)?;
        let store =
            LocalStore::open(&data_dir.join(STORE_FILE_NAME)).context("failed to open store")?;
        let scanner = build_scanner(&data_dir, &store, &platform)?;
        let elev = (args.ram && args.elevate).then_some(platform.elevation.as_ref());
        let findings = scanner
            .scan_processes_deep(platform.processes.as_ref(), Some(&store), args.ram, elev)
            .context("failed to inspect running processes")?;
        Some(findings)
    } else {
        None
    };

    if json {
        let output = ProcessesJsonOutput {
            raw: snapshot.raw,
            groups: snapshot.groups,
            heavy_disk_writers: snapshot.heavy_disk_writers,
            security_findings,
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

        if let Some(ref findings) = security_findings {
            println!();
            println!("{}", bundle.t("security.scan_summary"));
            print_security_findings(findings, bundle);
        }
    }

    Ok(())
}

fn format_signature_status(status: &SignatureStatus, bundle: &Bundle) -> String {
    match status {
        SignatureStatus::Verified {
            publisher,
            authority,
        } => {
            let base = bundle.t("signature.verified");
            let authority_str =
                bundle.format("signature.verified_authority", &[("authority", authority)]);
            match publisher
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(pub_name) => {
                    let pub_str =
                        bundle.format("signature.verified_publisher", &[("publisher", pub_name)]);
                    format!("{base} — {pub_str}, {authority_str}")
                }
                None => format!("{base} — {authority_str}"),
            }
        }
        SignatureStatus::Unsigned => bundle.t("signature.unsigned").to_owned(),
        SignatureStatus::InvalidOrTampered { reason } => {
            let base = bundle.t("signature.invalid");
            let reason_str = bundle.format("signature.invalid_reason", &[("reason", reason)]);
            format!("{base} — {reason_str}")
        }
        SignatureStatus::Unknown => bundle.t("signature.unknown").to_owned(),
    }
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
        for entry in &entries {
            let origin_key = match entry.origin {
                StartupOrigin::StandardInstallDir => "startup.origin_standard",
                StartupOrigin::SystemLocation => "startup.origin_system",
                StartupOrigin::UserProfile => "startup.origin_user",
                StartupOrigin::UserTempOrDownloads => "startup.origin_temp",
                StartupOrigin::Unknown => "startup.origin_unknown",
            };
            let signature_label = format_signature_status(&entry.signature_status, bundle);
            let impact_label = format!("{:?}", entry.impact);
            println!(
                "- {} [{}] ({}) | {} | {} | {}",
                entry.name,
                if entry.enabled { "on" } else { "off" },
                bundle.t(origin_key),
                signature_label,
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

fn run_scan(args: ScanArgs, json: bool, bundle: &Bundle) -> anyhow::Result<()> {
    let platform = native_platform();
    let (mode, roots) = if !args.paths.is_empty() {
        (ScanMode::Custom, args.paths)
    } else if args.full {
        (
            ScanMode::Full,
            resolve_full_scan_roots(platform.hardware.as_ref())?,
        )
    } else {
        (ScanMode::Quick, resolve_quick_scan_roots())
    };

    let data_dir = resolve_data_dir(args.data_dir)?;
    let store =
        LocalStore::open(&data_dir.join(STORE_FILE_NAME)).context("failed to open local store")?;
    let scanner = build_scanner(&data_dir, &store, &platform)?;
    let cancel = AtomicBool::new(false);
    let report = scanner
        .scan_paths(&roots, mode, Some(&store), &cancel, |_, _| {})
        .context("failed to execute security scan")?;

    if json {
        print_json(&report)?;
    } else {
        let ms_str = report.duration_ms.to_string();
        let skipped_str = report.skipped_files.to_string();
        let cached_str = report.cached_clean_files.to_string();

        println!("{}", bundle.t("security.scan_summary"));
        println!(
            "  {}",
            bundle.format("security.scan_duration", &[("ms", &ms_str)])
        );
        if report.skipped_files > 0 {
            println!(
                "  {}",
                bundle.format("security.scan_skipped", &[("count", &skipped_str)])
            );
        }
        if report.cached_clean_files > 0 {
            println!(
                "  {}",
                bundle.format("security.scan_cached_clean", &[("count", &cached_str)])
            );
        }
        if report.findings.is_empty() {
            println!("  {}", bundle.t("security.scan_clean_title"));
            println!("  {}", bundle.t("security.scan_clean_body"));
        } else {
            print_security_findings(&report.findings, bundle);
        }
    }

    Ok(())
}

fn run_quarantine(args: QuarantineArgs, json: bool, bundle: &Bundle) -> anyhow::Result<()> {
    match args.command {
        QuarantineCommand::List { data_dir } => {
            let dir = resolve_data_dir(data_dir)?;
            let store_path = dir.join(STORE_FILE_NAME);
            let entries = if store_path.exists() {
                let store = LocalStore::open(&store_path).context("failed to open local store")?;
                store
                    .list_quarantine_entries()
                    .context("failed to list quarantine entries")?
            } else {
                Vec::new()
            };

            if json {
                print_json(&entries)?;
            } else {
                println!("{}", bundle.t("security.quarantine_title"));
                if entries.is_empty() {
                    println!("  {}", bundle.t("security.quarantine_empty"));
                } else {
                    for entry in &entries {
                        println!(
                            "- {} | {} | {} | {} | {}",
                            entry.id,
                            entry.original_path.display(),
                            format_bytes(entry.size_bytes),
                            entry.sha256,
                            bundle.render(&entry.summary)
                        );
                    }
                }
            }
        }
        QuarantineCommand::Restore { id, dest, data_dir } => {
            let platform = native_platform();
            let dir = resolve_data_dir(data_dir)?;
            let store = LocalStore::open(&dir.join(STORE_FILE_NAME))
                .context("failed to open local store")?;
            let vault = QuarantineVault::open(&dir.join(QUARANTINE_DIR_NAME), platform.secrets)
                .context("failed to open quarantine vault")?;
            let restored_path = vault
                .restore_file(&id, dest.as_deref(), &store)
                .context("failed to restore quarantined file")?;

            if json {
                print_json(&QuarantineRestoreJsonOutput { id, restored_path })?;
            } else {
                let path_str = restored_path.display().to_string();
                println!(
                    "{}",
                    bundle.format(
                        "security.quarantine_restored_notice",
                        &[("path", &path_str)]
                    )
                );
            }
        }
        QuarantineCommand::Delete { id, data_dir } => {
            let platform = native_platform();
            let dir = resolve_data_dir(data_dir)?;
            let store = LocalStore::open(&dir.join(STORE_FILE_NAME))
                .context("failed to open local store")?;
            let vault = QuarantineVault::open(&dir.join(QUARANTINE_DIR_NAME), platform.secrets)
                .context("failed to open quarantine vault")?;
            vault
                .delete_entry(&id, &store)
                .context("failed to delete quarantined entry")?;

            if json {
                print_json(&QuarantineDeleteJsonOutput { id, deleted: true })?;
            } else {
                println!("{}", bundle.t("security.quarantine_deleted_notice"));
            }
        }
    }

    Ok(())
}

fn run_rules(args: RulesArgs, json: bool, bundle: &Bundle) -> anyhow::Result<()> {
    match args.command {
        RulesCommand::Status { data_dir } => {
            let dir = resolve_data_dir(data_dir)?;
            let store_path = dir.join(STORE_FILE_NAME);
            let stored_status = if store_path.exists() {
                let store = LocalStore::open(&store_path).context("failed to open local store")?;
                store
                    .load_rule_db_status()
                    .context("failed to load rule database status")?
            } else {
                None
            };

            let status = match stored_status {
                Some(s) => s,
                None => {
                    let rules_dir = dir.join(RULES_DIR_NAME);
                    let extra_dir = rules_dir.is_dir().then_some(rules_dir.as_path());
                    let engine = YaraEngine::compile_with_extra_dir(extra_dir)
                        .context("failed to compile YARA-X rules")?;
                    let hash_db_path = dir.join(HASH_DB_FILE_NAME);
                    let hash_count = if hash_db_path.exists() {
                        HashIocDb::open(&hash_db_path)
                            .context("failed to open hash IOC database")?
                            .hash_count()
                    } else {
                        0
                    };
                    RuleDbStatus {
                        version: BUNDLED_STARTER_VERSION.to_owned(),
                        rule_count: engine.rule_count(),
                        hash_count,
                        signed_by_key_id: None,
                        updated_unix_secs: 0,
                        using_bundled_starter: true,
                    }
                }
            };

            if json {
                print_json(&status)?;
            } else {
                print_rule_db_status(&status, bundle);
            }
        }
        RulesCommand::Verify {
            bundle_dir,
            pubkey,
            apply,
            data_dir,
        } => {
            let pubkey_bytes = parse_pubkey_hex(&pubkey)?;
            let dir = resolve_data_dir(data_dir)?;
            let status = if apply {
                let store = LocalStore::open(&dir.join(STORE_FILE_NAME))
                    .context("failed to open local store")?;
                let current_version = extract_non_starter_version(&store)?;
                let mut hash_db = HashIocDb::open(&dir.join(HASH_DB_FILE_NAME))
                    .context("failed to open hash IOC database")?;
                let rules_dir = dir.join(RULES_DIR_NAME);
                let updated = SignedDbUpdater::verify_and_apply_bundle(
                    &bundle_dir,
                    &pubkey_bytes,
                    current_version.as_deref(),
                    &rules_dir,
                    &mut hash_db,
                )
                .context("failed to verify and apply signed rule bundle")?;
                store
                    .save_rule_db_status(&updated)
                    .context("failed to save updated rule database status")?;
                updated
            } else {
                // Read current version only if krait.db already exists so dry-run never creates
                // or populates data_dir, while matching --apply downgrade validation.
                let current_version = read_current_non_starter_version(&dir)?;
                let staging = TempDirGuard::create()?;
                let staging_rules = staging.path().join(RULES_DIR_NAME);
                let mut temp_hash_db = HashIocDb::open(&staging.path().join(HASH_DB_FILE_NAME))
                    .context("failed to initialize temporary verification hash DB")?;
                SignedDbUpdater::verify_and_apply_bundle(
                    &bundle_dir,
                    &pubkey_bytes,
                    current_version.as_deref(),
                    &staging_rules,
                    &mut temp_hash_db,
                )
                .context("failed to verify signed rule bundle")?
            };

            if json {
                print_json(&RulesVerifyJsonOutput {
                    applied: apply,
                    status,
                })?;
            } else if apply {
                println!(
                    "{}",
                    bundle.format(
                        "security.db_import_success",
                        &[("version", &status.version)]
                    )
                );
                print_rule_db_status(&status, bundle);
            } else {
                print_rule_db_status(&status, bundle);
            }
        }
    }

    Ok(())
}

fn build_scanner(
    data_dir: &Path,
    store: &LocalStore,
    platform: &krait_platform::PlatformBundle,
) -> anyhow::Result<SecurityScanner> {
    let status = store
        .load_rule_db_status()
        .context("failed to load rule database status")?;
    let rules_dir = data_dir.join(RULES_DIR_NAME);
    let extra_dir = rules_dir.is_dir().then_some(rules_dir.as_path());
    let yara = Arc::new(
        YaraEngine::compile_with_extra_dir(extra_dir).context("failed to compile YARA-X rules")?,
    );
    let hash_db = Arc::new(Mutex::new(
        HashIocDb::open(&data_dir.join(HASH_DB_FILE_NAME))
            .context("failed to open hash IOC database")?,
    ));
    let db_version = status.map_or_else(|| BUNDLED_STARTER_VERSION.to_owned(), |s| s.version);

    let mut exclusions = store
        .list_exclusions()
        .context("failed to load exclusions")?;
    exclusions.push(data_dir.join(QUARANTINE_DIR_NAME));
    exclusions.push(data_dir.join(RULES_DIR_NAME));

    let options = ScanOptions {
        exclusions,
        ..ScanOptions::default()
    };
    Ok(SecurityScanner::new(
        yara,
        hash_db,
        platform.signatures.clone(),
        platform.memory.clone(),
        db_version,
        options,
    ))
}

fn print_security_findings(findings: &[ThreatVerdict], bundle: &Bundle) {
    if findings.is_empty() {
        println!("  {}", bundle.t("security.no_findings"));
        return;
    }

    for verdict in findings {
        let verdict_key = match verdict.verdict {
            VerdictKind::Clean => "security.verdict_clean",
            VerdictKind::Suspicious => "security.verdict_suspicious",
            VerdictKind::Malicious => "security.verdict_malicious",
        };
        let score_str = verdict.score.to_string();
        let location = match (&verdict.target_pid, &verdict.target_path) {
            (Some(pid), Some(path)) => format!(" (PID {pid}, {})", path.display()),
            (Some(pid), None) => format!(" (PID {pid})"),
            (None, Some(path)) => format!(" ({})", path.display()),
            (None, None) => String::new(),
        };
        println!(
            "- [{}] {}{} | {}",
            bundle.t(verdict_key),
            verdict.target_name,
            location,
            bundle.format("security.score_label", &[("score", &score_str)])
        );
        for item in &verdict.evidence {
            let layer_key = match item.layer {
                DetectionLayer::HashIoc => "security.layer_hash_ioc",
                DetectionLayer::YaraX => "security.layer_yara_x",
                DetectionLayer::StaticHeuristics => "security.layer_static_heuristics",
                DetectionLayer::ScriptCmdline => "security.layer_script_cmdline",
                DetectionLayer::ProcessRam => "security.layer_process_ram",
                DetectionLayer::TrustGuard => "security.layer_trust_guard",
                DetectionLayer::CloudHash => "security.layer_cloud_hash",
                DetectionLayer::IdleTrap => "security.layer_idle_trap",
            };
            println!(
                "  * [{}] {}",
                bundle.t(layer_key),
                bundle.render(&item.summary)
            );
        }
    }
}

fn print_rule_db_status(status: &RuleDbStatus, bundle: &Bundle) {
    println!("{}", bundle.t("security.db_title"));
    let badge_key = if status.using_bundled_starter {
        "security.db_bundled_badge"
    } else {
        "security.db_signed_badge"
    };
    println!("  {}", bundle.t(badge_key));
    println!("  {}: {}", bundle.t("security.db_version"), status.version);
    println!(
        "  {}: {}",
        bundle.t("security.db_rules_count"),
        status.rule_count
    );
    println!(
        "  {}: {}",
        bundle.t("security.db_hashes_count"),
        status.hash_count
    );
    if let Some(ref key_id) = status.signed_by_key_id {
        println!("  {}: {key_id}", bundle.t("security.db_signer"));
    }
}

fn extract_non_starter_version(store: &LocalStore) -> anyhow::Result<Option<String>> {
    Ok(store
        .load_rule_db_status()
        .context("failed to read current rule database status")?
        .filter(|s| !s.using_bundled_starter && s.version != BUNDLED_STARTER_VERSION)
        .map(|s| s.version))
}

fn read_current_non_starter_version(data_dir: &Path) -> anyhow::Result<Option<String>> {
    let store_path = data_dir.join(STORE_FILE_NAME);
    if !store_path.is_file() {
        return Ok(None);
    }
    let store = LocalStore::open(&store_path).context("failed to open local store")?;
    extract_non_starter_version(&store)
}

fn parse_pubkey_hex(raw: &str) -> anyhow::Result<[u8; 32]> {
    if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("Ed25519 public key must be exactly 64 ASCII hex characters");
    }
    let decoded = hex::decode(raw).context("failed to decode Ed25519 public key hex")?;
    let bytes: [u8; 32] = decoded
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("Ed25519 public key must decode to 32 bytes"))?;
    Ok(bytes)
}

fn resolve_data_dir(explicit: Option<PathBuf>) -> anyhow::Result<PathBuf> {
    if let Some(path) = explicit {
        return Ok(path);
    }
    #[cfg(target_os = "windows")]
    {
        let base = std::env::var_os("LOCALAPPDATA")
            .filter(|v| !v.is_empty())
            .context("LOCALAPPDATA environment variable is unavailable")?;
        Ok(PathBuf::from(base).join("Krait"))
    }
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .context("HOME environment variable is unavailable")?;
        Ok(PathBuf::from(home)
            .join("Library")
            .join("Application Support")
            .join("Krait"))
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(xdg).join("krait"));
        }
        let home = std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .context("HOME environment variable is unavailable")?;
        Ok(PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("krait"))
    }
}

fn resolve_quick_scan_roots() -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    #[cfg(target_os = "windows")]
    {
        if let Some(profile) = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
            let base = PathBuf::from(profile);
            candidates.push(base.join("Downloads"));
            candidates.push(base.join("Desktop"));
        }
        if let Some(appdata) = std::env::var_os("APPDATA").filter(|v| !v.is_empty()) {
            candidates.push(
                PathBuf::from(appdata)
                    .join("Microsoft")
                    .join("Windows")
                    .join("Start Menu")
                    .join("Programs")
                    .join("Startup"),
            );
        }
        candidates.push(std::env::temp_dir());
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            let base = PathBuf::from(home);
            candidates.push(base.join("Downloads"));
            candidates.push(base.join("Desktop"));
            candidates.push(base.join("Library").join("LaunchAgents"));
        }
        candidates.push(std::env::temp_dir());
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            let base = PathBuf::from(home);
            candidates.push(base.join("Downloads"));
            candidates.push(base.join("Desktop"));
            candidates.push(base.join(".config").join("autostart"));
        }
        candidates.push(std::env::temp_dir());
    }

    let mut seen = HashSet::new();
    candidates
        .into_iter()
        .filter(|path| path.is_dir() && seen.insert(path.clone()))
        .collect()
}

fn resolve_full_scan_roots(hardware: &dyn HardwareBackend) -> anyhow::Result<Vec<PathBuf>> {
    let drives = hardware
        .list_drives()
        .context("failed to list mounted drives for full scan")?;
    let mut seen = HashSet::new();
    let roots: Vec<PathBuf> = drives
        .into_iter()
        .map(|d| d.mount_point)
        .filter(|path| !path.as_os_str().is_empty() && path.exists() && seen.insert(path.clone()))
        .collect();
    if roots.is_empty() {
        bail!("no mounted drives found for full scan");
    }
    Ok(roots)
}

fn print_json<T: Serialize>(value: &T) -> anyhow::Result<()> {
    let serialized = serde_json::to_string_pretty(value).context("failed to serialize JSON")?;
    println!("{serialized}");
    Ok(())
}
