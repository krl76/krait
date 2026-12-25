//! Thin cross-platform CLI for Krait safe cleanup, disk analysis, processes,
//! startup, hardware health, and Wave 2 local-first anti-malware workflows.

mod i18n;

use std::collections::HashSet;
use std::collections::hash_map::RandomState;
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, bail};
use clap::{ArgGroup, Args, Parser, Subcommand, ValueEnum};
use krait_cli::chameleon::{build_chameleon_rescue_args, run_chameleon_reexec};
use krait_cli::elevation::{
    SmartElevationLauncher, select_chameleon_ram_elevation, validate_sibling_daemon_binary_in_dir,
};
use krait_common::elevation::{ElevatedRequest, ElevatedResponse, map_elevated_error};
use krait_common::guard::{
    DaemonMode, DaemonStatus, GpuMetrics, IdleTrapFinding, ServiceAction, SmartProfile,
    TamperFinding, TamperKind, TamperRepairResult, TamperSeverity, TimelineSample, TimelineSpike,
};
use krait_common::i18n::{LocaleCode, LocalizedText};
use krait_common::models::{
    CacheCategory, CachePreview, CleanupSummary, DiskNode, HardwareHealthReport, HogKind,
    StaleCategory, StaleFileItem, StartupOrigin,
};
use krait_common::privacy::{
    ConnectionProtocol, ConnectionState, InstalledAppInfo, LeftoverKind, MediaDeviceKind,
    MediaUsageEntry, NetworkAuditFinding, NetworkAuditKind, NetworkConnection, NetworkRiskKind,
    PrivacySettings,
};
use krait_common::security::{
    DetectionLayer, RuleDbStatus, ScanMode, SecurityScanReport, SignatureStatus, ThreatVerdict,
    VerdictKind,
};
use krait_common::store::LocalStore;
use krait_engine::hash_db::HashIocDb;
use krait_engine::quarantine::QuarantineVault;
use krait_engine::scanner::{ScanOptions, SecurityScanner};
use krait_engine::updater::SignedDbUpdater;
use krait_engine::yara_engine::{BUNDLED_STARTER_VERSION, YaraEngine};
use krait_ipc::client::IpcClient;
use krait_ipc::protocol::{IpcRequest, IpcResponse};
use krait_ipc::transport::{
    candidate_ipc_endpoints, current_user_allowed_peer, default_ipc_endpoint,
    remove_authorized_peer_file, system_service_data_dir, write_authorized_peer_file,
};
use krait_platform::native_platform;
use krait_platform::traits::{ElevationLauncher, HardwareBackend};
use krait_remediation::caches::{
    CacheTargetConfig, CacheTargetEntry, DEV_CACHE_MIN_BYTES, NativeDockerProbe, apply_safe_caches,
    preview_safe_caches,
};
use krait_remediation::disk::{DiskScanOptions, scan_disk_and_stale};
use krait_remediation::duplicates::{DuplicateOptions, find_exact_duplicates};
use krait_remediation::leftovers::{
    default_app_data_roots, inspect_app_footprint, scan_orphaned_leftovers,
};
use krait_remediation::startup::StartupAuditor;
use krait_remediation::tamper::TamperAuditor;
use krait_telemetry::hardware::collect_hardware_health;
use krait_telemetry::netwatch::{inspect_network_connections, run_network_audit};
use krait_telemetry::processes::{ProcessMonitor, ProcessSnapshot};
use krait_telemetry::timeline::detect_timeline_spikes;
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

    /// Internal flag set when re-executed under a neutral Chameleon process name.
    #[arg(long = "chameleon-child", global = true, hide = true)]
    chameleon_child: bool,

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
    /// Run a standalone rescue sweep with optional Chameleon neutral-name re-execution.
    Rescue(RescueArgs),
    /// Inspect the 24-hour performance timeline, load spikes, GPU metrics, and Idle-Trap findings.
    Timeline(TimelineArgs),
    /// Audit OS security tampering indicators and optionally run targeted safe repairs.
    Audit(AuditArgs),
    /// Manage the opt-in kraitd background guard daemon and Smart Profiles.
    Daemon(DaemonArgs),
    /// Inspect live per-process network connections with local Stratum/mining-pool matching.
    Netwatch(NetwatchArgs),
    /// Inspect active camera/microphone access and Wave 3B privacy guard preferences.
    Privacy(PrivacyArgs),
    /// Preview orphaned app-data leftovers or an installed app's full disk and startup footprint.
    Leftovers(LeftoversArgs),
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

#[derive(Debug, Args)]
struct RescueArgs {
    /// Re-launch the rescue sweep under a randomized neutral binary name.
    #[arg(long = "chameleon")]
    chameleon: bool,

    /// Explicit file or folder target to scan (scans quick risk locations when omitted).
    #[arg(long = "target")]
    target: Option<PathBuf>,

    /// Also run deep 6-layer inspection on live running processes.
    #[arg(long = "deep-processes")]
    deep_processes: bool,

    /// Include bounded RAM YARA-X scanning of live processes.
    #[arg(long = "ram")]
    ram: bool,

    /// Allow invoking elevation when RAM scanning requires administrator approval.
    #[arg(long = "elevate")]
    elevate: bool,

    /// Override Krait's local data directory.
    #[arg(long = "data-dir")]
    data_dir: Option<PathBuf>,

    /// Optional kraitd IPC endpoint override (used with --elevate).
    #[arg(long = "endpoint")]
    endpoint: Option<String>,
}

#[derive(Debug, Args)]
struct TimelineArgs {
    /// Time window in hours (1..=24).
    #[arg(long = "hours", default_value_t = 24)]
    hours: u32,

    /// Override Krait's local data directory.
    #[arg(long = "data-dir")]
    data_dir: Option<PathBuf>,

    /// Optional kraitd IPC endpoint override.
    #[arg(long = "endpoint")]
    endpoint: Option<String>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum RepairKindArg {
    Hosts,
    Defender,
    #[value(name = "ld-preload")]
    LdPreload,
}

#[derive(Debug, Args)]
struct AuditArgs {
    /// Audit OS-level tampering and security bypasses.
    #[arg(long = "system")]
    system: bool,

    /// Audit network configuration tampering (proxy, custom DNS, user root CAs, exposed ports).
    #[arg(long = "network")]
    network: bool,

    /// Optional tampering category to repair safely.
    #[arg(long = "repair-kind", requires = "repair_target")]
    repair_kind: Option<RepairKindArg>,

    /// Specific target entry to repair (requires --repair-kind).
    #[arg(long = "repair-target", requires = "repair_kind")]
    repair_target: Option<String>,

    /// Allow invoking elevation when safe repair requires administrator approval.
    #[arg(long = "elevate")]
    elevate: bool,

    /// Override Krait's local data directory.
    #[arg(long = "data-dir")]
    data_dir: Option<PathBuf>,

    /// Optional kraitd IPC endpoint override.
    #[arg(long = "endpoint")]
    endpoint: Option<String>,
}

#[derive(Debug, Args)]
struct NetwatchArgs {
    /// Optional kraitd IPC endpoint override.
    #[arg(long = "endpoint")]
    endpoint: Option<String>,

    /// Override Krait's local data directory.
    #[arg(long = "data-dir")]
    data_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct PrivacyArgs {
    /// Override Krait's local data directory.
    #[arg(long = "data-dir")]
    data_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct LeftoversArgs {
    /// Optional custom app-data root override(s) instead of host OS defaults.
    #[arg(long = "root")]
    roots: Vec<PathBuf>,

    /// Inspect full disk and startup footprint for a specific installed application.
    #[arg(long = "app")]
    app: Option<String>,

    /// Override Krait's local data directory.
    #[arg(long = "data-dir")]
    data_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ProfileArg {
    Standard,
    Afk,
    Focus,
}

#[derive(Debug, Args)]
struct DaemonArgs {
    /// Override Krait's local data directory.
    #[arg(long = "data-dir", global = true)]
    data_dir: Option<PathBuf>,

    /// Optional kraitd IPC endpoint override.
    #[arg(long = "endpoint", global = true)]
    endpoint: Option<String>,

    #[command(subcommand)]
    command: DaemonCommand,
}

#[derive(Debug, Subcommand)]
enum DaemonCommand {
    /// Show background guard daemon and service status.
    Status,
    /// Start kraitd for the current user session without installing a system service.
    StartSession,
    /// Stop a running kraitd daemon cleanly over local IPC.
    Stop,
    /// Install and start kraitd as an OS service via one-shot elevation.
    Install,
    /// Stop and uninstall the kraitd OS service cleanly.
    Uninstall,
    /// Switch the active Smart Profile (standard, afk, focus).
    Profile {
        #[arg(value_enum)]
        profile: ProfileArg,
    },
}

#[derive(Debug, Serialize)]
struct RescueJsonOutput {
    chameleon_active: bool,
    process_name: String,
    file_scan: SecurityScanReport,
    process_findings: Vec<ThreatVerdict>,
    tamper_findings: Vec<TamperFinding>,
}

#[derive(Debug, Serialize)]
struct TimelineJsonOutput {
    window_hours: u32,
    source: &'static str,
    samples: Vec<TimelineSample>,
    spikes: Vec<TimelineSpike>,
    idle_trap_findings: Vec<IdleTrapFinding>,
    gpus: Vec<GpuMetrics>,
}

#[derive(Debug, Serialize)]
struct AuditJsonOutput {
    findings: Vec<TamperFinding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    repair: Option<TamperRepairResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    network_source: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    network_findings: Option<Vec<NetworkAuditFinding>>,
}

#[derive(Debug, Serialize)]
struct NetworkAuditJsonOutput {
    source: &'static str,
    findings: Vec<NetworkAuditFinding>,
}

#[derive(Debug, Serialize)]
struct NetwatchJsonOutput {
    source: &'static str,
    connections: Vec<NetworkConnection>,
}

#[derive(Debug, Serialize)]
struct PrivacyJsonOutput {
    media_usage: Vec<MediaUsageEntry>,
    settings: PrivacySettings,
}

#[derive(Debug, Serialize)]
struct DaemonStopJsonOutput {
    stopped: bool,
    ipc_endpoint: String,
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
        Commands::Rescue(args) => {
            run_rescue(args, cli.chameleon_child, cli.lang, cli.json, &bundle)
        }
        Commands::Timeline(args) => run_timeline(args, cli.json, &bundle),
        Commands::Audit(args) => run_audit(args, cli.json, &bundle),
        Commands::Daemon(args) => run_daemon(args, cli.json, &bundle),
        Commands::Netwatch(args) => run_netwatch(args, cli.json, &bundle),
        Commands::Privacy(args) => run_privacy(args, cli.json, &bundle),
        Commands::Leftovers(args) => run_leftovers(args, cli.json, &bundle),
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
        let elev_launcher: Option<Box<dyn ElevationLauncher>> = if args.ram && args.elevate {
            Some(Box::new(SmartElevationLauncher::with_endpoints(
                candidate_ipc_endpoints(&data_dir),
                platform.elevation.clone(),
            )))
        } else {
            None
        };
        let findings = scanner
            .scan_processes_deep(
                platform.processes.as_ref(),
                Some(&store),
                args.ram,
                elev_launcher.as_deref(),
            )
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
    if let Some(env_dir) = std::env::var_os("KRAIT_DATA_DIR").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(env_dir));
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

fn run_rescue(
    args: RescueArgs,
    chameleon_child: bool,
    lang: LocaleCode,
    json: bool,
    bundle: &Bundle,
) -> anyhow::Result<()> {
    if args.chameleon && !chameleon_child {
        if !json {
            println!("{}", bundle.t("cli.chameleon_launching"));
        }
        let forwarded = build_chameleon_rescue_args(
            lang.as_str(),
            json,
            args.target.as_deref(),
            args.deep_processes,
            args.ram,
            args.elevate,
            args.data_dir.as_deref(),
            args.endpoint.as_deref(),
        );

        let exit_code = run_chameleon_reexec(&forwarded)?;
        if exit_code != 0 {
            std::process::exit(exit_code);
        }
        return Ok(());
    }

    let platform = native_platform();
    let data_dir = resolve_data_dir(args.data_dir)?;
    let endpoints = resolve_candidate_endpoints(&data_dir, args.endpoint);
    let store =
        LocalStore::open(&data_dir.join(STORE_FILE_NAME)).context("failed to open local store")?;
    let scanner = build_scanner(&data_dir, &store, &platform)?;

    let (mode, roots) = match args.target {
        Some(target) => (ScanMode::Custom, vec![target]),
        None => (ScanMode::Quick, resolve_quick_scan_roots()),
    };

    let cancel = AtomicBool::new(false);
    let file_scan = scanner
        .scan_paths(&roots, mode, Some(&store), &cancel, |_, _| {})
        .context("failed to execute rescue file scan")?;

    let process_findings = if args.deep_processes || args.ram {
        let elev_launcher: Option<Box<dyn ElevationLauncher>> = if args.ram && args.elevate {
            if chameleon_child {
                let ipc_only = select_chameleon_ram_elevation(&endpoints);
                if ipc_only.is_none() {
                    eprintln!(
                        "warning: kraitd is offline; Chameleon rescue cannot launch krait-elevate from its ephemeral temp directory and will proceed with unprivileged RAM inspection"
                    );
                }
                ipc_only
            } else {
                Some(Box::new(SmartElevationLauncher::with_endpoints(
                    endpoints,
                    platform.elevation.clone(),
                )))
            }
        } else {
            None
        };
        scanner
            .scan_processes_deep(
                platform.processes.as_ref(),
                Some(&store),
                args.ram,
                elev_launcher.as_deref(),
            )
            .context("failed to execute rescue process scan")?
    } else {
        Vec::new()
    };

    let tamper_findings =
        TamperAuditor::audit(&platform).context("failed to audit OS tampering during rescue")?;

    let process_name = std::env::current_exe()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_else(|| "krait".to_string());

    let output = RescueJsonOutput {
        chameleon_active: chameleon_child,
        process_name,
        file_scan,
        process_findings,
        tamper_findings,
    };

    if json {
        print_json(&output)?;
    } else {
        println!("{}", bundle.t("security.scan_summary"));
        if output.file_scan.findings.is_empty() {
            println!("  {}", bundle.t("security.scan_clean_title"));
            println!("  {}", bundle.t("security.scan_clean_body"));
        } else {
            print_security_findings(&output.file_scan.findings, bundle);
        }
        if !output.process_findings.is_empty() {
            println!();
            print_security_findings(&output.process_findings, bundle);
        }
        println!();
        print_tamper_findings(&output.tamper_findings, bundle);
    }

    Ok(())
}

fn run_timeline(args: TimelineArgs, json: bool, bundle: &Bundle) -> anyhow::Result<()> {
    let window_hours = args.hours.clamp(1, 24);
    let window_secs = u64::from(window_hours).saturating_mul(3600);
    let data_dir = resolve_data_dir(args.data_dir)?;
    let endpoints = resolve_candidate_endpoints(&data_dir, args.endpoint);

    let (source, samples, spikes, idle_trap_findings) = match IpcClient::call_first_available(
        &endpoints,
        Duration::from_secs(2),
        &IpcRequest::GetTimeline { window_secs },
    ) {
        Ok((used_ep, IpcResponse::Timeline { samples, spikes })) => {
            let client = IpcClient::new(used_ep).with_timeout(Duration::from_secs(2));
            let findings = match client.call(&IpcRequest::ListIdleTrapFindings { limit: 50 }) {
                Ok(IpcResponse::IdleTrapFindings { findings }) => findings,
                _ => Vec::new(),
            };
            ("daemon", samples, spikes, findings)
        }
        _ => {
            let store_path = data_dir.join(STORE_FILE_NAME);
            if store_path.is_file() {
                let store = LocalStore::open(&store_path).context("failed to open local store")?;
                let since =
                    unix_now_secs().saturating_sub(i64::try_from(window_secs).unwrap_or(86_400));
                let samples = store
                    .list_timeline_samples(since)
                    .context("failed to load timeline samples")?;
                let spikes = detect_timeline_spikes(&samples);
                let findings = store
                    .list_idle_trap_findings(50)
                    .context("failed to load Idle-Trap findings")?;
                ("local_store", samples, spikes, findings)
            } else {
                ("local_store", Vec::new(), Vec::new(), Vec::new())
            }
        }
    };

    let platform = native_platform();
    let gpus = platform.gpu.query_gpus().unwrap_or_default();

    let output = TimelineJsonOutput {
        window_hours,
        source,
        samples,
        spikes,
        idle_trap_findings,
        gpus,
    };

    if json {
        print_json(&output)?;
    } else {
        println!("{}", bundle.t("timeline.title"));
        if output.samples.is_empty() {
            println!("  {}", bundle.t("timeline.samples_empty"));
        }

        println!("{}", bundle.t("timeline.spikes_title"));
        if output.spikes.is_empty() {
            println!("  {}", bundle.t("timeline.spikes_empty"));
        } else {
            for spike in &output.spikes {
                let ctx_key = if spike.during_idle {
                    "timeline.spike_during_idle"
                } else {
                    "timeline.spike_during_active"
                };
                println!(
                    "- {} ({})",
                    bundle.render(&spike.summary),
                    bundle.t(ctx_key)
                );
            }
        }

        println!("{}", bundle.t("timeline.idle_trap_title"));
        if output.idle_trap_findings.is_empty() {
            println!("  {}", bundle.t("timeline.idle_trap_empty"));
        } else {
            for finding in &output.idle_trap_findings {
                let score_str = finding.score.to_string();
                println!(
                    "- {} (PID {}) | {}",
                    finding.process_name,
                    finding.pid,
                    bundle.format("security.score_label", &[("score", &score_str)])
                );
                for ev in &finding.evidence {
                    println!("  * {}", bundle.render(&ev.summary));
                }
            }
        }

        println!("{}", bundle.t("timeline.gpu_title"));
        if output.gpus.is_empty() {
            println!("  {}", bundle.t("timeline.gpu_unavailable"));
        } else {
            for gpu in &output.gpus {
                let mut parts = Vec::new();
                if let Some(util) = gpu.utilization_percent {
                    let pct = format!("{util:.0}");
                    parts.push(bundle.format("timeline.gpu_util", &[("percent", &pct)]));
                }
                if let Some(temp) = gpu.temperature_celsius {
                    let t = temp.to_string();
                    parts.push(bundle.format("timeline.gpu_temp", &[("temp", &t)]));
                }
                if let (Some(used), Some(total)) = (gpu.memory_used_bytes, gpu.memory_total_bytes) {
                    let used_s = format_bytes(used);
                    let total_s = format_bytes(total);
                    parts.push(bundle.format(
                        "timeline.gpu_memory",
                        &[("used", &used_s), ("total", &total_s)],
                    ));
                }
                println!("- {} ({}) | {}", gpu.name, gpu.vendor, parts.join(" · "));
            }
        }
    }

    Ok(())
}

fn run_audit(args: AuditArgs, json: bool, bundle: &Bundle) -> anyhow::Result<()> {
    let run_network = args.network;
    let run_system = args.system || args.repair_kind.is_some() || !args.network;
    let platform = native_platform();

    if !run_system && run_network {
        let data_dir = resolve_data_dir(args.data_dir)?;
        let endpoints = resolve_candidate_endpoints(&data_dir, args.endpoint);
        let (source, findings) = collect_network_audit(&endpoints, &platform)?;

        if json {
            print_json(&NetworkAuditJsonOutput { source, findings })?;
        } else {
            print_network_audit_findings(&findings, bundle);
        }
        return Ok(());
    }

    let endpoints = if args.elevate || run_network {
        let data_dir = resolve_data_dir(args.data_dir)?;
        Some(resolve_candidate_endpoints(&data_dir, args.endpoint))
    } else {
        None
    };

    let repair = if let (Some(kind_arg), Some(target)) = (args.repair_kind, args.repair_target) {
        let kind = match kind_arg {
            RepairKindArg::Hosts => TamperKind::HostsHijack,
            RepairKindArg::Defender => TamperKind::DefenderExclusion,
            RepairKindArg::LdPreload => TamperKind::LdSoPreload,
        };
        let elev_launcher: Option<Box<dyn ElevationLauncher>> = if args.elevate {
            let eps = endpoints.clone().unwrap_or_default();
            Some(Box::new(SmartElevationLauncher::with_endpoints(
                eps,
                platform.elevation.clone(),
            )))
        } else {
            None
        };
        let result = TamperAuditor::repair(&platform, elev_launcher.as_deref(), kind, &target)
            .context("failed to repair OS tampering entry")?;
        Some(result)
    } else {
        None
    };

    let findings = TamperAuditor::audit(&platform).context("failed to audit OS tampering")?;
    let (network_source, network_findings) = if run_network {
        let eps = endpoints.unwrap_or_default();
        let (src, net_findings) = collect_network_audit(&eps, &platform)?;
        (Some(src), Some(net_findings))
    } else {
        (None, None)
    };

    let output = AuditJsonOutput {
        findings,
        repair,
        network_source,
        network_findings,
    };

    if json {
        print_json(&output)?;
    } else {
        if let Some(ref rep) = output.repair {
            if rep.repaired {
                println!(
                    "{}",
                    bundle.format("tamper.repaired_notice", &[("target", &rep.finding_id)])
                );
            }
            println!("  {}", bundle.render(&rep.detail));
        }
        print_tamper_findings(&output.findings, bundle);
        if let Some(ref net_findings) = output.network_findings {
            println!();
            print_network_audit_findings(net_findings, bundle);
        }
    }

    Ok(())
}

fn collect_network_connections(
    endpoints: &[String],
    platform: &krait_platform::PlatformBundle,
) -> anyhow::Result<(&'static str, Vec<NetworkConnection>)> {
    if let Ok((_, IpcResponse::Connections { connections })) = IpcClient::call_first_available(
        endpoints,
        Duration::from_secs(2),
        &IpcRequest::ListConnections,
    ) {
        return Ok(("daemon", connections));
    }

    let processes = platform.processes.list_processes().unwrap_or_default();
    let connections = inspect_network_connections(platform.network.as_ref(), &processes)
        .context("failed to inspect live network connections")?;
    Ok(("local", connections))
}

fn collect_network_audit(
    endpoints: &[String],
    platform: &krait_platform::PlatformBundle,
) -> anyhow::Result<(&'static str, Vec<NetworkAuditFinding>)> {
    if let Ok((_, IpcResponse::NetworkAudit { findings })) = IpcClient::call_first_available(
        endpoints,
        Duration::from_secs(2),
        &IpcRequest::AuditNetwork,
    ) {
        return Ok(("daemon", findings));
    }

    let processes = platform.processes.list_processes().unwrap_or_default();
    let connections = inspect_network_connections(platform.network.as_ref(), &processes)
        .context("failed to inspect network connections for audit")?;
    let findings = run_network_audit(platform.network.as_ref(), &connections)
        .context("failed to run network tampering audit")?;
    Ok(("local", findings))
}

fn run_netwatch(args: NetwatchArgs, json: bool, bundle: &Bundle) -> anyhow::Result<()> {
    let data_dir = resolve_data_dir(args.data_dir)?;
    let endpoints = resolve_candidate_endpoints(&data_dir, args.endpoint);
    let platform = native_platform();
    let (source, connections) = collect_network_connections(&endpoints, &platform)?;

    if json {
        print_json(&NetwatchJsonOutput {
            source,
            connections,
        })?;
    } else {
        println!("{}", bundle.t("netwatch.title"));
        println!("  {}", bundle.t("netwatch.offline_note"));
        if connections.is_empty() {
            println!("  {}", bundle.t("netwatch.empty"));
        } else {
            for conn in &connections {
                let proto = match conn.protocol {
                    ConnectionProtocol::Tcp => "TCP",
                    ConnectionProtocol::Udp => "UDP",
                };
                let state_key = match conn.state {
                    ConnectionState::Established => "netwatch.state_established",
                    ConnectionState::Listen => "netwatch.state_listen",
                    ConnectionState::SynSent => "netwatch.state_syn_sent",
                    ConnectionState::TimeWait => "netwatch.state_time_wait",
                    ConnectionState::CloseWait => "netwatch.state_close_wait",
                    ConnectionState::Other => "netwatch.state_other",
                };
                let risk_key = match conn.risk {
                    None => "netwatch.risk_safe",
                    Some(NetworkRiskKind::MiningPoolPort) => "netwatch.risk_mining_pool_port",
                    Some(NetworkRiskKind::MiningPoolHost) => "netwatch.risk_mining_pool_host",
                    Some(NetworkRiskKind::SuspiciousPort) => "netwatch.risk_suspicious_port",
                    Some(NetworkRiskKind::ExposedListener) => "netwatch.risk_exposed_listener",
                };
                let local = format_host_port(&conn.local_addr, conn.local_port);
                let remote = match (&conn.remote_addr, conn.remote_port) {
                    (Some(addr), Some(port)) => format_host_port(addr, port),
                    (Some(addr), None) => addr.clone(),
                    _ => "-".to_string(),
                };
                let proc_name = if conn.process_name.trim().is_empty() {
                    format!("PID {}", conn.pid)
                } else {
                    conn.process_name.clone()
                };
                println!(
                    "- {} (PID {}) | {} {} -> {} | {} | [{}]",
                    proc_name,
                    conn.pid,
                    proto,
                    local,
                    remote,
                    bundle.t(state_key),
                    bundle.t(risk_key)
                );
                if let Some(ref summary) = conn.risk_summary {
                    println!("  * {}", bundle.render(summary));
                }
            }
        }
    }

    Ok(())
}

fn format_host_port(addr: &str, port: u16) -> String {
    if addr.contains(':') && !addr.starts_with('[') {
        format!("[{addr}]:{port}")
    } else {
        format!("{addr}:{port}")
    }
}

fn print_network_audit_findings(findings: &[NetworkAuditFinding], bundle: &Bundle) {
    println!("{}", bundle.t("net_audit.title"));
    if findings.is_empty() {
        println!("  {}", bundle.t("net_audit.empty"));
        return;
    }
    for finding in findings {
        let sev_key = match finding.severity {
            TamperSeverity::Warning => "tamper.severity_warning",
            TamperSeverity::Critical => "tamper.severity_critical",
        };
        let kind_key = match finding.kind {
            NetworkAuditKind::SystemProxy => "net_audit.kind_system_proxy",
            NetworkAuditKind::CustomDns => "net_audit.kind_custom_dns",
            NetworkAuditKind::UserRootCa => "net_audit.kind_user_root_ca",
            NetworkAuditKind::ExposedListeningPort => "net_audit.kind_exposed_port",
        };
        println!(
            "- [{} | {}] {} ({})",
            bundle.t(sev_key),
            bundle.t(kind_key),
            bundle.render(&finding.summary),
            finding.target
        );
    }
}

fn run_privacy(args: PrivacyArgs, json: bool, bundle: &Bundle) -> anyhow::Result<()> {
    let platform = native_platform();
    let media_usage = platform
        .privacy
        .list_media_usage()
        .context("failed to inspect camera and microphone usage")?;

    let data_dir = resolve_data_dir(args.data_dir)?;
    let store_path = data_dir.join(STORE_FILE_NAME);
    let settings = if store_path.is_file() {
        let store = LocalStore::open(&store_path).context("failed to open local store")?;
        store
            .load_privacy_settings()
            .context("failed to load privacy settings")?
    } else {
        PrivacySettings::default()
    };

    let output = PrivacyJsonOutput {
        media_usage,
        settings,
    };

    if json {
        print_json(&output)?;
    } else {
        println!("{}", bundle.t("privacy.title"));
        println!("  {}", bundle.t("privacy.zero_bg_banner"));

        println!("{}", bundle.t("privacy.media_title"));
        if output.media_usage.is_empty() {
            println!("  {}", bundle.t("privacy.media_empty"));
        } else {
            for entry in &output.media_usage {
                let dev_key = match entry.device {
                    MediaDeviceKind::Camera => "privacy.device_camera",
                    MediaDeviceKind::Microphone => "privacy.device_microphone",
                };
                let state_key = if entry.active {
                    "privacy.media_active_badge"
                } else {
                    "privacy.media_recent_badge"
                };
                let pid_str = entry.pid.map(|p| format!(" (PID {p})")).unwrap_or_default();
                println!(
                    "- [{} | {}] {}{} — {}",
                    bundle.t(dev_key),
                    bundle.t(state_key),
                    entry.app_name,
                    pid_str,
                    entry.detail
                );
            }
        }

        let clipper_state = if output.settings.clipper_guard_enabled {
            "startup.enabled_badge"
        } else {
            "startup.disabled_badge"
        };
        println!(
            "{}: {} ({})",
            bundle.t("clipper.title"),
            bundle.t(clipper_state),
            bundle.t("clipper.zero_logging_badge")
        );

        let folder_state = if output.settings.sensitive_folder_watch_enabled {
            "startup.enabled_badge"
        } else {
            "startup.disabled_badge"
        };
        println!(
            "{}: {}",
            bundle.t("privacy.folder_watch_title"),
            bundle.t(folder_state)
        );
        if output.settings.watched_folders.is_empty() {
            println!("  {}", bundle.t("privacy.folder_empty"));
        } else {
            for folder in &output.settings.watched_folders {
                println!("  - {}", folder.display());
            }
        }
    }

    Ok(())
}

fn find_matching_app<'a>(
    apps: &'a [InstalledAppInfo],
    query: &str,
) -> Option<&'a InstalledAppInfo> {
    let needle = query.trim();
    if needle.is_empty() {
        return None;
    }

    let needle_lower = needle.to_lowercase();

    if let Some(exact) = apps.iter().find(|app| {
        app.display_name.to_lowercase() == needle_lower
            || app.id.to_lowercase() == needle_lower
            || app
                .bundle_id
                .as_deref()
                .is_some_and(|b| b.to_lowercase() == needle_lower)
    }) {
        return Some(exact);
    }

    apps.iter().find(|app| {
        app.display_name.to_lowercase().contains(&needle_lower)
            || app.id.to_lowercase().contains(&needle_lower)
            || app
                .bundle_id
                .as_deref()
                .is_some_and(|b| b.to_lowercase().contains(&needle_lower))
    })
}

fn leftover_kind_key(kind: LeftoverKind) -> &'static str {
    match kind {
        LeftoverKind::OrphanedAppData => "leftovers.kind_orphaned_data",
        LeftoverKind::AppCache => "leftovers.kind_app_cache",
        LeftoverKind::AppConfig => "leftovers.kind_app_config",
        LeftoverKind::AppStartupEntry => "leftovers.kind_app_startup",
    }
}

fn run_leftovers(args: LeftoversArgs, json: bool, bundle: &Bundle) -> anyhow::Result<()> {
    let platform = native_platform();
    let data_dir = resolve_data_dir(args.data_dir)?;
    let store_path = data_dir.join(STORE_FILE_NAME);
    let exclusions = if store_path.is_file() {
        let store = LocalStore::open(&store_path).context("failed to open local store")?;
        store
            .list_exclusions()
            .context("failed to load exclusions")?
    } else {
        Vec::new()
    };

    let data_roots = if args.roots.is_empty() {
        default_app_data_roots()
    } else {
        args.roots
    };

    let installed_apps = platform
        .apps
        .list_installed_apps()
        .context("failed to list installed applications")?;

    if let Some(app_query) = args.app {
        let trimmed = app_query.trim();
        if trimmed.is_empty() {
            bail!("--app name must not be empty");
        }
        let matched = find_matching_app(&installed_apps, trimmed)
            .with_context(|| format!("no installed application matched '{trimmed}'"))?;
        let startup_entries = StartupAuditor::new()
            .audit(platform.startup.as_ref(), platform.signatures.as_ref())
            .context("failed to audit startup entries for app footprint")?;
        let footprint = inspect_app_footprint(matched, &data_roots, &startup_entries, &exclusions)
            .context("failed to inspect installed app footprint")?;

        if json {
            print_json(&footprint)?;
        } else {
            println!("{}", bundle.t("leftovers.footprint_title"));
            println!("  {}", bundle.t("leftovers.safety_note"));
            let total_str = format_bytes(footprint.total_bytes);
            println!(
                "  {} — {}",
                footprint.app.display_name,
                bundle.format("leftovers.footprint_total", &[("size", &total_str)])
            );
            if footprint.data_items.is_empty() && footprint.startup_entries.is_empty() {
                println!(
                    "  {}",
                    bundle.format(
                        "leftovers.footprint_empty",
                        &[("app", &footprint.app.display_name)]
                    )
                );
            } else {
                let data_count = footprint.data_items.len().to_string();
                println!(
                    "{}",
                    bundle.format(
                        "leftovers.footprint_data_heading",
                        &[("count", &data_count)]
                    )
                );
                for item in &footprint.data_items {
                    println!(
                        "- [{}] {} ({}) — {}",
                        bundle.t(leftover_kind_key(item.kind)),
                        item.path.display(),
                        format_bytes(item.size_bytes),
                        bundle.render(&item.summary)
                    );
                }

                let startup_count = footprint.startup_entries.len().to_string();
                println!(
                    "{}",
                    bundle.format(
                        "leftovers.footprint_startup_heading",
                        &[("count", &startup_count)]
                    )
                );
                for entry in &footprint.startup_entries {
                    println!(
                        "- [{}] {} ({})",
                        bundle.t("leftovers.kind_app_startup"),
                        entry.name,
                        entry.source_location
                    );
                }
            }
        }
        return Ok(());
    }

    let report = scan_orphaned_leftovers(&installed_apps, &data_roots, &exclusions)
        .context("failed to scan orphaned app leftovers")?;

    if json {
        print_json(&report)?;
    } else {
        println!("{}", bundle.t("leftovers.title"));
        println!("  {}", bundle.t("leftovers.safety_note"));
        println!("{}", bundle.t("leftovers.orphaned_title"));
        if report.orphaned_items.is_empty() {
            println!("  {}", bundle.t("leftovers.orphaned_empty"));
        } else {
            let count_str = report.orphaned_items.len().to_string();
            let size_str = format_bytes(report.total_orphaned_bytes);
            println!(
                "  {}",
                bundle.format(
                    "leftovers.orphaned_total",
                    &[("count", &count_str), ("size", &size_str)]
                )
            );
            for item in &report.orphaned_items {
                println!(
                    "- [{}] {} ({}) — {}",
                    bundle.t(leftover_kind_key(item.kind)),
                    item.path.display(),
                    format_bytes(item.size_bytes),
                    bundle.render(&item.summary)
                );
            }
        }
        for warning in &report.warnings {
            println!("  ! {}", bundle.render(warning));
        }
    }

    Ok(())
}

fn resolve_candidate_endpoints(data_dir: &Path, explicit: Option<String>) -> Vec<String> {
    match explicit {
        Some(ep) => vec![ep],
        None => candidate_ipc_endpoints(data_dir),
    }
}

fn run_daemon(args: DaemonArgs, json: bool, bundle: &Bundle) -> anyhow::Result<()> {
    let data_dir = resolve_data_dir(args.data_dir)?;
    let session_endpoint = args
        .endpoint
        .clone()
        .unwrap_or_else(|| default_ipc_endpoint(&data_dir));
    let endpoints = resolve_candidate_endpoints(&data_dir, args.endpoint);
    let platform = native_platform();

    match args.command {
        DaemonCommand::Status => {
            let status = query_daemon_status(&data_dir, &endpoints, &platform)?;
            if json {
                print_json(&status)?;
            } else {
                print_daemon_status(&status, bundle);
            }
        }
        DaemonCommand::StartSession => {
            let client =
                IpcClient::new(session_endpoint.clone()).with_timeout(Duration::from_secs(2));
            let status = match client.call(&IpcRequest::GetStatus) {
                Ok(IpcResponse::Status { status }) => status,
                _ => {
                    let daemon_bin = resolve_sibling_daemon_binary()?;
                    fs::create_dir_all(&data_dir).with_context(|| {
                        format!("failed to create data directory: {}", data_dir.display())
                    })?;
                    let mut cmd = Command::new(&daemon_bin);
                    cmd.args(["--foreground", "--data-dir"])
                        .arg(&data_dir)
                        .args(["--endpoint", &session_endpoint])
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null());
                    #[cfg(windows)]
                    {
                        use std::os::windows::process::CommandExt;
                        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
                        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                        cmd.creation_flags(CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW);
                    }
                    #[cfg(unix)]
                    {
                        use std::os::unix::process::CommandExt;
                        cmd.process_group(0);
                    }
                    let _child = cmd.spawn().with_context(|| {
                        format!("failed to launch kraitd at {}", daemon_bin.display())
                    })?;

                    let deadline = Instant::now() + Duration::from_secs(5);
                    let mut live_status = None;
                    while Instant::now() < deadline {
                        if let Ok(IpcResponse::Status { status }) =
                            client.call(&IpcRequest::GetStatus)
                        {
                            live_status = Some(status);
                            break;
                        }
                        thread::sleep(Duration::from_millis(50));
                    }
                    let status = live_status
                        .context("kraitd did not respond over local IPC within 5 seconds")?;
                    persist_guard_settings(&data_dir, Some(DaemonMode::Session), None)?;
                    status
                }
            };

            if json {
                print_json(&status)?;
            } else {
                print_daemon_status(&status, bundle);
            }
        }
        DaemonCommand::Stop => {
            let (stopped, stopped_ep) = match IpcClient::call_first_available(
                &endpoints,
                Duration::from_secs(2),
                &IpcRequest::Shutdown,
            ) {
                Ok((ep, IpcResponse::Ack)) => {
                    wait_for_daemon_exit(&ep);
                    (true, ep)
                }
                Ok((_, IpcResponse::Error { message, .. })) => {
                    bail!("kraitd rejected shutdown request: {message}");
                }
                _ => (false, session_endpoint.clone()),
            };
            if data_dir.join(STORE_FILE_NAME).is_file() {
                persist_guard_settings(&data_dir, Some(DaemonMode::Off), None)?;
            }

            if json {
                print_json(&DaemonStopJsonOutput {
                    stopped,
                    ipc_endpoint: stopped_ep,
                })?;
            } else {
                println!("{}", bundle.t("guard.stopped"));
            }
        }
        DaemonCommand::Install => {
            // Only stop an active Session daemon BEFORE elevation if it shares the exact same
            // endpoint as SystemService; otherwise shut it down cleanly AFTER elevation succeeds
            // so cancelling UAC/pkexec/osascript never kills an active Session Guard.
            let sys_endpoint = krait_ipc::transport::system_service_ipc_endpoint();
            let same_endpoint = session_endpoint == sys_endpoint;
            let stop_session_if_running = || {
                let session_client =
                    IpcClient::new(session_endpoint.clone()).with_timeout(Duration::from_secs(2));
                if let Ok(IpcResponse::Pong { status }) = session_client.call(&IpcRequest::Ping)
                    && status.mode == DaemonMode::Session
                {
                    let _ = session_client.call(&IpcRequest::Shutdown);
                    wait_for_daemon_exit(&session_endpoint);
                }
            };

            if same_endpoint {
                stop_session_if_running();
            }

            if platform.permissions.is_elevated() {
                let daemon_bin = resolve_sibling_daemon_binary()?;
                if let Some(peer) = current_user_allowed_peer() {
                    let _ = write_authorized_peer_file(&system_service_data_dir(), &peer);
                }
                platform
                    .service
                    .install_and_start_service(&daemon_bin)
                    .context("failed to install and start kraitd service")?;
            } else {
                let resp = platform
                    .elevation
                    .run_elevated(&ElevatedRequest::ManageDaemonService {
                        action: ServiceAction::InstallAndStart,
                    })
                    .context("failed to install kraitd service via krait-elevate")?;
                handle_service_elevated_response(resp)?;
            }

            if !same_endpoint {
                stop_session_if_running();
            }

            persist_guard_settings(&data_dir, Some(DaemonMode::SystemService), None)?;
            let status = query_daemon_status(&data_dir, &endpoints, &platform)?;
            if json {
                print_json(&status)?;
            } else {
                print_daemon_status(&status, bundle);
            }
        }
        DaemonCommand::Uninstall => {
            // Check OS service status FIRST and invoke elevated StopAndUninstall directly
            // BEFORE sending IPC Shutdown to any Session daemon, so cancelling elevation
            // never leaves a running SystemService broken/stopped.
            let (service_installed, service_running) =
                platform.service.service_status().unwrap_or((false, false));
            let mut service_uninstalled = false;
            if service_installed || service_running {
                if platform.permissions.is_elevated() {
                    platform
                        .service
                        .stop_and_uninstall_service()
                        .context("failed to stop and uninstall kraitd service")?;
                    let _ = remove_authorized_peer_file(&system_service_data_dir());
                } else {
                    let resp = platform
                        .elevation
                        .run_elevated(&ElevatedRequest::ManageDaemonService {
                            action: ServiceAction::StopAndUninstall,
                        })
                        .context("failed to uninstall kraitd service via krait-elevate")?;
                    handle_service_elevated_response(resp)?;
                }
                service_uninstalled = true;
            }

            if let Ok((ep, IpcResponse::Pong { status })) = IpcClient::call_first_available(
                &endpoints,
                Duration::from_secs(2),
                &IpcRequest::Ping,
            ) && (status.mode == DaemonMode::Session || service_uninstalled)
            {
                let _ = IpcClient::new(ep.clone())
                    .with_timeout(Duration::from_secs(2))
                    .call(&IpcRequest::Shutdown);
                wait_for_daemon_exit(&ep);
            }

            if data_dir.join(STORE_FILE_NAME).is_file() {
                persist_guard_settings(&data_dir, Some(DaemonMode::Off), None)?;
            }
            let status = query_daemon_status(&data_dir, &endpoints, &platform)?;
            if json {
                print_json(&status)?;
            } else {
                println!("{}", bundle.t("guard.uninstalled_notice"));
                print_daemon_status(&status, bundle);
            }
        }
        DaemonCommand::Profile { profile } => {
            let smart_profile = match profile {
                ProfileArg::Standard => SmartProfile::Standard,
                ProfileArg::Afk => SmartProfile::AfkGuard,
                ProfileArg::Focus => SmartProfile::FocusGame,
            };
            let status = match IpcClient::call_first_available(
                &endpoints,
                Duration::from_secs(2),
                &IpcRequest::SetProfile {
                    profile: smart_profile,
                },
            ) {
                Ok((_, IpcResponse::Status { status })) => status,
                Ok((_, IpcResponse::Error { message, .. })) => {
                    bail!("kraitd failed to update profile: {message}");
                }
                _ => {
                    persist_guard_settings(&data_dir, None, Some(smart_profile))?;
                    query_daemon_status(&data_dir, &endpoints, &platform)?
                }
            };

            if json {
                print_json(&status)?;
            } else {
                print_daemon_status(&status, bundle);
            }
        }
    }

    Ok(())
}

fn wait_for_daemon_exit(endpoint: &str) {
    let client = IpcClient::new(endpoint.to_string()).with_timeout(Duration::from_millis(200));
    let deadline = Instant::now() + Duration::from_millis(1_500);
    for _ in 0..30 {
        if client.call(&IpcRequest::Ping).is_err() || Instant::now() >= deadline {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
}

fn query_daemon_status(
    data_dir: &Path,
    endpoints: &[String],
    platform: &krait_platform::PlatformBundle,
) -> anyhow::Result<DaemonStatus> {
    if let Ok((_, IpcResponse::Status { status })) =
        IpcClient::call_first_available(endpoints, Duration::from_secs(2), &IpcRequest::GetStatus)
    {
        return Ok(status);
    }

    let (service_installed, service_running) =
        platform.service.service_status().unwrap_or((false, false));
    let store_path = data_dir.join(STORE_FILE_NAME);
    let profile = if store_path.is_file() {
        let store = LocalStore::open(&store_path).context("failed to open local store")?;
        store
            .load_guard_settings()
            .context("failed to load guard settings")?
            .active_profile
    } else {
        SmartProfile::Standard
    };

    Ok(DaemonStatus {
        mode: if service_running {
            DaemonMode::SystemService
        } else {
            DaemonMode::Off
        },
        running: service_running,
        service_installed,
        pid: None,
        profile,
        ipc_endpoint: endpoints
            .first()
            .cloned()
            .unwrap_or_else(|| default_ipc_endpoint(data_dir)),
        uptime_secs: 0,
    })
}

fn persist_guard_settings(
    data_dir: &Path,
    mode_override: Option<DaemonMode>,
    profile_override: Option<SmartProfile>,
) -> anyhow::Result<()> {
    let store =
        LocalStore::open(&data_dir.join(STORE_FILE_NAME)).context("failed to open local store")?;
    let mut settings = store
        .load_guard_settings()
        .context("failed to load guard settings")?;
    if let Some(mode) = mode_override {
        settings.daemon_mode = mode;
    }
    if let Some(profile) = profile_override {
        settings.active_profile = profile;
    }
    store
        .save_guard_settings(&settings)
        .context("failed to save guard settings")?;
    Ok(())
}

fn handle_service_elevated_response(resp: ElevatedResponse) -> anyhow::Result<()> {
    match resp {
        ElevatedResponse::ServiceManaged { .. } => Ok(()),
        ElevatedResponse::Error { code, message } => Err(map_elevated_error(&code, message).into()),
        other => bail!("unexpected elevated response while managing daemon service: {other:?}"),
    }
}

fn resolve_sibling_daemon_binary() -> anyhow::Result<PathBuf> {
    let exe = std::env::current_exe().context("failed to locate current krait executable")?;
    let dir = exe
        .parent()
        .context("current executable has no parent directory")?;
    validate_sibling_daemon_binary_in_dir(dir)
}

fn print_tamper_findings(findings: &[TamperFinding], bundle: &Bundle) {
    println!("{}", bundle.t("tamper.title"));
    if findings.is_empty() {
        println!("  {}", bundle.t("tamper.empty"));
        return;
    }
    for finding in findings {
        let sev_key = match finding.severity {
            TamperSeverity::Warning => "tamper.severity_warning",
            TamperSeverity::Critical => "tamper.severity_critical",
        };
        println!(
            "- [{}] {} ({})",
            bundle.t(sev_key),
            bundle.render(&finding.summary),
            finding.target
        );
        if !finding.repairable {
            println!("  {}", bundle.t("tamper.repair_manual_only"));
        }
    }
}

fn print_daemon_status(status: &DaemonStatus, bundle: &Bundle) {
    println!("{}", bundle.t("cli.daemon_status_title"));
    let mode_key = match status.mode {
        DaemonMode::Off => "guard.mode_off",
        DaemonMode::Session => "guard.mode_session",
        DaemonMode::SystemService => "guard.mode_service",
    };
    println!("  {}", bundle.t(mode_key));
    if let Some(pid) = status.pid.filter(|_| status.running) {
        let pid_str = pid.to_string();
        println!(
            "  {}",
            bundle.format("guard.running_pid", &[("pid", &pid_str)])
        );
        let up_str = status.uptime_secs.to_string();
        println!(
            "  {}",
            bundle.format("guard.uptime", &[("seconds", &up_str)])
        );
    } else {
        println!("  {}", bundle.t("guard.stopped"));
    }
    let service_key = if status.service_installed {
        "guard.service_installed"
    } else {
        "guard.service_not_installed"
    };
    println!("  {}", bundle.t(service_key));
    let profile_key = match status.profile {
        SmartProfile::Standard => "profile.standard",
        SmartProfile::AfkGuard => "profile.afk_guard",
        SmartProfile::FocusGame => "profile.focus_game",
    };
    println!("  {}: {}", bundle.t("profile.label"), bundle.t(profile_key));
}

fn unix_now_secs() -> i64 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    i64::try_from(secs).unwrap_or(i64::MAX)
}

fn print_json<T: Serialize>(value: &T) -> anyhow::Result<()> {
    let serialized = serde_json::to_string_pretty(value).context("failed to serialize JSON")?;
    println!("{serialized}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_find_matching_app_supports_unicode_case_folding() {
        let apps = vec![
            InstalledAppInfo {
                id: "app-ru".to_string(),
                display_name: "Яндекс Браузер".to_string(),
                publisher: Some("Яндекс".to_string()),
                install_location: None,
                bundle_id: None,
            },
            InstalledAppInfo {
                id: "app-es".to_string(),
                display_name: "Música Rápida".to_string(),
                publisher: None,
                install_location: None,
                bundle_id: Some("es.ejemplo.musica".to_string()),
            },
            InstalledAppInfo {
                id: "app-zh".to_string(),
                display_name: "微信桌面版".to_string(),
                publisher: None,
                install_location: None,
                bundle_id: None,
            },
        ];

        assert_eq!(
            find_matching_app(&apps, "яндекс браузер").map(|a| a.id.as_str()),
            Some("app-ru")
        );
        assert_eq!(
            find_matching_app(&apps, "БРАУЗЕР").map(|a| a.id.as_str()),
            Some("app-ru")
        );
        assert_eq!(
            find_matching_app(&apps, "música rápida").map(|a| a.id.as_str()),
            Some("app-es")
        );
        assert_eq!(
            find_matching_app(&apps, "RÁPIDA").map(|a| a.id.as_str()),
            Some("app-es")
        );
        assert_eq!(
            find_matching_app(&apps, "微信").map(|a| a.id.as_str()),
            Some("app-zh")
        );
        assert_eq!(find_matching_app(&apps, "   "), None);
    }
}
