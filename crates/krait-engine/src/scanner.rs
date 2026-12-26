//! 6-layer local-first malware scanner for files, archives, and live processes/RAM.

use std::cell::Cell;
use std::cmp::Reverse;
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use jwalk::{Parallelism, WalkDirGeneric};
use krait_common::elevation::{ElevatedRequest, ElevatedResponse, map_elevated_error};
use krait_common::error::{KraitError, KraitResult};
use krait_common::i18n::LocalizedText;
use krait_common::security::{
    AllowlistKind, DetectionLayer, EvidenceItem, ScanMode, SecurityScanReport, SignatureStatus,
    ThreatVerdict, VerdictKind,
};
use krait_common::store::LocalStore;
use krait_platform::traits::{ElevationLauncher, MemoryBackend, ProcessBackend, SignatureBackend};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::archives::{ArchiveLimits, inspect_archive_bytes, is_archive_bytes};
use crate::hash_db::{CleanCacheKey, HashIocDb};
use crate::heuristics::analyze_binary_bytes;
use crate::scripts::{analyze_script_or_cmdline, is_script_path};
use crate::yara_engine::YaraEngine;

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

const HASH_CHUNK_BYTES: usize = 64 * 1024;
const TRUST_GUARD_WEIGHT: i16 = -50;
const INVALID_SIGNATURE_WEIGHT: i16 = 35;
const MASQUERADE_PROCESS_WEIGHT: i16 = 65;

const SYSTEM_PROCESS_NAMES: &[&str] = &[
    "svchost.exe",
    "lsass.exe",
    "csrss.exe",
    "services.exe",
    "winlogon.exe",
    "launchd",
    "kworker",
];

const WINDOWS_TRUSTED_DIRS: &[&str] = &[
    "\\windows\\system32",
    "\\windows\\syswow64",
    "\\windows\\winsxs",
    "\\windows\\systemapps",
];

const UNIX_TRUSTED_DIRS: &[&str] = &[
    "/sbin",
    "/usr/sbin",
    "/usr/libexec",
    "/system/library",
    "/usr/bin",
    "/bin",
    "/lib",
    "/usr/lib",
];

/// Summary returned by deep process and optional RAM inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessDeepScanReport {
    pub findings: Vec<ThreatVerdict>,
    pub ram_skipped_elevation_count: u32,
}

/// Configurable limits and exclusions for [`SecurityScanner`].
#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub max_file_bytes: u64,
    pub max_walk_depth: usize,
    pub per_file_timeout: Duration,
    pub archive_limits: ArchiveLimits,
    pub ram_max_region_bytes: usize,
    pub ram_max_total_bytes: usize,
    pub exclusions: Vec<PathBuf>,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            max_file_bytes: 100 * 1024 * 1024,
            max_walk_depth: 64,
            per_file_timeout: Duration::from_secs(5),
            archive_limits: ArchiveLimits::default(),
            ram_max_region_bytes: 8 * 1024 * 1024,
            ram_max_total_bytes: 64 * 1024 * 1024,
            exclusions: Vec::new(),
        }
    }
}

/// Immutable, `Sync`-safe snapshot of allowlist entries for parallel directory scanning.
#[derive(Default)]
struct AllowlistSnapshot {
    sha256_lower: HashSet<String>,
    paths: Vec<String>,
}

impl AllowlistSnapshot {
    fn from_store(store: Option<&LocalStore>) -> KraitResult<Self> {
        let Some(store) = store else {
            return Ok(Self::default());
        };
        let entries = store.list_allowlist()?;
        let mut sha256_lower = HashSet::new();
        let mut paths = Vec::new();
        for entry in entries {
            match entry.kind {
                AllowlistKind::Sha256 => {
                    sha256_lower.insert(entry.value.trim().to_ascii_lowercase());
                }
                AllowlistKind::Path => {
                    paths.push(entry.value);
                }
            }
        }
        Ok(Self {
            sha256_lower,
            paths,
        })
    }

    fn matches_sha256(&self, sha256_hex: &str) -> bool {
        self.sha256_lower
            .contains(&sha256_hex.trim().to_ascii_lowercase())
    }

    fn matches_path(&self, path: &Path) -> bool {
        let Some(candidate) = path.to_str() else {
            return false;
        };
        let cand_norm = normalize_match_path(candidate);
        self.paths
            .iter()
            .any(|stored| normalize_match_path(stored) == cand_norm)
    }
}

struct FileScanOutcome {
    verdict: ThreatVerdict,
    cache_hit: bool,
    allowlisted: bool,
    has_hash_ioc: bool,
    has_critical_yara: bool,
}

/// Multi-layer local-first anti-malware scanner coordinating Hash IOC, YARA-X, static binary
/// heuristics, script/cmdline analysis, safe archive inspection, RAM scans, and OS Trust Guard.
pub struct SecurityScanner {
    yara: Arc<YaraEngine>,
    hash_db: Arc<Mutex<HashIocDb>>,
    signatures: Arc<dyn SignatureBackend>,
    memory: Arc<dyn MemoryBackend>,
    db_version: String,
    options: ScanOptions,
}

impl SecurityScanner {
    /// Constructs a new [`SecurityScanner`] backed by the provided detection engines and OS traits.
    #[must_use]
    pub fn new(
        yara: Arc<YaraEngine>,
        hash_db: Arc<Mutex<HashIocDb>>,
        signatures: Arc<dyn SignatureBackend>,
        memory: Arc<dyn MemoryBackend>,
        db_version: String,
        options: ScanOptions,
    ) -> Self {
        Self {
            yara,
            hash_db,
            signatures,
            memory,
            db_version,
            options,
        }
    }

    /// Scans a single regular non-symlink file through all applicable local detection layers.
    pub fn scan_file(&self, path: &Path, store: Option<&LocalStore>) -> KraitResult<ThreatVerdict> {
        let allowlist = AllowlistSnapshot::from_store(store)?;
        Ok(self.scan_file_with_allowlist(path, &allowlist)?.verdict)
    }

    /// Walks `roots` in parallel (never following symlinks or reparse points) and scans files.
    pub fn scan_paths<F>(
        &self,
        roots: &[PathBuf],
        mode: ScanMode,
        store: Option<&LocalStore>,
        cancel: &AtomicBool,
        on_progress: F,
    ) -> KraitResult<SecurityScanReport>
    where
        F: Fn(u64, u64) + Send + Sync,
    {
        let started = Instant::now();
        let allowlist = AllowlistSnapshot::from_store(store)?;
        let exclusions = Arc::new(
            self.options
                .exclusions
                .iter()
                .map(|p| normalize_match_path(&p.to_string_lossy()))
                .collect::<Vec<_>>(),
        );

        let skipped_files = Arc::new(AtomicU64::new(0));
        let mut files = Vec::new();

        for root in roots {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            if is_path_excluded(root, &exclusions) {
                skipped_files.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(root) else {
                skipped_files.fetch_add(1, Ordering::Relaxed);
                continue;
            };
            if is_symlink_or_reparse(&meta) {
                skipped_files.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            if meta.is_file() {
                files.push(root.clone());
                continue;
            }
            if !meta.is_dir() {
                skipped_files.fetch_add(1, Ordering::Relaxed);
                continue;
            }

            let excl_clone = exclusions.clone();
            let skip_clone = skipped_files.clone();
            let walker = WalkDirGeneric::<((), ())>::new(root)
                .follow_links(false)
                .skip_hidden(false)
                .max_depth(self.options.max_walk_depth)
                .parallelism(Parallelism::RayonDefaultPool {
                    busy_timeout: Duration::from_secs(2),
                })
                .process_read_dir(move |_depth, _dir_path, _state, children| {
                    children.retain_mut(|res| match res {
                        Err(_) => {
                            skip_clone.fetch_add(1, Ordering::Relaxed);
                            false
                        }
                        Ok(entry) => {
                            if entry.depth == 0 {
                                return true;
                            }
                            let path = entry.path();
                            if entry.file_type.is_symlink() || is_path_excluded(&path, &excl_clone)
                            {
                                entry.read_children = None;
                                skip_clone.fetch_add(1, Ordering::Relaxed);
                                return false;
                            }
                            let Ok(entry_meta) = fs::symlink_metadata(&path) else {
                                entry.read_children = None;
                                skip_clone.fetch_add(1, Ordering::Relaxed);
                                return false;
                            };
                            if is_symlink_or_reparse(&entry_meta) {
                                entry.read_children = None;
                                skip_clone.fetch_add(1, Ordering::Relaxed);
                                return false;
                            }
                            true
                        }
                    });
                });

            for entry_res in walker {
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
                match entry_res {
                    Ok(entry) if entry.depth > 0 || entry.file_type.is_file() => {
                        if entry.file_type.is_file() && !entry.file_type.is_symlink() {
                            files.push(entry.path());
                        }
                    }
                    Ok(_) => {}
                    Err(_) => {
                        skipped_files.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }

        let total_files = u64::try_from(files.len()).unwrap_or(u64::MAX);
        let scanned_files = AtomicU64::new(0);
        let cached_clean_files = AtomicU64::new(0);

        let mut findings: Vec<ThreatVerdict> = files
            .par_iter()
            .filter_map(|path| {
                if cancel.load(Ordering::Relaxed) {
                    return None;
                }
                match self.scan_file_with_allowlist(path, &allowlist) {
                    Ok(outcome) => {
                        let done = scanned_files.fetch_add(1, Ordering::Relaxed) + 1;
                        if outcome.cache_hit {
                            cached_clean_files.fetch_add(1, Ordering::Relaxed);
                        }
                        on_progress(done, total_files);
                        (outcome.verdict.verdict != VerdictKind::Clean).then_some(outcome.verdict)
                    }
                    Err(_) => {
                        skipped_files.fetch_add(1, Ordering::Relaxed);
                        None
                    }
                }
            })
            .collect();

        findings.sort_by(|left, right| {
            (
                Reverse(left.score),
                left.target_name.as_str(),
                left.target_path.as_deref(),
            )
                .cmp(&(
                    Reverse(right.score),
                    right.target_name.as_str(),
                    right.target_path.as_deref(),
                ))
        });

        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        Ok(SecurityScanReport {
            mode,
            scanned_files: scanned_files.load(Ordering::Relaxed),
            skipped_files: skipped_files.load(Ordering::Relaxed),
            cached_clean_files: cached_clean_files.load(Ordering::Relaxed),
            findings,
            duration_ms,
            cancelled: cancel.load(Ordering::Relaxed),
        })
    }

    /// Deeply inspects running processes for masquerading, executable threats, and RAM YARA hits.
    pub fn scan_processes_deep(
        &self,
        procs: &dyn ProcessBackend,
        store: Option<&LocalStore>,
        include_ram: bool,
        elev: Option<&dyn ElevationLauncher>,
    ) -> KraitResult<Vec<ThreatVerdict>> {
        Ok(self
            .scan_processes_deep_report(procs, store, include_ram, elev)?
            .findings)
    }

    /// Deeply inspects running processes and also counts clean-on-disk processes whose RAM
    /// could not be scanned without elevation.
    pub fn scan_processes_deep_report(
        &self,
        procs: &dyn ProcessBackend,
        store: Option<&LocalStore>,
        include_ram: bool,
        elev: Option<&dyn ElevationLauncher>,
    ) -> KraitResult<ProcessDeepScanReport> {
        let allowlist = AllowlistSnapshot::from_store(store)?;
        let processes = procs.list_processes()?;
        let mut findings = Vec::new();
        let mut ram_skipped_elevation_count = 0_u32;

        for proc_info in processes {
            let mut evidence = Vec::new();
            let mut sha256 = None;
            let mut signature_status = SignatureStatus::Unknown;
            let mut allowlisted = false;
            let mut has_hash_ioc = false;
            let mut has_critical_yara = false;
            let mut is_masqueraded = false;

            if let Some(exe_path) = proc_info.exe_path.as_deref() {
                if is_masqueraded_system_process(&proc_info.name, exe_path) {
                    is_masqueraded = true;
                    evidence.push(EvidenceItem {
                        layer: DetectionLayer::ProcessRam,
                        weight: MASQUERADE_PROCESS_WEIGHT,
                        summary: LocalizedText::new("evidence.process_masquerade")
                            .with_param("name", &proc_info.name)
                            .with_param("path", exe_path.display().to_string()),
                        technical_detail: format!(
                            "pid={}; name={}; exe_path={}",
                            proc_info.pid,
                            proc_info.name,
                            exe_path.display()
                        ),
                    });
                }

                if let Ok(outcome) = self.scan_file_with_allowlist(exe_path, &allowlist) {
                    sha256 = outcome.verdict.sha256;
                    signature_status = outcome.verdict.signature_status;
                    allowlisted = outcome.allowlisted;
                    has_hash_ioc |= outcome.has_hash_ioc;
                    has_critical_yara |= outcome.has_critical_yara;
                    evidence.extend(outcome.verdict.evidence);
                }
            }

            if include_ram && !allowlisted {
                self.inspect_process_ram(
                    proc_info.pid,
                    &proc_info.name,
                    elev,
                    &mut evidence,
                    &mut has_critical_yara,
                    &mut ram_skipped_elevation_count,
                );
            }

            // Never allow a clean executable signature to mask a HashIoc, critical RAM/YARA match,
            // or a system-process masquerading outside trusted OS directories.
            if has_hash_ioc || has_critical_yara || is_masqueraded {
                evidence
                    .retain(|item| !(item.layer == DetectionLayer::TrustGuard && item.weight < 0));
            }

            let (score, verdict) = ThreatVerdict::compute_score_and_verdict(&evidence, allowlisted);
            if verdict != VerdictKind::Clean {
                findings.push(ThreatVerdict {
                    target_path: proc_info.exe_path,
                    target_pid: Some(proc_info.pid),
                    target_name: proc_info.name,
                    sha256,
                    score,
                    verdict,
                    signature_status,
                    evidence,
                    scanned_unix_secs: unix_now_secs(),
                });
            }
        }

        findings.sort_by(|left, right| {
            (
                Reverse(left.score),
                left.target_name.as_str(),
                left.target_pid,
            )
                .cmp(&(
                    Reverse(right.score),
                    right.target_name.as_str(),
                    right.target_pid,
                ))
        });

        Ok(ProcessDeepScanReport {
            findings,
            ram_skipped_elevation_count,
        })
    }

    fn inspect_process_ram(
        &self,
        pid: u32,
        name: &str,
        elev: Option<&dyn ElevationLauncher>,
        evidence: &mut Vec<EvidenceItem>,
        has_critical_yara: &mut bool,
        ram_skipped_elevation_count: &mut u32,
    ) {
        match self.memory.read_process_memory_regions(
            pid,
            self.options.ram_max_region_bytes,
            self.options.ram_max_total_bytes,
        ) {
            Ok(chunks) => {
                for chunk in chunks {
                    let Ok(hits) = self
                        .yara
                        .scan_bytes(&chunk.bytes, self.options.per_file_timeout)
                    else {
                        continue;
                    };
                    for hit in hits {
                        if hit.is_critical {
                            *has_critical_yara = true;
                        }
                        let addr_hex = format!("0x{:x}", chunk.base_address);
                        evidence.push(EvidenceItem {
                            layer: DetectionLayer::ProcessRam,
                            weight: hit.severity_weight,
                            summary: LocalizedText::new("evidence.process_ram_match")
                                .with_param("rule", &hit.rule_name)
                                .with_param("address", &addr_hex),
                            technical_detail: format!(
                                "pid={pid}; rule={}; region_address={addr_hex}; region_size={}; critical={}",
                                hit.rule_name,
                                chunk.bytes.len(),
                                hit.is_critical
                            ),
                        });
                    }
                }
            }
            Err(KraitError::ElevationRequired { .. }) => {
                let Some(launcher) = elev else {
                    *ram_skipped_elevation_count = ram_skipped_elevation_count.saturating_add(1);
                    evidence.push(EvidenceItem {
                        layer: DetectionLayer::ProcessRam,
                        weight: 0,
                        summary: LocalizedText::new("evidence.process_ram_skipped_elevation"),
                        technical_detail: format!(
                            "pid={pid}; name={name}; elevation_required=true"
                        ),
                    });
                    return;
                };

                let req = ElevatedRequest::ScanProcessMemory {
                    pid,
                    name: name.to_owned(),
                    max_region_bytes: self.options.ram_max_region_bytes,
                    max_total_bytes: self.options.ram_max_total_bytes,
                };
                match launcher.run_elevated(&req) {
                    Ok(ElevatedResponse::ProcessMemoryMatches { matches, .. }) => {
                        for m in matches {
                            if m.severity_weight >= 100 {
                                *has_critical_yara = true;
                            }
                            let addr_hex = format!("0x{:x}", m.region_address);
                            evidence.push(EvidenceItem {
                                layer: DetectionLayer::ProcessRam,
                                weight: m.severity_weight,
                                summary: LocalizedText::new("evidence.process_ram_match")
                                    .with_param("rule", &m.rule_name)
                                    .with_param("address", &addr_hex),
                                technical_detail: format!(
                                    "pid={pid}; rule={}; region_address={addr_hex}; region_size={}; elevated=true",
                                    m.rule_name, m.region_size
                                ),
                            });
                        }
                    }
                    Ok(ElevatedResponse::Error { code, message }) => {
                        let mapped = map_elevated_error(&code, message);
                        if matches!(
                            mapped,
                            KraitError::ElevationRequired { .. }
                                | KraitError::PermissionDenied { .. }
                        ) {
                            *ram_skipped_elevation_count =
                                ram_skipped_elevation_count.saturating_add(1);
                            evidence.push(EvidenceItem {
                                layer: DetectionLayer::ProcessRam,
                                weight: 0,
                                summary: LocalizedText::new(
                                    "evidence.process_ram_skipped_elevation",
                                ),
                                technical_detail: format!("pid={pid}; elevated_error={mapped}"),
                            });
                        }
                    }
                    Ok(_) | Err(_) => {
                        *ram_skipped_elevation_count =
                            ram_skipped_elevation_count.saturating_add(1);
                        evidence.push(EvidenceItem {
                            layer: DetectionLayer::ProcessRam,
                            weight: 0,
                            summary: LocalizedText::new("evidence.process_ram_skipped_elevation"),
                            technical_detail: format!(
                                "pid={pid}; name={name}; elevated_scan_unavailable=true"
                            ),
                        });
                    }
                }
            }
            Err(_) => {}
        }
    }

    fn scan_file_with_allowlist(
        &self,
        path: &Path,
        allowlist: &AllowlistSnapshot,
    ) -> KraitResult<FileScanOutcome> {
        let link_meta = fs::symlink_metadata(path).map_err(|err| map_io_err(path, err))?;
        if is_symlink_or_reparse(&link_meta) || !link_meta.file_type().is_file() {
            return Err(KraitError::InvalidInput(format!(
                "refusing to scan symlink, reparse point, or non-regular file: {}",
                path.display()
            )));
        }

        let target_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());
        let now = unix_now_secs();

        if allowlist.matches_path(path) {
            return Ok(clean_outcome(path, target_name, None, false, true, now));
        }

        let canonical_key_path = fs::canonicalize(path)
            .unwrap_or_else(|_| path.to_path_buf())
            .to_string_lossy()
            .into_owned();
        let cache_key = CleanCacheKey {
            path: canonical_key_path,
            size_bytes: link_meta.len(),
            modified_unix_secs: metadata_mtime_unix_secs(&link_meta),
            db_version: self.db_version.clone(),
        };

        if self.is_clean_cached(&cache_key)? {
            return Ok(clean_outcome(path, target_name, None, true, false, now));
        }

        let (digest, content, oversized) =
            read_and_hash_bounded(path, &link_meta, self.options.max_file_bytes)?;
        let sha256_hex = hex::encode(digest);

        if allowlist.matches_sha256(&sha256_hex) {
            return Ok(clean_outcome(
                path,
                target_name,
                Some(sha256_hex),
                false,
                true,
                now,
            ));
        }

        let mut evidence = Vec::new();
        let mut has_hash_ioc = false;
        let mut has_critical_yara = false;
        let mut scan_incomplete = false;

        // Layer 1: Exact SHA-256 Hash IOC database.
        if let Some(family) = self.lookup_hash_ioc(&digest)? {
            has_hash_ioc = true;
            evidence.push(EvidenceItem {
                layer: DetectionLayer::HashIoc,
                weight: 100,
                summary: LocalizedText::new("evidence.hash_ioc_match")
                    .with_param("hash", &sha256_hex),
                technical_detail: format!("sha256={sha256_hex}; family={family}"),
            });
        }

        if !oversized {
            // Layers 2-4 on file bytes.
            self.scan_buffer_layers(
                path,
                &target_name,
                &content,
                &mut evidence,
                &mut has_critical_yara,
                &mut scan_incomplete,
            );

            // Safe bounded in-memory archive inspection.
            if is_archive_bytes(path, &content) {
                let inner_hash_ioc = Cell::new(false);
                let inner_critical = Cell::new(false);
                let inner_incomplete = Cell::new(false);
                let archive_ev = inspect_archive_bytes(
                    path,
                    &content,
                    &self.options.archive_limits,
                    &|entry_label, entry_bytes| {
                        let mut entry_items = Vec::new();
                        let entry_digest: [u8; 32] = Sha256::digest(entry_bytes).into();
                        if let Some(family) = self.lookup_hash_ioc(&entry_digest)? {
                            inner_hash_ioc.set(true);
                            let entry_hex = hex::encode(entry_digest);
                            entry_items.push(EvidenceItem {
                                layer: DetectionLayer::HashIoc,
                                weight: 100,
                                summary: LocalizedText::new("evidence.hash_ioc_match")
                                    .with_param("hash", &entry_hex),
                                technical_detail: format!("sha256={entry_hex}; family={family}"),
                            });
                        }
                        let mut local_critical = false;
                        let mut local_incomplete = false;
                        self.scan_buffer_layers(
                            Path::new(entry_label),
                            entry_label,
                            entry_bytes,
                            &mut entry_items,
                            &mut local_critical,
                            &mut local_incomplete,
                        );
                        if local_critical {
                            inner_critical.set(true);
                        }
                        if local_incomplete {
                            inner_incomplete.set(true);
                        }
                        Ok(entry_items)
                    },
                )?;
                has_hash_ioc |= inner_hash_ioc.get();
                has_critical_yara |= inner_critical.get();
                scan_incomplete |= inner_incomplete.get();
                evidence.extend(archive_ev);
            }
        }

        // Layer 6: OS cryptographic Trust Guard.
        let signature_status = match self.signatures.verify_file_signature(path) {
            Ok(status) => status,
            Err(_) => {
                scan_incomplete = true;
                SignatureStatus::Unknown
            }
        };
        match &signature_status {
            SignatureStatus::Verified {
                publisher,
                authority,
            } => {
                // Critical rule: omit negative TrustGuard evidence on HashIoc or critical YARA hits.
                if !has_hash_ioc && !has_critical_yara {
                    let pub_label = publisher.as_deref().unwrap_or("unknown");
                    evidence.push(EvidenceItem {
                        layer: DetectionLayer::TrustGuard,
                        weight: TRUST_GUARD_WEIGHT,
                        summary: LocalizedText::new("evidence.trust_verified")
                            .with_param("publisher", pub_label)
                            .with_param("authority", authority),
                        technical_detail: format!(
                            "verified_publisher={pub_label}; authority={authority}"
                        ),
                    });
                }
            }
            SignatureStatus::InvalidOrTampered { reason } => {
                evidence.push(EvidenceItem {
                    layer: DetectionLayer::TrustGuard,
                    weight: INVALID_SIGNATURE_WEIGHT,
                    summary: LocalizedText::new("evidence.trust_invalid")
                        .with_param("reason", reason),
                    technical_detail: format!("signature_invalid={reason}"),
                });
            }
            SignatureStatus::Unsigned | SignatureStatus::Unknown => {}
        }

        let (score, verdict) = ThreatVerdict::compute_score_and_verdict(&evidence, false);
        if verdict == VerdictKind::Clean && !oversized && !scan_incomplete {
            let _ = self.record_clean_cache(&cache_key);
        }

        Ok(FileScanOutcome {
            verdict: ThreatVerdict {
                target_path: Some(path.to_path_buf()),
                target_pid: None,
                target_name,
                sha256: Some(sha256_hex),
                score,
                verdict,
                signature_status,
                evidence,
                scanned_unix_secs: now,
            },
            cache_hit: false,
            allowlisted: false,
            has_hash_ioc,
            has_critical_yara,
        })
    }

    fn scan_buffer_layers(
        &self,
        path: &Path,
        label: &str,
        bytes: &[u8],
        evidence: &mut Vec<EvidenceItem>,
        has_critical_yara: &mut bool,
        scan_incomplete: &mut bool,
    ) {
        // Layer 2: YARA-X.
        match self.yara.scan_bytes(bytes, self.options.per_file_timeout) {
            Ok(hits) => {
                for hit in hits {
                    if hit.is_critical {
                        *has_critical_yara = true;
                    }
                    evidence.push(EvidenceItem {
                        layer: DetectionLayer::YaraX,
                        weight: hit.severity_weight,
                        summary: LocalizedText::new("evidence.yara_match")
                            .with_param("rule", &hit.rule_name),
                        technical_detail: format!(
                            "rule={}; critical={}; {}",
                            hit.rule_name, hit.is_critical, hit.description
                        ),
                    });
                }
            }
            Err(err) => {
                *scan_incomplete = true;
                let msg = err.to_string();
                let lower = msg.to_ascii_lowercase();
                if lower.contains("timeout") || lower.contains("timed out") {
                    evidence.push(EvidenceItem {
                        layer: DetectionLayer::YaraX,
                        weight: 30,
                        summary: LocalizedText::new("evidence.yara_timeout"),
                        technical_detail: msg,
                    });
                }
            }
        }

        // Layer 3: Static binary heuristics.
        evidence.extend(analyze_binary_bytes(path, bytes));

        // Layer 4: Script & command-line analysis.
        if is_script_path(path) {
            let text = decode_script_bytes(bytes);
            evidence.extend(analyze_script_or_cmdline(label, &text));
        }
    }

    fn is_clean_cached(&self, key: &CleanCacheKey) -> KraitResult<bool> {
        let guard = self
            .hash_db
            .lock()
            .map_err(|_| KraitError::Store("hash database lock poisoned".to_owned()))?;
        guard.is_clean_cached(key)
    }

    fn lookup_hash_ioc(&self, digest: &[u8; 32]) -> KraitResult<Option<String>> {
        let guard = self
            .hash_db
            .lock()
            .map_err(|_| KraitError::Store("hash database lock poisoned".to_owned()))?;
        guard.lookup_sha256(digest)
    }

    fn record_clean_cache(&self, key: &CleanCacheKey) -> KraitResult<()> {
        let guard = self
            .hash_db
            .lock()
            .map_err(|_| KraitError::Store("hash database lock poisoned".to_owned()))?;
        guard.record_clean_cache(key)
    }
}

fn clean_outcome(
    path: &Path,
    target_name: String,
    sha256: Option<String>,
    cache_hit: bool,
    allowlisted: bool,
    now: i64,
) -> FileScanOutcome {
    FileScanOutcome {
        verdict: ThreatVerdict {
            target_path: Some(path.to_path_buf()),
            target_pid: None,
            target_name,
            sha256,
            score: 0,
            verdict: VerdictKind::Clean,
            signature_status: SignatureStatus::Unknown,
            evidence: Vec::new(),
            scanned_unix_secs: now,
        },
        cache_hit,
        allowlisted,
        has_hash_ioc: false,
        has_critical_yara: false,
    }
}

fn read_and_hash_bounded(
    path: &Path,
    link_meta: &fs::Metadata,
    max_file_bytes: u64,
) -> KraitResult<([u8; 32], Vec<u8>, bool)> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }

    let mut file: File = opts.open(path).map_err(|err| map_io_err(path, err))?;
    let meta = file.metadata().map_err(|err| map_io_err(path, err))?;
    if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
        return Err(KraitError::InvalidInput(format!(
            "refusing to scan symlink, reparse point, or non-regular file: {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.dev() != link_meta.dev() || meta.ino() != link_meta.ino() {
            return Err(KraitError::InvalidInput(format!(
                "file replaced during open (TOCTOU guard): {}",
                path.display()
            )));
        }
    }
    #[cfg(not(unix))]
    let _ = link_meta;

    let mut oversized = meta.len() > max_file_bytes;
    let mut content = if oversized {
        Vec::new()
    } else {
        let cap = usize::try_from(meta.len().min(4 * 1024 * 1024)).unwrap_or(0);
        Vec::with_capacity(cap)
    };

    let mut hasher = Sha256::new();
    let mut buf = [0_u8; HASH_CHUNK_BYTES];
    let mut total_read: u64 = 0;

    loop {
        let n = file.read(&mut buf).map_err(|err| map_io_err(path, err))?;
        if n == 0 {
            break;
        }
        let Some(slice) = buf.get(..n) else {
            break;
        };
        hasher.update(slice);
        total_read = total_read.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        if !oversized {
            if total_read > max_file_bytes {
                oversized = true;
                content.clear();
                content.shrink_to_fit();
            } else {
                content.extend_from_slice(slice);
            }
        }
    }

    let digest: [u8; 32] = hasher.finalize().into();
    Ok((digest, content, oversized))
}

fn decode_script_bytes(bytes: &[u8]) -> String {
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        let units: Vec<u16> = rest
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&[lo, hi]| u16::from_le_bytes([lo, hi]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    let stripped = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    String::from_utf8_lossy(stripped).into_owned()
}

fn strip_windows_verbatim_drive_prefix(s: &str) -> &str {
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        let rb = rest.as_bytes();
        if rb.first().is_some_and(u8::is_ascii_alphabetic)
            && rb.get(1) == Some(&b':')
            && rb.get(2) == Some(&b'\\')
        {
            return rest;
        }
    }
    s
}

fn is_direct_child_of(norm_path: &str, dir: &str, sep: char) -> bool {
    norm_path
        .strip_prefix(dir)
        .and_then(|rest| rest.strip_prefix(sep))
        .is_some_and(|file| !file.is_empty() && !file.contains(sep))
}

fn is_masqueraded_system_process(name: &str, exe_path: &Path) -> bool {
    let lower_name = name
        .trim()
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(name)
        .to_ascii_lowercase();
    let is_sys_name =
        SYSTEM_PROCESS_NAMES.contains(&lower_name.as_str()) || lower_name.starts_with("kworker/");
    if !is_sys_name {
        return false;
    }

    let raw = exe_path.to_string_lossy();
    let replaced = raw.replace('/', "\\");
    let stripped = strip_windows_verbatim_drive_prefix(&replaced);
    let win_norm = stripped.to_lowercase();
    if win_norm.split('\\').any(|seg| seg == "..") {
        return true;
    }
    let win_bytes = win_norm.as_bytes();
    if win_bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && win_bytes.get(1) == Some(&b':')
        && let Some(after_drive) = win_norm.get(2..)
        && WINDOWS_TRUSTED_DIRS
            .iter()
            .any(|dir| is_direct_child_of(after_drive, dir, '\\'))
    {
        return false;
    }

    let unix_norm = raw.replace('\\', "/").to_lowercase();
    !UNIX_TRUSTED_DIRS
        .iter()
        .any(|dir| is_direct_child_of(&unix_norm, dir, '/'))
}

fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn is_path_excluded(path: &Path, exclusions: &[String]) -> bool {
    if exclusions.is_empty() {
        return false;
    }
    let candidate = normalize_match_path(&path.to_string_lossy());
    exclusions.iter().any(|excl| {
        candidate == *excl
            || candidate
                .strip_prefix(excl.as_str())
                .is_some_and(|rest| rest.starts_with('/') || rest.starts_with('\\'))
    })
}

fn normalize_match_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if cfg!(windows) || is_windows_style_path(trimmed) {
        let replaced = trimmed.replace('/', "\\");
        let stripped = strip_windows_verbatim_drive_prefix(&replaced);
        stripped.trim_end_matches('\\').to_lowercase()
    } else {
        trimmed.trim_end_matches('/').to_owned()
    }
}

fn is_windows_style_path(s: &str) -> bool {
    let b = s.as_bytes();
    (b.first().is_some_and(u8::is_ascii_alphabetic) && b.get(1) == Some(&b':'))
        || (b.first() == Some(&b'\\') && b.get(1) == Some(&b'\\'))
}

fn metadata_mtime_unix_secs(meta: &fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

fn map_io_err(path: &Path, err: std::io::Error) -> KraitError {
    match err.kind() {
        std::io::ErrorKind::NotFound => KraitError::NotFound(path.display().to_string()),
        std::io::ErrorKind::PermissionDenied => KraitError::PermissionDenied {
            path: path.to_path_buf(),
            macos_fda_hint: cfg!(target_os = "macos"),
        },
        _ => KraitError::Io(err),
    }
}
