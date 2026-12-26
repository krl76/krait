//! Allowlisted safe cache preview and direct cleanup engine.
//!
//! Safety guarantees:
//! - Only allowlisted, regenerable cache roots are scanned or cleaned.
//! - Protected OS roots, credential directories (`.ssh`, `.gnupg`, `.aws`), and
//!   parent-directory traversal (`..`) are rejected.
//! - Symlinks and Windows NTFS reparse points/junctions (`0x0400`) are never
//!   followed or traversed out of a cache root; they are skipped and counted.
//! - Browser cache targets enforce a filename guard against sensitive profile
//!   state (cookies, passwords, bookmarks, history, SQLite DBs).
//! - Locked or inaccessible files are skipped per-file without aborting the
//!   batch, with deduplicated structured [`LocalizedText`] reasons.
//! - Docker build cache is never pruned unless explicitly selected and opted in
//!   with `include_docker_prune == true`, and only when larger than
//!   `cfg.dev_cache_min_bytes`.

use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use krait_common::error::{KraitError, KraitResult};
use krait_common::i18n::LocalizedText;
use krait_common::models::{CacheCategory, CachePreview, CleanupSummary};
use krait_common::safety::validate_cleanable_path;
use krait_platform::traits::PermissionBackend;

/// Default minimum reclaimable size before developer caches (including Docker build cache)
/// appear in previews (10 MiB).
pub const DEV_CACHE_MIN_BYTES: u64 = 10 * 1024 * 1024;

/// Maximum representative paths returned in [`CachePreview::sample_paths`].
const MAX_SAMPLE_PATHS: usize = 20;

/// Maximum directory nesting depth scanned below a cache root.
const MAX_WALK_DEPTH: usize = 64;

/// Maximum bytes read from Docker CLI stdout.
const MAX_DOCKER_OUTPUT_BYTES: u64 = 1024 * 1024;

/// Timeout for `docker system df --format json`.
const DOCKER_DF_TIMEOUT: Duration = Duration::from_secs(10);

/// Timeout for `docker builder prune --force`.
const DOCKER_PRUNE_TIMEOUT: Duration = Duration::from_secs(120);

/// Windows `FILE_ATTRIBUTE_REPARSE_POINT` flag (covers symlinks, junctions, mount points).
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// Windows sharing/lock violation codes returned for open/in-use files.
#[cfg(windows)]
const WIN_ERROR_SHARING_VIOLATION: i32 = 32;
#[cfg(windows)]
const WIN_ERROR_LOCK_VIOLATION: i32 = 33;

/// Credential directory segments blocked even inside otherwise-cleanable roots.
const PROTECTED_CREDENTIAL_SEGMENTS: &[&str] = &[".ssh", ".gnupg", ".aws"];

/// Sensitive browser profile filenames blocked as defense-in-depth inside `BrowserCache` targets.
const PROTECTED_BROWSER_FILENAMES: &[&str] = &[
    "cookies",
    "cookies-journal",
    "login data",
    "login data-journal",
    "login data for account",
    "login data for account-journal",
    "bookmarks",
    "bookmarks.bak",
    "history",
    "history-journal",
    "places.sqlite",
    "places.sqlite-wal",
    "places.sqlite-shm",
    "favicons",
    "favicons-journal",
    "key4.db",
    "key3.db",
    "cert9.db",
    "logins.json",
    "logins-backup.json",
    "formhistory.sqlite",
    "web data",
    "web data-journal",
    "preferences",
    "secure preferences",
    "local state",
    "network persistent state",
    "transportsecurity",
    "top sites",
    "top sites-journal",
];

const REASON_SKIPPED_LOCKED: &str = "cleanup.skipped_locked";
const REASON_SKIPPED_PERMISSION: &str = "cleanup.skipped_permission";
const REASON_SKIPPED_PROTECTED: &str = "cleanup.skipped_protected";
const REASON_UNKNOWN_ERROR: &str = "error.unknown";

/// Describes a single allowlisted cache target and its filesystem roots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheTargetEntry {
    pub id: String,
    pub category: CacheCategory,
    pub label: LocalizedText,
    pub description: LocalizedText,
    pub is_dev_cache: bool,
    pub is_docker_prune: bool,
    pub roots: Vec<PathBuf>,
}

/// Probe interface for Docker build cache inspection and explicit pruning.
pub trait DockerProbe: Send + Sync {
    /// Returns reclaimable Docker build cache bytes, or `None` if Docker is unavailable.
    fn build_cache_bytes(&self) -> Option<u64>;

    /// Executes `docker builder prune --force` and returns reclaimed bytes.
    fn prune_build_cache(&self) -> KraitResult<u64>;
}

/// Default [`DockerProbe`] invoking `docker` directly without a shell.
#[derive(Debug, Default)]
pub struct NativeDockerProbe;

impl DockerProbe for NativeDockerProbe {
    fn build_cache_bytes(&self) -> Option<u64> {
        let output = run_command_with_timeout(
            "docker",
            &["system", "df", "--format", "json"],
            DOCKER_DF_TIMEOUT,
        )
        .ok()?;
        parse_docker_df_build_cache_bytes(&output)
    }

    fn prune_build_cache(&self) -> KraitResult<u64> {
        let output = run_command_with_timeout(
            "docker",
            &["builder", "prune", "--force"],
            DOCKER_PRUNE_TIMEOUT,
        )?;
        Ok(parse_docker_prune_reclaimed_bytes(&output).unwrap_or(0))
    }
}

/// Configuration of allowlisted cache targets and optional Docker probe.
#[derive(Clone)]
pub struct CacheTargetConfig {
    pub targets: Vec<CacheTargetEntry>,
    pub docker_probe: Option<Arc<dyn DockerProbe>>,
    pub dev_cache_min_bytes: u64,
}

impl Default for CacheTargetConfig {
    fn default() -> Self {
        Self {
            targets: Vec::new(),
            docker_probe: None,
            dev_cache_min_bytes: DEV_CACHE_MIN_BYTES,
        }
    }
}

impl fmt::Debug for CacheTargetConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CacheTargetConfig")
            .field("targets", &self.targets)
            .field("has_docker_probe", &self.docker_probe.is_some())
            .field("dev_cache_min_bytes", &self.dev_cache_min_bytes)
            .finish()
    }
}

impl CacheTargetConfig {
    /// Detects OS-appropriate allowlisted cache targets for the host platform.
    ///
    /// On macOS, Safari cache locations are included **only** when
    /// `perms.has_macos_full_disk_access() == Some(true)`.
    #[must_use]
    pub fn detect_native(perms: &dyn PermissionBackend) -> Self {
        let mut targets = Vec::new();
        detect_os_targets(&mut targets, perms);

        targets.push(CacheTargetEntry {
            id: "docker-build-cache".to_string(),
            category: CacheCategory::DockerBuildCache,
            label: LocalizedText::new("cache.docker.label"),
            description: LocalizedText::new("cache.docker.desc"),
            is_dev_cache: true,
            is_docker_prune: true,
            roots: Vec::new(),
        });

        Self {
            targets,
            docker_probe: Some(Arc::new(NativeDockerProbe)),
            dev_cache_min_bytes: DEV_CACHE_MIN_BYTES,
        }
    }
}

/// Performs a strictly read-only dry-run preview of all allowlisted cache targets.
///
/// Developer caches (including Docker build cache) are omitted unless their
/// reclaimable size strictly exceeds `cfg.dev_cache_min_bytes`.
pub fn preview_safe_caches(
    cfg: &CacheTargetConfig,
    exclusions: &[PathBuf],
) -> KraitResult<Vec<CachePreview>> {
    let mut previews = Vec::new();
    let app_cache_implicit_exclusions = collect_non_app_cache_roots(&cfg.targets);

    for target in &cfg.targets {
        if target.is_docker_prune {
            if let Some(probe) = &cfg.docker_probe
                && let Some(bytes) = probe.build_cache_bytes()
                && bytes > cfg.dev_cache_min_bytes
            {
                previews.push(CachePreview {
                    id: target.id.clone(),
                    category: target.category,
                    label: target.label.clone(),
                    description: target.description.clone(),
                    is_dev_cache: true,
                    is_docker_prune: true,
                    file_count: 0,
                    total_bytes: bytes,
                    sample_paths: Vec::new(),
                });
            }
            continue;
        }

        let effective_exclusions =
            build_effective_exclusions(target.category, exclusions, &app_cache_implicit_exclusions);
        let stats = scan_target(target, &effective_exclusions);

        if target.is_dev_cache {
            if stats.total_bytes <= cfg.dev_cache_min_bytes {
                continue;
            }
        } else if stats.file_count == 0 {
            continue;
        }

        previews.push(CachePreview {
            id: target.id.clone(),
            category: target.category,
            label: target.label.clone(),
            description: target.description.clone(),
            is_dev_cache: target.is_dev_cache,
            is_docker_prune: false,
            file_count: stats.file_count,
            total_bytes: stats.total_bytes,
            sample_paths: stats.sample_paths,
        });
    }

    Ok(previews)
}

/// Directly removes files from the selected allowlisted cache targets.
///
/// Never follows symlinks or Windows junctions/reparse points out of a cache
/// root, never deletes cache root directories themselves, and records
/// `moved_to_trash_bytes: 0`. Docker build cache is pruned only when
/// `include_docker_prune` is `true`, its target id is present in
/// `selected_ids`, and the probe reports more than `cfg.dev_cache_min_bytes`.
pub fn apply_safe_caches(
    cfg: &CacheTargetConfig,
    selected_ids: &[String],
    include_docker_prune: bool,
    exclusions: &[PathBuf],
) -> KraitResult<CleanupSummary> {
    let selected: HashSet<&str> = selected_ids.iter().map(String::as_str).collect();
    let app_cache_implicit_exclusions = collect_non_app_cache_roots(&cfg.targets);
    let mut summary = CleanupSummary::default();
    let mut recorded_reasons: HashSet<&'static str> = HashSet::new();

    for target in &cfg.targets {
        if !selected.contains(target.id.as_str()) {
            continue;
        }

        if target.is_docker_prune {
            if !include_docker_prune {
                continue;
            }
            let Some(probe) = &cfg.docker_probe else {
                continue;
            };
            let Some(bytes) = probe.build_cache_bytes() else {
                continue;
            };
            if bytes <= cfg.dev_cache_min_bytes {
                continue;
            }
            match probe.prune_build_cache() {
                Ok(reclaimed) => {
                    summary.freed_bytes = summary.freed_bytes.saturating_add(reclaimed);
                    if reclaimed > 0 {
                        summary.removed_count = summary.removed_count.saturating_add(1);
                    }
                }
                Err(_) => {
                    record_skip(&mut summary, &mut recorded_reasons, REASON_UNKNOWN_ERROR);
                }
            }
            continue;
        }

        let effective_exclusions =
            build_effective_exclusions(target.category, exclusions, &app_cache_implicit_exclusions);
        clean_target(
            target,
            &effective_exclusions,
            &mut summary,
            &mut recorded_reasons,
        );
    }

    summary.moved_to_trash_bytes = 0;
    Ok(summary)
}

#[derive(Default)]
struct ScanStats {
    file_count: u64,
    total_bytes: u64,
    sample_paths: Vec<PathBuf>,
}

struct NormalizedExclusion {
    lexical: PathBuf,
    canonical: Option<PathBuf>,
}

fn build_effective_exclusions(
    category: CacheCategory,
    exclusions: &[PathBuf],
    app_cache_implicit_exclusions: &[PathBuf],
) -> Vec<NormalizedExclusion> {
    let mut out = Vec::with_capacity(
        exclusions.len()
            + if category == CacheCategory::AppCache {
                app_cache_implicit_exclusions.len()
            } else {
                0
            },
    );

    for path in exclusions {
        out.push(NormalizedExclusion {
            lexical: normalize_for_prefix(path),
            canonical: fs::canonicalize(path).ok(),
        });
    }

    if category == CacheCategory::AppCache {
        for path in app_cache_implicit_exclusions {
            out.push(NormalizedExclusion {
                lexical: normalize_for_prefix(path),
                canonical: fs::canonicalize(path).ok(),
            });
        }
    }

    out
}

fn collect_non_app_cache_roots(targets: &[CacheTargetEntry]) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    for target in targets {
        if matches!(
            target.category,
            CacheCategory::BrowserCache | CacheCategory::DevCache
        ) {
            roots.extend(target.roots.iter().cloned());
        }
    }
    roots
}

fn scan_target(target: &CacheTargetEntry, exclusions: &[NormalizedExclusion]) -> ScanStats {
    let mut stats = ScanStats::default();
    let mut seen_roots: HashSet<PathBuf> = HashSet::new();
    let current_uid = unix_current_uid_if_needed(target);

    for root in &target.roots {
        let Some(canonical_root) = validate_live_root(root) else {
            continue;
        };
        if !seen_roots.insert(canonical_root.clone()) {
            continue;
        }
        let enforce_uid =
            match resolve_enforce_uid(is_shared_unix_tmp(&canonical_root), current_uid) {
                Ok(uid) => uid,
                Err(()) => continue,
            };
        walk_root_readonly(
            root,
            &canonical_root,
            target.category,
            exclusions,
            enforce_uid,
            &mut stats,
        );
    }

    stats
}

fn walk_root_readonly(
    root: &Path,
    canonical_root: &Path,
    category: CacheCategory,
    exclusions: &[NormalizedExclusion],
    enforce_uid: Option<u32>,
    stats: &mut ScanStats,
) {
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];

    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_WALK_DEPTH {
            continue;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };

        for entry_res in entries {
            let Ok(entry) = entry_res else {
                continue;
            };
            let path = entry.path();
            if has_parent_traversal(&path)
                || has_protected_credential_segment(&path)
                || is_protected_browser_entry(category, &path)
                || is_excluded(&path, exclusions)
            {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if is_symlink_or_reparse(&meta) {
                continue;
            }
            if !is_confined_to_root(&path, canonical_root) {
                continue;
            }

            if meta.is_dir() {
                if depth < MAX_WALK_DEPTH {
                    stack.push((path, depth + 1));
                }
            } else if meta.is_file() {
                if let Some(uid) = enforce_uid
                    && !file_owned_by_uid(&meta, uid)
                {
                    continue;
                }
                stats.file_count = stats.file_count.saturating_add(1);
                stats.total_bytes = stats.total_bytes.saturating_add(meta.len());
                if stats.sample_paths.len() < MAX_SAMPLE_PATHS {
                    stats.sample_paths.push(path);
                }
            }
        }
    }
}

fn clean_target(
    target: &CacheTargetEntry,
    exclusions: &[NormalizedExclusion],
    summary: &mut CleanupSummary,
    recorded_reasons: &mut HashSet<&'static str>,
) {
    let mut seen_roots: HashSet<PathBuf> = HashSet::new();
    let current_uid = unix_current_uid_if_needed(target);

    for root in &target.roots {
        if !is_root_allowed(root) {
            record_skip(summary, recorded_reasons, REASON_SKIPPED_PROTECTED);
            continue;
        }
        let root_meta = match fs::symlink_metadata(root) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => {
                record_skip(summary, recorded_reasons, classify_io_error(&err));
                continue;
            }
        };
        if is_symlink_or_reparse(&root_meta) {
            record_skip(summary, recorded_reasons, REASON_SKIPPED_PROTECTED);
            continue;
        }
        if !root_meta.is_dir() {
            continue;
        }
        let canonical_root = match fs::canonicalize(root) {
            Ok(path) => path,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => {
                record_skip(summary, recorded_reasons, classify_io_error(&err));
                continue;
            }
        };
        if !is_root_allowed(&canonical_root) {
            record_skip(summary, recorded_reasons, REASON_SKIPPED_PROTECTED);
            continue;
        }
        if !seen_roots.insert(canonical_root.clone()) {
            continue;
        }

        let enforce_uid =
            match resolve_enforce_uid(is_shared_unix_tmp(&canonical_root), current_uid) {
                Ok(uid) => uid,
                Err(()) => {
                    record_skip(summary, recorded_reasons, REASON_SKIPPED_PERMISSION);
                    continue;
                }
            };
        clean_root(
            root,
            &canonical_root,
            target.category,
            exclusions,
            enforce_uid,
            summary,
            recorded_reasons,
        );
    }
}

fn clean_root(
    root: &Path,
    canonical_root: &Path,
    category: CacheCategory,
    exclusions: &[NormalizedExclusion],
    enforce_uid: Option<u32>,
    summary: &mut CleanupSummary,
    recorded_reasons: &mut HashSet<&'static str>,
) {
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    let mut subdirs: Vec<PathBuf> = Vec::new();

    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_WALK_DEPTH {
            continue;
        }
        // Re-verify directory metadata and confinement immediately before listing
        // to narrow directory-swap TOCTOU windows.
        let dir_meta = match fs::symlink_metadata(&dir) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => {
                record_skip(summary, recorded_reasons, classify_io_error(&err));
                continue;
            }
        };
        if is_symlink_or_reparse(&dir_meta) || !dir_meta.is_dir() {
            record_skip(summary, recorded_reasons, REASON_SKIPPED_PROTECTED);
            continue;
        }
        let canonical_dir = match fs::canonicalize(&dir) {
            Ok(path) => path,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => {
                record_skip(summary, recorded_reasons, classify_io_error(&err));
                continue;
            }
        };
        let is_valid_dir = if depth == 0 {
            canonical_dir == canonical_root
        } else {
            canonical_dir.starts_with(canonical_root) && canonical_dir != canonical_root
        };
        if !is_valid_dir {
            record_skip(summary, recorded_reasons, REASON_SKIPPED_PROTECTED);
            continue;
        }

        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => {
                record_skip(summary, recorded_reasons, classify_io_error(&err));
                continue;
            }
        };

        for entry_res in entries {
            let entry = match entry_res {
                Ok(e) => e,
                Err(err) => {
                    record_skip(summary, recorded_reasons, classify_io_error(&err));
                    continue;
                }
            };
            let path = entry.path();

            if has_parent_traversal(&path)
                || has_protected_credential_segment(&path)
                || is_protected_browser_entry(category, &path)
                || is_excluded(&path, exclusions)
            {
                record_skip(summary, recorded_reasons, REASON_SKIPPED_PROTECTED);
                continue;
            }

            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => {
                    record_skip(summary, recorded_reasons, classify_io_error(&err));
                    continue;
                }
            };

            if is_symlink_or_reparse(&meta) {
                record_skip(summary, recorded_reasons, REASON_SKIPPED_PROTECTED);
                continue;
            }

            if !is_confined_to_root(&path, canonical_root) {
                record_skip(summary, recorded_reasons, REASON_SKIPPED_PROTECTED);
                continue;
            }

            if meta.is_dir() {
                if depth < MAX_WALK_DEPTH {
                    if enforce_uid.is_none_or(|uid| file_owned_by_uid(&meta, uid)) {
                        subdirs.push(path.clone());
                    }
                    stack.push((path, depth + 1));
                }
            } else if meta.is_file() {
                if let Some(uid) = enforce_uid
                    && !file_owned_by_uid(&meta, uid)
                {
                    record_skip(summary, recorded_reasons, REASON_SKIPPED_PERMISSION);
                    continue;
                }

                // Re-verify immediately before deleting to narrow TOCTOU window.
                let fresh_meta = match fs::symlink_metadata(&path) {
                    Ok(m) => m,
                    Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                    Err(err) => {
                        record_skip(summary, recorded_reasons, classify_io_error(&err));
                        continue;
                    }
                };
                if is_symlink_or_reparse(&fresh_meta) || !fresh_meta.is_file() {
                    record_skip(summary, recorded_reasons, REASON_SKIPPED_PROTECTED);
                    continue;
                }
                if !is_confined_to_root(&path, canonical_root) {
                    record_skip(summary, recorded_reasons, REASON_SKIPPED_PROTECTED);
                    continue;
                }

                let file_len = fresh_meta.len();
                match fs::remove_file(&path) {
                    Ok(()) => {
                        summary.removed_count = summary.removed_count.saturating_add(1);
                        summary.freed_bytes = summary.freed_bytes.saturating_add(file_len);
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                    Err(err) => {
                        record_skip(summary, recorded_reasons, classify_io_error(&err));
                    }
                }
            }
        }
    }

    // Prune now-empty subdirectories bottom-up without ever removing the cache root itself.
    for dir in subdirs.into_iter().rev() {
        if has_parent_traversal(&dir) || is_excluded(&dir, exclusions) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&dir) else {
            continue;
        };
        if is_symlink_or_reparse(&meta) || !meta.is_dir() {
            continue;
        }
        if enforce_uid.is_some_and(|uid| !file_owned_by_uid(&meta, uid)) {
            continue;
        }
        let Ok(canonical_dir) = fs::canonicalize(&dir) else {
            continue;
        };
        if canonical_dir == canonical_root || !canonical_dir.starts_with(canonical_root) {
            continue;
        }
        // Only removes empty dirs; ignores DirectoryNotEmpty / NotFound cleanly.
        let _ = fs::remove_dir(&dir);
    }
}

fn validate_live_root(root: &Path) -> Option<PathBuf> {
    if !is_root_allowed(root) {
        return None;
    }
    let meta = fs::symlink_metadata(root).ok()?;
    if is_symlink_or_reparse(&meta) || !meta.is_dir() {
        return None;
    }
    let canonical_root = fs::canonicalize(root).ok()?;
    if !is_root_allowed(&canonical_root) {
        return None;
    }
    Some(canonical_root)
}

fn is_root_allowed(root: &Path) -> bool {
    let Some(raw) = root.to_str() else {
        return false;
    };
    if raw.trim().is_empty() || raw.contains('\0') || has_parent_traversal(root) {
        return false;
    }
    if has_protected_credential_segment(root) {
        return false;
    }
    if is_allowed_macos_temp_root(root) {
        return true;
    }
    validate_cleanable_path(root, &[]).is_ok()
}

/// Returns `true` strictly for macOS per-user temp directories under
/// `/var/folders/<x>/<y>/T` (or `/private/var/folders/<x>/<y>/T`) and deeper,
/// while rejecting `/var`, `/var/folders`, and unrelated `/var/*` subtrees.
fn is_allowed_macos_temp_root(path: &Path) -> bool {
    let Some(raw) = path.to_str() else {
        return false;
    };
    if !raw.starts_with('/') || raw.contains('\0') || raw.contains('\\') {
        return false;
    }
    let segments: Vec<&str> = raw
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    if segments.contains(&"..") {
        return false;
    }

    let tail = match segments.as_slice() {
        ["private", rest @ ..] => rest,
        rest => rest,
    };

    matches!(
        tail,
        ["var", "folders", bucket, user, "T", ..]
            if !bucket.is_empty() && !user.is_empty()
    )
}

fn has_parent_traversal(path: &Path) -> bool {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return true;
    }
    path.to_str()
        .is_some_and(|raw| raw.split(['/', '\\']).any(|seg| seg == ".."))
}

fn has_protected_credential_segment(path: &Path) -> bool {
    path.components().any(|component| {
        let Component::Normal(os_seg) = component else {
            return false;
        };
        let Some(seg) = os_seg.to_str() else {
            return false;
        };
        seg.split(['/', '\\']).any(|part| {
            let normalized = part.trim_end_matches(['.', ' ']).to_ascii_lowercase();
            PROTECTED_CREDENTIAL_SEGMENTS.contains(&normalized.as_str())
        })
    })
}

fn is_protected_browser_entry(category: CacheCategory, path: &Path) -> bool {
    if category != CacheCategory::BrowserCache {
        return false;
    }
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = name.trim_end_matches(['.', ' ']).to_ascii_lowercase();
    PROTECTED_BROWSER_FILENAMES.contains(&lower.as_str())
}

fn is_excluded(path: &Path, exclusions: &[NormalizedExclusion]) -> bool {
    if exclusions.is_empty() {
        return false;
    }
    let lexical = normalize_for_prefix(path);
    let canonical = fs::canonicalize(path).ok();

    for excl in exclusions {
        if path_starts_with_normalized(&lexical, &excl.lexical) {
            return true;
        }
        if let (Some(c_path), Some(c_excl)) = (&canonical, &excl.canonical)
            && path_starts_with_normalized(c_path, c_excl)
        {
            return true;
        }
    }
    false
}

fn normalize_for_prefix(path: &Path) -> PathBuf {
    let Some(raw) = path.to_str() else {
        return path.to_path_buf();
    };
    if cfg!(windows) {
        let stripped = raw.strip_prefix(r"\\?\").unwrap_or(raw);
        PathBuf::from(stripped.replace('/', "\\").to_ascii_lowercase())
    } else {
        PathBuf::from(raw)
    }
}

fn path_starts_with_normalized(candidate: &Path, prefix: &Path) -> bool {
    if cfg!(windows) {
        let cand_s = candidate.to_string_lossy().to_ascii_lowercase();
        let pref_s = prefix.to_string_lossy().to_ascii_lowercase();
        let pref_trimmed = pref_s.trim_end_matches('\\');
        cand_s == pref_trimmed
            || cand_s
                .strip_prefix(pref_trimmed)
                .is_some_and(|rest| rest.starts_with('\\'))
    } else {
        candidate.starts_with(prefix)
    }
}

fn is_confined_to_root(path: &Path, canonical_root: &Path) -> bool {
    let Ok(canonical_path) = fs::canonicalize(path) else {
        return false;
    };
    canonical_path.starts_with(canonical_root) && canonical_path != canonical_root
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

fn classify_io_error(err: &io::Error) -> &'static str {
    #[cfg(windows)]
    if matches!(
        err.raw_os_error(),
        Some(WIN_ERROR_SHARING_VIOLATION | WIN_ERROR_LOCK_VIOLATION)
    ) {
        return REASON_SKIPPED_LOCKED;
    }

    #[cfg(unix)]
    if matches!(err.raw_os_error(), Some(16 | 26)) {
        // EBUSY / ETXTBSY
        return REASON_SKIPPED_LOCKED;
    }

    if err.kind() == io::ErrorKind::PermissionDenied {
        return REASON_SKIPPED_PERMISSION;
    }

    REASON_UNKNOWN_ERROR
}

fn record_skip(
    summary: &mut CleanupSummary,
    recorded_reasons: &mut HashSet<&'static str>,
    reason_key: &'static str,
) {
    summary.skipped_count = summary.skipped_count.saturating_add(1);
    if recorded_reasons.insert(reason_key) {
        summary.skipped_reasons.push(LocalizedText::new(reason_key));
    }
}

fn is_shared_unix_tmp_path(canonical_root: &Path) -> bool {
    canonical_root == Path::new("/tmp") || canonical_root == Path::new("/private/tmp")
}

fn is_shared_unix_tmp(canonical_root: &Path) -> bool {
    cfg!(unix) && is_shared_unix_tmp_path(canonical_root)
}

fn resolve_enforce_uid(is_shared_tmp: bool, current_uid: Option<u32>) -> Result<Option<u32>, ()> {
    if is_shared_tmp {
        current_uid.map(Some).ok_or(())
    } else {
        Ok(None)
    }
}

#[cfg(unix)]
fn unix_current_uid_if_needed(target: &CacheTargetEntry) -> Option<u32> {
    if target.category != CacheCategory::OsTemp {
        return None;
    }
    if cfg!(target_os = "linux") {
        let status = fs::read_to_string("/proc/self/status").ok()?;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                // Format: real  effective  saved  fs
                return rest.split_whitespace().nth(1)?.parse::<u32>().ok();
            }
        }
        return None;
    }
    // Non-Linux Unix fallback: match HOME directory owner UID.
    use std::os::unix::fs::MetadataExt;
    let home = std::env::var_os("HOME")?;
    fs::symlink_metadata(home).ok().map(|m| m.uid())
}

#[cfg(not(unix))]
fn unix_current_uid_if_needed(_target: &CacheTargetEntry) -> Option<u32> {
    None
}

#[cfg(unix)]
fn file_owned_by_uid(meta: &fs::Metadata, expected_uid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    meta.uid() == expected_uid
}

#[cfg(not(unix))]
fn file_owned_by_uid(_meta: &fs::Metadata, _expected_uid: u32) -> bool {
    true
}

fn run_command_with_timeout(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> KraitResult<String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;

    let stdout_handle = child.stdout.take().map(|stdout| {
        thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stdout.take(MAX_DOCKER_OUTPUT_BYTES).read_to_end(&mut buf);
            buf
        })
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait()? {
            Some(status) => break status,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(handle) = stdout_handle {
                    let _ = handle.join();
                }
                return Err(KraitError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "command timed out",
                )));
            }
            None => thread::sleep(Duration::from_millis(25)),
        }
    };

    let raw_bytes = match stdout_handle {
        Some(handle) => handle.join().unwrap_or_default(),
        None => Vec::new(),
    };

    if !status.success() {
        return Err(KraitError::Io(io::Error::other(format!(
            "command exited with status: {status}"
        ))));
    }

    Ok(String::from_utf8_lossy(&raw_bytes).into_owned())
}

fn parse_docker_df_build_cache_bytes(stdout: &str) -> Option<u64> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return None;
    }

    if trimmed.starts_with('[')
        && let Ok(serde_json::Value::Array(items)) =
            serde_json::from_str::<serde_json::Value>(trimmed)
    {
        for item in &items {
            if let Some(bytes) = extract_build_cache_bytes(item) {
                return Some(bytes);
            }
        }
        return None;
    }

    for line in trimmed.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(line)
            && let Some(bytes) = extract_build_cache_bytes(&value)
        {
            return Some(bytes);
        }
    }

    None
}

fn extract_build_cache_bytes(value: &serde_json::Value) -> Option<u64> {
    let obj = value.as_object()?;
    let item_type = obj.get("Type").and_then(serde_json::Value::as_str)?;
    if !item_type.eq_ignore_ascii_case("Build Cache") {
        return None;
    }
    let size_str = obj
        .get("Reclaimable")
        .and_then(serde_json::Value::as_str)
        .or_else(|| obj.get("Size").and_then(serde_json::Value::as_str))?;
    parse_docker_size_bytes(size_str)
}

fn parse_docker_prune_reclaimed_bytes(stdout: &str) -> Option<u64> {
    for line in stdout.lines().rev() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        if let Some(idx) = lower
            .strip_prefix("total reclaimed space:")
            .map(|_| "total reclaimed space:".len())
        {
            let rest = trimmed.get(idx..)?.trim();
            return parse_docker_size_bytes(rest);
        }
        if let Some(idx) = lower.strip_prefix("total:").map(|_| "total:".len()) {
            let rest = trimmed.get(idx..)?.trim();
            return parse_docker_size_bytes(rest);
        }
    }
    None
}

fn parse_docker_size_bytes(raw: &str) -> Option<u64> {
    let mut parts = raw.split_whitespace();
    let first = parts.next()?;
    let split_idx = first
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(first.len());
    let num_str = first.get(..split_idx)?;
    if num_str.is_empty() {
        return None;
    }
    let value: f64 = num_str.parse().ok()?;
    if !value.is_finite() || value < 0.0 {
        return None;
    }

    let unit = if split_idx < first.len() {
        first.get(split_idx..)?
    } else {
        parts.next().unwrap_or("B")
    };

    let multiplier = match unit {
        "" | "B" => 1.0,
        "kB" | "KB" => 1_000.0,
        "MB" => 1_000_000.0,
        "GB" => 1_000_000_000.0,
        "TB" => 1_000_000_000_000.0,
        "PB" => 1_000_000_000_000_000.0,
        "KiB" => 1024.0,
        "MiB" => 1024.0_f64.powi(2),
        "GiB" => 1024.0_f64.powi(3),
        "TiB" => 1024.0_f64.powi(4),
        "PiB" => 1024.0_f64.powi(5),
        _ => return None,
    };

    let bytes = (value * multiplier).round();
    if !bytes.is_finite() || bytes < 0.0 || bytes > u64::MAX as f64 {
        return None;
    }
    Some(bytes as u64)
}

#[cfg(any(target_os = "macos", test))]
fn detect_macos_safari_roots(home: &Path, macos_fda: Option<bool>) -> Vec<PathBuf> {
    if macos_fda != Some(true) {
        return Vec::new();
    }
    vec![
        home.join("Library/Caches/com.apple.Safari"),
        home.join("Library/Containers/com.apple.Safari/Data/Library/Caches"),
    ]
}

fn collect_profile_cache_subdirs(base_dir: &Path, cache_names: &[&str], out: &mut Vec<PathBuf>) {
    let Ok(meta) = fs::symlink_metadata(base_dir) else {
        return;
    };
    if is_symlink_or_reparse(&meta) || !meta.is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(base_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let profile_dir = entry.path();
        let Ok(profile_meta) = fs::symlink_metadata(&profile_dir) else {
            continue;
        };
        if is_symlink_or_reparse(&profile_meta) || !profile_meta.is_dir() {
            continue;
        }
        for name in cache_names {
            let candidate = profile_dir.join(name);
            if let Ok(cand_meta) = fs::symlink_metadata(&candidate)
                && !is_symlink_or_reparse(&cand_meta)
                && cand_meta.is_dir()
            {
                out.push(candidate);
            }
        }
    }
}

fn env_non_empty_path(key: &str) -> Option<PathBuf> {
    let val = std::env::var_os(key)?;
    if val.is_empty() {
        return None;
    }
    Some(PathBuf::from(val))
}

#[cfg(target_os = "windows")]
fn detect_os_targets(targets: &mut Vec<CacheTargetEntry>, _perms: &dyn PermissionBackend) {
    let local_app_data = env_non_empty_path("LOCALAPPDATA");
    let app_data = env_non_empty_path("APPDATA");
    let user_profile = env_non_empty_path("USERPROFILE");

    if let Some(ref lad) = local_app_data {
        targets.push(CacheTargetEntry {
            id: "os-temp".to_string(),
            category: CacheCategory::OsTemp,
            label: LocalizedText::new("cache.os_temp.label"),
            description: LocalizedText::new("cache.os_temp.desc"),
            is_dev_cache: false,
            is_docker_prune: false,
            roots: vec![lad.join("Temp")],
        });

        targets.push(CacheTargetEntry {
            id: "crash-dumps".to_string(),
            category: CacheCategory::CrashDumps,
            label: LocalizedText::new("cache.crash_dumps.label"),
            description: LocalizedText::new("cache.crash_dumps.desc"),
            is_dev_cache: false,
            is_docker_prune: false,
            roots: vec![lad.join("CrashDumps")],
        });

        let mut browser_roots = Vec::new();
        let chromium_dirs = ["Cache", "Code Cache", "GPUCache"];
        collect_profile_cache_subdirs(
            &lad.join(r"Google\Chrome\User Data"),
            &chromium_dirs,
            &mut browser_roots,
        );
        collect_profile_cache_subdirs(
            &lad.join(r"Microsoft\Edge\User Data"),
            &chromium_dirs,
            &mut browser_roots,
        );
        collect_profile_cache_subdirs(
            &lad.join(r"BraveSoftware\Brave-Browser\User Data"),
            &chromium_dirs,
            &mut browser_roots,
        );
        collect_profile_cache_subdirs(
            &lad.join(r"Mozilla\Firefox\Profiles"),
            &["cache2"],
            &mut browser_roots,
        );
        if !browser_roots.is_empty() {
            targets.push(CacheTargetEntry {
                id: "browser-caches".to_string(),
                category: CacheCategory::BrowserCache,
                label: LocalizedText::new("cache.browser.label"),
                description: LocalizedText::new("cache.browser.desc"),
                is_dev_cache: false,
                is_docker_prune: false,
                roots: browser_roots,
            });
        }
    }

    let mut dev_roots = Vec::new();
    if let Some(cargo_home) =
        env_non_empty_path("CARGO_HOME").or_else(|| user_profile.as_ref().map(|h| h.join(".cargo")))
    {
        dev_roots.push(cargo_home.join(r"registry\cache"));
    }
    if let Some(ref lad) = local_app_data {
        dev_roots.push(lad.join("npm-cache"));
        dev_roots.push(lad.join("pnpm-cache"));
        dev_roots.push(lad.join(r"Yarn\Cache"));
        dev_roots.push(lad.join(r"pip\Cache"));
    }
    if let Some(ref ad) = app_data {
        dev_roots.push(ad.join("npm-cache"));
    }
    if let Some(gradle_home) = env_non_empty_path("GRADLE_USER_HOME")
        .or_else(|| user_profile.as_ref().map(|h| h.join(".gradle")))
    {
        dev_roots.push(gradle_home.join("caches"));
    }
    if !dev_roots.is_empty() {
        targets.push(CacheTargetEntry {
            id: "dev-caches".to_string(),
            category: CacheCategory::DevCache,
            label: LocalizedText::new("cache.dev.label"),
            description: LocalizedText::new("cache.dev.desc"),
            is_dev_cache: true,
            is_docker_prune: false,
            roots: dev_roots,
        });
    }
}

#[cfg(target_os = "macos")]
fn detect_os_targets(targets: &mut Vec<CacheTargetEntry>, perms: &dyn PermissionBackend) {
    if let Some(tmpdir) = env_non_empty_path("TMPDIR")
        && is_allowed_macos_temp_root(&tmpdir)
    {
        targets.push(CacheTargetEntry {
            id: "os-temp".to_string(),
            category: CacheCategory::OsTemp,
            label: LocalizedText::new("cache.os_temp.label"),
            description: LocalizedText::new("cache.os_temp.desc"),
            is_dev_cache: false,
            is_docker_prune: false,
            roots: vec![tmpdir],
        });
    }

    if let Some(home) = env_non_empty_path("HOME") {
        let lib_caches = home.join("Library/Caches");
        let app_support = home.join("Library/Application Support");

        targets.push(CacheTargetEntry {
            id: "crash-dumps".to_string(),
            category: CacheCategory::CrashDumps,
            label: LocalizedText::new("cache.crash_dumps.label"),
            description: LocalizedText::new("cache.crash_dumps.desc"),
            is_dev_cache: false,
            is_docker_prune: false,
            roots: vec![home.join("Library/Logs/DiagnosticReports")],
        });

        let mut browser_roots = Vec::new();
        for rel in [
            "Google/Chrome",
            "Microsoft Edge",
            "BraveSoftware/Brave-Browser",
        ] {
            collect_profile_cache_subdirs(
                &lib_caches.join(rel),
                &["Cache", "Code Cache"],
                &mut browser_roots,
            );
            collect_profile_cache_subdirs(
                &app_support.join(rel),
                &["GPUCache"],
                &mut browser_roots,
            );
        }
        collect_profile_cache_subdirs(
            &lib_caches.join("Firefox/Profiles"),
            &["cache2"],
            &mut browser_roots,
        );
        browser_roots.extend(detect_macos_safari_roots(
            &home,
            perms.has_macos_full_disk_access(),
        ));
        if !browser_roots.is_empty() {
            targets.push(CacheTargetEntry {
                id: "browser-caches".to_string(),
                category: CacheCategory::BrowserCache,
                label: LocalizedText::new("cache.browser.label"),
                description: LocalizedText::new("cache.browser.desc"),
                is_dev_cache: false,
                is_docker_prune: false,
                roots: browser_roots,
            });
        }

        let mut dev_roots = Vec::new();
        let cargo_home = env_non_empty_path("CARGO_HOME").unwrap_or_else(|| home.join(".cargo"));
        dev_roots.push(cargo_home.join("registry/cache"));
        dev_roots.push(home.join(".npm/_cacache"));
        dev_roots.push(lib_caches.join("pnpm"));
        dev_roots.push(lib_caches.join("Yarn"));
        dev_roots.push(lib_caches.join("pip"));
        let gradle_home =
            env_non_empty_path("GRADLE_USER_HOME").unwrap_or_else(|| home.join(".gradle"));
        dev_roots.push(gradle_home.join("caches"));
        dev_roots.push(lib_caches.join("Homebrew"));
        dev_roots.push(home.join("Library/Developer/Xcode/DerivedData"));

        targets.push(CacheTargetEntry {
            id: "dev-caches".to_string(),
            category: CacheCategory::DevCache,
            label: LocalizedText::new("cache.dev.label"),
            description: LocalizedText::new("cache.dev.desc"),
            is_dev_cache: true,
            is_docker_prune: false,
            roots: dev_roots,
        });
    }
}

#[cfg(target_os = "linux")]
fn detect_os_targets(targets: &mut Vec<CacheTargetEntry>, _perms: &dyn PermissionBackend) {
    targets.push(CacheTargetEntry {
        id: "os-temp".to_string(),
        category: CacheCategory::OsTemp,
        label: LocalizedText::new("cache.os_temp.label"),
        description: LocalizedText::new("cache.os_temp.desc"),
        is_dev_cache: false,
        is_docker_prune: false,
        roots: vec![PathBuf::from("/tmp")],
    });

    let home = env_non_empty_path("HOME");
    let xdg_cache =
        env_non_empty_path("XDG_CACHE_HOME").or_else(|| home.as_ref().map(|h| h.join(".cache")));
    let xdg_config =
        env_non_empty_path("XDG_CONFIG_HOME").or_else(|| home.as_ref().map(|h| h.join(".config")));

    let mut browser_roots = Vec::new();
    if let Some(ref cache) = xdg_cache {
        for rel in [
            "google-chrome",
            "chromium",
            "microsoft-edge",
            "BraveSoftware/Brave-Browser",
        ] {
            collect_profile_cache_subdirs(
                &cache.join(rel),
                &["Cache", "Code Cache"],
                &mut browser_roots,
            );
        }
        collect_profile_cache_subdirs(
            &cache.join("mozilla/firefox"),
            &["cache2"],
            &mut browser_roots,
        );
    }
    if let Some(ref config) = xdg_config {
        for rel in [
            "google-chrome",
            "chromium",
            "microsoft-edge",
            "BraveSoftware/Brave-Browser",
        ] {
            collect_profile_cache_subdirs(&config.join(rel), &["GPUCache"], &mut browser_roots);
        }
    }
    if !browser_roots.is_empty() {
        targets.push(CacheTargetEntry {
            id: "browser-caches".to_string(),
            category: CacheCategory::BrowserCache,
            label: LocalizedText::new("cache.browser.label"),
            description: LocalizedText::new("cache.browser.desc"),
            is_dev_cache: false,
            is_docker_prune: false,
            roots: browser_roots,
        });
    }

    if let Some(ref cache) = xdg_cache {
        targets.push(CacheTargetEntry {
            id: "app-caches".to_string(),
            category: CacheCategory::AppCache,
            label: LocalizedText::new("cache.app.label"),
            description: LocalizedText::new("cache.app.desc"),
            is_dev_cache: false,
            is_docker_prune: false,
            roots: vec![cache.clone()],
        });
    }

    let mut dev_roots = Vec::new();
    if let Some(cargo_home) =
        env_non_empty_path("CARGO_HOME").or_else(|| home.as_ref().map(|h| h.join(".cargo")))
    {
        dev_roots.push(cargo_home.join("registry/cache"));
    }
    if let Some(ref h) = home {
        dev_roots.push(h.join(".npm/_cacache"));
    }
    if let Some(ref cache) = xdg_cache {
        dev_roots.push(cache.join("pnpm"));
        dev_roots.push(cache.join("yarn"));
        dev_roots.push(cache.join("pip"));
        dev_roots.push(cache.join("Homebrew"));
    }
    if let Some(gradle_home) =
        env_non_empty_path("GRADLE_USER_HOME").or_else(|| home.as_ref().map(|h| h.join(".gradle")))
    {
        dev_roots.push(gradle_home.join("caches"));
    }
    if !dev_roots.is_empty() {
        targets.push(CacheTargetEntry {
            id: "dev-caches".to_string(),
            category: CacheCategory::DevCache,
            label: LocalizedText::new("cache.dev.label"),
            description: LocalizedText::new("cache.dev.desc"),
            is_dev_cache: true,
            is_docker_prune: false,
            roots: dev_roots,
        });
    }
}

#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
fn detect_os_targets(_targets: &mut Vec<CacheTargetEntry>, _perms: &dyn PermissionBackend) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_macos_temp_root_allowlist() {
        assert!(is_allowed_macos_temp_root(Path::new(
            "/var/folders/ab/cd1234/T"
        )));
        assert!(is_allowed_macos_temp_root(Path::new(
            "/var/folders/ab/cd1234/T/.tmpXYZ"
        )));
        assert!(is_allowed_macos_temp_root(Path::new(
            "/private/var/folders/ab/cd1234/T"
        )));

        assert!(!is_allowed_macos_temp_root(Path::new("/var")));
        assert!(!is_allowed_macos_temp_root(Path::new("/var/folders")));
        assert!(!is_allowed_macos_temp_root(Path::new(
            "/var/folders/ab/cd1234"
        )));
        assert!(!is_allowed_macos_temp_root(Path::new(
            "/var/folders/ab/cd1234/C"
        )));
        assert!(!is_allowed_macos_temp_root(Path::new(
            "/var/folders/ab/cd1234/T/../../log"
        )));
        assert!(!is_allowed_macos_temp_root(Path::new("/var/log")));
    }

    #[test]
    fn test_safari_fda_gate() {
        let home = Path::new("/Users/alice");
        assert!(detect_macos_safari_roots(home, None).is_empty());
        assert!(detect_macos_safari_roots(home, Some(false)).is_empty());

        let roots = detect_macos_safari_roots(home, Some(true));
        assert_eq!(roots.len(), 2);
        assert!(
            roots
                .iter()
                .all(|p| p.to_string_lossy().contains("com.apple.Safari"))
        );
    }

    #[test]
    fn test_docker_df_and_prune_parsers() {
        let ndjson = r#"{"Type":"Images","Size":"1.2GB","Reclaimable":"500MB (41%)"}
{"Type":"Build Cache","Size":"25.4MB","Reclaimable":"25.4MB (100%)"}"#;
        assert_eq!(parse_docker_df_build_cache_bytes(ndjson), Some(25_400_000));

        let json_array = r#"[{"Type":"Build Cache","Size":"12 MiB","Reclaimable":"10 MiB"}]"#;
        assert_eq!(
            parse_docker_df_build_cache_bytes(json_array),
            Some(10 * 1024 * 1024)
        );

        assert_eq!(parse_docker_df_build_cache_bytes(""), None);
        assert_eq!(
            parse_docker_prune_reclaimed_bytes(
                "Deleted build cache objects:\nabc\n\nTotal reclaimed space: 1.5GB\n"
            ),
            Some(1_500_000_000)
        );
        assert_eq!(
            parse_docker_prune_reclaimed_bytes("Total:\t512kB\n"),
            Some(512_000)
        );
        assert_eq!(parse_docker_size_bytes("0B"), Some(0));
        assert_eq!(
            parse_docker_size_bytes("2 GiB"),
            Some(2 * 1024 * 1024 * 1024)
        );
        assert_eq!(parse_docker_size_bytes("invalid"), None);
    }

    #[test]
    fn test_credential_and_browser_guards() {
        assert!(has_protected_credential_segment(Path::new(
            "/home/u/.ssh/id_rsa"
        )));
        assert!(has_protected_credential_segment(Path::new(
            r"C:\Users\u\.gnupg\secring"
        )));
        assert!(has_protected_credential_segment(Path::new(
            r"C:\Users\u\.aws\credentials"
        )));
        assert!(!has_protected_credential_segment(Path::new(
            r"C:\Users\u\AppData\Local\Temp\x"
        )));

        assert!(is_protected_browser_entry(
            CacheCategory::BrowserCache,
            Path::new("Default/Cookies")
        ));
        assert!(is_protected_browser_entry(
            CacheCategory::BrowserCache,
            Path::new("Default/Login Data")
        ));
        assert!(!is_protected_browser_entry(
            CacheCategory::BrowserCache,
            Path::new("Default/Cache/data_0")
        ));
    }

    #[test]
    fn test_shared_tmp_uid_fails_closed() {
        assert!(is_shared_unix_tmp_path(Path::new("/tmp")));
        assert!(is_shared_unix_tmp_path(Path::new("/private/tmp")));
        assert!(!is_shared_unix_tmp_path(Path::new("/tmp/my-app")));
        assert!(!is_shared_unix_tmp_path(Path::new("/var/folders/ab/cd/T")));

        assert_eq!(resolve_enforce_uid(true, None), Err(()));
        assert_eq!(resolve_enforce_uid(true, Some(1000)), Ok(Some(1000)));
        assert_eq!(resolve_enforce_uid(false, None), Ok(None));
        assert_eq!(resolve_enforce_uid(false, Some(1000)), Ok(None));
    }

    #[cfg(unix)]
    #[test]
    fn test_credential_guard_handles_non_utf8_unix_paths() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let path = Path::new(OsStr::from_bytes(b"/tmp/\xff/.ssh/id_rsa"));
        assert!(has_protected_credential_segment(path));

        let safe_path = Path::new(OsStr::from_bytes(b"/tmp/\xff/cache/item.tmp"));
        assert!(!has_protected_credential_segment(safe_path));
    }
}
