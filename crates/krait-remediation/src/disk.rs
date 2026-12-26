//! Parallel disk usage tree builder and `mtime`-based stale/large file analyzer.
//!
//! Safety and honesty guarantees:
//! - Symlinks and Windows NTFS reparse points/junctions (`0x0400`) are never
//!   traversed.
//! - Roots are validated both lexically and after canonicalization via
//!   [`validate_cleanable_path`] so ancestor links cannot escape into protected
//!   OS, credential, or user-excluded locations.
//! - Protected credential segments (`.ssh`, `.gnupg`, `.aws`) are always skipped.
//! - Stale classification relies strictly on file modification time (`mtime`),
//!   never assuming `atime` reliability.
//! - Files inside recognized build directories are never double-counted as
//!   `OldInstallerOrArchive` or `LargeUntouched`, and nested build directories
//!   inside another build directory are never flagged separately.

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use jwalk::{Parallelism, WalkDirGeneric};
use krait_common::error::KraitResult;
use krait_common::i18n::LocalizedText;
use krait_common::models::{CleanupSummary, DiskNode, StaleCategory, StaleFileItem};
use krait_common::safety::validate_cleanable_path;

/// Windows `FILE_ATTRIBUTE_REPARSE_POINT` flag (covers symlinks, junctions, mount points).
#[cfg(windows)]
pub(crate) const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// Windows sharing/lock violation codes returned for open/in-use files.
#[cfg(windows)]
const WIN_ERROR_SHARING_VIOLATION: i32 = 32;
#[cfg(windows)]
const WIN_ERROR_LOCK_VIOLATION: i32 = 33;

const SECONDS_PER_DAY: i64 = 86_400;
const PROGRESS_INTERVAL_FILES: u64 = 256;

const PROTECTED_CREDENTIAL_SEGMENTS: &[&str] = &[".ssh", ".gnupg", ".aws"];

const INSTALLER_OR_ARCHIVE_EXTS: &[&str] = &[
    "exe", "msi", "msix", "dmg", "pkg", "deb", "rpm", "appimage", "iso", "zip", "7z", "rar", "tar",
    "gz", "xz",
];

const DOWNLOAD_OR_DESKTOP_SEGMENTS: &[&str] = &["downloads", "desktop"];

const BUILD_DIR_NAMES: &[&str] = &["node_modules", "target", ".venv", "dist", "build"];

pub(crate) const REASON_SKIPPED_LOCKED: &str = "cleanup.skipped_locked";
pub(crate) const REASON_SKIPPED_PERMISSION: &str = "cleanup.skipped_permission";
pub(crate) const REASON_SKIPPED_PROTECTED: &str = "cleanup.skipped_protected";
pub(crate) const REASON_UNKNOWN_ERROR: &str = "error.unknown";

/// Options controlling parallel disk usage mapping and stale-file discovery.
#[derive(Debug, Clone)]
pub struct DiskScanOptions {
    pub max_depth: usize,
    pub stale_days_threshold: u32,
    pub large_file_min_bytes: u64,
    pub abandoned_build_days: u32,
    pub max_tree_depth: usize,
    pub max_children_per_node: usize,
    pub exclusions: Vec<PathBuf>,
    pub protected_extra: Vec<PathBuf>,
}

impl Default for DiskScanOptions {
    fn default() -> Self {
        Self {
            max_depth: 64,
            stale_days_threshold: 30,
            large_file_min_bytes: 100 * 1024 * 1024,
            abandoned_build_days: 60,
            max_tree_depth: 6,
            max_children_per_node: 50,
            exclusions: Vec::new(),
            protected_extra: Vec::new(),
        }
    }
}

/// Result returned by [`scan_disk_and_stale`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskScanReport {
    pub root_tree: DiskNode,
    pub stale_items: Vec<StaleFileItem>,
    pub total_scanned_files: u64,
    pub total_scanned_bytes: u64,
    pub skipped_entries: u64,
    pub cancelled: bool,
}

pub(crate) struct NormalizedExclusion {
    lexical: PathBuf,
    canonical: Option<PathBuf>,
}

pub(crate) struct ValidatedRoot {
    pub path: PathBuf,
    pub canonical: PathBuf,
}

#[derive(Debug, Default)]
pub(crate) struct WalkEntryMeta {
    pub is_dir: bool,
    pub is_file: bool,
    pub size_bytes: u64,
    pub modified_unix_secs: Option<i64>,
    #[cfg(unix)]
    pub unix_id: (u64, u64),
}

pub(crate) type WalkClientState = ((), WalkEntryMeta);

struct DirAccum {
    name: String,
    parent: Option<PathBuf>,
    depth: usize,
    total_bytes: u64,
    total_files: u64,
    direct_newest_non_build_mtime: Option<i64>,
    subtree_newest_non_build_mtime: Option<i64>,
    newest_own_mtime: Option<i64>,
    child_dirs: Vec<PathBuf>,
    child_files: Vec<(String, PathBuf, u64)>,
    is_build_dir: bool,
    has_build_ancestor: bool,
}

struct FileCandidate {
    path: PathBuf,
    name: String,
    size_bytes: u64,
    modified_unix_secs: i64,
    category: StaleCategory,
}

/// Scans `roots` in parallel to build a bounded disk usage tree and identify
/// stale installers/archives, large untouched files, and abandoned build dirs
/// using strictly `mtime`.
pub fn scan_disk_and_stale<F>(
    roots: &[PathBuf],
    opts: &DiskScanOptions,
    cancel: &AtomicBool,
    on_progress: F,
) -> KraitResult<DiskScanReport>
where
    F: Fn(u64, u64) + Send + Sync,
{
    if cancel.load(Ordering::Relaxed) {
        return Ok(cancelled_report());
    }

    let user_exclusions = build_exclusions(&opts.exclusions);
    let mut skipped_entries: u64 = 0;
    let validated_roots = validate_and_dedup_roots(
        roots,
        &opts.protected_extra,
        &user_exclusions,
        &mut skipped_entries,
    )?;

    if validated_roots.is_empty() {
        return Ok(DiskScanReport {
            root_tree: empty_root_node(),
            stale_items: Vec::new(),
            total_scanned_files: 0,
            total_scanned_bytes: 0,
            skipped_entries,
            cancelled: cancel.load(Ordering::Relaxed),
        });
    }

    let mut walk_exclusions = user_exclusions;
    walk_exclusions.extend(build_exclusions(&opts.protected_extra));
    let walk_exclusions = Arc::new(walk_exclusions);

    let now_secs = now_unix_secs();
    let stale_cutoff_secs = now_secs
        .saturating_sub(i64::from(opts.stale_days_threshold).saturating_mul(SECONDS_PER_DAY));
    let abandoned_cutoff_secs = now_secs
        .saturating_sub(i64::from(opts.abandoned_build_days).saturating_mul(SECONDS_PER_DAY));

    let skipped_counter = Arc::new(AtomicU64::new(skipped_entries));
    let mut total_scanned_files: u64 = 0;
    let mut total_scanned_bytes: u64 = 0;
    let mut root_trees: Vec<DiskNode> = Vec::with_capacity(validated_roots.len());
    let mut stale_items: Vec<StaleFileItem> = Vec::new();
    let mut cancelled = false;

    for vroot in &validated_roots {
        if cancel.load(Ordering::Relaxed) {
            cancelled = true;
            break;
        }

        let mut dirs: HashMap<PathBuf, DirAccum> = HashMap::new();
        dirs.insert(
            vroot.path.clone(),
            DirAccum {
                name: display_name(&vroot.path),
                parent: None,
                depth: 0,
                total_bytes: 0,
                total_files: 0,
                direct_newest_non_build_mtime: None,
                subtree_newest_non_build_mtime: None,
                newest_own_mtime: None,
                child_dirs: Vec::new(),
                child_files: Vec::new(),
                is_build_dir: is_build_dir_name(&vroot.path),
                has_build_ancestor: false,
            },
        );

        let mut file_candidates: Vec<FileCandidate> = Vec::new();
        let walk_cancelled = Arc::new(AtomicBool::new(false));
        if cancel.load(Ordering::Relaxed) {
            cancelled = true;
            break;
        }

        // Build jwalk iterator with fallback to serial if the default Rayon pool is busy.
        let iter = walk_validated_root(
            vroot,
            opts.max_depth,
            walk_exclusions.clone(),
            skipped_counter.clone(),
            walk_cancelled.clone(),
        );

        for entry_res in iter {
            if cancel.load(Ordering::Relaxed) {
                walk_cancelled.store(true, Ordering::Relaxed);
                cancelled = true;
                break;
            }
            let Ok(entry) = entry_res else {
                skipped_counter.fetch_add(1, Ordering::Relaxed);
                continue;
            };
            if entry.depth == 0 {
                continue;
            }
            let info = &entry.client_state;
            let path = entry.path();
            let Some(parent_path) = path.parent().map(Path::to_path_buf) else {
                continue;
            };

            if info.is_dir {
                let name = display_name(&path);
                let is_build_dir = is_build_dir_name(&path);
                dirs.entry(path.clone()).or_insert_with(|| DirAccum {
                    name,
                    parent: Some(parent_path.clone()),
                    depth: entry.depth,
                    total_bytes: 0,
                    total_files: 0,
                    direct_newest_non_build_mtime: None,
                    subtree_newest_non_build_mtime: None,
                    newest_own_mtime: None,
                    child_dirs: Vec::new(),
                    child_files: Vec::new(),
                    is_build_dir,
                    has_build_ancestor: false,
                });
                if let Some(parent_accum) = dirs.get_mut(&parent_path)
                    && parent_accum.depth < opts.max_tree_depth
                {
                    parent_accum.child_dirs.push(path);
                }
            } else if info.is_file {
                let size_bytes = info.size_bytes;
                let mtime_secs = info.modified_unix_secs;
                total_scanned_files = total_scanned_files.saturating_add(1);
                total_scanned_bytes = total_scanned_bytes.saturating_add(size_bytes);

                if total_scanned_files.is_multiple_of(PROGRESS_INTERVAL_FILES) {
                    on_progress(total_scanned_files, total_scanned_bytes);
                }

                let file_name = display_name(&path);
                if let Some(parent_accum) = dirs.get_mut(&parent_path) {
                    parent_accum.total_bytes = parent_accum.total_bytes.saturating_add(size_bytes);
                    parent_accum.total_files = parent_accum.total_files.saturating_add(1);
                    if let Some(ts) = mtime_secs {
                        parent_accum.direct_newest_non_build_mtime =
                            max_opt(parent_accum.direct_newest_non_build_mtime, ts);
                        parent_accum.newest_own_mtime = max_opt(parent_accum.newest_own_mtime, ts);
                    }
                    if parent_accum.depth < opts.max_tree_depth {
                        parent_accum.child_files.push((
                            file_name.clone(),
                            path.clone(),
                            size_bytes,
                        ));
                        let prune_threshold = opts.max_children_per_node.saturating_mul(2).max(64);
                        if parent_accum.child_files.len() > prune_threshold {
                            parent_accum
                                .child_files
                                .sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
                            parent_accum
                                .child_files
                                .truncate(opts.max_children_per_node);
                        }
                    }
                }

                if let Some(ts) = mtime_secs
                    && ts < stale_cutoff_secs
                {
                    if is_installer_or_archive_in_user_drop(&path) {
                        file_candidates.push(FileCandidate {
                            path,
                            name: file_name,
                            size_bytes,
                            modified_unix_secs: ts,
                            category: StaleCategory::OldInstallerOrArchive,
                        });
                    } else if size_bytes >= opts.large_file_min_bytes {
                        file_candidates.push(FileCandidate {
                            path,
                            name: file_name,
                            size_bytes,
                            modified_unix_secs: ts,
                            category: StaleCategory::LargeUntouched,
                        });
                    }
                }
            }
        }

        if cancelled {
            break;
        }

        // Sort directory keys by depth for deterministic top-down and bottom-up passes.
        let mut dir_keys_by_depth: Vec<(usize, PathBuf)> = dirs
            .iter()
            .map(|(path, accum)| (accum.depth, path.clone()))
            .collect();
        dir_keys_by_depth.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        // Top-down pass: mark directories that sit beneath any build directory.
        for (_, dir_path) in &dir_keys_by_depth {
            let parent_info = dirs.get(dir_path).and_then(|d| {
                d.parent.as_ref().and_then(|p| {
                    dirs.get(p)
                        .map(|parent| parent.is_build_dir || parent.has_build_ancestor)
                })
            });
            if let Some(has_ancestor) = parent_info
                && let Some(dir) = dirs.get_mut(dir_path)
            {
                dir.has_build_ancestor = has_ancestor;
                if !dir.is_build_dir && !dir.has_build_ancestor {
                    dir.subtree_newest_non_build_mtime = dir.direct_newest_non_build_mtime;
                }
            } else if let Some(dir) = dirs.get_mut(dir_path)
                && !dir.is_build_dir
                && !dir.has_build_ancestor
            {
                dir.subtree_newest_non_build_mtime = dir.direct_newest_non_build_mtime;
            }
        }

        // Bottom-up pass: roll up sizes, file counts, own mtimes, and non-build mtimes.
        for (_, dir_path) in dir_keys_by_depth.iter().rev() {
            let (parent_opt, bytes, files, is_in_build, subtree_nb_mtime, own_mtime) = {
                let Some(dir) = dirs.get(dir_path) else {
                    continue;
                };
                (
                    dir.parent.clone(),
                    dir.total_bytes,
                    dir.total_files,
                    dir.is_build_dir || dir.has_build_ancestor,
                    dir.subtree_newest_non_build_mtime,
                    dir.newest_own_mtime,
                )
            };

            if let Some(parent_path) = parent_opt
                && let Some(parent) = dirs.get_mut(&parent_path)
            {
                parent.total_bytes = parent.total_bytes.saturating_add(bytes);
                parent.total_files = parent.total_files.saturating_add(files);
                if let Some(ts) = own_mtime {
                    parent.newest_own_mtime = max_opt(parent.newest_own_mtime, ts);
                }
                if !is_in_build
                    && !parent.is_build_dir
                    && !parent.has_build_ancestor
                    && let Some(nb_ts) = subtree_nb_mtime
                {
                    parent.subtree_newest_non_build_mtime =
                        max_opt(parent.subtree_newest_non_build_mtime, nb_ts);
                }
            }
        }

        // Classify top-level abandoned build directories strictly from parent non-build mtime.
        let mut excluded_build_dirs: HashSet<PathBuf> = HashSet::new();
        for (_, dir_path) in &dir_keys_by_depth {
            let Some(dir) = dirs.get(dir_path) else {
                continue;
            };
            if dir.is_build_dir || dir.has_build_ancestor {
                excluded_build_dirs.insert(dir_path.clone());
            }
            if !dir.is_build_dir || dir.has_build_ancestor || dir.depth == 0 || dir.total_bytes == 0
            {
                continue;
            }
            let parent_non_build_mtime = dir
                .parent
                .as_ref()
                .and_then(|p| dirs.get(p))
                .and_then(|p| p.subtree_newest_non_build_mtime);

            let is_abandoned = match parent_non_build_mtime {
                Some(nb_ts) => nb_ts < abandoned_cutoff_secs,
                None => dir
                    .newest_own_mtime
                    .is_some_and(|own_ts| own_ts < abandoned_cutoff_secs),
            };
            if is_abandoned {
                let modified = dir.newest_own_mtime.or(parent_non_build_mtime).unwrap_or(0);
                stale_items.push(StaleFileItem {
                    path: dir_path.clone(),
                    name: dir.name.clone(),
                    size_bytes: dir.total_bytes,
                    modified_unix_secs: modified,
                    category: StaleCategory::AbandonedBuildDir,
                    is_dir: true,
                });
            }
        }

        // Exclude any candidate file located inside a recognized build directory so
        // abandoned or active build artifacts are never double-counted or cherry-picked.
        for candidate in file_candidates {
            if is_inside_any_dir(&candidate.path, &excluded_build_dirs) {
                continue;
            }
            stale_items.push(StaleFileItem {
                path: candidate.path,
                name: candidate.name,
                size_bytes: candidate.size_bytes,
                modified_unix_secs: candidate.modified_unix_secs,
                category: candidate.category,
                is_dir: false,
            });
        }

        root_trees.push(build_disk_node(
            &vroot.path,
            &dirs,
            0,
            opts.max_tree_depth,
            opts.max_children_per_node,
        ));
    }

    on_progress(total_scanned_files, total_scanned_bytes);

    stale_items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });

    let root_tree = match root_trees.len() {
        0 => empty_root_node(),
        1 => root_trees.pop().unwrap_or_else(empty_root_node),
        _ => {
            let total_bytes = root_trees
                .iter()
                .fold(0u64, |acc, n| acc.saturating_add(n.total_bytes));
            let file_count = root_trees
                .iter()
                .fold(0u64, |acc, n| acc.saturating_add(n.file_count));
            root_trees.sort_by(|a, b| {
                b.total_bytes
                    .cmp(&a.total_bytes)
                    .then_with(|| a.name.cmp(&b.name))
            });
            root_trees.truncate(opts.max_children_per_node);
            DiskNode {
                name: "root".to_string(),
                path: PathBuf::new(),
                total_bytes,
                file_count,
                is_dir: true,
                children: root_trees,
            }
        }
    };

    Ok(DiskScanReport {
        root_tree,
        stale_items,
        total_scanned_files,
        total_scanned_bytes,
        skipped_entries: skipped_counter.load(Ordering::Relaxed),
        cancelled,
    })
}

fn cancelled_report() -> DiskScanReport {
    DiskScanReport {
        root_tree: empty_root_node(),
        stale_items: Vec::new(),
        total_scanned_files: 0,
        total_scanned_bytes: 0,
        skipped_entries: 0,
        cancelled: true,
    }
}

fn empty_root_node() -> DiskNode {
    DiskNode {
        name: String::new(),
        path: PathBuf::new(),
        total_bytes: 0,
        file_count: 0,
        is_dir: true,
        children: Vec::new(),
    }
}

fn build_disk_node(
    dir_path: &Path,
    dirs: &HashMap<PathBuf, DirAccum>,
    depth: usize,
    max_tree_depth: usize,
    max_children_per_node: usize,
) -> DiskNode {
    let Some(accum) = dirs.get(dir_path) else {
        return DiskNode {
            name: display_name(dir_path),
            path: dir_path.to_path_buf(),
            total_bytes: 0,
            file_count: 0,
            is_dir: true,
            children: Vec::new(),
        };
    };

    let mut children = Vec::new();
    if depth < max_tree_depth {
        for child_dir in &accum.child_dirs {
            children.push(build_disk_node(
                child_dir,
                dirs,
                depth + 1,
                max_tree_depth,
                max_children_per_node,
            ));
        }
        for (file_name, file_path, size_bytes) in &accum.child_files {
            children.push(DiskNode {
                name: file_name.clone(),
                path: file_path.clone(),
                total_bytes: *size_bytes,
                file_count: 1,
                is_dir: false,
                children: Vec::new(),
            });
        }
        children.sort_by(|a, b| {
            b.total_bytes
                .cmp(&a.total_bytes)
                .then_with(|| a.name.cmp(&b.name))
        });
        children.truncate(max_children_per_node);
    }

    DiskNode {
        name: accum.name.clone(),
        path: dir_path.to_path_buf(),
        total_bytes: accum.total_bytes,
        file_count: accum.total_files,
        is_dir: true,
        children,
    }
}

fn is_build_dir_name(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(OsStr::to_str) else {
        return false;
    };
    if cfg!(windows) {
        let lower = name.to_ascii_lowercase();
        BUILD_DIR_NAMES.contains(&lower.as_str())
    } else {
        BUILD_DIR_NAMES.contains(&name)
    }
}

fn is_installer_or_archive_in_user_drop(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(OsStr::to_str) else {
        return false;
    };
    let ext_lower = ext.to_ascii_lowercase();
    if !INSTALLER_OR_ARCHIVE_EXTS.contains(&ext_lower.as_str()) {
        return false;
    }
    let Some(parent) = path.parent() else {
        return false;
    };
    parent.components().any(|comp| {
        let Component::Normal(seg) = comp else {
            return false;
        };
        let Some(s) = seg.to_str() else {
            return false;
        };
        let lower = s.to_ascii_lowercase();
        DOWNLOAD_OR_DESKTOP_SEGMENTS.contains(&lower.as_str())
    })
}

fn is_inside_any_dir(path: &Path, dirs: &HashSet<PathBuf>) -> bool {
    if dirs.is_empty() {
        return false;
    }
    let mut cur = path.parent();
    while let Some(dir) = cur {
        if dirs.contains(dir) {
            return true;
        }
        cur = dir.parent();
    }
    false
}

fn display_name(path: &Path) -> String {
    path.file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| path.to_string_lossy().into_owned())
}

fn max_opt(current: Option<i64>, candidate: i64) -> Option<i64> {
    Some(match current {
        Some(prev) => prev.max(candidate),
        None => candidate,
    })
}

pub(crate) fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

pub(crate) fn metadata_mtime_unix_secs(meta: &fs::Metadata) -> Option<i64> {
    let mtime = meta.modified().ok()?;
    Some(match mtime.duration_since(UNIX_EPOCH) {
        Ok(dur) => i64::try_from(dur.as_secs()).unwrap_or(i64::MAX),
        Err(err) => {
            let secs = i64::try_from(err.duration().as_secs()).unwrap_or(i64::MAX);
            secs.saturating_neg()
        }
    })
}

pub(crate) fn validate_and_dedup_roots(
    roots: &[PathBuf],
    protected_extra: &[PathBuf],
    exclusions: &[NormalizedExclusion],
    skipped_entries: &mut u64,
) -> KraitResult<Vec<ValidatedRoot>> {
    let mut candidates: Vec<ValidatedRoot> = Vec::with_capacity(roots.len());

    for root in roots {
        validate_cleanable_path(root, protected_extra)?;

        let meta = match fs::symlink_metadata(root) {
            Ok(meta) => meta,
            Err(_) => {
                *skipped_entries = skipped_entries.saturating_add(1);
                continue;
            }
        };

        let canonical = match fs::canonicalize(root) {
            Ok(path) => path,
            Err(_) => {
                *skipped_entries = skipped_entries.saturating_add(1);
                continue;
            }
        };

        // Re-validate canonical path so an ancestor symlink/junction escaping into a
        // protected OS, credential, or excluded path returns SafetyViolation.
        validate_cleanable_path(&canonical, protected_extra)?;

        if is_symlink_or_reparse(&meta)
            || !meta.is_dir()
            || is_excluded_with_canonical(root, Some(&canonical), exclusions)
        {
            *skipped_entries = skipped_entries.saturating_add(1);
            continue;
        }

        candidates.push(ValidatedRoot {
            path: root.clone(),
            canonical,
        });
    }

    // Sort shallowest canonical roots first so nested/duplicate roots collapse cleanly.
    candidates.sort_by_key(|r| (r.canonical.components().count(), r.canonical.clone()));

    let mut deduped: Vec<ValidatedRoot> = Vec::with_capacity(candidates.len());
    for cand in candidates {
        let covered = deduped
            .iter()
            .any(|existing| path_starts_with_normalized(&cand.canonical, &existing.canonical));
        if !covered {
            deduped.push(cand);
        }
    }

    Ok(deduped)
}

pub(crate) fn walk_validated_root(
    vroot: &ValidatedRoot,
    max_depth: usize,
    exclusions: Arc<Vec<NormalizedExclusion>>,
    skipped_counter: Arc<AtomicU64>,
    walk_cancelled: Arc<AtomicBool>,
) -> jwalk::DirEntryIter<WalkClientState> {
    let make_filter = |root_path: PathBuf,
                       canonical_root: PathBuf,
                       excl: Arc<Vec<NormalizedExclusion>>,
                       skip: Arc<AtomicU64>,
                       cancelled: Arc<AtomicBool>| {
        move |_depth: Option<usize>,
              _dir_path: &Path,
              _state: &mut (),
              children: &mut Vec<jwalk::Result<jwalk::DirEntry<WalkClientState>>>| {
            if cancelled.load(Ordering::Relaxed) {
                for res in children.iter_mut().flatten() {
                    res.read_children = None;
                }
                children.clear();
                return;
            }

            children.retain_mut(|res| match res {
                Err(_) => {
                    skip.fetch_add(1, Ordering::Relaxed);
                    false
                }
                Ok(entry) => {
                    if entry.depth == 0 {
                        return true;
                    }
                    if entry.file_type.is_symlink() || is_credential_segment_name(&entry.file_name)
                    {
                        entry.read_children = None;
                        skip.fetch_add(1, Ordering::Relaxed);
                        return false;
                    }
                    let path = entry.path();
                    if has_parent_traversal(&path) {
                        entry.read_children = None;
                        skip.fetch_add(1, Ordering::Relaxed);
                        return false;
                    }
                    if !excl.is_empty() {
                        let derived_canonical = path
                            .strip_prefix(&root_path)
                            .ok()
                            .map(|rel| canonical_root.join(rel));
                        if is_excluded_with_canonical(&path, derived_canonical.as_deref(), &excl) {
                            entry.read_children = None;
                            skip.fetch_add(1, Ordering::Relaxed);
                            return false;
                        }
                    }
                    let Ok(meta) = fs::symlink_metadata(&path) else {
                        entry.read_children = None;
                        skip.fetch_add(1, Ordering::Relaxed);
                        return false;
                    };
                    if is_symlink_or_reparse(&meta) {
                        entry.read_children = None;
                        skip.fetch_add(1, Ordering::Relaxed);
                        return false;
                    }
                    if meta.is_dir() {
                        let Ok(canonical_dir) = fs::canonicalize(&path) else {
                            entry.read_children = None;
                            skip.fetch_add(1, Ordering::Relaxed);
                            return false;
                        };
                        if !canonical_dir.starts_with(&canonical_root)
                            || canonical_dir == canonical_root
                            || is_excluded_with_canonical(&path, Some(&canonical_dir), &excl)
                        {
                            entry.read_children = None;
                            skip.fetch_add(1, Ordering::Relaxed);
                            return false;
                        }
                    }
                    entry.client_state = WalkEntryMeta {
                        is_dir: meta.is_dir(),
                        is_file: meta.is_file(),
                        size_bytes: meta.len(),
                        modified_unix_secs: metadata_mtime_unix_secs(&meta),
                        #[cfg(unix)]
                        unix_id: {
                            use std::os::unix::fs::MetadataExt;
                            (meta.dev(), meta.ino())
                        },
                    };
                    true
                }
            });
        }
    };

    let walker = WalkDirGeneric::<WalkClientState>::new(&vroot.path)
        .follow_links(false)
        .skip_hidden(false)
        .max_depth(max_depth)
        .process_read_dir(make_filter(
            vroot.path.clone(),
            vroot.canonical.clone(),
            exclusions.clone(),
            skipped_counter.clone(),
            walk_cancelled.clone(),
        ));

    match walker.try_into_iter() {
        Ok(iter) => iter,
        Err(_) => WalkDirGeneric::<WalkClientState>::new(&vroot.path)
            .parallelism(Parallelism::Serial)
            .follow_links(false)
            .skip_hidden(false)
            .max_depth(max_depth)
            .process_read_dir(make_filter(
                vroot.path.clone(),
                vroot.canonical.clone(),
                exclusions,
                skipped_counter,
                walk_cancelled,
            ))
            .into_iter(),
    }
}

pub(crate) fn build_exclusions(paths: &[PathBuf]) -> Vec<NormalizedExclusion> {
    paths
        .iter()
        .map(|path| NormalizedExclusion {
            lexical: normalize_lexical_path(path),
            canonical: fs::canonicalize(path).ok(),
        })
        .collect()
}

fn is_excluded_with_canonical(
    path: &Path,
    canonical: Option<&Path>,
    exclusions: &[NormalizedExclusion],
) -> bool {
    if exclusions.is_empty() {
        return false;
    }
    let lexical = normalize_lexical_path(path);

    for excl in exclusions {
        if path_starts_with_normalized(&lexical, &excl.lexical) {
            return true;
        }
        if let (Some(c_path), Some(c_excl)) = (canonical, &excl.canonical)
            && path_starts_with_normalized(c_path, c_excl)
        {
            return true;
        }
    }
    false
}

/// Purely lexical path normalizer that strips Windows verbatim drive prefixes,
/// resolves `.` and safe `..` segments, and does NOT reject protected OS or
/// credential paths so containment checks never silently drop protected entries.
pub(crate) fn normalize_lexical_path(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    let stripped = if cfg!(windows) {
        let s = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
        s.replace('/', "\\")
    } else {
        raw.into_owned()
    };

    if cfg!(windows) {
        let bytes = stripped.as_bytes();
        let (prefix, rest) = if let (Some(&d), Some(&b':')) = (bytes.first(), bytes.get(1))
            && d.is_ascii_alphabetic()
        {
            let rest_str = stripped.get(2..).unwrap_or("").trim_start_matches('\\');
            (format!("{}:\\", (d.to_ascii_lowercase()) as char), rest_str)
        } else if stripped.starts_with(r"\\") {
            (r"\\".to_string(), stripped.trim_start_matches('\\'))
        } else {
            (String::new(), stripped.as_str())
        };

        let mut parts: Vec<String> = Vec::new();
        for seg in rest.split('\\') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                if !parts.is_empty() {
                    parts.pop();
                } else if prefix.is_empty() {
                    parts.push("..".to_string());
                }
                continue;
            }
            parts.push(seg.trim_end_matches(['.', ' ']).to_ascii_lowercase());
        }
        PathBuf::from(format!("{prefix}{}", parts.join("\\")))
    } else {
        let is_abs = stripped.starts_with('/');
        let mut parts: Vec<&str> = Vec::new();
        for seg in stripped.split('/') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                if let Some(last) = parts.last()
                    && *last != ".."
                {
                    parts.pop();
                } else if !is_abs {
                    parts.push("..");
                }
                continue;
            }
            parts.push(seg);
        }
        if is_abs {
            PathBuf::from(format!("/{}", parts.join("/")))
        } else {
            PathBuf::from(parts.join("/"))
        }
    }
}

pub(crate) fn path_starts_with_normalized(candidate: &Path, prefix: &Path) -> bool {
    if cfg!(windows) {
        let cand_s = candidate.to_string_lossy();
        let cand_stripped = cand_s.strip_prefix(r"\\?\").unwrap_or(&cand_s);
        let cand_norm = cand_stripped.replace('/', "\\").to_ascii_lowercase();

        let pref_s = prefix.to_string_lossy();
        let pref_stripped = pref_s.strip_prefix(r"\\?\").unwrap_or(&pref_s);
        let pref_norm = pref_stripped.replace('/', "\\").to_ascii_lowercase();
        let pref_trimmed = pref_norm.trim_end_matches('\\');

        cand_norm == pref_trimmed
            || cand_norm
                .strip_prefix(pref_trimmed)
                .is_some_and(|rest| rest.starts_with('\\'))
    } else {
        candidate.starts_with(prefix)
    }
}

pub(crate) fn is_confined_to_root(path: &Path, canonical_root: &Path) -> bool {
    let Ok(canonical_path) = fs::canonicalize(path) else {
        return false;
    };
    canonical_path.starts_with(canonical_root) && canonical_path != canonical_root
}

pub(crate) fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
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

pub(crate) fn has_parent_traversal(path: &Path) -> bool {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return true;
    }
    path.to_str()
        .is_some_and(|raw| raw.split(['/', '\\']).any(|seg| seg == ".."))
}

pub(crate) fn is_credential_segment_name(name: &OsStr) -> bool {
    let Some(raw) = name.to_str() else {
        return false;
    };
    raw.split(['/', '\\']).any(|part| {
        let normalized = part.trim_end_matches(['.', ' ']).to_ascii_lowercase();
        PROTECTED_CREDENTIAL_SEGMENTS.contains(&normalized.as_str())
    })
}

pub(crate) fn has_protected_credential_segment(path: &Path) -> bool {
    path.components().any(|component| {
        let Component::Normal(os_seg) = component else {
            return false;
        };
        is_credential_segment_name(os_seg)
    })
}

pub(crate) fn classify_io_error(err: &io::Error) -> &'static str {
    #[cfg(windows)]
    if matches!(
        err.raw_os_error(),
        Some(WIN_ERROR_SHARING_VIOLATION | WIN_ERROR_LOCK_VIOLATION)
    ) {
        return REASON_SKIPPED_LOCKED;
    }

    #[cfg(unix)]
    if matches!(err.raw_os_error(), Some(16 | 26)) {
        return REASON_SKIPPED_LOCKED;
    }

    if err.kind() == io::ErrorKind::PermissionDenied {
        return REASON_SKIPPED_PERMISSION;
    }

    REASON_UNKNOWN_ERROR
}

pub(crate) fn record_skip(
    summary: &mut CleanupSummary,
    recorded_reasons: &mut HashSet<&'static str>,
    reason_key: &'static str,
) {
    summary.skipped_count = summary.skipped_count.saturating_add(1);
    if recorded_reasons.insert(reason_key) {
        summary.skipped_reasons.push(LocalizedText::new(reason_key));
    }
}
