//! 3-stage exact duplicate finder with hardlink deduplication.
//!
//! Pipeline:
//! 1. Group regular, non-symlink files with `size >= opts.min_bytes` by exact
//!    byte size, collapsing hardlinks pointing to the same physical file
//!    (`(dev, ino)` on Unix; `same_file::Handle` on Windows/other) so hardlinks
//!    never form false duplicate groups.
//! 2. Compute BLAKE3 partial hash over `[0..4096]`, `[mid..mid+4096]`, and
//!    `[len-4096..len]` (or the whole file when `len <= 12 KiB`).
//! 3. Stream full BLAKE3 hash in 64 KiB chunks for partial-hash collisions.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use krait_common::error::KraitResult;
use krait_common::models::{DuplicateFileEntry, DuplicateGroup};

use crate::disk::{
    build_exclusions, is_symlink_or_reparse, metadata_mtime_unix_secs, validate_and_dedup_roots,
    walk_validated_root,
};

const PARTIAL_CHUNK_BYTES: usize = 4096;
const PARTIAL_FULL_THRESHOLD: u64 = (PARTIAL_CHUNK_BYTES * 3) as u64;
const FULL_CHUNK_BYTES: usize = 64 * 1024;
const PROGRESS_INTERVAL_FILES: u64 = 256;

/// Options controlling [`find_exact_duplicates`].
#[derive(Debug, Clone)]
pub struct DuplicateOptions {
    pub min_bytes: u64,
    pub max_depth: usize,
    pub exclusions: Vec<PathBuf>,
    pub protected_extra: Vec<PathBuf>,
}

impl Default for DuplicateOptions {
    fn default() -> Self {
        Self {
            min_bytes: 1024 * 1024,
            max_depth: 64,
            exclusions: Vec::new(),
            protected_extra: Vec::new(),
        }
    }
}

struct SizeCandidate {
    path: PathBuf,
    modified_unix_secs: i64,
    #[cfg(unix)]
    unix_id: (u64, u64),
}

enum PartialStageResult {
    Partial(blake3::Hash),
    Full(blake3::Hash),
}

/// Discovers byte-identical duplicate files across `roots` using a 3-stage
/// size -> partial BLAKE3 -> full streaming BLAKE3 pipeline.
///
/// Groups are returned sorted descending by recoverable space
/// (`size_bytes * (files.len() - 1)`), with each group's files sorted oldest
/// `modified_unix_secs` first.
pub fn find_exact_duplicates<F>(
    roots: &[PathBuf],
    opts: &DuplicateOptions,
    cancel: &AtomicBool,
    on_progress: F,
) -> KraitResult<Vec<DuplicateGroup>>
where
    F: Fn(u64, u64) + Send + Sync,
{
    if cancel.load(Ordering::Relaxed) {
        return Ok(Vec::new());
    }

    let exclusions = Arc::new(build_exclusions(&opts.exclusions));
    let mut skipped_entries: u64 = 0;
    let validated_roots = validate_and_dedup_roots(
        roots,
        &opts.protected_extra,
        &exclusions,
        &mut skipped_entries,
    )?;

    if validated_roots.is_empty() {
        return Ok(Vec::new());
    }

    // Stage 1: Group regular, non-symlink files by exact byte size.
    let mut by_size: HashMap<u64, Vec<SizeCandidate>> = HashMap::new();
    let mut scanned_files: u64 = 0;
    let mut scanned_bytes: u64 = 0;

    for vroot in &validated_roots {
        if cancel.load(Ordering::Relaxed) {
            return Ok(Vec::new());
        }

        let walk_cancelled = Arc::new(AtomicBool::new(false));
        let skipped_counter = Arc::new(AtomicU64::new(0));
        let iter = walk_validated_root(
            vroot,
            opts.max_depth,
            exclusions.clone(),
            skipped_counter,
            walk_cancelled.clone(),
        );

        for entry_res in iter {
            if cancel.load(Ordering::Relaxed) {
                walk_cancelled.store(true, Ordering::Relaxed);
                return Ok(Vec::new());
            }
            let Ok(entry) = entry_res else {
                continue;
            };
            if entry.depth == 0 {
                continue;
            }
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if is_symlink_or_reparse(&meta) || !meta.is_file() {
                continue;
            }
            let size_bytes = meta.len();
            scanned_files = scanned_files.saturating_add(1);
            scanned_bytes = scanned_bytes.saturating_add(size_bytes);
            if scanned_files.is_multiple_of(PROGRESS_INTERVAL_FILES) {
                on_progress(scanned_files, scanned_bytes);
            }
            if size_bytes < opts.min_bytes {
                continue;
            }
            let modified_unix_secs = metadata_mtime_unix_secs(&meta).unwrap_or(0);
            by_size.entry(size_bytes).or_default().push(SizeCandidate {
                path,
                modified_unix_secs,
                #[cfg(unix)]
                unix_id: {
                    use std::os::unix::fs::MetadataExt;
                    (meta.dev(), meta.ino())
                },
            });
        }
    }

    on_progress(scanned_files, scanned_bytes);

    let mut groups: Vec<DuplicateGroup> = Vec::new();

    for (size_bytes, mut candidates) in by_size {
        if cancel.load(Ordering::Relaxed) {
            return Ok(Vec::new());
        }
        if candidates.len() < 2 {
            continue;
        }

        // Collapse hardlinks pointing to the same physical file, retaining the oldest mtime.
        candidates.sort_by(|a, b| {
            a.modified_unix_secs
                .cmp(&b.modified_unix_secs)
                .then_with(|| a.path.cmp(&b.path))
        });
        let unique_physical = deduplicate_hardlinks(candidates);
        if unique_physical.len() < 2 {
            continue;
        }

        // Stage 2: Partial BLAKE3 hash (or full hash directly when <= 12 KiB).
        let mut by_partial: HashMap<[u8; 32], Vec<(SizeCandidate, Option<blake3::Hash>)>> =
            HashMap::new();
        for cand in unique_physical {
            if cancel.load(Ordering::Relaxed) {
                return Ok(Vec::new());
            }
            let Some(stage2) = compute_partial_or_full_hash(&cand.path, size_bytes, cancel) else {
                continue;
            };
            match stage2 {
                PartialStageResult::Partial(hash) => {
                    by_partial
                        .entry(*hash.as_bytes())
                        .or_default()
                        .push((cand, None));
                }
                PartialStageResult::Full(hash) => {
                    by_partial
                        .entry(*hash.as_bytes())
                        .or_default()
                        .push((cand, Some(hash)));
                }
            }
        }

        // Stage 3: Full streaming BLAKE3 hash for partial-hash collisions.
        for (_, partial_group) in by_partial {
            if cancel.load(Ordering::Relaxed) {
                return Ok(Vec::new());
            }
            if partial_group.len() < 2 {
                continue;
            }

            let mut by_full: HashMap<String, Vec<DuplicateFileEntry>> = HashMap::new();
            for (cand, precomputed_full) in partial_group {
                if cancel.load(Ordering::Relaxed) {
                    return Ok(Vec::new());
                }
                let full_hash = match precomputed_full {
                    Some(hash) => hash,
                    None => match compute_full_hash(&cand.path, size_bytes, cancel) {
                        Some(hash) => hash,
                        None => continue,
                    },
                };
                by_full
                    .entry(full_hash.to_hex().to_string())
                    .or_default()
                    .push(DuplicateFileEntry {
                        path: cand.path,
                        modified_unix_secs: cand.modified_unix_secs,
                    });
            }

            for (hash, mut files) in by_full {
                if files.len() < 2 {
                    continue;
                }
                files.sort_by(|a, b| {
                    a.modified_unix_secs
                        .cmp(&b.modified_unix_secs)
                        .then_with(|| a.path.cmp(&b.path))
                });
                groups.push(DuplicateGroup {
                    hash,
                    size_bytes,
                    files,
                });
            }
        }
    }

    groups.sort_by(|a, b| {
        let rec_a = recoverable_bytes(a);
        let rec_b = recoverable_bytes(b);
        rec_b.cmp(&rec_a).then_with(|| a.hash.cmp(&b.hash))
    });

    Ok(groups)
}

fn recoverable_bytes(group: &DuplicateGroup) -> u64 {
    let extra = (group.files.len() as u64).saturating_sub(1);
    group.size_bytes.saturating_mul(extra)
}

#[cfg(unix)]
fn deduplicate_hardlinks(candidates: Vec<SizeCandidate>) -> Vec<SizeCandidate> {
    let mut seen: HashSet<(u64, u64)> = HashSet::with_capacity(candidates.len());
    let mut unique = Vec::with_capacity(candidates.len());
    for cand in candidates {
        if seen.insert(cand.unix_id) {
            unique.push(cand);
        }
    }
    unique
}

#[cfg(not(unix))]
fn deduplicate_hardlinks(candidates: Vec<SizeCandidate>) -> Vec<SizeCandidate> {
    // Keep same_file::Handle instances alive only for this single size group so
    // Windows file indices stay stable during comparison without retaining handles
    // across unrelated size groups.
    let mut seen: HashSet<same_file::Handle> = HashSet::with_capacity(candidates.len());
    let mut unique = Vec::with_capacity(candidates.len());
    for cand in candidates {
        let Ok(handle) = same_file::Handle::from_path(&cand.path) else {
            continue;
        };
        if seen.insert(handle) {
            unique.push(cand);
        }
    }
    unique
}

fn compute_partial_or_full_hash(
    path: &Path,
    expected_size: u64,
    cancel: &AtomicBool,
) -> Option<PartialStageResult> {
    if expected_size <= PARTIAL_FULL_THRESHOLD {
        return compute_full_hash(path, expected_size, cancel).map(PartialStageResult::Full);
    }

    let meta = fs::symlink_metadata(path).ok()?;
    if is_symlink_or_reparse(&meta) || !meta.is_file() || meta.len() != expected_size {
        return None;
    }

    let mut file = File::open(path).ok()?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; PARTIAL_CHUNK_BYTES];

    let mid_offset = (expected_size / 2).saturating_sub((PARTIAL_CHUNK_BYTES / 2) as u64);
    let end_offset = expected_size.saturating_sub(PARTIAL_CHUNK_BYTES as u64);

    for offset in [0u64, mid_offset, end_offset] {
        if cancel.load(Ordering::Relaxed) {
            return None;
        }
        file.seek(SeekFrom::Start(offset)).ok()?;
        let read_len = read_up_to(&mut file, &mut buf).ok()?;
        if read_len < PARTIAL_CHUNK_BYTES {
            return None;
        }
        if let Some(slice) = buf.get(..read_len) {
            hasher.update(slice);
        }
    }

    Some(PartialStageResult::Partial(hasher.finalize()))
}

fn compute_full_hash(path: &Path, expected_size: u64, cancel: &AtomicBool) -> Option<blake3::Hash> {
    let meta = fs::symlink_metadata(path).ok()?;
    if is_symlink_or_reparse(&meta) || !meta.is_file() || meta.len() != expected_size {
        return None;
    }

    let mut file = File::open(path).ok()?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; FULL_CHUNK_BYTES];
    let mut total_read: u64 = 0;

    loop {
        if cancel.load(Ordering::Relaxed) {
            return None;
        }
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total_read = total_read.saturating_add(n as u64);
                if let Some(slice) = buf.get(..n) {
                    hasher.update(slice);
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }

    if total_read != expected_size {
        return None;
    }

    Some(hasher.finalize())
}

fn read_up_to(file: &mut File, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let Some(dst) = buf.get_mut(filled..) else {
            break;
        };
        match file.read(dst) {
            Ok(0) => break,
            Ok(n) => filled = filled.saturating_add(n),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(filled)
}
