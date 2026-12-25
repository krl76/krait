//! Safe user-file deletion supporting OS Trash (default) and guarded permanent removal.
//!
//! Safety guarantees:
//! - Every path in the batch is validated both lexically and after canonicalization
//!   with [`validate_cleanable_path`] BEFORE any file or directory is mutated.
//! - Symlinks and Windows NTFS reparse points/junctions (`0x0400`) are never
//!   traversed or removed through; nested links are skipped cleanly.
//! - Permanent directory removal never uses `fs::remove_dir_all`; it walks safely
//!   with per-entry metadata, confinement, and protected-path checks.
//! - Locked or inaccessible files are skipped per-file with deduplicated
//!   structured [`LocalizedText`] reasons.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use krait_common::error::{KraitError, KraitResult};
use krait_common::i18n::LocalizedText;
use krait_common::models::{CleanupActionMode, CleanupSummary};
use krait_common::safety::validate_cleanable_path;
use krait_platform::traits::TrashBackend;

use crate::disk::{
    REASON_SKIPPED_PERMISSION, REASON_SKIPPED_PROTECTED, REASON_UNKNOWN_ERROR, classify_io_error,
    has_parent_traversal, has_protected_credential_segment, is_confined_to_root,
    is_credential_segment_name, is_symlink_or_reparse, normalize_lexical_path,
    path_starts_with_normalized, record_skip,
};

const MAX_DELETE_DEPTH: usize = 64;

/// Deletes user-selected files or directories via OS Trash or guarded permanent
/// removal after validating the entire batch against protected locations.
pub fn execute_user_file_cleanup(
    paths: &[PathBuf],
    mode: CleanupActionMode,
    trash: &dyn TrashBackend,
    protected_extra: &[PathBuf],
) -> KraitResult<CleanupSummary> {
    // Phase 1: Validate the entire batch BEFORE mutating any path on disk.
    let mut normalized_seen: HashSet<PathBuf> = HashSet::with_capacity(paths.len());
    let mut targets: Vec<PathBuf> = Vec::with_capacity(paths.len());

    for path in paths {
        let normalized = validate_cleanable_path(path, protected_extra)?;
        let canonical = fs::canonicalize(path).ok();
        if let Some(ref canon) = canonical {
            validate_cleanable_path(canon, protected_extra)?;
        }
        // In Trash mode, moving a directory moves its entire tree atomically, so refuse
        // directories containing protected_extra entries or built-in credential dirs.
        if mode == CleanupActionMode::Trash
            && let Ok(meta) = fs::symlink_metadata(path)
            && !is_symlink_or_reparse(&meta)
            && meta.is_dir()
        {
            if contains_protected_extra_descendant(
                &normalized,
                canonical.as_deref(),
                protected_extra,
            ) {
                return Err(KraitError::SafetyViolation {
                    reason: LocalizedText::new("safety.protected_path")
                        .with_param("target", path.to_string_lossy()),
                });
            }
            if contains_credential_descendant(path, canonical.as_deref()) {
                return Err(KraitError::SafetyViolation {
                    reason: LocalizedText::new("safety.protected_credential_path")
                        .with_param("target", path.to_string_lossy()),
                });
            }
        }
        let dedup_key = if cfg!(windows) {
            PathBuf::from(normalized.to_string_lossy().to_ascii_lowercase())
        } else {
            normalized
        };
        if normalized_seen.insert(dedup_key) {
            targets.push(path.clone());
        }
    }

    // Phase 2: Execute validated targets with per-entry TOCTOU and link guards.
    let mut summary = CleanupSummary::default();
    let mut recorded_reasons: HashSet<&'static str> = HashSet::new();

    for path in &targets {
        let meta = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => {
                record_skip(&mut summary, &mut recorded_reasons, classify_io_error(&err));
                continue;
            }
        };

        if is_symlink_or_reparse(&meta) {
            record_skip(
                &mut summary,
                &mut recorded_reasons,
                REASON_SKIPPED_PROTECTED,
            );
            continue;
        }

        let canonical_target = match fs::canonicalize(path) {
            Ok(canon) => canon,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => {
                record_skip(&mut summary, &mut recorded_reasons, classify_io_error(&err));
                continue;
            }
        };

        if validate_cleanable_path(&canonical_target, protected_extra).is_err() {
            record_skip(
                &mut summary,
                &mut recorded_reasons,
                REASON_SKIPPED_PROTECTED,
            );
            continue;
        }

        match mode {
            CleanupActionMode::Trash => {
                let bytes = if meta.is_file() {
                    meta.len()
                } else if meta.is_dir() {
                    measure_dir_bytes_no_follow(path, &canonical_target)
                } else {
                    0
                };
                match trash.move_to_trash(path) {
                    Ok(()) => {
                        summary.removed_count = summary.removed_count.saturating_add(1);
                        summary.moved_to_trash_bytes =
                            summary.moved_to_trash_bytes.saturating_add(bytes);
                    }
                    Err(err @ KraitError::SafetyViolation { .. }) => return Err(err),
                    Err(KraitError::Io(err)) => {
                        record_skip(&mut summary, &mut recorded_reasons, classify_io_error(&err));
                    }
                    Err(KraitError::PermissionDenied { .. }) => {
                        record_skip(
                            &mut summary,
                            &mut recorded_reasons,
                            REASON_SKIPPED_PERMISSION,
                        );
                    }
                    Err(_) => {
                        record_skip(&mut summary, &mut recorded_reasons, REASON_UNKNOWN_ERROR);
                    }
                }
            }
            CleanupActionMode::Permanent => {
                if meta.is_file() {
                    remove_single_file_guarded(
                        path,
                        protected_extra,
                        &mut summary,
                        &mut recorded_reasons,
                    );
                } else if meta.is_dir() {
                    remove_dir_safely(
                        path,
                        &canonical_target,
                        protected_extra,
                        &mut summary,
                        &mut recorded_reasons,
                    );
                } else {
                    record_skip(
                        &mut summary,
                        &mut recorded_reasons,
                        REASON_SKIPPED_PROTECTED,
                    );
                }
            }
        }
    }

    match mode {
        CleanupActionMode::Trash => summary.freed_bytes = 0,
        CleanupActionMode::Permanent => summary.moved_to_trash_bytes = 0,
    }

    Ok(summary)
}

fn remove_single_file_guarded(
    path: &Path,
    protected_extra: &[PathBuf],
    summary: &mut CleanupSummary,
    recorded_reasons: &mut HashSet<&'static str>,
) {
    let fresh_meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return,
        Err(err) => {
            record_skip(summary, recorded_reasons, classify_io_error(&err));
            return;
        }
    };
    if is_symlink_or_reparse(&fresh_meta) || !fresh_meta.is_file() {
        record_skip(summary, recorded_reasons, REASON_SKIPPED_PROTECTED);
        return;
    }
    let Ok(fresh_canon) = fs::canonicalize(path) else {
        record_skip(summary, recorded_reasons, REASON_SKIPPED_PROTECTED);
        return;
    };
    if validate_cleanable_path(&fresh_canon, protected_extra).is_err() {
        record_skip(summary, recorded_reasons, REASON_SKIPPED_PROTECTED);
        return;
    }

    let file_len = fresh_meta.len();
    match fs::remove_file(path) {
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

fn remove_dir_safely(
    root: &Path,
    canonical_root: &Path,
    protected_extra: &[PathBuf],
    summary: &mut CleanupSummary,
    recorded_reasons: &mut HashSet<&'static str>,
) {
    let start_removed = summary.removed_count;
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    let mut subdirs: Vec<PathBuf> = Vec::new();

    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_DELETE_DEPTH {
            record_skip(summary, recorded_reasons, REASON_SKIPPED_PROTECTED);
            continue;
        }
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
        if !is_valid_dir || validate_cleanable_path(&canonical_dir, protected_extra).is_err() {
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
                || validate_cleanable_path(&path, protected_extra).is_err()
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
                if depth < MAX_DELETE_DEPTH {
                    subdirs.push(path.clone());
                    stack.push((path, depth + 1));
                } else {
                    record_skip(summary, recorded_reasons, REASON_SKIPPED_PROTECTED);
                }
            } else if meta.is_file() {
                remove_single_file_guarded(&path, protected_extra, summary, recorded_reasons);
            } else {
                record_skip(summary, recorded_reasons, REASON_SKIPPED_PROTECTED);
            }
        }
    }

    // Prune now-empty subdirectories bottom-up without following links.
    for dir in subdirs.into_iter().rev() {
        let Ok(meta) = fs::symlink_metadata(&dir) else {
            continue;
        };
        if is_symlink_or_reparse(&meta) || !meta.is_dir() {
            continue;
        }
        let Ok(canonical_dir) = fs::canonicalize(&dir) else {
            continue;
        };
        if canonical_dir == canonical_root
            || !canonical_dir.starts_with(canonical_root)
            || validate_cleanable_path(&canonical_dir, protected_extra).is_err()
        {
            continue;
        }
        let _ = fs::remove_dir(&dir);
    }

    // Finally attempt to remove the target directory itself if it is now empty.
    if let Ok(meta) = fs::symlink_metadata(root)
        && !is_symlink_or_reparse(&meta)
        && meta.is_dir()
        && let Ok(canon) = fs::canonicalize(root)
        && canon == canonical_root
        && validate_cleanable_path(&canon, protected_extra).is_ok()
        && fs::remove_dir(root).is_ok()
        && summary.removed_count == start_removed
    {
        summary.removed_count = summary.removed_count.saturating_add(1);
    }
}

fn contains_protected_extra_descendant(
    normalized_dir: &Path,
    canonical_dir: Option<&Path>,
    protected_extra: &[PathBuf],
) -> bool {
    let lex_dir = normalize_lexical_path(normalized_dir);
    for extra in protected_extra {
        let lex_extra = normalize_lexical_path(extra);
        if path_starts_with_normalized(&lex_extra, &lex_dir) {
            return true;
        }
        if let (Some(c_dir), Ok(c_extra)) = (canonical_dir, fs::canonicalize(extra))
            && path_starts_with_normalized(&c_extra, c_dir)
        {
            return true;
        }
    }
    false
}

fn contains_credential_descendant(root: &Path, canonical_root: Option<&Path>) -> bool {
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];

    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_DELETE_DEPTH {
            continue;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry_res in entries {
            let Ok(entry) = entry_res else {
                continue;
            };
            if is_credential_segment_name(&entry.file_name()) {
                return true;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() || !ft.is_dir() {
                continue;
            }
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if is_symlink_or_reparse(&meta) || !meta.is_dir() {
                continue;
            }
            if canonical_root.is_some_and(|canon| !is_confined_to_root(&path, canon)) {
                continue;
            }
            if depth < MAX_DELETE_DEPTH {
                stack.push((path, depth + 1));
            }
        }
    }

    false
}

fn measure_dir_bytes_no_follow(root: &Path, canonical_root: &Path) -> u64 {
    let mut total: u64 = 0;
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];

    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_DELETE_DEPTH {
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
                if depth < MAX_DELETE_DEPTH {
                    stack.push((path, depth + 1));
                }
            } else if meta.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }

    total
}
