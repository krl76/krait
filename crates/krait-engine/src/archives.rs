//! Safe, bounded, strictly in-memory archive inspector (ZIP and gzip/tar.gz).

use std::io::{Cursor, Read};
use std::path::Path;
use std::time::{Duration, Instant};

use flate2::read::GzDecoder;
use krait_common::error::KraitResult;
use krait_common::i18n::LocalizedText;
use krait_common::security::{DetectionLayer, EvidenceItem};
use tar::Archive as TarArchive;
use zip::ZipArchive;

const ZIP_MAGIC: &[u8] = b"PK\x03\x04";
const GZIP_MAGIC: &[u8] = b"\x1f\x8b";
const READ_CHUNK_BYTES: usize = 32 * 1024;
const MIN_RATIO_CHECK_BYTES: u64 = 1024;
const ARCHIVE_LIMIT_WEIGHT: i16 = 35;

/// Hard safety limits enforced during in-memory archive inspection.
#[derive(Debug, Clone)]
pub struct ArchiveLimits {
    pub max_depth: usize,
    pub max_entry_bytes: u64,
    pub max_total_extracted_bytes: u64,
    pub max_compression_ratio: f64,
    pub max_entries: usize,
    pub per_file_timeout: Duration,
}

impl Default for ArchiveLimits {
    fn default() -> Self {
        Self {
            max_depth: 3,
            max_entry_bytes: 50 * 1024 * 1024,
            max_total_extracted_bytes: 100 * 1024 * 1024,
            max_compression_ratio: 100.0,
            max_entries: 500,
            per_file_timeout: Duration::from_secs(5),
        }
    }
}

type InnerScanFn<'a> = &'a dyn Fn(&str, &[u8]) -> KraitResult<Vec<EvidenceItem>>;

struct ArchiveCtx<'a> {
    limits: &'a ArchiveLimits,
    deadline: Instant,
    total_extracted: u64,
    total_entries: usize,
    scan_inner: InnerScanFn<'a>,
}

enum ReadOutcome {
    Complete(Vec<u8>),
    ZipBomb(f64),
    LimitExceeded(&'static str),
}

/// Returns `true` if `path` has a supported archive extension (`.zip`, `.tgz`, `.tar.gz`, `.gz`).
#[must_use]
pub fn is_archive_path(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".zip")
        || lower.ends_with(".tgz")
        || lower.ends_with(".tar.gz")
        || lower.ends_with(".gz")
}

/// Returns `true` if either `path` or leading magic bytes indicate ZIP or gzip content.
#[must_use]
pub(crate) fn is_archive_bytes(path: &Path, bytes: &[u8]) -> bool {
    is_archive_path(path) || bytes.starts_with(ZIP_MAGIC) || bytes.starts_with(GZIP_MAGIC)
}

/// Inspects a ZIP, `.tar.gz`/`.tgz`, or `.gz` payload strictly in memory without disk extraction.
pub fn inspect_archive_bytes(
    path: &Path,
    bytes: &[u8],
    limits: &ArchiveLimits,
    scan_inner: InnerScanFn<'_>,
) -> KraitResult<Vec<EvidenceItem>> {
    let mut ctx = ArchiveCtx {
        limits,
        deadline: Instant::now()
            .checked_add(limits.per_file_timeout)
            .unwrap_or_else(Instant::now),
        total_extracted: 0,
        total_entries: 0,
        scan_inner,
    };
    let label = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string());
    let mut evidence = Vec::new();
    inspect_container(&label, bytes, 1, &mut ctx, &mut evidence)?;
    Ok(evidence)
}

fn inspect_container(
    label: &str,
    bytes: &[u8],
    depth: usize,
    ctx: &mut ArchiveCtx<'_>,
    evidence: &mut Vec<EvidenceItem>,
) -> KraitResult<()> {
    if Instant::now() >= ctx.deadline {
        evidence.push(limit_evidence(label, "per-file timeout exceeded"));
        return Ok(());
    }

    if bytes.starts_with(ZIP_MAGIC) {
        inspect_zip(label, bytes, depth, ctx, evidence)?;
    } else if bytes.starts_with(GZIP_MAGIC) {
        inspect_gzip(label, bytes, depth, ctx, evidence)?;
    }

    Ok(())
}

fn inspect_zip(
    container_label: &str,
    bytes: &[u8],
    depth: usize,
    ctx: &mut ArchiveCtx<'_>,
    evidence: &mut Vec<EvidenceItem>,
) -> KraitResult<()> {
    let Ok(mut archive) = ZipArchive::new(Cursor::new(bytes)) else {
        return Ok(());
    };

    for idx in 0..archive.len() {
        if Instant::now() >= ctx.deadline {
            evidence.push(limit_evidence(container_label, "per-file timeout exceeded"));
            return Ok(());
        }

        ctx.total_entries = ctx.total_entries.saturating_add(1);
        if ctx.total_entries > ctx.limits.max_entries {
            evidence.push(limit_evidence(
                container_label,
                "max archive entry count exceeded",
            ));
            return Ok(());
        }

        let Ok(entry) = archive.by_index(idx) else {
            // Encrypted or malformed entry: skip safely without aborting the scan.
            continue;
        };
        if entry.is_dir() {
            continue;
        }

        let entry_name = entry
            .name()
            .ok()
            .map(|n| sanitize_entry_label(n.as_ref()))
            .unwrap_or_else(|| "entry".to_owned());
        let display_label = format!("{container_label}!{entry_name}");
        let declared_size = entry.size();
        let archive_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        // Never trust central-directory compressed_size beyond the backing archive buffer.
        let compressed_size = entry.compressed_size().min(archive_len);

        if declared_size > ctx.limits.max_entry_bytes {
            evidence.push(limit_evidence(
                &display_label,
                "archive entry exceeds max_entry_bytes",
            ));
            return Ok(());
        }

        if declared_size >= MIN_RATIO_CHECK_BYTES {
            let effective_compressed = compressed_size.max(1);
            let ratio = (declared_size as f64) / (effective_compressed as f64);
            if ratio > ctx.limits.max_compression_ratio {
                evidence.push(zip_bomb_evidence(&display_label, ratio));
                return Ok(());
            }
        }

        let Some(remaining_total) = ctx
            .limits
            .max_total_extracted_bytes
            .checked_sub(ctx.total_extracted)
        else {
            evidence.push(limit_evidence(
                &display_label,
                "max_total_extracted_bytes exceeded",
            ));
            return Ok(());
        };
        let entry_cap = ctx.limits.max_entry_bytes.min(remaining_total);

        let data = match read_bounded_stream(
            entry,
            entry_cap,
            Some(compressed_size),
            ctx.limits.max_compression_ratio,
            ctx.deadline,
        ) {
            Ok(ReadOutcome::Complete(buf)) => buf,
            Ok(ReadOutcome::ZipBomb(ratio)) => {
                evidence.push(zip_bomb_evidence(&display_label, ratio));
                return Ok(());
            }
            Ok(ReadOutcome::LimitExceeded(reason)) => {
                evidence.push(limit_evidence(&display_label, reason));
                return Ok(());
            }
            Err(_) => continue,
        };

        ctx.total_extracted = ctx
            .total_extracted
            .saturating_add(u64::try_from(data.len()).unwrap_or(u64::MAX));

        scan_and_maybe_recurse(&display_label, &entry_name, &data, depth, ctx, evidence)?;
    }

    Ok(())
}

fn inspect_gzip(
    container_label: &str,
    bytes: &[u8],
    depth: usize,
    ctx: &mut ArchiveCtx<'_>,
    evidence: &mut Vec<EvidenceItem>,
) -> KraitResult<()> {
    let Some(remaining_total) = ctx
        .limits
        .max_total_extracted_bytes
        .checked_sub(ctx.total_extracted)
    else {
        evidence.push(limit_evidence(
            container_label,
            "max_total_extracted_bytes exceeded",
        ));
        return Ok(());
    };

    let lower_label = container_label.to_ascii_lowercase();
    let is_tar_ext = lower_label.ends_with(".tar.gz") || lower_label.ends_with(".tgz");
    let gz_cap = if is_tar_ext {
        remaining_total
    } else {
        ctx.limits.max_entry_bytes.min(remaining_total)
    };
    let compressed_size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    let decoder = GzDecoder::new(Cursor::new(bytes));
    let decompressed = match read_bounded_stream(
        decoder,
        gz_cap,
        Some(compressed_size),
        ctx.limits.max_compression_ratio,
        ctx.deadline,
    ) {
        Ok(ReadOutcome::Complete(buf)) => buf,
        Ok(ReadOutcome::ZipBomb(ratio)) => {
            evidence.push(zip_bomb_evidence(container_label, ratio));
            return Ok(());
        }
        Ok(ReadOutcome::LimitExceeded(reason)) => {
            let display_reason = if !is_tar_ext && gz_cap == ctx.limits.max_entry_bytes {
                "archive entry exceeds max_entry_bytes"
            } else {
                reason
            };
            evidence.push(limit_evidence(container_label, display_reason));
            return Ok(());
        }
        Err(_) => return Ok(()),
    };

    ctx.total_extracted = ctx
        .total_extracted
        .saturating_add(u64::try_from(decompressed.len()).unwrap_or(u64::MAX));

    let looks_like_tar = is_tar_ext || decompressed.get(257..262) == Some(b"ustar");

    if looks_like_tar {
        inspect_tar(container_label, &decompressed, depth, ctx, evidence)?;
    } else if u64::try_from(decompressed.len()).unwrap_or(u64::MAX) > ctx.limits.max_entry_bytes {
        evidence.push(limit_evidence(
            container_label,
            "archive entry exceeds max_entry_bytes",
        ));
        return Ok(());
    } else {
        let inner_name = strip_gz_suffix(container_label);
        let display_label = format!("{container_label}!{inner_name}");
        scan_and_maybe_recurse(
            &display_label,
            &inner_name,
            &decompressed,
            depth,
            ctx,
            evidence,
        )?;
    }

    Ok(())
}

fn inspect_tar(
    container_label: &str,
    tar_bytes: &[u8],
    depth: usize,
    ctx: &mut ArchiveCtx<'_>,
    evidence: &mut Vec<EvidenceItem>,
) -> KraitResult<()> {
    let mut archive = TarArchive::new(Cursor::new(tar_bytes));
    let Ok(entries) = archive.entries() else {
        return Ok(());
    };

    for entry_res in entries {
        if Instant::now() >= ctx.deadline {
            evidence.push(limit_evidence(container_label, "per-file timeout exceeded"));
            return Ok(());
        }

        let Ok(entry) = entry_res else {
            return Ok(());
        };
        if !entry.header().entry_type().is_file() {
            continue;
        }

        ctx.total_entries = ctx.total_entries.saturating_add(1);
        if ctx.total_entries > ctx.limits.max_entries {
            evidence.push(limit_evidence(
                container_label,
                "max archive entry count exceeded",
            ));
            return Ok(());
        }

        let entry_name = entry
            .path()
            .ok()
            .map(|p| sanitize_entry_label(&p.to_string_lossy()))
            .unwrap_or_else(|| "entry".to_owned());
        let display_label = format!("{container_label}!{entry_name}");

        let declared_size = entry.header().size().unwrap_or(0);
        if declared_size > ctx.limits.max_entry_bytes {
            evidence.push(limit_evidence(
                &display_label,
                "archive entry exceeds max_entry_bytes",
            ));
            return Ok(());
        }

        let data = match read_bounded_stream(
            entry,
            ctx.limits.max_entry_bytes,
            None,
            ctx.limits.max_compression_ratio,
            ctx.deadline,
        ) {
            Ok(ReadOutcome::Complete(buf)) => buf,
            Ok(ReadOutcome::ZipBomb(ratio)) => {
                evidence.push(zip_bomb_evidence(&display_label, ratio));
                return Ok(());
            }
            Ok(ReadOutcome::LimitExceeded(reason)) => {
                evidence.push(limit_evidence(&display_label, reason));
                return Ok(());
            }
            Err(_) => continue,
        };

        scan_and_maybe_recurse(&display_label, &entry_name, &data, depth, ctx, evidence)?;
    }

    Ok(())
}

fn scan_and_maybe_recurse(
    display_label: &str,
    entry_name: &str,
    data: &[u8],
    depth: usize,
    ctx: &mut ArchiveCtx<'_>,
    evidence: &mut Vec<EvidenceItem>,
) -> KraitResult<()> {
    let inner_hits = (ctx.scan_inner)(display_label, data)?;
    let has_positive = inner_hits.iter().any(|item| item.weight > 0);
    if has_positive {
        evidence.push(EvidenceItem {
            layer: DetectionLayer::StaticHeuristics,
            weight: 0,
            summary: LocalizedText::new("evidence.archive_nested_match")
                .with_param("entry", display_label),
            technical_detail: format!("archive_entry={display_label}; matched=true"),
        });
    }
    for mut item in inner_hits {
        item.technical_detail = format!("archive_entry={display_label}; {}", item.technical_detail);
        evidence.push(item);
    }

    if is_archive_bytes(Path::new(entry_name), data) {
        if depth >= ctx.limits.max_depth {
            evidence.push(limit_evidence(display_label, "max archive depth exceeded"));
            return Ok(());
        }
        inspect_container(display_label, data, depth + 1, ctx, evidence)?;
    }

    Ok(())
}

fn read_bounded_stream<R: Read>(
    mut reader: R,
    max_bytes: u64,
    compressed_size: Option<u64>,
    max_ratio: f64,
    deadline: Instant,
) -> std::io::Result<ReadOutcome> {
    let mut out = Vec::new();
    let mut chunk = [0_u8; READ_CHUNK_BYTES];
    let mut total_read: u64 = 0;

    loop {
        if Instant::now() >= deadline {
            return Ok(ReadOutcome::LimitExceeded("per-file timeout exceeded"));
        }

        let n = reader.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        let read_u64 = u64::try_from(n).unwrap_or(u64::MAX);
        total_read = total_read.saturating_add(read_u64);
        if total_read > max_bytes {
            return Ok(ReadOutcome::LimitExceeded("archive size limit exceeded"));
        }

        if let Some(comp) = compressed_size
            && total_read >= MIN_RATIO_CHECK_BYTES
        {
            let effective_compressed = comp.max(1);
            let ratio = (total_read as f64) / (effective_compressed as f64);
            if ratio > max_ratio {
                return Ok(ReadOutcome::ZipBomb(ratio));
            }
        }

        let Some(slice) = chunk.get(..n) else {
            return Ok(ReadOutcome::LimitExceeded("archive read bounds error"));
        };
        out.extend_from_slice(slice);
    }

    Ok(ReadOutcome::Complete(out))
}

fn sanitize_entry_label(raw: &str) -> String {
    raw.chars()
        .map(|c| if c.is_control() { '_' } else { c })
        .take(256)
        .collect()
}

fn strip_gz_suffix(label: &str) -> String {
    let lower = label.to_ascii_lowercase();
    if lower.ends_with(".gz") && label.len() > 3 {
        label.get(..label.len() - 3).unwrap_or("payload").to_owned()
    } else {
        "payload".to_owned()
    }
}

fn limit_evidence(label: &str, reason: &str) -> EvidenceItem {
    EvidenceItem {
        layer: DetectionLayer::StaticHeuristics,
        weight: ARCHIVE_LIMIT_WEIGHT,
        summary: LocalizedText::new("evidence.archive_limit_exceeded").with_param("reason", reason),
        technical_detail: format!("archive={label}; reason={reason}"),
    }
}

fn zip_bomb_evidence(label: &str, ratio: f64) -> EvidenceItem {
    let formatted = format!("{ratio:.1}");
    EvidenceItem {
        layer: DetectionLayer::StaticHeuristics,
        weight: ARCHIVE_LIMIT_WEIGHT,
        summary: LocalizedText::new("evidence.archive_zip_bomb").with_param("ratio", &formatted),
        technical_detail: format!("archive={label}; compression_ratio={formatted}x"),
    }
}
