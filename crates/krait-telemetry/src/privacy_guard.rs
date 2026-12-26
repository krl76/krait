//! Opt-in zero-logging clipboard crypto-clipper detector and sensitive folder watcher.
//!
//! Security & privacy invariants:
//! - [`ClipperDetector`] **never** stores, logs, or emits raw clipboard text — only a
//!   zeroized SHA-256 digest, a redacted `<first4>…<last4>` string, the [`CryptoAssetKind`],
//!   and an observation timestamp in milliseconds.
//! - [`SensitiveFolderWatcher`] runs only when explicitly started, watches only existing
//!   non-symlink directories, and stops cleanly on [`SensitiveFolderWatcher::stop`] or [`Drop`].

use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use krait_common::error::{KraitError, KraitResult};
use krait_common::i18n::LocalizedText;
use krait_common::privacy::{ClipperAlert, CryptoAssetKind, SensitiveFolderAlert};
use notify::{EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Maximum elapsed time between two distinct crypto wallet observations of the same asset
/// family to be flagged as a likely clipboard clipper swap.
pub const CLIPPER_MAX_SWAP_LATENCY_MS: u64 = 2_000;

const MAX_CANDIDATE_ADDRESS_BYTES: usize = 128;
const WORKER_POLL_INTERVAL: Duration = Duration::from_millis(50);

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// Classifies a single trimmed clipboard token into a supported [`CryptoAssetKind`].
///
/// Rejects strings containing whitespace, newlines, or path separators (`/` or `\`) and
/// applies family-specific character-set and mixed-character guards so ordinary prose, URLs,
/// hashes, and code identifiers do not false-positive.
#[must_use]
pub fn classify_crypto_address(text: &str) -> Option<CryptoAssetKind> {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_CANDIDATE_ADDRESS_BYTES {
        return None;
    }
    if trimmed
        .chars()
        .any(|c| c.is_whitespace() || c == '/' || c == '\\')
    {
        return None;
    }
    if !trimmed.is_ascii() {
        return None;
    }

    let bytes = trimmed.as_bytes();
    let len = bytes.len();

    // Ethereum: 0x + 40 hexadecimal chars (42 total)
    if len == 42
        && let Some(hex_part) = trimmed.strip_prefix("0x")
        && hex_part.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Some(CryptoAssetKind::Ethereum);
    }

    // Bitcoin Bech32 / Bech32m: bc1q... or bc1p..., lowercase bech32 charset, 42..=62 chars
    if (42..=62).contains(&len)
        && (trimmed.starts_with("bc1q") || trimmed.starts_with("bc1p"))
        && trimmed
            .get(3..)
            .is_some_and(|data| data.bytes().all(is_bech32_lowercase_byte))
    {
        return Some(CryptoAssetKind::Bitcoin);
    }

    // Remaining families all require strict Base58 characters.
    if !bytes.iter().copied().all(is_base58_byte) {
        return None;
    }

    let has_digit = bytes.iter().any(u8::is_ascii_digit);
    let has_lower = bytes.iter().any(u8::is_ascii_lowercase);
    let has_upper = bytes.iter().any(u8::is_ascii_uppercase);
    let has_alpha = has_lower || has_upper;

    // Monero: '4' or '8' + 94 Base58 chars (95 total)
    if len == 95 && matches!(bytes.first(), Some(b'4' | b'8')) && has_alpha {
        return Some(CryptoAssetKind::Monero);
    }

    // Tron / USDT TRC-20: 'T' + 33 Base58 chars (34 total)
    if len == 34 && bytes.first() == Some(&b'T') && has_digit && has_lower {
        return Some(CryptoAssetKind::TronUsdt);
    }

    // Bitcoin legacy P2PKH / P2SH: '1' or '3' + Base58, 26..=35 chars total
    if (26..=35).contains(&len) && matches!(bytes.first(), Some(b'1' | b'3')) && has_alpha {
        return Some(CryptoAssetKind::Bitcoin);
    }

    // Solana: Base58 32..=44 chars requiring BOTH ASCII digits and mixed-case letters
    if (32..=44).contains(&len) && has_digit && has_lower && has_upper {
        return Some(CryptoAssetKind::Solana);
    }

    None
}

/// Redacts a wallet address strictly to `<first4>…<last4>` using UTF-8-safe `.chars()`,
/// or `"****"` when shorter than 10 characters. Never returns the full input string.
#[must_use]
pub fn redact_address(addr: &str) -> String {
    let trimmed = addr.trim();
    if trimmed.chars().count() < 10 {
        return "****".to_owned();
    }
    let mut tail = ['\0'; 4];
    for (slot, ch) in tail.iter_mut().rev().zip(trimmed.chars().rev().take(4)) {
        *slot = ch;
    }
    let mut out = String::with_capacity(4 + '\u{2026}'.len_utf8() + 4);
    for ch in trimmed.chars().take(4) {
        out.push(ch);
    }
    out.push('\u{2026}');
    for ch in tail {
        out.push(ch);
    }
    out
}

#[derive(Clone)]
struct ObservedWallet {
    asset: CryptoAssetKind,
    sha256_digest: Zeroizing<[u8; 32]>,
    redacted: String,
    seen_ms: u64,
}

impl fmt::Debug for ObservedWallet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObservedWallet")
            .field("asset", &self.asset)
            .field("sha256_digest", &"<redacted>")
            .field("redacted", &self.redacted)
            .field("seen_ms", &self.seen_ms)
            .finish()
    }
}

/// Zero-logging in-memory detector for clipboard cryptocurrency address hijacking.
///
/// Stores ONLY `(CryptoAssetKind, Zeroizing<[u8; 32]>, String redacted, u64 seen_ms)` and
/// never retains or emits raw clipboard contents.
#[derive(Debug, Clone, Default)]
pub struct ClipperDetector {
    last: Option<ObservedWallet>,
}

impl ClipperDetector {
    /// Creates an empty clipper detector with no prior observation.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Observes transient clipboard text at `now_unix_ms` and emits a redacted [`ClipperAlert`]
    /// if a different wallet address of the same asset family replaced the previous one within
    /// `<= CLIPPER_MAX_SWAP_LATENCY_MS`.
    pub fn observe(&mut self, text: Option<&str>, now_unix_ms: u64) -> Option<ClipperAlert> {
        let Some(raw) = text else {
            self.last = None;
            return None;
        };

        let trimmed = raw.trim();
        let Some(asset) = classify_crypto_address(trimmed) else {
            self.last = None;
            return None;
        };

        let digest = sha256_zeroizing_for_asset(asset, trimmed.as_bytes());
        let redacted = redact_address(trimmed);

        if let Some(prev) = self.last.as_mut() {
            if *prev.sha256_digest == *digest {
                // Identical address still in clipboard: preserve original `seen_ms` during
                // forward polling, but clamp on clock rollback so a subsequent genuine swap
                // is not ignored until the clock catches up.
                if now_unix_ms < prev.seen_ms {
                    prev.seen_ms = now_unix_ms;
                }
                return None;
            }

            if prev.asset == asset
                && let Some(latency_ms) = now_unix_ms.checked_sub(prev.seen_ms)
                && latency_ms <= CLIPPER_MAX_SWAP_LATENCY_MS
            {
                let alert = build_clipper_alert(
                    asset,
                    &prev.sha256_digest,
                    &prev.redacted,
                    &digest,
                    &redacted,
                    latency_ms,
                    now_unix_ms,
                );
                self.last = Some(ObservedWallet {
                    asset,
                    sha256_digest: digest,
                    redacted,
                    seen_ms: now_unix_ms,
                });
                return Some(alert);
            }
        }

        self.last = Some(ObservedWallet {
            asset,
            sha256_digest: digest,
            redacted,
            seen_ms: now_unix_ms,
        });
        None
    }

    /// Convenience helper accepting an owned transient clipboard buffer and immediately
    /// zeroizing it before returning.
    pub fn observe_owned(
        &mut self,
        text: Option<String>,
        now_unix_ms: u64,
    ) -> Option<ClipperAlert> {
        let guarded = text.map(Zeroizing::new);
        self.observe(guarded.as_deref().map(String::as_str), now_unix_ms)
    }
}

#[derive(Debug, Clone)]
struct WatchedRootEntry {
    raw: PathBuf,
    raw_norm: String,
    canonical_norm: String,
}

/// Opt-in filesystem watcher alerting on create/modify/remove activity inside user-selected
/// sensitive directories.
///
/// Watches ONLY existing non-symlink directories and joins its worker thread cleanly on
/// [`Self::stop`] or [`Drop`]. If no valid directories remain after filtering, no OS watcher
/// or worker thread is spawned.
pub struct SensitiveFolderWatcher {
    stop: Arc<AtomicBool>,
    watched_roots: Vec<PathBuf>,
    watcher: Option<RecommendedWatcher>,
    worker: Option<JoinHandle<()>>,
}

impl SensitiveFolderWatcher {
    /// Starts watching every existing non-symlink directory in `roots` and invokes `on_alert`
    /// with a localized [`SensitiveFolderAlert`] on create, modify, or remove events.
    pub fn start<F>(roots: Vec<PathBuf>, on_alert: F) -> KraitResult<Self>
    where
        F: Fn(SensitiveFolderAlert) + Send + Sync + 'static,
    {
        let mut root_entries: Vec<WatchedRootEntry> = Vec::new();
        let mut seen_canonical: HashSet<String> = HashSet::new();

        for dir in roots {
            let Ok(meta) = fs::symlink_metadata(&dir) else {
                continue;
            };
            if is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
                continue;
            }
            let canonical = fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
            let canonical_norm = normalize_path_for_match(&canonical);
            if !seen_canonical.insert(canonical_norm.clone()) {
                continue;
            }
            let raw_norm = normalize_path_for_match(&dir);
            root_entries.push(WatchedRootEntry {
                raw: dir,
                raw_norm,
                canonical_norm,
            });
        }

        if root_entries.is_empty() {
            return Ok(Self {
                stop: Arc::new(AtomicBool::new(true)),
                watched_roots: Vec::new(),
                watcher: None,
                worker: None,
            });
        }

        let on_alert: Arc<dyn Fn(SensitiveFolderAlert) + Send + Sync> = Arc::new(on_alert);
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel::<(&'static str, PathBuf)>();

        let mut watcher = notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
            let Ok(event) = res else {
                return;
            };
            let event_kind = match event.kind {
                EventKind::Create(_) => "create",
                EventKind::Modify(_) => "modify",
                EventKind::Remove(_) => "remove",
                _ => return,
            };
            for path in event.paths {
                if !path.as_os_str().is_empty() {
                    let _ = tx.send((event_kind, path));
                }
            }
        })
        .map_err(|err| {
            KraitError::Io(std::io::Error::other(format!(
                "failed to initialize sensitive folder watcher: {err}"
            )))
        })?;

        for entry in &root_entries {
            watcher
                .watch(&entry.raw, RecursiveMode::Recursive)
                .map_err(|err| {
                    KraitError::Io(std::io::Error::other(format!(
                        "failed to watch sensitive directory {}: {err}",
                        entry.raw.display()
                    )))
                })?;
        }

        let watched_roots: Vec<PathBuf> = root_entries.iter().map(|e| e.raw.clone()).collect();
        let worker_stop = Arc::clone(&stop);
        let worker_cb = Arc::clone(&on_alert);
        let worker = thread::Builder::new()
            .name("krait-privacy-fs".to_owned())
            .spawn(move || {
                run_sensitive_folder_worker(&rx, &worker_stop, &root_entries, &*worker_cb);
            })
            .map_err(KraitError::Io)?;

        Ok(Self {
            stop,
            watched_roots,
            watcher: Some(watcher),
            worker: Some(worker),
        })
    }

    /// Returns `true` when an active OS watcher and worker thread are running.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.watcher.is_some() && self.worker.is_some() && !self.stop.load(Ordering::Acquire)
    }

    /// Returns the validated non-symlink directories currently being watched.
    #[must_use]
    pub fn watched_roots(&self) -> &[PathBuf] {
        &self.watched_roots
    }

    /// Non-blocking signal telling the worker thread to exit promptly.
    pub fn signal_stop(&self) {
        self.stop.store(true, Ordering::Release);
    }

    /// Stops watching, releases the OS watcher, and joins the worker thread cleanly.
    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Release);
        // Dropping the watcher closes the event sender so the worker exits promptly.
        self.watcher.take();
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for SensitiveFolderWatcher {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl fmt::Debug for SensitiveFolderWatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SensitiveFolderWatcher")
            .field("watched_roots", &self.watched_roots)
            .field("stopped", &self.stop.load(Ordering::Acquire))
            .finish()
    }
}

fn run_sensitive_folder_worker(
    rx: &mpsc::Receiver<(&'static str, PathBuf)>,
    stop: &AtomicBool,
    watched_roots: &[WatchedRootEntry],
    on_alert: &(dyn Fn(SensitiveFolderAlert) + Send + Sync),
) {
    let mut seq = 0_u64;
    loop {
        if stop.load(Ordering::Acquire) {
            break;
        }
        match rx.recv_timeout(WORKER_POLL_INTERVAL) {
            Ok((event_kind, touched_path)) => {
                if stop.load(Ordering::Acquire) {
                    break;
                }
                seq = seq.saturating_add(1);
                let detected_unix_secs = unix_now_secs();
                let watched_root = resolve_watched_root(&touched_path, watched_roots);
                let id = deterministic_folder_alert_id(
                    detected_unix_secs,
                    seq,
                    event_kind,
                    &touched_path,
                );
                let summary = LocalizedText::new("privacy.folder_alert_summary")
                    .with_param("event", event_kind)
                    .with_param("root", watched_root.display().to_string())
                    .with_param("path", touched_path.display().to_string());

                on_alert(SensitiveFolderAlert {
                    id,
                    watched_root,
                    touched_path,
                    event_kind: event_kind.to_owned(),
                    detected_unix_secs,
                    summary,
                });
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
}

fn path_matches_prefix(candidate_norm: &str, prefix_norm: &str) -> bool {
    candidate_norm == prefix_norm
        || candidate_norm
            .strip_prefix(prefix_norm)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn resolve_watched_root(touched_path: &Path, watched_roots: &[WatchedRootEntry]) -> PathBuf {
    let touched_raw_norm = normalize_path_for_match(touched_path);
    let touched_canon_norm = fs::canonicalize(touched_path)
        .ok()
        .map(|p| normalize_path_for_match(&p));
    let mut best: Option<(usize, &PathBuf)> = None;

    for entry in watched_roots {
        let matched = [entry.raw_norm.as_str(), entry.canonical_norm.as_str()]
            .into_iter()
            .any(|root_prefix| {
                path_matches_prefix(&touched_raw_norm, root_prefix)
                    || touched_canon_norm
                        .as_deref()
                        .is_some_and(|canon| path_matches_prefix(canon, root_prefix))
            });
        let rank_len = entry.canonical_norm.len();
        if matched && best.is_none_or(|(best_len, _)| rank_len > best_len) {
            best = Some((rank_len, &entry.raw));
        }
    }

    best.map(|(_, r)| r.clone())
        .or_else(|| watched_roots.first().map(|e| e.raw.clone()))
        .or_else(|| touched_path.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| touched_path.to_path_buf())
}

fn normalize_path_for_match(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let without_verbatim = raw
        .strip_prefix(r"\\?\")
        .or_else(|| raw.strip_prefix("//?/"))
        .unwrap_or(&raw);
    let slashes = without_verbatim.replace('\\', "/");
    let trimmed = slashes.trim_end_matches('/');
    let base = if trimmed.is_empty() {
        slashes.as_str()
    } else {
        trimmed
    };
    if cfg!(windows) {
        base.to_ascii_lowercase()
    } else {
        base.to_owned()
    }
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

fn build_clipper_alert(
    asset: CryptoAssetKind,
    prev_digest: &[u8; 32],
    original_redacted: &str,
    new_digest: &[u8; 32],
    replaced_redacted: &str,
    swap_latency_ms: u64,
    now_unix_ms: u64,
) -> ClipperAlert {
    let mut hasher = Sha256::new();
    hasher.update(now_unix_ms.to_le_bytes());
    hasher.update([asset_tag(asset)]);
    hasher.update(prev_digest);
    hasher.update(new_digest);
    let id_hex = hex::encode(hasher.finalize());
    let short = id_hex.get(..12).unwrap_or(&id_hex);
    let id = format!("clipper-{now_unix_ms}-{short}");

    let detected_unix_secs = i64::try_from(now_unix_ms / 1_000).unwrap_or(0);
    let summary = LocalizedText::new("clipper.alert_summary")
        .with_param("asset", asset_display_name(asset))
        .with_param("original", original_redacted)
        .with_param("replaced", replaced_redacted)
        .with_param("ms", swap_latency_ms.to_string());

    ClipperAlert {
        id,
        asset,
        original_redacted: original_redacted.to_owned(),
        replaced_redacted: replaced_redacted.to_owned(),
        swap_latency_ms,
        detected_unix_secs,
        summary,
    }
}

fn deterministic_folder_alert_id(
    detected_unix_secs: i64,
    seq: u64,
    event_kind: &str,
    touched_path: &Path,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(detected_unix_secs.to_le_bytes());
    hasher.update(seq.to_le_bytes());
    hasher.update(event_kind.as_bytes());
    hasher.update(b"\0");
    hasher.update(touched_path.to_string_lossy().as_bytes());
    let digest = hex::encode(hasher.finalize());
    let short = digest.get(..12).unwrap_or(&digest);
    format!("folder-{detected_unix_secs}-{short}")
}

fn sha256_zeroizing_for_asset(asset: CryptoAssetKind, bytes: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut hasher = Sha256::new();
    if asset == CryptoAssetKind::Ethereum {
        for &b in bytes {
            hasher.update([b.to_ascii_lowercase()]);
        }
    } else {
        hasher.update(bytes);
    }
    let mut out = Zeroizing::new([0_u8; 32]);
    out.copy_from_slice(&hasher.finalize());
    out
}

const fn is_base58_byte(b: u8) -> bool {
    matches!(
        b,
        b'1'..=b'9'
            | b'A'..=b'H'
            | b'J'..=b'N'
            | b'P'..=b'Z'
            | b'a'..=b'k'
            | b'm'..=b'z'
    )
}

const fn is_bech32_lowercase_byte(b: u8) -> bool {
    matches!(
        b,
        b'0' | b'2'..=b'9'
            | b'a'
            | b'c'..=b'h'
            | b'j'..=b'n'
            | b'p'..=b'z'
    )
}

const fn asset_tag(asset: CryptoAssetKind) -> u8 {
    match asset {
        CryptoAssetKind::Bitcoin => 1,
        CryptoAssetKind::Ethereum => 2,
        CryptoAssetKind::Solana => 3,
        CryptoAssetKind::TronUsdt => 4,
        CryptoAssetKind::Monero => 5,
    }
}

const fn asset_display_name(asset: CryptoAssetKind) -> &'static str {
    match asset {
        CryptoAssetKind::Bitcoin => "Bitcoin",
        CryptoAssetKind::Ethereum => "Ethereum",
        CryptoAssetKind::Solana => "Solana",
        CryptoAssetKind::TronUsdt => "Tron / USDT",
        CryptoAssetKind::Monero => "Monero",
    }
}

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}
