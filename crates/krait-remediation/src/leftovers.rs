//! Clean Uninstaller orphaned app-leftover scanner and per-app footprint inspector.
//!
//! Safety guarantees:
//! - Strictly preview-only: never deletes, renames, or mutates any filesystem entry.
//! - Skips symlinks and Windows NTFS reparse points/junctions (`FILE_ATTRIBUTE_REPARSE_POINT`)
//!   at the `data_root` level, at the immediate child directory level, and inside bounded
//!   directory sizing.
//! - Enforces a strict case-insensitive denylist (`is_protected_leftover_name`) covering OS,
//!   system vendor, browser, Krait, and credential directories in BOTH `scan_orphaned_leftovers`
//!   and `inspect_app_footprint`.
//! - Every reported path passes [`validate_cleanable_path`] lexically and after canonicalization,
//!   and stays confined within its canonical `data_root`.
//! - Bounded directory sizing enforces `max_depth = 6` and `max_entries = 25_000` per candidate.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use krait_common::error::KraitResult;
use krait_common::i18n::LocalizedText;
use krait_common::models::StartupEntry;
use krait_common::privacy::{
    AppFootprintReport, InstalledAppInfo, LeftoverItem, LeftoverKind, LeftoverScanReport,
};
use krait_common::safety::validate_cleanable_path;

use crate::disk::{
    has_parent_traversal, has_protected_credential_segment, is_confined_to_root,
    is_symlink_or_reparse, normalize_lexical_path, path_starts_with_normalized,
};

/// Maximum nesting depth traversed beneath a candidate leftover directory when sizing.
const MAX_SIZE_DEPTH: usize = 6;

/// Maximum filesystem entries inspected per candidate leftover directory when sizing.
const MAX_SIZE_ENTRIES: usize = 25_000;

/// Minimum normalized length for exact non-generic (basename / bundle-segment / publisher) matching.
const MIN_STRONG_KEY_LEN: usize = 3;

/// Minimum normalized length for word-bounded prefix matching.
const MIN_PREFIX_KEY_LEN: usize = 5;

const PROTECTED_EXACT_NAMES: &[&str] = &[
    // OS, vendors, browsers, and Krait itself
    "microsoft",
    "windows",
    "windowsapps",
    "windows defender",
    "windows security",
    "microsoft edge",
    "microsoft-edge",
    "microsoftedge",
    "com.microsoft.edgemac",
    "edge",
    "apple",
    "safari",
    "google",
    "google chrome",
    "google-chrome",
    "google-chrome-beta",
    "google-chrome-unstable",
    "com.google.chrome",
    "chrome",
    "chromium",
    "mozilla",
    "mozilla firefox",
    "org.mozilla.firefox",
    "firefox",
    "brave",
    "brave-browser",
    "bravesoftware",
    "com.brave.browser",
    "krait",
    "kraitd",
    "nvidia",
    "nvidia corporation",
    "amd",
    "ati",
    "intel",
    "realtek",
    "qualcomm",
    "com.apple",
    "org.freedesktop",
    // Credentials, keys, certificates, and secret stores
    "ssh",
    ".ssh",
    "gnupg",
    ".gnupg",
    "gpg",
    "keyrings",
    "gnome-keyring",
    "kwalletd",
    "aws",
    ".aws",
    "azure",
    ".azure",
    "kube",
    ".kube",
    "credentials",
    "certificates",
    "systemcertificates",
    "protect",
    "identities",
    "pki",
    "cryptneturlcache",
    // System temp, crash dumps, packages, macOS/Windows OS app-data, and standard user folders
    "temp",
    "tmp",
    "packages",
    "crashdumps",
    "d3dscache",
    "elevateddiagnostics",
    "connecteddevicesplatform",
    "comms",
    "virtualstore",
    "low",
    "publishers",
    "byhost",
    "clouddocs",
    "addressbook",
    "dock",
    "crashreporter",
    "mobilesync",
    "fileprovider",
    "knowledge",
    "syncservices",
    ".globalpreferences",
    "mobilemeaccounts",
    "loginwindow",
    "pbs",
    "contextstoreagent",
    "systempreferences",
    "spotlight",
    "callhistorydb",
    "callhistorytransactions",
    "differentialprivacy",
    "facetime",
    "mail",
    "messages",
    "siri",
    "translation",
    "applications",
    "programs",
    "common",
    "common files",
    "desktop",
    "documents",
    "downloads",
    "pictures",
    "music",
    "videos",
    "favorites",
    "onedrive",
    "icloud",
    "application support",
    "caches",
    "preferences",
    "saved application state",
    "containers",
    "group containers",
    "launchagents",
    "launchdaemons",
    "logs",
    "library",
    // Linux / Freedesktop desktop & audio/graphics plumbing
    "systemd",
    "dbus",
    "dbus-1",
    "pulse",
    "pipewire",
    "wireplumber",
    "alsa",
    "fontconfig",
    "fonts",
    "gtk-2.0",
    "gtk-3.0",
    "gtk-4.0",
    "dconf",
    "gvfs",
    "gvfs-metadata",
    "gnome",
    "gnome-session",
    "gnome-shell",
    "kde",
    "kde.org",
    "plasma",
    "xfce4",
    "lxqt",
    "mate",
    "cinnamon",
    "wayland",
    "xorg",
    "x11",
    "mesa_shader_cache",
    "mesa_shader_cache_sf",
    "nvidia_shader_cache",
    "glcache",
    "vulkan",
    "flatpak",
    "snap",
    "trash",
    "autostart",
    "icons",
    "themes",
    "mime",
    "xdg-desktop-portal",
    "polkit-1",
    "ibus",
    "fcitx",
    "fcitx5",
    "gstreamer-1.0",
    "ca-certificates",
];

const PROTECTED_PREFIXES: &[&str] = &[
    ".globalpreferences",
    "com.apple.",
    "org.freedesktop.",
    "org.gnome.",
    "org.kde.",
    "com.krait.",
    "io.krait.",
    "com.google.chrome.",
    "org.mozilla.firefox.",
    "com.microsoft.edgemac.",
    "com.brave.browser.",
    "windows.",
    "microsoft.windows.",
];

const GENERIC_NON_UNIQUE_TOKENS: &[&str] = &[
    "app",
    "apps",
    "application",
    "applications",
    "bin",
    "sbin",
    "cache",
    "caches",
    "cfg",
    "client",
    "com",
    "common",
    "commonfiles",
    "config",
    "current",
    "data",
    "default",
    "desktop",
    "dev",
    "doc",
    "driver",
    "etc",
    "helper",
    "home",
    "lib",
    "local",
    "log",
    "logs",
    "net",
    "opt",
    "org",
    "program",
    "programfiles",
    "programfilesx86",
    "programs",
    "release",
    "roaming",
    "run",
    "runtime",
    "server",
    "service",
    "share",
    "src",
    "stable",
    "sys",
    "system",
    "system32",
    "temp",
    "tmp",
    "tool",
    "tools",
    "updater",
    "user",
    "users",
    "usr",
    "var",
    "windows",
];

const CORPORATE_SUFFIX_TOKENS: &[&str] = &[
    "inc",
    "incorporated",
    "llc",
    "ltd",
    "limited",
    "corp",
    "corporation",
    "co",
    "company",
    "gmbh",
    "ag",
    "sa",
    "sas",
    "bv",
    "nv",
    "sro",
    "pty",
    "plc",
    "ab",
    "oy",
    "as",
    "kk",
    "technologies",
    "technology",
    "software",
    "systems",
    "studios",
    "studio",
    "labs",
    "lab",
    "interactive",
    "entertainment",
    "foundation",
    "project",
    "group",
    "holdings",
    "international",
    "solutions",
    "services",
];

const VERSION_OR_ARCH_TOKENS: &[&str] = &[
    "x64", "x86", "amd64", "arm64", "aarch64", "win64", "win32", "64bit", "32bit", "64", "32",
    "beta", "alpha", "nightly", "canary", "preview", "rc", "lts", "ce", "ee",
];

/// Returns platform-default user application data roots inspected by the Clean Uninstaller.
///
/// - **Windows:** `%APPDATA%`, `%LOCALAPPDATA%`
/// - **macOS:** `~/Library/Application Support`, `~/Library/Caches`, `~/Library/Preferences`,
///   `~/Library/Saved Application State`
/// - **Linux / other Unix:** `$XDG_CONFIG_HOME` (`~/.config`), `$XDG_DATA_HOME` (`~/.local/share`),
///   `$XDG_CACHE_HOME` (`~/.cache`)
#[must_use]
pub fn default_app_data_roots() -> Vec<PathBuf> {
    let mut raw_roots = Vec::new();

    #[cfg(target_os = "windows")]
    {
        if let Some(roaming) = env_non_empty_path("APPDATA") {
            raw_roots.push(roaming);
        }
        if let Some(local) = env_non_empty_path("LOCALAPPDATA") {
            raw_roots.push(local);
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(home) = env_non_empty_path("HOME") {
            let library = home.join("Library");
            raw_roots.push(library.join("Application Support"));
            raw_roots.push(library.join("Caches"));
            raw_roots.push(library.join("Preferences"));
            raw_roots.push(library.join("Saved Application State"));
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let home = env_non_empty_path("HOME");
        if let Some(config) = env_non_empty_path("XDG_CONFIG_HOME")
            .or_else(|| home.as_ref().map(|h| h.join(".config")))
        {
            raw_roots.push(config);
        }
        if let Some(data) = env_non_empty_path("XDG_DATA_HOME")
            .or_else(|| home.as_ref().map(|h| h.join(".local").join("share")))
        {
            raw_roots.push(data);
        }
        if let Some(cache) =
            env_non_empty_path("XDG_CACHE_HOME").or_else(|| home.as_ref().map(|h| h.join(".cache")))
        {
            raw_roots.push(cache);
        }
    }

    let mut deduped = Vec::with_capacity(raw_roots.len());
    let mut seen = HashSet::new();
    for root in raw_roots {
        if root.as_os_str().is_empty() {
            continue;
        }
        let key = dedup_path_key(&root);
        if seen.insert(key) {
            deduped.push(root);
        }
    }
    deduped
}

/// Returns `true` when `name` matches Krait's strict case-insensitive denylist of OS,
/// vendor, browser, Krait, desktop-plumbing, or credential directories that must never be
/// flagged as orphaned leftovers or suggested for per-app deletion.
#[must_use]
pub fn is_protected_leftover_name(name: &str) -> bool {
    let normalized = name
        .trim()
        .trim_end_matches(['.', ' '])
        .to_ascii_lowercase();
    if normalized.is_empty() {
        return true;
    }
    if is_protected_normalized(&normalized) {
        return true;
    }
    let stripped = strip_known_app_suffixes(&normalized);
    stripped != normalized && is_protected_normalized(&stripped)
}

fn is_protected_normalized(normalized: &str) -> bool {
    if normalized.is_empty() {
        return true;
    }
    if PROTECTED_EXACT_NAMES.contains(&normalized) {
        return true;
    }
    PROTECTED_PREFIXES
        .iter()
        .any(|prefix| normalized.starts_with(prefix))
}

/// Scans immediate child directories under `data_roots` to identify preview-only orphaned
/// application data folders that do not match any currently installed app in `apps`.
///
/// Strictly preview-only: never deletes or modifies any files on disk.
pub fn scan_orphaned_leftovers(
    apps: &[InstalledAppInfo],
    data_roots: &[PathBuf],
    exclusions: &[PathBuf],
) -> KraitResult<LeftoverScanReport> {
    let matchers: Vec<AppMatcher> = apps.iter().map(AppMatcher::from_app).collect();
    let effective_exclusions = expand_exclusions(exclusions);

    let mut scanned_roots = Vec::new();
    let mut warnings = Vec::new();
    let mut warned_roots = HashSet::new();
    let mut seen_roots = HashSet::new();
    let mut seen_candidates = HashSet::new();
    let mut orphaned_items = Vec::new();

    for root in data_roots {
        let Some(canonical_root) =
            validate_and_open_root(root, &mut seen_roots, &mut warnings, &mut warned_roots)
        else {
            continue;
        };

        let entries = match fs::read_dir(root) {
            Ok(entries) => entries,
            Err(_) => {
                push_skipped_root_warning(root, &mut warnings, &mut warned_roots);
                continue;
            }
        };

        scanned_roots.push(root.clone());
        let allow_plist_files = is_preferences_root(&canonical_root);

        for entry_res in entries {
            let Ok(entry) = entry_res else {
                continue;
            };
            let Some(candidate) = validate_candidate(
                &entry.path(),
                &entry.file_name(),
                &canonical_root,
                &effective_exclusions,
                allow_plist_files,
                &mut seen_candidates,
            ) else {
                continue;
            };

            if matchers
                .iter()
                .any(|matcher| matcher.matches_dir_name(&candidate.name, true))
            {
                continue;
            }

            let size_bytes = candidate.measure_size();
            let id = make_item_id("leftover", &candidate.canonical);
            let summary = LocalizedText::new("leftovers.orphaned_summary")
                .with_param("name", &candidate.name)
                .with_param("size", format_bytes(size_bytes));

            orphaned_items.push(LeftoverItem {
                id,
                app_name: candidate.name,
                kind: LeftoverKind::OrphanedAppData,
                path: candidate.path,
                size_bytes,
                orphaned: true,
                summary,
            });
        }
    }

    sort_leftover_items(&mut orphaned_items);

    let total_orphaned_bytes = orphaned_items
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));

    Ok(LeftoverScanReport {
        installed_apps: apps.to_vec(),
        orphaned_items,
        total_orphaned_bytes,
        scanned_roots,
        warnings,
    })
}

/// Inspects `data_roots` and `startup_entries` to build a preview-only footprint of all
/// user app-data directories and startup items associated with `app`.
///
/// Strictly preview-only: never deletes or modifies any files on disk. Always excludes
/// protected OS/vendor/Krait/credential directories and anything rejected by
/// [`validate_cleanable_path`].
pub fn inspect_app_footprint(
    app: &InstalledAppInfo,
    data_roots: &[PathBuf],
    startup_entries: &[StartupEntry],
    exclusions: &[PathBuf],
) -> KraitResult<AppFootprintReport> {
    let matcher = AppMatcher::from_app(app);
    let effective_exclusions = expand_exclusions(exclusions);

    let mut warnings_sink = Vec::new();
    let mut warned_sink = HashSet::new();
    let mut seen_roots = HashSet::new();
    let mut seen_candidates = HashSet::new();
    let mut data_items = Vec::new();

    for root in data_roots {
        let Some(canonical_root) =
            validate_and_open_root(root, &mut seen_roots, &mut warnings_sink, &mut warned_sink)
        else {
            continue;
        };

        let Ok(entries) = fs::read_dir(root) else {
            continue;
        };

        let root_is_cache = is_cache_root(&canonical_root);
        let allow_plist_files = is_preferences_root(&canonical_root);

        for entry_res in entries {
            let Ok(entry) = entry_res else {
                continue;
            };
            let Some(candidate) = validate_candidate(
                &entry.path(),
                &entry.file_name(),
                &canonical_root,
                &effective_exclusions,
                allow_plist_files,
                &mut seen_candidates,
            ) else {
                continue;
            };

            if !matcher.matches_dir_name(&candidate.name, false) {
                continue;
            }

            let size_bytes = candidate.measure_size();
            let kind = classify_footprint_kind(root_is_cache, &candidate.name);
            let id = make_item_id("footprint", &candidate.canonical);
            let summary = LocalizedText::new("leftovers.footprint_item_summary")
                .with_param("app", &app.display_name)
                .with_param("size", format_bytes(size_bytes));

            data_items.push(LeftoverItem {
                id,
                app_name: app.display_name.clone(),
                kind,
                path: candidate.path,
                size_bytes,
                orphaned: false,
                summary,
            });
        }
    }

    sort_leftover_items(&mut data_items);

    let total_bytes = data_items
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));

    let mut seen_startup_ids = HashSet::new();
    let matched_startup_entries = startup_entries
        .iter()
        .filter(|entry| matcher.matches_startup_entry(entry))
        .filter(|entry| seen_startup_ids.insert(entry.id.clone()))
        .cloned()
        .collect();

    Ok(AppFootprintReport {
        app: app.clone(),
        data_items,
        startup_entries: matched_startup_entries,
        total_bytes,
    })
}

struct ValidatedCandidate {
    name: String,
    path: PathBuf,
    canonical: PathBuf,
    regular_file_size: Option<u64>,
}

impl ValidatedCandidate {
    fn measure_size(&self) -> u64 {
        match self.regular_file_size {
            Some(bytes) => bytes,
            None => measure_dir_size_bounded(&self.path, &self.canonical),
        }
    }
}

fn expand_exclusions(exclusions: &[PathBuf]) -> Vec<PathBuf> {
    let mut expanded = Vec::with_capacity(exclusions.len().saturating_mul(2));
    let mut seen = HashSet::new();
    for path in exclusions {
        if path.as_os_str().is_empty() {
            continue;
        }
        if seen.insert(dedup_path_key(path)) {
            expanded.push(path.clone());
        }
        if let Ok(canonical) = fs::canonicalize(path)
            && seen.insert(dedup_path_key(&canonical))
        {
            expanded.push(canonical);
        }
    }
    expanded
}

fn validate_and_open_root(
    root: &Path,
    seen_roots: &mut HashSet<String>,
    warnings: &mut Vec<LocalizedText>,
    warned_roots: &mut HashSet<String>,
) -> Option<PathBuf> {
    if root.as_os_str().is_empty() || has_parent_traversal(root) {
        return None;
    }

    let meta = match fs::symlink_metadata(root) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return None,
        Err(_) => {
            push_skipped_root_warning(root, warnings, warned_roots);
            return None;
        }
    };

    if is_symlink_or_reparse(&meta) || !meta.is_dir() {
        push_skipped_root_warning(root, warnings, warned_roots);
        return None;
    }

    let Ok(canonical_root) = fs::canonicalize(root) else {
        push_skipped_root_warning(root, warnings, warned_roots);
        return None;
    };

    let root_key = dedup_path_key(&canonical_root);
    if !seen_roots.insert(root_key) {
        return None;
    }

    Some(canonical_root)
}

fn validate_candidate(
    child_path: &Path,
    file_name: &std::ffi::OsStr,
    canonical_root: &Path,
    exclusions: &[PathBuf],
    allow_plist_files: bool,
    seen_candidates: &mut HashSet<String>,
) -> Option<ValidatedCandidate> {
    let entry_name = file_name.to_str()?.trim();
    if entry_name.is_empty() {
        return None;
    }

    if allow_plist_files && entry_name.starts_with('.') {
        return None;
    }

    if is_protected_leftover_name(entry_name) {
        return None;
    }

    if has_parent_traversal(child_path) || has_protected_credential_segment(child_path) {
        return None;
    }

    let meta = fs::symlink_metadata(child_path).ok()?;
    if is_symlink_or_reparse(&meta) {
        return None;
    }

    let regular_file_size = if meta.is_dir() {
        None
    } else if allow_plist_files && meta.is_file() && has_plist_extension(entry_name) {
        Some(meta.len())
    } else {
        return None;
    };

    if validate_cleanable_path(child_path, exclusions).is_err() {
        return None;
    }

    let canonical_child = fs::canonicalize(child_path).ok()?;
    if !canonical_child.starts_with(canonical_root) || canonical_child == canonical_root {
        return None;
    }

    if validate_cleanable_path(&canonical_child, exclusions).is_err() {
        return None;
    }

    let dedup_key = dedup_path_key(&canonical_child);
    if !seen_candidates.insert(dedup_key) {
        return None;
    }

    Some(ValidatedCandidate {
        name: entry_name.to_owned(),
        path: child_path.to_path_buf(),
        canonical: canonical_child,
        regular_file_size,
    })
}

fn measure_dir_size_bounded(root: &Path, canonical_root: &Path) -> u64 {
    let mut total_bytes: u64 = 0;
    let mut entries_visited: usize = 0;
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];

    while let Some((dir, depth)) = stack.pop() {
        if entries_visited >= MAX_SIZE_ENTRIES {
            break;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry_res in entries {
            entries_visited = entries_visited.saturating_add(1);
            if entries_visited > MAX_SIZE_ENTRIES {
                break;
            }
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
            if meta.is_file() {
                total_bytes = total_bytes.saturating_add(meta.len());
            } else if meta.is_dir()
                && depth < MAX_SIZE_DEPTH
                && is_confined_to_root(&path, canonical_root)
            {
                stack.push((path, depth + 1));
            }
        }
    }

    total_bytes
}

struct AppMatcher {
    display_compact: String,
    display_base_compact: String,
    display_tokens: Vec<String>,
    display_without_publisher: Option<String>,
    bundle_id_lower: Option<String>,
    bundle_id_compact: Option<String>,
    bundle_last_compact: Option<String>,
    install_basename_compact: Option<String>,
    specific_install_dir: Option<PathBuf>,
    publisher_keys: Vec<String>,
}

impl AppMatcher {
    fn from_app(app: &InstalledAppInfo) -> Self {
        let display_cleaned = strip_known_app_suffixes(&app.display_name);
        let display_compact = normalize_compact(&display_cleaned);
        let display_tokens = strip_trailing_version_arch(&tokenize_alnum(&display_cleaned));
        let display_base_compact = display_tokens.concat();

        let (publisher_keys, publisher_base_tokens) = match app.publisher.as_deref() {
            Some(pub_raw) => extract_publisher_keys(pub_raw),
            None => (Vec::new(), Vec::new()),
        };

        let display_without_publisher = if !publisher_base_tokens.is_empty()
            && display_tokens.len() > publisher_base_tokens.len()
            && display_tokens.starts_with(&publisher_base_tokens)
        {
            let remainder = display_tokens
                .get(publisher_base_tokens.len()..)
                .map(|slice| slice.concat())
                .unwrap_or_default();
            if remainder.len() >= MIN_PREFIX_KEY_LEN && !is_generic_token(&remainder) {
                Some(remainder)
            } else {
                None
            }
        } else {
            None
        };

        let bundle_id_lower = app
            .bundle_id
            .as_deref()
            .map(|b| strip_known_app_suffixes(b).to_ascii_lowercase())
            .filter(|b| b.len() >= MIN_STRONG_KEY_LEN);
        let bundle_id_compact = bundle_id_lower
            .as_deref()
            .map(normalize_compact)
            .filter(|s| s.len() >= MIN_STRONG_KEY_LEN);
        let bundle_last_compact = bundle_id_lower
            .as_deref()
            .and_then(|b| b.rsplit('.').next())
            .map(normalize_compact)
            .filter(|seg| seg.len() >= MIN_STRONG_KEY_LEN && !is_generic_token(seg));

        let (install_basename_compact, specific_install_dir) =
            extract_install_location_keys(app.install_location.as_deref());

        Self {
            display_compact,
            display_base_compact,
            display_tokens,
            display_without_publisher,
            bundle_id_lower,
            bundle_id_compact,
            bundle_last_compact,
            install_basename_compact,
            specific_install_dir,
            publisher_keys,
        }
    }

    fn matches_dir_name(&self, dir_name: &str, broad_orphan_protection: bool) -> bool {
        let dir_cleaned = strip_known_app_suffixes(dir_name);
        let dir_lower = dir_cleaned.to_ascii_lowercase();
        let dir_compact = normalize_compact(&dir_lower);
        if dir_compact.is_empty() {
            return false;
        }
        let dir_tokens = tokenize_alnum(&dir_lower);

        // 1. Bundle ID exact, reverse-DNS child prefix, or final segment match.
        if let Some(bundle_lower) = self.bundle_id_lower.as_deref() {
            if dir_lower == bundle_lower {
                return true;
            }
            if dir_lower
                .strip_prefix(bundle_lower)
                .is_some_and(|rest| rest.starts_with('.'))
            {
                return true;
            }
        }
        if let Some(bundle_compact) = self.bundle_id_compact.as_deref()
            && dir_compact == bundle_compact
        {
            return true;
        }
        if let Some(bundle_last) = self.bundle_last_compact.as_deref()
            && dir_compact == bundle_last
        {
            return true;
        }

        // 2. Display name exact match (normalized compact or version-stripped base).
        if !self.display_compact.is_empty() && dir_compact == self.display_compact {
            return true;
        }
        if self.display_base_compact.len() >= MIN_STRONG_KEY_LEN
            && !is_generic_token(&self.display_base_compact)
            && dir_compact == self.display_base_compact
        {
            return true;
        }
        if let Some(stripped) = self.display_without_publisher.as_deref()
            && dir_compact == stripped
        {
            return true;
        }

        // 3. Word-boundary prefix match on display name (ONLY in scan_orphaned_leftovers so
        //    inspect_app_footprint never suggests deleting sibling editions like "FocusWriter Pro"
        //    or other major versions like "Python 3.12").
        if broad_orphan_protection && self.display_base_compact.len() >= MIN_PREFIX_KEY_LEN {
            if !self.display_tokens.is_empty()
                && dir_tokens.len() > self.display_tokens.len()
                && dir_tokens.starts_with(&self.display_tokens)
            {
                return true;
            }
            if dir_tokens
                .first()
                .is_some_and(|first| first == &self.display_base_compact)
            {
                return true;
            }
        }

        // 4. Install-location basename exact match.
        if let Some(install_base) = self.install_basename_compact.as_deref()
            && dir_compact == install_base
        {
            return true;
        }

        // 5. Publisher match (ONLY in scan_orphaned_leftovers to avoid false-positive orphans).
        if broad_orphan_protection {
            for pub_key in &self.publisher_keys {
                if dir_compact == *pub_key {
                    return true;
                }
                if pub_key.len() >= MIN_PREFIX_KEY_LEN
                    && dir_tokens.first().is_some_and(|first| first == pub_key)
                {
                    return true;
                }
            }
        }

        false
    }

    fn matches_strong_token(&self, token_compact: &str) -> bool {
        if token_compact.len() < MIN_STRONG_KEY_LEN || is_generic_token(token_compact) {
            return false;
        }
        if token_compact == self.display_compact || token_compact == self.display_base_compact {
            return true;
        }
        if self
            .display_without_publisher
            .as_deref()
            .is_some_and(|stripped| token_compact == stripped)
        {
            return true;
        }
        if self
            .bundle_last_compact
            .as_deref()
            .is_some_and(|seg| token_compact == seg)
        {
            return true;
        }
        self.install_basename_compact
            .as_deref()
            .is_some_and(|base| token_compact == base)
    }

    fn matches_startup_entry(&self, entry: &StartupEntry) -> bool {
        if self.matches_dir_name(&entry.name, false) {
            return true;
        }

        if let Some(exe_path) = entry.executable_path.as_deref() {
            if let Some(install_dir) = self.specific_install_dir.as_deref() {
                let norm_exe = normalize_lexical_path(exe_path);
                if path_starts_with_normalized(&norm_exe, install_dir) {
                    return true;
                }
            }

            if let Some(stem) = cross_platform_file_stem(exe_path) {
                let stem_compact = normalize_compact(stem);
                if self.matches_strong_token(&stem_compact) {
                    return true;
                }
            }

            if let Some(parent_name) = cross_platform_parent_name(exe_path)
                && !is_protected_leftover_name(parent_name)
                && self.matches_dir_name(parent_name, false)
            {
                return true;
            }
        }

        if !is_windows_registry_location(&entry.source_location)
            && let Some(source_stem) = cross_platform_file_stem(Path::new(&entry.source_location))
            && !is_protected_leftover_name(source_stem)
            && self.matches_dir_name(source_stem, false)
        {
            return true;
        }

        if let Some(bundle_lower) = self.bundle_id_lower.as_deref()
            && bundle_lower.len() >= MIN_PREFIX_KEY_LEN
            && contains_bounded_case_insensitive(&entry.command, bundle_lower)
        {
            return true;
        }

        if let Some(install_dir) = self.specific_install_dir.as_deref() {
            let install_str = install_dir.to_string_lossy();
            if install_str.len() >= MIN_PREFIX_KEY_LEN {
                let (cmd_norm, needle_norm) = if cfg!(windows) {
                    (
                        entry.command.replace('/', "\\").to_ascii_lowercase(),
                        install_str.replace('/', "\\").to_ascii_lowercase(),
                    )
                } else {
                    (entry.command.clone(), install_str.into_owned())
                };
                if contains_path_bounded(&cmd_norm, &needle_norm) {
                    return true;
                }
            }
        }

        false
    }
}

fn extract_install_location_keys(
    install_location: Option<&Path>,
) -> (Option<String>, Option<PathBuf>) {
    let Some(loc) = install_location else {
        return (None, None);
    };
    if loc.as_os_str().is_empty() {
        return (None, None);
    }

    let normalized = normalize_lexical_path(loc);
    let raw_loc_str = loc.to_string_lossy();
    let raw_name = cross_platform_basename(&raw_loc_str).unwrap_or("");
    let cleaned_name = strip_known_app_suffixes(raw_name);
    let basename_compact = normalize_compact(&cleaned_name);

    let usable_basename = if basename_compact.len() >= MIN_STRONG_KEY_LEN
        && !is_protected_leftover_name(&cleaned_name)
        && !is_generic_token(&basename_compact)
    {
        Some(basename_compact)
    } else {
        None
    };

    // Only treat install_location as a specific containment prefix if it has a non-generic
    // leaf name and at least 2 path segments below root (avoids matching C:\Program Files).
    let depth_count = count_cross_platform_segments(&raw_loc_str);
    let specific_dir = if usable_basename.is_some() && depth_count >= 2 {
        Some(normalized)
    } else {
        None
    };

    (usable_basename, specific_dir)
}

fn extract_publisher_keys(publisher: &str) -> (Vec<String>, Vec<String>) {
    // Remove dotted legal entity suffixes like "s.r.o.", "l.l.c.", "k.k.", "b.v.", "n.v."
    // before tokenizing so they do not break into single-letter tokens.
    let mut cleaned = publisher.trim().to_ascii_lowercase();
    for dotted in [
        " s.r.o.",
        " s.r.o",
        " l.l.c.",
        " l.l.c",
        " k.k.",
        " k.k",
        " b.v.",
        " b.v",
        " n.v.",
        " n.v",
        " a.s.",
        " a.s",
        " p.l.c.",
        " p.l.c",
        " s.a.",
        " s.a",
        " co., ltd.",
        " co., ltd",
    ] {
        if let Some(stripped) = cleaned.strip_suffix(dotted) {
            cleaned = stripped.trim().to_owned();
        }
    }

    let full_compact = normalize_compact(&cleaned);
    let mut tokens = tokenize_alnum(&cleaned);
    while tokens.len() > 1
        && tokens
            .last()
            .is_some_and(|tok| CORPORATE_SUFFIX_TOKENS.contains(&tok.as_str()))
    {
        tokens.pop();
    }
    let stripped_compact = tokens.concat();

    let mut keys = Vec::new();
    for candidate in [full_compact, stripped_compact] {
        if candidate.len() >= MIN_STRONG_KEY_LEN
            && !is_generic_token(&candidate)
            && !is_protected_leftover_name(&candidate)
            && !keys.contains(&candidate)
        {
            keys.push(candidate);
        }
    }

    (keys, tokens)
}

fn strip_known_app_suffixes(raw: &str) -> String {
    let mut current = raw.trim().to_owned();
    loop {
        let lower = current.to_ascii_lowercase();
        let mut stripped_any = false;
        for suffix in [".savedstate", ".app", ".plist"] {
            if lower.ends_with(suffix) && current.len() > suffix.len() {
                let new_len = current.len() - suffix.len();
                if let Some(head) = current.get(..new_len) {
                    current = head.trim().to_owned();
                    stripped_any = true;
                    break;
                }
            }
        }
        if !stripped_any {
            break;
        }
    }
    current
}

fn strip_trailing_version_arch(tokens: &[String]) -> Vec<String> {
    let mut result = tokens.to_vec();
    while result.len() > 1 {
        let is_trailing_noise = result
            .last()
            .is_some_and(|tok| is_version_or_arch_token(tok));
        if is_trailing_noise {
            result.pop();
        } else {
            break;
        }
    }
    result
}

fn is_version_or_arch_token(token: &str) -> bool {
    if VERSION_OR_ARCH_TOKENS.contains(&token) {
        return true;
    }
    if token.chars().all(|c| c.is_ascii_digit()) {
        return true;
    }
    token
        .strip_prefix('v')
        .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()))
}

fn tokenize_alnum(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    for ch in input.chars() {
        if ch.is_alphanumeric() {
            for lc in ch.to_lowercase() {
                current.push(lc);
            }
        } else if !current.is_empty() {
            tokens.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn normalize_compact(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if ch.is_alphanumeric() {
            for lc in ch.to_lowercase() {
                out.push(lc);
            }
        }
    }
    out
}

fn is_generic_token(token: &str) -> bool {
    GENERIC_NON_UNIQUE_TOKENS.contains(&token)
}

fn contains_bounded_case_insensitive(haystack: &str, needle_lower: &str) -> bool {
    let hay_lower = haystack.to_ascii_lowercase();
    let bytes = hay_lower.as_bytes();
    let needle_len = needle_lower.len();
    let mut search_start = 0;

    while let Some(rel_idx) = hay_lower
        .get(search_start..)
        .and_then(|s| s.find(needle_lower))
    {
        let start = search_start + rel_idx;
        let end = start + needle_len;

        let before_ok = start == 0
            || bytes
                .get(start.saturating_sub(1))
                .is_none_or(|b| !b.is_ascii_alphanumeric());
        let after_ok = bytes.get(end).is_none_or(|b| !b.is_ascii_alphanumeric());

        if before_ok && after_ok {
            return true;
        }
        let step = hay_lower
            .get(start..)
            .and_then(|s| s.chars().next())
            .map_or(1, char::len_utf8);
        search_start = start.saturating_add(step);
    }
    false
}

fn contains_path_bounded(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let bytes = haystack.as_bytes();
    let needle_len = needle.len();
    let mut search_start = 0;

    while let Some(rel_idx) = haystack.get(search_start..).and_then(|s| s.find(needle)) {
        let start = search_start + rel_idx;
        let end = start + needle_len;

        let before_ok = start == 0
            || bytes
                .get(start.saturating_sub(1))
                .is_none_or(|b| matches!(b, b' ' | b'\t' | b'"' | b'\'' | b'=' | b'('));
        let after_ok = bytes
            .get(end)
            .is_none_or(|b| matches!(b, b'\\' | b'/' | b' ' | b'\t' | b'"' | b'\'' | b')'));

        if before_ok && after_ok {
            return true;
        }
        let step = haystack
            .get(start..)
            .and_then(|s| s.chars().next())
            .map_or(1, char::len_utf8);
        search_start = start.saturating_add(step);
    }
    false
}

fn is_windows_registry_location(location: &str) -> bool {
    const REGISTRY_PREFIXES: &[&str] = &[
        r"hkcu\",
        "hkcu/",
        r"hklm\",
        "hklm/",
        r"hkey_current_user\",
        "hkey_current_user/",
        r"hkey_local_machine\",
        "hkey_local_machine/",
    ];
    let trimmed = location.trim_start();
    REGISTRY_PREFIXES.iter().any(|prefix| {
        trimmed
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
    })
}

fn cross_platform_basename(raw: &str) -> Option<&str> {
    raw.rsplit(['/', '\\'])
        .find(|seg| !seg.is_empty())
        .filter(|seg| !is_drive_prefix_only(seg))
}

fn cross_platform_file_stem(path: &Path) -> Option<&str> {
    let raw = path.to_str()?;
    let base = cross_platform_basename(raw)?;
    match base.rsplit_once('.') {
        Some((stem, _)) if !stem.is_empty() => Some(stem),
        _ => Some(base),
    }
}

fn cross_platform_parent_name(path: &Path) -> Option<&str> {
    let raw = path.to_str()?;
    let mut iter = raw.rsplit(['/', '\\']).filter(|seg| !seg.is_empty());
    let _leaf = iter.next()?;
    iter.next().filter(|seg| !is_drive_prefix_only(seg))
}

fn count_cross_platform_segments(raw: &str) -> usize {
    raw.split(['/', '\\'])
        .filter(|seg| !seg.is_empty() && *seg != "." && !is_drive_prefix_only(seg))
        .count()
}

fn is_drive_prefix_only(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    bytes.len() == 2
        && bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(1) == Some(&b':')
}

fn is_cache_root(root: &Path) -> bool {
    root.file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|name| {
            let lower = name.trim().to_ascii_lowercase();
            matches!(lower.as_str(), "cache" | "caches" | ".cache")
        })
}

fn is_preferences_root(root: &Path) -> bool {
    root.file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|name| name.trim().eq_ignore_ascii_case("preferences"))
}

fn has_plist_extension(entry_name: &str) -> bool {
    let lower = entry_name.trim().to_ascii_lowercase();
    lower.len() > ".plist".len() && lower.ends_with(".plist")
}

fn classify_footprint_kind(root_is_cache: bool, dir_name: &str) -> LeftoverKind {
    if root_is_cache {
        return LeftoverKind::AppCache;
    }
    let lower = dir_name.trim().to_ascii_lowercase();
    if lower.ends_with("cache") || lower.ends_with("caches") {
        LeftoverKind::AppCache
    } else {
        LeftoverKind::AppConfig
    }
}

fn make_item_id(prefix: &str, canonical_path: &Path) -> String {
    let key = dedup_path_key(canonical_path);
    let hex = blake3::hash(key.as_bytes()).to_hex();
    let short = hex.as_str().get(..16).unwrap_or(hex.as_str());
    format!("{prefix}-{short}")
}

fn dedup_path_key(path: &Path) -> String {
    let raw = path.to_string_lossy();
    if cfg!(windows) {
        raw.strip_prefix(r"\\?\")
            .unwrap_or(&raw)
            .replace('/', "\\")
            .to_ascii_lowercase()
    } else {
        raw.into_owned()
    }
}

fn push_skipped_root_warning(
    root: &Path,
    warnings: &mut Vec<LocalizedText>,
    warned_roots: &mut HashSet<String>,
) {
    let key = dedup_path_key(root);
    if warned_roots.insert(key) {
        warnings.push(
            LocalizedText::new("leftovers.warning_skipped_root")
                .with_param("path", root.to_string_lossy()),
        );
    }
}

fn sort_leftover_items(items: &mut [LeftoverItem]) {
    items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| {
                a.app_name
                    .to_ascii_lowercase()
                    .cmp(&b.app_name.to_ascii_lowercase())
            })
            .then_with(|| a.path.cmp(&b.path))
    });
}

fn env_non_empty_path(var: &str) -> Option<PathBuf> {
    let val = std::env::var_os(var)?;
    if val.is_empty() {
        return None;
    }
    Some(PathBuf::from(val))
}

fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    const TIB: f64 = GIB * 1024.0;

    let value = bytes as f64;
    if value >= TIB {
        format!("{:.2} TiB", value / TIB)
    } else if value >= GIB {
        format!("{:.2} GiB", value / GIB)
    } else if value >= MIB {
        format!("{:.2} MiB", value / MIB)
    } else if value >= KIB {
        format!("{:.1} KiB", value / KIB)
    } else {
        format!("{bytes} B")
    }
}
