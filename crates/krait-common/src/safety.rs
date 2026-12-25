//! Built-in safety validation for cleanable paths and controllable processes.

use std::path::{Path, PathBuf};

use crate::error::{KraitError, KraitResult};
use crate::i18n::LocalizedText;

const PROTECTED_WINDOWS_ROOTS: &[&[&str]] = &[
    &["windows"],
    &["program files"],
    &["program files (x86)"],
    &["programdata", "microsoft"],
];

const PROTECTED_UNIX_FIRST_SEGMENTS: &[&str] = &[
    "system",
    "library",
    "usr",
    "bin",
    "sbin",
    "etc",
    "var",
    "boot",
    "dev",
    "proc",
    "sys",
    "applications",
];

const PROTECTED_CREDENTIAL_SEGMENTS: &[&str] = &[".ssh", ".gnupg", ".aws"];

const PROTECTED_PIDS: &[u32] = &[0, 1, 4];

const PROTECTED_PROCESS_NAMES: &[&str] = &[
    "system",
    "idle",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "winlogon.exe",
    "svchost.exe",
    "launchd",
    "kernel_task",
    "windowserver",
    "systemd",
    "init",
];

#[derive(Debug, Clone, PartialEq, Eq)]
enum PathStyle {
    WindowsDrive(u8),
    WindowsUnc,
    UnixAbsolute,
    Relative,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NormalizedPath {
    style: PathStyle,
    components: Vec<String>,
}

impl NormalizedPath {
    fn is_case_insensitive(&self) -> bool {
        matches!(
            self.style,
            PathStyle::WindowsDrive(_) | PathStyle::WindowsUnc
        )
    }

    fn to_path_buf(&self) -> PathBuf {
        match self.style {
            PathStyle::WindowsDrive(drive) => {
                let letter = drive as char;
                if self.components.is_empty() {
                    PathBuf::from(format!("{letter}:\\"))
                } else {
                    PathBuf::from(format!("{letter}:\\{}", self.components.join("\\")))
                }
            }
            PathStyle::WindowsUnc => PathBuf::from(format!("\\\\{}", self.components.join("\\"))),
            PathStyle::UnixAbsolute => {
                if self.components.is_empty() {
                    PathBuf::from("/")
                } else {
                    PathBuf::from(format!("/{}", self.components.join("/")))
                }
            }
            PathStyle::Relative => PathBuf::from(self.components.join("/")),
        }
    }

    fn starts_with(&self, prefix: &Self) -> bool {
        if self.style != prefix.style {
            return false;
        }
        if prefix.components.len() > self.components.len() {
            return false;
        }
        let case_insensitive = self.is_case_insensitive();
        prefix
            .components
            .iter()
            .zip(self.components.iter())
            .all(|(p, t)| {
                if case_insensitive {
                    normalize_win_component(p) == normalize_win_component(t)
                } else {
                    p == t
                }
            })
    }
}

fn safety_error(key: &str, path_or_name: &str) -> KraitError {
    KraitError::SafetyViolation {
        reason: LocalizedText::new(key).with_param("target", path_or_name),
    }
}

fn normalize_win_component(segment: &str) -> String {
    segment.trim_end_matches(['.', ' ']).to_ascii_lowercase()
}

fn is_drive_letter_root(s: &str) -> bool {
    let bytes = s.as_bytes();
    matches!(
        (bytes.first(), bytes.get(1), bytes.get(2)),
        (Some(drive), Some(b':'), Some(b'\\' | b'/')) if drive.is_ascii_alphabetic()
    )
}

fn is_separator(b: u8) -> bool {
    b == b'\\' || b == b'/'
}

fn strip_windows_extended_prefix(raw: &str) -> Result<&str, &'static str> {
    let bytes = raw.as_bytes();
    let (Some(&b0), Some(&b1), Some(&b2), Some(&b3)) =
        (bytes.first(), bytes.get(1), bytes.get(2), bytes.get(3))
    else {
        return Ok(raw);
    };

    if is_separator(b0) && is_separator(b1) && is_separator(b3) {
        if b2 == b'.' {
            return Err("safety.protected_path");
        }
        if b2 == b'?' {
            let rest = raw.get(4..).unwrap_or("");
            if is_drive_letter_root(rest) {
                return Ok(rest);
            }
            return Err("safety.protected_path");
        }
    }
    Ok(raw)
}

fn parse_normalized_path(raw: &str) -> KraitResult<NormalizedPath> {
    if raw.trim().is_empty() || raw.contains('\0') {
        return Err(safety_error("safety.invalid_path", raw));
    }

    let stripped = strip_windows_extended_prefix(raw).map_err(|key| safety_error(key, raw))?;
    let bytes = stripped.as_bytes();

    let (style, remainder) = if let (Some(&first), Some(&b':'), Some(&sep)) =
        (bytes.first(), bytes.get(1), bytes.get(2))
        && first.is_ascii_alphabetic()
    {
        let drive = first.to_ascii_uppercase();
        match sep {
            b'\\' | b'/' => (
                PathStyle::WindowsDrive(drive),
                stripped.get(3..).unwrap_or(""),
            ),
            _ => return Err(safety_error("safety.path_traversal", raw)),
        }
    } else if bytes.len() == 2
        && bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(1) == Some(&b':')
    {
        return Err(safety_error("safety.path_traversal", raw));
    } else if matches!(
        (bytes.first(), bytes.get(1)),
        (Some(&a), Some(&b)) if is_separator(a) && is_separator(b)
    ) {
        (PathStyle::WindowsUnc, stripped.get(2..).unwrap_or(""))
    } else if stripped.starts_with('/') {
        (PathStyle::UnixAbsolute, stripped.get(1..).unwrap_or(""))
    } else if stripped.starts_with('\\') {
        return Err(safety_error("safety.path_traversal", raw));
    } else {
        (PathStyle::Relative, stripped)
    };

    let is_absolute = !matches!(style, PathStyle::Relative);
    let mut components = Vec::new();
    for segment in remainder.split(['/', '\\']) {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            if !is_absolute || components.pop().is_none() {
                return Err(safety_error("safety.path_traversal", raw));
            }
            continue;
        }
        components.push(segment.to_string());
    }

    if matches!(style, PathStyle::Relative) && components.is_empty() {
        return Err(safety_error("safety.invalid_path", raw));
    }

    Ok(NormalizedPath { style, components })
}

fn is_protected_system_path(norm: &NormalizedPath) -> Option<&'static str> {
    if norm.components.iter().any(|segment| {
        let lower = normalize_win_component(segment);
        PROTECTED_CREDENTIAL_SEGMENTS.contains(&lower.as_str())
    }) {
        return Some("safety.protected_credential_path");
    }

    match norm.style {
        PathStyle::WindowsDrive(_) => {
            if norm.components.is_empty() {
                return Some("safety.protected_path");
            }
            let normalized: Vec<String> = norm
                .components
                .iter()
                .map(|c| normalize_win_component(c))
                .collect();
            for root in PROTECTED_WINDOWS_ROOTS {
                if normalized.len() >= root.len()
                    && root
                        .iter()
                        .zip(normalized.iter())
                        .all(|(expected, actual)| actual == *expected)
                {
                    return Some("safety.protected_path");
                }
            }
            None
        }
        PathStyle::WindowsUnc => Some("safety.protected_path"),
        PathStyle::UnixAbsolute => {
            let Some(first) = norm.components.first() else {
                return Some("safety.protected_path");
            };
            let first_lower = first.to_ascii_lowercase();
            if PROTECTED_UNIX_FIRST_SEGMENTS.contains(&first_lower.as_str()) {
                return Some("safety.protected_path");
            }
            if first_lower == "private"
                && let Some(second) = norm.components.get(1)
            {
                let second_lower = second.to_ascii_lowercase();
                if second_lower == "etc" || second_lower == "var" {
                    return Some("safety.protected_path");
                }
            }
            None
        }
        PathStyle::Relative => None,
    }
}

/// Lexically normalizes `path` and rejects protected OS roots, credential directories,
/// traversal escaping above root or from relative bases, and entries inside `protected_extra`.
///
/// This function is intentionally pure lexical so cross-platform OS rules are enforced
/// consistently without relying on host filesystem layout. Callers performing live filesystem
/// operations should additionally check symlinks before removing entries.
///
/// # Errors
///
/// Returns [`KraitError::SafetyViolation`] if `path` or any `protected_extra` entry is empty,
/// contains null bytes or ambiguous traversal, targets a protected OS or credential location,
/// or resolves inside `protected_extra`.
pub fn validate_cleanable_path(path: &Path, protected_extra: &[PathBuf]) -> KraitResult<PathBuf> {
    let raw = path
        .to_str()
        .ok_or_else(|| safety_error("safety.invalid_path", &path.to_string_lossy()))?;
    let normalized = parse_normalized_path(raw)?;

    if let Some(reason_key) = is_protected_system_path(&normalized) {
        return Err(safety_error(reason_key, raw));
    }

    for extra in protected_extra {
        let extra_raw = extra
            .to_str()
            .ok_or_else(|| safety_error("safety.invalid_path", &extra.to_string_lossy()))?;
        let extra_norm = parse_normalized_path(extra_raw)?;
        if normalized.starts_with(&extra_norm) {
            return Err(safety_error("safety.protected_path", raw));
        }
    }

    Ok(normalized.to_path_buf())
}

/// Validates that a process may be frozen, throttled, or terminated.
///
/// Rejects critical OS PIDs (`0`, `1`, `4`) and exact case-insensitive critical OS process names.
///
/// # Errors
///
/// Returns [`KraitError::SafetyViolation`] when `(pid, name)` identifies a protected OS process.
pub fn validate_controllable_process(pid: u32, name: &str) -> KraitResult<()> {
    let trimmed = name.trim();
    let basename = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase();

    if PROTECTED_PIDS.contains(&pid) || PROTECTED_PROCESS_NAMES.contains(&basename.as_str()) {
        return Err(KraitError::SafetyViolation {
            reason: LocalizedText::new("safety.protected_process")
                .with_param("pid", pid.to_string())
                .with_param("name", trimmed),
        });
    }

    Ok(())
}
