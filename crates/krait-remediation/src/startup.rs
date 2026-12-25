//! Reversible startup entry auditor with OS cryptographic signature verification.

use std::path::{Path, PathBuf};

use krait_common::elevation::{
    ElevatedRequest, ElevatedResponse, extract_startup_folder_new_path, map_elevated_error,
};
use krait_common::error::{KraitError, KraitResult};
use krait_common::models::{StartupEntry, StartupImpact, StartupOrigin, StartupScope};
use krait_common::security::SignatureStatus;
use krait_common::store::LocalStore;
use krait_platform::parsers::{classify_startup_origin, extract_executable_path};
use krait_platform::traits::{ElevationLauncher, SignatureBackend, StartupBackend};

/// Audits and reversibly toggles cross-platform startup entries.
#[derive(Debug, Clone, Default)]
pub struct StartupAuditor;

impl StartupAuditor {
    /// Creates a new [`StartupAuditor`].
    #[must_use]
    pub fn new() -> Self {
        Self
    }

    /// Lists startup entries with real OS signature verification via `sigs`, classified origin,
    /// estimated impact, and deterministic `(scope, name, id)` sorting.
    ///
    /// # Errors
    ///
    /// Propagates errors returned by [`StartupBackend::list_startup_entries`].
    pub fn audit(
        &self,
        backend: &dyn StartupBackend,
        sigs: &dyn SignatureBackend,
    ) -> KraitResult<Vec<StartupEntry>> {
        let mut entries = backend.list_startup_entries()?;
        for entry in &mut entries {
            normalize_and_verify_entry(entry, sigs);
        }
        entries.sort_by(|a, b| {
            scope_rank(a.scope)
                .cmp(&scope_rank(b.scope))
                .then_with(|| {
                    a.name
                        .to_ascii_lowercase()
                        .cmp(&b.name.to_ascii_lowercase())
                })
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(entries)
    }

    /// Enables or disables a startup entry reversibly using `store` for undo metadata and
    /// re-verifies the returned entry's signature locally via `sigs`.
    ///
    /// On disable (`enabled == false`), saves the returned undo payload via
    /// [`LocalStore::save_startup_undo`]. On re-enable (`enabled == true`), consumes the
    /// stored payload via [`LocalStore::take_startup_undo`].
    ///
    /// # Errors
    ///
    /// Returns [`KraitError::ElevationRequired`] when elevation is required and `elev` is `None`,
    /// or propagates backend, elevation, and SQLite store errors.
    pub fn toggle(
        &self,
        backend: &dyn StartupBackend,
        sigs: &dyn SignatureBackend,
        elev: Option<&dyn ElevationLauncher>,
        store: &LocalStore,
        entry: &StartupEntry,
        enabled: bool,
    ) -> KraitResult<StartupEntry> {
        let (mut updated, undo_payload) = match backend.set_startup_enabled(entry, enabled) {
            Ok(payload) => {
                let mut next = entry.clone();
                next.enabled = enabled;
                if next.source_kind == "startup_folder"
                    && let Some(new_path) = extract_startup_folder_new_path(&payload)
                {
                    next.source_location = new_path;
                }
                (next, payload)
            }
            Err(KraitError::ElevationRequired { action }) => {
                let Some(launcher) = elev else {
                    return Err(KraitError::ElevationRequired { action });
                };
                match launcher.run_elevated(&ElevatedRequest::SetStartupEnabled {
                    entry: entry.clone(),
                    enabled,
                })? {
                    ElevatedResponse::StartupUpdated {
                        entry: mut updated_entry,
                        undo_payload,
                    } => {
                        if updated_entry.source_kind == "startup_folder"
                            && let Some(new_path) = extract_startup_folder_new_path(&undo_payload)
                        {
                            updated_entry.source_location = new_path;
                        }
                        (updated_entry, undo_payload)
                    }
                    ElevatedResponse::Error { code, message } => {
                        return Err(map_elevated_error(&code, message));
                    }
                    other => {
                        return Err(KraitError::InvalidInput(format!(
                            "unexpected elevated response to SetStartupEnabled: {other:?}"
                        )));
                    }
                }
            }
            Err(err) => return Err(err),
        };

        normalize_and_verify_entry(&mut updated, sigs);

        if enabled {
            let _ = store.take_startup_undo(&updated.id)?;
        } else {
            store.save_startup_undo(&updated.id, &undo_payload)?;
        }

        Ok(updated)
    }
}

fn normalize_and_verify_entry(entry: &mut StartupEntry, sigs: &dyn SignatureBackend) {
    entry.verified_signature = false;
    entry.signature_status = SignatureStatus::Unknown;
    entry.impact_is_estimate = true;

    if entry.executable_path.is_none() && !entry.command.trim().is_empty() {
        entry.executable_path = extract_executable_path(&entry.command);
    }

    if entry.origin == StartupOrigin::Unknown {
        entry.origin = classify_origin_with_env_fallback(entry.executable_path.as_deref());
    }

    entry.impact = estimate_startup_impact(entry.origin);

    if let Some(resolved_exe) = entry
        .executable_path
        .as_deref()
        .and_then(resolve_existing_target)
    {
        entry.signature_status = sigs
            .verify_file_signature(&resolved_exe)
            .unwrap_or(SignatureStatus::Unknown);
        entry.verified_signature =
            matches!(entry.signature_status, SignatureStatus::Verified { .. });
    }
}

fn resolve_existing_target(exe_path: &Path) -> Option<PathBuf> {
    if is_verifiable_target(exe_path) {
        return Some(exe_path.to_path_buf());
    }
    let raw = exe_path.to_str()?;
    let expanded = expand_percent_env_vars(raw)?;
    let candidate = PathBuf::from(expanded);
    is_verifiable_target(&candidate).then_some(candidate)
}

fn is_verifiable_target(path: &Path) -> bool {
    if path.is_file() {
        return true;
    }
    cfg!(target_os = "macos")
        && path.is_dir()
        && path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("app"))
}

fn expand_percent_env_vars(input: &str) -> Option<String> {
    if !input.contains('%') {
        return None;
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    let mut replaced = false;

    while let Some(start) = rest.find('%') {
        out.push_str(rest.get(..start)?);
        let after_start = rest.get(start + 1..)?;
        let Some(end) = after_start.find('%') else {
            out.push('%');
            out.push_str(after_start);
            return replaced.then_some(out);
        };
        let var_name = after_start.get(..end)?;
        let valid_name = !var_name.is_empty()
            && var_name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '(' | ')'));
        if valid_name && let Some(val) = std::env::var_os(var_name) {
            out.push_str(&val.to_string_lossy());
            replaced = true;
        } else {
            out.push('%');
            out.push_str(var_name);
            out.push('%');
        }
        rest = after_start.get(end + 1..)?;
    }
    out.push_str(rest);
    replaced.then_some(out)
}

fn classify_origin_with_env_fallback(exe_path: Option<&Path>) -> StartupOrigin {
    let base = classify_startup_origin(exe_path);
    if base != StartupOrigin::Unknown {
        return base;
    }

    let Some(path) = exe_path else {
        return StartupOrigin::Unknown;
    };
    let lower = path
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();

    if lower.starts_with("%temp%\\")
        || lower.starts_with("%tmp%\\")
        || lower.starts_with("%localappdata%\\temp\\")
        || lower.starts_with("%userprofile%\\downloads\\")
    {
        return StartupOrigin::UserTempOrDownloads;
    }
    if lower.starts_with("%windir%\\") || lower.starts_with("%systemroot%\\") {
        return StartupOrigin::SystemLocation;
    }
    if lower.starts_with("%programfiles%\\") || lower.starts_with("%programfiles(x86)%\\") {
        return StartupOrigin::StandardInstallDir;
    }
    if lower.starts_with("%userprofile%\\")
        || lower.starts_with("%appdata%\\")
        || lower.starts_with("%localappdata%\\")
        || lower.starts_with("~\\")
        || lower.starts_with("$home\\")
    {
        return StartupOrigin::UserProfile;
    }

    StartupOrigin::Unknown
}

const fn estimate_startup_impact(origin: StartupOrigin) -> StartupImpact {
    match origin {
        StartupOrigin::SystemLocation => StartupImpact::Low,
        StartupOrigin::StandardInstallDir | StartupOrigin::UserProfile => StartupImpact::Medium,
        StartupOrigin::UserTempOrDownloads | StartupOrigin::Unknown => StartupImpact::High,
    }
}

const fn scope_rank(scope: StartupScope) -> u8 {
    match scope {
        StartupScope::User => 0,
        StartupScope::System => 1,
    }
}
