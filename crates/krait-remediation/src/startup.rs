//! Reversible startup entry auditor enforcing Wave 1 unverified metadata honesty.

use std::path::Path;

use krait_common::elevation::{
    ElevatedRequest, ElevatedResponse, extract_startup_folder_new_path, map_elevated_error,
};
use krait_common::error::{KraitError, KraitResult};
use krait_common::models::{StartupEntry, StartupImpact, StartupOrigin, StartupScope};
use krait_common::security::SignatureStatus;
use krait_common::store::LocalStore;
use krait_platform::parsers::{classify_startup_origin, extract_executable_path};
use krait_platform::traits::{ElevationLauncher, StartupBackend};

/// Audits and reversibly toggles cross-platform startup entries.
#[derive(Debug, Clone, Default)]
pub struct StartupAuditor;

impl StartupAuditor {
    /// Creates a new [`StartupAuditor`].
    #[must_use]
    pub fn new() -> Self {
        Self
    }

    /// Lists startup entries with explicit Wave 1 unverified metadata, classified origin,
    /// estimated impact, and deterministic `(scope, name, id)` sorting.
    ///
    /// # Errors
    ///
    /// Propagates errors returned by [`StartupBackend::list_startup_entries`].
    pub fn audit(&self, backend: &dyn StartupBackend) -> KraitResult<Vec<StartupEntry>> {
        let mut entries = backend.list_startup_entries()?;
        for entry in &mut entries {
            normalize_entry(entry);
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

    /// Enables or disables a startup entry reversibly using `store` for undo metadata.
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

        normalize_entry(&mut updated);

        if enabled {
            let _ = store.take_startup_undo(&updated.id)?;
        } else {
            store.save_startup_undo(&updated.id, &undo_payload)?;
        }

        Ok(updated)
    }
}

fn normalize_entry(entry: &mut StartupEntry) {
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
