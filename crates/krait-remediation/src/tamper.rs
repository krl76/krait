//! OS tampering auditor and elevation-aware targeted safe repair orchestrator.

use krait_common::elevation::{ElevatedRequest, ElevatedResponse, map_elevated_error};
use krait_common::error::{KraitError, KraitResult};
use krait_common::guard::{TamperFinding, TamperKind, TamperRepairResult};
use krait_common::i18n::LocalizedText;
use krait_platform::PlatformBundle;
use krait_platform::traits::ElevationLauncher;

const MAX_TARGET_BYTES: usize = 4096;

const PROTECTED_LOCALHOST_TOKENS: &[&str] = &[
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "broadcasthost",
];

/// Audits OS tampering indicators and routes privileged repairs through `krait-elevate`.
#[derive(Debug, Clone, Copy, Default)]
pub struct TamperAuditor;

impl TamperAuditor {
    /// Audits OS-level tampering indicators via the platform backend.
    ///
    /// # Errors
    ///
    /// Propagates errors returned by [`krait_platform::traits::TamperBackend::audit_tampering`].
    pub fn audit(platform: &PlatformBundle) -> KraitResult<Vec<TamperFinding>> {
        platform.tamper.audit_tampering()
    }

    /// Performs a targeted safe repair for `(kind, target)`, routing
    /// [`KraitError::ElevationRequired`] through `elev` when provided.
    ///
    /// # Errors
    ///
    /// Returns [`KraitError::InvalidInput`] for empty, overlong (`> 4096` bytes), or
    /// control-character-containing targets, [`KraitError::SafetyViolation`] when a
    /// [`TamperKind::HostsHijack`] target references a protected `localhost` alias,
    /// [`KraitError::ElevationRequired`] when elevation is needed and `elev` is `None`,
    /// or propagates backend/elevation errors.
    pub fn repair(
        platform: &PlatformBundle,
        elev: Option<&dyn ElevationLauncher>,
        kind: TamperKind,
        target: &str,
    ) -> KraitResult<TamperRepairResult> {
        validate_repair_target(kind, target)?;

        match platform.tamper.repair_tampering(kind, target) {
            Ok(result) => Ok(result),
            Err(KraitError::ElevationRequired { action }) => {
                let Some(launcher) = elev else {
                    return Err(KraitError::ElevationRequired { action });
                };
                match launcher.run_elevated(&ElevatedRequest::RepairTampering {
                    kind,
                    target: target.to_string(),
                })? {
                    ElevatedResponse::TamperingRepaired { result } => Ok(result),
                    ElevatedResponse::Error { code, message } => {
                        Err(map_elevated_error(&code, message))
                    }
                    other => Err(KraitError::InvalidInput(format!(
                        "unexpected elevated response to RepairTampering: {other:?}"
                    ))),
                }
            }
            Err(err) => Err(err),
        }
    }
}

fn validate_repair_target(kind: TamperKind, target: &str) -> KraitResult<()> {
    if target.trim().is_empty()
        || target.len() > MAX_TARGET_BYTES
        || target.chars().any(char::is_control)
    {
        return Err(KraitError::InvalidInput(
            "tamper repair target must be non-empty, <= 4096 bytes, and contain no control characters"
                .to_string(),
        ));
    }

    if kind == TamperKind::HostsHijack && targets_localhost_hosts_entry(target) {
        return Err(KraitError::SafetyViolation {
            reason: LocalizedText::new("safety.protected_path").with_param("target", target),
        });
    }

    Ok(())
}

fn targets_localhost_hosts_entry(target: &str) -> bool {
    target.split_whitespace().any(|tok| {
        let norm = tok.trim().trim_end_matches('.').to_ascii_lowercase();
        PROTECTED_LOCALHOST_TOKENS.contains(&norm.as_str()) || norm.ends_with(".localhost")
    })
}
