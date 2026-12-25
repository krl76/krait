//! Honest hardware, storage, S.M.A.R.T., battery, and sleep-blocker aggregation.

use krait_common::elevation::{ElevatedRequest, ElevatedResponse};
use krait_common::error::{KraitError, KraitResult};
use krait_common::i18n::LocalizedText;
use krait_common::models::{HardwareHealthReport, ProcessInfo};
use krait_platform::traits::{ElevationLauncher, HardwareBackend};

/// Collects mounted drives, battery status, sleep blockers, and optionally S.M.A.R.T. health.
///
/// Never fabricates metrics for absent hardware (e.g., desktops return `battery: None`) or
/// unprivileged probes (`smart_requires_elevation: true`, `sleep_blockers_require_elevation: true`).
/// When `include_smart` is `false`, `elev` is never invoked for [`ElevatedRequest::QuerySmart`].
///
/// # Errors
///
/// Propagates unexpected OS, backend, or elevation failures.
pub fn collect_hardware_health(
    hw: &dyn HardwareBackend,
    heavy_writers: Vec<ProcessInfo>,
    include_smart: bool,
    elev: Option<&dyn ElevationLauncher>,
) -> KraitResult<HardwareHealthReport> {
    let drives = hw.list_drives()?;
    let battery = hw.query_battery()?;

    let (sleep_blockers, sleep_blockers_require_elevation) = match hw.query_sleep_blockers() {
        Ok(items) => (items, false),
        Err(KraitError::ElevationRequired { .. }) => match elev {
            Some(launcher) => match launcher.run_elevated(&ElevatedRequest::QuerySleepBlockers)? {
                ElevatedResponse::SleepBlockers { items } => (items, false),
                ElevatedResponse::Error { code, message } => {
                    return Err(map_elevated_error(code, message));
                }
                other => {
                    return Err(KraitError::InvalidInput(format!(
                        "unexpected elevated response to QuerySleepBlockers: {other:?}"
                    )));
                }
            },
            None => (Vec::new(), true),
        },
        Err(err) => return Err(err),
    };

    let (smart, smart_requires_elevation) = match hw.query_smart() {
        Ok(items) => (items, false),
        Err(KraitError::ElevationRequired { .. }) => {
            if include_smart && let Some(launcher) = elev {
                match launcher.run_elevated(&ElevatedRequest::QuerySmart)? {
                    ElevatedResponse::Smart { items } => (items, false),
                    ElevatedResponse::Error { code, message } => {
                        return Err(map_elevated_error(code, message));
                    }
                    other => {
                        return Err(KraitError::InvalidInput(format!(
                            "unexpected elevated response to QuerySmart: {other:?}"
                        )));
                    }
                }
            } else {
                (Vec::new(), true)
            }
        }
        Err(err) => return Err(err),
    };

    Ok(HardwareHealthReport {
        drives,
        smart,
        smart_requires_elevation,
        heavy_disk_writers: heavy_writers,
        battery,
        sleep_blockers,
        sleep_blockers_require_elevation,
    })
}

fn map_elevated_error(code: String, message: LocalizedText) -> KraitError {
    match code.as_str() {
        "elevation_required" => KraitError::ElevationRequired {
            action: message.to_string(),
        },
        "safety_violation" => KraitError::SafetyViolation { reason: message },
        "not_found" => KraitError::NotFound(message.to_string()),
        _ => KraitError::InvalidInput(format!("elevated helper error ({code}): {message}")),
    }
}
