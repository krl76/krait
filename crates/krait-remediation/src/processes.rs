//! Safe process control with critical-OS guards and freeze/throttle session tracking.

use std::collections::{BTreeMap, HashSet};

use krait_common::elevation::{ElevatedRequest, ElevatedResponse, map_elevated_error};
use krait_common::error::{KraitError, KraitResult};
use krait_common::models::ProcessControlAction;
use krait_common::safety::validate_controllable_process;
use krait_platform::traits::{ElevationLauncher, ProcessBackend};

/// Tracks frozen and eco-throttled processes while enforcing OS protection guards.
#[derive(Debug, Clone, Default)]
pub struct ProcessController {
    frozen: BTreeMap<u32, String>,
    throttled_pids: HashSet<u32>,
}

impl ProcessController {
    /// Creates an empty [`ProcessController`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Applies `action` to `(pid, name)` after verifying it is not a protected OS process.
    ///
    /// Routes [`KraitError::ElevationRequired`] through `elev` when supplied.
    ///
    /// # Errors
    ///
    /// Returns [`KraitError::SafetyViolation`] for protected OS PIDs/names,
    /// [`KraitError::ElevationRequired`] if elevation is needed and unavailable,
    /// or propagates backend/helper errors without mutating tracked state.
    pub fn control(
        &mut self,
        backend: &dyn ProcessBackend,
        elev: Option<&dyn ElevationLauncher>,
        pid: u32,
        name: &str,
        action: ProcessControlAction,
    ) -> KraitResult<()> {
        validate_controllable_process(pid, name)?;

        match backend.apply_control(pid, name, action) {
            Ok(()) => {}
            Err(KraitError::ElevationRequired {
                action: elev_action,
            }) => {
                let Some(launcher) = elev else {
                    return Err(KraitError::ElevationRequired {
                        action: elev_action,
                    });
                };
                match launcher.run_elevated(&ElevatedRequest::ControlProcess {
                    pid,
                    name: name.to_string(),
                    action,
                })? {
                    ElevatedResponse::ProcessControlled => {}
                    ElevatedResponse::Error { code, message } => {
                        return Err(map_elevated_error(&code, message));
                    }
                    other => {
                        return Err(KraitError::InvalidInput(format!(
                            "unexpected elevated response to ControlProcess: {other:?}"
                        )));
                    }
                }
            }
            Err(err) => return Err(err),
        }

        match action {
            ProcessControlAction::Freeze => {
                self.frozen.insert(pid, name.to_string());
            }
            ProcessControlAction::Unfreeze => {
                self.frozen.remove(&pid);
            }
            ProcessControlAction::EcoThrottle => {
                self.throttled_pids.insert(pid);
            }
            ProcessControlAction::RestoreNormal => {
                self.throttled_pids.remove(&pid);
            }
            ProcessControlAction::Terminate => {
                self.frozen.remove(&pid);
                self.throttled_pids.remove(&pid);
            }
        }

        Ok(())
    }

    /// Returns a copy of PIDs currently tracked as frozen.
    #[must_use]
    pub fn frozen_pids(&self) -> HashSet<u32> {
        self.frozen.keys().copied().collect()
    }

    /// Returns a copy of PIDs currently tracked as eco-throttled.
    #[must_use]
    pub fn throttled_pids(&self) -> HashSet<u32> {
        self.throttled_pids.clone()
    }

    /// Reconciles local freeze/throttle tracking after an atomic remediation run:
    /// removes every terminated PID from frozen/throttled tracking, and retains any PID
    /// that was frozen during Step 1 but did not terminate in Step 4 so exit guards remain accurate.
    pub fn reconcile_remediation(&mut self, frozen: &[u32], terminated: &[u32]) {
        for &pid in frozen {
            self.frozen
                .entry(pid)
                .or_insert_with(|| format!("pid-{pid}"));
        }
        for &pid in terminated {
            self.frozen.remove(&pid);
            self.throttled_pids.remove(&pid);
        }
    }

    /// Attempts to resume every tracked frozen PID and returns those successfully unfrozen.
    ///
    /// Processes that have already exited ([`KraitError::NotFound`]) are cleanly dropped
    /// from tracking without aborting the remaining PIDs. Other errors are recorded while
    /// still attempting to resume every remaining frozen process, returning the first error
    /// afterward.
    ///
    /// # Errors
    ///
    /// Returns the first non-`NotFound` error encountered while resuming frozen PIDs.
    pub fn unfreeze_all(
        &mut self,
        backend: &dyn ProcessBackend,
        elev: Option<&dyn ElevationLauncher>,
    ) -> KraitResult<Vec<u32>> {
        let tracked: Vec<(u32, String)> = self
            .frozen
            .iter()
            .map(|(&pid, name)| (pid, name.clone()))
            .collect();
        let mut unfrozen = Vec::new();
        let mut first_error: Option<KraitError> = None;

        for (pid, name) in tracked {
            match self.control(backend, elev, pid, &name, ProcessControlAction::Unfreeze) {
                Ok(()) => unfrozen.push(pid),
                Err(KraitError::NotFound(_)) => {
                    self.frozen.remove(&pid);
                    self.throttled_pids.remove(&pid);
                }
                Err(err) => {
                    first_error.get_or_insert(err);
                }
            }
        }

        if let Some(err) = first_error {
            return Err(err);
        }
        Ok(unfrozen)
    }
}
