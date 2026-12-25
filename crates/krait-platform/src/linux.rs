//! Linux platform adapter isolating POSIX/Linux calls.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use krait_common::elevation::{ElevatedRequest, ElevatedResponse};
use krait_common::error::{KraitError, KraitResult};
use krait_common::models::{
    BatteryInfo, DriveInfo, ProcessControlAction, ProcessInfo, SleepBlocker, SmartHealth,
    StartupEntry, StartupOrigin, StartupScope,
};
use krait_common::safety::validate_controllable_process;

use crate::PlatformBundle;
use crate::parsers::{
    merge_xdg_desktop_entries, parse_linux_battery_sysfs, parse_smartctl_json,
    parse_systemd_inhibit, parse_xdg_desktop_entry, update_xdg_desktop_enabled,
    validate_startup_file_in_roots, validate_systemd_unit_name,
};
use crate::shared::{
    GuardedTrash, SysinfoProcessState, create_secure_unix_temp_pair, list_drives_sysinfo,
    read_bounded_file, resolve_elevate_binary,
};
use crate::traits::{
    ElevationLauncher, HardwareBackend, PermissionBackend, ProcessBackend, StartupBackend,
};

fn is_root() -> bool {
    // SAFETY: `geteuid` is always safe to call and has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

fn send_signal(pid: u32, signal: libc::c_int) -> KraitResult<()> {
    let pid_i32 = i32::try_from(pid)
        .map_err(|_| KraitError::InvalidInput(format!("invalid process id: {pid}")))?;
    // SAFETY: Caller already validated `(pid, name)` against protected processes; `kill` takes a signed PID and signal number.
    let rc = unsafe { libc::kill(pid_i32, signal) };
    if rc == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::EPERM) | Some(libc::EACCES) => Err(KraitError::ElevationRequired {
            action: "process_control".to_string(),
        }),
        Some(libc::ESRCH) => Err(KraitError::NotFound(format!("process {pid} not found"))),
        _ => Err(KraitError::Io(err)),
    }
}

fn set_nice(pid: u32, nice: libc::c_int) -> KraitResult<()> {
    // SAFETY: Caller already validated `(pid, name)`; `setpriority` modifies scheduling nice value only.
    let rc = unsafe { libc::setpriority(libc::PRIO_PROCESS, pid, nice) };
    if rc == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::EPERM) | Some(libc::EACCES) => Err(KraitError::ElevationRequired {
            action: "process_throttle".to_string(),
        }),
        Some(libc::ESRCH) => Err(KraitError::NotFound(format!("process {pid} not found"))),
        _ => Err(KraitError::Io(err)),
    }
}

struct LinuxProcessBackend {
    state: SysinfoProcessState,
}

impl LinuxProcessBackend {
    fn new() -> Self {
        Self {
            state: SysinfoProcessState::new(),
        }
    }
}

impl ProcessBackend for LinuxProcessBackend {
    fn list_processes(&self) -> KraitResult<Vec<ProcessInfo>> {
        self.state.list_processes()
    }

    fn apply_control(&self, pid: u32, name: &str, action: ProcessControlAction) -> KraitResult<()> {
        validate_controllable_process(pid, name)?;
        match action {
            ProcessControlAction::Freeze => {
                send_signal(pid, libc::SIGSTOP)?;
                self.state.set_frozen(pid, true);
                Ok(())
            }
            ProcessControlAction::Unfreeze => {
                send_signal(pid, libc::SIGCONT)?;
                self.state.set_frozen(pid, false);
                Ok(())
            }
            ProcessControlAction::EcoThrottle => {
                set_nice(pid, 10)?;
                self.state.set_throttled(pid, true);
                Ok(())
            }
            ProcessControlAction::RestoreNormal => {
                set_nice(pid, 0)?;
                self.state.set_throttled(pid, false);
                Ok(())
            }
            ProcessControlAction::Terminate => {
                send_signal(pid, libc::SIGTERM)?;
                self.state.clear_pid(pid);
                Ok(())
            }
        }
    }

    fn reveal_path(&self, path: &Path) -> KraitResult<()> {
        if !path.exists() {
            return Err(KraitError::NotFound(path.display().to_string()));
        }
        let target = if path.is_dir() {
            path
        } else {
            path.parent().unwrap_or(path)
        };
        Command::new("xdg-open").arg(target).spawn()?;
        Ok(())
    }
}

struct LinuxStartupBackend;

impl LinuxStartupBackend {
    fn user_autostart_dir() -> Option<PathBuf> {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
            && !xdg.is_empty()
        {
            return Some(PathBuf::from(xdg).join("autostart"));
        }
        std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config").join("autostart"))
    }

    fn scan_desktop_dir(dir: &Path, scope: StartupScope, out: &mut Vec<StartupEntry>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for item in entries.flatten() {
            let path = item.path();
            if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
                continue;
            }
            let Ok(content) = fs::read_to_string(&path) else {
                continue;
            };
            if let Some(entry) = parse_xdg_desktop_entry(&path, scope, &content) {
                out.push(entry);
            }
        }
    }

    fn scan_systemd_units(user: bool, out: &mut Vec<StartupEntry>) {
        let mut cmd = Command::new("systemctl");
        if user {
            cmd.arg("--user");
        }
        let Ok(output) = cmd
            .args([
                "list-unit-files",
                "--state=enabled",
                "--no-legend",
                "--no-pager",
            ])
            .output()
        else {
            return;
        };
        if !output.status.success() {
            return;
        }
        let scope = if user {
            StartupScope::User
        } else {
            StartupScope::System
        };
        let scope_tag = if user { "user" } else { "system" };
        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines() {
            let mut parts = line.split_whitespace();
            let Some(unit) = parts.next() else {
                continue;
            };
            if !(unit.ends_with(".service") || unit.ends_with(".timer")) {
                continue;
            }
            out.push(StartupEntry {
                id: format!("systemd:{scope_tag}:{unit}"),
                name: unit.to_string(),
                command: format!(
                    "systemctl {}enable {unit}",
                    if user { "--user " } else { "" }
                ),
                executable_path: None,
                declared_publisher: None,
                verified_signature: false,
                signature_status: krait_common::security::SignatureStatus::Unknown,
                origin: StartupOrigin::SystemLocation,
                impact: krait_common::models::StartupImpact::Low,
                impact_is_estimate: true,
                scope,
                source_kind: "systemd_unit".to_string(),
                source_location: unit.to_string(),
                enabled: true,
                requires_elevation: !user,
            });
        }
    }
}

impl StartupBackend for LinuxStartupBackend {
    fn list_startup_entries(&self) -> KraitResult<Vec<StartupEntry>> {
        let mut system_desktop = Vec::new();
        let mut user_desktop = Vec::new();
        Self::scan_desktop_dir(
            Path::new("/etc/xdg/autostart"),
            StartupScope::System,
            &mut system_desktop,
        );
        if let Some(user_dir) = Self::user_autostart_dir() {
            Self::scan_desktop_dir(&user_dir, StartupScope::User, &mut user_desktop);
        }

        let mut out = merge_xdg_desktop_entries(system_desktop, user_desktop);
        Self::scan_systemd_units(true, &mut out);
        Self::scan_systemd_units(false, &mut out);
        Ok(out)
    }

    fn set_startup_enabled(&self, entry: &StartupEntry, enabled: bool) -> KraitResult<String> {
        match entry.source_kind.as_str() {
            "xdg_autostart" => {
                let user_dir = Self::user_autostart_dir().ok_or_else(|| {
                    KraitError::NotFound("XDG autostart directory is unavailable".into())
                })?;
                let sys_dir = Path::new("/etc/xdg/autostart");
                let validated_src = validate_startup_file_in_roots(
                    Path::new(&entry.source_location),
                    &[user_dir.as_path(), sys_dir],
                    Some("desktop"),
                    true,
                    false,
                )?;
                let file_name = validated_src
                    .file_name()
                    .and_then(|n| n.to_str())
                    .ok_or_else(|| KraitError::InvalidInput("invalid .desktop filename".into()))?;

                // Always write reversible overrides into user autostart so disabling
                // `/etc/xdg/autostart/*.desktop` never requires root or mutates system files.
                if let Ok(meta) = fs::symlink_metadata(&user_dir)
                    && (meta.file_type().is_symlink() || !meta.is_dir())
                {
                    return Err(KraitError::InvalidInput(
                        "user autostart directory must not be a symlink".into(),
                    ));
                }
                let target_path = validate_startup_file_in_roots(
                    &user_dir.join(file_name),
                    &[user_dir.as_path()],
                    Some("desktop"),
                    true,
                    false,
                )?;
                let previous_content = fs::read_to_string(&target_path).ok();
                let updated = update_xdg_desktop_enabled(
                    previous_content.as_deref().unwrap_or("[Desktop Entry]\n"),
                    enabled,
                );
                fs::create_dir_all(&user_dir)?;
                fs::write(&target_path, updated)?;
                Ok(serde_json::json!({
                    "kind": "xdg_autostart",
                    "path": target_path,
                    "existed": previous_content.is_some(),
                    "previous_content": previous_content,
                })
                .to_string())
            }
            "systemd_unit" => {
                if matches!(entry.scope, StartupScope::System) && !is_root() {
                    return Err(KraitError::ElevationRequired {
                        action: "set_startup_enabled".to_string(),
                    });
                }
                validate_systemd_unit_name(&entry.source_location)?;
                let mut cmd = Command::new("systemctl");
                if matches!(entry.scope, StartupScope::User) {
                    cmd.arg("--user");
                }
                let action = if enabled { "enable" } else { "disable" };
                let output = cmd.args([action, &entry.source_location]).output()?;
                if !output.status.success() {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    if stderr.to_lowercase().contains("access denied")
                        || stderr.to_lowercase().contains("permission denied")
                    {
                        return Err(KraitError::ElevationRequired {
                            action: "set_startup_enabled".to_string(),
                        });
                    }
                    return Err(KraitError::Io(std::io::Error::other(stderr.into_owned())));
                }
                Ok(serde_json::json!({
                    "kind": "systemd_unit",
                    "scope": if matches!(entry.scope, StartupScope::User) { "user" } else { "system" },
                    "unit": entry.source_location,
                    "previous_enabled": entry.enabled,
                })
                .to_string())
            }
            other => Err(KraitError::InvalidInput(format!(
                "unsupported Linux startup source kind: {other}"
            ))),
        }
    }
}

struct LinuxHardwareBackend;

impl HardwareBackend for LinuxHardwareBackend {
    fn list_drives(&self) -> KraitResult<Vec<DriveInfo>> {
        list_drives_sysinfo()
    }

    fn query_smart(&self) -> KraitResult<Vec<SmartHealth>> {
        let scan_output = match Command::new("smartctl").args(["-j", "--scan"]).output() {
            Ok(out) => out,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(KraitError::Io(err)),
        };

        let Ok(scan_json) = serde_json::from_slice::<serde_json::Value>(&scan_output.stdout) else {
            return Ok(Vec::new());
        };
        let Some(devices) = scan_json
            .get("devices")
            .and_then(serde_json::Value::as_array)
        else {
            return Ok(Vec::new());
        };

        let mut results = Vec::new();
        let mut saw_denied = false;
        for dev in devices {
            let Some(dev_name) = dev.get("name").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let Ok(out) = Command::new("smartctl")
                .args(["-j", "-A", "-H", dev_name])
                .output()
            else {
                continue;
            };
            let stdout = String::from_utf8_lossy(&out.stdout);
            let parsed = parse_smartctl_json(&stdout);
            if parsed.is_empty() && !out.status.success() {
                let lower =
                    format!("{}\n{}", stdout, String::from_utf8_lossy(&out.stderr)).to_lowercase();
                if lower.contains("permission denied") || lower.contains("operation not permitted")
                {
                    saw_denied = true;
                }
            } else {
                results.extend(parsed);
            }
        }

        if results.is_empty() && saw_denied && !is_root() {
            return Err(KraitError::ElevationRequired {
                action: "query_smart".to_string(),
            });
        }
        Ok(results)
    }

    fn query_battery(&self) -> KraitResult<Option<BatteryInfo>> {
        let Ok(entries) = fs::read_dir("/sys/class/power_supply") else {
            return Ok(None);
        };
        for item in entries.flatten() {
            let path = item.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !name.starts_with("BAT") {
                continue;
            }
            let read_attr = |attr: &str| fs::read_to_string(path.join(attr)).ok();
            let capacity = read_attr("capacity");
            let status = read_attr("status");
            let cycle_count = read_attr("cycle_count");
            let energy_full = read_attr("energy_full");
            let energy_full_design = read_attr("energy_full_design");
            let charge_full = read_attr("charge_full");
            let charge_full_design = read_attr("charge_full_design");
            let voltage_min_design = read_attr("voltage_min_design");

            if let Some(info) = parse_linux_battery_sysfs(
                capacity.as_deref(),
                status.as_deref(),
                cycle_count.as_deref(),
                energy_full.as_deref(),
                energy_full_design.as_deref(),
                charge_full.as_deref(),
                charge_full_design.as_deref(),
                voltage_min_design.as_deref(),
            ) {
                return Ok(Some(info));
            }
        }
        Ok(None)
    }

    fn query_sleep_blockers(&self) -> KraitResult<Vec<SleepBlocker>> {
        let output = match Command::new("systemd-inhibit").arg("--list").output() {
            Ok(out) => out,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(KraitError::Io(err)),
        };
        if !output.status.success() {
            return Err(KraitError::Io(std::io::Error::other(
                String::from_utf8_lossy(&output.stderr).into_owned(),
            )));
        }
        let raw = String::from_utf8_lossy(&output.stdout);
        Ok(parse_systemd_inhibit(&raw))
    }
}

struct LinuxPermissionBackend;

impl PermissionBackend for LinuxPermissionBackend {
    fn is_elevated(&self) -> bool {
        is_root()
    }

    fn has_macos_full_disk_access(&self) -> Option<bool> {
        None
    }

    fn open_macos_fda_settings(&self) -> KraitResult<()> {
        Err(KraitError::InvalidInput(
            "macOS Full Disk Access settings are not available on Linux".into(),
        ))
    }
}

struct LinuxElevationLauncher;

impl ElevationLauncher for LinuxElevationLauncher {
    fn run_elevated(&self, req: &ElevatedRequest) -> KraitResult<ElevatedResponse> {
        let elevate_exe = resolve_elevate_binary()?;
        let req_bytes = serde_json::to_vec(req)
            .map_err(|e| KraitError::InvalidInput(format!("failed to serialize request: {e}")))?;
        let (_dir, req_path, resp_path) = create_secure_unix_temp_pair(&req_bytes)?;

        let output = Command::new("pkexec")
            .arg(&elevate_exe)
            .arg("--request-file")
            .arg(&req_path)
            .arg("--response-file")
            .arg(&resp_path)
            .output()?;

        if !output.status.success() {
            // pkexec exits 126 when user dismisses authentication dialog.
            if output.status.code() == Some(126) {
                return Err(KraitError::ElevationRequired {
                    action: "pkexec_cancelled".to_string(),
                });
            }
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(KraitError::Io(std::io::Error::other(stderr.into_owned())));
        }

        let resp_bytes = read_bounded_file(&resp_path)?;
        if resp_bytes.is_empty() {
            return Err(KraitError::Io(std::io::Error::other(
                "krait-elevate wrote no response",
            )));
        }
        let response: ElevatedResponse = serde_json::from_slice(&resp_bytes)
            .map_err(|e| KraitError::InvalidInput(format!("malformed elevated response: {e}")))?;
        Ok(response)
    }
}

/// Builds the native Linux [`PlatformBundle`].
#[must_use]
pub fn native_platform() -> PlatformBundle {
    PlatformBundle {
        processes: Arc::new(LinuxProcessBackend::new()),
        startup: Arc::new(LinuxStartupBackend),
        hardware: Arc::new(LinuxHardwareBackend),
        trash: Arc::new(GuardedTrash),
        permissions: Arc::new(LinuxPermissionBackend),
        elevation: Arc::new(LinuxElevationLauncher),
    }
}
