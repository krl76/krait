//! macOS 13+ platform adapter isolating POSIX/macOS calls.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use krait_common::elevation::{ElevatedRequest, ElevatedResponse};
use krait_common::error::{KraitError, KraitResult};
use krait_common::models::{
    BatteryInfo, DriveInfo, ProcessControlAction, ProcessInfo, SleepBlocker, SmartHealth,
    StartupEntry, StartupScope,
};
use krait_common::safety::validate_controllable_process;

use crate::PlatformBundle;
use crate::parsers::{
    parse_btm_dump, parse_ioreg_battery_plist, parse_launchd_plist, parse_pmset_assertions,
    parse_smartctl_json, validate_startup_file_in_roots, validate_startup_label,
};
use crate::shared::{
    GuardedTrash, SysinfoProcessState, create_secure_unix_temp_pair, list_drives_sysinfo,
    read_bounded_file, resolve_elevate_binary, shell_single_quote,
};
use crate::traits::{
    ElevationLauncher, HardwareBackend, PermissionBackend, ProcessBackend, StartupBackend,
};

fn is_root() -> bool {
    // SAFETY: `geteuid` is always safe to call and has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

fn current_uid() -> u32 {
    // SAFETY: `geteuid` is always safe to call and returns the effective UID.
    unsafe { libc::geteuid() }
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

fn applescript_escape(s: &str) -> KraitResult<String> {
    if s.contains(['\0', '\n', '\r']) {
        return Err(KraitError::InvalidInput(
            "command contains forbidden control characters".into(),
        ));
    }
    Ok(s.replace('\\', "\\\\").replace('"', "\\\""))
}

struct MacosProcessBackend {
    state: SysinfoProcessState,
}

impl MacosProcessBackend {
    fn new() -> Self {
        Self {
            state: SysinfoProcessState::new(),
        }
    }
}

impl ProcessBackend for MacosProcessBackend {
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
                let output = Command::new("taskpolicy")
                    .args(["-b", "-p", &pid.to_string()])
                    .output()?;
                if !output.status.success() {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    if stderr.to_lowercase().contains("permission")
                        || stderr.to_lowercase().contains("operation not permitted")
                    {
                        return Err(KraitError::ElevationRequired {
                            action: "eco_throttle".to_string(),
                        });
                    }
                    return Err(KraitError::Io(std::io::Error::other(stderr.into_owned())));
                }
                self.state.set_throttled(pid, true);
                Ok(())
            }
            ProcessControlAction::RestoreNormal => {
                let output = Command::new("taskpolicy")
                    .args(["-B", "-p", &pid.to_string()])
                    .output()?;
                if !output.status.success() {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    if stderr.to_lowercase().contains("permission")
                        || stderr.to_lowercase().contains("operation not permitted")
                    {
                        return Err(KraitError::ElevationRequired {
                            action: "restore_normal".to_string(),
                        });
                    }
                    return Err(KraitError::Io(std::io::Error::other(stderr.into_owned())));
                }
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
        Command::new("open").arg("-R").arg(path).spawn()?;
        Ok(())
    }
}

struct MacosStartupBackend;

impl MacosStartupBackend {
    fn scan_launchd_dir(dir: &Path, scope: StartupScope, out: &mut Vec<StartupEntry>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for item in entries.flatten() {
            let path = item.path();
            if path.extension().and_then(|e| e.to_str()) != Some("plist") {
                continue;
            }
            let Ok(content) = fs::read_to_string(&path) else {
                continue;
            };
            if let Some(entry) = parse_launchd_plist(&path, scope, &content) {
                out.push(entry);
            }
        }
    }
}

impl StartupBackend for MacosStartupBackend {
    fn list_startup_entries(&self) -> KraitResult<Vec<StartupEntry>> {
        let mut out = Vec::new();
        if let Some(home) = std::env::var_os("HOME") {
            let user_agents = PathBuf::from(home).join("Library").join("LaunchAgents");
            Self::scan_launchd_dir(&user_agents, StartupScope::User, &mut out);
        }
        Self::scan_launchd_dir(
            Path::new("/Library/LaunchAgents"),
            StartupScope::System,
            &mut out,
        );
        Self::scan_launchd_dir(
            Path::new("/Library/LaunchDaemons"),
            StartupScope::System,
            &mut out,
        );

        let mut seen: HashSet<String> = out.iter().map(|e| e.id.clone()).collect();
        if let Ok(output) = Command::new("sfltool").arg("dumpbtm").output()
            && output.status.success()
        {
            let raw = String::from_utf8_lossy(&output.stdout);
            for entry in parse_btm_dump(&raw) {
                if seen.insert(entry.id.clone()) {
                    out.push(entry);
                }
            }
        }

        Ok(out)
    }

    fn set_startup_enabled(&self, entry: &StartupEntry, enabled: bool) -> KraitResult<String> {
        if matches!(entry.scope, StartupScope::System) && !is_root() {
            return Err(KraitError::ElevationRequired {
                action: "set_startup_enabled".to_string(),
            });
        }

        match entry.source_kind.as_str() {
            "launchd_agent" | "launchd_daemon" => {
                validate_startup_label(&entry.name)?;
                let mut allowed_roots = Vec::new();
                let user_agents = std::env::var_os("HOME")
                    .map(|home| PathBuf::from(home).join("Library").join("LaunchAgents"));
                if matches!(entry.scope, StartupScope::System) {
                    allowed_roots.push(Path::new("/Library/LaunchAgents"));
                    allowed_roots.push(Path::new("/Library/LaunchDaemons"));
                } else if let Some(ref ua) = user_agents {
                    allowed_roots.push(ua.as_path());
                } else {
                    return Err(KraitError::NotFound("HOME directory is unavailable".into()));
                }
                let plist_path = validate_startup_file_in_roots(
                    Path::new(&entry.source_location),
                    &allowed_roots,
                    Some("plist"),
                    true,
                    false,
                )?;
                let plist_str = plist_path.to_string_lossy();

                let domain = if matches!(entry.scope, StartupScope::System) {
                    "system".to_string()
                } else {
                    format!("gui/{}", current_uid())
                };
                let service = format!("{domain}/{}", entry.name);
                let action = if enabled { "enable" } else { "disable" };
                let output = Command::new("launchctl")
                    .args([action, &service])
                    .output()?;
                if !output.status.success() {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    if stderr.to_lowercase().contains("permission")
                        || stderr.to_lowercase().contains("not permitted")
                    {
                        return Err(KraitError::ElevationRequired {
                            action: "set_startup_enabled".to_string(),
                        });
                    }
                    return Err(KraitError::Io(std::io::Error::other(stderr.into_owned())));
                }

                let session_op = if enabled { "bootstrap" } else { "bootout" };
                let _ = Command::new("launchctl")
                    .args([session_op, &domain, plist_str.as_ref()])
                    .output();

                Ok(serde_json::json!({
                    "kind": "launchd",
                    "domain": domain,
                    "label": entry.name,
                    "plist_path": plist_str,
                    "previous_enabled": entry.enabled,
                })
                .to_string())
            }
            other => Err(KraitError::InvalidInput(format!(
                "unsupported macOS startup source kind for toggle: {other}"
            ))),
        }
    }
}

struct MacosHardwareBackend;

impl HardwareBackend for MacosHardwareBackend {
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
        let output = Command::new("ioreg")
            .args(["-r", "-c", "AppleSmartBattery", "-a"])
            .output()?;
        if !output.status.success() || output.stdout.is_empty() {
            return Ok(None);
        }
        let xml = String::from_utf8_lossy(&output.stdout);
        Ok(parse_ioreg_battery_plist(&xml))
    }

    fn query_sleep_blockers(&self) -> KraitResult<Vec<SleepBlocker>> {
        let output = Command::new("pmset").args(["-g", "assertions"]).output()?;
        if !output.status.success() {
            return Err(KraitError::Io(std::io::Error::other(
                String::from_utf8_lossy(&output.stderr).into_owned(),
            )));
        }
        let raw = String::from_utf8_lossy(&output.stdout);
        Ok(parse_pmset_assertions(&raw))
    }
}

struct MacosPermissionBackend;

impl PermissionBackend for MacosPermissionBackend {
    fn is_elevated(&self) -> bool {
        is_root()
    }

    fn has_macos_full_disk_access(&self) -> Option<bool> {
        let mut candidates = Vec::new();
        if let Some(home) = std::env::var_os("HOME") {
            let h = PathBuf::from(home);
            candidates.push(h.join("Library/Application Support/com.apple.TCC/TCC.db"));
            candidates.push(h.join("Library/Safari/CloudTabs.db"));
        }
        candidates.push(PathBuf::from(
            "/Library/Application Support/com.apple.TCC/TCC.db",
        ));

        let mut saw_denied = false;
        for candidate in candidates {
            match File::open(&candidate) {
                Ok(_) => return Some(true),
                Err(err) if err.kind() == ErrorKind::PermissionDenied => saw_denied = true,
                Err(_) => {}
            }
        }
        if saw_denied { Some(false) } else { None }
    }

    fn open_macos_fda_settings(&self) -> KraitResult<()> {
        Command::new("open")
            .arg("x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles")
            .spawn()?;
        Ok(())
    }
}

struct MacosElevationLauncher;

impl ElevationLauncher for MacosElevationLauncher {
    fn run_elevated(&self, req: &ElevatedRequest) -> KraitResult<ElevatedResponse> {
        let elevate_exe = resolve_elevate_binary()?;
        let req_bytes = serde_json::to_vec(req)
            .map_err(|e| KraitError::InvalidInput(format!("failed to serialize request: {e}")))?;
        let (_dir, req_path, resp_path) = create_secure_unix_temp_pair(&req_bytes)?;

        let shell_cmd = format!(
            "{} --request-file {} --response-file {}",
            shell_single_quote(&elevate_exe.to_string_lossy())?,
            shell_single_quote(&req_path.to_string_lossy())?,
            shell_single_quote(&resp_path.to_string_lossy())?,
        );
        let script = format!(
            "do shell script \"{}\" with administrator privileges",
            applescript_escape(&shell_cmd)?
        );

        let output = Command::new("osascript").args(["-e", &script]).output()?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if stderr.to_lowercase().contains("user canceled") || stderr.contains("-128") {
                return Err(KraitError::ElevationRequired {
                    action: "osascript_cancelled".to_string(),
                });
            }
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

/// Builds the native macOS [`PlatformBundle`].
#[must_use]
pub fn native_platform() -> PlatformBundle {
    PlatformBundle {
        processes: Arc::new(MacosProcessBackend::new()),
        startup: Arc::new(MacosStartupBackend),
        hardware: Arc::new(MacosHardwareBackend),
        trash: Arc::new(GuardedTrash),
        permissions: Arc::new(MacosPermissionBackend),
        elevation: Arc::new(MacosElevationLauncher),
    }
}
