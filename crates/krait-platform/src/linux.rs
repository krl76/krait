//! Linux platform adapter isolating POSIX/Linux calls.

use std::fs::{self, File};
use std::io::{ErrorKind, Read, Seek, SeekFrom};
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
use krait_common::security::SignatureStatus;

use crate::PlatformBundle;
use crate::parsers::{
    merge_xdg_desktop_entries, parse_linux_battery_sysfs, parse_linux_pkg_verify,
    parse_proc_maps_readable_regions, parse_smartctl_json, parse_systemd_inhibit,
    parse_xdg_desktop_entry, update_xdg_desktop_enabled, validate_startup_file_in_roots,
    validate_systemd_unit_name,
};
use crate::shared::{
    GuardedTrash, OwnerOnlySecretBackend, SysinfoProcessState, clamp_memory_limits,
    create_secure_unix_temp_pair, list_drives_sysinfo, read_bounded_file, resolve_elevate_binary,
    validate_signature_target_path,
};
use crate::traits::{
    ElevationLauncher, HardwareBackend, MemoryBackend, MemoryChunk, PermissionBackend,
    ProcessBackend, SignatureBackend, StartupBackend,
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

struct LinuxSignatureBackend;

impl LinuxSignatureBackend {
    fn line_references_path(line: &str, target: &Path) -> bool {
        let target_s = target.to_string_lossy();
        let needle = target_s.as_ref();
        if needle.is_empty() {
            return false;
        }
        // Match trailing path in dpkg/rpm lines (e.g. `??5??????   /usr/bin/ls`)
        // without prefix collisions like `/usr/bin/a` matching `/usr/bin/apt`.
        if let Some(prefix) = line.strip_suffix(needle)
            && (prefix.is_empty() || prefix.ends_with(|c: char| c.is_ascii_whitespace()))
        {
            return true;
        }
        // Match pacman -Qkk lines (e.g. `warning: pkg: /usr/bin/ls (MODIFIED)`).
        line.contains(&format!(": {needle} "))
    }

    fn filter_lines_for_path(raw: &str, original: &Path, canonical: &Path) -> String {
        raw.lines()
            .filter(|line| {
                Self::line_references_path(line, original)
                    || Self::line_references_path(line, canonical)
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn query_owner_output(
        program: &str,
        args: &[&str],
        path: &Path,
        canon: &Path,
    ) -> Option<std::process::Output> {
        let first = Command::new(program).args(args).arg(canon).output().ok()?;
        if first.status.success() || path == canon {
            return Some(first);
        }
        Command::new(program)
            .args(args)
            .arg(path)
            .output()
            .ok()
            .or(Some(first))
    }

    fn try_dpkg(path: &Path, canon: &Path) -> Option<SignatureStatus> {
        let owner_out = Self::query_owner_output("dpkg", &["-S", "--"], path, canon)?;
        if !owner_out.status.success() {
            return Some(SignatureStatus::Unsigned);
        }
        let owner_stdout = String::from_utf8_lossy(&owner_out.stdout);
        let first_line = owner_stdout.lines().next().unwrap_or("");
        let pkg = first_line
            .split_once(':')
            .map_or("", |(p, _)| p.trim())
            .split(',')
            .next()
            .map(str::trim)
            .unwrap_or("");
        if pkg.is_empty() {
            return Some(SignatureStatus::Unsigned);
        }
        let verify_out = Command::new("dpkg")
            .args(["--verify", "--"])
            .arg(pkg)
            .output()
            .ok()?;
        let verify_stdout = String::from_utf8_lossy(&verify_out.stdout);
        let verify_stderr = String::from_utf8_lossy(&verify_out.stderr);
        let filtered = Self::filter_lines_for_path(&verify_stdout, path, canon);
        let verify_ok = filtered.is_empty()
            && verify_stderr.trim().is_empty()
            && (verify_out.status.success() || !verify_stdout.trim().is_empty());
        Some(parse_linux_pkg_verify("dpkg", pkg, &filtered, verify_ok))
    }

    fn try_rpm(path: &Path, canon: &Path) -> Option<SignatureStatus> {
        let owner_out = Self::query_owner_output("rpm", &["-qf", "--"], path, canon)?;
        if !owner_out.status.success() {
            return Some(SignatureStatus::Unsigned);
        }
        let owner_stdout = String::from_utf8_lossy(&owner_out.stdout);
        let pkg = owner_stdout.lines().next().unwrap_or("").trim();
        if pkg.is_empty() {
            return Some(SignatureStatus::Unsigned);
        }
        let verify_out = Command::new("rpm")
            .args(["-V", "--"])
            .arg(pkg)
            .output()
            .ok()?;
        let verify_stdout = String::from_utf8_lossy(&verify_out.stdout);
        let verify_stderr = String::from_utf8_lossy(&verify_out.stderr);
        let filtered = Self::filter_lines_for_path(&verify_stdout, path, canon);
        let verify_ok = filtered.is_empty()
            && verify_stderr.trim().is_empty()
            && (verify_out.status.success() || !verify_stdout.trim().is_empty());
        Some(parse_linux_pkg_verify("rpm", pkg, &filtered, verify_ok))
    }

    fn try_pacman(path: &Path, canon: &Path) -> Option<SignatureStatus> {
        let owner_out = Self::query_owner_output("pacman", &["-Qo", "--"], path, canon)?;
        if !owner_out.status.success() {
            return Some(SignatureStatus::Unsigned);
        }
        let owner_stdout = String::from_utf8_lossy(&owner_out.stdout);
        let pkg = owner_stdout
            .split_once("is owned by ")
            .and_then(|(_, rest)| rest.split_whitespace().next())
            .unwrap_or("")
            .trim();
        if pkg.is_empty() {
            return Some(SignatureStatus::Unsigned);
        }
        let verify_out = Command::new("pacman")
            .args(["-Qkk", "--"])
            .arg(pkg)
            .output()
            .ok()?;
        let verify_stdout = String::from_utf8_lossy(&verify_out.stdout);
        let verify_stderr = String::from_utf8_lossy(&verify_out.stderr);
        let combined = format!("{verify_stdout}\n{verify_stderr}");
        let filtered = Self::filter_lines_for_path(&combined, path, canon);
        let effective = if filtered.is_empty() && verify_out.status.success() {
            ""
        } else {
            &filtered
        };
        let verify_ok = effective.is_empty() && verify_out.status.success();
        Some(parse_linux_pkg_verify("pacman", pkg, effective, verify_ok))
    }
}

impl SignatureBackend for LinuxSignatureBackend {
    fn verify_file_signature(&self, path: &Path) -> KraitResult<SignatureStatus> {
        validate_signature_target_path(path, false)?;
        let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());

        let mut saw_manager = false;
        for result in [
            Self::try_dpkg(path, &canon),
            Self::try_rpm(path, &canon),
            Self::try_pacman(path, &canon),
        ] {
            if let Some(status) = result {
                saw_manager = true;
                if !matches!(status, SignatureStatus::Unsigned) {
                    return Ok(status);
                }
            }
        }

        if saw_manager {
            Ok(SignatureStatus::Unsigned)
        } else {
            Ok(SignatureStatus::Unknown)
        }
    }
}

struct LinuxMemoryBackend;

impl MemoryBackend for LinuxMemoryBackend {
    fn read_process_memory_regions(
        &self,
        pid: u32,
        max_region_bytes: usize,
        max_total_bytes: usize,
    ) -> KraitResult<Vec<MemoryChunk>> {
        let (max_region, max_total) = clamp_memory_limits(pid, max_region_bytes, max_total_bytes)?;
        if max_region == 0 || max_total == 0 {
            return Ok(Vec::new());
        }

        let maps_path = format!("/proc/{pid}/maps");
        let maps = fs::read_to_string(&maps_path).map_err(|err| match err.kind() {
            ErrorKind::PermissionDenied => KraitError::ElevationRequired {
                action: "read_process_memory".to_string(),
            },
            ErrorKind::NotFound => KraitError::NotFound(format!("process {pid} maps not found")),
            _ => KraitError::Io(err),
        })?;
        let regions = parse_proc_maps_readable_regions(&maps);

        let mem_path = format!("/proc/{pid}/mem");
        let mut mem_file = File::open(&mem_path).map_err(|err| match err.kind() {
            ErrorKind::PermissionDenied => KraitError::ElevationRequired {
                action: "read_process_memory".to_string(),
            },
            ErrorKind::NotFound => KraitError::NotFound(format!("process {pid} mem not found")),
            _ => KraitError::Io(err),
        })?;

        let mut chunks = Vec::new();
        let mut total_read = 0usize;

        for (start, len) in regions {
            if total_read >= max_total {
                break;
            }
            let remaining = max_total.saturating_sub(total_read);
            let to_read = usize::try_from(len)
                .unwrap_or(usize::MAX)
                .min(max_region)
                .min(remaining);
            if to_read == 0 {
                continue;
            }
            if mem_file.seek(SeekFrom::Start(start)).is_err() {
                continue;
            }

            let mut buf = vec![0u8; to_read];
            let mut offset = 0usize;
            while offset < to_read {
                let Some(slice) = buf.get_mut(offset..) else {
                    break;
                };
                match mem_file.read(slice) {
                    Ok(0) => break,
                    Ok(n) => offset = offset.saturating_add(n),
                    Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            if offset > 0 {
                buf.truncate(offset);
                total_read = total_read.saturating_add(offset);
                chunks.push(MemoryChunk {
                    base_address: start,
                    bytes: buf,
                });
            }
        }

        Ok(chunks)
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
        signatures: Arc::new(LinuxSignatureBackend),
        memory: Arc::new(LinuxMemoryBackend),
        secrets: Arc::new(OwnerOnlySecretBackend),
    }
}
