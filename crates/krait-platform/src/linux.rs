//! Linux platform adapter isolating POSIX/Linux calls.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use krait_common::elevation::{ElevatedRequest, ElevatedResponse};
use krait_common::error::{KraitError, KraitResult};
use krait_common::guard::{GpuMetrics, TamperFinding, TamperKind, TamperRepairResult};
use krait_common::i18n::LocalizedText;
use krait_common::models::{
    BatteryInfo, DriveInfo, ProcessControlAction, ProcessInfo, SleepBlocker, SmartHealth,
    StartupEntry, StartupOrigin, StartupScope,
};
use krait_common::privacy::{
    ConnectionProtocol, InstalledAppInfo, MediaDeviceKind, MediaUsageEntry, NetworkAuditFinding,
    NetworkConnection,
};
use krait_common::safety::validate_controllable_process;
use krait_common::security::SignatureStatus;

use crate::PlatformBundle;
use crate::parsers::{
    LINUX_SYSTEMD_UNIT, MAX_CLIPBOARD_TRANSIENT_BYTES, hosts_tamper_finding_id,
    ld_so_preload_finding_id, merge_xdg_desktop_entries, parse_gnome_idle_ms,
    parse_hosts_tampering, parse_ld_so_preload, parse_linux_amdgpu_sysfs,
    parse_linux_battery_sysfs, parse_linux_desktop_app, parse_linux_pkg_verify,
    parse_nvidia_smi_csv, parse_proc_maps_readable_regions, parse_proc_net_table,
    parse_proxy_env_vars, parse_resolv_conf_custom_dns, parse_smartctl_json, parse_systemd_inhibit,
    parse_user_root_ca_names, parse_xdg_desktop_entry, parse_xprintidle_ms,
    remove_hosts_hijack_line, remove_ld_so_preload_entry, render_linux_systemd_unit,
    truncate_clipboard_transient, update_xdg_desktop_enabled, validate_daemon_binary_path,
    validate_startup_file_in_roots, validate_systemd_unit_name,
};
use crate::shared::{
    GuardedTrash, OwnerOnlySecretBackend, SysinfoProcessState, clamp_memory_limits,
    create_secure_unix_temp_pair, list_drives_sysinfo, read_bounded_file,
    read_bounded_file_with_limit, read_command_stdout_bounded, resolve_elevate_binary,
    validate_signature_target_path,
};
use crate::traits::{
    AppInventoryBackend, ElevationLauncher, GpuBackend, HardwareBackend, IdleBackend,
    MemoryBackend, MemoryChunk, NetworkBackend, PermissionBackend, PrivacyBackend, ProcessBackend,
    ServiceBackend, SignatureBackend, StartupBackend, TamperBackend,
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

struct LinuxIdleBackend;

impl IdleBackend for LinuxIdleBackend {
    fn user_idle_secs(&self) -> KraitResult<u64> {
        if let Ok(out) = Command::new("xprintidle").output()
            && out.status.success()
            && let Some(secs) = parse_xprintidle_ms(&String::from_utf8_lossy(&out.stdout))
        {
            return Ok(secs);
        }

        if let Ok(out) = Command::new("gdbus")
            .args([
                "call",
                "--session",
                "--dest",
                "org.gnome.Mutter.IdleMonitor",
                "--object-path",
                "/org/gnome/Mutter/IdleMonitor/Core",
                "--method",
                "org.gnome.Mutter.IdleMonitor.GetIdletime",
            ])
            .output()
            && out.status.success()
            && let Some(secs) = parse_gnome_idle_ms(&String::from_utf8_lossy(&out.stdout))
        {
            return Ok(secs);
        }

        Ok(0)
    }
}

struct LinuxGpuBackend;

impl LinuxGpuBackend {
    fn read_hwmon_temp_millic(device_dir: &Path) -> Option<String> {
        let hwmon_root = device_dir.join("hwmon");
        let entries = fs::read_dir(hwmon_root).ok()?;
        for item in entries.flatten() {
            let temp_path = item.path().join("temp1_input");
            if let Ok(content) = fs::read_to_string(temp_path) {
                return Some(content);
            }
        }
        None
    }
}

impl GpuBackend for LinuxGpuBackend {
    fn query_gpus(&self) -> KraitResult<Vec<GpuMetrics>> {
        let mut gpus = Vec::new();
        if let Ok(out) = Command::new("nvidia-smi")
            .args([
                "--query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu",
                "--format=csv,noheader,nounits",
            ])
            .output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            gpus.extend(parse_nvidia_smi_csv(&text));
        }

        if let Ok(entries) = fs::read_dir("/sys/class/drm") {
            for item in entries.flatten() {
                let name = item.file_name().to_string_lossy().into_owned();
                if !name.starts_with("card") || name.contains('-') {
                    continue;
                }
                let device_dir = item.path().join("device");
                let vendor_hex = fs::read_to_string(device_dir.join("vendor"))
                    .unwrap_or_default()
                    .trim()
                    .to_ascii_lowercase();
                if vendor_hex == "0x10de" && !gpus.is_empty() {
                    // Already reported with richer metrics via nvidia-smi.
                    continue;
                }
                let vendor = match vendor_hex.as_str() {
                    "0x1002" => "AMD",
                    "0x8086" => "Intel",
                    "0x10de" => "NVIDIA",
                    _ => "GPU",
                };
                let busy = fs::read_to_string(device_dir.join("gpu_busy_percent")).ok();
                let vram_used = fs::read_to_string(device_dir.join("mem_info_vram_used")).ok();
                let vram_total = fs::read_to_string(device_dir.join("mem_info_vram_total")).ok();
                let temp = Self::read_hwmon_temp_millic(&device_dir);

                if let Some(metrics) = parse_linux_amdgpu_sysfs(
                    &format!("{vendor} ({name})"),
                    vendor,
                    busy.as_deref(),
                    vram_used.as_deref(),
                    vram_total.as_deref(),
                    temp.as_deref(),
                ) {
                    gpus.push(metrics);
                }
            }
        }

        Ok(gpus)
    }
}

struct LinuxTamperBackend;

impl TamperBackend for LinuxTamperBackend {
    fn audit_tampering(&self) -> KraitResult<Vec<TamperFinding>> {
        let mut findings = Vec::new();
        if let Ok(contents) = fs::read_to_string("/etc/hosts") {
            findings.extend(parse_hosts_tampering(&contents));
        }
        if let Ok(preload) = fs::read_to_string("/etc/ld.so.preload") {
            findings.extend(parse_ld_so_preload(&preload));
        }
        Ok(findings)
    }

    fn repair_tampering(&self, kind: TamperKind, target: &str) -> KraitResult<TamperRepairResult> {
        if target.trim().is_empty() || target.chars().any(char::is_control) {
            return Err(KraitError::InvalidInput(
                "tamper repair target must be non-empty without control characters".into(),
            ));
        }
        match kind {
            TamperKind::HostsHijack => {
                let finding_id = hosts_tamper_finding_id(target);
                let hosts_path = Path::new("/etc/hosts");
                let contents = fs::read_to_string(hosts_path).map_err(|err| {
                    if err.kind() == ErrorKind::PermissionDenied {
                        KraitError::ElevationRequired {
                            action: "repair_tampering".to_string(),
                        }
                    } else {
                        KraitError::Io(err)
                    }
                })?;
                let (updated, removed) = remove_hosts_hijack_line(&contents, target);
                if !removed {
                    return Ok(TamperRepairResult {
                        finding_id,
                        repaired: false,
                        detail: LocalizedText::new("error.not_found").with_param("target", target),
                    });
                }
                fs::write(hosts_path, updated).map_err(|err| {
                    if err.kind() == ErrorKind::PermissionDenied {
                        KraitError::ElevationRequired {
                            action: "repair_tampering".to_string(),
                        }
                    } else {
                        KraitError::Io(err)
                    }
                })?;
                Ok(TamperRepairResult {
                    finding_id,
                    repaired: true,
                    detail: LocalizedText::new("tamper.repaired_hosts_line"),
                })
            }
            TamperKind::LdSoPreload => {
                let finding_id = ld_so_preload_finding_id(target);
                let preload_path = Path::new("/etc/ld.so.preload");
                let contents = match fs::read_to_string(preload_path) {
                    Ok(c) => c,
                    Err(err) if err.kind() == ErrorKind::NotFound => {
                        return Ok(TamperRepairResult {
                            finding_id,
                            repaired: false,
                            detail: LocalizedText::new("error.not_found")
                                .with_param("target", target),
                        });
                    }
                    Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                        return Err(KraitError::ElevationRequired {
                            action: "repair_tampering".to_string(),
                        });
                    }
                    Err(err) => return Err(KraitError::Io(err)),
                };
                let (updated, removed) = remove_ld_so_preload_entry(&contents, target);
                if !removed {
                    return Ok(TamperRepairResult {
                        finding_id,
                        repaired: false,
                        detail: LocalizedText::new("error.not_found").with_param("target", target),
                    });
                }
                fs::write(preload_path, updated).map_err(|err| {
                    if err.kind() == ErrorKind::PermissionDenied {
                        KraitError::ElevationRequired {
                            action: "repair_tampering".to_string(),
                        }
                    } else {
                        KraitError::Io(err)
                    }
                })?;
                Ok(TamperRepairResult {
                    finding_id,
                    repaired: true,
                    detail: LocalizedText::new("tamper.repaired_ld_so_preload")
                        .with_param("target", target),
                })
            }
            TamperKind::DefenderExclusion
            | TamperKind::GatekeeperDisabled
            | TamperKind::SipDisabled => Err(KraitError::InvalidInput(
                "tamper kind is not applicable on Linux".into(),
            )),
        }
    }
}

struct LinuxServiceBackend;

impl LinuxServiceBackend {
    fn unit_path() -> PathBuf {
        PathBuf::from(format!("/etc/systemd/system/{LINUX_SYSTEMD_UNIT}"))
    }
}

impl ServiceBackend for LinuxServiceBackend {
    fn service_status(&self) -> KraitResult<(bool, bool)> {
        let installed = Self::unit_path().is_file();
        let running = Command::new("systemctl")
            .args(["is-active", "--quiet", LINUX_SYSTEMD_UNIT])
            .status()
            .is_ok_and(|s| s.success());
        Ok((installed, running))
    }

    fn install_and_start_service(&self, daemon_binary: &Path) -> KraitResult<()> {
        use std::os::unix::fs::PermissionsExt;

        let validated = validate_daemon_binary_path(daemon_binary)?;
        if !is_root() {
            return Err(KraitError::ElevationRequired {
                action: "install_and_start_service".to_string(),
            });
        }
        let unit_path = Self::unit_path();
        if let Ok(meta) = fs::symlink_metadata(&unit_path)
            && meta.file_type().is_symlink()
        {
            return Err(KraitError::InvalidInput(
                "systemd unit destination must not be a symlink".into(),
            ));
        }

        let unit_content = render_linux_systemd_unit(&validated)?;
        fs::write(&unit_path, unit_content)?;
        fs::set_permissions(&unit_path, fs::Permissions::from_mode(0o644))?;

        let reload = Command::new("systemctl").arg("daemon-reload").output()?;
        if !reload.status.success() {
            let stderr = String::from_utf8_lossy(&reload.stderr);
            return Err(KraitError::Io(std::io::Error::other(stderr.into_owned())));
        }

        let enable = Command::new("systemctl")
            .args(["enable", "--now", LINUX_SYSTEMD_UNIT])
            .output()?;
        if !enable.status.success() {
            let stderr = String::from_utf8_lossy(&enable.stderr);
            if stderr.to_ascii_lowercase().contains("access denied")
                || stderr.to_ascii_lowercase().contains("permission denied")
            {
                return Err(KraitError::ElevationRequired {
                    action: "install_and_start_service".to_string(),
                });
            }
            return Err(KraitError::Io(std::io::Error::other(stderr.into_owned())));
        }
        Ok(())
    }

    fn stop_and_uninstall_service(&self) -> KraitResult<()> {
        let unit_path = Self::unit_path();
        if !unit_path.exists() {
            return Ok(());
        }
        if !is_root() {
            return Err(KraitError::ElevationRequired {
                action: "stop_and_uninstall_service".to_string(),
            });
        }
        let _ = Command::new("systemctl")
            .args(["disable", "--now", LINUX_SYSTEMD_UNIT])
            .output();
        fs::remove_file(&unit_path)?;
        let _ = Command::new("systemctl").arg("daemon-reload").output();
        Ok(())
    }
}

struct LinuxNetworkBackend;

impl LinuxNetworkBackend {
    fn build_socket_inode_map() -> HashMap<u64, (u32, String, Option<PathBuf>)> {
        let mut map = HashMap::new();
        let Ok(proc_entries) = fs::read_dir("/proc") else {
            return map;
        };
        for item in proc_entries.flatten() {
            let file_name = item.file_name();
            let Some(pid_str) = file_name.to_str() else {
                continue;
            };
            let Ok(pid) = pid_str.parse::<u32>() else {
                continue;
            };
            let proc_dir = item.path();
            let Ok(fd_entries) = fs::read_dir(proc_dir.join("fd")) else {
                continue;
            };
            let mut proc_meta: Option<(String, Option<PathBuf>)> = None;
            for fd in fd_entries.flatten() {
                let Ok(target) = fs::read_link(fd.path()) else {
                    continue;
                };
                let target_str = target.to_string_lossy();
                let Some(inner) = target_str
                    .strip_prefix("socket:[")
                    .and_then(|s| s.strip_suffix(']'))
                else {
                    continue;
                };
                let Ok(inode) = inner.parse::<u64>() else {
                    continue;
                };
                let (name, exe) = proc_meta.get_or_insert_with(|| {
                    let comm = fs::read_to_string(proc_dir.join("comm"))
                        .ok()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| format!("pid-{pid}"));
                    let exe_path = fs::read_link(proc_dir.join("exe")).ok();
                    (comm, exe_path)
                });
                map.entry(inode)
                    .or_insert_with(|| (pid, name.clone(), exe.clone()));
            }
        }
        map
    }

    fn read_local_root_ca_names() -> Vec<String> {
        let mut subjects = Vec::new();
        for dir in [
            Path::new("/usr/local/share/ca-certificates"),
            Path::new("/etc/pki/ca-trust/source/anchors"),
        ] {
            let Ok(entries) = fs::read_dir(dir) else {
                continue;
            };
            for item in entries.flatten() {
                let path = item.path();
                if !path.is_file() {
                    continue;
                }
                let ext = path
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(str::to_ascii_lowercase);
                if matches!(ext.as_deref(), Some("crt" | "pem" | "cer"))
                    && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
                {
                    subjects.push(stem.to_string());
                }
            }
        }
        subjects
    }
}

impl NetworkBackend for LinuxNetworkBackend {
    fn list_connections(&self) -> KraitResult<Vec<NetworkConnection>> {
        let inode_map = Self::build_socket_inode_map();
        let tables = [
            ("/proc/net/tcp", ConnectionProtocol::Tcp, false),
            ("/proc/net/tcp6", ConnectionProtocol::Tcp, true),
            ("/proc/net/udp", ConnectionProtocol::Udp, false),
            ("/proc/net/udp6", ConnectionProtocol::Udp, true),
        ];

        let mut out = Vec::new();
        for (path, protocol, ipv6) in tables {
            let Ok(contents) = fs::read_to_string(path) else {
                continue;
            };
            for (inode, mut conn) in parse_proc_net_table(&contents, protocol, ipv6) {
                if let Some((pid, name, exe)) = inode_map.get(&inode) {
                    conn.pid = *pid;
                    conn.process_name = name.clone();
                    conn.exe_path = exe.clone();
                }
                out.push(conn);
            }
        }
        Ok(out)
    }

    fn audit_network_config(&self) -> KraitResult<Vec<NetworkAuditFinding>> {
        let mut findings = Vec::new();

        let env_pairs: Vec<(&str, String)> = [
            "HTTP_PROXY",
            "http_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "ALL_PROXY",
            "all_proxy",
        ]
        .into_iter()
        .filter_map(|key| std::env::var(key).ok().map(|v| (key, v)))
        .collect();
        findings.extend(parse_proxy_env_vars(&env_pairs));

        if let Ok(resolv) = fs::read_to_string("/etc/resolv.conf") {
            findings.extend(parse_resolv_conf_custom_dns(&resolv));
        }

        let local_cas = Self::read_local_root_ca_names();
        findings.extend(parse_user_root_ca_names(
            &local_cas,
            "Linux Local Root CA Anchors",
        ));

        Ok(findings)
    }
}

struct LinuxPrivacyBackend;

impl LinuxPrivacyBackend {
    fn run_clip_cmd(program: &str, args: &[&str]) -> Option<String> {
        let bytes = read_command_stdout_bounded(program, args, MAX_CLIPBOARD_TRANSIENT_BYTES + 4)?;
        match std::str::from_utf8(bytes.as_slice()) {
            Ok(raw) => truncate_clipboard_transient(raw),
            Err(_) => {
                let lossy =
                    zeroize::Zeroizing::new(String::from_utf8_lossy(bytes.as_slice()).into_owned());
                truncate_clipboard_transient(&lossy)
            }
        }
    }
}

impl PrivacyBackend for LinuxPrivacyBackend {
    fn list_media_usage(&self) -> KraitResult<Vec<MediaUsageEntry>> {
        let mut entries = Vec::new();
        let mut seen: HashSet<(MediaDeviceKind, u32)> = HashSet::new();
        let Ok(proc_entries) = fs::read_dir("/proc") else {
            return Ok(entries);
        };

        for item in proc_entries.flatten() {
            let file_name = item.file_name();
            let Some(pid_str) = file_name.to_str() else {
                continue;
            };
            let Ok(pid) = pid_str.parse::<u32>() else {
                continue;
            };
            let proc_dir = item.path();
            let Ok(fd_entries) = fs::read_dir(proc_dir.join("fd")) else {
                continue;
            };
            for fd in fd_entries.flatten() {
                let Ok(target) = fs::read_link(fd.path()) else {
                    continue;
                };
                let target_str = target.to_string_lossy();
                let device = if target_str.starts_with("/dev/video") {
                    Some(MediaDeviceKind::Camera)
                } else if target_str.starts_with("/dev/snd/pcm") && target_str.ends_with('c') {
                    Some(MediaDeviceKind::Microphone)
                } else {
                    None
                };
                let Some(device) = device else {
                    continue;
                };
                if !seen.insert((device, pid)) {
                    continue;
                }
                let app_name = fs::read_to_string(proc_dir.join("comm"))
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("pid-{pid}"));
                let exe_path = fs::read_link(proc_dir.join("exe")).ok();
                entries.push(MediaUsageEntry {
                    device,
                    pid: Some(pid),
                    app_name,
                    exe_path,
                    active: true,
                    detail: target_str.into_owned(),
                });
            }
        }
        Ok(entries)
    }

    fn read_clipboard_text_transient(&self) -> KraitResult<Option<String>> {
        if std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
            && let Some(text) =
                Self::run_clip_cmd("wl-paste", &["--no-newline", "--type", "text/plain"])
        {
            return Ok(Some(text));
        }
        if std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty()) {
            if let Some(text) = Self::run_clip_cmd("xclip", &["-o", "-selection", "clipboard"]) {
                return Ok(Some(text));
            }
            if let Some(text) = Self::run_clip_cmd("xsel", &["--clipboard", "--output"]) {
                return Ok(Some(text));
            }
        }
        Ok(None)
    }
}

struct LinuxAppInventoryBackend;

impl LinuxAppInventoryBackend {
    fn scan_desktop_dir(dir: &Path, by_id: &mut BTreeMap<String, InstalledAppInfo>) {
        const MAX_DESKTOP_FILE_BYTES: u64 = 256 * 1024;
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for item in entries.flatten() {
            let path = item.path();
            if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
                continue;
            }
            let Ok(bytes) = read_bounded_file_with_limit(&path, MAX_DESKTOP_FILE_BYTES) else {
                continue;
            };
            let Ok(contents) = String::from_utf8(bytes) else {
                continue;
            };
            if let Some(app) = parse_linux_desktop_app(&contents, &path) {
                by_id.insert(app.id.clone(), app);
            }
        }
    }
}

impl AppInventoryBackend for LinuxAppInventoryBackend {
    fn list_installed_apps(&self) -> KraitResult<Vec<InstalledAppInfo>> {
        let mut by_id = BTreeMap::new();
        Self::scan_desktop_dir(Path::new("/usr/share/applications"), &mut by_id);
        Self::scan_desktop_dir(Path::new("/usr/local/share/applications"), &mut by_id);
        Self::scan_desktop_dir(
            Path::new("/var/lib/flatpak/exports/share/applications"),
            &mut by_id,
        );
        let user_apps_dir = std::env::var_os("XDG_DATA_HOME")
            .filter(|v| !v.is_empty())
            .map(|xdg| PathBuf::from(xdg).join("applications"))
            .or_else(|| {
                std::env::var_os("HOME").map(|h| {
                    PathBuf::from(h)
                        .join(".local")
                        .join("share")
                        .join("applications")
                })
            });
        if let Some(dir) = user_apps_dir {
            Self::scan_desktop_dir(&dir, &mut by_id);
        }

        let mut apps: Vec<InstalledAppInfo> = by_id.into_values().collect();
        apps.sort_by_cached_key(|a| a.display_name.to_ascii_lowercase());
        Ok(apps)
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
        idle: Arc::new(LinuxIdleBackend),
        gpu: Arc::new(LinuxGpuBackend),
        tamper: Arc::new(LinuxTamperBackend),
        service: Arc::new(LinuxServiceBackend),
        network: Arc::new(LinuxNetworkBackend),
        privacy: Arc::new(LinuxPrivacyBackend),
        apps: Arc::new(LinuxAppInventoryBackend),
    }
}
