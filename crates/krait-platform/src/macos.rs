//! macOS 13+ platform adapter isolating POSIX/macOS calls.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use krait_common::elevation::{ElevatedRequest, ElevatedResponse};
use krait_common::error::{KraitError, KraitResult};
use krait_common::guard::{GpuMetrics, TamperFinding, TamperKind, TamperRepairResult};
use krait_common::i18n::LocalizedText;
use krait_common::models::{
    BatteryInfo, DriveInfo, ProcessControlAction, ProcessInfo, SleepBlocker, SmartHealth,
    StartupEntry, StartupScope,
};
use krait_common::privacy::{
    InstalledAppInfo, MediaDeviceKind, MediaUsageEntry, NetworkAuditFinding, NetworkConnection,
};
use krait_common::safety::validate_controllable_process;
use krait_common::security::SignatureStatus;
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

use crate::PlatformBundle;
use crate::parsers::{
    MACOS_LAUNCHD_LABEL, MAX_CLIPBOARD_TRANSIENT_BYTES, hosts_tamper_finding_id,
    launchd_domain_for_entry, parse_btm_dump, parse_codesign_output, parse_hosts_tampering,
    parse_ioreg_battery_plist, parse_ioreg_hid_idle_secs, parse_launchd_plist,
    parse_lsof_network_output, parse_macos_app_plist_bytes, parse_macos_gpu_plist,
    parse_macos_trust_settings_subjects, parse_pmset_assertions, parse_scutil_proxy_and_dns,
    parse_smartctl_json, parse_spctl_and_csrutil, parse_user_root_ca_names,
    remove_hosts_hijack_line, render_macos_launchd_plist, truncate_clipboard_transient,
    validate_daemon_binary_path, validate_startup_file_in_roots, validate_startup_label,
};
use crate::shared::{
    GuardedTrash, OwnerOnlySecretBackend, SysinfoProcessState, clamp_memory_limits,
    create_secure_unix_temp_pair, list_drives_sysinfo, read_bounded_file, resolve_elevate_binary,
    shell_single_quote, validate_signature_target_path,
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
            StartupScope::User,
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
                let domain =
                    launchd_domain_for_entry(&entry.source_kind, entry.scope, current_uid())?;
                let mut allowed_roots = Vec::new();
                let user_agents = std::env::var_os("HOME")
                    .map(|home| PathBuf::from(home).join("Library").join("LaunchAgents"));
                if entry.source_kind == "launchd_daemon" {
                    allowed_roots.push(Path::new("/Library/LaunchDaemons"));
                } else {
                    if let Some(ref ua) = user_agents {
                        allowed_roots.push(ua.as_path());
                    }
                    allowed_roots.push(Path::new("/Library/LaunchAgents"));
                }
                let plist_path = validate_startup_file_in_roots(
                    Path::new(&entry.source_location),
                    &allowed_roots,
                    Some("plist"),
                    true,
                    false,
                )?;
                let plist_str = plist_path.to_string_lossy();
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

struct MacosSignatureBackend;

impl SignatureBackend for MacosSignatureBackend {
    fn verify_file_signature(&self, path: &Path) -> KraitResult<SignatureStatus> {
        validate_signature_target_path(path, true)?;

        let verify_out = Command::new("codesign")
            .args(["--verify", "--deep", "--strict", "--verbose=2", "--"])
            .arg(path)
            .output()?;

        let mut stdout = String::from_utf8_lossy(&verify_out.stdout).into_owned();
        let mut stderr = String::from_utf8_lossy(&verify_out.stderr).into_owned();

        if verify_out.status.success()
            && let Ok(detail_out) = Command::new("codesign")
                .args(["-dv", "--verbose=2", "--"])
                .arg(path)
                .output()
        {
            if !detail_out.stdout.is_empty() {
                stdout.push('\n');
                stdout.push_str(&String::from_utf8_lossy(&detail_out.stdout));
            }
            if !detail_out.stderr.is_empty() {
                stderr.push('\n');
                stderr.push_str(&String::from_utf8_lossy(&detail_out.stderr));
            }
        }

        Ok(parse_codesign_output(
            verify_out.status.success(),
            &stdout,
            &stderr,
        ))
    }
}

struct MachTaskGuard {
    self_task: mach2::port::mach_port_t,
    task: mach2::port::mach_port_t,
    owned: bool,
}

impl Drop for MachTaskGuard {
    fn drop(&mut self) {
        if self.owned && self.task != mach2::port::MACH_PORT_NULL && self.task != self.self_task {
            // SAFETY: `self.task` is an exclusively owned Mach send right obtained from `task_for_pid`.
            let _ = unsafe { mach2::mach_port::mach_port_deallocate(self.self_task, self.task) };
        }
    }
}

struct MacosMemoryBackend;

impl MemoryBackend for MacosMemoryBackend {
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

        let pid_i32 = libc::c_int::try_from(pid)
            .map_err(|_| KraitError::InvalidInput(format!("invalid process id: {pid}")))?;

        // SAFETY: `mach_task_self` returns the calling task port and is safe in normal user-space operation.
        let self_task = unsafe { mach2::traps::mach_task_self() };
        let is_self = pid == std::process::id();
        let task_guard = if is_self {
            MachTaskGuard {
                self_task,
                task: self_task,
                owned: false,
            }
        } else {
            let mut task: mach2::port::mach_port_t = mach2::port::MACH_PORT_NULL;
            // SAFETY: `self_task` is valid and `task` is an initialized out-pointer; owned by `MachTaskGuard` on success.
            let kr = unsafe { mach2::traps::task_for_pid(self_task, pid_i32, &mut task) };
            if kr != mach2::kern_return::KERN_SUCCESS || task == mach2::port::MACH_PORT_NULL {
                return Err(KraitError::ElevationRequired {
                    action: "read_process_memory".to_string(),
                });
            }
            MachTaskGuard {
                self_task,
                task,
                owned: true,
            }
        };

        let mut chunks = Vec::new();
        let mut address: mach2::vm_types::mach_vm_address_t = 0;
        let mut total_read: usize = 0;

        while total_read < max_total {
            let mut region_size: mach2::vm_types::mach_vm_size_t = 0;
            let mut info = mach2::vm_region::vm_region_basic_info_64::default();
            let mut count: mach2::message::mach_msg_type_number_t =
                mach2::vm_region::VM_REGION_BASIC_INFO_COUNT_64;
            let mut object_name: mach2::port::mach_port_t = mach2::port::MACH_PORT_NULL;

            // SAFETY: `task_guard.task` is a valid task port, `info` matches `VM_REGION_BASIC_INFO_COUNT_64`,
            // and `object_name` (if non-null) is deallocated immediately below.
            let kr = unsafe {
                mach2::vm::mach_vm_region(
                    task_guard.task,
                    &mut address,
                    &mut region_size,
                    mach2::vm_region::VM_REGION_BASIC_INFO_64,
                    (&raw mut info).cast::<libc::c_int>(),
                    &mut count,
                    &mut object_name,
                )
            };
            if object_name != mach2::port::MACH_PORT_NULL {
                // SAFETY: `object_name` is a fresh send right returned by `mach_vm_region`.
                let _ = unsafe { mach2::mach_port::mach_port_deallocate(self_task, object_name) };
            }
            if kr != mach2::kern_return::KERN_SUCCESS || region_size == 0 {
                break;
            }

            if (info.protection & mach2::vm_prot::VM_PROT_READ) != 0 {
                let remaining = max_total.saturating_sub(total_read);
                let to_read = usize::try_from(region_size)
                    .unwrap_or(usize::MAX)
                    .min(max_region)
                    .min(remaining);
                if to_read > 0 {
                    let mut buf = vec![0u8; to_read];
                    let mut out_size: mach2::vm_types::mach_vm_size_t = 0;
                    // SAFETY: `task_guard.task` is valid and `buf` has `to_read` writable bytes alive during the call.
                    let read_kr = unsafe {
                        mach2::vm::mach_vm_read_overwrite(
                            task_guard.task,
                            address,
                            to_read as mach2::vm_types::mach_vm_size_t,
                            buf.as_mut_ptr() as mach2::vm_types::mach_vm_address_t,
                            &mut out_size,
                        )
                    };
                    if read_kr == mach2::kern_return::KERN_SUCCESS && out_size > 0 {
                        let keep = usize::try_from(out_size).unwrap_or(0).min(to_read);
                        if keep > 0 {
                            buf.truncate(keep);
                            total_read = total_read.saturating_add(keep);
                            chunks.push(MemoryChunk {
                                base_address: address,
                                bytes: buf,
                            });
                        }
                    }
                }
            }

            let Some(next_addr) = address.checked_add(region_size) else {
                break;
            };
            address = next_addr;
        }

        Ok(chunks)
    }
}

struct MacosIdleBackend;

impl IdleBackend for MacosIdleBackend {
    fn user_idle_secs(&self) -> KraitResult<u64> {
        let output = match Command::new("ioreg")
            .args(["-c", "IOHIDSystem", "-d", "4"])
            .output()
        {
            Ok(out) => out,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(0),
            Err(err) => return Err(KraitError::Io(err)),
        };
        if !output.status.success() {
            return Ok(0);
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        Ok(parse_ioreg_hid_idle_secs(&stdout).unwrap_or(0))
    }
}

struct MacosGpuBackend;

impl GpuBackend for MacosGpuBackend {
    fn query_gpus(&self) -> KraitResult<Vec<GpuMetrics>> {
        let output = match Command::new("ioreg")
            .args(["-r", "-d", "1", "-w", "0", "-c", "IOAccelerator", "-a"])
            .output()
        {
            Ok(out) => out,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(KraitError::Io(err)),
        };
        if !output.status.success() || output.stdout.is_empty() {
            return Ok(Vec::new());
        }
        let xml = String::from_utf8_lossy(&output.stdout);
        Ok(parse_macos_gpu_plist(&xml))
    }
}

struct MacosTamperBackend;

impl MacosTamperBackend {
    fn run_text_command(program: &str, args: &[&str]) -> Option<String> {
        let out = Command::new(program).args(args).output().ok()?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let combined = format!("{stdout}\n{stderr}");
        if combined.trim().is_empty() {
            None
        } else {
            Some(combined)
        }
    }
}

impl TamperBackend for MacosTamperBackend {
    fn audit_tampering(&self) -> KraitResult<Vec<TamperFinding>> {
        let mut findings = Vec::new();
        if let Ok(contents) = fs::read_to_string("/etc/hosts") {
            findings.extend(parse_hosts_tampering(&contents));
        }
        let spctl_out = Self::run_text_command("spctl", &["--status"]);
        let csrutil_out = Self::run_text_command("csrutil", &["status"]);
        findings.extend(parse_spctl_and_csrutil(
            spctl_out.as_deref(),
            csrutil_out.as_deref(),
        ));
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
            TamperKind::SipDisabled => Ok(TamperRepairResult {
                finding_id: "tamper:macos:sip".to_string(),
                repaired: false,
                detail: LocalizedText::new("tamper.manual_sip_hint"),
            }),
            TamperKind::GatekeeperDisabled => Ok(TamperRepairResult {
                finding_id: "tamper:macos:gatekeeper".to_string(),
                repaired: false,
                detail: LocalizedText::new("tamper.manual_gatekeeper_hint"),
            }),
            TamperKind::DefenderExclusion | TamperKind::LdSoPreload => Err(
                KraitError::InvalidInput("tamper kind is not applicable on macOS".into()),
            ),
        }
    }
}

struct MacosServiceBackend;

impl MacosServiceBackend {
    fn plist_path() -> PathBuf {
        PathBuf::from(format!(
            "/Library/LaunchDaemons/{MACOS_LAUNCHD_LABEL}.plist"
        ))
    }

    fn service_target() -> String {
        format!("system/{MACOS_LAUNCHD_LABEL}")
    }
}

impl ServiceBackend for MacosServiceBackend {
    fn service_status(&self) -> KraitResult<(bool, bool)> {
        let installed = Self::plist_path().is_file();
        let running = match Command::new("launchctl")
            .args(["print", &Self::service_target()])
            .output()
        {
            Ok(out) if out.status.success() => {
                let stdout = String::from_utf8_lossy(&out.stdout);
                stdout.contains("state = running") || stdout.contains("pid = ")
            }
            _ => false,
        };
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
        let plist_path = Self::plist_path();
        if let Ok(meta) = fs::symlink_metadata(&plist_path)
            && meta.file_type().is_symlink()
        {
            return Err(KraitError::InvalidInput(
                "launchd plist destination must not be a symlink".into(),
            ));
        }

        let plist_xml = render_macos_launchd_plist(&validated)?;
        fs::write(&plist_path, plist_xml)?;
        fs::set_permissions(&plist_path, fs::Permissions::from_mode(0o644))?;

        let target = Self::service_target();
        let _ = Command::new("launchctl")
            .args(["bootout", &target])
            .output();

        let bootstrap = Command::new("launchctl")
            .args(["bootstrap", "system"])
            .arg(&plist_path)
            .output()?;
        if !bootstrap.status.success() {
            let stderr = String::from_utf8_lossy(&bootstrap.stderr);
            return Err(KraitError::Io(std::io::Error::other(stderr.into_owned())));
        }

        let _ = Command::new("launchctl")
            .args(["kickstart", "-k", &target])
            .output();
        Ok(())
    }

    fn stop_and_uninstall_service(&self) -> KraitResult<()> {
        let plist_path = Self::plist_path();
        if !plist_path.exists() {
            return Ok(());
        }
        if !is_root() {
            return Err(KraitError::ElevationRequired {
                action: "stop_and_uninstall_service".to_string(),
            });
        }
        let target = Self::service_target();
        let _ = Command::new("launchctl")
            .args(["bootout", &target])
            .output();
        fs::remove_file(&plist_path)?;
        Ok(())
    }
}

struct MacosNetworkBackend;

impl MacosNetworkBackend {
    fn snapshot_process_metadata() -> HashMap<u32, (String, Option<PathBuf>)> {
        let mut map = HashMap::new();
        let Ok(mut sys) = System::new() else {
            return map;
        };
        sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing().with_exe(UpdateKind::OnlyIfNotSet),
        );
        for (pid, proc_info) in sys.processes() {
            map.insert(
                pid.as_u32(),
                (
                    proc_info.name().to_string_lossy().into_owned(),
                    proc_info.exe().map(Path::to_path_buf),
                ),
            );
        }
        map
    }
}

impl NetworkBackend for MacosNetworkBackend {
    fn list_connections(&self) -> KraitResult<Vec<NetworkConnection>> {
        let output = match Command::new("lsof")
            .args(["-nP", "-iTCP", "-iUDP"])
            .output()
        {
            Ok(out) => out,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(KraitError::Io(err)),
        };
        if output.stdout.is_empty() {
            return Ok(Vec::new());
        }
        let proc_map = Self::snapshot_process_metadata();
        let mut conns = parse_lsof_network_output(&String::from_utf8_lossy(&output.stdout));
        for conn in &mut conns {
            if let Some((full_name, exe)) = proc_map.get(&conn.pid) {
                if !full_name.is_empty() {
                    conn.process_name = full_name.clone();
                }
                conn.exe_path = exe.clone();
            }
        }
        Ok(conns)
    }

    fn audit_network_config(&self) -> KraitResult<Vec<NetworkAuditFinding>> {
        let proxy_out = Command::new("scutil")
            .arg("--proxy")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
        let dns_out = Command::new("scutil")
            .arg("--dns")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned());

        let mut findings = parse_scutil_proxy_and_dns(proxy_out.as_deref(), dns_out.as_deref());

        if let Ok(out) = Command::new("security").arg("dump-trust-settings").output()
            && out.status.success()
        {
            let subjects =
                parse_macos_trust_settings_subjects(&String::from_utf8_lossy(&out.stdout));
            findings.extend(parse_user_root_ca_names(
                &subjects,
                "macOS User Trust Settings",
            ));
        }

        Ok(findings)
    }
}

struct MacosPrivacyBackend;

impl PrivacyBackend for MacosPrivacyBackend {
    fn list_media_usage(&self) -> KraitResult<Vec<MediaUsageEntry>> {
        let output = match Command::new("pmset").args(["-g", "assertions"]).output() {
            Ok(out) if out.status.success() => out,
            _ => return Ok(Vec::new()),
        };
        let blockers = parse_pmset_assertions(&String::from_utf8_lossy(&output.stdout));
        let mut entries = Vec::new();
        for blocker in blockers {
            let combined = format!(
                "{} {} {}",
                blocker.process_or_source, blocker.category, blocker.reason
            )
            .to_ascii_lowercase();
            let device = if combined.contains("camera")
                || combined.contains("avcapture")
                || combined.contains("vdcassistant")
            {
                Some(MediaDeviceKind::Camera)
            } else if combined.contains("com.apple.audio")
                || combined.contains("coreaudio")
                || combined.contains("microphone")
            {
                Some(MediaDeviceKind::Microphone)
            } else {
                None
            };
            let Some(device) = device else {
                continue;
            };
            let app_name = blocker
                .process_or_source
                .split_once(" (pid ")
                .map_or(blocker.process_or_source.as_str(), |(name, _)| name)
                .trim()
                .to_string();
            let pid = blocker
                .process_or_source
                .split_once(" (pid ")
                .and_then(|(_, rest)| rest.strip_suffix(')'))
                .and_then(|digits| digits.trim().parse::<u32>().ok());
            entries.push(MediaUsageEntry {
                device,
                pid,
                app_name,
                exe_path: None,
                active: true,
                detail: format!("{}: {}", blocker.category, blocker.reason),
            });
        }
        Ok(entries)
    }

    fn read_clipboard_text_transient(&self) -> KraitResult<Option<String>> {
        let output = match Command::new("pbpaste").output() {
            Ok(out) if out.status.success() => out,
            _ => return Ok(None),
        };
        let cap = output.stdout.len().min(MAX_CLIPBOARD_TRANSIENT_BYTES + 4);
        let raw = String::from_utf8_lossy(output.stdout.get(..cap).unwrap_or(&[]));
        Ok(truncate_clipboard_transient(&raw))
    }
}

struct MacosAppInventoryBackend;

impl MacosAppInventoryBackend {
    fn scan_apps_dir(dir: &Path, seen: &mut HashSet<String>, out: &mut Vec<InstalledAppInfo>) {
        const MAX_PLIST_BYTES: u64 = 2 * 1024 * 1024;
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for item in entries.flatten() {
            let path = item.path();
            if path.extension().and_then(|e| e.to_str()) != Some("app") || !path.is_dir() {
                continue;
            }
            let plist_path = path.join("Contents").join("Info.plist");
            let Ok(meta) = fs::metadata(&plist_path) else {
                continue;
            };
            if !meta.is_file() || meta.len() > MAX_PLIST_BYTES {
                continue;
            }
            let Ok(bytes) = fs::read(&plist_path) else {
                continue;
            };
            if let Some(app) = parse_macos_app_plist_bytes(&bytes, &path)
                && seen.insert(app.id.clone())
            {
                out.push(app);
            }
        }
    }
}

impl AppInventoryBackend for MacosAppInventoryBackend {
    fn list_installed_apps(&self) -> KraitResult<Vec<InstalledAppInfo>> {
        let mut seen = HashSet::new();
        let mut apps = Vec::new();
        Self::scan_apps_dir(Path::new("/Applications"), &mut seen, &mut apps);
        Self::scan_apps_dir(Path::new("/Applications/Utilities"), &mut seen, &mut apps);
        Self::scan_apps_dir(Path::new("/System/Applications"), &mut seen, &mut apps);
        if let Some(home) = std::env::var_os("HOME") {
            let user_apps = PathBuf::from(home).join("Applications");
            Self::scan_apps_dir(&user_apps, &mut seen, &mut apps);
        }
        apps.sort_by_cached_key(|a| a.display_name.to_ascii_lowercase());
        Ok(apps)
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
        signatures: Arc::new(MacosSignatureBackend),
        memory: Arc::new(MacosMemoryBackend),
        secrets: Arc::new(OwnerOnlySecretBackend),
        idle: Arc::new(MacosIdleBackend),
        gpu: Arc::new(MacosGpuBackend),
        tamper: Arc::new(MacosTamperBackend),
        service: Arc::new(MacosServiceBackend),
        network: Arc::new(MacosNetworkBackend),
        privacy: Arc::new(MacosPrivacyBackend),
        apps: Arc::new(MacosAppInventoryBackend),
    }
}
