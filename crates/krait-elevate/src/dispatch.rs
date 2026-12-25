//! Strict request parsing, safety re-validation, and dispatch for `krait-elevate`.

use std::collections::HashSet;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, bail};
use krait_common::elevation::{ElevatedRequest, ElevatedResponse, extract_startup_folder_new_path};
use krait_common::error::KraitError;
use krait_common::guard::{ServiceAction, TamperKind};
use krait_common::i18n::LocalizedText;
use krait_common::models::{StartupEntry, StartupScope};
use krait_common::safety::validate_controllable_process;
use krait_common::security::{RamRuleMatch, SignatureStatus};
use krait_engine::yara_engine::YaraEngine;
use krait_ipc::transport::{
    AllowedPeer, remove_authorized_peer_file, system_service_data_dir, write_authorized_peer_file,
};
use krait_platform::PlatformBundle;
use krait_platform::parsers::{
    validate_daemon_binary_path, validate_scheduled_task_uri, validate_startup_label,
    validate_systemd_unit_name,
};

/// Maximum serialized request payload accepted by `krait-elevate` (64 KiB).
pub const MAX_REQUEST_BYTES: usize = 64 * 1024;

const MAX_FIELD_BYTES: usize = 4096;
const MAX_COMMAND_BYTES: usize = 8192;
const MAX_PUBLISHER_BYTES: usize = 1024;
const MAX_PROCESS_NAME_CHARS: usize = 260;
const MAX_RAM_REGION_BYTES: usize = 8 * 1024 * 1024;
const MAX_RAM_TOTAL_BYTES: usize = 64 * 1024 * 1024;
const RAM_SCAN_TIMEOUT: Duration = Duration::from_secs(5);

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

/// Enforces [`MAX_REQUEST_BYTES`] and strictly deserializes an [`ElevatedRequest`].
///
/// Unknown top-level fields, unknown nested fields inside `SetStartupEnabled.entry`,
/// unknown `type` tags, duplicate top-level keys, and trailing non-whitespace bytes
/// are all rejected with `ElevatedResponse::Error { code: "invalid_input", .. }`.
#[allow(clippy::result_large_err)]
pub fn parse_request_bytes(bytes: &[u8]) -> Result<ElevatedRequest, ElevatedResponse> {
    if bytes.len() > MAX_REQUEST_BYTES {
        return Err(invalid_input_response(format!(
            "request payload exceeds maximum size of {MAX_REQUEST_BYTES} bytes"
        )));
    }
    serde_json::from_slice::<ElevatedRequest>(bytes)
        .map_err(|err| invalid_input_response(format!("malformed elevated request: {err}")))
}

/// Validates and dispatches a single allowlisted [`ElevatedRequest`].
#[must_use]
pub fn handle_request(req: ElevatedRequest, platform: &PlatformBundle) -> ElevatedResponse {
    handle_request_with_daemon_path(req, platform, None)
}

/// Validates and dispatches a single allowlisted [`ElevatedRequest`], optionally accepting a
/// Rust-only `daemon_binary_override` for unit tests (never exposed to JSON or CLI input).
#[must_use]
pub fn handle_request_with_daemon_path(
    req: ElevatedRequest,
    platform: &PlatformBundle,
    daemon_binary_override: Option<&Path>,
) -> ElevatedResponse {
    handle_request_with_context(req, platform, daemon_binary_override, None, None)
}

/// Validates and dispatches a single allowlisted [`ElevatedRequest`] with optional caller peer
/// authorization metadata and Rust-only test path overrides (never exposed to JSON or CLI input).
#[must_use]
pub fn handle_request_with_context(
    req: ElevatedRequest,
    platform: &PlatformBundle,
    daemon_binary_override: Option<&Path>,
    caller_peer: Option<&AllowedPeer>,
    system_data_dir_override: Option<&Path>,
) -> ElevatedResponse {
    match req {
        ElevatedRequest::QuerySmart => match platform.hardware.query_smart() {
            Ok(items) => ElevatedResponse::Smart { items },
            Err(err) => error_from_krait(err),
        },
        ElevatedRequest::QuerySleepBlockers => match platform.hardware.query_sleep_blockers() {
            Ok(items) => ElevatedResponse::SleepBlockers { items },
            Err(err) => error_from_krait(err),
        },
        ElevatedRequest::SetStartupEnabled { mut entry, enabled } => {
            entry.verified_signature = false;
            entry.signature_status = SignatureStatus::Unknown;
            entry.impact_is_estimate = true;
            if let Err(err) = validate_startup_entry(&entry) {
                return error_from_krait(err);
            }
            match platform.startup.set_startup_enabled(&entry, enabled) {
                Ok(undo_payload) => {
                    entry.enabled = enabled;
                    if entry.source_kind == "startup_folder"
                        && let Some(new_path) = extract_startup_folder_new_path(&undo_payload)
                    {
                        entry.source_location = new_path;
                    }
                    entry.verified_signature = false;
                    entry.signature_status = SignatureStatus::Unknown;
                    entry.impact_is_estimate = true;
                    ElevatedResponse::StartupUpdated {
                        entry,
                        undo_payload,
                    }
                }
                Err(err) => error_from_krait(err),
            }
        }
        ElevatedRequest::ControlProcess { pid, name, action } => {
            if let Err(err) = validate_controllable_process(pid, &name) {
                return error_from_krait(err);
            }
            if name.trim().is_empty() || name.len() > MAX_FIELD_BYTES || has_control_char(&name) {
                return invalid_input_response("invalid process name");
            }
            match platform.processes.apply_control(pid, &name, action) {
                Ok(()) => ElevatedResponse::ProcessControlled,
                Err(err) => error_from_krait(err),
            }
        }
        ElevatedRequest::ScanProcessMemory {
            pid,
            name,
            max_region_bytes,
            max_total_bytes,
        } => handle_scan_process_memory(pid, &name, max_region_bytes, max_total_bytes, platform),
        ElevatedRequest::ManageDaemonService { action } => handle_manage_daemon_service(
            action,
            platform,
            daemon_binary_override,
            caller_peer,
            system_data_dir_override,
        ),
        ElevatedRequest::RepairTampering { kind, target } => {
            handle_repair_tampering(kind, &target, platform)
        }
    }
}

fn handle_manage_daemon_service(
    action: ServiceAction,
    platform: &PlatformBundle,
    daemon_binary_override: Option<&Path>,
    caller_peer: Option<&AllowedPeer>,
    system_data_dir_override: Option<&Path>,
) -> ElevatedResponse {
    let sys_data_dir = system_data_dir_override
        .map(Path::to_path_buf)
        .unwrap_or_else(system_service_data_dir);

    match action {
        ServiceAction::InstallAndStart => {
            let daemon_bin = match daemon_binary_override {
                Some(path) => match validate_daemon_binary_path(path) {
                    Ok(valid) => valid,
                    Err(err) => return error_from_krait(err),
                },
                None => match resolve_sibling_daemon_binary() {
                    Ok(valid) => valid,
                    Err(err) => return error_from_krait(err),
                },
            };
            // Persist the single authorized installing user BEFORE starting the service so the
            // newly started `kraitd --service` grants IPC access to that user on first bind.
            if let Some(peer) = caller_peer
                && let Err(err) = write_authorized_peer_file(&sys_data_dir, peer)
            {
                return error_from_krait(err);
            }
            if let Err(err) = platform.service.install_and_start_service(&daemon_bin) {
                return error_from_krait(err);
            }
        }
        ServiceAction::StopAndUninstall => {
            if let Err(err) = platform.service.stop_and_uninstall_service() {
                return error_from_krait(err);
            }
            let _ = remove_authorized_peer_file(&sys_data_dir);
        }
    }

    match platform.service.service_status() {
        Ok((installed, running)) => ElevatedResponse::ServiceManaged { installed, running },
        Err(err) => error_from_krait(err),
    }
}

fn preferred_host_sidecar_names() -> Vec<String> {
    let arch = std::env::consts::ARCH;
    #[cfg(target_os = "windows")]
    {
        vec![
            format!("kraitd-{arch}-pc-windows-msvc.exe"),
            format!("kraitd-{arch}-pc-windows-gnu.exe"),
        ]
    }
    #[cfg(target_os = "macos")]
    {
        vec![format!("kraitd-{arch}-apple-darwin")]
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        vec![
            format!("kraitd-{arch}-unknown-linux-gnu"),
            format!("kraitd-{arch}-unknown-linux-musl"),
        ]
    }
}

fn resolve_sibling_daemon_binary() -> Result<PathBuf, KraitError> {
    let exe = std::env::current_exe()?;
    let dir = exe
        .parent()
        .ok_or_else(|| KraitError::NotFound("current executable has no parent directory".into()))?;

    let exact_name = if cfg!(windows) {
        "kraitd.exe"
    } else {
        "kraitd"
    };
    let exact = dir.join(exact_name);
    if fs::symlink_metadata(&exact).is_ok() {
        return validate_daemon_binary_path(&exact);
    }

    // Prefer exact host target-triple sidecar name before generic sidecar scan.
    for preferred in preferred_host_sidecar_names() {
        let candidate = dir.join(preferred);
        if fs::symlink_metadata(&candidate).is_ok()
            && let Ok(valid) = validate_daemon_binary_path(&candidate)
        {
            return Ok(valid);
        }
    }

    // Fallback: Tauri target-tripled sidecar in the exact same directory.
    let mut candidates: Vec<PathBuf> = Vec::new();
    for entry in fs::read_dir(dir)?.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let stem = if cfg!(windows) {
            name.strip_prefix("kraitd-")
                .and_then(|rest| rest.strip_suffix(".exe"))
        } else {
            name.strip_prefix("kraitd-")
        };
        let is_sidecar = stem.is_some_and(|triple| {
            triple.split('-').count() >= 3
                && triple
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        });
        if is_sidecar && validate_daemon_binary_path(&path).is_ok() {
            candidates.push(path);
        }
    }
    candidates.sort();
    if let Some(first) = candidates.into_iter().next() {
        return Ok(first);
    }

    Err(KraitError::NotFound(format!(
        "sibling kraitd binary not found in {}",
        dir.display()
    )))
}

fn handle_repair_tampering(
    kind: TamperKind,
    target: &str,
    platform: &PlatformBundle,
) -> ElevatedResponse {
    if target.trim().is_empty() || target.len() > MAX_FIELD_BYTES || has_control_char(target) {
        return invalid_input_response(
            "tamper repair target must be non-empty, <= 4096 bytes, and contain no control characters",
        );
    }

    if kind == TamperKind::HostsHijack && targets_localhost_hosts_entry(target) {
        return error_from_krait(KraitError::SafetyViolation {
            reason: LocalizedText::new("safety.protected_path").with_param("target", target),
        });
    }

    match platform.tamper.repair_tampering(kind, target) {
        Ok(result) => ElevatedResponse::TamperingRepaired { result },
        Err(err) => error_from_krait(err),
    }
}

fn targets_localhost_hosts_entry(target: &str) -> bool {
    const PROTECTED_LOCALHOST_TOKENS: &[&str] = &[
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "broadcasthost",
    ];
    target.split_whitespace().any(|tok| {
        let norm = tok.trim().trim_end_matches('.').to_ascii_lowercase();
        PROTECTED_LOCALHOST_TOKENS.contains(&norm.as_str()) || norm.ends_with(".localhost")
    })
}

fn handle_scan_process_memory(
    pid: u32,
    name: &str,
    max_region_bytes: usize,
    max_total_bytes: usize,
    platform: &PlatformBundle,
) -> ElevatedResponse {
    if pid == 0 {
        return invalid_input_response("process id must be greater than 0");
    }
    if name.trim().is_empty()
        || name.chars().count() > MAX_PROCESS_NAME_CHARS
        || has_control_char(name)
    {
        return invalid_input_response("invalid process name");
    }
    if max_region_bytes == 0 || max_region_bytes > MAX_RAM_REGION_BYTES {
        return invalid_input_response(format!(
            "max_region_bytes must be between 1 and {MAX_RAM_REGION_BYTES}"
        ));
    }
    if max_total_bytes == 0 || max_total_bytes > MAX_RAM_TOTAL_BYTES {
        return invalid_input_response(format!(
            "max_total_bytes must be between 1 and {MAX_RAM_TOTAL_BYTES}"
        ));
    }

    let chunks =
        match platform
            .memory
            .read_process_memory_regions(pid, max_region_bytes, max_total_bytes)
        {
            Ok(chunks) => chunks,
            Err(err) => return error_from_krait(err),
        };

    let yara = match YaraEngine::compile_bundled_starter() {
        Ok(engine) => engine,
        Err(err) => return error_from_krait(err),
    };

    let mut remaining = max_total_bytes;
    let mut scanned_bytes: u64 = 0;
    let mut regions_scanned: u32 = 0;
    let mut matches: Vec<RamRuleMatch> = Vec::new();
    let mut seen: HashSet<(String, u64)> = HashSet::new();

    for chunk in &chunks {
        if remaining == 0 {
            break;
        }
        let take = chunk.bytes.len().min(max_region_bytes).min(remaining);
        if take == 0 {
            continue;
        }
        let Some(slice) = chunk.bytes.get(..take) else {
            continue;
        };
        remaining = remaining.saturating_sub(take);
        let region_size = u64::try_from(take).unwrap_or(u64::MAX);
        scanned_bytes = scanned_bytes.saturating_add(region_size);
        regions_scanned = regions_scanned.saturating_add(1);

        if let Ok(hits) = yara.scan_bytes(slice, RAM_SCAN_TIMEOUT) {
            for hit in hits {
                if seen.insert((hit.rule_name.clone(), chunk.base_address)) {
                    matches.push(RamRuleMatch {
                        rule_name: hit.rule_name,
                        severity_weight: hit.severity_weight,
                        region_address: chunk.base_address,
                        region_size,
                    });
                }
            }
        }
    }

    ElevatedResponse::ProcessMemoryMatches {
        matches,
        scanned_bytes,
        regions_scanned,
    }
}

/// Reads a bounded request JSON file, validates and dispatches it, and writes the
/// JSON [`ElevatedResponse`] without following symlinks or widening file permissions.
///
/// Both `request_path` and `response_path` must already exist as regular non-symlink
/// files inside the same non-symlink parent directory before dispatching or writing.
/// On Unix, files must have no group/other permissions (`mode & 0o077 == 0`), a single
/// hardlink (`nlink == 1`), a parent directory with no group/other access
/// (`mode & 0o077 == 0`), and matching owner UID across parent, request, and response;
/// opens use `O_NOFOLLOW | O_NONBLOCK` so a swapped FIFO cannot hang the helper.
/// On Windows, NTFS reparse points/symlinks are rejected using
/// `FILE_FLAG_OPEN_REPARSE_POINT` and metadata verification.
pub fn run_file_exchange(
    request_path: &Path,
    response_path: &Path,
    platform: &PlatformBundle,
) -> anyhow::Result<()> {
    let parent_meta = validate_shared_parent_dir(request_path, response_path)?;
    let req_file = open_secure_request_file(request_path, &parent_meta)
        .with_context(|| format!("invalid request file: {}", request_path.display()))?;
    let mut resp_file = open_secure_response_file(response_path, &req_file, &parent_meta)
        .with_context(|| format!("invalid response file: {}", response_path.display()))?;

    let caller_peer = extract_request_owner_peer(request_path, &req_file);

    let mut req_bytes = Vec::new();
    req_file
        .take((MAX_REQUEST_BYTES as u64).saturating_add(1))
        .read_to_end(&mut req_bytes)
        .context("failed to read request payload")?;

    let response = match parse_request_bytes(&req_bytes) {
        Ok(req) => handle_request_with_context(req, platform, None, caller_peer.as_ref(), None),
        Err(err_resp) => err_resp,
    };

    let resp_bytes =
        serde_json::to_vec(&response).context("failed to serialize elevated response")?;
    resp_file
        .set_len(0)
        .context("failed to truncate response file")?;
    resp_file
        .seek(SeekFrom::Start(0))
        .context("failed to rewind response file")?;
    resp_file
        .write_all(&resp_bytes)
        .context("failed to write response file")?;
    resp_file.sync_all().context("failed to sync response file")
}

/// Extracts the installing user's OS identity (`AllowedPeer`) from the verified request file.
#[must_use]
pub fn extract_request_owner_peer(request_path: &Path, req_file: &File) -> Option<AllowedPeer> {
    #[cfg(unix)]
    {
        let _ = request_path;
        use std::os::unix::fs::MetadataExt;
        req_file
            .metadata()
            .ok()
            .map(|meta| AllowedPeer::UnixUid(meta.uid()))
    }
    #[cfg(windows)]
    {
        let _ = req_file;
        windows_file_owner_sid(request_path).map(AllowedPeer::WindowsSid)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (request_path, req_file);
        None
    }
}

#[cfg(windows)]
fn windows_file_owner_sid(path: &Path) -> Option<String> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    use krait_ipc::transport::validate_windows_sid;
    use windows::Win32::Foundation::{ERROR_SUCCESS, HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{
        ConvertSidToStringSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
    };
    use windows::Win32::Security::{OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID};
    use windows::core::{PCWSTR, PWSTR};

    struct OwnedLocalMem(*mut c_void);
    impl Drop for OwnedLocalMem {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `GetNamedSecurityInfoW` or
                // `ConvertSidToStringSidW` and must be released with `LocalFree`.
                let _ = unsafe { LocalFree(Some(HLOCAL(self.0))) };
            }
        }
    }

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut owner_sid = PSID::default();
    let mut sd = PSECURITY_DESCRIPTOR::default();

    // SAFETY: `wide` is NUL-terminated UTF-16; `owner_sid` points inside `sd`, and `sd` is
    // freed by `_sd_guard` via `LocalFree` when this function returns.
    let status = unsafe {
        GetNamedSecurityInfoW(
            PCWSTR(wide.as_ptr()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut owner_sid),
            None,
            None,
            None,
            &mut sd,
        )
    };
    if status != ERROR_SUCCESS || sd.0.is_null() || owner_sid.is_invalid() {
        if !sd.0.is_null() {
            let _sd_guard = OwnedLocalMem(sd.0);
        }
        return None;
    }
    let _sd_guard = OwnedLocalMem(sd.0);

    let mut sid_pwstr = PWSTR::null();
    // SAFETY: `owner_sid` points inside live `_sd_guard`; `sid_pwstr` is freed by `_sid_guard`.
    unsafe { ConvertSidToStringSidW(owner_sid, &mut sid_pwstr) }.ok()?;
    let _sid_guard = OwnedLocalMem(sid_pwstr.0.cast::<c_void>());
    // SAFETY: `ConvertSidToStringSidW` returned a valid NUL-terminated UTF-16 string.
    let sid_str = unsafe { sid_pwstr.to_string() }.ok()?;
    if sid_str == "S-1-5-18" || !validate_windows_sid(&sid_str) {
        return None;
    }
    Some(sid_str)
}

fn validate_shared_parent_dir(
    request_path: &Path,
    response_path: &Path,
) -> anyhow::Result<Metadata> {
    let req_parent = request_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .context("request file must reside inside an explicit parent directory")?;
    let resp_parent = response_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .context("response file must reside inside an explicit parent directory")?;

    let req_parent_meta = fs::symlink_metadata(req_parent)
        .with_context(|| format!("invalid request parent directory: {}", req_parent.display()))?;
    validate_parent_dir_metadata(&req_parent_meta, "request")?;

    let resp_parent_meta = fs::symlink_metadata(resp_parent).with_context(|| {
        format!(
            "invalid response parent directory: {}",
            resp_parent.display()
        )
    })?;
    validate_parent_dir_metadata(&resp_parent_meta, "response")?;

    let req_canon =
        fs::canonicalize(req_parent).context("failed to canonicalize request parent")?;
    let resp_canon =
        fs::canonicalize(resp_parent).context("failed to canonicalize response parent")?;
    if req_canon != resp_canon {
        bail!("request and response files must share the same parent directory");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if req_parent_meta.dev() != resp_parent_meta.dev()
            || req_parent_meta.ino() != resp_parent_meta.ino()
        {
            bail!("request and response files must share the same parent directory");
        }
    }
    if !same_file::is_same_file(req_parent, resp_parent)
        .context("failed to compare request and response parent directories")?
    {
        bail!("request and response files must share the same parent directory");
    }

    Ok(req_parent_meta)
}

fn validate_parent_dir_metadata(meta: &Metadata, role: &str) -> anyhow::Result<()> {
    if meta.file_type().is_symlink() {
        bail!("{role} parent directory must not be a symlink");
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            bail!("{role} parent directory must not be a reparse point");
        }
    }
    if !meta.is_dir() {
        bail!("{role} parent path must be a directory");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if (meta.permissions().mode() & 0o077) != 0 {
            bail!(
                "{role} parent directory permissions must not allow group or other access (expected 0700)"
            );
        }
    }
    Ok(())
}

fn open_secure_request_file(path: &Path, parent_meta: &Metadata) -> anyhow::Result<File> {
    let pre_meta = fs::symlink_metadata(path)?;
    validate_regular_file_metadata(&pre_meta, "request", parent_meta)?;

    let mut opts = OpenOptions::new();
    opts.read(true);
    apply_no_follow_flag(&mut opts);
    let file = opts.open(path)?;

    let open_meta = file.metadata()?;
    validate_regular_file_metadata(&open_meta, "request", parent_meta)?;
    Ok(file)
}

fn open_secure_response_file(
    path: &Path,
    req_file: &File,
    parent_meta: &Metadata,
) -> anyhow::Result<File> {
    let pre_meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            bail!("response file must already exist in the shared temp directory");
        }
        Err(err) => return Err(err.into()),
    };
    validate_regular_file_metadata(&pre_meta, "response", parent_meta)?;

    let mut opts = OpenOptions::new();
    opts.read(true).write(true);
    apply_no_follow_flag(&mut opts);
    let file = opts.open(path)?;

    let open_meta = file.metadata()?;
    validate_regular_file_metadata(&open_meta, "response", parent_meta)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let req_open_meta = req_file.metadata()?;
        if req_open_meta.uid() != open_meta.uid() {
            bail!("request and response files must be owned by the same user");
        }
    }

    let req_handle = same_file::Handle::from_file(req_file.try_clone()?)
        .context("failed to inspect request file handle")?;
    let resp_handle = same_file::Handle::from_file(file.try_clone()?)
        .context("failed to inspect response file handle")?;
    if req_handle == resp_handle {
        bail!("request and response paths must not refer to the same file");
    }

    Ok(file)
}

fn apply_no_follow_flag(opts: &mut OpenOptions) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
}

fn validate_regular_file_metadata(
    meta: &Metadata,
    role: &str,
    #[cfg_attr(not(unix), allow(unused_variables))] parent_meta: &Metadata,
) -> anyhow::Result<()> {
    if meta.file_type().is_symlink() {
        bail!("{role} file must not be a symlink");
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            bail!("{role} file must not be a reparse point");
        }
    }
    if !meta.is_file() {
        bail!("{role} path must be a regular file");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if (meta.permissions().mode() & 0o7077) != 0 {
            bail!(
                "{role} file permissions must not allow setuid, setgid, sticky, group, or other bits (expected 0600)"
            );
        }
        if meta.nlink() != 1 {
            bail!("{role} file must not have multiple hard links");
        }
        if meta.uid() != parent_meta.uid() {
            bail!("{role} file owner must match parent directory owner");
        }
    }
    Ok(())
}

fn validate_startup_entry(entry: &StartupEntry) -> Result<(), KraitError> {
    validate_required_field(&entry.id, "id")?;
    validate_required_field(&entry.name, "name")?;
    validate_required_field(&entry.source_kind, "source_kind")?;
    validate_required_field(&entry.source_location, "source_location")?;

    if entry.command.len() > MAX_COMMAND_BYTES || has_control_char(&entry.command) {
        return Err(KraitError::InvalidInput("invalid startup command".into()));
    }
    if let Some(ref publisher) = entry.declared_publisher
        && (publisher.len() > MAX_PUBLISHER_BYTES || has_control_char(publisher))
    {
        return Err(KraitError::InvalidInput("invalid startup publisher".into()));
    }
    if let Some(ref exe) = entry.executable_path
        && exe
            .to_str()
            .is_none_or(|s| s.len() > MAX_FIELD_BYTES || has_control_char(s))
    {
        return Err(KraitError::InvalidInput(
            "invalid startup executable path".into(),
        ));
    }

    if has_parent_traversal(&entry.source_location) {
        return Err(KraitError::InvalidInput(
            "startup source_location must not contain parent traversal".into(),
        ));
    }

    match entry.source_kind.as_str() {
        "registry_run" => {
            let norm = normalize_registry_key(&entry.source_location);
            let expected = match entry.scope {
                StartupScope::User => r"hkcu\software\microsoft\windows\currentversion\run",
                StartupScope::System => r"hklm\software\microsoft\windows\currentversion\run",
            };
            if norm != expected {
                return Err(KraitError::InvalidInput(
                    "registry_run source_location is not allowlisted for scope".into(),
                ));
            }
        }
        "registry_run_wow64" => {
            let norm = normalize_registry_key(&entry.source_location);
            if !matches!(entry.scope, StartupScope::System)
                || norm != r"hklm\software\wow6432node\microsoft\windows\currentversion\run"
            {
                return Err(KraitError::InvalidInput(
                    "registry_run_wow64 source_location is not allowlisted".into(),
                ));
            }
        }
        "registry_run_once" => {
            let norm = normalize_registry_key(&entry.source_location);
            let allowed = match entry.scope {
                StartupScope::User => [
                    r"hkcu\software\microsoft\windows\currentversion\runonce",
                    r"hkcu\software\krait\disabledrunonce",
                ],
                StartupScope::System => [
                    r"hklm\software\microsoft\windows\currentversion\runonce",
                    r"hklm\software\krait\disabledrunonce",
                ],
            };
            if !allowed.contains(&norm.as_str()) {
                return Err(KraitError::InvalidInput(
                    "registry_run_once source_location is not allowlisted for scope".into(),
                ));
            }
        }
        "startup_folder" => {
            validate_startup_folder_location(&entry.source_location, entry.scope)?;
        }
        "scheduled_task" => {
            validate_scheduled_task_uri(&entry.source_location)?;
        }
        "launchd_agent" | "launchd_daemon" => {
            validate_startup_label(&entry.name)?;
            validate_launchd_location(&entry.source_location, &entry.source_kind, entry.scope)?;
        }
        "xdg_autostart" => {
            validate_xdg_autostart_location(&entry.source_location, entry.scope)?;
        }
        "systemd_unit" => {
            validate_systemd_unit_name(&entry.source_location)?;
        }
        _ => {
            return Err(KraitError::InvalidInput(
                "unsupported startup source_kind".into(),
            ));
        }
    }

    Ok(())
}

fn validate_required_field(value: &str, field: &str) -> Result<(), KraitError> {
    if value.trim().is_empty() || value.len() > MAX_FIELD_BYTES || has_control_char(value) {
        return Err(KraitError::InvalidInput(format!(
            "invalid startup field: {field}"
        )));
    }
    Ok(())
}

fn has_control_char(value: &str) -> bool {
    value.chars().any(char::is_control)
}

fn has_parent_traversal(value: &str) -> bool {
    if Path::new(value)
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return true;
    }
    value.split(['/', '\\']).any(|seg| seg == "..")
}

fn normalize_registry_key(value: &str) -> String {
    value
        .trim()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

fn validate_startup_folder_location(location: &str, scope: StartupScope) -> Result<(), KraitError> {
    if location.starts_with(r"\\") {
        return Err(KraitError::InvalidInput(
            "startup_folder path must not be a UNC or extended device path".into(),
        ));
    }
    let path = Path::new(location);
    if !path.is_absolute() {
        return Err(KraitError::InvalidInput(
            "startup_folder path must be absolute".into(),
        ));
    }
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return Err(KraitError::InvalidInput(
            "invalid startup_folder filename".into(),
        ));
    };
    if file_name.is_empty()
        || file_name == "."
        || file_name == ".."
        || file_name.starts_with('-')
        || file_name.contains(':')
        || file_name.eq_ignore_ascii_case("desktop.ini")
    {
        return Err(KraitError::InvalidInput(
            "disallowed startup_folder filename".into(),
        ));
    }
    let Some(parent) = path.parent() else {
        return Err(KraitError::InvalidInput(
            "startup_folder path has no parent".into(),
        ));
    };

    let allowed_root = match scope {
        StartupScope::System => std::env::var_os("PROGRAMDATA"),
        StartupScope::User => std::env::var_os("APPDATA"),
    }
    .map(|base| {
        PathBuf::from(base)
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Startup")
    });

    let Some(root) = allowed_root else {
        return Err(KraitError::InvalidInput(
            "startup_folder root environment variable is unavailable".into(),
        ));
    };

    let norm_win = |p: &Path| {
        p.to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase()
    };
    if norm_win(parent) != norm_win(&root) {
        return Err(KraitError::InvalidInput(
            "startup_folder path is outside allowed directory".into(),
        ));
    }
    Ok(())
}

fn validate_launchd_location(
    location: &str,
    source_kind: &str,
    scope: StartupScope,
) -> Result<(), KraitError> {
    if !location.starts_with('/') || location.contains('\\') {
        return Err(KraitError::InvalidInput(
            "launchd plist path must be a POSIX absolute path".into(),
        ));
    }
    let (parent, file_name) = split_posix_parent_and_name(location)?;
    if file_name.starts_with('-')
        || !Path::new(file_name)
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("plist"))
    {
        return Err(KraitError::InvalidInput(
            "invalid launchd plist filename".into(),
        ));
    }

    let allowed = match (source_kind, scope) {
        ("launchd_daemon", StartupScope::System) => parent == "/Library/LaunchDaemons",
        ("launchd_agent", StartupScope::User) => {
            parent == "/Library/LaunchAgents"
                || std::env::var_os("HOME")
                    .and_then(|home| home.into_string().ok())
                    .filter(|h| h.starts_with('/'))
                    .is_some_and(|home| {
                        let root = format!("{}/Library/LaunchAgents", home.trim_end_matches('/'));
                        parent == root
                    })
        }
        _ => false,
    };
    if !allowed {
        return Err(KraitError::InvalidInput(
            "launchd plist path is outside allowed directories".into(),
        ));
    }
    Ok(())
}

fn validate_xdg_autostart_location(location: &str, scope: StartupScope) -> Result<(), KraitError> {
    if !location.starts_with('/') || location.contains('\\') {
        return Err(KraitError::InvalidInput(
            "xdg_autostart path must be a POSIX absolute path".into(),
        ));
    }
    let (parent, file_name) = split_posix_parent_and_name(location)?;
    if file_name.starts_with('-')
        || !Path::new(file_name)
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e == "desktop")
    {
        return Err(KraitError::InvalidInput(
            "invalid xdg_autostart filename".into(),
        ));
    }

    let is_sys_dir = parent == "/etc/xdg/autostart";
    let is_user_dir = if matches!(scope, StartupScope::User) {
        let xdg_root = std::env::var_os("XDG_CONFIG_HOME")
            .and_then(|v| v.into_string().ok())
            .filter(|v| !v.is_empty() && v.starts_with('/'))
            .map(|v| format!("{}/autostart", v.trim_end_matches('/')));
        let home_root = std::env::var_os("HOME")
            .and_then(|v| v.into_string().ok())
            .filter(|v| !v.is_empty() && v.starts_with('/'))
            .map(|v| format!("{}/.config/autostart", v.trim_end_matches('/')));
        xdg_root.as_deref() == Some(parent) || home_root.as_deref() == Some(parent)
    } else {
        false
    };

    if !(is_sys_dir || is_user_dir) {
        return Err(KraitError::InvalidInput(
            "xdg_autostart path is outside allowed directories".into(),
        ));
    }
    Ok(())
}

fn split_posix_parent_and_name(location: &str) -> Result<(&str, &str), KraitError> {
    let Some((parent, name)) = location.rsplit_once('/') else {
        return Err(KraitError::InvalidInput(
            "path must contain a directory separator".into(),
        ));
    };
    if parent.is_empty() || name.is_empty() || name == "." || name == ".." {
        return Err(KraitError::InvalidInput(
            "path must reference a file inside an allowed directory".into(),
        ));
    }
    Ok((parent, name))
}

fn invalid_input_response(detail: impl Into<String>) -> ElevatedResponse {
    ElevatedResponse::Error {
        code: "invalid_input".to_string(),
        message: LocalizedText::new("error.invalid_input").with_param("detail", detail),
    }
}

fn error_from_krait(err: KraitError) -> ElevatedResponse {
    match err {
        KraitError::SafetyViolation { reason } => ElevatedResponse::Error {
            code: "safety_violation".to_string(),
            message: reason,
        },
        KraitError::ElevationRequired { action } => ElevatedResponse::Error {
            code: "elevation_required".to_string(),
            message: LocalizedText::new("error.elevation_required").with_param("action", action),
        },
        KraitError::PermissionDenied {
            path,
            macos_fda_hint,
        } => ElevatedResponse::Error {
            code: "permission_denied".to_string(),
            message: LocalizedText::new("error.permission_denied")
                .with_param("target", path.to_string_lossy())
                .with_param("macos_fda_hint", macos_fda_hint.to_string()),
        },
        KraitError::NotFound(target) => ElevatedResponse::Error {
            code: "not_found".to_string(),
            message: LocalizedText::new("error.not_found").with_param("target", target),
        },
        KraitError::InvalidInput(detail) => invalid_input_response(detail),
        KraitError::Io(io_err) => ElevatedResponse::Error {
            code: "io_error".to_string(),
            message: LocalizedText::new("error.io").with_param("detail", io_err.to_string()),
        },
        KraitError::Store(detail) => ElevatedResponse::Error {
            code: "store_error".to_string(),
            message: LocalizedText::new("error.store").with_param("detail", detail),
        },
    }
}
