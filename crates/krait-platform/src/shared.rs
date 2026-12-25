//! Internal helpers shared across Windows, macOS, and Linux backends.

use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;

use krait_common::error::{KraitError, KraitResult};
use krait_common::models::{DriveInfo, ProcessInfo};
use krait_common::safety::{validate_cleanable_path, validate_controllable_process};
use sysinfo::{
    Disks, Pid, ProcessRefreshKind, ProcessStatus, ProcessesToUpdate, System, UpdateKind,
};
#[cfg(unix)]
use zeroize::Zeroizing;

use crate::traits::{SecretProtectionBackend, TrashBackend};

/// Maximum serialized response size accepted from `krait-elevate` (16 MiB).
pub const MAX_ELEVATE_RESPONSE_BYTES: u64 = 16 * 1024 * 1024;

/// Hard upper bound for a single process memory region read (8 MiB).
pub const MAX_MEMORY_REGION_BYTES: usize = 8 * 1024 * 1024;

/// Hard upper bound for total process memory read across all regions (64 MiB).
pub const MAX_MEMORY_TOTAL_BYTES: usize = 64 * 1024 * 1024;

/// Validates `pid != 0` and clamps requested RAM read limits to hard safety caps.
pub fn clamp_memory_limits(
    pid: u32,
    max_region_bytes: usize,
    max_total_bytes: usize,
) -> KraitResult<(usize, usize)> {
    if pid == 0 {
        return Err(KraitError::InvalidInput(
            "process id 0 cannot be inspected".into(),
        ));
    }
    let clamped_region = max_region_bytes.min(MAX_MEMORY_REGION_BYTES);
    let clamped_total = max_total_bytes.min(MAX_MEMORY_TOTAL_BYTES);
    Ok((clamped_region, clamped_total))
}

/// Validates a signature verification target path without following broken symlinks.
///
/// Rejects empty paths, paths containing NUL bytes, and missing targets. When
/// `allow_dir` is `false`, directories are rejected with [`KraitError::InvalidInput`].
#[cfg_attr(
    not(any(target_os = "windows", target_os = "macos", target_os = "linux")),
    allow(dead_code)
)]
pub fn validate_signature_target_path(path: &Path, allow_dir: bool) -> KraitResult<()> {
    let raw = path.to_string_lossy();
    if raw.trim().is_empty() || raw.contains('\0') {
        return Err(KraitError::InvalidInput(
            "signature target path must be non-empty and contain no NUL bytes".into(),
        ));
    }
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(KraitError::NotFound(path.display().to_string()));
        }
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            return Err(KraitError::PermissionDenied {
                path: path.to_path_buf(),
                macos_fda_hint: cfg!(target_os = "macos"),
            });
        }
        Err(err) => return Err(KraitError::Io(err)),
    };
    if !allow_dir && !meta.is_file() {
        return Err(KraitError::InvalidInput(format!(
            "signature target must be a regular file: {}",
            path.display()
        )));
    }
    Ok(())
}

/// Owner-only passthrough [`SecretProtectionBackend`] used on macOS and Linux.
///
/// On Unix platforms, secrets (such as the quarantine vault master key and optional
/// VirusTotal API key) rely on `0700` directory and `0600` file ACLs rather than
/// Keychain APIs to avoid recurring password prompts on ad-hoc signed builds.
#[cfg_attr(target_os = "windows", allow(dead_code))]
#[derive(Debug, Default)]
pub struct OwnerOnlySecretBackend;

impl SecretProtectionBackend for OwnerOnlySecretBackend {
    fn protect_secret(&self, plaintext: &[u8]) -> KraitResult<Vec<u8>> {
        Ok(plaintext.to_vec())
    }

    fn unprotect_secret(&self, ciphertext: &[u8]) -> KraitResult<Vec<u8>> {
        Ok(ciphertext.to_vec())
    }
}

/// Shared `sysinfo`-backed process snapshot state tracking deltas and control flags.
pub struct SysinfoProcessState {
    inner: Mutex<ProcessStateInner>,
}

struct ProcessStateInner {
    system: Option<System>,
    last_refresh: Option<Instant>,
    frozen_pids: HashSet<u32>,
    throttled_pids: HashSet<u32>,
}

impl SysinfoProcessState {
    /// Creates an empty process state container initialized lazily on first refresh.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(ProcessStateInner {
                system: None,
                last_refresh: None,
                frozen_pids: HashSet::new(),
                throttled_pids: HashSet::new(),
            }),
        }
    }

    /// Refreshes and returns all live processes with honest CPU and disk-write deltas.
    pub fn list_processes(&self) -> KraitResult<Vec<ProcessInfo>> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| KraitError::Io(std::io::Error::other("process state lock poisoned")))?;

        if guard.system.is_none() {
            let sys = System::new().map_err(|e| KraitError::Io(std::io::Error::other(e)))?;
            guard.system = Some(sys);
        }

        let now = Instant::now();
        let elapsed_secs = guard
            .last_refresh
            .map(|prev| now.saturating_duration_since(prev).as_secs_f64())
            .unwrap_or(0.0);

        let inner = &mut *guard;
        let Some(system) = inner.system.as_mut() else {
            return Ok(Vec::new());
        };

        system.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing()
                .with_memory()
                .with_cpu()
                .with_disk_usage()
                .with_exe(UpdateKind::OnlyIfNotSet),
        );
        inner.last_refresh = Some(now);

        let mut live_pids = HashSet::with_capacity(system.processes().len());
        let mut result = Vec::with_capacity(system.processes().len());

        for (pid, proc_info) in system.processes() {
            let pid_u32 = pid.as_u32();
            live_pids.insert(pid_u32);

            let name = proc_info.name().to_string_lossy().into_owned();
            let disk = proc_info.disk_usage();
            let disk_write_bytes_per_sec = if elapsed_secs > 0.0 {
                let rate = disk.written_bytes as f64 / elapsed_secs;
                if rate.is_finite() && rate >= 0.0 {
                    rate.round() as u64
                } else {
                    0
                }
            } else {
                0
            };

            let is_frozen = inner.frozen_pids.contains(&pid_u32)
                || matches!(proc_info.status(), ProcessStatus::Stop);
            let is_throttled = inner.throttled_pids.contains(&pid_u32);
            let is_protected = validate_controllable_process(pid_u32, &name).is_err();

            result.push(ProcessInfo {
                pid: pid_u32,
                parent_pid: proc_info.parent().map(Pid::as_u32),
                name,
                exe_path: proc_info.exe().map(Path::to_path_buf),
                cpu_percent: proc_info.cpu_usage(),
                memory_bytes: proc_info.memory(),
                disk_write_bytes_per_sec,
                disk_written_total_bytes: disk.total_written_bytes,
                is_frozen,
                is_throttled,
                is_protected,
                hogs: Vec::new(),
            });
        }

        guard.frozen_pids.retain(|pid| live_pids.contains(pid));
        guard.throttled_pids.retain(|pid| live_pids.contains(pid));

        result.sort_by_key(|p| p.pid);
        Ok(result)
    }

    /// Updates local frozen tracking for `pid`.
    pub fn set_frozen(&self, pid: u32, frozen: bool) {
        if let Ok(mut guard) = self.inner.lock() {
            if frozen {
                guard.frozen_pids.insert(pid);
            } else {
                guard.frozen_pids.remove(&pid);
            }
        }
    }

    /// Updates local eco-throttled tracking for `pid`.
    pub fn set_throttled(&self, pid: u32, throttled: bool) {
        if let Ok(mut guard) = self.inner.lock() {
            if throttled {
                guard.throttled_pids.insert(pid);
            } else {
                guard.throttled_pids.remove(&pid);
            }
        }
    }

    /// Clears local control flags after process termination.
    pub fn clear_pid(&self, pid: u32) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.frozen_pids.remove(&pid);
            guard.throttled_pids.remove(&pid);
        }
    }
}

impl Default for SysinfoProcessState {
    fn default() -> Self {
        Self::new()
    }
}

/// Lists mounted storage drives via `sysinfo::Disks` without requiring elevation.
pub fn list_drives_sysinfo() -> KraitResult<Vec<DriveInfo>> {
    let disks =
        Disks::new_with_refreshed_list().map_err(|e| KraitError::Io(std::io::Error::other(e)))?;
    let mut drives = Vec::with_capacity(disks.len());
    for disk in &disks {
        drives.push(DriveInfo {
            name: disk.name().to_string_lossy().into_owned(),
            mount_point: disk.mount_point().to_path_buf(),
            file_system: disk.file_system().to_string_lossy().into_owned(),
            total_bytes: disk.total_space(),
            available_bytes: disk.available_space(),
            is_removable: disk.is_removable(),
            basic_health: "unknown".to_string(),
        });
    }
    Ok(drives)
}

/// Shared [`TrashBackend`] validating every path before invoking the OS trash/recycle bin.
#[derive(Debug, Default)]
pub struct GuardedTrash;

impl TrashBackend for GuardedTrash {
    fn move_to_trash(&self, path: &Path) -> KraitResult<()> {
        validate_cleanable_path(path, &[])?;

        match fs::symlink_metadata(path) {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(KraitError::NotFound(path.display().to_string()));
            }
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                return Err(KraitError::PermissionDenied {
                    path: path.to_path_buf(),
                    macos_fda_hint: cfg!(target_os = "macos"),
                });
            }
            Err(err) => return Err(KraitError::Io(err)),
        }

        trash::delete(path).map_err(|err| match err {
            trash::Error::Os { code, .. }
                if (cfg!(windows) && code == 5) || (cfg!(unix) && (code == 1 || code == 13)) =>
            {
                KraitError::PermissionDenied {
                    path: path.to_path_buf(),
                    macos_fda_hint: cfg!(target_os = "macos"),
                }
            }
            other => KraitError::Io(std::io::Error::other(other.to_string())),
        })
    }
}

/// Resolves `krait-elevate` strictly inside the current executable's sibling directory.
#[cfg_attr(
    not(any(target_os = "windows", target_os = "macos", target_os = "linux")),
    allow(dead_code)
)]
pub fn resolve_elevate_binary() -> KraitResult<PathBuf> {
    let exe = std::env::current_exe()?;
    let dir = exe
        .parent()
        .ok_or_else(|| KraitError::NotFound("current executable has no parent directory".into()))?;
    let bin_name = if cfg!(windows) {
        "krait-elevate.exe"
    } else {
        "krait-elevate"
    };
    let candidate = dir.join(bin_name);
    let meta = fs::symlink_metadata(&candidate).map_err(|_| {
        KraitError::NotFound(format!(
            "elevated helper not found: {}",
            candidate.display()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(KraitError::InvalidInput(format!(
            "elevated helper path is not a regular file: {}",
            candidate.display()
        )));
    }
    Ok(candidate)
}

/// Reads a file while enforcing an explicit upper byte limit (`max_bytes`),
/// rejecting symlinks and non-regular files (such as FIFOs) via `symlink_metadata`
/// before opening, and guarding against both upfront oversized files and TOCTOU file growth.
#[cfg_attr(
    not(any(target_os = "windows", target_os = "macos", target_os = "linux")),
    allow(dead_code)
)]
pub fn read_bounded_file_with_limit(path: &Path, max_bytes: u64) -> KraitResult<Vec<u8>> {
    let pre_meta = fs::symlink_metadata(path)?;
    if pre_meta.file_type().is_symlink() || !pre_meta.is_file() {
        return Err(KraitError::InvalidInput(format!(
            "expected regular file: {}",
            path.display()
        )));
    }
    if pre_meta.len() > max_bytes {
        return Err(KraitError::InvalidInput(
            "file exceeds maximum allowed size".into(),
        ));
    }

    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(KraitError::InvalidInput(format!(
            "expected regular file: {}",
            path.display()
        )));
    }
    if meta.len() > max_bytes {
        return Err(KraitError::InvalidInput(
            "file exceeds maximum allowed size".into(),
        ));
    }
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(KraitError::InvalidInput(
            "file exceeds maximum allowed size".into(),
        ));
    }
    Ok(buf)
}

/// Reads a JSON file while enforcing [`MAX_ELEVATE_RESPONSE_BYTES`].
#[cfg_attr(
    not(any(target_os = "windows", target_os = "macos", target_os = "linux")),
    allow(dead_code)
)]
pub fn read_bounded_file(path: &Path) -> KraitResult<Vec<u8>> {
    read_bounded_file_with_limit(path, MAX_ELEVATE_RESPONSE_BYTES)
}

/// Maximum total wall-clock wait for transient Unix helper commands (such as clipboard readers).
#[cfg(unix)]
const COMMAND_STDOUT_TIMEOUT_MS: u64 = 1_500;

/// Spawns a Unix helper command with piped stdout and reads at most `max_bytes` bytes
/// within a bounded timeout (`1_500 ms` total), killing and reaping the child immediately
/// on timeout or cap overflow so unresponsive clipboard owners can never hang callers or leave
/// zombie processes. Intermediate stdout bytes are wrapped in [`Zeroizing`] so transient
/// clipboard payloads are wiped on drop.
#[cfg(unix)]
pub fn read_command_stdout_bounded(
    program: &str,
    args: &[&str],
    max_bytes: usize,
) -> Option<Zeroizing<Vec<u8>>> {
    use std::process::{Command, Stdio};
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    let timeout = Duration::from_millis(COMMAND_STDOUT_TIMEOUT_MS);
    let deadline = Instant::now() + timeout;

    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;

    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    };

    let (tx, rx) = mpsc::sync_channel::<Zeroizing<Vec<u8>>>(1);
    let Ok(reader) = thread::Builder::new()
        .name("krait-cmd-stdout".to_string())
        .spawn(move || {
            let mut buf = Zeroizing::new(Vec::with_capacity(max_bytes.min(64 * 1024)));
            let _ = stdout.take(max_bytes as u64).read_to_end(&mut buf);
            let _ = tx.send(buf);
        })
    else {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    };

    let remaining = deadline.saturating_duration_since(Instant::now());
    let buf = match rx.recv_timeout(remaining) {
        Ok(bytes) => {
            let _ = reader.join();
            bytes
        }
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
    };

    if buf.len() < max_bytes {
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    if !status.success() {
                        return None;
                    }
                    break;
                }
                Ok(None) => {
                    let now = Instant::now();
                    if now >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return None;
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    thread::sleep(remaining.min(Duration::from_millis(10)));
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
            }
        }
    } else {
        // Pipe closed after hitting cap; terminate if still writing excess output and reap.
        if !matches!(child.try_wait(), Ok(Some(_))) {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    Some(buf)
}

/// Single-quotes a fixed path argument for POSIX shell execution.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn shell_single_quote(value: &str) -> KraitResult<String> {
    if value.contains(['\0', '\n', '\r']) {
        return Err(KraitError::InvalidInput(
            "path contains forbidden control characters".into(),
        ));
    }
    let mut out = String::with_capacity(value.len() + 2);
    out.push('\'');
    for ch in value.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    Ok(out)
}

/// Creates a `0700` temp directory with `0600` `request.json` and `response.json` on Unix.
#[cfg(unix)]
pub fn create_secure_unix_temp_pair(
    request_json: &[u8],
) -> KraitResult<(tempfile::TempDir, PathBuf, PathBuf)> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let dir = tempfile::Builder::new()
        .prefix("krait-elevate-")
        .tempdir()?;
    let req_path = dir.path().join("request.json");
    let resp_path = dir.path().join("response.json");

    let mut req_file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&req_path)?;
    req_file.write_all(request_json)?;
    req_file.sync_all()?;

    let resp_file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&resp_path)?;
    resp_file.sync_all()?;

    Ok((dir, req_path, resp_path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_read_bounded_file_with_limit_rejects_non_regular_and_oversized_before_open() {
        let base_tmp = option_env!("CARGO_TARGET_TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let dir = tempfile::Builder::new()
            .prefix("krait-shared-bounded-")
            .tempdir_in(base_tmp)
            .unwrap_or_else(|e| panic!("tempdir failed: {e}"));

        let good_file = dir.path().join("good.txt");
        fs::write(&good_file, b"hello").unwrap_or_else(|e| panic!("write failed: {e}"));
        let bytes = read_bounded_file_with_limit(&good_file, 16)
            .unwrap_or_else(|e| panic!("regular file within limit should succeed: {e}"));
        assert_eq!(bytes, b"hello");

        // Oversized file rejected before reading.
        let err = read_bounded_file_with_limit(&good_file, 4)
            .expect_err("oversized file must be rejected");
        assert!(matches!(err, KraitError::InvalidInput(_)));

        // Directory rejected as non-regular, and `read_bounded_file` preserves the specific message.
        let sub_dir = dir.path().join("subdir");
        fs::create_dir(&sub_dir).unwrap_or_else(|e| panic!("mkdir failed: {e}"));
        let dir_err =
            read_bounded_file_with_limit(&sub_dir, 64).expect_err("directory must be rejected");
        assert!(matches!(dir_err, KraitError::InvalidInput(_)));
        let bounded_dir_err = read_bounded_file(&sub_dir)
            .expect_err("read_bounded_file must reject directories with specific reason");
        match bounded_dir_err {
            KraitError::InvalidInput(msg) => assert!(
                msg.contains("expected regular file"),
                "expected specific regular-file message, got: {msg}"
            ),
            other => panic!("expected InvalidInput, got {other:?}"),
        }

        #[cfg(unix)]
        {
            let link = dir.path().join("link.txt");
            std::os::unix::fs::symlink(&good_file, &link)
                .unwrap_or_else(|e| panic!("symlink failed: {e}"));
            let sym_err = read_bounded_file_with_limit(&link, 64)
                .expect_err("symlink must be rejected before open");
            assert!(matches!(sym_err, KraitError::InvalidInput(_)));

            // Named FIFO must be rejected before File::open so it never blocks.
            let fifo = dir.path().join("crafted.desktop");
            let c_path = std::ffi::CString::new(fifo.to_string_lossy().as_bytes())
                .unwrap_or_else(|e| panic!("CString failed: {e}"));
            // SAFETY: `c_path` is a valid NUL-terminated path inside our temp directory.
            let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
            assert_eq!(rc, 0, "mkfifo should succeed");
            let fifo_err = read_bounded_file_with_limit(&fifo, 64)
                .expect_err("FIFO must be rejected before open without blocking");
            assert!(matches!(fifo_err, KraitError::InvalidInput(_)));
        }
    }

    #[cfg(unix)]
    #[test]
    fn test_read_command_stdout_bounded_enforces_timeout() {
        let start = Instant::now();
        let res = read_command_stdout_bounded("sleep", &["10"], 64);
        assert!(
            res.is_none(),
            "hanging command must time out and return None"
        );
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "timeout must return promptly without waiting for full sleep"
        );
    }
}
