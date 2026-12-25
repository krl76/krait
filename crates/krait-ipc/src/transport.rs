//! Platform-isolated local ACL transport (Unix Domain Socket + Windows Named Pipe).
//!
//! All OS `unsafe` socket/pipe ACL FFI is isolated strictly in this module with
//! explicit `// SAFETY:` invariants.

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use krait_common::error::{KraitError, KraitResult};
use krait_common::i18n::LocalizedText;

/// Prefix required for all Windows local Named Pipe endpoints (strictly local, never remote).
const WINDOWS_LOCAL_PIPE_PREFIX: &str = r"\\.\pipe\";

/// Maximum character length permitted for a Windows Named Pipe name after `\\.\pipe\`.
const MAX_WINDOWS_PIPE_SUFFIX_LEN: usize = 200;

/// Maximum permitted length for a Windows SID string (`S-1-5-...` or Entra ID `S-1-12-1-...`).
const MAX_WINDOWS_SID_LEN: usize = 128;

/// File inside `data_dir` recording the single authorized installing user for `SystemService` IPC.
const AUTHORIZED_CLIENT_FILE: &str = "authorized_client.txt";

/// Maximum byte length accepted when reading `authorized_client.txt`.
const MAX_AUTHORIZED_CLIENT_BYTES: usize = 256;

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

/// Single non-privileged local peer explicitly authorized to connect to a `SystemService` IPC server
/// in addition to the daemon's own user (`SYSTEM`/`root`) and local administrators.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AllowedPeer {
    /// Validated Windows NT (`S-1-5-...`) or Entra ID / Azure AD (`S-1-12-1-...`) user SID.
    WindowsSid(String),
    /// Unix numeric user ID (`uid_t`).
    UnixUid(u32),
}

/// Returns the canonical local data directory used by `kraitd --service` (`DaemonMode::SystemService`),
/// independent of user-session `HOME`/`LOCALAPPDATA` environment variables.
#[must_use]
pub fn system_service_data_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        let base = std::env::var_os("ProgramData")
            .or_else(|| std::env::var_os("PROGRAMDATA"))
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        base.join("Krait").join("daemon")
    }
    #[cfg(target_os = "macos")]
    {
        PathBuf::from("/Library/Application Support/Krait/daemon")
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        PathBuf::from("/var/lib/krait")
    }
}

/// Returns the canonical local IPC endpoint used by `kraitd --service` (`DaemonMode::SystemService`).
///
/// - Windows: `\\.\pipe\kraitd-system`
/// - Unix: `<system_service_data_dir>/kraitd.sock` (guaranteed `< 104` bytes for `sun_path`).
#[must_use]
pub fn system_service_ipc_endpoint() -> String {
    #[cfg(windows)]
    {
        format!("{WINDOWS_LOCAL_PIPE_PREFIX}kraitd-system")
    }
    #[cfg(not(windows))]
    {
        system_service_data_dir()
            .join("kraitd.sock")
            .to_string_lossy()
            .into_owned()
    }
}

/// Returns the ordered, deduplicated candidate local IPC endpoints to probe when no explicit
/// single endpoint override is provided: user Session endpoint first, then SystemService endpoint.
#[must_use]
pub fn candidate_ipc_endpoints(user_data_dir: &Path) -> Vec<String> {
    let session = default_ipc_endpoint(user_data_dir);
    let service = system_service_ipc_endpoint();
    if session == service {
        vec![session]
    } else {
        vec![session, service]
    }
}

/// Strictly validates a Windows NT authority (`^S-1-5-[0-9-]+$`) or Microsoft Entra ID / Azure AD
/// (`^S-1-12-1-[0-9]+(-[0-9]+){3,}$`) user SID (`<= 128` chars, no empty sub-authority segments)
/// before embedding it in a Named Pipe SDDL string.
#[must_use]
pub fn validate_windows_sid(sid: &str) -> bool {
    if sid.len() > MAX_WINDOWS_SID_LEN {
        return false;
    }
    let (rest, min_segments) = if let Some(rest) = sid.strip_prefix("S-1-5-") {
        (rest, 1usize)
    } else if let Some(rest) = sid.strip_prefix("S-1-12-1-") {
        (rest, 4usize)
    } else {
        return false;
    };
    if rest.is_empty()
        || rest.starts_with('-')
        || rest.ends_with('-')
        || rest.contains("--")
        || !rest.bytes().all(|b| b.is_ascii_digit() || b == b'-')
    {
        return false;
    }
    rest.split('-').count() >= min_segments
}

/// Builds the protected Windows Named Pipe SDDL string granting access strictly to
/// `SYSTEM`, `Administrators`, `Owner Rights`, and optionally a single validated user SID
/// (never `Everyone` or `Interactive Users`).
pub fn build_pipe_sddl(allowed_sid: Option<&str>) -> KraitResult<String> {
    match allowed_sid {
        Some(sid) => {
            if !validate_windows_sid(sid) {
                return Err(KraitError::InvalidInput(format!(
                    "invalid Windows user SID for IPC ACL: {sid}"
                )));
            }
            Ok(format!(
                "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;OW)(A;;GRGW;;;{sid})"
            ))
        }
        None => Ok("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;OW)".to_string()),
    }
}

fn reject_symlink_or_reparse_meta(meta: &fs::Metadata, target: &Path) -> KraitResult<()> {
    if meta.file_type().is_symlink() {
        return Err(KraitError::SafetyViolation {
            reason: LocalizedText::new("safety.protected_path")
                .with_param("target", target.display().to_string()),
        });
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(KraitError::SafetyViolation {
                reason: LocalizedText::new("safety.protected_path")
                    .with_param("target", target.display().to_string()),
            });
        }
    }
    Ok(())
}

/// Persists the single authorized installing peer into `<data_dir>/authorized_client.txt`
/// with symlink/reparse checks and owner-only (`0600`) permissions on Unix.
pub fn write_authorized_peer_file(data_dir: &Path, peer: &AllowedPeer) -> KraitResult<()> {
    let payload = match peer {
        AllowedPeer::WindowsSid(sid) => {
            if !validate_windows_sid(sid) {
                return Err(KraitError::InvalidInput(format!(
                    "invalid Windows user SID: {sid}"
                )));
            }
            format!("sid:{sid}\n")
        }
        AllowedPeer::UnixUid(uid) => format!("uid:{uid}\n"),
    };

    match fs::symlink_metadata(data_dir) {
        Ok(meta) => {
            reject_symlink_or_reparse_meta(&meta, data_dir)?;
            if !meta.is_dir() {
                return Err(KraitError::InvalidInput(format!(
                    "daemon data_dir is not a directory: {}",
                    data_dir.display()
                )));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                unix_impl::create_dir_with_leaf_mode(data_dir, 0o700)?;
            }
            #[cfg(not(unix))]
            {
                fs::create_dir_all(data_dir)?;
            }
        }
        Err(err) => return Err(KraitError::Io(err)),
    }

    let dir_meta = fs::symlink_metadata(data_dir)?;
    reject_symlink_or_reparse_meta(&dir_meta, data_dir)?;

    let file_path = data_dir.join(AUTHORIZED_CLIENT_FILE);
    if let Ok(meta) = fs::symlink_metadata(&file_path) {
        reject_symlink_or_reparse_meta(&meta, &file_path)?;
        if !meta.is_file() {
            return Err(KraitError::InvalidInput(format!(
                "authorized client path is not a regular file: {}",
                file_path.display()
            )));
        }
    }

    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let mut file = opts.open(&file_path)?;
    let open_meta = file.metadata()?;
    reject_symlink_or_reparse_meta(&open_meta, &file_path)?;
    if !open_meta.is_file() {
        return Err(KraitError::InvalidInput(format!(
            "opened authorized client path is not a regular file: {}",
            file_path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }

    file.write_all(payload.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

/// Reads and validates `<data_dir>/authorized_client.txt` if present and safe.
///
/// Rejects symlinks, reparse points, oversized files, malformed entries, and (on Unix)
/// files with group/other permission bits or untrusted ownership.
#[must_use]
pub fn read_authorized_peer_file(data_dir: &Path) -> Option<AllowedPeer> {
    let dir_meta = fs::symlink_metadata(data_dir).ok()?;
    if reject_symlink_or_reparse_meta(&dir_meta, data_dir).is_err() || !dir_meta.is_dir() {
        return None;
    }

    let file_path = data_dir.join(AUTHORIZED_CLIENT_FILE);
    let pre_meta = fs::symlink_metadata(&file_path).ok()?;
    if reject_symlink_or_reparse_meta(&pre_meta, &file_path).is_err()
        || !pre_meta.is_file()
        || pre_meta.len() > MAX_AUTHORIZED_CLIENT_BYTES as u64
    {
        return None;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let euid = unix_impl::current_euid_pub();
        if (pre_meta.permissions().mode() & 0o077) != 0 {
            return None;
        }
        if pre_meta.uid() != 0 && pre_meta.uid() != euid {
            return None;
        }
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let file = opts.open(&file_path).ok()?;
    let open_meta = file.metadata().ok()?;
    if reject_symlink_or_reparse_meta(&open_meta, &file_path).is_err() || !open_meta.is_file() {
        return None;
    }

    let mut buf = Vec::new();
    file.take((MAX_AUTHORIZED_CLIENT_BYTES as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() > MAX_AUTHORIZED_CLIENT_BYTES {
        return None;
    }
    let text = std::str::from_utf8(&buf).ok()?.trim();
    if let Some(uid_str) = text.strip_prefix("uid:") {
        uid_str.trim().parse::<u32>().ok().map(AllowedPeer::UnixUid)
    } else if let Some(sid_str) = text.strip_prefix("sid:") {
        let sid = sid_str.trim();
        validate_windows_sid(sid).then(|| AllowedPeer::WindowsSid(sid.to_string()))
    } else {
        None
    }
}

/// Removes `<data_dir>/authorized_client.txt` cleanly without following symlinks or reparse points.
pub fn remove_authorized_peer_file(data_dir: &Path) -> KraitResult<()> {
    let file_path = data_dir.join(AUTHORIZED_CLIENT_FILE);
    match fs::symlink_metadata(&file_path) {
        Ok(meta) => {
            reject_symlink_or_reparse_meta(&meta, &file_path)?;
            if !meta.is_file() {
                return Err(KraitError::InvalidInput(format!(
                    "authorized client path is not a regular file: {}",
                    file_path.display()
                )));
            }
            fs::remove_file(&file_path)?;
            Ok(())
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(KraitError::Io(err)),
    }
}

/// Returns the current process user's [`AllowedPeer`] when running as a real interactive user
/// (excluding `SYSTEM` `S-1-5-18` on Windows and `root` `uid == 0` on Unix).
#[must_use]
pub fn current_user_allowed_peer() -> Option<AllowedPeer> {
    #[cfg(windows)]
    {
        windows_impl::current_user_sid_if_non_system().map(AllowedPeer::WindowsSid)
    }
    #[cfg(unix)]
    {
        let euid = unix_impl::current_euid_pub();
        (euid != 0).then_some(AllowedPeer::UnixUid(euid))
    }
    #[cfg(not(any(unix, windows)))]
    {
        None
    }
}

/// Computes the deterministic local Windows Named Pipe path for `data_dir`
/// (`\\.\pipe\kraitd-<16-hex-blake3-prefix>`).
#[must_use]
pub fn windows_pipe_name_for_dir(data_dir: &Path) -> String {
    let normalized = data_dir.to_string_lossy().to_ascii_lowercase();
    let digest = blake3::hash(normalized.as_bytes());
    let short_hex = hex::encode(&digest.as_bytes()[..8]);
    format!("{WINDOWS_LOCAL_PIPE_PREFIX}kraitd-{short_hex}")
}

/// Validates that `endpoint` is a strictly local Windows Named Pipe path under `\\.\pipe\`.
pub fn validate_windows_pipe_endpoint(endpoint: &str) -> KraitResult<()> {
    if endpoint.contains('\0') {
        return Err(KraitError::InvalidInput(
            "IPC endpoint must not contain NUL bytes".to_string(),
        ));
    }
    let Some(suffix) = endpoint.strip_prefix(WINDOWS_LOCAL_PIPE_PREFIX) else {
        return Err(KraitError::InvalidInput(format!(
            "Windows IPC endpoint must start with `{WINDOWS_LOCAL_PIPE_PREFIX}`"
        )));
    };
    if suffix.is_empty()
        || suffix.len() > MAX_WINDOWS_PIPE_SUFFIX_LEN
        || suffix == "."
        || suffix == ".."
        || suffix.contains('\\')
        || suffix.contains('/')
    {
        return Err(KraitError::InvalidInput(
            "invalid Windows Named Pipe endpoint name".to_string(),
        ));
    }
    Ok(())
}

/// Returns the default local-only IPC endpoint derived from `data_dir`.
///
/// - Unix: `<data_dir>/kraitd.sock` (bound inside a `0700` non-symlink directory with `0600` mode).
/// - Windows: `\\.\pipe\kraitd-<short-hash-of-data-dir>`.
#[must_use]
pub fn default_ipc_endpoint(data_dir: &Path) -> String {
    #[cfg(windows)]
    {
        windows_pipe_name_for_dir(data_dir)
    }
    #[cfg(unix)]
    {
        data_dir.join("kraitd.sock").to_string_lossy().into_owned()
    }
    #[cfg(not(any(unix, windows)))]
    {
        data_dir.join("kraitd.sock").to_string_lossy().into_owned()
    }
}

/// Distinguishes "daemon is offline / endpoint does not exist" from genuine transport,
/// permission, or validation errors so [`crate::client::DaemonElevationLauncher`] only
/// falls back to `krait-elevate` when `kraitd` is actually unreachable.
pub(crate) enum ConnectError {
    Unavailable(std::io::Error),
    Other(KraitError),
}

impl From<ConnectError> for KraitError {
    fn from(value: ConnectError) -> Self {
        match value {
            ConnectError::Unavailable(err) => KraitError::Io(err),
            ConnectError::Other(err) => err,
        }
    }
}

#[cfg(unix)]
pub(crate) use unix_impl::{LocalListener, LocalStream, connect};

#[cfg(windows)]
pub(crate) use windows_impl::{LocalListener, LocalStream, connect};

#[cfg(unix)]
mod unix_impl {
    use std::ffi::CString;
    use std::fs::{self, DirBuilder, Permissions};
    use std::io::{self, ErrorKind, Read, Write};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
    use std::os::unix::io::AsRawFd;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use krait_common::error::{KraitError, KraitResult};
    use krait_common::i18n::LocalizedText;

    use super::{AllowedPeer, ConnectError};

    const ACCEPT_POLL_MS: libc::c_int = 100;

    fn current_euid() -> libc::uid_t {
        // SAFETY: `geteuid()` is a thread-safe POSIX syscall with no preconditions.
        unsafe { libc::geteuid() }
    }

    pub(super) fn current_euid_pub() -> u32 {
        current_euid()
    }

    fn validate_unix_endpoint(endpoint: &str) -> KraitResult<PathBuf> {
        if endpoint.is_empty() || endpoint.contains('\0') {
            return Err(KraitError::InvalidInput(
                "Unix IPC endpoint must be a non-empty path without NUL bytes".to_string(),
            ));
        }
        let path = PathBuf::from(endpoint);
        if path.parent().is_none() || path.file_name().is_none() {
            return Err(KraitError::InvalidInput(
                "Unix IPC endpoint must include a parent directory and socket filename".to_string(),
            ));
        }
        Ok(path)
    }

    /// Creates any missing intermediate ancestor directories with traversable
    /// `0o755` permissions and creates the leaf `dir` itself with `leaf_mode`.
    ///
    /// This prevents clean macOS installs from accidentally locking intermediate
    /// directories such as `/Library/Application Support/Krait` at `root 0700`
    /// when creating `/Library/Application Support/Krait/daemon`.
    pub(super) fn create_dir_with_leaf_mode(dir: &Path, leaf_mode: u32) -> std::io::Result<()> {
        if let Some(ancestor) = dir.parent()
            && !ancestor.as_os_str().is_empty()
            && !ancestor.exists()
        {
            DirBuilder::new()
                .recursive(true)
                .mode(0o755)
                .create(ancestor)?;
            if let Ok(meta) = fs::symlink_metadata(ancestor)
                && !meta.file_type().is_symlink()
                && meta.is_dir()
            {
                let _ = fs::set_permissions(ancestor, Permissions::from_mode(0o755));
            }
        }
        match DirBuilder::new().mode(leaf_mode).create(dir) {
            Ok(()) => {
                if let Ok(meta) = fs::symlink_metadata(dir)
                    && !meta.file_type().is_symlink()
                    && meta.is_dir()
                {
                    let _ = fs::set_permissions(dir, Permissions::from_mode(leaf_mode));
                }
                Ok(())
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => Ok(()),
            Err(err) => Err(err),
        }
    }

    pub(super) fn prepare_secure_parent_dir(
        parent: &Path,
        allow_traversable_for_peer: bool,
    ) -> KraitResult<()> {
        let euid = current_euid();
        let desired_mode: u32 = if allow_traversable_for_peer {
            0o711
        } else {
            0o700
        };
        let mut created_by_us = false;

        match fs::symlink_metadata(parent) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(KraitError::SafetyViolation {
                        reason: LocalizedText::new("ipc.error.symlink_parent")
                            .with_param("path", parent.display().to_string()),
                    });
                }
                if !meta.is_dir() {
                    return Err(KraitError::InvalidInput(format!(
                        "IPC socket parent is not a directory: {}",
                        parent.display()
                    )));
                }
                let raw_mode = meta.permissions().mode();
                // Never bind inside shared sticky-bit directories such as `/tmp` or `/var/tmp`.
                if (raw_mode & 0o1000) != 0 {
                    return Err(KraitError::SafetyViolation {
                        reason: LocalizedText::new("ipc.error.symlink_parent")
                            .with_param("path", parent.display().to_string()),
                    });
                }
                // Never mutate or trust directories owned by another user (e.g. root-owned `/var/run`
                // when running unprivileged).
                if meta.uid() != euid {
                    return Err(KraitError::PermissionDenied {
                        path: parent.to_path_buf(),
                        macos_fda_hint: false,
                    });
                }
                let perm_bits = raw_mode & 0o777;
                let forbidden_bits = if allow_traversable_for_peer {
                    0o066
                } else {
                    0o077
                };
                // Refuse to blindly `chmod` an existing shared/world-readable directory such as `$HOME`.
                if (perm_bits & forbidden_bits) != 0 {
                    return Err(KraitError::SafetyViolation {
                        reason: LocalizedText::new("ipc.error.symlink_parent")
                            .with_param("path", parent.display().to_string()),
                    });
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                create_dir_with_leaf_mode(parent, desired_mode)?;
                created_by_us = true;
            }
            Err(err) => return Err(KraitError::Io(err)),
        }

        let current_meta = fs::symlink_metadata(parent)?;
        if current_meta.file_type().is_symlink() || !current_meta.is_dir() {
            return Err(KraitError::SafetyViolation {
                reason: LocalizedText::new("ipc.error.symlink_parent")
                    .with_param("path", parent.display().to_string()),
            });
        }
        let current_perm = current_meta.permissions().mode() & 0o777;
        if created_by_us || current_perm != desired_mode {
            fs::set_permissions(parent, Permissions::from_mode(desired_mode))?;
        }

        let verified = fs::symlink_metadata(parent)?;
        if verified.file_type().is_symlink()
            || !verified.is_dir()
            || (verified.permissions().mode() & 0o1000) != 0
        {
            return Err(KraitError::SafetyViolation {
                reason: LocalizedText::new("ipc.error.symlink_parent")
                    .with_param("path", parent.display().to_string()),
            });
        }
        if verified.uid() != euid || (verified.permissions().mode() & 0o777) != desired_mode {
            return Err(KraitError::PermissionDenied {
                path: parent.to_path_buf(),
                macos_fda_hint: false,
            });
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn peer_uid(stream: &UnixStream) -> KraitResult<libc::uid_t> {
        let mut cred = std::mem::MaybeUninit::<libc::ucred>::uninit();
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: `stream.as_raw_fd()` is a live Unix domain socket FD; `cred` is writable
        // for `size_of::<libc::ucred>()` bytes and `len` is initialized to that exact size.
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                cred.as_mut_ptr().cast::<libc::c_void>(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(KraitError::Io(io::Error::last_os_error()));
        }
        if (len as usize) != std::mem::size_of::<libc::ucred>() {
            return Err(KraitError::Io(io::Error::other(
                "unexpected SO_PEERCRED length",
            )));
        }
        // SAFETY: `getsockopt` succeeded and wrote the full `libc::ucred` struct.
        let cred = unsafe { cred.assume_init() };
        Ok(cred.uid)
    }

    #[cfg(target_os = "macos")]
    fn peer_uid(stream: &UnixStream) -> KraitResult<libc::uid_t> {
        let mut cred = std::mem::MaybeUninit::<libc::xucred>::uninit();
        let mut len = std::mem::size_of::<libc::xucred>() as libc::socklen_t;
        // SAFETY: `stream.as_raw_fd()` is a live Unix domain socket FD; `cred` is writable
        // for `size_of::<libc::xucred>()` bytes and `len` is initialized to that exact size.
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_LOCAL,
                libc::LOCAL_PEERCRED,
                cred.as_mut_ptr().cast::<libc::c_void>(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(KraitError::Io(io::Error::last_os_error()));
        }
        if (len as usize) != std::mem::size_of::<libc::xucred>() {
            return Err(KraitError::Io(io::Error::other(
                "unexpected LOCAL_PEERCRED length",
            )));
        }
        // SAFETY: `getsockopt` succeeded and wrote the full `libc::xucred` struct.
        let cred = unsafe { cred.assume_init() };
        if cred.cr_version != libc::XUCRED_VERSION {
            return Err(KraitError::Io(io::Error::other(
                "unexpected LOCAL_PEERCRED xucred version",
            )));
        }
        Ok(cred.cr_uid)
    }

    #[cfg(all(unix, not(target_os = "linux"), not(target_os = "macos")))]
    fn peer_uid(_stream: &UnixStream) -> KraitResult<libc::uid_t> {
        Err(KraitError::PermissionDenied {
            path: PathBuf::from("peercred-unsupported"),
            macos_fda_hint: false,
        })
    }

    fn verify_peer_authorized(
        stream: &UnixStream,
        socket_path: &Path,
        allowed_uid: Option<libc::uid_t>,
    ) -> KraitResult<()> {
        let uid = peer_uid(stream)?;
        let expected = current_euid();
        if uid == 0 || uid == expected || allowed_uid == Some(uid) {
            Ok(())
        } else {
            Err(KraitError::PermissionDenied {
                path: socket_path.to_path_buf(),
                macos_fda_hint: false,
            })
        }
    }

    pub(crate) struct LocalStream {
        stream: UnixStream,
    }

    impl Read for LocalStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.stream.read(buf)
        }
    }

    impl Write for LocalStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.stream.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.stream.flush()
        }
    }

    pub(crate) fn connect(endpoint: &str, timeout: Duration) -> Result<LocalStream, ConnectError> {
        let path = validate_unix_endpoint(endpoint).map_err(ConnectError::Other)?;
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(ConnectError::Other(KraitError::SafetyViolation {
                        reason: LocalizedText::new("ipc.error.symlink_socket")
                            .with_param("path", path.display().to_string()),
                    }));
                }
                if !meta.file_type().is_socket() {
                    return Err(ConnectError::Other(KraitError::InvalidInput(format!(
                        "IPC endpoint is not a Unix domain socket: {}",
                        path.display()
                    ))));
                }
                let euid = current_euid();
                if euid != 0 && meta.uid() != euid && meta.uid() != 0 {
                    return Err(ConnectError::Other(KraitError::PermissionDenied {
                        path,
                        macos_fda_hint: false,
                    }));
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(ConnectError::Unavailable(err));
            }
            Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                return Err(ConnectError::Other(KraitError::PermissionDenied {
                    path,
                    macos_fda_hint: false,
                }));
            }
            Err(err) => return Err(ConnectError::Other(KraitError::Io(err))),
        }

        let stream = UnixStream::connect(&path).map_err(|err| match err.kind() {
            ErrorKind::NotFound | ErrorKind::ConnectionRefused | ErrorKind::AddrNotAvailable => {
                ConnectError::Unavailable(err)
            }
            ErrorKind::PermissionDenied => ConnectError::Other(KraitError::PermissionDenied {
                path: path.clone(),
                macos_fda_hint: false,
            }),
            _ => ConnectError::Other(KraitError::Io(err)),
        })?;
        stream
            .set_read_timeout(Some(timeout))
            .map_err(|e| ConnectError::Other(KraitError::Io(e)))?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(|e| ConnectError::Other(KraitError::Io(e)))?;
        Ok(LocalStream { stream })
    }

    pub(crate) struct LocalListener {
        listener: UnixListener,
        socket_path: PathBuf,
        allowed_uid: Option<libc::uid_t>,
    }

    impl LocalListener {
        pub(crate) fn bind_with_allowed_peer(
            endpoint: &str,
            allowed_peer: Option<AllowedPeer>,
        ) -> KraitResult<Self> {
            let allowed_uid = match allowed_peer {
                Some(AllowedPeer::UnixUid(uid)) => Some(uid as libc::uid_t),
                _ => None,
            };
            let socket_path = validate_unix_endpoint(endpoint)?;
            let parent = socket_path.parent().ok_or_else(|| {
                KraitError::InvalidInput("Unix IPC endpoint missing parent directory".to_string())
            })?;
            let euid = current_euid();
            prepare_secure_parent_dir(parent, allowed_uid.is_some() && euid == 0)?;

            if let Ok(meta) = fs::symlink_metadata(&socket_path) {
                if meta.file_type().is_symlink() {
                    return Err(KraitError::SafetyViolation {
                        reason: LocalizedText::new("ipc.error.symlink_socket")
                            .with_param("path", socket_path.display().to_string()),
                    });
                }
                if !meta.file_type().is_socket() {
                    return Err(KraitError::InvalidInput(format!(
                        "refusing to overwrite non-socket file at {}",
                        socket_path.display()
                    )));
                }
                match UnixStream::connect(&socket_path) {
                    Ok(_) => {
                        return Err(KraitError::Io(io::Error::new(
                            ErrorKind::AddrInUse,
                            format!("IPC endpoint already active: {}", socket_path.display()),
                        )));
                    }
                    Err(err)
                        if matches!(
                            err.kind(),
                            ErrorKind::ConnectionRefused | ErrorKind::NotFound
                        ) =>
                    {
                        fs::remove_file(&socket_path)?;
                    }
                    Err(err) => return Err(KraitError::Io(err)),
                }
            }

            let listener = UnixListener::bind(&socket_path)?;
            if let Some(uid) = allowed_uid
                && euid == 0
            {
                let c_path = CString::new(socket_path.as_os_str().as_bytes()).map_err(|_| {
                    KraitError::InvalidInput("Unix IPC socket path contains NUL byte".to_string())
                })?;
                // SAFETY: `c_path` is a valid NUL-terminated path and `u32::MAX as gid_t` (-1)
                // preserves the existing group while granting socket ownership to the single
                // authorized installing user `uid` (root retains access via DAC bypass).
                let rc = unsafe { libc::chown(c_path.as_ptr(), uid, libc::gid_t::MAX) };
                if rc != 0 {
                    return Err(KraitError::Io(io::Error::last_os_error()));
                }
            }
            fs::set_permissions(&socket_path, Permissions::from_mode(0o600))?;
            listener.set_nonblocking(true)?;

            Ok(Self {
                listener,
                socket_path,
                allowed_uid,
            })
        }

        pub(crate) fn accept_and_handle<F>(
            &mut self,
            shutdown: &AtomicBool,
            io_timeout: Duration,
            handler: F,
        ) -> KraitResult<()>
        where
            F: FnOnce(&mut LocalStream),
        {
            while !shutdown.load(Ordering::Acquire) {
                let mut pfd = libc::pollfd {
                    fd: self.listener.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: `pfd` is a valid single-element `pollfd` pointing to the live listener FD.
                let rc = unsafe { libc::poll(&mut pfd, libc::nfds_t::from(1u8), ACCEPT_POLL_MS) };
                if rc == 0 {
                    continue;
                }
                if rc < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(KraitError::Io(err));
                }

                match self.listener.accept() {
                    Ok((stream, _addr)) => {
                        // Ensure blocking mode with bounded read/write timeouts (macOS can inherit nonblocking).
                        // Treat per-connection setup failures (e.g. peer closed immediately -> EINVAL/ECONNRESET)
                        // as transient so a single abrupt client never terminates `serve_until_shutdown`.
                        if stream.set_nonblocking(false).is_err()
                            || verify_peer_authorized(&stream, &self.socket_path, self.allowed_uid)
                                .is_err()
                            || stream.set_read_timeout(Some(io_timeout)).is_err()
                            || stream.set_write_timeout(Some(io_timeout)).is_err()
                        {
                            drop(stream);
                            return Ok(());
                        }
                        let mut local = LocalStream { stream };
                        handler(&mut local);
                        return Ok(());
                    }
                    Err(err)
                        if matches!(
                            err.kind(),
                            ErrorKind::WouldBlock
                                | ErrorKind::Interrupted
                                | ErrorKind::ConnectionAborted
                                | ErrorKind::ConnectionReset
                        ) =>
                    {
                        continue;
                    }
                    Err(err) => return Err(KraitError::Io(err)),
                }
            }
            Ok(())
        }
    }

    impl Drop for LocalListener {
        fn drop(&mut self) {
            if let Ok(meta) = fs::symlink_metadata(&self.socket_path)
                && !meta.file_type().is_symlink()
                && meta.file_type().is_socket()
            {
                let _ = fs::remove_file(&self.socket_path);
            }
        }
    }
}

#[cfg(windows)]
mod windows_impl {
    use std::ffi::{OsStr, c_void};
    use std::io::{self, ErrorKind, Read, Write};
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use krait_common::error::{KraitError, KraitResult};
    use windows::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_FILE_NOT_FOUND,
        ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_PATH_NOT_FOUND, ERROR_PIPE_BUSY,
        ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE,
        HLOCAL, LocalFree, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SDDL_REVISION_1,
    };
    use windows::Win32::Security::{
        GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
        TokenUser,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_SHARE_NONE,
        OPEN_EXISTING, PIPE_ACCESS_DUPLEX, ReadFile, SECURITY_IDENTIFICATION,
        SECURITY_SQOS_PRESENT, WriteFile,
    };
    use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
    use windows::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, WaitNamedPipeW,
    };
    use windows::Win32::System::Threading::{
        CreateEventW, GetCurrentProcess, OpenProcessToken, WaitForSingleObject,
    };
    use windows::core::{PCWSTR, PWSTR};

    use super::{
        AllowedPeer, ConnectError, build_pipe_sddl, validate_windows_pipe_endpoint,
        validate_windows_sid,
    };

    const PIPE_BUFFER_BYTES: u32 = 64 * 1024;
    const PIPE_DEFAULT_TIMEOUT_MS: u32 = 5_000;
    const ACCEPT_POLL_MS: u32 = 100;
    const CLIENT_DRAIN_GRACE: Duration = Duration::from_secs(2);

    struct OwnedHandle(HANDLE);

    // SAFETY: Win32 kernel pipe and event handles are process-wide handles safe to transfer
    // between threads when exclusively owned by a single `OwnedHandle`.
    unsafe impl Send for OwnedHandle {}

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: `self.0` is an exclusively owned valid Win32 handle obtained from
                // `CreateNamedPipeW`, `CreateFileW`, or `CreateEventW`.
                let _ = unsafe { CloseHandle(self.0) };
            }
        }
    }

    struct OwnedLocalMem(*mut c_void);

    impl Drop for OwnedLocalMem {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`
                // and must be freed with `LocalFree`.
                let _ = unsafe { LocalFree(Some(HLOCAL(self.0))) };
            }
        }
    }

    fn str_to_wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    pub(super) fn current_user_sid_if_non_system() -> Option<String> {
        let mut token = HANDLE::default();
        // SAFETY: `GetCurrentProcess()` returns a pseudo-handle valid for the calling process;
        // `token` is closed by `OwnedHandle`.
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.ok()?;
        let _token_guard = OwnedHandle(token);

        let mut needed = 0u32;
        // SAFETY: Querying required buffer size for `TokenUser`.
        let _ = unsafe { GetTokenInformation(token, TokenUser, None, 0, &mut needed) };
        if needed == 0 || (needed as usize) < size_of::<TOKEN_USER>() {
            return None;
        }
        let mut buf = vec![0u8; needed as usize];
        // SAFETY: `buf` has exact byte capacity `needed`; read via `read_unaligned`.
        unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                Some(buf.as_mut_ptr().cast::<c_void>()),
                needed,
                &mut needed,
            )
        }
        .ok()?;
        // SAFETY: `buf.len() >= size_of::<TOKEN_USER>()` verified above.
        let token_user = unsafe { std::ptr::read_unaligned(buf.as_ptr().cast::<TOKEN_USER>()) };
        let mut sid_pwstr = PWSTR::null();
        // SAFETY: `token_user.User.Sid` points inside live `buf`; `sid_pwstr` is freed via `OwnedLocalMem`.
        unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut sid_pwstr) }.ok()?;
        let _sid_mem = OwnedLocalMem(sid_pwstr.0.cast::<c_void>());
        // SAFETY: `ConvertSidToStringSidW` returned a valid NUL-terminated UTF-16 string.
        let sid_str = unsafe { sid_pwstr.to_string() }.ok()?;
        // Exclude LocalSystem (`S-1-5-18`) and non-standard SIDs.
        if sid_str == "S-1-5-18" || !validate_windows_sid(&sid_str) {
            return None;
        }
        Some(sid_str)
    }

    fn create_manual_reset_event() -> io::Result<OwnedHandle> {
        // SAFETY: Creating an unnamed manual-reset initially-unsignaled event requires no pointers.
        let handle = unsafe { CreateEventW(None, true, false, None) }
            .map_err(|e| io::Error::other(format!("CreateEventW failed: {e}")))?;
        Ok(OwnedHandle(handle))
    }

    fn remaining_timeout_ms(deadline: Instant) -> Option<u32> {
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        let rem = deadline.saturating_duration_since(now).as_millis();
        Some(u32::try_from(rem).unwrap_or(u32::MAX - 1).max(1))
    }

    fn cancel_and_finalize_overlapped(handle: HANDLE, overlapped: &OVERLAPPED) {
        // SAFETY: `handle` is live and `overlapped` points to the pending `OVERLAPPED` on stack.
        let _ = unsafe { CancelIoEx(handle, Some(overlapped)) };
        let mut transferred = 0u32;
        // SAFETY: Waiting for `GetOverlappedResult(..., true)` guarantees the kernel has finished
        // referencing `overlapped` and any associated I/O buffer before they leave scope.
        let _ = unsafe { GetOverlappedResult(handle, overlapped, &mut transferred, true) };
    }

    fn read_overlapped(handle: HANDLE, buf: &mut [u8], deadline: Instant) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let Some(timeout_ms) = remaining_timeout_ms(deadline) else {
            return Err(io::Error::new(
                ErrorKind::TimedOut,
                "Windows Named Pipe read timed out",
            ));
        };

        let event = create_manual_reset_event()?;
        let mut overlapped = OVERLAPPED {
            hEvent: event.0,
            ..Default::default()
        };

        // SAFETY: `handle` is a live overlapped pipe handle, `buf` and `overlapped` stay pinned
        // on the stack until either synchronous completion or `GetOverlappedResult(..., true)` finishes.
        let res = unsafe { ReadFile(handle, Some(buf), None, Some(&mut overlapped)) };
        match res {
            Ok(()) => {
                let mut read_bytes = 0u32;
                // SAFETY: `ReadFile` completed synchronously on `overlapped`.
                unsafe { GetOverlappedResult(handle, &overlapped, &mut read_bytes, false) }
                    .map_err(|e| map_pipe_read_error(&e))?;
                Ok(read_bytes as usize)
            }
            Err(err) if err.code() == ERROR_IO_PENDING.to_hresult() => {
                // SAFETY: `event.0` is a live Win32 event handle.
                let wait = unsafe { WaitForSingleObject(event.0, timeout_ms) };
                if wait == WAIT_OBJECT_0 {
                    let mut read_bytes = 0u32;
                    // SAFETY: Event signaled I/O completion for `overlapped`.
                    match unsafe {
                        GetOverlappedResult(handle, &overlapped, &mut read_bytes, false)
                    } {
                        Ok(()) => Ok(read_bytes as usize),
                        Err(e)
                            if e.code() == ERROR_BROKEN_PIPE.to_hresult()
                                || e.code() == ERROR_PIPE_NOT_CONNECTED.to_hresult() =>
                        {
                            Ok(0)
                        }
                        Err(e) => Err(map_pipe_read_error(&e)),
                    }
                } else {
                    cancel_and_finalize_overlapped(handle, &overlapped);
                    if wait == WAIT_TIMEOUT {
                        Err(io::Error::new(
                            ErrorKind::TimedOut,
                            "Windows Named Pipe read timed out",
                        ))
                    } else {
                        Err(io::Error::other(format!(
                            "WaitForSingleObject failed during pipe read: {:?}",
                            wait
                        )))
                    }
                }
            }
            Err(err)
                if err.code() == ERROR_BROKEN_PIPE.to_hresult()
                    || err.code() == ERROR_PIPE_NOT_CONNECTED.to_hresult() =>
            {
                Ok(0)
            }
            Err(err) => Err(map_pipe_read_error(&err)),
        }
    }

    fn write_overlapped(handle: HANDLE, buf: &[u8], deadline: Instant) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let Some(timeout_ms) = remaining_timeout_ms(deadline) else {
            return Err(io::Error::new(
                ErrorKind::TimedOut,
                "Windows Named Pipe write timed out",
            ));
        };

        let event = create_manual_reset_event()?;
        let mut overlapped = OVERLAPPED {
            hEvent: event.0,
            ..Default::default()
        };

        // SAFETY: `handle` is a live overlapped pipe handle, `buf` and `overlapped` stay valid
        // until synchronous completion or `GetOverlappedResult(..., true)` after cancellation.
        let res = unsafe { WriteFile(handle, Some(buf), None, Some(&mut overlapped)) };
        match res {
            Ok(()) => {
                let mut written = 0u32;
                // SAFETY: `WriteFile` completed synchronously on `overlapped`.
                unsafe { GetOverlappedResult(handle, &overlapped, &mut written, false) }
                    .map_err(|e| map_pipe_write_error(&e))?;
                Ok(written as usize)
            }
            Err(err) if err.code() == ERROR_IO_PENDING.to_hresult() => {
                // SAFETY: `event.0` is a live Win32 event handle.
                let wait = unsafe { WaitForSingleObject(event.0, timeout_ms) };
                if wait == WAIT_OBJECT_0 {
                    let mut written = 0u32;
                    // SAFETY: Event signaled I/O completion for `overlapped`.
                    unsafe { GetOverlappedResult(handle, &overlapped, &mut written, false) }
                        .map_err(|e| map_pipe_write_error(&e))?;
                    Ok(written as usize)
                } else {
                    cancel_and_finalize_overlapped(handle, &overlapped);
                    if wait == WAIT_TIMEOUT {
                        Err(io::Error::new(
                            ErrorKind::TimedOut,
                            "Windows Named Pipe write timed out",
                        ))
                    } else {
                        Err(io::Error::other(format!(
                            "WaitForSingleObject failed during pipe write: {:?}",
                            wait
                        )))
                    }
                }
            }
            Err(err) => Err(map_pipe_write_error(&err)),
        }
    }

    fn is_transient_pipe_connect_error(err: &windows::core::Error) -> bool {
        err.code() == ERROR_NO_DATA.to_hresult() || err.code() == ERROR_BROKEN_PIPE.to_hresult()
    }

    fn map_pipe_read_error(err: &windows::core::Error) -> io::Error {
        if err.code() == ERROR_BROKEN_PIPE.to_hresult()
            || err.code() == ERROR_PIPE_NOT_CONNECTED.to_hresult()
        {
            io::Error::new(ErrorKind::BrokenPipe, err.to_string())
        } else {
            io::Error::other(err.to_string())
        }
    }

    fn map_pipe_write_error(err: &windows::core::Error) -> io::Error {
        if err.code() == ERROR_BROKEN_PIPE.to_hresult()
            || err.code() == ERROR_PIPE_NOT_CONNECTED.to_hresult()
        {
            io::Error::new(ErrorKind::BrokenPipe, err.to_string())
        } else {
            io::Error::other(err.to_string())
        }
    }

    pub(crate) struct LocalStream {
        handle: OwnedHandle,
        deadline: Instant,
    }

    impl Read for LocalStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            read_overlapped(self.handle.0, buf, self.deadline)
        }
    }

    impl Write for LocalStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            write_overlapped(self.handle.0, buf, self.deadline)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    pub(crate) struct BorrowedPipeStream {
        handle: HANDLE,
        deadline: Instant,
    }

    impl Read for BorrowedPipeStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            read_overlapped(self.handle, buf, self.deadline)
        }
    }

    impl Write for BorrowedPipeStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            write_overlapped(self.handle, buf, self.deadline)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    pub(crate) fn connect(endpoint: &str, timeout: Duration) -> Result<LocalStream, ConnectError> {
        validate_windows_pipe_endpoint(endpoint).map_err(ConnectError::Other)?;
        let wide_name = str_to_wide_null(endpoint);
        let deadline = Instant::now() + timeout;

        loop {
            // SAFETY: `wide_name` is a NUL-terminated UTF-16 pipe name; `SECURITY_SQOS_PRESENT |
            // SECURITY_IDENTIFICATION` prevents the server from impersonating the client token.
            let opened = unsafe {
                CreateFileW(
                    PCWSTR(wide_name.as_ptr()),
                    GENERIC_READ.0 | GENERIC_WRITE.0,
                    FILE_SHARE_NONE,
                    None,
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                    None,
                )
            };

            match opened {
                Ok(handle) => {
                    return Ok(LocalStream {
                        handle: OwnedHandle(handle),
                        deadline,
                    });
                }
                Err(err)
                    if err.code() == ERROR_FILE_NOT_FOUND.to_hresult()
                        || err.code() == ERROR_PATH_NOT_FOUND.to_hresult() =>
                {
                    return Err(ConnectError::Unavailable(io::Error::new(
                        ErrorKind::NotFound,
                        err.to_string(),
                    )));
                }
                Err(err) if err.code() == ERROR_PIPE_BUSY.to_hresult() => {
                    let Some(rem_ms) = remaining_timeout_ms(deadline) else {
                        return Err(ConnectError::Other(KraitError::Io(io::Error::new(
                            ErrorKind::TimedOut,
                            "Windows Named Pipe busy timeout expired",
                        ))));
                    };
                    // SAFETY: `wide_name` is a NUL-terminated UTF-16 string.
                    let waited =
                        unsafe { WaitNamedPipeW(PCWSTR(wide_name.as_ptr()), rem_ms.min(200)) };
                    if !waited.as_bool() {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                }
                Err(err) if err.code() == ERROR_ACCESS_DENIED.to_hresult() => {
                    return Err(ConnectError::Other(KraitError::PermissionDenied {
                        path: PathBuf::from(endpoint),
                        macos_fda_hint: false,
                    }));
                }
                Err(err) => {
                    return Err(ConnectError::Other(KraitError::Io(io::Error::other(
                        err.to_string(),
                    ))));
                }
            }
        }
    }

    pub(crate) struct LocalListener {
        pipe: OwnedHandle,
    }

    impl LocalListener {
        pub(crate) fn bind_with_allowed_peer(
            endpoint: &str,
            allowed_peer: Option<AllowedPeer>,
        ) -> KraitResult<Self> {
            validate_windows_pipe_endpoint(endpoint)?;
            let wide_name = str_to_wide_null(endpoint);

            let allowed_sid = match allowed_peer.as_ref() {
                Some(AllowedPeer::WindowsSid(sid)) => Some(sid.as_str()),
                _ => None,
            };
            // Strict DACL: protected (no inheritance), SYSTEM Full, Administrators Full,
            // Owner Rights Read/Write, and optionally the single authorized installing user SID
            // (never Everyone / Interactive Users / Network / other local users).
            let sddl_string = build_pipe_sddl(allowed_sid)?;
            let sddl_wide = str_to_wide_null(&sddl_string);
            let mut sd = PSECURITY_DESCRIPTOR::default();
            // SAFETY: `sddl_wide` is a NUL-terminated UTF-16 string; returned security descriptor
            // is freed via `OwnedLocalMem` using `LocalFree`.
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    PCWSTR(sddl_wide.as_ptr()),
                    SDDL_REVISION_1,
                    &mut sd,
                    None,
                )
            }
            .map_err(|e| {
                KraitError::Io(io::Error::other(format!("failed to parse pipe SDDL: {e}")))
            })?;
            let _sd_guard = OwnedLocalMem(sd.0);

            let sa = SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd.0,
                bInheritHandle: false.into(),
            };

            // SAFETY: `wide_name` is NUL-terminated UTF-16 and `sa` references live `_sd_guard`.
            // `FILE_FLAG_FIRST_PIPE_INSTANCE` prevents pipe squatting by failing if the pipe already exists.
            // `PIPE_REJECT_REMOTE_CLIENTS` strictly blocks SMB/network clients.
            let handle = unsafe {
                CreateNamedPipeW(
                    PCWSTR(wide_name.as_ptr()),
                    PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_REJECT_REMOTE_CLIENTS,
                    1,
                    PIPE_BUFFER_BYTES,
                    PIPE_BUFFER_BYTES,
                    PIPE_DEFAULT_TIMEOUT_MS,
                    Some(&sa),
                )
            };

            if handle.is_invalid() {
                let err = windows::core::Error::from_thread();
                if err.code() == ERROR_ACCESS_DENIED.to_hresult() {
                    return Err(KraitError::PermissionDenied {
                        path: PathBuf::from(endpoint),
                        macos_fda_hint: false,
                    });
                }
                return Err(KraitError::Io(io::Error::other(err.to_string())));
            }

            Ok(Self {
                pipe: OwnedHandle(handle),
            })
        }

        pub(crate) fn accept_and_handle<F>(
            &mut self,
            shutdown: &AtomicBool,
            io_timeout: Duration,
            handler: F,
        ) -> KraitResult<()>
        where
            F: FnOnce(&mut BorrowedPipeStream),
        {
            let event = create_manual_reset_event()?;
            let mut overlapped = OVERLAPPED {
                hEvent: event.0,
                ..Default::default()
            };

            // SAFETY: `self.pipe.0` is a live overlapped named pipe server handle, and `overlapped`
            // remains valid until connection completes or `cancel_and_finalize_overlapped` completes.
            let connected = match unsafe { ConnectNamedPipe(self.pipe.0, Some(&mut overlapped)) } {
                Ok(()) => true,
                Err(err) if err.code() == ERROR_PIPE_CONNECTED.to_hresult() => true,
                Err(err) if is_transient_pipe_connect_error(&err) => {
                    // Client disconnected mid-handshake: reset pipe instance and keep serving.
                    // SAFETY: `self.pipe.0` is a live server named pipe handle.
                    let _ = unsafe { DisconnectNamedPipe(self.pipe.0) };
                    return Ok(());
                }
                Err(err) if err.code() == ERROR_IO_PENDING.to_hresult() => loop {
                    // SAFETY: `event.0` is a live Win32 manual-reset event handle.
                    let wait = unsafe { WaitForSingleObject(event.0, ACCEPT_POLL_MS) };
                    if wait == WAIT_OBJECT_0 {
                        let mut transferred = 0u32;
                        // SAFETY: Event signaled completion of `ConnectNamedPipe`.
                        match unsafe {
                            GetOverlappedResult(self.pipe.0, &overlapped, &mut transferred, false)
                        } {
                            Ok(()) => break true,
                            Err(e) if is_transient_pipe_connect_error(&e) => {
                                // Client disconnected mid-handshake: reset pipe instance and keep serving.
                                // SAFETY: `self.pipe.0` is a live server named pipe handle.
                                let _ = unsafe { DisconnectNamedPipe(self.pipe.0) };
                                return Ok(());
                            }
                            Err(e) => return Err(KraitError::Io(io::Error::other(e.to_string()))),
                        }
                    } else if wait == WAIT_TIMEOUT {
                        if shutdown.load(Ordering::Acquire) {
                            cancel_and_finalize_overlapped(self.pipe.0, &overlapped);
                            break false;
                        }
                    } else {
                        cancel_and_finalize_overlapped(self.pipe.0, &overlapped);
                        return Err(KraitError::Io(io::Error::other(format!(
                            "WaitForSingleObject failed in ConnectNamedPipe: {:?}",
                            wait
                        ))));
                    }
                },
                Err(err) => return Err(KraitError::Io(io::Error::other(err.to_string()))),
            };

            if !connected {
                return Ok(());
            }

            let mut stream = BorrowedPipeStream {
                handle: self.pipe.0,
                deadline: Instant::now() + io_timeout,
            };
            handler(&mut stream);

            // Wait briefly for the client to finish draining the response and close its pipe handle
            // (bounded by `CLIENT_DRAIN_GRACE` so a stalled client can never hang the daemon).
            // Skip drain grace entirely when the client I/O deadline has already expired.
            let now = Instant::now();
            if now < stream.deadline {
                let mut drain_buf = [0u8; 1];
                let drain_deadline = now + CLIENT_DRAIN_GRACE;
                let _ = read_overlapped(self.pipe.0, &mut drain_buf, drain_deadline);
            }

            // SAFETY: `self.pipe.0` is a live server named pipe handle whose connection is finished.
            let _ = unsafe { DisconnectNamedPipe(self.pipe.0) };
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{
        build_pipe_sddl, validate_windows_pipe_endpoint, validate_windows_sid,
        windows_pipe_name_for_dir,
    };

    #[test]
    fn windows_pipe_name_is_deterministic_and_local() {
        let ep1 = windows_pipe_name_for_dir(Path::new(r"C:\Users\Alice\AppData\Local\Krait"));
        let ep2 = windows_pipe_name_for_dir(Path::new(r"c:\users\alice\appdata\local\krait"));
        assert_eq!(ep1, ep2);
        assert!(ep1.starts_with(r"\\.\pipe\kraitd-"));
        assert!(validate_windows_pipe_endpoint(&ep1).is_ok());
    }

    #[test]
    fn windows_pipe_validator_rejects_remote_and_malformed_endpoints() {
        assert!(validate_windows_pipe_endpoint(r"\\remotehost\pipe\kraitd-1234").is_err());
        assert!(validate_windows_pipe_endpoint(r"\\.\pipe\").is_err());
        assert!(validate_windows_pipe_endpoint(r"\\.\pipe\sub\kraitd").is_err());
        assert!(validate_windows_pipe_endpoint(r"\\.\pipe\..").is_err());
        assert!(validate_windows_pipe_endpoint("\\.\\pipe\\bad\0name").is_err());
    }

    #[test]
    fn windows_sid_validation_and_pipe_sddl_builder() {
        let valid_sid = "S-1-5-21-3623811015-3361044348-30300820-1001";
        assert!(validate_windows_sid(valid_sid));
        assert!(!validate_windows_sid("S-1-1-0")); // Everyone must be rejected
        assert!(!validate_windows_sid("WD"));
        assert!(!validate_windows_sid("IU"));
        assert!(!validate_windows_sid("S-1-5-"));
        assert!(!validate_windows_sid("S-1-5--1001"));
        assert!(!validate_windows_sid("S-1-5-21-1001;evil"));
        assert!(!validate_windows_sid("S-1-5-21-1001)(A;;GA;;;WD)"));
        assert!(!validate_windows_sid(&format!("S-1-5-{}", "1".repeat(130))));

        assert_eq!(
            build_pipe_sddl(None).expect("default SDDL"),
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;OW)"
        );
        assert_eq!(
            build_pipe_sddl(Some(valid_sid)).expect("SID SDDL"),
            format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;OW)(A;;GRGW;;;{valid_sid})")
        );
        assert!(build_pipe_sddl(Some("WD")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn unix_prepare_secure_parent_dir_rejects_sticky_and_shared_dirs() {
        use std::os::unix::fs::PermissionsExt;
        use std::path::PathBuf;

        let root = std::env::var_os("CARGO_TARGET_TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let base = root.join(format!("krait-parent-sec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("create base");

        let shared = base.join("shared-755");
        std::fs::create_dir(&shared).expect("create shared");
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o755))
            .expect("chmod 755");
        assert!(
            super::unix_impl::prepare_secure_parent_dir(&shared, false).is_err(),
            "shared 0755 directory must be rejected without chmod"
        );
        assert_eq!(
            std::fs::symlink_metadata(&shared)
                .expect("meta")
                .permissions()
                .mode()
                & 0o777,
            0o755,
            "shared directory permissions must NOT have been mutated"
        );

        let sticky = base.join("sticky-1700");
        std::fs::create_dir(&sticky).expect("create sticky");
        std::fs::set_permissions(&sticky, std::fs::Permissions::from_mode(0o1700))
            .expect("chmod 1700");
        assert!(
            super::unix_impl::prepare_secure_parent_dir(&sticky, false).is_err(),
            "sticky-bit directory must be rejected"
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}
