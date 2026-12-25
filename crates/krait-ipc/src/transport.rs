//! Platform-isolated local ACL transport (Unix Domain Socket + Windows Named Pipe).
//!
//! All OS `unsafe` socket/pipe ACL FFI is isolated strictly in this module with
//! explicit `// SAFETY:` invariants.

use std::path::Path;

use krait_common::error::{KraitError, KraitResult};

/// Prefix required for all Windows local Named Pipe endpoints (strictly local, never remote).
const WINDOWS_LOCAL_PIPE_PREFIX: &str = r"\\.\pipe\";

/// Maximum character length permitted for a Windows Named Pipe name after `\\.\pipe\`.
const MAX_WINDOWS_PIPE_SUFFIX_LEN: usize = 200;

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
    use std::fs::{self, DirBuilder, Permissions};
    use std::io::{self, ErrorKind, Read, Write};
    use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
    use std::os::unix::io::AsRawFd;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use krait_common::error::{KraitError, KraitResult};
    use krait_common::i18n::LocalizedText;

    use super::ConnectError;

    const ACCEPT_POLL_MS: libc::c_int = 100;

    fn current_euid() -> libc::uid_t {
        // SAFETY: `geteuid()` is a thread-safe POSIX syscall with no preconditions.
        unsafe { libc::geteuid() }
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

    fn prepare_secure_parent_dir(parent: &Path) -> KraitResult<()> {
        let euid = current_euid();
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
                let owner = meta.uid();
                if owner != euid && owner != 0 {
                    return Err(KraitError::PermissionDenied {
                        path: parent.to_path_buf(),
                        macos_fda_hint: false,
                    });
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(parent)?;
            }
            Err(err) => return Err(KraitError::Io(err)),
        }

        fs::set_permissions(parent, Permissions::from_mode(0o700))?;
        let verified = fs::symlink_metadata(parent)?;
        if verified.file_type().is_symlink() || !verified.is_dir() {
            return Err(KraitError::SafetyViolation {
                reason: LocalizedText::new("ipc.error.symlink_parent")
                    .with_param("path", parent.display().to_string()),
            });
        }
        let owner = verified.uid();
        if (owner != euid && owner != 0) || (verified.permissions().mode() & 0o777) != 0o700 {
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

    fn verify_peer_authorized(stream: &UnixStream, socket_path: &Path) -> KraitResult<()> {
        let uid = peer_uid(stream)?;
        let expected = current_euid();
        if uid == expected || uid == 0 {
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
                if meta.uid() != euid && meta.uid() != 0 {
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
    }

    impl LocalListener {
        pub(crate) fn bind(endpoint: &str) -> KraitResult<Self> {
            let socket_path = validate_unix_endpoint(endpoint)?;
            let parent = socket_path.parent().ok_or_else(|| {
                KraitError::InvalidInput("Unix IPC endpoint missing parent directory".to_string())
            })?;
            prepare_secure_parent_dir(parent)?;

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
            fs::set_permissions(&socket_path, Permissions::from_mode(0o600))?;
            listener.set_nonblocking(true)?;

            Ok(Self {
                listener,
                socket_path,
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
                            || verify_peer_authorized(&stream, &self.socket_path).is_err()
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
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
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
    use windows::Win32::System::Threading::{CreateEventW, WaitForSingleObject};
    use windows::core::{PCWSTR, w};

    use super::{ConnectError, validate_windows_pipe_endpoint};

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
                    let _ = unsafe { WaitNamedPipeW(PCWSTR(wide_name.as_ptr()), rem_ms.min(200)) };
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
        pub(crate) fn bind(endpoint: &str) -> KraitResult<Self> {
            validate_windows_pipe_endpoint(endpoint)?;
            let wide_name = str_to_wide_null(endpoint);

            // Strict DACL: protected (no inheritance), SYSTEM Full, Administrators Full,
            // Owner Rights Read/Write only (denying Everyone / Network / other local users).
            let sddl = w!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;OW)");
            let mut sd = PSECURITY_DESCRIPTOR::default();
            // SAFETY: `sddl` is a static NUL-terminated UTF-16 string; returned security descriptor
            // is freed via `OwnedLocalMem` using `LocalFree`.
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl,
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
            let mut drain_buf = [0u8; 1];
            let drain_deadline = Instant::now() + CLIENT_DRAIN_GRACE;
            let _ = read_overlapped(self.pipe.0, &mut drain_buf, drain_deadline);

            // SAFETY: `self.pipe.0` is a live server named pipe handle whose connection is finished.
            let _ = unsafe { DisconnectNamedPipe(self.pipe.0) };
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{validate_windows_pipe_endpoint, windows_pipe_name_for_dir};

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
}
