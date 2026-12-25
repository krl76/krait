//! OS-isolated signal handling (`SIGINT`/`SIGTERM` on Unix, `SetConsoleCtrlHandler` on Windows)
//! and Windows Service Control Manager (`StartServiceCtrlDispatcherW`) integration for `kraitd`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

static SIGNAL_RECEIVED: AtomicBool = AtomicBool::new(false);

/// Guard that installs OS termination signal handlers (`SIGINT`/`SIGTERM` on Unix,
/// console control handler on Windows) and propagates termination requests into the
/// daemon's shared `shutdown` flag so `kraitd-sampler`, `LocalListener`, and `InstanceLock`
/// tear down cleanly.
pub struct ShutdownSignalGuard {
    watcher_stop: Arc<AtomicBool>,
    watcher: Option<JoinHandle<()>>,
    #[cfg(unix)]
    old_sigint: libc::sigaction,
    #[cfg(unix)]
    old_sigterm: libc::sigaction,
}

impl ShutdownSignalGuard {
    /// Installs OS termination signal handlers and starts a lightweight bridge thread
    /// forwarding `SIGNAL_RECEIVED` to `shutdown`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if registering the OS signal handler or spawning the watcher fails.
    pub fn install(shutdown: Arc<AtomicBool>) -> std::io::Result<Self> {
        SIGNAL_RECEIVED.store(false, Ordering::SeqCst);
        #[cfg(unix)]
        let (old_sigint, old_sigterm) = install_os_signal_handler()?;
        #[cfg(windows)]
        install_os_signal_handler()?;

        let watcher_stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&watcher_stop);
        let watcher = match thread::Builder::new()
            .name("kraitd-signal-bridge".to_string())
            .spawn(move || {
                while !stop_clone.load(Ordering::Acquire) {
                    if SIGNAL_RECEIVED.load(Ordering::Acquire) {
                        shutdown.store(true, Ordering::SeqCst);
                        break;
                    }
                    thread::sleep(Duration::from_millis(50));
                }
            }) {
            Ok(handle) => handle,
            Err(err) => {
                #[cfg(unix)]
                uninstall_os_signal_handler(&old_sigint, &old_sigterm);
                #[cfg(windows)]
                uninstall_os_signal_handler();
                return Err(err);
            }
        };

        Ok(Self {
            watcher_stop,
            watcher: Some(watcher),
            #[cfg(unix)]
            old_sigint,
            #[cfg(unix)]
            old_sigterm,
        })
    }
}

impl Drop for ShutdownSignalGuard {
    fn drop(&mut self) {
        self.watcher_stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.watcher.take() {
            let _ = handle.join();
        }
        #[cfg(unix)]
        uninstall_os_signal_handler(&self.old_sigint, &self.old_sigterm);
        #[cfg(windows)]
        uninstall_os_signal_handler();
    }
}

#[cfg(unix)]
extern "C" fn unix_signal_handler(_sig: libc::c_int) {
    // Strictly async-signal-safe: single atomic store only.
    SIGNAL_RECEIVED.store(true, Ordering::SeqCst);
}

#[cfg(unix)]
fn install_os_signal_handler() -> std::io::Result<(libc::sigaction, libc::sigaction)> {
    let mut action: libc::sigaction = unsafe {
        // SAFETY: Zero-initializing a POD C `sigaction` struct before setting fields is valid.
        std::mem::zeroed()
    };
    action.sa_sigaction = unix_signal_handler as *const () as usize;
    action.sa_flags = 0;
    // SAFETY: `action.sa_mask` is a valid initialized `sigset_t` field inside `action`.
    let empty_rc = unsafe { libc::sigemptyset(&mut action.sa_mask) };
    if empty_rc != 0 {
        return Err(std::io::Error::last_os_error());
    }

    let mut old_sigint: libc::sigaction = unsafe {
        // SAFETY: Zero-initializing a POD C `sigaction` struct before passing as out-param.
        std::mem::zeroed()
    };
    // SAFETY: `SIGINT` is a valid signal, `action` contains an async-signal-safe handler, and
    // `old_sigint` is a valid writable `libc::sigaction`.
    let rc_int = unsafe { libc::sigaction(libc::SIGINT, &action, &mut old_sigint) };
    if rc_int != 0 {
        return Err(std::io::Error::last_os_error());
    }

    let mut old_sigterm: libc::sigaction = unsafe {
        // SAFETY: Zero-initializing a POD C `sigaction` struct before passing as out-param.
        std::mem::zeroed()
    };
    // SAFETY: `SIGTERM` is a valid signal, `action` contains an async-signal-safe handler, and
    // `old_sigterm` is a valid writable `libc::sigaction`.
    let rc_term = unsafe { libc::sigaction(libc::SIGTERM, &action, &mut old_sigterm) };
    if rc_term != 0 {
        let err = std::io::Error::last_os_error();
        // Roll back `SIGINT` so a partial failure does not leave a stray handler installed.
        // SAFETY: `old_sigint` was populated by the preceding `libc::sigaction(SIGINT, ...)` call.
        let _ = unsafe { libc::sigaction(libc::SIGINT, &old_sigint, std::ptr::null_mut()) };
        return Err(err);
    }

    Ok((old_sigint, old_sigterm))
}

#[cfg(unix)]
fn uninstall_os_signal_handler(old_sigint: &libc::sigaction, old_sigterm: &libc::sigaction) {
    // SAFETY: `old_sigint` was captured by `libc::sigaction` during install.
    let _ = unsafe { libc::sigaction(libc::SIGINT, old_sigint, std::ptr::null_mut()) };
    // SAFETY: `old_sigterm` was captured by `libc::sigaction` during install.
    let _ = unsafe { libc::sigaction(libc::SIGTERM, old_sigterm, std::ptr::null_mut()) };
}

#[cfg(windows)]
mod win_console {
    use std::sync::atomic::Ordering;

    use windows::Win32::System::Console::{
        CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, CTRL_SHUTDOWN_EVENT,
        SetConsoleCtrlHandler,
    };
    use windows::core::BOOL;

    use super::SIGNAL_RECEIVED;

    pub(super) unsafe extern "system" fn console_ctrl_handler(ctrl_type: u32) -> BOOL {
        match ctrl_type {
            CTRL_C_EVENT | CTRL_BREAK_EVENT | CTRL_CLOSE_EVENT | CTRL_SHUTDOWN_EVENT => {
                SIGNAL_RECEIVED.store(true, Ordering::SeqCst);
                BOOL(1)
            }
            _ => BOOL(0),
        }
    }

    pub(super) fn install() -> std::io::Result<()> {
        // SAFETY: `console_ctrl_handler` is a valid `PHANDLER_ROUTINE` with `extern "system"` ABI
        // that performs only an atomic store and returns a `BOOL`.
        unsafe { SetConsoleCtrlHandler(Some(console_ctrl_handler), true) }
            .map_err(|e| std::io::Error::other(format!("SetConsoleCtrlHandler failed: {e}")))
    }

    pub(super) fn uninstall() {
        // SAFETY: Removing the previously registered `console_ctrl_handler` callback.
        let _ = unsafe { SetConsoleCtrlHandler(Some(console_ctrl_handler), false) };
    }
}

#[cfg(windows)]
fn install_os_signal_handler() -> std::io::Result<()> {
    win_console::install()
}

#[cfg(windows)]
fn uninstall_os_signal_handler() {
    win_console::uninstall();
}

#[cfg(windows)]
pub mod windows_scm {
    //! Windows Service Control Manager (SCM) dispatcher for `kraitd --service`.
    //!
    //! Note on Windows Session 0 services: Win32 `GetLastInputInfo` is session-local, so
    //! interactive user idle tracking requires user Session Mode (`--foreground`), while
    //! `KraitGuard` running under SCM provides full IPC, 24h timeline, and elevated dispatch.

    use std::ffi::{OsStr, c_void};
    use std::os::windows::ffi::OsStrExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use anyhow::{Context, bail};
    use krait_common::guard::DaemonMode;
    use krait_platform::native_platform;
    use krait_platform::parsers::WINDOWS_SERVICE_NAME;
    use windows::Win32::Foundation::{
        ERROR_CALL_NOT_IMPLEMENTED, ERROR_FAILED_SERVICE_CONTROLLER_CONNECT, ERROR_GEN_FAILURE,
        NO_ERROR,
    };
    use windows::Win32::System::Services::{
        RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
        SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP,
        SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE,
        SERVICE_STATUS_HANDLE, SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW,
        SERVICE_WIN32_OWN_PROCESS, SetServiceStatus, StartServiceCtrlDispatcherW,
    };
    use windows::core::{PCWSTR, PWSTR};

    use crate::KraitDaemon;

    struct ServiceRunConfig {
        data_dir: PathBuf,
        endpoint: String,
        shutdown: Arc<AtomicBool>,
    }

    static ACTIVE_CONFIG: Mutex<Option<ServiceRunConfig>> = Mutex::new(None);
    static ACTIVE_STATUS_HANDLE: Mutex<usize> = Mutex::new(0);
    static ACTIVE_SHUTDOWN: Mutex<Option<Arc<AtomicBool>>> = Mutex::new(None);
    static SERVICE_ERROR: Mutex<Option<String>> = Mutex::new(None);

    /// Result of attempting to connect `kraitd --service` to the Windows Service Control Manager.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum WindowsServiceOutcome {
        /// SCM started and cleanly stopped `KraitGuard`.
        Completed,
        /// Process was invoked directly from a console (not started by SCM; Win32 error 1063).
        NotStartedByScm,
    }

    fn wide_service_name() -> Vec<u16> {
        OsStr::new(WINDOWS_SERVICE_NAME)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn report_status(
        handle: SERVICE_STATUS_HANDLE,
        state: SERVICE_STATUS_CURRENT_STATE,
        controls_accepted: u32,
        win32_exit_code: u32,
        wait_hint_ms: u32,
    ) {
        if handle.is_invalid() {
            return;
        }
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: controls_accepted,
            dwWin32ExitCode: win32_exit_code,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: wait_hint_ms,
        };
        // SAFETY: `handle` is a valid `SERVICE_STATUS_HANDLE` registered by
        // `RegisterServiceCtrlHandlerExW`, and `status` is a valid initialized `SERVICE_STATUS`.
        let _ = unsafe { SetServiceStatus(handle, &status) };
    }

    unsafe extern "system" fn service_control_handler(
        control: u32,
        _event_type: u32,
        _event_data: *mut c_void,
        _context: *mut c_void,
    ) -> u32 {
        match control {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                if let Ok(raw) = ACTIVE_STATUS_HANDLE.lock()
                    && *raw != 0
                {
                    let handle = SERVICE_STATUS_HANDLE(*raw as *mut c_void);
                    report_status(handle, SERVICE_STOP_PENDING, 0, NO_ERROR.0, 5_000);
                }
                if let Ok(guard) = ACTIVE_SHUTDOWN.lock()
                    && let Some(ref flag) = *guard
                {
                    flag.store(true, Ordering::SeqCst);
                }
                NO_ERROR.0
            }
            SERVICE_CONTROL_INTERROGATE => NO_ERROR.0,
            _ => ERROR_CALL_NOT_IMPLEMENTED.0,
        }
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut PWSTR) {
        let name = wide_service_name();
        // SAFETY: `name` is NUL-terminated UTF-16 matching `WINDOWS_SERVICE_NAME`, and
        // `service_control_handler` matches `LPHANDLER_FUNCTION_EX`.
        let status_handle = match unsafe {
            RegisterServiceCtrlHandlerExW(
                PCWSTR(name.as_ptr()),
                Some(service_control_handler),
                None,
            )
        } {
            Ok(h) => h,
            Err(err) => {
                if let Ok(mut e) = SERVICE_ERROR.lock() {
                    *e = Some(format!("RegisterServiceCtrlHandlerExW failed: {err}"));
                }
                return;
            }
        };

        if let Ok(mut raw) = ACTIVE_STATUS_HANDLE.lock() {
            *raw = status_handle.0 as usize;
        }

        report_status(status_handle, SERVICE_START_PENDING, 0, NO_ERROR.0, 10_000);

        let config = ACTIVE_CONFIG.lock().ok().and_then(|mut g| g.take());
        let Some(cfg) = config else {
            report_status(status_handle, SERVICE_STOPPED, 0, ERROR_GEN_FAILURE.0, 0);
            if let Ok(mut e) = SERVICE_ERROR.lock() {
                *e = Some("Windows SCM service_main invoked without configuration".to_string());
            }
            return;
        };

        if let Ok(mut s) = ACTIVE_SHUTDOWN.lock() {
            *s = Some(Arc::clone(&cfg.shutdown));
        }

        let platform = native_platform();
        let daemon = match KraitDaemon::new(
            platform,
            cfg.data_dir,
            cfg.endpoint,
            DaemonMode::SystemService,
        ) {
            Ok(d) => d,
            Err(err) => {
                if let Ok(mut e) = SERVICE_ERROR.lock() {
                    *e = Some(format!("failed to initialize kraitd under SCM: {err}"));
                }
                report_status(status_handle, SERVICE_STOPPED, 0, ERROR_GEN_FAILURE.0, 0);
                return;
            }
        };

        let controls = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
        let run_res = daemon.run_with_ready_hook(cfg.shutdown, || {
            report_status(status_handle, SERVICE_RUNNING, controls, NO_ERROR.0, 0);
        });

        report_status(status_handle, SERVICE_STOP_PENDING, 0, NO_ERROR.0, 2_000);
        let exit_code = match run_res {
            Ok(()) => NO_ERROR.0,
            Err(err) => {
                if let Ok(mut e) = SERVICE_ERROR.lock() {
                    *e = Some(format!("kraitd service loop failed: {err}"));
                }
                ERROR_GEN_FAILURE.0
            }
        };

        if let Ok(mut raw) = ACTIVE_STATUS_HANDLE.lock() {
            *raw = 0;
        }
        if let Ok(mut s) = ACTIVE_SHUTDOWN.lock() {
            *s = None;
        }
        report_status(status_handle, SERVICE_STOPPED, 0, exit_code, 0);
    }

    /// Registers `KraitGuard` with the Windows Service Control Manager dispatcher.
    ///
    /// Returns [`WindowsServiceOutcome::NotStartedByScm`] when invoked directly outside SCM
    /// (`ERROR_FAILED_SERVICE_CONTROLLER_CONNECT` / 1063) so callers can cleanly fall back to
    /// running `KraitDaemon` directly in the console.
    ///
    /// # Errors
    ///
    /// Returns an error if SCM dispatch fails for a reason other than error 1063, or if
    /// `KraitDaemon` returned an error while running under SCM.
    pub fn run_windows_service(
        data_dir: PathBuf,
        endpoint: String,
        shutdown: Arc<AtomicBool>,
    ) -> anyhow::Result<WindowsServiceOutcome> {
        {
            let mut guard = ACTIVE_CONFIG
                .lock()
                .map_err(|_| anyhow::anyhow!("SCM config lock poisoned"))?;
            *guard = Some(ServiceRunConfig {
                data_dir,
                endpoint,
                shutdown,
            });
        }
        if let Ok(mut err) = SERVICE_ERROR.lock() {
            *err = None;
        }

        let mut service_name = wide_service_name();
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: PWSTR(service_name.as_mut_ptr()),
                lpServiceProc: Some(service_main),
            },
            SERVICE_TABLE_ENTRYW::default(),
        ];

        // SAFETY: `table` is a null-terminated `SERVICE_TABLE_ENTRYW` array whose `lpServiceName`
        // points to `service_name` (NUL-terminated UTF-16 alive for the entire synchronous call)
        // and `lpServiceProc` is a valid `LPSERVICE_MAIN_FUNCTIONW`.
        let dispatch_res = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };

        match dispatch_res {
            Ok(()) => {
                if let Ok(mut err) = SERVICE_ERROR.lock()
                    && let Some(msg) = err.take()
                {
                    bail!("{msg}");
                }
                Ok(WindowsServiceOutcome::Completed)
            }
            Err(err) if err.code() == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT.to_hresult() => {
                if let Ok(mut guard) = ACTIVE_CONFIG.lock() {
                    *guard = None;
                }
                Ok(WindowsServiceOutcome::NotStartedByScm)
            }
            Err(err) => {
                if let Ok(mut guard) = ACTIVE_CONFIG.lock() {
                    *guard = None;
                }
                Err(err).context("StartServiceCtrlDispatcherW failed")
            }
        }
    }
}
