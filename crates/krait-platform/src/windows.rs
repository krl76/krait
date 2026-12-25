//! Windows 10/11 platform adapter isolating all `unsafe` Win32/NT FFI calls.

use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::ffi::{OsStr, OsString, c_void};
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::io::Write;
use std::mem::{MaybeUninit, offset_of, size_of};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use krait_common::elevation::{ElevatedRequest, ElevatedResponse};
use krait_common::error::{KraitError, KraitResult};
use krait_common::guard::{GpuMetrics, TamperFinding, TamperKind, TamperRepairResult};
use krait_common::i18n::LocalizedText;
use krait_common::models::{
    BatteryInfo, DriveInfo, ProcessControlAction, ProcessInfo, SleepBlocker, SmartHealth,
    StartupEntry, StartupImpact, StartupOrigin, StartupScope,
};
use krait_common::privacy::{
    ConnectionProtocol, ConnectionState, InstalledAppInfo, MediaDeviceKind, MediaUsageEntry,
    NetworkAuditFinding, NetworkConnection,
};
use krait_common::safety::validate_controllable_process;
use krait_common::security::SignatureStatus;
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_BUFFER_OVERFLOW, ERROR_CANCELLED,
    ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS,
    ERROR_PARTIAL_COPY, ERROR_SHARING_VIOLATION, GENERIC_READ, GENERIC_WRITE, HANDLE, HGLOBAL,
    HLOCAL, HWND, LocalFree, TRUST_E_NOSIGNATURE, TRUST_E_SUBJECT_FORM_UNKNOWN, WAIT_OBJECT_0,
};
use windows::Win32::Globalization::{CP_OEMCP, MULTI_BYTE_TO_WIDE_CHAR_FLAGS, MultiByteToWideChar};
use windows::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_FRIENDLY_NAME, GAA_FLAG_SKIP_MULTICAST,
    GetAdaptersAddresses, GetExtendedTcpTable, GetExtendedUdpTable, IP_ADAPTER_ADDRESSES_LH,
    IP_ADAPTER_DNS_SERVER_ADDRESS_XP, MIB_TCP_STATE_CLOSE_WAIT, MIB_TCP_STATE_ESTAB,
    MIB_TCP_STATE_LISTEN, MIB_TCP_STATE_SYN_SENT, MIB_TCP_STATE_TIME_WAIT, MIB_TCP6ROW_OWNER_PID,
    MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID,
    MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    UDP_TABLE_OWNER_PID,
};
use windows::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::Cryptography::Catalog::{
    CATALOG_INFO, CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
    CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
    CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext,
};
use windows::Win32::Security::Cryptography::{
    BCRYPT_SHA256_ALGORITHM, CERT_CONTEXT, CERT_FIND_SUBJECT_CERT, CERT_INFO,
    CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_OPEN_STORE_FLAGS, CERT_QUERY_CONTENT_FLAG_ALL,
    CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED, CERT_QUERY_FORMAT_FLAG_BINARY,
    CERT_QUERY_OBJECT_FILE, CERT_STORE_OPEN_EXISTING_FLAG, CERT_STORE_PROV_SYSTEM_REGISTRY_W,
    CERT_STORE_READONLY_FLAG, CERT_SYSTEM_STORE_CURRENT_USER, CMSG_SIGNER_INFO,
    CMSG_SIGNER_INFO_PARAM, CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CertCloseStore,
    CertEnumCertificatesInStore, CertFindCertificateInStore, CertFreeCertificateContext,
    CertGetNameStringW, CertOpenStore, CryptMsgClose, CryptMsgGetParam, CryptProtectData,
    CryptQueryObject, CryptUnprotectData, HCERTSTORE, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
};
use windows::Win32::Security::WinTrust::{
    DRIVER_ACTION_VERIFY, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA,
    WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG,
    WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    WinVerifyTrust,
};
use windows::Win32::Security::{
    GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_ELEVATION, TOKEN_QUERY,
    TOKEN_USER, TokenElevation, TokenUser,
};
use windows::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateDirectoryW, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::Storage::IscsiDisc::ATA_PASS_THROUGH_EX;
use windows::Win32::System::DataExchange::{
    CloseClipboard, GetClipboardData, GetClipboardSequenceNumber, IsClipboardFormatAvailable,
    OpenClipboard,
};
use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows::Win32::System::IO::DeviceIoControl;
use windows::Win32::System::Ioctl::{
    IDEREGS, IOCTL_STORAGE_QUERY_PROPERTY, NVMeDataTypeLogPage, PropertyStandardQuery,
    ProtocolTypeNvme, SENDCMDINPARAMS, SENDCMDOUTPARAMS, SMART_RCV_DRIVE_DATA,
    STORAGE_DEVICE_DESCRIPTOR, STORAGE_PROPERTY_QUERY, STORAGE_PROTOCOL_SPECIFIC_DATA,
    STORAGE_TEMPERATURE_DATA_DESCRIPTOR, StorageAdapterProtocolSpecificProperty,
    StorageDeviceProperty, StorageDeviceTemperatureProperty,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::Win32::System::Memory::{
    GlobalLock, GlobalSize, GlobalUnlock, MEM_COMMIT, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READ,
    PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS, PAGE_READONLY,
    PAGE_READWRITE, PAGE_WRITECOPY, VirtualQueryEx,
};
use windows::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, REG_BINARY, REG_DWORD,
    REG_EXPAND_SZ, REG_OPTION_NON_VOLATILE, REG_QWORD, REG_SZ, REG_VALUE_TYPE, RegCloseKey,
    RegCreateKeyExW, RegDeleteValueW, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW,
    RegQueryValueExW, RegSetValueExW,
};
use windows::Win32::System::SystemInformation::GetTickCount;
use windows::Win32::System::Threading::{
    BELOW_NORMAL_PRIORITY_CLASS, GetCurrentProcess, GetExitCodeProcess, NORMAL_PRIORITY_CLASS,
    OpenProcess, OpenProcessToken, PROCESS_POWER_THROTTLING_CURRENT_VERSION,
    PROCESS_POWER_THROTTLING_EXECUTION_SPEED, PROCESS_POWER_THROTTLING_STATE,
    PROCESS_QUERY_INFORMATION, PROCESS_SET_INFORMATION, PROCESS_SUSPEND_RESUME, PROCESS_TERMINATE,
    PROCESS_VM_READ, ProcessPowerThrottling, SetPriorityClass, SetProcessInformation,
    TerminateProcess, WaitForSingleObject,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
use windows::Win32::UI::Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;
use windows::core::{GUID, PCWSTR, PWSTR, s, w};
use zeroize::Zeroizing;

use crate::PlatformBundle;
use crate::parsers::{
    MAX_CLIPBOARD_TRANSIENT_BYTES, WINDOWS_SERVICE_NAME, classify_startup_origin,
    classify_wintrust_status, decode_windows_cmd_output_strict, defender_ps_param_for_category,
    defender_tamper_finding_id, extract_executable_path, hosts_tamper_finding_id,
    is_high_risk_defender_exclusion, parse_ata_smart_return_status, parse_defender_exclusions,
    parse_dns_servers_custom, parse_hosts_tampering, parse_nvidia_smi_csv, parse_nvme_health_log,
    parse_powercfg_requests, parse_schtasks_xml, parse_user_root_ca_names,
    parse_windows_capability_media_entries, parse_windows_proxy_setting, parse_windows_sc_query,
    remove_hosts_hijack_line, render_windows_service_bin_path,
    resolve_defender_exclusion_categories, truncate_clipboard_transient,
    validate_daemon_binary_path, validate_scheduled_task_uri, validate_startup_file_in_roots,
};
use crate::shared::{
    GuardedTrash, SysinfoProcessState, clamp_memory_limits, list_drives_sysinfo, read_bounded_file,
    resolve_elevate_binary, validate_signature_target_path,
};
use crate::traits::{
    AppInventoryBackend, ElevationLauncher, GpuBackend, HardwareBackend, IdleBackend,
    MemoryBackend, MemoryChunk, NetworkBackend, PermissionBackend, PrivacyBackend, ProcessBackend,
    SecretProtectionBackend, ServiceBackend, SignatureBackend, StartupBackend, TamperBackend,
};

const STATUS_ACCESS_DENIED: i32 = 0xC000_0022u32 as i32;
const NVME_LOG_PAGE_HEALTH_INFO: u32 = 2;
const IOCTL_ATA_PASS_THROUGH: u32 = 0x0004_D02C;
const ATA_FLAGS_DRDY_REQUIRED: u16 = 0x01;
const ELEVATE_TIMEOUT_MS: u32 = 60_000;
const MAX_REG_NAME_UTF16: usize = 32_768;
const MAX_REG_DATA_BYTES: usize = 1024 * 1024;
const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_ONCE_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\RunOnce";
const RUN_WOW64_SUBKEY: &str = r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run";
const STARTUP_APPROVED_SUBKEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
const STARTUP_APPROVED_RUN32_SUBKEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32";
const DISABLED_RUN_ONCE_SUBKEY: &str = r"Software\Krait\DisabledRunOnce";
const DISABLED_SUFFIX: &str = ".krait-disabled";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn hidden_command<S: AsRef<OsStr>>(program: S) -> Command {
    use std::os::windows::process::CommandExt;
    let mut cmd = Command::new(program);
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` is an exclusively owned valid Win32 handle obtained from
            // OpenProcess/OpenProcessToken/CreateFileW/ShellExecuteExW.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
}

struct OwnedRegKey(HKEY);

impl Drop for OwnedRegKey {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` is an exclusively owned registry key handle from RegOpenKeyExW/RegCreateKeyExW.
            let _ = unsafe { RegCloseKey(self.0) };
        }
    }
}

struct OwnedLocalMem(*mut c_void);

impl Drop for OwnedLocalMem {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by LocalAlloc (ConvertStringSecurityDescriptorToSecurityDescriptorW / ConvertSidToStringSidW).
            let _ = unsafe { LocalFree(Some(HLOCAL(self.0))) };
        }
    }
}

fn to_wide_null(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

fn str_to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn win32_err_to_krait(err: &windows::core::Error, action: &str) -> KraitError {
    if err.code() == ERROR_ACCESS_DENIED.to_hresult() {
        KraitError::ElevationRequired {
            action: action.to_string(),
        }
    } else {
        KraitError::Io(std::io::Error::other(err.to_string()))
    }
}

fn is_windows_elevated() -> bool {
    let mut token = HANDLE::default();
    // SAFETY: GetCurrentProcess returns a pseudo-handle valid for the calling process; `token` is initialized on success.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.is_err() {
        return false;
    }
    let _token_guard = OwnedHandle(token);

    let mut elevation = TOKEN_ELEVATION::default();
    let mut returned = 0u32;
    // SAFETY: `elevation` is a properly sized, aligned stack struct and `token` is valid with TOKEN_QUERY.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            Some((&mut elevation as *mut TOKEN_ELEVATION).cast::<c_void>()),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        )
    };
    ok.is_ok() && elevation.TokenIsElevated != 0
}

fn current_user_sid_string() -> KraitResult<String> {
    let mut token = HANDLE::default();
    // SAFETY: Pseudo-handle from GetCurrentProcess is valid; `token` is closed by OwnedHandle.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }
        .map_err(|e| win32_err_to_krait(&e, "current_user_sid"))?;
    let _token_guard = OwnedHandle(token);

    let mut needed = 0u32;
    // SAFETY: Passing None buffer with length 0 retrieves the required buffer size.
    let _ = unsafe { GetTokenInformation(token, TokenUser, None, 0, &mut needed) };
    if needed == 0 {
        return Err(KraitError::Io(std::io::Error::other(
            "failed to query token user size",
        )));
    }

    let mut buf = vec![0u8; needed as usize];
    // SAFETY: `buf` has exact byte capacity `needed`; `buf` is aligned for byte writes and read via `read_unaligned`.
    unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            Some(buf.as_mut_ptr().cast::<c_void>()),
            needed,
            &mut needed,
        )
    }
    .map_err(|e| win32_err_to_krait(&e, "current_user_sid"))?;

    if buf.len() < size_of::<TOKEN_USER>() {
        return Err(KraitError::Io(std::io::Error::other(
            "token user buffer smaller than TOKEN_USER",
        )));
    }
    // SAFETY: Bounds verified above; `read_unaligned` handles arbitrary Vec<u8> alignment.
    let token_user = unsafe { ptr::read_unaligned(buf.as_ptr().cast::<TOKEN_USER>()) };
    let mut sid_pwstr = PWSTR::null();
    // SAFETY: `token_user.User.Sid` points inside live `buf`; `sid_pwstr` is freed by OwnedLocalMem.
    unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut sid_pwstr) }
        .map_err(|e| win32_err_to_krait(&e, "convert_sid"))?;
    let _sid_mem = OwnedLocalMem(sid_pwstr.0.cast::<c_void>());

    // SAFETY: ConvertSidToStringSidW returned a valid NUL-terminated UTF-16 string.
    let sid_str = unsafe { sid_pwstr.to_string() }
        .map_err(|e| KraitError::Io(std::io::Error::other(e.to_string())))?;
    Ok(sid_str)
}

struct OwnedTempDir(PathBuf);

impl Drop for OwnedTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn decode_windows_output_with_oem(bytes: &[u8]) -> String {
    if let Some(decoded) = decode_windows_cmd_output_strict(bytes) {
        return decoded;
    }
    if bytes.is_empty() || bytes.len() > i32::MAX as usize {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    // SAFETY: `bytes.len() <= i32::MAX`; passing `None` queries required UTF-16 length.
    let needed =
        unsafe { MultiByteToWideChar(CP_OEMCP, MULTI_BYTE_TO_WIDE_CHAR_FLAGS(0), bytes, None) };
    if needed <= 0 {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    let mut wide = vec![0u16; needed as usize];
    // SAFETY: `wide` has exact capacity `needed` and `bytes.len() <= i32::MAX`.
    let written = unsafe {
        MultiByteToWideChar(
            CP_OEMCP,
            MULTI_BYTE_TO_WIDE_CHAR_FLAGS(0),
            bytes,
            Some(&mut wide),
        )
    };
    if written <= 0 {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    String::from_utf16_lossy(wide.get(..written as usize).unwrap_or(&[]))
}

fn create_secure_windows_temp_pair(
    request_json: &[u8],
) -> KraitResult<(OwnedTempDir, PathBuf, PathBuf)> {
    let user_sid = current_user_sid_string()?;
    let sddl = format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{user_sid})");
    let sddl_wide = str_to_wide_null(&sddl);

    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `sddl_wide` is NUL-terminated UTF-16; returned descriptor is freed by OwnedLocalMem.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl_wide.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
    }
    .map_err(|e| win32_err_to_krait(&e, "create_secure_temp_dacl"))?;
    let _sd_mem = OwnedLocalMem(sd.0);

    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: false.into(),
    };

    let base_temp = std::env::temp_dir();
    let pid = std::process::id();
    let mut dir_path = None;
    for attempt in 0u32..16 {
        let mut hasher = RandomState::new().build_hasher();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        hasher.write_u128(nanos);
        hasher.write_u32(pid);
        hasher.write_u32(attempt);
        let candidate = base_temp.join(format!("krait-elevate-{:016x}", hasher.finish()));
        let wide = to_wide_null(candidate.as_os_str());
        // SAFETY: `wide` is NUL-terminated and `sa` references live descriptor `_sd_mem`
        // so the directory itself is created atomically with the restrictive DACL.
        match unsafe { CreateDirectoryW(PCWSTR(wide.as_ptr()), Some(&sa)) } {
            Ok(()) => {
                dir_path = Some(candidate);
                break;
            }
            Err(err) if err.code() == ERROR_ALREADY_EXISTS.to_hresult() => continue,
            Err(err) => return Err(win32_err_to_krait(&err, "create_secure_temp_dir")),
        }
    }

    let dir_path = dir_path
        .ok_or_else(|| KraitError::Io(std::io::Error::other("failed to allocate temp dir")))?;
    let dir = OwnedTempDir(dir_path);
    let req_path = dir.0.join("request.json");
    let resp_path = dir.0.join("response.json");

    let create_with_acl = |path: &Path| -> KraitResult<std::fs::File> {
        let wide = to_wide_null(path.as_os_str());
        // SAFETY: `wide` is NUL-terminated, `sa` references valid descriptor `_sd_mem` alive during call.
        let handle = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                GENERIC_READ.0 | GENERIC_WRITE.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                Some(&sa),
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
        }
        .map_err(|e| win32_err_to_krait(&e, "create_secure_temp_file"))?;

        // SAFETY: `handle` is a newly created valid file handle exclusively transferred into `File`.
        let file = unsafe { std::os::windows::io::FromRawHandle::from_raw_handle(handle.0) };
        Ok(file)
    };

    let mut req_file = create_with_acl(&req_path)?;
    req_file.write_all(request_json)?;
    req_file.sync_all()?;

    let resp_file = create_with_acl(&resp_path)?;
    resp_file.sync_all()?;

    Ok((dir, req_path, resp_path))
}

struct WindowsProcessBackend {
    state: SysinfoProcessState,
}

impl WindowsProcessBackend {
    fn new() -> Self {
        Self {
            state: SysinfoProcessState::new(),
        }
    }

    fn call_nt_suspend_or_resume(&self, pid: u32, suspend: bool) -> KraitResult<()> {
        // SAFETY: Opening a process with PROCESS_SUSPEND_RESUME; handle closed via OwnedHandle.
        let handle = unsafe { OpenProcess(PROCESS_SUSPEND_RESUME, false, pid) }
            .map_err(|e| win32_err_to_krait(&e, "process_control"))?;
        let _guard = OwnedHandle(handle);

        // SAFETY: `ntdll.dll` is loaded in every Win32 process; symbol name is NUL-terminated ASCII.
        let ntdll = unsafe { GetModuleHandleW(w!("ntdll.dll")) }
            .map_err(|e| KraitError::Io(std::io::Error::other(e.to_string())))?;
        let proc_name = if suspend {
            s!("NtSuspendProcess")
        } else {
            s!("NtResumeProcess")
        };
        // SAFETY: `ntdll` is a valid loaded module handle and `proc_name` is a static NUL-terminated ANSI string.
        let proc_addr = unsafe { GetProcAddress(ntdll, proc_name) }.ok_or_else(|| {
            KraitError::Io(std::io::Error::other(
                "ntdll suspend/resume symbol unavailable",
            ))
        })?;

        // SAFETY: `NtSuspendProcess` and `NtResumeProcess` have the stable ABI
        // `extern "system" fn(HANDLE) -> NTSTATUS (i32)` and `proc_addr` was verified non-null.
        let func: unsafe extern "system" fn(HANDLE) -> i32 =
            unsafe { std::mem::transmute(proc_addr) };
        // SAFETY: `handle` is an open valid process handle with PROCESS_SUSPEND_RESUME access.
        let status = unsafe { func(handle) };
        if status < 0 {
            if status == STATUS_ACCESS_DENIED {
                return Err(KraitError::ElevationRequired {
                    action: "process_control".to_string(),
                });
            }
            return Err(KraitError::Io(std::io::Error::other(format!(
                "NtSuspend/ResumeProcess failed with NTSTATUS 0x{:08x}",
                status as u32
            ))));
        }

        self.state.set_frozen(pid, suspend);
        Ok(())
    }

    fn set_eco_qos(&self, pid: u32, enable: bool) -> KraitResult<()> {
        // SAFETY: Opening process with PROCESS_SET_INFORMATION; handle closed via OwnedHandle.
        let handle = unsafe { OpenProcess(PROCESS_SET_INFORMATION, false, pid) }
            .map_err(|e| win32_err_to_krait(&e, "eco_throttle"))?;
        let _guard = OwnedHandle(handle);

        let priority = if enable {
            BELOW_NORMAL_PRIORITY_CLASS
        } else {
            NORMAL_PRIORITY_CLASS
        };
        // SAFETY: `handle` is valid with PROCESS_SET_INFORMATION.
        unsafe { SetPriorityClass(handle, priority) }
            .map_err(|e| win32_err_to_krait(&e, "eco_throttle"))?;

        let throttling = PROCESS_POWER_THROTTLING_STATE {
            Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
            ControlMask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
            StateMask: if enable {
                PROCESS_POWER_THROTTLING_EXECUTION_SPEED
            } else {
                0
            },
        };
        // SAFETY: `handle` is valid with PROCESS_SET_INFORMATION and `throttling` matches exact struct size.
        if let Err(err) = unsafe {
            SetProcessInformation(
                handle,
                ProcessPowerThrottling,
                (&throttling as *const PROCESS_POWER_THROTTLING_STATE).cast::<c_void>(),
                size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
            )
        } && err.code() == ERROR_ACCESS_DENIED.to_hresult()
        {
            return Err(KraitError::ElevationRequired {
                action: "eco_throttle".to_string(),
            });
        }

        self.state.set_throttled(pid, enable);
        Ok(())
    }

    fn terminate_process(&self, pid: u32) -> KraitResult<()> {
        // SAFETY: Opening process with PROCESS_TERMINATE; handle closed via OwnedHandle.
        let handle = unsafe { OpenProcess(PROCESS_TERMINATE, false, pid) }
            .map_err(|e| win32_err_to_krait(&e, "terminate_process"))?;
        let _guard = OwnedHandle(handle);

        // SAFETY: `handle` is valid with PROCESS_TERMINATE.
        unsafe { TerminateProcess(handle, 1) }
            .map_err(|e| win32_err_to_krait(&e, "terminate_process"))?;
        self.state.clear_pid(pid);
        Ok(())
    }
}

impl ProcessBackend for WindowsProcessBackend {
    fn list_processes(&self) -> KraitResult<Vec<ProcessInfo>> {
        self.state.list_processes()
    }

    fn apply_control(&self, pid: u32, name: &str, action: ProcessControlAction) -> KraitResult<()> {
        validate_controllable_process(pid, name)?;
        match action {
            ProcessControlAction::Freeze => self.call_nt_suspend_or_resume(pid, true),
            ProcessControlAction::Unfreeze => self.call_nt_suspend_or_resume(pid, false),
            ProcessControlAction::EcoThrottle => self.set_eco_qos(pid, true),
            ProcessControlAction::RestoreNormal => self.set_eco_qos(pid, false),
            ProcessControlAction::Terminate => self.terminate_process(pid),
        }
    }

    fn reveal_path(&self, path: &Path) -> KraitResult<()> {
        if !path.exists() {
            return Err(KraitError::NotFound(path.display().to_string()));
        }
        let mut cmd = Command::new("explorer.exe");
        if path.is_dir() {
            cmd.arg(path);
        } else {
            let mut arg = OsString::from("/select,");
            arg.push(path);
            cmd.arg(arg);
        }
        cmd.spawn()?;
        Ok(())
    }
}

struct RawRegValue {
    name: String,
    value_type: u32,
    data: Vec<u8>,
}

fn enumerate_registry_values(hkey: HKEY) -> Vec<RawRegValue> {
    let mut values = Vec::new();
    let mut index = 0u32;
    let mut name_cap = 512usize;
    let mut data_cap = 4096usize;

    loop {
        let mut name_buf = vec![0u16; name_cap];
        let mut name_len = name_buf.len() as u32;
        let mut value_type = 0u32;
        let mut data_buf = vec![0u8; data_cap];
        let mut data_len = data_buf.len() as u32;
        // SAFETY: Buffers and lengths match; key handle is open with KEY_READ.
        let status = unsafe {
            RegEnumValueW(
                hkey,
                index,
                Some(PWSTR(name_buf.as_mut_ptr())),
                &mut name_len,
                None,
                Some(&mut value_type),
                Some(data_buf.as_mut_ptr()),
                Some(&mut data_len),
            )
        };
        if status == ERROR_NO_MORE_ITEMS {
            break;
        }
        if status == ERROR_MORE_DATA {
            let needed_data = (data_len as usize).max(data_cap.saturating_mul(2));
            let need_more_name =
                (name_len as usize) + 1 >= name_cap || data_len as usize <= data_cap;
            let mut grew = false;
            if needed_data > data_cap && needed_data <= MAX_REG_DATA_BYTES {
                data_cap = needed_data;
                grew = true;
            }
            if need_more_name && name_cap < MAX_REG_NAME_UTF16 {
                name_cap = name_cap.saturating_mul(2).min(MAX_REG_NAME_UTF16);
                grew = true;
            }
            if grew {
                continue;
            }
            // Value exceeds safety cap; skip it rather than stopping enumeration.
            index += 1;
            continue;
        }
        if status.is_err() {
            break;
        }

        let name = String::from_utf16_lossy(name_buf.get(..name_len as usize).unwrap_or(&[]));
        let data = data_buf.get(..data_len as usize).unwrap_or(&[]).to_vec();
        values.push(RawRegValue {
            name,
            value_type,
            data,
        });
        index += 1;
    }

    values
}

fn decode_reg_sz_bytes(raw_bytes: &[u8]) -> String {
    let mut utf16 = Vec::with_capacity(raw_bytes.len() / 2);
    for &[lo, hi] in raw_bytes.as_chunks::<2>().0 {
        utf16.push(u16::from_le_bytes([lo, hi]));
    }
    while utf16.last() == Some(&0) {
        utf16.pop();
    }
    String::from_utf16_lossy(&utf16)
}

struct WindowsStartupBackend;

impl WindowsStartupBackend {
    fn user_startup_folder() -> Option<PathBuf> {
        std::env::var_os("APPDATA").map(|appdata| {
            PathBuf::from(appdata)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup")
        })
    }

    fn common_startup_folder() -> Option<PathBuf> {
        std::env::var_os("PROGRAMDATA").map(|program_data| {
            PathBuf::from(program_data)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup")
        })
    }

    fn read_approved_map(root: HKEY, subkey_str: &str) -> HashMap<String, Vec<u8>> {
        let mut map = HashMap::new();
        let subkey = str_to_wide_null(subkey_str);
        let mut hkey = HKEY::default();
        // SAFETY: `subkey` is NUL-terminated UTF-16; key closed by OwnedRegKey on success.
        if unsafe { RegOpenKeyExW(root, PCWSTR(subkey.as_ptr()), None, KEY_READ, &mut hkey) }
            .is_err()
        {
            return map;
        }
        let _guard = OwnedRegKey(hkey);

        for value in enumerate_registry_values(hkey) {
            if value.value_type == REG_BINARY.0 {
                map.insert(value.name.to_ascii_lowercase(), value.data);
            }
        }
        map
    }

    fn read_registry_run(
        root: HKEY,
        subkey_str: &str,
        scope: StartupScope,
        source_kind: &str,
        enabled_default: Option<bool>,
        approved: &HashMap<String, Vec<u8>>,
        out: &mut Vec<StartupEntry>,
    ) {
        let subkey = str_to_wide_null(subkey_str);
        let mut hkey = HKEY::default();
        // SAFETY: `subkey` is NUL-terminated UTF-16; handle closed by OwnedRegKey.
        if unsafe { RegOpenKeyExW(root, PCWSTR(subkey.as_ptr()), None, KEY_READ, &mut hkey) }
            .is_err()
        {
            return;
        }
        let _guard = OwnedRegKey(hkey);

        let hive_label = if root == HKEY_LOCAL_MACHINE {
            "HKLM"
        } else {
            "HKCU"
        };
        let scope_tag = if matches!(scope, StartupScope::System) {
            "system"
        } else {
            "user"
        };

        for value in enumerate_registry_values(hkey) {
            if value.value_type != REG_SZ.0 && value.value_type != REG_EXPAND_SZ.0 {
                continue;
            }
            let command = decode_reg_sz_bytes(&value.data);
            if command.trim().is_empty() {
                continue;
            }

            let enabled = enabled_default.unwrap_or_else(|| {
                approved
                    .get(&value.name.to_ascii_lowercase())
                    .and_then(|bytes| bytes.first())
                    .is_none_or(|b| b % 2 == 0)
            });
            let executable_path = extract_executable_path(&command);
            let origin = classify_startup_origin(executable_path.as_deref());
            let impact = match origin {
                StartupOrigin::SystemLocation => StartupImpact::Low,
                StartupOrigin::UserTempOrDownloads | StartupOrigin::Unknown => StartupImpact::High,
                StartupOrigin::StandardInstallDir | StartupOrigin::UserProfile => {
                    StartupImpact::Medium
                }
            };

            out.push(StartupEntry {
                id: format!("reg:{scope_tag}:{hive_label}:{source_kind}:{}", value.name),
                name: value.name,
                command,
                executable_path,
                declared_publisher: None,
                verified_signature: false,
                signature_status: krait_common::security::SignatureStatus::Unknown,
                origin,
                impact,
                impact_is_estimate: true,
                scope,
                source_kind: source_kind.to_string(),
                source_location: format!("{hive_label}\\{subkey_str}"),
                enabled,
                requires_elevation: matches!(scope, StartupScope::System),
            });
        }
    }

    fn read_startup_folder(dir: &Path, scope: StartupScope, out: &mut Vec<StartupEntry>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        let scope_tag = if matches!(scope, StartupScope::System) {
            "system"
        } else {
            "user"
        };
        for item in entries.flatten() {
            let path = item.path();
            let Some(file_name) = path.file_name().and_then(OsStr::to_str) else {
                continue;
            };
            if file_name.eq_ignore_ascii_case("desktop.ini") || !path.is_file() {
                continue;
            }
            let enabled = !file_name.ends_with(DISABLED_SUFFIX);
            let display_name = file_name
                .strip_suffix(DISABLED_SUFFIX)
                .unwrap_or(file_name)
                .to_string();
            let origin = classify_startup_origin(Some(&path));
            out.push(StartupEntry {
                id: format!("folder:{scope_tag}:{display_name}"),
                name: display_name,
                command: path.to_string_lossy().into_owned(),
                executable_path: Some(path.clone()),
                declared_publisher: None,
                verified_signature: false,
                signature_status: krait_common::security::SignatureStatus::Unknown,
                origin,
                impact: StartupImpact::Medium,
                impact_is_estimate: true,
                scope,
                source_kind: "startup_folder".to_string(),
                source_location: path.to_string_lossy().into_owned(),
                enabled,
                requires_elevation: matches!(scope, StartupScope::System),
            });
        }
    }

    fn read_scheduled_tasks(out: &mut Vec<StartupEntry>) {
        let Ok(output) = hidden_command("schtasks").args(["/query", "/xml"]).output() else {
            return;
        };
        if !output.status.success() {
            return;
        }
        let xml = decode_windows_output_with_oem(&output.stdout);
        out.extend(parse_schtasks_xml(&xml));
    }

    fn write_startup_approved(
        root: HKEY,
        approved_subkey: &str,
        name: &str,
        enabled: bool,
    ) -> KraitResult<Option<Vec<u8>>> {
        let subkey = str_to_wide_null(approved_subkey);
        let value_name = str_to_wide_null(name);
        let mut hkey = HKEY::default();
        // SAFETY: `subkey` is NUL-terminated UTF-16; returned handle closed by OwnedRegKey.
        let open_status = unsafe {
            RegCreateKeyExW(
                root,
                PCWSTR(subkey.as_ptr()),
                None,
                None,
                REG_OPTION_NON_VOLATILE,
                KEY_READ | KEY_SET_VALUE,
                None,
                &mut hkey,
                None,
            )
        };
        if open_status == ERROR_ACCESS_DENIED {
            return Err(KraitError::ElevationRequired {
                action: "set_startup_enabled".to_string(),
            });
        }
        if open_status.is_err() {
            return Err(KraitError::Io(std::io::Error::other(format!(
                "failed to open StartupApproved key: {open_status:?}"
            ))));
        }
        let _guard = OwnedRegKey(hkey);

        let mut prev_buf = vec![0u8; 64];
        let mut prev_len = prev_buf.len() as u32;
        let mut prev_type = REG_VALUE_TYPE::default();
        // SAFETY: Buffers and lengths match; `hkey` is open with KEY_READ.
        let query_status = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR(value_name.as_ptr()),
                None,
                Some(&mut prev_type),
                Some(prev_buf.as_mut_ptr()),
                Some(&mut prev_len),
            )
        };
        let previous_bytes = if query_status.is_ok() && prev_type == REG_BINARY {
            Some(prev_buf.get(..prev_len as usize).unwrap_or(&[]).to_vec())
        } else {
            None
        };

        let mut data = [0u8; 12];
        data[0] = if enabled { 0x02 } else { 0x03 };
        // SAFETY: `value_name` is NUL-terminated UTF-16, `data` is a live 12-byte slice.
        let set_status = unsafe {
            RegSetValueExW(
                hkey,
                PCWSTR(value_name.as_ptr()),
                None,
                REG_BINARY,
                Some(&data),
            )
        };
        if set_status == ERROR_ACCESS_DENIED {
            return Err(KraitError::ElevationRequired {
                action: "set_startup_enabled".to_string(),
            });
        }
        if set_status.is_err() {
            return Err(KraitError::Io(std::io::Error::other(format!(
                "failed to write StartupApproved value: {set_status:?}"
            ))));
        }
        Ok(previous_bytes)
    }

    fn move_run_once_value(root: HKEY, name: &str, enable: bool) -> KraitResult<(u32, Vec<u8>)> {
        let (src_subkey, dst_subkey) = if enable {
            (DISABLED_RUN_ONCE_SUBKEY, RUN_ONCE_SUBKEY)
        } else {
            (RUN_ONCE_SUBKEY, DISABLED_RUN_ONCE_SUBKEY)
        };
        let src_wide = str_to_wide_null(src_subkey);
        let dst_wide = str_to_wide_null(dst_subkey);
        let val_wide = str_to_wide_null(name);

        let mut src_key = HKEY::default();
        // SAFETY: `src_wide` is NUL-terminated UTF-16; handle closed by OwnedRegKey.
        let open_src = unsafe {
            RegOpenKeyExW(
                root,
                PCWSTR(src_wide.as_ptr()),
                None,
                KEY_READ | KEY_SET_VALUE,
                &mut src_key,
            )
        };
        if open_src == ERROR_ACCESS_DENIED {
            return Err(KraitError::ElevationRequired {
                action: "set_startup_enabled".to_string(),
            });
        }
        if open_src.is_err() {
            return Err(KraitError::NotFound(format!(
                "RunOnce value not found: {name}"
            )));
        }
        let _src_guard = OwnedRegKey(src_key);

        let mut val_type = REG_VALUE_TYPE::default();
        let mut needed = 0u32;
        // SAFETY: Passing `None` queries the exact required byte length.
        let size_status = unsafe {
            RegQueryValueExW(
                src_key,
                PCWSTR(val_wide.as_ptr()),
                None,
                Some(&mut val_type),
                None,
                Some(&mut needed),
            )
        };
        if size_status.is_err() || needed as usize > MAX_REG_DATA_BYTES {
            return Err(KraitError::NotFound(format!(
                "RunOnce value unavailable: {name}"
            )));
        }
        let mut data = vec![0u8; needed as usize];
        // SAFETY: `data` has exact capacity `needed`.
        let read_status = unsafe {
            RegQueryValueExW(
                src_key,
                PCWSTR(val_wide.as_ptr()),
                None,
                Some(&mut val_type),
                Some(data.as_mut_ptr()),
                Some(&mut needed),
            )
        };
        if read_status.is_err() {
            return Err(KraitError::Io(std::io::Error::other(format!(
                "failed to read RunOnce value: {read_status:?}"
            ))));
        }
        data.truncate(needed as usize);

        let mut dst_key = HKEY::default();
        // SAFETY: `dst_wide` is NUL-terminated UTF-16; handle closed by OwnedRegKey.
        let open_dst = unsafe {
            RegCreateKeyExW(
                root,
                PCWSTR(dst_wide.as_ptr()),
                None,
                None,
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE,
                None,
                &mut dst_key,
                None,
            )
        };
        if open_dst == ERROR_ACCESS_DENIED {
            return Err(KraitError::ElevationRequired {
                action: "set_startup_enabled".to_string(),
            });
        }
        if open_dst.is_err() {
            return Err(KraitError::Io(std::io::Error::other(format!(
                "failed to open RunOnce destination key: {open_dst:?}"
            ))));
        }
        let _dst_guard = OwnedRegKey(dst_key);

        // SAFETY: `val_wide` is NUL-terminated and `data` is a live byte slice.
        let write_status = unsafe {
            RegSetValueExW(
                dst_key,
                PCWSTR(val_wide.as_ptr()),
                None,
                val_type,
                Some(&data),
            )
        };
        if write_status.is_err() {
            return Err(KraitError::Io(std::io::Error::other(format!(
                "failed to write RunOnce destination value: {write_status:?}"
            ))));
        }

        // SAFETY: `val_wide` is NUL-terminated; `src_key` is open with KEY_SET_VALUE.
        let del_status = unsafe { RegDeleteValueW(src_key, PCWSTR(val_wide.as_ptr())) };
        if del_status.is_err() {
            return Err(KraitError::Io(std::io::Error::other(format!(
                "failed to remove original RunOnce value: {del_status:?}"
            ))));
        }

        Ok((val_type.0, data))
    }
}

impl StartupBackend for WindowsStartupBackend {
    fn list_startup_entries(&self) -> KraitResult<Vec<StartupEntry>> {
        let mut out = Vec::new();
        let hkcu_approved = Self::read_approved_map(HKEY_CURRENT_USER, STARTUP_APPROVED_SUBKEY);
        let hklm_approved = Self::read_approved_map(HKEY_LOCAL_MACHINE, STARTUP_APPROVED_SUBKEY);
        let hklm_approved_32 =
            Self::read_approved_map(HKEY_LOCAL_MACHINE, STARTUP_APPROVED_RUN32_SUBKEY);
        let empty = HashMap::new();

        Self::read_registry_run(
            HKEY_CURRENT_USER,
            RUN_SUBKEY,
            StartupScope::User,
            "registry_run",
            None,
            &hkcu_approved,
            &mut out,
        );
        Self::read_registry_run(
            HKEY_CURRENT_USER,
            RUN_ONCE_SUBKEY,
            StartupScope::User,
            "registry_run_once",
            Some(true),
            &empty,
            &mut out,
        );
        Self::read_registry_run(
            HKEY_CURRENT_USER,
            DISABLED_RUN_ONCE_SUBKEY,
            StartupScope::User,
            "registry_run_once",
            Some(false),
            &empty,
            &mut out,
        );
        Self::read_registry_run(
            HKEY_LOCAL_MACHINE,
            RUN_SUBKEY,
            StartupScope::System,
            "registry_run",
            None,
            &hklm_approved,
            &mut out,
        );
        Self::read_registry_run(
            HKEY_LOCAL_MACHINE,
            RUN_WOW64_SUBKEY,
            StartupScope::System,
            "registry_run_wow64",
            None,
            &hklm_approved_32,
            &mut out,
        );
        Self::read_registry_run(
            HKEY_LOCAL_MACHINE,
            RUN_ONCE_SUBKEY,
            StartupScope::System,
            "registry_run_once",
            Some(true),
            &empty,
            &mut out,
        );
        Self::read_registry_run(
            HKEY_LOCAL_MACHINE,
            DISABLED_RUN_ONCE_SUBKEY,
            StartupScope::System,
            "registry_run_once",
            Some(false),
            &empty,
            &mut out,
        );

        if let Some(user_dir) = Self::user_startup_folder() {
            Self::read_startup_folder(&user_dir, StartupScope::User, &mut out);
        }
        if let Some(common_dir) = Self::common_startup_folder() {
            Self::read_startup_folder(&common_dir, StartupScope::System, &mut out);
        }

        Self::read_scheduled_tasks(&mut out);
        Ok(out)
    }

    fn set_startup_enabled(&self, entry: &StartupEntry, enabled: bool) -> KraitResult<String> {
        if matches!(entry.scope, StartupScope::System) && !is_windows_elevated() {
            return Err(KraitError::ElevationRequired {
                action: "set_startup_enabled".to_string(),
            });
        }

        match entry.source_kind.as_str() {
            "registry_run" | "registry_run_wow64" => {
                if entry.name.trim().is_empty() || entry.name.contains('\0') {
                    return Err(KraitError::InvalidInput(
                        "invalid registry value name".into(),
                    ));
                }
                let root = if matches!(entry.scope, StartupScope::System) {
                    HKEY_LOCAL_MACHINE
                } else {
                    HKEY_CURRENT_USER
                };
                let hive = if matches!(entry.scope, StartupScope::System) {
                    "HKLM"
                } else {
                    "HKCU"
                };
                let approved_subkey = if entry.source_kind == "registry_run_wow64" {
                    STARTUP_APPROVED_RUN32_SUBKEY
                } else {
                    STARTUP_APPROVED_SUBKEY
                };
                let previous_bytes =
                    Self::write_startup_approved(root, approved_subkey, &entry.name, enabled)?;
                Ok(serde_json::json!({
                    "kind": "registry_approved",
                    "hive": hive,
                    "subkey": approved_subkey,
                    "name": entry.name,
                    "previous_bytes": previous_bytes,
                })
                .to_string())
            }
            "registry_run_once" => {
                if entry.name.trim().is_empty() || entry.name.contains('\0') {
                    return Err(KraitError::InvalidInput(
                        "invalid registry value name".into(),
                    ));
                }
                let root = if matches!(entry.scope, StartupScope::System) {
                    HKEY_LOCAL_MACHINE
                } else {
                    HKEY_CURRENT_USER
                };
                let hive = if matches!(entry.scope, StartupScope::System) {
                    "HKLM"
                } else {
                    "HKCU"
                };
                let (value_type, data) = Self::move_run_once_value(root, &entry.name, enabled)?;
                Ok(serde_json::json!({
                    "kind": "registry_run_once",
                    "hive": hive,
                    "name": entry.name,
                    "value_type": value_type,
                    "previous_bytes": data,
                    "previous_enabled": !enabled,
                })
                .to_string())
            }
            "startup_folder" => {
                let allowed_root = if matches!(entry.scope, StartupScope::System) {
                    Self::common_startup_folder()
                } else {
                    Self::user_startup_folder()
                }
                .ok_or_else(|| {
                    KraitError::NotFound("Windows startup folder path is unavailable".into())
                })?;

                let current_path = validate_startup_file_in_roots(
                    Path::new(&entry.source_location),
                    &[allowed_root.as_path()],
                    None,
                    true,
                    true,
                )?;
                let file_name = current_path
                    .file_name()
                    .and_then(OsStr::to_str)
                    .ok_or_else(|| {
                        KraitError::InvalidInput("invalid startup folder path".into())
                    })?;
                if file_name.eq_ignore_ascii_case("desktop.ini") {
                    return Err(KraitError::InvalidInput(
                        "desktop.ini cannot be modified".into(),
                    ));
                }
                let base_name = file_name.strip_suffix(DISABLED_SUFFIX).unwrap_or(file_name);
                let target_name = if enabled {
                    base_name.to_string()
                } else {
                    format!("{base_name}{DISABLED_SUFFIX}")
                };
                let target_path = validate_startup_file_in_roots(
                    &current_path.with_file_name(target_name),
                    &[allowed_root.as_path()],
                    None,
                    true,
                    true,
                )?;
                if current_path != target_path {
                    fs::rename(&current_path, &target_path)?;
                }
                Ok(serde_json::json!({
                    "kind": "startup_folder",
                    "previous_path": current_path,
                    "new_path": target_path,
                })
                .to_string())
            }
            "scheduled_task" => {
                validate_scheduled_task_uri(&entry.source_location)?;
                let flag = if enabled { "/enable" } else { "/disable" };
                let output = hidden_command("schtasks")
                    .args(["/change", "/tn", &entry.source_location, flag])
                    .output()?;
                if !output.status.success() {
                    let stderr = decode_windows_output_with_oem(&output.stderr);
                    if stderr.to_lowercase().contains("access is denied")
                        || output.status.code() == Some(5)
                    {
                        return Err(KraitError::ElevationRequired {
                            action: "set_startup_enabled".to_string(),
                        });
                    }
                    return Err(KraitError::Io(std::io::Error::other(stderr)));
                }
                Ok(serde_json::json!({
                    "kind": "scheduled_task",
                    "uri": entry.source_location,
                    "previous_enabled": entry.enabled,
                })
                .to_string())
            }
            other => Err(KraitError::InvalidInput(format!(
                "unsupported Windows startup source kind: {other}"
            ))),
        }
    }
}

struct NvmeHealth {
    healthy: bool,
    temperature_celsius: Option<i32>,
    wear_percent_used: Option<u8>,
    power_on_hours: Option<u64>,
    media_errors: Option<u64>,
}

struct WindowsHardwareBackend;

impl WindowsHardwareBackend {
    fn query_drive_descriptor(handle: HANDLE) -> Option<String> {
        let query = STORAGE_PROPERTY_QUERY {
            PropertyId: StorageDeviceProperty,
            QueryType: PropertyStandardQuery,
            AdditionalParameters: [0],
        };
        let mut buf = vec![0u8; 1024];
        let mut returned = 0u32;
        // SAFETY: `handle` is open for PhysicalDrive, input/output pointers match exact lengths.
        let ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_STORAGE_QUERY_PROPERTY,
                Some((&query as *const STORAGE_PROPERTY_QUERY).cast::<c_void>()),
                size_of::<STORAGE_PROPERTY_QUERY>() as u32,
                Some(buf.as_mut_ptr().cast::<c_void>()),
                buf.len() as u32,
                Some(&mut returned),
                None,
            )
        };
        if ok.is_err() || (returned as usize) < size_of::<STORAGE_DEVICE_DESCRIPTOR>() {
            return None;
        }
        let valid = buf.get(..returned as usize)?;
        // SAFETY: Length checked above; `read_unaligned` handles arbitrary byte alignment.
        let desc =
            unsafe { ptr::read_unaligned(valid.as_ptr().cast::<STORAGE_DEVICE_DESCRIPTOR>()) };

        let read_cstr = |offset: u32| -> Option<String> {
            if offset == 0 {
                return None;
            }
            let slice = valid.get(offset as usize..)?;
            let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
            let s = String::from_utf8_lossy(slice.get(..end)?)
                .trim()
                .to_string();
            if s.is_empty() { None } else { Some(s) }
        };

        let vendor = read_cstr(desc.VendorIdOffset);
        let product = read_cstr(desc.ProductIdOffset);
        match (vendor, product) {
            (Some(v), Some(p)) => Some(format!("{v} {p}")),
            (None, Some(p)) => Some(p),
            (Some(v), None) => Some(v),
            (None, None) => None,
        }
    }

    fn query_drive_temperature(handle: HANDLE) -> Option<i32> {
        let query = STORAGE_PROPERTY_QUERY {
            PropertyId: StorageDeviceTemperatureProperty,
            QueryType: PropertyStandardQuery,
            AdditionalParameters: [0],
        };
        let mut buf = vec![0u8; 512];
        let mut returned = 0u32;
        // SAFETY: `handle` is open for PhysicalDrive, buffers match exact lengths.
        let ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_STORAGE_QUERY_PROPERTY,
                Some((&query as *const STORAGE_PROPERTY_QUERY).cast::<c_void>()),
                size_of::<STORAGE_PROPERTY_QUERY>() as u32,
                Some(buf.as_mut_ptr().cast::<c_void>()),
                buf.len() as u32,
                Some(&mut returned),
                None,
            )
        };
        if ok.is_err() || (returned as usize) < size_of::<STORAGE_TEMPERATURE_DATA_DESCRIPTOR>() {
            return None;
        }
        let valid = buf.get(..returned as usize)?;
        // SAFETY: Length checked above; `read_unaligned` handles alignment.
        let desc = unsafe {
            ptr::read_unaligned(valid.as_ptr().cast::<STORAGE_TEMPERATURE_DATA_DESCRIPTOR>())
        };
        if desc.InfoCount == 0 {
            return None;
        }
        let temp = desc.TemperatureInfo.first()?.Temperature;
        if (-50..=150).contains(&temp) {
            Some(i32::from(temp))
        } else {
            None
        }
    }

    fn query_nvme_health(handle: HANDLE) -> Option<NvmeHealth> {
        const LOG_SIZE: usize = 512;
        let proto_offset = offset_of!(STORAGE_PROPERTY_QUERY, AdditionalParameters);
        let header_size = proto_offset + size_of::<STORAGE_PROTOCOL_SPECIFIC_DATA>();
        let total_size = header_size + LOG_SIZE;
        let mut buf = vec![0u8; total_size];

        let query_offset = 0usize;
        let query = STORAGE_PROPERTY_QUERY {
            PropertyId: StorageAdapterProtocolSpecificProperty,
            QueryType: PropertyStandardQuery,
            AdditionalParameters: [0],
        };
        let proto = STORAGE_PROTOCOL_SPECIFIC_DATA {
            ProtocolType: ProtocolTypeNvme,
            DataType: NVMeDataTypeLogPage.0 as u32,
            ProtocolDataRequestValue: NVME_LOG_PAGE_HEALTH_INFO,
            ProtocolDataRequestSubValue: 0,
            ProtocolDataOffset: size_of::<STORAGE_PROTOCOL_SPECIFIC_DATA>() as u32,
            ProtocolDataLength: LOG_SIZE as u32,
            FixedProtocolReturnData: 0,
            ProtocolDataRequestSubValue2: 0,
            ProtocolDataRequestSubValue3: 0,
            ProtocolDataRequestSubValue4: 0,
        };
        // SAFETY: `buf` is allocated to `header_size + LOG_SIZE` bytes; `write_unaligned` avoids alignment UB.
        unsafe {
            ptr::write_unaligned(
                buf.as_mut_ptr()
                    .add(query_offset)
                    .cast::<STORAGE_PROPERTY_QUERY>(),
                query,
            );
            ptr::write_unaligned(
                buf.as_mut_ptr()
                    .add(proto_offset)
                    .cast::<STORAGE_PROTOCOL_SPECIFIC_DATA>(),
                proto,
            );
        }

        let mut returned = 0u32;
        // SAFETY: `handle` is valid, input and output share `buf` with exact byte size `total_size`.
        let ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_STORAGE_QUERY_PROPERTY,
                Some(buf.as_ptr().cast::<c_void>()),
                total_size as u32,
                Some(buf.as_mut_ptr().cast::<c_void>()),
                total_size as u32,
                Some(&mut returned),
                None,
            )
        };
        if ok.is_err() || (returned as usize) < header_size {
            return None;
        }
        let valid = buf.get(..returned as usize)?;
        let proto_bytes =
            valid.get(proto_offset..proto_offset + size_of::<STORAGE_PROTOCOL_SPECIFIC_DATA>())?;
        // SAFETY: Bounds checked above; `read_unaligned` handles arbitrary byte alignment.
        let returned_proto = unsafe {
            ptr::read_unaligned(
                proto_bytes
                    .as_ptr()
                    .cast::<STORAGE_PROTOCOL_SPECIFIC_DATA>(),
            )
        };
        if returned_proto.ProtocolDataLength < 168
            || (returned_proto.ProtocolDataOffset as usize)
                < size_of::<STORAGE_PROTOCOL_SPECIFIC_DATA>()
        {
            return None;
        }
        let log_start = proto_offset.checked_add(returned_proto.ProtocolDataOffset as usize)?;
        let log_end = log_start.checked_add(returned_proto.ProtocolDataLength as usize)?;
        let log = valid.get(log_start..log_end)?;
        let parsed = parse_nvme_health_log(log)?;
        Some(NvmeHealth {
            healthy: parsed.healthy,
            temperature_celsius: parsed.temperature_celsius,
            wear_percent_used: parsed.wear_percent_used,
            power_on_hours: parsed.power_on_hours,
            media_errors: parsed.media_errors,
        })
    }

    fn query_ata_smart_return_status(handle: HANDLE) -> Option<bool> {
        let mut cmd = ATA_PASS_THROUGH_EX {
            Length: size_of::<ATA_PASS_THROUGH_EX>() as u16,
            AtaFlags: ATA_FLAGS_DRDY_REQUIRED,
            TimeOutValue: 5,
            CurrentTaskFile: [0xDA, 0, 0, 0x4F, 0xC2, 0, 0xB0, 0],
            ..Default::default()
        };
        let mut returned = 0u32;
        // SAFETY: `handle` is open with read/write access; `cmd` matches exact struct size.
        let ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_ATA_PASS_THROUGH,
                Some((&cmd as *const ATA_PASS_THROUGH_EX).cast::<c_void>()),
                size_of::<ATA_PASS_THROUGH_EX>() as u32,
                Some((&mut cmd as *mut ATA_PASS_THROUGH_EX).cast::<c_void>()),
                size_of::<ATA_PASS_THROUGH_EX>() as u32,
                Some(&mut returned),
                None,
            )
        };
        if ok.is_err() || (returned as usize) < size_of::<ATA_PASS_THROUGH_EX>() {
            return None;
        }
        parse_ata_smart_return_status(&cmd.CurrentTaskFile)
    }

    fn query_ata_smart_attributes(
        handle: HANDLE,
        drive_index: u8,
    ) -> Option<(Option<i32>, Option<u64>)> {
        let cmd_in = SENDCMDINPARAMS {
            cBufferSize: 512,
            irDriveRegs: IDEREGS {
                bFeaturesReg: 0xD0, // READ_ATTRIBUTES
                bSectorCountReg: 1,
                bSectorNumberReg: 1,
                bCylLowReg: 0x4F,
                bCylHighReg: 0xC2,
                bDriveHeadReg: 0xA0 | ((drive_index & 1) << 4),
                bCommandReg: 0xB0, // SMART_CMD
                ..Default::default()
            },
            bDriveNumber: drive_index,
            ..Default::default()
        };

        let out_size = size_of::<SENDCMDOUTPARAMS>() + 512;
        let mut out_buf = vec![0u8; out_size];
        let mut returned = 0u32;
        // SAFETY: `handle` is open with read/write access; `cmd_in` and `out_buf` sizes are exact.
        let ok = unsafe {
            DeviceIoControl(
                handle,
                SMART_RCV_DRIVE_DATA,
                Some((&cmd_in as *const SENDCMDINPARAMS).cast::<c_void>()),
                size_of::<SENDCMDINPARAMS>() as u32,
                Some(out_buf.as_mut_ptr().cast::<c_void>()),
                out_size as u32,
                Some(&mut returned),
                None,
            )
        };
        let attrs_start = offset_of!(SENDCMDOUTPARAMS, bBuffer) + 2;
        if ok.is_err() || (returned as usize) < attrs_start + 30 * 12 {
            return None;
        }
        let attrs = out_buf.get(attrs_start..attrs_start + 30 * 12)?;
        let mut temp_c = None;
        let mut poh = None;
        for &[id, _, _, _, _, b5, b6, b7, b8, b9, b10, _] in attrs.as_chunks::<12>().0 {
            if id == 0 {
                continue;
            }
            if id == 0xC2 || id == 0xBE {
                let t = i32::from(b5);
                if (0..=120).contains(&t) {
                    temp_c = Some(t);
                }
            } else if id == 0x09 {
                poh = Some(u64::from_le_bytes([b5, b6, b7, b8, b9, b10, 0, 0]));
            }
        }
        Some((temp_c, poh))
    }
}

impl HardwareBackend for WindowsHardwareBackend {
    fn list_drives(&self) -> KraitResult<Vec<DriveInfo>> {
        list_drives_sysinfo()
    }

    fn query_smart(&self) -> KraitResult<Vec<SmartHealth>> {
        let mut items = Vec::new();
        let mut saw_access_denied = false;

        for idx in 0u8..16 {
            let dev_path = format!(r"\\.\PhysicalDrive{idx}");
            let wide = str_to_wide_null(&dev_path);

            // Try RW first for SMART/NVMe log pages; fall back to metadata-only handle.
            // SAFETY: `wide` is NUL-terminated UTF-16; returned handle is owned by OwnedHandle.
            let rw_handle = unsafe {
                CreateFileW(
                    PCWSTR(wide.as_ptr()),
                    GENERIC_READ.0 | GENERIC_WRITE.0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    None,
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    None,
                )
            };

            let (handle, has_rw) = match rw_handle {
                Ok(h) => (OwnedHandle(h), true),
                Err(e) if e.code() == ERROR_FILE_NOT_FOUND.to_hresult() => continue,
                Err(e) if e.code() == ERROR_ACCESS_DENIED.to_hresult() => {
                    saw_access_denied = true;
                    // SAFETY: Same path with 0 desired access for unprivileged device descriptor check.
                    let meta_handle = unsafe {
                        CreateFileW(
                            PCWSTR(wide.as_ptr()),
                            0,
                            FILE_SHARE_READ | FILE_SHARE_WRITE,
                            None,
                            OPEN_EXISTING,
                            FILE_ATTRIBUTE_NORMAL,
                            None,
                        )
                    };
                    match meta_handle {
                        Ok(h) => (OwnedHandle(h), false),
                        Err(_) => continue,
                    }
                }
                Err(_) => continue,
            };

            let model = Self::query_drive_descriptor(handle.0)
                .unwrap_or_else(|| format!("PhysicalDrive{idx}"));

            if !has_rw {
                continue;
            }

            if let Some(nvme) = Self::query_nvme_health(handle.0) {
                items.push(SmartHealth {
                    device_id: dev_path,
                    model,
                    healthy: nvme.healthy,
                    temperature_celsius: nvme
                        .temperature_celsius
                        .or_else(|| Self::query_drive_temperature(handle.0)),
                    wear_percent_used: nvme.wear_percent_used,
                    power_on_hours: nvme.power_on_hours,
                    media_errors: nvme.media_errors,
                });
            } else if let Some(healthy) = Self::query_ata_smart_return_status(handle.0) {
                let (ata_temp, ata_poh) =
                    Self::query_ata_smart_attributes(handle.0, idx).unwrap_or((None, None));
                items.push(SmartHealth {
                    device_id: dev_path,
                    model,
                    healthy,
                    temperature_celsius: ata_temp
                        .or_else(|| Self::query_drive_temperature(handle.0)),
                    wear_percent_used: None,
                    power_on_hours: ata_poh,
                    media_errors: None,
                });
            }
        }

        if items.is_empty() && saw_access_denied {
            return Err(KraitError::ElevationRequired {
                action: "query_smart".to_string(),
            });
        }
        Ok(items)
    }

    fn query_battery(&self) -> KraitResult<Option<BatteryInfo>> {
        let mut status = MaybeUninit::<SYSTEM_POWER_STATUS>::zeroed();
        // SAFETY: `status` is a valid aligned out-pointer to SYSTEM_POWER_STATUS.
        unsafe { GetSystemPowerStatus(status.as_mut_ptr()) }
            .map_err(|e| KraitError::Io(std::io::Error::other(e.to_string())))?;
        // SAFETY: `GetSystemPowerStatus` succeeded and initialized `status`.
        let s = unsafe { status.assume_init() };

        // 128 = no system battery, 255 = unknown status
        if (s.BatteryFlag & 128) != 0 || s.BatteryFlag == 255 || s.BatteryLifePercent > 100 {
            return Ok(None);
        }

        Ok(Some(BatteryInfo {
            charge_percent: f32::from(s.BatteryLifePercent),
            is_charging: (s.BatteryFlag & 8) != 0,
            health_percent: None,
            cycle_count: None,
            design_capacity_mwh: None,
            full_charge_capacity_mwh: None,
        }))
    }

    fn query_sleep_blockers(&self) -> KraitResult<Vec<SleepBlocker>> {
        let output = hidden_command("powercfg").arg("/requests").output()?;
        let stdout = decode_windows_output_with_oem(&output.stdout);
        let stderr = decode_windows_output_with_oem(&output.stderr);
        let combined = if stdout.trim().is_empty() {
            stderr
        } else {
            format!("{stdout}\n{stderr}")
        };

        match parse_powercfg_requests(&combined) {
            Ok(items) if output.status.success() => Ok(items),
            Ok(_) if !is_windows_elevated() => Err(KraitError::ElevationRequired {
                action: "query_sleep_blockers".to_string(),
            }),
            Ok(items) => Ok(items),
            Err(err) => Err(err),
        }
    }
}

struct WindowsPermissionBackend;

impl PermissionBackend for WindowsPermissionBackend {
    fn is_elevated(&self) -> bool {
        is_windows_elevated()
    }

    fn has_macos_full_disk_access(&self) -> Option<bool> {
        None
    }

    fn open_macos_fda_settings(&self) -> KraitResult<()> {
        Err(KraitError::InvalidInput(
            "macOS Full Disk Access settings are not available on Windows".into(),
        ))
    }
}

struct WindowsElevationLauncher;

impl ElevationLauncher for WindowsElevationLauncher {
    fn run_elevated(&self, req: &ElevatedRequest) -> KraitResult<ElevatedResponse> {
        let elevate_exe = resolve_elevate_binary()?;
        let req_bytes = serde_json::to_vec(req)
            .map_err(|e| KraitError::InvalidInput(format!("failed to serialize request: {e}")))?;
        let (_dir, req_path, resp_path) = create_secure_windows_temp_pair(&req_bytes)?;

        let verb = str_to_wide_null("runas");
        let file = to_wide_null(elevate_exe.as_os_str());
        let params = format!(
            "--request-file \"{}\" --response-file \"{}\"",
            req_path.display(),
            resp_path.display()
        );
        let params_wide = str_to_wide_null(&params);

        let mut info = SHELLEXECUTEINFOW {
            cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS,
            lpVerb: PCWSTR(verb.as_ptr()),
            lpFile: PCWSTR(file.as_ptr()),
            lpParameters: PCWSTR(params_wide.as_ptr()),
            nShow: SW_HIDE.0,
            ..Default::default()
        };

        // SAFETY: All PCWSTR pointers live throughout the ShellExecuteExW call and are NUL-terminated.
        if let Err(err) = unsafe { ShellExecuteExW(&mut info) } {
            if err.code() == ERROR_CANCELLED.to_hresult() {
                return Err(KraitError::ElevationRequired {
                    action: "uac_cancelled".to_string(),
                });
            }
            return Err(win32_err_to_krait(&err, "run_elevated"));
        }

        if info.hProcess.is_invalid() {
            return Err(KraitError::Io(std::io::Error::other(
                "ShellExecuteExW did not return a process handle",
            )));
        }
        let proc_guard = OwnedHandle(info.hProcess);

        // SAFETY: `proc_guard.0` is a valid waitable process handle.
        let wait_res = unsafe { WaitForSingleObject(proc_guard.0, ELEVATE_TIMEOUT_MS) };
        if wait_res != WAIT_OBJECT_0 {
            // SAFETY: `proc_guard.0` is an exclusively owned valid process handle; terminating
            // avoids leaving the helper running while `_dir` is removed on return.
            let _ = unsafe { TerminateProcess(proc_guard.0, 1) };
            // SAFETY: Wait briefly so the terminated helper releases temp files before `_dir` drops.
            let _ = unsafe { WaitForSingleObject(proc_guard.0, 2_000) };
            return Err(KraitError::Io(std::io::Error::other(
                "krait-elevate timed out waiting for completion",
            )));
        }

        let mut exit_code = 0u32;
        // SAFETY: `proc_guard.0` is valid and signaled.
        unsafe { GetExitCodeProcess(proc_guard.0, &mut exit_code) }
            .map_err(|e| win32_err_to_krait(&e, "get_elevate_exit_code"))?;

        let resp_bytes = read_bounded_file(&resp_path)?;
        if resp_bytes.is_empty() {
            return Err(KraitError::Io(std::io::Error::other(format!(
                "krait-elevate exited with code {exit_code} and wrote no response"
            ))));
        }
        let response: ElevatedResponse = serde_json::from_slice(&resp_bytes)
            .map_err(|e| KraitError::InvalidInput(format!("malformed elevated response: {e}")))?;
        Ok(response)
    }
}

/// Builds the native Windows [`PlatformBundle`].
#[must_use]
pub fn native_platform() -> PlatformBundle {
    PlatformBundle {
        processes: Arc::new(WindowsProcessBackend::new()),
        startup: Arc::new(WindowsStartupBackend),
        hardware: Arc::new(WindowsHardwareBackend),
        trash: Arc::new(GuardedTrash),
        permissions: Arc::new(WindowsPermissionBackend),
        elevation: Arc::new(WindowsElevationLauncher),
        signatures: Arc::new(WindowsSignatureBackend),
        memory: Arc::new(WindowsMemoryBackend),
        secrets: Arc::new(WindowsSecretProtectionBackend),
        idle: Arc::new(WindowsIdleBackend),
        gpu: Arc::new(WindowsGpuBackend),
        tamper: Arc::new(WindowsTamperBackend),
        service: Arc::new(WindowsServiceBackend),
        network: Arc::new(WindowsNetworkBackend),
        privacy: Arc::new(WindowsPrivacyBackend),
        apps: Arc::new(WindowsAppInventoryBackend),
    }
}

struct OwnedZeroingLocalMem {
    ptr: *mut u8,
    len: usize,
}

impl Drop for OwnedZeroingLocalMem {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            for idx in 0..self.len {
                // SAFETY: `self.ptr` points to a live LocalAlloc buffer of `self.len` bytes
                // returned by CryptUnprotectData; volatile write prevents dead-store elimination.
                unsafe { ptr::write_volatile(self.ptr.add(idx), 0) };
            }
            // SAFETY: `self.ptr` was allocated by LocalAlloc via CryptUnprotectData.
            let _ = unsafe { LocalFree(Some(HLOCAL(self.ptr.cast::<c_void>()))) };
        }
    }
}

struct WinTrustStateGuard {
    action_guid: GUID,
    data: WINTRUST_DATA,
}

impl Drop for WinTrustStateGuard {
    fn drop(&mut self) {
        if !self.data.hWVTStateData.is_invalid() {
            self.data.dwStateAction = WTD_STATEACTION_CLOSE;
            // SAFETY: `self.data` holds a live `hWVTStateData` handle from WTD_STATEACTION_VERIFY,
            // and this guard is dropped before the referenced file/catalog info structs and strings.
            let _ = unsafe {
                WinVerifyTrust(
                    HWND::default(),
                    &mut self.action_guid,
                    (&mut self.data as *mut WINTRUST_DATA).cast::<c_void>(),
                )
            };
        }
    }
}

struct CatAdminGuard(isize);

impl Drop for CatAdminGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: `self.0` is an exclusively owned catalog admin context from CryptCATAdminAcquireContext2.
            let _ = unsafe { CryptCATAdminReleaseContext(self.0, 0) };
        }
    }
}

struct CatInfoGuard {
    admin: isize,
    info: isize,
}

impl Drop for CatInfoGuard {
    fn drop(&mut self) {
        if self.admin != 0 && self.info != 0 {
            // SAFETY: `self.info` belongs to `self.admin` and has not been passed back to EnumCatalogFromHash.
            let _ = unsafe { CryptCATAdminReleaseCatalogContext(self.admin, self.info, 0) };
        }
    }
}

struct CertStoreGuard(HCERTSTORE);

impl Drop for CertStoreGuard {
    fn drop(&mut self) {
        if !self.0.0.is_null() {
            // SAFETY: `self.0` is an exclusively owned HCERTSTORE from CryptQueryObject.
            let _ = unsafe { CertCloseStore(Some(self.0), 0) };
        }
    }
}

struct CryptMsgGuard(*mut c_void);

impl Drop for CryptMsgGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is an exclusively owned HCRYPTMSG from CryptQueryObject.
            let _ = unsafe { CryptMsgClose(Some(self.0)) };
        }
    }
}

struct CertContextGuard(*const CERT_CONTEXT);

impl Drop for CertContextGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is an exclusively owned CERT_CONTEXT from CertFindCertificateInStore.
            let _ = unsafe { CertFreeCertificateContext(Some(self.0)) };
        }
    }
}

fn extract_signer_publisher(path: &Path, is_catalog: bool) -> Option<String> {
    let wide = to_wide_null(path.as_os_str());
    let mut store = HCERTSTORE::default();
    let mut msg: *mut c_void = ptr::null_mut();
    let content_flags = if is_catalog {
        CERT_QUERY_CONTENT_FLAG_ALL
    } else {
        CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED
    };

    // SAFETY: `wide` is NUL-terminated UTF-16; returned store and message handles are owned by RAII guards.
    let ok = unsafe {
        CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            wide.as_ptr().cast::<c_void>(),
            content_flags,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            None,
            None,
            None,
            Some(&mut store),
            Some(&mut msg),
            None,
        )
    };
    if ok.is_err() {
        return None;
    }
    let _store_guard = CertStoreGuard(store);
    let _msg_guard = CryptMsgGuard(msg);
    if store.0.is_null() || msg.is_null() {
        return None;
    }

    let mut signer_len = 0u32;
    // SAFETY: Passing None buffer retrieves required CMSG_SIGNER_INFO byte length.
    unsafe { CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, None, &mut signer_len) }.ok()?;
    if (signer_len as usize) < size_of::<CMSG_SIGNER_INFO>() || signer_len > 1024 * 1024 {
        return None;
    }

    let mut signer_buf = vec![0u8; signer_len as usize];
    // SAFETY: `signer_buf` has exact capacity `signer_len` and remains alive while `cert_info` borrows its slices.
    unsafe {
        CryptMsgGetParam(
            msg,
            CMSG_SIGNER_INFO_PARAM,
            0,
            Some(signer_buf.as_mut_ptr().cast::<c_void>()),
            &mut signer_len,
        )
    }
    .ok()?;
    if (signer_len as usize) < size_of::<CMSG_SIGNER_INFO>()
        || (signer_len as usize) > signer_buf.len()
    {
        return None;
    }

    // SAFETY: Length checked above; `read_unaligned` handles Vec<u8> alignment safely.
    let signer_info =
        unsafe { ptr::read_unaligned(signer_buf.as_ptr().cast::<CMSG_SIGNER_INFO>()) };
    let cert_info = CERT_INFO {
        Issuer: signer_info.Issuer,
        SerialNumber: signer_info.SerialNumber,
        ..Default::default()
    };

    // SAFETY: `store` is open, `cert_info` references live `signer_buf`, and returned context is owned by CertContextGuard.
    let cert_ctx = unsafe {
        CertFindCertificateInStore(
            store,
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            0,
            CERT_FIND_SUBJECT_CERT,
            Some((&cert_info as *const CERT_INFO).cast::<c_void>()),
            None,
        )
    };
    if cert_ctx.is_null() {
        return None;
    }
    let _cert_guard = CertContextGuard(cert_ctx);

    // SAFETY: `cert_ctx` is a valid non-null CERT_CONTEXT; passing None retrieves required UTF-16 length including NUL.
    let chars_needed =
        unsafe { CertGetNameStringW(cert_ctx, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, None) };
    if chars_needed <= 1 || chars_needed > 4096 {
        return None;
    }

    let mut name_buf = vec![0u16; chars_needed as usize];
    // SAFETY: `name_buf` has exact length `chars_needed` and `cert_ctx` is valid.
    let written = unsafe {
        CertGetNameStringW(
            cert_ctx,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            None,
            Some(&mut name_buf),
        )
    };
    if written <= 1 {
        return None;
    }
    let slice = name_buf.get(..(written as usize).saturating_sub(1))?;
    let name = String::from_utf16_lossy(slice).trim().to_string();
    if name.is_empty() { None } else { Some(name) }
}

fn format_upper_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        if let (Some(&hi), Some(&lo)) =
            (HEX.get(usize::from(b >> 4)), HEX.get(usize::from(b & 0x0F)))
        {
            out.push(char::from(hi));
            out.push(char::from(lo));
        }
    }
    out
}

fn is_system_catalog_path(cat_path: &Path) -> bool {
    let lower = cat_path.to_string_lossy().to_ascii_lowercase();
    lower.contains("\\system32\\catroot\\")
}

struct WindowsSignatureBackend;

impl WindowsSignatureBackend {
    fn verify_catalog_with_algo(
        path: &Path,
        hash_algo: PCWSTR,
    ) -> KraitResult<Option<SignatureStatus>> {
        let wide_path = to_wide_null(path.as_os_str());
        // SAFETY: `wide_path` is NUL-terminated UTF-16; returned handle is closed by OwnedHandle.
        let file_handle = match unsafe {
            CreateFileW(
                PCWSTR(wide_path.as_ptr()),
                GENERIC_READ.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
        } {
            Ok(h) => h,
            Err(e)
                if e.code() == ERROR_SHARING_VIOLATION.to_hresult()
                    || e.code() == ERROR_ACCESS_DENIED.to_hresult() =>
            {
                return Ok(Some(SignatureStatus::Unknown));
            }
            Err(e) => return Err(win32_err_to_krait(&e, "verify_file_signature")),
        };
        let file_guard = OwnedHandle(file_handle);

        let mut h_cat_admin = 0isize;
        // SAFETY: `DRIVER_ACTION_VERIFY` is a static valid GUID; `h_cat_admin` is released by CatAdminGuard.
        if unsafe {
            CryptCATAdminAcquireContext2(
                &mut h_cat_admin,
                Some(&DRIVER_ACTION_VERIFY),
                hash_algo,
                None,
                None,
            )
        }
        .is_err()
            || h_cat_admin == 0
        {
            return Ok(None);
        }
        let admin_guard = CatAdminGuard(h_cat_admin);

        let mut hash_len = 0u32;
        // SAFETY: Passing None buffer retrieves required hash buffer size for `file_guard.0`.
        let _ = unsafe {
            CryptCATAdminCalcHashFromFileHandle2(
                admin_guard.0,
                file_guard.0,
                &mut hash_len,
                None,
                None,
            )
        };
        if hash_len == 0 || hash_len > 1024 {
            return Ok(None);
        }
        let mut hash = vec![0u8; hash_len as usize];
        // SAFETY: `hash` has exact length `hash_len` and `file_guard.0` is an open file handle.
        if unsafe {
            CryptCATAdminCalcHashFromFileHandle2(
                admin_guard.0,
                file_guard.0,
                &mut hash_len,
                Some(hash.as_mut_ptr()),
                None,
            )
        }
        .is_err()
        {
            return Ok(None);
        }
        hash.truncate(hash_len as usize);

        // SAFETY: `admin_guard.0` is valid and `hash` is a live byte slice.
        let h_cat_info =
            unsafe { CryptCATAdminEnumCatalogFromHash(admin_guard.0, &hash, None, None) };
        if h_cat_info == 0 {
            return Ok(None);
        }
        let info_guard = CatInfoGuard {
            admin: admin_guard.0,
            info: h_cat_info,
        };

        let mut cat_info = CATALOG_INFO {
            cbStruct: size_of::<CATALOG_INFO>() as u32,
            ..Default::default()
        };
        // SAFETY: `info_guard.info` is valid and `cat_info.cbStruct` is initialized.
        if unsafe { CryptCATCatalogInfoFromContext(info_guard.info, &mut cat_info, 0) }.is_err() {
            return Ok(None);
        }

        let cat_len = cat_info
            .wszCatalogFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(cat_info.wszCatalogFile.len());
        let cat_path_str =
            String::from_utf16_lossy(cat_info.wszCatalogFile.get(..cat_len).unwrap_or(&[]));
        let cat_path = PathBuf::from(&cat_path_str);
        let cat_path_wide = to_wide_null(cat_path.as_os_str());
        let member_tag_wide = str_to_wide_null(&format_upper_hex(&hash));

        let mut wt_catalog = WINTRUST_CATALOG_INFO {
            cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
            pcwszCatalogFilePath: PCWSTR(cat_path_wide.as_ptr()),
            pcwszMemberTag: PCWSTR(member_tag_wide.as_ptr()),
            pcwszMemberFilePath: PCWSTR(wide_path.as_ptr()),
            hMemberFile: file_guard.0,
            pbCalculatedFileHash: hash.as_mut_ptr(),
            cbCalculatedFileHash: hash.len() as u32,
            hCatAdmin: admin_guard.0,
            ..Default::default()
        };

        let mut guard = WinTrustStateGuard {
            action_guid: WINTRUST_ACTION_GENERIC_VERIFY_V2,
            data: WINTRUST_DATA {
                cbStruct: size_of::<WINTRUST_DATA>() as u32,
                dwUIChoice: WTD_UI_NONE,
                fdwRevocationChecks: WTD_REVOKE_NONE,
                dwUnionChoice: WTD_CHOICE_CATALOG,
                Anonymous: WINTRUST_DATA_0 {
                    pCatalog: &mut wt_catalog,
                },
                dwStateAction: WTD_STATEACTION_VERIFY,
                dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
                ..Default::default()
            },
        };

        // SAFETY: `wt_catalog`, `cat_path_wide`, `member_tag_wide`, `wide_path`, `hash`,
        // `file_guard`, and `admin_guard` all outlive `guard` (declared earlier in this scope).
        let status = unsafe {
            WinVerifyTrust(
                HWND::default(),
                &mut guard.action_guid,
                (&mut guard.data as *mut WINTRUST_DATA).cast::<c_void>(),
            )
        };
        drop(guard);

        if status == 0 {
            let publisher = extract_signer_publisher(&cat_path, true).or_else(|| {
                is_system_catalog_path(&cat_path).then(|| "Microsoft Windows".to_string())
            });
            return Ok(Some(SignatureStatus::Verified {
                publisher,
                authority: "Windows Catalog".to_string(),
            }));
        }

        Ok(Some(classify_wintrust_status(status)))
    }
}

impl SignatureBackend for WindowsSignatureBackend {
    fn verify_file_signature(&self, path: &Path) -> KraitResult<SignatureStatus> {
        validate_signature_target_path(path, false)?;

        let wide_path = to_wide_null(path.as_os_str());
        let mut file_info = WINTRUST_FILE_INFO {
            cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: PCWSTR(wide_path.as_ptr()),
            ..Default::default()
        };

        let mut guard = WinTrustStateGuard {
            action_guid: WINTRUST_ACTION_GENERIC_VERIFY_V2,
            data: WINTRUST_DATA {
                cbStruct: size_of::<WINTRUST_DATA>() as u32,
                dwUIChoice: WTD_UI_NONE,
                fdwRevocationChecks: WTD_REVOKE_NONE,
                dwUnionChoice: WTD_CHOICE_FILE,
                Anonymous: WINTRUST_DATA_0 {
                    pFile: &mut file_info,
                },
                dwStateAction: WTD_STATEACTION_VERIFY,
                dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
                ..Default::default()
            },
        };

        // SAFETY: `file_info` and `wide_path` are declared before `guard` and outlive `WinVerifyTrust`
        // and the WTD_STATEACTION_CLOSE call in `guard`'s Drop impl.
        let status = unsafe {
            WinVerifyTrust(
                HWND::default(),
                &mut guard.action_guid,
                (&mut guard.data as *mut WINTRUST_DATA).cast::<c_void>(),
            )
        };
        drop(guard);

        if status == 0 {
            let publisher = extract_signer_publisher(path, false);
            return Ok(SignatureStatus::Verified {
                publisher,
                authority: "Windows Authenticode".to_string(),
            });
        }

        if status == TRUST_E_NOSIGNATURE.0 || status == TRUST_E_SUBJECT_FORM_UNKNOWN.0 {
            if let Some(cat_status) = Self::verify_catalog_with_algo(path, BCRYPT_SHA256_ALGORITHM)?
            {
                return Ok(cat_status);
            }
            if let Some(cat_status) = Self::verify_catalog_with_algo(path, PCWSTR::null())? {
                return Ok(cat_status);
            }
            return Ok(SignatureStatus::Unsigned);
        }

        Ok(classify_wintrust_status(status))
    }
}

struct WindowsMemoryBackend;

impl MemoryBackend for WindowsMemoryBackend {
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

        // SAFETY: Opening process for bounded read-only VM inspection; handle closed by OwnedHandle.
        let handle =
            unsafe { OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, false, pid) }
                .map_err(|e| win32_err_to_krait(&e, "read_process_memory"))?;
        let proc_guard = OwnedHandle(handle);

        let mut chunks = Vec::new();
        let mut address: usize = 0;
        let mut total_read: usize = 0;

        while total_read < max_total {
            let mut mbi = MEMORY_BASIC_INFORMATION::default();
            // SAFETY: `proc_guard.0` is valid with PROCESS_QUERY_INFORMATION and `mbi` matches exact struct size.
            let queried = unsafe {
                VirtualQueryEx(
                    proc_guard.0,
                    Some(address as *const c_void),
                    &mut mbi,
                    size_of::<MEMORY_BASIC_INFORMATION>(),
                )
            };
            if queried == 0 || mbi.RegionSize == 0 {
                break;
            }

            let prot = mbi.Protect.0;
            let base_prot = prot & 0xFF;
            let is_readable = mbi.State == MEM_COMMIT
                && (prot & PAGE_GUARD.0) == 0
                && (prot & PAGE_NOACCESS.0) == 0
                && matches!(
                    base_prot,
                    x if x == PAGE_READONLY.0
                        || x == PAGE_READWRITE.0
                        || x == PAGE_WRITECOPY.0
                        || x == PAGE_EXECUTE_READ.0
                        || x == PAGE_EXECUTE_READWRITE.0
                        || x == PAGE_EXECUTE_WRITECOPY.0
                );

            if is_readable {
                let remaining = max_total.saturating_sub(total_read);
                let to_read = mbi.RegionSize.min(max_region).min(remaining);
                if to_read > 0 {
                    let mut buf = vec![0u8; to_read];
                    let mut bytes_read = 0usize;
                    // SAFETY: `proc_guard.0` has PROCESS_VM_READ and `buf` holds `to_read` writable bytes.
                    let read_res = unsafe {
                        ReadProcessMemory(
                            proc_guard.0,
                            mbi.BaseAddress,
                            buf.as_mut_ptr().cast::<c_void>(),
                            to_read,
                            Some(&mut bytes_read),
                        )
                    };
                    if (read_res.is_ok()
                        || read_res
                            .as_ref()
                            .is_err_and(|e| e.code() == ERROR_PARTIAL_COPY.to_hresult()))
                        && bytes_read > 0
                    {
                        let keep = bytes_read.min(to_read);
                        buf.truncate(keep);
                        total_read = total_read.saturating_add(keep);
                        chunks.push(MemoryChunk {
                            base_address: mbi.BaseAddress as usize as u64,
                            bytes: buf,
                        });
                    }
                }
            }

            let Some(next_addr) = (mbi.BaseAddress as usize).checked_add(mbi.RegionSize) else {
                break;
            };
            if next_addr <= address {
                break;
            }
            address = next_addr;
        }

        Ok(chunks)
    }
}

struct WindowsSecretProtectionBackend;

impl SecretProtectionBackend for WindowsSecretProtectionBackend {
    fn protect_secret(&self, plaintext: &[u8]) -> KraitResult<Vec<u8>> {
        let len = u32::try_from(plaintext.len()).map_err(|_| {
            KraitError::InvalidInput("secret payload exceeds DPAPI size limit".into())
        })?;
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: len,
            // DPAPI reads `pDataIn` strictly as input despite the non-const Win32 typedef.
            pbData: plaintext.as_ptr().cast_mut(),
        };
        let mut out_blob = CRYPT_INTEGER_BLOB::default();
        // SAFETY: `in_blob` borrows live `plaintext` for the duration of the call; `CRYPTPROTECT_UI_FORBIDDEN`
        // prevents any interactive prompt; `out_blob.pbData` is freed by OwnedLocalMem.
        unsafe {
            CryptProtectData(
                &in_blob,
                w!("Krait Secret"),
                None,
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        }
        .map_err(|e| win32_err_to_krait(&e, "protect_secret"))?;
        let _out_guard = OwnedLocalMem(out_blob.pbData.cast::<c_void>());

        if out_blob.pbData.is_null() || out_blob.cbData == 0 {
            return Ok(Vec::new());
        }
        // SAFETY: `CryptProtectData` succeeded and initialized `cbData` readable bytes at `pbData`.
        let protected =
            unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) }
                .to_vec();
        Ok(protected)
    }

    fn unprotect_secret(&self, ciphertext: &[u8]) -> KraitResult<Vec<u8>> {
        if ciphertext.is_empty() {
            return Err(KraitError::InvalidInput(
                "DPAPI ciphertext must not be empty".into(),
            ));
        }
        let len = u32::try_from(ciphertext.len()).map_err(|_| {
            KraitError::InvalidInput("secret payload exceeds DPAPI size limit".into())
        })?;
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: len,
            // DPAPI reads `pDataIn` strictly as input despite the non-const Win32 typedef.
            pbData: ciphertext.as_ptr().cast_mut(),
        };
        let mut out_blob = CRYPT_INTEGER_BLOB::default();
        // SAFETY: `in_blob` borrows live `ciphertext`; `CRYPTPROTECT_UI_FORBIDDEN` suppresses UI;
        // `out_blob.pbData` is zeroed and freed by OwnedZeroingLocalMem.
        unsafe {
            CryptUnprotectData(
                &in_blob,
                None,
                None,
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        }
        .map_err(|e| win32_err_to_krait(&e, "unprotect_secret"))?;
        let _out_guard = OwnedZeroingLocalMem {
            ptr: out_blob.pbData,
            len: out_blob.cbData as usize,
        };

        if out_blob.pbData.is_null() || out_blob.cbData == 0 {
            return Ok(Vec::new());
        }
        // SAFETY: `CryptUnprotectData` succeeded and initialized `cbData` readable bytes at `pbData`.
        let plaintext =
            unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) }
                .to_vec();
        Ok(plaintext)
    }
}

struct WindowsIdleBackend;

impl IdleBackend for WindowsIdleBackend {
    fn user_idle_secs(&self) -> KraitResult<u64> {
        let mut info = LASTINPUTINFO {
            cbSize: size_of::<LASTINPUTINFO>() as u32,
            dwTime: 0,
        };
        // SAFETY: `info.cbSize` equals `size_of::<LASTINPUTINFO>()` and `info` is valid writable memory.
        let ok = unsafe { GetLastInputInfo(&mut info) };
        if !ok.as_bool() {
            return Err(KraitError::Io(std::io::Error::last_os_error()));
        }
        // SAFETY: `GetTickCount` has no preconditions and returns the 32-bit uptime tick counter in milliseconds.
        let now_ms = unsafe { GetTickCount() };
        let elapsed_ms = now_ms.wrapping_sub(info.dwTime);
        Ok(u64::from(elapsed_ms / 1000))
    }
}

fn windows_system32_dir() -> PathBuf {
    let root = std::env::var_os("SystemRoot")
        .filter(|v| !v.to_string_lossy().trim().is_empty())
        .unwrap_or_else(|| OsString::from(r"C:\Windows"));
    PathBuf::from(root).join("System32")
}

fn windows_program_files_dir() -> PathBuf {
    std::env::var_os("ProgramFiles")
        .filter(|v| !v.to_string_lossy().trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"))
}

fn windows_sc_exe() -> PathBuf {
    windows_system32_dir().join("sc.exe")
}

fn windows_powershell_exe() -> PathBuf {
    windows_system32_dir()
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe")
}

struct WindowsGpuBackend;

impl GpuBackend for WindowsGpuBackend {
    fn query_gpus(&self) -> KraitResult<Vec<GpuMetrics>> {
        // Resolve trusted absolute system locations first; never fall back to bare PATH/CWD
        // lookup when running elevated / as SYSTEM to avoid binary hijacking.
        let mut candidates = vec![
            windows_system32_dir().join("nvidia-smi.exe"),
            windows_program_files_dir()
                .join("NVIDIA Corporation")
                .join("NVSMI")
                .join("nvidia-smi.exe"),
        ];
        if !is_windows_elevated() {
            candidates.push(PathBuf::from("nvidia-smi"));
        }

        for program in &candidates {
            if program.is_absolute() && !program.is_file() {
                continue;
            }
            let output = hidden_command(program)
                .args([
                    "--query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu",
                    "--format=csv,noheader,nounits",
                ])
                .output();
            let Ok(out) = output else {
                continue;
            };
            if !out.status.success() {
                continue;
            }
            let text = decode_windows_output_with_oem(&out.stdout);
            let parsed = parse_nvidia_smi_csv(&text);
            if !parsed.is_empty() {
                return Ok(parsed);
            }
        }
        Ok(Vec::new())
    }
}

const DEFENDER_EXCLUSION_SUBKEYS: &[(&str, &str)] = &[
    (
        "Paths",
        r"SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths",
    ),
    (
        "Extensions",
        r"SOFTWARE\Microsoft\Windows Defender\Exclusions\Extensions",
    ),
    (
        "Processes",
        r"SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes",
    ),
];

struct WindowsTamperBackend;

impl WindowsTamperBackend {
    fn hosts_path() -> PathBuf {
        windows_system32_dir()
            .join("drivers")
            .join("etc")
            .join("hosts")
    }

    fn read_defender_exclusion_entries() -> Vec<(String, String)> {
        let mut entries = Vec::new();
        for &(category, subkey_str) in DEFENDER_EXCLUSION_SUBKEYS {
            let subkey = str_to_wide_null(subkey_str);
            let mut hkey = HKEY::default();
            // SAFETY: `subkey` is NUL-terminated UTF-16; handle is closed by `OwnedRegKey` on success.
            if unsafe {
                RegOpenKeyExW(
                    HKEY_LOCAL_MACHINE,
                    PCWSTR(subkey.as_ptr()),
                    None,
                    KEY_READ,
                    &mut hkey,
                )
            }
            .is_err()
            {
                continue;
            }
            let _guard = OwnedRegKey(hkey);
            for value in enumerate_registry_values(hkey) {
                if !value.name.trim().is_empty() {
                    entries.push((category.to_string(), value.name));
                }
            }
        }
        entries
    }

    fn remove_defender_exclusion(
        category: &str,
        target: &str,
    ) -> KraitResult<(bool, Option<String>)> {
        let before_entries = Self::read_defender_exclusion_entries();
        let matched = resolve_defender_exclusion_categories(&before_entries, category, target);
        if matched.is_empty() {
            return Ok((false, None));
        }

        let primary_category = matched.first().map(|(cat, _)| cat.clone());
        let mut saw_denied = false;
        let mut needs_ps_fallback: Vec<(String, String)> = Vec::new();

        for (matched_cat, exact_val) in &matched {
            let Some(&(_, subkey_str)) = DEFENDER_EXCLUSION_SUBKEYS
                .iter()
                .find(|&&(sub_cat, _)| sub_cat.eq_ignore_ascii_case(matched_cat))
            else {
                continue;
            };
            let subkey = str_to_wide_null(subkey_str);
            let mut hkey = HKEY::default();
            // SAFETY: `subkey` is NUL-terminated UTF-16; `hkey` is closed by `OwnedRegKey`.
            let open_res = unsafe {
                RegOpenKeyExW(
                    HKEY_LOCAL_MACHINE,
                    PCWSTR(subkey.as_ptr()),
                    None,
                    KEY_SET_VALUE,
                    &mut hkey,
                )
            };
            if open_res.is_ok() {
                let _guard = OwnedRegKey(hkey);
                let val_wide = str_to_wide_null(exact_val);
                // SAFETY: `hkey` is open with `KEY_SET_VALUE` and `val_wide` is NUL-terminated UTF-16.
                let del_res = unsafe { RegDeleteValueW(hkey, PCWSTR(val_wide.as_ptr())) };
                if del_res.is_ok() || del_res == ERROR_FILE_NOT_FOUND {
                    // Deleted directly or already removed.
                } else if del_res == ERROR_ACCESS_DENIED {
                    saw_denied = true;
                    needs_ps_fallback.push((matched_cat.clone(), exact_val.clone()));
                } else {
                    return Err(KraitError::Io(std::io::Error::other(format!(
                        "RegDeleteValueW failed with code {}",
                        del_res.0
                    ))));
                }
            } else if open_res == ERROR_ACCESS_DENIED {
                saw_denied = true;
                needs_ps_fallback.push((matched_cat.clone(), exact_val.clone()));
            }
        }

        // Fall back to Defender's PowerShell cmdlet using the exact matched category/value
        // and passing the target strictly via environment variable (no shell interpolation).
        let ps_exe = windows_powershell_exe();
        let mut ps_denied = false;
        for (matched_cat, exact_val) in &needs_ps_fallback {
            let Some(ps_param) = defender_ps_param_for_category(matched_cat) else {
                continue;
            };
            let ps_cmd = format!("Remove-MpPreference {ps_param} $env:KRAIT_EXCLUSION_TARGET");
            let output = hidden_command(&ps_exe)
                .args(["-NoProfile", "-NonInteractive", "-Command", &ps_cmd])
                .env("KRAIT_EXCLUSION_TARGET", exact_val)
                .output()?;
            if !output.status.success() {
                let stderr = decode_windows_output_with_oem(&output.stderr);
                if stderr.to_ascii_lowercase().contains("access")
                    || stderr.to_ascii_lowercase().contains("denied")
                {
                    ps_denied = true;
                }
            }
        }

        // Re-read exclusions to verify that at least one matched entry was actually removed.
        let after_entries = Self::read_defender_exclusion_entries();
        let still_present = resolve_defender_exclusion_categories(&after_entries, category, target);
        if still_present.len() < matched.len() {
            return Ok((true, primary_category));
        }

        if saw_denied && ps_denied {
            return Err(KraitError::ElevationRequired {
                action: "repair_tampering".to_string(),
            });
        }
        Ok((false, primary_category))
    }
}

impl TamperBackend for WindowsTamperBackend {
    fn audit_tampering(&self) -> KraitResult<Vec<TamperFinding>> {
        let mut findings = Vec::new();
        let hosts_path = Self::hosts_path();
        if let Ok(contents) = fs::read_to_string(&hosts_path) {
            findings.extend(parse_hosts_tampering(&contents));
        }
        let defender_entries = Self::read_defender_exclusion_entries();
        findings.extend(parse_defender_exclusions(&defender_entries));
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
                let hosts_path = Self::hosts_path();
                let contents = fs::read_to_string(&hosts_path).map_err(|err| {
                    if err.kind() == std::io::ErrorKind::PermissionDenied {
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
                fs::write(&hosts_path, updated).map_err(|err| {
                    if err.kind() == std::io::ErrorKind::PermissionDenied
                        || err.raw_os_error() == Some(5)
                    {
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
            TamperKind::DefenderExclusion => {
                let (category, clean_target) = if let Some((cat, rest)) = target.split_once(':')
                    && matches!(
                        cat.to_ascii_lowercase().as_str(),
                        "paths" | "extensions" | "processes"
                    ) {
                    (cat, rest.trim())
                } else {
                    ("", target.trim())
                };
                if !is_high_risk_defender_exclusion(category, clean_target) {
                    return Err(KraitError::InvalidInput(format!(
                        "refusing to remove non-broad Defender exclusion: {clean_target}"
                    )));
                }
                if !is_windows_elevated() {
                    return Err(KraitError::ElevationRequired {
                        action: "repair_tampering".to_string(),
                    });
                }
                let (repaired, matched_category) =
                    Self::remove_defender_exclusion(category, clean_target)?;
                let id_category = matched_category.as_deref().unwrap_or(category);
                Ok(TamperRepairResult {
                    finding_id: defender_tamper_finding_id(id_category, clean_target),
                    repaired,
                    detail: if repaired {
                        LocalizedText::new("tamper.repaired_defender_exclusion")
                            .with_param("target", clean_target)
                    } else {
                        LocalizedText::new("error.not_found").with_param("target", clean_target)
                    },
                })
            }
            TamperKind::GatekeeperDisabled | TamperKind::SipDisabled | TamperKind::LdSoPreload => {
                Err(KraitError::InvalidInput(
                    "tamper kind is not applicable on Windows".into(),
                ))
            }
        }
    }
}

struct WindowsServiceBackend;

impl WindowsServiceBackend {
    fn map_sc_failure(output: &std::process::Output, action: &str) -> KraitError {
        let combined = format!(
            "{}\n{}",
            decode_windows_output_with_oem(&output.stdout),
            decode_windows_output_with_oem(&output.stderr)
        );
        let lower = combined.to_ascii_lowercase();
        if output.status.code() == Some(5)
            || lower.contains("access is denied")
            || lower.contains("failed 5")
            || lower.contains("отказано в доступе")
        {
            KraitError::ElevationRequired {
                action: action.to_string(),
            }
        } else {
            KraitError::Io(std::io::Error::other(combined.trim().to_string()))
        }
    }
}

impl ServiceBackend for WindowsServiceBackend {
    fn service_status(&self) -> KraitResult<(bool, bool)> {
        let output = hidden_command(windows_sc_exe())
            .args(["query", WINDOWS_SERVICE_NAME])
            .output()?;
        let combined = format!(
            "{}\n{}",
            decode_windows_output_with_oem(&output.stdout),
            decode_windows_output_with_oem(&output.stderr)
        );
        Ok(parse_windows_sc_query(&combined, output.status.code()))
    }

    fn install_and_start_service(&self, daemon_binary: &Path) -> KraitResult<()> {
        let validated = validate_daemon_binary_path(daemon_binary)?;
        if !is_windows_elevated() {
            return Err(KraitError::ElevationRequired {
                action: "install_and_start_service".to_string(),
            });
        }

        let sc_exe = windows_sc_exe();
        let bin_path = render_windows_service_bin_path(&validated)?;
        let (installed, running) = self.service_status()?;
        if !installed {
            let create_out = hidden_command(&sc_exe)
                .args([
                    "create",
                    WINDOWS_SERVICE_NAME,
                    "binPath=",
                    &bin_path,
                    "start=",
                    "auto",
                    "DisplayName=",
                    "Krait Background Guard",
                ])
                .output()?;
            if !create_out.status.success() {
                return Err(Self::map_sc_failure(
                    &create_out,
                    "install_and_start_service",
                ));
            }
        } else {
            let cfg_out = hidden_command(&sc_exe)
                .args([
                    "config",
                    WINDOWS_SERVICE_NAME,
                    "binPath=",
                    &bin_path,
                    "start=",
                    "auto",
                ])
                .output()?;
            if !cfg_out.status.success() {
                return Err(Self::map_sc_failure(&cfg_out, "install_and_start_service"));
            }
        }

        if !running {
            let start_out = hidden_command(&sc_exe)
                .args(["start", WINDOWS_SERVICE_NAME])
                .output()?;
            // 1056 = ERROR_SERVICE_ALREADY_RUNNING
            if !start_out.status.success() && start_out.status.code() != Some(1056) {
                return Err(Self::map_sc_failure(
                    &start_out,
                    "install_and_start_service",
                ));
            }
        }
        Ok(())
    }

    fn stop_and_uninstall_service(&self) -> KraitResult<()> {
        let (installed, running) = self.service_status()?;
        if !installed {
            return Ok(());
        }
        if !is_windows_elevated() {
            return Err(KraitError::ElevationRequired {
                action: "stop_and_uninstall_service".to_string(),
            });
        }
        let sc_exe = windows_sc_exe();
        if running {
            let stop_out = hidden_command(&sc_exe)
                .args(["stop", WINDOWS_SERVICE_NAME])
                .output()?;
            // 1062 = ERROR_SERVICE_NOT_ACTIVE
            if !stop_out.status.success() && stop_out.status.code() != Some(1062) {
                return Err(Self::map_sc_failure(
                    &stop_out,
                    "stop_and_uninstall_service",
                ));
            }
        }
        let del_out = hidden_command(&sc_exe)
            .args(["delete", WINDOWS_SERVICE_NAME])
            .output()?;
        // 1060 = ERROR_SERVICE_DOES_NOT_EXIST
        if !del_out.status.success() && del_out.status.code() != Some(1060) {
            return Err(Self::map_sc_failure(&del_out, "stop_and_uninstall_service"));
        }
        Ok(())
    }
}

const CF_UNICODETEXT: u32 = 13;
const MAX_IP_HELPER_BUFFER_BYTES: usize = 32 * 1024 * 1024;
const MAX_IP_HELPER_RETRIES: usize = 4;
const MAX_ADAPTER_HOPS: usize = 256;
const MAX_DNS_HOPS_PER_ADAPTER: usize = 64;
const MAX_CERT_ENUM_COUNT: usize = 2048;
const MAX_REG_SUBKEYS: usize = 8192;
const INTERNET_SETTINGS_SUBKEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
const CAPABILITY_WEBCAM_SUBKEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam";
const CAPABILITY_MICROPHONE_SUBKEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\microphone";
const UNINSTALL_SUBKEYS: &[(HKEY, &str)] = &[
    (
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    ),
    (
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    ),
    (
        HKEY_CURRENT_USER,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    ),
];

fn map_win_tcp_state(state: u32) -> ConnectionState {
    if state == MIB_TCP_STATE_ESTAB.0 as u32 {
        ConnectionState::Established
    } else if state == MIB_TCP_STATE_LISTEN.0 as u32 {
        ConnectionState::Listen
    } else if state == MIB_TCP_STATE_SYN_SENT.0 as u32 {
        ConnectionState::SynSent
    } else if state == MIB_TCP_STATE_TIME_WAIT.0 as u32 {
        ConnectionState::TimeWait
    } else if state == MIB_TCP_STATE_CLOSE_WAIT.0 as u32 {
        ConnectionState::CloseWait
    } else {
        ConnectionState::Other
    }
}

fn decode_win_port(dw_port: u32) -> u16 {
    u16::from_be((dw_port & 0xFFFF) as u16)
}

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

fn enumerate_registry_subkeys(hkey: HKEY) -> Vec<String> {
    let mut names = Vec::new();
    let mut index = 0u32;
    let mut buf = vec![0u16; 512];

    while names.len() < MAX_REG_SUBKEYS {
        let mut len = buf.len() as u32;
        // SAFETY: `hkey` is a valid open registry key with KEY_READ and `buf` has length `len`.
        let status = unsafe {
            RegEnumKeyExW(
                hkey,
                index,
                Some(PWSTR(buf.as_mut_ptr())),
                &mut len,
                None,
                None,
                None,
                None,
            )
        };
        if status == ERROR_NO_MORE_ITEMS {
            break;
        }
        if status == ERROR_MORE_DATA && buf.len() < MAX_REG_NAME_UTF16 {
            buf.resize((buf.len() * 2).min(MAX_REG_NAME_UTF16), 0);
            continue;
        }
        if status.is_err() {
            break;
        }
        let name = String::from_utf16_lossy(buf.get(..len as usize).unwrap_or(&[]));
        if !name.is_empty() {
            names.push(name);
        }
        index += 1;
    }
    names
}

fn query_reg_dword(hkey: HKEY, value_name: &str) -> Option<u32> {
    let wide = str_to_wide_null(value_name);
    let mut value_type = REG_VALUE_TYPE::default();
    let mut data = [0u8; 4];
    let mut data_len = data.len() as u32;
    // SAFETY: `hkey` is open with KEY_READ, `wide` is NUL-terminated, and `data` holds 4 bytes.
    let status = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(wide.as_ptr()),
            None,
            Some(&mut value_type),
            Some(data.as_mut_ptr()),
            Some(&mut data_len),
        )
    };
    if status.is_ok() && value_type == REG_DWORD && data_len == 4 {
        Some(u32::from_le_bytes(data))
    } else {
        None
    }
}

fn query_reg_qword(hkey: HKEY, value_name: &str) -> Option<u64> {
    let wide = str_to_wide_null(value_name);
    let mut value_type = REG_VALUE_TYPE::default();
    let mut data = [0u8; 8];
    let mut data_len = data.len() as u32;
    // SAFETY: `hkey` is open with KEY_READ, `wide` is NUL-terminated, and `data` holds 8 bytes.
    let status = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(wide.as_ptr()),
            None,
            Some(&mut value_type),
            Some(data.as_mut_ptr()),
            Some(&mut data_len),
        )
    };
    if status.is_ok() && value_type == REG_QWORD && data_len == 8 {
        Some(u64::from_le_bytes(data))
    } else {
        None
    }
}

fn query_reg_string(hkey: HKEY, value_name: &str) -> Option<String> {
    let wide = str_to_wide_null(value_name);
    let mut value_type = REG_VALUE_TYPE::default();
    let mut needed = 0u32;
    // SAFETY: `hkey` is open with KEY_READ; passing None retrieves required byte size.
    let probe = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(wide.as_ptr()),
            None,
            Some(&mut value_type),
            None,
            Some(&mut needed),
        )
    };
    if probe.is_err()
        || needed == 0
        || needed as usize > MAX_REG_DATA_BYTES
        || (value_type != REG_SZ && value_type != REG_EXPAND_SZ)
    {
        return None;
    }
    let mut buf = vec![0u8; needed as usize];
    let mut actual = needed;
    // SAFETY: `buf` has exact byte capacity `needed` and `hkey` is open with KEY_READ.
    let status = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(wide.as_ptr()),
            None,
            Some(&mut value_type),
            Some(buf.as_mut_ptr()),
            Some(&mut actual),
        )
    };
    if status.is_err() {
        return None;
    }
    let decoded = decode_reg_sz_bytes(buf.get(..actual as usize).unwrap_or(&[]));
    let trimmed = decoded.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

struct WindowsNetworkBackend;

impl WindowsNetworkBackend {
    fn query_extended_tcp_buffer(family: u32) -> Option<Vec<u8>> {
        let mut size = 0u32;
        for _ in 0..MAX_IP_HELPER_RETRIES {
            let mut buf = vec![0u8; size as usize];
            let ptr_arg = if size == 0 {
                None
            } else {
                Some(buf.as_mut_ptr().cast::<c_void>())
            };
            // SAFETY: When `size == 0`, `ptr_arg` is None so GetExtendedTcpTable writes the
            // required buffer size into `size`; otherwise `buf` has exact capacity `size`.
            let rc = unsafe {
                GetExtendedTcpTable(
                    ptr_arg,
                    &mut size,
                    false,
                    family,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                )
            };
            if rc == 0 {
                return Some(buf);
            }
            if rc == ERROR_INSUFFICIENT_BUFFER.0 {
                if size == 0 || size as usize > MAX_IP_HELPER_BUFFER_BYTES {
                    return None;
                }
                continue;
            }
            return None;
        }
        None
    }

    fn query_extended_udp_buffer(family: u32) -> Option<Vec<u8>> {
        let mut size = 0u32;
        for _ in 0..MAX_IP_HELPER_RETRIES {
            let mut buf = vec![0u8; size as usize];
            let ptr_arg = if size == 0 {
                None
            } else {
                Some(buf.as_mut_ptr().cast::<c_void>())
            };
            // SAFETY: When `size == 0`, `ptr_arg` is None so GetExtendedUdpTable writes the
            // required buffer size into `size`; otherwise `buf` has exact capacity `size`.
            let rc = unsafe {
                GetExtendedUdpTable(ptr_arg, &mut size, false, family, UDP_TABLE_OWNER_PID, 0)
            };
            if rc == 0 {
                return Some(buf);
            }
            if rc == ERROR_INSUFFICIENT_BUFFER.0 {
                if size == 0 || size as usize > MAX_IP_HELPER_BUFFER_BYTES {
                    return None;
                }
                continue;
            }
            return None;
        }
        None
    }

    fn collect_tcp_v4(
        proc_map: &HashMap<u32, (String, Option<PathBuf>)>,
        out: &mut Vec<NetworkConnection>,
    ) {
        let Some(buf) = Self::query_extended_tcp_buffer(u32::from(AF_INET.0)) else {
            return;
        };
        let rows_offset = offset_of!(MIB_TCPTABLE_OWNER_PID, table);
        if buf.len() < rows_offset {
            return;
        }
        // SAFETY: `buf.len() >= rows_offset >= size_of::<u32>()`; read_unaligned reads `dwNumEntries`.
        let count = unsafe { ptr::read_unaligned(buf.as_ptr().cast::<u32>()) } as usize;
        let Some(rows_bytes) = count.checked_mul(size_of::<MIB_TCPROW_OWNER_PID>()) else {
            return;
        };
        if rows_offset.saturating_add(rows_bytes) > buf.len() {
            return;
        }
        for idx in 0..count {
            let byte_off = rows_offset + idx * size_of::<MIB_TCPROW_OWNER_PID>();
            // SAFETY: `byte_off + size_of::<MIB_TCPROW_OWNER_PID>() <= buf.len()` verified above.
            let row = unsafe {
                ptr::read_unaligned(buf.as_ptr().add(byte_off).cast::<MIB_TCPROW_OWNER_PID>())
            };
            let local_ip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
            let local_port = decode_win_port(row.dwLocalPort);
            let remote_ip = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes());
            let remote_port = decode_win_port(row.dwRemotePort);
            let state = map_win_tcp_state(row.dwState);
            let (remote_addr, remote_port_opt) = if matches!(state, ConnectionState::Listen)
                || (remote_port == 0 && remote_ip.is_unspecified())
            {
                (None, None)
            } else {
                (Some(remote_ip.to_string()), Some(remote_port))
            };
            let (process_name, exe_path) = proc_map
                .get(&row.dwOwningPid)
                .cloned()
                .unwrap_or_else(|| (format!("pid-{}", row.dwOwningPid), None));
            out.push(NetworkConnection {
                pid: row.dwOwningPid,
                process_name,
                exe_path,
                protocol: ConnectionProtocol::Tcp,
                local_addr: local_ip.to_string(),
                local_port,
                remote_addr,
                remote_port: remote_port_opt,
                state,
                risk: None,
                risk_summary: None,
            });
        }
    }

    fn collect_tcp_v6(
        proc_map: &HashMap<u32, (String, Option<PathBuf>)>,
        out: &mut Vec<NetworkConnection>,
    ) {
        let Some(buf) = Self::query_extended_tcp_buffer(u32::from(AF_INET6.0)) else {
            return;
        };
        let rows_offset = offset_of!(MIB_TCP6TABLE_OWNER_PID, table);
        if buf.len() < rows_offset {
            return;
        }
        // SAFETY: `buf.len() >= rows_offset >= size_of::<u32>()`; read_unaligned reads `dwNumEntries`.
        let count = unsafe { ptr::read_unaligned(buf.as_ptr().cast::<u32>()) } as usize;
        let Some(rows_bytes) = count.checked_mul(size_of::<MIB_TCP6ROW_OWNER_PID>()) else {
            return;
        };
        if rows_offset.saturating_add(rows_bytes) > buf.len() {
            return;
        }
        for idx in 0..count {
            let byte_off = rows_offset + idx * size_of::<MIB_TCP6ROW_OWNER_PID>();
            // SAFETY: `byte_off + size_of::<MIB_TCP6ROW_OWNER_PID>() <= buf.len()` verified above.
            let row = unsafe {
                ptr::read_unaligned(buf.as_ptr().add(byte_off).cast::<MIB_TCP6ROW_OWNER_PID>())
            };
            let local_ip = Ipv6Addr::from(row.ucLocalAddr);
            let local_port = decode_win_port(row.dwLocalPort);
            let remote_ip = Ipv6Addr::from(row.ucRemoteAddr);
            let remote_port = decode_win_port(row.dwRemotePort);
            let state = map_win_tcp_state(row.dwState);
            let (remote_addr, remote_port_opt) = if matches!(state, ConnectionState::Listen)
                || (remote_port == 0 && remote_ip.is_unspecified())
            {
                (None, None)
            } else {
                (Some(remote_ip.to_string()), Some(remote_port))
            };
            let (process_name, exe_path) = proc_map
                .get(&row.dwOwningPid)
                .cloned()
                .unwrap_or_else(|| (format!("pid-{}", row.dwOwningPid), None));
            out.push(NetworkConnection {
                pid: row.dwOwningPid,
                process_name,
                exe_path,
                protocol: ConnectionProtocol::Tcp,
                local_addr: local_ip.to_string(),
                local_port,
                remote_addr,
                remote_port: remote_port_opt,
                state,
                risk: None,
                risk_summary: None,
            });
        }
    }

    fn collect_udp_v4(
        proc_map: &HashMap<u32, (String, Option<PathBuf>)>,
        out: &mut Vec<NetworkConnection>,
    ) {
        let Some(buf) = Self::query_extended_udp_buffer(u32::from(AF_INET.0)) else {
            return;
        };
        let rows_offset = offset_of!(MIB_UDPTABLE_OWNER_PID, table);
        if buf.len() < rows_offset {
            return;
        }
        // SAFETY: `buf.len() >= rows_offset >= size_of::<u32>()`; read_unaligned reads `dwNumEntries`.
        let count = unsafe { ptr::read_unaligned(buf.as_ptr().cast::<u32>()) } as usize;
        let Some(rows_bytes) = count.checked_mul(size_of::<MIB_UDPROW_OWNER_PID>()) else {
            return;
        };
        if rows_offset.saturating_add(rows_bytes) > buf.len() {
            return;
        }
        for idx in 0..count {
            let byte_off = rows_offset + idx * size_of::<MIB_UDPROW_OWNER_PID>();
            // SAFETY: `byte_off + size_of::<MIB_UDPROW_OWNER_PID>() <= buf.len()` verified above.
            let row = unsafe {
                ptr::read_unaligned(buf.as_ptr().add(byte_off).cast::<MIB_UDPROW_OWNER_PID>())
            };
            let local_ip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
            let local_port = decode_win_port(row.dwLocalPort);
            let (process_name, exe_path) = proc_map
                .get(&row.dwOwningPid)
                .cloned()
                .unwrap_or_else(|| (format!("pid-{}", row.dwOwningPid), None));
            out.push(NetworkConnection {
                pid: row.dwOwningPid,
                process_name,
                exe_path,
                protocol: ConnectionProtocol::Udp,
                local_addr: local_ip.to_string(),
                local_port,
                remote_addr: None,
                remote_port: None,
                state: ConnectionState::Listen,
                risk: None,
                risk_summary: None,
            });
        }
    }

    fn collect_udp_v6(
        proc_map: &HashMap<u32, (String, Option<PathBuf>)>,
        out: &mut Vec<NetworkConnection>,
    ) {
        let Some(buf) = Self::query_extended_udp_buffer(u32::from(AF_INET6.0)) else {
            return;
        };
        let rows_offset = offset_of!(MIB_UDP6TABLE_OWNER_PID, table);
        if buf.len() < rows_offset {
            return;
        }
        // SAFETY: `buf.len() >= rows_offset >= size_of::<u32>()`; read_unaligned reads `dwNumEntries`.
        let count = unsafe { ptr::read_unaligned(buf.as_ptr().cast::<u32>()) } as usize;
        let Some(rows_bytes) = count.checked_mul(size_of::<MIB_UDP6ROW_OWNER_PID>()) else {
            return;
        };
        if rows_offset.saturating_add(rows_bytes) > buf.len() {
            return;
        }
        for idx in 0..count {
            let byte_off = rows_offset + idx * size_of::<MIB_UDP6ROW_OWNER_PID>();
            // SAFETY: `byte_off + size_of::<MIB_UDP6ROW_OWNER_PID>() <= buf.len()` verified above.
            let row = unsafe {
                ptr::read_unaligned(buf.as_ptr().add(byte_off).cast::<MIB_UDP6ROW_OWNER_PID>())
            };
            let local_ip = Ipv6Addr::from(row.ucLocalAddr);
            let local_port = decode_win_port(row.dwLocalPort);
            let (process_name, exe_path) = proc_map
                .get(&row.dwOwningPid)
                .cloned()
                .unwrap_or_else(|| (format!("pid-{}", row.dwOwningPid), None));
            out.push(NetworkConnection {
                pid: row.dwOwningPid,
                process_name,
                exe_path,
                protocol: ConnectionProtocol::Udp,
                local_addr: local_ip.to_string(),
                local_port,
                remote_addr: None,
                remote_port: None,
                state: ConnectionState::Listen,
                risk: None,
                risk_summary: None,
            });
        }
    }

    fn read_windows_proxy_finding() -> Option<NetworkAuditFinding> {
        let subkey = str_to_wide_null(INTERNET_SETTINGS_SUBKEY);
        let mut hkey = HKEY::default();
        // SAFETY: `subkey` is NUL-terminated UTF-16; handle is closed by `OwnedRegKey`.
        if unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(subkey.as_ptr()),
                None,
                KEY_READ,
                &mut hkey,
            )
        }
        .is_err()
        {
            return None;
        }
        let _guard = OwnedRegKey(hkey);
        let enable = query_reg_dword(hkey, "ProxyEnable").unwrap_or(0);
        let server = query_reg_string(hkey, "ProxyServer");
        parse_windows_proxy_setting(enable, server.as_deref())
    }

    fn read_windows_dns_servers() -> Vec<String> {
        let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_FRIENDLY_NAME;
        let mut size = 16_384u32;
        let mut buf: Option<Vec<u64>> = None;

        for _ in 0..MAX_IP_HELPER_RETRIES {
            let words = (size as usize).div_ceil(size_of::<u64>());
            let byte_cap = words.saturating_mul(size_of::<u64>());
            let Ok(mut cap_u32) = u32::try_from(byte_cap) else {
                return Vec::new();
            };
            let mut candidate = vec![0u64; words];
            // SAFETY: `candidate` is 8-byte aligned (satisfying `IP_ADAPTER_ADDRESSES_LH`
            // alignment) with exact byte capacity `cap_u32`; GetAdaptersAddresses writes linked
            // adapter records into `candidate` or sets `cap_u32` on ERROR_BUFFER_OVERFLOW.
            let rc = unsafe {
                GetAdaptersAddresses(
                    u32::from(AF_UNSPEC.0),
                    flags,
                    None,
                    Some(candidate.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>()),
                    &mut cap_u32,
                )
            };
            if rc == 0 {
                buf = Some(candidate);
                break;
            }
            if rc == ERROR_BUFFER_OVERFLOW.0 {
                if cap_u32 == 0 || cap_u32 as usize > MAX_IP_HELPER_BUFFER_BYTES {
                    return Vec::new();
                }
                size = cap_u32;
                continue;
            }
            return Vec::new();
        }

        let Some(buf) = buf else {
            return Vec::new();
        };
        let buf_bytes = buf.len().saturating_mul(size_of::<u64>());
        if buf_bytes < size_of::<IP_ADAPTER_ADDRESSES_LH>() {
            return Vec::new();
        }

        let mut servers = Vec::new();
        let mut cur_ptr = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        let mut adapter_hops = 0usize;

        while !cur_ptr.is_null() && adapter_hops < MAX_ADAPTER_HOPS {
            adapter_hops += 1;
            // SAFETY: `cur_ptr` points to a valid `IP_ADAPTER_ADDRESSES_LH` inside live `buf`.
            let adapter = unsafe { ptr::read_unaligned(cur_ptr) };
            // OperStatus == 1 corresponds to `IfOperStatusUp`.
            if adapter.OperStatus.0 == 1 {
                let mut dns_ptr: *const IP_ADAPTER_DNS_SERVER_ADDRESS_XP =
                    adapter.FirstDnsServerAddress;
                let mut dns_hops = 0usize;
                while !dns_ptr.is_null() && dns_hops < MAX_DNS_HOPS_PER_ADAPTER {
                    dns_hops += 1;
                    // SAFETY: `dns_ptr` points to a valid DNS entry inside live `buf`.
                    let dns_entry = unsafe { ptr::read_unaligned(dns_ptr) };
                    let sa_ptr = dns_entry.Address.lpSockaddr;
                    let Ok(sa_len) = usize::try_from(dns_entry.Address.iSockaddrLength) else {
                        dns_ptr = dns_entry.Next;
                        continue;
                    };
                    if !sa_ptr.is_null() && sa_len >= size_of::<u16>() {
                        // SAFETY: `sa_ptr` is non-null with at least 2 bytes for `sa_family`;
                        // `read_unaligned` avoids assuming pointer alignment.
                        let family =
                            unsafe { ptr::read_unaligned(ptr::addr_of!((*sa_ptr).sa_family)) };
                        if family == AF_INET && sa_len >= size_of::<SOCKADDR_IN>() {
                            // SAFETY: Verified `sa_len >= size_of::<SOCKADDR_IN>()` and family == AF_INET.
                            let sa_in =
                                unsafe { ptr::read_unaligned(sa_ptr.cast::<SOCKADDR_IN>()) };
                            // SAFETY: `S_un_b` is a valid view of the 4-byte IPv4 address union.
                            let octets = unsafe {
                                [
                                    sa_in.sin_addr.S_un.S_un_b.s_b1,
                                    sa_in.sin_addr.S_un.S_un_b.s_b2,
                                    sa_in.sin_addr.S_un.S_un_b.s_b3,
                                    sa_in.sin_addr.S_un.S_un_b.s_b4,
                                ]
                            };
                            servers.push(Ipv4Addr::from(octets).to_string());
                        } else if family == AF_INET6 && sa_len >= size_of::<SOCKADDR_IN6>() {
                            // SAFETY: Verified `sa_len >= size_of::<SOCKADDR_IN6>()` and family == AF_INET6.
                            let sa_in6 =
                                unsafe { ptr::read_unaligned(sa_ptr.cast::<SOCKADDR_IN6>()) };
                            // SAFETY: `Byte` is a valid 16-byte view of the IPv6 address union.
                            let octets = unsafe { sa_in6.sin6_addr.u.Byte };
                            servers.push(Ipv6Addr::from(octets).to_string());
                        }
                    }
                    dns_ptr = dns_entry.Next;
                }
            }
            cur_ptr = adapter.Next;
        }

        servers
    }

    fn read_user_root_ca_subjects() -> Vec<String> {
        let store_name = w!("ROOT");
        let flags = CERT_OPEN_STORE_FLAGS(CERT_SYSTEM_STORE_CURRENT_USER)
            | CERT_STORE_OPEN_EXISTING_FLAG
            | CERT_STORE_READONLY_FLAG;
        // SAFETY: `CERT_STORE_PROV_SYSTEM_REGISTRY_W` opens ONLY the physical HKCU
        // `Software\Microsoft\SystemCertificates\Root` registry store (without merging
        // `HKLM\Root` or Windows `AuthRoot`); handle is closed by `CertStoreGuard`.
        let Ok(store) = (unsafe {
            CertOpenStore(
                CERT_STORE_PROV_SYSTEM_REGISTRY_W,
                X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                None,
                flags,
                Some(store_name.as_ptr().cast::<c_void>()),
            )
        }) else {
            return Vec::new();
        };
        let _store_guard = CertStoreGuard(store);

        let mut subjects = Vec::new();
        let mut prev: *const CERT_CONTEXT = ptr::null();
        let mut count = 0usize;

        while count < MAX_CERT_ENUM_COUNT {
            // SAFETY: `store` is open; passing `prev` frees the previous context automatically.
            let ctx = unsafe { CertEnumCertificatesInStore(store, Some(prev)) };
            if ctx.is_null() {
                prev = ptr::null();
                break;
            }
            prev = ctx;
            count += 1;

            // SAFETY: `ctx` is a valid non-null CERT_CONTEXT; passing None queries UTF-16 length.
            let needed =
                unsafe { CertGetNameStringW(ctx, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, None) };
            if needed > 1 && needed <= 4096 {
                let mut name_buf = vec![0u16; needed as usize];
                // SAFETY: `name_buf` has exact length `needed` and `ctx` is valid.
                let written = unsafe {
                    CertGetNameStringW(
                        ctx,
                        CERT_NAME_SIMPLE_DISPLAY_TYPE,
                        0,
                        None,
                        Some(&mut name_buf),
                    )
                };
                if written > 1
                    && let Some(slice) = name_buf.get(..(written as usize).saturating_sub(1))
                {
                    let name = String::from_utf16_lossy(slice).trim().to_string();
                    if !name.is_empty() {
                        subjects.push(name);
                    }
                }
            }
        }

        if !prev.is_null() {
            // Free the last enumerated context when exiting early due to MAX_CERT_ENUM_COUNT.
            let _free_last = CertContextGuard(prev);
        }

        subjects
    }
}

impl NetworkBackend for WindowsNetworkBackend {
    fn list_connections(&self) -> KraitResult<Vec<NetworkConnection>> {
        let proc_map = snapshot_process_metadata();
        let mut out = Vec::new();
        Self::collect_tcp_v4(&proc_map, &mut out);
        Self::collect_tcp_v6(&proc_map, &mut out);
        Self::collect_udp_v4(&proc_map, &mut out);
        Self::collect_udp_v6(&proc_map, &mut out);
        Ok(out)
    }

    fn audit_network_config(&self) -> KraitResult<Vec<NetworkAuditFinding>> {
        let mut findings = Vec::new();
        if let Some(proxy) = Self::read_windows_proxy_finding() {
            findings.push(proxy);
        }
        let dns_servers = Self::read_windows_dns_servers();
        findings.extend(parse_dns_servers_custom(
            &dns_servers,
            "Windows IP Helper DNS",
        ));
        let root_subjects = Self::read_user_root_ca_subjects();
        findings.extend(parse_user_root_ca_names(
            &root_subjects,
            "Windows CurrentUser Root Store",
        ));
        Ok(findings)
    }
}

struct ClipboardGuard;

impl Drop for ClipboardGuard {
    fn drop(&mut self) {
        // SAFETY: `ClipboardGuard` is constructed only immediately after `OpenClipboard` succeeds.
        let _ = unsafe { CloseClipboard() };
    }
}

struct GlobalLockGuard(HGLOBAL);

impl Drop for GlobalLockGuard {
    fn drop(&mut self) {
        // SAFETY: `GlobalLockGuard` is constructed only immediately after `GlobalLock` returns non-null.
        let _ = unsafe { GlobalUnlock(self.0) };
    }
}

struct WindowsPrivacyBackend;

impl WindowsPrivacyBackend {
    fn read_consent_store(
        device: MediaDeviceKind,
        base_subkey: &str,
        out: &mut Vec<(MediaDeviceKind, String, u64, u64)>,
    ) {
        let base_wide = str_to_wide_null(base_subkey);
        let mut root_hkey = HKEY::default();
        // SAFETY: `base_wide` is NUL-terminated UTF-16; handle is closed by `OwnedRegKey`.
        if unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(base_wide.as_ptr()),
                None,
                KEY_READ,
                &mut root_hkey,
            )
        }
        .is_err()
        {
            return;
        }
        let _root_guard = OwnedRegKey(root_hkey);

        for subkey_name in enumerate_registry_subkeys(root_hkey) {
            if subkey_name.eq_ignore_ascii_case("NonPackaged") {
                let np_path = format!(r"{base_subkey}\NonPackaged");
                Self::read_consent_store_children(device, &np_path, out);
                continue;
            }
            let child_wide = str_to_wide_null(&subkey_name);
            let mut child_hkey = HKEY::default();
            // SAFETY: `root_hkey` is open with KEY_READ and `child_wide` is NUL-terminated.
            if unsafe {
                RegOpenKeyExW(
                    root_hkey,
                    PCWSTR(child_wide.as_ptr()),
                    None,
                    KEY_READ,
                    &mut child_hkey,
                )
            }
            .is_ok()
            {
                let _child_guard = OwnedRegKey(child_hkey);
                let start = query_reg_qword(child_hkey, "LastUsedTimeStart").unwrap_or(0);
                let stop = query_reg_qword(child_hkey, "LastUsedTimeStop").unwrap_or(0);
                if start > 0 {
                    out.push((device, subkey_name, start, stop));
                }
            }
        }
    }

    fn read_consent_store_children(
        device: MediaDeviceKind,
        parent_subkey: &str,
        out: &mut Vec<(MediaDeviceKind, String, u64, u64)>,
    ) {
        let parent_wide = str_to_wide_null(parent_subkey);
        let mut parent_hkey = HKEY::default();
        // SAFETY: `parent_wide` is NUL-terminated UTF-16; handle is closed by `OwnedRegKey`.
        if unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(parent_wide.as_ptr()),
                None,
                KEY_READ,
                &mut parent_hkey,
            )
        }
        .is_err()
        {
            return;
        }
        let _parent_guard = OwnedRegKey(parent_hkey);

        for subkey_name in enumerate_registry_subkeys(parent_hkey) {
            let child_wide = str_to_wide_null(&subkey_name);
            let mut child_hkey = HKEY::default();
            // SAFETY: `parent_hkey` is open with KEY_READ and `child_wide` is NUL-terminated.
            if unsafe {
                RegOpenKeyExW(
                    parent_hkey,
                    PCWSTR(child_wide.as_ptr()),
                    None,
                    KEY_READ,
                    &mut child_hkey,
                )
            }
            .is_ok()
            {
                let _child_guard = OwnedRegKey(child_hkey);
                let start = query_reg_qword(child_hkey, "LastUsedTimeStart").unwrap_or(0);
                let stop = query_reg_qword(child_hkey, "LastUsedTimeStop").unwrap_or(0);
                if start > 0 {
                    out.push((device, subkey_name, start, stop));
                }
            }
        }
    }
}

impl PrivacyBackend for WindowsPrivacyBackend {
    fn list_media_usage(&self) -> KraitResult<Vec<MediaUsageEntry>> {
        let mut raw_entries = Vec::new();
        Self::read_consent_store(
            MediaDeviceKind::Camera,
            CAPABILITY_WEBCAM_SUBKEY,
            &mut raw_entries,
        );
        Self::read_consent_store(
            MediaDeviceKind::Microphone,
            CAPABILITY_MICROPHONE_SUBKEY,
            &mut raw_entries,
        );
        Ok(parse_windows_capability_media_entries(&raw_entries))
    }

    fn clipboard_sequence_number(&self) -> Option<u64> {
        // SAFETY: `GetClipboardSequenceNumber` takes no parameters, requires no clipboard lock,
        // and returns `0` when the window station has no clipboard or access is denied.
        let seq = unsafe { GetClipboardSequenceNumber() };
        (seq != 0).then_some(u64::from(seq))
    }

    fn read_clipboard_text_transient(&self) -> KraitResult<Option<String>> {
        // SAFETY: `IsClipboardFormatAvailable` has no preconditions and checks format availability
        // without opening or locking the clipboard.
        if unsafe { IsClipboardFormatAvailable(CF_UNICODETEXT) }.is_err() {
            return Ok(None);
        }
        // SAFETY: Passing `None` associates the clipboard lock with the current task; `ClipboardGuard`
        // unconditionally calls `CloseClipboard` on drop.
        if unsafe { OpenClipboard(None) }.is_err() {
            return Ok(None);
        }
        let _clip_guard = ClipboardGuard;

        // SAFETY: Clipboard is currently open; returned HANDLE belongs to the clipboard and must NOT be freed.
        let Ok(handle) = (unsafe { GetClipboardData(CF_UNICODETEXT) }) else {
            return Ok(None);
        };
        if handle.is_invalid() {
            return Ok(None);
        }
        let hglobal = HGLOBAL(handle.0);

        // SAFETY: `hglobal` is a valid global memory handle returned by `GetClipboardData`.
        let byte_size = unsafe { GlobalSize(hglobal) };
        if byte_size < 2 {
            return Ok(None);
        }

        // SAFETY: `hglobal` is valid while clipboard is open; `GlobalLockGuard` guarantees `GlobalUnlock`.
        let locked_ptr = unsafe { GlobalLock(hglobal) };
        if locked_ptr.is_null() {
            return Ok(None);
        }
        let _lock_guard = GlobalLockGuard(hglobal);

        let max_units = (byte_size / 2).min(MAX_CLIPBOARD_TRANSIENT_BYTES);
        let mut units = Zeroizing::new(Vec::with_capacity(max_units.min(1024)));
        let base = locked_ptr.cast::<u16>();
        for idx in 0..max_units {
            // SAFETY: `idx < byte_size / 2`, so `base.add(idx)` lies within the locked allocation.
            let unit = unsafe { ptr::read_unaligned(base.add(idx)) };
            if unit == 0 {
                break;
            }
            units.push(unit);
        }

        let decoded = Zeroizing::new(String::from_utf16_lossy(&units));
        Ok(truncate_clipboard_transient(&decoded))
    }
}

struct WindowsAppInventoryBackend;

impl AppInventoryBackend for WindowsAppInventoryBackend {
    fn list_installed_apps(&self) -> KraitResult<Vec<InstalledAppInfo>> {
        let mut by_name: HashMap<String, InstalledAppInfo> = HashMap::new();

        for &(hive, subkey_str) in UNINSTALL_SUBKEYS {
            let subkey_wide = str_to_wide_null(subkey_str);
            let mut root_hkey = HKEY::default();
            // SAFETY: `subkey_wide` is NUL-terminated UTF-16; handle is closed by `OwnedRegKey`.
            if unsafe {
                RegOpenKeyExW(
                    hive,
                    PCWSTR(subkey_wide.as_ptr()),
                    None,
                    KEY_READ,
                    &mut root_hkey,
                )
            }
            .is_err()
            {
                continue;
            }
            let _root_guard = OwnedRegKey(root_hkey);
            let hive_tag = if hive == HKEY_LOCAL_MACHINE {
                "hklm"
            } else {
                "hkcu"
            };

            for child_name in enumerate_registry_subkeys(root_hkey) {
                let child_wide = str_to_wide_null(&child_name);
                let mut child_hkey = HKEY::default();
                // SAFETY: `root_hkey` is open with KEY_READ and `child_wide` is NUL-terminated.
                if unsafe {
                    RegOpenKeyExW(
                        root_hkey,
                        PCWSTR(child_wide.as_ptr()),
                        None,
                        KEY_READ,
                        &mut child_hkey,
                    )
                }
                .is_err()
                {
                    continue;
                }
                let _child_guard = OwnedRegKey(child_hkey);

                if query_reg_dword(child_hkey, "SystemComponent") == Some(1) {
                    continue;
                }
                if let Some(release_type) = query_reg_string(child_hkey, "ReleaseType") {
                    let lower = release_type.to_ascii_lowercase();
                    if lower.contains("update") || lower.contains("hotfix") {
                        continue;
                    }
                }
                let Some(display_name) = query_reg_string(child_hkey, "DisplayName") else {
                    continue;
                };
                let publisher = query_reg_string(child_hkey, "Publisher");
                let install_location =
                    query_reg_string(child_hkey, "InstallLocation").map(PathBuf::from);
                let dedup_key = display_name.to_ascii_lowercase();
                let candidate = InstalledAppInfo {
                    id: format!("win:{hive_tag}:{child_name}"),
                    display_name,
                    publisher,
                    install_location,
                    bundle_id: None,
                };
                match by_name.get(&dedup_key) {
                    Some(existing)
                        if existing.install_location.is_some()
                            || candidate.install_location.is_none() => {}
                    _ => {
                        by_name.insert(dedup_key, candidate);
                    }
                }
            }
        }

        let mut apps: Vec<InstalledAppInfo> = by_name.into_values().collect();
        apps.sort_by_cached_key(|a| a.display_name.to_ascii_lowercase());
        Ok(apps)
    }
}
