# Krait Wave 3A Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build and verify Krait Wave 3A — opt-in background daemon (`kraitd`) with ACL-protected local IPC (`krait-ipc`), 24h Performance Timeline + GPU telemetry, Idle-Trap stealth cryptominer correlator, strict 5-step Atomic Watchdog Remediation, OS Tampering Audit & Repair, Smart Profiles (`Standard`, `AFK Guard`, `Focus / Game Mode`), Chameleon Rescue CLI, and calm everyday-user Desktop UI updates across Windows 10/11, macOS 13+, and Linux in 4 locales (`en`, `ru`, `es`, `zh-CN`).

**Architecture:** Adds two new crates (`crates/krait-ipc` and `crates/kraitd`), extends `krait-common` (Wave 3A DTOs, service/repair elevation schema, SQLite ring-buffer & guard tables), `krait-platform` (`IdleBackend`, `GpuBackend`, `TamperBackend`, `ServiceBackend`), `krait-telemetry` (`timeline`, `idle_trap`), `krait-remediation` (`atomic`, `tamper`), `krait-elevate` (sibling `kraitd` service management & tamper repair), `krait-cli` (`rescue --chameleon`, `timeline`, `audit`, `daemon`), and `app/` (profile switcher, 24h timeline & Idle-Trap tab, tamper audit tab, 5-step atomic remediation modal, Background Guard settings).

**Tech Stack:** Rust Edition 2024, `rusqlite` (WAL), `serde` / `serde_json`, `thiserror`, `anyhow`, `clap`, `sha2`, `windows` (Win32 Named Pipes + SDDL + `GetLastInputInfo` + Registry/SCM), macOS `launchd` / `ioreg` / `spctl` / `csrutil` / `LOCAL_PEERCRED`, Linux `systemd` / `/sys/class/drm` / `/etc/ld.so.preload` / `SO_PEERCRED`, Tauri 2, React 19, TypeScript, Tailwind CSS, `react-i18next`, Vitest.

**Spec:** [docs/superpowers/specs/2026-12-25-krait-wave3a-guard-design.md](../specs/2026-12-25-krait-wave3a-guard-design.md)

## Global Constraints

- **Zero-Background-By-Default:** `GuardSettings::default().daemon_mode` MUST be `DaemonMode::Off`. Installing or launching Krait MUST NOT auto-install or auto-start `kraitd`.
- **Local-First & Zero Telemetry:** Zero outbound network calls in Wave 3A; all IPC stays strictly local (Unix Domain Socket `0600` with peer-UID check; Windows Named Pipe with explicit SDDL ACL and `PIPE_REJECT_REMOTE_CLIENTS`).
- **Fixed Service Identity & Sibling Binary Resolution:** `krait-elevate` MUST resolve `kraitd` strictly from its own executable directory (never an arbitrary path from JSON) and use fixed constant service IDs (`KraitGuard` on Windows, `io.github.krl76.kraitd` on macOS, `kraitd.service` on Linux).
- **Atomic Remediation Order Invariant (`AGENTS.md`):** MUST always execute strictly in order: `FreezeTree → RemovePersistence → QuarantineBinaries → TerminateTree → AuditTampering`. Never freeze/terminate/quarantine critical OS processes or protected OS paths.
- **Rust Safety & No Panics:** Zero `.unwrap()`, `.expect()`, or unchecked slice indexing on untrusted IPC frames, command output, `/etc/hosts`, or process data; `thiserror` in libraries, `anyhow` only in binaries; `unsafe` isolated strictly in `crates/krait-platform` and `crates/krait-ipc` (OS socket/pipe ACL FFI only) with `// SAFETY:` comments.
- **No Live Malware Binaries or Raw ASCII EICAR:** Tests use synthetic benign fixtures and `env!("CARGO_TARGET_TMPDIR")` temp directories (macOS CI safe).
- **4-Language Parity (`en`, `ru`, `es`, `zh-CN`):** Every user-facing string & `LocalizedText` key synchronized across `locales/{en,ru,es,zh-CN}/common.json`.
- **Mandatory Verification:** `grace lint --path . --failOn warnings`, `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, Tauri `fmt`/`clippy`/`test`, `npm --prefix app test -- --run`, `npm --prefix app run build`.

## Review Focus

1. **IPC framing & ACL hardening:** Frames exceeding `MAX_IPC_FRAME_BYTES` (1 MiB), truncated length prefixes, unknown JSON fields, duplicate keys, or unauthorized peer UIDs/SIDs MUST be rejected cleanly without panicking or stalling `kraitd` (pinned in Task 3).
2. **Idle-Trap false-positive & evasion accuracy:** Active daytime high CPU/GPU (`user_idle_secs < threshold`) or gradual workload exit MUST NOT produce an Idle-Trap finding, whereas sustained idle load (`idle >= 120s`, `CPU >= 60%` or `GPU >= 50%`) followed by `> 70%` drop within `<= 3s` of user input MUST emit a scored `IdleTrapFinding` with localized evidence (pinned in Task 4).
3. **Atomic Remediation ordering & critical-OS guard:** Watchdog tree remediation MUST execute `FreezeTree` before any persistence/quarantine/terminate step, and MUST fail closed (`SafetyViolation`) if any target resolves to a critical OS PID/name or protected OS binary path (pinned in Task 5).
4. **Safe `hosts` repair & fixed-identity service management:** Repairing a hijacked `hosts` entry MUST preserve comments, `127.0.0.1 localhost` / `::1 localhost`, and unrelated mappings while removing only the targeted hijacked line; `ManageDaemonService` MUST reject unknown fields/actions and never accept arbitrary binary paths (pinned in Task 2 & Task 5).
5. **Default OFF guard & clean uninstall/fallback:** Default settings keep `DaemonMode::Off`; stopping/uninstalling `kraitd` cleans up socket/lock files and `DaemonElevationLauncher` seamlessly falls back to `krait-elevate` when `kraitd` is unreachable (pinned in Task 1, Task 3, Task 6, Task 7).

---

## File Structure Map

```text
krait/
├── Cargo.toml                                        # Add crates/krait-ipc, crates/kraitd
├── locales/{en,ru,es,zh-CN}/common.json              # Synchronized Wave 3A keys
├── crates/
│   ├── krait-common/src/
│   │   ├── guard.rs                                  # SmartProfile, DaemonMode, DaemonStatus, GpuMetrics, TimelineSample/Spike, IdleTrapFinding, TamperFinding/RepairResult, AtomicRemediationPlan/Report, GuardSettings
│   │   ├── elevation.rs                              # ManageDaemonService, RepairTampering + strict custom Deserialize
│   │   └── store.rs                                  # timeline_samples (24h cap), idle_trap_findings, guard_settings
│   ├── krait-platform/src/
│   │   ├── traits.rs                                 # IdleBackend, GpuBackend, TamperBackend, ServiceBackend
│   │   ├── parsers.rs                                # parse_hosts_tampering, remove_hosts_line, parse_nvidia_smi_csv, parse_spctl_status, parse_csrutil_status, parse_ld_so_preload, parse_defender_exclusions
│   │   ├── windows.rs / macos.rs / linux.rs / mock.rs
│   ├── krait-ipc/
│   │   ├── Cargo.toml
│   │   └── src/{lib.rs, protocol.rs, transport.rs, server.rs, client.rs}
│   ├── krait-telemetry/src/
│   │   ├── lib.rs
│   │   ├── timeline.rs                               # TimelineRecorder + detect_timeline_spikes
│   │   └── idle_trap.rs                              # IdleTrapCorrelator state machine
│   ├── krait-remediation/src/
│   │   ├── lib.rs
│   │   ├── atomic.rs                                 # build_atomic_remediation_plan + execute_atomic_remediation
│   │   └── tamper.rs                                 # TamperAuditor
│   ├── krait-elevate/src/dispatch.rs                 # Dispatch ManageDaemonService & RepairTampering
│   ├── kraitd/
│   │   ├── Cargo.toml
│   │   └── src/{main.rs, daemon.rs}
│   └── krait-cli/src/{main.rs, chameleon.rs}         # rescue --chameleon, timeline, audit --system, daemon
├── scripts/stage-sidecar.{ps1,sh}                    # Stage both krait-elevate and kraitd
├── app/
│   ├── src-tauri/
│   │   ├── Cargo.toml / tauri.conf.json              # Add krait-ipc dep + kraitd externalBin
│   │   └── src/{state.rs, commands.rs, lib.rs}
│   └── src/
│       ├── types/krait.ts / api/tauri.ts / App.tsx
│       ├── components/ProfileSwitcher.tsx
│       ├── pages/{ProcessesPage.tsx, SecurityPage.tsx, SettingsPage.tsx, OverviewPage.tsx}
│       └── __tests__/guard_timeline_remediation.test.tsx
└── .grace/, .github/workflows/{ci.yml, release.yml}, README{,.ru,.es,.zh-CN}.md
```

---

### Task 1: Wave 3A Guard Models, Elevation Service/Tamper Schema, SQLite Tables & 4-Locale Keys (`crates/krait-common`, `locales/`)

**Files:**
- Create: `crates/krait-common/src/guard.rs`
- Modify: `crates/krait-common/src/{lib.rs, elevation.rs, store.rs}`
- Modify: `crates/krait-common/tests/common_tests.rs`
- Modify: `locales/{en,ru,es,zh-CN}/common.json`

**Interfaces:**
- Consumes: `krait_common::{error::KraitResult, i18n::LocalizedText, models::StartupEntry, security::{EvidenceItem, RamRuleMatch, VerdictKind}}`
- Produces:
  - `krait_common::guard`:
    - `SmartProfile::{Standard, AfkGuard, FocusGame}` (`Default` = `Standard`)
    - `DaemonMode::{Off, Session, SystemService}` (`Default` = `Off`)
    - `ServiceAction::{InstallAndStart, StopAndUninstall}`
    - `DaemonStatus { pub mode: DaemonMode, pub running: bool, pub service_installed: bool, pub pid: Option<u32>, pub profile: SmartProfile, pub ipc_endpoint: String, pub uptime_secs: u64 }`
    - `GpuMetrics { pub name: String, pub vendor: String, pub utilization_percent: Option<f32>, pub memory_used_bytes: Option<u64>, pub memory_total_bytes: Option<u64>, pub temperature_celsius: Option<i16> }`
    - `TimelineProcessEntry { pub pid: u32, pub name: String, pub cpu_percent: f32, pub memory_bytes: u64, pub disk_write_bytes_per_sec: u64 }`
    - `TimelineSample { pub timestamp_unix_secs: i64, pub cpu_percent: f32, pub memory_used_bytes: u64, pub memory_total_bytes: u64, pub disk_write_bytes_per_sec: u64, pub gpu_utilization_percent: Option<f32>, pub user_idle_secs: u64, pub top_processes: Vec<TimelineProcessEntry> }`
    - `TimelineSpike { pub start_unix_secs: i64, pub end_unix_secs: i64, pub peak_cpu_percent: f32, pub peak_gpu_percent: Option<f32>, pub peak_disk_write_bytes_per_sec: u64, pub primary_process_name: String, pub primary_pid: u32, pub during_idle: bool, pub summary: LocalizedText }`
    - `IdleTrapFinding { pub id: String, pub pid: u32, pub process_name: String, pub exe_path: Option<PathBuf>, pub cmdline: Vec<String>, pub parent_pid: Option<u32>, pub sha256: Option<String>, pub idle_secs_before_drop: u64, pub peak_cpu_percent: f32, pub peak_gpu_percent: Option<f32>, pub post_input_cpu_percent: f32, pub drop_percent: f32, pub drop_latency_secs: u64, pub ram_matches: Vec<RamRuleMatch>, pub detected_unix_secs: i64, pub score: u8, pub verdict: VerdictKind, pub evidence: Vec<EvidenceItem> }`
    - `TamperKind::{HostsHijack, DefenderExclusion, GatekeeperDisabled, SipDisabled, LdSoPreload}`
    - `TamperSeverity::{Warning, Critical}`
    - `TamperFinding { pub id: String, pub kind: TamperKind, pub severity: TamperSeverity, pub target: String, pub repairable: bool, pub summary: LocalizedText, pub technical_detail: String }`
    - `TamperRepairResult { pub finding_id: String, pub repaired: bool, pub detail: LocalizedText }`
    - `AtomicRemediationStep::{FreezeTree, RemovePersistence, QuarantineBinaries, TerminateTree, AuditTampering}`
    - `AtomicRemediationTarget { pub pid: u32, pub name: String, pub exe_path: Option<PathBuf> }`
    - `AtomicRemediationPlan { pub root_pid: u32, pub process_tree: Vec<AtomicRemediationTarget>, pub matching_startup_entries: Vec<StartupEntry>, pub binaries_to_quarantine: Vec<PathBuf> }`
    - `AtomicRemediationReport { pub steps_executed: Vec<AtomicRemediationStep>, pub frozen_pids: Vec<u32>, pub disabled_startup_ids: Vec<String>, pub quarantined_ids: Vec<String>, pub terminated_pids: Vec<u32>, pub tamper_findings: Vec<TamperFinding>, pub warnings: Vec<LocalizedText> }`
    - `GuardSettings { pub daemon_mode: DaemonMode, pub active_profile: SmartProfile, pub idle_trap_enabled: bool, pub idle_threshold_secs: u64, pub idle_cpu_threshold: f32, pub idle_gpu_threshold: f32, pub focus_throttle_hogs: bool }` (Default: `Off`, `Standard`, `true`, `120`, `60.0`, `50.0`, `false`)
  - `krait_common::elevation`:
    - `ElevatedRequest::ManageDaemonService { action: ServiceAction }`
    - `ElevatedRequest::RepairTampering { kind: TamperKind, target: String }`
    - `ElevatedResponse::ServiceManaged { installed: bool, running: bool }`
    - `ElevatedResponse::TamperingRepaired { result: TamperRepairResult }`
  - `krait_common::store::LocalStore`:
    - `load_guard_settings(&self) -> KraitResult<GuardSettings>`
    - `save_guard_settings(&self, settings: &GuardSettings) -> KraitResult<()>`
    - `insert_timeline_sample(&self, sample: &TimelineSample) -> KraitResult<()>` (auto-prunes samples older than 24h and enforces max `1_440` rows)
    - `list_timeline_samples(&self, since_unix_secs: i64) -> KraitResult<Vec<TimelineSample>>`
    - `insert_idle_trap_finding(&self, finding: &IdleTrapFinding) -> KraitResult<()>` (caps table at latest 200 rows)
    - `list_idle_trap_findings(&self, limit: usize) -> KraitResult<Vec<IdleTrapFinding>>`

- [ ] **Step 1: Write failing tests in `crates/krait-common/tests/common_tests.rs`**
  - `test_guard_settings_defaults_zero_background_and_roundtrip`: verifies `GuardSettings::default()` has `daemon_mode == DaemonMode::Off`, `active_profile == SmartProfile::Standard`, `idle_threshold_secs == 120`, and survives SQLite save/reload.
  - `test_timeline_ring_buffer_prunes_beyond_24h_and_1440_cap`: inserts samples older than 24h plus >1,440 samples and asserts `list_timeline_samples` retains only the newest `<= 1_440` within 24h in ascending timestamp order.
  - `test_idle_trap_findings_store_roundtrip_and_cap`: inserts findings and asserts descending order and cap behavior.
  - `test_elevated_service_and_tamper_strict_serde`: verifies `ManageDaemonService` and `RepairTampering` deserialize valid payloads and reject unknown fields / duplicate keys.
  - Existing `test_all_four_locales_have_identical_keys` continues to pass with all Wave 3A locale keys added to `locales/{en,ru,es,zh-CN}/common.json`.
- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test -p krait-common`
  - Expected: FAIL
- [ ] **Step 3: Implement `guard.rs`, extend `lib.rs`, `elevation.rs`, `store.rs`, and add synchronized Wave 3A keys to all 4 `locales/*/common.json` files**
- [ ] **Step 4: Run verification**
  - Run: `cargo test --workspace; cargo clippy --workspace --all-targets -- -D warnings; cargo fmt --all -- --check`
  - Expected: PASS
- [ ] **Step 5: Commit**
  - Commit: `feat(common): add Wave 3A guard models, service/tamper elevation schema, timeline ring buffer, and locale keys`

---

### Task 2: Idle, GPU, OS Tamper Audit/Repair & Service Management Backends (`crates/krait-platform`)

**Files:**
- Modify: `crates/krait-platform/Cargo.toml` (add Windows `Win32_UI_Input_KeyboardAndMouse` for `GetLastInputInfo` if needed)
- Modify: `crates/krait-platform/src/{lib.rs, traits.rs, parsers.rs, mock.rs, windows.rs, macos.rs, linux.rs}`
- Modify: `crates/krait-platform/tests/platform_tests.rs`

**Interfaces:**
- Consumes: `krait_common::guard::{GpuMetrics, TamperFinding, TamperKind, TamperRepairResult, TamperSeverity}`
- Produces:
  - `krait_platform::traits`:
    - `IdleBackend`: `fn user_idle_secs(&self) -> KraitResult<u64>;`
    - `GpuBackend`: `fn query_gpus(&self) -> KraitResult<Vec<GpuMetrics>>;`
    - `TamperBackend`:
      - `fn audit_tampering(&self) -> KraitResult<Vec<TamperFinding>>;`
      - `fn repair_tampering(&self, kind: TamperKind, target: &str) -> KraitResult<TamperRepairResult>;`
    - `ServiceBackend`:
      - `fn service_status(&self) -> KraitResult<(bool, bool)>;` (`(installed, running)`)
      - `fn install_and_start_service(&self, daemon_binary: &Path) -> KraitResult<()>;`
      - `fn stop_and_uninstall_service(&self) -> KraitResult<()>;`
  - `PlatformBundle` gains fields: `pub idle: Arc<dyn IdleBackend>`, `pub gpu: Arc<dyn GpuBackend>`, `pub tamper: Arc<dyn TamperBackend>`, `pub service: Arc<dyn ServiceBackend>`.
  - `krait_platform::parsers`:
    - `pub fn parse_hosts_tampering(contents: &str) -> Vec<TamperFinding>` (flags redirects of security/AV/OS-update domains such as `microsoft.com`, `windowsupdate.com`, `virustotal.com`, `malwarebytes.com`, `kaspersky.com`, `bitdefender.com`, `apple.com`, `github.com` to loopback/blackhole/untrusted IPs; ignores comments and standard `localhost` mappings)
    - `pub fn remove_hosts_hijack_line(contents: &str, target_entry: &str) -> (String, bool)` (removes ONLY the matching hijacked line while preserving comments, `localhost` lines, and unrelated user entries; never removes `localhost` lines!)
    - `pub fn parse_nvidia_smi_csv(output: &str) -> Vec<GpuMetrics>`
    - `pub fn parse_defender_exclusions(entries: &[(String, String)]) -> Vec<TamperFinding>` (flags broad/high-risk exclusions such as drive roots `C:\`, `%TEMP%`, `AppData`, `Downloads`, `ProgramData`, `Users`, or `.exe`/`.dll`/`.ps1` extensions)
    - `pub fn parse_spctl_and_csrutil(spctl_out: Option<&str>, csrutil_out: Option<&str>) -> Vec<TamperFinding>`
    - `pub fn parse_ld_so_preload(contents: &str) -> Vec<TamperFinding>`
    - `pub const WINDOWS_SERVICE_NAME: &str = "KraitGuard";`
    - `pub const MACOS_LAUNCHD_LABEL: &str = "io.github.krl76.kraitd";`
    - `pub const LINUX_SYSTEMD_UNIT: &str = "kraitd.service";`

- [ ] **Step 1: Write failing tests in `crates/krait-platform/tests/platform_tests.rs`**
  - `test_hosts_parser_detects_security_domain_hijack_and_preserves_localhost_on_repair`: verifies `0.0.0.0 virustotal.com` and `127.0.0.1 windowsupdate.com` are flagged as `HostsHijack` (`repairable: true`), while `127.0.0.1 localhost`, `::1 localhost`, and `# comment` are untouched by `remove_hosts_hijack_line`; attempting to remove `127.0.0.1 localhost` returns `(_, false)`.
  - `test_defender_spctl_csrutil_and_ld_preload_parsers`: verifies broad Defender exclusions (`C:\`, `C:\Users\alice\AppData\Local\Temp`), macOS `assessments disabled` / `System Integrity Protection status: disabled.`, and `/etc/ld.so.preload` entries produce localized `TamperFinding`s with accurate `repairable` flags.
  - `test_nvidia_smi_csv_parser_handles_malformed_and_valid_rows`: parses valid CSV rows and safely ignores malformed/N/A rows without panicking.
  - `test_mock_platform_wave3a_backends_roundtrip`: tests `MockPlatform` idle, GPU, tamper audit/repair, and service install/uninstall state transitions.
- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test -p krait-platform`
  - Expected: FAIL
- [ ] **Step 3: Implement traits, pure parsers, `MockPlatform`, and native Windows/macOS/Linux adapters (all `unsafe` blocks documented with `// SAFETY:` comments; safe error propagation when tools/permissions absent)**
- [ ] **Step 4: Run verification**
  - Run: `cargo test --workspace; cargo clippy --workspace --all-targets -- -D warnings; cargo fmt --all -- --check`
  - Expected: PASS
- [ ] **Step 5: Commit**
  - Commit: `feat(platform): add Idle, GPU, Tamper audit/repair, and Service management backends`

---

### Task 3: ACL-Protected Local IPC (`crates/krait-ipc`)

**Files:**
- Modify: `Cargo.toml` (add `"crates/krait-ipc"` to workspace members)
- Create: `crates/krait-ipc/Cargo.toml`
- Create: `crates/krait-ipc/src/{lib.rs, protocol.rs, transport.rs, server.rs, client.rs}`
- Create: `crates/krait-ipc/tests/ipc_tests.rs`

**Interfaces:**
- Consumes: `krait_common::{elevation::{ElevatedRequest, ElevatedResponse}, error::{KraitError, KraitResult}, guard::{DaemonStatus, IdleTrapFinding, SmartProfile, TamperFinding, TimelineSample, TimelineSpike}}`, `krait_platform::traits::ElevationLauncher`
- Produces:
  - `krait_ipc::protocol`:
    - `pub const MAX_IPC_FRAME_BYTES: usize = 1024 * 1024;` (1 MiB hard cap)
    - `IpcRequest` (strict `#[serde(tag = "method", deny_unknown_fields)]` with custom strict visitor for unit variants):
      - `Ping`
      - `GetStatus`
      - `SetProfile { profile: SmartProfile }`
      - `GetTimeline { window_secs: u64 }`
      - `ListIdleTrapFindings { limit: usize }`
      - `AuditTampering`
      - `RunElevated { request: ElevatedRequest }`
      - `Shutdown`
    - `IpcResponse`:
      - `Pong { status: DaemonStatus }`
      - `Status { status: DaemonStatus }`
      - `Timeline { samples: Vec<TimelineSample>, spikes: Vec<TimelineSpike> }`
      - `IdleTrapFindings { findings: Vec<IdleTrapFinding> }`
      - `TamperFindings { findings: Vec<TamperFinding> }`
      - `Elevated { response: ElevatedResponse }`
      - `Ack`
      - `Error { code: String, message: String }`
    - `write_frame<W: Write>(writer: &mut W, payload: &[u8]) -> KraitResult<()>` (u32 big-endian length prefix + bytes; rejects `> MAX_IPC_FRAME_BYTES`)
    - `read_frame<R: Read>(reader: &mut R) -> KraitResult<Vec<u8>>` (checks length `<= MAX_IPC_FRAME_BYTES` BEFORE allocation so an attacker cannot OOM the daemon)
  - `krait_ipc::transport`:
    - `pub fn default_ipc_endpoint(data_dir: &Path) -> String` (Unix: `<data_dir>/kraitd.sock` inside `0700` dir; Windows: `\\.\pipe\kraitd-<short-hash-of-data-dir>`)
    - Unix listener binds in `0700` dir, applies `0600` mode, and checks `SO_PEERCRED` (Linux) / `LOCAL_PEERCRED` (macOS) to accept ONLY same-UID or root peers.
    - Windows Named Pipe server creates pipe with `PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_REJECT_REMOTE_CLIENTS`, and explicit SDDL ACL (`D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;OW)` — owner + SYSTEM + Administrators only, denying Everyone/Network).
  - `krait_ipc::server`:
    - `pub trait IpcHandler: Send + Sync { fn handle(&self, req: IpcRequest) -> IpcResponse; }`
    - `IpcServer::bind(endpoint: &str) -> KraitResult<Self>`
    - `IpcServer::serve_until_shutdown(self, handler: Arc<dyn IpcHandler>, shutdown: Arc<AtomicBool>) -> KraitResult<()>` (removes Unix socket file cleanly on drop/exit)
  - `krait_ipc::client`:
    - `IpcClient::new(endpoint: impl Into<String>) -> Self`
    - `IpcClient::call(&self, req: &IpcRequest) -> KraitResult<IpcResponse>` (with bounded connect/read/write timeout, default 5s)
    - `DaemonElevationLauncher { ipc_endpoint: String, fallback: Arc<dyn ElevationLauncher> }` implementing `ElevationLauncher`: tries `IpcRequest::RunElevated` when `kraitd` is reachable and falls back to `self.fallback` if `kraitd` is offline/not installed.

- [ ] **Step 1: Write failing tests in `crates/krait-ipc/tests/ipc_tests.rs`**
  - `test_frame_protocol_rejects_oversized_and_truncated_frames_without_allocating`: passes a length prefix of `u32::MAX` and `MAX_IPC_FRAME_BYTES + 1` plus a truncated payload and asserts clean `Err(KraitError::InvalidInput(..))` without OOM/panic.
  - `test_ipc_request_strict_serde_rejects_unknown_fields_on_unit_and_struct_variants`: rejects `{"method":"Ping","extra":1}` and unknown methods.
  - `test_ipc_server_client_roundtrip_and_clean_shutdown`: binds a real OS endpoint (Unix socket in `CARGO_TARGET_TMPDIR` on Unix; unique Named Pipe on Windows), sends `Ping`, `SetProfile`, `RunElevated`, and `Shutdown`, verifies responses and clean server exit + socket cleanup.
  - `test_daemon_elevation_launcher_uses_ipc_when_up_and_falls_back_when_offline`: verifies `DaemonElevationLauncher` dispatches via IPC when server is listening and cleanly falls back to the mock `ElevationLauncher` after shutdown.
- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test -p krait-ipc`
  - Expected: FAIL
- [ ] **Step 3: Implement `crates/krait-ipc` (protocol, platform ACL transport, server, client, `DaemonElevationLauncher`)**
- [ ] **Step 4: Run verification**
  - Run: `cargo test --workspace; cargo clippy --workspace --all-targets -- -D warnings; cargo fmt --all -- --check`
  - Expected: PASS
- [ ] **Step 5: Commit**
  - Commit: `feat(ipc): add ACL-protected local JSON-RPC IPC crate for kraitd`

---

### Task 4: 24h Performance Timeline, Spike Analyzer & Idle-Trap Correlator (`crates/krait-telemetry`)

**Files:**
- Modify: `crates/krait-telemetry/src/lib.rs`
- Create: `crates/krait-telemetry/src/timeline.rs`
- Create: `crates/krait-telemetry/src/idle_trap.rs`
- Create: `crates/krait-telemetry/tests/timeline_and_idle_trap_tests.rs`

**Interfaces:**
- Consumes: `krait_common::{guard::{GpuMetrics, GuardSettings, IdleTrapFinding, SmartProfile, TimelineProcessEntry, TimelineSample, TimelineSpike}, models::ProcessInfo, security::{DetectionLayer, EvidenceItem, RamRuleMatch, ThreatVerdict}, store::LocalStore}`, `krait_platform::traits::{GpuBackend, IdleBackend, ProcessBackend}`
- Produces:
  - `krait_telemetry::timeline`:
    - `pub const SPIKE_CPU_THRESHOLD: f32 = 75.0;`
    - `pub const SPIKE_GPU_THRESHOLD: f32 = 70.0;`
    - `pub const SPIKE_DISK_WRITE_BPS: u64 = 50 * 1024 * 1024;` (50 MiB/s)
    - `pub fn capture_timeline_sample(processes: &dyn ProcessBackend, gpu: &dyn GpuBackend, idle: &dyn IdleBackend, now_unix_secs: i64) -> KraitResult<(TimelineSample, Vec<GpuMetrics>)>`
    - `pub fn detect_timeline_spikes(samples: &[TimelineSample]) -> Vec<TimelineSpike>` (merges adjacent high-load minutes into human-readable spike episodes naming the top process, peak CPU/GPU/disk write, and whether it occurred during idle)
  - `krait_telemetry::idle_trap`:
    - `pub struct IdleObservation { pub now_unix_secs: i64, pub user_idle_secs: u64, pub gpu_utilization_percent: Option<f32>, pub processes: Vec<ProcessInfo> }`
    - `pub struct IdleTrapCorrelator`:
      - `pub fn new(settings: GuardSettings) -> Self`
      - `pub fn update_settings(&mut self, settings: GuardSettings)`
      - `pub fn effective_idle_threshold_secs(&self) -> u64` (`60` for `SmartProfile::AfkGuard`, `settings.idle_threshold_secs` otherwise)
      - `pub fn observe<F>(&mut self, obs: &IdleObservation, inspect_ram: F) -> Vec<IdleTrapFinding> where F: FnMut(&ProcessInfo) -> Vec<RamRuleMatch>`
      - Exact state-machine behavior:
        1. If `!settings.idle_trap_enabled` or `settings.active_profile == SmartProfile::FocusGame`, clears active candidates and returns empty.
        2. While `obs.user_idle_secs >= effective_idle_threshold_secs()`, tracks any non-protected process with `cpu_percent >= idle_cpu_threshold` (or system `gpu >= idle_gpu_threshold` with process CPU `>= 10%`) for at least 2 observations spanning `>= 10s`. Once armed, captures forensic snapshot (PID, name, exe_path, cmdline, parent_pid, SHA-256 of exe if readable, and calls `inspect_ram(proc)` once while still idle).
        3. When user input resumes (`obs.user_idle_secs < 5`), checks armed candidates within `<= 3s`: if the candidate's CPU dropped by `> 70%` (i.e. `post_cpu <= peak_cpu * 0.30`) OR the candidate vanished immediately on input, computes explainable `EvidenceItem`s (idle-evasion behavioral weight `+65`, plus any RAM YARA-X hits, plus unsigned/temp path signal if applicable), aggregates score via `ThreatVerdict::compute_score_and_verdict`, and returns the `IdleTrapFinding`.
        4. If a candidate drops load *while the user is still idle* (normal scheduled job finishing on its own), disarm it without emitting a finding!

- [ ] **Step 1: Write failing tests in `crates/krait-telemetry/tests/timeline_and_idle_trap_tests.rs`**
  - `test_idle_trap_flags_stealth_miner_dropping_load_on_user_input`: feeds idle ticks (`idle = 130s..150s`, synthetic process `miner_sim` at `82%` CPU) then active input (`idle = 0s` at `+2s`, `miner_sim` drops to `2%` CPU) and asserts 1 `IdleTrapFinding` with `score >= 65`, `VerdictKind::Malicious`, captured RAM matches, and localized evidence.
  - `test_idle_trap_ignores_daytime_heavy_workload_and_natural_idle_finish`: verifies (a) heavy `85%` CPU while `idle = 0s` never fires, (b) a job that runs at `80%` during idle and finishes down to `5%` *while still idle* (`idle = 180s`) disarms and never fires, and (c) `FocusGame` profile suppresses alerts.
  - `test_afk_guard_profile_uses_60s_threshold`: verifies `SmartProfile::AfkGuard` arms at `idle = 65s` while `Standard` requires `>= 120s`.
  - `test_timeline_spike_detection_clusters_contiguous_minutes`: feeds 10 synthetic samples with a 3-minute `90%` CPU spike during idle and asserts 1 merged `TimelineSpike` with `during_idle == true` and accurate primary process.
- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test -p krait-telemetry`
  - Expected: FAIL
- [ ] **Step 3: Implement `timeline.rs` and `idle_trap.rs` in `crates/krait-telemetry`**
- [ ] **Step 4: Run verification**
  - Run: `cargo test --workspace; cargo clippy --workspace --all-targets -- -D warnings; cargo fmt --all -- --check`
  - Expected: PASS
- [ ] **Step 5: Commit**
  - Commit: `feat(telemetry): add 24h performance timeline spike analyzer and Idle-Trap correlator`

---

### Task 5: Strict 5-Step Atomic Watchdog Remediation, Tamper Auditor & `krait-elevate` Service/Repair Dispatch (`crates/krait-remediation`, `crates/krait-elevate`)

**Files:**
- Modify: `crates/krait-remediation/src/lib.rs`
- Create: `crates/krait-remediation/src/atomic.rs`
- Create: `crates/krait-remediation/src/tamper.rs`
- Create: `crates/krait-remediation/tests/atomic_and_tamper_tests.rs`
- Modify: `crates/krait-elevate/src/dispatch.rs`
- Modify: `crates/krait-elevate/tests/elevate_security_tests.rs`

**Interfaces:**
- Consumes: `krait_common::{elevation::*, guard::*, models::*, safety::*, store::LocalStore}`, `krait_engine::quarantine::QuarantineVault`, `krait_platform::{PlatformBundle, traits::*}`, `krait_remediation::{processes::ProcessController, startup::StartupAuditor}`
- Produces:
  - `krait_remediation::atomic`:
    - `pub fn build_atomic_remediation_plan(root_pid: u32, processes: &[ProcessInfo], startup_entries: &[StartupEntry]) -> KraitResult<AtomicRemediationPlan>` (validates `root_pid` with `validate_controllable_process`; collects full descendant tree + matching same-exe watchdog siblings while rejecting/excluding protected OS PIDs; collects enabled startup entries whose command/binary matches any exe path in the tree; deduplicates cleanable non-protected binary paths)
    - `pub fn execute_atomic_remediation(plan: &AtomicRemediationPlan, platform: &PlatformBundle, elev: Option<&dyn ElevationLauncher>, vault: &QuarantineVault, store: &LocalStore) -> KraitResult<AtomicRemediationReport>` (strictly enforces and logs `steps_executed = [FreezeTree, RemovePersistence, QuarantineBinaries, TerminateTree, AuditTampering]`; aborts before Step 1 if ANY PID in `plan.process_tree` fails `validate_controllable_process`)
  - `krait_remediation::tamper`:
    - `pub struct TamperAuditor;`
    - `TamperAuditor::audit(platform: &PlatformBundle) -> KraitResult<Vec<TamperFinding>>`
    - `TamperAuditor::repair(platform: &PlatformBundle, elev: Option<&dyn ElevationLauncher>, kind: TamperKind, target: &str) -> KraitResult<TamperRepairResult>` (routes `ElevationRequired` through `ElevatedRequest::RepairTampering`)
  - `krait_elevate::dispatch`:
    - Handles `ElevatedRequest::ManageDaemonService { action }` by locating sibling `kraitd` binary in the same directory as `std::env::current_exe()` (never accepting a caller-supplied path) and invoking `platform.service`.
    - Handles `ElevatedRequest::RepairTampering { kind, target }` after validating `target` (non-empty, `<= 4096` bytes, no control chars, `HostsHijack` target cannot contain `localhost`).

- [ ] **Step 1: Write failing tests in `crates/krait-remediation/tests/atomic_and_tamper_tests.rs` and `crates/krait-elevate/tests/elevate_security_tests.rs`**
  - `test_atomic_remediation_executes_exact_five_step_order_for_watchdog_pair`: builds a synthetic parent+child watchdog pair pointing to a temp binary (in `CARGO_TARGET_TMPDIR`) plus a matching startup entry; records every operation timestamp/sequence via a recording mock platform and asserts: ALL PIDs frozen BEFORE startup disabled BEFORE binary quarantined BEFORE PIDs terminated BEFORE tamper audit runs!
  - `test_atomic_remediation_refuses_critical_os_process_before_touching_anything`: verifies passing PID 1 / `lsass.exe` / `csrss.exe` returns `KraitError::SafetyViolation` with zero side effects.
  - `test_tamper_auditor_routes_elevation_required_through_launcher`: verifies `TamperAuditor::repair` falls back to `ElevatedRequest::RepairTampering`.
  - `test_elevate_service_management_and_tamper_repair_validation`: verifies `krait-elevate` rejects unknown fields, rejects `HostsHijack` targeting `127.0.0.1 localhost`, and dispatches valid `ManageDaemonService` cleanly against `MockPlatform`.
- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test -p krait-remediation -p krait-elevate`
  - Expected: FAIL
- [ ] **Step 3: Implement `atomic.rs`, `tamper.rs`, and update `krait-elevate/src/dispatch.rs`**
- [ ] **Step 4: Run verification**
  - Run: `cargo test --workspace; cargo clippy --workspace --all-targets -- -D warnings; cargo fmt --all -- --check`
  - Expected: PASS
- [ ] **Step 5: Commit**
  - Commit: `feat(remediation): add 5-step atomic watchdog remediation, tamper auditor, and elevate service/repair dispatch`

---

### Task 6: Opt-In Background Daemon (`crates/kraitd`) & Chameleon Rescue / Guard CLI (`crates/krait-cli`)

**Files:**
- Modify: `Cargo.toml` (add `"crates/kraitd"` to workspace members)
- Create: `crates/kraitd/Cargo.toml`
- Create: `crates/kraitd/src/{main.rs, daemon.rs}`
- Create: `crates/kraitd/tests/daemon_tests.rs`
- Modify: `crates/krait-cli/Cargo.toml` (add `krait-ipc`, `rand`)
- Create: `crates/krait-cli/src/chameleon.rs`
- Modify: `crates/krait-cli/src/main.rs`
- Modify: `crates/krait-cli/tests/cli_tests.rs`

**Interfaces:**
- Consumes: `krait-common`, `krait-platform`, `krait-telemetry`, `krait-remediation`, `krait-engine`, `krait-ipc`
- Produces:
  - `crates/kraitd`:
    - CLI flags: `--foreground`, `--service`, `--endpoint <str>`, `--data-dir <path>`
    - `KraitDaemon`: owns `PlatformBundle`, `LocalStore`, `IdleTrapCorrelator`, `Arc<AtomicBool>` shutdown flag, implements `IpcHandler`, runs 60s timeline sampling + 2s Idle-Trap observation loop (with bounded in-idle RAM YARA-X scan when `YaraEngine` loads bundled rules), handles `Ping`, `GetStatus`, `SetProfile`, `GetTimeline`, `ListIdleTrapFindings`, `AuditTampering`, `RunElevated` (reusing `krait_elevate::dispatch::handle_request` logic or calling `PlatformBundle` with identical strict validation!), and `Shutdown`.
    - Clean single-instance lockfile (`kraitd.lock`) and clean socket/lock cleanup on exit.
  - `crates/krait-cli`:
    - `krait rescue [--chameleon] [--target <path>] [--ram] [--json]` (with hidden `--chameleon-child` internal flag to prevent infinite re-exec loop; `chameleon::plan_chameleon_binary_name()` generates neutral names like `sys_helper_<8hex>[.exe]` inside a `0700` temp directory, copies current exe, spawns child, waits, and deletes temp dir on exit)
    - `krait timeline [--hours 24] [--json]`
    - `krait audit --system [--repair <finding-id>] [--json]`
    - `krait daemon {status|start-session|stop|install|uninstall|profile <standard|afk|focus>}`

- [ ] **Step 1: Write failing tests in `crates/kraitd/tests/daemon_tests.rs` and `crates/krait-cli/tests/cli_tests.rs`**
  - `test_kraitd_ipc_lifecycle_profile_switch_timeline_and_shutdown`: boots `KraitDaemon` in-process on a temp data dir + unique IPC endpoint with `MockPlatform`, calls `Ping`, `SetProfile(AfkGuard)`, `GetTimeline`, `AuditTampering`, and `Shutdown`, verifying clean stop and zero lingering socket file.
  - `test_chameleon_identity_is_neutral_and_avoids_av_keywords`: verifies `plan_chameleon_binary_name()` never contains `"krait"`, `"antivirus"`, `"scanner"`, `"miner"`, or `"rescue"` and preserves `.exe` on Windows.
  - `test_cli_timeline_audit_daemon_status_and_rescue_json`: runs compiled `krait` binary against isolated `KRAIT_DATA_DIR` for `timeline --json`, `audit --system --json`, `daemon status --json`, and `rescue --target <synthetic-dir> --json` (and verifies `--chameleon` re-exec cleans up its temp directory!).
- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test -p kraitd -p krait-cli`
  - Expected: FAIL
- [ ] **Step 3: Implement `crates/kraitd` and extend `crates/krait-cli`**
- [ ] **Step 4: Run verification**
  - Run: `cargo test --workspace; cargo clippy --workspace --all-targets -- -D warnings; cargo fmt --all -- --check`
  - Expected: PASS
- [ ] **Step 5: Commit**
  - Commit: `feat(daemon,cli): add opt-in kraitd background guard and chameleon rescue / timeline / audit CLI`

---

### Task 7: Desktop UI Integration, Tauri IPC, Sidecar Bundling, GRACE 4, CI/Release & 4 READMEs (`app/`, `scripts/`, `.grace/`, `.github/workflows/`, `README*.md`)

**Files:**
- Modify: `scripts/stage-sidecar.ps1`, `scripts/stage-sidecar.sh` (stage both `krait-elevate` and `kraitd`)
- Modify: `app/src-tauri/Cargo.toml` (add `krait-ipc`)
- Modify: `app/src-tauri/tauri.conf.json` (add `"binaries/kraitd"` to `bundle.externalBin`)
- Modify: `app/src-tauri/src/{state.rs, commands.rs, lib.rs}`
- Modify: `app/src-tauri/tests/tauri_contract_tests.rs`
- Modify: `app/src/types/krait.ts`, `app/src/api/tauri.ts`, `app/src/App.tsx`
- Create: `app/src/components/ProfileSwitcher.tsx`
- Modify: `app/src/pages/{ProcessesPage.tsx, SecurityPage.tsx, SettingsPage.tsx, OverviewPage.tsx}`
- Create: `app/src/__tests__/guard_timeline_remediation.test.tsx`
- Modify: `.grace/context/{requirements.xml, technology.xml}`, `.grace/graph/main.xml`, `.grace/verification/main.xml`
- Modify: `.github/workflows/{ci.yml, release.yml}`
- Modify: `README.md`, `README.ru.md`, `README.es.md`, `README.zh-CN.md`

**Interfaces:**
- Consumes: all Wave 3A Rust crate APIs (`krait-common::guard`, `krait-ipc`, `krait-telemetry::{timeline, idle_trap}`, `krait-remediation::{atomic, tamper}`)
- Produces:
  - 12 new typed Tauri commands registered in `app/src-tauri/src/lib.rs`:
    1. `get_daemon_status() -> DaemonStatus`
    2. `set_daemon_mode(mode: DaemonMode) -> DaemonStatus` (Off stops/uninstalls cleanly; Session spawns bundled `kraitd --foreground`; SystemService calls `krait-elevate` `ManageDaemonService::InstallAndStart`)
    3. `uninstall_daemon_service() -> DaemonStatus` (explicit clean full removal)
    4. `get_guard_settings() -> GuardSettings`
    5. `save_guard_settings(settings: GuardSettings) -> GuardSettings`
    6. `set_smart_profile(profile: SmartProfile) -> DaemonStatus`
    7. `get_performance_timeline(window_secs: u64) -> TimelineReport { samples, spikes, gpus }`
    8. `list_idle_trap_findings() -> Vec<IdleTrapFinding>`
    9. `audit_system_tampering() -> Vec<TamperFinding>`
    10. `repair_tampering_finding(kind: TamperKind, target: String, allow_elevation: bool) -> TamperRepairResult`
    11. `preview_atomic_remediation(root_pid: u32) -> AtomicRemediationPlan`
    12. `execute_atomic_remediation(root_pid: u32, allow_elevation: bool) -> AtomicRemediationReport`
  - Frontend views (all 4 locales, zero scareware, zero paywalls):
    - `ProfileSwitcher` in `App.tsx` header (`Standard` / `AFK Guard` / `Focus / Game Mode`) + background guard pill (`0%` OFF vs Active).
    - `ProcessesPage`: adds sub-tab **24h Timeline & Idle-Trap** (GPU cards, 24h spike cards, Idle-Trap alerts with Atomic Remediation button).
    - `SecurityPage`: adds sub-tab **System Tamper Audit** (`hosts`, Defender exclusions, Gatekeeper/SIP, `ld.so.preload` + 1-click Repair) and **5-Step Atomic Remediation** modal.
    - `SettingsPage`: adds **Background Guard (`kraitd`)** section (strictly OFF by default, mode selector, Idle-Trap toggles, **"Stop & Uninstall Service Cleanly"** button).
    - `OverviewPage`: adds Background Guard & Profile status card + 24h spike badge.

- [ ] **Step 1: Write failing tests in `app/src-tauri/tests/tauri_contract_tests.rs` and `app/src/__tests__/guard_timeline_remediation.test.tsx`**
  - Tauri contract test `test_wave3a_guard_timeline_tamper_and_atomic_remediation_handlers`: verifies default `DaemonMode::Off`, `set_smart_profile`, `get_performance_timeline`, `audit_system_tampering` + `repair_tampering_finding`, and `preview_atomic_remediation` + `execute_atomic_remediation` with `MockPlatform`.
  - Frontend tests in `guard_timeline_remediation.test.tsx`:
    - `test_background_guard_defaults_off_and_profile_switcher_updates_mode`
    - `test_timeline_tab_shows_24h_spikes_gpu_and_idle_trap_finding`
    - `test_tamper_audit_tab_lists_findings_and_repairs_hosts_hijack`
    - `test_atomic_remediation_modal_shows_five_steps_and_executes`
- [ ] **Step 2: Run tests to verify failure**
  - Run: `powershell -ExecutionPolicy Bypass -File scripts/stage-sidecar.ps1; cargo test --manifest-path app/src-tauri/Cargo.toml; npm --prefix app test -- --run`
  - Expected: FAIL
- [ ] **Step 3: Implement Tauri backend commands, sidecar staging (`krait-elevate` + `kraitd`), React components/pages, GRACE 4 updates, CI/Release workflow updates, and 4 READMEs**
- [ ] **Step 4: Run full verification suite**
  - Run:
    - `grace lint --path . --failOn warnings`
    - `powershell -ExecutionPolicy Bypass -File scripts/stage-sidecar.ps1`
    - `cargo fmt --all -- --check`
    - `cargo fmt --manifest-path app/src-tauri/Cargo.toml -- --check`
    - `cargo clippy --workspace --all-targets -- -D warnings`
    - `cargo clippy --manifest-path app/src-tauri/Cargo.toml --all-targets -- -D warnings`
    - `cargo test --workspace`
    - `cargo test --manifest-path app/src-tauri/Cargo.toml`
    - `npm --prefix app test -- --run`
    - `npm --prefix app run build`
  - Expected: ALL PASS (0 warnings, 0 errors)
- [ ] **Step 5: Commit**
  - Commit: `feat(app): integrate Wave 3A background guard, 24h timeline, tamper audit, atomic remediation, GRACE & CI`
