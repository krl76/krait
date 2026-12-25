# Krait Wave 3B Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build and verify Krait Wave 3B — NetWatch live per-process connection monitor + local Stratum/mining-pool matching, Network Tampering Audit (proxy, DNS, user root CAs, `0.0.0.0` listening ports), Privacy & Clipper Guard (camera/mic usage indicators, strictly opt-in zero-logging clipboard crypto-clipper detection, opt-in sensitive folder watch), Clean Uninstaller (orphaned app leftovers + per-app footprint inspector with Trash-first safety), CLI/IPC parity, and Desktop UI updates across Windows 10/11, macOS 13+, and Linux in 4 locales (`en`, `ru`, `es`, `zh-CN`).

**Architecture:** Extends `krait-common` (`privacy.rs` DTOs + `privacy_settings` table), `krait-platform` (`NetworkBackend`, `PrivacyBackend`, `AppInventoryBackend` + pure cross-OS parsers), `krait-telemetry` (`netwatch.rs`, `privacy_guard.rs`), `krait-remediation` (`leftovers.rs`), `krait-ipc`/`kraitd`/`krait-cli`, and `app/` (`NetPrivacyPage`, `StoragePage` 4th sub-tab, `OverviewPage`, `Sidebar`, 9 typed Tauri commands, GRACE 4, CI, and 4 READMEs).

**Tech Stack:** Rust Edition 2024, `windows` (IP Helper `GetExtendedTcpTable`/`GetExtendedUdpTable`, Registry, CryptoAPI/Clipboard), macOS `lsof`/`scutil`/`security`/`pbpaste`/`Info.plist`, Linux `/proc/net/{tcp,tcp6,udp,udp6}` + `/dev/video*` + `/etc/resolv.conf` + XDG `.desktop`, `notify`, `sha2`, `zeroize`, `rusqlite` (WAL), Tauri 2, React 19, TypeScript, Tailwind CSS, `react-i18next`, Vitest.

**Spec:** [docs/superpowers/specs/2026-12-26-krait-wave3b-net-privacy-design.md](../specs/2026-12-26-krait-wave3b-net-privacy-design.md)

## Global Constraints

- **Zero-Background-By-Default & Strictly Opt-In Privacy Watchers:** `PrivacySettings::default()` MUST have `clipper_guard_enabled == false` and `sensitive_folder_watch_enabled == false`. In-app watchers run ONLY while opted-in and stop cleanly on app close (`0%` background footprint when `kraitd` is OFF).
- **Zero Clipboard Persistence or Telemetry:** Raw clipboard strings MUST NEVER be persisted to SQLite, logged via `tracing`/`println!`, included in `ClipperAlert`, or sent over any network. `ClipperAlert` stores ONLY redacted prefix/suffix (`first4…last4`) and `ClipperDetector` retains only SHA-256 digests / `Zeroizing` transient buffers.
- **Leftover Cleanup Safety Contract:** Never flag OS, system vendor (`Microsoft`, `Windows`, `Apple`, `Google`, `Mozilla`, `Krait`), or credential directories (`.ssh`, `.gnupg`, `keyrings`, browser profiles) as orphaned leftovers; `0` items pre-selected in UI; primary **Move to Trash**, secondary **Delete Permanently** behind confirmation modal; all cleanup paths pass `validate_cleanable_path`.
- **Rust Safety & No Panics:** Zero `.unwrap()`, `.expect()`, or unchecked slice indexing on untrusted OS tables, clipboard text, `Info.plist`, `.desktop`, or `/proc` outputs; `thiserror` in libraries, `anyhow` only in binaries; `unsafe` isolated strictly in `crates/krait-platform` with `// SAFETY:` comments; Windows child commands use `CREATE_NO_WINDOW` (`0x0800_0000`).
- **No Live Malware Binaries or Raw ASCII EICAR:** Tests use synthetic benign fixtures and `env!("CARGO_TARGET_TMPDIR")` temp directories (macOS CI safe).
- **4-Language Parity (`en`, `ru`, `es`, `zh-CN`):** Every user-facing string & `LocalizedText` key synchronized across `locales/{en,ru,es,zh-CN}/common.json`.
- **Mandatory Verification:** `grace lint --path . --failOn warnings`, `powershell -ExecutionPolicy Bypass -File scripts/stage-sidecar.ps1`, `cargo fmt` + `cargo clippy -D warnings` + `cargo test` (root workspace & `app/src-tauri`), `npm --prefix app test -- --run`, `npm --prefix app run build`.

## Review Focus

1. **Zero clipboard leakage & zero false-positive crypto-clipper alerts:** Normal text, code snippets, file paths, identical re-copies, or a second copy >2s later MUST NOT fire `ClipperAlert`, and `ClipperAlert` JSON/debug output MUST NEVER contain the full wallet address (pinned in Task 1 & Task 3).
2. **Clean Uninstaller false-positive & symlink protection:** Orphaned leftover scanning MUST NEVER flag installed apps (matched by display name, publisher, bundle ID, or install folder), vendor/OS/Krait/credential folders, or symlinks/junctions inside `%APPDATA%`/`~/Library`/`~/.config` (pinned in Task 4).
3. **Malformed `/proc/net`, `lsof`, `scutil`, `Info.plist`, and Win32 IP Helper buffers:** Truncated hex addresses, IPv6 sockets, missing PIDs, and `ERROR_INSUFFICIENT_BUFFER` table growth loops MUST never panic, OOM, or loop infinitely (pinned in Task 2).
4. **NetWatch exposed listener & Stratum accuracy:** Loopback listeners (`127.0.0.1`, `::1`) MUST NOT be flagged as `ExposedListener`, while `0.0.0.0` / `::` listeners and outbound Stratum mining-pool ports (`3333`, `14444`, etc.) MUST be flagged with localized explanations (pinned in Task 3).
5. **Watcher teardown & zero-background invariant in Desktop UI:** Closing the app or toggling Privacy watchers OFF MUST stop clipboard/folder watcher threads cleanly without leaking handles or emitting stale alerts (pinned in Task 6).

---

## File Structure Map

```text
krait/
├── locales/{en,ru,es,zh-CN}/common.json              # Synchronized Wave 3B keys
├── crates/
│   ├── krait-common/src/
│   │   ├── privacy.rs                                # NetworkConnection, NetworkAuditFinding, MediaUsageEntry, ClipperAlert, SensitiveFolderAlert, PrivacySettings, InstalledAppInfo, LeftoverItem, LeftoverScanReport, AppFootprintReport
│   │   ├── lib.rs / store.rs                         # privacy_settings SQLite table
│   ├── krait-platform/src/
│   │   ├── traits.rs / lib.rs / mock.rs              # NetworkBackend, PrivacyBackend, AppInventoryBackend
│   │   ├── parsers.rs                                # parse_proc_net_table, parse_lsof_network, parse_scutil_proxy_dns, parse_resolv_conf, parse_macos_app_plist, parse_linux_desktop_app, parse_windows_capability_media
│   │   ├── windows.rs / macos.rs / linux.rs
│   ├── krait-telemetry/src/
│   │   ├── lib.rs
│   │   ├── netwatch.rs                               # Stratum/mining-pool local matcher + run_network_audit
│   │   └── privacy_guard.rs                          # classify_crypto_address, redact_address, ClipperDetector, SensitiveFolderWatcher
│   ├── krait-remediation/src/
│   │   ├── lib.rs
│   │   └── leftovers.rs                              # scan_orphaned_leftovers, inspect_app_footprint
│   ├── krait-ipc/src/protocol.rs                     # IpcRequest::{ListConnections, AuditNetwork}
│   ├── kraitd/src/daemon.rs                          # Handle ListConnections & AuditNetwork over IPC
│   └── krait-cli/src/main.rs                         # krait netwatch, krait audit --network, krait privacy, krait leftovers
├── app/
│   ├── src-tauri/src/{state.rs, commands.rs, lib.rs} # 9 Wave 3B commands + in-app privacy watcher lifecycle
│   └── src/
│       ├── types/krait.ts / api/tauri.ts / App.tsx / components/Sidebar.tsx
│       ├── pages/{NetPrivacyPage.tsx, StoragePage.tsx, OverviewPage.tsx}
│       └── __tests__/net_privacy_leftovers.test.tsx
└── .grace/, .github/workflows/ci.yml, README{,.ru,.es,.zh-CN}.md
```

---

### Task 1: Wave 3B Network, Privacy & Leftovers Models, SQLite `privacy_settings` & 4-Locale Keys (`crates/krait-common`, `locales/`)

**Files:**
- Create: `crates/krait-common/src/privacy.rs`
- Modify: `crates/krait-common/src/{lib.rs, store.rs}`
- Modify: `crates/krait-common/tests/common_tests.rs`
- Modify: `locales/{en,ru,es,zh-CN}/common.json`

**Interfaces:**
- Consumes: `krait_common::{error::KraitResult, guard::TamperSeverity, i18n::LocalizedText, models::StartupEntry}`
- Produces:
  - `krait_common::privacy`:
    - `ConnectionProtocol::{Tcp, Udp}`
    - `ConnectionState::{Established, Listen, SynSent, TimeWait, CloseWait, Other}`
    - `NetworkRiskKind::{MiningPoolPort, MiningPoolHost, SuspiciousPort, ExposedListener}`
    - `NetworkConnection { pub pid: u32, pub process_name: String, pub exe_path: Option<PathBuf>, pub protocol: ConnectionProtocol, pub local_addr: String, pub local_port: u16, pub remote_addr: Option<String>, pub remote_port: Option<u16>, pub state: ConnectionState, pub risk: Option<NetworkRiskKind>, pub risk_summary: Option<LocalizedText> }`
    - `NetworkAuditKind::{SystemProxy, CustomDns, UserRootCa, ExposedListeningPort}`
    - `NetworkAuditFinding { pub id: String, pub kind: NetworkAuditKind, pub severity: TamperSeverity, pub target: String, pub summary: LocalizedText, pub technical_detail: String }`
    - `MediaDeviceKind::{Camera, Microphone}`
    - `MediaUsageEntry { pub device: MediaDeviceKind, pub pid: Option<u32>, pub app_name: String, pub exe_path: Option<PathBuf>, pub active: bool, pub detail: String }`
    - `CryptoAssetKind::{Bitcoin, Ethereum, Solana, TronUsdt, Monero}`
    - `ClipperAlert { pub id: String, pub asset: CryptoAssetKind, pub original_redacted: String, pub replaced_redacted: String, pub swap_latency_ms: u64, pub detected_unix_secs: i64, pub summary: LocalizedText }`
    - `SensitiveFolderAlert { pub id: String, pub watched_root: PathBuf, pub touched_path: PathBuf, pub event_kind: String, pub detected_unix_secs: i64, pub summary: LocalizedText }`
    - `PrivacySettings { pub clipper_guard_enabled: bool, pub sensitive_folder_watch_enabled: bool, pub watched_folders: Vec<PathBuf> }` (`Default`: `false`, `false`, `Vec::new()`)
    - `InstalledAppInfo { pub id: String, pub display_name: String, pub publisher: Option<String>, pub install_location: Option<PathBuf>, pub bundle_id: Option<String> }`
    - `LeftoverKind::{OrphanedAppData, AppCache, AppConfig, AppStartupEntry}`
    - `LeftoverItem { pub id: String, pub app_name: String, pub kind: LeftoverKind, pub path: PathBuf, pub size_bytes: u64, pub orphaned: bool, pub summary: LocalizedText }`
    - `LeftoverScanReport { pub installed_apps: Vec<InstalledAppInfo>, pub orphaned_items: Vec<LeftoverItem>, pub total_orphaned_bytes: u64, pub scanned_roots: Vec<PathBuf>, pub warnings: Vec<LocalizedText> }`
    - `AppFootprintReport { pub app: InstalledAppInfo, pub data_items: Vec<LeftoverItem>, pub startup_entries: Vec<StartupEntry>, pub total_bytes: u64 }`
  - `krait_common::store::LocalStore`:
    - `load_privacy_settings(&self) -> KraitResult<PrivacySettings>`
    - `save_privacy_settings(&self, settings: &PrivacySettings) -> KraitResult<()>`

- [ ] **Step 1: Write failing tests in `crates/krait-common/tests/common_tests.rs`**
  - `test_privacy_settings_default_opt_in_off_and_store_roundtrip`: verifies `PrivacySettings::default()` has `clipper_guard_enabled == false`, `sensitive_folder_watch_enabled == false`, empty `watched_folders`, and persists/reloads cleanly across SQLite reopen.
  - `test_wave3b_privacy_and_leftover_dtos_serde_roundtrip`: serializes/deserializes `NetworkConnection`, `NetworkAuditFinding`, `MediaUsageEntry`, `ClipperAlert`, `SensitiveFolderAlert`, `LeftoverScanReport`, and `AppFootprintReport`.
  - Existing `test_all_four_locales_have_identical_keys` passes with all new Wave 3B locale keys (`nav.net_privacy`, `netwatch.*`, `net_audit.*`, `privacy.*`, `clipper.*`, `leftovers.*`) synchronized across `en`, `ru`, `es`, `zh-CN`.
- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test -p krait-common`
  - Expected: FAIL
- [ ] **Step 3: Implement `privacy.rs`, extend `lib.rs`, `store.rs`, and add synchronized Wave 3B keys across all 4 `locales/*/common.json` files**
- [ ] **Step 4: Run verification**
  - Run: `cargo test --workspace; cargo clippy --workspace --all-targets -- -D warnings; cargo fmt --all -- --check; cargo check --manifest-path app/src-tauri/Cargo.toml`
  - Expected: PASS
- [ ] **Step 5: Commit**
  - Commit: `feat(common): add Wave 3B network, privacy, and leftover models, privacy store, and 4-locale keys`

---

### Task 2: Cross-Platform Network, Network Audit, Privacy Media/Clipboard & Installed App Backends (`crates/krait-platform`)

**Files:**
- Modify: `crates/krait-platform/Cargo.toml` (add Windows `Win32_NetworkManagement_IpHelper`, `Win32_Networking_WinSock`, `Win32_System_DataExchange`, `Win32_System_Memory` features as needed)
- Modify: `crates/krait-platform/src/{lib.rs, traits.rs, parsers.rs, mock.rs, windows.rs, macos.rs, linux.rs}`
- Modify: `crates/krait-platform/tests/platform_tests.rs`

**Interfaces:**
- Consumes: `krait_common::privacy::{ConnectionProtocol, ConnectionState, InstalledAppInfo, MediaDeviceKind, MediaUsageEntry, NetworkAuditFinding, NetworkAuditKind, NetworkConnection}`, `krait_common::guard::TamperSeverity`, `krait_common::i18n::LocalizedText`
- Produces:
  - `krait_platform::traits`:
    - `NetworkBackend`:
      - `fn list_connections(&self) -> KraitResult<Vec<NetworkConnection>>;`
      - `fn audit_network_config(&self) -> KraitResult<Vec<NetworkAuditFinding>>;`
    - `PrivacyBackend`:
      - `fn list_media_usage(&self) -> KraitResult<Vec<MediaUsageEntry>>;`
      - `fn read_clipboard_text_transient(&self) -> KraitResult<Option<String>>;` (hard-capped at `4096` bytes; returns `Ok(None)` if non-text or unavailable)
    - `AppInventoryBackend`:
      - `fn list_installed_apps(&self) -> KraitResult<Vec<InstalledAppInfo>>;`
  - `PlatformBundle` gains fields: `pub network: Arc<dyn NetworkBackend>`, `pub privacy: Arc<dyn PrivacyBackend>`, `pub apps: Arc<dyn AppInventoryBackend>`.
  - `krait_platform::parsers` (pure, cross-platform unit-tested):
    - `pub fn parse_proc_net_table(contents: &str, protocol: ConnectionProtocol, ipv6: bool) -> Vec<(u64, NetworkConnection)>` (returns `(socket_inode, connection)`; handles malformed lines/hex without panicking)
    - `pub fn parse_lsof_network_output(output: &str) -> Vec<NetworkConnection>`
    - `pub fn parse_scutil_proxy_and_dns(proxy_out: Option<&str>, dns_out: Option<&str>) -> Vec<NetworkAuditFinding>`
    - `pub fn parse_resolv_conf_custom_dns(contents: &str) -> Vec<NetworkAuditFinding>`
    - `pub fn parse_windows_proxy_setting(proxy_enable: u32, proxy_server: Option<&str>) -> Option<NetworkAuditFinding>`
    - `pub fn parse_user_root_ca_names(cert_subjects: &[String], source: &str) -> Vec<NetworkAuditFinding>`
    - `pub fn parse_macos_app_plist_bytes(bytes: &[u8], app_path: &Path) -> Option<InstalledAppInfo>`
    - `pub fn parse_linux_desktop_app(contents: &str, desktop_path: &Path) -> Option<InstalledAppInfo>`
    - `pub fn parse_windows_capability_media_entries(entries: &[(MediaDeviceKind, String, u64, u64)]) -> Vec<MediaUsageEntry>` (flags `last_used_start > 0 && last_used_stop == 0` as `active: true`)
    - `pub const MAX_CLIPBOARD_TRANSIENT_BYTES: usize = 4096;`

- [ ] **Step 1: Write failing tests in `crates/krait-platform/tests/platform_tests.rs`**
  - `test_proc_net_and_lsof_parsers_handle_ipv4_ipv6_and_malformed_rows`: verifies IPv4/IPv6 little-endian hex decoding, listening vs established states, and safe skipping of truncated/garbage rows.
  - `test_network_audit_parsers_detect_proxy_custom_dns_and_user_root_ca`: verifies Windows proxy, macOS `scutil --proxy`/`--dns`, Linux `/etc/resolv.conf` (ignoring loopback `127.0.0.53`/RFC1918 router DNS, flagging suspicious/unrecognized custom DNS or manual proxy), and user-installed root CA subjects.
  - `test_media_usage_and_app_inventory_parsers`: verifies Windows `CapabilityAccessManager` active (`stop == 0`) vs inactive (`stop > 0`), macOS `Info.plist`, and Linux `.desktop` app parsing.
  - `test_mock_platform_wave3b_backends_roundtrip`: tests `MockPlatform` network, audit, media usage, transient clipboard, and installed apps.
- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test -p krait-platform`
  - Expected: FAIL
- [ ] **Step 3: Implement traits, pure parsers, `MockPlatform`, and native Windows/macOS/Linux adapters**
  - All Win32 IP Helper / Registry / Clipboard `unsafe` blocks documented with `// SAFETY:` comments; bounded retries (`<= 4`) on `ERROR_INSUFFICIENT_BUFFER`; all Windows child spawns use `hidden_command` (`CREATE_NO_WINDOW`).
  - Carefully audit macOS and Linux `#[cfg(target_os = "...")]` code for clean compilation and zero clippy warnings.
- [ ] **Step 4: Run verification**
  - Run: `cargo test --workspace; cargo clippy --workspace --all-targets -- -D warnings; cargo fmt --all -- --check; cargo check --manifest-path app/src-tauri/Cargo.toml`
  - Expected: PASS
- [ ] **Step 5: Commit**
  - Commit: `feat(platform): add Network, NetworkAudit, Privacy, and AppInventory OS backends`

---

### Task 3: NetWatch Risk Correlator & Privacy/Clipper/Sensitive-Folder Guard (`crates/krait-telemetry`)

**Files:**
- Modify: `crates/krait-telemetry/Cargo.toml` (add `notify`, `zeroize` workspace deps)
- Modify: `crates/krait-telemetry/src/lib.rs`
- Create: `crates/krait-telemetry/src/netwatch.rs`
- Create: `crates/krait-telemetry/src/privacy_guard.rs`
- Create: `crates/krait-telemetry/tests/netwatch_and_privacy_tests.rs`

**Interfaces:**
- Consumes: `krait_common::{error::KraitResult, guard::TamperSeverity, i18n::LocalizedText, models::ProcessInfo, privacy::*}`, `krait_platform::traits::NetworkBackend`
- Produces:
  - `krait_telemetry::netwatch`:
    - `pub const MINING_POOL_PORTS: &[u16] = &[3333, 4444, 5555, 7777, 8888, 9999, 13333, 14433, 14444, 45560, 45700];`
    - `pub fn is_loopback_bind(addr: &str) -> bool`
    - `pub fn is_wildcard_bind(addr: &str) -> bool` (`"0.0.0.0"`, `"::"`, `"*"`)
    - `pub fn is_known_mining_pool_host(host: &str) -> bool`
    - `pub fn inspect_network_connections(backend: &dyn NetworkBackend, processes: &[ProcessInfo]) -> KraitResult<Vec<NetworkConnection>>` (enriches `process_name` / `exe_path` by PID, flags outbound `Established`/`SynSent` connections to `MINING_POOL_PORTS` or `is_known_mining_pool_host` with `MiningPoolPort`/`MiningPoolHost`, and flags `Listen` sockets bound to `is_wildcard_bind` with `ExposedListener`; NEVER flags `127.0.0.1` / `::1` loopback listeners!)
    - `pub fn run_network_audit(backend: &dyn NetworkBackend, connections: &[NetworkConnection]) -> KraitResult<Vec<NetworkAuditFinding>>` (combines `backend.audit_network_config()` with deduplicated `ExposedListeningPort` findings from `connections`)
  - `krait_telemetry::privacy_guard`:
    - `pub const CLIPPER_MAX_SWAP_LATENCY_MS: u64 = 2_000;`
    - `pub fn classify_crypto_address(text: &str) -> Option<CryptoAssetKind>` (trims whitespace, rejects text containing newlines/spaces/`/`/`\`, validates BTC `1`/`3`/`bc1q`/`bc1p`, ETH `0x`+40 hex, TRC-20 `T`+33 base58, XMR `4`/`8`+94 base58, SOL base58 32..=44 with both digits and mixed-case letters so ordinary prose never false-positives)
    - `pub fn redact_address(addr: &str) -> String` (strictly `<first4>…<last4>`, or `"****"` if `< 10` chars — NEVER returns the full address!)
    - `pub struct ClipperDetector`:
      - `pub fn new() -> Self`
      - `pub fn observe(&mut self, text: Option<&str>, now_unix_ms: u64) -> Option<ClipperAlert>`
      - Stores ONLY `(CryptoAssetKind, [u8; 32] sha256_digest, String redacted, u64 seen_ms)` — NEVER stores raw clipboard text in struct fields or logs!
      - Emits `ClipperAlert` ONLY when a valid crypto address `A` was seen, and within `<= CLIPPER_MAX_SWAP_LATENCY_MS` a *different* valid crypto address `B` (`digest_b != digest_a`, same `CryptoAssetKind`) appears. Resets cleanly on identical digest, non-crypto text, or expired window `> 2_000 ms`.
    - `pub struct SensitiveFolderWatcher`:
      - `pub fn start<F>(roots: Vec<PathBuf>, on_alert: F) -> KraitResult<Self> where F: Fn(SensitiveFolderAlert) + Send + Sync + 'static`
      - Watches ONLY existing non-symlink directories in `roots` via `notify::recommended_watcher`, emits localized `SensitiveFolderAlert` on create/modify/remove events, and stops cleanly on `stop()` / `Drop`!

- [ ] **Step 1: Write failing tests in `crates/krait-telemetry/tests/netwatch_and_privacy_tests.rs`**
  - `test_netwatch_flags_mining_pool_and_wildcard_listeners_but_ignores_loopback`: verifies outbound `:14444` gets `MiningPoolPort`, `0.0.0.0:8080` gets `ExposedListener` + `ExposedListeningPort` audit finding, while `127.0.0.1:5173` and `::1:3000` have `risk == None` and produce zero exposed-port findings.
  - `test_clipper_detector_catches_fast_swap_redacts_addresses_and_avoids_false_positives`: verifies rapid BTC/ETH swap (`+300ms`) fires `ClipperAlert` whose serialized JSON does NOT contain the full original or replaced address, while identical re-copy, ordinary prose/paths, and slow copy (`+5000ms`) return `None`.
  - `test_sensitive_folder_watcher_detects_write_and_stops_cleanly`: watches a temp dir in `env!("CARGO_TARGET_TMPDIR")`, writes a synthetic file, asserts `SensitiveFolderAlert` fires, then drops/stops watcher cleanly.
- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test -p krait-telemetry`
  - Expected: FAIL
- [ ] **Step 3: Implement `netwatch.rs` and `privacy_guard.rs` in `crates/krait-telemetry`**
- [ ] **Step 4: Run verification**
  - Run: `cargo test --workspace; cargo clippy --workspace --all-targets -- -D warnings; cargo fmt --all -- --check; cargo check --manifest-path app/src-tauri/Cargo.toml`
  - Expected: PASS
- [ ] **Step 5: Commit**
  - Commit: `feat(telemetry): add NetWatch risk correlator and zero-logging Privacy & Clipper Guard`

---

### Task 4: Clean Uninstaller & App-Leftover Scanner (`crates/krait-remediation`)

**Files:**
- Modify: `crates/krait-remediation/src/lib.rs`
- Create: `crates/krait-remediation/src/leftovers.rs`
- Create: `crates/krait-remediation/tests/leftovers_tests.rs`

**Interfaces:**
- Consumes: `krait_common::{error::KraitResult, i18n::LocalizedText, models::StartupEntry, privacy::{AppFootprintReport, InstalledAppInfo, LeftoverItem, LeftoverKind, LeftoverScanReport}, safety::validate_cleanable_path}`
- Produces:
  - `krait_remediation::leftovers`:
    - `pub fn default_app_data_roots() -> Vec<PathBuf>` (Windows: `%APPDATA%`, `%LOCALAPPDATA%`; macOS: `~/Library/{Application Support,Caches,Preferences,Saved Application State}`; Linux: `~/.config`, `~/.local/share`, `~/.cache`)
    - `pub fn is_protected_leftover_name(name: &str) -> bool` (strict denylist covering `microsoft`, `windows`, `apple`, `google`, `mozilla`, `krait`, `temp`, `packages`, `crashdumps`, `ssh`, `.ssh`, `gnupg`, `.gnupg`, `keyrings`, `systemd`, `dbus`, `pulse`, `pipewire`, `fontconfig`, `gtk-3.0`, `gtk-4.0`, `com.apple.*`, etc.)
    - `pub fn scan_orphaned_leftovers(apps: &[InstalledAppInfo], data_roots: &[PathBuf], exclusions: &[PathBuf]) -> KraitResult<LeftoverScanReport>`
      - Inspects immediate child directories of each existing non-symlink `data_root` (skips symlinks/reparse points, skips `is_protected_leftover_name`, skips anything failing `validate_cleanable_path(child, exclusions)`, skips directories matching any installed app by normalized `display_name`, `publisher`, `bundle_id`, or `install_location` basename).
      - Computes bounded directory size (max depth 6, max 25,000 entries per candidate, skipping symlinks) and returns preview-only `LeftoverScanReport` sorted by `size_bytes` descending.
    - `pub fn inspect_app_footprint(app: &InstalledAppInfo, data_roots: &[PathBuf], startup_entries: &[StartupEntry], exclusions: &[PathBuf]) -> KraitResult<AppFootprintReport>`
      - Finds all matching non-symlink, cleanable app-data directories across `data_roots` plus matching `StartupEntry` items for `app`.

- [ ] **Step 1: Write failing tests in `crates/krait-remediation/tests/leftovers_tests.rs`**
  - `test_scan_orphaned_leftovers_finds_removed_app_and_protects_installed_vendor_krait_and_symlinks`: sets up synthetic `data_root` in `env!("CARGO_TARGET_TMPDIR")` containing `RemovedAppPro`, `InstalledEditor`, `Krait`, `Microsoft`, `.ssh`, and a symlink/junction; asserts ONLY `RemovedAppPro` is reported as orphaned with accurate `size_bytes` and zero files are deleted.
  - `test_inspect_app_footprint_matches_data_dirs_and_startup_entries`: verifies matching by display name/bundle ID finds both data dirs and startup entries while skipping unrelated apps.
- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test -p krait-remediation`
  - Expected: FAIL
- [ ] **Step 3: Implement `leftovers.rs` in `crates/krait-remediation`**
- [ ] **Step 4: Run verification**
  - Run: `cargo test --workspace; cargo clippy --workspace --all-targets -- -D warnings; cargo fmt --all -- --check; cargo check --manifest-path app/src-tauri/Cargo.toml`
  - Expected: PASS
- [ ] **Step 5: Commit**
  - Commit: `feat(remediation): add Clean Uninstaller orphaned leftover scanner and app footprint inspector`

---

### Task 5: Wave 3B CLI Subcommands (`netwatch`, `audit --network`, `privacy`, `leftovers`) & `krait-ipc`/`kraitd` Network Hooks (`crates/krait-ipc`, `crates/kraitd`, `crates/krait-cli`)

**Files:**
- Modify: `crates/krait-ipc/src/protocol.rs`, `crates/krait-ipc/tests/ipc_tests.rs`
- Modify: `crates/kraitd/src/daemon.rs`, `crates/kraitd/tests/daemon_tests.rs`
- Modify: `crates/krait-cli/src/main.rs`, `crates/krait-cli/tests/cli_tests.rs`

**Interfaces:**
- Consumes: `krait_common::privacy::*`, `krait_telemetry::netwatch::*`, `krait_remediation::leftovers::*`
- Produces:
  - `krait_ipc::protocol`:
    - `IpcRequest::ListConnections` → `IpcResponse::Connections { connections: Vec<NetworkConnection> }` (strict custom `Deserialize` rejecting extra fields!)
    - `IpcRequest::AuditNetwork` → `IpcResponse::NetworkAudit { findings: Vec<NetworkAuditFinding> }` (strict custom `Deserialize` rejecting extra fields!)
  - `kraitd`: handles `ListConnections` and `AuditNetwork` in `DaemonIpcHandler`.
  - `krait-cli`:
    - `krait netwatch [--endpoint <str>] [--json]`
    - `krait audit [--system] [--network] [--repair-kind ...] [--repair-target ...] [--elevate] [--json]` (default: runs system audit when neither flag passed, runs network audit when `--network` passed, runs both when `--system --network` passed!)
    - `krait privacy [--json]` (lists active camera/mic usage + current `PrivacySettings`)
    - `krait leftovers [--root <PathBuf>...] [--app <name>] [--json]` (dry-run preview of orphaned leftovers or per-app footprint)

- [ ] **Step 1: Write failing tests in `crates/krait-ipc/tests/ipc_tests.rs`, `crates/kraitd/tests/daemon_tests.rs`, and `crates/krait-cli/tests/cli_tests.rs`**
  - IPC strict serde test for `ListConnections` / `AuditNetwork` (rejecting extra fields).
  - `kraitd` test calling `ListConnections` and `AuditNetwork` over live IPC with `MockPlatform`.
  - CLI integration test `test_cli_netwatch_audit_network_privacy_and_leftovers_json` running `netwatch --json`, `audit --network --json`, `privacy --json`, and `leftovers --root <synthetic-dir> --json` against isolated `KRAIT_DATA_DIR` in `env!("CARGO_TARGET_TMPDIR")`.
- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test -p krait-ipc -p kraitd -p krait-cli`
  - Expected: FAIL
- [ ] **Step 3: Implement IPC/daemon handlers and CLI commands**
- [ ] **Step 4: Run verification**
  - Run: `cargo test --workspace; cargo clippy --workspace --all-targets -- -D warnings; cargo fmt --all -- --check; cargo check --manifest-path app/src-tauri/Cargo.toml`
  - Expected: PASS
- [ ] **Step 5: Commit**
  - Commit: `feat(ipc,daemon,cli): add NetWatch, network audit, privacy, and leftovers IPC & CLI commands`

---

### Task 6: Desktop UI ("Network & Privacy" + "App Leftovers"), 9 Tauri Commands, GRACE 4, CI & 4 READMEs (`app/`, `.grace/`, `.github/workflows/`, `README*.md`)

**Files:**
- Modify: `app/src-tauri/src/{state.rs, commands.rs, lib.rs}`
- Modify: `app/src-tauri/tests/tauri_contract_tests.rs`
- Modify: `app/src/types/krait.ts`, `app/src/api/tauri.ts`, `app/src/App.tsx`, `app/src/components/Sidebar.tsx`
- Create: `app/src/pages/NetPrivacyPage.tsx`
- Modify: `app/src/pages/{StoragePage.tsx, OverviewPage.tsx}`
- Create: `app/src/__tests__/net_privacy_leftovers.test.tsx`
- Modify: `app/src/__tests__/app_shell.test.tsx` (update nav count 7 → 8 + Wave 3B API mock stubs)
- Modify: `.grace/context/{requirements.xml, technology.xml}`, `.grace/graph/main.xml`, `.grace/verification/main.xml`
- Modify: `.github/workflows/ci.yml`
- Modify: `README.md`, `README.ru.md`, `README.es.md`, `README.zh-CN.md`

**Interfaces:**
- Consumes: all Wave 3B crate APIs (`krait-common::privacy`, `krait-telemetry::{netwatch, privacy_guard}`, `krait-remediation::leftovers`, `krait-ipc`)
- Produces:
  - 9 new typed Tauri commands (plus testable `*_core` handlers) + Tauri event `krait://privacy-alert`:
    1. `list_network_connections() -> Vec<NetworkConnection>` (uses live `kraitd` IPC if reachable, else local `inspect_network_connections`)
    2. `audit_network_config() -> Vec<NetworkAuditFinding>` (uses live `kraitd` IPC if reachable, else local `run_network_audit`)
    3. `list_media_usage() -> Vec<MediaUsageEntry>`
    4. `get_privacy_settings() -> PrivacySettings`
    5. `save_privacy_settings(settings: PrivacySettings) -> PrivacySettings` (starts/stops in-app Clipper polling thread & `SensitiveFolderWatcher` cleanly; stops immediately on `CloseRequested` / `Exit` so `0%` background remains guaranteed!)
    6. `list_privacy_alerts() -> PrivacyAlertsSnapshot { pub clipper_alerts: Vec<ClipperAlert>, pub folder_alerts: Vec<SensitiveFolderAlert> }`
    7. `scan_orphaned_leftovers() -> LeftoverScanReport`
    8. `inspect_app_footprint(app_id: String) -> AppFootprintReport`
    9. `clean_leftover_items(paths: Vec<PathBuf>, mode: CleanupActionMode) -> CleanupSummary` (reuses `execute_user_file_cleanup_core` with Trash-first / permanent-delete contract!)
  - Frontend views (calm, everyday-user, 4 locales `en`/`ru`/`es`/`zh-CN`, zero scareware, zero paywalls):
    - `Sidebar.tsx` + `App.tsx`: 8th nav section **Network & Privacy** with privacy alert badge.
    - `NetPrivacyPage.tsx`: 3 sub-tabs (*Connections*, *Network Audit*, *Privacy & Clipper Guard*).
    - `StoragePage.tsx`: 4th sub-tab (*App Leftovers* — Orphaned Leftovers + Installed App Footprint selector, 0 pre-selected, sticky bar with **Move to Trash** + **Delete Permanently** confirmation modal + post-cleanup stats).
    - `OverviewPage.tsx`: calm indicator when camera/mic is active or network audit has items to review.

- [ ] **Step 1: Write failing tests in `app/src-tauri/tests/tauri_contract_tests.rs` and `app/src/__tests__/net_privacy_leftovers.test.tsx`**
  - Tauri contract test `test_wave3b_netwatch_privacy_and_leftovers_handlers`: verifies default opt-in OFF `PrivacySettings`, `list_network_connections_core`, `audit_network_config_core`, `list_media_usage_core`, `scan_orphaned_leftovers_core`, `inspect_app_footprint_core`, and `clean_leftover_items_core` (Trash-first).
  - Frontend tests in `app/src/__tests__/net_privacy_leftovers.test.tsx`:
    - `test_netwatch_renders_connections_and_network_audit_findings`
    - `test_privacy_tab_defaults_opt_in_off_shows_camera_mic_and_redacted_clipper_alert`
    - `test_app_leftovers_tab_nothing_preselected_and_moves_to_trash_with_summary`
- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test --manifest-path app/src-tauri/Cargo.toml; npm --prefix app test -- --run`
  - Expected: FAIL
- [ ] **Step 3: Implement Tauri backend commands & clean watcher teardown, React pages/components, GRACE 4 updates, CI updates, and all 4 READMEs**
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
  - Expected: ALL PASS (0 errors, 0 warnings)
- [ ] **Step 5: Commit**
  - Commit: `feat(app): integrate Wave 3B NetWatch, Privacy & Clipper Guard, Clean Uninstaller, GRACE & CI`
