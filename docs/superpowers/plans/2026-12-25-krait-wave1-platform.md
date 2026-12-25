# Krait Wave 1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build and verify Krait Wave 1 — a cross-platform (Windows 10/11, macOS 13+, Linux), zero-background-by-default, 4-language desktop app and CLI for safe cache cleanup, stale/large/duplicate file discovery, live process control, reversible startup management, hardware/power health inspection, and scoped on-demand elevation (`krait-elevate`).

**Architecture:** A Rust Edition 2024 workspace (`krait-common`, `krait-platform`, `krait-remediation`, `krait-telemetry`, `krait-elevate`, `krait-cli`) coupled with an unprivileged Tauri 2 + React + TypeScript desktop UI (`app/`). OS-specific `unsafe` FFI is isolated inside `krait-platform` behind unit-tested traits; admin-only actions run inside a minimal, strictly allowlisted one-shot sidecar (`krait-elevate`) that exits immediately (`0%` background footprint); GRACE 4 (`.grace/`) governs cross-crate contracts.

**Tech Stack:** Rust (Edition 2024), `thiserror`, `anyhow`, `serde`, `serde_json`, `rusqlite` (WAL), `jwalk`, `blake3`, `trash`, `sysinfo`, `clap`, `windows` (WinAPI), `objc2`/`core-foundation` + IOKit (macOS), Tauri 2 (`io.github.krl76.krait`), React 19, TypeScript, Vite, Tailwind CSS, `@tanstack/react-table`, `@tanstack/react-virtual`, `react-i18next`, Vitest + React Testing Library, GRACE 4 CLI (`grace`).

**Spec:** [docs/superpowers/specs/2026-12-25-krait-platform-design.md](../specs/2026-12-25-krait-platform-design.md)

## Global Constraints

- **Languages:** Native 4-language localization (`en`, `ru`, `es`, `zh-CN`) with synchronized keys; core crates emit structured `LocalizedText { key, params }`, never hardcoded English prose.
- **Rust & Error Safety:** Rust Edition 2024; zero `.unwrap()`, `.expect()`, or unchecked slice indexing on untrusted input (files, OS output, IPC/JSON, paths); `thiserror` in libraries, `anyhow` only in binaries.
- **Platform Isolation:** All `unsafe` FFI isolated in `crates/krait-platform` behind `#[cfg(target_os = "...")]` traits with `// SAFETY:` comments.
- **Privilege Separation & Zero Background:** Desktop UI (`app/`) always runs unprivileged; closing the window exits cleanly (`0%` CPU/RAM); Wave 1 privileged actions run exclusively via one-shot `krait-elevate` sidecar with strict allowlisted command enum.
- **Deletion Safety:** Safe Caches default to direct permanent removal (preview-first; `Docker build cache` via explicit `docker builder prune --force` checkbox only if Docker installed & cache >10 MB). Stale/Large/Duplicate user files are never pre-selected in Stale/Large, default to OS Trash with a secondary **"Delete Permanently"** action behind an irreversible confirmation dialog, and display post-cleanup statistics.
- **Honest Metrics & Labels:** Stale detection uses `mtime` (never assuming `atime`). Wave 1 Startup displays **Path Origin + explicitly unverified metadata** only (never claiming cryptographic signature verification until Wave 2). No fake metrics on unprivileged or missing hardware.
- **Packaging Identity:** Canonical Tauri bundle ID is `io.github.krl76.krait`; Wave 1 release installers are unsigned (Windows/Linux) and ad-hoc signed (macOS).
- **Governance & Checks:** `.grace/` initialized and passing `grace lint`; mandatory checks before completion: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, frontend typecheck/test/build.

## Review Focus

1. **Symlink/junction escape & hardlink duplicate false positives:** A symlink or Windows junction inside `Downloads`/temp pointing to `C:\Windows` or `Documents` must never be traversed or deleted, and hardlinked files sharing an inode/file-ID must never be flagged as duplicates (pinned in Tasks 3 and 4).
2. **Protected OS paths, path traversal, and critical PID guards across both unprivileged and `krait-elevate` paths:** Any attempt to clean OS roots (`C:\Windows`, `C:\Program Files`, `/System`, `/usr`, `/etc`), `.ssh`, Krait's app-data dir, `..`-escaped paths, or freeze/kill critical PIDs (`0`, `4`, `1`, `csrss.exe`, `lsass.exe`, `launchd`, `WindowServer`) must return `KraitError::SafetyViolation` before touching the OS (pinned in Tasks 1, 5, and 6).
3. **Locked/in-use files during cleanup & frozen processes on app exit:** In-use files must be skipped and counted in `CleanupSummary.skipped` without aborting the run; closing the app while any process remains frozen must prompt the user with a default **"Unfreeze all & quit"** action (pinned in Tasks 3, 5, and 9).
4. **Reversible startup disable/enable & typed `ElevationRequired` degradation:** Disabling any startup entry must record its original state in SQLite so re-enabling restores it faithfully; unprivileged access to admin-only startup, raw S.M.A.R.T., or Windows `powercfg /requests` must return `KraitError::ElevationRequired` rather than crashing or fabricating data (pinned in Tasks 2, 5, and 6).
5. **4-locale parity & graceful partial-hardware / macOS TCC UI states:** Missing battery (desktop PC), unprivileged S.M.A.R.T., or denied macOS TCC Full Disk Access must render calm, localized guidance across `en`, `ru`, `es`, `zh-CN` with zero missing i18n keys (pinned in Tasks 1, 7, and 9).

---

## File Structure Map

```text
krait/
├── Cargo.toml                                    # Workspace manifest (Edition 2024)
├── ARCHITECTURE.md                               # Updated to align with approved everyday-user spec
├── README.md / README.ru.md / README.es.md / README.zh-CN.md
├── .grace/                                       # GRACE 4 context, graph, verification, modules
├── locales/
│   ├── en/common.json
│   ├── ru/common.json
│   ├── es/common.json
│   └── zh-CN/common.json
├── crates/
│   ├── krait-common/src/
│   │   ├── lib.rs
│   │   ├── error.rs                              # KraitError (thiserror)
│   │   ├── i18n.rs                               # LocalizedText, LocaleCode
│   │   ├── safety.rs                             # Protected path & critical PID denylists
│   │   ├── models.rs                             # Storage, Disk, Duplicate, Process, Startup, Hardware DTOs
│   │   ├── elevation.rs                          # ElevatedRequest / ElevatedResponse strict schema
│   │   └── store.rs                              # SQLite (WAL) settings, exclusions, undo, cleanup history
│   ├── krait-platform/src/
│   │   ├── lib.rs                                # Platform trait bundle + MockPlatform + native_platform()
│   │   ├── traits.rs                             # ProcessBackend, StartupBackend, HardwareBackend, TrashBackend, PermissionBackend, ElevationLauncher
│   │   ├── windows.rs                            # WinAPI, Registry/StartupApproved/TaskScheduler, powercfg, S.M.A.R.T., UAC
│   │   ├── macos.rs                              # libproc, taskpolicy, launchctl/BTM, IOKit S.M.A.R.T./battery, pmset, TCC Full Disk Access
│   │   └── linux.rs                              # /proc, nice/ionice, XDG/systemd, /sys/class/power_supply, systemd-inhibit, pkexec
│   ├── krait-remediation/src/
│   │   ├── lib.rs
│   │   ├── caches.rs                             # Allowlisted OS/browser + auto-detected dev caches (>10 MB) + Docker prune
│   │   ├── disk.rs                               # Parallel jwalk disk map + mtime stale/large/abandoned-build hunter
│   │   ├── duplicates.rs                         # 3-stage exact duplicate finder (size+file-id -> partial -> BLAKE3)
│   │   ├── delete.rs                             # Safe user-file Trash / Permanent deletion + CleanupSummary
│   │   ├── processes.rs                          # ProcessController (freeze tracker, unfreeze_all, eco-throttle, terminate)
│   │   └── startup.rs                            # StartupAuditor (path-origin, unverified metadata, impact, SQLite undo)
│   ├── krait-telemetry/src/
│   │   ├── lib.rs
│   │   ├── processes.rs                          # Live snapshots, app grouping, sustained Resource Hog detection
│   │   └── hardware.rs                           # Drives, S.M.A.R.T. delegation, heavy disk writers, battery, sleep blockers
│   ├── krait-elevate/src/main.rs                 # Minimal one-shot privileged sidecar (strict allowlist)
│   └── krait-cli/src/main.rs                     # Thin CLI (clean, disk, processes, startup, health, --json, --lang)
├── app/
│   ├── package.json / vite.config.ts / tsconfig.json / tailwind.config.ts / vitest.config.ts
│   ├── src-tauri/
│   │   ├── Cargo.toml / tauri.conf.json / capabilities/default.json
│   │   └── src/{main.rs, lib.rs, state.rs, commands.rs}
│   └── src/
│       ├── main.tsx / App.tsx / i18n.ts / types/krait.ts / api/tauri.ts
│       ├── components/{Sidebar.tsx, StatusBanner.tsx, DiskMap.tsx, SelectionBar.tsx, ConfirmModal.tsx, CleanupSummaryCard.tsx, MacOsFdaBanner.tsx}
│       └── pages/{OverviewPage.tsx, StoragePage.tsx, ProcessesPage.tsx, StartupPage.tsx, HardwarePage.tsx, SettingsPage.tsx}
└── .github/workflows/
    ├── ci.yml                                    # repo-hygiene (.grace + locales) + 3-OS rust-matrix + frontend
    └── release.yml                               # v* tag & workflow_dispatch 3-OS sidecar + unsigned preview Tauri installers
```

---

### Task 1: Workspace Foundation, `krait-common`, 4-Language Locales, Docs Alignment & `.grace/`

**Files:**
- Create: `Cargo.toml`
- Create: `crates/krait-common/Cargo.toml`, `crates/krait-common/src/{lib.rs, error.rs, i18n.rs, safety.rs, models.rs, elevation.rs, store.rs}`
- Create: `crates/krait-common/tests/common_tests.rs`
- Create: `locales/{en,ru,es,zh-CN}/common.json`
- Create: `.grace/` (canonical GRACE 4 context, graph, verification, and module contracts via `grace-init` conventions)
- Modify: `ARCHITECTURE.md`, `README.md`, `README.ru.md`, `README.es.md`, `README.zh-CN.md`

**Interfaces:**
- Consumes: none (foundation crate)
- Produces:
  - `krait_common::error::{KraitError, KraitResult<T>}` — includes `SafetyViolation { reason: LocalizedText }`, `ElevationRequired { action: String }`, `PermissionDenied { path: PathBuf, macos_fda_hint: bool }`, `NotFound(String)`, `Io(std::io::Error)`, `Store(String)`, `InvalidInput(String)`
  - `krait_common::i18n::{LocaleCode, LocalizedText}` (`LocaleCode::{En, Ru, Es, ZhCn}`)
  - `krait_common::safety::{validate_cleanable_path(path: &Path, protected_extra: &[PathBuf]) -> KraitResult<PathBuf>, validate_controllable_process(pid: u32, name: &str) -> KraitResult<()>}`
  - `krait_common::models`: `CacheCategory`, `CachePreview`, `CleanupActionMode::{Trash, Permanent}`, `CleanupSummary`, `DiskNode`, `StaleCategory`, `StaleFileItem`, `DuplicateGroup`, `ProcessInfo`, `AppProcessGroup`, `HogKind`, `ProcessControlAction::{Freeze, Unfreeze, EcoThrottle, RestoreNormal, Terminate}`, `StartupEntry`, `StartupOrigin`, `StartupImpact`, `DriveInfo`, `SmartHealth`, `BatteryInfo`, `SleepBlocker`, `HardwareHealthReport`, `AppSettings`, `CleanupHistoryEntry`
  - `krait_common::elevation::{ElevatedRequest, ElevatedResponse}`
  - `krait_common::store::LocalStore` (`open(path: &Path) -> KraitResult<Self>`, `load_settings`, `save_settings`, `list_exclusions`, `add_exclusion`, `remove_exclusion`, `record_cleanup`, `list_cleanup_history`, `save_startup_undo`, `take_startup_undo`)

- [ ] **Step 1: Initialize workspace manifest & stub `krait-common`, then write failing tests in `crates/krait-common/tests/common_tests.rs`**

Create root `Cargo.toml` (members: `crates/krait-common`; workspace Edition 2024, shared deps `thiserror`, `serde`, `serde_json`, `rusqlite` with `bundled`, `chrono`, `tempfile`) and minimal stub modules in `crates/krait-common/src/`. Write tests asserting:
- `test_protected_paths_rejected`: `validate_cleanable_path` rejects `C:\Windows\System32`, `C:\Program Files`, `/System/Library`, `/usr/bin`, `/etc/passwd`, `~/.ssh/id_rsa`, `../` traversal escaping into protected roots, and the Krait app-data path passed in `protected_extra`, returning `Err(KraitError::SafetyViolation { .. })`.
- `test_critical_pids_rejected`: `validate_controllable_process` rejects PID `0`, `1`, `4`, and names `"System"`, `"csrss.exe"`, `"lsass.exe"`, `"launchd"`, `"WindowServer"`, while allowing `(4242, "example-app")`.
- `test_local_store_sqlite_wal_roundtrip`: `LocalStore::open` in a `TempDir` persists & reloads `AppSettings`, exclusions, `CleanupHistoryEntry`, and startup undo payloads across reopen.
- `test_all_four_locales_have_identical_keys`: loads `locales/{en,ru,es,zh-CN}/common.json` and asserts identical non-empty key sets across all 4 languages.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p krait-common`
Expected: FAIL (unimplemented stubs / missing locale files)

- [ ] **Step 3: Implement `krait-common` modules and 4 synchronized locale bundles**

Implement `error.rs`, `i18n.rs`, `safety.rs`, `models.rs`, `elevation.rs`, `store.rs` (SQLite with `PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;`), and create initial synchronized `locales/{en,ru,es,zh-CN}/common.json` covering all Wave 1 UI sections, safety messages, hardware fallbacks, and cleanup stats. Ensure zero `.unwrap()`/`.expect()` in library code.

- [ ] **Step 4: Initialize `.grace/` governance and align `ARCHITECTURE.md` + `README*.md`**

Scaffold `.grace/` following GRACE 4 conventions for the workspace crates and `app/`, and update `ARCHITECTURE.md` and `README.{md,ru.md,es.md,zh-CN.md}` to reflect the everyday-user design, Wave 1–3 vertical order, stale/duplicate/hardware/elevation additions, and public-repo CI split.

- [ ] **Step 5: Run tests, clippy, fmt, and `grace lint`**

Run: `cargo test -p krait-common; cargo clippy -p krait-common --all-targets -- -D warnings; cargo fmt --all -- --check; grace lint`
Expected: All PASS with exit code 0.

- [ ] **Step 6: Commit**

```powershell
git add Cargo.toml Cargo.lock crates/krait-common locales .grace ARCHITECTURE.md README.md README.ru.md README.es.md README.zh-CN.md
git commit -m "feat(common): initialize Cargo workspace, krait-common, 4 locales, and GRACE governance"
```

---

### Task 2: Cross-Platform OS Abstraction Layer (`crates/krait-platform`)

**Files:**
- Modify: `Cargo.toml` (add `crates/krait-platform` member)
- Create: `crates/krait-platform/Cargo.toml`
- Create: `crates/krait-platform/src/{lib.rs, traits.rs, mock.rs, windows.rs, macos.rs, linux.rs}`
- Create: `crates/krait-platform/tests/platform_tests.rs`

**Interfaces:**
- Consumes: `krait_common::{error::*, models::*, safety::*, elevation::*}`
- Produces:
  - `krait_platform::traits::ProcessBackend`: `list_processes(&self) -> KraitResult<Vec<ProcessInfo>>`, `apply_control(&self, pid: u32, action: ProcessControlAction) -> KraitResult<()>`, `reveal_path(&self, path: &Path) -> KraitResult<()>`
  - `krait_platform::traits::StartupBackend`: `list_startup_entries(&self) -> KraitResult<Vec<StartupEntry>>`, `set_startup_enabled(&self, entry: &StartupEntry, enabled: bool) -> KraitResult<String>` (returns serialized undo metadata)
  - `krait_platform::traits::HardwareBackend`: `list_drives(&self) -> KraitResult<Vec<DriveInfo>>`, `query_smart(&self) -> KraitResult<Vec<SmartHealth>>`, `query_battery(&self) -> KraitResult<Option<BatteryInfo>>`, `query_sleep_blockers(&self) -> KraitResult<Vec<SleepBlocker>>`
  - `krait_platform::traits::TrashBackend`: `move_to_trash(&self, path: &Path) -> KraitResult<()>`
  - `krait_platform::traits::PermissionBackend`: `is_elevated(&self) -> bool`, `has_macos_full_disk_access(&self) -> Option<bool>`, `open_macos_fda_settings(&self) -> KraitResult<()>`
  - `krait_platform::traits::ElevationLauncher`: `run_elevated(&self, req: &ElevatedRequest) -> KraitResult<ElevatedResponse>`
  - `krait_platform::{PlatformBundle, native_platform() -> PlatformBundle, mock::MockPlatform}`
  - Pure parsers exposed for cross-OS unit testing regardless of host OS: `parse_powercfg_requests(raw: &str) -> Vec<SleepBlocker>`, `parse_pmset_assertions(raw: &str) -> Vec<SleepBlocker>`, `parse_systemd_inhibit(raw: &str) -> Vec<SleepBlocker>`, `parse_xdg_desktop_entry(path: &Path, content: &str) -> Option<StartupEntry>`, `parse_launchd_plist(path: &Path, content: &str) -> Option<StartupEntry>`

- [ ] **Step 1: Add `crates/krait-platform` to workspace and write failing tests in `crates/krait-platform/tests/platform_tests.rs`**

Write tests asserting:
- `test_parse_powercfg_requests_extracts_blockers_and_handles_access_denied`: parses Windows `powercfg /requests` output into `SleepBlocker` list; maps access-denied output/code to `KraitError::ElevationRequired`.
- `test_parse_pmset_and_systemd_inhibit`: parses sample macOS `pmset -g assertions` and Linux `systemd-inhibit --list` outputs into structured `SleepBlocker` items.
- `test_parse_xdg_and_launchd_startup_entries`: parses `.desktop` (including `Hidden=true`) and `.plist` (`Label`, `ProgramArguments`, `Disabled`) into `StartupEntry` with `verified_signature: false` (unverified metadata only).
- `test_native_platform_list_processes_and_drives_do_not_panic`: calls `native_platform().processes.list_processes()` and `.hardware.list_drives()` on the host OS and asserts non-empty result with valid fields.
- `test_process_control_rejects_critical_pid_before_os_call`: asserts `apply_control(4, Terminate)` / `apply_control(1, Freeze)` returns `KraitError::SafetyViolation`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p krait-platform`
Expected: FAIL (unimplemented traits/parsers)

- [ ] **Step 3: Implement `traits.rs`, `mock.rs`, pure cross-OS parsers, and native `windows.rs`, `macos.rs`, `linux.rs`**

Key implementation rules per target:
- **Windows (`windows.rs`):** `sysinfo` + `windows` crate for `NtSuspendProcess`/`NtResumeProcess` (with `// SAFETY:` comments), `SetPriorityClass` + `PROCESS_POWER_THROTTLING_STATE` (`EcoQoS`), HKCU/HKLM `Run`/`RunOnce` + Startup folders + `StartupApproved` + Task Scheduler enumeration, `GetSystemPowerStatus`/WMI battery, `powercfg /requests` (returning `ElevationRequired` if not elevated), raw S.M.A.R.T. via `\\.\PhysicalDriveN` IOCTL (`ElevationRequired` if not elevated), `ShellExecuteExW("runas")` for `ElevationLauncher`.
- **macOS (`macos.rs`):** `sysinfo` + `libproc`, `SIGSTOP`/`SIGCONT` + `taskpolicy`, `~/Library/LaunchAgents`, `/Library/LaunchAgents`, `/Library/LaunchDaemons`, `sfltool dumpbtm` / `launchctl`, IOKit `AppleSmartBattery` + NVMe/SMART user client (isolated `unsafe` with `// SAFETY:`), `pmset -g assertions`, TCC Full Disk Access probe on protected Safari/TimeMachine path + `open "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"`, `osascript` admin elevation launcher.
- **Linux (`linux.rs`):** `sysinfo` + `/proc`, `SIGSTOP`/`SIGCONT` + `setpriority`/`ionice`, `~/.config/autostart`, `/etc/xdg/autostart`, `systemctl --user`/`systemctl` enabled units, `/sys/class/power_supply`, `systemd-inhibit --list`, `smartctl`/`/sys/block` + `udisks2` S.M.A.R.T. (`ElevationRequired` when needed), `pkexec` elevation launcher.
- **Trash (`trash` crate):** shared safe adapter refusing protected paths before delegating to OS Trash.

- [ ] **Step 4: Run tests and clippy**

Run: `cargo test -p krait-platform; cargo clippy -p krait-platform --all-targets -- -D warnings`
Expected: PASS

- [ ] **Step 5: Commit**

```powershell
git add Cargo.toml Cargo.lock crates/krait-platform
git commit -m "feat(platform): add cross-platform OS traits and Windows/macOS/Linux adapters"
```

---

### Task 3: Safe Cache Cleaner Engine (`crates/krait-remediation/src/caches.rs`)

**Files:**
- Modify: `Cargo.toml` (add `crates/krait-remediation`)
- Create: `crates/krait-remediation/Cargo.toml`
- Create: `crates/krait-remediation/src/{lib.rs, caches.rs}`
- Create: `crates/krait-remediation/tests/caches_tests.rs`

**Interfaces:**
- Consumes: `krait_common::{error::*, models::*, safety::*}`, `krait_platform::traits::PermissionBackend`
- Produces:
  - `krait_remediation::caches::CacheTargetConfig` (injectable roots for deterministic testing + `CacheTargetConfig::detect_native(perms: &dyn PermissionBackend)`)
  - `krait_remediation::caches::preview_safe_caches(cfg: &CacheTargetConfig, exclusions: &[PathBuf]) -> KraitResult<Vec<CachePreview>>`
  - `krait_remediation::caches::apply_safe_caches(cfg: &CacheTargetConfig, selected_ids: &[String], include_docker_prune: bool, exclusions: &[PathBuf]) -> KraitResult<CleanupSummary>`

- [ ] **Step 1: Add `crates/krait-remediation` to workspace and write failing tests in `crates/krait-remediation/tests/caches_tests.rs`**

Write tests using `TempDir` fixtures asserting:
- `test_preview_is_strictly_readonly_and_hides_small_dev_caches`: dev cache directory with `5 MB` (< `10 MB` threshold) is omitted from preview; dev cache with `12 MB` is included; browser `Cache/` is included while sibling `Cookies` and `Login Data` files are NEVER included.
- `test_apply_deletes_directly_and_never_follows_symlink_out_of_cache`: puts a symlink inside cache pointing to a sentinel file in a separate `TempDir`; `apply_safe_caches` directly removes real cache files, leaves the symlink target untouched, and reports accurate `freed_bytes` and `removed_count`.
- `test_apply_skips_locked_or_unremovable_files_without_aborting`: simulates an excluded/read-only/in-use entry alongside cleanable files; verifies cleanable files are removed and `summary.skipped_count >= 1` without failing the whole batch.
- `test_docker_prune_requires_explicit_flag`: verifies Docker cache entry is never pruned unless `include_docker_prune == true` and Docker binary is detected with cache > `10 MB`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p krait-remediation --test caches_tests`
Expected: FAIL

- [ ] **Step 3: Implement `crates/krait-remediation/src/caches.rs`**

Implement OS-specific allowlisted targets (OS temp/crash dumps; Chrome/Edge/Brave/Firefox cache subdirs + Safari cache on macOS gated on `has_macos_full_disk_access()`; auto-detected dev caches `cargo`, `npm`/`pnpm`/`yarn`, `pip`, `Gradle`, `brew`, `Xcode DerivedData`, `Docker` only if size > `10 * 1024 * 1024`). Walk with `follow_links(false)` and check `symlink_metadata()` before every `remove_file`/`remove_dir_all`. Direct permanent deletion by default; Docker prune via `docker builder prune --force` only when explicitly requested.

- [ ] **Step 4: Run tests and clippy**

Run: `cargo test -p krait-remediation --test caches_tests; cargo clippy -p krait-remediation --all-targets -- -D warnings`
Expected: PASS

- [ ] **Step 5: Commit**

```powershell
git add Cargo.toml Cargo.lock crates/krait-remediation
git commit -m "feat(remediation): implement allowlisted safe cache preview and cleaner"
```

---

### Task 4: Parallel Disk Analyzer, Stale/Large File Hunter, 3-Stage Duplicate Finder & Safe User-File Deletion

**Files:**
- Create: `crates/krait-remediation/src/{disk.rs, duplicates.rs, delete.rs}`
- Modify: `crates/krait-remediation/src/lib.rs`
- Create: `crates/krait-remediation/tests/disk_and_duplicates_tests.rs`

**Interfaces:**
- Consumes: `krait_common::{error::*, models::*, safety::*}`, `krait_platform::traits::TrashBackend`
- Produces:
  - `krait_remediation::disk::{DiskScanOptions, DiskScanReport, scan_disk_and_stale(roots: &[PathBuf], opts: &DiskScanOptions, cancel: &AtomicBool, on_progress: impl Fn(u64, u64) + Send + Sync) -> KraitResult<DiskScanReport>}` (`DiskScanReport { root_tree: DiskNode, stale_items: Vec<StaleFileItem>, total_scanned_files: u64, total_scanned_bytes: u64, skipped_entries: u64 }`)
  - `krait_remediation::duplicates::{DuplicateOptions, find_exact_duplicates(roots: &[PathBuf], opts: &DuplicateOptions, cancel: &AtomicBool, on_progress: impl Fn(u64, u64) + Send + Sync) -> KraitResult<Vec<DuplicateGroup>>}`
  - `krait_remediation::delete::execute_user_file_cleanup(paths: &[PathBuf], mode: CleanupActionMode, trash: &dyn TrashBackend, protected_extra: &[PathBuf]) -> KraitResult<CleanupSummary>`

- [ ] **Step 1: Write failing tests in `crates/krait-remediation/tests/disk_and_duplicates_tests.rs`**

Write tests using `TempDir` fixtures (setting explicit `mtime` via `filetime`) asserting:
- `test_stale_categorization_uses_mtime_for_installers_large_and_abandoned_builds`:
  - Old `.exe`/`.dmg`/`.zip` in Downloads (`mtime` 45 days ago) -> `StaleCategory::OldInstallerOrArchive`.
  - Large file (`mtime` 120 days ago, above configured threshold) -> `StaleCategory::LargeUntouched`.
  - `node_modules` / `target` inside a project whose source files were last modified 90 days ago -> `StaleCategory::AbandonedBuildDir`; sibling project with a `.rs` file modified today is NOT flagged.
- `test_three_stage_duplicate_finder_ignores_hardlinks_and_symlinks`: creates two identical copies of a 2 MB file, a third file with same size & identical first/last 4 KiB but different middle bytes, a hardlink to copy 1 (`std::fs::hard_link`), and a symlink to copy 1. Asserts only the 2 true copies form a `DuplicateGroup` (hardlink and symlink excluded; middle-byte mismatch excluded).
- `test_execute_user_file_cleanup_trash_vs_permanent_and_protected_refusal`: verifies `CleanupActionMode::Trash` invokes `MockTrash` and sets `moved_to_trash_bytes`; `CleanupActionMode::Permanent` removes the file and sets `freed_bytes`; protected OS paths return `KraitError::SafetyViolation` and never touch the filesystem.
- `test_disk_scan_respects_cancellation_token`: pre-set `AtomicBool(true)` returns promptly without panicking.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p krait-remediation --test disk_and_duplicates_tests`
Expected: FAIL

- [ ] **Step 3: Implement `disk.rs`, `duplicates.rs`, and `delete.rs`**

Implementation rules:
- `disk.rs`: parallel walk via `jwalk::WalkDir::new(root).follow_links(false).max_depth(opts.max_depth)`; builds bounded hierarchical `DiskNode` tree; classifies stale items purely by `mtime` + smart categories; skips protected roots and user exclusions.
- `duplicates.rs`: Stage 1 groups by `size >= opts.min_bytes` while deduplicating `(dev, ino)` on Unix / file index on Windows (`same-file` or native file ID) so hardlinks collapse to one physical file; Stage 2 computes BLAKE3 over `[0..4096]`, `[mid..mid+4096]`, `[len-4096..len]`; Stage 3 computes full streaming BLAKE3 only on Stage 2 collisions.
- `delete.rs`: validates every path via `validate_cleanable_path` and rejects symlinks targeting protected paths; routes `Trash` through `TrashBackend` and `Permanent` through `remove_file`/`remove_dir_all`; collects accurate `CleanupSummary` (`removed_count`, `freed_bytes`, `moved_to_trash_bytes`, `skipped_count`, `skipped_reasons`).

- [ ] **Step 4: Run tests and clippy**

Run: `cargo test -p krait-remediation; cargo clippy -p krait-remediation --all-targets -- -D warnings`
Expected: PASS

- [ ] **Step 5: Commit**

```powershell
git add crates/krait-remediation
git commit -m "feat(remediation): add disk map, mtime stale hunter, 3-stage duplicate finder, and safe deletion"
```

---

### Task 5: Live Telemetry, Resource Hog Detection, Process Control & Reversible Startup Auditor

**Files:**
- Modify: `Cargo.toml` (add `crates/krait-telemetry`)
- Create: `crates/krait-telemetry/Cargo.toml`, `crates/krait-telemetry/src/{lib.rs, processes.rs, hardware.rs}`
- Create: `crates/krait-telemetry/tests/telemetry_tests.rs`
- Create: `crates/krait-remediation/src/{processes.rs, startup.rs}`
- Modify: `crates/krait-remediation/src/lib.rs`
- Create: `crates/krait-remediation/tests/processes_and_startup_tests.rs`

**Interfaces:**
- Consumes: `krait_common::*`, `krait_platform::traits::*`
- Produces:
  - `krait_telemetry::processes::ProcessMonitor`: `sample(&mut self, backend: &dyn ProcessBackend, frozen_pids: &HashSet<u32>) -> KraitResult<ProcessSnapshot>` (`ProcessSnapshot { raw: Vec<ProcessInfo>, groups: Vec<AppProcessGroup>, heavy_disk_writers: Vec<ProcessInfo> }`)
  - `krait_telemetry::hardware::collect_hardware_health(hw: &dyn HardwareBackend, heavy_writers: Vec<ProcessInfo>, include_smart: bool, elev: Option<&dyn ElevationLauncher>) -> KraitResult<HardwareHealthReport>`
  - `krait_remediation::processes::ProcessController`: `control(&mut self, backend: &dyn ProcessBackend, elev: Option<&dyn ElevationLauncher>, pid: u32, name: &str, action: ProcessControlAction) -> KraitResult<()>`, `frozen_pids(&self) -> Vec<u32>`, `unfreeze_all(&mut self, backend: &dyn ProcessBackend) -> KraitResult<Vec<u32>>`
  - `krait_remediation::startup::StartupAuditor`: `audit(&self, backend: &dyn StartupBackend) -> KraitResult<Vec<StartupEntry>>`, `toggle(&self, backend: &dyn StartupBackend, elev: Option<&dyn ElevationLauncher>, store: &LocalStore, entry: &StartupEntry, enabled: bool) -> KraitResult<StartupEntry>`

- [ ] **Step 1: Add `crates/krait-telemetry` and write failing tests in `telemetry_tests.rs` and `processes_and_startup_tests.rs`**

Write tests using `MockPlatform` asserting:
- `test_process_grouping_and_sustained_resource_hog_detection`: groups 3 `"chrome.exe"` child processes into one `AppProcessGroup` summing CPU/RAM/disk-write; flags `HogKind::Cpu` only after sustained spikes across >=3 consecutive samples (ignoring a single brief spike), flags `HogKind::Memory` and `HogKind::DiskWrite`, and populates `heavy_disk_writers`.
- `test_hardware_health_handles_unprivileged_smart_and_desktop_no_battery`: with `query_battery() -> Ok(None)` and `query_smart() -> Err(ElevationRequired)`, returns `HardwareHealthReport` with `battery: None`, `smart_requires_elevation: true`, and zero panic or fabricated numbers.
- `test_process_controller_freeze_tracking_unfreeze_all_and_critical_pid_guard`: freezing PID `5001` records it in `frozen_pids()`; `unfreeze_all()` resumes it and clears the set; freezing critical PID `4` returns `KraitError::SafetyViolation`.
- `test_startup_auditor_labels_unverified_metadata_and_roundtrips_sqlite_undo`: classifies `%TEMP%\helper.exe` as `StartupOrigin::UserTempOrDownloads` and `C:\Program Files\App\app.exe` as `StartupOrigin::StandardInstallDir`; asserts `verified_signature == false` on all entries; disabling saves undo state to `LocalStore` and re-enabling restores it cleanly; system-wide entry returns `ElevationRequired` if no `ElevationLauncher` provided, or succeeds via mock `ElevationLauncher`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p krait-telemetry; cargo test -p krait-remediation --test processes_and_startup_tests`
Expected: FAIL

- [ ] **Step 3: Implement `krait-telemetry` (`processes.rs`, `hardware.rs`) and `krait-remediation` (`processes.rs`, `startup.rs`)**

Ensure `StartupAuditor` explicitly marks publisher metadata as unverified (`verified_signature: false`) and labels impact as an estimate (`impact_is_estimate: true`). Ensure `ProcessController` delegates `ElevationRequired` to `ElevationLauncher` only when explicitly permitted by the caller.

- [ ] **Step 4: Run tests and clippy**

Run: `cargo test -p krait-telemetry -p krait-remediation; cargo clippy -p krait-telemetry -p krait-remediation --all-targets -- -D warnings`
Expected: PASS

- [ ] **Step 5: Commit**

```powershell
git add Cargo.toml Cargo.lock crates/krait-telemetry crates/krait-remediation
git commit -m "feat(telemetry,remediation): add live process hogs, hardware health, freeze controller, and startup auditor"
```

---

### Task 6: Scoped One-Shot Elevation Helper (`crates/krait-elevate`) & Thin CLI (`crates/krait-cli`)

**Files:**
- Modify: `Cargo.toml` (add `crates/krait-elevate`, `crates/krait-cli`)
- Create: `crates/krait-elevate/Cargo.toml`, `crates/krait-elevate/src/main.rs`, `crates/krait-elevate/src/dispatch.rs`
- Create: `crates/krait-elevate/tests/elevate_security_tests.rs`
- Create: `crates/krait-cli/Cargo.toml`, `crates/krait-cli/src/main.rs`
- Create: `crates/krait-cli/tests/cli_tests.rs`

**Interfaces:**
- Consumes: `krait_common::*`, `krait_platform::*`, `krait_remediation::*`, `krait_telemetry::*`
- Produces:
  - `krait_elevate::dispatch::handle_request(req: ElevatedRequest, platform: &PlatformBundle) -> ElevatedResponse` (pure testable handler invoked by `krait-elevate --request-file <path> --response-file <path>`, validating owner-only ACLs and exiting immediately after one operation)
  - `krait-cli` binary commands: `krait clean [--preview | --apply] [--docker]`, `krait disk [--stale | --duplicates] <path>`, `krait processes`, `krait startup list`, `krait health [--smart]`, global `--json` and `--lang en|ru|es|zh-CN`.

- [ ] **Step 1: Add `krait-elevate` & `krait-cli` to workspace and write failing security & CLI tests**

Write tests asserting:
- `test_elevate_rejects_unknown_json_and_critical_pid_and_protected_startup_path`: invalid/extra JSON fields (`#[serde(deny_unknown_fields)]`) fail deserialization; `ElevatedRequest::ControlProcess { pid: 4, .. }` returns `ElevatedResponse::Error(SafetyViolation)`; valid `QuerySmart` / `QuerySleepBlockers` / `SetStartupEnabled` route cleanly via `MockPlatform`.
- `test_cli_clean_defaults_to_preview_and_supports_json_and_locales`: runs `krait-cli` against a temp fixture (`clean --preview --json`, `disk --stale <tmp> --json`, `disk --duplicates <tmp> --json`) and verifies valid JSON output and zero file deletion on `--preview`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p krait-elevate -p krait-cli`
Expected: FAIL

- [ ] **Step 3: Implement `crates/krait-elevate` (`dispatch.rs`, `main.rs`) and `crates/krait-cli` (`main.rs`)**

Key security rules for `krait-elevate`:
- Strict `#[serde(deny_unknown_fields)]` on `ElevatedRequest`.
- No arbitrary shell execution or arbitrary file deletion variant exists in `ElevatedRequest`.
- Re-validates critical PIDs and startup target safety invariants inside `krait-elevate` (defense-in-depth, never trusting caller).
- Writes JSON response atomically and exits with code 0 immediately (`0%` background lifetime).

- [ ] **Step 4: Run tests and clippy across the whole Rust workspace**

Run: `cargo test --workspace; cargo clippy --workspace --all-targets -- -D warnings; cargo fmt --all -- --check`
Expected: PASS

- [ ] **Step 5: Commit**

```powershell
git add Cargo.toml Cargo.lock crates/krait-elevate crates/krait-cli
git commit -m "feat(elevate,cli): add scoped one-shot elevation sidecar and thin krait-cli"
```

---

### Task 7: Tauri 2 App Shell, Hardened Capabilities, Typed IPC Commands & Frontend Foundation (`app/`)

**Files:**
- Modify: `Cargo.toml` (add `app/src-tauri` or keep cleanly linked to workspace crates), `.gitignore` (ignore `app/src-tauri/binaries/krait-elevate-*` and `app/node_modules`, `app/dist`)
- Create: `app/package.json`, `app/tsconfig.json`, `app/vite.config.ts`, `app/tailwind.config.ts`, `app/postcss.config.js`, `app/vitest.config.ts`, `app/index.html`
- Create: `app/src-tauri/Cargo.toml`, `app/src-tauri/build.rs`, `app/src-tauri/tauri.conf.json`, `app/src-tauri/capabilities/default.json`
- Create: `app/src-tauri/src/{main.rs, lib.rs, state.rs, commands.rs}`
- Create: `app/src-tauri/tests/tauri_contract_tests.rs`
- Create: `app/src/{main.tsx, App.tsx, index.css, i18n.ts, types/krait.ts, api/tauri.ts}`
- Create: `app/src/components/{Sidebar.tsx, MacOsFdaBanner.tsx, ConfirmModal.tsx}`
- Create: `app/src/__tests__/app_shell.test.tsx`

**Interfaces:**
- Consumes: `krait-common`, `krait-platform`, `krait-remediation`, `krait-telemetry`, `krait-elevate` (sidecar), `locales/{en,ru,es,zh-CN}/common.json`
- Produces:
  - Tauri `tauri.conf.json` with exact identifier `"io.github.krl76.krait"`, `externalBin: ["binaries/krait-elevate"]`, strict CSP, zero auto-launch/tray trap.
  - Typed Tauri IPC commands in `commands.rs` mirrored 1:1 in `app/src/api/tauri.ts`:
    `get_overview_summary`, `preview_safe_caches`, `apply_safe_caches`, `start_disk_scan`, `cancel_disk_scan`, `start_duplicate_scan`, `cancel_duplicate_scan`, `execute_user_file_cleanup`, `sample_processes`, `control_process`, `list_frozen_pids`, `unfreeze_all_processes`, `reveal_path`, `list_startup_entries`, `toggle_startup_entry`, `get_hardware_health`, `get_macos_fda_status`, `open_macos_fda_settings`, `get_settings`, `save_settings`, `list_exclusions`, `add_exclusion`, `remove_exclusion`, `list_cleanup_history`
  - Tauri progress events: `"krait://disk-scan-progress"`, `"krait://duplicate-scan-progress"`
  - Frontend shell with 6 nav sections (`overview`, `storage`, `processes`, `startup`, `hardware`, `settings`), live 4-language switcher, Light/Dark/System theme, and macOS Full Disk Access guidance banner.

- [ ] **Step 1: Scaffold `app/` config & write failing Rust contract test + Vitest shell test**

Write:
- `app/src-tauri/tests/tauri_contract_tests.rs`: parses `tauri.conf.json` and `capabilities/default.json`; asserts `identifier == "io.github.krl76.krait"`, CSP is non-null/strict (no `unsafe-eval`), and no wildcard shell/fs permission exists.
- `app/src/__tests__/app_shell.test.tsx`: mounts `<App />` with mocked Tauri API; asserts all 6 navigation items render in Russian/English/Spanish/Chinese when locale switches, no locked/Pro tabs exist, and `MacOsFdaBanner` appears only when `get_macos_fda_status` returns `false`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test --manifest-path app/src-tauri/Cargo.toml --test tauri_contract_tests` and `npm --prefix app test -- --run`
Expected: FAIL

- [ ] **Step 3: Implement `app/src-tauri` (`state.rs`, `commands.rs`, `lib.rs`, hardened `capabilities/default.json`) and React shell (`App.tsx`, `i18n.ts`, `api/tauri.ts`, `Sidebar.tsx`, `MacOsFdaBanner.tsx`, `ConfirmModal.tsx`)**

Ensure `AppState` holds `Mutex<ProcessMonitor>`, `Mutex<ProcessController>`, `Mutex<LocalStore>`, `Arc<AtomicBool>` scan cancellation tokens, and `PlatformBundle`. On window close request, query `frozen_pids`: if non-empty, emit `"krait://confirm-exit-frozen"` so UI presents the 1-click **"Unfreeze all & quit"** modal; otherwise exit cleanly immediately.

- [ ] **Step 4: Run Rust and frontend tests**

Run: `cargo test --manifest-path app/src-tauri/Cargo.toml; npm --prefix app test -- --run`
Expected: PASS

- [ ] **Step 5: Commit**

```powershell
git add Cargo.toml Cargo.lock app
git commit -m "feat(app): initialize Tauri 2 shell, hardened capabilities, IPC commands, and 4-language React frame"
```

---

### Task 8: Overview & Storage/Cleanup UI (Safe Caches, Disk Map, Stale/Large Files, Duplicates)

**Files:**
- Create: `app/src/components/{StatusBanner.tsx, DiskMap.tsx, SelectionBar.tsx, CleanupSummaryCard.tsx}`
- Create: `app/src/pages/{OverviewPage.tsx, StoragePage.tsx}`
- Modify: `app/src/App.tsx` (wire `OverviewPage` and `StoragePage`)
- Create: `app/src/__tests__/storage_and_overview.test.tsx`

**Interfaces:**
- Consumes: `app/src/api/tauri.ts`, `app/src/types/krait.ts`, `ConfirmModal.tsx`, `locales/*/common.json`
- Produces:
  - `OverviewPage`: calm traffic-light `StatusBanner`, 4 metric cards, 1-click **"Quick Health Check"** chaining read-only previews.
  - `StoragePage` with 3 sub-tabs:
    1. **Safe Caches:** preview-first list, "Safe to clean" badge, auto-hidden dev caches, explicit Docker prune checkbox (shown only if returned by backend), direct cleanup + `CleanupSummaryCard`.
    2. **Stale & Large Files:** root picker, interactive proportional `DiskMap` with click-to-drill-down, `mtime` category filters (Old Installers, Large Untouched, Abandoned Builds), **zero pre-selected items**, per-item checkboxes + Reveal + Exclude, sticky `SelectionBar` (`Выбрано: N • X ГБ`, primary **"Move to Trash"**, secondary **"Delete Permanently"** opening irreversible `ConfirmModal`), and post-action `CleanupSummaryCard`.
    3. **Duplicates:** grouped identical files, "Keep oldest" / "Keep newest" helpers strictly enforcing `>= 1` copy remains unchecked per group, same `SelectionBar` + `CleanupSummaryCard`.

- [ ] **Step 1: Write failing UI tests in `app/src/__tests__/storage_and_overview.test.tsx`**

Assert:
- `test_stale_files_nothing_preselected_and_sticky_bar_updates_live`: renders 3 stale items; asserts 0 checked initially, action buttons disabled; checking 2 items displays exact count & summed byte size in `SelectionBar`.
- `test_delete_permanently_requires_irreversible_confirmation_and_shows_summary`: clicking **"Delete Permanently"** opens `ConfirmModal` with count + total size and does NOT call `execute_user_file_cleanup` until confirmed; after confirming, `CleanupSummaryCard` displays removed count, freed bytes, and skipped count.
- `test_duplicates_enforces_at_least_one_copy_kept`: clicking "Keep oldest" leaves 1 copy unchecked; manually trying to check the last remaining copy in a group is blocked/warned so user cannot accidentally wipe all copies in one click.
- `test_safe_caches_hides_empty_dev_caches_and_isolates_docker_checkbox`: verifies dev caches are hidden when backend omits them, and Docker prune flag is `false` unless explicitly checked.

- [ ] **Step 2: Run Vitest to verify tests fail**

Run: `npm --prefix app test -- --run src/__tests__/storage_and_overview.test.tsx`
Expected: FAIL

- [ ] **Step 3: Implement `StatusBanner.tsx`, `DiskMap.tsx`, `SelectionBar.tsx`, `CleanupSummaryCard.tsx`, `OverviewPage.tsx`, and `StoragePage.tsx`**

Keep visual design calm, readable, high-contrast, light/dark themed, zero scareware wording or aggressive reds.

- [ ] **Step 4: Run Vitest and TypeScript typecheck**

Run: `npm --prefix app test -- --run; npm --prefix app run build`
Expected: PASS

- [ ] **Step 5: Commit**

```powershell
git add app/src
git commit -m "feat(ui): implement Overview, Safe Caches, Disk Map, Stale/Large Files, and Duplicates screens"
```

---

### Task 9: Processes, Startup, Hardware/Power & Settings UI

**Files:**
- Create: `app/src/pages/{ProcessesPage.tsx, StartupPage.tsx, HardwarePage.tsx, SettingsPage.tsx}`
- Modify: `app/src/App.tsx` (wire remaining 4 pages + `"krait://confirm-exit-frozen"` modal handler)
- Create: `app/src/__tests__/processes_startup_hardware.test.tsx`

**Interfaces:**
- Consumes: `app/src/api/tauri.ts`, `app/src/types/krait.ts`, `@tanstack/react-table`, `@tanstack/react-virtual`, `ConfirmModal.tsx`
- Produces:
  - `ProcessesPage`: app-grouped default + virtualized flat process table toggle, polling every 2s only while mounted/active, Resource Hog pills, Freeze/Unfreeze + **"Unfreeze All"** safety button, Eco-Throttle/Restore, Reveal, Terminate (with confirmation; disabled for protected OS processes).
  - `StartupPage`: unified startup list showing Path Origin badge, declared publisher explicitly marked as **unverified metadata** (never "Verified Signature"), estimated impact badge, collapsible command line, and reversible toggle (triggering `krait-elevate` with clear tooltip for system-wide entries).
  - `HardwarePage`: drive list + explicit **"Inspect Detailed S.M.A.R.T."** button (invokes `krait-elevate` when `smart_requires_elevation` is true), heavy disk writers list, battery card (calmly hidden or "Desktop / No battery detected" when `battery == null`), and sleep blockers list (with refresh/elevate action on Windows).
  - `SettingsPage`: live 4-language switcher, Light/Dark/System theme, exclusions list (add/remove), scan thresholds, macOS Full Disk Access status panel (macOS only), and transparent "Local Data & Clean Uninstall Info" card (`0` background services, `0` telemetry).

- [ ] **Step 1: Write failing UI tests in `app/src/__tests__/processes_startup_hardware.test.tsx`**

Assert:
- `test_processes_grouping_toggle_and_frozen_exit_modal`: defaults to app-grouped view, toggles to flat table, clicking Freeze updates frozen badge, and triggering `"krait://confirm-exit-frozen"` shows the **"Unfreeze all & quit"** modal calling `unfreeze_all_processes`.
- `test_startup_never_displays_verified_signature_in_wave1`: renders Startup entries and asserts unverified metadata label + Path Origin badge are displayed, and no "Verified" signature badge appears.
- `test_hardware_handles_desktop_no_battery_and_smart_elevation_prompt`: renders cleanly when `battery: null` and `smart_requires_elevation: true`, showing the explicit **"Inspect Detailed S.M.A.R.T."** button.
- `test_settings_persists_exclusions_and_switches_language`: switching language updates visible labels immediately; adding/removing an exclusion invokes `add_exclusion` / `remove_exclusion`.

- [ ] **Step 2: Run Vitest to verify tests fail**

Run: `npm --prefix app test -- --run src/__tests__/processes_startup_hardware.test.tsx`
Expected: FAIL

- [ ] **Step 3: Implement `ProcessesPage.tsx`, `StartupPage.tsx`, `HardwarePage.tsx`, `SettingsPage.tsx`, and wire into `App.tsx`**

Ensure polling timers clean up immediately on unmount/tab switch so inactive tabs use `0%` CPU.

- [ ] **Step 4: Run Vitest and production build**

Run: `npm --prefix app test -- --run; npm --prefix app run build`
Expected: PASS

- [ ] **Step 5: Commit**

```powershell
git add app/src
git commit -m "feat(ui): implement Processes, Startup, Hardware/Power, Settings, and frozen-exit guard"
```

---

### Task 10: Public-Repo 3-OS CI, Preview Release Pipeline & End-to-End Wave 1 Verification

**Files:**
- Modify: `.github/workflows/ci.yml`
- Create: `.github/workflows/release.yml`
- Modify: `.grace/` (update verification status and module graph to match implemented Wave 1 modules)

**Interfaces:**
- Consumes: entire Rust workspace, `app/`, `locales/`, `.grace/`
- Produces:
  - `.github/workflows/ci.yml`: `repo-hygiene` (docs + locale 4-way key parity + GRACE structure checks), `rust-matrix` (`ubuntu-latest`, `windows-latest`, `macos-latest` running `cargo fmt`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`), and `frontend` (`npm ci`, `tsc --noEmit`, `npm test -- --run`, `npm run build`).
  - `.github/workflows/release.yml`: triggered strictly on `v*` tags and `workflow_dispatch`, building target-triple `krait-elevate` sidecar + unsigned (Windows/Linux) and ad-hoc signed (macOS) Tauri 2 preview installers across `ubuntu-latest`, `windows-latest`, and `macos-latest`.

- [ ] **Step 1: Update `.github/workflows/ci.yml` and create `.github/workflows/release.yml`**

Configure `Swatinem/rust-cache@v2`, `actions/setup-node@v4` npm caching, Linux GTK/WebKit system deps (`libwebkit2gtk-4.1-dev`, `libappindicator3-dev`, `librsvg2-dev`, `patchelf`) for Tauri builds on Ubuntu, and sidecar target-triple naming (`krait-elevate-<target-triple>[.exe]`). In `repo-hygiene`, validate required docs, 4-way `locales/*/common.json` key parity (via Python/Node one-liner), and `.grace/` XML well-formedness without assuming `grace` CLI is preinstalled on GitHub runners (while local verification runs full `grace lint`).

- [ ] **Step 2: Synchronize `.grace/` artifacts with implemented Wave 1 crates & `app/`**

Update `.grace/` module entries and verification scenarios so `grace lint` and `grace status` pass cleanly with zero drift.

- [ ] **Step 3: Run full mandatory local verification suite on Windows**

Run:
```powershell
grace lint
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
npm --prefix app test -- --run
npm --prefix app run build
```
Expected: Every command exits 0 with zero warnings or failures.

- [ ] **Step 4: Build `krait-elevate` sidecar and smoke-verify local Tauri debug build on Windows**

Build `krait-elevate` into `app/src-tauri/binaries/krait-elevate-x86_64-pc-windows-msvc.exe` (gitignored build artifact) and run `cargo check --manifest-path app/src-tauri/Cargo.toml` + `cargo test --manifest-path app/src-tauri/Cargo.toml`.
Expected: PASS

- [ ] **Step 5: Commit**

```powershell
git add .github/workflows/ci.yml .github/workflows/release.yml .grace
git commit -m "chore(ci): configure 3-OS public CI, preview release pipeline, and finalize Wave 1 governance"
```
