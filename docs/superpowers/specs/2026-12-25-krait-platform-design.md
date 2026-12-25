# Krait Platform Design — Everyday-User Anti-Malware, Storage Hygiene & Honest PC Optimizer

> **Date:** 2026-12-25  
> **Status:** Ready for User Approval (builder check completed)  
> **Scope:** Full platform product direction & 3-wave roadmap, with detailed specification for **Wave 1** (Desktop App Shell, Storage/Stale-File/Duplicate Cleaner, Live Process & Startup Manager, On-Demand Elevation Helper, Hardware/Power Health, Full Windows/macOS/Linux Parity, and Public-Repo CI/Release Workflows).

---

## 1. Intent & Why

Everyday Windows, macOS, and Linux users want a single calm, trustworthy tool to keep their computer clean, fast, and safe — catching suspicious processes and malware, clearing real disk clutter (caches, old forgotten files, duplicates), and seeing what slows down their machine.

Existing mainstream tools fail these users in two infuriating ways:
1. **Paywalls & Scareware:** They scan the PC, display alarming fake counts ("947 registry problems!"), and lock basic cleanup or protection behind subscriptions.
2. **Acting Like Malware Themselves:** They install heavy always-on background services, spam popups, hog CPU/RAM, bundle junk, and resist being turned off or cleanly uninstalled.

**Krait** solves this by pairing the Rust + Tauri 2 local-first architecture in [ARCHITECTURE.md](../../../ARCHITECTURE.md) with an everyday-user-first desktop experience: **100% open-source and unlocked, zero telemetry, zero background footprint by default, plain human explanations (with optional technical drill-down), and reversible/safe operations.**

---

## 2. Goals, Non-Goals & Anti-Goals

### Goals
1. **Calm, Plain-Language Desktop Experience:** Lead with clear human status ("All good" / "Items to review") and plain-language explanations. Keep deep technical indicators (YARA rule names, SHA-256, entropy, command lines) inside an expandable "Technical details" section so Krait stays 100% explainable without intimidating everyday users.
2. **Complete Everyday PC Care Across 3 Waves:**
   - **Storage Hygiene:** Safe allowlisted OS/browser caches (plus auto-detected developer caches shown only if present), stale & large file discovery, visual disk usage map, exact duplicate finder, and clean app-leftover uninstaller.
   - **Process, Startup & Hardware Control:** Understandable live process monitor, non-destructive Freeze/Unfreeze and Eco-Throttle, cross-platform startup manager (resource impact + transparent origin/trust status), SSD S.M.A.R.T. health, heavy disk-writer detection, and battery/sleep-blocker inspection.
   - **Local-First Antivirus & Stealth Protection:** 6-layer file & RAM scanner (SHA-256, YARA-X, static PE/ELF/Mach-O heuristics, script analysis, OS signature trust guard), encrypted ChaCha20-Poly1305 quarantine, Download & USB Guard, and an *optional* lightweight background guard (`kraitd`) for 24h performance timeline, Idle-Trap anti-miner detection, NetWatch/network tampering audit, and Privacy/Clipper Guard.
3. **Zero-Background-By-Default:** Closing the app exits completely (`0%` CPU/RAM). Admin-level actions in Wave 1 use a one-shot on-demand helper that exits immediately after completing its action. The continuous background guard (`kraitd`, Wave 3) is strictly opt-in and can be paused, disabled, or fully uninstalled leaving zero services or files behind.
4. **Full 3-OS & 4-Language Native Support (`en`, `ru`, `es`, `zh-CN`):** First-class native parity across **Windows 10/11**, **macOS 13+** (including IOKit & TCC/Full Disk Access UX), and **Linux** (x86_64/ARM64), with structured i18n keys from day 1.
5. **Fast Public-Repo CI + Tag-Based Releases:** Public open-source repository runs full 3-OS compile/lint/test checks on every `push`/`PR` (zero minute cost on GitHub standard runners) while keeping heavy Tauri installer bundling on `v*` release tags and manual triggers.

### Non-Goals
* **No kernel drivers or Apple Endpoint Security system extensions:** Krait stays in user space (with an on-demand helper in Wave 1 and an optional elevated daemon in Wave 3) to complement — not replace — built-in OS defenses (Windows Defender, macOS XProtect).
* **No registry cleaners or fake "RAM boosters":** Every optimization and cleanup must be real, measurable, and honest.
* **No automatic silent deletion of user files:** User-owned files (stale files, duplicates, downloads) always require explicit review and move to the OS Trash/Recycle Bin by default.
* **No mandatory cloud accounts or telemetry:** Zero host data leaves the device by default; cloud hash lookups (Wave 2) remain strictly opt-in and hash-only.
* **No paid code-signing certificates in Wave 1:** Wave 1 produces unsigned (Windows/Linux) and ad-hoc signed (macOS) preview installers until signing certificates are acquired later.

### Anti-Goals (Failure even if technically working)
* Any locked/disabled "Pro" feature, upsell banner, or scareware wording.
* Unwanted background persistence, popup spam, tray traps (refusing to quit), or dirty uninstallation leaving stray services/tasks/files.
* Unrecoverable data loss from cleanup (e.g., hard-deleting active user documents or OS system directories).
* Dishonest badges (e.g., claiming a binary is "Verified/Signed" without real cryptographic trust validation).
* Technical jargon dumped directly on the main dashboard without human explanation.

---

## 3. Constraints

1. **Core Invariants (`AGENTS.md` / `ARCHITECTURE.md`):**
   - Local-first & zero telemetry by default.
   - Explainable security (`0..=100` threat score + structured localized `Evidence` items in Wave 2+).
   - Strict privilege separation: Desktop UI (`app/`) **always** runs unprivileged; Wave 1 privileged actions run inside a minimal, strictly schema-validated one-shot helper (`krait-elevate`), and Wave 3 continuous privileged monitoring runs inside `kraitd` over ACL-protected local IPC (`krait-ipc`). Never run WebView as root/SYSTEM.
   - Never commit live malware binaries; all tests use synthetic benign fixtures.
2. **Governance & Workflow (`AGENTS.md` — *Our Call*):**
   - Bootstrap **GRACE 4** (`.grace/`) via `grace-init` at the start of Wave 1 to maintain cross-crate module contracts (`krait-common`, `krait-platform`, `krait-remediation`, `krait-telemetry`, `krait-elevate`, `krait-cli`, `app/src-tauri`), knowledge graph, and verification entries, paired with Superpowers TDD for task-level implementation. Wire `.grace` validation into `ci.yml`.
3. **Rust & Safety Standards:**
   - Rust Edition 2024 workspace; Tauri 2 + React + TypeScript + Vite + Tailwind CSS + `@tanstack/react-table` + `@tanstack/react-virtual` + `react-i18next`.
   - Zero `.unwrap()` / `.expect()` / unchecked indexing on untrusted data (files, headers, archives, IPC, CLI output, helper JSON stdin/stdout). Use `thiserror` in libraries and `anyhow` only in binaries.
   - Isolate OS-specific `unsafe` FFI (WinAPI, macOS IOKit/Objective-C/libproc, Linux syscalls) inside `crates/krait-platform` behind safe unit-tested traits with `#[cfg(target_os = "...")]` and `// SAFETY:` comments.
   - Strict parser/walker bounds (max depth, symlink loop protection, hardlink deduplication, cancellation tokens, anti-zip-bomb limits in Wave 2).
4. **Filesystem & OS Realities:**
   - Modern OSes frequently disable or defer `atime` (`relatime`/`noatime`/NTFS `DisableLastAccess`) to protect SSDs. Stale-file discovery MUST rely on `mtime` + smart heuristics/categories (old installers in Downloads, inactive build directories, large old archives), never pretending `atime` is universally accurate.
   - On macOS 13+, accessing protected locations (e.g., Safari caches in `~/Library/Containers/com.apple.Safari`, Trash, certain Library dirs) is gated by TCC **Full Disk Access**. Wave 1 must detect TCC denial cleanly and provide a calm, guided one-click button to open System Settings → Privacy & Security → Full Disk Access, never failing silently.
5. **Packaging Identity (Decided):**
   - Canonical reverse-DNS bundle identifier in `tauri.conf.json`: **`io.github.krl76.krait`**.
   - Wave 1 release bundles are **unsigned preview installers** (Windows `.msi`/`.exe`, Linux `.AppImage`/`.deb`, macOS ad-hoc signed `.dmg`).
6. **Multilingual Requirement:**
   - Every user-facing string must have entries in all 4 locales (`en`, `ru`, `es`, `zh-CN`). Core crates emit structured i18n keys + typed parameters (`krait-common`), never hardcoded English prose.

---

## 4. Approaches Considered & Selected

| Approach | Summary | Trade-offs | Decision |
| :--- | :--- | :--- | :--- |
| **1. Desktop App First, Vertical Waves, Zero-Background-By-Default** | Build Rust workspace + Tauri 2 UI together from day 1 in 3 vertical waves (1: Hygiene/Disk/Processes/Startup/Hardware + One-Shot Helper → 2: Antivirus/Quarantine/Download-USB Guard → 3: Optional `kraitd`/Idle-Trap/24h Timeline/NetWatch/Privacy/Uninstaller). On-demand by default (`0%` in background); background daemon is an opt-in switch. | Slightly more initial scaffolding (Rust + Tauri + React + one-shot helper together); Idle-Trap arrives in Wave 3. Directly validates everyday-user UX early and guarantees non-intrusive behavior from day 1. | **Selected** |
| **2. Core Engine & CLI First, UI Last** *(original `ARCHITECTURE.md` order)* | Build headless Rust AV engine, process hunter, and daemon first; add Tauri UI only at Stage 4. | Easier isolated Rust testing early, but months with no desktop app and high risk of engineering-centric models/wording that feel wrong for everyday users. | Rejected |
| **3. Privileged Daemon `kraitd` First** | Start with persistent OS services (Windows Service / `launchd` / `systemd`), ACL IPC, and Idle-Trap first; add storage/hygiene later. | Delivers anti-miner telemetry earliest, but highest cross-OS setup complexity and risks making the app feel heavy/intrusive from the start. | Rejected |

---

## 5. System Architecture & 3-Wave Roadmap

### 5.1 Runtime Modes & Privilege Separation
* **On-Demand Mode (Default in Wave 1 & Wave 2, always available in Wave 3):**
  - `app/` (Tauri 2 unprivileged process) invokes local Rust crates directly via typed Tauri IPC commands.
  - Zero persistent background processes. Closing the main window cleanly terminates Krait (`0%` CPU/RAM).
  - **One-Shot Elevation Helper (`krait-elevate`, Wave 1+):** When — and *only* when — the user explicitly triggers an action that requires administrator rights (querying raw S.M.A.R.T. attributes, reading Windows `powercfg /requests` sleep blockers, toggling machine-wide startup entries like `HKLM\...\Run` / `/Library/LaunchDaemons` / `/etc/xdg/autostart`, or throttling/terminating an elevated non-OS process), Krait spawns `krait-elevate` via the native OS elevation prompt (`ShellExecuteExW("runas")` UAC on Windows, native Authorization / `osascript` admin prompt on macOS, `pkexec` on Linux).
    - **Security contract for `krait-elevate`:** Accepts a strictly typed, allowlisted enum of atomic commands (no arbitrary shell execution, no arbitrary path deletion), validates every target against protected OS denylists, writes structured JSON result over a dedicated temp-file/pipe with strict owner-only ACLs (0600 / current-user SID), and **exits immediately** (`0%` background footprint).
* **Optional Background Guard Mode (Wave 3):**
  - Explicitly enabled by the user in Settings ("Background Guard").
  - Installs/starts `kraitd` (Windows Service / `launchd` / `systemd`) communicating with `app/` and `krait-cli` over ACL-protected local IPC (`krait-ipc`, framed JSON-RPC 2.0 over Unix Domain Socket `0600` or Windows Named Pipe with SDDL ACL). Once `kraitd` is active, privileged actions route through `kraitd` without repeated elevation prompts.
  - Toggling it off stops and disables the service; uninstalling Krait removes it completely with zero residual tasks/files.

### 5.2 Workspace Layout

```text
krait/
├── Cargo.toml                  # Rust Edition 2024 workspace
├── .grace/                     # GRACE 4 architecture, module contracts, graph & verification
├── locales/                    # Shared i18n JSON bundles (en, ru, es, zh-CN)
├── rules/                      # Wave 2+: YARA-X & heuristic rule packs
├── crates/
│   ├── krait-common/           # Wave 1+: Shared DTOs, i18n keys, error types, safety policies,
│   │                           #          elevation command schema
│   ├── krait-platform/         # Wave 1+: OS traits + full windows/macos/linux adapters
│   │                           #          (isolated unsafe FFI: WinAPI, macOS IOKit/TCC/libproc, Linux)
│   ├── krait-remediation/      # Wave 1+: Safe cache cleaner, stale/large/dup disk analyzer,
│   │                           #          startup auditor, process freeze/throttle
│   │                           # Wave 2-3: Atomic remediation, clean uninstaller leftovers
│   ├── krait-telemetry/        # Wave 1: Live process/CPU/RAM/disk-write snapshots, S.M.A.R.T.,
│   │                           #         battery/sleep blockers
│   │                           # Wave 3: 24h ring buffer, Idle-Trap, GPU, NetWatch, Privacy/Clipper
│   ├── krait-elevate/          # Wave 1+: Minimal one-shot privileged action helper (bundled sidecar)
│   ├── krait-engine/           # Wave 2: 6-layer AV scanner, ChaCha20-Poly1305 quarantine,
│   │                           #         Ed25519 signed DB updater, Download & USB Guard
│   ├── krait-ipc/              # Wave 3: ACL-protected JSON-RPC 2.0 over UDS / Named Pipe
│   ├── kraitd/                 # Wave 3: Optional privileged background daemon
│   └── krait-cli/              # Wave 1+: Thin CLI mirroring active waves (Wave 2+: Chameleon Rescue)
└── app/                        # Wave 1+: Tauri 2 + React + TS + Vite + Tailwind + TanStack + i18next
    ├── src-tauri/              # Tauri 2 Rust bridge, hardened capabilities, sidecar wiring, commands
    └── src/                    # Calm everyday-user UI (bundle ID: io.github.krl76.krait)
```

### 5.3 Alignment with Existing Docs
As part of Wave 1 foundation, [ARCHITECTURE.md](../../../ARCHITECTURE.md) and the 4 localized `README*.md` files will be updated so the repository's canonical documentation matches:
1. The everyday-user UX focus, zero-background-by-default model, and Wave 1 on-demand `krait-elevate` helper.
2. The added modules (Stale/Large/Duplicate file hunter + Disk map, Clean Uninstaller, Download/USB Guard, Privacy/Clipper Guard, Network/Proxy/DNS/CA audit, 24h Performance Timeline, SSD S.M.A.R.T. & Battery/Sleep blockers).
3. The 3-wave vertical delivery order and public-repo CI/release workflow split.

---

## 6. Wave 1 Detailed Design (Implementation Target for First Plan)

Wave 1 delivers a **complete, genuinely useful, cross-platform PC Care & Hygiene desktop app** across Windows 10/11, macOS 13+, and Linux (plus matching CLI commands) with zero paywalls, zero background residue, and clean architectural seams ready for Wave 2 (Antivirus) and Wave 3 (Background Guard).

### 6.1 Navigation & Screens (`app/`)

Simple left sidebar with 6 working sections (no fake locked "Pro" tabs; Wave 2/3 sections are added when implemented):
1. **Overview (`Обзор`)** — Calm health summary:
   - Status banner (calm green/amber states, never scareware red unless a genuine critical issue is found such as failing S.M.A.R.T. disk or critically low disk space `<5%`).
   - Summary cards: Reclaimable Cache & Clutter, Current CPU/RAM Load, Active Startup Items, Disk & Battery Health.
   - Single primary button: **"Quick Health Check"** — runs a fast unprivileged read-only scan of allowlisted caches, current resource hogs, startup impact, and basic hardware/battery status, then presents actionable links.
   - On macOS 13+: If Full Disk Access is not yet granted, displays a calm, dismissible info card explaining which macOS checks benefit from Full Disk Access (e.g., Safari cache, full disk analysis) with a one-click button opening System Settings → Privacy & Security → Full Disk Access.
2. **Storage & Cleanup (`Очистка и диск`)** — Three sub-tabs:
   - **Safe Caches (`Безопасный кэш`):**
     - Strictly allowlisted, OS-appropriate regenerable cache targets only:
       - OS temp directories & crash dumps (user-writable safe locations).
       - Browser caches (Chrome, Edge, Brave, Firefox, and Safari on macOS when Full Disk Access is granted — cache folders only; **never** cookies, passwords, bookmarks, history, or active profile DBs).
       - App/package caches (OS-specific safe cache paths).
       - **Auto-detected Dev Caches** (`cargo` cache, `npm`/`pnpm`/`yarn`, `pip`, `Gradle`, `brew`, `Xcode DerivedData`, `Docker build cache`): **hidden by default unless actually detected with non-trivial size (>10 MB)** so ordinary users never see confusing developer terms.
     - Always runs **preview / dry-run first**: shows category, description, file count, reclaimable size, expandable path list, and a "Safe to clean" badge.
     - **Deletion Semantics for Safe Caches *(Our Call)*:** Safe Caches default to **direct permanent deletion** so cleaning tens of thousands of tiny browser/package cache files is fast, actually frees disk space immediately, and does not flood the user's Recycle Bin/Trash. `Docker build cache` (if Docker CLI is installed and cache >10 MB) is invoked strictly as `docker builder prune --force` behind an explicit separate checkbox labeled "Permanent prune via Docker". Locked/in-use files are skipped gracefully and reported cleanly.
   - **Stale & Large Files (`Старые и крупные файлы`):**
     - User picks target roots (defaults to User Home / Downloads / Desktop / Documents, or any custom folder/drive; OS system folders like `C:\Windows`, `C:\Program Files`, `/System`, `/usr`, `/bin`, `/etc` are hard-blocked from cleanup actions).
     - Parallel directory walk (`jwalk`) with cancellation, progress streaming via Tauri events, symlink-loop protection, and bounded memory.
     - **Interactive Disk Space Map:** Folder drill-down list + proportional visual bar/treemap showing what consumes disk space.
     - **Smart Stale Categories** (using `mtime`, never assuming `atime` works):
       - *Old Installers & Archives* (`.exe`, `.msi`, `.msix`, `.dmg`, `.pkg`, `.deb`, `.rpm`, `.AppImage`, `.iso`, `.zip`/`.7z`/`.rar` in `Downloads` older than configurable threshold, default 30 days).
       - *Large Untouched Files* (`>= 100 MB` default, configurable, `mtime` older than 30/90/180/365 days).
       - *Abandoned Build/Temp Folders* (`node_modules`, `target`, `.venv`, `dist`, `build` whose parent project has no modified source files in >60 days — shown only if found).
     - Clearly labeled **"Review before removing"**; **nothing is pre-selected automatically** — the user explicitly checks the exact files/folders they want to remove, with "Reveal in File Manager" and "Add to Exclusions" on each item.
     - **Sticky selection bar & post-action stats:** Shows live selection summary (selected item count + total size) with two explicit actions: primary **"Move to Trash"** and secondary **"Delete Permanently"** (guarded by a confirmation dialog showing exact count & total size and warning that deletion is irreversible). After execution, displays a clear **Cleanup Summary** card (files processed, exact space freed or moved to Trash, skipped/locked count).
   - **Duplicates (`Дубликаты`):**
     - 3-stage exact duplicate detector over user-selected roots (defaults to Downloads/Documents/Pictures, excluding OS/app internals):
       1. Group files by exact byte size (skip files below configurable minimum, default `1 MB`, and skip hardlinks/same inode/file-ID so linked files are never misidentified as duplicates).
       2. Compute fast partial hash (first 4 KiB + middle 4 KiB + last 4 KiB) for same-size groups.
       3. Compute full cryptographic hash (BLAKE3 or SHA-256) only for partial-hash collisions.
     - UI groups identical files, shows total recoverable space, offers smart selection helper ("Keep oldest" / "Keep newest" / manual checkboxes — always enforcing that **at least 1 copy remains unchecked** by default), and uses the same sticky selection bar with live stats, primary **"Move to Trash"**, secondary **"Delete Permanently"** (with confirmation), and post-action **Cleanup Summary**.
   - **Deletion Safety Contract for User-Owned Files (Stale, Large & Duplicates):**
     - **Explicit user selection required:** User chooses exact items and clicks an explicit action button; nothing in Stale/Large Files is auto-checked.
     - **Two clear actions:** Primary **"Move to Trash"** (OS native Trash / Recycle Bin via `trash` crate / platform API) and secondary **"Delete Permanently"** (always behind an explicit confirmation dialog showing exact count + total size and an irreversible warning).
     - **Post-cleanup statistics:** Always shows a clear result summary (items removed/trashed, space freed immediately vs. currently held in Trash, skipped items) and writes an entry to local cleanup history.
     - **Hard-protected paths:** Built-in denylist prevents cleaning OS roots, boot partitions, Krait's own config/vault, and sensitive credential dirs (`.ssh`, `.gnupg`, browser profile roots).
3. **Processes & Speed (`Процессы и скорость`)**:
   - Live process list powered by `krait-telemetry` + `krait-platform` (polled every ~2s only while screen is active; paused when inactive).
   - Default view groups child processes by application (e.g., browser tabs grouped under Chrome/Edge/Safari) with a one-click toggle to flat/detailed process list (`@tanstack/react-table` + `@tanstack/react-virtual`).
   - Plain-language badges for **Resource Hogs**: sustained high CPU, high RAM growth/usage, or heavy disk writes (MB/s & session total written).
   - Non-destructive controls per process/app:
     - **Freeze / Unfreeze:** Suspend (`NtSuspendProcess` on Windows, `SIGSTOP`/`SIGCONT` on macOS/Linux) with a visible "Frozen" pill and an always-available **"Unfreeze All"** safety button (warns clearly before app exit if any processes remain frozen, with a 1-click "Unfreeze all & quit" default so apps aren't left mysteriously frozen).
     - **Eco-Throttle:** Lower CPU/IO priority (`EcoQoS` / BelowNormal on Windows, `taskpolicy` on macOS, `nice` / `ionice` on Linux) + reversible "Restore Normal".
     - **Reveal Binary Location** and **Terminate** (with confirmation; protected critical OS processes such as `System`, `csrss.exe`, `lsass.exe`, `launchd`, `WindowServer`, `PID 1` cannot be frozen or killed).
     - Acting on an elevated non-OS user/app process invokes `krait-elevate` on explicit confirmation.
4. **Startup (`Автозагрузка`)**:
   - Full cross-platform unified startup auditor:
     - **Windows:** HKCU/HKLM `Run` & `RunOnce`, User/Common Startup folders, Scheduled Tasks (`StartupApproved` for reversible disable; `HKLM`/admin tasks toggled via `krait-elevate` on click).
     - **macOS 13+:** `~/Library/LaunchAgents`, `/Library/LaunchAgents`, `/Library/LaunchDaemons`, and macOS 13+ Background Task Management / Login Items (`sfltool dumpbtm` / `SMAppService` status; system-wide daemons toggled via `krait-elevate` on click).
     - **Linux:** `~/.config/autostart/*.desktop`, `/etc/xdg/autostart`, user & system `systemd` enabled units/timers (system units toggled via `krait-elevate` on click).
   - **Origin & Publisher Metadata *(Our Call)*:** Displays app name, **Path Origin** badge (e.g., "Standard Program Folder" vs. "User Temp / Downloads — review"), declared publisher/bundle metadata (**explicitly labeled as unverified metadata** — Wave 1 never displays a "Cryptographically Verified" badge; true OS signature verification via `WinVerifyTrust`/`SecStaticCodeCheckValidity`/`dpkg`/`rpm` arrives in Wave 2), command/path (collapsible), and estimated **Startup Impact** (clearly labeled as an estimate).
   - **Reversible Disable/Enable:** Disabling a startup entry uses native OS disable mechanisms where supported (Windows `StartupApproved`, `launchctl bootout`/`disable`, `Hidden=true` in XDG `.desktop`, `systemctl disable`) AND records its original state in Krait's local SQLite store so every toggle is 100% reversible.
5. **Hardware & Power (`Здоровье ПК`)**:
   - **Storage Health (S.M.A.R.T.):**
     - Unprivileged default view shows drive model, capacity, free space, mount/volume info, and basic OS health.
     - Explicit **"Inspect Detailed S.M.A.R.T."** action invokes `krait-elevate` on Windows/Linux (or queries macOS IOKit NVMe/SMART user client directly / via helper where needed) to read temperature, wear/percentage used, media errors, and power-on hours — displaying real metrics with zero fake estimates.
   - **Heavy Disk Writers:** Highlights top processes currently writing heavily to SSD/HDD.
   - **Battery & Sleep Blockers:**
     - Battery health, design vs. full-charge capacity, cycle count, and charging state across Windows (WinAPI/WMI), macOS 13+ (IOKit `AppleSmartBattery`), and Linux (`/sys/class/power_supply`).
     - Active sleep/display wake blockers: Windows (`powercfg /requests` via `krait-elevate` when clicking refresh, cached in session), macOS (`pmset -g assertions`, works unprivileged), Linux (`systemd-inhibit --list` / D-Bus, works unprivileged).
6. **Settings (`Настройки`)**:
   - Language selector (`English`, `Русский`, `Español`, `简体中文`) with instant live switch.
   - Theme (`System` / `Light` / `Dark`).
   - Exclusions list (paths/folders excluded from stale/duplicate/cache scans).
   - Scan defaults (stale age threshold, large file threshold, duplicate min size).
   - macOS Permissions status panel (Full Disk Access status + quick link to System Settings, shown on macOS only).
   - Explicit "About & Uninstall Info" showing where Krait stores its local data (`0` cloud telemetry, single local folder, zero background services installed in Wave 1).

### 6.2 Wave 1 CLI (`krait-cli`)
Thin wrapper sharing the exact same Rust crates (with `--json` output and 4-language output):
- `krait clean --preview` / `krait clean --apply` (safe caches, dry-run by default)
- `krait disk --stale` / `krait disk --duplicates`
- `krait processes` (live snapshot with resource-hog flags)
- `krait startup list`
- `krait health` (disk + S.M.A.R.T. + battery + sleep blockers)

### 6.3 Local Storage & Persistence (Wave 1)
- Single user-local app data directory (`%LOCALAPPDATA%\Krait`, `~/Library/Application Support/Krait`, `~/.local/share/krait`).
- Local SQLite (WAL mode) storing: user settings, path exclusions, startup-item undo metadata, and cleanup history log (what was cleaned/moved to Trash and when).
- Zero external network calls in Wave 1.

### 6.4 Public-Repo CI & Release Workflows (Wave 1)
1. **`.github/workflows/ci.yml` (on `push` to `main` & `pull_request`):**
   - `repo-hygiene` (`ubuntu-latest`): verify required docs, `.grace` contract/lint integrity, and synchronized keys across all 4 locale files (`en`, `ru`, `es`, `zh-CN`).
   - `rust-matrix` (`ubuntu-latest`, `windows-latest`, `macos-latest`): `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` (cached via `Swatinem/rust-cache`).
   - `frontend` (`ubuntu-latest`): `npm ci`, TypeScript typecheck, unit tests, production Vite build (cached via `actions/setup-node`).
2. **`.github/workflows/release.yml` (on `v*` tags or manual `workflow_dispatch` only):**
   - Cross-platform matrix (`ubuntu-latest`, `windows-latest`, `macos-latest`) building `krait-elevate` sidecar + full Tauri 2 unsigned / macOS ad-hoc signed preview installers (`.msi`/`.exe`, `.dmg`, `.AppImage`/`.deb`) and uploading release artifacts.
3. **Local Testing:**
   - Windows local dev & live GUI testing on developer Windows machine; macOS 13+ live GUI/IOKit/TCC testing on developer Mac; Linux testing via CI + WSL2/VM.

---

## 7. Wave 2 & Wave 3 Boundaries (Out of Scope for Wave 1, Contracts Reserved)

* **Wave 2 (Antivirus & Threat Protection):**
  - Adds `crates/krait-engine`: 6-layer pipeline (SHA-256 Bloom + `redb`, compiled YARA-X rules, `goblin` PE/ELF/Mach-O heuristics, script/cmdline analyzer, real OS cryptographic signature verification via `WinVerifyTrust`/`SecStaticCodeCheckValidity`/package DBs — upgrading Wave 1 Startup's unverified metadata to true cryptographic trust badges).
  - Adds ChaCha20-Poly1305 encrypted quarantine vault + Ed25519 signed DB updater.
  - Adds on-demand Process & RAM YARA-X scan (using `krait-elevate` when needed), Download & USB Guard, and human-friendly **Security & Threats** UI screen (with expandable technical evidence).
* **Wave 3 (Optional Background Guard `kraitd` & Advanced Protection):**
  - Adds `crates/krait-ipc` (ACL-protected JSON-RPC 2.0 over UDS / Named Pipe) and `crates/kraitd` (opt-in Windows Service / `launchd` / `systemd`). When enabled, replaces repeated `krait-elevate` prompts for authorized operations.
  - Adds 24h lightweight ring buffer & **"Why was my PC loud/slow?"** Timeline UI.
  - Adds **Idle-Trap** stealth cryptominer correlator, GPU telemetry, **Atomic Remediation** (freeze group → strip persistence → quarantine → kill → repair tampering).
  - Adds **NetWatch** + network tampering audit (proxy, DNS/DoH, root CAs, `0.0.0.0` listening ports, abnormal outbound volume).
  - Adds **Privacy & Clipper Guard** (camera/mic usage indicators, clipboard crypto-clipper detection, sensitive directory access alerts).
  - Adds **Clean Uninstaller** (detecting leftover caches/configs/services/startup items when removing apps) and **Smart Profiles** (`Standard`, `AFK Guard`, `Focus / Game Mode`).

---

## 8. Decisions Made During Review & Decisions Left to the Builder

### Calls Made & Marked for User Check
1. **Safe Caches default to direct permanent deletion** (while Stale/Large/Duplicate user files require explicit per-item user selection and offer live selection stats, primary **"Move to Trash"**, secondary **"Delete Permanently"** with confirmation, and post-cleanup summary stats); `Docker build cache` uses `docker builder prune --force` behind an explicit checkbox only if Docker is installed and cache >10 MB.
2. **Wave 1 Startup shows Path Origin + Unverified Metadata only** (never faking a "Verified Signature" badge before real OS cryptographic checks land in Wave 2).
3. **GRACE 4 (`.grace/`) initialized at the start of Wave 1** per `AGENTS.md`, governing cross-crate contracts and verified in CI.

### Left to the Builder
* Exact Tailwind visual design system, color palette, spacing, and iconography (must remain calm, high-contrast, accessible, light/dark themed, with zero scareware styling).
* Specific Rust crate versions (selecting current stable, well-maintained crates compatible with Edition 2024 and cross-platform targets) and internal module decomposition within each crate.
* Exact Tauri IPC command names, sidecar invocation plumbing, and event payload pagination/batching strategy for large directory scans.
* Specific unit/integration test harness structure (using temporary directories and synthetic fixtures for cache, stale-file, duplicate, startup, and elevation-schema tests).
* Whether the visual disk map in Wave 1 uses an interactive SVG/Canvas treemap or nested proportional bars (either is acceptable as long as it handles deep trees smoothly at 60fps and supports click-to-drill-down).
