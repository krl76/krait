# Krait Architecture Specification

> **Krait** is an open-source, cross-platform, local-first anti-malware, evasion-resistant anti-miner, and OS resource hygiene platform written in Rust with a Tauri 2 desktop interface.

---

## 1. Design Principles

1. **Local-First & Zero Telemetry:** No file contents, paths, or host telemetry ever leave the machine by default. Optional cloud hash lookups (MalwareBazaar / VirusTotal) are strictly opt-in and hash-only.
2. **Explainable Security (No Black Box):** Every detection produces a structured score breakdown showing *exact* triggers (YARA-X rule, static heuristic, idle-spike correlation, network indicator, or signature mismatch).
3. **Zero-Background-by-Default & Evasion-Resistant When Opted In:** Closing the desktop app exits cleanly (`0%` CPU/RAM). Admin-only Wave 1 actions run inside a minimal, one-shot `krait-elevate` sidecar that exits immediately. Continuous passive monitoring (`kraitd`, including Idle-Trap correlation) is strictly opt-in starting in Wave 3.
4. **Honest OS Hygiene (No Snake Oil):** Performance optimization focuses on real, measurable levers — hunting resource hogs, freezing/throttling background vampires, auditing startup persistence (Path Origin + explicitly unverified metadata in Wave 1; real cryptographic checks in Wave 2), inspecting S.M.A.R.T./battery/sleep blockers, and cleaning transparent caches, stale/large files, and exact duplicates. Never touches fragile OS registries blindly.
5. **Privilege Separation:** The desktop UI (`app/`) always runs unprivileged as the logged-in user. On-demand privileged Wave 1 actions run via the allowlisted `krait-elevate` helper; optional Wave 3 continuous inspection runs inside `kraitd` over ACL-protected local IPC (`krait-ipc`).
6. **Cross-Platform & Multilingual from Day 1:** First-class support for **Windows 10/11**, **macOS 13+** (including IOKit & TCC/Full Disk Access UX), and **Linux**, with built-in localization in **English (`en`)**, **Russian (`ru`)**, **Spanish (`es`)**, and **Simplified Chinese (`zh-CN`)**.

---

## 2. High-Level System Architecture

```mermaid
flowchart TB
    subgraph UserSpace["Unprivileged User Space"]
        UI["Krait Desktop UI\n(Tauri 2 + React + TS + Tailwind + i18n)"]
        CLI["krait CLI / Portable Rescue\n(Chameleon Mode)"]
    end

    IPC["ACL-Protected Local IPC\n(Unix Socket / Windows Named Pipe — JSON-RPC 2.0)"]

    subgraph Privileged["Privileged Background Service (kraitd — root / SYSTEM)"]
        CORE["krait-engine\n4-Layer File & Archive Scanner\nClean-File Cache • Encrypted Quarantine"]
        TEL["krait-telemetry\n24h Ring Buffer • Idle-Trap Correlator\nRAM YARA-X • GPU • NetWatch"]
        REM["krait-remediation\nAtomic Freeze→Clean→Kill\nStartup & Integrity Audit • Safe Cleaner"]
        PLAT["krait-platform\nWindows (ETW/WinAPI) • Linux (proc/fanotify) • macOS (libproc/FSEvents)"]
        UPD["Signed DB Updater\nEd25519 Verified Rules & Hash Feeds"]
    end

    subgraph Storage["Local Data Store (ACL-Restricted)"]
        HASHDB["redb / LMDB\nSHA-256 Hash DB + Clean Cache"]
        YARADB["Compiled YARA-X Packs\n(YARA Forge + Krait Anti-Miner Rules)"]
        SQLITE["SQLite (WAL)\nAlerts • Telemetry Snapshots • Whitelist • Quarantine Meta"]
        VAULT["Encrypted Quarantine Vault\n(ChaCha20-Poly1305, non-exec)"]
    end

    UI <--> IPC
    CLI <--> IPC
    CLI -. "Standalone Rescue Mode" .-> CORE
    IPC <--> CORE
    IPC <--> TEL
    IPC <--> REM

    CORE --> PLAT
    TEL --> PLAT
    REM --> PLAT

    CORE <--> HASHDB
    CORE <--> YARADB
    CORE <--> VAULT
    CORE <--> SQLITE
    TEL <--> SQLITE
    UPD --> HASHDB
    UPD --> YARADB
```

### Runtime Topologies
* **On-Demand Mode (Default in Wave 1 & Wave 2, always available in Wave 3):** `app/` invokes local Rust crates directly with zero persistent background processes (`0%` CPU/RAM when closed). Explicit admin-only actions spawn the minimal, allowlisted one-shot sidecar **`krait-elevate`**, which executes one typed request (raw S.M.A.R.T., Windows `powercfg /requests`, machine-wide startup toggles, or elevated non-OS process control) via native OS elevation (`runas` UAC / macOS admin prompt / `pkexec`) and exits immediately.
* **Optional Background Guard Mode (`kraitd` + Desktop UI / CLI, Wave 3):** Explicitly opted in via Settings. Starts `kraitd` with the OS to maintain a 24h lightweight performance timeline, run Idle-Trap anti-miner monitoring, power NetWatch / Privacy & Clipper Guard, and serve privileged requests over `krait-ipc` without repeated prompts. Disabling or uninstalling removes it cleanly.
* **Portable Rescue Mode (`krait --rescue --chameleon`, Wave 2+):** Standalone binary capable of self-launching under a randomized executable name on an already-infected system without requiring installation or pre-existing daemon setup.

---

## 3. Repository & Cargo Workspace Layout

```text
krait/
├── Cargo.toml                  # Rust Edition 2024 workspace (excludes app/src-tauri)
├── .grace/                     # GRACE 4 context, module contracts, graph & verification
├── ARCHITECTURE.md             # This document
├── README.md                   # English main README (+ .ru, .es, .zh-CN)
├── LICENSE                     # Apache-2.0
├── SECURITY.md                 # Vulnerability disclosure policy
├── CONTRIBUTING.md             # Contribution guidelines
├── .github/workflows/          # ci.yml (push/PR checks) & release.yml (v* tag installers)
├── rules/                      # Wave 2+: YARA-X & heuristic rule packs
│   ├── miners/                 # XMRig, Stratum, GPU miners, silent loaders
│   ├── scripts/                # PowerShell, Bash, AppleScript, Python droppers
│   └── persistence/            # WMI, LaunchAgent, systemd, hosts tampering
├── locales/                    # Shared i18n JSON bundles (en, ru, es, zh-CN)
├── crates/
│   ├── krait-common/           # Wave 1+: Shared DTOs, errors, i18n keys, safety, elevation schema, SQLite store
│   ├── krait-platform/         # Wave 1+: OS traits + windows/macos/linux adapters (isolated unsafe FFI)
│   ├── krait-remediation/      # Wave 1+: Safe cache cleaner, stale/large/dup analyzer, startup, freeze/throttle
│   │                           # Wave 2–3: Atomic kill-chain, clean app-leftover uninstaller
│   ├── krait-telemetry/        # Wave 1: Live process/CPU/RAM/disk-write, S.M.A.R.T., battery/sleep blockers
│   │                           # Wave 3: 24h ring buffer, Idle-Trap, GPU, NetWatch, Privacy/Clipper Guard
│   ├── krait-elevate/          # Wave 1+: Minimal one-shot allowlisted privileged sidecar
│   ├── krait-engine/           # Wave 2: 6-layer scanner, ChaCha20-Poly1305 quarantine, Ed25519 updater, Download/USB Guard
│   ├── krait-ipc/              # Wave 3: Framed JSON-RPC 2.0 + event stream over UDS / Named Pipe
│   ├── kraitd/                 # Wave 3: Optional background daemon binary (service/launchd/systemd)
│   └── krait-cli/              # Wave 1+: Thin CLI mirroring active waves (Wave 2+: Chameleon Rescue)
└── app/                        # Wave 1+: Desktop application (bundle ID: io.github.krl76.krait)
    ├── src-tauri/              # Tauri 2 Rust bridge (excluded from root workspace; path deps to crates/)
    └── src/                    # Calm everyday-user React + TypeScript + Tailwind + TanStack + i18next UI
```

---

## 4. Multi-Layer Detection Pipeline & Threat Scoring

Krait evaluates files and live processes through **six independent layers**, producing a normalized **Threat Score (`0..=100`)** and an array of human-readable, localized **Evidence Items**.

### 4.1 Full-System File Scan Pipeline

```mermaid
flowchart LR
    WALK["Parallel Walker\n(jwalk + I/O throttle)"] --> CACHE{"Clean-File Cache\n(path, size, mtime, db_ver)"}
    CACHE -- "Hit (unchanged)" --> SKIP["Skip (Clean)"]
    CACHE -- "Miss" --> TRIAGE["Magic Bytes Triage\n& OS Signature Check"]
    TRIAGE --> L1["Layer 1: SHA-256\nBloom Filter → redb"]
    L1 -- "Exact Match (+100)" --> VERDICT["Score Aggregator\n& Verdict"]
    L1 -- "No Match" --> L2["Layer 2: Static Heuristics\ngoblin (PE/ELF/Mach-O)\nEntropy • Imports • Masquerade"]
    L2 --> L3["Layer 3: YARA-X\nCompiled Rule Packs\n+ Script Analyzer"]
    L3 --> L4["Layer 4 (Optional)\nArchive Unpack / ClamAV\nOpt-in Hash API"]
    L4 --> VERDICT
```

### 4.2 Detection Layers & Scoring Weights

| Layer | Mechanism | Concrete Indicators | Score Impact |
| :--- | :--- | :--- | :--- |
| **1. Hash IOC DB** | `SHA-256` checked via in-RAM Bloom filter → exact `redb` lookup (MalwareBazaar + custom IOCs) | Known malware/miner binaries | **+100** (Immediate Malicious) |
| **2. YARA-X Rules** | Pre-compiled binary rule sets from **YARA Forge** (`core`/`extended`) + Krait anti-miner/stealer packs | Malware families, XMRig/Stratum strings, packed loaders, webshells | **+60 to +100** (by rule severity) |
| **3. Static Binary Heuristics** | `goblin` parser for PE, ELF, and Mach-O headers | High section Shannon entropy (`> 7.2`), known packers (`UPX`/`VMP`/`Themida`), suspicious API combos (`VirtualAllocEx`+`WriteProcessMemory`+`CreateRemoteThread`, `GetLastInputInfo`+`Toolhelp32`), magic-bytes vs extension mismatch (e.g. `.pdf.exe` / binary disguised as `.jpg`), large unsigned overlays | **+15 to +45** per signal (additive) |
| **4. Script & Cmdline Analysis** | Static & normalized analysis of `.ps1`, `.bat`, `.vbs`, `.sh`, `.py`, `.js`, AppleScript, and process argv | `-EncodedCommand`, heavy Base64/XOR obfuscation, `curl \| sh`, `-WindowStyle Hidden`, `Add-MpPreference -ExclusionPath`, Stratum flags (`--pool`, `stratum+tcp`, `--donate-level`) | **+30 to +70** |
| **5. Behavioral, RAM & Network** | Live telemetry from `krait-telemetry` | Idle-Trap evasion pattern (CPU/GPU surge while idle + instant drop on mouse/monitor), YARA-X match in process memory (RAM), connections to known mining pool domains/ports, system process name running from `%TEMP%`/`/tmp`/`Downloads` | **+40 to +100** |
| **6. Trust & False-Positive Guard** | Native cryptographic trust verification + user allowlist | Valid OS vendor signature (Windows `WinVerifyTrust`, macOS `SecStaticCodeCheckValidity`, verified Linux package checksums `dpkg`/`rpm`), user-approved hash/path | **−40 to −100** (or fast-path skip for unmodified OS files) |

### 4.3 Verdict Thresholds
* **`0 – 29` → `Clean`**: No action; recorded in Clean-File Cache.
* **`30 – 64` → `Suspicious`**: Highlighted for review with full evidence breakdown; never auto-deleted.
* **`65 – 100` → `Malicious / High Risk`**: Real-time alert, optional auto-suspend, guided Atomic Remediation and Quarantine.

---

## 5. Anti-Evasion & Stealth Miner Detection

Cryptominers commonly evade Task Manager, Process Hacker, and Activity Monitor by pausing on user input, hiding when monitoring window titles appear, shifting load to GPUs, or using watchdog pairs. Krait counters each tactic:

1. **Idle-Trap Correlation (24h Ring Buffer):**
   * `kraitd` continuously tracks OS user idle duration (`GetLastInputInfo` / `CGEventSourceSecondsSinceLastEventType` / X11-Wayland-logind idle) alongside per-process CPU, GPU, disk I/O, and network deltas.
   * **Evasion Signature:** Sustained `CPU > 60%` or `GPU > 50%` exclusively during `idle_time > 120s`, followed by an abrupt drop (`> 70%` decrease within `< 3s`) synchronized with user input or monitor launch.
   * **Forensic Snapshot:** While the user is still idle, `kraitd` captures PID, full path, cmdline, parent chain, binary SHA-256, open sockets, and triggers a targeted RAM YARA-X scan before the miner can react.
2. **Chameleon & Headless Identity:**
   * `kraitd` runs windowless with minimal CPU footprint (`< 1%`), invisible to `EnumWindows` / `FindWindow` scans.
   * Optional **Chameleon Mode** deploys/launches the CLI or service under a randomized neutral identifier, and the Desktop UI supports neutral window titles free of keywords (`Antivirus`, `Scanner`, `Task`, `Process`, `Miner`).
3. **Dormant / Sleeping Process Inspection:**
   * Even at `0%` CPU, active processes are checked for: YARA-X matches in readable RAM regions, Stratum/mining-pool TCP sockets, masqueraded system names outside trusted directories, and unsigned binaries launched from temp/user-writable paths.
4. **Cross-View Hidden Process Checks:**
   * Compares multiple OS views (Linux: `/proc` vs PID probing + `/etc/ld.so.preload` / `LD_PRELOAD` audit; Windows: Toolhelp32 vs ETW process lifecycle & handle tables) to flag user-mode hiding attempts.
5. **Atomic Watchdog Remediation:**
   * Builds the full process family graph (parent/children + related scheduled tasks/services).
   * Executes strictly in order: **Freeze (`Suspend`/`SIGSTOP`) entire group simultaneously → Remove persistence (Task Scheduler / WMI / Registry / `launchd` / `systemd` / `cron`) → Quarantine binaries → Terminate frozen processes → Audit & repair tampering (`hosts`, Defender exclusions)**.

---

## 6. OS Hygiene, Process Control & Honest Optimization

Krait separates **security threats** from **legitimate resource hogs** so users gain both safety and a faster system:

* **Resource Hogs & Vampire Detector:** Identifies sustained CPU hogs, RAM leaks, excessive SSD write loops, and forgotten background dev workers (`node`, `python`, `docker`, Electron apps) over rolling time windows.
* **Non-Destructive Process Control:**
  * **Freeze / Unfreeze:** Suspend heavy background applications without losing state/tabs.
  * **Eco Throttle:** Lower CPU/IO scheduling priority (`EcoQoS` / Priority Class on Windows, `taskpolicy` on macOS, `nice` / `ionice` / `cgroups` on Linux).
* **Startup & Persistence Auditor:** Unified cross-platform view of everything launching at boot. Wave 1 reports **Path Origin** and **explicitly unverified metadata** plus estimated startup impact with reversible native disable/undo; Wave 2 upgrades this with real OS cryptographic trust checks and **Security Risk** scoring.
* **Safe Storage, Stale/Large & Duplicate Cleaner:**
  * **Safe Caches:** Allowlisted, preview-first cleanup of OS temp folders, crash dumps, browser caches (never cookies/passwords/history/bookmarks), and auto-detected dev caches (`cargo`, `npm`/`pnpm`/`yarn`, `pip`, `brew`, `Xcode DerivedData`, `Gradle`, Docker build cache via explicit `docker builder prune --force` checkbox). Defaults to direct permanent removal for fast space recovery. Zero registry-hacking gimmicks.
  * **Stale & Large Files + Disk Space Map:** Parallel `jwalk` traversal using `mtime` (never assuming `atime`), interactive drill-down disk map, nothing pre-selected automatically, sticky selection bar with primary **Move to Trash** and secondary **Delete Permanently** (with confirmation), and post-cleanup statistics.
  * **Exact Duplicates:** 3-stage detector (size → partial 4 KiB hash → full hash, skipping hardlinks/same inode) with safe keep-oldest/keep-newest helpers and the same Trash-first deletion safety contract.
* **Hardware & Power Health (Wave 1):** Unprivileged drive overview plus explicit on-demand **S.M.A.R.T.** health inspection (`krait-elevate` when needed), heavy disk-writer detection, battery health/wear/cycle counts, and active sleep/display blockers (`powercfg /requests`, `pmset -g assertions`, `systemd-inhibit --list`).
* **Download & USB Guard (Wave 2):** On-demand / targeted inspection of newly downloaded files and removable media backed by `krait-engine`.
* **NetWatch, Network Tampering & Privacy/Clipper Guard (Wave 3):** Live per-process outbound connections matched against open threat feeds, proxy/DNS/DoH/root CA/`0.0.0.0` port audits, `hosts`/Defender exclusion/Gatekeeper/SIP checks, camera/mic usage indicators, clipboard crypto-clipper protection, and **24h Performance Timeline** ("Why was my PC loud/slow?").
* **Clean Uninstaller (Wave 3):** Surfaces leftover caches, configs, services, and startup entries when removing apps.
* **Smart Profiles:**
  * **Standard:** Balanced background protection.
  * **AFK Guard:** Deep idle-trap monitoring + automatic low-I/O scans while away.
  * **Focus / Game Mode:** Suppresses notifications and scans; optionally throttles selected background hogs.

---

## 7. Cross-Platform Native Capabilities Matrix

| Capability | Windows (10/11) | macOS (13+) | Linux (x86_64 / ARM64) |
| :--- | :--- | :--- | :--- |
| **File & Archive Scan (YARA-X / Hash / `goblin`)** | Full | Full | Full |
| **Real-Time FS Watch** | `ReadDirectoryChangesW` (`notify`) | `FSEvents` (`notify`) | `fanotify` (root) / `inotify` |
| **Process Telemetry** | `windows-rs` + **ETW** (`ferrisetw`) | `libproc` + `sysinfo` | `/proc` + `netlink` (eBPF planned v2) |
| **Process Memory Scan (RAM)** | `ReadProcessMemory` (SYSTEM/SeDebug) | `mach_vm_read` (root, non-SIP) | `/proc/<pid>/mem` (root/`CAP_SYS_PTRACE`) |
| **User Idle Detection** | `GetLastInputInfo` | `CGEventSourceSecondsSinceLastEventType` | X11 `XScreenSaver` / Wayland / `logind` |
| **GPU Monitoring** | NVML / DXGI / ADL | IOKit / Metal stats | NVML / `/sys/class/drm` |
| **Signature Verification** | `WinVerifyTrust` (Authenticode) | `SecStaticCodeCheckValidity` | `dpkg`/`rpm`/`pacman` DB + ELF metadata |
| **Persistence Audit** | Registry Run, Task Scheduler, Services, **WMI Subscriptions** | `LaunchAgents`, `LaunchDaemons`, Login Items, `cron` | `systemd`, `cron`, `/etc/ld.so.preload`, XDG autostart, shell rc |
| **Tampering Checks** | `hosts`, **Defender Exclusions**, Firewall | `hosts`, Gatekeeper, SIP, PF | `hosts`, `ld.so.preload`, `ufw`/`nftables` |
| **Process Freeze / Throttle** | `NtSuspendProcess` / `EcoQoS` / Job Objects | `SIGSTOP`/`SIGCONT` / `taskpolicy` | `SIGSTOP`/`SIGCONT` / `nice` / `cgroups` |

> **Honest Platform Scope:** Krait operates in user space (with an elevated daemon) rather than shipping kernel drivers or Apple Endpoint Security system extensions. It is designed to **complement** built-in OS defenses (Windows Defender / macOS XProtect) as a fast, transparent, evasion-resistant second-opinion scanner, anti-miner, and OS hygiene suite.

---

## 8. Security & Trust Model

* **Signed Rules & Databases:** Official database bundles are signed with **Ed25519** (`ed25519-dalek`). `kraitd` refuses tampered or unsigned updates.
* **Hardened Quarantine:** Quarantined files are moved into an ACL-locked directory, stripped of execute permissions, and encrypted using **ChaCha20-Poly1305** with a per-installation random key so quarantined malware cannot execute or trigger secondary AV loops.
* **Parser & Archive Safety:** Rust memory safety eliminates buffer overflows during binary parsing; archive scanning enforces strict limits on recursion depth, compression ratio (anti-zip-bomb), total extracted bytes, and per-file timeout.
* **IPC Hardening:** Unix sockets use `0600` / dedicated `krait` group permissions; Windows Named Pipes enforce explicit SDDL ACLs restricting access to interactive/admin users; all commands are schema-validated.

---

## 9. Tech Stack Summary

* **Core & Daemon:** Rust (Edition 2024), `tokio`, `rayon`, `jwalk`, `yara-x`, `goblin`, `redb`, `fastbloom`, `rusqlite` (WAL), `sysinfo`, `notify`, `chacha20poly1305`, `ed25519-dalek`, `tracing`.
* **Desktop App:** Tauri 2 + **React + TypeScript + Vite + Tailwind CSS** + `@tanstack/react-table` & `@tanstack/react-virtual` (smooth live process & connection tables) + `react-i18next` (`en`, `ru`, `es`, `zh-CN`).
* **CI/CD (Public-Repo Split):**
  * **`.github/workflows/ci.yml` (`push` to `main` & `pull_request`):** `repo-hygiene` (docs, `.grace` lint, 4-locale key parity), 3-OS Rust matrix (`cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`), and frontend typecheck/test/build.
  * **`.github/workflows/release.yml` (`v*` tags & manual dispatch):** 3-OS matrix bundling the `krait-elevate` sidecar and Tauri 2 preview installers (`.msi`/`.exe`, `.dmg`, `.AppImage`/`.deb`; bundle ID `io.github.krl76.krait`, unsigned on Windows/Linux and ad-hoc signed on macOS in Wave 1).

---

## 10. Development Roadmap (3 Vertical Waves)

* **Wave 1 — Everyday PC Care Desktop App, CLI & Hygiene:** Rust Edition 2024 workspace + `.grace/` governance, `krait-common`, `krait-platform` (Windows 10/11, macOS 13+ with IOKit & TCC/FDA UX, Linux), `krait-elevate` one-shot helper, safe cache cleaner, `mtime`-based stale/large/duplicate finder + disk map, live process Freeze/Eco-Throttle, reversible startup manager (Path Origin + unverified metadata), S.M.A.R.T./battery/sleep-blocker health, Tauri 2 + React desktop UI (`en`/`ru`/`es`/`zh-CN`), matching `krait-cli`, and split `ci.yml`/`release.yml` workflows.
* **Wave 2 — Antivirus & Threat Protection:** `krait-engine` 6-layer scanner (`redb` + Bloom + `yara-x` + `goblin` + script analyzer), real OS cryptographic signature verification (`WinVerifyTrust`/`SecStaticCodeCheckValidity`/package DBs — upgrading Wave 1 startup badges), ChaCha20-Poly1305 encrypted quarantine, Ed25519 signed DB updater, on-demand RAM YARA-X scanning, Download & USB Guard, Chameleon Rescue CLI, and plain-language Security & Threats UI.
* **Wave 3 — Optional Background Guard (`kraitd`), Anti-Miner & Advanced Tools:** Opt-in `kraitd` service + `krait-ipc` (ACL-protected JSON-RPC 2.0), 24h lightweight performance timeline, Idle-Trap stealth cryptominer correlator, GPU telemetry, atomic watchdog remediation, NetWatch & network tampering audit (proxy/DNS/DoH/root CAs/`0.0.0.0` ports), Privacy & Clipper Guard, Clean Uninstaller, and Smart Profiles (`Standard`, `AFK Guard`, `Focus / Game Mode`).
