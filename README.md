<div align="center">

# Krait

**Open-Source Cross-Platform Anti-Malware, Stealth Anti-Miner & OS Resource Hygiene Suite**

*Local-first threat detection powered by Rust, YARA-X, static binary heuristics, Idle-Trap behavioral monitoring, and honest OS performance control for Windows, macOS, and Linux.*

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Platforms](https://img.shields.io/badge/Platforms-Windows%20%7C%20macOS%20%7C%20Linux-0f172a.svg)](#cross-platform-support)
[![Built with Rust](https://img.shields.io/badge/Core-Rust-dea584.svg)](ARCHITECTURE.md)
[![UI Tauri 2](https://img.shields.io/badge/Desktop-Tauri%202%20%2B%20React-24c8db.svg)](ARCHITECTURE.md)
[![Engine YARA-X](https://img.shields.io/badge/Engine-YARA--X-10b981.svg)](#how-krait-detects-threats)
[![Status](https://img.shields.io/badge/Status-Active%20Development-f59e0b.svg)](#roadmap)

**English** · [Русский](README.ru.md) · [Español](README.es.md) · [简体中文](README.zh-CN.md)

[Architecture](ARCHITECTURE.md) · [Detection Pipeline](#how-krait-detects-threats) · [Anti-Miner Defense](#built-to-catch-stealth-cryptominers) · [OS Optimization](#honest-os-hygiene--optimization) · [Contributing](CONTRIBUTING.md)

</div>

---

## Why Krait?

Modern malware—especially **stealth cryptominers**, infostealers, and persistent background scripts—is designed to evade basic inspection:

* Cryptominers detect **Task Manager**, **Process Hacker**, and **Activity Monitor**, instantly dropping CPU/GPU usage to `0%` the moment you open them.
* They wait until you go **AFK (idle)**, abuse your CPU/GPU, hide behind watchdog pairs, tamper with `hosts`, and inject folder exclusions into built-in antivirus tools.
* Meanwhile, heavyweight commercial antiviruses slow down your PC with bloatware, ads, and invasive telemetry, while "PC cleaner" apps push snake-oil registry hacks.

**Krait** takes a different approach: a **fast, transparent, local-first Rust engine** paired with a lightweight **Tauri 2** desktop interface that **hunts hidden threats AND gives you real control over resource-hungry processes**—without sending a single file to the cloud by default.

---

## Key Features

### Full-System Malware & Threat Scanning
* **Multi-Layer Detection Engine:** Combines instant SHA-256 hash lookups (Bloom filter + `redb` backed by MalwareBazaar), compiled **YARA-X** rules (YARA Forge + Krait anti-miner packs), **PE / ELF / Mach-O** static heuristics (`goblin`), script de-obfuscation, and optional external **ClamAV** integration.
* **Fast Incremental Full Scans:** Clean-file caching, magic-byte triage, OS cryptographic signature verification, and I/O throttling keep full-disk scans fast without freezing your system.
* **Explainable Threat Score (`0–100`):** Never a black box. Every alert shows *exact* triggers (YARA rule, entropy score, suspicious imports, idle spike, or socket indicator).
* **Encrypted Quarantine Vault:** Moves threats into an ACL-restricted, non-executable, **ChaCha20-Poly1305** encrypted vault with one-click restore or permanent removal.

### Built to Catch Stealth Cryptominers
* **Idle-Trap Behavioral Correlator:** A headless background daemon (`kraitd`) keeps a lightweight 24-hour ring buffer correlating `user_idle` with per-process CPU, GPU, and network spikes. If a process ramps up while you are AFK and drops to `0%` the second you move your mouse or open a monitor, **the evasion attempt itself catches it**.
* **Chameleon & Headless Identity:** The background daemon runs with no visible window (`< 1%` CPU), and Portable Rescue Mode can launch under a randomized process identity so malware cannot blacklist or kill it by name.
* **Sleeping / Dormant Threat Detection:** Scans active process memory (**RAM**) with **YARA-X**, inspects GPU usage, checks masqueraded system processes (`svchost.exe`, `kworker`, etc. outside trusted paths), and correlates active TCP sockets against known Stratum mining pools.
* **Atomic Watchdog Remediation:** Freezes (`Suspend` / `SIGSTOP`) the entire process tree and watchdog pair *simultaneously*, strips persistence (Task Scheduler, **WMI Subscriptions**, Registry, `LaunchAgents`, `systemd`, `cron`), quarantines binaries, kills frozen processes, and audits `hosts` & Defender exclusions.

### Honest OS Hygiene & Optimization
* **Resource Hog & Vampire Hunter:** Clearly separates **malicious threats** from **legitimate resource hogs** (RAM leaks, runaway Electron/browser tabs, forgotten dev workers, excessive SSD write loops).
* **Freeze & Eco-Throttle Controls:** Suspend heavy background apps without closing tabs, or lower CPU/I/O scheduling priority (`EcoQoS`, `taskpolicy`, `nice`/`cgroups`) with one click.
* **Startup & Persistence Auditor:** Unified cross-platform view of every startup item dual-scored by **Security Risk** and **Resource Impact**.
* **Safe Storage & Dev Cache Cleaner:** Transparent, preview-first cleanup of OS temp files, crash dumps, browser caches, and developer caches (`cargo`, `npm`, `pip`, `brew`, `Xcode DerivedData`, `Gradle`, dangling Docker caches). *Zero risky registry cleaners.*
* **NetWatch & System Health Audit:** Live per-process network connections matched against open threat feeds, plus checks for `hosts` tampering, Defender exclusions, firewall/Gatekeeper status, open ports, and suspicious browser extensions.
* **Smart Profiles:** `Standard`, `AFK Guard` (enhanced idle trap + background scans while away), `Focus / Game Mode` (zero popups + optional background hog throttling), and `Portable Rescue CLI`.

### Privacy, Trust & Multilingual Support
* **100% Local-First & Zero Telemetry:** Nothing leaves your device unless you explicitly opt into hash-only lookups (MalwareBazaar / VirusTotal API).
* **Cryptographically Signed Rules:** Official rule and hash updates verified with **Ed25519**.
* **Multilingual Interface & CLI:** Built-in support for **English**, **Russian**, **Spanish**, and **Simplified Chinese**.

---

## How Krait Compares

| Capability | **Krait** | ClamAV | Windows Defender / XProtect | Task Manager / Process Hacker |
| :--- | :---: | :---: | :---: | :---: |
| **Open Source (Apache-2.0)** | ✅ | ✅ (GPLv2) | ❌ | ⚠️ Partial |
| **Windows / macOS / Linux** | ✅ | ✅ | ❌ Single OS | ❌ Single OS |
| **YARA-X + Static Binary Heuristics** | ✅ | ⚠️ Limited YARA | ✅ (Closed) | ❌ |
| **Catches Miners Hiding from Monitors (Idle-Trap)** | ✅ | ❌ | ⚠️ Partial | ❌ |
| **Process RAM Scanning + Watchdog Freeze** | ✅ | ❌ | ✅ (Closed) | ⚠️ Manual |
| **Explainable Threat Score (No Black Box)** | ✅ | ⚠️ Rule name only | ❌ | N/A |
| **Honest OS Optimization (Freeze/Throttle/Dev Cleaner)** | ✅ | ❌ | ❌ | ⚠️ Manual |
| **Local-First / Zero Telemetry** | ✅ | ✅ | ❌ | ✅ |

> **Honest Scope:** Krait runs in user space with a hardened background service (no invasive kernel drivers). It is built to **complement** built-in OS protection as a transparent, fast second-opinion anti-malware, stealth anti-miner, and OS hygiene tool.

---

## How Krait Detects Threats

```mermaid
flowchart LR
    A["File / Process / RAM"] --> B["1. SHA-256 IOC DB\n(Bloom + redb)"]
    B --> C["2. YARA-X Engine\n(YARA Forge + Anti-Miner)"]
    C --> D["3. Static Heuristics\n(PE/ELF/Mach-O Entropy & Imports)"]
    D --> E["4. Script & Cmdline\nDe-obfuscation"]
    E --> F["5. Idle-Trap, GPU\n& NetWatch Signals"]
    F --> G["6. OS Signature &\nTrust Verification"]
    G --> H["Explainable Verdict\n0–29 Clean • 30–64 Suspicious • 65–100 Malicious"]
```

Every detection layer contributes transparent evidence weights to a `0–100` score. Valid OS vendor signatures (Authenticode, Apple `codesign`, Linux package databases) actively suppress false positives on unmodified system software.

See the full technical design in **[ARCHITECTURE.md](ARCHITECTURE.md)**.

---

## Cross-Platform Support

| Platform | Architecture | Native Capabilities |
| :--- | :--- | :--- |
| **Windows 10 / 11** | `x86_64`, `ARM64` | ETW telemetry, `WinVerifyTrust`, `ReadProcessMemory`, WMI/Registry/Task Scheduler audit, Defender exclusion check, `EcoQoS` & process suspend |
| **macOS 13+** | Apple Silicon (`ARM64`), Intel (`x86_64`) | `libproc`, `FSEvents`, `SecStaticCodeCheckValidity`, `LaunchAgents`/`LaunchDaemons` audit, `taskpolicy` & `SIGSTOP` |
| **Linux** | `x86_64`, `ARM64` | `/proc`, `fanotify`/`inotify`, `netlink`, `systemd`/`cron`/`ld.so.preload` audit, `nice`/`cgroups`, `dpkg`/`rpm` verification |

---

## Planned CLI Usage (Target Interface)

> Krait is currently in active early development (see [Roadmap](#roadmap)). Target CLI commands:

```bash
# Full-system incremental malware & heuristic scan
krait scan --full

# Scan active processes, RAM regions, GPU load, and network sockets
krait processes --deep

# Run in Chameleon Rescue Mode (randomized executable identity)
krait rescue --chameleon

# Inspect AFK / Idle-Trap anomaly timeline from the last 24h
krait timeline --idle-anomalies

# Audit startup persistence, hosts file, and AV exclusions
krait audit --system

# Preview reclaimable OS & developer caches (dry-run by default)
krait clean --dev-caches --dry-run
```

---

## Roadmap

- [x] Architecture & threat scoring specification ([ARCHITECTURE.md](ARCHITECTURE.md))
- [x] Multi-language documentation & open-source repository setup (`en`, `ru`, `es`, `zh-CN`)
- [ ] **Stage 1 — Core Engine & CLI:** Cargo workspace, 4-layer file scanner (`redb` + Bloom + `goblin` + `yara-x`), clean-file cache, Ed25519-signed DB updater, encrypted quarantine, i18n CLI
- [ ] **Stage 2 — Process Hunter & Atomic Remediation:** RAM YARA-X scanning, masquerading & pool detection, startup/tampering auditor (`hosts`, Defender exclusions, browser extensions), Chameleon Rescue mode
- [ ] **Stage 3 — Headless Daemon, Idle-Trap & OS Optimizer:** `kraitd` service, 24h Idle-Trap correlator, GPU monitoring, resource-hog freeze/throttle, safe storage & dev cache cleaner, local IPC
- [ ] **Stage 4 — Krait Desktop UI (Tauri 2 + React):** Real-time dashboard, AFK anomaly timeline, NetWatch, explainable threat inspector, startup manager, profiles (`AFK Guard`, `Focus/Game`), installers

---

## Contributing & Security

* Want to help build Krait (Rust engine, YARA rules, OS adapters, React UI, or translations)? Read **[CONTRIBUTING.md](CONTRIBUTING.md)**.
* Found a security vulnerability or false positive? See **[SECURITY.md](SECURITY.md)**.

---

## License

Licensed under the **[Apache License, Version 2.0](LICENSE)**.
Third-party community YARA rule packs (such as YARA Forge) retain their respective upstream licenses and are tracked per rule.
