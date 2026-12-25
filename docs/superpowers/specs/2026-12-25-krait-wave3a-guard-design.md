# Krait Wave 3A Design — Opt-In Background Guard (`kraitd`), ACL IPC, 24h Timeline, Idle-Trap, Atomic Remediation, Smart Profiles & Chameleon Rescue

> **Date:** 2026-12-25  
> **Status:** Approved (Approach A: split Wave 3 into 3A and 3B)  
> **Parent Platform Spec:** [2026-12-25-krait-platform-design.md](2026-12-25-krait-platform-design.md)  
> **Scope:** Wave 3A delivers Krait's strictly opt-in background protection service (`kraitd`) over ACL-protected local IPC (`krait-ipc`), 24-hour Performance Timeline ("Why was my PC loud/slow?") with GPU telemetry, Idle-Trap stealth cryptominer correlator, 5-step Atomic Watchdog Remediation, OS Tampering Audit & Repair, Smart Profiles (`Standard`, `AFK Guard`, `Focus / Game Mode`), and Chameleon Rescue CLI. Wave 3B (NetWatch, Privacy & Clipper Guard, Clean Uninstaller) follows on top of this foundation.

---

## 1. Intent & Why

Waves 1 and 2 delivered a zero-background PC hygiene suite and a 6-layer local-first antivirus scanner. However, modern stealth cryptominers and persistent malware evade purely on-demand tools by pausing the moment a user touches the mouse or opens Task Manager, spawning watchdog pairs that relaunch each other, or tampering with `hosts`, Defender exclusions, or `ld.so.preload`.

Everyday users also frequently ask *"Why did my fans spin up for 20 minutes earlier?"* without wanting a heavy, always-on security suite that resists being turned off.

**Wave 3A** closes these gaps while strictly preserving Krait's core promise:
- **0% background footprint by default:** `kraitd` is **OFF** after installation. Users who never turn it on see zero background processes or services.
- **One-click reversible opt-in:** Turning on "Background Guard" in Settings lets users choose **Session mode** (runs only for the current user session, no system service installed) or **System Service mode** (installed via one-shot `krait-elevate`, removing repeated UAC/admin prompts). A single **"Stop & Uninstall Service Cleanly"** action removes the service unit/plist/SCM entry with zero leftovers.
- **Calm, explainable everyday UX:** All spikes, Idle-Trap alerts, tampering findings, and 5-step remediation actions are presented in plain language across 4 locales (`en`, `ru`, `es`, `zh-CN`), with technical telemetry tucked inside collapsible details.

---

## 2. Approaches Considered & Selected

| Approach | Summary | Trade-offs | Decision |
| :--- | :--- | :--- | :--- |
| **A. Split Wave 3 into 3A (Daemon, Anti-Miner, Timeline, Atomic Remediation, Profiles, Chameleon) → 3B (NetWatch, Privacy/Clipper, Clean Uninstaller)** | Ship the opt-in daemon/IPC/telemetry/remediation backbone first in 7 crisp tasks, verify cleanly on Windows/macOS/Linux, then layer NetWatch, Privacy/Clipper Guard, and Clean Uninstaller in Wave 3B. | Two spec→plan→merge cycles instead of one, but each branch stays focused (~7 tasks), much cleaner to review, and validates `kraitd` service lifecycle before adding network/privacy hooks. | **Selected** |
| **B. All 7 Wave 3 pillars in one single branch (~10–11 tasks)** | Combine daemon/IPC, Timeline/Idle-Trap/GPU, Atomic Remediation, Tamper Audit, NetWatch, Privacy/Clipper, Clean Uninstaller, Profiles, and Chameleon CLI into one plan. | Fewer branch handoffs, but an oversized final diff and tightly coupled review surface across unrelated subsystems. | Rejected |

---

## 3. Goals, Non-Goals & Anti-Goals

### Goals
1. **Opt-In `kraitd` + ACL-Protected `krait-ipc`:** Framed JSON-RPC 2.0 over Unix Domain Socket (`0600` + `SO_PEERCRED`/`LOCAL_PEERCRED` owner check) and Windows Named Pipe (explicit SDDL ACL + `PIPE_REJECT_REMOTE_CLIENTS`). When running, transparently replaces repeated `krait-elevate` prompts for authorized operations.
2. **24h Performance Timeline & GPU Telemetry:** Lightweight local SQLite rolling ring buffer (capped at 24h / 1,440 1-minute samples) recording CPU, RAM, disk write rate, GPU utilization/temperature/memory, user idle duration, and top processes — rendered as plain-language spike cards ("Why was my PC loud/slow?").
3. **Idle-Trap Stealth Miner Correlator:** Detects processes spiking `CPU >= 60%` or `GPU >= 50%` while `user_idle >= 120s` (or `60s` in `AFK Guard`), captures an in-idle forensic snapshot (PID, exe path, cmdline, parent, SHA-256, bounded RAM YARA-X hits), and scores evasion when load drops `> 70%` within `<= 3s` of user input.
4. **Strict 5-Step Atomic Watchdog Remediation:** Always executes in order: **Freeze entire process + watchdog tree → Remove matching persistence → Quarantine binaries → Terminate frozen processes → Audit OS tampering**.
5. **OS Tampering Audit & Safe Repair:** Detects `hosts` hijacking, broad/suspicious Windows Defender exclusions, disabled macOS Gatekeeper/SIP, and unauthorized Linux `/etc/ld.so.preload` entries, with targeted safe repair for repairable items.
6. **Smart Profiles & Chameleon Rescue CLI:** `Standard`, `AFK Guard`, and `Focus / Game Mode` profiles; `krait rescue --chameleon` (re-execs under a randomized neutral filename from a `0700` temp directory), plus `krait timeline`, `krait audit --system`, and `krait daemon`.

### Non-Goals (Deferred to Wave 3B or Out of Scope)
* NetWatch live connection monitor & proxy/DNS/CA/port audit → **Wave 3B**.
* Privacy & Clipper Guard (camera/mic indicator, clipboard crypto-clipper, sensitive folder alerts) → **Wave 3B**.
* Clean Uninstaller (app leftovers) → **Wave 3B**.
* Kernel drivers, eBPF kernel modules, or Apple Endpoint Security extensions → **Out of Scope** (user-space + elevated service only).

### Anti-Goals
* Auto-enabling `kraitd` on install or silently recreating a removed service.
* Allowing arbitrary binary paths or arbitrary service names over `krait-elevate` or `krait-ipc`.
* Leaving processes frozen if a critical OS guard rejects part of a plan, or wiping legitimate `localhost` / user entries when repairing `hosts`.
* Sending any timeline, process, or host data over the network (zero telemetry).

---

## 4. Architecture & Key Contracts

### 4.1 Workspace Additions
- `crates/krait-ipc` (library): Framed JSON-RPC 2.0 transport, Unix socket `0600` + peer-UID validation, Windows Named Pipe SDDL ACL + remote rejection, `IpcServer`, `IpcClient`, and `DaemonElevationLauncher` (transparent fallback to `krait-elevate` when `kraitd` is OFF).
- `crates/kraitd` (binary sidecar): Headless opt-in daemon running `IpcServer`, 60s `TimelineRecorder`, and 2s `IdleTrapCorrelator` loop. Bundled alongside `krait-elevate` in `app/src-tauri/tauri.conf.json`.

### 4.2 Privilege & Service Lifecycle
- **Default (`DaemonMode::Off`):** Neither `kraitd` nor any OS service is running or installed (`0%` background CPU/RAM).
- **Session (`DaemonMode::Session`):** Starts `kraitd --foreground` scoped to the current user session; stops cleanly on toggle off or app uninstall.
- **System Service (`DaemonMode::SystemService`):** Installed/uninstalled strictly via `ElevatedRequest::ManageDaemonService { action: ServiceAction }` inside `krait-elevate`. `krait-elevate` resolves `kraitd` exclusively from its own executable directory and uses fixed constant service IDs (`KraitGuard` on Windows, `io.github.krl76.kraitd` on macOS, `kraitd.service` on Linux).

### 4.3 UI Integration (No Sidebar Bloat)
- **Top Header:** Compact Smart Profile switcher (`Standard` / `AFK Guard` / `Focus / Game Mode`) + calm background status pill (`0% background` / `Guard active`).
- **Processes & Speed:** Second sub-tab **«24h Timeline & Idle-Trap»** showing GPU metrics, 24h spike cards, and Idle-Trap findings with 1-click Atomic Remediation preview.
- **Security & Threats:** Fifth sub-tab **«System Tamper Audit»** + **5-Step Atomic Remediation** confirmation modal.
- **Settings:** **«Background Guard (`kraitd`)»** panel (Off / Session / System Service + **"Stop & Uninstall Service Cleanly"** button) and Idle-Trap profile settings.
- **Overview:** Summary card for Active Profile, Background Guard status, and recent 24h spikes.

### 4.4 Decisions Made & Left to the Builder
- **Fixed decisions:** `MAX_IPC_FRAME_BYTES = 1 MiB`; 24h timeline cap `1,440` samples; default Idle-Trap thresholds (`120s` idle, `60%` CPU, `50%` GPU, `>70%` drop within `<= 3s`; `AFK Guard` uses `60s` idle); fixed service IDs (`KraitGuard`, `io.github.krl76.kraitd`, `kraitd.service`); `DaemonMode::Off` default; 4-locale parity (`en`, `ru`, `es`, `zh-CN`).
- **Left to the builder:** Exact chart styling for the 24h timeline bars, internal SQLite indexes, and thread synchronization primitives inside `kraitd`.
