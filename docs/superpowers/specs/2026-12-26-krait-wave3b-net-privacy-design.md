# Krait Wave 3B Design — NetWatch, Network Tampering Audit, Privacy & Clipper Guard, and Clean Uninstaller

> **Date:** 2026-12-26  
> **Status:** Approved (second half of Wave 3 after Wave 3A merged at `19b8b52`)  
> **Parent Platform Spec:** [2026-12-25-krait-platform-design.md](2026-12-25-krait-platform-design.md)  
> **Scope:** Wave 3B completes Krait's planned 3-wave roadmap with **NetWatch** (live per-process connections + local Stratum/mining-pool risk matching), **Network Tampering Audit** (proxy, DNS, user root CAs, `0.0.0.0` listeners), **Privacy & Clipper Guard** (camera/microphone active usage indicators, strictly opt-in zero-logging clipboard crypto-clipper protection, opt-in sensitive folder watcher), and **Clean Uninstaller** (orphaned app leftovers + per-app footprint preview with Krait's Trash-first safety contract).

---

## 1. Intent & Why

Everyday users rarely notice three silent threats and one major source of disk clutter:
1. **Hidden network tampering & outbound miners:** Malware and adware often hijack the system proxy, install rogue root certificates, bind open `0.0.0.0` backdoor ports, or connect to Stratum mining pools without any visible window.
2. **Privacy & clipboard hijacking:** Users want to see at a glance which process is using their camera or microphone, catch clipboard crypto-clippers that silently replace copied wallet addresses, and optionally watch sensitive folders (`.ssh`, `.gnupg`, wallet directories) for unexpected writes.
3. **Uninstaller leftovers:** Removing an app routinely leaves gigabytes of orphaned caches, configs, and stale startup entries behind in `%APPDATA%` / `~/Library` / `~/.config`.

**Wave 3B** delivers all three in plain human language across Windows 10/11, macOS 13+, and Linux in all 4 languages (`en`, `ru`, `es`, `zh-CN`) while maintaining Krait's non-negotiable guarantees: **zero background footprint by default, zero telemetry, zero clipboard persistence, and safe preview-first cleanup.**

---

## 2. Approaches Considered & Selected

| Approach | Summary | Trade-offs | Decision |
| :--- | :--- | :--- | :--- |
| **A. Unified 6-Task Wave 3B in User Space (Zero Drivers, Zero Background by Default)** | Extend existing `krait-common`, `krait-platform`, `krait-telemetry`, `krait-remediation`, `krait-ipc`/`kraitd`, `krait-cli`, and `app/` across 6 focused tasks, adding 1 sidebar section (`Network & Privacy`) and 1 Storage sub-tab (`App Leftovers`). | Uses user-space OS APIs (IP Helper, `lsof`, `/proc/net`, `CapabilityAccessManager`, `notify`) rather than kernel network/FS filter drivers, keeping Krait lightweight, non-intrusive, and cleanly uninstallable. | **Selected** |
| **B. Kernel Firewall / NDIS / Network Extension Driver** | Intercept packets and block clipboard writes in kernel space. | Violates Krait's user-space non-goal, requires paid EV/Apple entitlements, and makes the app behave like intrusive AV software. | Rejected |

---

## 3. Goals, Non-Goals & Anti-Goals

### Goals
1. **NetWatch & Network Tampering Audit:** Live per-process TCP/UDP connections matched locally against bundled Stratum/mining-pool ports and domains, plus system audit of HTTP/SOCKS proxies, custom DNS, user-installed non-standard root CAs, and `0.0.0.0`/`::` exposed listening ports.
2. **Privacy & Clipper Guard:** Live camera/microphone active usage inspection, strictly opt-in (`false` by default) in-memory clipboard crypto-clipper detection (BTC/ETH/SOL/TRC-20/XMR) emitting only redacted prefix/suffix alerts (`bc1q…9f2a`), and strictly opt-in `notify` sensitive-folder alerts.
3. **Clean Uninstaller («App Leftovers»):** Detects orphaned user app-data directories from uninstalled apps (protected by a strict vendor/OS/Krait/credential denylist) and previews full per-app footprints (data folders + startup entries), executing removal through Krait's Wave 1 Trash-first / irreversible-confirmation contract.
4. **CLI, IPC & 4-Language Parity:** `krait netwatch`, `krait audit --network`, `krait privacy`, and `krait leftovers` (with `--json` and `en`/`ru`/`es`/`zh-CN`), plus optional `kraitd` IPC connection/network audit routing when `kraitd` is active.

### Non-Goals
* No kernel firewall, VPN interception, or packet modification.
* No cloud threat-intelligence lookups for IPs/domains (all NetWatch matching is 100% local offline lists).
* No automatic deletion of orphaned leftovers or automatic running of third-party OS uninstaller `.exe` binaries without user review.

### Anti-Goals
* Storing, logging, persisting to SQLite, or transmitting raw clipboard contents anywhere.
* Auto-enabling Clipper Guard or Sensitive Folder Watch on install, or running watchers after Krait closes when `kraitd` is OFF.
* Flagging OS/vendor/Krait/credential directories (`Microsoft`, `Apple`, `Google`, `Mozilla`, `Krait`, `.ssh`, `.gnupg`) as orphaned leftovers, or pre-checking any leftover item automatically.

---

## 4. Architecture & UI Placement

- **Navigation (`app/src/components/Sidebar.tsx`):** Adds 1 new item (**Network & Privacy**, 8 items total) with live privacy alert badge when Clipper or Sensitive Folder alerts arrive.
- **`NetPrivacyPage.tsx` (3 sub-tabs):**
  1. *Connections (NetWatch)* — live process connection table, mining-pool / exposed-listener risk badges, quick Reveal/Freeze actions.
  2. *Network Audit* — Proxy, DNS, User Root CAs, and `0.0.0.0` listening ports with plain-language explanations and collapsible technical details.
  3. *Privacy & Clipper Guard* — Active Camera/Microphone cards, opt-in Clipboard Crypto-Clipper toggle (explicit zero-logging guarantee), opt-in Sensitive Folder Watch toggle + folder list, and redacted alerts feed.
- **`StoragePage.tsx` (4th sub-tab — *App Leftovers*):** Orphaned Leftovers list + Installed App Footprint inspector; **0 items pre-selected**, sticky selection bar with count+size, primary **Move to Trash**, secondary **Delete Permanently** (with confirmation modal), and post-cleanup summary stats.
- **Decisions Fixed:** Clipper detection window `<= 2_000 ms`, clipboard transient read cap `4 KiB`, redacted display format `<first4>…<last4>`, default `PrivacySettings` all `false`, strict vendor/OS/credential leftover denylist, `en`/`ru`/`es`/`zh-CN` 100% key parity.
