# Krait — Agent & Contributor Engineering Guide

This repository hosts **Krait**, an open-source, cross-platform (Windows, macOS, Linux), local-first anti-malware, stealth anti-miner, and OS resource hygiene platform built with **Rust** and **Tauri 2 + React + TypeScript**.

Before writing code or modifying architecture, read **[ARCHITECTURE.md](ARCHITECTURE.md)**.

---

## 1. Core Architectural Invariants (Non-Negotiable)

1. **Local-First & Zero Telemetry:** Never send file contents, host metadata, or process lists over the network by default. Cloud hash lookups (MalwareBazaar / VirusTotal) must remain strictly opt-in and hash-only.
2. **Explainable Security:** Every threat verdict (`0..=100`) must return structured, localized `Evidence` items explaining *why* a file or process was flagged.
3. **Strict Privilege Separation:**
   * Desktop UI (`app/`) runs **unprivileged** as the current user.
   * Deep inspection, RAM scanning, persistence auditing, and atomic remediation run inside `kraitd` (`root` / `SYSTEM`).
   * UI ↔ `kraitd` communication goes strictly through ACL-protected local IPC (`krait-ipc`). Never run WebView as root/SYSTEM.
4. **Honest OS Hygiene:** Never implement opaque "registry cleaner" gimmicks. Every storage cleanup must be allowlisted and previewable (`--dry-run` first).
5. **Malware Sample Safety:** **Never commit live malware binaries** to this repository. Tests must use synthetic benign fixtures (e.g., EICAR strings, synthetic PE/ELF/Mach-O headers, harmless byte patterns).

---

## 2. Engineering Workflow & Installed Skills (`.agents/skills/`)

Project-scoped agent skills are checked into `.agents/skills/`. Use them with clear role boundaries:

| Phase / Task | Skills to Activate | Purpose |
| :--- | :--- | :--- |
| **Architecture & Contracts (GRACE)** | `grace-init`, `grace-spec`, `grace-plan`, `grace-execute`, `grace-verification`, `grace-reviewer` | Contract-first boundaries between crates (`krait-engine`, `krait-telemetry`, `krait-remediation`, `krait-ipc`, `app/`), semantic structure, and contract checks |
| **Feature Delivery & TDD (Superpowers)** | `brainstorming`, `writing-plans`, `test-driven-development`, `systematic-debugging`, `verification-before-completion`, `requesting-code-review` | Strict Red-Green-Refactor TDD, root-cause debugging before patching, and evidence-based verification before claiming done |
| **Rust Engineering** | `rust-skills` | Idiomatic Rust (Edition 2024), ownership/borrowing discipline, `tokio` async patterns, zero unnecessary `.clone()` |
| **Security & Crypto Audits** | `rust-review`, `zeroize-audit` | Audit `unsafe`/FFI boundaries (WinAPI/macOS/Linux), eliminate panic/DoS vectors (`unwrap()`/`expect()` on untrusted input), verify key zeroization (`ChaCha20-Poly1305`, `Ed25519`) |
| **Detection Rules** | `yara-rule-authoring` | High-performance **YARA-X** rules, atom quality optimization, false-positive testing against goodware |
| **Desktop UI (Tauri 2 + React)** | `tauri-architecture`, `tauri-rust`, `tauri-security`, `tauri-frontend`, `tauri-plugins`, `tauri-testing` | Hardened Tauri 2 capabilities/permissions, typed IPC commands, responsive React/Tailwind/TanStack views |

> **Working rule between GRACE and Superpowers:** Use **GRACE** to define and maintain module contracts and cross-crate boundaries; use **Superpowers** for task-level TDD, systematic debugging, and pre-completion verification.

---

## 3. Rust & Security Coding Standards

* **No Panics on Untrusted Data:** Never use `.unwrap()`, `.expect()`, or unchecked slice indexing when parsing files, PE/ELF/Mach-O headers, archives, process memory, or IPC payloads. Always propagate typed errors (`thiserror` in libraries, `anyhow` only in binaries).
* **Resource & Parser Limits:** Archive unpacking and file scanning must enforce strict bounds on file size, recursion depth, compression ratio (anti-zip-bomb), and per-file timeout.
* **Platform Isolation:** Keep OS-specific `unsafe` FFI code isolated inside `crates/krait-platform` behind safe, unit-tested traits with `#[cfg(target_os = "...")]`. Document every `unsafe` block with a `// SAFETY:` invariant comment.
* **Atomic Remediation Order:** Always preserve the sequence: **Freeze entire process + watchdog tree → Remove persistence → Quarantine binaries → Terminate frozen processes → Verify & audit tampering**.
* **Mandatory Checks Before Finishing:**
  ```bash
  cargo fmt --all -- --check
  cargo clippy --workspace --all-targets -- -D warnings
  cargo test --workspace
  ```

---

## 4. Multilingual Localization Policy (`i18n`)

Krait natively supports **4 languages** across CLI, explainable verdicts, and Desktop UI:
* **English (`en`)** — primary / canonical source
* **Russian (`ru`)**
* **Spanish (`es`)**
* **Simplified Chinese (`zh-CN`)**

**Rules:**
* Core crates (`krait-engine`, `krait-telemetry`, `krait-remediation`) must emit **structured localization keys + typed parameters** (defined in `krait-common`), never hardcode English-only verdict prose inside detection logic.
* When adding or changing user-facing strings, update all 4 locale bundles (`locales/en`, `locales/ru`, `locales/es`, `locales/zh-CN`) and keep all 4 READMEs (`README.md`, `README.ru.md`, `README.es.md`, `README.zh-CN.md`) aligned on major milestones.

---

## 5. Git & Commit Conventions

* Use clear Conventional Commits (`feat(engine): ...`, `fix(platform): ...`, `rules(miners): ...`, `docs: ...`, `chore(ci): ...`).
* Keep commits atomic and cross-platform aware: any PR touching `krait-platform` must keep Linux, macOS, and Windows CI targets compiling cleanly.
