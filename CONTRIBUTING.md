# Contributing to Krait

Thank you for your interest in contributing to **Krait**! Whether you work on Rust systems code, YARA-X rules, cross-platform OS adapters, React/Tauri UI, or translations (`en`, `ru`, `es`, `zh-CN`), your help is welcome.

---

## Ways to Contribute

1. **Core Engine & Telemetry (Rust):** Scanner layers, binary heuristics, archive safety, Idle-Trap correlation, IPC, and OS-specific adapters (`windows`, `macos`, `linux`).
2. **Detection Rules (YARA-X):** High-signal, low-false-positive rules for cryptominers, infostealers, obfuscated scripts, and persistence mechanisms.
3. **Desktop UI (Tauri 2 + React + TypeScript):** Accessible, fast dashboards, virtualized tables, and clean UX.
4. **Localization (i18n):** Maintaining and expanding translations for **English (`en`)**, **Russian (`ru`)**, **Spanish (`es`)**, and **Simplified Chinese (`zh-CN`)**.
5. **Testing & Documentation:** Cross-platform bug reports, false-positive tuning, benchmarks, and docs.

---

## Architecture First

Before making major changes, please review **[ARCHITECTURE.md](ARCHITECTURE.md)** to keep changes aligned with Krait's core principles:
* **Local-First & Zero Telemetry**
* **Explainable Threat Scoring**
* **Privilege Separation** (unprivileged UI ↔ ACL-protected IPC ↔ privileged `kraitd`)
* **Honest OS Hygiene** (no opaque registry cleaners)

---

## Development Workflow

1. Fork the repository and create a feature branch (`feat/...`, `fix/...`, `rules/...`, `docs/...`).
2. Keep commits focused and descriptive (Conventional Commits style is preferred).
3. Before opening a Pull Request, make sure formatting, linting, and tests pass:
   ```bash
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   ```
4. If adding user-facing strings, update all supported locale files (`en`, `ru`, `es`, `zh-CN`) or mark missing translations clearly in your PR description.

---

## Malware Sample Safety Policy

* **Never commit live malware binaries** to this repository.
* Unit and integration tests for detection rules must use synthetic benign fixtures (e.g., EICAR test strings, synthetic PE/ELF/Mach-O headers, or harmless string patterns).

---

## License

By contributing to Krait, you agree that your contributions will be licensed under the **[Apache License, Version 2.0](LICENSE)**.
