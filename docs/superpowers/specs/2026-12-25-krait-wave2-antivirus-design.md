# Krait Wave 2 Design — Local-First Antivirus, Quarantine, Real OS Signatures & Download/USB Guard

> **Date:** 2026-12-25  
> **Status:** Approved  
> **Parent Spec:** [2026-12-25-krait-platform-design.md](2026-12-25-krait-platform-design.md) (§7 Wave 2) & [ARCHITECTURE.md](../../../ARCHITECTURE.md) (§4–8)  
> **Scope:** Full Wave 2 delivery across Windows 10/11, macOS 13+, and Linux — 6-layer local-first detection engine (`crates/krait-engine`), bundled offline YARA-X starter packs (`rules/`), real OS cryptographic signature verification & bounded RAM inspection (`crates/krait-platform`), ChaCha20-Poly1305 encrypted quarantine (`zeroize`), Ed25519 signed DB updater, strictly opt-in hash-only cloud lookup, in-app Download & USB Guard (`0%` background when closed), `krait-elevate` RAM scan dispatch, `krait-cli` security commands, and everyday-user **Security & Threats** UI + upgraded **Startup** trust badges.

---

## 1. Intent & Why

Wave 1 delivered Krait's everyday-user hygiene, storage/stale/duplicate cleanup, live process control, startup manager, hardware health, and scoped one-shot elevation (`krait-elevate`). Wave 2 delivers the core **anti-malware & threat protection** half of Krait while preserving every non-negotiable invariant:
- **100% Local-First & Zero Telemetry:** Works completely offline out of the box with bundled Apache-2.0 starter YARA-X rules; optional cloud lookup is strictly OFF by default and sends ONLY a 64-char SHA-256 hex digest on explicit user click.
- **Zero-Background-By-Default:** Download & USB Guard runs while the Krait window is open (toggleable, ON by default when open) and stops cleanly when Krait exits (`0%` background footprint until opt-in `kraitd` arrives in Wave 3).
- **Explainable Security for Everyday Users:** Every verdict (`0–29 Clean`, `30–64 Suspicious`, `65–100 Malicious`) leads with plain-language explanations and tucks technical evidence (layer weights, YARA rule, entropy, imports, SHA-256) into an expandable "Technical details" panel.
- **No False-Positive Storm:** Real OS cryptographic signature verification (`WinVerifyTrust`, macOS `codesign`/`SecStaticCodeCheckValidity`, Linux `dpkg`/`rpm`/`pacman`) suppresses noise on unmodified OS/vendor software AND upgrades Wave 1's Startup page from unverified metadata to genuine cryptographic trust statuses.

---

## 2. Approaches Considered & Selected

- **Selected — Single Cohesive Wave 2 Vertical Release:** Build OS signatures + bounded RAM reader (`krait-platform`) → `krait-engine` (6 layers, safe archive unpacker, encrypted quarantine, Ed25519 updater, opt-in cloud hash lookup, Download/USB Guard, bundled `rules/`) → `krait-elevate`/`krait-cli` → `SecurityPage` + upgraded `StartupPage`/`OverviewPage`.
- **Rejected — File Scanner Only (deferring OS signatures & RAM):** Without real OS signature verification, heuristic/entropy rules trigger noisy false positives on legitimate signed installers and leave Startup stuck on unverified metadata; without RAM inspection, sleeping/masqueraded processes cannot be audited.

---

## 3. Core Architecture & Key Design Decisions

### 3.1 6-Layer Detection & Scoring (`crates/krait-engine`)
Every scan produces a `ThreatVerdict` with normalized `score: u8` (`0..=100`), `verdict` (`0..=29 Clean`, `30..=64 Suspicious`, `65..=100 Malicious`), `signature_status`, and localized `Vec<EvidenceItem>`:
1. **Allowlist & Clean-File Cache:** User-allowlisted SHA-256 or path immediately yields `Clean (0)`. Unchanged clean files matching `(canonical_path, size_bytes, modified_unix_secs, db_version)` in `redb` skip deep layers.
2. **Layer 1 — SHA-256 Hash IOC DB (`fastbloom` + `redb`):** Exact known-bad hash match adds `+100`.
3. **Layer 2 — Compiled YARA-X Rules (`yara-x`):** Bundled offline Apache-2.0 starter rules (`rules/miners/`, `rules/scripts/`, `rules/persistence/`, `rules/test/eicar.yar`) + verified external packs; per-scan timeout prevents pathological regex stalls (`+60..+100`).
4. **Layer 3 — Static Binary Heuristics (`goblin`):** Zero-panic PE/ELF/Mach-O inspection — high section Shannon entropy (`>7.2`), known packers (`UPX`/`VMP`/`Themida`), suspicious API import combos (`VirtualAllocEx`+`WriteProcessMemory`+`CreateRemoteThread`, `GetLastInputInfo`+`CreateToolhelp32Snapshot`), magic-bytes vs extension masquerading (`invoice.pdf.exe`), large unsigned overlays (`+15..+45` additive).
5. **Layer 4 — Script & Cmdline Analysis:** `.ps1`, `.bat`, `.vbs`, `.sh`, `.py`, `.js`, `.applescript`, and process `argv` — `-EncodedCommand` UTF-16LE Base64 decoding, heavy obfuscation, `curl | sh`, `-WindowStyle Hidden`, `Add-MpPreference -ExclusionPath`, Stratum flags (`--pool`, `stratum+tcp`, `--donate-level`) (`+30..+70`).
6. **Layer 5 — On-Demand Process, RAM & Download/USB Guard:**
   - Masqueraded system process names (`svchost.exe`, `lsass.exe`, `launchd`, `kworker`, etc.) outside trusted OS directories (`+50..+80`).
   - Bounded readable RAM YARA-X scan (`max_region_bytes = 8 MiB`, `max_total_bytes = 64 MiB`): runs unprivileged on user-owned processes and via `krait-elevate` (`ElevatedRequest::ScanProcessMemory`) on explicit admin click — **scanning inside `krait-elevate` so zero raw process memory is ever written to disk**!
   - **Download & USB Guard (`notify` + removable drive polling):** Watches `Downloads`/`Desktop` and newly mounted removable drives **while Krait is open** (toggleable, ON by default when open; exits cleanly with `0%` background footprint when closed). Emits alerts only — never auto-deletes.
7. **Layer 6 — OS Cryptographic Trust Guard (`krait-platform::SignatureBackend`):**
   - Windows: `WinVerifyTrust` (`WINTRUST_ACTION_GENERIC_VERIFY_V2` + catalog lookup) + certificate publisher name.
   - macOS: `codesign --verify --deep --strict` / `SecStaticCodeCheckValidity` + Team/Authority info.
   - Linux: `dpkg`/`rpm`/`pacman` package ownership & integrity verification.
   - Valid unmodified vendor signature applies trust reduction (`-40` to `-60`; never overrides exact Layer 1 hash IOC or explicit EICAR/critical YARA match); invalid/tampered signature adds `+35`.
   - **Also upgrades Wave 1 `StartupAuditor` & `StartupPage`** from unverified metadata to genuine `SignatureStatus` badges (`Verified & Signed`, `Unsigned`, `Invalid / Tampered`).

### 3.2 Safe In-Memory Archive Inspector (`crates/krait-engine/src/archives.rs`)
- Inspects `.zip` and `.tar.gz` / `.tgz` strictly in bounded RAM buffers (never extracting untrusted archives to disk).
- Enforces hard limits (`ArchiveLimits`): `max_depth: 3`, `max_entry_bytes: 50 MiB`, `max_total_extracted_bytes: 100 MiB`, `max_compression_ratio: 100.0` (anti-zip-bomb), `max_entries: 500`, `per_file_timeout_secs: 5`. Zip-bomb or limit breach emits a localized suspicious/skipped evidence item without OOM or panic.

### 3.3 Hardened Encrypted Quarantine (`crates/krait-engine/src/quarantine.rs`)
- ACL-locked directory (`0700` on Unix, user+SYSTEM/Admin SDDL on Windows); encrypted `.kq` blobs stripped of execute permissions (`0600`).
- **ChaCha20-Poly1305** with a unique random 96-bit nonce per quarantined file and per-installation 256-bit master key held in `zeroize::Zeroizing<[u8; 32]>`.
- **Key storage (decided):** Windows protects the key file via DPAPI (`CryptProtectData`/`CryptUnprotectData`, zero user prompts) + user-only DACL; macOS/Linux store it in an owner-only `0600` file inside Krait's `0700` vault directory (avoiding recurring macOS Keychain password prompts on ad-hoc signed preview builds).
- Metadata stored in SQLite (`LocalStore`); supports 1-click **Restore** (validating destination path, never silently overwriting an existing file) and **Delete Permanently** (with confirmation).

### 3.4 Ed25519 Signed DB Updater & Strictly Opt-In Cloud Hash Lookup
- **Signed DB Updater (`ed25519-dalek`):** Verifies Ed25519 signature over canonical bundle manifest (`version`, `created_unix_secs`, `rules_sha256`, `hashes_sha256`) before importing external YARA-X rules or SHA-256 hash feeds; rejects unsigned, tampered, or downgrade bundles.
- **Opt-In Cloud Hash Lookup (OFF by default):** Explicit per-file button **"Check SHA-256 online"** on Suspicious/Malicious threat cards. Validates strictly `64` lowercase/uppercase hex characters (`^[0-9a-fA-F]{64}$`) — structurally incapable of transmitting filenames, paths, or file contents. Supports MalwareBazaar (free API) and optional VirusTotal v3 (user-supplied API key stored locally with DPAPI/`0600`, never echoed back in plaintext to the UI).

### 3.5 Everyday-User Security UI (`app/src/pages/SecurityPage.tsx`) & CLI (`krait-cli`)
- Adds 7th sidebar section **Security & Threats (`Защита и угрозы`)** with 4 sub-tabs: **Scanner**, **Quarantine**, **Allowlist**, and **Databases & Guard** (zero locked/Pro tabs).
- Quick Scan (Downloads + Desktop + Startup targets + Active Processes), Full Scan (incremental via Clean-File Cache), Custom Folder/USB Scan, Deep Process & RAM Scan.
- Threat cards show plain-language summary + expandable **"Technical details"** (exact layers, score breakdown, YARA rule, entropy, SHA-256), **"Move to Quarantine"**, **"Add to Allowlist"**, and (when enabled) **"Check SHA-256 online"**.
- `krait-cli` adds `krait scan`, `krait processes --deep`, `krait quarantine`, and `krait rules`.

---

## 4. Safety & Testing Constraints
- **NEVER commit live malware binaries** to the repository (`AGENTS.md` §1.5). All tests use synthetic benign fixtures (standard EICAR string, programmatically generated PE/ELF/Mach-O headers, harmless test scripts, synthetic zip-bombs).
- Zero `.unwrap()`, `.expect()`, or unchecked slice indexing on untrusted data in library crates; `unsafe` isolated strictly in `krait-platform` (WinVerifyTrust, DPAPI, `ReadProcessMemory`, `mach_vm_read`) with `// SAFETY:` comments.
- All 4 locales (`en`, `ru`, `es`, `zh-CN`) remain 100% key- and placeholder-synchronized.
