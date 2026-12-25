# Krait Wave 2 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build and verify Krait Wave 2 — a cross-platform (Windows 10/11, macOS 13+, Linux), 4-language, local-first 6-layer anti-malware & RAM/process scanner (`krait-engine`), real OS cryptographic signature verification (`krait-platform` + upgraded `StartupPage`), ChaCha20-Poly1305 encrypted quarantine (`zeroize`), Ed25519 signed DB updater, strictly opt-in hash-only cloud lookup, in-app Download & USB Guard, `krait-elevate` RAM scan dispatch, CLI commands, and everyday-user **Security & Threats** UI.

**Architecture:** Extends the existing Rust Edition 2024 workspace with `crates/krait-engine` and Apache-2.0 offline starter YARA-X rules (`rules/`), adds OS signature & bounded RAM traits to `crates/krait-platform`, extends `krait-elevate` to run bounded RAM YARA-X scans in-process (never writing raw process memory to disk), extends `krait-cli`, and wires typed Tauri 2 IPC + `SecurityPage` + upgraded `StartupPage`/`OverviewPage` in `app/`.

**Tech Stack:** Rust Edition 2024, `yara-x`, `goblin`, `redb`, `fastbloom`, `sha2`, `chacha20poly1305`, `ed25519-dalek`, `zeroize`, `rand`, `zip`, `flate2`, `tar`, `notify`, `reqwest` (`rustls-tls`), `windows` (`WinVerifyTrust`, `CryptProtectData`, `ReadProcessMemory`), macOS `codesign`/`mach2`, Linux `/proc/<pid>/mem` + `dpkg`/`rpm`/`pacman`, Tauri 2, React 19, TypeScript, Tailwind CSS, `react-i18next`, Vitest.

**Spec:** [docs/superpowers/specs/2026-12-25-krait-wave2-antivirus-design.md](../specs/2026-12-25-krait-wave2-antivirus-design.md)

## Global Constraints

- **No Live Malware Binaries:** Never commit live malware samples; tests MUST use synthetic benign fixtures (EICAR test string, generated PE/ELF/Mach-O headers, harmless scripts, synthetic zip-bombs).
- **Local-First & Zero Telemetry:** Works 100% offline with bundled starter `rules/`. Cloud hash lookup is strictly OFF by default, triggered only on explicit user click, and validates strictly `^[0-9a-fA-F]{64}$` (structurally impossible to send file contents or filenames).
- **Zero-Background-By-Default:** Download & USB Guard runs only while Krait's window is open (toggleable, ON by default when open) and stops cleanly on exit (`0%` background footprint).
- **Rust & Crypto Safety:** Zero `.unwrap()`, `.expect()`, or unchecked slice indexing on untrusted files, headers, archives, RAM chunks, or network/IPC responses; `thiserror` in libraries, `anyhow` only in binaries; `unsafe` isolated strictly in `crates/krait-platform` with `// SAFETY:` comments; quarantine master key held in `Zeroizing<[u8; 32]>`.
- **Archive & Scanner Bounds:** `max_depth: 3`, `max_entry_bytes: 50 MiB`, `max_total_extracted_bytes: 100 MiB`, `max_compression_ratio: 100.0`, `max_entries: 500`, `per_file_timeout_secs: 5`; RAM scan capped at `max_region_bytes: 8 MiB`, `max_total_bytes: 64 MiB`.
- **4-Language Parity (`en`, `ru`, `es`, `zh-CN`):** Every user-facing string & `EvidenceItem.summary` uses synchronized `LocalizedText` keys across `locales/{en,ru,es,zh-CN}/common.json`.
- **Governance & Checks:** `grace lint --path . --failOn warnings`, `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, Tauri tests, Vitest, Vite build.

## Review Focus

1. **Malformed/truncated PE/ELF/Mach-O binaries & zip-bombs:** Truncated headers, invalid section offsets, zero-length files, nested archives > depth 3, or a 1000:1 synthetic zip-bomb must NEVER panic, OOM, or extract to disk — they must return clean bounded results/evidence (pinned in Task 4).
2. **Quarantine key zeroization, symlink refusal & non-destructive restore:** Quarantining a symlink/junction or protected OS path must fail closed (`SafetyViolation`), encrypted `.kq` blobs must be non-executable (`0600`) and unreadable without the per-install key (DPAPI on Windows, `0600` on Unix), and restoring must never silently overwrite an existing file at the destination (pinned in Task 5).
3. **Ed25519 signature verification & downgrade protection:** Unsigned, corrupted, wrong-key, or older-version (`version <= current`) DB bundles must be rejected before modifying the active `redb`/YARA-X state (pinned in Task 5).
4. **Cloud hash lookup strict privacy invariant:** Calling cloud lookup while `enabled == false` or passing any non-64-hex-char string (like a filepath or filename) must fail before opening any HTTP socket (pinned in Task 5).
5. **Privilege & RAM boundary in `krait-elevate`:** `ElevatedRequest::ScanProcessMemory` must enforce strict `deny_unknown_fields`, reject oversized byte limits, scan RAM inside `krait-elevate` without writing raw memory to disk, and return only matched rule metadata (pinned in Task 1, Task 2, Task 6).

---

## File Structure Map

```text
krait/
├── Cargo.toml                                    # Add crates/krait-engine + Wave 2 shared deps
├── rules/                                        # Bundled Apache-2.0 offline starter YARA-X packs
│   ├── miners/krait_miners.yar
│   ├── scripts/krait_scripts.yar
│   ├── persistence/krait_persistence.yar
│   └── test/eicar.yar
├── locales/{en,ru,es,zh-CN}/common.json          # Synchronized Wave 2 security & trust keys
├── crates/
│   ├── krait-common/src/
│   │   ├── security.rs                           # ThreatVerdict, EvidenceItem, SignatureStatus, QuarantineEntry, AllowlistEntry, RuleDbStatus, SecuritySettings, CloudHashReport
│   │   ├── models.rs                             # StartupEntry gains signature_status: SignatureStatus
│   │   ├── elevation.rs                          # ElevatedRequest::ScanProcessMemory + ElevatedResponse::ProcessMemoryMatches
│   │   └── store.rs                              # SQLite tables: allowlist, quarantine_entries, rule_db_meta, security_settings
│   ├── krait-platform/src/
│   │   ├── traits.rs                             # SignatureBackend, MemoryBackend, SecretProtectionBackend
│   │   ├── parsers.rs                            # parse_codesign_output, parse_linux_pkg_verify, parse_proc_maps_line
│   │   ├── windows.rs                            # WinVerifyTrust (+ catalog), ReadProcessMemory/VirtualQueryEx, DPAPI protect/unprotect
│   │   ├── macos.rs                              # codesign --verify, mach_vm_read/libproc bounded reader
│   │   ├── linux.rs                              # dpkg/rpm/pacman verify, /proc/<pid>/maps+/mem bounded reader
│   │   └── mock.rs                               # MockSignatureBackend, MockMemoryBackend, MockSecretProtection
│   ├── krait-remediation/src/startup.rs          # Upgrade StartupAuditor::audit with real SignatureBackend
│   ├── krait-engine/
│   │   ├── Cargo.toml
│   │   └── src/{lib.rs, hash_db.rs, yara_engine.rs, heuristics.rs, scripts.rs, archives.rs, scanner.rs, quarantine.rs, updater.rs, cloud_lookup.rs, guard.rs}
│   ├── krait-elevate/src/dispatch.rs             # Handle ScanProcessMemory in-process (zero raw RAM on disk)
│   └── krait-cli/src/main.rs                     # krait scan, krait processes --deep, krait quarantine, krait rules
├── app/
│   ├── src-tauri/src/{state.rs, commands.rs, lib.rs}
│   └── src/
│       ├── types/krait.ts / api/tauri.ts / App.tsx / components/Sidebar.tsx
│       ├── pages/{SecurityPage.tsx, StartupPage.tsx, OverviewPage.tsx}
│       └── __tests__/security_and_signatures.test.tsx
└── .grace/ & .github/workflows/{ci.yml, release.yml}
```

---

### Task 1: Security Models, Score Aggregator, Elevation RAM Schema, SQLite Tables & 4-Locale Keys (`crates/krait-common`, `locales/`)

**Files:**
- Create: `crates/krait-common/src/security.rs`
- Modify: `crates/krait-common/src/{lib.rs, models.rs, elevation.rs, store.rs}`
- Modify: `crates/krait-common/tests/common_tests.rs`
- Modify: `locales/{en,ru,es,zh-CN}/common.json`

**Interfaces:**
- Consumes: existing `krait-common` (`KraitError`, `LocalizedText`, `LocalStore`, `ElevatedRequest`)
- Produces:
  - `krait_common::security`:
    - `SignatureStatus::{Verified { publisher: Option<String>, authority: String }, Unsigned, InvalidOrTampered { reason: String }, Unknown}`
    - `DetectionLayer::{HashIoc, YaraX, StaticHeuristics, ScriptCmdline, ProcessRam, TrustGuard, CloudHash}`
    - `EvidenceItem { pub layer: DetectionLayer, pub weight: i16, pub summary: LocalizedText, pub technical_detail: String }`
    - `VerdictKind::{Clean, Suspicious, Malicious}`
    - `ThreatVerdict { pub target_path: Option<PathBuf>, pub target_pid: Option<u32>, pub target_name: String, pub sha256: Option<String>, pub score: u8, pub verdict: VerdictKind, pub signature_status: SignatureStatus, pub evidence: Vec<EvidenceItem>, pub scanned_unix_secs: i64 }` + `ThreatVerdict::compute_score_and_verdict(evidence: &[EvidenceItem], allowlisted: bool) -> (u8, VerdictKind)` (exact thresholds: `0..=29 Clean`, `30..=64 Suspicious`, `65..=100 Malicious`; `allowlisted == true` -> `(0, Clean)`; clamps sum to `0..=100`, with exact `HashIoc` weight `>= 100` never reduced below `100` by `TrustGuard`!)
    - `QuarantineEntry`, `AllowlistKind::{Path, Sha256}`, `AllowlistEntry`, `RuleDbStatus`, `SecuritySettings { pub download_usb_guard_enabled: bool, pub cloud_lookup_enabled: bool, pub malwarebazaar_enabled: bool, pub virustotal_api_key_configured: bool }`, `CloudHashReport`, `RamRuleMatch { pub rule_name: String, pub severity_weight: i16, pub region_address: u64, pub region_size: u64 }`, `ScanMode::{Quick, Full, Custom, Usb}`, `SecurityScanReport`
  - `StartupEntry` adds `#[serde(default)] pub signature_status: SignatureStatus` (keeps `verified_signature: bool` synchronized!).
  - `ElevatedRequest` adds `ScanProcessMemory { pid: u32, name: String, max_region_bytes: usize, max_total_bytes: usize }` (with strict custom `Deserialize` rejecting unknown fields/duplicate keys and clamping/validating bounds).
  - `ElevatedResponse` adds `ProcessMemoryMatches { matches: Vec<RamRuleMatch>, scanned_bytes: u64, regions_scanned: u32 }`.
  - `LocalStore` adds: `list_allowlist`, `add_allowlist`, `remove_allowlist`, `is_allowlisted`, `insert_quarantine_entry`, `list_quarantine_entries`, `get_quarantine_entry`, `delete_quarantine_entry`, `load_rule_db_status`, `save_rule_db_status`, `load_security_settings`, `save_security_settings`.

- [ ] **Step 1: Write failing tests in `crates/krait-common/tests/common_tests.rs`**
  - `test_threat_verdict_scoring_thresholds_and_trust_override_rules`: verifies `0..=29 -> Clean`, `30..=64 -> Suspicious`, `65..=100 -> Malicious`, allowlist overrides to `(0, Clean)`, `TrustGuard (-50)` lowers heuristic score `+55 -> 5 (Clean)`, but `TrustGuard (-50)` does NOT suppress exact `HashIoc (+100)` (`100 -> Malicious`).
  - `test_elevated_scan_process_memory_strict_serde`: verifies `ScanProcessMemory` deserializes valid payload and rejects unknown fields / duplicate keys.
  - `test_local_store_wave2_security_tables_roundtrip`: persists and reloads `AllowlistEntry`, `QuarantineEntry`, `RuleDbStatus`, and `SecuritySettings` across SQLite reopen.
  - `test_all_four_locales_have_identical_keys`: passes with all new Wave 2 security/quarantine/signature/guard keys across `en`, `ru`, `es`, `zh-CN`.
- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test -p krait-common`
  - Expected: FAIL
- [ ] **Step 3: Implement `security.rs`, update `models.rs`, `elevation.rs`, `store.rs`, and add synchronized keys to `locales/{en,ru,es,zh-CN}/common.json`**
- [ ] **Step 4: Run workspace tests, clippy, and fmt**
  - Run: `cargo test --workspace; cargo clippy --workspace --all-targets -- -D warnings; cargo fmt --all -- --check`
  - Expected: PASS
- [ ] **Step 5: Commit**
  - Commit: `feat(common): add Wave 2 security models, verdict scoring, RAM elevation schema, and store tables`.

---

### Task 2: Real OS Signature Verification, Bounded RAM Reader, Secret Protection & Upgraded `StartupAuditor` (`crates/krait-platform`, `crates/krait-remediation`)

**Files:**
- Modify: `crates/krait-platform/Cargo.toml` (add Windows WinTrust/Crypt32/DPAPI features; macOS `mach2` if needed)
- Modify: `crates/krait-platform/src/{lib.rs, traits.rs, parsers.rs, mock.rs, windows.rs, macos.rs, linux.rs}`
- Modify: `crates/krait-platform/tests/platform_tests.rs`
- Modify: `crates/krait-remediation/src/startup.rs`, `crates/krait-remediation/tests/processes_and_startup_tests.rs`

**Interfaces:**
- Consumes: `krait_common::security::SignatureStatus`
- Produces:
  - `krait_platform::traits::SignatureBackend: Send + Sync`: `fn verify_file_signature(&self, path: &Path) -> KraitResult<SignatureStatus>;`
  - `krait_platform::traits::MemoryBackend: Send + Sync`: `fn read_process_memory_regions(&self, pid: u32, max_region_bytes: usize, max_total_bytes: usize) -> KraitResult<Vec<MemoryChunk>>;` (`MemoryChunk { pub base_address: u64, pub bytes: Vec<u8> }`)
  - `krait_platform::traits::SecretProtectionBackend: Send + Sync`: `fn protect_secret(&self, plaintext: &[u8]) -> KraitResult<Vec<u8>>;` / `fn unprotect_secret(&self, ciphertext: &[u8]) -> KraitResult<Vec<u8>>;` (Windows DPAPI `CryptProtectData`/`CryptUnprotectData` with `CRYPTPROTECT_UI_FORBIDDEN`; Unix passthrough because key file relies on `0700`/`0600` ACL without triggering macOS Keychain prompts)
  - Pure cross-OS parsers in `parsers.rs`: `parse_codesign_output(exit_ok: bool, stdout: &str, stderr: &str) -> SignatureStatus`, `parse_linux_pkg_verify(owner_ok: bool, pkg_name: &str, verify_stdout: &str, verify_ok: bool) -> SignatureStatus`, `parse_proc_maps_readable_regions(raw: &str) -> Vec<(u64, u64)>`
  - `PlatformBundle` gains `signatures: Arc<dyn SignatureBackend>`, `memory: Arc<dyn MemoryBackend>`, `secrets: Arc<dyn SecretProtectionBackend>`.
  - `StartupAuditor::audit(&self, backend: &dyn StartupBackend, sigs: &dyn SignatureBackend) -> KraitResult<Vec<StartupEntry>>` (sets real `signature_status` and derives `verified_signature` truthfully from `SignatureStatus::Verified { .. }`, never faking verification!).

- [ ] **Step 1: Write failing tests in `crates/krait-platform/tests/platform_tests.rs` and `crates/krait-remediation/tests/processes_and_startup_tests.rs`**
  - `test_parse_codesign_and_linux_pkg_and_proc_maps`: verifies macOS `codesign` valid/unsigned/invalid parsing, Linux `dpkg`/`rpm` valid vs modified-checksum (`..5......`) -> `InvalidOrTampered`, and `/proc/<pid>/maps` readable private region extraction.
  - `test_native_signature_verification_on_windows_system_binary_and_unsigned_temp_file`: on Windows verifies a real system binary (e.g., `cmd.exe` / `notepad.exe`) returns `SignatureStatus::Verified { .. }`, and a freshly written unsigned dummy file in `CARGO_TARGET_TMPDIR` returns `SignatureStatus::Unsigned`.
  - `test_native_secret_protection_roundtrip`: protects and unprotects a 32-byte key via `native_platform().secrets` and verifies round-trip equality (and on Windows ciphertext != plaintext).
  - `test_startup_auditor_populates_real_signature_status`: with `MockPlatform` signature responses (`Verified`, `Unsigned`, `InvalidOrTampered`), asserts `StartupAuditor::audit` sets `verified_signature == true` ONLY for `Verified` and `false` for `Unsigned`/`InvalidOrTampered`.
- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test -p krait-platform -p krait-remediation`
  - Expected: FAIL
- [ ] **Step 3: Implement `SignatureBackend`, `MemoryBackend`, `SecretProtectionBackend` across `windows.rs`, `macos.rs`, `linux.rs`, `parsers.rs`, `mock.rs`, and update `StartupAuditor::audit` + callers**
  - Every `unsafe` block in `windows.rs`/`macos.rs`/`linux.rs` has a `// SAFETY:` comment; zero `.unwrap()`/`.expect()`; update existing callers (`krait-cli`, `app/src-tauri`) to pass `&*platform.signatures` to `StartupAuditor::audit`.
- [ ] **Step 4: Run workspace + Tauri tests, clippy, and fmt**
  - Run: `cargo test --workspace; cargo clippy --workspace --all-targets -- -D warnings; cargo fmt --all -- --check`
  - Expected: PASS
- [ ] **Step 5: Commit**
  - Commit: `feat(platform,remediation): add OS signature verification, bounded RAM reader, DPAPI secrets, and verified startup badges`.

---

### Task 3: Offline Starter YARA-X Packs (`rules/`), Hash IOC DB (`redb` + `fastbloom`) & Clean-File Cache (`crates/krait-engine`)

**Files:**
- Modify: `Cargo.toml` (add `crates/krait-engine` to workspace `members`; add `yara-x`, `redb`, `fastbloom`, `sha2`, `hex`)
- Create: `rules/miners/krait_miners.yar`, `rules/scripts/krait_scripts.yar`, `rules/persistence/krait_persistence.yar`, `rules/test/eicar.yar`
- Create: `crates/krait-engine/Cargo.toml`, `crates/krait-engine/src/{lib.rs, hash_db.rs, yara_engine.rs}`
- Create: `crates/krait-engine/tests/rules_and_hashdb_tests.rs`

**Interfaces:**
- Consumes: `krait_common::{error::*, i18n::LocalizedText, security::*}`
- Produces:
  - `krait_engine::hash_db::HashIocDb`:
    - `open(path: &Path) -> KraitResult<Self>` (backed by `redb`, builds in-RAM `fastbloom::BloomFilter` on open)
    - `insert_hashes(&mut self, entries: &[([u8; 32], String)]) -> KraitResult<u64>` (SHA-256 bytes -> family label)
    - `lookup_sha256(&self, digest: &[u8; 32]) -> KraitResult<Option<String>>` (Bloom pre-filter -> exact `redb` lookup)
    - `is_clean_cached(&self, key: &CleanCacheKey) -> KraitResult<bool>` (`CleanCacheKey { path, size_bytes, modified_unix_secs, db_version }`)
    - `record_clean_cache(&self, key: &CleanCacheKey) -> KraitResult<()>`
    - `hash_count(&self) -> u64`
  - `krait_engine::yara_engine::YaraEngine`:
    - `compile_bundled_starter() -> KraitResult<Self>` (compiles embedded `rules/**/*.yar` via `include_str!`)
    - `compile_with_extra_dir(extra_dir: Option<&Path>) -> KraitResult<Self>` (loads bundled starter + optional verified external `.yar` rules)
    - `scan_bytes(&self, bytes: &[u8], timeout: Duration) -> KraitResult<Vec<YaraRuleHit>>` (`YaraRuleHit { pub rule_name: String, pub severity_weight: i16, pub description: String, pub is_critical: bool }`)
    - `rule_count(&self) -> u64`

- [ ] **Step 1: Write failing tests in `crates/krait-engine/tests/rules_and_hashdb_tests.rs`**
  - `test_bundled_starter_yara_rules_compile_and_detect_eicar_and_miner_strings_without_fp_on_benign`: compiles bundled starter rules, matches synthetic EICAR string (assembled at runtime via concatenation so no AV flags the source file!) and synthetic Stratum/XMRig config text, and asserts 0 hits on benign prose & benign JSON/Rust text.
  - `test_hash_ioc_db_bloom_redb_and_clean_file_cache_invalidation`: inserts synthetic SHA-256 IOCs into `CARGO_TARGET_TMPDIR` `redb`, verifies exact hit vs non-hit, verifies Clean-File Cache hit for unchanged `(path, size, mtime, db_ver)` and automatic miss when `mtime`, `size`, or `db_ver` changes.
- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test -p krait-engine --test rules_and_hashdb_tests`
  - Expected: FAIL
- [ ] **Step 3: Author high-atom-quality Apache-2.0 starter YARA-X rules in `rules/` and implement `hash_db.rs` & `yara_engine.rs`**
  - Note: In `rules/test/eicar.yar`, encode EICAR using hex bytes so host AV tools on developer machines don't quarantine the repo source file!
- [ ] **Step 4: Run tests, clippy, and fmt**
  - Run: `cargo test --workspace; cargo clippy --workspace --all-targets -- -D warnings; cargo fmt --all -- --check`
  - Expected: PASS
- [ ] **Step 5: Commit**
  - Commit: `feat(engine): add bundled starter YARA-X packs, Bloom+redb hash DB, and clean-file cache`.

---

### Task 4: Static Binary Heuristics (`goblin`), Script/Cmdline Analyzer, Safe In-Memory Archive Inspector & 6-Layer Scanner (`crates/krait-engine`)

**Files:**
- Modify: `crates/krait-engine/Cargo.toml` (add `goblin`, `zip`, `flate2`, `tar`, `jwalk`, `rayon`)
- Create: `crates/krait-engine/src/{heuristics.rs, scripts.rs, archives.rs, scanner.rs}`
- Modify: `crates/krait-engine/src/lib.rs`
- Create: `crates/krait-engine/tests/scanner_tests.rs`

**Interfaces:**
- Consumes: `krait_engine::{hash_db::HashIocDb, yara_engine::YaraEngine}`, `krait_common::{security::*, store::LocalStore}`, `krait_platform::traits::{ProcessBackend, SignatureBackend, MemoryBackend, ElevationLauncher}`
- Produces:
  - `krait_engine::heuristics::analyze_binary_bytes(path: &Path, bytes: &[u8]) -> Vec<EvidenceItem>` (Shannon entropy `>7.2`, packers `UPX`/`VMP`/`Themida`, suspicious PE/ELF/Mach-O imports, magic-bytes vs extension mismatch, large unsigned overlays; ZERO panics on truncated/corrupt buffers)
  - `krait_engine::scripts::analyze_script_or_cmdline(path_or_name: &str, text: &str) -> Vec<EvidenceItem>` (decodes `-EncodedCommand` UTF-16LE Base64, detects `curl | sh`, `-WindowStyle Hidden`, `Add-MpPreference -ExclusionPath`, Stratum flags)
  - `krait_engine::archives::{ArchiveLimits, inspect_archive_bytes(path: &Path, bytes: &[u8], limits: &ArchiveLimits, scan_inner: &dyn Fn(&str, &[u8]) -> KraitResult<Vec<EvidenceItem>>) -> KraitResult<Vec<EvidenceItem>>}` (in-memory ZIP & `.tar.gz`, anti-zip-bomb `max_compression_ratio: 100.0`, `max_depth: 3`, `max_entry_bytes: 50 MiB`, `max_total_extracted_bytes: 100 MiB`, `max_entries: 500`)
  - `krait_engine::scanner::{ScanOptions, SecurityScanner}`:
    - `scan_file(&self, path: &Path) -> KraitResult<ThreatVerdict>`
    - `scan_paths<F>(&self, roots: &[PathBuf], mode: ScanMode, cancel: &AtomicBool, on_progress: F) -> KraitResult<SecurityScanReport>`
    - `scan_processes_deep(&self, procs: &dyn ProcessBackend, include_ram: bool, elev: Option<&dyn ElevationLauncher>) -> KraitResult<Vec<ThreatVerdict>>` (checks process exe, masquerading system names outside trusted OS roots, cmdline, and optional bounded RAM YARA-X via `MemoryBackend` or `ElevatedRequest::ScanProcessMemory`)

- [ ] **Step 1: Write failing tests in `crates/krait-engine/tests/scanner_tests.rs`**
  - `test_heuristics_detects_double_extension_high_entropy_and_survives_truncated_pe`: synthetic PE header with `.UPX0` high-entropy section flags heuristics; `invoice.pdf.exe` with MZ header flags masquerading; truncated 12-byte `MZ...` and random corrupt bytes never panic.
  - `test_script_analyzer_decodes_powershell_encoded_command_and_stratum`: UTF-16LE Base64 `-EncodedCommand` containing `Add-MpPreference -ExclusionPath` flags high-confidence script evidence; benign `.ps1` yields 0 evidence.
  - `test_archive_inspector_catches_eicar_in_zip_and_blocks_zip_bomb`: benign ZIP containing EICAR inner file returns `Malicious`; synthetic 1000:1 zero-filled ZIP (zip-bomb exceeding `max_compression_ratio`) returns bounded suspicious evidence without OOM/panic; nested archive > depth 3 stops cleanly.
  - `test_six_layer_scanner_clean_cache_allowlist_and_signed_trust_suppression`: verifies Clean-File Cache skip on second scan, allowlist override to Clean (0), signed benign heuristic suppression vs unsigned flag, and masqueraded `svchost.exe` in temp directory flagged in `scan_processes_deep`.
- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test -p krait-engine --test scanner_tests`
  - Expected: FAIL
- [ ] **Step 3: Implement `heuristics.rs`, `scripts.rs`, `archives.rs`, and `scanner.rs`**
- [ ] **Step 4: Run tests, clippy, and fmt**
  - Run: `cargo test --workspace; cargo clippy --workspace --all-targets -- -D warnings; cargo fmt --all -- --check`
  - Expected: PASS
- [ ] **Step 5: Commit**
  - Commit: `feat(engine): add goblin heuristics, script analyzer, anti-zip-bomb archive inspector, and 6-layer scanner`.

---

### Task 5: Encrypted Quarantine (`ChaCha20-Poly1305` + `zeroize`), Ed25519 Signed DB Updater, Opt-In Cloud Hash Lookup & Download/USB Guard (`crates/krait-engine`)

**Files:**
- Modify: `crates/krait-engine/Cargo.toml` (add `chacha20poly1305`, `ed25519-dalek`, `zeroize`, `rand`, `notify`, `reqwest` with `rustls-tls` + `blocking` + `json`, `sysinfo`)
- Create: `crates/krait-engine/src/{quarantine.rs, updater.rs, cloud_lookup.rs, guard.rs}`
- Modify: `crates/krait-engine/src/lib.rs`
- Create: `crates/krait-engine/tests/vault_updater_cloud_guard_tests.rs`

**Interfaces:**
- Consumes: `krait_common::{error::*, safety::validate_cleanable_path, security::*, store::LocalStore}`, `krait_platform::traits::SecretProtectionBackend`, `krait_engine::{hash_db::HashIocDb, scanner::SecurityScanner}`
- Produces:
  - `krait_engine::quarantine::QuarantineVault`:
    - `open(vault_dir: &Path, secrets: Arc<dyn SecretProtectionBackend>) -> KraitResult<Self>` (creates `0700`/user-DACL dir, generates or loads 32-byte key wrapped in `Zeroizing<[u8; 32]>` via `SecretProtectionBackend`)
    - `quarantine_file(&self, path: &Path, verdict: &ThreatVerdict, store: &LocalStore, protected_extra: &[PathBuf]) -> KraitResult<QuarantineEntry>` (refuses protected paths & symlinks, encrypts with random 96-bit nonce + `ChaCha20-Poly1305` into non-exec `0600` `.kq` file, removes original only after `sync_all` + SQLite record)
    - `restore_file(&self, id: &str, dest_override: Option<&Path>, store: &LocalStore) -> KraitResult<PathBuf>` (refuses to silently overwrite an existing file at destination; decrypts, verifies Poly1305 auth tag & original SHA-256, writes restored file, removes `.kq` + DB row)
    - `delete_entry(&self, id: &str, store: &LocalStore) -> KraitResult<()>`
  - `krait_engine::updater::{SignedManifest, SignedDbUpdater}`:
    - `verify_and_apply_bundle(bundle_dir: &Path, trusted_public_key_bytes: &[u8; 32], current_version: Option<&str>, target_rules_dir: &Path, hash_db: &mut HashIocDb) -> KraitResult<RuleDbStatus>` (verifies Ed25519 signature over canonical manifest, verifies SHA-256 of `rules.yar` and `hashes.txt`, rejects downgrade `version <= current_version`, installs atomically)
  - `krait_engine::cloud_lookup::{CloudLookupClient, validate_sha256_hex(input: &str) -> KraitResult<String>}`:
    - `lookup_hash(&self, sha256: &str, settings: &SecuritySettings, vt_api_key: Option<&str>) -> KraitResult<Vec<CloudHashReport>>` (fails closed if `!settings.cloud_lookup_enabled` or invalid 64-hex-char SHA-256 BEFORE any HTTP call; supports injectable base URLs for offline mock-server unit tests!)
  - `krait_engine::guard::DownloadUsbGuard`:
    - `start<F>(watch_dirs: Vec<PathBuf>, scanner: Arc<SecurityScanner>, on_alert: F) -> KraitResult<Self>` (debounced `notify` watcher + removable drive arrival monitor; `Drop` / `stop()` shuts down cleanly with `0%` background threads left behind!)

- [ ] **Step 1: Write failing tests in `crates/krait-engine/tests/vault_updater_cloud_guard_tests.rs`**
  - `test_quarantine_encrypts_restores_verifies_integrity_and_blocks_symlinks_and_overwrite`: quarantines a synthetic test file, verifies `.kq` ciphertext does NOT contain plaintext, refuses restoring over an existing file, restores cleanly to empty path matching original SHA-256, and refuses quarantining a protected path or symlink/junction.
  - `test_ed25519_updater_accepts_valid_bundle_and_rejects_tampered_unsigned_or_downgrade`: generates an ephemeral Ed25519 keypair in test, signs a valid bundle -> installs rules + hashes; tampering 1 byte of `rules.yar`, modifying signature, or re-applying an older version all fail without mutating active rules/DB.
  - `test_cloud_lookup_fails_closed_when_disabled_or_non_hash_input`: asserts `enabled: false` returns error without network; passing `"C:\\Users\\a\\secret.docx"` or `"not-a-hash"` fails validation immediately; valid 64-hex hash against a local loopback mock HTTP server parses MalwareBazaar response cleanly.
  - `test_download_usb_guard_alerts_on_new_eicar_file_and_stops_cleanly`: starts guard on a `CARGO_TARGET_TMPDIR` folder, drops a synthetic EICAR file, receives alert callback with `VerdictKind::Malicious` without deleting the file, and calls `stop()` cleanly.
- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test -p krait-engine --test vault_updater_cloud_guard_tests`
  - Expected: FAIL
- [ ] **Step 3: Implement `quarantine.rs`, `updater.rs`, `cloud_lookup.rs`, and `guard.rs`**
  - Zero `.unwrap()`/`.expect()` in library code; verify master key is wrapped in `Zeroizing<[u8; 32]>` and never cloned unnecessarily.
- [ ] **Step 4: Run tests, clippy, and fmt**
  - Run: `cargo test --workspace; cargo clippy --workspace --all-targets -- -D warnings; cargo fmt --all -- --check`
  - Expected: PASS
- [ ] **Step 5: Commit**
  - Commit: `feat(engine): add ChaCha20-Poly1305 quarantine, Ed25519 updater, opt-in cloud hash lookup, and Download/USB guard`.

---

### Task 6: `krait-elevate` In-Process RAM Scan & `krait-cli` Wave 2 Security Commands (`crates/krait-elevate`, `crates/krait-cli`)

**Files:**
- Modify: `crates/krait-elevate/Cargo.toml`, `crates/krait-elevate/src/dispatch.rs`, `crates/krait-elevate/tests/elevate_security_tests.rs`
- Modify: `crates/krait-cli/Cargo.toml`, `crates/krait-cli/src/main.rs`, `crates/krait-cli/tests/cli_tests.rs`

**Interfaces:**
- Consumes: `krait_engine::{yara_engine::YaraEngine, scanner::*, quarantine::*, updater::*}`, `krait_common::elevation::{ElevatedRequest::ScanProcessMemory, ElevatedResponse::ProcessMemoryMatches}`
- Produces:
  - `krait-elevate`: handles `ElevatedRequest::ScanProcessMemory { pid, name, max_region_bytes, max_total_bytes }` by validating bounds (`<= 8 MiB` per region, `<= 64 MiB` total, `pid > 0`), reading memory via `platform.memory`, running `YaraEngine::compile_bundled_starter()` in-process, and returning ONLY `ProcessMemoryMatches { matches, scanned_bytes, regions_scanned }` (zero raw RAM bytes written to disk!).
  - `krait-cli`:
    - `krait scan --quick | --full | <PATH>... [--json]`
    - `krait processes --deep [--ram] [--json]`
    - `krait quarantine list | restore <ID> | delete <ID>`
    - `krait rules status | verify <BUNDLE_DIR> --pubkey <HEX>`

- [ ] **Step 1: Write failing tests in `elevate_security_tests.rs` and `cli_tests.rs`**
  - `test_elevate_scan_process_memory_bounds_and_yara_match`: rejects `pid == 0` or `max_total_bytes > 64 MiB`; with `MockMemoryBackend` returning a synthetic EICAR buffer, returns `ElevatedResponse::ProcessMemoryMatches` containing the EICAR rule match (never raw memory bytes).
  - `test_cli_scan_detects_synthetic_eicar_and_outputs_json_in_4_locales`: runs `krait scan <tmp_eicar> --json` and `--lang ru` and verifies `Malicious` verdict + localized evidence.
- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test -p krait-elevate -p krait-cli`
  - Expected: FAIL
- [ ] **Step 3: Implement `ScanProcessMemory` handler in `krait-elevate` and new subcommands in `krait-cli`**
- [ ] **Step 4: Run full Rust workspace checks**
  - Run: `cargo test --workspace; cargo clippy --workspace --all-targets -- -D warnings; cargo fmt --all -- --check`
  - Expected: PASS
- [ ] **Step 5: Commit**
  - Commit: `feat(elevate,cli): add in-process RAM YARA scan sidecar action and Wave 2 CLI commands`.

---

### Task 7: Tauri 2 Security IPC, `SecurityPage` & Upgraded `StartupPage` / `OverviewPage` UI (`app/`)

**Files:**
- Modify: `app/src-tauri/Cargo.toml`, `app/src-tauri/src/{state.rs, commands.rs, lib.rs}`, `app/src-tauri/tests/tauri_contract_tests.rs`
- Modify: `app/src/{types/krait.ts, api/tauri.ts, App.tsx}`, `app/src/components/Sidebar.tsx`
- Create: `app/src/pages/SecurityPage.tsx`
- Modify: `app/src/pages/{StartupPage.tsx, OverviewPage.tsx}`
- Create: `app/src/__tests__/security_and_signatures.test.tsx`
- Modify (as needed): `locales/{en,ru,es,zh-CN}/common.json`

**Interfaces:**
- Consumes: `krait-engine`, `krait-common::security`, `krait-platform`
- Produces:
  - Tauri IPC commands (`app/src-tauri/src/commands.rs` mirrored 1:1 in `app/src/api/tauri.ts`):
    `start_security_scan`, `cancel_security_scan`, `scan_processes_deep`, `quarantine_threat`, `list_quarantine`, `restore_quarantine`, `delete_quarantine`, `list_allowlist`, `add_allowlist_entry`, `remove_allowlist_entry`, `get_rule_db_status`, `apply_signed_db_bundle`, `get_security_settings`, `save_security_settings`, `set_virustotal_api_key`, `lookup_cloud_hash`, `set_download_usb_guard`
  - Tauri events: `"krait://security-scan-progress"`, `"krait://guard-alert"`
  - App close handler stops `DownloadUsbGuard` cleanly on exit (`0%` background footprint).
  - `Sidebar.tsx`: 7 working sections (`overview`, `security`, `storage`, `processes`, `startup`, `hardware`, `settings`) — zero locked/Pro tabs.
  - `SecurityPage.tsx`: 4 sub-tabs (**Scanner**, **Quarantine**, **Allowlist**, **Databases & Guard**), Quick/Full/Custom-USB/Deep-Process-RAM scan actions, human-friendly Threat Cards with collapsible **"Technical details"** (exact layers, weights, YARA rule, entropy, SHA-256), Quarantine/Allowlist buttons, opt-in **"Check SHA-256 online"** button (hidden/disabled unless user enabled cloud lookup in Databases & Guard), and Download & USB Guard toggle (clearly stating "active while Krait is open; 0% in background when closed").
  - `StartupPage.tsx`: upgraded from Wave 1 unverified label to real cryptographic signature badges (`Verified & Signed` emerald + publisher, `Unsigned` neutral, `Invalid / Tampered` rose, `Unknown` neutral).
  - `OverviewPage.tsx`: adds Security card (rule pack status, guard status, quick jump to Security scan).

- [ ] **Step 1: Write failing tests in `app/src-tauri/tests/tauri_contract_tests.rs` and `app/src/__tests__/security_and_signatures.test.tsx`**
  - Tauri contract test: exercises `start_security_scan_core` on a `CARGO_TARGET_TMPDIR` EICAR fixture -> `quarantine_threat_core` -> `list_quarantine_core` -> `restore_quarantine_core`, and verifies `lookup_cloud_hash_core` fails closed when disabled.
  - Vitest tests (`security_and_signatures.test.tsx`):
    - `test_security_scanner_renders_explainable_verdict_and_quarantines`: shows plain-language threat card, expands Technical Details showing YARA rule & SHA-256, quarantines item and verifies Quarantine tab lists it with Restore & Delete Permanently (gated by `ConfirmModal`).
    - `test_cloud_hash_lookup_hidden_or_disabled_by_default_and_explicit_when_opted_in`: verifies zero cloud calls occur by default; after enabling opt-in toggle, clicking **"Check SHA-256 online"** sends ONLY the 64-char SHA-256 hash.
    - `test_startup_page_displays_real_cryptographic_signature_badges`: verifies `Verified`, `Unsigned`, and `InvalidOrTampered` badges render distinctly and localized across `StartupPage`.
    - Update `app_shell.test.tsx` to assert 7 working nav sections (zero locked/Pro tabs) across all 4 locales.
- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test --manifest-path app/src-tauri/Cargo.toml` and `npm --prefix app test -- --run`
  - Expected: FAIL
- [ ] **Step 3: Implement Tauri commands/state, `SecurityPage.tsx`, upgraded `StartupPage.tsx`/`OverviewPage.tsx`/`Sidebar.tsx`/`App.tsx`, and keep all 4 locale bundles 100% synchronized**
- [ ] **Step 4: Run full Rust + Tauri + Vitest + Vite checks**
  - Run: `powershell -ExecutionPolicy Bypass -File scripts/stage-sidecar.ps1`, `cargo test --workspace`, `cargo test --manifest-path app/src-tauri/Cargo.toml`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo clippy --manifest-path app/src-tauri/Cargo.toml --all-targets -- -D warnings`, `npm --prefix app test -- --run`, `npm --prefix app run build`
  - Expected: PASS
- [ ] **Step 5: Commit**
  - Commit: `feat(app): add Security & Threats UI, quarantine/allowlist management, and verified startup signature badges`.

---

### Task 8: Crypto/Zeroize Audit, `.grace/` & Docs Sync, CI Update & End-to-End Wave 2 Verification

**Files:**
- Modify: `.grace/graph/main.xml`, `.grace/verification/main.xml`, `.grace/context/requirements.xml`, `.grace/context/technology.xml`
- Modify: `.github/workflows/ci.yml` (add `rules/` YARA-X compile check + verify zero live binary samples committed under `rules/` or `tests/`)
- Modify: `README.md`, `README.ru.md`, `README.es.md`, `README.zh-CN.md` (check off Wave 1 & Wave 2 milestones accurately)

**Interfaces:**
- Consumes: entire Wave 2 workspace, `rules/`, `app/`, `.grace/`
- Produces: passing `grace lint --path . --failOn warnings`, updated 3-OS CI with `krait-engine` coverage, verified crypto/zeroize/no-panic audit across `crates/krait-engine` and `crates/krait-platform`.

- [ ] **Step 1: Audit `krait-engine` & `krait-platform` security invariants**
  - Verify zero `.unwrap()` / `.expect()` / unchecked indexing on untrusted input in production code; verify `Zeroizing` wraps quarantine master key and VirusTotal API key; verify every `unsafe` block has a `// SAFETY:` comment; verify zero live malware binaries exist in repo.
- [ ] **Step 2: Synchronize `.grace/`, `.github/workflows/ci.yml`, and 4 `README*.md` files**
- [ ] **Step 3: Run full mandatory local verification suite**
  - Run:
    ```powershell
    grace lint --path . --failOn warnings
    powershell -ExecutionPolicy Bypass -File scripts/stage-sidecar.ps1
    cargo fmt --all -- --check
    cargo fmt --manifest-path app/src-tauri/Cargo.toml -- --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo clippy --manifest-path app/src-tauri/Cargo.toml --all-targets -- -D warnings
    cargo test --workspace
    cargo test --manifest-path app/src-tauri/Cargo.toml
    npm --prefix app test -- --run
    npm --prefix app run build
    ```
  - Expected: Every single command exits 0 with zero errors and zero warnings.
- [ ] **Step 4: Commit**
  - Commit: `chore(wave2): finalize GRACE governance, CI checks, and docs for Wave 2 antivirus release`.
