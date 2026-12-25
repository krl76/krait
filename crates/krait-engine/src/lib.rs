//! Local-first anti-malware detection engine components for Krait.

pub mod archives;
pub mod cloud_lookup;
pub mod guard;
pub mod hash_db;
pub mod heuristics;
pub mod quarantine;
pub mod scanner;
pub mod scripts;
pub mod updater;
pub mod yara_engine;

pub use archives::{ArchiveLimits, inspect_archive_bytes, is_archive_path};
pub use cloud_lookup::{
    CloudLookupClient, DEFAULT_MALWAREBAZAAR_URL, DEFAULT_VIRUSTOTAL_BASE_URL, validate_sha256_hex,
};
pub use guard::DownloadUsbGuard;
pub use hash_db::{CleanCacheKey, HashIocDb};
pub use heuristics::{analyze_binary_bytes, shannon_entropy};
pub use quarantine::QuarantineVault;
pub use scanner::{ProcessDeepScanReport, ScanOptions, SecurityScanner};
pub use scripts::{analyze_script_or_cmdline, is_script_path};
pub use updater::{SignedDbUpdater, SignedManifest, canonical_manifest_bytes};
pub use yara_engine::{BUNDLED_STARTER_VERSION, YaraEngine, YaraRuleHit};
