//! Local-first anti-malware detection engine components for Krait.

pub mod archives;
pub mod hash_db;
pub mod heuristics;
pub mod scanner;
pub mod scripts;
pub mod yara_engine;

pub use archives::{ArchiveLimits, inspect_archive_bytes, is_archive_path};
pub use hash_db::{CleanCacheKey, HashIocDb};
pub use heuristics::{analyze_binary_bytes, shannon_entropy};
pub use scanner::{ScanOptions, SecurityScanner};
pub use scripts::{analyze_script_or_cmdline, is_script_path};
pub use yara_engine::{BUNDLED_STARTER_VERSION, YaraEngine, YaraRuleHit};
