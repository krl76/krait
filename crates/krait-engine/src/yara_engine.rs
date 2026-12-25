//! Compiled YARA-X rule engine with bundled offline starter packs and bounded extra-dir loading.

use std::cmp::Reverse;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use krait_common::error::{KraitError, KraitResult};
use yara_x::{Compiler, MetaValue, Rules, Scanner, SourceCode};

/// Version identifier of the embedded offline starter rule pack.
pub const BUNDLED_STARTER_VERSION: &str = "starter-0.1.0";

const MAX_EXTRA_RULE_FILES: usize = 256;
const MAX_EXTRA_RULE_FILE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_EXTRA_DIR_DEPTH: usize = 4;
const DEFAULT_RULE_SEVERITY: i16 = 70;

const BUNDLED_RULE_PACKS: &[(&str, &str, &str)] = &[
    (
        "krait.miners",
        "rules/miners/krait_miners.yar",
        include_str!("../../../rules/miners/krait_miners.yar"),
    ),
    (
        "krait.scripts",
        "rules/scripts/krait_scripts.yar",
        include_str!("../../../rules/scripts/krait_scripts.yar"),
    ),
    (
        "krait.persistence",
        "rules/persistence/krait_persistence.yar",
        include_str!("../../../rules/persistence/krait_persistence.yar"),
    ),
    (
        "krait.test",
        "rules/test/eicar.yar",
        include_str!("../../../rules/test/eicar.yar"),
    ),
];

/// Metadata extracted for a single matching YARA-X rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YaraRuleHit {
    pub rule_name: String,
    pub severity_weight: i16,
    pub description: String,
    pub is_critical: bool,
}

/// Thread-safe compiled YARA-X ruleset that creates a fresh scanner per scan call.
pub struct YaraEngine {
    rules: Rules,
    rule_count: u64,
}

impl YaraEngine {
    /// Compiles only the embedded offline Apache-2.0 starter rule packs.
    pub fn compile_bundled_starter() -> KraitResult<Self> {
        Self::compile_with_extra_dir(None)
    }

    /// Compiles the bundled starter packs together with bounded `.yar`/`.yara` regular
    /// non-symlink files from `extra_dir`.
    pub fn compile_with_extra_dir(extra_dir: Option<&Path>) -> KraitResult<Self> {
        let mut compiler = Compiler::new();

        for (namespace, origin, source) in BUNDLED_RULE_PACKS {
            compiler.new_namespace(namespace);
            compiler
                .add_source(SourceCode::from(*source).with_origin(*origin))
                .map_err(|err| {
                    KraitError::InvalidInput(format!(
                        "failed to compile bundled YARA-X pack {origin}: {err}"
                    ))
                })?;
        }

        if let Some(dir) = extra_dir {
            let extra_files = collect_extra_rule_files(dir)?;
            for (idx, path) in extra_files.iter().enumerate() {
                let Some(source) = read_bounded_rule_file(path)? else {
                    continue;
                };
                let origin = path.display().to_string();
                compiler.new_namespace(&format!("extra.{idx}"));
                compiler
                    .add_source(SourceCode::from(source.as_str()).with_origin(origin.as_str()))
                    .map_err(|err| {
                        KraitError::InvalidInput(format!(
                            "failed to compile YARA-X rule file {}: {err}",
                            path.display()
                        ))
                    })?;
            }
        }

        let rules = compiler.build();
        let rule_count = u64::try_from(rules.iter().count()).unwrap_or(u64::MAX);
        Ok(Self { rules, rule_count })
    }

    /// Scans `bytes` using a fresh per-call `yara_x::Scanner` bounded by `timeout`.
    pub fn scan_bytes(&self, bytes: &[u8], timeout: Duration) -> KraitResult<Vec<YaraRuleHit>> {
        let mut scanner = Scanner::new(&self.rules);
        scanner.set_timeout(timeout);
        let results = scanner
            .scan(bytes)
            .map_err(|err| KraitError::InvalidInput(format!("YARA-X scan failed: {err}")))?;

        let mut hits = Vec::new();
        for rule in results.matching_rules() {
            let rule_name = rule.identifier().to_owned();
            let mut severity_weight = DEFAULT_RULE_SEVERITY;
            let mut description: Option<String> = None;
            let mut is_critical = false;

            for (key, value) in rule.metadata() {
                match (key, value) {
                    ("severity", MetaValue::Integer(raw)) => {
                        severity_weight = i16::try_from(raw)
                            .unwrap_or(if raw < 0 { 0 } else { 100 })
                            .clamp(0, 100);
                    }
                    ("description", MetaValue::String(text)) if !text.is_empty() => {
                        description = Some(text.to_owned());
                    }
                    ("critical", MetaValue::Bool(flag)) => {
                        is_critical = flag;
                    }
                    _ => {}
                }
            }

            hits.push(YaraRuleHit {
                description: description
                    .unwrap_or_else(|| format!("Matched YARA-X rule {rule_name}")),
                rule_name,
                severity_weight,
                is_critical,
            });
        }

        hits.sort_by(|left, right| {
            (
                Reverse(left.is_critical),
                Reverse(left.severity_weight),
                left.rule_name.as_str(),
            )
                .cmp(&(
                    Reverse(right.is_critical),
                    Reverse(right.severity_weight),
                    right.rule_name.as_str(),
                ))
        });

        Ok(hits)
    }

    /// Returns the total number of compiled YARA-X rules.
    #[must_use]
    pub fn rule_count(&self) -> u64 {
        self.rule_count
    }
}

fn collect_extra_rule_files(root: &Path) -> KraitResult<Vec<PathBuf>> {
    let root_meta = fs::metadata(root).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            KraitError::NotFound(format!(
                "YARA-X rule directory not found: {}",
                root.display()
            ))
        } else {
            KraitError::Io(err)
        }
    })?;
    if !root_meta.is_dir() {
        return Err(KraitError::InvalidInput(format!(
            "YARA-X rule path is not a directory: {}",
            root.display()
        )));
    }

    let mut files = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0_usize)];

    while let Some((dir, depth)) = stack.pop() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            let file_type = meta.file_type();

            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                if depth < MAX_EXTRA_DIR_DEPTH {
                    stack.push((path, depth + 1));
                }
                continue;
            }
            if !file_type.is_file() || !is_yara_extension(&path) {
                continue;
            }
            if meta.len() > MAX_EXTRA_RULE_FILE_BYTES {
                return Err(KraitError::InvalidInput(format!(
                    "YARA-X rule file exceeds {} bytes limit: {}",
                    MAX_EXTRA_RULE_FILE_BYTES,
                    path.display()
                )));
            }
            if files.len() >= MAX_EXTRA_RULE_FILES {
                return Err(KraitError::InvalidInput(format!(
                    "YARA-X rule directory exceeds maximum of {} rule files: {}",
                    MAX_EXTRA_RULE_FILES,
                    root.display()
                )));
            }
            files.push(path);
        }
    }

    files.sort();
    Ok(files)
}

fn read_bounded_rule_file(path: &Path) -> KraitResult<Option<String>> {
    let link_meta = fs::symlink_metadata(path)?;
    let link_ft = link_meta.file_type();
    if link_ft.is_symlink() || !link_ft.is_file() {
        return Ok(None);
    }

    let file = File::open(path)?;
    let file_meta = file.metadata()?;
    if !file_meta.is_file() {
        return Ok(None);
    }
    if file_meta.len() > MAX_EXTRA_RULE_FILE_BYTES {
        return Err(KraitError::InvalidInput(format!(
            "YARA-X rule file exceeds {} bytes limit: {}",
            MAX_EXTRA_RULE_FILE_BYTES,
            path.display()
        )));
    }

    let mut buffer = Vec::new();
    file.take(MAX_EXTRA_RULE_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut buffer)?;
    if u64::try_from(buffer.len()).unwrap_or(u64::MAX) > MAX_EXTRA_RULE_FILE_BYTES {
        return Err(KraitError::InvalidInput(format!(
            "YARA-X rule file grew beyond {} bytes limit while reading: {}",
            MAX_EXTRA_RULE_FILE_BYTES,
            path.display()
        )));
    }

    String::from_utf8(buffer).map(Some).map_err(|err| {
        KraitError::InvalidInput(format!(
            "YARA-X rule file is not valid UTF-8 ({}): {err}",
            path.display()
        ))
    })
}

fn is_yara_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("yar") || ext.eq_ignore_ascii_case("yara"))
}
