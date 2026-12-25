//! Ed25519-signed offline database updater for YARA-X rules and SHA-256 hash IOC packs.

use std::cmp::Ordering;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signature, VerifyingKey};
use krait_common::error::{KraitError, KraitResult};
use krait_common::security::RuleDbStatus;
use rand::TryRngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::cloud_lookup::validate_sha256_hex;
use crate::hash_db::HashIocDb;
use crate::quarantine::{
    is_symlink_or_reparse, read_regular_file_bounded, unix_now_secs, write_file_atomic_private,
};
use crate::yara_engine::YaraEngine;

const MANIFEST_DOMAIN_PREFIX: &[u8] = b"KRAIT-MANIFEST-V1\n";
const MAX_MANIFEST_BYTES: u64 = 256 * 1024;
const MAX_SIG_BYTES: u64 = 1024;
const MAX_RULE_BUNDLE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_HASH_BUNDLE_BYTES: u64 = 32 * 1024 * 1024;

/// Signed metadata describing an offline Krait rule and hash database bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedManifest {
    pub version: String,
    pub key_id: String,
    pub created_unix_secs: i64,
    pub rules_file: Option<String>,
    pub rules_sha256: Option<String>,
    pub hashes_file: Option<String>,
    pub hashes_sha256: Option<String>,
}

/// Produces the deterministic, domain-separated byte payload signed with Ed25519.
pub fn canonical_manifest_bytes(manifest: &SignedManifest) -> KraitResult<Vec<u8>> {
    let json = serde_json::to_vec(manifest).map_err(|err| {
        KraitError::InvalidInput(format!("failed to serialize rule update manifest: {err}"))
    })?;
    let mut out = Vec::with_capacity(MANIFEST_DOMAIN_PREFIX.len().saturating_add(json.len()));
    out.extend_from_slice(MANIFEST_DOMAIN_PREFIX);
    out.extend_from_slice(&json);
    Ok(out)
}

/// Verifies Ed25519-signed offline update bundles before installing rules or importing hashes.
pub struct SignedDbUpdater;

impl SignedDbUpdater {
    /// Verifies `manifest.json` + `manifest.sig` against `trusted_public_key`, rejects version
    /// downgrades (pass `None` when upgrading from the bundled starter pack; `Some(ver)` expects
    /// a numeric dot-separated version such as `"1.0.0"`), validates file names and SHA-256
    /// digests, compiles candidate YARA-X rules in isolation, and atomically applies the update.
    pub fn verify_and_apply_bundle(
        bundle_dir: &Path,
        trusted_public_key: &[u8; 32],
        current_version: Option<&str>,
        target_rules_dir: &Path,
        hash_db: &mut HashIocDb,
    ) -> KraitResult<RuleDbStatus> {
        let bundle_meta = fs::symlink_metadata(bundle_dir)?;
        if is_symlink_or_reparse(&bundle_meta) || !bundle_meta.file_type().is_dir() {
            return Err(KraitError::InvalidInput(format!(
                "update bundle path must be a real non-symlink directory: {}",
                bundle_dir.display()
            )));
        }

        let manifest_path = bundle_dir.join("manifest.json");
        let sig_path = bundle_dir.join("manifest.sig");
        let manifest_bytes = read_bundle_file(&manifest_path, MAX_MANIFEST_BYTES)?;
        let sig_bytes = read_bundle_file(&sig_path, MAX_SIG_BYTES)?;

        let manifest: SignedManifest = serde_json::from_slice(&manifest_bytes).map_err(|err| {
            KraitError::InvalidInput(format!("malformed update manifest.json: {err}"))
        })?;

        let signature = parse_ed25519_signature(&sig_bytes)?;
        let verifying_key = VerifyingKey::from_bytes(trusted_public_key).map_err(|err| {
            KraitError::InvalidInput(format!("invalid trusted Ed25519 public key: {err}"))
        })?;
        let canonical = canonical_manifest_bytes(&manifest)?;
        verifying_key
            .verify_strict(&canonical, &signature)
            .map_err(|_| {
                KraitError::InvalidInput(
                    "Ed25519 signature verification failed for update manifest".to_owned(),
                )
            })?;

        if manifest.key_id.trim().is_empty() {
            return Err(KraitError::InvalidInput(
                "update manifest key_id must not be empty".to_owned(),
            ));
        }

        let _parsed_new = parse_version(&manifest.version)?;
        if let Some(current) = current_version
            && compare_versions(&manifest.version, current)? != Ordering::Greater
        {
            return Err(KraitError::InvalidInput(format!(
                "refusing downgrade or non-increasing rule DB version: {} <= {}",
                manifest.version, current
            )));
        }

        let rules_spec = validate_optional_file_pair(
            manifest.rules_file.as_deref(),
            manifest.rules_sha256.as_deref(),
            "rules",
            true,
        )?;
        let hashes_spec = validate_optional_file_pair(
            manifest.hashes_file.as_deref(),
            manifest.hashes_sha256.as_deref(),
            "hashes",
            false,
        )?;

        let rules_payload = match rules_spec {
            Some((file_name, expected_sha256)) => {
                let path = bundle_dir.join(file_name);
                let bytes = read_bundle_file(&path, MAX_RULE_BUNDLE_BYTES)?;
                verify_sha256(&bytes, &expected_sha256, file_name)?;
                let _ = std::str::from_utf8(&bytes).map_err(|err| {
                    KraitError::InvalidInput(format!(
                        "rule file {file_name} is not valid UTF-8: {err}"
                    ))
                })?;
                Some((file_name.to_owned(), bytes))
            }
            None => None,
        };

        let parsed_hashes = match hashes_spec {
            Some((file_name, expected_sha256)) => {
                let path = bundle_dir.join(file_name);
                let bytes = read_bundle_file(&path, MAX_HASH_BUNDLE_BYTES)?;
                verify_sha256(&bytes, &expected_sha256, file_name)?;
                let text = std::str::from_utf8(&bytes).map_err(|err| {
                    KraitError::InvalidInput(format!(
                        "hashes file {file_name} is not valid UTF-8: {err}"
                    ))
                })?;
                parse_hash_ioc_list(text)?
            }
            None => Vec::new(),
        };

        // Compile candidate rule in an isolated staging directory before touching target_rules_dir.
        if let Some((ref file_name, ref bytes)) = rules_payload {
            validate_yara_rule_in_staging(file_name, bytes)?;
        }

        // Check target_rules_dir is safe before creating or mutating it.
        let installed_backup = if let Some((ref file_name, ref bytes)) = rules_payload {
            ensure_real_directory(target_rules_dir)?;
            let dest = target_rules_dir.join(file_name);
            let backup = match fs::symlink_metadata(&dest) {
                Ok(meta) => {
                    if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
                        return Err(KraitError::InvalidInput(format!(
                            "refusing to overwrite symlink, reparse point, or non-regular rule file: {}",
                            dest.display()
                        )));
                    }
                    Some(read_regular_file_bounded(
                        &dest,
                        &meta,
                        MAX_RULE_BUNDLE_BYTES,
                    )?)
                }
                Err(err) if err.kind() == ErrorKind::NotFound => None,
                Err(err) => return Err(KraitError::Io(err)),
            };
            write_file_atomic_private(target_rules_dir, &dest, bytes)?;
            Some((dest, backup))
        } else {
            None
        };

        let extra_dir = match fs::symlink_metadata(target_rules_dir) {
            Ok(meta) if !is_symlink_or_reparse(&meta) && meta.file_type().is_dir() => {
                Some(target_rules_dir)
            }
            _ => None,
        };
        let compiled_engine = match YaraEngine::compile_with_extra_dir(extra_dir) {
            Ok(engine) => engine,
            Err(err) => {
                rollback_installed_rule(target_rules_dir, installed_backup);
                return Err(err);
            }
        };

        if let Err(err) = hash_db.insert_hashes(&parsed_hashes) {
            rollback_installed_rule(target_rules_dir, installed_backup);
            return Err(err);
        }

        Ok(RuleDbStatus {
            version: manifest.version,
            rule_count: compiled_engine.rule_count(),
            hash_count: hash_db.hash_count(),
            signed_by_key_id: Some(manifest.key_id),
            updated_unix_secs: unix_now_secs(),
            using_bundled_starter: false,
        })
    }
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn validate_yara_rule_in_staging(file_name: &str, bytes: &[u8]) -> KraitResult<()> {
    let mut rand_bytes = [0_u8; 8];
    OsRng
        .try_fill_bytes(&mut rand_bytes)
        .map_err(|err| KraitError::Io(std::io::Error::other(format!("OS CSPRNG failed: {err}"))))?;
    let staging =
        std::env::temp_dir().join(format!("krait_rule_stage_{}", hex::encode(rand_bytes)));
    fs::create_dir(&staging)?;
    let _guard = TempDirGuard(staging.clone());
    fs::write(staging.join(file_name), bytes)?;
    let _ = YaraEngine::compile_with_extra_dir(Some(&staging))?;
    Ok(())
}

fn rollback_installed_rule(
    target_rules_dir: &Path,
    installed_backup: Option<(PathBuf, Option<Vec<u8>>)>,
) {
    let Some((dest, backup)) = installed_backup else {
        return;
    };
    match backup {
        Some(prev_bytes) => {
            let _ = write_file_atomic_private(target_rules_dir, &dest, &prev_bytes);
        }
        None => {
            let _ = fs::remove_file(&dest);
        }
    }
}

fn ensure_real_directory(dir: &Path) -> KraitResult<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
                return Err(KraitError::InvalidInput(format!(
                    "target rules directory must be a real non-symlink directory: {}",
                    dir.display()
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            fs::create_dir_all(dir)?;
            Ok(())
        }
        Err(err) => Err(KraitError::Io(err)),
    }
}

fn read_bundle_file(path: &Path, max_bytes: u64) -> KraitResult<Vec<u8>> {
    let meta = fs::symlink_metadata(path).map_err(|err| {
        if err.kind() == ErrorKind::NotFound {
            KraitError::NotFound(path.display().to_string())
        } else {
            KraitError::Io(err)
        }
    })?;
    if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
        return Err(KraitError::InvalidInput(format!(
            "refusing to read symlink, reparse point, or non-regular bundle file: {}",
            path.display()
        )));
    }
    read_regular_file_bounded(path, &meta, max_bytes)
}

fn parse_ed25519_signature(bytes: &[u8]) -> KraitResult<Signature> {
    if bytes.len() == 64 {
        let arr: [u8; 64] = bytes.try_into().map_err(|_| {
            KraitError::InvalidInput("invalid 64-byte Ed25519 signature".to_owned())
        })?;
        return Ok(Signature::from_bytes(&arr));
    }

    let text = std::str::from_utf8(bytes)
        .map_err(|_| {
            KraitError::InvalidInput(
                "Ed25519 signature must be 64 raw bytes or 128 hex characters".to_owned(),
            )
        })?
        .trim();
    if text.len() != 128 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(KraitError::InvalidInput(
            "Ed25519 signature must be 64 raw bytes or 128 hex characters".to_owned(),
        ));
    }
    let decoded = hex::decode(text).map_err(|err| {
        KraitError::InvalidInput(format!("failed to decode hex Ed25519 signature: {err}"))
    })?;
    let arr: [u8; 64] = decoded.as_slice().try_into().map_err(|_| {
        KraitError::InvalidInput("decoded Ed25519 signature must be 64 bytes".to_owned())
    })?;
    Ok(Signature::from_bytes(&arr))
}

fn validate_optional_file_pair<'a>(
    file: Option<&'a str>,
    sha256: Option<&'a str>,
    kind: &str,
    require_yara_ext: bool,
) -> KraitResult<Option<(&'a str, String)>> {
    match (file, sha256) {
        (None, None) => Ok(None),
        (Some(name), Some(hash)) => {
            validate_simple_filename(name, require_yara_ext)?;
            let normalized = validate_sha256_hex(hash)?;
            Ok(Some((name, normalized)))
        }
        _ => Err(KraitError::InvalidInput(format!(
            "manifest {kind}_file and {kind}_sha256 must either both be set or both be omitted"
        ))),
    }
}

fn validate_simple_filename(name: &str, require_yara_ext: bool) -> KraitResult<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.trim() != name
        || name.contains(['/', '\\', ':', '\0'])
        || name.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(KraitError::InvalidInput(format!(
            "unsafe filename in update manifest: {name}"
        )));
    }
    if require_yara_ext {
        let lower = name.to_ascii_lowercase();
        if !lower.ends_with(".yar") && !lower.ends_with(".yara") {
            return Err(KraitError::InvalidInput(format!(
                "rule filename in manifest must end with .yar or .yara: {name}"
            )));
        }
    }
    Ok(())
}

fn verify_sha256(bytes: &[u8], expected_lower_hex: &str, label: &str) -> KraitResult<()> {
    let actual = hex::encode(Sha256::digest(bytes));
    if actual != expected_lower_hex {
        return Err(KraitError::InvalidInput(format!(
            "SHA-256 mismatch for update bundle file {label}"
        )));
    }
    Ok(())
}

fn parse_hash_ioc_list(text: &str) -> KraitResult<Vec<([u8; 32], String)>> {
    let mut entries = Vec::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (hex_part, label_part) = match line.find(|c: char| c.is_ascii_whitespace() || c == ',')
        {
            Some(pos) => {
                let h = line.get(..pos).unwrap_or(line);
                let rest = line
                    .get(pos..)
                    .unwrap_or("")
                    .trim_start_matches(|c: char| c.is_ascii_whitespace() || c == ',');
                (h, rest)
            }
            None => (line, ""),
        };
        let normalized = validate_sha256_hex(hex_part).map_err(|_| {
            KraitError::InvalidInput(format!(
                "invalid SHA-256 entry on line {} of hashes file",
                idx.saturating_add(1)
            ))
        })?;
        let decoded = hex::decode(&normalized).map_err(|err| {
            KraitError::InvalidInput(format!(
                "failed to decode SHA-256 on line {}: {err}",
                idx.saturating_add(1)
            ))
        })?;
        let digest: [u8; 32] = decoded
            .as_slice()
            .try_into()
            .map_err(|_| KraitError::InvalidInput("SHA-256 digest must be 32 bytes".to_owned()))?;
        let label = if label_part.trim().is_empty() {
            "imported".to_owned()
        } else {
            label_part.trim().to_owned()
        };
        entries.push((digest, label));
    }
    Ok(entries)
}

fn compare_versions(candidate: &str, current: &str) -> KraitResult<Ordering> {
    let left = parse_version(candidate)?;
    let right = parse_version(current)?;
    let max_len = left.len().max(right.len());
    for idx in 0..max_len {
        let l = left.get(idx).copied().unwrap_or(0);
        let r = right.get(idx).copied().unwrap_or(0);
        match l.cmp(&r) {
            Ordering::Equal => continue,
            other => return Ok(other),
        }
    }
    Ok(Ordering::Equal)
}

fn parse_version(raw: &str) -> KraitResult<Vec<u64>> {
    if raw.is_empty() {
        return Err(KraitError::InvalidInput(
            "version string must not be empty".to_owned(),
        ));
    }
    let mut parts = Vec::new();
    for seg in raw.split('.') {
        if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit()) {
            return Err(KraitError::InvalidInput(format!(
                "invalid numeric version string: {raw}"
            )));
        }
        let num = seg.parse::<u64>().map_err(|_| {
            KraitError::InvalidInput(format!("version component out of range: {raw}"))
        })?;
        parts.push(num);
    }
    Ok(parts)
}
