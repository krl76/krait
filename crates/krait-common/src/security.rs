//! Shared Wave 2 anti-malware, signature, quarantine, allowlist, updater, and cloud lookup DTOs.

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;

use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use crate::i18n::LocalizedText;

/// Cryptographic or package-manager verification status for an executable or artifact.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
#[serde(tag = "status")]
pub enum SignatureStatus {
    Verified {
        publisher: Option<String>,
        authority: String,
    },
    Unsigned,
    InvalidOrTampered {
        reason: String,
    },
    #[default]
    Unknown,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawVerifiedSignature {
    publisher: Option<String>,
    authority: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInvalidSignature {
    reason: String,
}

impl<'de> Deserialize<'de> for SignatureStatus {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct SignatureStatusVisitor;

        impl<'de> Visitor<'de> for SignatureStatusVisitor {
            type Value = SignatureStatus;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a tagged SignatureStatus JSON object with no unknown fields")
            }

            fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut fields: BTreeMap<String, serde_json::Value> = BTreeMap::new();
                while let Some((key, value)) = access.next_entry::<String, serde_json::Value>()? {
                    if fields.insert(key.clone(), value).is_some() {
                        return Err(de::Error::custom(format!("duplicate field `{key}`")));
                    }
                }

                let tag_value = fields
                    .remove("status")
                    .ok_or_else(|| de::Error::missing_field("status"))?;
                let tag = tag_value
                    .as_str()
                    .ok_or_else(|| de::Error::custom("field `status` must be a string"))?;

                match tag {
                    "Verified" => {
                        let map: serde_json::Map<String, serde_json::Value> =
                            fields.into_iter().collect();
                        let raw: RawVerifiedSignature =
                            serde_json::from_value(serde_json::Value::Object(map))
                                .map_err(de::Error::custom)?;
                        Ok(SignatureStatus::Verified {
                            publisher: raw.publisher,
                            authority: raw.authority,
                        })
                    }
                    "Unsigned" => {
                        if let Some(extra) = fields.keys().next() {
                            return Err(de::Error::unknown_field(extra, &["status"]));
                        }
                        Ok(SignatureStatus::Unsigned)
                    }
                    "InvalidOrTampered" => {
                        let map: serde_json::Map<String, serde_json::Value> =
                            fields.into_iter().collect();
                        let raw: RawInvalidSignature =
                            serde_json::from_value(serde_json::Value::Object(map))
                                .map_err(de::Error::custom)?;
                        Ok(SignatureStatus::InvalidOrTampered { reason: raw.reason })
                    }
                    "Unknown" => {
                        if let Some(extra) = fields.keys().next() {
                            return Err(de::Error::unknown_field(extra, &["status"]));
                        }
                        Ok(SignatureStatus::Unknown)
                    }
                    other => Err(de::Error::unknown_variant(
                        other,
                        &["Verified", "Unsigned", "InvalidOrTampered", "Unknown"],
                    )),
                }
            }
        }

        deserializer.deserialize_map(SignatureStatusVisitor)
    }
}

/// Detection layer that produced an [`EvidenceItem`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DetectionLayer {
    HashIoc,
    YaraX,
    StaticHeuristics,
    ScriptCmdline,
    ProcessRam,
    TrustGuard,
    CloudHash,
    IdleTrap,
}

/// Single explainable signal contributing to a [`ThreatVerdict`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceItem {
    pub layer: DetectionLayer,
    pub weight: i16,
    pub summary: LocalizedText,
    pub technical_detail: String,
}

/// Normalized risk classification derived from a threat score (`0..=100`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VerdictKind {
    Clean,
    Suspicious,
    Malicious,
}

/// Explainable detection result for a scanned file, archive, or running process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreatVerdict {
    pub target_path: Option<PathBuf>,
    pub target_pid: Option<u32>,
    pub target_name: String,
    pub sha256: Option<String>,
    pub score: u8,
    pub verdict: VerdictKind,
    pub signature_status: SignatureStatus,
    pub evidence: Vec<EvidenceItem>,
    pub scanned_unix_secs: i64,
}

impl ThreatVerdict {
    /// Computes the clamped risk score (`0..=100`) and [`VerdictKind`] from collected evidence.
    ///
    /// Rules:
    /// - When `allowlisted` is `true`, always returns `(0, VerdictKind::Clean)`.
    /// - Any exact [`DetectionLayer::HashIoc`] match with `weight >= 100` forces
    ///   `(100, VerdictKind::Malicious)` and cannot be suppressed by [`DetectionLayer::TrustGuard`].
    /// - Otherwise, sums all positive and negative weights with saturating `i32` arithmetic,
    ///   clamps to `0..=100`, and classifies `0..=29 => Clean`, `30..=64 => Suspicious`,
    ///   `65..=100 => Malicious`.
    #[must_use]
    pub fn compute_score_and_verdict(
        evidence: &[EvidenceItem],
        allowlisted: bool,
    ) -> (u8, VerdictKind) {
        if allowlisted {
            return (0, VerdictKind::Clean);
        }

        if evidence
            .iter()
            .any(|item| item.layer == DetectionLayer::HashIoc && item.weight >= 100)
        {
            return (100, VerdictKind::Malicious);
        }

        let total = evidence.iter().fold(0_i32, |acc, item| {
            acc.saturating_add(i32::from(item.weight))
        });
        let score = u8::try_from(total.clamp(0, 100)).unwrap_or(0);
        let verdict = match score {
            0..=29 => VerdictKind::Clean,
            30..=64 => VerdictKind::Suspicious,
            _ => VerdictKind::Malicious,
        };
        (score, verdict)
    }
}

/// Metadata record for a file encrypted and stored in Krait's quarantine vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub id: String,
    pub original_path: PathBuf,
    pub sha256: String,
    pub size_bytes: u64,
    pub score: u8,
    pub verdict: VerdictKind,
    pub summary: LocalizedText,
    pub quarantined_unix_secs: i64,
}

/// Identifier kind for a user-managed security allowlist rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AllowlistKind {
    Path,
    Sha256,
}

/// User-approved exclusion entry bypassing local threat verdicts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowlistEntry {
    pub id: i64,
    pub kind: AllowlistKind,
    pub value: String,
    pub note: Option<String>,
    pub created_unix_secs: i64,
}

/// Status metadata for the active YARA-X and SHA-256 rule database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleDbStatus {
    pub version: String,
    pub rule_count: u64,
    pub hash_count: u64,
    pub signed_by_key_id: Option<String>,
    pub updated_unix_secs: i64,
    pub using_bundled_starter: bool,
}

/// Persisted Wave 2 protection preferences (local-first; cloud lookup strictly opt-in).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecuritySettings {
    pub download_usb_guard_enabled: bool,
    pub cloud_lookup_enabled: bool,
    pub malwarebazaar_enabled: bool,
    pub virustotal_api_key_configured: bool,
}

impl Default for SecuritySettings {
    fn default() -> Self {
        Self {
            download_usb_guard_enabled: true,
            cloud_lookup_enabled: false,
            malwarebazaar_enabled: true,
            virustotal_api_key_configured: false,
        }
    }
}

/// Result returned by an explicit, user-triggered hash-only cloud lookup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudHashReport {
    pub provider: String,
    pub sha256: String,
    pub found: bool,
    pub detections: Option<u32>,
    pub total_engines: Option<u32>,
    pub family: Option<String>,
    pub permalink: Option<String>,
}

/// Single YARA-X match observed inside a bounded readable process memory region.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RamRuleMatch {
    pub rule_name: String,
    pub severity_weight: i16,
    pub region_address: u64,
    pub region_size: u64,
}

/// Scope selector for on-demand malware scans.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ScanMode {
    Quick,
    Full,
    Custom,
    Usb,
}

/// Summary report emitted when an on-demand malware scan completes or is cancelled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityScanReport {
    pub mode: ScanMode,
    pub scanned_files: u64,
    pub skipped_files: u64,
    pub cached_clean_files: u64,
    pub findings: Vec<ThreatVerdict>,
    pub duration_ms: u64,
    pub cancelled: bool,
}
