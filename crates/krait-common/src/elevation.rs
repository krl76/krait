//! Strictly allowlisted JSON protocol for the one-shot `krait-elevate` sidecar.

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;

use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use crate::error::KraitError;
use crate::guard::{ServiceAction, TamperKind, TamperRepairResult};
use crate::i18n::LocalizedText;
use crate::models::{ProcessControlAction, SleepBlocker, SmartHealth, StartupEntry};
use crate::security::RamRuleMatch;

/// Request sent to the one-shot privileged helper `krait-elevate`.
///
/// Deserialization strictly rejects unknown request fields (including on unit variants),
/// duplicate keys, and unknown `type` tags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type")]
pub enum ElevatedRequest {
    QuerySmart,
    QuerySleepBlockers,
    SetStartupEnabled {
        entry: StartupEntry,
        enabled: bool,
    },
    ControlProcess {
        pid: u32,
        name: String,
        action: ProcessControlAction,
    },
    ScanProcessMemory {
        pid: u32,
        name: String,
        max_region_bytes: usize,
        max_total_bytes: usize,
    },
    ManageDaemonService {
        action: ServiceAction,
    },
    RepairTampering {
        kind: TamperKind,
        target: String,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawManageDaemonService {
    action: ServiceAction,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRepairTampering {
    kind: TamperKind,
    target: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSetStartupEnabled {
    entry: StartupEntry,
    enabled: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawControlProcess {
    pid: u32,
    name: String,
    action: ProcessControlAction,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawScanProcessMemory {
    pid: u32,
    name: String,
    max_region_bytes: usize,
    max_total_bytes: usize,
}

impl<'de> Deserialize<'de> for ElevatedRequest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ElevatedRequestVisitor;

        impl<'de> Visitor<'de> for ElevatedRequestVisitor {
            type Value = ElevatedRequest;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a tagged ElevatedRequest JSON object with no unknown fields")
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
                    .remove("type")
                    .ok_or_else(|| de::Error::missing_field("type"))?;
                let tag = tag_value
                    .as_str()
                    .ok_or_else(|| de::Error::custom("field `type` must be a string"))?;

                match tag {
                    "QuerySmart" => {
                        if let Some(extra) = fields.keys().next() {
                            return Err(de::Error::unknown_field(extra, &["type"]));
                        }
                        Ok(ElevatedRequest::QuerySmart)
                    }
                    "QuerySleepBlockers" => {
                        if let Some(extra) = fields.keys().next() {
                            return Err(de::Error::unknown_field(extra, &["type"]));
                        }
                        Ok(ElevatedRequest::QuerySleepBlockers)
                    }
                    "SetStartupEnabled" => {
                        let map: serde_json::Map<String, serde_json::Value> =
                            fields.into_iter().collect();
                        let raw: RawSetStartupEnabled =
                            serde_json::from_value(serde_json::Value::Object(map))
                                .map_err(de::Error::custom)?;
                        Ok(ElevatedRequest::SetStartupEnabled {
                            entry: raw.entry,
                            enabled: raw.enabled,
                        })
                    }
                    "ControlProcess" => {
                        let map: serde_json::Map<String, serde_json::Value> =
                            fields.into_iter().collect();
                        let raw: RawControlProcess =
                            serde_json::from_value(serde_json::Value::Object(map))
                                .map_err(de::Error::custom)?;
                        Ok(ElevatedRequest::ControlProcess {
                            pid: raw.pid,
                            name: raw.name,
                            action: raw.action,
                        })
                    }
                    "ScanProcessMemory" => {
                        let map: serde_json::Map<String, serde_json::Value> =
                            fields.into_iter().collect();
                        let raw: RawScanProcessMemory =
                            serde_json::from_value(serde_json::Value::Object(map))
                                .map_err(de::Error::custom)?;
                        Ok(ElevatedRequest::ScanProcessMemory {
                            pid: raw.pid,
                            name: raw.name,
                            max_region_bytes: raw.max_region_bytes,
                            max_total_bytes: raw.max_total_bytes,
                        })
                    }
                    "ManageDaemonService" => {
                        let map: serde_json::Map<String, serde_json::Value> =
                            fields.into_iter().collect();
                        let raw: RawManageDaemonService =
                            serde_json::from_value(serde_json::Value::Object(map))
                                .map_err(de::Error::custom)?;
                        Ok(ElevatedRequest::ManageDaemonService { action: raw.action })
                    }
                    "RepairTampering" => {
                        let map: serde_json::Map<String, serde_json::Value> =
                            fields.into_iter().collect();
                        let raw: RawRepairTampering =
                            serde_json::from_value(serde_json::Value::Object(map))
                                .map_err(de::Error::custom)?;
                        Ok(ElevatedRequest::RepairTampering {
                            kind: raw.kind,
                            target: raw.target,
                        })
                    }
                    other => Err(de::Error::unknown_variant(
                        other,
                        &[
                            "QuerySmart",
                            "QuerySleepBlockers",
                            "SetStartupEnabled",
                            "ControlProcess",
                            "ScanProcessMemory",
                            "ManageDaemonService",
                            "RepairTampering",
                        ],
                    )),
                }
            }
        }

        deserializer.deserialize_map(ElevatedRequestVisitor)
    }
}

/// Response returned by `krait-elevate` before exiting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum ElevatedResponse {
    Smart {
        items: Vec<SmartHealth>,
    },
    SleepBlockers {
        items: Vec<SleepBlocker>,
    },
    StartupUpdated {
        entry: StartupEntry,
        undo_payload: String,
    },
    ProcessControlled,
    ProcessMemoryMatches {
        matches: Vec<RamRuleMatch>,
        scanned_bytes: u64,
        regions_scanned: u32,
    },
    ServiceManaged {
        installed: bool,
        running: bool,
    },
    TamperingRepaired {
        result: TamperRepairResult,
    },
    Error {
        code: String,
        message: LocalizedText,
    },
}

/// Maps a structured [`ElevatedResponse::Error`] back into a typed [`KraitError`]
/// without flattening codes or leaking raw localization keys into `detail` fields.
#[must_use]
pub fn map_elevated_error(code: &str, message: LocalizedText) -> KraitError {
    match code {
        "safety_violation" => KraitError::SafetyViolation { reason: message },
        "elevation_required" => KraitError::ElevationRequired {
            action: message
                .params
                .get("action")
                .or_else(|| message.params.get("detail"))
                .cloned()
                .unwrap_or_default(),
        },
        "permission_denied" => KraitError::PermissionDenied {
            path: PathBuf::from(
                message
                    .params
                    .get("path")
                    .or_else(|| message.params.get("target"))
                    .cloned()
                    .unwrap_or_default(),
            ),
            macos_fda_hint: message
                .params
                .get("macos_fda_hint")
                .is_some_and(|v| v == "true"),
        },
        "not_found" => KraitError::NotFound(
            message
                .params
                .get("target")
                .cloned()
                .unwrap_or_else(|| message.key.clone()),
        ),
        "io_error" => KraitError::Io(std::io::Error::other(
            message
                .params
                .get("detail")
                .cloned()
                .unwrap_or_else(|| message.key.clone()),
        )),
        "store_error" => KraitError::Store(
            message
                .params
                .get("detail")
                .cloned()
                .unwrap_or_else(|| message.key.clone()),
        ),
        _ => KraitError::InvalidInput(
            message
                .params
                .get("detail")
                .cloned()
                .unwrap_or_else(|| message.key.clone()),
        ),
    }
}

/// Extracts `new_path` from a JSON undo payload emitted for `startup_folder` toggles.
#[must_use]
pub fn extract_startup_folder_new_path(undo_payload: &str) -> Option<String> {
    let parsed: serde_json::Value = serde_json::from_str(undo_payload).ok()?;
    parsed
        .get("new_path")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
}
