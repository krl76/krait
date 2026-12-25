//! Strictly allowlisted JSON protocol for the one-shot `krait-elevate` sidecar.

use std::collections::BTreeMap;
use std::fmt;

use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use crate::i18n::LocalizedText;
use crate::models::{ProcessControlAction, SleepBlocker, SmartHealth, StartupEntry};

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
                    other => Err(de::Error::unknown_variant(
                        other,
                        &[
                            "QuerySmart",
                            "QuerySleepBlockers",
                            "SetStartupEnabled",
                            "ControlProcess",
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
    Error {
        code: String,
        message: LocalizedText,
    },
}
