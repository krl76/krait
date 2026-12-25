//! Framed JSON-RPC protocol and strict `IpcRequest` / `IpcResponse` serialization.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{ErrorKind, Read, Write};

use krait_common::elevation::{ElevatedRequest, ElevatedResponse};
use krait_common::error::{KraitError, KraitResult};
use krait_common::guard::{
    DaemonStatus, IdleTrapFinding, SmartProfile, TamperFinding, TimelineSample, TimelineSpike,
};
use krait_common::privacy::{NetworkAuditFinding, NetworkConnection};
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

/// Hard maximum size of a single framed IPC payload (1 MiB).
pub const MAX_IPC_FRAME_BYTES: usize = 1024 * 1024;

/// Initial buffer capacity cap when reading a validated frame length so truncated
/// frames claiming up to `MAX_IPC_FRAME_BYTES` never trigger large eager allocations.
const INITIAL_FRAME_CAPACITY_CAP: usize = 64 * 1024;

/// Strictly allowlisted local IPC requests handled by `kraitd`.
///
/// Deserialization strictly rejects unknown fields on BOTH unit and struct variants,
/// duplicate JSON keys (at top level and nested objects), and unknown `method` tags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "method")]
#[allow(clippy::large_enum_variant)]
pub enum IpcRequest {
    Ping,
    GetStatus,
    SetProfile { profile: SmartProfile },
    GetTimeline { window_secs: u64 },
    ListIdleTrapFindings { limit: usize },
    AuditTampering,
    ListConnections,
    AuditNetwork,
    RunElevated { request: ElevatedRequest },
    Shutdown,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSetProfile {
    profile: SmartProfile,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGetTimeline {
    window_secs: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawListIdleTrapFindings {
    limit: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRunElevated {
    request: ElevatedRequest,
}

/// Recursive `serde_json::Value` wrapper that rejects duplicate object keys at every nesting depth.
struct StrictJsonValue(serde_json::Value);

impl<'de> Deserialize<'de> for StrictJsonValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct StrictJsonVisitor;

        impl<'de> Visitor<'de> for StrictJsonVisitor {
            type Value = StrictJsonValue;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a valid JSON value without duplicate object keys")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(serde_json::Value::Bool(v)))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(serde_json::Value::Number(v.into())))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(serde_json::Value::Number(v.into())))
            }

            fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                let num = serde_json::Number::from_f64(v)
                    .ok_or_else(|| de::Error::custom("non-finite floating-point number"))?;
                Ok(StrictJsonValue(serde_json::Value::Number(num)))
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(serde_json::Value::String(v.to_string())))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(serde_json::Value::String(v)))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(serde_json::Value::Null))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(serde_json::Value::Null))
            }

            fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
            where
                D: Deserializer<'de>,
            {
                StrictJsonValue::deserialize(deserializer)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut items = Vec::new();
                while let Some(elem) = seq.next_element::<StrictJsonValue>()? {
                    items.push(elem.0);
                }
                Ok(StrictJsonValue(serde_json::Value::Array(items)))
            }

            fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut map = serde_json::Map::new();
                while let Some((key, value)) = access.next_entry::<String, StrictJsonValue>()? {
                    if map.insert(key.clone(), value.0).is_some() {
                        return Err(de::Error::custom(format!("duplicate field `{key}`")));
                    }
                }
                Ok(StrictJsonValue(serde_json::Value::Object(map)))
            }
        }

        deserializer.deserialize_any(StrictJsonVisitor)
    }
}

impl<'de> Deserialize<'de> for IpcRequest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct IpcRequestVisitor;

        impl<'de> Visitor<'de> for IpcRequestVisitor {
            type Value = IpcRequest;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a tagged IpcRequest JSON object with no unknown or duplicate fields")
            }

            fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut fields: BTreeMap<String, serde_json::Value> = BTreeMap::new();
                while let Some((key, value)) = access.next_entry::<String, StrictJsonValue>()? {
                    if fields.insert(key.clone(), value.0).is_some() {
                        return Err(de::Error::custom(format!("duplicate field `{key}`")));
                    }
                }

                let method_val = fields
                    .remove("method")
                    .ok_or_else(|| de::Error::missing_field("method"))?;
                let method = method_val
                    .as_str()
                    .ok_or_else(|| de::Error::custom("field `method` must be a string"))?;

                match method {
                    "Ping" => {
                        if let Some(extra) = fields.keys().next() {
                            return Err(de::Error::unknown_field(extra, &["method"]));
                        }
                        Ok(IpcRequest::Ping)
                    }
                    "GetStatus" => {
                        if let Some(extra) = fields.keys().next() {
                            return Err(de::Error::unknown_field(extra, &["method"]));
                        }
                        Ok(IpcRequest::GetStatus)
                    }
                    "AuditTampering" => {
                        if let Some(extra) = fields.keys().next() {
                            return Err(de::Error::unknown_field(extra, &["method"]));
                        }
                        Ok(IpcRequest::AuditTampering)
                    }
                    "ListConnections" => {
                        if let Some(extra) = fields.keys().next() {
                            return Err(de::Error::unknown_field(extra, &["method"]));
                        }
                        Ok(IpcRequest::ListConnections)
                    }
                    "AuditNetwork" => {
                        if let Some(extra) = fields.keys().next() {
                            return Err(de::Error::unknown_field(extra, &["method"]));
                        }
                        Ok(IpcRequest::AuditNetwork)
                    }
                    "Shutdown" => {
                        if let Some(extra) = fields.keys().next() {
                            return Err(de::Error::unknown_field(extra, &["method"]));
                        }
                        Ok(IpcRequest::Shutdown)
                    }
                    "SetProfile" => {
                        let map: serde_json::Map<String, serde_json::Value> =
                            fields.into_iter().collect();
                        let raw: RawSetProfile =
                            serde_json::from_value(serde_json::Value::Object(map))
                                .map_err(de::Error::custom)?;
                        Ok(IpcRequest::SetProfile {
                            profile: raw.profile,
                        })
                    }
                    "GetTimeline" => {
                        let map: serde_json::Map<String, serde_json::Value> =
                            fields.into_iter().collect();
                        let raw: RawGetTimeline =
                            serde_json::from_value(serde_json::Value::Object(map))
                                .map_err(de::Error::custom)?;
                        Ok(IpcRequest::GetTimeline {
                            window_secs: raw.window_secs,
                        })
                    }
                    "ListIdleTrapFindings" => {
                        let map: serde_json::Map<String, serde_json::Value> =
                            fields.into_iter().collect();
                        let raw: RawListIdleTrapFindings =
                            serde_json::from_value(serde_json::Value::Object(map))
                                .map_err(de::Error::custom)?;
                        Ok(IpcRequest::ListIdleTrapFindings { limit: raw.limit })
                    }
                    "RunElevated" => {
                        let map: serde_json::Map<String, serde_json::Value> =
                            fields.into_iter().collect();
                        let raw: RawRunElevated =
                            serde_json::from_value(serde_json::Value::Object(map))
                                .map_err(de::Error::custom)?;
                        Ok(IpcRequest::RunElevated {
                            request: raw.request,
                        })
                    }
                    other => Err(de::Error::unknown_variant(
                        other,
                        &[
                            "Ping",
                            "GetStatus",
                            "SetProfile",
                            "GetTimeline",
                            "ListIdleTrapFindings",
                            "AuditTampering",
                            "ListConnections",
                            "AuditNetwork",
                            "RunElevated",
                            "Shutdown",
                        ],
                    )),
                }
            }
        }

        deserializer.deserialize_map(IpcRequestVisitor)
    }
}

/// Responses returned by `kraitd` over local IPC.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type")]
#[allow(clippy::large_enum_variant)]
pub enum IpcResponse {
    Pong {
        status: DaemonStatus,
    },
    Status {
        status: DaemonStatus,
    },
    Timeline {
        samples: Vec<TimelineSample>,
        spikes: Vec<TimelineSpike>,
    },
    IdleTrapFindings {
        findings: Vec<IdleTrapFinding>,
    },
    TamperFindings {
        findings: Vec<TamperFinding>,
    },
    Connections {
        connections: Vec<NetworkConnection>,
    },
    NetworkAudit {
        findings: Vec<NetworkAuditFinding>,
    },
    Elevated {
        response: ElevatedResponse,
    },
    Ack,
    Error {
        code: String,
        message: String,
    },
}

/// Serializes an [`IpcRequest`] to JSON bytes, enforcing [`MAX_IPC_FRAME_BYTES`].
pub fn encode_request(req: &IpcRequest) -> KraitResult<Vec<u8>> {
    let bytes = serde_json::to_vec(req)
        .map_err(|e| KraitError::InvalidInput(format!("failed to serialize IPC request: {e}")))?;
    if bytes.is_empty() || bytes.len() > MAX_IPC_FRAME_BYTES {
        return Err(KraitError::InvalidInput(format!(
            "encoded IPC request size {} exceeds limit {}",
            bytes.len(),
            MAX_IPC_FRAME_BYTES
        )));
    }
    Ok(bytes)
}

/// Decodes an [`IpcRequest`] from framed JSON bytes using strict validation.
pub fn decode_request(payload: &[u8]) -> KraitResult<IpcRequest> {
    if payload.is_empty() || payload.len() > MAX_IPC_FRAME_BYTES {
        return Err(KraitError::InvalidInput(format!(
            "IPC request payload size {} out of bounds (1..={MAX_IPC_FRAME_BYTES})",
            payload.len()
        )));
    }
    serde_json::from_slice(payload)
        .map_err(|e| KraitError::InvalidInput(format!("invalid IPC request JSON: {e}")))
}

/// Serializes an [`IpcResponse`] to JSON bytes, enforcing [`MAX_IPC_FRAME_BYTES`].
pub fn encode_response(resp: &IpcResponse) -> KraitResult<Vec<u8>> {
    let bytes = serde_json::to_vec(resp)
        .map_err(|e| KraitError::InvalidInput(format!("failed to serialize IPC response: {e}")))?;
    if bytes.is_empty() || bytes.len() > MAX_IPC_FRAME_BYTES {
        return Err(KraitError::InvalidInput(format!(
            "encoded IPC response size {} exceeds limit {}",
            bytes.len(),
            MAX_IPC_FRAME_BYTES
        )));
    }
    Ok(bytes)
}

/// Decodes an [`IpcResponse`] from framed JSON bytes.
pub fn decode_response(payload: &[u8]) -> KraitResult<IpcResponse> {
    if payload.is_empty() || payload.len() > MAX_IPC_FRAME_BYTES {
        return Err(KraitError::InvalidInput(format!(
            "IPC response payload size {} out of bounds (1..={MAX_IPC_FRAME_BYTES})",
            payload.len()
        )));
    }
    serde_json::from_slice(payload)
        .map_err(|e| KraitError::InvalidInput(format!("invalid IPC response JSON: {e}")))
}

/// Writes a length-prefixed IPC frame (`u32` big-endian length + payload bytes).
///
/// Rejects empty payloads and payloads exceeding [`MAX_IPC_FRAME_BYTES`].
pub fn write_frame<W: Write>(writer: &mut W, payload: &[u8]) -> KraitResult<()> {
    if payload.is_empty() {
        return Err(KraitError::InvalidInput(
            "IPC frame payload must not be empty".to_string(),
        ));
    }
    if payload.len() > MAX_IPC_FRAME_BYTES {
        return Err(KraitError::InvalidInput(format!(
            "IPC frame payload size {} exceeds maximum {}",
            payload.len(),
            MAX_IPC_FRAME_BYTES
        )));
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| KraitError::InvalidInput("IPC frame length overflow".to_string()))?;

    writer.write_all(&len.to_be_bytes())?;
    writer.write_all(payload)?;
    writer.flush()?;
    Ok(())
}

/// Reads a length-prefixed IPC frame (`u32` big-endian length + payload bytes).
///
/// Validates `0 < len <= MAX_IPC_FRAME_BYTES` strictly BEFORE allocating payload memory
/// so an untrusted peer cannot trigger OOM. Truncated headers or payloads return
/// [`KraitError::InvalidInput`].
pub fn read_frame<R: Read>(reader: &mut R) -> KraitResult<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    if let Err(err) = reader.read_exact(&mut len_buf) {
        if err.kind() == ErrorKind::UnexpectedEof {
            return Err(KraitError::InvalidInput(
                "truncated IPC frame length header".to_string(),
            ));
        }
        return Err(KraitError::Io(err));
    }

    let len = u32::from_be_bytes(len_buf);
    if len == 0 {
        return Err(KraitError::InvalidInput(
            "IPC frame length must be greater than zero".to_string(),
        ));
    }
    if u64::from(len) > MAX_IPC_FRAME_BYTES as u64 {
        return Err(KraitError::InvalidInput(format!(
            "IPC frame length {len} exceeds maximum {MAX_IPC_FRAME_BYTES}"
        )));
    }

    let expected_len = usize::try_from(len)
        .map_err(|_| KraitError::InvalidInput("IPC frame length exceeds platform usize".into()))?;
    let mut payload = Vec::with_capacity(expected_len.min(INITIAL_FRAME_CAPACITY_CAP));
    let mut limited = reader.take(u64::from(len));
    limited.read_to_end(&mut payload)?;

    if payload.len() != expected_len {
        return Err(KraitError::InvalidInput(format!(
            "truncated IPC frame payload: expected {expected_len} bytes, got {}",
            payload.len()
        )));
    }

    Ok(payload)
}
