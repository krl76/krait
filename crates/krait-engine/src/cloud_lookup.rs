//! Opt-in, hash-only cloud lookup client for MalwareBazaar and VirusTotal.
//!
//! Strictly OFF by default: fails closed before opening any socket when
//! `!settings.cloud_lookup_enabled` or when input is not exactly 64 ASCII hex chars.

use std::io::Read;
use std::time::Duration;

use krait_common::error::{KraitError, KraitResult};
use krait_common::security::{CloudHashReport, SecuritySettings};
use reqwest::StatusCode;
use reqwest::blocking::{Client, Response};
use reqwest::redirect::Policy;
use serde_json::Value;
use zeroize::Zeroizing;

/// Official MalwareBazaar v1 API endpoint.
pub const DEFAULT_MALWAREBAZAAR_URL: &str = "https://mb-api.abuse.ch/api/v1/";
/// Official VirusTotal v3 files API base URL.
pub const DEFAULT_VIRUSTOTAL_BASE_URL: &str = "https://www.virustotal.com/api/v3/files";

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_RESPONSE_BYTES: u64 = 1024 * 1024;

/// Validates that `input` represents strictly a 64-character ASCII hexadecimal SHA-256 digest.
///
/// Structurally prevents file paths, filenames, or file contents from ever leaving the host.
pub fn validate_sha256_hex(input: &str) -> KraitResult<String> {
    let trimmed = input.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(KraitError::InvalidInput(
            "cloud lookup accepts strictly 64 hexadecimal SHA-256 characters".to_owned(),
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Synchronous HTTP client performing explicit, user-initiated SHA-256 lookups.
#[derive(Debug, Clone)]
pub struct CloudLookupClient {
    malwarebazaar_url: String,
    virustotal_base_url: String,
    timeout: Duration,
}

impl Default for CloudLookupClient {
    fn default() -> Self {
        Self::new()
    }
}

impl CloudLookupClient {
    /// Creates a client targeting the official MalwareBazaar and VirusTotal endpoints.
    #[must_use]
    pub fn new() -> Self {
        Self {
            malwarebazaar_url: DEFAULT_MALWAREBAZAAR_URL.to_owned(),
            virustotal_base_url: DEFAULT_VIRUSTOTAL_BASE_URL.to_owned(),
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// Creates a client targeting custom endpoints (used for offline loopback testing).
    #[must_use]
    pub fn with_endpoints(
        malwarebazaar_url: impl Into<String>,
        virustotal_base_url: impl Into<String>,
        timeout: Duration,
    ) -> Self {
        Self {
            malwarebazaar_url: malwarebazaar_url.into(),
            virustotal_base_url: virustotal_base_url.into(),
            timeout,
        }
    }

    /// Queries enabled cloud hash providers using ONLY the validated 64-char SHA-256 digest.
    pub fn lookup_hash(
        &self,
        sha256: &str,
        settings: &SecuritySettings,
        vt_api_key: Option<&str>,
    ) -> KraitResult<Vec<CloudHashReport>> {
        // Fail closed before validating or opening any network socket.
        if !settings.cloud_lookup_enabled {
            return Err(KraitError::InvalidInput(
                "cloud hash lookup is disabled in security settings".to_owned(),
            ));
        }

        let hash = validate_sha256_hex(sha256)?;
        let vt_key = vt_api_key
            .map(|k| Zeroizing::new(k.trim().to_owned()))
            .filter(|k| !k.is_empty());

        if !settings.malwarebazaar_enabled && vt_key.is_none() {
            return Ok(Vec::new());
        }

        // Disable redirects so API keys can never be forwarded to third-party hosts.
        let client = Client::builder()
            .timeout(self.timeout)
            .redirect(Policy::none())
            .build()
            .map_err(|err| {
                KraitError::Io(std::io::Error::other(format!(
                    "failed to build cloud lookup HTTP client: {err}"
                )))
            })?;

        let mut reports = Vec::new();
        if settings.malwarebazaar_enabled {
            reports.push(self.query_malwarebazaar(&client, &hash)?);
        }
        if let Some(api_key) = vt_key {
            reports.push(self.query_virustotal(&client, &hash, api_key.as_str())?);
        }
        Ok(reports)
    }

    fn query_malwarebazaar(&self, client: &Client, hash: &str) -> KraitResult<CloudHashReport> {
        let form = [("query", "get_info"), ("hash", hash)];
        let resp = client
            .post(&self.malwarebazaar_url)
            .form(&form)
            .send()
            .map_err(|err| {
                KraitError::Io(std::io::Error::other(format!(
                    "MalwareBazaar request failed: {err}"
                )))
            })?;

        if !resp.status().is_success() {
            return Err(KraitError::Io(std::io::Error::other(format!(
                "MalwareBazaar returned HTTP {}",
                resp.status().as_u16()
            ))));
        }

        let body = read_bounded_response(resp, "MalwareBazaar")?;
        let json: Value = serde_json::from_slice(&body).map_err(|err| {
            KraitError::InvalidInput(format!("invalid MalwareBazaar JSON response: {err}"))
        })?;

        let status = json
            .get("query_status")
            .and_then(Value::as_str)
            .unwrap_or("");
        match status {
            "hash_not_found" => Ok(CloudHashReport {
                provider: "MalwareBazaar".to_owned(),
                sha256: hash.to_owned(),
                found: false,
                detections: None,
                total_engines: None,
                family: None,
                permalink: None,
            }),
            "ok" => {
                let family = json
                    .get("data")
                    .and_then(Value::as_array)
                    .and_then(|arr| arr.first())
                    .and_then(|entry| entry.get("signature"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_owned);
                Ok(CloudHashReport {
                    provider: "MalwareBazaar".to_owned(),
                    sha256: hash.to_owned(),
                    found: true,
                    detections: None,
                    total_engines: None,
                    family,
                    permalink: Some(format!("https://bazaar.abuse.ch/sample/{hash}/")),
                })
            }
            other => Err(KraitError::InvalidInput(format!(
                "unexpected MalwareBazaar query_status: {other}"
            ))),
        }
    }

    fn query_virustotal(
        &self,
        client: &Client,
        hash: &str,
        api_key: &str,
    ) -> KraitResult<CloudHashReport> {
        let url = format!("{}/{hash}", self.virustotal_base_url.trim_end_matches('/'));
        let resp = client
            .get(url)
            .header("x-apikey", api_key)
            .send()
            .map_err(|err| {
                KraitError::Io(std::io::Error::other(format!(
                    "VirusTotal request failed: {err}"
                )))
            })?;

        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(CloudHashReport {
                provider: "VirusTotal".to_owned(),
                sha256: hash.to_owned(),
                found: false,
                detections: None,
                total_engines: None,
                family: None,
                permalink: None,
            });
        }
        if !resp.status().is_success() {
            return Err(KraitError::Io(std::io::Error::other(format!(
                "VirusTotal returned HTTP {}",
                resp.status().as_u16()
            ))));
        }

        let body = read_bounded_response(resp, "VirusTotal")?;
        let json: Value = serde_json::from_slice(&body).map_err(|err| {
            KraitError::InvalidInput(format!("invalid VirusTotal JSON response: {err}"))
        })?;

        let attrs = json.get("data").and_then(|d| d.get("attributes"));
        let stats = attrs.and_then(|a| a.get("last_analysis_stats"));

        let (detections, total_engines) = if let Some(stats_obj) = stats {
            let malicious = json_u32(stats_obj, "malicious");
            let suspicious = json_u32(stats_obj, "suspicious");
            let undetected = json_u32(stats_obj, "undetected");
            let harmless = json_u32(stats_obj, "harmless");
            let flagged = malicious.saturating_add(suspicious);
            let total = flagged.saturating_add(undetected).saturating_add(harmless);
            (Some(flagged), Some(total))
        } else {
            (None, None)
        };

        let family = attrs
            .and_then(|a| a.get("popular_threat_classification"))
            .and_then(|p| p.get("suggested_threat_label"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned);

        Ok(CloudHashReport {
            provider: "VirusTotal".to_owned(),
            sha256: hash.to_owned(),
            found: true,
            detections,
            total_engines,
            family,
            permalink: Some(format!("https://www.virustotal.com/gui/file/{hash}")),
        })
    }
}

fn json_u32(obj: &Value, key: &str) -> u32 {
    obj.get(key)
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0)
}

fn read_bounded_response(resp: Response, provider: &str) -> KraitResult<Vec<u8>> {
    if let Some(len) = resp.content_length()
        && len > MAX_RESPONSE_BYTES
    {
        return Err(KraitError::InvalidInput(format!(
            "{provider} response exceeded {MAX_RESPONSE_BYTES} byte limit"
        )));
    }
    let mut buf = Vec::new();
    resp.take(MAX_RESPONSE_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| {
            KraitError::Io(std::io::Error::other(format!(
                "failed to read {provider} response body: {err}"
            )))
        })?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_RESPONSE_BYTES {
        return Err(KraitError::InvalidInput(format!(
            "{provider} response exceeded {MAX_RESPONSE_BYTES} byte limit"
        )));
    }
    Ok(buf)
}
