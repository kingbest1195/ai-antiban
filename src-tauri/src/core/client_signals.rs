//! Layer 0 pure schema, raw signing payload framing, validation, anti-downgrade
//! check, and embedded offline fallback for `client_signals_v1.json`.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Domain separation prefix prepended to exact `payload_json` UTF-8 bytes before Ed25519 verification.
pub const CLIENT_SIGNALS_DOMAIN_PREFIX: &[u8] = b"zastava-signals-v1:";
/// Minimum supported schema version for `client_signals_v1.json`.
pub const CLIENT_SIGNALS_SCHEMA_VERSION: u32 = 1;
/// Default background refresh TTL (6 hours).
pub const DEFAULT_CLIENT_SIGNALS_TTL_SECONDS: u64 = 21_600;

fn default_min_ios_version() -> String {
    "17.0".to_string()
}

/// Raw signed envelope verified strictly against `b"zastava-signals-v1:" || payload_json.as_bytes()`
/// without re-serializing `payload_json`, preserving forward compatibility with unknown future fields.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedClientSignalsEnvelope {
    pub payload_json: String,
    pub signature_ed25519_b64: String,
}

/// Optional iOS companion app launch signal.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IosAppSignal {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub app_store_url: String,
    #[serde(default)]
    pub bundle_id: String,
    #[serde(default)]
    pub app_store_id: String,
    #[serde(default = "default_min_ios_version")]
    pub min_ios_version: String,
    #[serde(default)]
    pub badge_ru: String,
}

impl Default for IosAppSignal {
    fn default() -> Self {
        Self {
            enabled: false,
            app_store_url: String::new(),
            bundle_id: String::new(),
            app_store_id: String::new(),
            min_ios_version: default_min_ios_version(),
            badge_ru: String::new(),
        }
    }
}

/// Remote notice describing an observed provider quota reset wave.
/// `provider` and `window` are open strings so unknown future values never break parsing or validation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResetWaveNotice {
    pub id: String,
    pub provider: String,
    #[serde(default)]
    pub window: String,
    pub detected_at_utc: String,
    pub expires_at_utc: String,
    pub title_ru: String,
    #[serde(default)]
    pub note_ru: String,
}

/// Verified remote client signals payload (`client_signals_v1.json`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClientSignalsV1 {
    pub schema_version: u32,
    pub generated_at_utc: String,
    pub ttl_seconds: u64,
    #[serde(default)]
    pub ios_app: IosAppSignal,
    #[serde(default)]
    pub reset_waves: Vec<ResetWaveNotice>,
}

/// Errors produced when validating or anti-downgrade checking `ClientSignalsV1`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ClientSignalsError {
    #[error(
        "Unsupported client signals schema_version: {0} (expected >= {CLIENT_SIGNALS_SCHEMA_VERSION})"
    )]
    UnsupportedSchemaVersion(u32),
    #[error("Invalid generated_at_utc timestamp: {0}")]
    InvalidTimestamp(String),
    #[error("Client signals ttl_seconds must be > 0")]
    InvalidTtl,
    #[error("Invalid ios_app field: {0}")]
    InvalidIosApp(&'static str),
    #[error("Invalid reset_wave entry '{0}': {1}")]
    InvalidResetWave(String, &'static str),
    #[error("Rejected client signals schema downgrade: incoming v{incoming} < current v{current}")]
    DowngradeVersion { incoming: u32, current: u32 },
    #[error("Rejected client signals timestamp downgrade: incoming {incoming} < current {current}")]
    DowngradeTimestamp { incoming: String, current: String },
}

/// Domain-separated raw message bytes covered by `signature_ed25519_b64`.
pub fn signing_payload_bytes(payload_json: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(CLIENT_SIGNALS_DOMAIN_PREFIX.len() + payload_json.len());
    out.extend_from_slice(CLIENT_SIGNALS_DOMAIN_PREFIX);
    out.extend_from_slice(payload_json.as_bytes());
    out
}

impl ClientSignalsV1 {
    /// Validates structural invariants of `ClientSignalsV1`.
    pub fn validate_structure(&self) -> Result<(), ClientSignalsError> {
        if self.schema_version < CLIENT_SIGNALS_SCHEMA_VERSION {
            return Err(ClientSignalsError::UnsupportedSchemaVersion(
                self.schema_version,
            ));
        }
        let ts = self.generated_at_utc.trim();
        if ts.is_empty() || DateTime::parse_from_rfc3339(ts).is_err() {
            return Err(ClientSignalsError::InvalidTimestamp(
                self.generated_at_utc.clone(),
            ));
        }
        if self.ttl_seconds == 0 {
            return Err(ClientSignalsError::InvalidTtl);
        }
        if self.ios_app.enabled {
            let url = self.ios_app.app_store_url.trim();
            if !url.starts_with("https://apps.apple.com/") || url.chars().any(char::is_control) {
                return Err(ClientSignalsError::InvalidIosApp(
                    "app_store_url must start with https://apps.apple.com/",
                ));
            }
            let store_id = self.ios_app.app_store_id.trim();
            if store_id.is_empty() || !store_id.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ClientSignalsError::InvalidIosApp(
                    "app_store_id must be non-empty ASCII digits",
                ));
            }
            let bundle_id = self.ios_app.bundle_id.trim();
            if bundle_id.is_empty() || bundle_id.chars().any(char::is_control) {
                return Err(ClientSignalsError::InvalidIosApp(
                    "bundle_id must be non-empty",
                ));
            }
        }
        for wave in &self.reset_waves {
            if wave.id.trim().is_empty() {
                return Err(ClientSignalsError::InvalidResetWave(
                    wave.id.clone(),
                    "empty id",
                ));
            }
            if wave.provider.trim().is_empty() {
                return Err(ClientSignalsError::InvalidResetWave(
                    wave.id.clone(),
                    "empty provider",
                ));
            }
            if wave.title_ru.trim().is_empty() {
                return Err(ClientSignalsError::InvalidResetWave(
                    wave.id.clone(),
                    "empty title_ru",
                ));
            }
        }
        Ok(())
    }

    /// Returns reset wave notices that have not yet expired relative to `now_utc`.
    /// Entries with `expires_at_utc <= now_utc` or an unparseable timestamp are silently ignored.
    pub fn active_reset_waves(&self, now_utc: DateTime<Utc>) -> Vec<ResetWaveNotice> {
        self.reset_waves
            .iter()
            .filter(|w| {
                DateTime::parse_from_rfc3339(w.expires_at_utc.trim())
                    .ok()
                    .is_some_and(|exp| exp.with_timezone(&Utc) > now_utc)
            })
            .cloned()
            .collect()
    }
}

/// Rejects `incoming` signals whose `schema_version` or `generated_at_utc` would downgrade `current`.
pub fn validate_signals_not_downgrade(
    incoming: &ClientSignalsV1,
    current: &ClientSignalsV1,
) -> Result<(), ClientSignalsError> {
    if incoming.schema_version < CLIENT_SIGNALS_SCHEMA_VERSION {
        return Err(ClientSignalsError::UnsupportedSchemaVersion(
            incoming.schema_version,
        ));
    }
    if incoming.schema_version < current.schema_version {
        return Err(ClientSignalsError::DowngradeVersion {
            incoming: incoming.schema_version,
            current: current.schema_version,
        });
    }

    let incoming_ts = DateTime::parse_from_rfc3339(incoming.generated_at_utc.trim())
        .map_err(|_| ClientSignalsError::InvalidTimestamp(incoming.generated_at_utc.clone()))?;
    let current_ts = DateTime::parse_from_rfc3339(current.generated_at_utc.trim())
        .map_err(|_| ClientSignalsError::InvalidTimestamp(current.generated_at_utc.clone()))?;

    if incoming.schema_version == current.schema_version && incoming_ts < current_ts {
        return Err(ClientSignalsError::DowngradeTimestamp {
            incoming: incoming.generated_at_utc.clone(),
            current: current.generated_at_utc.clone(),
        });
    }

    Ok(())
}

/// Embedded offline fallback returned when uncached, offline, or signature verification fails.
pub fn embedded_client_signals_v1() -> ClientSignalsV1 {
    ClientSignalsV1 {
        schema_version: CLIENT_SIGNALS_SCHEMA_VERSION,
        generated_at_utc: "2026-12-01T00:00:00Z".to_string(),
        ttl_seconds: DEFAULT_CLIENT_SIGNALS_TTL_SECONDS,
        ios_app: IosAppSignal::default(),
        reset_waves: Vec::new(),
    }
}
