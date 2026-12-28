//! Layer 0 parser, Ed25519 verifier, and strict schema types for `SetupBundleV1` (`ZSTV-XXXX-XXXX`).

#[cfg(test)]
#[path = "setup_bundle_tests.rs"]
mod tests;

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::setup_bundle_validate::validate_and_normalize_bundle;
pub use super::setup_bundle_validate::{
    normalize_route_scheme, validate_https_public_url, validate_route_key_security,
};

/// Domain separation prefix prepended to exact `payload_json` UTF-8 bytes before Ed25519 verification.
pub const SETUP_BUNDLE_DOMAIN_PREFIX: &[u8] = b"zastava-bundle-v1:";
/// Deep-link prefix for setup bundles (matched case-insensitively).
pub const SETUP_BUNDLE_DEEP_LINK_PREFIX: &str = "zastava://setup/";
/// Current active signing key ID from `zastava-bot`.
pub const SETUP_BUNDLE_KEY_ID_B1: &str = "b1";
/// Maximum allowed `payload_json` size (64 KiB).
pub const MAX_SETUP_BUNDLE_BYTES: usize = 64 * 1024;
/// Maximum routes allowed in a single bundle.
pub const MAX_SETUP_BUNDLE_ROUTES: usize = 16;

/// Embedded Ed25519 public key (`key_id = "b1"`) matching `zastava-bot`.
pub const SETUP_BUNDLE_PUBKEY_B1: [u8; 32] = [
    0xcf, 0x3b, 0xa8, 0x50, 0x76, 0x37, 0xd0, 0x80, 0x78, 0x31, 0x22, 0x15, 0xb6, 0x3b, 0x48, 0x70,
    0xdf, 0xfc, 0x8d, 0x1d, 0x65, 0xdf, 0x51, 0x71, 0x0a, 0x60, 0xb5, 0x76, 0x0e, 0xc9, 0x28, 0x31,
];

/// Looks up a trusted 32-byte Ed25519 public key by `key_id`. Unknown IDs return `None`.
pub fn resolve_setup_bundle_pubkey(key_id: &str) -> Option<[u8; 32]> {
    match key_id.trim() {
        SETUP_BUNDLE_KEY_ID_B1 => Some(SETUP_BUNDLE_PUBKEY_B1),
        _ => None,
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupBundleSource {
    pub code: String,
    pub explicit_fetch_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedSetupBundleEnvelope {
    pub payload_json: String,
    pub signature_b64: String,
    pub key_id: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum SetupBundleClaudeMode {
    #[default]
    Safe,
    Strict,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SetupBundleRoute {
    pub name: String,
    pub raw_key: String,
    #[serde(default)]
    pub sub_url: Option<String>,
    #[serde(default)]
    pub is_default: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SetupBundleNetwork {
    #[serde(default = "default_true")]
    pub hide_ip_mode: bool,
    #[serde(default = "default_true")]
    pub split_tunnel_mode: bool,
    #[serde(default)]
    pub proxy_github_oauth: bool,
    #[serde(default)]
    pub proxy_x_oauth: bool,
    #[serde(default)]
    pub proxy_perplexity: bool,
    #[serde(default = "default_true")]
    pub sync_ai_tz_enabled: bool,
}

impl Default for SetupBundleNetwork {
    fn default() -> Self {
        Self {
            hide_ip_mode: true,
            split_tunnel_mode: true,
            proxy_github_oauth: false,
            proxy_x_oauth: false,
            proxy_perplexity: false,
            sync_ai_tz_enabled: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SetupBundleShields {
    #[serde(default)]
    pub claude_telemetry_mode: SetupBundleClaudeMode,
    #[serde(default = "default_true")]
    pub cowork_guard_enabled: bool,
    #[serde(default = "default_true")]
    pub antigravity_shield_enabled: bool,
}

impl Default for SetupBundleShields {
    fn default() -> Self {
        Self {
            claude_telemetry_mode: SetupBundleClaudeMode::Safe,
            cowork_guard_enabled: true,
            antigravity_shield_enabled: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SetupBundleCleanRoom {
    pub create_profile_name: String,
    #[serde(default = "default_true")]
    pub bind_to_default_route: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SetupBundleV1 {
    pub version: u8,
    pub bundle_id: String,
    pub issued_at: String,
    pub expires_at: String,
    #[serde(default)]
    pub routes: Vec<SetupBundleRoute>,
    #[serde(default)]
    pub provider_routes: BTreeMap<String, String>,
    #[serde(default)]
    pub network: SetupBundleNetwork,
    #[serde(default)]
    pub shields: SetupBundleShields,
    #[serde(default)]
    pub clean_room: Option<SetupBundleCleanRoom>,
    #[serde(default)]
    pub guard_pairing_code: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SetupBundleError {
    #[error("Некорректный формат кода настройки (ожидается ZSTV-XXXX-XXXX)")]
    InvalidCodeOrLink,
    #[error("Размер данных настройки превышает допустимый лимит")]
    PayloadTooLarge,
    #[error("Неизвестный ключ подписи: {0}")]
    UnknownKeyId(String),
    #[error("Некорректный формат подписи Ed25519")]
    InvalidSignatureEncoding,
    #[error("Подпись Ed25519 не прошла проверку целостности")]
    InvalidSignature,
    #[error("Некорректный JSON настроек: {0}")]
    InvalidJson(String),
    #[error("Срок действия кода настройки истёк")]
    Expired,
    #[error("Некорректное поле настроек: {0}")]
    InvalidField(&'static str),
    #[error("Настройка отклонена политикой безопасности: {0}")]
    SecurityViolation(&'static str),
}

fn default_true() -> bool {
    true
}

/// Normalizes and validates `ZSTV-[A-Z2-9]{4}-[A-Z2-9]{4}` (trimmed, uppercased).
pub fn normalize_setup_bundle_code(raw: &str) -> Option<String> {
    let clean = raw
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .trim()
        .to_ascii_uppercase();
    let b = clean.as_bytes();
    if b.len() != 14 || &b[0..5] != b"ZSTV-" || b[9] != b'-' {
        return None;
    }
    let valid_part = |slice: &[u8]| slice.iter().all(|c| matches!(c, b'A'..=b'Z' | b'2'..=b'9'));
    if valid_part(&b[5..9]) && valid_part(&b[10..14]) {
        Some(clean)
    } else {
        None
    }
}

/// Parses either a plain `ZSTV-XXXX-XXXX` code or a `zastava://setup/<code_or_url>` deep link.
pub fn parse_setup_code_or_link(raw: &str) -> Result<SetupBundleSource, SetupBundleError> {
    let trimmed = raw.trim().trim_matches('"').trim_matches('\'').trim();
    if let Some(code) = normalize_setup_bundle_code(trimmed) {
        return Ok(SetupBundleSource {
            code,
            explicit_fetch_url: None,
        });
    }
    let prefix_len = SETUP_BUNDLE_DEEP_LINK_PREFIX.len();
    if !trimmed
        .get(..prefix_len)
        .is_some_and(|p| p.eq_ignore_ascii_case(SETUP_BUNDLE_DEEP_LINK_PREFIX))
    {
        return Err(SetupBundleError::InvalidCodeOrLink);
    }
    let rest = trimmed[prefix_len..].trim().trim_end_matches('/');
    if rest.is_empty() {
        return Err(SetupBundleError::InvalidCodeOrLink);
    }
    if let Some(code_val) = rest
        .strip_prefix("?code=")
        .or_else(|| rest.strip_prefix("code="))
        && let Some(code) = normalize_setup_bundle_code(code_val)
    {
        return Ok(SetupBundleSource {
            code,
            explicit_fetch_url: None,
        });
    }
    if let Some(code) = normalize_setup_bundle_code(rest) {
        return Ok(SetupBundleSource {
            code,
            explicit_fetch_url: None,
        });
    }
    if rest.len() >= 8 && rest[..8].eq_ignore_ascii_case("https://") {
        let validated_url = validate_https_public_url(rest)?;
        let parsed =
            url::Url::parse(&validated_url).map_err(|_| SetupBundleError::InvalidCodeOrLink)?;
        let last_seg = parsed
            .path_segments()
            .and_then(|mut s| s.rfind(|p| !p.is_empty()))
            .ok_or(SetupBundleError::InvalidCodeOrLink)?;
        let code =
            normalize_setup_bundle_code(last_seg).ok_or(SetupBundleError::InvalidCodeOrLink)?;
        return Ok(SetupBundleSource {
            code,
            explicit_fetch_url: Some(validated_url),
        });
    }
    Err(SetupBundleError::InvalidCodeOrLink)
}

/// Verifies the Ed25519 signature over `b"zastava-bundle-v1:" + payload_json.as_bytes()` BEFORE JSON parsing.
pub fn verify_setup_bundle_signature_with_lookup<F>(
    envelope: &SignedSetupBundleEnvelope,
    lookup_pubkey: F,
) -> Result<(), SetupBundleError>
where
    F: Fn(&str) -> Option<[u8; 32]>,
{
    if envelope.payload_json.len() > MAX_SETUP_BUNDLE_BYTES {
        return Err(SetupBundleError::PayloadTooLarge);
    }
    let key_id = envelope.key_id.trim();
    let pubkey =
        lookup_pubkey(key_id).ok_or_else(|| SetupBundleError::UnknownKeyId(key_id.to_string()))?;
    let sig_bytes = STANDARD
        .decode(envelope.signature_b64.trim())
        .map_err(|_| SetupBundleError::InvalidSignatureEncoding)?;
    if sig_bytes.len() != 64 {
        return Err(SetupBundleError::InvalidSignatureEncoding);
    }
    let mut msg =
        Vec::with_capacity(SETUP_BUNDLE_DOMAIN_PREFIX.len() + envelope.payload_json.len());
    msg.extend_from_slice(SETUP_BUNDLE_DOMAIN_PREFIX);
    msg.extend_from_slice(envelope.payload_json.as_bytes());
    UnparsedPublicKey::new(&ED25519, &pubkey)
        .verify(&msg, &sig_bytes)
        .map_err(|_| SetupBundleError::InvalidSignature)
}

/// Verifies Ed25519 signature first, then parses and validates `SetupBundleV1` using the embedded `b1` pubkey.
pub fn verify_and_parse_setup_bundle(
    envelope: &SignedSetupBundleEnvelope,
    now_unix: u64,
) -> Result<SetupBundleV1, SetupBundleError> {
    verify_and_parse_setup_bundle_with_lookup(envelope, now_unix, resolve_setup_bundle_pubkey)
}

/// Verifies Ed25519 signature first (using `lookup_pubkey`), then parses and validates `SetupBundleV1`.
pub fn verify_and_parse_setup_bundle_with_lookup<F>(
    envelope: &SignedSetupBundleEnvelope,
    now_unix: u64,
    lookup_pubkey: F,
) -> Result<SetupBundleV1, SetupBundleError>
where
    F: Fn(&str) -> Option<[u8; 32]>,
{
    verify_setup_bundle_signature_with_lookup(envelope, lookup_pubkey)?;
    let mut bundle: SetupBundleV1 = serde_json::from_str(&envelope.payload_json)
        .map_err(|e| SetupBundleError::InvalidJson(e.to_string()))?;
    validate_and_normalize_bundle(&mut bundle, now_unix)?;
    Ok(bundle)
}
