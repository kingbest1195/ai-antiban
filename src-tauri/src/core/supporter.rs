//! Layer 0 pure parser & validator for `zastava://supporter/<payload>.<sig>` deep links.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Domain separation prefix prepended to raw base64url payload bytes before Ed25519 signing/verifying.
pub const SUPPORTER_DOMAIN_PREFIX: &[u8] = b"zastava-supporter-v1:";
/// Expected scheme + path prefix for Supporter deep links (matched case-insensitively).
pub const SUPPORTER_DEEP_LINK_PREFIX: &str = "zastava://supporter/";

const MAX_PAYLOAD_JSON_BYTES: usize = 16 * 1024;

/// Signed JSON payload embedded in a `zastava://supporter/<payload>.<sig>` deep link.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SupporterPayload {
    pub v: u8,
    pub kid: String,
    pub tier: String,
    pub goal_id: String,
    pub issued_at: i64,
    pub nonce: String,
    pub tg_hash: String,
}

/// Parsed Supporter deep-link token ready for Layer 2 Ed25519 signature verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSupporterToken {
    pub payload: SupporterPayload,
    pub signature: [u8; 64],
    pub raw_payload_b64: String,
}

impl ParsedSupporterToken {
    /// Builds the exact domain-separated signing message over the raw base64url payload ASCII bytes.
    pub fn signing_message(&self) -> Vec<u8> {
        let mut msg =
            Vec::with_capacity(SUPPORTER_DOMAIN_PREFIX.len() + self.raw_payload_b64.len());
        msg.extend_from_slice(SUPPORTER_DOMAIN_PREFIX);
        msg.extend_from_slice(self.raw_payload_b64.as_bytes());
        msg
    }
}

/// Errors produced when parsing or validating a `zastava://supporter/...` deep link.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SupporterParseError {
    #[error("URL does not start with zastava://supporter/")]
    InvalidPrefix,
    #[error("Supporter token must have exactly two dot-separated segments")]
    InvalidFormat,
    #[error("Supporter token contains invalid query, fragment, or path characters")]
    UnexpectedUrlJunk,
    #[error("Supporter payload exceeds maximum allowed size")]
    PayloadTooLarge,
    #[error("Invalid base64url payload")]
    InvalidPayloadBase64,
    #[error("Invalid base64url signature")]
    InvalidSignatureBase64,
    #[error("Ed25519 signature must be exactly 64 bytes")]
    InvalidSignatureLength,
    #[error("Invalid supporter JSON payload: {0}")]
    InvalidJson(String),
    #[error("Supporter payload field validation failed: {0}")]
    InvalidField(&'static str),
}

fn is_safe_id(value: &str, max_len: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_len
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn is_hex_string(value: &str, min_len: usize, max_len: usize) -> bool {
    (min_len..=max_len).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn validate_payload(payload: &SupporterPayload) -> Result<(), SupporterParseError> {
    if payload.v != 1 {
        return Err(SupporterParseError::InvalidField("unsupported version"));
    }
    if !is_safe_id(&payload.kid, 16) {
        return Err(SupporterParseError::InvalidField("invalid kid"));
    }
    if payload.tier != "guardian" {
        return Err(SupporterParseError::InvalidField("invalid tier"));
    }
    if !is_safe_id(&payload.goal_id, 64) {
        return Err(SupporterParseError::InvalidField("invalid goal_id"));
    }
    if payload.issued_at <= 0 {
        return Err(SupporterParseError::InvalidField("issued_at must be > 0"));
    }
    if !is_hex_string(&payload.nonce, 1, 64) {
        return Err(SupporterParseError::InvalidField("invalid nonce"));
    }
    if !is_hex_string(&payload.tg_hash, 16, 64) {
        return Err(SupporterParseError::InvalidField("invalid tg_hash"));
    }
    Ok(())
}

/// Parses and validates a `zastava://supporter/<base64url_payload>.<base64url_ed25519_sig>` URL.
pub fn parse_supporter_deep_link(
    raw_url: &str,
) -> Result<ParsedSupporterToken, SupporterParseError> {
    let trimmed = raw_url.trim();
    let prefix_len = SUPPORTER_DEEP_LINK_PREFIX.len();
    let has_prefix = trimmed
        .get(..prefix_len)
        .is_some_and(|p| p.eq_ignore_ascii_case(SUPPORTER_DEEP_LINK_PREFIX));
    if !has_prefix {
        return Err(SupporterParseError::InvalidPrefix);
    }

    let remainder = &trimmed[prefix_len..];
    if remainder.is_empty() {
        return Err(SupporterParseError::InvalidFormat);
    }
    if remainder.contains('?')
        || remainder.contains('#')
        || remainder.contains('/')
        || remainder.contains('\\')
        || remainder.bytes().any(|b| b.is_ascii_whitespace())
    {
        return Err(SupporterParseError::UnexpectedUrlJunk);
    }

    let mut parts = remainder.split('.');
    let payload_b64 = parts.next().ok_or(SupporterParseError::InvalidFormat)?;
    let sig_b64 = parts.next().ok_or(SupporterParseError::InvalidFormat)?;
    if parts.next().is_some() || payload_b64.is_empty() || sig_b64.is_empty() {
        return Err(SupporterParseError::InvalidFormat);
    }

    // Quick upper bound before allocation (4/3 base64 expansion).
    if payload_b64.len() > MAX_PAYLOAD_JSON_BYTES * 2 {
        return Err(SupporterParseError::PayloadTooLarge);
    }

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| SupporterParseError::InvalidPayloadBase64)?;
    if payload_bytes.len() > MAX_PAYLOAD_JSON_BYTES {
        return Err(SupporterParseError::PayloadTooLarge);
    }

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| SupporterParseError::InvalidSignatureBase64)?;
    let signature: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| SupporterParseError::InvalidSignatureLength)?;

    let payload: SupporterPayload = serde_json::from_slice(&payload_bytes)
        .map_err(|e| SupporterParseError::InvalidJson(e.to_string()))?;
    validate_payload(&payload)?;

    Ok(ParsedSupporterToken {
        payload,
        signature,
        raw_payload_b64: payload_b64.to_string(),
    })
}
