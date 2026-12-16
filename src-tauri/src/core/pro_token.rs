//! Layer 0 pure parser, validator, and offline access resolver for `zastava://pro/<payload>.<sig>`
//! and `ZSTV-PRO-XXXX-XXXX` activation codes.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Domain separation prefix prepended to decoded JSON payload bytes before Ed25519 signing/verifying.
/// Matches `zastava-bot/app/licensing/pro_tokens.py` (`PRO_DOMAIN_PREFIX = b"zastava-pro-v1:"`).
pub const PRO_DOMAIN_PREFIX: &[u8] = b"zastava-pro-v1:";
/// Expected scheme + path prefix for Pro deep links (matched case-insensitively).
pub const PRO_DEEP_LINK_PREFIX: &str = "zastava://pro/";
/// Prefix for user-facing Pro activation codes (`ZSTV-PRO-XXXX-XXXX`).
pub const PRO_CODE_PREFIX: &str = "ZSTV-PRO-";
/// Default offline grace window (72 hours) after `expires_at`.
pub const DEFAULT_PRO_GRACE_HOURS: u64 = 72;

const MAX_PRO_PAYLOAD_JSON_BYTES: usize = 16 * 1024;

/// Canonical subscription/entitlement plan carried inside `ProTokenV1`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ProPlan {
    ZastavaVpn,
    DedicatedIsp,
    Pro,
    Concierge,
    Team,
    Trial,
    Supporter,
}

impl ProPlan {
    pub fn as_str(&self) -> &'static str {
        match self {
            ProPlan::ZastavaVpn => "zastava_vpn",
            ProPlan::DedicatedIsp => "dedicated_isp",
            ProPlan::Pro => "pro",
            ProPlan::Concierge => "concierge",
            ProPlan::Team => "team",
            ProPlan::Trial => "trial",
            ProPlan::Supporter => "supporter",
        }
    }

    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "zastava_vpn" => Some(ProPlan::ZastavaVpn),
            "dedicated_isp" => Some(ProPlan::DedicatedIsp),
            "pro" => Some(ProPlan::Pro),
            "concierge" => Some(ProPlan::Concierge),
            "team" => Some(ProPlan::Team),
            "trial" => Some(ProPlan::Trial),
            "supporter" => Some(ProPlan::Supporter),
            _ => None,
        }
    }
}

impl fmt::Display for ProPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Signed JSON payload embedded in `zastava://pro/<payload>.<sig>`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProTokenPayload {
    pub v: u8,
    pub kid: String,
    pub plan: ProPlan,
    pub issued_at: u64,
    pub expires_at: u64,
    pub grace_hours: u64,
    pub nonce: String,
}

/// Parsed `ProTokenV1` ready for Layer 2 Ed25519 signature verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedProToken {
    pub payload: ProTokenPayload,
    pub signature: [u8; 64],
    pub raw_payload_bytes: Vec<u8>,
}

impl ParsedProToken {
    /// Builds the exact domain-separated signing message `b"zastava-pro-v1:" + raw_payload_bytes`.
    pub fn signing_message(&self) -> Vec<u8> {
        let mut msg = Vec::with_capacity(PRO_DOMAIN_PREFIX.len() + self.raw_payload_bytes.len());
        msg.extend_from_slice(PRO_DOMAIN_PREFIX);
        msg.extend_from_slice(&self.raw_payload_bytes);
        msg
    }
}

/// Offline resolved Pro entitlement access level.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProAccessStatus {
    ProActive {
        plan: ProPlan,
        expires_at: u64,
    },
    ProGrace {
        plan: ProPlan,
        expires_at: u64,
        grace_until: u64,
    },
    Free,
}

impl ProAccessStatus {
    /// Returns `true` for `ProActive` and `ProGrace`.
    pub fn is_pro_allowed(&self) -> bool {
        matches!(
            self,
            ProAccessStatus::ProActive { .. } | ProAccessStatus::ProGrace { .. }
        )
    }

    pub fn plan(&self) -> Option<ProPlan> {
        match self {
            ProAccessStatus::ProActive { plan, .. } | ProAccessStatus::ProGrace { plan, .. } => {
                Some(*plan)
            }
            ProAccessStatus::Free => None,
        }
    }
}

/// Resolves `ProAccessStatus` at `now_unix` for a verified entitlement.
pub fn resolve_pro_access_status(
    plan: ProPlan,
    expires_at: u64,
    grace_hours: u64,
    now_unix: u64,
) -> ProAccessStatus {
    if expires_at == 0 {
        return ProAccessStatus::Free;
    }
    if now_unix <= expires_at {
        return ProAccessStatus::ProActive { plan, expires_at };
    }
    let grace_until = expires_at.saturating_add(grace_hours.saturating_mul(3600));
    if now_unix <= grace_until {
        ProAccessStatus::ProGrace {
            plan,
            expires_at,
            grace_until,
        }
    } else {
        ProAccessStatus::Free
    }
}

/// Errors produced when parsing or validating a `zastava://pro/...` token.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProTokenParseError {
    #[error("Token does not start with zastava://pro/")]
    InvalidPrefix,
    #[error("Pro token must have exactly two dot-separated segments")]
    InvalidFormat,
    #[error("Pro token contains invalid query, fragment, or path characters")]
    UnexpectedUrlJunk,
    #[error("Pro token payload exceeds maximum allowed size")]
    PayloadTooLarge,
    #[error("Invalid base64url payload")]
    InvalidPayloadBase64,
    #[error("Invalid base64url signature")]
    InvalidSignatureBase64,
    #[error("Ed25519 signature must be exactly 64 bytes")]
    InvalidSignatureLength,
    #[error("Invalid Pro token JSON payload: {0}")]
    InvalidJson(String),
    #[error("Pro token field validation failed: {0}")]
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

fn validate_payload(payload: &ProTokenPayload) -> Result<(), ProTokenParseError> {
    if payload.v != 1 {
        return Err(ProTokenParseError::InvalidField("unsupported version"));
    }
    if !is_safe_id(&payload.kid, 16) {
        return Err(ProTokenParseError::InvalidField("invalid kid"));
    }
    if payload.issued_at == 0 {
        return Err(ProTokenParseError::InvalidField("issued_at must be > 0"));
    }
    if payload.expires_at == 0 {
        return Err(ProTokenParseError::InvalidField("expires_at must be > 0"));
    }
    if !is_hex_string(&payload.nonce, 1, 64) {
        return Err(ProTokenParseError::InvalidField("invalid nonce"));
    }
    Ok(())
}

/// Parses and validates a `zastava://pro/<urlsafe_b64_no_pad_payload>.<urlsafe_b64_no_pad_sig>` token.
pub fn parse_pro_token(raw_token: &str) -> Result<ParsedProToken, ProTokenParseError> {
    let trimmed = raw_token.trim().trim_matches('"').trim_matches('\'').trim();
    let prefix_len = PRO_DEEP_LINK_PREFIX.len();
    let has_prefix = trimmed
        .get(..prefix_len)
        .is_some_and(|p| p.eq_ignore_ascii_case(PRO_DEEP_LINK_PREFIX));
    if !has_prefix {
        return Err(ProTokenParseError::InvalidPrefix);
    }

    let remainder = trimmed[prefix_len..].trim_end_matches('/');
    if remainder.is_empty() {
        return Err(ProTokenParseError::InvalidFormat);
    }
    if remainder.contains('?')
        || remainder.contains('#')
        || remainder.contains('/')
        || remainder.contains('\\')
        || remainder.bytes().any(|b| b.is_ascii_whitespace())
    {
        return Err(ProTokenParseError::UnexpectedUrlJunk);
    }

    let mut parts = remainder.split('.');
    let payload_b64 = parts.next().ok_or(ProTokenParseError::InvalidFormat)?;
    let sig_b64 = parts.next().ok_or(ProTokenParseError::InvalidFormat)?;
    if parts.next().is_some() || payload_b64.is_empty() || sig_b64.is_empty() {
        return Err(ProTokenParseError::InvalidFormat);
    }
    if payload_b64.contains('=') {
        return Err(ProTokenParseError::InvalidPayloadBase64);
    }
    if sig_b64.contains('=') {
        return Err(ProTokenParseError::InvalidSignatureBase64);
    }
    // 64 raw Ed25519 signature bytes encode to exactly 86 unpadded base64url chars.
    if sig_b64.len() != 86 {
        return Err(ProTokenParseError::InvalidSignatureLength);
    }
    if payload_b64.len() > MAX_PRO_PAYLOAD_JSON_BYTES * 2 {
        return Err(ProTokenParseError::PayloadTooLarge);
    }

    let raw_payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| ProTokenParseError::InvalidPayloadBase64)?;
    if raw_payload_bytes.len() > MAX_PRO_PAYLOAD_JSON_BYTES {
        return Err(ProTokenParseError::PayloadTooLarge);
    }

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| ProTokenParseError::InvalidSignatureBase64)?;
    let signature: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| ProTokenParseError::InvalidSignatureLength)?;

    let payload: ProTokenPayload = serde_json::from_slice(&raw_payload_bytes)
        .map_err(|e| ProTokenParseError::InvalidJson(e.to_string()))?;
    validate_payload(&payload)?;

    Ok(ParsedProToken {
        payload,
        signature,
        raw_payload_bytes,
    })
}

/// Normalizes and validates `ZSTV-PRO-[A-Z2-9]{4}-[A-Z2-9]{4}` (trimmed, uppercased).
pub fn normalize_pro_code(raw: &str) -> Option<String> {
    let clean = raw
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .trim()
        .to_ascii_uppercase();
    let b = clean.as_bytes();
    if b.len() != 18 || &b[0..9] != b"ZSTV-PRO-" || b[13] != b'-' {
        return None;
    }
    let valid_part = |slice: &[u8]| slice.iter().all(|c| matches!(c, b'A'..=b'Z' | b'2'..=b'9'));
    if valid_part(&b[9..13]) && valid_part(&b[14..18]) {
        Some(clean)
    } else {
        None
    }
}
