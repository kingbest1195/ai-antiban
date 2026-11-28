//! Layer 0 pure parser & strict whitelist validator for `zastava://preset/<base64url_json>`.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Expected scheme + path prefix for Preset deep links (matched case-insensitively).
pub const PRESET_DEEP_LINK_PREFIX: &str = "zastava://preset/";
/// Maximum allowed size of decoded preset JSON (16 KiB).
pub const MAX_PRESET_JSON_BYTES: usize = 16 * 1024;

const FORBIDDEN_SECRET_URL_SUBSTRINGS: &[&str] = &[
    "://",
    "socks",
    "http",
    "pass=",
    "password",
    "passwd",
    ":pass@",
    "token",
    "secret",
];

/// Whitelisted v1 preset fields. Unknown fields are rejected via `deny_unknown_fields`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SafePresetV1 {
    pub v: u8,
    pub name: String,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub preferred_country: Option<String>,
    #[serde(default)]
    pub ai_domains_only: Option<bool>,
    #[serde(default)]
    pub sandbox_profile_hint: Option<String>,
}

/// Errors produced when parsing or validating a `zastava://preset/...` deep link.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PresetParseError {
    #[error("URL does not start with zastava://preset/")]
    InvalidPrefix,
    #[error("Preset payload is empty or contains invalid URL characters")]
    InvalidFormat,
    #[error("Preset decoded JSON exceeds 16 KiB limit")]
    PayloadTooLarge,
    #[error("Invalid base64url preset payload")]
    InvalidBase64,
    #[error("Preset payload is not valid UTF-8")]
    InvalidUtf8,
    #[error("Preset JSON violates whitelist or schema: {0}")]
    InvalidJson(String),
    #[error("Preset field validation failed: {0}")]
    InvalidField(&'static str),
    #[error("Preset rejected by security policy: {0}")]
    SecurityViolation(&'static str),
}

fn contains_ipv6_ula_prefix(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    for i in 0..bytes.len().saturating_sub(4) {
        if i > 0 && bytes[i - 1].is_ascii_alphanumeric() {
            continue;
        }
        let is_ula_byte =
            (bytes[i] == b'f' && (bytes[i + 1] == b'c' || bytes[i + 1] == b'd'))
                && bytes[i + 2].is_ascii_hexdigit()
                && bytes[i + 3].is_ascii_hexdigit()
                && bytes[i + 4] == b':';
        if is_ula_byte {
            return true;
        }
    }
    false
}

fn contains_private_or_local_ip_literal(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    if lower.contains("localhost")
        || lower.contains("::")
        || lower.contains("fe80:")
        || contains_ipv6_ula_prefix(&lower)
    {
        return true;
    }

    let bytes = lower.as_bytes();
    for (idx, _) in lower.match_indices('.') {
        // Walk backwards over preceding digits to extract the first octet of a potential IPv4 literal.
        let mut start = idx;
        while start > 0 && bytes[start - 1].is_ascii_digit() {
            start -= 1;
        }
        if start == idx {
            continue;
        }
        // Must not be part of an identifier/word right before digits if followed by dot-octet.
        let octet1 = &lower[start..idx];
        let after_dot = &bytes[idx + 1..];
        if !after_dot.first().is_some_and(|b| b.is_ascii_digit()) {
            continue;
        }

        if octet1 == "0" && lower[idx + 1..].starts_with("0.0.0") {
            return true;
        }
        if octet1 == "127" || octet1 == "10" {
            return true;
        }
        if octet1 == "192" && lower[idx + 1..].starts_with("168.") {
            return true;
        }
        if octet1 == "169" && lower[idx + 1..].starts_with("254.") {
            return true;
        }
        if octet1 == "172" {
            let rest = &lower[idx + 1..];
            if let Some(dot2) = rest.find('.')
                && let Ok(octet2) = rest[..dot2].parse::<u8>()
                && (16..=31).contains(&octet2)
                && rest.as_bytes()[dot2 + 1..]
                    .first()
                    .is_some_and(|b| b.is_ascii_digit())
            {
                return true;
            }
        }
    }

    false
}

fn validate_safe_text_value(value: &str) -> Result<(), PresetParseError> {
    if value.chars().any(|c| c.is_control()) {
        return Err(PresetParseError::SecurityViolation(
            "control characters are forbidden",
        ));
    }
    if value.contains('/')
        || value.contains('\\')
        || value.contains("..")
        || value.contains(':')
        || value.contains('\0')
    {
        return Err(PresetParseError::SecurityViolation(
            "filesystem path characters are forbidden",
        ));
    }

    let lower = value.to_ascii_lowercase();
    if FORBIDDEN_SECRET_URL_SUBSTRINGS
        .iter()
        .any(|needle| lower.contains(needle))
    {
        return Err(PresetParseError::SecurityViolation(
            "credential or URL substrings are forbidden",
        ));
    }

    if contains_private_or_local_ip_literal(value) {
        return Err(PresetParseError::SecurityViolation(
            "private or loopback IP literals are forbidden",
        ));
    }

    Ok(())
}

fn validate_display_field(
    raw: &str,
    min_chars: usize,
    max_chars: usize,
    err_msg: &'static str,
) -> Result<String, PresetParseError> {
    let trimmed = raw.trim();
    let count = trimmed.chars().count();
    if count < min_chars || count > max_chars {
        return Err(PresetParseError::InvalidField(err_msg));
    }
    validate_safe_text_value(trimmed)?;
    Ok(trimmed.to_string())
}

fn validate_and_normalize(mut preset: SafePresetV1) -> Result<SafePresetV1, PresetParseError> {
    if preset.v != 1 {
        return Err(PresetParseError::InvalidField("unsupported preset version"));
    }

    preset.name = validate_display_field(&preset.name, 1, 64, "invalid preset name length")?;

    if let Some(ref label) = preset.label {
        preset.label = Some(validate_display_field(
            label,
            1,
            48,
            "invalid preset label length",
        )?);
    }

    if let Some(ref country) = preset.preferred_country
        && (country.len() != 2 || !country.bytes().all(|b| b.is_ascii_uppercase()))
    {
        return Err(PresetParseError::InvalidField(
            "preferred_country must be 2 uppercase ASCII letters",
        ));
    }

    if let Some(ref hint) = preset.sandbox_profile_hint {
        let valid_slug = !hint.is_empty()
            && hint.len() <= 32
            && hint
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'));
        if !valid_slug {
            return Err(PresetParseError::InvalidField(
                "sandbox_profile_hint must match [a-z0-9_-]{1,32}",
            ));
        }
        validate_safe_text_value(hint)?;
    }

    Ok(preset)
}

/// Parses and strictly validates a `zastava://preset/<base64url_json>` deep link.
pub fn parse_preset_deep_link(raw_url: &str) -> Result<SafePresetV1, PresetParseError> {
    let trimmed = raw_url.trim();
    let prefix_len = PRESET_DEEP_LINK_PREFIX.len();
    let has_prefix = trimmed
        .get(..prefix_len)
        .is_some_and(|p| p.eq_ignore_ascii_case(PRESET_DEEP_LINK_PREFIX));
    if !has_prefix {
        return Err(PresetParseError::InvalidPrefix);
    }

    let remainder = &trimmed[prefix_len..];
    if remainder.is_empty()
        || remainder.contains('?')
        || remainder.contains('#')
        || remainder.contains('/')
        || remainder.contains('\\')
        || remainder.contains('.')
        || remainder.bytes().any(|b| b.is_ascii_whitespace())
    {
        return Err(PresetParseError::InvalidFormat);
    }

    if remainder.len() > MAX_PRESET_JSON_BYTES * 2 {
        return Err(PresetParseError::PayloadTooLarge);
    }

    let decoded = URL_SAFE_NO_PAD
        .decode(remainder)
        .map_err(|_| PresetParseError::InvalidBase64)?;
    if decoded.len() > MAX_PRESET_JSON_BYTES {
        return Err(PresetParseError::PayloadTooLarge);
    }

    let raw_json = std::str::from_utf8(&decoded).map_err(|_| PresetParseError::InvalidUtf8)?;
    if contains_private_or_local_ip_literal(raw_json) {
        return Err(PresetParseError::SecurityViolation(
            "private or loopback IP literals are forbidden in preset JSON",
        ));
    }

    let preset: SafePresetV1 = serde_json::from_str(raw_json)
        .map_err(|e| PresetParseError::InvalidJson(e.to_string()))?;
    validate_and_normalize(preset)
}
