//! Shared validation, decoding, and normalization helpers for `tunnel::parser`.

use std::net::IpAddr;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};

use super::TunnelParseError;
use crate::core::net_safety::{is_forbidden_ip, is_internal_hostname};

pub(super) const MAX_HOST_LEN: usize = 253;
pub(super) const MAX_NAME_LEN: usize = 128;

pub(super) fn has_control(s: &str) -> bool {
    s.chars().any(|c| c.is_control())
}

/// Decodes standard or URL-safe base64 with or without padding (ignoring ASCII whitespace).
pub(super) fn decode_base64_bytes(input: &str) -> Result<Vec<u8>, TunnelParseError> {
    let clean: String = input
        .trim()
        .trim_matches('"')
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if clean.is_empty() {
        return Err(TunnelParseError::InvalidBase64);
    }
    for engine in [&URL_SAFE_NO_PAD, &URL_SAFE, &STANDARD, &STANDARD_NO_PAD] {
        if let Ok(bytes) = engine.decode(&clean) {
            return Ok(bytes);
        }
    }
    let rem = clean.len() % 4;
    if rem > 0 {
        let padded = format!("{}{}", clean, "=".repeat(4 - rem));
        for engine in [&STANDARD, &URL_SAFE] {
            if let Ok(bytes) = engine.decode(&padded) {
                return Ok(bytes);
            }
        }
    }
    Err(TunnelParseError::InvalidBase64)
}

pub(super) fn try_decode_base64_utf8(input: &str) -> Option<String> {
    let bytes = decode_base64_bytes(input).ok()?;
    String::from_utf8(bytes).ok()
}

/// RFC 3986 percent-decoding into raw bytes (preserves binary bytes like Outline `?prefix=`).
pub(super) fn percent_decode_bytes(input: &str) -> Vec<u8> {
    fn hex(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2]))
        {
            out.push((h << 4) | l);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

pub(super) fn percent_decode_str(input: &str) -> String {
    String::from_utf8_lossy(&percent_decode_bytes(input)).into_owned()
}

/// Normalizes and validates a proxy node host (public IP literal or FQDN, no internal/forbidden hosts).
pub(super) fn validate_node_host(raw: &str) -> Result<String, TunnelParseError> {
    let trimmed = raw
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > MAX_HOST_LEN {
        return Err(TunnelParseError::InvalidHostOrPort(
            "host is empty or exceeds 253 bytes".to_string(),
        ));
    }
    if has_control(&trimmed)
        || trimmed
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '/' | '@' | '\\' | '#' | '?'))
    {
        return Err(TunnelParseError::InvalidHostOrPort(
            "host contains invalid characters".to_string(),
        ));
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        if is_forbidden_ip(&ip) {
            return Err(TunnelParseError::InvalidHostOrPort(
                "host IP belongs to a loopback, private, or reserved range".to_string(),
            ));
        }
        return Ok(ip.to_string());
    }
    if is_internal_hostname(&trimmed) {
        return Err(TunnelParseError::InvalidHostOrPort(
            "internal or localhost hostnames are not allowed".to_string(),
        ));
    }
    let labels: Vec<&str> = trimmed.split('.').collect();
    if labels.len() < 2 {
        return Err(TunnelParseError::InvalidHostOrPort(
            "host must be a valid FQDN or public IP".to_string(),
        ));
    }
    for label in labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return Err(TunnelParseError::InvalidHostOrPort(
                "malformed domain label".to_string(),
            ));
        }
        // `127.1`, `2130706433`, `0x7f.1`: resolvers read numeric/hex labels as IPv4 literals.
        if is_numeric_or_hex_label(label) {
            return Err(TunnelParseError::InvalidHostOrPort(
                "domain labels must not be numeric or 0x-hex IPv4 aliases".to_string(),
            ));
        }
    }
    Ok(trimmed)
}

fn is_numeric_or_hex_label(label: &str) -> bool {
    if label.chars().all(|c| c.is_ascii_digit()) {
        return true;
    }
    match label.strip_prefix("0x") {
        Some(rest) => !rest.is_empty() && rest.chars().all(|c| c.is_ascii_hexdigit()),
        None => false,
    }
}

pub(super) fn validate_port(port: u16) -> Result<u16, TunnelParseError> {
    if port == 0 {
        return Err(TunnelParseError::InvalidHostOrPort(
            "port cannot be 0".to_string(),
        ));
    }
    Ok(port)
}

/// Validates an IPv4 or IPv6 CIDR string (`10.0.0.0/8`, `::/0`, etc.).
pub(super) fn validate_cidr(raw: &str) -> Result<String, TunnelParseError> {
    let s = raw.trim();
    let (ip_str, prefix_str) = s.split_once('/').ok_or_else(|| {
        TunnelParseError::InvalidFormat("CIDR must contain '/' prefix length".to_string())
    })?;
    let ip: IpAddr = ip_str
        .trim()
        .parse()
        .map_err(|_| TunnelParseError::InvalidFormat("invalid IP address in CIDR".to_string()))?;
    let prefix: u8 = prefix_str.trim().parse().map_err(|_| {
        TunnelParseError::InvalidFormat("invalid prefix length in CIDR".to_string())
    })?;
    let max_prefix = match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if prefix > max_prefix {
        return Err(TunnelParseError::InvalidFormat(
            "CIDR prefix length out of range".to_string(),
        ));
    }
    Ok(format!("{ip}/{prefix}"))
}

pub(super) fn sanitize_node_name(raw: Option<&str>, fallback: &str) -> String {
    let cleaned = raw
        .map(|s| s.trim().replace('\0', ""))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| fallback.to_string());
    cleaned.chars().take(MAX_NAME_LEN).collect()
}

/// Splits raw `host:port` (including bracketed `[ipv6]:port`) and validates both.
pub(super) fn parse_host_port(raw: &str) -> Result<(String, u16), TunnelParseError> {
    let s = raw.trim();
    let (host_raw, port_str) = if let Some(rest) = s.strip_prefix('[') {
        let (h, p) = rest.split_once("]:").ok_or_else(|| {
            TunnelParseError::InvalidHostOrPort("invalid bracketed IPv6 endpoint".to_string())
        })?;
        (h, p)
    } else {
        s.rsplit_once(':').ok_or_else(|| {
            TunnelParseError::InvalidHostOrPort("endpoint must be host:port".to_string())
        })?
    };
    let port: u16 = port_str
        .trim()
        .parse()
        .map_err(|_| TunnelParseError::InvalidHostOrPort("invalid port number".to_string()))?;
    Ok((validate_node_host(host_raw)?, validate_port(port)?))
}

pub(super) fn split_csv(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

pub(super) fn is_truthy(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

/// Validates an optional `exit_ip` metadata value (must be a public IPv4/IPv6 literal).
/// Invalid, private, or reserved values are safely rejected/ignored (`None`).
pub(super) fn parse_valid_exit_ip(raw: Option<&str>) -> Option<String> {
    let candidate = raw?.trim().trim_start_matches('[').trim_end_matches(']');
    if candidate.is_empty() || candidate.len() > 64 || has_control(candidate) {
        return None;
    }
    let ip: IpAddr = candidate.parse().ok()?;
    if is_forbidden_ip(&ip) {
        return None;
    }
    Some(ip.to_string())
}

/// Extracts an optional `exit_ip` metadata value from a `#` or `//` or `;` comment line.
pub(super) fn extract_comment_exit_ip(line: &str) -> Option<String> {
    let stripped = line
        .trim()
        .trim_start_matches('#')
        .trim_start_matches("//")
        .trim_start_matches(';')
        .trim();
    for sep in ['=', ':'] {
        if let Some((k, v)) = stripped.split_once(sep) {
            let key = k.trim().to_ascii_lowercase();
            if key == "exit_ip" || key == "exit-ip" {
                let val = v.split_whitespace().next().unwrap_or("");
                return parse_valid_exit_ip(Some(val));
            }
        }
    }
    None
}
