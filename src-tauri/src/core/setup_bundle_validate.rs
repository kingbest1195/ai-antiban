//! Layer 0 security and schema validators for `SetupBundleV1`.

use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};

use super::setup_bundle::{MAX_SETUP_BUNDLE_ROUTES, SetupBundleError, SetupBundleV1};
use crate::core::net_safety::{is_forbidden_ip, is_internal_hostname};

const ALLOWED_PROVIDER_KEYS: &[&str] = &[
    "anthropic",
    "openai",
    "google_ai",
    "perplexity",
    "gemini",
    "antigravity",
];
const ALLOWED_SCHEMES: &[&str] = &[
    "zastava", "socks5", "socks5h", "https", "vless", "trojan", "ss", "hy2", "tuic", "wg", "awg",
    "vmess",
];

/// Normalizes a route URI scheme to its canonical lowercase form (`None` if unsupported).
pub fn normalize_route_scheme(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "zastava" => Some("zastava"),
        "socks5" => Some("socks5"),
        "socks5h" => Some("socks5h"),
        "https" => Some("https"),
        "vless" => Some("vless"),
        "trojan" => Some("trojan"),
        "ss" => Some("ss"),
        "hy2" | "hysteria2" => Some("hy2"),
        "tuic" => Some("tuic"),
        "wg" | "wireguard" => Some("wg"),
        "awg" => Some("awg"),
        "vmess" => Some("vmess"),
        _ => None,
    }
}

fn has_control(s: &str) -> bool {
    s.chars().any(|c| c.is_control())
}

fn is_numeric_or_hex_label(label: &str) -> bool {
    label.chars().all(|c| c.is_ascii_digit())
        || label
            .strip_prefix("0x")
            .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_hexdigit()))
}

pub(crate) fn validate_public_host(raw: &str) -> Result<(), SetupBundleError> {
    let h = raw
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if h.is_empty() || h.len() > 253 || has_control(&h) || h.chars().any(|c| c.is_whitespace()) {
        return Err(SetupBundleError::SecurityViolation(
            "некорректный хост маршрута",
        ));
    }
    if is_internal_hostname(&h)
        || h.ends_with(".lan")
        || h == "ip6-localhost"
        || h == "ip6-loopback"
    {
        return Err(SetupBundleError::SecurityViolation(
            "локальные хосты запрещены",
        ));
    }
    if let Ok(ip) = h.parse::<IpAddr>() {
        if is_forbidden_ip(&ip) {
            return Err(SetupBundleError::SecurityViolation(
                "локальные и приватные IP запрещены",
            ));
        }
        return Ok(());
    }
    let labels: Vec<&str> = h.split('.').collect();
    if labels.len() < 2 {
        return Err(SetupBundleError::SecurityViolation(
            "хост должен быть публичным доменом или IP",
        ));
    }
    for label in labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            || is_numeric_or_hex_label(label)
        {
            return Err(SetupBundleError::SecurityViolation(
                "недопустимое доменное имя хоста",
            ));
        }
    }
    Ok(())
}

/// Validates that `raw_url` is a public `https://` URL without credentials or local/private hosts.
pub fn validate_https_public_url(raw_url: &str) -> Result<String, SetupBundleError> {
    let clean = raw_url.trim();
    if clean.is_empty() || clean.len() > 2048 || has_control(clean) {
        return Err(SetupBundleError::SecurityViolation(
            "недопустимый HTTPS-адрес",
        ));
    }
    let parsed = url::Url::parse(clean)
        .map_err(|_| SetupBundleError::SecurityViolation("некорректный URL"))?;
    if !parsed.scheme().eq_ignore_ascii_case("https") {
        return Err(SetupBundleError::SecurityViolation(
            "разрешён только протокол https://",
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(SetupBundleError::SecurityViolation(
            "URL не должен содержать логин/пароль",
        ));
    }
    let host = parsed
        .host_str()
        .ok_or(SetupBundleError::SecurityViolation(
            "в URL отсутствует хост",
        ))?;
    validate_public_host(host)?;
    Ok(clean.to_string())
}

fn decode_base64_flex(input: &str) -> Option<Vec<u8>> {
    let clean = input.trim().trim_matches('"');
    for eng in [&URL_SAFE_NO_PAD, &URL_SAFE, &STANDARD, &STANDARD_NO_PAD] {
        if let Ok(b) = eng.decode(clean) {
            return Some(b);
        }
    }
    let rem = clean.len() % 4;
    if rem > 0 {
        let padded = format!("{clean}{}", "=".repeat(4 - rem));
        for eng in [&STANDARD, &URL_SAFE] {
            if let Ok(b) = eng.decode(&padded) {
                return Some(b);
            }
        }
    }
    None
}

/// Validates a route key URI against the unified scheme and public-host SSRF policy.
pub fn validate_route_key_security(raw_key: &str) -> Result<String, SetupBundleError> {
    let clean = raw_key.trim();
    if clean.is_empty()
        || clean.len() > 8192
        || has_control(clean)
        || clean.chars().any(|c| c.is_whitespace())
    {
        return Err(SetupBundleError::SecurityViolation(
            "некорректный формат ключа маршрута",
        ));
    }
    let Some((scheme, rest)) = clean.split_once("://") else {
        return Err(SetupBundleError::SecurityViolation(
            "ключ маршрута должен содержать схему",
        ));
    };
    let canonical_scheme = normalize_route_scheme(scheme)
        .filter(|s| ALLOWED_SCHEMES.contains(s))
        .ok_or(SetupBundleError::SecurityViolation(
            "неподдерживаемая схема ключа",
        ))?;
    if canonical_scheme == "zastava" {
        let bytes = decode_base64_flex(rest).ok_or(SetupBundleError::SecurityViolation(
            "некорректное содержимое zastava://",
        ))?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| SetupBundleError::SecurityViolation("содержимое zastava:// не UTF-8"))?
            .trim();
        if text.starts_with('{') {
            let val: serde_json::Value = serde_json::from_str(text)
                .map_err(|_| SetupBundleError::SecurityViolation("некорректный JSON ключа"))?;
            if let Some(ip) = val
                .get("exit_ip")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
            {
                validate_public_host(ip)?;
            }
            if let Some(sub) = val
                .get("sub_url")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
            {
                validate_https_public_url(sub)?;
            }
            if let Some(entries) = val.get("entry").and_then(|v| v.as_array()) {
                if entries.is_empty() {
                    return Err(SetupBundleError::SecurityViolation(
                        "в ключе отсутствуют узлы входа",
                    ));
                }
                for entry in entries {
                    let host = entry.get("host").and_then(|v| v.as_str()).unwrap_or("");
                    validate_public_host(host)?;
                }
            } else if let Some(host) = val.get("host").and_then(|v| v.as_str()) {
                validate_public_host(host)?;
            } else {
                return Err(SetupBundleError::SecurityViolation(
                    "в ключе отсутствует адрес узла",
                ));
            }
        } else {
            let parsed = url::Url::parse(text).map_err(|_| {
                SetupBundleError::SecurityViolation("некорректный URL в zastava://")
            })?;
            let host = parsed
                .host_str()
                .ok_or(SetupBundleError::SecurityViolation("нет хоста"))?;
            validate_public_host(host)?;
        }
    } else if canonical_scheme == "vmess" {
        let payload_b64 = rest.split('#').next().unwrap_or(rest).trim();
        let bytes = decode_base64_flex(payload_b64).ok_or(SetupBundleError::SecurityViolation(
            "некорректное содержимое vmess://",
        ))?;
        let val: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|_| SetupBundleError::SecurityViolation("некорректный JSON vmess://"))?;
        let add = val
            .get("add")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .ok_or(SetupBundleError::SecurityViolation(
                "в vmess:// отсутствует адрес узла (add)",
            ))?;
        validate_public_host(add)?;
    } else {
        let parsed = url::Url::parse(clean)
            .map_err(|_| SetupBundleError::SecurityViolation("некорректный URL ключа маршрута"))?;
        let host = parsed
            .host_str()
            .ok_or(SetupBundleError::SecurityViolation("в ключе нет хоста"))?;
        validate_public_host(host)?;
    }
    Ok(clean.to_string())
}

pub(crate) fn validate_and_normalize_bundle(
    bundle: &mut SetupBundleV1,
    now_unix: u64,
) -> Result<(), SetupBundleError> {
    if bundle.version != 1 {
        return Err(SetupBundleError::InvalidField("unsupported version"));
    }
    let parsed_id = uuid::Uuid::parse_str(bundle.bundle_id.trim())
        .map_err(|_| SetupBundleError::InvalidField("invalid bundle_id"))?;
    bundle.bundle_id = parsed_id.to_string();

    let issued_dt = chrono::DateTime::parse_from_rfc3339(bundle.issued_at.trim())
        .map_err(|_| SetupBundleError::InvalidField("invalid issued_at"))?;
    let expires_dt = chrono::DateTime::parse_from_rfc3339(bundle.expires_at.trim())
        .map_err(|_| SetupBundleError::InvalidField("invalid expires_at"))?;
    if expires_dt <= issued_dt {
        return Err(SetupBundleError::InvalidField(
            "expires_at must be after issued_at",
        ));
    }
    if expires_dt.timestamp() <= i64::try_from(now_unix).unwrap_or(i64::MAX) {
        return Err(SetupBundleError::Expired);
    }

    if bundle.routes.len() > MAX_SETUP_BUNDLE_ROUTES {
        return Err(SetupBundleError::InvalidField("too many routes"));
    }
    let mut seen_names = HashSet::new();
    let mut default_count = 0usize;
    for route in &mut bundle.routes {
        let name = route.name.trim().to_string();
        if name.is_empty() || name.chars().count() > 64 || has_control(&name) {
            return Err(SetupBundleError::InvalidField("invalid route name"));
        }
        if !seen_names.insert(name.to_ascii_lowercase()) {
            return Err(SetupBundleError::InvalidField("duplicate route name"));
        }
        route.name = name;
        route.raw_key = validate_route_key_security(&route.raw_key)?;
        route.sub_url = match route.sub_url.take() {
            Some(s) if !s.trim().is_empty() => Some(validate_https_public_url(&s)?),
            _ => None,
        };
        if route.is_default {
            default_count += 1;
        }
    }
    if default_count > 1 {
        return Err(SetupBundleError::InvalidField("multiple default routes"));
    }

    let mut normalized_pr = BTreeMap::new();
    for (k, v) in &bundle.provider_routes {
        let key = k.trim().to_ascii_lowercase();
        if !ALLOWED_PROVIDER_KEYS.contains(&key.as_str()) {
            return Err(SetupBundleError::InvalidField(
                "unsupported provider_routes key",
            ));
        }
        let target = v.trim().to_string();
        if target.is_empty() || target.chars().count() > 64 || has_control(&target) {
            return Err(SetupBundleError::InvalidField(
                "invalid provider_routes target",
            ));
        }
        normalized_pr.insert(key, target);
    }
    bundle.provider_routes = normalized_pr;

    if let Some(ref mut cr) = bundle.clean_room {
        let name = cr.create_profile_name.trim().to_string();
        if name.is_empty()
            || name.chars().count() > 64
            || has_control(&name)
            || name.contains('/')
            || name.contains('\\')
            || name.contains("..")
        {
            return Err(SetupBundleError::InvalidField(
                "invalid clean_room.create_profile_name",
            ));
        }
        cr.create_profile_name = name;
    }

    bundle.guard_pairing_code = match bundle.guard_pairing_code.take() {
        Some(c) if !c.trim().is_empty() => {
            let up = c.trim().to_ascii_uppercase();
            if up.len() != 6 || !up.bytes().all(|b| b.is_ascii_alphanumeric()) {
                return Err(SetupBundleError::InvalidField("invalid guard_pairing_code"));
            }
            Some(up)
        }
        _ => None,
    };

    Ok(())
}
