//! Safe HTTPS subscription fetcher with SSRF guards, size cap, timeout, and secret redaction.

use std::time::Duration;

use reqwest::header::HeaderMap;
use url::Url;

use super::validate::{decode_base64_bytes, has_control, validate_node_host};
use super::{
    ParsedUpstreamProfile, SubscriptionUserInfo, TunnelParseError, parse_profile_depth, uri,
};

pub const SUBSCRIPTION_FETCH_TIMEOUT: Duration = Duration::from_secs(10);
pub const SUBSCRIPTION_MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
const MAX_SUB_URL_LEN: usize = 2048;

/// Validates a remote subscription URL: must be public `https://` with no embedded credentials
/// and no localhost/private/reserved IP or internal hostname.
pub fn validate_public_subscription_url(raw_url: &str) -> Result<Url, TunnelParseError> {
    let candidate = uri::unwrap_happ_add(raw_url).unwrap_or_else(|| raw_url.trim().to_string());
    if candidate.is_empty() || candidate.len() > MAX_SUB_URL_LEN || has_control(&candidate) {
        return Err(TunnelParseError::UnsafeSubscriptionUrl(
            "subscription URL is empty, too long, or contains control characters".to_string(),
        ));
    }
    let parsed = Url::parse(&candidate).map_err(|_| {
        TunnelParseError::UnsafeSubscriptionUrl("subscription URL is malformed".to_string())
    })?;
    if !parsed.scheme().eq_ignore_ascii_case("https") {
        return Err(TunnelParseError::UnsafeSubscriptionUrl(
            "subscription URL must use https://".to_string(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(TunnelParseError::UnsafeSubscriptionUrl(
            "subscription URL must not embed credentials".to_string(),
        ));
    }
    let host = parsed.host_str().ok_or_else(|| {
        TunnelParseError::UnsafeSubscriptionUrl("subscription URL missing host".to_string())
    })?;
    validate_node_host(host).map_err(|_| {
        TunnelParseError::UnsafeSubscriptionUrl(
            "subscription URL must target a public domain or public IP".to_string(),
        )
    })?;
    Ok(parsed)
}

/// Parses `upload=...; download=...; total=...; expire=...` from `subscription-userinfo`.
pub fn parse_subscription_userinfo_header(header_val: &str) -> SubscriptionUserInfo {
    let mut info = SubscriptionUserInfo::default();
    for part in header_val.split([';', ',', ' ']) {
        let Some((k, v)) = part.trim().split_once('=') else {
            continue;
        };
        let Ok(num) = v.trim().parse::<u64>() else {
            continue;
        };
        match k.trim().to_ascii_lowercase().as_str() {
            "upload" => info.upload_bytes = Some(num),
            "download" => info.download_bytes = Some(num),
            "total" => info.total_bytes = Some(num),
            "expire" => info.expire_timestamp = Some(num),
            _ => {}
        }
    }
    info
}

fn parse_profile_title_header(headers: &HeaderMap) -> Option<String> {
    let raw = headers
        .get("profile-title")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    if let Some(b64) = raw.strip_prefix("base64:") {
        let bytes = decode_base64_bytes(b64).ok()?;
        let text = String::from_utf8(bytes).ok()?;
        let clean = text.trim().to_string();
        return (!clean.is_empty()).then_some(clean);
    }
    Some(raw.to_string())
}

/// Fetches and parses an HTTPS subscription profile using a hardened default `reqwest::Client`.
/// Resolves domain hostnames upfront, rejects forbidden/private IPs, and pins the validated IPs
/// on the client to prevent DNS-rebinding SSRF.
pub async fn fetch_subscription_profile(
    raw_url: &str,
) -> Result<ParsedUpstreamProfile, TunnelParseError> {
    let url = validate_public_subscription_url(raw_url)?;
    let host = url.host_str().ok_or_else(|| {
        TunnelParseError::UnsafeSubscriptionUrl("subscription URL missing host".to_string())
    })?;
    let port = url.port_or_known_default().unwrap_or(443);

    let mut builder = reqwest::Client::builder()
        .timeout(SUBSCRIPTION_FETCH_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none());

    if host.parse::<std::net::IpAddr>().is_err() {
        let resolved: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host, port))
            .await
            .map_err(|_| {
                TunnelParseError::HttpFetchError(
                    "DNS resolution failed for subscription host".to_string(),
                )
            })?
            .collect();
        if resolved.is_empty()
            || resolved
                .iter()
                .any(|addr| crate::core::net_safety::is_forbidden_ip(&addr.ip()))
        {
            return Err(TunnelParseError::UnsafeSubscriptionUrl(
                "subscription host resolved to a loopback, private, or reserved IP".to_string(),
            ));
        }
        builder = builder.resolve_to_addrs(host, &resolved);
    }

    let client = builder.build().map_err(|_| {
        TunnelParseError::HttpFetchError("failed to initialize HTTPS client".to_string())
    })?;
    fetch_subscription_profile_with_client(&client, raw_url).await
}

/// Fetches and parses an HTTPS subscription profile using a caller-supplied `reqwest::Client`.
pub async fn fetch_subscription_profile_with_client(
    client: &reqwest::Client,
    raw_url: &str,
) -> Result<ParsedUpstreamProfile, TunnelParseError> {
    let url = validate_public_subscription_url(raw_url)?;
    let resp = client
        .get(url.as_str())
        .timeout(SUBSCRIPTION_FETCH_TIMEOUT)
        .header("User-Agent", "Zastava/5.0")
        .send()
        .await
        .map_err(|e| {
            let reason = if e.is_timeout() {
                "request timed out"
            } else if e.is_connect() {
                "connection failed"
            } else {
                "network error"
            };
            TunnelParseError::HttpFetchError(reason.to_string())
        })?;

    if !resp.status().is_success() {
        return Err(TunnelParseError::HttpFetchError(format!(
            "HTTP status {}",
            resp.status().as_u16()
        )));
    }
    if let Some(len) = resp.content_length()
        && len as usize > SUBSCRIPTION_MAX_BODY_BYTES
    {
        return Err(TunnelParseError::InputTooLarge);
    }

    let userinfo = resp
        .headers()
        .get("subscription-userinfo")
        .and_then(|v| v.to_str().ok())
        .map(parse_subscription_userinfo_header);
    let title = parse_profile_title_header(resp.headers());

    let bytes = resp.bytes().await.map_err(|_| {
        TunnelParseError::HttpFetchError("failed reading response body".to_string())
    })?;
    if bytes.len() > SUBSCRIPTION_MAX_BODY_BYTES {
        return Err(TunnelParseError::InputTooLarge);
    }
    let body = std::str::from_utf8(&bytes).map_err(|_| {
        TunnelParseError::InvalidFormat("subscription body is not valid UTF-8".to_string())
    })?;

    let mut profile = parse_profile_depth(body, 0)?;
    profile.source_url = Some(url.to_string());
    if profile.profile_name.is_none() {
        profile.profile_name = title;
    }
    profile.subscription_userinfo = userinfo;
    Ok(profile)
}
