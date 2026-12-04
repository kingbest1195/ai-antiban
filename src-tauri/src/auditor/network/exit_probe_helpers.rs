//! Endpoint selection, HTTP fetch helpers, and trace/JSON parsers for provider exit probes.

use std::net::IpAddr;
use std::time::Duration;

use super::super::NEUTRAL_USER_AGENT;
use super::super::cascade_models::{IpInfoResponse, IpWhoIsResponse};
use crate::auditor::geo_matrix::ProviderId;

pub(super) const NEUTRAL_EXIT_PROBE_URL: &str = "https://1.1.1.1/cdn-cgi/trace";

const ANTHROPIC_ROUTE_EXIT_PROBE_URLS: &[&str] = &["https://claude.ai/cdn-cgi/trace"];
const OPENAI_ROUTE_EXIT_PROBE_URLS: &[&str] = &["https://chatgpt.com/cdn-cgi/trace"];
const GEMINI_ROUTE_EXIT_PROBE_URLS: &[&str] = &[
    "https://cloudflare.com/cdn-cgi/trace",
    "https://1.1.1.1/cdn-cgi/trace",
    "https://ipwho.is/",
    "https://ipinfo.io/json",
];
const DIRECT_EXIT_PROBE_URLS: &[&str] = &[NEUTRAL_EXIT_PROBE_URL];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudflareTrace {
    pub ip: String,
    pub loc: Option<String>,
    pub colo: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ParsedExitProbe {
    pub ip: String,
    pub loc: Option<String>,
    pub colo: Option<String>,
}

/// Parses a Cloudflare `/cdn-cgi/trace` key=value response, validating that `ip=` is a real IP address.
pub fn parse_cloudflare_trace(text: &str) -> Option<CloudflareTrace> {
    let mut ip: Option<String> = None;
    let mut loc: Option<String> = None;
    let mut colo: Option<String> = None;

    for line in text.lines() {
        if let Some(val) = line.strip_prefix("ip=") {
            let trimmed = val.trim();
            if trimmed.parse::<IpAddr>().is_ok() {
                ip = Some(trimmed.to_string());
            }
        } else if let Some(val) = line.strip_prefix("loc=") {
            let trimmed = val.trim().to_uppercase();
            if !trimmed.is_empty() {
                loc = Some(trimmed);
            }
        } else if let Some(val) = line.strip_prefix("colo=") {
            let trimmed = val.trim().to_uppercase();
            if !trimmed.is_empty() {
                colo = Some(trimmed);
            }
        }
    }

    ip.map(|ip| CloudflareTrace { ip, loc, colo })
}

pub(super) fn looks_like_html(body: &str) -> bool {
    let trimmed = body.trim_start();
    trimmed.starts_with('<')
        || trimmed.get(..64).is_some_and(|head| {
            let lower = head.to_ascii_lowercase();
            lower.contains("<!doctype") || lower.contains("<html")
        })
}

pub(super) fn parse_exit_probe_body(provider: ProviderId, body: &str) -> Option<ParsedExitProbe> {
    if matches!(provider, ProviderId::Gemini | ProviderId::Antigravity) {
        if let Some(trace) = parse_cloudflare_trace(body) {
            return Some(ParsedExitProbe {
                ip: trace.ip,
                loc: trace.loc,
                colo: trace.colo,
            });
        }
        if let Ok(parsed) = serde_json::from_str::<IpInfoResponse>(body)
            && let Some(ip) = parsed.ip.filter(|s| s.trim().parse::<IpAddr>().is_ok())
        {
            let loc = parsed.country.map(|c| c.trim().to_uppercase());
            return Some(ParsedExitProbe {
                ip: ip.trim().to_string(),
                loc,
                colo: None,
            });
        }
        if let Ok(parsed) = serde_json::from_str::<IpWhoIsResponse>(body)
            && let Some(ip) = parsed.ip.filter(|s| s.trim().parse::<IpAddr>().is_ok())
        {
            let loc = parsed.country_code.map(|c| c.trim().to_uppercase());
            return Some(ParsedExitProbe {
                ip: ip.trim().to_string(),
                loc,
                colo: None,
            });
        }
        let trimmed = body.trim();
        if trimmed.parse::<IpAddr>().is_ok() {
            return Some(ParsedExitProbe {
                ip: trimmed.to_string(),
                loc: None,
                colo: None,
            });
        }
        None
    } else {
        parse_cloudflare_trace(body).map(|trace| ParsedExitProbe {
            ip: trace.ip,
            loc: trace.loc,
            colo: trace.colo,
        })
    }
}

pub(super) fn is_provider_domain_url(url: &str) -> bool {
    url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
        .is_some_and(|h| {
            h == "claude.ai"
                || h.ends_with(".claude.ai")
                || h == "chatgpt.com"
                || h.ends_with(".chatgpt.com")
        })
}

pub(crate) fn build_chained_probe_client(
    chained: &str,
    timeout: Duration,
) -> Option<reqwest::Client> {
    let trimmed = chained.trim();
    if trimmed.is_empty() {
        return None;
    }
    let proxy_url = if let Some(rest) = trimmed.strip_prefix("socks5://") {
        format!("socks5h://{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("socks://") {
        format!("socks5h://{rest}")
    } else if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("http://{trimmed}")
    };
    let proxy = reqwest::Proxy::all(&proxy_url).ok()?;
    reqwest::Client::builder()
        .timeout(timeout)
        .pool_max_idle_per_host(0)
        .user_agent(NEUTRAL_USER_AGENT)
        .proxy(proxy)
        .build()
        .ok()
}

#[cfg(test)]
pub(crate) fn default_exit_probe_url(provider: ProviderId, has_route: bool) -> &'static str {
    default_exit_probe_urls(provider, has_route)[0]
}

pub(super) fn default_exit_probe_urls(
    provider: ProviderId,
    has_route: bool,
) -> &'static [&'static str] {
    if !has_route {
        return DIRECT_EXIT_PROBE_URLS;
    }
    match provider {
        ProviderId::Anthropic => ANTHROPIC_ROUTE_EXIT_PROBE_URLS,
        ProviderId::Openai => OPENAI_ROUTE_EXIT_PROBE_URLS,
        ProviderId::Gemini | ProviderId::Antigravity => GEMINI_ROUTE_EXIT_PROBE_URLS,
    }
}

fn url_host_is(url: &str, expected: &str) -> bool {
    url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.eq_ignore_ascii_case(expected)))
        .unwrap_or(false)
}

pub(super) fn via_host_for_url(provider: ProviderId, has_route: bool, url: &str) -> &'static str {
    if !has_route {
        return "1.1.1.1";
    }
    match provider {
        ProviderId::Anthropic => "claude.ai",
        ProviderId::Openai => "chatgpt.com",
        ProviderId::Gemini => {
            if url_host_is(url, "cloudflare.com") {
                "gemini (cloudflare.com)"
            } else if url_host_is(url, "1.1.1.1") {
                "gemini (1.1.1.1)"
            } else if url_host_is(url, "ipwho.is") {
                "gemini (ipwho.is)"
            } else {
                "gemini (ipinfo.io)"
            }
        }
        ProviderId::Antigravity => {
            if url_host_is(url, "cloudflare.com") {
                "antigravity (cloudflare.com)"
            } else if url_host_is(url, "1.1.1.1") {
                "antigravity (1.1.1.1)"
            } else if url_host_is(url, "ipwho.is") {
                "antigravity (ipwho.is)"
            } else {
                "antigravity (ipinfo.io)"
            }
        }
    }
}

pub(super) enum ProbeFetchError {
    Timeout,
    TlsMitm(String),
    ProxyConnectFailed(String),
    Unreachable(String),
}

/// Splits `remaining` across `items_left` while keeping enough connect headroom for
/// Windows loopback/SYN-retry `WSAECONNREFUSED` (~2.0-2.2s) when the total budget allows.
pub(crate) fn split_timeout_budget(remaining: Duration, items_left: u32) -> Duration {
    if items_left <= 1 {
        return remaining;
    }
    let fair = (remaining / items_left).max(Duration::from_millis(1));
    const CONNECT_FLOOR: Duration = Duration::from_millis(3200);
    const MIN_TAIL_PER_ITEM: Duration = Duration::from_millis(800);
    let reserve = MIN_TAIL_PER_ITEM.saturating_mul(items_left - 1);
    if remaining > reserve + CONNECT_FLOOR / 2 && fair < CONNECT_FLOOR {
        let max_with_reserve = remaining.saturating_sub(reserve);
        fair.max(CONNECT_FLOOR.min(max_with_reserve))
    } else {
        fair
    }
}

/// Allocates per-URL budget across multi-URL exit probes: the first URL (`url_idx == 0`)
/// preserves [`split_timeout_budget`] for Windows loopback `WSAECONNREFUSED` headroom and
/// fast `ProxyConnectFailed` short-circuiting, while trailing URLs (`url_idx > 0`) divide
/// `remaining` fairly so URL #1 cannot consume a second 3200ms floor and starve tail URLs to 800ms.
pub(crate) fn split_url_timeout_budget(
    remaining: Duration,
    urls_left: u32,
    url_idx: usize,
) -> Duration {
    if urls_left <= 1 {
        return remaining;
    }
    if url_idx == 0 {
        split_timeout_budget(remaining, urls_left)
    } else {
        (remaining / urls_left).max(Duration::from_millis(1))
    }
}

/// Walks `err` and its `std::error::Error::source()` chain into a concise diagnostic string,
/// stripping the opaque `error sending request for url (...)` wrapper when deeper causes exist.
pub(crate) fn format_error_chain(err: &(dyn std::error::Error + 'static)) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut cur: Option<&dyn std::error::Error> = Some(err);
    let mut depth = 0usize;
    while let Some(e) = cur {
        if depth >= 8 {
            break;
        }
        let msg = e.to_string();
        let trimmed = msg.trim();
        if !trimmed.is_empty() && !parts.iter().any(|p| p == trimmed || p.contains(trimmed)) {
            parts.push(trimmed.to_string());
        }
        cur = e.source();
        depth += 1;
    }
    if parts.len() > 1 && parts[0].starts_with("error sending request for url (") {
        parts.remove(0);
    }
    if parts.is_empty() {
        err.to_string()
    } else {
        parts.join(": ")
    }
}

/// Formats a `reqwest::Error` with its underlying TLS/SOCKS/connect/timeout cause chain.
pub(crate) fn format_reqwest_error(err: &reqwest::Error) -> String {
    let chain = format_error_chain(err);
    let lower = chain.to_ascii_lowercase();
    if err.is_timeout() && !lower.contains("timed out") && !lower.contains("timeout") {
        if chain.starts_with("error sending request for url (") {
            return "request timed out".to_string();
        }
        return format!("{chain}: request timed out");
    }
    chain
}

fn is_tcp_connect_unreachable(err: &reqwest::Error) -> bool {
    use std::error::Error as _;
    use std::io::ErrorKind;

    const CONNECT_MARKERS: &[&str] = &[
        "failed to create underlying connection",
        "tcp connect error",
        "kind: connectionrefused",
        "kind: hostunreachable",
        "kind: networkunreachable",
        "kind: addrnotavailable",
        "os error 61",
        "os error 10061",
        "actively refused",
    ];
    let has_connect_marker = |text: &str| {
        let lower = text.to_ascii_lowercase();
        CONNECT_MARKERS.iter().any(|m| lower.contains(m))
    };

    let is_connect = err.is_connect();
    if is_connect
        && (has_connect_marker(&format!("{err:?}")) || has_connect_marker(&err.to_string()))
    {
        return true;
    }

    let mut cur: Option<&(dyn std::error::Error + 'static)> = err.source();
    while let Some(source) = cur {
        if let Some(io_err) = source.downcast_ref::<std::io::Error>()
            && matches!(
                io_err.kind(),
                ErrorKind::ConnectionRefused
                    | ErrorKind::HostUnreachable
                    | ErrorKind::NetworkUnreachable
                    | ErrorKind::AddrNotAvailable
            )
        {
            return true;
        }
        if is_connect && has_connect_marker(&source.to_string()) {
            return true;
        }
        cur = source.source();
    }
    false
}

pub(super) async fn probe_url_inner(
    client: &reqwest::Client,
    url: &str,
    timeout: Duration,
    is_route_proxy: bool,
) -> Result<(u16, String), ProbeFetchError> {
    let resp = client.get(url).timeout(timeout).send().await.map_err(|e| {
        if e.is_timeout() {
            ProbeFetchError::Timeout
        } else if super::super::tls_mitm::is_reqwest_tls_mitm(&e) {
            ProbeFetchError::TlsMitm(format_reqwest_error(&e))
        } else if is_route_proxy && is_tcp_connect_unreachable(&e) {
            ProbeFetchError::ProxyConnectFailed(format_reqwest_error(&e))
        } else {
            ProbeFetchError::Unreachable(format_reqwest_error(&e))
        }
    })?;
    let status = resp.status().as_u16();
    let body = resp.text().await.map_err(|e| {
        if e.is_timeout() {
            ProbeFetchError::Timeout
        } else if super::super::tls_mitm::is_reqwest_tls_mitm(&e) {
            ProbeFetchError::TlsMitm(format_reqwest_error(&e))
        } else {
            ProbeFetchError::Unreachable(format_reqwest_error(&e))
        }
    })?;
    Ok((status, body))
}
