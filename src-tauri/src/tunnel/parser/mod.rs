//! Universal proxy/tunnel key and subscription parser (`Layer 2`).
//!
//! Supports `zastava://`, `vless://`, `vmess://`, `trojan://`, `ss://` (incl. SS-2022 & Outline
//! `?prefix=`), `hy2://`/`hysteria2://`, `tuic://`, `wg://`/`awg://`, AmneziaWG `.conf`, Clash YAML,
//! `sing-box` JSON, multi-line/base64 subscription lists, and open `happ://add/...` links.
//! Proprietary encrypted `happ://crypt*` links fail cleanly without panicking.

pub mod amnezia_wg;
pub mod clash_yaml;
pub mod singbox_json;
pub mod sub_fetch;
mod types;
pub mod uri;
mod uri_ss_quic;
mod validate;

use thiserror::Error;

pub use types::{
    AmneziaWgOptions, ParsedProfile, ParsedProxyNode, ParsedUpstreamProfile, ProxyProtocol,
    RealityOptions, SecurityKind, SubscriptionUserInfo, TransportKind, XhttpOptions,
};

pub const MAX_PROFILE_INPUT_BYTES: usize = 4 * 1024 * 1024;
const MAX_DECODE_DEPTH: u8 = 2;

/// Errors produced while parsing or fetching tunnel keys and subscriptions.
/// Messages never include passwords, UUIDs, private keys, or raw subscription URLs.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TunnelParseError {
    #[error("input is empty")]
    EmptyInput,
    #[error("input exceeds maximum allowed size")]
    InputTooLarge,
    #[error(
        "encrypted happ://crypt* links use a proprietary format that cannot be imported offline"
    )]
    ProprietaryEncryptedHapp,
    #[error("unsupported proxy scheme: {0}")]
    UnsupportedScheme(String),
    #[error("invalid profile format: {0}")]
    InvalidFormat(String),
    #[error("invalid host or port: {0}")]
    InvalidHostOrPort(String),
    #[error("invalid base64 payload")]
    InvalidBase64,
    #[error("invalid YAML subscription: {0}")]
    YamlError(String),
    #[error("invalid JSON subscription: {0}")]
    JsonError(String),
    #[error("unsafe subscription URL: {0}")]
    UnsafeSubscriptionUrl(String),
    #[error("subscription HTTP fetch failed: {0}")]
    HttpFetchError(String),
}

/// Auto-detects the input format (raw URI, multi-line list, base64 list, Clash YAML,
/// `sing-box` JSON, AmneziaWG `.conf`, or `happ://add/...`) and returns a normalized profile.
pub fn parse_profile(input: &str) -> Result<ParsedUpstreamProfile, TunnelParseError> {
    parse_profile_depth(input, 0)
}

pub(crate) fn parse_profile_depth(
    input: &str,
    depth: u8,
) -> Result<ParsedUpstreamProfile, TunnelParseError> {
    if input.len() > MAX_PROFILE_INPUT_BYTES {
        return Err(TunnelParseError::InputTooLarge);
    }
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(TunnelParseError::EmptyInput);
    }
    if depth > MAX_DECODE_DEPTH {
        return Err(TunnelParseError::InvalidFormat(
            "nested encoding depth exceeded".to_string(),
        ));
    }

    if uri::is_encrypted_happ_link(trimmed) {
        return Err(TunnelParseError::ProprietaryEncryptedHapp);
    }

    if let Some(inner) = uri::unwrap_happ_add(trimmed) {
        if inner.starts_with("http://") || inner.starts_with("https://") {
            return Err(TunnelParseError::InvalidFormat(
                "happ://add/ wraps a remote subscription URL; fetch it via subscription fetcher"
                    .to_string(),
            ));
        }
        return parse_profile_depth(&inner, depth + 1);
    }

    if amnezia_wg::looks_like_ini_conf(trimmed) {
        let node = amnezia_wg::parse_amnezia_wg_conf(trimmed)?;
        return Ok(ParsedUpstreamProfile {
            profile_name: Some(node.name.clone()),
            source_url: None,
            sub_url: None,
            pro_token: None,
            nodes: vec![node],
            subscription_userinfo: None,
        });
    }

    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return singbox_json::parse_singbox_json(trimmed);
    }

    let mut pending_exit_ip: Option<String> = None;
    let mut uri_entries: Vec<(&str, Option<String>)> = Vec::new();
    for raw_line in trimmed.lines() {
        let l = raw_line.trim();
        if l.is_empty() {
            continue;
        }
        if l.starts_with('#') || l.starts_with("//") {
            pending_exit_ip = validate::extract_comment_exit_ip(l);
            continue;
        }
        uri_entries.push((l, pending_exit_ip.take()));
    }

    if !uri_entries.is_empty()
        && uri_entries
            .iter()
            .all(|(l, _)| uri::looks_like_supported_uri(l))
    {
        let single_line = uri_entries.len() == 1;
        let mut nodes = Vec::with_capacity(uri_entries.len());
        let mut single_profile_name = None;
        let mut sub_url = None;
        let mut pro_token = None;
        for (line, comment_exit_ip) in uri_entries {
            if uri::is_encrypted_happ_link(line) {
                return Err(TunnelParseError::ProprietaryEncryptedHapp);
            }
            if let Some(inner) = uri::unwrap_happ_add(line) {
                let mut sub = parse_profile_depth(&inner, depth + 1)?;
                if let Some(ref ip) = comment_exit_ip {
                    for n in &mut sub.nodes {
                        if n.exit_ip.is_none() {
                            n.exit_ip = Some(ip.clone());
                        }
                    }
                }
                if single_line {
                    single_profile_name = sub.profile_name.clone();
                }
                if sub_url.is_none() {
                    sub_url = sub.sub_url.take();
                }
                if pro_token.is_none() {
                    pro_token = sub.pro_token.take();
                }
                nodes.extend(sub.nodes);
            } else {
                let mut entry = uri::parse_uri_nodes(line)?;
                if let Some(ref ip) = comment_exit_ip {
                    for n in &mut entry.nodes {
                        if n.exit_ip.is_none() {
                            n.exit_ip = Some(ip.clone());
                        }
                    }
                }
                if single_line {
                    single_profile_name = entry.profile_name.take();
                }
                if sub_url.is_none() {
                    sub_url = entry.sub_url.take();
                }
                if pro_token.is_none() {
                    pro_token = entry.pro_token.take();
                }
                nodes.extend(entry.nodes);
            }
        }
        let profile_name = if single_line {
            single_profile_name.or_else(|| nodes.first().map(|n| n.name.clone()))
        } else {
            (nodes.len() == 1).then(|| nodes[0].name.clone())
        };
        return Ok(ParsedUpstreamProfile {
            profile_name,
            source_url: None,
            sub_url,
            pro_token,
            nodes,
            subscription_userinfo: None,
        });
    }

    if clash_yaml::looks_like_clash_yaml(trimmed) {
        return clash_yaml::parse_clash_yaml(trimmed);
    }

    if depth == 0
        && let Some(decoded) = validate::try_decode_base64_utf8(trimmed)
    {
        let dt = decoded.trim();
        if !dt.is_empty() && dt != trimmed {
            return parse_profile_depth(dt, depth + 1);
        }
    }

    if let Some((scheme, _)) = trimmed.split_once("://") {
        let scheme_clean: String = scheme.chars().take(24).collect();
        return Err(TunnelParseError::UnsupportedScheme(scheme_clean));
    }

    Err(TunnelParseError::InvalidFormat(
        "unrecognized proxy key or subscription format".to_string(),
    ))
}
