//! URI parsers for `zastava://`, `vless://`, `vmess://`, `trojan://`, `wg://`/`awg://`,
//! `happ://add/...`, and dispatch to `uri_ss_quic` for `ss://`, `hy2://`, and `tuic://`.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use url::Url;

use super::uri_ss_quic::{parse_hysteria2, parse_ss, parse_tuic, parse_vmess};
use super::validate::{
    is_truthy, parse_valid_exit_ip, percent_decode_str, sanitize_node_name, split_csv,
    validate_node_host, validate_port,
};
use super::{
    ParsedProxyNode, ProxyProtocol, RealityOptions, SecurityKind, TransportKind, TunnelParseError,
    XhttpOptions,
};

const SUPPORTED_SCHEMES: &[&str] = &[
    "zastava://",
    "vless://",
    "vmess://",
    "trojan://",
    "ss://",
    "hy2://",
    "hysteria2://",
    "tuic://",
    "wg://",
    "awg://",
    "happ://add/",
    "happ://crypt",
];

pub(super) fn is_encrypted_happ_link(input: &str) -> bool {
    let mut current = input.trim().to_string();
    for _ in 0..=2 {
        let lower = current.to_ascii_lowercase();
        if lower.starts_with("happ://crypt") {
            return true;
        }
        let Some(inner) = unwrap_happ_add(&current) else {
            break;
        };
        current = inner.trim().to_string();
    }
    false
}

pub(super) fn unwrap_happ_add(input: &str) -> Option<String> {
    let trimmed = input.trim();
    let prefix = "happ://add/";
    if !trimmed
        .get(..prefix.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(prefix))
    {
        return None;
    }
    let rest = trimmed[prefix.len()..].trim();
    if rest.is_empty() {
        return None;
    }
    let decoded = percent_decode_str(rest);
    if decoded.contains("://") || !rest.contains("://") {
        Some(decoded)
    } else {
        Some(rest.to_string())
    }
}

pub(super) fn looks_like_supported_uri(line: &str) -> bool {
    let lower = line.trim().to_ascii_lowercase();
    SUPPORTED_SCHEMES.iter().any(|s| lower.starts_with(s))
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(super) fn raw_query_map(url: &Url) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Some(q) = url.query() else {
        return map;
    };
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(k.to_ascii_lowercase(), v.to_string());
    }
    map
}

pub(super) fn param_str(q: &BTreeMap<String, String>, key: &str) -> Option<String> {
    q.get(key)
        .map(|v| percent_decode_str(v))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub(super) fn parse_url_safe(raw: &str, scheme_hint: &str) -> Result<Url, TunnelParseError> {
    Url::parse(raw)
        .map_err(|_| TunnelParseError::InvalidFormat(format!("malformed {scheme_hint} URI")))
}

pub(super) fn apply_transport_and_security(
    node: &mut ParsedProxyNode,
    q: &BTreeMap<String, String>,
    default_security: SecurityKind,
) -> Result<(), TunnelParseError> {
    let net = param_str(q, "type")
        .or_else(|| param_str(q, "net"))
        .unwrap_or_else(|| "tcp".to_string())
        .to_ascii_lowercase();
    node.transport = match net.as_str() {
        "tcp" | "raw" => TransportKind::Tcp,
        "xhttp" | "splithttp" => TransportKind::Xhttp,
        "ws" | "websocket" => TransportKind::Ws,
        "grpc" => TransportKind::Grpc,
        "h2" | "http" => TransportKind::H2,
        _ => {
            return Err(TunnelParseError::InvalidFormat(format!(
                "unsupported transport type: {net}"
            )));
        }
    };

    let sec = param_str(q, "security")
        .unwrap_or_default()
        .to_ascii_lowercase();
    node.security = match sec.as_str() {
        "" => default_security,
        "none" => SecurityKind::None,
        "tls" => SecurityKind::Tls,
        "reality" => SecurityKind::Reality,
        other => {
            return Err(TunnelParseError::InvalidFormat(format!(
                "unsupported security mode: {other}"
            )));
        }
    };

    node.sni = param_str(q, "sni").or_else(|| param_str(q, "servername"));
    node.fingerprint = param_str(q, "fp").or_else(|| param_str(q, "fingerprint"));
    if let Some(alpn) = param_str(q, "alpn") {
        node.alpn = split_csv(&alpn);
    }
    if let Some(v) = param_str(q, "allowinsecure").or_else(|| param_str(q, "insecure")) {
        node.allow_insecure = is_truthy(&v);
    }
    node.flow = param_str(q, "flow");
    node.fragment = param_str(q, "fragment");
    if node.exit_ip.is_none() {
        node.exit_ip = parse_valid_exit_ip(
            param_str(q, "exit_ip")
                .or_else(|| param_str(q, "exit-ip"))
                .as_deref(),
        );
    }

    let path = param_str(q, "path");
    let host = param_str(q, "host");
    match node.transport {
        TransportKind::Ws => {
            node.ws_path = path;
            node.ws_host = host;
        }
        TransportKind::Grpc => {
            node.grpc_service_name = param_str(q, "servicename").or(path);
        }
        TransportKind::H2 => {
            node.h2_path = path;
            if let Some(h) = host {
                node.h2_hosts = split_csv(&h);
            }
        }
        TransportKind::Xhttp => {
            let extra = param_str(q, "extra")
                .map(|raw| serde_json::from_str(&raw).unwrap_or(serde_json::Value::String(raw)));
            node.xhttp = Some(XhttpOptions {
                mode: param_str(q, "mode"),
                path,
                host,
                extra,
            });
        }
        TransportKind::Tcp => {}
    }

    if node.security == SecurityKind::Reality {
        let pbk = param_str(q, "pbk").ok_or_else(|| {
            TunnelParseError::InvalidFormat("reality security requires 'pbk' parameter".to_string())
        })?;
        node.reality = Some(RealityOptions {
            public_key: pbk,
            short_id: param_str(q, "sid"),
            spider_x: param_str(q, "spx"),
            fingerprint: node.fingerprint.clone(),
        });
    }
    Ok(())
}

pub(super) struct ParsedUriEntry {
    pub(super) nodes: Vec<ParsedProxyNode>,
    pub(super) profile_name: Option<String>,
    pub(super) sub_url: Option<String>,
    pub(super) pro_token: Option<String>,
}

fn parse_zastava_uri(trimmed: &str) -> Result<ParsedUriEntry, TunnelParseError> {
    let route = crate::routing::parse_route_key(trimmed, now_secs())
        .map_err(TunnelParseError::InvalidFormat)?;
    if route.entries.is_empty() {
        return Err(TunnelParseError::InvalidFormat(
            "zastava:// key has no entry nodes".to_string(),
        ));
    }
    let pro_token = crate::routing::key::extract_pro_token_from_route_key(trimmed);
    let sub_url = route.sub_url.clone();
    let exit_ip = parse_valid_exit_ip(route.exit_ip.as_deref());
    let profile_name = Some(route.label.clone());
    let multi = route.entries.len() > 1;
    let mut nodes = Vec::with_capacity(route.entries.len());

    for (idx, entry) in route.entries.iter().enumerate() {
        let name = if multi && idx > 0 {
            format!("{} #{}", route.label, idx + 1)
        } else {
            route.label.clone()
        };
        let mut node =
            ParsedProxyNode::new(name, ProxyProtocol::Zastava, entry.host.clone(), entry.port);
        node.username = entry.username.clone();
        node.password = entry.password.clone();
        node.sni = entry.sni.clone();
        node.exit_ip = exit_ip.clone();
        if entry.proto == crate::routing::EntryProto::Https {
            node.security = SecurityKind::Tls;
        }
        node.zastava_route = Some(route.clone());
        nodes.push(node);
    }

    Ok(ParsedUriEntry {
        nodes,
        profile_name,
        sub_url,
        pro_token,
    })
}

pub(super) fn parse_uri_nodes(raw: &str) -> Result<ParsedUriEntry, TunnelParseError> {
    let trimmed = raw.trim();
    if is_encrypted_happ_link(trimmed) {
        return Err(TunnelParseError::ProprietaryEncryptedHapp);
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("zastava://") {
        return parse_zastava_uri(trimmed);
    }
    let node = if lower.starts_with("vless://") {
        parse_vless(trimmed)?
    } else if lower.starts_with("vmess://") {
        parse_vmess(trimmed)?
    } else if lower.starts_with("trojan://") {
        parse_trojan(trimmed)?
    } else if lower.starts_with("ss://") {
        parse_ss(trimmed)?
    } else if lower.starts_with("hy2://") || lower.starts_with("hysteria2://") {
        parse_hysteria2(trimmed)?
    } else if lower.starts_with("tuic://") {
        parse_tuic(trimmed)?
    } else if lower.starts_with("wg://") || lower.starts_with("awg://") {
        super::amnezia_wg::parse_wg_uri(trimmed)?
    } else {
        let scheme = trimmed
            .split_once("://")
            .map(|(s, _)| s)
            .unwrap_or("unknown");
        return Err(TunnelParseError::UnsupportedScheme(scheme.to_string()));
    };
    let name = node.name.clone();
    Ok(ParsedUriEntry {
        nodes: vec![node],
        profile_name: Some(name),
        sub_url: None,
        pro_token: None,
    })
}

fn parse_vless(raw: &str) -> Result<ParsedProxyNode, TunnelParseError> {
    let url = parse_url_safe(raw, "vless")?;
    let uuid = percent_decode_str(url.username()).trim().to_string();
    if uuid.is_empty() {
        return Err(TunnelParseError::InvalidFormat(
            "vless:// missing UUID".to_string(),
        ));
    }
    let host = validate_node_host(url.host_str().unwrap_or(""))?;
    let port = validate_port(url.port().unwrap_or(0))?;
    let q = raw_query_map(&url);
    let fallback = format!("{host}:{port}");
    let name = sanitize_node_name(url.fragment().map(percent_decode_str).as_deref(), &fallback);
    let mut node = ParsedProxyNode::new(name, ProxyProtocol::Vless, host, port);
    node.uuid = Some(uuid);
    apply_transport_and_security(&mut node, &q, SecurityKind::None)?;
    Ok(node)
}

fn parse_trojan(raw: &str) -> Result<ParsedProxyNode, TunnelParseError> {
    let url = parse_url_safe(raw, "trojan")?;
    let pass = percent_decode_str(url.username()).trim().to_string();
    if pass.is_empty() {
        return Err(TunnelParseError::InvalidFormat(
            "trojan:// missing password".to_string(),
        ));
    }
    let host = validate_node_host(url.host_str().unwrap_or(""))?;
    let port = validate_port(url.port().unwrap_or(443))?;
    let q = raw_query_map(&url);
    let fallback = format!("{host}:{port}");
    let name = sanitize_node_name(url.fragment().map(percent_decode_str).as_deref(), &fallback);
    let mut node = ParsedProxyNode::new(name, ProxyProtocol::Trojan, host, port);
    node.password = Some(pass);
    apply_transport_and_security(&mut node, &q, SecurityKind::Tls)?;
    Ok(node)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_any_encrypted_happ_crypt_version_and_wrapped() {
        for sample in [
            "happ://crypt3/abc",
            "happ://crypt4/xyz",
            "happ://crypt123456",
            "HAPP://CRYPT3/UPPER",
            "happ://crypto/abc",
            "happ://crypt5/opaque",
            "happ://add/happ://crypt3/abc",
            "happ://add/happ%3A%2F%2Fcrypt123456",
        ] {
            assert!(
                is_encrypted_happ_link(sample),
                "expected encrypted: {sample}"
            );
            assert!(
                looks_like_supported_uri(sample),
                "expected supported scheme: {sample}"
            );
            assert_eq!(
                parse_uri_nodes(sample).err(),
                Some(TunnelParseError::ProprietaryEncryptedHapp),
                "expected ProprietaryEncryptedHapp for {sample}"
            );
        }

        assert!(!is_encrypted_happ_link(
            "happ://add/vless://uuid@1.2.3.4:443#ok"
        ));
        assert!(!is_encrypted_happ_link(
            "happ://add/https://example.com/sub"
        ));
    }
}
