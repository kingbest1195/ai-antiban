//! Shadowsocks (incl. SS-2022 & Outline `?prefix=`), Hysteria2, and TUIC URI parsers.

use std::collections::BTreeMap;

use super::uri::{apply_transport_and_security, param_str, parse_url_safe, raw_query_map};
use super::validate::{
    decode_base64_bytes, is_truthy, parse_host_port, parse_valid_exit_ip, percent_decode_bytes,
    percent_decode_str, sanitize_node_name, split_csv, validate_node_host, validate_port,
};
use super::{ParsedProxyNode, ProxyProtocol, SecurityKind, TunnelParseError};

fn split_ss_userinfo(userinfo: &str) -> Result<(String, String), TunnelParseError> {
    let decoded_raw = percent_decode_str(userinfo);
    if let Some((m, p)) = decoded_raw.split_once(':')
        && !m.is_empty()
        && !p.is_empty()
    {
        return Ok((m.to_string(), p.to_string()));
    }
    let bytes = decode_base64_bytes(userinfo)?;
    let text = String::from_utf8(bytes)
        .map_err(|_| TunnelParseError::InvalidFormat("ss userinfo is not UTF-8".to_string()))?;
    let (m, p) = text
        .split_once(':')
        .ok_or_else(|| TunnelParseError::InvalidFormat("ss userinfo missing ':'".to_string()))?;
    if m.is_empty() || p.is_empty() {
        return Err(TunnelParseError::InvalidFormat(
            "ss method or password is empty".to_string(),
        ));
    }
    Ok((m.to_string(), p.to_string()))
}

pub(super) fn parse_ss(raw: &str) -> Result<ParsedProxyNode, TunnelParseError> {
    let (without_frag, frag) = match raw.split_once('#') {
        Some((l, r)) => (l, Some(percent_decode_str(r))),
        None => (raw, None),
    };
    let rest = &without_frag[5..];
    let (main_part, query_part) = match rest.split_once('?') {
        Some((l, r)) => (l, Some(r)),
        None => (rest, None),
    };
    let ((method, password), (host, port)) =
        if let Some((userinfo, hostport)) = main_part.rsplit_once('@') {
            (split_ss_userinfo(userinfo)?, parse_host_port(hostport)?)
        } else {
            let bytes = decode_base64_bytes(main_part)?;
            let decoded = String::from_utf8(bytes).map_err(|_| {
                TunnelParseError::InvalidFormat("ss legacy payload is not UTF-8".to_string())
            })?;
            let (userinfo, hostport) = decoded.rsplit_once('@').ok_or_else(|| {
                TunnelParseError::InvalidFormat("ss:// missing '@' separator".to_string())
            })?;
            (split_ss_userinfo(userinfo)?, parse_host_port(hostport)?)
        };

    let fallback = format!("{host}:{port}");
    let name = sanitize_node_name(frag.as_deref(), &fallback);
    let mut node = ParsedProxyNode::new(name, ProxyProtocol::Shadowsocks, host, port);
    node.method = Some(method);
    node.password = Some(password);

    if let Some(q) = query_part {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k.eq_ignore_ascii_case("prefix") && !v.is_empty() {
                    node.outline_prefix = Some(percent_decode_bytes(v));
                } else if (k.eq_ignore_ascii_case("exit_ip") || k.eq_ignore_ascii_case("exit-ip"))
                    && node.exit_ip.is_none()
                {
                    node.exit_ip = parse_valid_exit_ip(Some(&percent_decode_str(v)));
                }
            }
        }
    }
    Ok(node)
}

pub(super) fn parse_hysteria2(raw: &str) -> Result<ParsedProxyNode, TunnelParseError> {
    let url = parse_url_safe(raw, "hysteria2")?;
    let host = validate_node_host(url.host_str().unwrap_or(""))?;
    let port = validate_port(url.port().unwrap_or(443))?;
    let auth = match (url.username(), url.password()) {
        ("", _) => None,
        (u, None) => Some(percent_decode_str(u)),
        (u, Some(p)) => Some(format!(
            "{}:{}",
            percent_decode_str(u),
            percent_decode_str(p)
        )),
    };
    let password = auth.filter(|s| !s.is_empty()).ok_or_else(|| {
        TunnelParseError::InvalidFormat("hysteria2:// missing auth password".to_string())
    })?;
    let q: BTreeMap<String, String> = raw_query_map(&url);
    let fallback = format!("{host}:{port}");
    let name = sanitize_node_name(url.fragment().map(percent_decode_str).as_deref(), &fallback);
    let mut node = ParsedProxyNode::new(name, ProxyProtocol::Hysteria2, host, port);
    node.password = Some(password);
    node.security = SecurityKind::Tls;
    node.sni = param_str(&q, "sni");
    node.alpn = param_str(&q, "alpn")
        .map(|s| split_csv(&s))
        .unwrap_or_default();
    node.allow_insecure = param_str(&q, "insecure")
        .or_else(|| param_str(&q, "allowinsecure"))
        .is_some_and(|v| is_truthy(&v));
    node.obfs = param_str(&q, "obfs");
    node.obfs_password = param_str(&q, "obfs-password");
    node.up_mbps = param_str(&q, "upmbps")
        .or_else(|| param_str(&q, "up"))
        .and_then(|s| s.trim_end_matches("mbps").trim().parse().ok());
    node.down_mbps = param_str(&q, "downmbps")
        .or_else(|| param_str(&q, "down"))
        .and_then(|s| s.trim_end_matches("mbps").trim().parse().ok());
    node.exit_ip = parse_valid_exit_ip(
        param_str(&q, "exit_ip")
            .or_else(|| param_str(&q, "exit-ip"))
            .as_deref(),
    );
    Ok(node)
}

pub(super) fn parse_tuic(raw: &str) -> Result<ParsedProxyNode, TunnelParseError> {
    let url = parse_url_safe(raw, "tuic")?;
    let uuid = percent_decode_str(url.username()).trim().to_string();
    let password = url
        .password()
        .map(percent_decode_str)
        .unwrap_or_default()
        .trim()
        .to_string();
    if uuid.is_empty() || password.is_empty() {
        return Err(TunnelParseError::InvalidFormat(
            "tuic:// requires both uuid and password".to_string(),
        ));
    }
    let host = validate_node_host(url.host_str().unwrap_or(""))?;
    let port = validate_port(url.port().unwrap_or(443))?;
    let q: BTreeMap<String, String> = raw_query_map(&url);
    let fallback = format!("{host}:{port}");
    let name = sanitize_node_name(url.fragment().map(percent_decode_str).as_deref(), &fallback);
    let mut node = ParsedProxyNode::new(name, ProxyProtocol::Tuic, host, port);
    node.uuid = Some(uuid);
    node.password = Some(password);
    node.security = SecurityKind::Tls;
    node.sni = param_str(&q, "sni");
    node.alpn = param_str(&q, "alpn")
        .map(|s| split_csv(&s))
        .unwrap_or_default();
    node.congestion_control = param_str(&q, "congestion_control");
    node.udp_relay_mode = param_str(&q, "udp_relay_mode");
    node.allow_insecure = param_str(&q, "allow_insecure")
        .or_else(|| param_str(&q, "allowinsecure"))
        .is_some_and(|v| is_truthy(&v));
    node.exit_ip = parse_valid_exit_ip(
        param_str(&q, "exit_ip")
            .or_else(|| param_str(&q, "exit-ip"))
            .as_deref(),
    );
    Ok(node)
}

pub(super) fn parse_vmess(raw: &str) -> Result<ParsedProxyNode, TunnelParseError> {
    let rest = raw[8..].trim();
    if let Ok(bytes) = decode_base64_bytes(rest)
        && let Ok(text) = String::from_utf8(bytes)
        && text.trim_start().starts_with('{')
    {
        let val: serde_json::Value = serde_json::from_str(&text)
            .map_err(|_| TunnelParseError::JsonError("malformed vmess JSON".to_string()))?;
        let add = val.get("add").and_then(|v| v.as_str()).unwrap_or("");
        let host = validate_node_host(add)?;
        let port_u64 = val
            .get("port")
            .and_then(|v| v.as_u64().or_else(|| v.as_str()?.trim().parse().ok()))
            .unwrap_or(0);
        let port = validate_port(u16::try_from(port_u64).unwrap_or(0))?;
        let uuid = val
            .get("id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| TunnelParseError::InvalidFormat("vmess missing id".to_string()))?
            .to_string();
        let fallback = format!("{host}:{port}");
        let name = sanitize_node_name(val.get("ps").and_then(|v| v.as_str()), &fallback);
        let mut node = ParsedProxyNode::new(name, ProxyProtocol::Vmess, host, port);
        node.uuid = Some(uuid);
        node.alter_id = val
            .get("aid")
            .and_then(|v| v.as_u64().or_else(|| v.as_str()?.trim().parse().ok()))
            .and_then(|n| u16::try_from(n).ok());
        node.method = val
            .get("scy")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .or_else(|| Some("auto".to_string()));
        let mut q = BTreeMap::new();
        for (src, dst) in [
            ("net", "type"),
            ("tls", "security"),
            ("sni", "sni"),
            ("host", "host"),
            ("path", "path"),
            ("alpn", "alpn"),
            ("fp", "fp"),
        ] {
            if let Some(s) = val
                .get(src)
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                q.insert(dst.to_string(), s.to_string());
            }
        }
        node.exit_ip = parse_valid_exit_ip(
            val.get("exit_ip")
                .or_else(|| val.get("exit-ip"))
                .and_then(|v| v.as_str()),
        );
        apply_transport_and_security(&mut node, &q, SecurityKind::None)?;
        return Ok(node);
    }

    let url = parse_url_safe(raw, "vmess")?;
    let uuid = percent_decode_str(url.username()).trim().to_string();
    if uuid.is_empty() {
        return Err(TunnelParseError::InvalidFormat(
            "vmess:// missing UUID".to_string(),
        ));
    }
    let host = validate_node_host(url.host_str().unwrap_or(""))?;
    let port = validate_port(url.port().unwrap_or(443))?;
    let q = raw_query_map(&url);
    let fallback = format!("{host}:{port}");
    let name = sanitize_node_name(url.fragment().map(percent_decode_str).as_deref(), &fallback);
    let mut node = ParsedProxyNode::new(name, ProxyProtocol::Vmess, host, port);
    node.uuid = Some(uuid);
    node.method = Some("auto".to_string());
    apply_transport_and_security(&mut node, &q, SecurityKind::None)?;
    Ok(node)
}
