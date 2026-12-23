//! `sing-box` JSON configuration / outbound parser.

use serde_json::{Map, Value};

use super::validate::{parse_valid_exit_ip, sanitize_node_name, validate_node_host, validate_port};
use super::{
    AmneziaWgOptions, ParsedProxyNode, ParsedUpstreamProfile, ProxyProtocol, RealityOptions,
    SecurityKind, TransportKind, TunnelParseError, XhttpOptions,
};

fn str_at<'a>(m: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    m.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn str_vec_at(m: &Map<String, Value>, key: &str) -> Vec<String> {
    match m.get(key) {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect(),
        Some(Value::String(s)) if !s.trim().is_empty() => vec![s.trim().to_string()],
        _ => Vec::new(),
    }
}

pub fn parse_singbox_json(input: &str) -> Result<ParsedUpstreamProfile, TunnelParseError> {
    let val: Value = serde_json::from_str(input).map_err(|e| {
        TunnelParseError::JsonError(format!("line {}, col {}", e.line(), e.column()))
    })?;

    let items: Vec<&Map<String, Value>> = match &val {
        Value::Object(root) => {
            if let Some(outbounds) = root.get("outbounds").and_then(Value::as_array) {
                outbounds.iter().filter_map(Value::as_object).collect()
            } else {
                vec![root]
            }
        }
        Value::Array(arr) => arr.iter().filter_map(Value::as_object).collect(),
        _ => {
            return Err(TunnelParseError::JsonError(
                "expected sing-box JSON object or outbounds array".to_string(),
            ));
        }
    };

    let mut nodes = Vec::new();
    for obj in items {
        let kind = str_at(obj, "type").unwrap_or("").to_ascii_lowercase();
        if matches!(
            kind.as_str(),
            "direct" | "block" | "dns" | "selector" | "urltest" | "bypass"
        ) {
            continue;
        }
        nodes.push(parse_outbound(obj, &kind)?);
    }

    if nodes.is_empty() {
        return Err(TunnelParseError::JsonError(
            "sing-box JSON contains zero proxy outbounds".to_string(),
        ));
    }

    Ok(ParsedUpstreamProfile {
        profile_name: None,
        source_url: None,
        sub_url: None,
        pro_token: None,
        nodes,
        subscription_userinfo: None,
    })
}

fn parse_outbound(
    obj: &Map<String, Value>,
    kind: &str,
) -> Result<ParsedProxyNode, TunnelParseError> {
    let protocol = match kind {
        "vless" => ProxyProtocol::Vless,
        "vmess" => ProxyProtocol::Vmess,
        "trojan" => ProxyProtocol::Trojan,
        "shadowsocks" | "ss" => ProxyProtocol::Shadowsocks,
        "hysteria2" => ProxyProtocol::Hysteria2,
        "tuic" => ProxyProtocol::Tuic,
        "wireguard" => ProxyProtocol::WireGuard,
        other => {
            return Err(TunnelParseError::JsonError(format!(
                "unsupported sing-box outbound type: {other}"
            )));
        }
    };

    let server_raw = str_at(obj, "server")
        .ok_or_else(|| TunnelParseError::JsonError("outbound missing 'server'".to_string()))?;
    let server = validate_node_host(server_raw)?;
    let port_u64 = obj
        .get("server_port")
        .and_then(Value::as_u64)
        .ok_or_else(|| TunnelParseError::JsonError("outbound missing 'server_port'".to_string()))?;
    let port = validate_port(u16::try_from(port_u64).unwrap_or(0))?;
    let fallback = format!("{server}:{port}");
    let name = sanitize_node_name(str_at(obj, "tag"), &fallback);

    let mut node = ParsedProxyNode::new(name, protocol, server, port);
    node.uuid = str_at(obj, "uuid").map(str::to_string);
    node.password = str_at(obj, "password").map(str::to_string);
    node.method = str_at(obj, "method").map(str::to_string);
    node.alter_id = obj
        .get("alter_id")
        .and_then(Value::as_u64)
        .and_then(|n| u16::try_from(n).ok());
    node.flow = str_at(obj, "flow").map(str::to_string);
    node.congestion_control = str_at(obj, "congestion_control").map(str::to_string);
    node.udp_relay_mode = str_at(obj, "udp_relay_mode").map(str::to_string);
    node.up_mbps = obj
        .get("up_mbps")
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok());
    node.down_mbps = obj
        .get("down_mbps")
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok());
    node.exit_ip = parse_valid_exit_ip(str_at(obj, "exit_ip").or_else(|| str_at(obj, "exit-ip")));

    if let Some(obfs) = obj.get("obfs").and_then(Value::as_object) {
        node.obfs = str_at(obfs, "type").map(str::to_string);
        node.obfs_password = str_at(obfs, "password").map(str::to_string);
    }

    if let Some(tls) = obj.get("tls").and_then(Value::as_object)
        && tls.get("enabled").and_then(Value::as_bool).unwrap_or(true)
    {
        node.security = SecurityKind::Tls;
        node.sni = str_at(tls, "server_name").map(str::to_string);
        node.allow_insecure = tls
            .get("insecure")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        node.alpn = str_vec_at(tls, "alpn");
        if let Some(utls) = tls.get("utls").and_then(Value::as_object) {
            node.fingerprint = str_at(utls, "fingerprint").map(str::to_string);
        }
        if let Some(reality) = tls.get("reality").and_then(Value::as_object)
            && reality
                .get("enabled")
                .and_then(Value::as_bool)
                .unwrap_or(true)
        {
            let pbk = str_at(reality, "public_key").ok_or_else(|| {
                TunnelParseError::JsonError("reality tls missing public_key".to_string())
            })?;
            node.security = SecurityKind::Reality;
            node.reality = Some(RealityOptions {
                public_key: pbk.to_string(),
                short_id: str_at(reality, "short_id").map(str::to_string),
                spider_x: None,
                fingerprint: node.fingerprint.clone(),
            });
        }
    }

    if let Some(tr) = obj.get("transport").and_then(Value::as_object)
        && let Some(tkind) = str_at(tr, "type")
    {
        match tkind.to_ascii_lowercase().as_str() {
            "ws" => {
                node.transport = TransportKind::Ws;
                node.ws_path = str_at(tr, "path").map(str::to_string);
                if let Some(hdrs) = tr.get("headers").and_then(Value::as_object) {
                    node.ws_host = str_at(hdrs, "Host").map(str::to_string);
                }
            }
            "grpc" => {
                node.transport = TransportKind::Grpc;
                node.grpc_service_name = str_at(tr, "service_name").map(str::to_string);
            }
            "http" | "h2" => {
                node.transport = TransportKind::H2;
                node.h2_path = str_at(tr, "path").map(str::to_string);
                node.h2_hosts = str_vec_at(tr, "host");
            }
            "xhttp" | "splithttp" => {
                node.transport = TransportKind::Xhttp;
                node.xhttp = Some(XhttpOptions {
                    mode: str_at(tr, "mode").map(str::to_string),
                    path: str_at(tr, "path").map(str::to_string),
                    host: str_at(tr, "host").map(str::to_string),
                    extra: tr.get("extra").cloned(),
                });
            }
            other => {
                return Err(TunnelParseError::JsonError(format!(
                    "unsupported sing-box transport type: {other}"
                )));
            }
        }
    }

    if protocol == ProxyProtocol::WireGuard {
        node.private_key = str_at(obj, "private_key").map(str::to_string);
        node.peer_public_key = str_at(obj, "peer_public_key").map(str::to_string);
        node.preshared_key = str_at(obj, "pre_shared_key").map(str::to_string);
        let mtu = obj
            .get("mtu")
            .and_then(Value::as_u64)
            .and_then(|n| u16::try_from(n).ok());
        let addresses = str_vec_at(obj, "local_address");
        node.amnezia_wg = Some(AmneziaWgOptions {
            mtu,
            addresses,
            ..Default::default()
        });
    }

    Ok(node)
}
