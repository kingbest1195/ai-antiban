//! Clash / Mihomo YAML subscription parser using `serde_yaml_ng` with strict host/port/CIDR validation.

use serde_yaml_ng::Value;

use super::validate::{
    parse_valid_exit_ip, sanitize_node_name, validate_cidr, validate_node_host, validate_port,
};
use super::{
    AmneziaWgOptions, ParsedProxyNode, ParsedUpstreamProfile, ProxyProtocol, RealityOptions,
    SecurityKind, TransportKind, TunnelParseError, XhttpOptions,
};

pub(super) fn looks_like_clash_yaml(input: &str) -> bool {
    input.lines().any(|l| {
        let t = l.trim_start();
        t.starts_with("proxies:") || t.starts_with("proxy-groups:")
    })
}

fn str_field<'a>(map: &'a serde_yaml_ng::Mapping, key: &str) -> Option<&'a str> {
    map.get(Value::String(key.to_string()))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn bool_field(map: &serde_yaml_ng::Mapping, key: &str) -> Option<bool> {
    map.get(Value::String(key.to_string()))
        .and_then(Value::as_bool)
}

fn u64_field(map: &serde_yaml_ng::Mapping, key: &str) -> Option<u64> {
    let v = map.get(Value::String(key.to_string()))?;
    v.as_u64()
        .or_else(|| v.as_str()?.trim().parse::<u64>().ok())
}

fn str_list_field(map: &serde_yaml_ng::Mapping, key: &str) -> Vec<String> {
    match map.get(Value::String(key.to_string())) {
        Some(Value::Sequence(seq)) => seq
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect(),
        Some(Value::String(s)) => s
            .split(',')
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

fn sub_map<'a>(map: &'a serde_yaml_ng::Mapping, key: &str) -> Option<&'a serde_yaml_ng::Mapping> {
    map.get(Value::String(key.to_string()))
        .and_then(Value::as_mapping)
}

fn validate_clash_rules(root: &serde_yaml_ng::Mapping) -> Result<(), TunnelParseError> {
    let Some(rules_val) = root.get(Value::String("rules".to_string())) else {
        return Ok(());
    };
    let rules = rules_val.as_sequence().ok_or_else(|| {
        TunnelParseError::YamlError("Clash 'rules' must be a sequence".to_string())
    })?;
    for rule in rules {
        let Some(s) = rule.as_str() else {
            return Err(TunnelParseError::YamlError(
                "Clash rule entry must be a string".to_string(),
            ));
        };
        let parts: Vec<&str> = s.split(',').map(str::trim).collect();
        if let Some(kind) = parts.first()
            && (kind.eq_ignore_ascii_case("IP-CIDR") || kind.eq_ignore_ascii_case("IP-CIDR6"))
        {
            let cidr = parts.get(1).ok_or_else(|| {
                TunnelParseError::YamlError("IP-CIDR rule missing CIDR target".to_string())
            })?;
            validate_cidr(cidr)?;
        }
    }
    Ok(())
}

pub fn parse_clash_yaml(input: &str) -> Result<ParsedUpstreamProfile, TunnelParseError> {
    let doc: Value = serde_yaml_ng::from_str(input).map_err(|e| {
        TunnelParseError::YamlError(format!(
            "YAML parse error at line {:?}",
            e.location().map(|l| l.line())
        ))
    })?;
    let root = doc.as_mapping().ok_or_else(|| {
        TunnelParseError::YamlError("Clash config root must be a YAML mapping".to_string())
    })?;
    validate_clash_rules(root)?;

    let proxies_seq = root
        .get(Value::String("proxies".to_string()))
        .and_then(Value::as_sequence)
        .ok_or_else(|| {
            TunnelParseError::YamlError("Clash YAML missing 'proxies' sequence".to_string())
        })?;

    let mut nodes = Vec::with_capacity(proxies_seq.len());
    for entry in proxies_seq {
        let map = entry.as_mapping().ok_or_else(|| {
            TunnelParseError::YamlError("each entry in 'proxies' must be a mapping".to_string())
        })?;
        nodes.push(parse_clash_proxy(map)?);
    }
    if nodes.is_empty() {
        return Err(TunnelParseError::YamlError(
            "Clash YAML contains zero proxy nodes".to_string(),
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

fn parse_clash_proxy(map: &serde_yaml_ng::Mapping) -> Result<ParsedProxyNode, TunnelParseError> {
    let kind = str_field(map, "type")
        .ok_or_else(|| TunnelParseError::YamlError("proxy entry missing 'type'".to_string()))?
        .to_ascii_lowercase();
    let protocol = match kind.as_str() {
        "vless" => ProxyProtocol::Vless,
        "vmess" => ProxyProtocol::Vmess,
        "trojan" => ProxyProtocol::Trojan,
        "ss" | "shadowsocks" => ProxyProtocol::Shadowsocks,
        "hysteria2" | "hy2" => ProxyProtocol::Hysteria2,
        "tuic" => ProxyProtocol::Tuic,
        "wireguard" => {
            if sub_map(map, "amnezia-wg-option").is_some() {
                ProxyProtocol::AmneziaWg
            } else {
                ProxyProtocol::WireGuard
            }
        }
        other => {
            return Err(TunnelParseError::YamlError(format!(
                "unsupported Clash proxy type: {other}"
            )));
        }
    };

    let server_raw = str_field(map, "server")
        .ok_or_else(|| TunnelParseError::YamlError("proxy entry missing 'server'".to_string()))?;
    let server = validate_node_host(server_raw)?;
    let port_u64 = u64_field(map, "port")
        .ok_or_else(|| TunnelParseError::YamlError("proxy entry missing 'port'".to_string()))?;
    let port = validate_port(u16::try_from(port_u64).unwrap_or(0))?;
    let fallback = format!("{server}:{port}");
    let name = sanitize_node_name(str_field(map, "name"), &fallback);

    let mut node = ParsedProxyNode::new(name, protocol, server, port);
    node.uuid = str_field(map, "uuid").map(str::to_string);
    node.password = str_field(map, "password").map(str::to_string);
    node.method = str_field(map, "cipher").map(str::to_string);
    node.alter_id = u64_field(map, "alterId").and_then(|n| u16::try_from(n).ok());
    node.flow = str_field(map, "flow").map(str::to_string);
    node.sni = str_field(map, "servername")
        .or_else(|| str_field(map, "sni"))
        .map(str::to_string);
    node.alpn = str_list_field(map, "alpn");
    node.fingerprint = str_field(map, "client-fingerprint").map(str::to_string);
    node.allow_insecure = bool_field(map, "skip-cert-verify").unwrap_or(false);
    node.udp = bool_field(map, "udp").unwrap_or(true);
    node.obfs = str_field(map, "obfs").map(str::to_string);
    node.obfs_password = str_field(map, "obfs-password").map(str::to_string);
    node.congestion_control = str_field(map, "congestion-controller").map(str::to_string);
    node.udp_relay_mode = str_field(map, "udp-relay-mode").map(str::to_string);
    node.exit_ip =
        parse_valid_exit_ip(str_field(map, "exit-ip").or_else(|| str_field(map, "exit_ip")));

    if matches!(
        protocol,
        ProxyProtocol::Trojan | ProxyProtocol::Hysteria2 | ProxyProtocol::Tuic
    ) || bool_field(map, "tls").unwrap_or(false)
    {
        node.security = SecurityKind::Tls;
    }

    if let Some(reality) = sub_map(map, "reality-opts") {
        let pbk = str_field(reality, "public-key").ok_or_else(|| {
            TunnelParseError::YamlError("reality-opts missing public-key".to_string())
        })?;
        node.security = SecurityKind::Reality;
        node.reality = Some(RealityOptions {
            public_key: pbk.to_string(),
            short_id: str_field(reality, "short-id").map(str::to_string),
            spider_x: str_field(reality, "spider-x").map(str::to_string),
            fingerprint: node.fingerprint.clone(),
        });
    }

    if let Some(net) = str_field(map, "network") {
        node.transport = match net.to_ascii_lowercase().as_str() {
            "tcp" => TransportKind::Tcp,
            "ws" => TransportKind::Ws,
            "grpc" => TransportKind::Grpc,
            "h2" | "http" => TransportKind::H2,
            "xhttp" | "splithttp" => TransportKind::Xhttp,
            other => {
                return Err(TunnelParseError::YamlError(format!(
                    "unsupported Clash network: {other}"
                )));
            }
        };
    }

    if let Some(ws) = sub_map(map, "ws-opts") {
        node.ws_path = str_field(ws, "path").map(str::to_string);
        if let Some(hdrs) = sub_map(ws, "headers") {
            node.ws_host = str_field(hdrs, "Host").map(str::to_string);
        }
    }
    if let Some(grpc) = sub_map(map, "grpc-opts") {
        node.grpc_service_name = str_field(grpc, "grpc-service-name").map(str::to_string);
    }
    if let Some(h2) = sub_map(map, "h2-opts") {
        node.h2_path = str_field(h2, "path").map(str::to_string);
        node.h2_hosts = str_list_field(h2, "host");
    }
    if let Some(xh) = sub_map(map, "xhttp-opts") {
        let extra = xh
            .get(Value::String("extra".to_string()))
            .and_then(|v| serde_json::to_value(v).ok());
        node.xhttp = Some(XhttpOptions {
            mode: str_field(xh, "mode").map(str::to_string),
            path: str_field(xh, "path").map(str::to_string),
            host: str_field(xh, "host").map(str::to_string),
            extra,
        });
    }

    if matches!(
        protocol,
        ProxyProtocol::WireGuard | ProxyProtocol::AmneziaWg
    ) {
        node.private_key = str_field(map, "private-key").map(str::to_string);
        node.peer_public_key = str_field(map, "public-key").map(str::to_string);
        node.preshared_key = str_field(map, "preshared-key").map(str::to_string);
        let mut awg = AmneziaWgOptions {
            mtu: u64_field(map, "mtu").and_then(|n| u16::try_from(n).ok()),
            addresses: str_field(map, "ip")
                .map(|ip| vec![ip.to_string()])
                .unwrap_or_default(),
            ..Default::default()
        };
        if let Some(opts) = sub_map(map, "amnezia-wg-option") {
            awg.jc = u64_field(opts, "jc").and_then(|n| u16::try_from(n).ok());
            awg.jmin = u64_field(opts, "jmin").and_then(|n| u16::try_from(n).ok());
            awg.jmax = u64_field(opts, "jmax").and_then(|n| u16::try_from(n).ok());
            awg.s1 = u64_field(opts, "s1").and_then(|n| u16::try_from(n).ok());
            awg.s2 = u64_field(opts, "s2").and_then(|n| u16::try_from(n).ok());
            awg.h1 = u64_field(opts, "h1").and_then(|n| u32::try_from(n).ok());
            awg.h2 = u64_field(opts, "h2").and_then(|n| u32::try_from(n).ok());
            awg.h3 = u64_field(opts, "h3").and_then(|n| u32::try_from(n).ok());
            awg.h4 = u64_field(opts, "h4").and_then(|n| u32::try_from(n).ok());
            awg.i1 = str_field(opts, "i1").map(str::to_string);
            awg.i2 = str_field(opts, "i2").map(str::to_string);
            awg.i3 = str_field(opts, "i3").map(str::to_string);
            awg.i4 = str_field(opts, "i4").map(str::to_string);
            awg.i5 = str_field(opts, "i5").map(str::to_string);
        }
        node.amnezia_wg = Some(awg);
    }

    Ok(node)
}
