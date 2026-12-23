//! Per-protocol `mihomo` proxy object serializers used by `compile_mihomo`.

use std::net::SocketAddr;

use serde_json::{Map, Value, json};

use super::parser::{ParsedProxyNode, ProxyProtocol, SecurityKind, TransportKind};

pub(super) fn node_to_mihomo_proxy(
    node: &ParsedProxyNode,
    name: &str,
    outline_loopback: Option<SocketAddr>,
) -> Option<Value> {
    let mut m = Map::new();
    m.insert("name".to_string(), json!(name));
    m.insert("udp".to_string(), json!(node.udp));

    let (server, port) = if node.protocol == ProxyProtocol::Shadowsocks
        && node.outline_prefix.is_some()
        && let Some(lb) = outline_loopback
    {
        (lb.ip().to_string(), lb.port())
    } else {
        (node.server.clone(), node.port)
    };
    m.insert("server".to_string(), json!(server));
    m.insert("port".to_string(), json!(port));

    match node.protocol {
        ProxyProtocol::Zastava => {
            let is_https = node.security == SecurityKind::Tls;
            let entry = node.zastava_route.as_ref().and_then(|r| {
                r.entries
                    .iter()
                    .find(|e| {
                        e.host == node.server
                            && e.port == node.port
                            && e.username == node.username
                            && e.sni == node.sni
                            && (e.proto == crate::routing::EntryProto::Https) == is_https
                    })
                    .or_else(|| r.entries.first())
            });
            let proto = entry.map(|e| e.proto).unwrap_or(if is_https {
                crate::routing::EntryProto::Https
            } else {
                crate::routing::EntryProto::Socks5
            });
            match proto {
                crate::routing::EntryProto::Socks5 => {
                    m.insert("type".to_string(), json!("socks5"));
                }
                crate::routing::EntryProto::Http => {
                    m.insert("type".to_string(), json!("http"));
                }
                crate::routing::EntryProto::Https => {
                    m.insert("type".to_string(), json!("http"));
                    m.insert("tls".to_string(), json!(true));
                    if let Some(sni) = &node.sni {
                        m.insert("sni".to_string(), json!(sni));
                    }
                }
            }
            if let Some(u) = &node.username {
                m.insert("username".to_string(), json!(u));
            }
            if let Some(p) = &node.password {
                m.insert("password".to_string(), json!(p));
            }
        }
        ProxyProtocol::Vless => {
            m.insert("type".to_string(), json!("vless"));
            if let Some(u) = &node.uuid {
                m.insert("uuid".to_string(), json!(u));
            }
            if let Some(flow) = &node.flow {
                m.insert("flow".to_string(), json!(flow));
            }
            insert_tls_and_transport(&mut m, node);
        }
        ProxyProtocol::Vmess => {
            m.insert("type".to_string(), json!("vmess"));
            if let Some(u) = &node.uuid {
                m.insert("uuid".to_string(), json!(u));
            }
            m.insert("alterId".to_string(), json!(node.alter_id.unwrap_or(0)));
            m.insert(
                "cipher".to_string(),
                json!(node.method.as_deref().unwrap_or("auto")),
            );
            insert_tls_and_transport(&mut m, node);
        }
        ProxyProtocol::Trojan => {
            m.insert("type".to_string(), json!("trojan"));
            if let Some(p) = &node.password {
                m.insert("password".to_string(), json!(p));
            }
            insert_tls_and_transport(&mut m, node);
        }
        ProxyProtocol::Shadowsocks => {
            m.insert("type".to_string(), json!("ss"));
            if let Some(cipher) = &node.method {
                m.insert("cipher".to_string(), json!(cipher));
            }
            if let Some(p) = &node.password {
                m.insert("password".to_string(), json!(p));
            }
        }
        ProxyProtocol::Hysteria2 => {
            m.insert("type".to_string(), json!("hysteria2"));
            if let Some(p) = &node.password {
                m.insert("password".to_string(), json!(p));
            }
            if let Some(sni) = &node.sni {
                m.insert("sni".to_string(), json!(sni));
            }
            if !node.alpn.is_empty() {
                m.insert("alpn".to_string(), json!(node.alpn));
            }
            if node.allow_insecure {
                m.insert("skip-cert-verify".to_string(), json!(true));
            }
            if let Some(obfs) = &node.obfs {
                m.insert("obfs".to_string(), json!(obfs));
            }
            if let Some(op) = &node.obfs_password {
                m.insert("obfs-password".to_string(), json!(op));
            }
            if let Some(up) = node.up_mbps {
                m.insert("up".to_string(), json!(format!("{up} Mbps")));
            }
            if let Some(down) = node.down_mbps {
                m.insert("down".to_string(), json!(format!("{down} Mbps")));
            }
        }
        ProxyProtocol::Tuic => {
            m.insert("type".to_string(), json!("tuic"));
            if let Some(u) = &node.uuid {
                m.insert("uuid".to_string(), json!(u));
            }
            if let Some(p) = &node.password {
                m.insert("password".to_string(), json!(p));
            }
            if let Some(sni) = &node.sni {
                m.insert("sni".to_string(), json!(sni));
            }
            if !node.alpn.is_empty() {
                m.insert("alpn".to_string(), json!(node.alpn));
            }
            if let Some(cc) = &node.congestion_control {
                m.insert("congestion-controller".to_string(), json!(cc));
            }
            if let Some(urm) = &node.udp_relay_mode {
                m.insert("udp-relay-mode".to_string(), json!(urm));
            }
            if node.allow_insecure {
                m.insert("skip-cert-verify".to_string(), json!(true));
            }
        }
        ProxyProtocol::WireGuard | ProxyProtocol::AmneziaWg => {
            insert_wireguard_fields(&mut m, node);
        }
    }

    Some(Value::Object(m))
}

fn insert_tls_and_transport(m: &mut Map<String, Value>, node: &ParsedProxyNode) {
    if node.security != SecurityKind::None {
        m.insert("tls".to_string(), json!(true));
    }
    if let Some(sni) = &node.sni {
        m.insert("servername".to_string(), json!(sni));
    }
    if !node.alpn.is_empty() {
        m.insert("alpn".to_string(), json!(node.alpn));
    }
    if let Some(fp) = &node.fingerprint {
        m.insert("client-fingerprint".to_string(), json!(fp));
    }
    if node.allow_insecure {
        m.insert("skip-cert-verify".to_string(), json!(true));
    }
    if let Some(reality) = &node.reality {
        let mut ro = Map::new();
        ro.insert("public-key".to_string(), json!(reality.public_key));
        if let Some(sid) = &reality.short_id {
            ro.insert("short-id".to_string(), json!(sid));
        }
        if let Some(spx) = &reality.spider_x {
            ro.insert("spider-x".to_string(), json!(spx));
        }
        m.insert("reality-opts".to_string(), Value::Object(ro));
    }
    if let Some(frag_obj) = node.fragment.as_deref().and_then(parse_tls_fragment_value) {
        m.insert("tls-fragment".to_string(), frag_obj);
    }

    let net = match node.transport {
        TransportKind::Tcp => "tcp",
        TransportKind::Ws => "ws",
        TransportKind::Grpc => "grpc",
        TransportKind::H2 => "h2",
        TransportKind::Xhttp => "xhttp",
    };
    m.insert("network".to_string(), json!(net));

    match node.transport {
        TransportKind::Ws => {
            let mut ws = Map::new();
            if let Some(p) = &node.ws_path {
                ws.insert("path".to_string(), json!(p));
            }
            if let Some(h) = &node.ws_host {
                ws.insert("headers".to_string(), json!({ "Host": h }));
            }
            if !ws.is_empty() {
                m.insert("ws-opts".to_string(), Value::Object(ws));
            }
        }
        TransportKind::Grpc => {
            if let Some(svc) = &node.grpc_service_name {
                m.insert("grpc-opts".to_string(), json!({ "grpc-service-name": svc }));
            }
        }
        TransportKind::H2 => {
            let mut h2 = Map::new();
            if let Some(p) = &node.h2_path {
                h2.insert("path".to_string(), json!(p));
            }
            if !node.h2_hosts.is_empty() {
                h2.insert("host".to_string(), json!(node.h2_hosts));
            }
            if !h2.is_empty() {
                m.insert("h2-opts".to_string(), Value::Object(h2));
            }
        }
        TransportKind::Xhttp => {
            if let Some(xh) = &node.xhttp {
                let mut xo = Map::new();
                if let Some(mode) = &xh.mode {
                    xo.insert("mode".to_string(), json!(mode));
                }
                if let Some(path) = &xh.path {
                    xo.insert("path".to_string(), json!(path));
                }
                if let Some(host) = &xh.host {
                    xo.insert("host".to_string(), json!(host));
                }
                if let Some(extra) = &xh.extra {
                    xo.insert("extra".to_string(), extra.clone());
                }
                m.insert("xhttp-opts".to_string(), Value::Object(xo));
            }
        }
        TransportKind::Tcp => {}
    }
}

fn is_safe_fragment_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
}

/// Parses `ParsedProxyNode.fragment` (e.g. `"10-20,10-30,tlshello"`, `"tlshello"`, or JSON)
/// into a structured `mihomo` `tls-fragment` object without raw string interpolation.
fn parse_tls_fragment_value(raw: &str) -> Option<Value> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return None;
    }

    let (mut length, mut interval, mut packets) = (None, None, None);
    if trimmed.starts_with('{') {
        let val: Value = serde_json::from_str(trimmed).ok()?;
        let obj = val.as_object()?;
        length = obj
            .get("length")
            .or_else(|| obj.get("fragment-length"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| is_safe_fragment_token(s))
            .map(ToString::to_string);
        interval = obj
            .get("interval")
            .or_else(|| obj.get("fragment-interval"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| is_safe_fragment_token(s))
            .map(ToString::to_string);
        packets = obj
            .get("packets")
            .or_else(|| obj.get("fragment-packets"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| is_safe_fragment_token(s))
            .map(ToString::to_string);
    } else {
        let parts: Vec<&str> = trimmed
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if parts.is_empty() || parts.len() > 3 || !parts.iter().all(|p| is_safe_fragment_token(p)) {
            return None;
        }
        match parts.as_slice() {
            [p0] => {
                if p0.eq_ignore_ascii_case("tlshello") {
                    packets = Some("tlshello".to_string());
                } else {
                    length = Some((*p0).to_string());
                }
            }
            [p0, p1] => {
                if p0.eq_ignore_ascii_case("tlshello") {
                    packets = Some("tlshello".to_string());
                    length = Some((*p1).to_string());
                } else {
                    length = Some((*p0).to_string());
                    if p1.eq_ignore_ascii_case("tlshello") {
                        packets = Some("tlshello".to_string());
                    } else {
                        interval = Some((*p1).to_string());
                    }
                }
            }
            [p0, p1, p2] => {
                if p0.eq_ignore_ascii_case("tlshello") {
                    packets = Some("tlshello".to_string());
                    length = Some((*p1).to_string());
                    interval = Some((*p2).to_string());
                } else {
                    length = Some((*p0).to_string());
                    interval = Some((*p1).to_string());
                    packets = Some((*p2).to_string());
                }
            }
            _ => return None,
        }
    }

    let mut out = Map::new();
    out.insert("enable".to_string(), json!(true));
    out.insert(
        "packets".to_string(),
        json!(packets.unwrap_or_else(|| "tlshello".to_string())),
    );
    if let Some(len) = length {
        out.insert("length".to_string(), json!(len));
    }
    if let Some(intv) = interval {
        out.insert("interval".to_string(), json!(intv));
    }
    Some(Value::Object(out))
}

fn insert_wireguard_fields(m: &mut Map<String, Value>, node: &ParsedProxyNode) {
    m.insert("type".to_string(), json!("wireguard"));
    if let Some(pk) = &node.private_key {
        m.insert("private-key".to_string(), json!(pk));
    }
    if let Some(pubk) = &node.peer_public_key {
        m.insert("public-key".to_string(), json!(pubk));
    }
    if let Some(psk) = &node.preshared_key {
        m.insert("pre-shared-key".to_string(), json!(psk));
    }
    if let Some(awg) = &node.amnezia_wg {
        if let Some(ip) = awg.addresses.first() {
            m.insert("ip".to_string(), json!(ip));
        }
        if let Some(mtu) = awg.mtu {
            m.insert("mtu".to_string(), json!(mtu));
        }
        if let Some(res) = awg.reserved {
            m.insert("reserved".to_string(), json!(res));
        }
        if awg.has_awg_obfuscation() {
            let mut ao = Map::new();
            if let Some(v) = awg.jc {
                ao.insert("jc".to_string(), json!(v));
            }
            if let Some(v) = awg.jmin {
                ao.insert("jmin".to_string(), json!(v));
            }
            if let Some(v) = awg.jmax {
                ao.insert("jmax".to_string(), json!(v));
            }
            if let Some(v) = awg.s1 {
                ao.insert("s1".to_string(), json!(v));
            }
            if let Some(v) = awg.s2 {
                ao.insert("s2".to_string(), json!(v));
            }
            if let Some(v) = awg.h1 {
                ao.insert("h1".to_string(), json!(v));
            }
            if let Some(v) = awg.h2 {
                ao.insert("h2".to_string(), json!(v));
            }
            if let Some(v) = awg.h3 {
                ao.insert("h3".to_string(), json!(v));
            }
            if let Some(v) = awg.h4 {
                ao.insert("h4".to_string(), json!(v));
            }
            if let Some(v) = &awg.i1 {
                ao.insert("i1".to_string(), json!(v));
            }
            if let Some(v) = &awg.i2 {
                ao.insert("i2".to_string(), json!(v));
            }
            if let Some(v) = &awg.i3 {
                ao.insert("i3".to_string(), json!(v));
            }
            if let Some(v) = &awg.i4 {
                ao.insert("i4".to_string(), json!(v));
            }
            if let Some(v) = &awg.i5 {
                ao.insert("i5".to_string(), json!(v));
            }
            m.insert("amnezia-wg-option".to_string(), Value::Object(ao));
        }
    }
}
