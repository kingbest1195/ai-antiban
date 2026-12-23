//! `wg://`, `awg://`, and AmneziaWG `.conf` INI parser (`Jc..H4`, `I1..I5` for AWG v3.0/v3.1).

use std::collections::BTreeMap;
use std::net::IpAddr;

use url::Url;

use super::validate::{
    extract_comment_exit_ip, parse_host_port, parse_valid_exit_ip, percent_decode_str,
    sanitize_node_name, split_csv, validate_cidr,
};
use super::{AmneziaWgOptions, ParsedProxyNode, ProxyProtocol, TunnelParseError};

pub(super) fn looks_like_ini_conf(input: &str) -> bool {
    let lower = input.to_ascii_lowercase();
    lower.contains("[interface]") && lower.contains("[peer]")
}

fn parse_reserved(raw: &str) -> Option<[u8; 3]> {
    let nums: Vec<u8> = raw
        .split([',', ' '])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .filter_map(|s| s.parse::<u8>().ok())
        .collect();
    if nums.len() == 3 {
        Some([nums[0], nums[1], nums[2]])
    } else {
        None
    }
}

pub fn parse_amnezia_wg_conf(input: &str) -> Result<ParsedProxyNode, TunnelParseError> {
    let mut section = "";
    let mut iface = BTreeMap::<String, String>::new();
    let mut peer = BTreeMap::<String, String>::new();
    let mut comment_exit_ip = None;

    for raw_line in input.lines() {
        if comment_exit_ip.is_none()
            && let Some(ip) = extract_comment_exit_ip(raw_line)
        {
            comment_exit_ip = Some(ip);
        }
        let line = raw_line.split(['#', ';']).next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let sec = line[1..line.len() - 1].trim().to_ascii_lowercase();
            section = match sec.as_str() {
                "interface" => "interface",
                "peer" => "peer",
                _ => "",
            };
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            match section {
                "interface" => {
                    iface.insert(key, val);
                }
                "peer" if !peer.contains_key(&key) => {
                    peer.insert(key, val);
                }
                _ => {}
            }
        }
    }

    let private_key = iface
        .get("privatekey")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            TunnelParseError::InvalidFormat(
                "WireGuard/AmneziaWG [Interface] missing PrivateKey".to_string(),
            )
        })?
        .clone();
    let public_key = peer
        .get("publickey")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            TunnelParseError::InvalidFormat(
                "WireGuard/AmneziaWG [Peer] missing PublicKey".to_string(),
            )
        })?
        .clone();
    let endpoint = peer.get("endpoint").ok_or_else(|| {
        TunnelParseError::InvalidFormat("WireGuard/AmneziaWG [Peer] missing Endpoint".to_string())
    })?;
    let (server, port) = parse_host_port(endpoint)?;

    let mut addresses = Vec::new();
    if let Some(addr_raw) = iface.get("address") {
        for item in split_csv(addr_raw) {
            if item.contains('/') {
                addresses.push(validate_cidr(&item)?);
            } else {
                let ip: IpAddr = item.parse().map_err(|_| {
                    TunnelParseError::InvalidFormat("invalid Address IP in [Interface]".to_string())
                })?;
                addresses.push(ip.to_string());
            }
        }
    }
    let mut dns = Vec::new();
    if let Some(dns_raw) = iface.get("dns") {
        for item in split_csv(dns_raw) {
            let ip: IpAddr = item.parse().map_err(|_| {
                TunnelParseError::InvalidFormat("invalid DNS IP in [Interface]".to_string())
            })?;
            dns.push(ip.to_string());
        }
    }
    let mut allowed_ips = Vec::new();
    if let Some(allowed_raw) = peer.get("allowedips") {
        for item in split_csv(allowed_raw) {
            allowed_ips.push(validate_cidr(&item)?);
        }
    }

    let awg = AmneziaWgOptions {
        jc: iface.get("jc").and_then(|s| s.parse().ok()),
        jmin: iface.get("jmin").and_then(|s| s.parse().ok()),
        jmax: iface.get("jmax").and_then(|s| s.parse().ok()),
        s1: iface.get("s1").and_then(|s| s.parse().ok()),
        s2: iface.get("s2").and_then(|s| s.parse().ok()),
        h1: iface.get("h1").and_then(|s| s.parse().ok()),
        h2: iface.get("h2").and_then(|s| s.parse().ok()),
        h3: iface.get("h3").and_then(|s| s.parse().ok()),
        h4: iface.get("h4").and_then(|s| s.parse().ok()),
        i1: iface.get("i1").cloned().filter(|s| !s.is_empty()),
        i2: iface.get("i2").cloned().filter(|s| !s.is_empty()),
        i3: iface.get("i3").cloned().filter(|s| !s.is_empty()),
        i4: iface.get("i4").cloned().filter(|s| !s.is_empty()),
        i5: iface.get("i5").cloned().filter(|s| !s.is_empty()),
        mtu: iface.get("mtu").and_then(|s| s.parse().ok()),
        addresses,
        dns,
        allowed_ips,
        reserved: iface.get("reserved").and_then(|s| parse_reserved(s)),
        persistent_keepalive: peer.get("persistentkeepalive").and_then(|s| s.parse().ok()),
    };

    let protocol = if awg.has_awg_obfuscation() {
        ProxyProtocol::AmneziaWg
    } else {
        ProxyProtocol::WireGuard
    };
    let name = format!("{server}:{port}");
    let mut node = ParsedProxyNode::new(name, protocol, server, port);
    node.private_key = Some(private_key);
    node.peer_public_key = Some(public_key);
    node.preshared_key = peer.get("presharedkey").cloned().filter(|s| !s.is_empty());
    node.exit_ip = parse_valid_exit_ip(
        iface
            .get("exitip")
            .or_else(|| iface.get("exit_ip"))
            .or_else(|| iface.get("exit-ip"))
            .or_else(|| peer.get("exitip"))
            .or_else(|| peer.get("exit_ip"))
            .or_else(|| peer.get("exit-ip"))
            .map(String::as_str),
    )
    .or(comment_exit_ip);
    node.amnezia_wg = Some(awg);
    Ok(node)
}

pub(super) fn parse_wg_uri(raw: &str) -> Result<ParsedProxyNode, TunnelParseError> {
    let url = Url::parse(raw)
        .map_err(|_| TunnelParseError::InvalidFormat("malformed wg:// URI".to_string()))?;
    let host = super::validate::validate_node_host(url.host_str().unwrap_or(""))?;
    let port = super::validate::validate_port(url.port().unwrap_or(51820))?;

    let mut q = BTreeMap::new();
    if let Some(qs) = url.query() {
        for pair in qs.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                q.insert(k.to_ascii_lowercase(), percent_decode_str(v));
            }
        }
    }

    let private_key = Some(percent_decode_str(url.username()))
        .filter(|s| !s.is_empty())
        .or_else(|| q.get("private_key").or_else(|| q.get("sk")).cloned())
        .ok_or_else(|| TunnelParseError::InvalidFormat("wg:// missing private_key".to_string()))?;
    let public_key = q
        .get("public_key")
        .or_else(|| q.get("publickey"))
        .or_else(|| q.get("pk"))
        .cloned()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| TunnelParseError::InvalidFormat("wg:// missing public_key".to_string()))?;

    let mut addresses = Vec::new();
    if let Some(addr) = q.get("address") {
        for item in split_csv(addr) {
            if item.contains('/') {
                addresses.push(validate_cidr(&item)?);
            }
        }
    }

    let awg = AmneziaWgOptions {
        jc: q.get("jc").and_then(|s| s.parse().ok()),
        jmin: q.get("jmin").and_then(|s| s.parse().ok()),
        jmax: q.get("jmax").and_then(|s| s.parse().ok()),
        s1: q.get("s1").and_then(|s| s.parse().ok()),
        s2: q.get("s2").and_then(|s| s.parse().ok()),
        h1: q.get("h1").and_then(|s| s.parse().ok()),
        h2: q.get("h2").and_then(|s| s.parse().ok()),
        h3: q.get("h3").and_then(|s| s.parse().ok()),
        h4: q.get("h4").and_then(|s| s.parse().ok()),
        i1: q.get("i1").cloned().filter(|s| !s.is_empty()),
        i2: q.get("i2").cloned().filter(|s| !s.is_empty()),
        i3: q.get("i3").cloned().filter(|s| !s.is_empty()),
        i4: q.get("i4").cloned().filter(|s| !s.is_empty()),
        i5: q.get("i5").cloned().filter(|s| !s.is_empty()),
        mtu: q.get("mtu").and_then(|s| s.parse().ok()),
        addresses,
        reserved: q.get("reserved").and_then(|s| parse_reserved(s)),
        ..Default::default()
    };

    let is_awg = url.scheme().eq_ignore_ascii_case("awg") || awg.has_awg_obfuscation();
    let protocol = if is_awg {
        ProxyProtocol::AmneziaWg
    } else {
        ProxyProtocol::WireGuard
    };
    let fallback = format!("{host}:{port}");
    let name = sanitize_node_name(url.fragment().map(percent_decode_str).as_deref(), &fallback);
    let mut node = ParsedProxyNode::new(name, protocol, host, port);
    node.private_key = Some(private_key);
    node.peer_public_key = Some(public_key);
    node.preshared_key = q
        .get("preshared_key")
        .or_else(|| q.get("psk"))
        .cloned()
        .filter(|s| !s.is_empty());
    node.exit_ip = parse_valid_exit_ip(
        q.get("exit_ip")
            .or_else(|| q.get("exit-ip"))
            .map(String::as_str),
    );
    node.amnezia_wg = Some(awg);
    Ok(node)
}
