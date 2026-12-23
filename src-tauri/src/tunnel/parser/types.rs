//! Normalized proxy/VPN node types, options, and secret-redacting `Debug` implementations.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

/// Supported upstream proxy/VPN protocols normalized by the universal parser.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyProtocol {
    Zastava,
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
    Hysteria2,
    Tuic,
    WireGuard,
    AmneziaWg,
}

/// Transport framing for proxy nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportKind {
    #[default]
    Tcp,
    Xhttp,
    Ws,
    Grpc,
    H2,
}

/// Outer TLS/Reality security layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityKind {
    #[default]
    None,
    Tls,
    Reality,
}

/// XHTTP / SplitHTTP transport options (`vless://...?type=xhttp`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct XhttpOptions {
    pub mode: Option<String>,
    pub path: Option<String>,
    pub host: Option<String>,
    pub extra: Option<serde_json::Value>,
}

/// XTLS Reality parameters (public key and short id are redacted in `Debug`).
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RealityOptions {
    pub public_key: String,
    pub short_id: Option<String>,
    pub spider_x: Option<String>,
    pub fingerprint: Option<String>,
}

impl fmt::Debug for RealityOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealityOptions")
            .field("public_key", &"***")
            .field("short_id", &self.short_id.as_ref().map(|_| "***"))
            .field("spider_x", &self.spider_x)
            .field("fingerprint", &self.fingerprint)
            .finish()
    }
}

/// AmneziaWG v1 / v3.0 / v3.1 obfuscation and interface parameters.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AmneziaWgOptions {
    pub jc: Option<u16>,
    pub jmin: Option<u16>,
    pub jmax: Option<u16>,
    pub s1: Option<u16>,
    pub s2: Option<u16>,
    pub h1: Option<u32>,
    pub h2: Option<u32>,
    pub h3: Option<u32>,
    pub h4: Option<u32>,
    pub i1: Option<String>,
    pub i2: Option<String>,
    pub i3: Option<String>,
    pub i4: Option<String>,
    pub i5: Option<String>,
    pub mtu: Option<u16>,
    pub addresses: Vec<String>,
    pub dns: Vec<String>,
    pub allowed_ips: Vec<String>,
    pub reserved: Option<[u8; 3]>,
    pub persistent_keepalive: Option<u16>,
}

impl AmneziaWgOptions {
    /// Returns true if any AmneziaWG-specific junk/header/signature parameter is set.
    pub fn has_awg_obfuscation(&self) -> bool {
        self.jc.is_some()
            || self.jmin.is_some()
            || self.jmax.is_some()
            || self.s1.is_some()
            || self.s2.is_some()
            || self.h1.is_some()
            || self.h2.is_some()
            || self.h3.is_some()
            || self.h4.is_some()
            || self.i1.is_some()
            || self.i2.is_some()
            || self.i3.is_some()
            || self.i4.is_some()
            || self.i5.is_some()
    }
}

/// Single normalized proxy/VPN node parsed from any supported key or subscription format.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct ParsedProxyNode {
    pub name: String,
    pub protocol: ProxyProtocol,
    pub server: String,
    pub port: u16,
    pub uuid: Option<String>,
    pub password: Option<String>,
    pub username: Option<String>,
    pub method: Option<String>,
    pub alter_id: Option<u16>,
    pub flow: Option<String>,
    pub transport: TransportKind,
    pub security: SecurityKind,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub fingerprint: Option<String>,
    pub allow_insecure: bool,
    pub ws_path: Option<String>,
    pub ws_host: Option<String>,
    pub ws_headers: BTreeMap<String, String>,
    pub grpc_service_name: Option<String>,
    pub h2_path: Option<String>,
    pub h2_hosts: Vec<String>,
    pub xhttp: Option<XhttpOptions>,
    pub reality: Option<RealityOptions>,
    pub fragment: Option<String>,
    pub outline_prefix: Option<Vec<u8>>,
    pub udp: bool,
    pub obfs: Option<String>,
    pub obfs_password: Option<String>,
    pub up_mbps: Option<u32>,
    pub down_mbps: Option<u32>,
    pub congestion_control: Option<String>,
    pub udp_relay_mode: Option<String>,
    pub private_key: Option<String>,
    pub peer_public_key: Option<String>,
    pub preshared_key: Option<String>,
    pub amnezia_wg: Option<AmneziaWgOptions>,
    #[serde(default)]
    pub exit_ip: Option<String>,
    pub zastava_route: Option<crate::routing::Route>,
}

impl ParsedProxyNode {
    pub fn new(
        name: impl Into<String>,
        protocol: ProxyProtocol,
        server: impl Into<String>,
        port: u16,
    ) -> Self {
        Self {
            name: name.into(),
            protocol,
            server: server.into(),
            port,
            uuid: None,
            password: None,
            username: None,
            method: None,
            alter_id: None,
            flow: None,
            transport: TransportKind::Tcp,
            security: SecurityKind::None,
            sni: None,
            alpn: Vec::new(),
            fingerprint: None,
            allow_insecure: false,
            ws_path: None,
            ws_host: None,
            ws_headers: BTreeMap::new(),
            grpc_service_name: None,
            h2_path: None,
            h2_hosts: Vec::new(),
            xhttp: None,
            reality: None,
            fragment: None,
            outline_prefix: None,
            udp: true,
            obfs: None,
            obfs_password: None,
            up_mbps: None,
            down_mbps: None,
            congestion_control: None,
            udp_relay_mode: None,
            private_key: None,
            peer_public_key: None,
            preshared_key: None,
            amnezia_wg: None,
            exit_ip: None,
            zastava_route: None,
        }
    }
}

impl fmt::Debug for ParsedProxyNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedProxyNode")
            .field("name", &self.name)
            .field("protocol", &self.protocol)
            .field("server", &self.server)
            .field("port", &self.port)
            .field("uuid", &self.uuid.as_ref().map(|_| "***"))
            .field("password", &self.password.as_ref().map(|_| "***"))
            .field("username", &self.username.as_ref().map(|_| "***"))
            .field("method", &self.method)
            .field("alter_id", &self.alter_id)
            .field("flow", &self.flow)
            .field("transport", &self.transport)
            .field("security", &self.security)
            .field("sni", &self.sni)
            .field("alpn", &self.alpn)
            .field("fingerprint", &self.fingerprint)
            .field("allow_insecure", &self.allow_insecure)
            .field("ws_path", &self.ws_path)
            .field("ws_host", &self.ws_host)
            .field("grpc_service_name", &self.grpc_service_name)
            .field("xhttp", &self.xhttp)
            .field("reality", &self.reality)
            .field("fragment", &self.fragment)
            .field(
                "outline_prefix",
                &self
                    .outline_prefix
                    .as_ref()
                    .map(|p| format!("<{} bytes>", p.len())),
            )
            .field("udp", &self.udp)
            .field("obfs", &self.obfs)
            .field("obfs_password", &self.obfs_password.as_ref().map(|_| "***"))
            .field("congestion_control", &self.congestion_control)
            .field("udp_relay_mode", &self.udp_relay_mode)
            .field("private_key", &self.private_key.as_ref().map(|_| "***"))
            .field(
                "peer_public_key",
                &self.peer_public_key.as_ref().map(|_| "***"),
            )
            .field("preshared_key", &self.preshared_key.as_ref().map(|_| "***"))
            .field("amnezia_wg", &self.amnezia_wg)
            .field("exit_ip", &self.exit_ip)
            .field("zastava_route", &self.zastava_route)
            .finish()
    }
}

/// Optional metadata from `subscription-userinfo` HTTP header.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SubscriptionUserInfo {
    pub upload_bytes: Option<u64>,
    pub download_bytes: Option<u64>,
    pub total_bytes: Option<u64>,
    pub expire_timestamp: Option<u64>,
}

/// Parsed upstream profile containing one or more normalized proxy nodes.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct ParsedUpstreamProfile {
    pub profile_name: Option<String>,
    pub source_url: Option<String>,
    #[serde(default)]
    pub sub_url: Option<String>,
    #[serde(default)]
    pub pro_token: Option<String>,
    pub nodes: Vec<ParsedProxyNode>,
    pub subscription_userinfo: Option<SubscriptionUserInfo>,
}

/// Alias for `ParsedUpstreamProfile` used across tunnel import/orchestration layers.
pub type ParsedProfile = ParsedUpstreamProfile;

impl fmt::Debug for ParsedUpstreamProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedUpstreamProfile")
            .field("profile_name", &self.profile_name)
            .field("source_url", &self.source_url.as_ref().map(|_| "***"))
            .field("sub_url", &self.sub_url.as_ref().map(|_| "***"))
            .field("pro_token", &self.pro_token.as_ref().map(|_| "***"))
            .field("nodes", &self.nodes)
            .field("subscription_userinfo", &self.subscription_userinfo)
            .finish()
    }
}
