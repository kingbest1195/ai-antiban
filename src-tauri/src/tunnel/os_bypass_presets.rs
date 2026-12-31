//! Unified macOS + Windows OS bypass CIDRs, domains, DNS presets, and UDP-443 capability helpers
//! shared by `compile_mihomo`, `compile_mihomo_rules`, and `compile_mihomo_proxies`.
//!
//! Zero-Regression invariant: AI provider domains (OpenAI, Anthropic/Claude, Gemini/Vertex,
//! Antigravity, Perplexity, etc.) MUST NEVER appear in any bypass list or `fake-ip-filter`.

use std::collections::HashSet;

use serde_json::{Map, Value, json};

use super::compile_mihomo_presets::RU_DIRECT_DOMAIN_SUFFIXES;
use super::parser::{ParsedProxyNode, ProxyProtocol, SecurityKind};
use crate::routing::EntryProto;

/// Unified LAN / RFC1918 / CGNAT / multicast / broadcast / IPv6 direct CIDRs
/// used for both `IP-CIDR`/`IP-CIDR6` rules and TUN `route-exclude-address`.
pub const OS_DIRECT_CIDRS: &[&str] = &[
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "100.64.0.0/10",
    "224.0.0.0/4",
    "255.255.255.255/32",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

/// Apple OS, iCloud, App Store, APNs, OCSP, NTP, and captive-portal domains bypassed to `DIRECT`.
/// Root `apple.com` is intentionally excluded so `developer.apple.com`, `appstoreconnect.apple.com`,
/// `appleid.apple.com`, and `devimages-cdn.apple.com` stay routed through the tunnel.
pub const APPLE_BYPASS_DOMAINS: &[&str] = &[
    "icloud.com",
    "mzstatic.com",
    "itunes.com",
    "cdn-apple.com",
    "aaplimg.com",
    "push.apple.com",
    "swcdn.apple.com",
    "swdownload.apple.com",
    "swquery.apple.com",
    "swdist.apple.com",
    "mesu.apple.com",
    "osxapps.itunes.apple.com",
    "ocsp.apple.com",
    "ocsp2.apple.com",
    "valid.apple.com",
    "time.apple.com",
    "time-ios.apple.com",
    "captive.apple.com",
];

/// Microsoft NCSI, CRL/OCSP, Windows Update, Delivery Optimization, WNS, and NTP domains.
pub const MICROSOFT_BYPASS_DOMAINS: &[&str] = &[
    "msftconnecttest.com",
    "www.msftconnecttest.com",
    "msftncsi.com",
    "www.msftncsi.com",
    "dns.msftncsi.com",
    "crl.microsoft.com",
    "ocsp.msocsp.com",
    "oneocsp.microsoft.com",
    "ctldl.windowsupdate.com",
    "windowsupdate.com",
    "update.microsoft.com",
    "delivery.mp.microsoft.com",
    "dl.delivery.mp.microsoft.com",
    "do.dsp.mp.microsoft.com",
    "storeedgefd.dsx.mp.microsoft.com",
    "notify.windows.com",
    "time.windows.com",
];

/// Cross-platform captive-portal checks and public NTP pool domain.
/// NOTE: Only exact `connectivitycheck.gstatic.com` is listed, never root `gstatic.com`.
pub const CAPTIVE_AND_NTP_DOMAINS: &[&str] = &[
    "connectivitycheck.gstatic.com",
    "detectportal.firefox.com",
    "pool.ntp.org",
];

/// Extra `fake-ip-filter` entries covering OS bypass domains (root suffixes prefixed with `+.`,
/// host-specific entries exact), local/Docker/mDNS zones, and STUN patterns.
pub const EXTRA_FAKE_IP_FILTER: &[&str] = &[
    // Apple suffixes + host-specific entries
    "+.icloud.com",
    "+.mzstatic.com",
    "+.itunes.com",
    "+.cdn-apple.com",
    "+.aaplimg.com",
    "push.apple.com",
    "swcdn.apple.com",
    "swdownload.apple.com",
    "swquery.apple.com",
    "swdist.apple.com",
    "mesu.apple.com",
    "osxapps.itunes.apple.com",
    "ocsp.apple.com",
    "ocsp2.apple.com",
    "valid.apple.com",
    "time.apple.com",
    "time-ios.apple.com",
    "captive.apple.com",
    // Microsoft suffixes + host-specific entries
    "+.msftconnecttest.com",
    "www.msftconnecttest.com",
    "+.msftncsi.com",
    "www.msftncsi.com",
    "dns.msftncsi.com",
    "crl.microsoft.com",
    "ocsp.msocsp.com",
    "oneocsp.microsoft.com",
    "ctldl.windowsupdate.com",
    "+.windowsupdate.com",
    "+.update.microsoft.com",
    "delivery.mp.microsoft.com",
    "dl.delivery.mp.microsoft.com",
    "do.dsp.mp.microsoft.com",
    "storeedgefd.dsx.mp.microsoft.com",
    "notify.windows.com",
    "time.windows.com",
    // Captive / NTP
    "connectivitycheck.gstatic.com",
    "detectportal.firefox.com",
    "+.pool.ntp.org",
    // Local / Docker / STUN
    "*.arpa",
    "*.home.arpa",
    "*.internal",
    "*.mshome.net",
    "host.docker.internal",
    "kubernetes.docker.internal",
    "+.stun.*.*",
    "+.stun.*.*.*",
];

pub(super) const BASE_FAKE_IP_FILTER: &[&str] = &[
    "localhost",
    "+.localhost",
    "*.lan",
    "*.local",
    "*.ru",
    "*.su",
    "*.xn--p1ai",
    "localhost.ptlogin2.qq.com",
    "+.sberbank.ru",
    "+.tbank.ru",
    "+.tinkoff.ru",
    "+.vtb.ru",
    "+.alfabank.ru",
    "+.gosuslugi.ru",
    "+.nalog.ru",
    "+.mos.ru",
];

/// IP-literal DNS servers used for `DIRECT` / RU lookups and bypassed explicitly in rules
/// so `nameserver-policy` never loops through `ZASTAVA_PROXY` even when `bind_iface` is `None`.
pub(super) const DIRECT_DNS_BYPASS_IPS: &[&str] = &["77.88.8.8", "77.88.8.1"];

// Strictly IP-literal / IP-DoH resolvers so ISP DNS hijacking (e.g. poisoning
// `common.dot.dns.yandex.net` / `dns.google` to `10.10.34.36`) cannot break DNS or loop.
// `1.1.1.1` is intentionally omitted from bootstrap/direct/smart lists to avoid colliding
// with `ZASTAVA_PROBE_RULES` (`1.1.1.1/32:443`).
pub(super) const DEFAULT_NAMESERVERS: &[&str] = &["77.88.8.8", "77.88.8.1", "8.8.8.8"];
pub(super) const PROXY_SERVER_NAMESERVERS: &[&str] = &[
    "77.88.8.8",
    "77.88.8.1",
    "https://77.88.8.8/dns-query",
    "8.8.8.8",
];
pub(super) const DIRECT_NAMESERVERS: &[&str] =
    &["https://77.88.8.8/dns-query", "77.88.8.8", "77.88.8.1"];
pub(super) const PRIMARY_NAMESERVERS: &[&str] =
    &["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"];
pub(super) const SMART_DEFAULT_NAMESERVERS: &[&str] = &[
    "https://77.88.8.8/dns-query",
    "77.88.8.8",
    "77.88.8.1",
    "https://8.8.8.8/dns-query",
];

fn is_suffix_bypass_domain(domain: &str) -> bool {
    matches!(
        domain,
        "icloud.com"
            | "mzstatic.com"
            | "itunes.com"
            | "cdn-apple.com"
            | "aaplimg.com"
            | "msftconnecttest.com"
            | "msftncsi.com"
            | "windowsupdate.com"
            | "update.microsoft.com"
            | "pool.ntp.org"
    )
}

pub(super) fn push_os_direct_cidr_rules(rules: &mut Vec<String>) {
    for cidr in OS_DIRECT_CIDRS {
        let kind = if cidr.contains(':') {
            "IP-CIDR6"
        } else {
            "IP-CIDR"
        };
        rules.push(format!("{kind},{cidr},DIRECT,no-resolve"));
    }
}

pub(super) fn push_os_bypass_rules(rules: &mut Vec<String>) {
    rules.push("DST-PORT,123,DIRECT".to_string());
    for domain in APPLE_BYPASS_DOMAINS
        .iter()
        .chain(MICROSOFT_BYPASS_DOMAINS.iter())
        .chain(CAPTIVE_AND_NTP_DOMAINS.iter())
    {
        let kind = if is_suffix_bypass_domain(domain) {
            "DOMAIN-SUFFIX"
        } else {
            "DOMAIN"
        };
        rules.push(format!("{kind},{domain},DIRECT"));
    }
}

/// Returns `true` only when `iface` is safe to embed as a `mihomo` DNS `#<iface>` fragment
/// (non-empty pure ASCII without whitespace, control chars, or URL delimiters).
pub(super) fn is_safe_mihomo_dns_iface_fragment(iface: &str) -> bool {
    !iface.is_empty()
        && iface
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

pub(super) fn bind_nameservers_to_interface(list: &[&str], iface: Option<&str>) -> Vec<String> {
    let clean_iface = iface
        .map(str::trim)
        .filter(|s| is_safe_mihomo_dns_iface_fragment(s));
    list.iter()
        .map(|entry| match clean_iface {
            Some(i) if !entry.contains('#') => format!("{entry}#{i}"),
            _ => (*entry).to_string(),
        })
        .collect()
}

pub(super) fn build_fake_ip_filter(extra_domains: &[String]) -> Vec<Value> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::with_capacity(
        BASE_FAKE_IP_FILTER.len() + EXTRA_FAKE_IP_FILTER.len() + extra_domains.len(),
    );
    for entry in BASE_FAKE_IP_FILTER
        .iter()
        .chain(EXTRA_FAKE_IP_FILTER.iter())
    {
        let owned = (*entry).to_string();
        if seen.insert(owned.clone()) {
            out.push(Value::String(owned));
        }
    }
    for raw in extra_domains {
        let host = raw
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if host.is_empty() || host.parse::<std::net::IpAddr>().is_ok() {
            continue;
        }
        if seen.insert(host.clone()) {
            out.push(Value::String(host));
        }
    }
    out
}

pub(super) fn build_nameserver_policy(ai_domains: &[String], bind_iface: Option<&str>) -> Value {
    let direct = json!(bind_nameservers_to_interface(
        DIRECT_NAMESERVERS,
        bind_iface
    ));
    let primary = json!(PRIMARY_NAMESERVERS);
    let mut policy = Map::new();
    for suffix in RU_DIRECT_DOMAIN_SUFFIXES {
        policy.insert(format!("+.{suffix}"), direct.clone());
    }
    for domain in APPLE_BYPASS_DOMAINS
        .iter()
        .chain(MICROSOFT_BYPASS_DOMAINS.iter())
        .chain(CAPTIVE_AND_NTP_DOMAINS.iter())
    {
        let key = if is_suffix_bypass_domain(domain) {
            format!("+.{domain}")
        } else {
            (*domain).to_string()
        };
        policy.entry(key).or_insert_with(|| direct.clone());
    }
    for domain in ai_domains {
        policy.insert(format!("+.{domain}"), primary.clone());
    }
    Value::Object(policy)
}

/// Resolves the effective upstream `EntryProto` for a `ProxyProtocol::Zastava` node.
pub(super) fn resolve_zastava_entry_proto(node: &ParsedProxyNode) -> EntryProto {
    let is_https = node.security == SecurityKind::Tls;
    let entry = node.zastava_route.as_ref().and_then(|r| {
        r.entries
            .iter()
            .find(|e| {
                e.host == node.server
                    && e.port == node.port
                    && e.username == node.username
                    && e.sni == node.sni
                    && (e.proto == EntryProto::Https) == is_https
            })
            .or_else(|| r.entries.first())
    });
    entry.map(|e| e.proto).unwrap_or(if is_https {
        EntryProto::Https
    } else {
        EntryProto::Socks5
    })
}

/// Returns `false` when a proxy node cannot carry UDP/443 (QUIC) traffic.
pub(super) fn node_supports_udp_443(node: &ParsedProxyNode) -> bool {
    if !node.udp {
        return false;
    }
    if node.protocol == ProxyProtocol::Zastava {
        return !matches!(
            resolve_zastava_entry_proto(node),
            EntryProto::Http | EntryProto::Https
        );
    }
    if node.protocol == ProxyProtocol::Vless
        && let Some(flow) = node.flow.as_deref().map(str::trim)
    {
        let lower = flow.to_ascii_lowercase();
        if lower.starts_with("xtls-rprx-vision") && !lower.contains("udp443") {
            return false;
        }
    }
    true
}
