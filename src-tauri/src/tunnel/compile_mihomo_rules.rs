//! Rule tables, DNS block, and TUN block builders for [`super::compile_mihomo::compile_mihomo`].

use std::collections::HashSet;
use std::net::IpAddr;

use serde_json::{Value, json};

use super::compile_mihomo::{MihomoCompileOptions, should_capture_and_reject_ipv6_tun};
use super::compile_mihomo_ai_rules::{
    CLAUDE_TELEMETRY_REJECT_HOSTS, CREATOR_PRESET_SUFFIXES, GITHUB_OAUTH_SUFFIXES,
    PERPLEXITY_SUFFIXES, REGIONAL_GOOGLE_AI_REGEX_RULES, X_OAUTH_SUFFIXES, ZASTAVA_PROBE_RULES,
    collect_ai_dns_domains, collect_custom_direct_fake_ip_domains, push_ai_process_rules_for_os,
    push_provider_matrix_domain_rules, sanitize_rule_domain,
};
use super::compile_mihomo_presets::{push_custom_rules, push_preset_rules};
use super::geo_assets::GeoAssetsAvailability;
use super::os_bypass_presets::{
    DEFAULT_NAMESERVERS, DIRECT_DNS_BYPASS_IPS, DIRECT_NAMESERVERS, OS_DIRECT_CIDRS,
    PRIMARY_NAMESERVERS, PROXY_SERVER_NAMESERVERS, SMART_DEFAULT_NAMESERVERS,
    bind_nameservers_to_interface, build_fake_ip_filter, build_nameserver_policy,
    is_safe_mihomo_dns_iface_fragment, node_supports_udp_443, push_os_bypass_rules,
    push_os_direct_cidr_rules,
};
use super::parser::ParsedProxyNode;
use crate::core::net_safety::is_forbidden_ip;
use crate::state::CoreTunnelMode;

const LAN_DIRECT_DOMAIN_RULES: &[&str] = &["DOMAIN-SUFFIX,local,DIRECT", "DOMAIN,localhost,DIRECT"];

/// Collects valid public IP literals from configured `data.routes` entries for TUN bypass.
pub(crate) fn collect_route_bypass_ips(routes: &[crate::routing::Route]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for route in routes {
        for entry in &route.entries {
            let host = entry
                .host
                .trim()
                .trim_start_matches('[')
                .trim_end_matches(']');
            if let Ok(ip) = host.parse::<IpAddr>()
                && !is_forbidden_ip(&ip)
                && seen.insert(ip)
            {
                out.push(ip.to_string());
            }
        }
    }
    out
}

/// Synthetic ULA prefix assigned to Windows Wintun when IPv6 capture+reject is active so
/// `mihomo` installs the `::/0` route into `Meta` instead of leaking IPv6 out the physical NIC.
const WINTUN_INET6_CAPTURE_ADDR: &str = "fdfe:dcba:9876::1/126";

fn collect_direct_bypass_ips(
    nodes: &[ParsedProxyNode],
    opts: &MihomoCompileOptions,
) -> Vec<IpAddr> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for ip in opts.outline_upstream_ips.iter().copied() {
        if !ip.is_loopback() && !ip.is_unspecified() && seen.insert(ip) {
            out.push(ip);
        }
    }
    for node in nodes {
        let host = node
            .server
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']');
        if let Ok(ip) = host.parse::<IpAddr>()
            && !ip.is_loopback()
            && !ip.is_unspecified()
            && seen.insert(ip)
        {
            out.push(ip);
        }
    }
    for raw_ip in &opts.bypass_ips {
        let trimmed = raw_ip.trim().trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = trimmed.parse::<IpAddr>()
            && !is_forbidden_ip(&ip)
            && seen.insert(ip)
        {
            out.push(ip);
        }
    }
    out
}

pub(super) fn build_tun_block_for_os(
    nodes: &[ParsedProxyNode],
    opts: &MihomoCompileOptions,
    is_windows: bool,
) -> Value {
    let stack = if opts.tun_stack.trim().is_empty() {
        "system"
    } else {
        opts.tun_stack.trim()
    };
    if opts.tun_enabled {
        let has_interface_name = opts.mode == CoreTunnelMode::FullVpnExceptRu
            && opts
                .primary_interface
                .as_deref()
                .map(str::trim)
                .is_some_and(|s| !s.is_empty());
        // Never emit both explicit top-level `interface-name` and `auto-detect-interface: true`
        // on Windows; also disable `strict-route` on Windows to avoid orphaned WFP filters.
        let auto_detect_interface = !(is_windows && has_interface_name);
        let strict_route = !is_windows;
        let mut route_exclude: Vec<String> =
            OS_DIRECT_CIDRS.iter().map(|s| (*s).to_string()).collect();
        for ip in collect_direct_bypass_ips(nodes, opts) {
            let cidr = match ip {
                IpAddr::V4(v4) => format!("{v4}/32"),
                IpAddr::V6(v6) => format!("{v6}/128"),
            };
            if !route_exclude.contains(&cidr) {
                route_exclude.push(cidr);
            }
        }
        let mut tun = serde_json::Map::new();
        tun.insert("enable".to_string(), json!(true));
        tun.insert("stack".to_string(), json!(stack));
        tun.insert("mtu".to_string(), json!(1400));
        tun.insert("endpoint-independent-nat".to_string(), json!(true));
        tun.insert("auto-route".to_string(), json!(true));
        tun.insert(
            "auto-detect-interface".to_string(),
            json!(auto_detect_interface),
        );
        tun.insert("strict-route".to_string(), json!(strict_route));
        if should_capture_and_reject_ipv6_tun(opts.mode, opts.tun_enabled, is_windows) {
            tun.insert(
                "inet6-address".to_string(),
                json!([WINTUN_INET6_CAPTURE_ADDR]),
            );
        }
        tun.insert("dns-hijack".to_string(), json!(["any:53", "tcp://any:53"]));
        tun.insert("route-exclude-address".to_string(), json!(route_exclude));
        Value::Object(tun)
    } else {
        json!({
            "enable": false,
            "stack": stack,
            "mtu": 1400,
            "endpoint-independent-nat": true,
            "auto-route": false,
            "auto-detect-interface": false,
            "strict-route": false,
            "dns-hijack": ["any:53", "tcp://any:53"]
        })
    }
}

pub(super) fn collect_proxy_server_domains(nodes: &[ParsedProxyNode]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for node in nodes {
        let host = node
            .server
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']');
        if host.parse::<IpAddr>().is_ok() {
            continue;
        }
        if let Some(dom) = sanitize_rule_domain(host)
            && dom != "localhost"
            && seen.insert(dom.clone())
        {
            out.push(dom);
        }
    }
    out
}

pub(super) fn build_dns_block_for_os(
    nodes: &[ParsedProxyNode],
    opts: &MihomoCompileOptions,
    is_macos: bool,
    is_windows: bool,
) -> Value {
    let mut dns = serde_json::Map::new();
    dns.insert("enable".to_string(), json!(true));
    if let Some(port) = opts.dns_port.filter(|&p| p > 0) {
        dns.insert("listen".to_string(), json!(format!("127.0.0.1:{port}")));
    }
    dns.insert("ipv6".to_string(), json!(false));
    dns.insert("enhanced-mode".to_string(), json!("fake-ip"));
    dns.insert("fake-ip-range".to_string(), json!("198.18.0.1/16"));
    dns.insert("respect-rules".to_string(), json!(true));
    let bind_iface = if (is_macos || is_windows) && opts.mode == CoreTunnelMode::FullVpnExceptRu {
        opts.primary_interface
            .as_deref()
            .map(str::trim)
            .filter(|s| is_safe_mihomo_dns_iface_fragment(s))
    } else {
        None
    };
    dns.insert(
        "default-nameserver".to_string(),
        json!(bind_nameservers_to_interface(
            DEFAULT_NAMESERVERS,
            bind_iface
        )),
    );
    dns.insert(
        "proxy-server-nameserver".to_string(),
        json!(bind_nameservers_to_interface(
            PROXY_SERVER_NAMESERVERS,
            bind_iface
        )),
    );
    dns.insert(
        "direct-nameserver".to_string(),
        json!(bind_nameservers_to_interface(
            DIRECT_NAMESERVERS,
            bind_iface
        )),
    );
    let (default_ns, ai_dns_domains) = match opts.mode {
        CoreTunnelMode::FullVpnExceptRu => (PRIMARY_NAMESERVERS, Vec::new()),
        CoreTunnelMode::SmartAiTunnel => (SMART_DEFAULT_NAMESERVERS, collect_ai_dns_domains(opts)),
    };
    dns.insert("nameserver".to_string(), json!(default_ns));
    let mut fake_ip_extras = collect_proxy_server_domains(nodes);
    fake_ip_extras.extend(collect_custom_direct_fake_ip_domains(opts));
    dns.insert(
        "fake-ip-filter".to_string(),
        json!(build_fake_ip_filter(&fake_ip_extras)),
    );
    dns.insert(
        "nameserver-policy".to_string(),
        build_nameserver_policy(&ai_dns_domains, bind_iface),
    );
    Value::Object(dns)
}

pub(super) fn build_rules_for_os(
    nodes: &[ParsedProxyNode],
    opts: &MihomoCompileOptions,
    geo: GeoAssetsAvailability,
    is_windows: bool,
) -> Vec<Value> {
    let mut rules: Vec<String> = Vec::new();
    // 1. Unified OS direct CIDRs + proxy node servers + bypass IPs -> DIRECT (always enforced).
    push_os_direct_cidr_rules(&mut rules);
    for ip in collect_direct_bypass_ips(nodes, opts) {
        rules.push(super::outline_prefix::direct_bypass_rule(ip));
    }
    for dns_ip in DIRECT_DNS_BYPASS_IPS {
        rules.push(format!("IP-CIDR,{dns_ip}/32,DIRECT,no-resolve"));
    }
    let mut seen_bypass_domains = HashSet::new();
    for node in nodes {
        let host = node
            .server
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']');
        if host.parse::<IpAddr>().is_err()
            && let Some(dom) = sanitize_rule_domain(host)
            && dom != "localhost"
            && seen_bypass_domains.insert(dom.clone())
        {
            rules.push(format!("DOMAIN,{dom},DIRECT"));
        }
    }
    if should_capture_and_reject_ipv6_tun(opts.mode, opts.tun_enabled, is_windows) {
        // After loopback/ULA/link-local/multicast and explicit proxy IPv6 /128 bypasses,
        // reject all remaining global IPv6 inside Wintun for instant IPv4 tunnel fallback.
        rules.push("IP-CIDR6,::/0,REJECT,no-resolve".to_string());
    }
    for r in LAN_DIRECT_DOMAIN_RULES {
        rules.push((*r).to_string());
    }
    push_os_bypass_rules(&mut rules);

    // 2. AI Telemetry -> REJECT (always on when silence enabled).
    if opts.claude_silence_enabled {
        for host in CLAUDE_TELEMETRY_REJECT_HOSTS {
            rules.push(format!("DOMAIN-SUFFIX,{host},REJECT"));
        }
    }

    // 3. Mandatory ProviderMatrix (Claude / OpenAI / Gemini / Antigravity) + AI processes/toggles.
    push_provider_matrix_domain_rules(&mut rules, opts.claude_silence_enabled);
    for r in REGIONAL_GOOGLE_AI_REGEX_RULES {
        rules.push((*r).to_string());
    }
    push_ai_process_rules_for_os(&mut rules, is_windows);
    if opts.creator_preset_enabled {
        for suffix in CREATOR_PRESET_SUFFIXES {
            rules.push(format!("DOMAIN-SUFFIX,{suffix},ZASTAVA_PROXY"));
        }
    }
    if opts.proxy_github_oauth {
        for suffix in GITHUB_OAUTH_SUFFIXES {
            rules.push(format!("DOMAIN-SUFFIX,{suffix},ZASTAVA_PROXY"));
        }
    }
    if opts.proxy_x_oauth {
        for suffix in X_OAUTH_SUFFIXES {
            rules.push(format!("DOMAIN-SUFFIX,{suffix},ZASTAVA_PROXY"));
        }
    }
    if opts.proxy_perplexity {
        for suffix in PERPLEXITY_SUFFIXES {
            rules.push(format!("DOMAIN-SUFFIX,{suffix},ZASTAVA_PROXY"));
        }
    }
    for raw in &opts.custom_ai_domains {
        if let Some(dom) = sanitize_rule_domain(raw) {
            rules.push(format!("DOMAIN-SUFFIX,{dom},ZASTAVA_PROXY"));
        }
    }

    // 4. Validated enabled user custom rules (GeoSite/GeoIP emitted ONLY if DBs are installed).
    push_custom_rules(&mut rules, &opts.routing_rules.custom_rules, geo);

    // 5. Curated offline presets (plus GeoSite/GeoIP enhancement when DBs are installed).
    push_preset_rules(&mut rules, &opts.routing_rules.presets, geo);

    // 5.5. Zastava IP/geo self-check probes -> ZASTAVA_PROXY (before MATCH in both modes).
    // Note: 1.1.1.1 is matched ONLY on port 443 for /cdn-cgi/trace; UDP/53 DNS stays untouched.
    for r in ZASTAVA_PROBE_RULES {
        rules.push((*r).to_string());
    }

    // 6. Final catch-all. QUIC fast-reject ONLY in FullVpnExceptRu, AFTER all DIRECT rules.
    if opts.mode == CoreTunnelMode::FullVpnExceptRu
        && !nodes.is_empty()
        && nodes.iter().all(|n| !node_supports_udp_443(n))
    {
        rules.push("AND,((NETWORK,UDP),(DST-PORT,443)),REJECT".to_string());
    }
    let match_rule = match opts.mode {
        CoreTunnelMode::SmartAiTunnel => "MATCH,DIRECT",
        CoreTunnelMode::FullVpnExceptRu => "MATCH,ZASTAVA_PROXY",
    };
    rules.push(match_rule.to_string());
    rules.into_iter().map(Value::String).collect()
}
