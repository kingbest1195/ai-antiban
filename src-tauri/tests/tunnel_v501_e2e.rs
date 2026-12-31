//! Zastava v5.0.1 end-to-end verification suite (`spec-v5.0.1.md §5`).
//!
//! Covers compiled `mihomo` YAML for both macOS sidecar (`tun.enable: false`) and Windows
//! WinTun (`tun.enable: true`), OS bypass invariants, negative AI leak checks, QUIC fast-reject,
//! real `mihomo -t` validation (when installed on host), and exported lifecycle/recovery contracts.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::Path;
use std::process::Command;

use serde_json::Value;
use tempfile::tempdir;
use zastava_lib::routing::{Entry, EntryProto, Route};
use zastava_lib::state::CoreTunnelMode;
use zastava_lib::tunnel::failover::{
    DEFAULT_HEALTHCHECK_URL, FALLBACK_HEALTHCHECK_URL, HEALTHCHECK_URLS, PRO_FAILOVER_INTERVAL_SECS,
};
use zastava_lib::tunnel::network_refresh::{
    WakeAction, decide_wake_action, has_route_inputs_changed, is_physical_adapter_candidate,
    is_virtual_adapter_name, should_trigger_refresh,
};
use zastava_lib::tunnel::os_bypass_presets::OS_DIRECT_CIDRS;
use zastava_lib::tunnel::win_dns_journal::{DnsJournalSnapshot, InterfaceDnsSnapshot};
use zastava_lib::tunnel::win_dns_recovery::{
    journal_needs_rollback, should_prompt_startup_dns_uac,
};
use zastava_lib::tunnel::{
    MihomoCompileOptions, ParsedProxyNode, ProxyProtocol, SecurityKind, TunnelConfig,
    TunnelLifecycleState, build_ne_excluded_cidrs_with_resolved, compile_mihomo, parse_profile,
};

const REALITY_VLESS_URI: &str = "vless://11111111-2222-3333-4444-555555555555@edge.example.net:443?type=tcp&security=reality&sni=example.com&pbk=MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY&flow=xtls-rprx-vision#NL-Vision";
const IP_NODE_URI: &str = "vless://22222222-2222-3333-4444-555555555555@185.10.10.42:443?type=tcp&security=reality&sni=example.com&pbk=MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY&flow=xtls-rprx-vision#DE-IP";
const HYSTERIA2_UDP_URI: &str = "hysteria2://secret-pass@185.10.10.10:443?sni=example.org#HY2-UDP";
const VLESS_VISION_UDP443_URI: &str = "vless://33333333-2222-3333-4444-555555555555@185.10.10.20:443?type=tcp&security=reality&sni=example.com&pbk=MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY&flow=xtls-rprx-vision-udp443#NL-Vision-UDP443";

const AI_SENSITIVE_DOMAINS: &[&str] = &[
    "api.openai.com",
    "api.anthropic.com",
    "claude.ai",
    "generativelanguage.googleapis.com",
    "chatgpt.com",
    "cursor.sh",
    "antigravity.google",
];

fn rules_of(val: &Value) -> Vec<&str> {
    val["rules"]
        .as_array()
        .expect("rules array")
        .iter()
        .map(|v| v.as_str().expect("rule string"))
        .collect()
}

fn str_list(val: &Value) -> Vec<&str> {
    val.as_array()
        .expect("array")
        .iter()
        .map(|v| v.as_str().expect("string element"))
        .collect()
}

fn has_direct_rule_for_domain(rules: &[&str], domain: &str) -> bool {
    rules.iter().any(|r| {
        let parts: Vec<&str> = r.split(',').collect();
        parts.len() >= 3
            && parts[2] == "DIRECT"
            && ((parts[0] == "DOMAIN" && parts[1] == domain)
                || (parts[0] == "DOMAIN-SUFFIX"
                    && (domain == parts[1] || domain.ends_with(&format!(".{}", parts[1])))))
    })
}

fn pattern_matches_domain(pattern: &str, domain: &str) -> bool {
    let p = pattern.trim().to_ascii_lowercase();
    let d = domain.trim().to_ascii_lowercase();
    if let Some(suffix) = p.strip_prefix("+.") {
        d == suffix || d.ends_with(&format!(".{suffix}"))
    } else if let Some(suffix) = p.strip_prefix("*.") {
        d.ends_with(&format!(".{suffix}"))
    } else {
        d == p
    }
}

fn make_zastava_http_node(proto: EntryProto, server: &str, port: u16) -> ParsedProxyNode {
    let route = Route {
        id: "r-http".to_string(),
        label: "Zastava HTTP".to_string(),
        country: None,
        exit_ip: None,
        expires_at: None,
        tier: None,
        quota_gb: None,
        issued_at: None,
        sub_url: None,
        grace_extended: false,
        entries: vec![Entry {
            proto,
            host: server.to_string(),
            port,
            username: Some("u".to_string()),
            password: Some("p".to_string()),
            sni: (proto == EntryProto::Https).then(|| server.to_string()),
        }],
        raw_key: "zastava://test".to_string(),
        enabled: true,
        added_at: 0,
    };
    let mut node = ParsedProxyNode::new("Zastava HTTP", ProxyProtocol::Zastava, server, port);
    node.security = if proto == EntryProto::Https {
        SecurityKind::Tls
    } else {
        SecurityKind::None
    };
    node.username = Some("u".to_string());
    node.password = Some("p".to_string());
    node.sni = (proto == EntryProto::Https).then(|| server.to_string());
    node.udp = true;
    node.zastava_route = Some(route);
    node
}

fn assert_common_v501_invariants(val: &Value, expect_tun_enabled: bool) {
    let rules = rules_of(val);
    let dns = &val["dns"];
    let tun = &val["tun"];
    let sniffer = &val["sniffer"];
    let profile = &val["profile"];

    // Transport / top-level v5.0.1 flags (v5.1.4 captures & rejects global IPv6 on Windows Wintun FullVPN).
    let expect_root_ipv6 = cfg!(target_os = "windows") && expect_tun_enabled;
    assert_eq!(val["ipv6"], expect_root_ipv6);
    assert_eq!(val["tcp-concurrent"], true);
    assert_eq!(val["keep-alive-interval"], 15);
    assert_eq!(val["unified-delay"], true);
    let expect_find_process = if cfg!(target_os = "macos") && !expect_tun_enabled {
        "off"
    } else {
        "strict"
    };
    assert_eq!(val["find-process-mode"], expect_find_process);

    // Profile & sniffer
    assert_eq!(profile["store-fake-ip"], false);
    assert_eq!(sniffer["enable"], true);
    assert_eq!(sniffer["parse-pure-ip"], true);
    assert_eq!(sniffer["override-destination"], false);
    assert_eq!(sniffer["sniff"]["HTTP"]["override-destination"], false);
    assert!(sniffer["sniff"]["TLS"]["ports"].is_array());
    assert!(sniffer["sniff"]["HTTP"]["ports"].is_array());
    assert!(sniffer["sniff"]["QUIC"]["ports"].is_array());
    let skip_domains = str_list(&sniffer["skip-domain"]);
    assert!(skip_domains.contains(&"+.push.apple.com"));
    assert!(!skip_domains.contains(&"+.apple.com"));

    // TUN block (both macOS sidecar and Windows WinTun)
    assert_eq!(tun["enable"], expect_tun_enabled);
    assert_eq!(tun["mtu"], 1400);
    assert_eq!(tun["endpoint-independent-nat"], true);
    assert_eq!(
        tun["strict-route"],
        expect_tun_enabled && !cfg!(target_os = "windows")
    );
    if expect_tun_enabled {
        let excl = str_list(&tun["route-exclude-address"]);
        for cidr in OS_DIRECT_CIDRS {
            assert!(excl.contains(cidr), "missing TUN exclude CIDR {cidr}");
        }
        assert!(
            !excl.contains(&"17.0.0.0/8"),
            "17.0.0.0/8 must NOT be excluded from TUN (blocks developer.apple.com)"
        );
        if expect_root_ipv6 {
            assert_eq!(
                str_list(&tun["inet6-address"]),
                vec!["fdfe:dcba:9876::1/126"]
            );
            assert!(
                rules.contains(&"IP-CIDR6,::/0,REJECT,no-resolve"),
                "Windows Wintun FullVPN must reject global IPv6 inside TUN"
            );
        }
    }

    // DoH/DoT DNS & expanded policy
    assert_eq!(dns["respect-rules"], true);
    assert_eq!(dns["ipv6"], false);
    assert_eq!(dns["enhanced-mode"], "fake-ip");
    let defaults = str_list(&dns["default-nameserver"]);
    assert!(!defaults.is_empty());
    assert!(
        defaults.iter().all(|s| !s.contains("1.1.1.1")),
        "default-nameserver must not contain 1.1.1.1: {defaults:?}"
    );
    assert!(
        defaults.iter().all(|s| s
            .split('#')
            .next()
            .is_some_and(|ip| ip.parse::<IpAddr>().is_ok())),
        "default-nameserver entries must be IP literals (optionally with #<iface>): {defaults:?}"
    );
    let proxy_ns = str_list(&dns["proxy-server-nameserver"]);
    assert!(proxy_ns.iter().any(|s| s.starts_with("https://")));
    let direct_ns = str_list(&dns["direct-nameserver"]);
    assert!(direct_ns.iter().any(|s| s.starts_with("https://")));
    assert_eq!(
        str_list(&dns["nameserver"]),
        vec!["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"]
    );
    for k in [
        "default-nameserver",
        "proxy-server-nameserver",
        "direct-nameserver",
        "nameserver",
    ] {
        assert!(
            str_list(&dns[k])
                .iter()
                .all(|e| !e.contains("common.dot.dns.yandex.net") && !e.contains("dns.google"))
        );
    }

    let policy = dns["nameserver-policy"]
        .as_object()
        .expect("nameserver-policy map");
    for required in "+.ru +.vk.com +.userapi.com +.yandex.net +.yastatic.net push.apple.com swcdn.apple.com ocsp.apple.com captive.apple.com time.apple.com +.msftconnecttest.com dns.msftncsi.com crl.microsoft.com ocsp.msocsp.com notify.windows.com time.windows.com connectivitycheck.gstatic.com detectportal.firefox.com".split_whitespace() {
        assert!(policy.contains_key(required), "missing nameserver-policy key: {required}");
    }

    // fake-ip-filter entries
    let fake_ip_filter = str_list(&dns["fake-ip-filter"]);
    for required in [
        "localhost",
        "+.localhost",
        "*.mshome.net",
        "host.docker.internal",
        "swcdn.apple.com",
        "ocsp.apple.com",
        "+.icloud.com",
        "+.mzstatic.com",
        "push.apple.com",
        "captive.apple.com",
        "time.apple.com",
        "+.msftconnecttest.com",
        "+.msftncsi.com",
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
        "connectivitycheck.gstatic.com",
        "detectportal.firefox.com",
        "+.pool.ntp.org",
    ] {
        assert!(
            fake_ip_filter.contains(&required),
            "missing fake-ip-filter entry: {required}"
        );
    }

    // CIDR bypass rules (CGNAT + multicast + broadcast; 17.0.0.0/8 intentionally omitted)
    for required_rule in [
        "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
        "IP-CIDR,224.0.0.0/4,DIRECT,no-resolve",
        "IP-CIDR,255.255.255.255/32,DIRECT,no-resolve",
        "IP-CIDR6,ff00::/8,DIRECT,no-resolve",
        "DST-PORT,123,DIRECT",
    ] {
        assert!(
            rules.contains(&required_rule),
            "missing CIDR/NTP rule: {required_rule}"
        );
    }
    assert!(
        !rules.contains(&"IP-CIDR,17.0.0.0/8,DIRECT,no-resolve"),
        "17.0.0.0/8 must NOT be bypassed to DIRECT"
    );

    // Apple OS/App Store/APNs/OCSP/NTP/Captive (NOT root apple.com), Microsoft, NCSI, OCSP/CRL
    for domain in [
        "swcdn.apple.com",
        "swdownload.apple.com",
        "swquery.apple.com",
        "swdist.apple.com",
        "mesu.apple.com",
        "osxapps.itunes.apple.com",
        "ocsp.apple.com",
        "ocsp2.apple.com",
        "valid.apple.com",
        "icloud.com",
        "mzstatic.com",
        "push.apple.com",
        "captive.apple.com",
        "time.apple.com",
        "time-ios.apple.com",
        "msftconnecttest.com",
        "msftncsi.com",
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
        "connectivitycheck.gstatic.com",
        "detectportal.firefox.com",
    ] {
        assert!(
            has_direct_rule_for_domain(&rules, domain),
            "missing DIRECT bypass rule for {domain}"
        );
    }

    // Proxy node IP & domain DIRECT bypass ALWAYS emitted (even when tun_enabled == false)
    assert!(rules.contains(&"DOMAIN,edge.example.net,DIRECT"));
    assert!(rules.contains(&"IP-CIDR,185.10.10.42/32,DIRECT,no-resolve"));

    // Apple developer / Auth / ASC domains MUST stay routed through the tunnel
    for routed_apple in [
        "developer.apple.com",
        "appstoreconnect.apple.com",
        "appleid.apple.com",
        "devimages-cdn.apple.com",
    ] {
        for pat in &fake_ip_filter {
            assert!(
                !pattern_matches_domain(pat, routed_apple),
                "Apple tunnel domain {routed_apple} matched fake-ip-filter {pat}"
            );
        }
        for pat in &skip_domains {
            assert!(
                !pattern_matches_domain(pat, routed_apple),
                "Apple tunnel domain {routed_apple} matched sniffer.skip-domain {pat}"
            );
        }
        for key in policy.keys() {
            assert!(
                !pattern_matches_domain(key, routed_apple),
                "Apple tunnel domain {routed_apple} matched direct nameserver-policy {key}"
            );
        }
        assert!(
            !has_direct_rule_for_domain(&rules, routed_apple),
            "Apple tunnel domain {routed_apple} matched DIRECT rule"
        );
    }

    // NEGATIVE security test: AI domains MUST NEVER leak into fake-ip-filter,
    // direct nameserver-policy, or DIRECT rules!
    for ai_domain in AI_SENSITIVE_DOMAINS {
        for pat in &fake_ip_filter {
            assert!(
                !pattern_matches_domain(pat, ai_domain),
                "SECURITY LEAK: AI domain {ai_domain} matched fake-ip-filter {pat}"
            );
        }
        for key in policy.keys() {
            assert!(
                !pattern_matches_domain(key, ai_domain),
                "SECURITY LEAK: AI domain {ai_domain} matched direct nameserver-policy {key}"
            );
        }
        assert!(
            !has_direct_rule_for_domain(&rules, ai_domain),
            "SECURITY LEAK: AI domain {ai_domain} matched DIRECT rule"
        );
    }

    // Ensure MATCH,ZASTAVA_PROXY stays last in FullVpnExceptRu
    assert_eq!(rules.last().copied(), Some("MATCH,ZASTAVA_PROXY"));
}

#[test]
fn compiled_mihomo_macos_sidecar_and_windows_wintun_satisfy_v501_contracts() {
    let mut nodes = parse_profile(REALITY_VLESS_URI)
        .expect("parse vision")
        .nodes;
    nodes.extend(parse_profile(IP_NODE_URI).expect("parse ip node").nodes);

    for tun_enabled in [false, true] {
        let opts = MihomoCompileOptions {
            mode: CoreTunnelMode::FullVpnExceptRu,
            tun_enabled,
            dns_port: (!tun_enabled).then_some(19053),
            primary_interface: Some("en0".to_string()),
            controller_secret: "test-secret".to_string(),
            ..MihomoCompileOptions::default()
        };
        let compiled = compile_mihomo(&nodes, &opts);
        assert_common_v501_invariants(&compiled.value, tun_enabled);
        let rules = rules_of(&compiled.value);
        let quic_pos = rules
            .iter()
            .position(|r| *r == "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT")
            .unwrap_or_else(|| {
                panic!("all Vision-without-udp443 nodes must fast-reject QUIC (tun_enabled={tun_enabled})")
            });
        let match_pos = rules
            .iter()
            .position(|r| *r == "MATCH,ZASTAVA_PROXY")
            .expect("MATCH,ZASTAVA_PROXY");
        assert_eq!(
            quic_pos + 1,
            match_pos,
            "QUIC REJECT must sit right before MATCH,ZASTAVA_PROXY (after all DIRECT rules)"
        );
    }
}

#[test]
fn smart_ai_tunnel_uses_ru_safe_default_dns_routes_ai_dns_to_doh_and_skips_quic_reject() {
    let mut nodes = parse_profile(REALITY_VLESS_URI)
        .expect("parse vision")
        .nodes;
    nodes.extend(parse_profile(IP_NODE_URI).expect("parse ip node").nodes);

    let opts = MihomoCompileOptions {
        mode: CoreTunnelMode::SmartAiTunnel,
        tun_enabled: false,
        dns_port: Some(19053),
        ..MihomoCompileOptions::default()
    };
    let compiled = compile_mihomo(&nodes, &opts);
    let dns = &compiled.value["dns"];
    let default_ns = str_list(&dns["nameserver"]);
    assert!(
        !default_ns[0].contains("1.1.1.1"),
        "SmartAiTunnel default nameserver must not lead with 1.1.1.1: {default_ns:?}"
    );
    assert_eq!(
        default_ns,
        vec![
            "https://77.88.8.8/dns-query",
            "77.88.8.8",
            "77.88.8.1",
            "https://8.8.8.8/dns-query",
        ]
    );

    let expected_primary =
        serde_json::json!(["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query",]);
    let policy = dns["nameserver-policy"]
        .as_object()
        .expect("nameserver-policy map");
    for ai_key in ["+.openai.com", "+.anthropic.com", "+.claude.ai"] {
        assert_eq!(
            policy.get(ai_key),
            Some(&expected_primary),
            "SmartAiTunnel must route {ai_key} DNS to PRIMARY_NAMESERVERS"
        );
    }

    let rules = rules_of(&compiled.value);
    assert!(
        !rules.contains(&"AND,((NETWORK,UDP),(DST-PORT,443)),REJECT"),
        "SmartAiTunnel must NOT emit QUIC REJECT"
    );
    assert_eq!(rules.last().copied(), Some("MATCH,DIRECT"));
}

#[test]
fn quic_fast_reject_depends_on_actual_udp443_capability() {
    let opts = MihomoCompileOptions {
        mode: CoreTunnelMode::FullVpnExceptRu,
        tun_enabled: false,
        ..MihomoCompileOptions::default()
    };

    // 1. Zastava HTTP/HTTPS entry forces udp=false and triggers QUIC REJECT
    for proto in [EntryProto::Http, EntryProto::Https] {
        let http_node = make_zastava_http_node(proto, "185.10.10.77", 8443);
        let compiled = compile_mihomo(&[http_node], &opts);
        assert_eq!(compiled.value["proxies"][0]["udp"], false);
        assert!(
            rules_of(&compiled.value).contains(&"AND,((NETWORK,UDP),(DST-PORT,443)),REJECT"),
            "HTTP/HTTPS node must reject QUIC UDP/443"
        );
    }

    // 2. Adding a Hysteria2 UDP-capable node disables QUIC fast-reject
    let mut mixed = parse_profile(REALITY_VLESS_URI).unwrap().nodes;
    mixed.extend(parse_profile(HYSTERIA2_UDP_URI).unwrap().nodes);
    let compiled_hy2 = compile_mihomo(&mixed, &opts);
    assert!(!rules_of(&compiled_hy2.value).contains(&"AND,((NETWORK,UDP),(DST-PORT,443)),REJECT"));

    // 3. VLESS Vision WITH -udp443 also disables QUIC fast-reject
    let vision_udp = parse_profile(VLESS_VISION_UDP443_URI).unwrap().nodes;
    let compiled_vudp = compile_mihomo(&vision_udp, &opts);
    assert!(!rules_of(&compiled_vudp.value).contains(&"AND,((NETWORK,UDP),(DST-PORT,443)),REJECT"));
}

#[test]
fn real_mihomo_binary_validates_both_macos_and_windows_configs() {
    let mihomo = Path::new("/Applications/Zastava.app/Contents/Resources/mihomo");
    if !mihomo.is_file() {
        eprintln!("skipping real mihomo -t validation: binary not present on host");
        return;
    }
    let dir = tempdir().expect("tempdir");
    let mut nodes = parse_profile(REALITY_VLESS_URI).unwrap().nodes;
    nodes.extend(parse_profile(IP_NODE_URI).unwrap().nodes);
    for (name, mode, tun_enabled, dns_port, primary_interface) in [
        (
            "macos-sidecar-full.yaml",
            CoreTunnelMode::FullVpnExceptRu,
            false,
            Some(19053),
            None,
        ),
        (
            "macos-sidecar-full-en0.yaml",
            CoreTunnelMode::FullVpnExceptRu,
            false,
            Some(19053),
            Some("en0"),
        ),
        (
            "macos-sidecar-smart.yaml",
            CoreTunnelMode::SmartAiTunnel,
            false,
            Some(19053),
            None,
        ),
        (
            "windows-wintun-full.yaml",
            CoreTunnelMode::FullVpnExceptRu,
            true,
            None,
            None,
        ),
        (
            "windows-wintun-smart.yaml",
            CoreTunnelMode::SmartAiTunnel,
            true,
            None,
            None,
        ),
    ] {
        let opts = MihomoCompileOptions {
            mode,
            tun_enabled,
            dns_port,
            primary_interface: primary_interface.map(str::to_string),
            controller_secret: "mihomo-test-secret".to_string(),
            ..MihomoCompileOptions::default()
        };
        let compiled = compile_mihomo(&nodes, &opts);
        let cfg_path = dir.path().join(name);
        std::fs::write(&cfg_path, &compiled.yaml).expect("write yaml");
        let output = Command::new(mihomo)
            .args([
                "-d",
                dir.path().to_str().unwrap(),
                "-t",
                "-f",
                cfg_path.to_str().unwrap(),
            ])
            .output()
            .expect("run mihomo -t");
        assert!(
            output.status.success(),
            "mihomo -t failed for {name}:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn exported_lifecycle_recovery_and_ne_route_contracts() {
    // Wake action & debounce
    assert_eq!(
        decide_wake_action(TunnelLifecycleState::Running),
        WakeAction::RebindOnly
    );
    assert_eq!(
        decide_wake_action(TunnelLifecycleState::Starting),
        WakeAction::RebindOnly
    );
    assert_eq!(
        decide_wake_action(TunnelLifecycleState::Stopped),
        WakeAction::RestartRequired
    );
    assert_eq!(
        decide_wake_action(TunnelLifecycleState::Error),
        WakeAction::RestartRequired
    );
    assert_eq!(
        decide_wake_action(TunnelLifecycleState::Quarantined),
        WakeAction::Noop
    );
    assert!(should_trigger_refresh(None, 100, 1500));
    assert!(!should_trigger_refresh(Some(1000), 2499, 1500));
    assert!(should_trigger_refresh(Some(1000), 2500, 1500));

    // Adapter filtering (WSL/Hyper-V/Docker/Wintun/Tailscale excluded)
    assert!(is_virtual_adapter_name(
        "vEthernet (WSL)",
        "Hyper-V Virtual Ethernet Adapter"
    ));
    assert!(is_virtual_adapter_name("Tailscale", "Tailscale Tunnel"));
    assert!(!is_physical_adapter_candidate(
        6,
        true,
        "vEthernet (WSL)",
        "Hyper-V",
        true
    ));
    assert!(is_physical_adapter_candidate(
        71,
        true,
        "Wi-Fi",
        "Intel(R) Wi-Fi 6E AX211",
        true
    ));
    assert!(has_route_inputs_changed(
        Some("en0"),
        &BTreeSet::new(),
        Some("en1"),
        &BTreeSet::new()
    ));

    // Stale DNS journal clean-vs-dirty detection + UAC prompt guard
    let snap = DnsJournalSnapshot {
        version: 1,
        tag: "wintun".to_string(),
        recorded_at_unix: 1,
        global_search_list: Some("corp.local".to_string()),
        interfaces: vec![InterfaceDnsSnapshot {
            interface_guid: "{ETH-1}".to_string(),
            friendly_name: "Ethernet".to_string(),
            ipv4_name_server: Some("192.168.1.1".to_string()),
            ipv6_name_server: None,
            ipv4_domain: None,
        }],
    };
    assert!(!journal_needs_rollback(
        &snap,
        &snap.interfaces,
        Some("corp.local")
    ));
    let mut dirty = snap.interfaces.clone();
    dirty[0].ipv4_name_server = Some("198.18.0.2".to_string());
    assert!(journal_needs_rollback(&snap, &dirty, Some("corp.local")));
    assert!(should_prompt_startup_dns_uac(false));
    assert!(!should_prompt_startup_dns_uac(true));

    // macOS NE excluded CIDRs include CGNAT, multicast, broadcast, resolved node IP (NOT 17.0.0.0/8)
    let cfg = TunnelConfig::default();
    let resolved: IpAddr = "198.51.100.55".parse().unwrap();
    let excl = build_ne_excluded_cidrs_with_resolved(&cfg, &[resolved]);
    for expected in [
        "100.64.0.0/10",
        "224.0.0.0/4",
        "255.255.255.255/32",
        "ff00::/8",
        "198.51.100.55/32",
    ] {
        assert!(
            excl.contains(&expected.to_string()),
            "missing NE excluded CIDR {expected}"
        );
    }
    assert!(
        !excl.contains(&"17.0.0.0/8".to_string()),
        "17.0.0.0/8 must NOT be excluded in NE excluded CIDRs"
    );

    // Failover healthcheck contract
    assert!(HEALTHCHECK_URLS.contains(&DEFAULT_HEALTHCHECK_URL));
    assert!(HEALTHCHECK_URLS.contains(&FALLBACK_HEALTHCHECK_URL));
    assert_eq!(PRO_FAILOVER_INTERVAL_SECS, 60);
}
