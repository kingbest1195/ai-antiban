use super::parser::{ParsedProxyNode, ProxyProtocol};

#[test]
fn compile_mihomo_h1_unified_config_dns_sniffer_os_bypass_and_udp443_fallback() {
    use super::compile_mihomo::{MihomoCompileOptions, compile_mihomo};
    use super::os_bypass_presets::OS_DIRECT_CIDRS;
    use crate::routing::{Entry, EntryProto, Route};

    let mut vless_vision =
        ParsedProxyNode::new("Vision", ProxyProtocol::Vless, "node.example.com", 443);
    vless_vision.flow = Some("xtls-rprx-vision".to_string());
    let mut http_node = ParsedProxyNode::new("HttpZ", ProxyProtocol::Zastava, "185.10.10.50", 8080);
    http_node.udp = true; // must be forced false in proxy object
    http_node.zastava_route = Some(Route {
        id: "r1".into(),
        label: "HTTP Route".into(),
        country: Some("NL".into()),
        exit_ip: None,
        expires_at: None,
        tier: None,
        quota_gb: None,
        issued_at: None,
        sub_url: None,
        grace_extended: false,
        entries: vec![Entry {
            proto: EntryProto::Http,
            host: "185.10.10.50".into(),
            port: 8080,
            username: None,
            password: None,
            sni: None,
        }],
        raw_key: "zastava://test".into(),
        enabled: true,
        added_at: 0,
    });

    // Sidecar mode (tun_enabled = false): still bypasses node IP/domain and emits H1 blocks
    let compiled = compile_mihomo(
        &[vless_vision.clone(), http_node.clone()],
        &MihomoCompileOptions {
            mode: crate::state::CoreTunnelMode::FullVpnExceptRu,
            tun_enabled: false,
            ..Default::default()
        },
    );
    let v = &compiled.value;
    assert_eq!(v["ipv6"], false);
    assert_eq!(v["tcp-concurrent"], true);
    assert_eq!(v["keep-alive-interval"], 15);
    assert_eq!(v["unified-delay"], true);
    assert_eq!(
        v["find-process-mode"],
        if cfg!(target_os = "macos") {
            "off"
        } else {
            "strict"
        }
    );
    assert_eq!(v["profile"]["store-selected"], false);
    assert_eq!(v["profile"]["store-fake-ip"], false);
    assert_eq!(v["sniffer"]["enable"], true);
    assert_eq!(v["sniffer"]["override-destination"], false);
    assert_eq!(v["sniffer"]["sniff"]["HTTP"]["override-destination"], false);
    let skip_domains: Vec<&str> = v["sniffer"]["skip-domain"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|x| x.as_str())
        .collect();
    assert!(skip_domains.contains(&"+.push.apple.com"));
    assert!(!skip_domains.contains(&"+.apple.com"));
    assert_eq!(v["proxies"][1]["type"], "http");
    assert_eq!(v["proxies"][1]["udp"], false);
    assert_eq!(v["dns"]["respect-rules"], true);
    assert_eq!(
        v["dns"]["default-nameserver"],
        serde_json::json!(["77.88.8.8", "8.8.8.8"])
    );
    assert_eq!(
        v["dns"]["direct-nameserver"],
        serde_json::json!(["https://common.dot.dns.yandex.net/dns-query", "77.88.8.8"])
    );
    let ns_policy = v["dns"]["nameserver-policy"].as_object().unwrap();
    for key in [
        "+.vk.com",
        "+.userapi.com",
        "+.yandex.net",
        "+.yastatic.net",
        "push.apple.com",
        "swcdn.apple.com",
        "ocsp.apple.com",
        "dns.msftncsi.com",
        "connectivitycheck.gstatic.com",
    ] {
        assert!(
            ns_policy.contains_key(key),
            "missing nameserver-policy key {key}"
        );
    }
    assert!(!ns_policy.contains_key("+.apple.com"));
    let filter: Vec<&str> = v["dns"]["fake-ip-filter"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|x| x.as_str())
        .collect();
    for pat in [
        "localhost",
        "+.localhost",
        "swcdn.apple.com",
        "ocsp.apple.com",
        "push.apple.com",
        "www.msftconnecttest.com",
        "*.arpa",
        "*.home.arpa",
        "*.mshome.net",
        "host.docker.internal",
        "+.stun.*.*",
        "+.stun.*.*.*",
    ] {
        assert!(filter.contains(&pat), "missing fake-ip-filter entry {pat}");
    }
    assert!(!filter.contains(&"+.apple.com"));
    for routed_apple in [
        "developer.apple.com",
        "appstoreconnect.apple.com",
        "appleid.apple.com",
        "devimages-cdn.apple.com",
    ] {
        assert!(
            !ns_policy.contains_key(routed_apple)
                && !ns_policy.contains_key(&format!("+.{routed_apple}")),
            "Apple tunnel domain leaked into nameserver-policy: {routed_apple}"
        );
        assert!(
            !filter.iter().any(|f| {
                let p = f.trim_start_matches("+.");
                routed_apple == p || routed_apple.ends_with(&format!(".{p}"))
            }),
            "Apple tunnel domain leaked into fake-ip-filter: {routed_apple}"
        );
    }
    for ai in [
        "openai.com",
        "api.openai.com",
        "anthropic.com",
        "api.anthropic.com",
        "claude.ai",
        "generativelanguage.googleapis.com",
        "gstatic.com",
    ] {
        assert!(
            !filter.iter().any(|f| f.trim_start_matches("+.") == ai),
            "AI domain leaked into fake-ip-filter: {ai}"
        );
    }

    let rules: Vec<&str> = v["rules"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|x| x.as_str())
        .collect();
    let match_pos = rules
        .iter()
        .position(|r| *r == "MATCH,ZASTAVA_PROXY")
        .unwrap();
    for expected in [
        "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
        "IP-CIDR,224.0.0.0/4,DIRECT,no-resolve",
        "IP-CIDR,255.255.255.255/32,DIRECT,no-resolve",
        "IP-CIDR6,ff00::/8,DIRECT,no-resolve",
        "IP-CIDR,185.10.10.50/32,DIRECT,no-resolve",
        "DOMAIN,node.example.com,DIRECT",
        "DST-PORT,123,DIRECT",
        "DOMAIN,push.apple.com,DIRECT",
        "DOMAIN,swcdn.apple.com,DIRECT",
        "DOMAIN,swdownload.apple.com,DIRECT",
        "DOMAIN,swquery.apple.com,DIRECT",
        "DOMAIN,swdist.apple.com,DIRECT",
        "DOMAIN,mesu.apple.com,DIRECT",
        "DOMAIN,osxapps.itunes.apple.com,DIRECT",
        "DOMAIN,ocsp.apple.com,DIRECT",
        "DOMAIN,ocsp2.apple.com,DIRECT",
        "DOMAIN,valid.apple.com,DIRECT",
        "DOMAIN,time.apple.com,DIRECT",
        "DOMAIN,time-ios.apple.com,DIRECT",
        "DOMAIN,captive.apple.com,DIRECT",
        "DOMAIN-SUFFIX,mzstatic.com,DIRECT",
        "DOMAIN-SUFFIX,icloud.com,DIRECT",
        "DOMAIN,www.msftconnecttest.com,DIRECT",
        "DOMAIN,dns.msftncsi.com,DIRECT",
        "DOMAIN,connectivitycheck.gstatic.com,DIRECT",
        "DOMAIN-SUFFIX,pool.ntp.org,DIRECT",
        "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT",
    ] {
        let pos = rules
            .iter()
            .position(|r| *r == expected)
            .unwrap_or_else(|| panic!("missing rule {expected}"));
        assert!(pos < match_pos, "{expected} must precede MATCH");
    }
    assert!(!rules.contains(&"IP-CIDR,17.0.0.0/8,DIRECT,no-resolve"));
    assert!(!rules.contains(&"DOMAIN-SUFFIX,apple.com,DIRECT"));
    for routed_apple in [
        "developer.apple.com",
        "appstoreconnect.apple.com",
        "appleid.apple.com",
        "devimages-cdn.apple.com",
    ] {
        assert!(!rules.contains(&format!("DOMAIN-SUFFIX,{routed_apple},DIRECT").as_str()));
        assert!(!rules.contains(&format!("DOMAIN,{routed_apple},DIRECT").as_str()));
    }
    for ai in [
        "api.openai.com",
        "api.anthropic.com",
        "claude.ai",
        "generativelanguage.googleapis.com",
        "gstatic.com",
    ] {
        assert!(!rules.contains(&format!("DOMAIN-SUFFIX,{ai},DIRECT").as_str()));
        assert!(!rules.contains(&format!("DOMAIN,{ai},DIRECT").as_str()));
    }

    // Adding a UDP-443 capable node disables the global UDP/443 REJECT rule
    let mut vless_udp443 =
        ParsedProxyNode::new("Vision443", ProxyProtocol::Vless, "u.example.com", 443);
    vless_udp443.flow = Some("xtls-rprx-vision-udp443".to_string());
    let mixed = compile_mihomo(
        &[vless_vision, http_node, vless_udp443],
        &MihomoCompileOptions {
            tun_enabled: true,
            ..Default::default()
        },
    );
    let mixed_rules: Vec<&str> = mixed.value["rules"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|x| x.as_str())
        .collect();
    assert!(
        !mixed_rules.contains(&"AND,((NETWORK,UDP),(DST-PORT,443)),REJECT"),
        "SmartAiTunnel must not emit QUIC REJECT"
    );
    let excludes: Vec<&str> = mixed.value["tun"]["route-exclude-address"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|x| x.as_str())
        .collect();
    for cidr in OS_DIRECT_CIDRS {
        assert!(excludes.contains(cidr), "missing TUN exclude {cidr}");
    }
    assert!(!excludes.contains(&"17.0.0.0/8"));
}

#[test]
fn smart_ai_tunnel_routes_probe_endpoints_via_proxy_before_match_without_dns_hijack() {
    use super::compile_mihomo::{MihomoCompileOptions, compile_mihomo};

    let node = ParsedProxyNode::new("NL-1", ProxyProtocol::Vless, "185.10.10.1", 443);
    let compiled = compile_mihomo(
        &[node],
        &MihomoCompileOptions {
            mode: crate::state::CoreTunnelMode::SmartAiTunnel,
            tun_enabled: true,
            ..Default::default()
        },
    );
    let rules: Vec<&str> = compiled.value["rules"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|x| x.as_str())
        .collect();
    let match_idx = rules
        .iter()
        .position(|r| *r == "MATCH,DIRECT")
        .expect("SmartAiTunnel must end with MATCH,DIRECT");
    let expected_probes = [
        "DOMAIN,api.ipify.org,ZASTAVA_PROXY",
        "DOMAIN,ipwho.is,ZASTAVA_PROXY",
        "DOMAIN,ipinfo.io,ZASTAVA_PROXY",
        "DOMAIN,freeipapi.com,ZASTAVA_PROXY",
        "DOMAIN,cloudflare.com,ZASTAVA_PROXY",
        "DOMAIN,www.cloudflare.com,ZASTAVA_PROXY",
        "AND,((IP-CIDR,1.1.1.1/32,no-resolve),(DST-PORT,443)),ZASTAVA_PROXY",
    ];
    for rule in expected_probes {
        let idx = rules
            .iter()
            .position(|r| *r == rule)
            .unwrap_or_else(|| panic!("missing probe rule: {rule}"));
        assert!(
            idx < match_idx,
            "probe rule {rule} (idx={idx}) must appear before MATCH,DIRECT (idx={match_idx})"
        );
    }
    assert!(
        !rules.iter().any(|r| {
            r.starts_with("IP-CIDR,1.1.1.1/32,ZASTAVA_PROXY")
                || (r.contains("1.1.1.1") && r.contains("53"))
        }),
        "UDP/53 DNS traffic to 1.1.1.1 must not be intercepted by probe rules"
    );
}

#[test]
fn proxy_server_domains_in_fake_ip_filter_and_dns_bootstrap_avoids_1111_collision() {
    use super::compile_mihomo::{MihomoCompileOptions, compile_mihomo};
    use super::os_bypass_presets::PROXY_SERVER_NAMESERVERS;

    assert_eq!(
        PROXY_SERVER_NAMESERVERS,
        &[
            "77.88.8.8",
            "https://common.dot.dns.yandex.net/dns-query",
            "8.8.8.8",
            "https://dns.google/dns-query",
        ]
    );
    assert!(
        PROXY_SERVER_NAMESERVERS
            .iter()
            .all(|s| !s.contains("1.1.1.1")),
        "PROXY_SERVER_NAMESERVERS must not collide with ZASTAVA_PROBE_RULES 1.1.1.1/32:443"
    );

    let dom_node = ParsedProxyNode::new(
        "Panel",
        ProxyProtocol::Vless,
        "russia-panel.nomadnocode.com",
        443,
    );
    let ip_node = ParsedProxyNode::new("IpLit", ProxyProtocol::Vless, "185.10.10.1", 443);
    let compiled = compile_mihomo(
        &[dom_node, ip_node],
        &MihomoCompileOptions {
            mode: crate::state::CoreTunnelMode::FullVpnExceptRu,
            primary_interface: Some("en0".to_string()),
            ..Default::default()
        },
    );
    let filter: Vec<&str> = compiled.value["dns"]["fake-ip-filter"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|x| x.as_str())
        .collect();
    assert!(
        filter.contains(&"russia-panel.nomadnocode.com"),
        "active node domain must be in fake-ip-filter: {filter:?}"
    );
    assert!(
        !filter.contains(&"185.10.10.1"),
        "IP literals must not be added to fake-ip-filter"
    );

    #[cfg(target_os = "macos")]
    {
        for field in [
            "default-nameserver",
            "proxy-server-nameserver",
            "direct-nameserver",
        ] {
            let arr: Vec<&str> = compiled.value["dns"][field]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|x| x.as_str())
                .collect();
            assert!(!arr.is_empty());
            assert!(
                arr.iter().all(|s| s.ends_with("#en0")),
                "expected {field} entries bound to #en0 on macOS FullVpnExceptRu: {arr:?}"
            );
        }
        let main_ns: Vec<&str> = compiled.value["dns"]["nameserver"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|x| x.as_str())
            .collect();
        assert!(
            main_ns.iter().all(|s| !s.contains('#')),
            "main nameserver must NOT be bound to #en0: {main_ns:?}"
        );
    }
}

#[test]
fn wintun_log_capture_truncation_tail_and_cache_db_cleanup() {
    use super::wintun_helper_ops::{
        mihomo_wintun_log_path, open_mihomo_log_stdio, read_mihomo_wintun_log_tail_in,
        remove_cache_db_best_effort,
    };

    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("cache.db");
    std::fs::write(&cache, b"stale-fake-ip").unwrap();
    remove_cache_db_best_effort(dir.path());
    assert!(!cache.exists());

    let log_path = mihomo_wintun_log_path(dir.path());
    std::fs::write(&log_path, b"old launch log line\n").unwrap();
    assert!(
        open_mihomo_log_stdio(dir.path())
            .0
            .eq_debug_or_exists(&log_path)
    );
    assert_eq!(std::fs::read(&log_path).unwrap().len(), 0);
    assert_eq!(read_mihomo_wintun_log_tail_in(dir.path(), 64), None);

    std::fs::write(&log_path, b"0123456789abcdef").unwrap();
    assert_eq!(
        read_mihomo_wintun_log_tail_in(dir.path(), 6).as_deref(),
        Some("abcdef")
    );
    assert_eq!(
        read_mihomo_wintun_log_tail_in(dir.path(), 100).as_deref(),
        Some("0123456789abcdef")
    );
    assert_eq!(read_mihomo_wintun_log_tail_in(dir.path(), 0), None);
}

trait StdioCheckExt {
    fn eq_debug_or_exists(self, path: &std::path::Path) -> bool;
}
impl StdioCheckExt for std::process::Stdio {
    fn eq_debug_or_exists(self, path: &std::path::Path) -> bool {
        drop(self);
        path.is_file()
    }
}
