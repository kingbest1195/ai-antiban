use std::fs;
use std::sync::Arc;

use tempfile::tempdir;

use super::backend::{
    FailClosedSnapshot, TunnelBackend, TunnelConfig, TunnelError, TunnelLifecycleState,
};
use super::clash_api::ClashApiClient;
use super::failover::{
    FailoverTier, build_failover_chain, build_failover_proxy_group_json, classify_node_tier,
};
use super::fakes::{FakeTunnelBackend, FakeTunnelDnsJournal};
use super::integrity::{
    SidecarManifestEntry, normalize_sha256_hex, sha256_file_hex, verify_sidecar_integrity,
};
use super::parser::{ParsedProxyNode, ProxyProtocol, RealityOptions, SecurityKind, TransportKind};
use super::sidecar::{MihomoSidecarManager, platform_tun_capabilities};
use crate::core::pro_token::{ProAccessStatus, ProPlan};
use crate::state::FailoverPolicy;

#[test]
fn integrity_detects_missing_and_tampered_sidecar_and_wintun() {
    let dir = tempdir().unwrap();
    let bin = dir.path().join("mihomo");
    let wt = dir.path().join("wintun.dll");

    assert!(matches!(
        sha256_file_hex(&bin).unwrap_err(),
        TunnelError::SidecarQuarantined(_)
    ));

    fs::write(&bin, b"mihomo-test-payload").unwrap();
    fs::write(&wt, b"wintun-test-payload").unwrap();
    let bin_hash = sha256_file_hex(&bin).unwrap();
    let wt_hash = sha256_file_hex(&wt).unwrap();

    let report = verify_sidecar_integrity(&SidecarManifestEntry {
        binary_path: bin.clone(),
        expected_sha256: bin_hash.to_ascii_uppercase(),
        optional_wintun: Some((wt.clone(), wt_hash.clone())),
    })
    .unwrap();
    assert_eq!(report.binary_sha256, bin_hash);
    assert_eq!(report.wintun_sha256, Some(wt_hash));

    assert!(matches!(
        verify_sidecar_integrity(&SidecarManifestEntry {
            binary_path: bin,
            expected_sha256: "f".repeat(64),
            optional_wintun: None,
        })
        .unwrap_err(),
        TunnelError::IntegrityFailed(_)
    ));
    assert!(normalize_sha256_hex("not-hex").is_err());
}

#[test]
fn clash_api_accepts_only_loopback_ip_literals() {
    assert!(ClashApiClient::new("http://127.0.0.1:19090", "s").is_ok());
    assert!(ClashApiClient::new("http://[::1]:19090", "s").is_ok());
    assert!(ClashApiClient::new("http://0.0.0.0:19090", "s").is_err());
    assert!(ClashApiClient::new("http://192.168.0.1:19090", "s").is_err());
    assert!(ClashApiClient::new("http://localhost:19090", "s").is_err());
    assert!(ClashApiClient::new("https://127.0.0.1:19090", "s").is_err());
}

#[test]
fn failover_orders_reality_fragment_xhttp_for_pro_and_select_for_free() {
    let mut xhttp = ParsedProxyNode::new("xhttp", ProxyProtocol::Vless, "c.example.com", 443);
    xhttp.transport = TransportKind::Xhttp;
    let mut frag = ParsedProxyNode::new("frag", ProxyProtocol::Vless, "1.1.1.1", 443);
    frag.security = SecurityKind::Reality;
    frag.fragment = Some("10-20,10-30,tlshello".to_string());
    let mut reality = ParsedProxyNode::new("real", ProxyProtocol::Vless, "1.1.1.2", 443);
    reality.security = SecurityKind::Reality;
    reality.reality = Some(RealityOptions::default());

    assert_eq!(classify_node_tier(&reality), FailoverTier::RealityTcp);
    assert_eq!(classify_node_tier(&frag), FailoverTier::TlsFragment);
    assert_eq!(classify_node_tier(&xhttp), FailoverTier::Xhttp443);

    let nodes = vec![xhttp, frag, reality];
    let pro_plan = build_failover_chain(
        &nodes,
        ProAccessStatus::ProActive {
            plan: ProPlan::Pro,
            expires_at: u64::MAX,
        },
        FailoverPolicy::AutoFallback,
        false,
        None,
    );
    assert_eq!(pro_plan.ordered_proxy_names, vec!["real", "frag", "xhttp"]);
    let group_json = build_failover_proxy_group_json(&pro_plan);
    assert_eq!(group_json["type"], "fallback");

    let free_plan = build_failover_chain(
        &nodes,
        ProAccessStatus::Free,
        FailoverPolicy::AutoFallback,
        false,
        None,
    );
    assert!(!free_plan.enabled);
    assert_eq!(free_plan.group_type, "select");
}

#[tokio::test]
async fn signing_gate_and_fail_closed_guard_prevent_activation() {
    let caps = platform_tun_capabilities();
    assert!(!caps.supports_tun);
    assert!(caps.supports_mixed_port);

    let dir = tempdir().unwrap();
    let mgr = MihomoSidecarManager::new(dir.path().join("mihomo"), dir.path().to_path_buf());
    let err = mgr
        .start(&TunnelConfig {
            tun_enabled: true,
            ..TunnelConfig::default()
        })
        .await
        .unwrap_err();
    assert!(matches!(err, TunnelError::SigningGateBlocked(_)));

    let journal = Arc::new(FakeTunnelDnsJournal::new());
    let fake = FakeTunnelBackend::new().with_dns_journal(journal.clone());
    let fc_err = fake
        .start(&TunnelConfig {
            fail_closed_guard: FailClosedSnapshot {
                manual_killswitch: true,
                ip_change_cooldown_active: false,
                strict_pinning_blocked: false,
            },
            ..TunnelConfig::default()
        })
        .await
        .unwrap_err();
    assert!(matches!(fc_err, TunnelError::FailClosedActive(_)));
    fake.simulate_crash("test-crash").await.unwrap();
    assert_eq!(journal.rollback_count(), 1);
    assert_eq!(
        fake.status().await.unwrap().state,
        TunnelLifecycleState::Error
    );
}

#[test]
fn compile_mihomo_promotes_selected_and_provider_nodes_with_yaml_safe_quoting() {
    use super::compile_mihomo::{MihomoCompileOptions, compile_mihomo};
    use std::collections::BTreeMap;

    let emoji_node = "🇳🇱 NL \"Edge\" : #1\ninjected: true";
    let de_node = "🇩🇪 DE-Core";
    let fi_node = "🇫🇮 FI-Backup";
    let nodes = vec![
        ParsedProxyNode::new(de_node, ProxyProtocol::Vless, "185.10.10.1", 443),
        ParsedProxyNode::new(emoji_node, ProxyProtocol::Trojan, "185.10.10.2", 443),
        ParsedProxyNode::new(fi_node, ProxyProtocol::Vless, "185.10.10.3", 443),
    ];

    let mut provider_nodes = BTreeMap::new();
    provider_nodes.insert("anthropic".to_string(), emoji_node.to_string());
    provider_nodes.insert("gemini".to_string(), fi_node.to_string());

    let compiled = compile_mihomo(
        &nodes,
        &MihomoCompileOptions {
            selected_node: Some(fi_node.to_string()),
            provider_nodes,
            ..MihomoCompileOptions::default()
        },
    );

    let parsed: serde_yaml_ng::Value = serde_yaml_ng::from_str(&compiled.yaml)
        .expect("YAML 1.2 JSON parses safely via serde_yaml_ng");
    let groups = parsed["proxy-groups"].as_sequence().unwrap();
    let find_g = |name: &str| {
        groups
            .iter()
            .find(|g| g["name"].as_str() == Some(name))
            .unwrap()
    };

    // ZASTAVA_PROXY promotes selected_node to index 0
    let main_proxies: Vec<&str> = find_g("ZASTAVA_PROXY")["proxies"]
        .as_sequence()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert_eq!(main_proxies, vec![fi_node, de_node, emoji_node]);

    // Per-provider select groups place provider node first, then ZASTAVA_PROXY, then remaining nodes
    let anth_proxies: Vec<&str> = find_g("ZASTAVA_ANTHROPIC")["proxies"]
        .as_sequence()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert_eq!(find_g("ZASTAVA_ANTHROPIC")["type"].as_str(), Some("select"));
    assert_eq!(anth_proxies[0], emoji_node);
    assert_eq!(anth_proxies[1], "ZASTAVA_PROXY");

    let gem_proxies: Vec<&str> = find_g("ZASTAVA_GEMINI")["proxies"]
        .as_sequence()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert_eq!(gem_proxies[0], fi_node);
    assert_eq!(gem_proxies[1], "ZASTAVA_PROXY");

    let oai_proxies: Vec<&str> = find_g("ZASTAVA_OPENAI")["proxies"]
        .as_sequence()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert_eq!(oai_proxies[0], "ZASTAVA_PROXY");

    // Canonical provider_matrix.json domains precede catch-all / MATCH rules
    let rules: Vec<&str> = parsed["rules"]
        .as_sequence()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    let match_pos = rules.iter().position(|r| r.starts_with("MATCH,")).unwrap();
    for expected in [
        "DOMAIN-SUFFIX,claude.ai,ZASTAVA_ANTHROPIC",
        "DOMAIN-SUFFIX,chatgpt.com,ZASTAVA_OPENAI",
        "DOMAIN-SUFFIX,generativelanguage.googleapis.com,ZASTAVA_GEMINI",
        "DOMAIN-SUFFIX,cloudcode-pa.googleapis.com,ZASTAVA_ANTIGRAVITY",
    ] {
        let pos = rules
            .iter()
            .position(|r| *r == expected)
            .unwrap_or_else(|| panic!("missing rule {expected}"));
        assert!(pos < match_pos, "{expected} must precede MATCH");
    }
}

#[tokio::test]
async fn clash_api_test_proxy_delay_encodes_emojis_and_spaces() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen_target = Arc::new(std::sync::Mutex::new(String::new()));
    let seen_c = Arc::clone(&seen_target);

    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let target = req
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("")
                .to_string();
            *seen_c.lock().unwrap() = target;
            let body = r#"{"delay":87}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    });

    let client = ClashApiClient::from_loopback_port(addr.port(), "delay-sec").unwrap();
    let ms = client
        .test_proxy_delay("🇳🇱 NL Node #1", 2500)
        .await
        .unwrap();
    assert_eq!(ms, 87);
    let target = seen_target.lock().unwrap().clone();
    assert!(target.starts_with("/proxies/"));
    assert!(target.contains("%20"));
    assert!(target.contains("%231"));
    assert!(target.contains("/delay?"));
    assert!(target.contains("timeout=2500"));
    assert!(target.contains("gstatic.com"));
}

#[tokio::test]
async fn compile_mihomo_direct_provider_routing_and_tunnel_config_forwarding() {
    use super::compile_mihomo::{MihomoCompileOptions, compile_mihomo};
    use super::failover::prepare_sidecar_setup_with_tun;
    use crate::routing::DIRECT_ROUTE_ID;
    use std::collections::{BTreeMap, HashMap, HashSet};

    let nodes = vec![
        ParsedProxyNode::new("🇳🇱 NL-1", ProxyProtocol::Vless, "185.10.10.1", 443),
        ParsedProxyNode::new("🇩🇪 DE-2", ProxyProtocol::Trojan, "185.10.10.2", 443),
    ];

    let compiled = compile_mihomo(
        &nodes,
        &MihomoCompileOptions {
            provider_routes: HashMap::from([(
                "anthropic".to_string(),
                DIRECT_ROUTE_ID.to_string(),
            )]),
            disabled_providers: HashSet::from(["gemini".to_string()]),
            ..MihomoCompileOptions::default()
        },
    );
    let groups = compiled.value["proxy-groups"].as_array().unwrap();
    let group_members = |val: &serde_json::Value, name: &str| -> Vec<String> {
        val["proxy-groups"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["name"].as_str() == Some(name))
            .unwrap()["proxies"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str().map(ToString::to_string))
            .collect()
    };
    assert_eq!(groups[0]["name"].as_str(), Some("ZASTAVA_PROXY"));

    let anth = group_members(&compiled.value, "ZASTAVA_ANTHROPIC");
    assert_eq!(anth[0], "DIRECT");
    assert!(anth.contains(&"ZASTAVA_PROXY".to_string()));
    assert!(anth.contains(&"🇳🇱 NL-1".to_string()));

    let gem = group_members(&compiled.value, "ZASTAVA_GEMINI");
    assert_eq!(gem[0], "DIRECT");
    assert!(gem.contains(&"ZASTAVA_PROXY".to_string()));

    let oai = group_members(&compiled.value, "ZASTAVA_OPENAI");
    assert_eq!(oai[0], "ZASTAVA_PROXY");
    assert_eq!(oai.last().map(String::as_str), Some("DIRECT"));

    let cfg = TunnelConfig {
        nodes,
        provider_routes: BTreeMap::from([("anthropic".to_string(), DIRECT_ROUTE_ID.to_string())]),
        disabled_providers: vec!["gemini".to_string()],
        ..TunnelConfig::default()
    };
    let setup = prepare_sidecar_setup_with_tun(&cfg, false).await.unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&setup.yaml).unwrap();
    assert_eq!(group_members(&parsed, "ZASTAVA_ANTHROPIC")[0], "DIRECT");
    assert_eq!(group_members(&parsed, "ZASTAVA_GEMINI")[0], "DIRECT");
    assert_eq!(
        group_members(&parsed, "ZASTAVA_OPENAI")
            .last()
            .map(String::as_str),
        Some("DIRECT")
    );
}

#[test]
fn strict_pinning_rejects_none_exit_ip_and_compiler_emits_reject_kyc_bypass_and_strict_route() {
    use super::compile_mihomo::{MihomoCompileOptions, compile_mihomo};
    use super::failover::build_failover_chain_with_exits;
    use std::collections::BTreeMap;

    let mut n_match = ParsedProxyNode::new("Match", ProxyProtocol::Vless, "185.10.10.1", 443);
    n_match.exit_ip = Some("198.51.100.10".to_string());
    let n_none = ParsedProxyNode::new("Unverified", ProxyProtocol::Trojan, "185.10.10.2", 443);
    let mut n_other = ParsedProxyNode::new("Other", ProxyProtocol::Trojan, "185.10.10.3", 443);
    n_other.exit_ip = Some("203.0.113.5".to_string());

    let plan = build_failover_chain_with_exits(
        &[n_match.clone(), n_none, n_other],
        &BTreeMap::new(),
        ProAccessStatus::ProActive {
            plan: ProPlan::Pro,
            expires_at: u64::MAX,
        },
        FailoverPolicy::AutoFallback,
        true,
        Some("198.51.100.10"),
    );
    assert!(!plan.strict_pinning_blocked);
    assert_eq!(plan.ordered_proxy_names, vec!["Match".to_string()]);

    let default_opts = MihomoCompileOptions::default();
    assert_eq!(default_opts.failover_policy, FailoverPolicy::Manual);
    assert!(default_opts.claude_silence_enabled);

    let compiled = compile_mihomo(
        &[n_match],
        &MihomoCompileOptions {
            mode: crate::state::CoreTunnelMode::FullVpnExceptRu,
            tun_enabled: true,
            bypass_ips: vec![
                "185.10.10.77".to_string(),
                "127.0.0.1".to_string(),
                "10.0.0.5".to_string(),
            ],
            ..Default::default()
        },
    );
    assert_eq!(compiled.value["proxy-groups"][0]["type"], "select");
    assert_eq!(compiled.value["tun"]["strict-route"], true);
    assert_eq!(compiled.value["tun"]["mtu"], 1400);
    assert_eq!(compiled.value["tun"]["endpoint-independent-nat"], true);

    let rules: Vec<&str> = compiled.value["rules"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    let match_pos = rules
        .iter()
        .position(|r| *r == "MATCH,ZASTAVA_PROXY")
        .unwrap();
    let bypass_pos = rules
        .iter()
        .position(|r| *r == "IP-CIDR,185.10.10.77/32,DIRECT,no-resolve")
        .expect("public bypass_ip emitted");
    assert!(bypass_pos < match_pos);
    assert!(!rules.iter().any(|r| r.contains("10.0.0.5/32")));

    for reject_host in [
        "ingest.sentry.io",
        "browser-intake-datadoghq.com",
        "api.segment.io",
        "api.honeycomb.io",
    ] {
        let rule = format!("DOMAIN-SUFFIX,{reject_host},REJECT");
        let pos = rules
            .iter()
            .position(|r| *r == rule)
            .unwrap_or_else(|| panic!("missing REJECT rule {rule}"));
        assert!(pos < match_pos);
    }
    assert!(!rules.contains(&"DOMAIN-SUFFIX,api.anthropic.com,REJECT"));
    assert!(!rules.contains(&"DOMAIN-SUFFIX,sentry.io,REJECT"));
    assert!(!rules.contains(&"DOMAIN-SUFFIX,api.sentry.io,REJECT"));
    assert!(rules.contains(&"DOMAIN-SUFFIX,stripe.com,ZASTAVA_PROXY"));
    assert!(rules.contains(&"DOMAIN-SUFFIX,withpersona.com,ZASTAVA_PROXY"));
    assert!(
        rules
            .iter()
            .any(|r| r.contains("-aiplatform") && r.ends_with(",ZASTAVA_GEMINI"))
    );
    assert!(
        rules
            .iter()
            .any(|r| r.contains("cloudcode-pa") && r.ends_with(",ZASTAVA_ANTIGRAVITY"))
    );

    let no_silence = compile_mihomo(
        &[],
        &MihomoCompileOptions {
            claude_silence_enabled: false,
            ..Default::default()
        },
    );
    let no_silence_rules: Vec<&str> = no_silence.value["rules"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(!no_silence_rules.iter().any(|r| r.ends_with(",REJECT")));
}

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
    assert_eq!(v["tcp-concurrent"], true);
    assert_eq!(v["keep-alive-interval"], 15);
    assert_eq!(v["unified-delay"], true);
    assert_eq!(v["find-process-mode"], "strict");
    assert_eq!(v["profile"]["store-selected"], false);
    assert_eq!(v["profile"]["store-fake-ip"], true);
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
        serde_json::json!(["77.88.8.8", "1.1.1.1", "8.8.8.8"])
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
