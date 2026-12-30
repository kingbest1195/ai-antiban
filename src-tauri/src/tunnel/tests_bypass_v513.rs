use super::parser::{ParsedProxyNode, ProxyProtocol};

#[test]
fn windows_and_macos_compile_for_os_tun_dns_process_mode_and_custom_direct_fake_ip_filter() {
    use super::compile_mihomo::{MihomoCompileOptions, compile_mihomo_for_os};
    use crate::state::{
        CoreTunnelMode, CustomRoutingRule, RoutingRuleAction, RoutingRuleType, TunnelRoutingConfig,
    };

    let node = ParsedProxyNode::new("NL", ProxyProtocol::Vless, "edge.example.com", 443);
    let custom_rules = vec![
        CustomRoutingRule {
            id: "d1".into(),
            rule_type: RoutingRuleType::Domain,
            pattern: "Exact.Direct.Example".into(),
            action: RoutingRuleAction::Direct,
            enabled: true,
            remark: None,
        },
        CustomRoutingRule {
            id: "d2".into(),
            rule_type: RoutingRuleType::DomainSuffix,
            pattern: "suffix.direct.example".into(),
            action: RoutingRuleAction::Direct,
            enabled: true,
            remark: None,
        },
        CustomRoutingRule {
            id: "d_disabled".into(),
            rule_type: RoutingRuleType::Domain,
            pattern: "disabled.example".into(),
            action: RoutingRuleAction::Direct,
            enabled: false,
            remark: None,
        },
        CustomRoutingRule {
            id: "d_proxy".into(),
            rule_type: RoutingRuleType::Domain,
            pattern: "proxied.example".into(),
            action: RoutingRuleAction::Proxy,
            enabled: true,
            remark: None,
        },
        CustomRoutingRule {
            id: "d_ip".into(),
            rule_type: RoutingRuleType::Domain,
            pattern: "1.2.3.4".into(),
            action: RoutingRuleAction::Direct,
            enabled: true,
            remark: None,
        },
        CustomRoutingRule {
            id: "d_regex".into(),
            rule_type: RoutingRuleType::DomainRegex,
            pattern: r"^foo.*\.example$".into(),
            action: RoutingRuleAction::Direct,
            enabled: true,
            remark: None,
        },
        CustomRoutingRule {
            id: "d_wild".into(),
            rule_type: RoutingRuleType::Domain,
            pattern: "*.wild.example".into(),
            action: RoutingRuleAction::Direct,
            enabled: true,
            remark: None,
        },
    ];
    let routing_rules = TunnelRoutingConfig {
        custom_rules,
        ..Default::default()
    };

    // Windows FullVpnExceptRu WITH primary_interface = Some("Ethernet")
    let win_iface = compile_mihomo_for_os(
        std::slice::from_ref(&node),
        &MihomoCompileOptions {
            mode: CoreTunnelMode::FullVpnExceptRu,
            tun_enabled: true,
            primary_interface: Some("Ethernet".into()),
            routing_rules: routing_rules.clone(),
            ..Default::default()
        },
        false,
        true,
    );
    assert_eq!(win_iface.value["ipv6"], false);
    assert_eq!(win_iface.value["profile"]["store-fake-ip"], false);
    assert_eq!(win_iface.value["find-process-mode"], "strict");
    assert_eq!(win_iface.value["interface-name"], "Ethernet");
    assert_eq!(win_iface.value["tun"]["strict-route"], false);
    assert_eq!(win_iface.value["tun"]["auto-detect-interface"], false);
    assert_eq!(win_iface.value["tun"]["auto-route"], true);
    for field in [
        "default-nameserver",
        "proxy-server-nameserver",
        "direct-nameserver",
    ] {
        let arr: Vec<&str> = win_iface.value["dns"][field]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|x| x.as_str())
            .collect();
        assert!(
            !arr.is_empty() && arr.iter().all(|s| s.ends_with("#Ethernet")),
            "Windows {field} must bind to #Ethernet: {arr:?}"
        );
    }
    let main_ns: Vec<&str> = win_iface.value["dns"]["nameserver"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|x| x.as_str())
        .collect();
    assert!(main_ns.iter().all(|s| !s.contains('#')));

    let win_rules: Vec<&str> = win_iface.value["rules"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|x| x.as_str())
        .collect();
    assert!(win_rules.iter().any(|r| r.contains("WindowsApps")));
    assert!(win_rules.iter().any(|r| r.contains("Claude.exe")));

    let filter: Vec<&str> = win_iface.value["dns"]["fake-ip-filter"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|x| x.as_str())
        .collect();
    assert!(filter.contains(&"exact.direct.example"));
    assert!(filter.contains(&"+.suffix.direct.example"));
    for excluded in [
        "disabled.example",
        "proxied.example",
        "1.2.3.4",
        "*.wild.example",
        "+.*.wild.example",
    ] {
        assert!(
            !filter.contains(&excluded),
            "unexpected fake-ip-filter entry: {excluded}"
        );
    }

    // Windows FullVpnExceptRu WITH primary_interface = None
    let win_none = compile_mihomo_for_os(
        std::slice::from_ref(&node),
        &MihomoCompileOptions {
            mode: CoreTunnelMode::FullVpnExceptRu,
            tun_enabled: true,
            primary_interface: None,
            ..Default::default()
        },
        false,
        true,
    );
    assert!(win_none.value.get("interface-name").is_none());
    assert_eq!(win_none.value["tun"]["strict-route"], false);
    assert_eq!(win_none.value["tun"]["auto-detect-interface"], true);
    assert!(
        win_none.value["dns"]["default-nameserver"]
            .as_array()
            .unwrap()
            .iter()
            .all(|v| !v.as_str().unwrap().contains('#'))
    );

    // Unsafe interface name characters skip `#<iface>` binding
    for bad_iface in ["Eth#1", "Eth&1", "Eth=1"] {
        let compiled = compile_mihomo_for_os(
            std::slice::from_ref(&node),
            &MihomoCompileOptions {
                mode: CoreTunnelMode::FullVpnExceptRu,
                tun_enabled: true,
                primary_interface: Some(bad_iface.into()),
                ..Default::default()
            },
            false,
            true,
        );
        assert!(
            compiled.value["dns"]["default-nameserver"]
                .as_array()
                .unwrap()
                .iter()
                .all(|v| !v.as_str().unwrap().contains('#')),
            "bad iface {bad_iface} must not be appended with # suffix"
        );
    }

    // macOS NE FullVpnExceptRu (tun_enabled = false) vs SmartAiTunnel vs TUN enabled
    let mac_ne = compile_mihomo_for_os(
        std::slice::from_ref(&node),
        &MihomoCompileOptions {
            mode: CoreTunnelMode::FullVpnExceptRu,
            tun_enabled: false,
            primary_interface: Some("en0".into()),
            ..Default::default()
        },
        true,
        false,
    );
    assert_eq!(mac_ne.value["find-process-mode"], "off");
    assert_eq!(mac_ne.value["ipv6"], false);
    let mac_rules: Vec<&str> = mac_ne.value["rules"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|x| x.as_str())
        .collect();
    assert!(!mac_rules.iter().any(|r| r.contains("WindowsApps")));
    assert!(!mac_rules.iter().any(|r| r.contains(".exe")));
    assert!(mac_rules.contains(&"PROCESS-NAME,Claude,ZASTAVA_ANTHROPIC"));

    let mac_smart = compile_mihomo_for_os(
        std::slice::from_ref(&node),
        &MihomoCompileOptions {
            mode: CoreTunnelMode::SmartAiTunnel,
            tun_enabled: false,
            ..Default::default()
        },
        true,
        false,
    );
    assert_eq!(mac_smart.value["find-process-mode"], "strict");

    let mac_tun = compile_mihomo_for_os(
        &[node],
        &MihomoCompileOptions {
            mode: CoreTunnelMode::FullVpnExceptRu,
            tun_enabled: true,
            ..Default::default()
        },
        true,
        false,
    );
    assert_eq!(mac_tun.value["find-process-mode"], "strict");
    assert_eq!(mac_tun.value["tun"]["strict-route"], true);
    assert_eq!(mac_tun.value["tun"]["auto-detect-interface"], true);
}

#[test]
fn custom_direct_fake_ip_filter_excludes_bare_tlds_and_ai_matrix_domains() {
    use super::compile_mihomo::{MihomoCompileOptions, compile_mihomo_for_os};
    use crate::state::{
        CoreTunnelMode, CustomRoutingRule, RoutingRuleAction, RoutingRuleType, TunnelRoutingConfig,
    };

    let rule = |id: &str, rule_type: RoutingRuleType, pattern: &str| CustomRoutingRule {
        id: id.into(),
        rule_type,
        pattern: pattern.into(),
        action: RoutingRuleAction::Direct,
        enabled: true,
        remark: None,
    };
    let opts = MihomoCompileOptions {
        mode: CoreTunnelMode::FullVpnExceptRu,
        tun_enabled: true,
        routing_rules: TunnelRoutingConfig {
            custom_rules: vec![
                rule("tld_com", RoutingRuleType::DomainSuffix, "com"),
                rule("tld_ai", RoutingRuleType::DomainSuffix, "ai"),
                rule("tld_ru", RoutingRuleType::Domain, "ru"),
                rule("ai_claude", RoutingRuleType::DomainSuffix, "claude.ai"),
                rule("ai_claude_sub", RoutingRuleType::Domain, "api.claude.ai"),
                rule("ai_openai", RoutingRuleType::DomainSuffix, "openai.com"),
                rule("ai_parent", RoutingRuleType::DomainSuffix, "googleapis.com"),
                rule("ok_ir", RoutingRuleType::DomainSuffix, "example.ir"),
                rule("ok_bank", RoutingRuleType::Domain, "bank.ru"),
            ],
            ..Default::default()
        },
        ..Default::default()
    };
    let node = ParsedProxyNode::new("NL", ProxyProtocol::Vless, "edge.example.com", 443);
    let compiled = compile_mihomo_for_os(&[node], &opts, false, true);
    let filter: Vec<&str> = compiled.value["dns"]["fake-ip-filter"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|x| x.as_str())
        .collect();
    for forbidden in [
        "com",
        "+.com",
        "ai",
        "+.ai",
        "ru",
        "+.ru",
        "claude.ai",
        "+.claude.ai",
        "api.claude.ai",
        "openai.com",
        "+.openai.com",
        "googleapis.com",
        "+.googleapis.com",
    ] {
        assert!(
            !filter.contains(&forbidden),
            "forbidden domain {forbidden} leaked into fake-ip-filter: {filter:?}"
        );
    }
    assert!(filter.contains(&"+.example.ir"));
    assert!(filter.contains(&"bank.ru"));
}

#[tokio::test]
async fn clash_api_patch_tun_enabled_async_and_sync_send_expected_request() {
    use super::clash_api::{ClashApiClient, patch_tun_enabled_sync};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    let spawn_mock = |status: &'static str| {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let captured = Arc::new(Mutex::new(String::new()));
        let cap_bg = Arc::clone(&captured);
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut buf = [0u8; 4096];
            let mut total = Vec::new();
            while let Ok(n) = stream.read(&mut buf) {
                if n == 0 {
                    break;
                }
                total.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&total);
                if let Some((hdr, body)) = text.split_once("\r\n\r\n") {
                    let content_len = hdr
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    if body.len() >= content_len {
                        break;
                    }
                }
            }
            *cap_bg.lock().unwrap() = String::from_utf8_lossy(&total).into_owned();
            let resp =
                format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            let _ = stream.write_all(resp.as_bytes());
        });
        (port, captured, handle)
    };

    // 1. Sync helper against mock 204
    let (port, captured, handle) = spawn_mock("204 No Content");
    patch_tun_enabled_sync(port, "sync-sec-123", false).expect("sync patch ok");
    handle.join().unwrap();
    let req = captured.lock().unwrap().clone();
    assert!(
        req.starts_with("PATCH /configs HTTP/1.1\r\n"),
        "req={req:?}"
    );
    assert!(
        req.to_ascii_lowercase()
            .contains("authorization: bearer sync-sec-123\r\n"),
        "missing bearer header: {req:?}"
    );
    let body = req.split_once("\r\n\r\n").unwrap().1;
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(body).unwrap(),
        serde_json::json!({"tun": {"enable": false}})
    );

    // 2. Sync helper rejects non-2xx & control characters in secret
    let (port_err, _, handle_err) = spawn_mock("401 Unauthorized");
    assert!(patch_tun_enabled_sync(port_err, "bad", false).is_err());
    handle_err.join().unwrap();
    for bad_secret in ["bad\r\ninjected", "bad\0sec", "bad\x7fsec", "bad\tsec"] {
        assert!(
            patch_tun_enabled_sync(port_err, bad_secret, false).is_err(),
            "expected control-char secret {bad_secret:?} to be rejected"
        );
    }

    // 3. Async helper against mock 204
    let (port_async, cap_async, handle_async) = spawn_mock("204 No Content");
    let client = ClashApiClient::from_loopback_port(port_async, "async-sec-456").unwrap();
    client
        .patch_tun_enabled(false)
        .await
        .expect("async patch ok");
    handle_async.join().unwrap();
    let req_a = cap_async.lock().unwrap().clone();
    assert!(
        req_a.starts_with("PATCH /configs HTTP/1.1\r\n"),
        "req={req_a:?}"
    );
    assert!(
        req_a
            .to_ascii_lowercase()
            .contains("authorization: bearer async-sec-456\r\n"),
        "missing bearer header: {req_a:?}"
    );
    let body_a = req_a.split_once("\r\n\r\n").unwrap().1;
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(body_a).unwrap(),
        serde_json::json!({"tun": {"enable": false}})
    );
}

#[test]
fn real_mihomo_validates_compiled_macos_and_windows_configs_from_compile_for_os() {
    use super::compile_mihomo::{MihomoCompileOptions, compile_mihomo_for_os};
    use crate::state::CoreTunnelMode;
    use std::path::Path;
    use std::process::Command;

    let mihomo = Path::new("/Applications/Zastava.app/Contents/Resources/mihomo");
    if !mihomo.is_file() {
        eprintln!("skipping mihomo -t: binary not installed");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let nodes = super::parser::parse_profile(
        "vless://11111111-2222-3333-4444-555555555555@185.10.10.42:443?type=tcp&security=reality&sni=example.com&pbk=MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY&flow=xtls-rprx-vision#NL",
    )
    .unwrap()
    .nodes;
    for (name, is_mac, is_win, mode, tun_enabled, iface) in [
        (
            "mac-full-ne.yaml",
            true,
            false,
            CoreTunnelMode::FullVpnExceptRu,
            false,
            Some("en0"),
        ),
        (
            "win-full-iface.yaml",
            false,
            true,
            CoreTunnelMode::FullVpnExceptRu,
            true,
            Some("Ethernet"),
        ),
        (
            "win-full-auto.yaml",
            false,
            true,
            CoreTunnelMode::FullVpnExceptRu,
            true,
            None,
        ),
        (
            "win-smart.yaml",
            false,
            true,
            CoreTunnelMode::SmartAiTunnel,
            true,
            None,
        ),
    ] {
        let compiled = compile_mihomo_for_os(
            &nodes,
            &MihomoCompileOptions {
                mode,
                tun_enabled,
                dns_port: (!tun_enabled).then_some(19053),
                primary_interface: iface.map(str::to_string),
                controller_secret: "test-secret".into(),
                ..Default::default()
            },
            is_mac,
            is_win,
        );
        let cfg = dir.path().join(name);
        std::fs::write(&cfg, &compiled.yaml).unwrap();
        let out = Command::new(mihomo)
            .args([
                "-d",
                dir.path().to_str().unwrap(),
                "-t",
                "-f",
                cfg.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "mihomo -t failed for {name}:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
