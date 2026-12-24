use std::fs;
use std::sync::Arc;

use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::backend::{TunnelBackend, TunnelConfig, TunnelLifecycleState};
use super::compile_mihomo::{MihomoCompileOptions, compile_mihomo};
use super::fakes::FakeTunnelBackend;
use super::geo_assets::{
    GEOIP_FILE_NAME, GEOSITE_FILE_NAME, MIN_GEO_DB_BYTES, download_geo_assets_from_urls,
    geo_assets_status, inspect_geo_dir, sync_geo_assets_into_runtime_dir,
};
use super::parser::{ParsedProxyNode, ProxyProtocol};
use super::profile_store::{
    TunnelGlobalsResetGuard, set_active_mixed_port, tunnel_global_test_lock,
};
use crate::commands::tunnel::TunnelRuntime;
use crate::commands::tunnel_routing::{
    download_geo_assets_with_urls_core, get_geo_assets_status_core, get_routing_rules_core,
    save_routing_rules_core,
};
use crate::state::{
    AppState, CustomRoutingRule, GeoSourceConfig, RoutingPresets, RoutingRuleAction,
    RoutingRuleType, TunnelRoutingConfig,
};

fn compile_rules_list(opts: &MihomoCompileOptions) -> (serde_json::Value, Vec<String>) {
    let nodes = vec![ParsedProxyNode::new(
        "NL-1",
        ProxyProtocol::Vless,
        "185.10.10.1",
        443,
    )];
    let compiled = compile_mihomo(&nodes, opts);
    let rules = compiled.value["rules"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str().map(ToString::to_string))
        .collect();
    (compiled.value, rules)
}

#[test]
fn routing_compiler_guards_missing_geodb_and_enforces_precedence() {
    let dir = tempdir().unwrap();
    // Write undersized (< 10 KiB) files — must be treated as unavailable.
    fs::write(dir.path().join(GEOSITE_FILE_NAME), vec![b'x'; 100]).unwrap();
    fs::write(dir.path().join(GEOIP_FILE_NAME), vec![b'y'; 100]).unwrap();

    let custom_rules = vec![
        CustomRoutingRule {
            id: "r1".into(),
            enabled: true,
            rule_type: RoutingRuleType::DomainSuffix,
            pattern: "claude.ai".into(),
            action: RoutingRuleAction::Direct,
            remark: None,
        },
        CustomRoutingRule {
            id: "r2".into(),
            enabled: true,
            rule_type: RoutingRuleType::Domain,
            pattern: "exact.example.org".into(),
            action: RoutingRuleAction::Proxy,
            remark: None,
        },
        CustomRoutingRule {
            id: "r3".into(),
            enabled: true,
            rule_type: RoutingRuleType::DomainKeyword,
            pattern: "tracker".into(),
            action: RoutingRuleAction::Reject,
            remark: None,
        },
        CustomRoutingRule {
            id: "r4".into(),
            enabled: true,
            rule_type: RoutingRuleType::IpCidr,
            pattern: "203.0.113.0/24".into(),
            action: RoutingRuleAction::Direct,
            remark: None,
        },
        CustomRoutingRule {
            id: "r5".into(),
            enabled: true,
            rule_type: RoutingRuleType::IpCidr,
            pattern: "2001:db8::/32".into(),
            action: RoutingRuleAction::Proxy,
            remark: None,
        },
        CustomRoutingRule {
            id: "r6".into(),
            enabled: true,
            rule_type: RoutingRuleType::ProcessName,
            pattern: "CustomApp.exe".into(),
            action: RoutingRuleAction::Proxy,
            remark: None,
        },
        CustomRoutingRule {
            id: "r6b".into(),
            enabled: true,
            rule_type: RoutingRuleType::DomainRegex,
            pattern: r"^sub\.[a-z]+\.ir$".into(),
            action: RoutingRuleAction::Direct,
            remark: None,
        },
        CustomRoutingRule {
            id: "r6c".into(),
            enabled: true,
            rule_type: RoutingRuleType::NetworkPort,
            pattern: "udp:443".into(),
            action: RoutingRuleAction::Reject,
            remark: None,
        },
        CustomRoutingRule {
            id: "r6d".into(),
            enabled: true,
            rule_type: RoutingRuleType::NetworkPort,
            pattern: "any:53".into(),
            action: RoutingRuleAction::Direct,
            remark: None,
        },
        CustomRoutingRule {
            id: "r7".into(),
            enabled: true,
            rule_type: RoutingRuleType::GeoSite,
            pattern: "youtube".into(),
            action: RoutingRuleAction::Proxy,
            remark: None,
        },
        CustomRoutingRule {
            id: "r8".into(),
            enabled: true,
            rule_type: RoutingRuleType::GeoIp,
            pattern: "us".into(),
            action: RoutingRuleAction::Proxy,
            remark: None,
        },
        CustomRoutingRule {
            id: "r9-disabled".into(),
            enabled: false,
            rule_type: RoutingRuleType::DomainSuffix,
            pattern: "disabled.example.com".into(),
            action: RoutingRuleAction::Reject,
            remark: None,
        },
        CustomRoutingRule {
            id: "r10-invalid".into(),
            enabled: true,
            rule_type: RoutingRuleType::DomainSuffix,
            pattern: "evil.com,DIRECT".into(),
            action: RoutingRuleAction::Direct,
            remark: None,
        },
    ];

    let routing_rules = TunnelRoutingConfig {
        presets: RoutingPresets {
            ru_direct: true,
            social_proxy: true,
            ads_reject: true,
            lan_direct: false, // Compiler still enforces LAN direct!
        },
        custom_rules,
        geo_source: GeoSourceConfig::default(),
    };

    // 1) Without valid Geo-DBs: NO geodata-mode, NO GEOSITE, NO GEOIP, offline presets work.
    let (val_no_geo, rules_no_geo) = compile_rules_list(&MihomoCompileOptions {
        routing_rules: routing_rules.clone(),
        geo_dir: Some(dir.path().to_path_buf()),
        ..Default::default()
    });
    assert!(val_no_geo.get("geodata-mode").is_none());
    assert!(val_no_geo.get("geodata-loader").is_none());
    assert!(!rules_no_geo.iter().any(|r| r.starts_with("GEOSITE,")));
    assert!(!rules_no_geo.iter().any(|r| r.starts_with("GEOIP,")));

    // Precedence check: LAN < Telemetry < ProviderMatrix < custom_rules < presets < MATCH
    let pos = |needle: &str| {
        rules_no_geo
            .iter()
            .position(|r| r == needle)
            .unwrap_or_else(|| panic!("missing rule: {needle}"))
    };
    assert!(
        pos("IP-CIDR,127.0.0.0/8,DIRECT,no-resolve") < pos("DOMAIN-SUFFIX,ingest.sentry.io,REJECT")
    );
    assert!(
        pos("DOMAIN-SUFFIX,ingest.sentry.io,REJECT")
            < pos("DOMAIN-SUFFIX,claude.ai,ZASTAVA_ANTHROPIC")
    );
    assert!(
        pos("DOMAIN-SUFFIX,claude.ai,ZASTAVA_ANTHROPIC") < pos("DOMAIN-SUFFIX,claude.ai,DIRECT")
    );
    assert!(pos("DOMAIN-SUFFIX,claude.ai,DIRECT") < pos("DOMAIN-SUFFIX,sberbank.ru,DIRECT"));

    // All non-geo custom rule types emitted, invalid/disabled skipped
    assert!(rules_no_geo.contains(&"DOMAIN,exact.example.org,ZASTAVA_PROXY".to_string()));
    assert!(rules_no_geo.contains(&"DOMAIN-KEYWORD,tracker,REJECT".to_string()));
    assert!(rules_no_geo.contains(&"IP-CIDR,203.0.113.0/24,DIRECT,no-resolve".to_string()));
    assert!(rules_no_geo.contains(&"IP-CIDR6,2001:db8::/32,ZASTAVA_PROXY,no-resolve".to_string()));
    assert!(rules_no_geo.contains(&"PROCESS-NAME,CustomApp.exe,ZASTAVA_PROXY".to_string()));
    assert!(rules_no_geo.contains(&r"DOMAIN-REGEX,^sub\.[a-z]+\.ir$,DIRECT".to_string()));
    assert!(rules_no_geo.contains(&"AND,((NETWORK,UDP),(DST-PORT,443)),REJECT".to_string()));
    assert!(rules_no_geo.contains(&"DST-PORT,53,DIRECT".to_string()));
    assert!(
        !rules_no_geo
            .iter()
            .any(|r| r.contains("disabled.example.com"))
    );
    assert!(!rules_no_geo.iter().any(|r| r.contains("evil.com")));

    // Curated offline social + ads + ru_direct rules
    for expected in [
        "DOMAIN-SUFFIX,youtube.com,ZASTAVA_PROXY",
        "DOMAIN-SUFFIX,instagram.com,ZASTAVA_PROXY",
        "DOMAIN-SUFFIX,threads.net,ZASTAVA_PROXY",
        "DOMAIN-SUFFIX,discord.com,ZASTAVA_PROXY",
        "DOMAIN-SUFFIX,doubleclick.net,REJECT",
        "DOMAIN-SUFFIX,mc.yandex.ru,REJECT",
        "DOMAIN-SUFFIX,vk.com,DIRECT",
    ] {
        assert!(
            rules_no_geo.contains(&expected.to_string()),
            "missing {expected}"
        );
    }

    // 2) Only geosite.dat installed -> geodata-mode emitted, GEOSITE emitted, GEOIP still guarded!
    let valid_payload = vec![b'G'; (MIN_GEO_DB_BYTES as usize) + 64];
    fs::write(dir.path().join(GEOSITE_FILE_NAME), &valid_payload).unwrap();
    let (val_gs, rules_gs) = compile_rules_list(&MihomoCompileOptions {
        routing_rules: routing_rules.clone(),
        geo_dir: Some(dir.path().to_path_buf()),
        ..Default::default()
    });
    assert_eq!(val_gs["geodata-mode"], true);
    assert_eq!(val_gs["geodata-loader"], "memconservative");
    assert!(rules_gs.contains(&"GEOSITE,youtube,ZASTAVA_PROXY".to_string()));
    assert!(rules_gs.contains(&"GEOSITE,category-ru,DIRECT".to_string()));
    assert!(rules_gs.contains(&"GEOSITE,category-ads-all,REJECT".to_string()));
    assert!(!rules_gs.iter().any(|r| r.starts_with("GEOIP,")));

    // 3) Both geosite.dat and geoip.dat installed -> both GEOSITE and GEOIP emitted!
    fs::write(dir.path().join(GEOIP_FILE_NAME), &valid_payload).unwrap();
    let (_val_both, rules_both) = compile_rules_list(&MihomoCompileOptions {
        routing_rules,
        geo_dir: Some(dir.path().to_path_buf()),
        ..Default::default()
    });
    assert!(rules_both.contains(&"GEOIP,US,ZASTAVA_PROXY,no-resolve".to_string()));
    assert!(rules_both.contains(&"GEOIP,RU,DIRECT,no-resolve".to_string()));

    // sync_geo_assets_into_runtime_dir copies into another dir when needed
    let runtime_other = tempdir().unwrap();
    sync_geo_assets_into_runtime_dir(Some(dir.path()), runtime_other.path()).unwrap();
    let avail = inspect_geo_dir(Some(runtime_other.path()));
    assert!(avail.geosite_available && avail.geoip_available);
}

async fn spawn_mock_geo_server(payload_size: usize) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        for _ in 0..2 {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
            let body = vec![0xABu8; payload_size];
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(header.as_bytes()).await;
            let _ = stream.write_all(&body).await;
        }
    });
    (format!("http://{addr}"), handle)
}

#[tokio::test]
async fn geo_download_writes_atomically_enforces_min_size_and_hot_reloads_backend() {
    let _g = tunnel_global_test_lock().lock().await;
    let _reset = TunnelGlobalsResetGuard;
    let dir = tempdir().unwrap();
    let valid_size = (MIN_GEO_DB_BYTES as usize) + 512;

    // 1) Reject undersized payload
    let (small_base, h_small) = spawn_mock_geo_server(512).await;
    let err = download_geo_assets_from_urls(
        dir.path(),
        &format!("{small_base}/geosite.dat"),
        &format!("{small_base}/geoip.dat"),
    )
    .await
    .unwrap_err();
    assert!(err.contains("слишком мал"));
    h_small.abort();
    assert!(!geo_assets_status(dir.path()).geosite_installed);

    // 2) Full E2E command flow: save_routing_rules + download_geo_assets hot-reloads FakeTunnelBackend
    let state = AppState::new_in_memory();
    let fake = Arc::new(FakeTunnelBackend::new());
    let runtime =
        TunnelRuntime::with_backend(fake.clone()).with_runtime_dir(dir.path().to_path_buf());

    // Start tunnel first so reload path is exercised
    let start_cfg = TunnelConfig {
        nodes: vec![ParsedProxyNode::new(
            "NL-1",
            ProxyProtocol::Vless,
            "185.10.10.1",
            443,
        )],
        mixed_port: 18080,
        controller_port: 19090,
        controller_secret: "sec".into(),
        geo_dir: Some(dir.path().to_path_buf()),
        ..Default::default()
    };
    fake.start(&start_cfg).await.unwrap();
    assert_eq!(
        fake.status().await.unwrap().state,
        TunnelLifecycleState::Running
    );

    // Reject invalid rule without mutating persisted state
    let bad_cfg = TunnelRoutingConfig {
        presets: RoutingPresets::default(),
        custom_rules: vec![CustomRoutingRule {
            id: "x".into(),
            enabled: true,
            rule_type: RoutingRuleType::IpCidr,
            pattern: "not-a-cidr".into(),
            action: RoutingRuleAction::Direct,
            remark: None,
        }],
        geo_source: GeoSourceConfig::default(),
    };
    assert!(
        save_routing_rules_core(bad_cfg, &state, None, &runtime)
            .await
            .is_err()
    );

    // Save valid custom rules -> reloads backend
    let valid_cfg = TunnelRoutingConfig {
        presets: RoutingPresets {
            ru_direct: true,
            social_proxy: true,
            ads_reject: false,
            lan_direct: true,
        },
        custom_rules: vec![CustomRoutingRule {
            id: "".into(),
            enabled: true,
            rule_type: RoutingRuleType::GeoSite,
            pattern: "youtube".into(),
            action: RoutingRuleAction::Proxy,
            remark: None,
        }],
        geo_source: GeoSourceConfig::default(),
    };
    let saved = save_routing_rules_core(valid_cfg, &state, None, &runtime)
        .await
        .unwrap();
    assert!(!saved.custom_rules[0].id.is_empty());
    assert_eq!(get_routing_rules_core(&state).await.unwrap(), saved);
    assert_eq!(fake.call_log().await.reload_modes.len(), 1);

    // Initially geo assets are not installed
    let st0 = get_geo_assets_status_core(&state, &runtime).await.unwrap();
    assert!(!st0.geosite_installed && !st0.geoip_installed);

    // Download geo assets -> installs files and hot-reloads running backend!
    let (ok_base, h_ok) = spawn_mock_geo_server(valid_size).await;
    let st1 = download_geo_assets_with_urls_core(
        &state,
        None,
        &runtime,
        &format!("{ok_base}/geosite.dat"),
        &format!("{ok_base}/geoip.dat"),
    )
    .await
    .unwrap();
    h_ok.abort();
    assert!(st1.geosite_installed && st1.geoip_installed);
    assert_eq!(st1.geosite_size_bytes, Some(valid_size as u64));
    assert_eq!(st1.geoip_size_bytes, Some(valid_size as u64));
    assert!(st1.updated_at.is_some());
    assert_eq!(fake.call_log().await.reload_modes.len(), 2);

    let last_cfg = fake.last_config().await.unwrap();
    assert_eq!(last_cfg.geo_dir, Some(dir.path().to_path_buf()));
    let compiled = compile_mihomo(
        &last_cfg.nodes,
        &MihomoCompileOptions {
            routing_rules: last_cfg.routing_rules,
            geo_dir: last_cfg.geo_dir,
            ..Default::default()
        },
    );
    assert_eq!(compiled.value["geodata-mode"], true);
    let rules: Vec<&str> = compiled.value["rules"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(rules.contains(&"GEOSITE,youtube,ZASTAVA_PROXY"));
    assert!(rules.contains(&"GEOIP,RU,DIRECT,no-resolve"));
}

#[tokio::test]
async fn geo_download_falls_back_to_active_mixed_port_proxy_when_direct_fails() {
    let _g = tunnel_global_test_lock().lock().await;
    let dir = tempdir().unwrap();
    let valid_size = (MIN_GEO_DB_BYTES as usize) + 128;

    // Mock HTTP proxy that serves GET http://127.0.0.1:<dead_port>/... directly
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let proxy_task = tokio::spawn(async move {
        for _ in 0..2 {
            let Ok((mut stream, _)) = proxy_listener.accept().await else {
                break;
            };
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
            let body = vec![0xCDu8; valid_size];
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(header.as_bytes()).await;
            let _ = stream.write_all(&body).await;
        }
    });

    // Dead direct port (bind then drop)
    let dead_port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };

    set_active_mixed_port(Some(proxy_port));
    let res = download_geo_assets_from_urls(
        dir.path(),
        &format!("http://127.0.0.1:{dead_port}/geosite.dat"),
        &format!("http://127.0.0.1:{dead_port}/geoip.dat"),
    )
    .await;
    set_active_mixed_port(None);
    proxy_task.abort();

    let st = res.expect("proxy fallback should succeed");
    assert!(st.geosite_installed && st.geoip_installed);
}
