use std::fs;
use std::sync::Arc;

use base64::Engine;
use tempfile::tempdir;

use super::backend::{TunnelBackend, TunnelConfig};
use super::fakes::FakeTunnelBackend;
use super::geo_assets::{
    GEOIP_DOWNLOAD_URL, GEOSITE_DOWNLOAD_URL, IRAN_GEOIP_DOWNLOAD_URL, IRAN_GEOSITE_DOWNLOAD_URL,
    LOYALSOLDIER_GEOIP_DOWNLOAD_URL, LOYALSOLDIER_GEOSITE_DOWNLOAD_URL, MAX_GEO_DB_BYTES,
    MIN_GEO_DB_BYTES, RUNETFREEDOM_GEOIP_DOWNLOAD_URL, RUNETFREEDOM_GEOSITE_DOWNLOAD_URL,
    V2FLY_GEOIP_DOWNLOAD_URL, V2FLY_GEOSITE_DOWNLOAD_URL, resolve_geo_source_urls,
};
use super::parser::{ParsedProxyNode, ProxyProtocol};
use super::profile_store::{TunnelGlobalsResetGuard, tunnel_global_test_lock};
use super::routing_import::{merge_imported_routing_rules, parse_external_routing_rules};
use crate::commands::tunnel::TunnelRuntime;
use crate::commands::tunnel_routing::{
    get_geo_assets_status_core, import_local_geo_asset_core, import_routing_rules_core,
    set_geo_source_core,
};
use crate::state::{
    AppState, CustomRoutingRule, GeoSourceConfig, GeoSourcePreset, RoutingRuleAction,
    RoutingRuleType, TunnelRoutingConfig,
};

#[test]
fn parses_happ_xray_json_with_all_rule_shapes_and_deduplicates() {
    let happ_json = r#"[
      {
        "enabled": true,
        "ip": ["31.15.17.67/32", "223.5.5.5", "2400:3200::1"],
        "domain": ["rustdesk.com", "domain:anydesk.com"],
        "outboundTag": "direct",
        "remarks": "RustDesk"
      },
      {
        "enabled": true,
        "domain": ["blubank.com", "shirazu.ac.ir", "snapp", "rutor", "yandex", "mci", "full:exact.example.org", "keyword:tracker"],
        "outboundTag": "direct",
        "remarks": "Some it domains direct"
      },
      {
        "enabled": true,
        "domain": ["regexp:^.+\\.ir$", "geositeir:ir", "ext:iran.dat:ir"],
        "outboundTag": "direct",
        "remarks": "iranRegexp"
      },
      {
        "enabled": true,
        "ip": ["geoip:ir", "geoip:IR", "geoip:private", "geoip:cn"],
        "domain": ["Geosite:ir", "geosite:cn", "full:dns.alidns.com"],
        "outboundTag": "direct",
        "remarks": "GeoIR & China"
      },
      {
        "enabled": true,
        "domain": ["geosite:google"],
        "outboundTag": "proxy",
        "remarks": "Google cn"
      },
      {
        "enabled": true,
        "network": "udp",
        "port": "443",
        "outboundTag": "block",
        "remarks": "udp 443"
      },
      {
        "enabled": false,
        "ip": ["192.168.0.0/16"],
        "outboundTag": "direct",
        "remarks": "private"
      }
    ]"#;

    let parsed = parse_external_routing_rules(happ_json).expect("happ json should parse");
    assert_eq!(parsed.skipped_unsupported, 0);
    assert!(
        parsed
            .warnings
            .iter()
            .any(|w| w.contains("geositeir:ir") && w.contains("Geo-DB"))
    );
    assert!(
        parsed
            .warnings
            .iter()
            .any(|w| w.contains("ext:iran.dat:ir") && w.contains("Geo-DB"))
    );

    let mut cfg = TunnelRoutingConfig::default();
    cfg.custom_rules.push(CustomRoutingRule {
        id: "existing-1".into(),
        enabled: true,
        rule_type: RoutingRuleType::GeoIp,
        pattern: "IR".into(),
        action: RoutingRuleAction::Direct,
        remark: None,
    });

    let res = merge_imported_routing_rules(&mut cfg, parsed, 500).unwrap();
    // geoip:ir + geoip:IR both normalize to IR and collide with existing-1 -> 2 duplicates!
    // Also geositeir:ir + ext:iran.dat:ir + Geosite:ir all become GeoSite("ir", Direct) -> 2 duplicates!
    assert_eq!(res.skipped_duplicates, 4);
    assert_eq!(res.skipped_unsupported, 0);
    assert!(res.added >= 18);

    let has = |rt: RoutingRuleType, pat: &str, act: RoutingRuleAction| {
        res.config
            .custom_rules
            .iter()
            .any(|r| r.rule_type == rt && r.pattern == pat && r.action == act)
    };
    assert!(has(
        RoutingRuleType::IpCidr,
        "31.15.17.67/32",
        RoutingRuleAction::Direct
    ));
    assert!(has(
        RoutingRuleType::IpCidr,
        "223.5.5.5/32",
        RoutingRuleAction::Direct
    ));
    assert!(has(
        RoutingRuleType::IpCidr,
        "2400:3200::1/128",
        RoutingRuleAction::Direct
    ));
    assert!(has(
        RoutingRuleType::DomainSuffix,
        "rustdesk.com",
        RoutingRuleAction::Direct
    ));
    assert!(has(
        RoutingRuleType::DomainSuffix,
        "anydesk.com",
        RoutingRuleAction::Direct
    ));
    assert!(has(
        RoutingRuleType::DomainSuffix,
        "blubank.com",
        RoutingRuleAction::Direct
    ));
    assert!(has(
        RoutingRuleType::DomainSuffix,
        "shirazu.ac.ir",
        RoutingRuleAction::Direct
    ));
    assert!(has(
        RoutingRuleType::DomainKeyword,
        "snapp",
        RoutingRuleAction::Direct
    ));
    assert!(has(
        RoutingRuleType::DomainKeyword,
        "rutor",
        RoutingRuleAction::Direct
    ));
    assert!(has(
        RoutingRuleType::DomainKeyword,
        "yandex",
        RoutingRuleAction::Direct
    ));
    assert!(has(
        RoutingRuleType::DomainKeyword,
        "mci",
        RoutingRuleAction::Direct
    ));
    assert!(has(
        RoutingRuleType::Domain,
        "exact.example.org",
        RoutingRuleAction::Direct
    ));
    assert!(has(
        RoutingRuleType::Domain,
        "dns.alidns.com",
        RoutingRuleAction::Direct
    ));
    assert!(has(
        RoutingRuleType::DomainKeyword,
        "tracker",
        RoutingRuleAction::Direct
    ));
    assert!(has(
        RoutingRuleType::DomainRegex,
        r"^.+\.ir$",
        RoutingRuleAction::Direct
    ));
    assert!(has(
        RoutingRuleType::GeoSite,
        "ir",
        RoutingRuleAction::Direct
    ));
    assert!(has(
        RoutingRuleType::GeoSite,
        "cn",
        RoutingRuleAction::Direct
    ));
    assert!(has(
        RoutingRuleType::GeoIp,
        "private",
        RoutingRuleAction::Direct
    ));
    assert!(has(RoutingRuleType::GeoIp, "CN", RoutingRuleAction::Direct));
    assert!(has(
        RoutingRuleType::GeoSite,
        "google",
        RoutingRuleAction::Proxy
    ));
    assert!(has(
        RoutingRuleType::NetworkPort,
        "udp:443",
        RoutingRuleAction::Reject
    ));

    let disabled_rule = res
        .config
        .custom_rules
        .iter()
        .find(|r| r.pattern == "192.168.0.0/16")
        .unwrap();
    assert!(!disabled_rule.enabled);
    assert_eq!(disabled_rule.remark.as_deref(), Some("private"));
}

#[test]
fn parses_v2box_routes_multi_with_percent_encoded_and_urlsafe_base64() {
    let v2box_json = r#"[
      {
        "isEnable": true,
        "list": ["domain:sberbank.ru", "snapp", "regexp:^.*\\.ru$"],
        "listIP": ["geoip:RU", "8.8.4.4"],
        "matchMode": "All",
        "remark": "v2box direct",
        "tag": "direct",
        "type": "route"
      },
      {
        "isEnable": false,
        "list": ["full:blocked.example.com"],
        "listIP": [],
        "remark": "v2box reject",
        "tag": "reject"
      }
    ]"#;

    // Standard base64 with percent-encoded '+', '/', '='
    let std_b64 = base64::engine::general_purpose::STANDARD.encode(v2box_json.as_bytes());
    let encoded_param = std_b64
        .replace('+', "%2B")
        .replace('/', "%2F")
        .replace('=', "%3D");
    let uri = format!("v2box://routes?multi={encoded_param}&source=test");

    let parsed = parse_external_routing_rules(&uri).expect("v2box uri should parse");
    assert_eq!(parsed.skipped_unsupported, 0);
    assert_eq!(parsed.rules.len(), 6);
    assert!(parsed.rules.iter().any(|r| {
        r.rule_type == RoutingRuleType::DomainSuffix
            && r.pattern == "sberbank.ru"
            && r.action == RoutingRuleAction::Direct
            && r.enabled
            && r.remark.as_deref() == Some("v2box direct")
    }));
    assert!(parsed.rules.iter().any(|r| {
        r.rule_type == RoutingRuleType::IpCidr
            && r.pattern == "8.8.4.4/32"
            && r.action == RoutingRuleAction::Direct
    }));
    assert!(parsed.rules.iter().any(|r| {
        r.rule_type == RoutingRuleType::Domain
            && r.pattern == "blocked.example.com"
            && r.action == RoutingRuleAction::Reject
            && !r.enabled
    }));

    // URL-safe unpadded base64
    let urlsafe_b64 =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v2box_json.as_bytes());
    let uri_urlsafe = format!("v2box://routes?multi={urlsafe_b64}");
    let parsed_urlsafe =
        parse_external_routing_rules(&uri_urlsafe).expect("urlsafe v2box should parse");
    assert_eq!(parsed_urlsafe.rules.len(), 6);
}

#[test]
fn resolves_exact_verified_urls_for_all_geo_source_presets_and_raises_cap_to_80mib() {
    assert_eq!(MAX_GEO_DB_BYTES, 80 * 1024 * 1024);

    let check = |preset: GeoSourcePreset, expected_site: &str, expected_ip: &str| {
        let cfg = GeoSourceConfig {
            preset,
            custom_geosite_url: None,
            custom_geoip_url: None,
        };
        let (site, ip) = resolve_geo_source_urls(&cfg).unwrap();
        assert_eq!(site.as_deref(), Some(expected_site));
        assert_eq!(ip.as_deref(), Some(expected_ip));
    };

    check(
        GeoSourcePreset::Metacubex,
        GEOSITE_DOWNLOAD_URL,
        GEOIP_DOWNLOAD_URL,
    );
    check(
        GeoSourcePreset::V2fly,
        V2FLY_GEOSITE_DOWNLOAD_URL,
        V2FLY_GEOIP_DOWNLOAD_URL,
    );
    check(
        GeoSourcePreset::Loyalsoldier,
        LOYALSOLDIER_GEOSITE_DOWNLOAD_URL,
        LOYALSOLDIER_GEOIP_DOWNLOAD_URL,
    );
    check(
        GeoSourcePreset::Runetfreedom,
        RUNETFREEDOM_GEOSITE_DOWNLOAD_URL,
        RUNETFREEDOM_GEOIP_DOWNLOAD_URL,
    );
    check(
        GeoSourcePreset::Iran,
        IRAN_GEOSITE_DOWNLOAD_URL,
        IRAN_GEOIP_DOWNLOAD_URL,
    );
    assert!(V2FLY_GEOSITE_DOWNLOAD_URL.ends_with("/dlc.dat"));

    let custom = GeoSourceConfig {
        preset: GeoSourcePreset::Custom,
        custom_geosite_url: Some("https://mirror.example.org/custom-geosite.dat".into()),
        custom_geoip_url: None,
    };
    let (cs, ci) = resolve_geo_source_urls(&custom).unwrap();
    assert_eq!(
        cs.as_deref(),
        Some("https://mirror.example.org/custom-geosite.dat")
    );
    assert_eq!(ci, None);
}

#[tokio::test]
async fn set_geo_source_import_local_geo_asset_and_import_routing_rules_hot_reload() {
    let _g = tunnel_global_test_lock().lock().await;
    let _reset = TunnelGlobalsResetGuard;
    let runtime_dir = tempdir().unwrap();
    let import_dir = tempdir().unwrap();

    let state = AppState::new_in_memory();
    let fake = Arc::new(FakeTunnelBackend::new());
    let runtime = TunnelRuntime::with_backend(fake.clone())
        .with_runtime_dir(runtime_dir.path().to_path_buf());

    fake.start(&TunnelConfig {
        nodes: vec![ParsedProxyNode::new(
            "NL-1",
            ProxyProtocol::Vless,
            "185.10.10.1",
            443,
        )],
        mixed_port: 18080,
        controller_port: 19090,
        controller_secret: "sec".into(),
        geo_dir: Some(runtime_dir.path().to_path_buf()),
        ..Default::default()
    })
    .await
    .unwrap();

    // 1) set_geo_source persists preset + custom URL
    let src = GeoSourceConfig {
        preset: GeoSourcePreset::Iran,
        custom_geosite_url: None,
        custom_geoip_url: None,
    };
    let st_src = set_geo_source_core(src, &state, &runtime).await.unwrap();
    assert_eq!(st_src.preset, GeoSourcePreset::Iran);
    assert_eq!(
        get_geo_assets_status_core(&state, &runtime)
            .await
            .unwrap()
            .preset,
        GeoSourcePreset::Iran
    );

    // 2) import_local_geo_asset rejects bad kind / undersized file and accepts valid file + reloads
    assert!(
        import_local_geo_asset_core(
            "unknown".into(),
            import_dir.path().join("x.dat").display().to_string(),
            &state,
            None,
            &runtime,
        )
        .await
        .is_err()
    );

    let tiny_path = import_dir.path().join("tiny.dat");
    fs::write(&tiny_path, vec![1u8; 512]).unwrap();
    assert!(
        import_local_geo_asset_core(
            "geosite".into(),
            tiny_path.display().to_string(),
            &state,
            None,
            &runtime,
        )
        .await
        .is_err()
    );

    let valid_path = import_dir.path().join("dlc.dat");
    let valid_size = (MIN_GEO_DB_BYTES as usize) + 256;
    fs::write(&valid_path, vec![0x5Au8; valid_size]).unwrap();
    let st_imp = import_local_geo_asset_core(
        "geosite".into(),
        valid_path.display().to_string(),
        &state,
        None,
        &runtime,
    )
    .await
    .unwrap();
    assert!(st_imp.geosite_installed);
    assert_eq!(st_imp.geosite_size_bytes, Some(valid_size as u64));
    assert_eq!(st_imp.preset, GeoSourcePreset::Iran);
    assert!(runtime_dir.path().join("geosite.dat").is_file());
    assert_eq!(fake.call_log().await.reload_modes.len(), 1);

    // 3) import_routing_rules persists, deduplicates on second import, and hot-reloads
    let raw = r#"[{"enabled":true,"domain":["geosite:ir","snapp"],"network":"udp","port":"443","outboundTag":"direct","remarks":"IR"}]"#;
    let res1 = import_routing_rules_core(raw.into(), &state, None, &runtime)
        .await
        .unwrap();
    assert_eq!(res1.added, 3);
    assert_eq!(res1.skipped_duplicates, 0);
    assert_eq!(fake.call_log().await.reload_modes.len(), 2);

    let res2 = import_routing_rules_core(raw.into(), &state, None, &runtime)
        .await
        .unwrap();
    assert_eq!(res2.added, 0);
    assert_eq!(res2.skipped_duplicates, 3);
    // No redundant reload when added == 0
    assert_eq!(fake.call_log().await.reload_modes.len(), 2);
}

#[test]
fn lint_warnings_flag_unescaped_dot_tld_regex_and_short_ascii_keywords_non_destructively() {
    let raw = r#"[
      {
        "enabled": true,
        "domain": [
          "regexp:^.+.ir$",
          "regexp:example.com$",
          "regexp:^.+\\.ru$",
          "regexp:^.+\\\\.ir$",
          "regexp:^.+(?:.ir)$",
          "regexp:^[.]ir$",
          "keyword:ble",
          "blu",
          "mci",
          "snapp",
          "abcd"
        ],
        "outboundTag": "direct",
        "remarks": "lint-check"
      }
    ]"#;

    let parsed = parse_external_routing_rules(raw).expect("rules should parse without dropping");
    assert_eq!(parsed.skipped_unsupported, 0);
    // Every rule must be kept unchanged (non-destructive linting).
    assert_eq!(parsed.rules.len(), 11);
    assert!(
        parsed
            .rules
            .iter()
            .any(|r| { r.rule_type == RoutingRuleType::DomainRegex && r.pattern == r"^.+.ir$" })
    );
    assert!(
        parsed
            .rules
            .iter()
            .any(|r| { r.rule_type == RoutingRuleType::DomainKeyword && r.pattern == "ble" })
    );
    assert!(
        parsed
            .rules
            .iter()
            .any(|r| { r.rule_type == RoutingRuleType::DomainKeyword && r.pattern == "blu" })
    );

    let has_regex_warn = |pat: &str| {
        parsed
            .warnings
            .iter()
            .any(|w| w.contains(pat) && w.contains("regex"))
    };
    assert!(has_regex_warn(r"^.+.ir$"));
    assert!(has_regex_warn(r"example.com$"));
    assert!(has_regex_warn(r"^.+\\.ir$"));
    assert!(has_regex_warn(r"^.+(?:.ir)$"));
    assert!(!has_regex_warn(r"^.+\.ru$"));
    assert!(!has_regex_warn(r"^[.]ir$"));

    let has_kw_warn = |pat: &str| {
        parsed
            .warnings
            .iter()
            .any(|w| w.contains(&format!("'{pat}'")) && w.contains("keyword"))
    };
    assert!(has_kw_warn("ble"));
    assert!(has_kw_warn("blu"));
    assert!(has_kw_warn("mci"));
    assert!(!has_kw_warn("snapp"));
    assert!(!has_kw_warn("abcd"));
}
