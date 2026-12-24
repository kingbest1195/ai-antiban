use super::*;

#[test]
fn v50_defaults_and_partial_json_deserialize_cleanly() {
    let v50 = V50State::default();
    assert_eq!(v50.tunnel_mode, CoreTunnelMode::SmartAiTunnel);
    assert_eq!(v50.transport_mode, CoreTunnelTransportMode::Auto);
    assert_eq!(v50.failover_policy, FailoverPolicy::Manual);
    assert_eq!(v50.tunnel_profile_id, None);
    assert_eq!(v50.last_sidecar_sha256, None);
    assert!(!v50.xray_fallback_enabled);

    let raw = r#"{"tunnel_mode":"full_vpn_except_ru","xray_fallback_enabled":true}"#;
    let mut parsed: V50State = serde_json::from_str(raw).unwrap();
    assert_eq!(parsed.tunnel_mode, CoreTunnelMode::FullVpnExceptRu);
    assert_eq!(parsed.transport_mode, CoreTunnelTransportMode::Auto);
    assert_eq!(parsed.failover_policy, FailoverPolicy::Manual);
    assert!(parsed.xray_fallback_enabled);
    assert!(parsed.routing_rules.presets.ru_direct);
    assert!(parsed.routing_rules.presets.lan_direct);
    assert!(!parsed.routing_rules.presets.social_proxy);
    assert!(!parsed.routing_rules.presets.ads_reject);
    assert!(parsed.routing_rules.custom_rules.is_empty());
    assert_eq!(
        parsed.routing_rules.geo_source.preset,
        GeoSourcePreset::Metacubex
    );
    parsed.redact_for_ui();
}

#[test]
fn custom_rule_validation_rejects_injection_and_accepts_valid_rules() {
    let valid = [
        (RoutingRuleType::DomainSuffix, "example.com"),
        (RoutingRuleType::Domain, "api.example.com"),
        (RoutingRuleType::DomainKeyword, "openai"),
        (
            RoutingRuleType::DomainRegex,
            r"(?i)^.+\.(ir|xn--mgba3a4f16a)$",
        ),
        (RoutingRuleType::IpCidr, "192.0.2.0/24"),
        (RoutingRuleType::IpCidr, "2001:db8::/32"),
        (RoutingRuleType::NetworkPort, "udp:443"),
        (RoutingRuleType::NetworkPort, "tcp:80-443"),
        (RoutingRuleType::NetworkPort, "any:53"),
        (RoutingRuleType::GeoSite, "category-ads-all"),
        (RoutingRuleType::GeoIp, "RU"),
        (RoutingRuleType::ProcessName, "Claude Helper"),
    ];
    for (rule_type, pattern) in valid {
        let rule = CustomRoutingRule {
            id: "r1".into(),
            enabled: true,
            rule_type,
            pattern: pattern.into(),
            action: RoutingRuleAction::Proxy,
            remark: Some("Valid remark".into()),
        };
        assert!(validate_custom_rule(&rule).is_ok(), "failed for {pattern}");
    }
    for (rule_type, bad) in [
        (RoutingRuleType::DomainSuffix, ""),
        (RoutingRuleType::DomainSuffix, "bad.com,DIRECT"),
        (RoutingRuleType::DomainSuffix, "bad.com\nMATCH,DIRECT"),
        (RoutingRuleType::DomainSuffix, "bad.com\r\0"),
        (RoutingRuleType::DomainSuffix, "bad:yaml"),
        (RoutingRuleType::DomainSuffix, ".leadingdot.com"),
        (RoutingRuleType::DomainRegex, "[unclosed("),
        (RoutingRuleType::DomainRegex, "foo,DIRECT"),
        (RoutingRuleType::DomainRegex, "foo\nbar"),
        (RoutingRuleType::DomainRegex, "foo\0bar"),
        (RoutingRuleType::NetworkPort, "icmp:443"),
        (RoutingRuleType::NetworkPort, "udp:0"),
        (RoutingRuleType::NetworkPort, "udp:65536"),
        (RoutingRuleType::NetworkPort, "tcp:443-80"),
        (RoutingRuleType::NetworkPort, "443"),
        (RoutingRuleType::IpCidr, "1.2.3.4"),
        (RoutingRuleType::IpCidr, "1.2.3.4/33"),
        (RoutingRuleType::IpCidr, "2001:db8::/129"),
        (RoutingRuleType::GeoSite, "bad!tag"),
        (RoutingRuleType::GeoIp, "R"),
        (RoutingRuleType::ProcessName, "bad/path\\exe"),
    ] {
        let rule = CustomRoutingRule {
            id: "bad".into(),
            enabled: true,
            rule_type,
            pattern: bad.into(),
            action: RoutingRuleAction::Reject,
            remark: None,
        };
        assert!(validate_custom_rule(&rule).is_err(), "accepted {bad:?}");
    }

    let overlong_remark = CustomRoutingRule {
        id: "r".into(),
        enabled: true,
        rule_type: RoutingRuleType::DomainSuffix,
        pattern: "example.com".into(),
        action: RoutingRuleAction::Direct,
        remark: Some("a".repeat(81)),
    };
    assert!(validate_custom_rule(&overlong_remark).is_err());
    assert_eq!(
        sanitize_rule_remark(Some("  hello\nworld  ")).as_deref(),
        Some("helloworld")
    );
    assert_eq!(
        sanitize_rule_remark(Some(&"я".repeat(95))).map(|s| s.chars().count()),
        Some(80)
    );
}

#[test]
fn geo_source_config_validation_enforces_https_and_custom_urls() {
    let mut metacubex = GeoSourceConfig::default();
    assert!(validate_geo_source_config(&mut metacubex).is_ok());

    let mut empty_custom = GeoSourceConfig {
        preset: GeoSourcePreset::Custom,
        custom_geosite_url: None,
        custom_geoip_url: Some("   ".into()),
    };
    assert!(validate_geo_source_config(&mut empty_custom).is_err());

    let mut http_custom = GeoSourceConfig {
        preset: GeoSourcePreset::Custom,
        custom_geosite_url: Some("http://example.com/geosite.dat".into()),
        custom_geoip_url: None,
    };
    assert!(validate_geo_source_config(&mut http_custom).is_err());

    let mut space_custom = GeoSourceConfig {
        preset: GeoSourcePreset::Custom,
        custom_geosite_url: Some("https://example.com/geo site.dat".into()),
        custom_geoip_url: None,
    };
    assert!(validate_geo_source_config(&mut space_custom).is_err());

    let mut long_custom = GeoSourceConfig {
        preset: GeoSourcePreset::Custom,
        custom_geosite_url: Some(format!("https://example.com/{}", "a".repeat(1020))),
        custom_geoip_url: None,
    };
    assert!(validate_geo_source_config(&mut long_custom).is_err());

    let mut valid_custom = GeoSourceConfig {
        preset: GeoSourcePreset::Custom,
        custom_geosite_url: Some("  https://mirror.example.org/geosite.dat  ".into()),
        custom_geoip_url: None,
    };
    assert!(validate_geo_source_config(&mut valid_custom).is_ok());
    assert_eq!(
        valid_custom.custom_geosite_url.as_deref(),
        Some("https://mirror.example.org/geosite.dat")
    );
}
