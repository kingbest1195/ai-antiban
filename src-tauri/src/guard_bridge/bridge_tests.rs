use super::*;
use crate::routing::{Entry, EntryProto, Route, RouteHealthRegistry};
use crate::state::{AppStateData, CleanProfileStatus, CleanRoomProfile, PostPaymentQuarantine};

fn sample_route(id: &str, label: &str, enabled: bool) -> Route {
    Route {
        id: id.to_string(),
        label: label.to_string(),
        country: Some("NL".to_string()),
        exit_ip: Some("185.10.20.30".to_string()),
        expires_at: None,
        tier: None,
        quota_gb: None,
        issued_at: None,
        sub_url: Some("https://zastava.site/sub/secret-token".to_string()),
        grace_extended: false,
        entries: vec![Entry {
            proto: EntryProto::Socks5,
            host: "185.10.20.30".to_string(),
            port: 1080,
            username: Some("u".to_string()),
            password: Some("p".to_string()),
            sni: None,
        }],
        raw_key: "socks5://u:p@185.10.20.30:1080#NL".to_string(),
        enabled,
        added_at: 1_765_000_000,
    }
}

#[test]
fn validate_pairing_code_accepts_six_alnum_chars_and_rejects_invalid() {
    assert_eq!(validate_pairing_code(" a7-k9 p2 ").unwrap(), "A7K9P2");
    assert_eq!(validate_pairing_code("123456").unwrap(), "123456");
    assert!(validate_pairing_code("12345").is_err());
    assert!(validate_pairing_code("1234567").is_err());
    assert!(validate_pairing_code("ab!@cd").is_err());
}

#[test]
fn device_fingerprint_hash_is_hex_sha256_within_64_chars() {
    if let Some(fp) = compute_device_fingerprint_hash() {
        assert_eq!(fp.len(), 64);
        assert!(fp.chars().all(|c| c.is_ascii_hexdigit()));
    }
}

#[test]
fn parse_polled_command_supports_all_9_commands_and_rejects_invalid() {
    assert_eq!(parse_polled_command(b"").unwrap(), None);
    assert_eq!(parse_polled_command(br#"{"command":null}"#).unwrap(), None);

    let cases = [
        (
            br#"{"command":{"id":42,"command":"switch_route","args":{"route_id":"r-nl"}}}"#.as_slice(),
            42,
            GuardCommandKind::SwitchRoute { route_id: Some("r-nl".into()) },
        ),
        (
            br#"{"command":{"id":43,"command":"switch_provider_route","args":{"provider":"claude","route":"system_vpn"}}}"#,
            43,
            GuardCommandKind::SwitchProviderRoute {
                provider: "claude".into(),
                route: "system_vpn".into(),
            },
        ),
        (
            br#"{"command":{"id":44,"command":"enable_killswitch","args":{}}}"#,
            44,
            GuardCommandKind::EnableKillswitch,
        ),
        (
            br#"{"command":{"id":45,"command":"status_snapshot","args":{}}}"#,
            45,
            GuardCommandKind::StatusSnapshot,
        ),
        (
            br#"{"command":{"id":46,"command":"restart_ai_app","args":{"app":"cursor"}}}"#,
            46,
            GuardCommandKind::RestartAiApp { app: "cursor".into() },
        ),
        (
            br#"{"command":{"id":47,"command":"create_bunker_backup","args":{}}}"#,
            47,
            GuardCommandKind::CreateBunkerBackup,
        ),
        (
            br#"{"command":{"id":48,"command":"export_teleport_prompt","args":{}}}"#,
            48,
            GuardCommandKind::ExportTeleportPrompt,
        ),
        (
            br#"{"command":{"id":49,"command":"gateway_feed","args":{}}}"#,
            49,
            GuardCommandKind::GatewayFeed,
        ),
        (
            br#"{"command":{"id":50,"command":"preflight_check","args":{}}}"#,
            50,
            GuardCommandKind::PreflightCheck,
        ),
    ];
    for (raw, expected_id, expected_kind) in cases {
        let parsed = parse_polled_command(raw).unwrap().unwrap();
        assert_eq!(parsed.id, expected_id);
        assert_eq!(parsed.kind, expected_kind);
    }

    assert!(parse_polled_command(br#"{"command":{"id":3,"command":"exec_shell"}}"#).is_err());
    assert!(parse_polled_command(br#"{"command":{"id":0,"command":"status_snapshot"}}"#).is_err());
    assert!(
        parse_polled_command(br#"{"command":{"id":"abc","command":"status_snapshot"}}"#).is_err()
    );
}

#[test]
fn build_heartbeat_payload_honestly_reports_system_vpn_vs_zastava_route() {
    let guard = NetworkGuard::new();
    let health = RouteHealthRegistry::default();

    // 1. Imported key exists in `routes`, but default_route_id is None (System VPN active):
    // must report `system_vpn` and "Ваш системный VPN", NEVER falsely pick routes[0]!
    let mut sys_vpn_data = AppStateData::default();
    sys_vpn_data
        .routes
        .push(sample_route("r-se", "Zastava · Швеция", true));
    sys_vpn_data.default_route_id = None;
    let hb_vpn = build_heartbeat_payload(&sys_vpn_data, &guard, &health, Some(300));
    assert_eq!(hb_vpn.route_kind.as_deref(), Some("system_vpn"));
    assert_eq!(hb_vpn.active_route_id, None);
    assert_eq!(hb_vpn.active_route_label.as_deref(), Some(SYSTEM_VPN_LABEL));
    assert!(
        hb_vpn
            .provider_routes_summary
            .as_deref()
            .unwrap()
            .contains("Claude: системный VPN")
    );
    assert!(
        !hb_vpn
            .provider_routes_summary
            .as_deref()
            .unwrap()
            .contains("Zastava · Швеция")
    );

    // 2. Zastava route active + 1 active 72h quarantine profile
    let mut data = AppStateData::default();
    data.routes.push(sample_route("r-nl", "Личный NL", true));
    data.default_route_id = Some("r-nl".to_string());
    data.v42.survival.last_xray_score = Some(94);
    data.v42.survival.zero_leak_streak_days = 9;
    let now = current_timestamp();
    data.clean_room.profiles.push(CleanRoomProfile {
        id: "cr-1".into(),
        label: "Профиль 1".into(),
        provider: "anthropic".into(),
        browser_engine: "chrome".into(),
        bound_route_id: Some("r-nl".into()),
        last_exit_ip: None,
        last_exit_country: None,
        status: CleanProfileStatus::WarmingUp,
        created_at: now,
        last_opened_at: None,
        warmup_started_at: None,
        launchpad_step: 1,
        completed_checklist: vec![],
        post_payment_quarantine: Some(PostPaymentQuarantine {
            started_at: now.saturating_sub(100),
            expires_at: now + 3600,
            pinned_route_id: Some("r-nl".into()),
            pinned_exit_ip: None,
            pinned_asn: None,
            pinned_country: Some("NL".into()),
            overridden_at: None,
        }),
    });
    health.record_latency("r-nl", 85);

    let hb = build_heartbeat_payload(&data, &guard, &health, Some(1234));
    let val = serde_json::to_value(&hb).unwrap();
    let obj = val.as_object().unwrap();

    assert_eq!(
        obj.get("active_route_id").and_then(|v| v.as_str()),
        Some("r-nl")
    );
    assert_eq!(
        obj.get("active_route_label").and_then(|v| v.as_str()),
        Some("Личный NL")
    );
    assert_eq!(
        obj.get("route_kind").and_then(|v| v.as_str()),
        Some("zastava_route")
    );
    assert_eq!(
        obj.get("quarantine_profiles_count")
            .and_then(|v| v.as_u64()),
        Some(1)
    );
    assert_eq!(
        obj.get("killswitch_active").and_then(|v| v.as_bool()),
        Some(false)
    );
    assert_eq!(
        obj.get("protection_score").and_then(|v| v.as_u64()),
        Some(94)
    );
    assert_eq!(
        obj.get("zero_leak_streak_days").and_then(|v| v.as_u64()),
        Some(9)
    );
    assert_eq!(
        obj.get("uptime_seconds").and_then(|v| v.as_u64()),
        Some(1234)
    );
    assert_eq!(
        obj.get("tunnel_healthy").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(obj.get("latency_ms").and_then(|v| v.as_u64()), Some(85));

    for forbidden in [
        "connected",
        "device_label",
        "manual_killswitch",
        "paused",
        "blocked_leaks_count",
        "routes",
    ] {
        assert!(
            !obj.contains_key(forbidden),
            "heartbeat must not include extra key {forbidden}"
        );
    }
}

#[test]
fn scrub_to_safe_multiline_text_strips_paths_urls_emails_and_prompt_markers() {
    let dirty = "Line 1: /Users/alice/dev/app and C:\\Users\\bob\\doc\nLine 2: https://evil.test/a user@example.com\nLine 3: RESTORE_PROMPT system_prompt prompt";
    let clean = scrub_to_safe_multiline_text(dirty, 1024).unwrap();
    let low = clean.to_ascii_lowercase();
    for forbidden in [
        "://",
        "http:",
        "https:",
        "prompt",
        "system_prompt",
        "/users/",
        "/home/",
        "c:\\",
        "\\",
        "user@example.com",
    ] {
        assert!(
            !low.contains(forbidden),
            "scrubbed output leaked {forbidden}: {clean}"
        );
    }
    assert!(clean.contains('\n'));
    assert!(clean.chars().count() <= 1024);
}

#[test]
fn sanitize_event_payload_and_ack_payload_strip_forbidden_keys_and_nested_values() {
    let dirty = serde_json::json!({
        "route_id": "r-nl",
        "route_label": "https://leak.example/foo",
        "reason": "manual_killswitch",
        "snapshot": {"nested": true},
        "unknown_key": 123,
        "blocked_leaks": 4
    });
    let clean = sanitize_event_payload(dirty);
    assert_eq!(clean.get("route_id").and_then(|v| v.as_str()), Some("r-nl"));
    assert_eq!(
        clean.get("reason").and_then(|v| v.as_str()),
        Some("manual_killswitch")
    );
    assert_eq!(clean.get("blocked_leaks").and_then(|v| v.as_u64()), Some(4));
    assert!(!clean.contains_key("route_label"));
    assert!(!clean.contains_key("snapshot"));
    assert!(!clean.contains_key("unknown_key"));

    let ack = GuardAckPayload {
        command_id: 99,
        ok: true,
        status_text: Some("Переключено".to_string()),
        result: Some(GuardAckResult {
            route_id: Some("r-nl".to_string()),
            route_label: Some("Личный NL".to_string()),
            route_kind: Some("zastava_route".to_string()),
            killswitch_active: Some(false),
            score: Some(95),
            zero_leak_streak_days: Some(12),
            uptime_minutes: Some(45),
            ..GuardAckResult::default()
        }),
    };
    let ack_val = serde_json::to_value(&ack).unwrap();
    let ack_obj = ack_val.as_object().unwrap();
    assert_eq!(ack_obj["command_id"].as_u64(), Some(99));
    assert!(!ack_obj.contains_key("status"));
    assert!(!ack_obj.contains_key("error"));
    assert!(!ack_obj.contains_key("snapshot"));
}

#[test]
fn build_status_snapshot_excludes_ips_credentials_and_sub_urls() {
    let mut data = AppStateData::default();
    data.routes.push(sample_route("r-nl", "Личный NL", true));
    data.routes
        .push(sample_route("r-off", "Отключённый", false));
    data.default_route_id = Some("r-nl".to_string());
    data.v42.survival.last_xray_score = Some(94);
    data.v42.survival.zero_leak_streak_days = 9;
    data.v42.survival.blocked_leaks_count = 2;
    data.v42.guard_bridge.enabled = true;
    data.v42.guard_bridge.device_token_enc = Some("tok-secret-999".to_string());

    let guard = NetworkGuard::new();
    let snap = build_status_snapshot(&data, &guard);
    assert!(snap.connected);
    assert_eq!(snap.active_route_id.as_deref(), Some("r-nl"));
    assert_eq!(snap.active_route_label.as_deref(), Some("Личный NL"));
    assert_eq!(snap.protection_score, 94);
    assert_eq!(snap.zero_leak_streak_days, 9);
    assert_eq!(snap.routes.len(), 1);

    let json = serde_json::to_string(&snap).unwrap();
    for secret in [
        "185.10.20.30",
        "socks5://",
        "secret-token",
        "tok-secret-999",
    ] {
        assert!(!json.contains(secret), "snapshot leaked {secret}");
    }
}

#[test]
fn ordered_enabled_routes_prioritizes_default_and_includes_all_usable_routes() {
    let mut data = AppStateData::default();
    data.routes.push(sample_route("r-first", "Маршрут 1", true));
    data.routes
        .push(sample_route("r-off", "Отключённый", false));
    data.routes
        .push(sample_route("r-default", "Основной", true));
    data.routes.push(sample_route("r-third", "Запасной", true));
    data.default_route_id = Some("r-default".to_string());

    let ordered = ordered_enabled_routes(&data);
    let ids: Vec<&str> = ordered.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(ids, vec!["r-default", "r-first", "r-third"]);
}
