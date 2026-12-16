use super::*;
use crate::clean_room::browser_sandbox::{RunningSandboxProcess, SandboxProcessRegistry};
use crate::clean_room::sandbox_proc::is_sandbox_pid_alive;
use crate::routing::{Entry, EntryProto, Route};
use crate::state::{AppStateData, CleanProfileStatus, CleanRoomProfile};

fn make_profile(
    id: &str,
    label: &str,
    route: Option<&str>,
    status: CleanProfileStatus,
) -> CleanRoomProfile {
    CleanRoomProfile {
        id: id.to_string(),
        label: label.to_string(),
        provider: "anthropic".to_string(),
        browser_engine: "chrome".to_string(),
        bound_route_id: route.map(str::to_string),
        last_exit_ip: None,
        last_exit_country: None,
        status,
        created_at: 1_700_000_000,
        last_opened_at: None,
        warmup_started_at: None,
        launchpad_step: 1,
        completed_checklist: Vec::new(),
        post_payment_quarantine: None,
    }
}

fn make_route(id: &str, label: &str) -> Route {
    Route {
        id: id.to_string(),
        label: label.to_string(),
        country: Some("US".to_string()),
        exit_ip: Some("198.51.100.10".to_string()),
        expires_at: None,
        tier: None,
        quota_gb: None,
        issued_at: None,
        sub_url: None,
        grace_extended: false,
        entries: vec![Entry {
            host: "198.51.100.10".to_string(),
            port: 1080,
            proto: EntryProto::Socks5,
            username: None,
            password: None,
            sni: None,
        }],
        raw_key: "socks5://198.51.100.10:1080".to_string(),
        enabled: true,
        added_at: 1_700_000_000,
    }
}

#[test]
fn resolve_tray_clean_room_summary_covers_empty_direct_route_tainted_and_running() {
    let reg = SandboxProcessRegistry::new();
    let empty_data = AppStateData::default();
    let empty = resolve_tray_clean_room_summary(&empty_data, &reg, |_| false);
    assert_eq!(
        empty,
        TrayCleanRoomSummary {
            profile_id: None,
            profile_label: None,
            route_label: None,
            profile_status: None,
            sandbox_running: false,
        }
    );

    let mut data = AppStateData::default();
    data.routes.push(make_route("route-us", "US Прокси"));
    data.clean_room.profiles.push(make_profile(
        "cr-1",
        "Основная",
        None,
        CleanProfileStatus::Ready,
    ));
    data.clean_room.profiles.push(make_profile(
        "cr-2",
        "Вторая US",
        Some("route-us"),
        CleanProfileStatus::Tainted,
    ));
    data.clean_room.active_profile_id = Some("cr-1".to_string());

    reg.record(
        "cr-1",
        RunningSandboxProcess {
            pid: 4242,
            alias_port: 41200,
            browser_engine: "chrome".to_string(),
        },
    );

    let active_running = resolve_tray_clean_room_summary(&data, &reg, |pid| pid == 4242);
    assert_eq!(active_running.profile_id.as_deref(), Some("cr-1"));
    assert_eq!(active_running.profile_label.as_deref(), Some("Основная"));
    assert_eq!(active_running.route_label.as_deref(), Some("Через ваш VPN"));
    assert_eq!(active_running.profile_status.as_deref(), Some("clean"));
    assert!(active_running.sandbox_running);

    // Dead PID evicts stale registry entry and reports sandbox_running = false.
    let active_dead = resolve_tray_clean_room_summary(&data, &reg, |_| false);
    assert!(!active_dead.sandbox_running);
    assert!(reg.get("cr-1").is_none());

    // Switch active profile to tainted profile with named route.
    data.clean_room.active_profile_id = Some("cr-2".to_string());
    let tainted = resolve_tray_clean_room_summary(&data, &reg, |_| false);
    assert_eq!(tainted.profile_id.as_deref(), Some("cr-2"));
    assert_eq!(tainted.profile_label.as_deref(), Some("Вторая US"));
    assert_eq!(tainted.route_label.as_deref(), Some("US Прокси"));
    assert_eq!(tainted.profile_status.as_deref(), Some("tainted"));
    assert!(!tainted.sandbox_running);
}

#[test]
fn is_sandbox_pid_alive_rejects_zero_and_self_pid_without_spawning() {
    assert!(!is_sandbox_pid_alive(0));
    assert!(!is_sandbox_pid_alive(std::process::id()));
    assert!(!is_sandbox_pid_alive(u32::MAX));
}

#[test]
fn tray_popover_state_deserializes_with_default_clean_room_fields() {
    let legacy_json = r#"{
        "protection_active": true,
        "manual_killswitch": false,
        "paused": false,
        "gate": "open",
        "gate_reason": null,
        "tz_synced": false,
        "home_tz": null,
        "home_tz_label": null,
        "synced_target_tz": null,
        "real_time": null,
        "hour": null,
        "keep_system_tz_on_exit": false,
        "claude_telemetry_active": false,
        "protected_requests": 10,
        "intercepted_leaks": 0,
        "direct_bypassed_requests": 2,
        "popover_visible": true,
        "checks_passed": null,
        "checks_total": null,
        "primary_provider": null
    }"#;
    let parsed: TrayPopoverState = serde_json::from_str(legacy_json).unwrap();
    assert_eq!(parsed.clean_room_profile_id, None);
    assert_eq!(parsed.clean_room_profile_label, None);
    assert_eq!(parsed.clean_room_route_label, None);
    assert_eq!(parsed.clean_room_profile_status, None);
    assert!(!parsed.clean_room_sandbox_running);
    assert_eq!(parsed.ai_exit_label, None);
    assert_eq!(parsed.ai_exit_country, None);
    assert_eq!(parsed.ai_exit_tz, None);
    assert_eq!(parsed.direct_exit_label, None);
    assert_eq!(parsed.direct_exit_tz, None);
    assert!(!parsed.is_selective_ai_route);
    assert_eq!(parsed.third_party_vpn_conflict, None);
    assert!(!parsed.vpn_connected);
    assert!(!parsed.default_route_is_direct);
    assert!(parsed.key_routed_providers.is_empty());
}

#[test]
fn split_exit_status_separates_selective_zastava_us_route_from_direct_minsk_tz() {
    use crate::auditor::{NetworkTelemetry, ProviderId};

    let mut data = AppStateData::default();
    data.routes.push(make_route("route-us", "Zastava · США"));
    data.provider_routes
        .insert("anthropic".to_string(), "route-us".to_string());

    let direct_tel = NetworkTelemetry {
        ip: "198.51.100.2".into(),
        country_code: "BY".into(),
        hostname: None,
        asn: None,
        org: None,
        isp: None,
        timezone: Some("Europe/Minsk".into()),
        resolved_at: 1_700_000_000,
    };
    let route_tel = NetworkTelemetry {
        ip: "198.51.100.10".into(),
        country_code: "US".into(),
        hostname: None,
        asn: None,
        org: None,
        isp: None,
        timezone: Some("America/New_York".into()),
        resolved_at: 1_700_000_000,
    };

    // 1. Selective US key + direct Europe/Minsk + OS TZ Europe/Minsk + tz_synced=false:
    //    must NEVER claim synced_target_tz = Europe/Minsk or tz_matches_exit = true!
    let split = resolve_tray_exit_status(
        &data,
        Some(ProviderId::Anthropic),
        Some(&direct_tel),
        Some("Europe/Minsk"),
        Some(&route_tel),
        false,
        None,
        Some("Europe/Minsk"),
    );
    assert!(split.is_selective_ai_route);
    assert_eq!(split.ai_exit_label.as_deref(), Some("США"));
    assert_eq!(split.ai_exit_country.as_deref(), Some("US"));
    assert_eq!(split.ai_exit_tz.as_deref(), Some("America/New_York"));
    assert_eq!(split.direct_exit_tz.as_deref(), Some("Europe/Minsk"));
    assert_eq!(split.direct_exit_label.as_deref(), Some("Минск"));
    assert_eq!(
        split.effective_target_tz.as_deref(),
        Some("America/New_York")
    );
    assert!(!split.tz_matches_exit);

    // 2. Selective US key without route telemetry yet: effective_target_tz stays None, never Minsk.
    let no_route_tel = resolve_tray_exit_status(
        &data,
        Some(ProviderId::Anthropic),
        Some(&direct_tel),
        Some("Europe/Minsk"),
        None,
        false,
        None,
        Some("Europe/Minsk"),
    );
    assert!(no_route_tel.is_selective_ai_route);
    assert_eq!(no_route_tel.ai_exit_label.as_deref(), Some("США"));
    assert_eq!(no_route_tel.effective_target_tz, None);
    assert!(!no_route_tel.tz_matches_exit);
    assert_eq!(no_route_tel.direct_exit_tz.as_deref(), Some("Europe/Minsk"));

    // 3. When OS TZ is synced to America/New_York, tz_matches_exit becomes true.
    let synced = resolve_tray_exit_status(
        &data,
        Some(ProviderId::Anthropic),
        Some(&direct_tel),
        Some("Europe/Minsk"),
        Some(&route_tel),
        true,
        Some("America/New_York"),
        Some("America/New_York"),
    );
    assert!(synced.tz_matches_exit);

    // 4. Direct ("Через ваш VPN") keeps direct exit and tz_matches_exit=true when OS TZ matches.
    data.provider_routes.clear();
    let direct = resolve_tray_exit_status(
        &data,
        Some(ProviderId::Anthropic),
        Some(&direct_tel),
        Some("Europe/Minsk"),
        None,
        false,
        None,
        Some("Europe/Minsk"),
    );
    assert!(!direct.is_selective_ai_route);
    assert_eq!(direct.ai_exit_label.as_deref(), Some("Через ваш VPN"));
    assert_eq!(direct.ai_exit_tz.as_deref(), Some("Europe/Minsk"));
    assert_eq!(direct.direct_exit_label, None);
    assert_eq!(direct.direct_exit_tz, None);
    assert!(direct.tz_matches_exit);
}

#[test]
fn tray_exit_status_honestly_labels_vpn_and_hybrid_key_providers() {
    use crate::auditor::{NetworkTelemetry, ProviderId};

    let mut data = AppStateData::default();
    let mut nl_route = make_route("route-nl", "Zastava · Нидерланды");
    nl_route.country = Some("NL".to_string());
    data.routes.push(nl_route);
    data.default_route_id = None;
    data.provider_routes
        .insert("antigravity".to_string(), "route-nl".to_string());

    let direct_tel = NetworkTelemetry {
        ip: "198.51.100.2".into(),
        country_code: "RU".into(),
        hostname: None,
        asn: None,
        org: None,
        isp: None,
        timezone: Some("Europe/Moscow".into()),
        resolved_at: 1_700_000_000,
    };
    let nl_tel = NetworkTelemetry {
        ip: "198.51.100.10".into(),
        country_code: "NL".into(),
        hostname: None,
        asn: None,
        org: None,
        isp: None,
        timezone: Some("Europe/Amsterdam".into()),
        resolved_at: 1_700_000_000,
    };

    // Hybrid: primary_provider=Anthropic (Direct/VPN), Antigravity on NL key, vpn_connected=true.
    let hybrid = resolve_tray_exit_status_with_vpn(
        &data,
        Some(ProviderId::Anthropic),
        Some(&direct_tel),
        Some("Europe/Moscow"),
        Some(&nl_tel),
        false,
        None,
        Some("Europe/Moscow"),
        true,
    );
    assert!(hybrid.is_selective_ai_route);
    assert_eq!(hybrid.ai_exit_label.as_deref(), Some("Нидерланды"));
    assert_eq!(hybrid.direct_exit_label.as_deref(), Some("Через ваш VPN"));
    assert!(routing::is_default_route_direct(&data));
    assert_eq!(
        routing::hybrid_key_routed_providers(&data),
        vec!["Antigravity".to_string()]
    );

    // Pure "Через текущий VPN" with vpn_connected=true: both labels report "Через ваш VPN".
    data.provider_routes.clear();
    let vpn_all = resolve_tray_exit_status_with_vpn(
        &data,
        Some(ProviderId::Anthropic),
        Some(&direct_tel),
        Some("Europe/Moscow"),
        None,
        false,
        None,
        Some("Europe/Moscow"),
        true,
    );
    assert!(!vpn_all.is_selective_ai_route);
    assert_eq!(vpn_all.ai_exit_label.as_deref(), Some("Через ваш VPN"));
    assert_eq!(vpn_all.direct_exit_label.as_deref(), Some("Через ваш VPN"));
    assert!(routing::hybrid_key_routed_providers(&data).is_empty());
}

#[test]
fn cold_start_without_exit_tz_marks_tz_exit_pending_instead_of_mismatch() {
    use crate::auditor::ProviderId;

    let data = AppStateData::default();
    let cold = resolve_tray_exit_status_with_vpn(
        &data,
        Some(ProviderId::Anthropic),
        None,
        None,
        None,
        false,
        None,
        Some("Europe/Moscow"),
        false,
    );
    assert_eq!(cold.ai_exit_tz, None);
    assert_eq!(cold.direct_exit_tz, None);
    assert_eq!(cold.effective_target_tz, None);
    assert!(!cold.tz_matches_exit);
    assert!(cold.tz_exit_pending);
}
