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
}
