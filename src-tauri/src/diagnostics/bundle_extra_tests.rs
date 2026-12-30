use super::*;
use crate::sysproxy::platform::{FakePlatform, PacState, ServiceId};

#[test]
fn v50_summary_and_os_pac_physical_applied_populate_and_keep_serde_compat() {
    let mut data = state::AppStateData::default();
    data.v50.transport_mode = state::CoreTunnelTransportMode::Auto;
    data.v50.tunnel_active_primary = true;
    record_tunnel_status_snapshot("running", "tun_gated", true, Some("err from 203.0.113.7"));

    let platform = FakePlatform::new();
    // Global scutil --proxy points to V2Box/VPN while Wi-Fi has Zastava PAC applied.
    platform.set_effective_pac(Some("http://10.0.0.2:1080/vpn.pac"), true);
    let wifi = ServiceId::new("en0", "Wi-Fi", "Wi-Fi");
    platform.add_service(wifi.clone());
    platform.set_active_physical_devices(&["en0"]);
    platform.seed_pac(
        &wifi,
        PacState {
            enabled: Some(true),
            url: Some("http://127.0.0.1:8899/proxy.pac".to_string()),
        },
    );
    let stats = state::GatewayStatsSnapshot {
        protected_ai_requests: 0,
        intercepted_leaks: 0,
        direct_bypassed_requests: 0,
        active_ai_tunnels: 0,
        uptime_seconds: 1,
        last_protected_host: None,
        recent_events: Vec::new(),
    };

    let bundle = build_sanitized_diagnostic_bundle_with_platform(
        &data,
        &stats,
        &HashMap::new(),
        true,
        false,
        8899,
        None,
        &[],
        &platform,
    );
    assert_eq!(bundle.os_pac_effective, Some(false));
    assert_eq!(bundle.os_pac_physical_applied, Some(true));
    assert_eq!(bundle.v50_summary.tunnel_state.as_deref(), Some("running"));
    assert_eq!(
        bundle.v50_summary.active_backend.as_deref(),
        Some("tun_gated")
    );
    assert_eq!(
        bundle.v50_summary.transport_mode,
        state::CoreTunnelTransportMode::Auto
    );
    assert!(bundle.v50_summary.tun_elevated);
    assert!(bundle.v50_summary.tunnel_active_primary);
    assert!(
        bundle
            .v50_summary
            .last_error
            .as_deref()
            .is_some_and(|e| !e.contains("203.0.113.7")),
        "last_error must mask IP addresses: {:?}",
        bundle.v50_summary.last_error
    );

    // Legacy JSON missing all new v50_summary fields and os_pac_physical_applied deserializes cleanly.
    let mut json = serde_json::to_value(&bundle).unwrap();
    let obj = json.as_object_mut().unwrap();
    obj.remove("os_pac_physical_applied");
    let v50 = obj["v50_summary"].as_object_mut().unwrap();
    for k in [
        "tunnel_state",
        "active_backend",
        "transport_mode",
        "tun_elevated",
        "tunnel_active_primary",
        "last_error",
    ] {
        v50.remove(k);
    }
    let legacy: DiagnosticBundle = serde_json::from_value(json).unwrap();
    assert_eq!(legacy.os_pac_physical_applied, None);
    assert_eq!(legacy.v50_summary.tunnel_state, None);
    assert_eq!(legacy.v50_summary.active_backend, None);
    assert!(!legacy.v50_summary.tun_elevated);
    assert!(!legacy.v50_summary.tunnel_active_primary);
    assert_eq!(legacy.v50_summary.last_error, None);
}

#[test]
fn windows_os_version_formatting_and_snapshot_extraction() {
    assert_eq!(
        format_windows_os_version(
            Some("Windows 10 Pro"),
            Some("24H2"),
            Some("26100"),
            Some(2605),
        )
        .as_deref(),
        Some("Windows 11 Pro 24H2 (26100.2605)")
    );
    assert_eq!(
        format_windows_os_version(
            Some("Windows 10 Home"),
            Some("22H2"),
            Some("19045"),
            Some(5131),
        )
        .as_deref(),
        Some("Windows 10 Home 22H2 (19045.5131)")
    );
    assert_eq!(
        format_windows_os_version(None, None, Some("22631"), None).as_deref(),
        Some("Windows (22631)")
    );
    assert_eq!(format_windows_os_version(Some(" "), None, None, None), None);

    let win_lines = vec![
        "active_adapters: Ethernet".to_string(),
        "windows_version: Windows 11 Pro 24H2 (26100.2605)".to_string(),
    ];
    assert_eq!(
        extract_os_version_from_snapshot(&win_lines).as_deref(),
        Some("Windows 11 Pro 24H2 (26100.2605)")
    );

    let mac_lines = vec!["macos_version: 15.2 (24C101)".to_string()];
    assert_eq!(
        extract_os_version_from_snapshot(&mac_lines).as_deref(),
        Some("15.2 (24C101)")
    );

    assert_eq!(
        extract_os_version_from_snapshot(&["windows_version:   ".to_string()]),
        None
    );
}

#[test]
fn mihomo_wintun_log_tail_is_sanitized_and_serde_compatible() {
    assert_eq!(sanitize_mihomo_wintun_log_tail(None), None);
    assert_eq!(
        sanitize_mihomo_wintun_log_tail(Some("   \n\t ".into())),
        None
    );
    let cleaned = sanitize_mihomo_wintun_log_tail(Some(
        "level=error msg=\"dial 203.0.113.9:443 failed\"".into(),
    ))
    .expect("tail");
    assert!(!cleaned.contains("203.0.113.9"), "{cleaned}");

    let data = state::AppStateData::default();
    let stats = state::GatewayStatsSnapshot {
        protected_ai_requests: 0,
        intercepted_leaks: 0,
        direct_bypassed_requests: 0,
        active_ai_tunnels: 0,
        uptime_seconds: 1,
        last_protected_host: None,
        recent_events: Vec::new(),
    };
    let platform = FakePlatform::new();
    let mut bundle = build_sanitized_diagnostic_bundle_with_platform(
        &data,
        &stats,
        &HashMap::new(),
        false,
        false,
        8899,
        None,
        &[],
        &platform,
    );
    assert_eq!(bundle.mihomo_wintun_log_tail, None);
    let json_without = serde_json::to_value(&bundle).unwrap();
    assert!(json_without.get("mihomo_wintun_log_tail").is_none());
    let legacy: DiagnosticBundle = serde_json::from_value(json_without).unwrap();
    assert_eq!(legacy.mihomo_wintun_log_tail, None);

    bundle.mihomo_wintun_log_tail = Some(cleaned.clone());
    let roundtrip: DiagnosticBundle =
        serde_json::from_value(serde_json::to_value(&bundle).unwrap()).unwrap();
    assert_eq!(roundtrip.mihomo_wintun_log_tail, Some(cleaned));
}
