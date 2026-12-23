use super::*;
use crate::sysproxy::platform::FakePlatform;
use std::collections::HashMap;

fn empty_stats() -> state::GatewayStatsSnapshot {
    state::GatewayStatsSnapshot {
        protected_ai_requests: 0,
        intercepted_leaks: 0,
        direct_bypassed_requests: 0,
        active_ai_tunnels: 0,
        uptime_seconds: 1,
        last_protected_host: None,
        recent_events: Vec::new(),
    }
}

#[test]
fn diagnostic_bundle_populates_os_pac_effective_from_platform_and_keeps_serde_compat() {
    let data = state::AppStateData::default();
    let stats = empty_stats();

    let platform_match = FakePlatform::new();
    platform_match.set_effective_pac(Some("http://127.0.0.1:8899/proxy.pac"), true);
    let bundle_match = build_sanitized_diagnostic_bundle_with_platform(
        &data,
        &stats,
        &HashMap::new(),
        true,
        false,
        8899,
        None,
        &[],
        &platform_match,
    );
    assert_eq!(bundle_match.os_pac_effective, Some(true));

    let platform_vpn = FakePlatform::new();
    platform_vpn.set_effective_pac(Some("http://10.0.0.1:9999/vpn.pac"), true);
    let bundle_vpn = build_sanitized_diagnostic_bundle_with_platform(
        &data,
        &stats,
        &HashMap::new(),
        true,
        false,
        8899,
        None,
        &[],
        &platform_vpn,
    );
    assert_eq!(bundle_vpn.os_pac_effective, Some(false));

    let platform_disabled = FakePlatform::new();
    platform_disabled.set_effective_pac(Some("http://127.0.0.1:8899/proxy.pac"), false);
    let bundle_disabled = build_sanitized_diagnostic_bundle_with_platform(
        &data,
        &stats,
        &HashMap::new(),
        true,
        false,
        8899,
        None,
        &[],
        &platform_disabled,
    );
    assert_eq!(bundle_disabled.os_pac_effective, Some(false));

    // Unreadable / non-macOS / dry-run -> None, and port 0 -> None.
    let platform_unknown = FakePlatform::new();
    let bundle_unknown = build_sanitized_diagnostic_bundle_with_platform(
        &data,
        &stats,
        &HashMap::new(),
        true,
        false,
        8899,
        None,
        &[],
        &platform_unknown,
    );
    assert_eq!(bundle_unknown.os_pac_effective, None);

    let bundle_zero_port = build_sanitized_diagnostic_bundle_with_platform(
        &data,
        &stats,
        &HashMap::new(),
        true,
        false,
        0,
        None,
        &[],
        &platform_match,
    );
    assert_eq!(bundle_zero_port.os_pac_effective, None);

    // Legacy JSON without `os_pac_effective` deserializes cleanly with None.
    let mut val = serde_json::to_value(&bundle_match).unwrap();
    assert_eq!(val["os_pac_effective"], serde_json::json!(true));
    val.as_object_mut().unwrap().remove("os_pac_effective");
    let legacy: DiagnosticBundle = serde_json::from_value(val).unwrap();
    assert_eq!(legacy.os_pac_effective, None);
}
