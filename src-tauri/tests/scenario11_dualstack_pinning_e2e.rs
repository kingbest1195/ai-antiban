//! Scenario 11 E2E tests (`F10`):
//! - Dual-stack `confirm_provider_session` IPv4 anchoring
//! - Windows `/64` TUN masking & asymmetric `WIN_IFACE_DEBOUNCE` (0ms IPv4/drop vs 2000ms IPv6 flip)
//! - Multi-IP / 2-relay pinning and `trusted_exceptions` switching without `PINNED_IP_MISMATCH` or `TRAVEL_ASN_JUMP_SAME_COUNTRY`

use std::sync::Arc;
use std::time::{Duration, Instant};

use zastava_lib::auditor::history::{
    evaluate_impossible_travel_for_state, evaluate_ip_pinning_for_state,
};
use zastava_lib::auditor::{Auditor, CheckStatus, NetworkTelemetry, ProviderId};
use zastava_lib::proxy::NetworkGuard;
use zastava_lib::proxy::guard::{
    Gate, ProbeFn, WinIfaceDebounceState, format_windows_interfaces_signature,
    stabilize_windows_interfaces_for_test,
};
use zastava_lib::proxy::hold_queue::HoldQueue;
use zastava_lib::state::{AppState, IpHistoryEntry};
use zastava_lib::win_native::network::AdapterInfo;

#[tokio::test]
async fn scenario11_confirm_provider_session_anchors_ipv6_telemetry_to_ipv4_probe_family() {
    zastava_lib::sysproxy::force_os_dry_run();
    let auditor = Auditor::new().expect("auditor");
    let guard = Arc::new(NetworkGuard::new());
    let state = AppState::new_in_memory();
    let probe: ProbeFn = Arc::new(|| Box::pin(async { Some("198.51.100.10".to_string()) }));
    guard.start_with_test_env(
        auditor,
        state,
        Arc::new(HoldQueue::new()),
        Some(probe),
        None,
    );

    let tel_v6 = NetworkTelemetry {
        ip: "2001:db8:42::9".to_string(),
        country_code: "NL".to_string(),
        hostname: None,
        asn: Some(24940),
        org: Some("Hetzner".to_string()),
        isp: None,
        timezone: None,
        resolved_at: 1_700_000_000,
    };

    guard
        .confirm_provider_session("anthropic", Some(&tel_v6))
        .await;
    assert_eq!(
        guard.current_observed_ip().await.as_deref(),
        Some("198.51.100.10")
    );
    // Next regular probe tick returning IPv4 "198.51.100.10" matches the anchored baseline and keeps Gate::Open.
    guard.tick_test().await;
    assert_eq!(guard.gate(), Gate::Open);
}

#[test]
fn scenario11_windows_tun_masks_ipv6_to_64_and_asymmetric_win_iface_debounce() {
    let wifi = AdapterInfo {
        friendly_name: "Wi-Fi".to_string(),
        description: "Intel Wi-Fi 6".to_string(),
        adapter_name: "{WIFI}".to_string(),
        is_up: true,
        if_type: 71,
        ipv4_addrs: vec!["192.168.1.20".to_string()],
        ipv6_addrs: vec![],
        dns_servers: vec![],
    };
    let mut happ_a = AdapterInfo {
        friendly_name: "Happ TUN".to_string(),
        description: "Wintun Userspace Tunnel".to_string(),
        adapter_name: "{HAPP-TUN}".to_string(),
        is_up: true,
        if_type: 131,
        ipv4_addrs: vec!["10.7.0.2".to_string()],
        ipv6_addrs: vec!["fd00:10:20:30::1111".to_string()],
        dns_servers: vec![],
    };
    let mut happ_b = happ_a.clone();
    happ_b.ipv6_addrs = vec!["fd00:10:20:30::9999".to_string()];

    // Rotating /128 inside the same /64 on a Windows tunnel adapter produces the exact same signature.
    let sig_a = format_windows_interfaces_signature(&[wifi.clone(), happ_a.clone()]);
    let sig_b = format_windows_interfaces_signature(&[wifi.clone(), happ_b]);
    assert_eq!(sig_a, sig_b);
    assert!(sig_a.contains("{HAPP-TUN}=fd00:10:20:30::/64"));

    // Asymmetric WIN_IFACE_DEBOUNCE:
    let mut st = WinIfaceDebounceState::default();
    let t0 = Instant::now();
    let udp_v4 = "192.168.1.20|192.168.1.20|2001:db8:1::/64";
    let udp_ips_a = ["192.168.1.20", "192.168.1.20", "2001:db8:1::1"];

    // Initial baseline established.
    let s0 = stabilize_windows_interfaces_for_test(
        &mut st,
        &[wifi.clone(), happ_a.clone()],
        &udp_ips_a,
        udp_v4,
        t0,
    );
    assert!(s0.contains("{HAPP-TUN}=10.7.0.2"));
    assert!(s0.contains("{HAPP-TUN}=fd00:10:20:30::/64"));

    // Non-default IPv6 prefix flip on Happ TUN while IPv4 is alive is debounced for 2000ms
    // (even if udp_sig's IPv6 component also flipped).
    happ_a.ipv6_addrs = vec!["fd00:10:20:31::1111".to_string()];
    let udp_v6_flipped = "192.168.1.20|192.168.1.20|2001:db8:2::/64";
    let s_debounced = stabilize_windows_interfaces_for_test(
        &mut st,
        &[wifi.clone(), happ_a.clone()],
        &udp_ips_a,
        udp_v6_flipped,
        t0 + Duration::from_millis(200),
    );
    assert_eq!(
        s_debounced, s0,
        "IPv6 tunnel flip must debounce inside 2000ms"
    );

    // Once >=2000ms passes with the same candidate, it surfaces.
    let s_settled = stabilize_windows_interfaces_for_test(
        &mut st,
        &[wifi.clone(), happ_a.clone()],
        &udp_ips_a,
        udp_v6_flipped,
        t0 + Duration::from_millis(2201),
    );
    assert!(s_settled.contains("{HAPP-TUN}=fd00:10:20:31::/64"));

    // Dropping the tunnel interface or its IPv4 surfaces IMMEDIATELY at 0ms (1ms later).
    happ_a.ipv4_addrs.clear();
    let s_v4_drop = stabilize_windows_interfaces_for_test(
        &mut st,
        &[wifi, happ_a],
        &udp_ips_a,
        udp_v6_flipped,
        t0 + Duration::from_millis(2202),
    );
    assert!(!s_v4_drop.contains("{HAPP-TUN}=10.7.0.2"));
}

#[tokio::test]
async fn scenario11_multi_ip_2relay_pinning_and_trusted_exceptions_avoid_mismatch_and_asn_jump() {
    let state = AppState::new_in_memory();
    let ip_a = "185.10.10.10";
    let ip_b = "95.217.1.1";
    let ip_c = "45.10.10.10";

    // 1. Multi-IP pin on "default" (2-relay exit pair IP_A <-> IP_B in NL with different ASNs).
    state.set_strict_pinning_enabled(true).await.unwrap();
    state.add_pinned_ip_for("default", ip_a).await.unwrap();
    state.add_pinned_ip_for("default", ip_b).await.unwrap();

    let st_pinned = state.get_data().await;
    assert_eq!(st_pinned.pinned_ip.as_deref(), Some(ip_a));
    assert_eq!(
        st_pinned.pinned_ips.get("default").map(String::as_str),
        Some(ip_a)
    );
    assert_eq!(
        st_pinned.pinned_ips_for_provider("anthropic", false),
        vec![ip_a.to_string(), ip_b.to_string()]
    );

    let now = 200_000;
    let history_a = vec![IpHistoryEntry::new(ip_a, "NL", Some(20473), now - 600)];

    for active_ip in [ip_a, ip_b] {
        let (pin_res, is_pinned) =
            evaluate_ip_pinning_for_state(&st_pinned, ProviderId::Anthropic, active_ip, None);
        assert!(is_pinned);
        assert_eq!(pin_res.status, CheckStatus::Ok);
        assert_eq!(pin_res.code, "PINNED_IP_MATCH");

        let travel_res = evaluate_impossible_travel_for_state(
            &history_a,
            &st_pinned,
            "NL",
            Some(active_ip),
            Some(if active_ip == ip_a { 20473 } else { 24940 }),
            now,
            ProviderId::Anthropic,
            false,
            false,
        );
        assert_ne!(travel_res.code, "TRAVEL_ASN_JUMP_SAME_COUNTRY");
        assert_eq!(travel_res.status, CheckStatus::Ok);
    }

    // Untrusted 3rd IP still fails strict pinning and triggers ASN jump!
    let (bad_pin, bad_is_pinned) =
        evaluate_ip_pinning_for_state(&st_pinned, ProviderId::Anthropic, ip_c, None);
    assert!(!bad_is_pinned);
    assert_eq!(bad_pin.code, "PINNED_IP_MISMATCH");
    let bad_travel = evaluate_impossible_travel_for_state(
        &history_a,
        &st_pinned,
        "NL",
        Some(ip_c),
        Some(99999),
        now,
        ProviderId::Anthropic,
        false,
        false,
    );
    assert_eq!(bad_travel.code, "TRAVEL_ASN_JUMP_SAME_COUNTRY");

    // 2. Trusted exceptions for IP_A <-> IP_B without pins also avoid PINNED_IP_MISMATCH and TRAVEL_ASN_JUMP_SAME_COUNTRY.
    state.clear_all_pinned_ips().await.unwrap();
    state
        .add_trusted_exception("anthropic", ip_a)
        .await
        .unwrap();
    state
        .add_trusted_exception("anthropic", ip_b)
        .await
        .unwrap();
    let st_exc = state.get_data().await;
    let (exc_pin, exc_ok) =
        evaluate_ip_pinning_for_state(&st_exc, ProviderId::Anthropic, ip_b, None);
    assert!(exc_ok);
    assert_eq!(exc_pin.status, CheckStatus::Ok);
    let exc_travel = evaluate_impossible_travel_for_state(
        &history_a,
        &st_exc,
        "NL",
        Some(ip_b),
        Some(24940),
        now,
        ProviderId::Anthropic,
        false,
        false,
    );
    assert_eq!(exc_travel.status, CheckStatus::Ok);
    assert_ne!(exc_travel.code, "TRAVEL_ASN_JUMP_SAME_COUNTRY");
}
