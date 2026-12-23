//! End-to-End tests for F0.4 Windows Zero-LOLBin VPN advisory and F0.2 `direct_vpn_compat_hint`.

use std::sync::Arc;
use tempfile::tempdir;
use zastava_lib::commands::tray_window::should_suppress_vpn_conflict_for_test;
use zastava_lib::proxy::server::vpn_conflict::{IF_TYPE_TUNNEL, classify_windows_vpn_advisory};
use zastava_lib::proxy::{CoverageSnapshot, CoverageTracker, NetworkGuard, WindowsVpnAdvisory};
use zastava_lib::routing::{Entry, EntryProto, Route};
use zastava_lib::state::AppState;
use zastava_lib::win_native::network::AdapterInfo;

fn adapter(friendly: &str, desc: &str, raw: &str, is_up: bool, if_type: u32) -> AdapterInfo {
    AdapterInfo {
        friendly_name: friendly.to_string(),
        description: desc.to_string(),
        adapter_name: raw.to_string(),
        is_up,
        if_type,
        ipv4_addrs: Vec::new(),
        ipv6_addrs: Vec::new(),
        dns_servers: Vec::new(),
    }
}

#[test]
fn windows_vpn_advisory_classifier_covers_hiddify_outline_service_and_wininet_heal() {
    // 1. Clean host (only LAN + noisy Hyper-V/Teredo + down VPN) -> None.
    let clean = vec![
        adapter("Ethernet", "Intel Ethernet", "{eth}", true, 6),
        adapter(
            "vEthernet (WSL)",
            "Hyper-V Virtual Ethernet",
            "{wsl}",
            true,
            6,
        ),
        adapter(
            "Teredo",
            "Microsoft Teredo Tunneling",
            "{ter}",
            true,
            IF_TYPE_TUNNEL,
        ),
        adapter("Hiddify Down", "Hiddify Tunnel", "{hid-down}", false, 53),
    ];
    assert_eq!(classify_windows_vpn_advisory(&clean, false, false), None);

    // 2. Hiddify + AmneziaVPN active + OutlineService + WIN_HEAL suspended.
    let active = vec![
        adapter("Ethernet", "Intel Ethernet", "{eth}", true, 6),
        adapter("Hiddify Next", "sing-box TUN", "{hid}", true, 53),
        adapter("AmneziaVPN", "AmneziaWG", "{amz}", true, IF_TYPE_TUNNEL),
        adapter("Hiddify Next", "Duplicate", "{hid2}", true, 53),
    ];
    let adv: WindowsVpnAdvisory = classify_windows_vpn_advisory(&active, true, true)
        .expect("advisory must be emitted when Hiddify + OutlineService + WIN_HEAL active");
    assert_eq!(
        adv.adapters,
        vec!["Hiddify Next".to_string(), "AmneziaVPN".to_string()]
    );
    assert!(adv.outline_service_running);
    assert!(adv.wininet_heal_suspended);
    let summary = adv.summary.as_deref().unwrap();
    assert!(summary.contains("Hiddify Next"), "{summary}");
    assert!(summary.contains("AmneziaVPN"), "{summary}");
    assert!(summary.contains("приостановлено"), "{summary}");

    // 3. OutlineService alone without VPN adapters still triggers advisory.
    let outline_only = classify_windows_vpn_advisory(&clean, true, false)
        .expect("OutlineService alone must trigger advisory");
    assert!(outline_only.adapters.is_empty());
    assert!(outline_only.outline_service_running);
    assert!(!outline_only.wininet_heal_suspended);
    assert!(
        outline_only
            .summary
            .as_deref()
            .is_some_and(|s| s.contains("Outline"))
    );

    // 4. WIN_HEAL suspended alone still triggers advisory.
    let heal_only = classify_windows_vpn_advisory(&clean, false, true)
        .expect("wininet_heal_suspended alone must trigger advisory");
    assert!(heal_only.wininet_heal_suspended);
    assert!(heal_only.summary.is_some());

    // 5. CoverageSnapshot serde roundtrip & legacy compatibility.
    let mut snap_val = serde_json::json!({
        "sysproxy_enabled": true,
        "cli_protection_enabled": false,
        "cli_mode": "ai_only",
        "chained_proxy": null,
        "gateway_addr": "127.0.0.1:8899",
        "pac_url": "http://127.0.0.1:8899/proxy.pac",
        "generated_at_ms": 1_700_000_000_000u64,
        "apps": []
    });
    let legacy: CoverageSnapshot = serde_json::from_value(snap_val.clone()).unwrap();
    assert_eq!(legacy.windows_vpn_advisory, None);
    assert!(!legacy.direct_vpn_compat_hint);

    snap_val["windows_vpn_advisory"] = serde_json::to_value(&adv).unwrap();
    snap_val["direct_vpn_compat_hint"] = serde_json::json!(true);
    let modern: CoverageSnapshot = serde_json::from_value(snap_val).unwrap();
    assert_eq!(modern.windows_vpn_advisory, Some(adv));
    assert!(modern.direct_vpn_compat_hint);
}

#[tokio::test]
async fn direct_vpn_compat_hint_tracks_direct_mode_split_tunnel_and_offline_while_vpn_conflict_is_none()
 {
    let dir = tempdir().unwrap();
    let state = AppState::load_or_default(dir.path().join("state.json"));
    let guard = Arc::new(NetworkGuard::new());

    // Initially online -> no hint.
    let data = state.get_data().await;
    assert_eq!(
        CoverageTracker::compute_direct_vpn_compat_hint(&data, &guard),
        (true, false, false)
    );
    assert!(should_suppress_vpn_conflict_for_test(&data));

    // Enabling split_tunnel_mode reflects in compute_direct_vpn_compat_hint.
    state.set_split_tunnel_mode(true).await.unwrap();
    let data_split = state.get_data().await;
    assert_eq!(
        CoverageTracker::compute_direct_vpn_compat_hint(&data_split, &guard),
        (true, true, false)
    );
    state.set_split_tunnel_mode(false).await.unwrap();

    // Binding a zastava:// key switches out of Direct mode -> direct_mode == false.
    let route = Route {
        id: "r-zastava-nl".to_string(),
        label: "Zastava NL".to_string(),
        country: Some("NL".to_string()),
        exit_ip: None,
        expires_at: None,
        tier: None,
        quota_gb: None,
        issued_at: None,
        sub_url: None,
        grace_extended: false,
        entries: vec![Entry {
            proto: EntryProto::Socks5,
            host: "127.0.0.1".to_string(),
            port: 1080,
            username: None,
            password: None,
            sni: None,
        }],
        raw_key: "zastava://demo-key".to_string(),
        enabled: true,
        added_at: 0,
    };
    state.upsert_route(route).await.unwrap();
    state.set_default_route(Some("r-zastava-nl")).await.unwrap();
    let data_key = state.get_data().await;
    assert_eq!(
        CoverageTracker::compute_direct_vpn_compat_hint(&data_key, &guard),
        (false, false, false)
    );
}
