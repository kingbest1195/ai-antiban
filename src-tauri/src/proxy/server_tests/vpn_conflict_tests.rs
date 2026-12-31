use super::super::vpn_conflict::{classify_macos_vpn_conflict, detect_windows_vpn_conflict};
use crate::win_native::network::AdapterInfo;

fn adapter(friendly: &str, desc: &str, name: &str, is_up: bool, if_type: u32) -> AdapterInfo {
    AdapterInfo {
        friendly_name: friendly.to_string(),
        description: desc.to_string(),
        adapter_name: name.to_string(),
        is_up,
        if_type,
        ipv4_addrs: vec![],
        ipv6_addrs: vec![],
        dns_servers: vec![],
    }
}

#[test]
fn windows_vpn_conflict_classifier_handles_markers_tunnel_type_and_noise() {
    let normal_only = vec![
        adapter("Ethernet", "Intel Ethernet", "{eth}", true, 6),
        adapter(
            "Teredo Tunneling Pseudo-Interface",
            "Microsoft Teredo",
            "{ter}",
            true,
            131,
        ),
        adapter(
            "vEthernet (WSL)",
            "Hyper-V Virtual Ethernet Adapter",
            "{wsl}",
            true,
            6,
        ),
        adapter("AmneziaVPN", "AmneziaWG Tunnel", "{amz-down}", false, 53),
    ];
    assert_eq!(detect_windows_vpn_conflict(&normal_only), None);

    for marker in [
        "Wintun Userspace Tunnel",
        "WireGuard Tunnel",
        "TAP-Windows Adapter V9",
        "OpenVPN Data Channel",
        "AmneziaVPN",
        "Happ TUN",
        "Hiddify Next",
        "sing-box TUN",
        "singbox_tun",
        "Clash Meta",
        "xray-tun",
        "v2rayN",
        "NordLynx",
        "ProtonVPN",
        "Mullvad Tunnel",
        "ExpressVPN Tap",
        "Outline-TAP",
    ] {
        let list = vec![
            adapter("Wi-Fi", "Intel Wi-Fi", "{wifi}", true, 71),
            adapter("VPN", marker, "{vpn}", true, 53),
        ];
        assert_eq!(
            detect_windows_vpn_conflict(&list).as_deref(),
            Some("VPN"),
            "marker {marker} must trigger conflict"
        );
    }

    let tunnel_type = vec![adapter("CustomTunnel", "Some Adapter", "{tun}", true, 131)];
    assert_eq!(
        detect_windows_vpn_conflict(&tunnel_type).as_deref(),
        Some("CustomTunnel")
    );
}

#[test]
fn macos_vpn_conflict_classifier_handles_names_and_temp_dns() {
    assert_eq!(classify_macos_vpn_conflict(&[], false), None);
    assert_eq!(
        classify_macos_vpn_conflict(&[], true).as_deref(),
        Some("активный туннель (временные DNS)")
    );
    assert_eq!(
        classify_macos_vpn_conflict(&["AmneziaVPN".to_string(), "WireGuard".to_string()], true)
            .as_deref(),
        Some("AmneziaVPN, WireGuard")
    );
}

#[test]
fn windows_vpn_advisory_populates_conflict_and_avoids_core_tunnel_jargon() {
    use super::super::vpn_conflict::{
        classify_windows_vpn_advisory, vpn_conflict_info_from_windows_advisory,
    };

    let adapters = vec![adapter(
        "happ-xray",
        "Wintun Userspace Tunnel",
        "{hx}",
        true,
        131,
    )];
    for (outline_running, heal_suspended) in [(false, false), (true, false), (false, true)] {
        let adv = classify_windows_vpn_advisory(&adapters, outline_running, heal_suspended)
            .expect("happ-xray must produce advisory");
        let summary = adv.summary.as_deref().expect("summary");
        assert!(
            !summary.contains("Core Tunnel"),
            "must not contain Core Tunnel jargon: {summary}"
        );
        assert!(
            summary.contains("Покрыть весь интернет") && summary.contains("встроенный туннель"),
            "must use human Russian phrasing: {summary}"
        );

        let conflict = vpn_conflict_info_from_windows_advisory(Some(&adv), true)
            .expect("conflict info must be populated consistently");
        assert_eq!(conflict.vpn_name, "happ-xray");
        assert_eq!(conflict.vpn_names, vec!["happ-xray".to_string()]);
        assert_eq!(conflict.summary, summary);
        assert!(conflict.browser_pac_policy_active);
    }

    assert_eq!(vpn_conflict_info_from_windows_advisory(None, false), None);
}
