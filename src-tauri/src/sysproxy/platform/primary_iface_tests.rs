use std::net::Ipv4Addr;

use super::{
    ServiceIpv4Candidate, is_physical_non_tunnel_name, is_routable_physical_ipv4,
    rank_getifaddrs_ipv4_interface, rank_service_ipv4_interface,
};

#[test]
fn rank_service_ipv4_handles_utun6_default_with_en0_physical_underneath() {
    let candidates = vec![
        ServiceIpv4Candidate {
            service_id: "VPN-UTUN".to_string(),
            interface_name: "utun6".to_string(),
            has_router: true,
        },
        ServiceIpv4Candidate {
            service_id: "WIFI-EN0".to_string(),
            interface_name: "en0".to_string(),
            has_router: true,
        },
        ServiceIpv4Candidate {
            service_id: "NO-ROUTER-EN1".to_string(),
            interface_name: "en1".to_string(),
            has_router: false,
        },
    ];
    let order = vec!["VPN-UTUN".to_string(), "WIFI-EN0".to_string()];
    assert_eq!(
        rank_service_ipv4_interface(Some("utun6"), &candidates, &order).as_deref(),
        Some("en0")
    );
    assert_eq!(
        rank_service_ipv4_interface(None, &candidates, &order).as_deref(),
        Some("en0")
    );
    // When Global PrimaryInterface is already physical, return it directly.
    assert_eq!(
        rank_service_ipv4_interface(Some("en5"), &candidates, &order).as_deref(),
        Some("en5")
    );
}

#[test]
fn rank_service_ipv4_respects_service_order_then_en0_preference() {
    let candidates = vec![
        ServiceIpv4Candidate {
            service_id: "WIFI-EN0".to_string(),
            interface_name: "en0".to_string(),
            has_router: true,
        },
        ServiceIpv4Candidate {
            service_id: "ETH-EN5".to_string(),
            interface_name: "en5".to_string(),
            has_router: true,
        },
        ServiceIpv4Candidate {
            service_id: "BRIDGE-0".to_string(),
            interface_name: "bridge0".to_string(),
            has_router: true,
        },
    ];
    // Ethernet ordered ahead of Wi-Fi in macOS ServiceOrder wins.
    assert_eq!(
        rank_service_ipv4_interface(
            Some("utun4"),
            &candidates,
            &["ETH-EN5".to_string(), "WIFI-EN0".to_string()],
        )
        .as_deref(),
        Some("en5")
    );
    // With empty ServiceOrder, en0 wins over en5 and bridge0.
    assert_eq!(
        rank_service_ipv4_interface(None, &candidates, &[]).as_deref(),
        Some("en0")
    );
    // Entries without a Router are ignored.
    let no_routers = vec![
        ServiceIpv4Candidate {
            service_id: "WIFI-EN0".to_string(),
            interface_name: "en0".to_string(),
            has_router: false,
        },
        ServiceIpv4Candidate {
            service_id: "VPN-UTUN".to_string(),
            interface_name: "utun6".to_string(),
            has_router: true,
        },
    ];
    assert_eq!(
        rank_service_ipv4_interface(Some("utun6"), &no_routers, &[]),
        None
    );
}

#[test]
fn getifaddrs_ranking_filters_fake_ip_loopback_link_local_reserved_and_prefers_en0() {
    let candidates = vec![
        ("utun6".to_string(), Ipv4Addr::new(198, 19, 0, 1)),
        ("utun4".to_string(), Ipv4Addr::new(10, 8, 0, 2)),
        ("lo0".to_string(), Ipv4Addr::new(127, 0, 0, 1)),
        ("en1".to_string(), Ipv4Addr::new(169, 254, 12, 34)),
        ("en2".to_string(), Ipv4Addr::new(198, 18, 0, 5)),
        ("en3".to_string(), Ipv4Addr::new(240, 0, 0, 2)),
        ("en4".to_string(), Ipv4Addr::new(192, 168, 1, 50)),
        ("en0".to_string(), Ipv4Addr::new(192, 168, 1, 42)),
        ("bridge0".to_string(), Ipv4Addr::new(192, 168, 2, 1)),
    ];
    assert_eq!(
        rank_getifaddrs_ipv4_interface(&candidates).as_deref(),
        Some("en0")
    );
    let no_en0 = vec![
        ("bridge0".to_string(), Ipv4Addr::new(192, 168, 2, 1)),
        ("en5".to_string(), Ipv4Addr::new(10, 0, 1, 20)),
    ];
    assert_eq!(
        rank_getifaddrs_ipv4_interface(&no_en0).as_deref(),
        Some("en5")
    );
    assert!(!is_routable_physical_ipv4(Ipv4Addr::new(198, 18, 0, 1)));
    assert!(!is_routable_physical_ipv4(Ipv4Addr::new(198, 19, 255, 254)));
    assert!(is_routable_physical_ipv4(Ipv4Addr::new(198, 20, 0, 1)));
    assert!(!is_routable_physical_ipv4(Ipv4Addr::new(240, 0, 0, 1)));
    assert!(!is_routable_physical_ipv4(Ipv4Addr::new(169, 254, 1, 1)));
    assert!(!is_routable_physical_ipv4(Ipv4Addr::new(127, 0, 0, 1)));
    assert!(!is_routable_physical_ipv4(Ipv4Addr::new(0, 1, 2, 3)));
    assert!(!is_physical_non_tunnel_name("utun6"));
    assert!(is_physical_non_tunnel_name("en0"));
}
