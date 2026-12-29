use super::{
    UtunIfaceAddr, classify_full_vpn_third_party_conflict, detect_non_zastava_utun_in_entries,
    detect_zastava_utun_in_entries, is_third_party_utun_candidate,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn utun_entry(name: &str, ip: IpAddr) -> UtunIfaceAddr {
    UtunIfaceAddr {
        name: name.to_string(),
        is_up_running: true,
        is_loopback: false,
        is_point_to_point: true,
        ip,
    }
}

#[test]
fn excludes_zastava_ipv6_ula_fd00_198_19_126_and_ipv4_addrs() {
    for z_ip in ["198.19.0.1", "fd00:198:19::1", "fd00:198:19::2"] {
        let addr: IpAddr = z_ip.parse().unwrap();
        assert!(
            !is_third_party_utun_candidate("utun6", true, false, true, addr, Some(addr), None),
            "Zastava addr {z_ip} on utun6 must never match third-party candidate"
        );
    }

    // Happ / sing-box / Clash TUN addresses holding the default route MUST be detected
    // as third-party TUN VPNs (not masked as Zastava's own address).
    for ext_ip in ["198.18.0.1", "172.19.0.1"] {
        let addr: IpAddr = ext_ip.parse().unwrap();
        assert!(
            is_third_party_utun_candidate("utun7", true, false, true, addr, Some(addr), None),
            "Third-party TUN addr {ext_ip} holding default route must be detected"
        );
    }

    // Outside /126 still counts as third-party if it holds the default route.
    let outside: IpAddr = "fd00:198:19::4".parse().unwrap();
    assert!(is_third_party_utun_candidate(
        "utun6",
        true,
        false,
        true,
        outside,
        Some(outside),
        None
    ));
}

#[test]
fn auto_excludes_zastava_utun6_even_when_exclude_iface_is_none_or_utun_ne() {
    let v4_zastava: Ipv4Addr = "198.19.0.1".parse().unwrap();
    let v6_zastava: Ipv6Addr = "fd00:198:19::1".parse().unwrap();
    let v6_other_on_utun6: Ipv6Addr = "fd12:3456:789a::1".parse().unwrap();

    let entries = vec![
        utun_entry("utun0", "fe80::1".parse().unwrap()),
        utun_entry("utun6", IpAddr::V4(v4_zastava)),
        utun_entry("utun6", IpAddr::V6(v6_zastava)),
        utun_entry("utun6", IpAddr::V6(v6_other_on_utun6)),
    ];

    assert_eq!(
        detect_zastava_utun_in_entries(&entries),
        Some("utun6".to_string())
    );
    assert_eq!(
        detect_non_zastava_utun_in_entries(
            &entries,
            Some(v4_zastava),
            Some(v6_other_on_utun6),
            None
        ),
        None
    );
    assert_eq!(
        detect_non_zastava_utun_in_entries(
            &entries,
            Some(v4_zastava),
            Some(v6_zastava),
            Some("utun-ne")
        ),
        None
    );
}

#[test]
fn detects_competing_third_party_utun_alongside_zastava_utun6() {
    let v4_zastava: Ipv4Addr = "198.19.0.1".parse().unwrap();
    let v6_zastava: Ipv6Addr = "fd00:198:19::1".parse().unwrap();
    let v4_third_party: Ipv4Addr = "10.8.0.2".parse().unwrap();

    let entries = vec![
        utun_entry("utun6", IpAddr::V4(v4_zastava)),
        utun_entry("utun6", IpAddr::V6(v6_zastava)),
        utun_entry("utun8", IpAddr::V4(v4_third_party)),
    ];

    let detected = detect_non_zastava_utun_in_entries(
        &entries,
        Some(v4_third_party),
        Some(v6_zastava),
        Some("utun-ne"),
    );
    assert_eq!(detected.as_deref(), Some("utun8"));
    assert_eq!(
        classify_full_vpn_third_party_conflict(
            &["V2BOX Pro".to_string()],
            false,
            detected.as_deref()
        ),
        Some("V2BOX Pro (utun8)".to_string())
    );
}
