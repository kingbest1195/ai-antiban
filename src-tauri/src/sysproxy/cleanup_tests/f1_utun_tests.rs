use super::*;
use crate::sysproxy::fs::FakeFs;
use crate::sysproxy::journal::{Journal, Outcome, Resource, Value};
use crate::sysproxy::platform::{
    FakePlatform, PacState, PlatOp, is_active_kernel_tunnel_candidate,
};
use crate::sysproxy::{AMNEZIA_EXIT_WARNING_TEXT, should_warn_amnezia_exit_with};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn our_pac() -> Value {
    Value::Pac(PacState {
        url: Some("http://127.0.0.1:8899/proxy.pac".into()),
        enabled: Some(true),
    })
}

fn setup_wifi_with_our_pac(fs: &FakeFs, p: &FakePlatform) -> Journal {
    p.add_service(wifi());
    p.seed_pac(
        &wifi(),
        PacState {
            url: None,
            enabled: Some(false),
        },
    );
    let mut j = open(fs);
    j.apply(p, &Resource::Pac { service: wifi() }, our_pac())
        .unwrap();
    j
}

#[test]
fn kernel_tunnel_candidate_accepts_amnezia_full_and_split_tunnel_and_rejects_apple_link_local() {
    let routed_v6 = "2001:db8:1::2".parse::<Ipv6Addr>().unwrap();
    let other_v6 = "2001:db8:2::9".parse::<Ipv6Addr>().unwrap();
    let link_local_v6 = "fe80::1".parse::<Ipv6Addr>().unwrap();

    // AmneziaWG full-tunnel / split-tunnel IPv4 on utun4 (IFF_UP | IFF_RUNNING | IFF_POINTOPOINT).
    assert!(is_active_kernel_tunnel_candidate(
        "utun4",
        true,
        false,
        true,
        IpAddr::V4(Ipv4Addr::new(10, 8, 1, 2)),
        None,
    ));
    // Tun / PPP active tunnel also qualifies.
    assert!(is_active_kernel_tunnel_candidate(
        "tun0",
        true,
        false,
        true,
        IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)),
        None,
    ));
    // Routed IPv6 matching default UDP route qualifies.
    assert!(is_active_kernel_tunnel_candidate(
        "utun4",
        true,
        false,
        true,
        IpAddr::V6(routed_v6),
        Some(routed_v6),
    ));

    // Apple system utun0..utun3 with fe80:: link-local MUST return false even if passed as default_v6.
    for apple_utun in ["utun0", "utun1", "utun2", "utun3"] {
        assert!(!is_active_kernel_tunnel_candidate(
            apple_utun,
            true,
            false,
            true,
            IpAddr::V6(link_local_v6),
            Some(link_local_v6),
        ));
    }
    // Non-routed global IPv6 not matching default UDP route returns false.
    assert!(!is_active_kernel_tunnel_candidate(
        "utun5",
        true,
        false,
        true,
        IpAddr::V6(other_v6),
        Some(routed_v6),
    ));
    // Link-local 169.254.0.0/16, loopback, unspecified, missing IFF_POINTOPOINT, down, or physical en0 -> false.
    assert!(!is_active_kernel_tunnel_candidate(
        "utun4",
        true,
        false,
        true,
        IpAddr::V4(Ipv4Addr::new(169, 254, 1, 2)),
        None,
    ));
    assert!(!is_active_kernel_tunnel_candidate(
        "utun4",
        true,
        false,
        true,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        None,
    ));
    assert!(!is_active_kernel_tunnel_candidate(
        "utun4",
        true,
        false,
        true,
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        None,
    ));
    assert!(!is_active_kernel_tunnel_candidate(
        "utun4",
        true,
        false,
        false,
        IpAddr::V4(Ipv4Addr::new(10, 8, 1, 2)),
        None,
    ));
    assert!(!is_active_kernel_tunnel_candidate(
        "utun4",
        false,
        false,
        true,
        IpAddr::V4(Ipv4Addr::new(10, 8, 1, 2)),
        None,
    ));
    assert!(!is_active_kernel_tunnel_candidate(
        "en0",
        true,
        false,
        false,
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
        None,
    ));
}

#[test]
fn amnezia_utun_restores_and_migrates_physical_pac_without_false_temp_dns_deferred() {
    let (fs, p) = (FakeFs::new(), FakePlatform::new());
    let mut j = setup_wifi_with_our_pac(&fs, &p);
    // Simulate amneziawg-go: NOT in scutil --nc list and NOT in networksetup -listnetworkserviceorder,
    // holds temp DNS on Wi-Fi, and exposes an active kernel utun interface.
    p.set_temp_dns(true);
    p.set_active_kernel_tunnel(true);

    let rep = restore_with_probe(&mut j, &p, Scope::All, None);
    assert!(!rep.has_failures(), "{:?}", rep.items);
    assert!(!rep.restore_deferred_by_vpn_dns());
    assert_eq!(p.pac_of(&wifi()).enabled, Some(false));
    assert_eq!(p.pac_of(&wifi()).url, None);
    assert!(j.is_empty());
    drop(j);

    // Legacy 1.3.x signed PAC on physical Wi-Fi also clears cleanly under active utun without deferring.
    p.seed_pac(
        &wifi(),
        PacState {
            url: Some("http://127.0.0.1:8899/proxy.pac".into()),
            enabled: Some(true),
        },
    );
    let mut j2 = open(&fs);
    let mig = migrate_legacy_pac(&mut j2, &p, None, false);
    assert_eq!(mig.len(), 1);
    assert_eq!(mig[0].outcome, Outcome::Restored);
    assert_eq!(p.pac_of(&wifi()).enabled, Some(false));
    assert!(j2.has_mark(LEGACY_MIGRATION_MARK));
}

#[test]
fn non_utun_vpns_and_temp_dns_errors_strictly_keep_temp_dns_protection_on_macos() {
    if !cfg!(target_os = "macos") {
        return;
    }
    for vpn_name in ["Cisco IPSec", "Office L2TP", "Corp IKEv2"] {
        let (fs, p) = (FakeFs::new(), FakePlatform::new());
        let mut j = setup_wifi_with_our_pac(&fs, &p);
        let _vpn = p.add_vpn_service(vpn_name, true);
        p.set_temp_dns(true);
        // Active kernel utun is false for Cisco / L2TP / IKEv2 (and Apple link-local utun0-utun3).
        p.set_active_kernel_tunnel(false);

        let rep = restore_with_probe(&mut j, &p, Scope::All, None);
        assert!(
            rep.restore_deferred_by_vpn_dns(),
            "{vpn_name} must preserve temp_dns protection"
        );
        assert!(rep.is_only_vpn_dns_deferred());
        assert_eq!(p.pac_of(&wifi()).enabled, Some(true));
        assert!(!j.is_empty());
    }

    // temp_dns_overrides() == Err(...) must ALWAYS defer even if kernel tunnel is reported.
    let (fs, p) = (FakeFs::new(), FakePlatform::new());
    let mut j = setup_wifi_with_our_pac(&fs, &p);
    p.set_active_kernel_tunnel(true);
    p.fail_next(PlatOp::TempDns);
    let rep = restore_with_probe(&mut j, &p, Scope::All, None);
    assert!(rep.restore_deferred_by_vpn_dns());
    assert_eq!(p.pac_of(&wifi()).enabled, Some(true));
}

#[test]
fn windows_cfg_guard_skips_temp_dns_and_never_defers_restore() {
    assert!(!super::super::restore::should_check_temp_dns(false, true));
    assert!(super::super::restore::should_check_temp_dns(true, true));
    assert!(!super::super::restore::should_check_temp_dns(true, false));

    if !cfg!(target_os = "macos") {
        let (fs, p) = (FakeFs::new(), FakePlatform::new());
        let mut j = setup_wifi_with_our_pac(&fs, &p);
        p.set_temp_dns(true);
        p.fail_next(PlatOp::TempDns);
        p.clear_calls();
        let rep = restore_with_probe(&mut j, &p, Scope::All, None);
        assert!(!rep.has_failures());
        assert!(!rep.restore_deferred_by_vpn_dns());
        assert!(!p.calls().iter().any(|c| c.starts_with("temp_dns")));
    }
}

#[test]
fn amnezia_exit_warning_is_macos_only_and_never_triggers_for_windows_or_happ() {
    assert!(AMNEZIA_EXIT_WARNING_TEXT.contains("AmneziaVPN"));
    assert!(should_warn_amnezia_exit_with(
        true,
        false,
        true,
        true,
        Some("/Applications/AmneziaVPN.app/Contents/MacOS/amneziawg-go utun4"),
    ));
    // Never on Windows, even if Amnezia or Happ is present.
    assert!(!should_warn_amnezia_exit_with(
        false,
        false,
        true,
        true,
        Some("amneziawg-go"),
    ));
    // Never for Happ or non-Amnezia tunnels.
    assert!(!should_warn_amnezia_exit_with(
        true,
        false,
        true,
        true,
        Some("/Applications/Happ.app/Contents/MacOS/Happ"),
    ));
    // Never when restore itself was already deferred (notify_restore_deferred covers that).
    assert!(!should_warn_amnezia_exit_with(
        true,
        true,
        true,
        true,
        Some("amneziawg-go"),
    ));
    // Never when temp_dns or kernel tunnel is absent.
    assert!(!should_warn_amnezia_exit_with(
        true,
        false,
        false,
        true,
        Some("amneziawg-go"),
    ));
    assert!(!should_warn_amnezia_exit_with(
        true,
        false,
        true,
        false,
        Some("amneziawg-go"),
    ));
}
