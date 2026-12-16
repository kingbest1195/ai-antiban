use super::*;
use crate::sysproxy::fs::FakeFs;
use crate::sysproxy::platform::{
    FakePlatform, clear_tmutil_cache_for_test, is_active_physical_interface_addr, is_path_excluded,
    mark_tmutil_excluded,
};
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;
use std::time::Instant;

#[test]
fn skips_virtual_bridges_and_inactive_links_leaving_only_active_wifi() {
    let p = FakePlatform::new();
    let wifi_svc = wifi();
    let unplugged_usb = ServiceId::new("en5", "USB 10/100/1000 LAN", "USB 10/100/1000 LAN");
    let tb_bridge = ServiceId::new("bridge0", "Thunderbolt Bridge", "Thunderbolt Bridge");
    let bt_pan = ServiceId::new("en7", "Bluetooth PAN", "Bluetooth PAN");

    p.add_service(wifi_svc.clone());
    p.add_service(unplugged_usb.clone());
    p.add_service(tb_bridge.clone());
    p.add_service(bt_pan.clone());
    // Only en0 has an active carrier + valid non-link-local IP.
    p.set_active_physical_devices(&["en0"]);

    let mut j = open(&FakeFs::new());
    let rep = enable_pac(&mut j, &p, PAC).unwrap();
    assert_eq!(rep.configured, vec!["Wi-Fi".to_string()]);
    assert!(!touched(&p, &unplugged_usb));
    assert!(!touched(&p, &tb_bridge));
    assert!(!touched(&p, &bt_pan));
    assert_eq!(p.pac_of(&wifi_svc).enabled, Some(true));
}

#[test]
fn no_active_physical_link_defers_cleanly_without_admin_auth_or_only_vpn_error() {
    let p = FakePlatform::new();
    p.add_service(wifi());
    p.set_active_physical_devices(&[]);

    let mut j = open(&FakeFs::new());
    let rep = enable_pac(&mut j, &p, PAC).unwrap();
    assert!(rep.os_pac_deferred);
    assert!(rep.configured.is_empty());
    assert_eq!(p.os_writes(), 0);
}

#[test]
fn active_physical_interface_addr_filters_link_local_down_and_virtual_devs() {
    use std::net::IpAddr;
    let lan_v4: IpAddr = "192.168.1.42".parse().unwrap();
    let link_local_v4: IpAddr = "169.254.10.20".parse().unwrap();
    let link_local_v6: IpAddr = "fe80::1".parse().unwrap();
    let public_v6: IpAddr = "2001:db8::1".parse().unwrap();

    assert!(is_active_physical_interface_addr(
        "en0", true, false, lan_v4
    ));
    assert!(is_active_physical_interface_addr(
        "en0", true, false, public_v6
    ));
    assert!(!is_active_physical_interface_addr(
        "en0", false, false, lan_v4
    ));
    assert!(!is_active_physical_interface_addr(
        "en5",
        true,
        false,
        link_local_v4
    ));
    assert!(!is_active_physical_interface_addr(
        "en5",
        true,
        false,
        link_local_v6
    ));
    assert!(!is_active_physical_interface_addr(
        "bridge0", true, false, lan_v4
    ));
    assert!(!is_active_physical_interface_addr(
        "awdl0", true, false, lan_v4
    ));
    assert!(!is_active_physical_interface_addr(
        "utun4", true, false, lan_v4
    ));
    assert!(!is_active_physical_interface_addr(
        "lo0", true, true, lan_v4
    ));
}

#[test]
fn third_party_vpn_conflict_is_reported_and_cleared_when_resolved() {
    let p = FakePlatform::new();
    p.add_service(wifi());
    let _vpn = p.add_vpn_service("TunnelBear", true);
    p.set_effective_pac(Some("http://127.0.0.1:9999/other.pac"), false);

    let mut j = open(&FakeFs::new());
    let diag_state = Mutex::new(None);
    let noted = AtomicBool::new(false);
    let mut logs = Vec::new();
    let rep = super::super::apply::apply_pac_with_options(
        &mut j,
        &p,
        PAC,
        Some((&HealGuard::new(), Instant::now())),
        &diag_state,
        &noted,
        false,
        &mut |c, m| logs.push(format!("[{c}] {m}")),
    )
    .unwrap();

    let conflict = rep.vpn_conflict.expect("expected TunnelBear conflict");
    assert_eq!(conflict.vpn_name, "TunnelBear");
    assert_eq!(conflict.effective_pac_enabled, Some(false));
    assert!(!conflict.effective_url_matches);
    assert!(conflict.summary.contains("TunnelBear"));

    // Once effective_proxy matches Zastava PAC, conflict clears.
    p.set_effective_pac(Some(PAC), true);
    let rep_clean = super::super::apply::apply_pac_with_options(
        &mut j,
        &p,
        PAC,
        Some((&HealGuard::new(), Instant::now())),
        &diag_state,
        &noted,
        false,
        &mut |_, _| {},
    )
    .unwrap();
    assert!(rep_clean.vpn_conflict.is_none());
}

#[test]
fn journal_marks_tmutil_excluded_persistently_across_reopens_and_marker_file() {
    let fs = FakeFs::new();
    let p = FakePlatform::new();
    {
        let mut j = open(&fs);
        j.apply(
            &p,
            &Resource::UserEnv {
                name: "TEST_TM".into(),
            },
            Value::Env(Some("1".into())),
        )
        .unwrap();
        assert_eq!(
            p.calls()
                .iter()
                .filter(|c| *c == "exclude_from_backup")
                .count(),
            1
        );
    }
    p.clear_calls();
    // Reopening journal in same Fs must skip exclude_from_backup because tmutil_excluded mark persisted.
    let mut j2 = open(&fs);
    j2.apply(
        &p,
        &Resource::UserEnv {
            name: "TEST_TM_2".into(),
        },
        Value::Env(Some("2".into())),
    )
    .unwrap();
    assert!(
        !p.calls().iter().any(|c| c == "exclude_from_backup"),
        "expected persistent tmutil_excluded mark to skip re-excluding: {:?}",
        p.calls()
    );

    clear_tmutil_cache_for_test();
    let tmp = tempfile::tempdir().unwrap();
    assert!(!is_path_excluded(tmp.path()));
    mark_tmutil_excluded(tmp.path());
    assert!(is_path_excluded(tmp.path()));
    clear_tmutil_cache_for_test();
    std::fs::write(
        tmp.path()
            .join(crate::sysproxy::platform::TMUTIL_MARKER_FILE),
        b"1\n",
    )
    .unwrap();
    assert!(is_path_excluded(tmp.path()));
}
