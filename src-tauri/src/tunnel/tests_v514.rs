//! Unit & live `mihomo -t` contract tests for v5.1.4 P0-1 (Windows Wintun IPv6 capture+reject)
//! and P0-2 (IP-only DNS, `#<iface>` policy binding, server `/32` exclude, gateway-aware adapter
//! selection, and start+tail `mihomo-wintun.log` reader).

use super::compile_mihomo::{MihomoCompileOptions, compile_mihomo_for_os};
use super::network_refresh::{WindowsAdapterCandidate, select_windows_physical_adapter};
use super::parser::{ParsedProxyNode, ProxyProtocol};
use super::wintun_helper_ops::{mihomo_wintun_log_path, read_mihomo_wintun_log_head_and_tail_in};
use crate::diagnostics::{MIHOMO_WINTUN_LOG_HEAD_BYTES, MIHOMO_WINTUN_LOG_TAIL_BYTES};
use crate::state::CoreTunnelMode;

fn rules_of(val: &serde_json::Value) -> Vec<&str> {
    val["rules"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|x| x.as_str())
        .collect()
}

fn strs_of(val: &serde_json::Value) -> Vec<&str> {
    val.as_array()
        .unwrap()
        .iter()
        .filter_map(|x| x.as_str())
        .collect()
}

#[test]
fn v514_windows_wintun_ipv6_capture_reject_and_server_32_exclude() {
    let nodes = vec![
        ParsedProxyNode::new(
            "Panel",
            ProxyProtocol::Vless,
            "russia-panel.nomadnocode.com",
            443,
        ),
        ParsedProxyNode::new("LitV4", ProxyProtocol::Vless, "176.124.200.100", 443),
        ParsedProxyNode::new("LitV6", ProxyProtocol::Vless, "2001:db8::99", 443),
    ];
    let opts = MihomoCompileOptions {
        mode: CoreTunnelMode::FullVpnExceptRu,
        tun_enabled: true,
        primary_interface: Some("Ethernet".to_string()),
        // Simulate resolved domain proxy IP + poisoned ISP IP (must be dropped).
        bypass_ips: vec!["185.10.10.77".to_string(), "10.10.34.36".to_string()],
        ..Default::default()
    };
    let compiled = compile_mihomo_for_os(&nodes, &opts, false, true);
    let v = &compiled.value;

    assert_eq!(v["ipv6"], true);
    assert_eq!(
        v["tun"]["inet6-address"],
        serde_json::json!(["fdfe:dcba:9876::1/126"])
    );
    assert_eq!(v["dns"]["ipv6"], false);

    let excl = strs_of(&v["tun"]["route-exclude-address"]);
    assert!(excl.contains(&"176.124.200.100/32"), "excl={excl:?}");
    assert!(excl.contains(&"185.10.10.77/32"), "excl={excl:?}");
    assert!(excl.contains(&"2001:db8::99/128"), "excl={excl:?}");
    assert!(!excl.contains(&"10.10.34.36/32"), "excl={excl:?}");

    let rules = rules_of(v);
    let reject_v6 = rules
        .iter()
        .position(|r| *r == "IP-CIDR6,::/0,REJECT,no-resolve")
        .expect("IP-CIDR6,::/0,REJECT,no-resolve");
    for direct_first in [
        "IP-CIDR6,::1/128,DIRECT,no-resolve",
        "IP-CIDR6,fe80::/10,DIRECT,no-resolve",
        "IP-CIDR6,fc00::/7,DIRECT,no-resolve",
        "IP-CIDR6,ff00::/8,DIRECT,no-resolve",
        "IP-CIDR6,2001:db8::99/128,DIRECT,no-resolve",
        "IP-CIDR,176.124.200.100/32,DIRECT,no-resolve",
        "IP-CIDR,185.10.10.77/32,DIRECT,no-resolve",
        "IP-CIDR,77.88.8.8/32,DIRECT,no-resolve",
        "IP-CIDR,77.88.8.1/32,DIRECT,no-resolve",
        "DOMAIN,russia-panel.nomadnocode.com,DIRECT",
    ] {
        let pos = rules
            .iter()
            .position(|r| *r == direct_first)
            .unwrap_or_else(|| panic!("missing rule {direct_first}"));
        assert!(pos < reject_v6, "{direct_first} must precede ::/0 REJECT");
    }

    // SmartAiTunnel on Windows and macOS NE keep ipv6=false without inet6-address/::/0 REJECT.
    let win_smart = compile_mihomo_for_os(
        &nodes,
        &MihomoCompileOptions {
            mode: CoreTunnelMode::SmartAiTunnel,
            tun_enabled: true,
            ..Default::default()
        },
        false,
        true,
    );
    assert_eq!(win_smart.value["ipv6"], false);
    assert!(win_smart.value["tun"].get("inet6-address").is_none());
    assert!(!rules_of(&win_smart.value).contains(&"IP-CIDR6,::/0,REJECT,no-resolve"));
}

#[test]
fn v514_dns_has_no_domain_doh_and_binds_ru_policy_to_interface() {
    let nodes = vec![ParsedProxyNode::new(
        "NL",
        ProxyProtocol::Vless,
        "176.124.200.100",
        443,
    )];
    let compiled = compile_mihomo_for_os(
        &nodes,
        &MihomoCompileOptions {
            mode: CoreTunnelMode::FullVpnExceptRu,
            tun_enabled: true,
            primary_interface: Some("Wi-Fi".to_string()),
            ..Default::default()
        },
        false,
        true,
    );
    let dns = &compiled.value["dns"];
    for field in [
        "default-nameserver",
        "proxy-server-nameserver",
        "direct-nameserver",
        "nameserver",
    ] {
        for entry in strs_of(&dns[field]) {
            assert!(
                !entry.contains("common.dot.dns.yandex.net") && !entry.contains("dns.google"),
                "poison-prone domain DoH found in {field}: {entry}"
            );
        }
    }
    let policy = dns["nameserver-policy"].as_object().unwrap();
    for (k, val) in policy {
        for entry in strs_of(val) {
            assert!(
                !entry.contains("common.dot.dns.yandex.net") && !entry.contains("dns.google"),
                "poison-prone domain DoH found in nameserver-policy[{k}]: {entry}"
            );
            assert!(
                entry.ends_with("#Wi-Fi"),
                "nameserver-policy[{k}] must bind to #Wi-Fi in FullVpnExceptRu: {entry}"
            );
        }
    }
}

#[test]
fn v514_select_windows_physical_adapter_prefers_best_gateway_and_rejects_unrouted() {
    let mk = |if_index, if_type, is_up, name: &str, desc: &str, v4_gw, v6_gw, metric| {
        WindowsAdapterCandidate {
            if_index,
            if_type,
            is_up,
            friendly_name: name.to_string(),
            description: desc.to_string(),
            has_ipv4: true,
            has_ipv6: v6_gw,
            has_ipv4_gateway: v4_gw,
            has_ipv6_gateway: v6_gw,
            ipv4_metric: metric,
        }
    };

    // Unrouted LAN adapter and virtual adapters must never be selected over Wi-Fi with gateway.
    let list = vec![
        mk(
            1,
            6,
            true,
            "VirtualBox Host-Only",
            "VirtualBox",
            true,
            false,
            1,
        ),
        mk(2, 6, true, "LAN-NoGW", "Realtek PCIe", false, false, 5),
        mk(3, 6, true, "Ethernet-Dock", "USB GbE", true, false, 35),
        mk(4, 71, true, "Wi-Fi", "Intel AX211", true, false, 50),
        mk(5, 131, true, "Meta", "Wintun", true, true, 1),
    ];
    assert_eq!(
        select_windows_physical_adapter(&list, Some(4)).as_deref(),
        Some("Wi-Fi")
    );
    // If GetBestInterface points to Wintun (5), fall back to lowest-metric gateway physical NIC (3).
    assert_eq!(
        select_windows_physical_adapter(&list, Some(5)).as_deref(),
        Some("Ethernet-Dock")
    );
    // No gateway on any physical NIC -> None (let mihomo auto-detect).
    let no_gw = vec![
        mk(2, 6, true, "LAN-NoGW", "Realtek PCIe", false, false, 5),
        mk(5, 131, true, "Meta", "Wintun", true, true, 1),
    ];
    assert_eq!(select_windows_physical_adapter(&no_gw, Some(5)), None);
    // IPv6-only gateway fallback works if no IPv4 gateway exists.
    let v6_only = vec![mk(7, 71, true, "Wi-Fi6", "Intel AX211", false, true, 25)];
    assert_eq!(
        select_windows_physical_adapter(&v6_only, None).as_deref(),
        Some("Wi-Fi6")
    );
}

#[test]
fn v514_wintun_log_head_and_tail_preserves_start_and_end_with_marker() {
    assert_eq!(MIHOMO_WINTUN_LOG_HEAD_BYTES, 4096);
    assert_eq!(MIHOMO_WINTUN_LOG_TAIL_BYTES, 12288);

    let dir = tempfile::tempdir().unwrap();
    let path = mihomo_wintun_log_path(dir.path());
    assert_eq!(
        read_mihomo_wintun_log_head_and_tail_in(dir.path(), 8, 8),
        None
    );
    std::fs::write(&path, b"").unwrap();
    assert_eq!(
        read_mihomo_wintun_log_head_and_tail_in(dir.path(), 8, 8),
        None
    );
    assert_eq!(
        read_mihomo_wintun_log_head_and_tail_in(dir.path(), 0, 0),
        None
    );

    // Smaller than combined cap: returned verbatim with no truncation marker.
    std::fs::write(&path, b"START-OK\nEND-OK").unwrap();
    assert_eq!(
        read_mihomo_wintun_log_head_and_tail_in(dir.path(), 16, 16).as_deref(),
        Some("START-OK\nEND-OK")
    );

    // Larger than head+tail: preserves startup head + marker + final tail.
    let mut payload = String::from("HEAD-1234-");
    payload.push_str(&"X".repeat(100));
    payload.push_str("-TAIL-5678");
    std::fs::write(&path, payload.as_bytes()).unwrap();
    let out = read_mihomo_wintun_log_head_and_tail_in(dir.path(), 10, 10).unwrap();
    assert!(out.starts_with("HEAD-1234-"), "out={out:?}");
    assert!(out.ends_with("-TAIL-5678"), "out={out:?}");
    assert!(out.contains("... [truncated 100 bytes] ..."), "out={out:?}");
}

#[test]
fn v514_real_mihomo_accepts_ipv6_capture_reject_and_ip_doh_interface_binding() {
    let mihomo = std::path::Path::new("/Applications/Zastava.app/Contents/Resources/mihomo");
    if !mihomo.is_file() {
        eprintln!("skipping real mihomo -t validation: binary not installed");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let nodes = super::parser::parse_profile(
        "vless://11111111-2222-3333-4444-555555555555@176.124.200.100:443?type=tcp&security=reality&sni=example.com&pbk=MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY&flow=xtls-rprx-vision#NL",
    )
    .unwrap()
    .nodes;
    let compiled = compile_mihomo_for_os(
        &nodes,
        &MihomoCompileOptions {
            mode: CoreTunnelMode::FullVpnExceptRu,
            tun_enabled: true,
            primary_interface: Some("en0".to_string()),
            bypass_ips: vec!["185.10.10.77".to_string()],
            controller_secret: "secret-v514".to_string(),
            ..Default::default()
        },
        false,
        true,
    );
    let cfg = dir.path().join("win-v514-wintun.yaml");
    std::fs::write(&cfg, &compiled.yaml).unwrap();
    let output = std::process::Command::new(mihomo)
        .args([
            "-d",
            dir.path().to_str().unwrap(),
            "-t",
            "-f",
            cfg.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "mihomo -t failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn non_ascii_and_spaced_iface_names_skip_dns_fragment_and_pass_mihomo_check() {
    use super::compile_mihomo::{MihomoCompileOptions, compile_mihomo_for_os};
    use super::os_bypass_presets::is_safe_mihomo_dns_iface_fragment;
    use crate::state::CoreTunnelMode;
    use std::path::Path;

    for ok_iface in ["en0", "Wi-Fi", "Ethernet", "eth0", "utun0"] {
        assert!(is_safe_mihomo_dns_iface_fragment(ok_iface), "{ok_iface}");
    }
    let nodes = super::parser::parse_profile(
        "vless://11111111-2222-3333-4444-555555555555@185.10.10.42:443?type=tcp&security=reality&sni=example.com&pbk=MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY&flow=xtls-rprx-vision#NL",
    )
    .unwrap()
    .nodes;
    for bad_iface in [
        "Eth#1",
        "Eth&1",
        "Eth=1",
        "Eth?1",
        "Eth/1",
        "Local Area Connection",
        "Беспроводная сеть",
    ] {
        assert!(!is_safe_mihomo_dns_iface_fragment(bad_iface), "{bad_iface}");
        let compiled = compile_mihomo_for_os(
            &nodes,
            &MihomoCompileOptions {
                mode: CoreTunnelMode::FullVpnExceptRu,
                tun_enabled: true,
                primary_interface: Some(bad_iface.to_string()),
                controller_secret: "secret-v514".to_string(),
                ..Default::default()
            },
            false,
            true,
        );
        for field in [
            "default-nameserver",
            "proxy-server-nameserver",
            "direct-nameserver",
        ] {
            assert!(
                compiled.value["dns"][field]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|v| !v.as_str().unwrap().contains('#')),
                "{bad_iface} leaked into {field}"
            );
        }
        assert!(
            compiled.value["dns"]["nameserver-policy"]["+.ru"]
                .as_array()
                .unwrap()
                .iter()
                .all(|v| !v.as_str().unwrap().contains('#')),
            "{bad_iface} leaked into nameserver-policy"
        );
    }

    let mihomo = Path::new("/Applications/Zastava.app/Contents/Resources/mihomo");
    if !mihomo.is_file() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let compiled = compile_mihomo_for_os(
        &nodes,
        &MihomoCompileOptions {
            mode: CoreTunnelMode::FullVpnExceptRu,
            tun_enabled: true,
            primary_interface: Some("Беспроводная сеть".to_string()),
            controller_secret: "secret-v514".to_string(),
            ..Default::default()
        },
        false,
        true,
    );
    let cfg = dir.path().join("win-full-ru-locale.yaml");
    std::fs::write(&cfg, &compiled.yaml).unwrap();
    let output = std::process::Command::new(mihomo)
        .args([
            "-d",
            dir.path().to_str().unwrap(),
            "-t",
            "-f",
            cfg.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "mihomo -t failed for Беспроводная сеть:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
