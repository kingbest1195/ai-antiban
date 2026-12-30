//! Focused E2E tests for Wave 2a RC.3 fixes:
//! (a) `ACTIVE_MIXED_PORT` startup race (never published before `mixed_port` TCP listener accepts,
//!     cleaned up on early exit/timeout);
//! (b) `compile_mihomo` `dns.listen` and `interface-name` gating in `FullVpnExceptRu`;
//! (c) `build_ne_excluded_cidrs_with_resolved` includes resolved IPs + loopback + RFC1918;
//! (d) `third_party_vpn_conflict` fires ONLY in `FullVpnExceptRu`, never in `SmartAiTunnel`/`PacCompat`/stopped.

use std::net::IpAddr;
use std::sync::Arc;

#[cfg(unix)]
use tempfile::tempdir;
use zastava_lib::commands::tunnel::{
    TunnelRuntime, get_tunnel_status_core, import_tunnel_profile_core,
};
use zastava_lib::state::{AppState, CoreTunnelMode, CoreTunnelTransportMode};
use zastava_lib::sysproxy::platform::{
    UtunIfaceAddr, classify_full_vpn_third_party_conflict, detect_non_zastava_utun_in_entries,
    detect_zastava_utun_in_entries, is_third_party_utun_candidate,
};
use zastava_lib::tunnel::fakes::FakeTunnelBackend;
use zastava_lib::tunnel::{
    MihomoCompileOptions, ParsedProxyNode, ProxyProtocol, TunnelBackend, TunnelConfig,
    build_ne_excluded_cidrs_with_resolved, compile_mihomo,
};
#[cfg(unix)]
use zastava_lib::tunnel::{
    MihomoSidecarManager, TunnelError, TunnelLifecycleState, active_mixed_port_addr,
    set_active_mixed_port, sha256_file_hex, sync_active_mixed_port_from_status,
};

static RC3_PORT_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(unix)]
fn free_port() -> u16 {
    std::net::TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[cfg(unix)]
#[tokio::test]
async fn rc3_a_active_mixed_port_not_published_before_listener_accepts_and_cleaned_on_early_exit() {
    use std::io::{Read, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    let _lock = RC3_PORT_LOCK.lock().await;
    set_active_mixed_port(None);

    let dir = tempdir().unwrap();
    let rt_dir = dir.path().join("rt");

    // 1. Early-exit sidecar fails start() and NEVER publishes ACTIVE_MIXED_PORT
    let early_bin = dir.path().join("mihomo-early-exit");
    std::fs::write(&early_bin, "#!/bin/sh\nexit 17\n").unwrap();
    std::fs::set_permissions(&early_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    let early_sha = sha256_file_hex(&early_bin).unwrap();

    let early_mgr = MihomoSidecarManager::new(early_bin, rt_dir.clone())
        .with_expected_sha256(early_sha)
        .with_readiness_timeout(Duration::from_secs(2))
        .with_status_callback(Arc::new(|st| sync_active_mixed_port_from_status(&st)));

    let cfg = TunnelConfig {
        nodes: vec![ParsedProxyNode::new(
            "NL-1",
            ProxyProtocol::Vless,
            "185.10.10.1",
            443,
        )],
        mixed_port: free_port(),
        controller_port: free_port(),
        controller_secret: "rc3-race-secret".to_string(),
        ..TunnelConfig::default()
    };
    let err = early_mgr.start(&cfg).await.unwrap_err();
    assert!(matches!(err, TunnelError::ProcessExited(_)));
    assert_eq!(active_mixed_port_addr(), None);
    assert_eq!(
        early_mgr.status().await.unwrap().state,
        TunnelLifecycleState::Stopped
    );

    // 2. Controller ready immediately, mixed_port delayed 250ms: ACTIVE_MIXED_PORT stays None
    //    until mixed_port listener accepts, then becomes Some(mixed_port).
    let sleep_bin = dir.path().join("mihomo-delayed");
    std::fs::write(&sleep_bin, "#!/bin/sh\nsleep 30\n").unwrap();
    std::fs::set_permissions(&sleep_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    let sleep_sha = sha256_file_hex(&sleep_bin).unwrap();

    let delayed_cfg = TunnelConfig {
        mixed_port: free_port(),
        controller_port: free_port(),
        ..cfg.clone()
    };
    let ctrl_port = delayed_cfg.controller_port;
    let mixed_port = delayed_cfg.mixed_port;
    let secret = delayed_cfg.controller_secret.clone();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);
    let ctrl_listener = std::net::TcpListener::bind(("127.0.0.1", ctrl_port)).unwrap();
    ctrl_listener.set_nonblocking(true).unwrap();
    let srv_thread = std::thread::spawn(move || {
        while !stop_c.load(Ordering::SeqCst) {
            if let Ok((mut stream, _)) = ctrl_listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 18\r\n\r\n{\"version\":\"1.19\"}",
                );
            } else {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    });

    let mgr = Arc::new(
        MihomoSidecarManager::new(sleep_bin, dir.path().join("rt2"))
            .with_expected_sha256(sleep_sha)
            .with_readiness_timeout(Duration::from_secs(3))
            .with_status_callback(Arc::new(|st| sync_active_mixed_port_from_status(&st))),
    );
    let mgr_c = Arc::clone(&mgr);
    let cfg_c = delayed_cfg.clone();
    let start_task = tokio::spawn(async move { mgr_c.start(&cfg_c).await });

    // Wait 180ms while controller is up but mixed_port is still unbound: MUST NOT publish!
    tokio::time::sleep(Duration::from_millis(180)).await;
    assert_eq!(
        active_mixed_port_addr(),
        None,
        "ACTIVE_MIXED_PORT must NOT be published before mixed_port accepts TCP connections"
    );

    // Bind mixed_port listener now -> start_task completes and publishes ACTIVE_MIXED_PORT
    let _mixed_listener = std::net::TcpListener::bind(("127.0.0.1", mixed_port)).unwrap();
    start_task.await.unwrap().unwrap();
    assert_eq!(active_mixed_port_addr().map(|a| a.port()), Some(mixed_port));

    mgr.stop().await.unwrap();
    stop.store(true, Ordering::SeqCst);
    let _ = srv_thread.join();
    set_active_mixed_port(None);
    let _ = secret;
}

#[test]
fn rc3_b_compile_mihomo_emits_dns_listen_and_interface_name_strictly_for_full_vpn() {
    let nodes = vec![ParsedProxyNode::new(
        "NL-1",
        ProxyProtocol::Vless,
        "185.10.10.1",
        443,
    )];

    let full = compile_mihomo(
        &nodes,
        &MihomoCompileOptions {
            mode: CoreTunnelMode::FullVpnExceptRu,
            dns_port: Some(53123),
            primary_interface: Some("en0".to_string()),
            ..Default::default()
        },
    );
    assert_eq!(full.value["dns"]["listen"], "127.0.0.1:53123");
    assert_eq!(full.value["interface-name"], "en0");

    let full_no_iface = compile_mihomo(
        &nodes,
        &MihomoCompileOptions {
            mode: CoreTunnelMode::FullVpnExceptRu,
            dns_port: Some(53123),
            primary_interface: None,
            ..Default::default()
        },
    );
    assert_eq!(full_no_iface.value["dns"]["listen"], "127.0.0.1:53123");
    assert!(full_no_iface.value.get("interface-name").is_none());

    let smart = compile_mihomo(
        &nodes,
        &MihomoCompileOptions {
            mode: CoreTunnelMode::SmartAiTunnel,
            dns_port: Some(53123),
            primary_interface: Some("en0".to_string()),
            ..Default::default()
        },
    );
    assert_eq!(smart.value["dns"]["listen"], "127.0.0.1:53123");
    assert!(smart.value.get("interface-name").is_none());

    let no_dns = compile_mihomo(
        &nodes,
        &MihomoCompileOptions {
            mode: CoreTunnelMode::SmartAiTunnel,
            dns_port: None,
            primary_interface: None,
            ..Default::default()
        },
    );
    assert!(no_dns.value["dns"].get("listen").is_none());
}

#[test]
fn rc3_c_build_ne_excluded_cidrs_includes_resolved_domain_ips_and_rfc1918() {
    let mut cfg = TunnelConfig::default();
    cfg.nodes.push(ParsedProxyNode::new(
        "Dom",
        ProxyProtocol::Vless,
        "edge.example.com",
        443,
    ));
    cfg.nodes.push(ParsedProxyNode::new(
        "Lit",
        ProxyProtocol::Vless,
        "185.10.10.9",
        443,
    ));
    let resolved: Vec<IpAddr> = vec![
        "203.0.113.42".parse().unwrap(),
        "2001:db8::42".parse().unwrap(),
        "127.0.0.1".parse().unwrap(),
        "::1".parse().unwrap(),
        "198.18.0.5".parse().unwrap(),
        "198.19.255.1".parse().unwrap(),
    ];
    let cidrs = build_ne_excluded_cidrs_with_resolved(&cfg, &resolved);
    for req in [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "185.10.10.9/32",
        "203.0.113.42/32",
        "2001:db8::42/128",
    ] {
        assert!(cidrs.iter().any(|c| c == req), "missing {req} in {cidrs:?}");
    }
    for forbidden in [
        "127.0.0.0/8",
        "127.0.0.1/32",
        "::1/128",
        "198.18.0.5/32",
        "198.19.255.1/32",
    ] {
        assert!(
            !cidrs.iter().any(|c| c == forbidden),
            "forbidden loopback/FakeIP {forbidden} leaked into NE excluded CIDRs: {cidrs:?}"
        );
    }
}

#[tokio::test]
async fn rc3_d_third_party_vpn_conflict_gated_strictly_to_full_vpn_running_and_excludes_zastava() {
    let _lock = RC3_PORT_LOCK.lock().await;
    zastava_lib::tunnel::set_active_mixed_port(None);
    // 1. Pure classifier excludes Zastava own service & utun IPs
    assert_eq!(
        classify_full_vpn_third_party_conflict(&["Zastava".to_string()], false, None),
        None
    );
    assert_eq!(
        classify_full_vpn_third_party_conflict(&["V2BOX Pro".to_string()], false, Some("utun6")),
        Some("V2BOX Pro (utun6)".to_string())
    );
    assert_eq!(
        classify_full_vpn_third_party_conflict(&[], false, Some("utun6")),
        Some("сторонний VPN (utun6)".to_string())
    );
    assert!(!is_third_party_utun_candidate(
        "utun7",
        true,
        false,
        true,
        "198.19.0.1".parse().unwrap(),
        Some("198.19.0.1".parse().unwrap()),
        None,
    ));
    assert!(is_third_party_utun_candidate(
        "utun7",
        true,
        false,
        true,
        "198.18.0.1".parse().unwrap(),
        Some("198.18.0.1".parse().unwrap()),
        None,
    ));
    assert!(is_third_party_utun_candidate(
        "utun7",
        true,
        false,
        true,
        "172.19.0.1".parse().unwrap(),
        Some("172.19.0.1".parse().unwrap()),
        None,
    ));
    assert!(is_third_party_utun_candidate(
        "utun6",
        true,
        false,
        true,
        "240.0.0.2".parse().unwrap(),
        Some("240.0.0.2".parse().unwrap()),
        Some("utun7"),
    ));
    // Zastava IPv6 ULA fd00:198:19::/126 (::1, ::2) on utun6 NEVER triggers conflict,
    // and utun6 carrying 198.19.0.1 + fd00:198:19::1 is auto-excluded even when exclude_iface
    // is None or "utun-ne", while a competing third-party utun8 DOES trigger conflict.
    for z_v6 in ["fd00:198:19::1", "fd00:198:19::2"] {
        let addr: IpAddr = z_v6.parse().unwrap();
        assert!(!is_third_party_utun_candidate(
            "utun6",
            true,
            false,
            true,
            addr,
            Some(addr),
            None,
        ));
    }
    let zastava_v4: std::net::Ipv4Addr = "198.19.0.1".parse().unwrap();
    let zastava_v6: std::net::Ipv6Addr = "fd00:198:19::1".parse().unwrap();
    let third_v4: std::net::Ipv4Addr = "10.9.0.2".parse().unwrap();
    let only_zastava = vec![
        UtunIfaceAddr {
            name: "utun6".to_string(),
            is_up_running: true,
            is_loopback: false,
            is_point_to_point: true,
            ip: IpAddr::V4(zastava_v4),
        },
        UtunIfaceAddr {
            name: "utun6".to_string(),
            is_up_running: true,
            is_loopback: false,
            is_point_to_point: true,
            ip: IpAddr::V6(zastava_v6),
        },
    ];
    assert_eq!(
        detect_zastava_utun_in_entries(&only_zastava).as_deref(),
        Some("utun6")
    );
    let non_zastava_none = detect_non_zastava_utun_in_entries(
        &only_zastava,
        Some(zastava_v4),
        Some(zastava_v6),
        Some("utun-ne"),
    );
    assert_eq!(non_zastava_none, None);
    assert_eq!(
        classify_full_vpn_third_party_conflict(&[], false, non_zastava_none.as_deref()),
        None
    );

    let mut with_competitor = only_zastava;
    with_competitor.push(UtunIfaceAddr {
        name: "utun8".to_string(),
        is_up_running: true,
        is_loopback: false,
        is_point_to_point: true,
        ip: IpAddr::V4(third_v4),
    });
    let competing = detect_non_zastava_utun_in_entries(
        &with_competitor,
        Some(third_v4),
        Some(zastava_v6),
        None,
    );
    assert_eq!(competing.as_deref(), Some("utun8"));
    assert_eq!(
        classify_full_vpn_third_party_conflict(&[], false, competing.as_deref()),
        Some("сторонний VPN (utun8)".to_string())
    );

    // 2. TunnelStatusDto gating: None when stopped / SmartAiTunnel / PacCompat
    let state = AppState::new_in_memory();
    let backend = Arc::new(FakeTunnelBackend::new());
    let runtime = TunnelRuntime::with_backend(backend.clone());
    import_tunnel_profile_core(
        "vless://11111111-2222-3333-4444-555555555555@185.10.10.1:443?type=tcp&security=reality&pbk=PUBKEY#NL-1".to_string(),
        &state,
        &runtime,
    )
    .await
    .unwrap();

    // Stopped + FullVpnExceptRu -> None
    {
        let mut w = state.write().await;
        w.v50.tunnel_mode = CoreTunnelMode::FullVpnExceptRu;
        w.v50.transport_mode = CoreTunnelTransportMode::Auto;
    }
    let stopped_dto = get_tunnel_status_core(&state, None, &runtime)
        .await
        .unwrap();
    assert_eq!(stopped_dto.third_party_vpn_conflict, None);

    // Running + SmartAiTunnel -> None
    state.write().await.v50.tunnel_mode = CoreTunnelMode::SmartAiTunnel;
    backend.start(&TunnelConfig::default()).await.unwrap();
    let smart_dto = get_tunnel_status_core(&state, None, &runtime)
        .await
        .unwrap();
    assert_eq!(smart_dto.third_party_vpn_conflict, None);

    // PacCompat + FullVpnExceptRu -> None
    {
        let mut w = state.write().await;
        w.v50.tunnel_mode = CoreTunnelMode::FullVpnExceptRu;
        w.v50.transport_mode = CoreTunnelTransportMode::PacCompat;
    }
    let pac_dto = get_tunnel_status_core(&state, None, &runtime)
        .await
        .unwrap();
    assert_eq!(pac_dto.third_party_vpn_conflict, None);
    zastava_lib::tunnel::set_active_mixed_port(None);
}
