use super::*;
use zastava_lib::commands::tunnel::{
    build_tunnel_config, set_tunnel_failover_policy_core, set_tunnel_mode_core, start_tunnel_core,
    stop_tunnel_core,
};
use zastava_lib::proxy::server::vpn_conflict::detect_windows_vpn_conflict_for_tunnel;
use zastava_lib::state::{CoreTunnelMode, FailoverPolicy};
#[cfg(unix)]
use zastava_lib::tunnel::wintun_backend::{
    build_tunnel_helper_params_with_parent, run_tunnel_helper_with_hashes,
};
use zastava_lib::tunnel::{
    MihomoCompileOptions, compile_mihomo, dns_journal_path, recover_stale_dns_journal_with,
};
use zastava_lib::win_native::network::AdapterInfo;

#[tokio::test]
async fn e2e_p0_mode_escalation_deescalation_and_uac_retry_lifecycle() {
    let dir = tempdir().unwrap();
    let rt_dir = dir.path().join("tunnel");
    let (mihomo, wintun, m_sha, w_sha) = create_test_sidecars(dir.path());
    let dns_ops = Arc::new(MockDnsAdapter::with_baseline());
    let journal = Arc::new(WindowsDnsJournal::with_ops(rt_dir.clone(), dns_ops.clone()));
    let elevation = Arc::new(MockElevation::new(false, true));
    let launcher = Arc::new(StubLauncher::default());
    let pid_path = rt_dir.join("tunnel-helper.pid");

    let backend = Arc::new(
        WinTunBackend::new(mihomo, wintun, rt_dir.clone())
            .with_expected_hashes(m_sha, w_sha)
            .with_dns_journal(journal.clone())
            .with_elevation_adapter(elevation.clone())
            .with_process_launcher(launcher.clone())
            .with_pid_liveness_check(Arc::new(move |_| pid_path.exists())),
    );
    let launcher_cb = Arc::clone(&launcher);
    backend.set_status_callback(Arc::new(move |st| {
        if st.state == TunnelLifecycleState::Stopped {
            let prev: Vec<_> = launcher_cb.servers.lock().unwrap().drain(..).collect();
            for s in prev {
                s.stop_and_wait();
            }
        }
    }));
    let state = AppState::new_in_memory();
    let rt = TunnelRuntime::with_backend(backend.clone()).with_runtime_dir(rt_dir);
    import_tunnel_profile_core(
        "vless://11111111-2222-3333-4444-555555555555@185.10.10.1:443?type=tcp&security=reality&pbk=PUBKEY#NL-Primary".to_string(),
        &state,
        &rt,
    )
    .await
    .unwrap();

    // P0-1: Default SmartAiTunnel never triggers UAC even when WinTun is supported
    let smart_cfg = build_tunnel_config(&state, None, &rt).await;
    assert!(!smart_cfg.tun_enabled);
    let d1 = start_tunnel_core(&state, None, &rt).await.unwrap();
    assert_eq!(d1.state, "running");
    assert_eq!(d1.active_backend, "mixed_port_sidecar");
    assert!(!d1.tun_elevated);
    assert_eq!(elevation.prompts(), 0);
    assert_eq!(launcher.spawns.load(Ordering::SeqCst), 1);

    // P0-2 & P0-3: Live switch SmartAiTunnel -> FullVpnExceptRu escalates via UAC to TunGated
    let d2 = set_tunnel_mode_core(CoreTunnelMode::FullVpnExceptRu, &state, None, &rt)
        .await
        .unwrap();
    assert_eq!(d2.state, "running");
    assert_eq!(d2.active_backend, "tun_gated");
    assert!(d2.tun_elevated);
    assert_eq!(elevation.prompts(), 1);
    assert!(journal.has_pending_snapshot());

    // Live switch FullVpnExceptRu -> SmartAiTunnel de-escalates cleanly back to MixedPortSidecar
    dns_ops.mutate_for_tun();
    let d3 = set_tunnel_mode_core(CoreTunnelMode::SmartAiTunnel, &state, None, &rt)
        .await
        .unwrap();
    assert_eq!(d3.state, "running");
    assert_eq!(d3.active_backend, "mixed_port_sidecar");
    assert!(!d3.tun_elevated);
    assert_eq!(elevation.prompts(), 1);
    assert!(!journal.has_pending_snapshot());

    // P0-3: Switch to FullVpnExceptRu with UAC declined falls back cleanly to MixedPortSidecar
    elevation.grant_uac.store(false, Ordering::SeqCst);
    let d4 = set_tunnel_mode_core(CoreTunnelMode::FullVpnExceptRu, &state, None, &rt)
        .await
        .unwrap();
    assert_eq!(d4.state, "running");
    assert_eq!(d4.active_backend, "mixed_port_sidecar");
    assert!(!d4.tun_elevated);
    assert_eq!(elevation.prompts(), 2);

    // Subsequent policy change in same declined state does not nag with UAC
    let _ = set_tunnel_failover_policy_core(FailoverPolicy::AutoFallback, &state, None, &rt)
        .await
        .unwrap();
    assert_eq!(elevation.prompts(), 2);

    // P0-3: Explicit retry via set_tunnel_mode_core(..., FullVpnExceptRu) clears declined flag
    elevation.grant_uac.store(true, Ordering::SeqCst);
    let d5 = set_tunnel_mode_core(CoreTunnelMode::FullVpnExceptRu, &state, None, &rt)
        .await
        .unwrap();
    assert_eq!(d5.state, "running");
    assert_eq!(d5.active_backend, "tun_gated");
    assert!(d5.tun_elevated);
    assert_eq!(elevation.prompts(), 3);

    stop_tunnel_core(&state, None, &rt).await.unwrap();
    assert!(!journal.has_pending_snapshot());
}

#[test]
fn e2e_p1_7_windows_vpn_conflict_excludes_zastava_wintun_only_when_elevated() {
    let mk = |friendly: &str, desc: &str, raw: &str, if_type: u32| AdapterInfo {
        adapter_name: raw.to_string(),
        friendly_name: friendly.to_string(),
        description: desc.to_string(),
        is_up: true,
        if_type,
        ipv4_addrs: vec![],
        ipv6_addrs: vec![],
        dns_servers: vec![],
    };

    let own_only = vec![
        mk("Ethernet", "Intel Ethernet", "{eth}", 6),
        mk("Meta", "Wintun Userspace Tunnel", "{wt1}", 53),
        mk("Mihomo", "Mihomo TUN", "{mh1}", 131),
        mk("ZastavaTUN", "Zastava Adapter", "{zt1}", 131),
    ];
    assert_eq!(
        detect_windows_vpn_conflict_for_tunnel(&own_only, true),
        None
    );
    assert_eq!(
        detect_windows_vpn_conflict_for_tunnel(&own_only, false).as_deref(),
        Some("Meta")
    );

    let mut with_competitor = own_only;
    with_competitor.push(mk("WireGuard", "WireGuard Tunnel", "{wg1}", 131));
    assert_eq!(
        detect_windows_vpn_conflict_for_tunnel(&with_competitor, true).as_deref(),
        Some("WireGuard")
    );

    // Generic third-party adapters using "Wintun Userspace Tunnel" must NOT be masked as Zastava's own.
    let generic_third_party_wintun = vec![
        mk("Ethernet", "Intel Ethernet", "{eth}", 6),
        mk("ZastavaTUN", "Zastava Adapter", "{zt1}", 131),
        mk("AmneziaWG", "Wintun Userspace Tunnel", "{awg1}", 53),
    ];
    assert_eq!(
        detect_windows_vpn_conflict_for_tunnel(&generic_third_party_wintun, true).as_deref(),
        Some("AmneziaWG")
    );

    let unnamed_wintun = vec![mk(
        "Wintun Userspace Tunnel",
        "Wintun Userspace Tunnel",
        "{gen1}",
        53,
    )];
    assert_eq!(
        detect_windows_vpn_conflict_for_tunnel(&unnamed_wintun, true).as_deref(),
        Some("Wintun Userspace Tunnel")
    );
}

#[test]
fn e2e_p1_5_stale_dns_journal_startup_recovery_respects_live_helper() {
    let dir = tempdir().unwrap();
    let app_data = dir.path().join("app_data");
    let rt_dir = app_data.join("tunnel");
    fs::create_dir_all(&rt_dir).unwrap();
    let dns_ops = Arc::new(MockDnsAdapter::with_baseline());
    let journal = WindowsDnsJournal::with_ops(rt_dir.clone(), dns_ops.clone());

    journal.record_dns_override("wintun").unwrap();
    dns_ops.mutate_for_tun();
    let pid_file = rt_dir.join("tunnel-helper.pid");
    let cfg_file = rt_dir.join("mihomo-runtime.json");
    fs::write(
        &pid_file,
        r#"{"helper_pid":424242,"mihomo_pid":424243,"controller_port":19090,"started_at_unix":1}"#,
    )
    .unwrap();
    fs::write(&cfg_file, "{}").unwrap();

    // Live helper -> recovery is skipped so running TUN DNS is untouched
    recover_stale_dns_journal_with(&app_data, &journal, |pid| pid == 424242);
    assert!(dns_journal_path(&rt_dir).is_file());
    assert!(pid_file.is_file());
    assert_eq!(
        dns_ops.snapshot().global_search_list.as_deref(),
        Some("zastava.tun")
    );

    // Dead helper -> recovery cleans helper files, runtime config, and rolls back DNS journal
    recover_stale_dns_journal_with(&app_data, &journal, |_| false);
    assert!(!dns_journal_path(&rt_dir).exists());
    assert!(!pid_file.exists());
    assert!(!cfg_file.exists());
    assert_eq!(
        dns_ops.snapshot().global_search_list.as_deref(),
        Some("corp.local")
    );
}

#[cfg(unix)]
#[test]
fn e2e_p1_5_helper_parent_pid_watchdog_cleans_up_when_parent_dies() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempdir().unwrap();
    let rt_dir = dir.path().join("tunnel");
    fs::create_dir_all(&rt_dir).unwrap();
    let mihomo = dir.path().join("mihomo");
    fs::write(&mihomo, "#!/bin/sh\nsleep 30\n").unwrap();
    fs::set_permissions(&mihomo, fs::Permissions::from_mode(0o755)).unwrap();
    let m_sha = sha256_file_hex(&mihomo).unwrap();

    // Spawn and reap a short-lived process to obtain a guaranteed-dead PID
    let mut dead_child = std::process::Command::new("/bin/sh")
        .args(["-c", "exit 0"])
        .spawn()
        .unwrap();
    let dead_pid = dead_child.id();
    let _ = dead_child.wait();

    let (cfg_path, secret_path, jpath, pid_file) = (
        rt_dir.join("mihomo-runtime.json"),
        rt_dir.join("tunnel-helper.secret"),
        dns_journal_path(&rt_dir),
        rt_dir.join("tunnel-helper.pid"),
    );
    fs::write(&cfg_path, "{}").unwrap();
    fs::write(&secret_path, "secret-val").unwrap();

    let params = build_tunnel_helper_params_with_parent(
        &cfg_path,
        &mihomo,
        19123,
        &secret_path,
        &jpath,
        &pid_file,
        Some(dead_pid),
    );
    let parsed = parse_tunnel_helper_cli_args(&split_cli_params(&params))
        .unwrap()
        .unwrap();
    assert_eq!(parsed.parent_pid, Some(dead_pid));

    let dns_ops = Arc::new(MockDnsAdapter::with_baseline());
    run_tunnel_helper_with_hashes(&parsed, Some(&m_sha), None, Some(dns_ops)).unwrap();
    assert!(!pid_file.exists());
    assert!(!jpath.exists());
    assert!(!cfg_path.exists());
    assert!(!secret_path.exists());
}

#[test]
fn e2e_p1_8_p2_9_tun_emits_direct_bypass_for_all_literal_ip_nodes_and_tcp_dns_hijack() {
    let mut zastava_http =
        ParsedProxyNode::new("Z-HTTP", ProxyProtocol::Zastava, "185.10.10.99", 8080);
    zastava_http.zastava_route = Some(
        zastava_lib::routing::parse_route_key("http://user:pass@185.10.10.99:8080#Z-HTTP", 100)
            .unwrap(),
    );
    let nodes = vec![
        ParsedProxyNode::new("VLESS-V4", ProxyProtocol::Vless, "185.10.10.11", 443),
        ParsedProxyNode::new("Trojan-V4", ProxyProtocol::Trojan, "185.10.10.12", 443),
        ParsedProxyNode::new("Hy2-V6", ProxyProtocol::Hysteria2, "2001:db8::77", 443),
        ParsedProxyNode::new("SS-V4", ProxyProtocol::Shadowsocks, "185.10.10.13", 8388),
        ParsedProxyNode::new("DomainNode", ProxyProtocol::Vless, "edge.example.com", 443),
        zastava_http,
    ];
    let compiled = compile_mihomo(
        &nodes,
        &MihomoCompileOptions {
            mode: CoreTunnelMode::FullVpnExceptRu,
            tun_enabled: true,
            ..Default::default()
        },
    );
    assert_eq!(
        compiled.value["tun"]["dns-hijack"],
        serde_json::json!(["any:53", "tcp://any:53"])
    );
    let rules: Vec<&str> = compiled.value["rules"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    let match_pos = rules
        .iter()
        .position(|r| *r == "MATCH,ZASTAVA_PROXY")
        .unwrap();
    for expected in [
        "IP-CIDR,185.10.10.11/32,DIRECT,no-resolve",
        "IP-CIDR,185.10.10.12/32,DIRECT,no-resolve",
        "IP-CIDR6,2001:db8::77/128,DIRECT,no-resolve",
        "IP-CIDR,185.10.10.13/32,DIRECT,no-resolve",
        "IP-CIDR,185.10.10.99/32,DIRECT,no-resolve",
    ] {
        let pos = rules
            .iter()
            .position(|r| *r == expected)
            .unwrap_or_else(|| panic!("missing bypass rule {expected}"));
        assert!(pos < match_pos, "{expected} must precede MATCH");
    }

    let off = compile_mihomo(
        &nodes,
        &MihomoCompileOptions {
            mode: CoreTunnelMode::FullVpnExceptRu,
            tun_enabled: false,
            ..Default::default()
        },
    );
    let off_rules: Vec<&str> = off.value["rules"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(off_rules.contains(&"IP-CIDR,185.10.10.11/32,DIRECT,no-resolve"));
    assert!(off_rules.contains(&"DOMAIN,edge.example.com,DIRECT"));
}
