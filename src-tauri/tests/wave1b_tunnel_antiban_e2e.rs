//! Wave 1B E2E tests: FailoverPolicy::Manual default, Fail-Closed atomicity,
//! TunGated mixed_port retention, strict_pinning, build_tunnel_config forwarding,
//! macOS NE background watchdog, and DIRECT home-IP leak guard.

use std::sync::{Arc, Mutex};

use zastava_lib::commands::routes::bind_provider_route_core;
use zastava_lib::commands::tunnel::{
    TunnelRuntime, build_tunnel_config, import_tunnel_profile_core, start_tunnel_core,
    stop_tunnel_core, suspend_tunnel_for_fail_closed,
};
use zastava_lib::proxy::NetworkGuard;
use zastava_lib::routing::{DIRECT_ROUTE_ID, parse_route_key};
use zastava_lib::state::{AppState, FailoverPolicy};
use zastava_lib::tunnel::backend::TunnelStatusCallback;
use zastava_lib::tunnel::fakes::FakeTunnelBackend;
use zastava_lib::tunnel::{
    TunnelActiveBackend, TunnelBackend, TunnelCapabilities, TunnelConfig, TunnelError,
    TunnelFuture, TunnelLifecycleState, TunnelStatus, active_mixed_port_addr, active_tunnel_node,
    is_tunnel_fail_closed, notify_tunnel_fail_closed_suspend, set_active_mixed_port,
    set_active_tunnel_node, sync_active_mixed_port_from_status,
};

#[cfg(unix)]
use std::time::Duration;
#[cfg(unix)]
use tempfile::tempdir;
#[cfg(unix)]
use zastava_lib::state::{CoreTunnelMode, CoreTunnelTransportMode};
#[cfg(unix)]
use zastava_lib::tunnel::fakes::FakeMacOsNeController;
#[cfg(unix)]
use zastava_lib::tunnel::{
    AppleNeTunnelBackend, FailClosedSnapshot, MihomoSidecarManager, NeControlResponse,
    ParsedProxyNode, ProxyProtocol, sha256_file_hex,
};

static WAVE1B_GLOBAL_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct MixedPortResetGuard;
impl Drop for MixedPortResetGuard {
    fn drop(&mut self) {
        set_active_mixed_port(None);
        set_active_tunnel_node(None);
        zastava_lib::tunnel::profile_store::set_tunnel_fail_closed(false);
        zastava_lib::sysproxy::set_chained_proxy(None);
    }
}

#[tokio::test]
async fn e2e_fail_closed_suspend_and_abort_never_clear_fail_closed_transiently() {
    let _lock = WAVE1B_GLOBAL_LOCK.lock().await;
    let _guard = MixedPortResetGuard;

    // 1. notify_tunnel_fail_closed_suspend sets TUNNEL_FAIL_CLOSED=true BEFORE zeroing ACTIVE_MIXED_PORT
    sync_active_mixed_port_from_status(&TunnelStatus {
        state: TunnelLifecycleState::Running,
        active_backend: TunnelActiveBackend::TunGated,
        mixed_port: Some(49101),
        active_node: Some("NL-Tun".to_string()),
        ..TunnelStatus::default()
    });
    assert_eq!(
        active_mixed_port_addr().map(|a| a.port()),
        Some(49101),
        "TunGated must keep ACTIVE_MIXED_PORT populated"
    );
    assert_eq!(active_tunnel_node().as_deref(), Some("NL-Tun"));

    notify_tunnel_fail_closed_suspend();
    assert!(is_tunnel_fail_closed());
    assert_eq!(active_mixed_port_addr(), None);
    assert_eq!(active_tunnel_node(), None);

    // 2. Observed status callbacks during suspend_tunnel_for_fail_closed NEVER emit fail_closed_active=false
    let fake = Arc::new(FakeTunnelBackend::new());
    let seen_fail_closed: Arc<Mutex<Vec<(TunnelLifecycleState, bool)>>> =
        Arc::new(Mutex::new(Vec::new()));
    let seen_c = Arc::clone(&seen_fail_closed);
    fake.set_status_callback(Arc::new(move |st| {
        sync_active_mixed_port_from_status(&st);
        seen_c
            .lock()
            .unwrap()
            .push((st.state, st.fail_closed_active));
    }));

    let state = AppState::new_in_memory();
    let guard = NetworkGuard::new();
    let rt = TunnelRuntime::with_backend(fake);
    import_tunnel_profile_core(
        "vless://11111111-2222-3333-4444-555555555555@185.10.10.1:443?type=tcp&security=reality&pbk=PBK#NL-1".to_string(),
        &state,
        &rt,
    )
    .await
    .unwrap();
    start_tunnel_core(&state, Some(&guard), &rt).await.unwrap();
    seen_fail_closed.lock().unwrap().clear();

    guard.set_manual_killswitch(true, &state).await;
    let suspended = suspend_tunnel_for_fail_closed(&state, Some(&guard), &rt)
        .await
        .unwrap();
    assert_eq!(suspended.state, "stopped");
    assert!(suspended.fail_closed_active);
    assert!(is_tunnel_fail_closed());
    let emitted = seen_fail_closed.lock().unwrap().clone();
    assert!(!emitted.is_empty());
    assert!(
        emitted
            .iter()
            .all(|(st, fc)| *st == TunnelLifecycleState::Stopped && *fc),
        "suspend must never transiently emit fail_closed_active=false: {emitted:?}"
    );

    // Explicit stop_tunnel_core clears fail-closed
    guard.set_manual_killswitch(false, &state).await;
    stop_tunnel_core(&state, Some(&guard), &rt).await.unwrap();
    assert!(!is_tunnel_fail_closed());
}

#[cfg(unix)]
#[tokio::test]
async fn e2e_sidecar_abort_if_fail_closed_keeps_tunnel_fail_closed_atomic() {
    use std::os::unix::fs::PermissionsExt;

    let _lock = WAVE1B_GLOBAL_LOCK.lock().await;
    let _guard = MixedPortResetGuard;

    let dir = tempdir().unwrap();
    let bin = dir.path().join("mihomo-stub");
    std::fs::write(&bin, "#!/bin/sh\nsleep 30\n").unwrap();
    let mut perms = std::fs::metadata(&bin).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&bin, perms).unwrap();
    let sha = sha256_file_hex(&bin).unwrap();

    let mgr = MihomoSidecarManager::new(bin, dir.path().join("rt"))
        .with_expected_sha256(sha)
        .with_readiness_check_for_test(false);
    let emitted: Arc<Mutex<Vec<bool>>> = Arc::new(Mutex::new(Vec::new()));
    let emitted_c = Arc::clone(&emitted);
    mgr.set_status_callback(Arc::new(move |st| {
        sync_active_mixed_port_from_status(&st);
        if st.state == TunnelLifecycleState::Stopped {
            emitted_c.lock().unwrap().push(st.fail_closed_active);
        }
    }));

    let cfg = TunnelConfig {
        nodes: vec![ParsedProxyNode::new(
            "NL-1",
            ProxyProtocol::Vless,
            "185.10.10.1",
            443,
        )],
        mixed_port: 49411,
        controller_port: 49412,
        controller_secret: "fc-atomic-sec".to_string(),
        ..TunnelConfig::default()
    };
    mgr.start(&cfg).await.unwrap();
    emitted.lock().unwrap().clear();

    let mut fc_cfg = cfg.clone();
    fc_cfg.fail_closed_guard = FailClosedSnapshot {
        manual_killswitch: true,
        ip_change_cooldown_active: false,
        strict_pinning_blocked: false,
    };
    assert!(matches!(
        mgr.reload(&fc_cfg).await.unwrap_err(),
        TunnelError::FailClosedActive(_)
    ));
    assert!(is_tunnel_fail_closed());
    assert_eq!(emitted.lock().unwrap().as_slice(), &[true]);
}

#[tokio::test]
async fn e2e_build_tunnel_config_forwards_pin_fallback_silence_and_route_bypass_ips() {
    let state = AppState::new_in_memory();
    let r1 = parse_route_key("socks5://user:pass@185.10.10.99:1080#CleanRoom1", 100).unwrap();
    let r2 = parse_route_key(
        "https://user:pass@proxy.example.com:443#CleanRoomDomain",
        100,
    )
    .unwrap();
    state.upsert_route(r1).await.unwrap();
    state.upsert_route(r2).await.unwrap();
    state
        .set_pinned_ips_for("anthropic", vec!["198.51.100.44".to_string()])
        .await
        .unwrap();

    let rt = TunnelRuntime::with_backend(Arc::new(FakeTunnelBackend::new()));
    let cfg = build_tunnel_config(&state, None, &rt).await;
    assert_eq!(cfg.failover_policy, FailoverPolicy::Manual);
    assert_eq!(cfg.pinned_ip.as_deref(), Some("198.51.100.44"));
    assert!(cfg.claude_silence_enabled);
    assert_eq!(cfg.bypass_ips, vec!["185.10.10.99".to_string()]);
}

#[tokio::test]
async fn e2e_bind_provider_route_direct_blocks_home_ip_leak_in_tun_and_split_sidecar() {
    let _lock = WAVE1B_GLOBAL_LOCK.lock().await;
    let _guard = MixedPortResetGuard;

    struct TunStatusBackend {
        tun_elevated: bool,
        backend: TunnelActiveBackend,
        selected: Arc<Mutex<Vec<(String, String)>>>,
    }
    impl TunnelBackend for TunStatusBackend {
        fn capabilities(&self) -> TunnelCapabilities {
            TunnelCapabilities {
                supports_tun: true,
                supports_mixed_port: true,
                signing_gate_reason: None,
            }
        }
        fn start<'a>(&'a self, _: &'a TunnelConfig) -> TunnelFuture<'a, Result<(), TunnelError>> {
            Box::pin(async { Ok(()) })
        }
        fn reload<'a>(&'a self, _: &'a TunnelConfig) -> TunnelFuture<'a, Result<(), TunnelError>> {
            Box::pin(async { Ok(()) })
        }
        fn reset_connections<'a>(
            &'a self,
            _: &'a [String],
        ) -> TunnelFuture<'a, Result<usize, TunnelError>> {
            Box::pin(async { Ok(0) })
        }
        fn stop<'a>(&'a self) -> TunnelFuture<'a, Result<(), TunnelError>> {
            Box::pin(async { Ok(()) })
        }
        fn status<'a>(&'a self) -> TunnelFuture<'a, Result<TunnelStatus, TunnelError>> {
            let st = TunnelStatus {
                state: TunnelLifecycleState::Running,
                active_backend: self.backend,
                tun_elevated: self.tun_elevated,
                mixed_port: Some(49420),
                ..TunnelStatus::default()
            };
            Box::pin(async move { Ok(st) })
        }
        fn select_node<'a>(
            &'a self,
            group: &'a str,
            node: &'a str,
        ) -> TunnelFuture<'a, Result<(), TunnelError>> {
            let g = group.to_string();
            let n = node.to_string();
            let sel = Arc::clone(&self.selected);
            Box::pin(async move {
                sel.lock().unwrap().push((g, n));
                Ok(())
            })
        }
        fn set_status_callback(&self, _: TunnelStatusCallback) {}
    }

    let state = AppState::new_in_memory();
    let guard = NetworkGuard::new();

    // 1. TUN mode (tun_elevated = true) without external VPN -> rejected cleanly
    let tun_selected = Arc::new(Mutex::new(Vec::new()));
    let tun_rt = TunnelRuntime::with_backend(Arc::new(TunStatusBackend {
        tun_elevated: true,
        backend: TunnelActiveBackend::TunGated,
        selected: Arc::clone(&tun_selected),
    }));
    let err_tun =
        bind_provider_route_core("anthropic", Some(DIRECT_ROUTE_ID), &state, &guard, &tun_rt)
            .await
            .unwrap_err();
    assert!(
        err_tun.contains("домашнего IP"),
        "unexpected error: {err_tun}"
    );
    assert!(
        !state
            .get_data()
            .await
            .provider_routes
            .contains_key("anthropic")
    );
    assert!(tun_selected.lock().unwrap().is_empty());

    // 2. MixedPortSidecar + split_tunnel_mode = true without external VPN -> rejected cleanly
    state.set_split_tunnel_mode(true).await.unwrap();
    let sidecar_selected = Arc::new(Mutex::new(Vec::new()));
    let sidecar_rt = TunnelRuntime::with_backend(Arc::new(TunStatusBackend {
        tun_elevated: false,
        backend: TunnelActiveBackend::MixedPortSidecar,
        selected: Arc::clone(&sidecar_selected),
    }));
    let err_split =
        bind_provider_route_core("openai", Some(DIRECT_ROUTE_ID), &state, &guard, &sidecar_rt)
            .await
            .unwrap_err();
    assert!(err_split.contains("домашнего IP"));
    assert!(
        !state
            .get_data()
            .await
            .provider_routes
            .contains_key("openai")
    );
    assert!(sidecar_selected.lock().unwrap().is_empty());

    // 3. With active external chained proxy -> allowed
    zastava_lib::sysproxy::set_chained_proxy(Some("127.0.0.1:49999".to_string()));
    bind_provider_route_core("openai", Some(DIRECT_ROUTE_ID), &state, &guard, &sidecar_rt)
        .await
        .unwrap();
    assert_eq!(
        state
            .get_data()
            .await
            .provider_routes
            .get("openai")
            .map(String::as_str),
        Some(DIRECT_ROUTE_ID)
    );
    assert_eq!(
        sidecar_selected.lock().unwrap().as_slice(),
        &[("ZASTAVA_OPENAI".to_string(), "DIRECT".to_string())]
    );
}

#[cfg(unix)]
#[tokio::test]
async fn e2e_macos_ne_background_watchdog_detects_drop_without_status_poll() {
    use std::io::{ErrorKind, Read, Write};
    use std::os::unix::fs::PermissionsExt;

    let dir = tempdir().unwrap();
    let bin = dir.path().join("mihomo");
    std::fs::write(&bin, "#!/bin/sh\nsleep 30\n").unwrap();
    let mut perms = std::fs::metadata(&bin).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&bin, perms).unwrap();
    let sha = sha256_file_hex(&bin).unwrap();

    let ctrl_port = std::net::TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let _mixed_listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let mixed_port = _mixed_listener.local_addr().unwrap().port();
    let stop_srv = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_srv_c = Arc::clone(&stop_srv);
    let listener = std::net::TcpListener::bind(("127.0.0.1", ctrl_port)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let srv_thread = std::thread::spawn(move || {
        while !stop_srv_c.load(std::sync::atomic::Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let mut buf = [0u8; 512];
                    let _ = stream.read(&mut buf);
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 18\r\n\r\n{\"version\":\"1.19\"}",
                    );
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let ne_ctrl = Arc::new(FakeMacOsNeController::new().with_start_response(
        NeControlResponse::Started {
            utun_interface: "utun11".to_string(),
        },
    ));
    let emitted = Arc::new(Mutex::new(Vec::new()));
    let emitted_c = Arc::clone(&emitted);
    let backend = AppleNeTunnelBackend::new(dir.path().to_path_buf(), dir.path().join("rt"))
        .with_expected_sha256(sha)
        .with_gate_probe(Arc::new(|| TunnelCapabilities {
            supports_tun: true,
            supports_mixed_port: true,
            signing_gate_reason: None,
        }))
        .with_controller(ne_ctrl.clone())
        .with_readiness_timeout(Duration::from_secs(2))
        .with_watchdog_interval(Duration::from_millis(40))
        .with_status_callback(Arc::new(move |st| {
            emitted_c.lock().unwrap().push(st);
        }));

    let cfg = TunnelConfig {
        nodes: vec![ParsedProxyNode::new(
            "NL-1",
            ProxyProtocol::Vless,
            "185.10.10.1",
            443,
        )],
        mode: CoreTunnelMode::SmartAiTunnel,
        transport: CoreTunnelTransportMode::Auto,
        mixed_port,
        controller_port: ctrl_port,
        controller_secret: "bg-watchdog-sec".to_string(),
        tun_enabled: true,
        ..TunnelConfig::default()
    };
    backend.start(&cfg).await.unwrap();
    emitted.lock().unwrap().clear();

    // Simulate NE dying silently WITHOUT calling backend.status()
    ne_ctrl.set_running(false);
    tokio::time::sleep(Duration::from_millis(180)).await;

    let saw_fallback = emitted.lock().unwrap().iter().any(|s| {
        s.state == TunnelLifecycleState::Running
            && s.active_backend == TunnelActiveBackend::MixedPortSidecar
            && !s.tun_elevated
    });
    assert!(
        saw_fallback,
        "3s background NE watchdog must emit fallback status without status() call"
    );

    backend.stop().await.unwrap();
    stop_srv.store(true, std::sync::atomic::Ordering::SeqCst);
    let _ = srv_thread.join();
}
