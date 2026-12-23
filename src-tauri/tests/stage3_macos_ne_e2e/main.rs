//! End-to-end tests for Stage 3 macOS `AppleNeTunnelBackend` (`TunnelBackend`),
//! MIT/GPLv3 process isolation, authenticated Unix-socket IPC (`UnixSocketNeController`),
//! `Contents/Resources/mihomo` resolution, and graceful `MixedPortSidecar` / `PacCompat` fallback.

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tempfile::tempdir;
use zastava_lib::commands::tunnel::{
    TunnelRuntime, get_tunnel_status_core, import_tunnel_profile_core,
    set_tunnel_transport_mode_core, start_tunnel_core, stop_tunnel_core,
};
use zastava_lib::state::{AppState, CoreTunnelMode, CoreTunnelTransportMode, FailoverPolicy};
use zastava_lib::tunnel::fakes::FakeMacOsNeController;
use zastava_lib::tunnel::{
    AppleNeTunnelBackend, NeControlResponse, ParsedProxyNode, ProxyProtocol, SecurityKind,
    TransportKind, TunnelActiveBackend, TunnelBackend, TunnelCapabilities, TunnelConfig,
    TunnelLifecycleState, sha256_file_hex,
};

mod signing_and_ipc;

fn free_loopback_port() -> u16 {
    std::net::TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct MockClashGuard {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for MockClashGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

fn spawn_mock_clash_version_server(port: u16, expected_secret: &str) -> MockClashGuard {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);
    let secret = expected_secret.to_string();
    let listener = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    listener.set_nonblocking(true).unwrap();

    let thread = std::thread::spawn(move || {
        while !stop_flag.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                    let mut buf = [0u8; 2048];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let auth_ok = secret.is_empty()
                        || req.lines().any(|l| {
                            l.eq_ignore_ascii_case(&format!("authorization: Bearer {secret}"))
                        });
                    if !auth_ok {
                        let _ = stream
                            .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n");
                    } else if req.starts_with("PUT /configs") {
                        let _ = stream
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n");
                    } else {
                        let _ = stream.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 18\r\n\r\n{\"version\":\"1.19\"}",
                        );
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    MockClashGuard {
        stop,
        thread: Some(thread),
    }
}

fn create_dummy_mihomo(dir: &Path) -> (std::path::PathBuf, String) {
    let bin = dir.join("mihomo");
    fs::write(&bin, "#!/bin/sh\nsleep 30\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let sha = sha256_file_hex(&bin).unwrap();
    (bin, sha)
}

fn sample_tunnel_config(mode: CoreTunnelMode) -> TunnelConfig {
    let mut node = ParsedProxyNode::new("NL-1", ProxyProtocol::Vless, "185.10.10.1", 443);
    node.security = SecurityKind::Reality;
    node.transport = TransportKind::Tcp;
    TunnelConfig {
        profile_id: Some("prof-ne-1".to_string()),
        profile_name: Some("Zastava Mac".to_string()),
        nodes: vec![node],
        mode,
        transport: CoreTunnelTransportMode::Auto,
        failover_policy: FailoverPolicy::AutoFallback,
        mixed_port: free_loopback_port(),
        controller_port: free_loopback_port(),
        controller_secret: "ne-test-controller-secret-12345".to_string(),
        tun_enabled: true,
        is_pro_allowed: true,
        ..TunnelConfig::default()
    }
}

fn unsigned_gate() -> Arc<dyn Fn() -> TunnelCapabilities + Send + Sync> {
    Arc::new(|| TunnelCapabilities {
        supports_tun: false,
        supports_mixed_port: true,
        signing_gate_reason: Some(
            "macOS: системный TUN-туннель ожидает Apple Developer ID (Этап 3)".to_string(),
        ),
    })
}

fn signed_gate() -> Arc<dyn Fn() -> TunnelCapabilities + Send + Sync> {
    Arc::new(|| TunnelCapabilities {
        supports_tun: true,
        supports_mixed_port: true,
        signing_gate_reason: None,
    })
}

#[tokio::test]
async fn e2e_1_unsigned_macos_runs_mixed_port_sidecar_without_calling_sysext() {
    let dir = tempdir().unwrap();
    let rt_dir = dir.path().join("tunnel");
    let (_bin, sha) = create_dummy_mihomo(dir.path());
    let ne_ctrl = Arc::new(FakeMacOsNeController::new());

    let backend = AppleNeTunnelBackend::new(dir.path().to_path_buf(), rt_dir)
        .with_expected_sha256(sha)
        .with_gate_probe(unsigned_gate())
        .with_controller(ne_ctrl.clone());

    let caps = backend.capabilities();
    assert!(!caps.supports_tun);
    assert!(caps.supports_mixed_port);
    assert!(
        caps.signing_gate_reason
            .as_deref()
            .is_some_and(|r| r.contains("Apple Developer ID"))
    );

    let cfg = sample_tunnel_config(CoreTunnelMode::SmartAiTunnel);
    backend.start(&cfg).await.unwrap();

    assert!(
        ne_ctrl.start_calls().is_empty(),
        "Sysext must NOT be invoked when signing gate blocks TUN"
    );
    let st = backend.status().await.unwrap();
    assert_eq!(st.state, TunnelLifecycleState::Running);
    assert_eq!(st.active_backend, TunnelActiveBackend::MixedPortSidecar);
    assert!(!st.tun_elevated);
    assert_eq!(st.mixed_port, Some(cfg.mixed_port));

    backend.stop().await.unwrap();
}

#[tokio::test]
async fn e2e_2_signed_macos_auto_unlocks_apple_ne_tunnel_and_sets_tun_elevated() {
    let dir = tempdir().unwrap();
    let rt_dir = dir.path().join("tunnel");
    let (_bin, sha) = create_dummy_mihomo(dir.path());
    let ne_ctrl = Arc::new(FakeMacOsNeController::new().with_start_response(
        NeControlResponse::Started {
            utun_interface: "utun7".to_string(),
        },
    ));

    let backend = Arc::new(
        AppleNeTunnelBackend::new(dir.path().to_path_buf(), rt_dir)
            .with_expected_sha256(sha)
            .with_gate_probe(signed_gate())
            .with_controller(ne_ctrl.clone())
            .with_readiness_timeout(Duration::from_secs(2)),
    );

    let cfg = sample_tunnel_config(CoreTunnelMode::SmartAiTunnel);
    let _clash = spawn_mock_clash_version_server(cfg.controller_port, &cfg.controller_secret);

    backend.start(&cfg).await.unwrap();

    let calls = ne_ctrl.start_calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].mixed_port, cfg.mixed_port);
    assert_eq!(calls[0].mtu, 1500);
    assert_eq!(
        calls[0].dns_servers,
        vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()]
    );

    let st = backend.status().await.unwrap();
    assert_eq!(st.state, TunnelLifecycleState::Running);
    assert_eq!(st.active_backend, TunnelActiveBackend::TunGated);
    assert!(st.tun_elevated);
    assert_eq!(backend.ne_utun_interface().as_deref(), Some("utun7"));

    // Verify Layer 3 TunnelRuntime exposes `tun_available = true` and `tun_elevated = true`
    let state = AppState::new_in_memory();
    let runtime = TunnelRuntime::with_backend(backend.clone());
    import_tunnel_profile_core(
        "vless://11111111-2222-3333-4444-555555555555@185.10.10.1:443?type=tcp&security=reality&pbk=PUBKEY#NL-1".to_string(),
        &state,
        &runtime,
    )
    .await
    .unwrap();
    let dto = get_tunnel_status_core(&state, None, &runtime)
        .await
        .unwrap();
    assert!(dto.tun_available);
    assert!(dto.tun_elevated);
    assert_eq!(dto.active_backend, "tun_gated");

    backend.stop().await.unwrap();
}

#[tokio::test]
async fn e2e_3_approval_required_and_watchdog_drop_fallback_to_mixed_port_without_loop() {
    let dir = tempdir().unwrap();
    let rt_dir = dir.path().join("tunnel");
    let (_bin, sha) = create_dummy_mihomo(dir.path());
    let ne_ctrl = Arc::new(FakeMacOsNeController::new().with_start_response(
        NeControlResponse::ApprovalRequired {
            message:
                "Разрешите расширение Zastava в System Settings -> Privacy & Security".to_string(),
        },
    ));

    let backend = AppleNeTunnelBackend::new(dir.path().to_path_buf(), rt_dir)
        .with_expected_sha256(sha)
        .with_gate_probe(signed_gate())
        .with_controller(ne_ctrl.clone())
        .with_readiness_timeout(Duration::from_secs(2));

    let cfg = sample_tunnel_config(CoreTunnelMode::SmartAiTunnel);
    let _clash = spawn_mock_clash_version_server(cfg.controller_port, &cfg.controller_secret);

    backend.start(&cfg).await.unwrap();

    assert_eq!(ne_ctrl.start_calls().len(), 1);
    let st = backend.status().await.unwrap();
    assert_eq!(st.state, TunnelLifecycleState::Running);
    assert_eq!(st.active_backend, TunnelActiveBackend::MixedPortSidecar);
    assert!(!st.tun_elevated);
    assert!(!st.fail_closed_active);
    assert!(
        st.last_error
            .as_deref()
            .is_some_and(|m| m.contains("Privacy & Security"))
    );

    // Now simulate NE started, then unexpectedly dropped while sidecar remains alive -> watchdog rolls back cleanly
    let emitted = Arc::new(Mutex::new(Vec::new()));
    let emitted_c = Arc::clone(&emitted);
    backend.set_status_callback(Arc::new(move |s| {
        emitted_c.lock().unwrap().push(s);
    }));
    ne_ctrl.set_start_response(NeControlResponse::Started {
        utun_interface: "utun8".to_string(),
    });
    backend.start(&cfg).await.unwrap();
    assert!(backend.status().await.unwrap().tun_elevated);

    ne_ctrl.set_running(false);
    let checked = backend.ensure_watchdog_healthy().await.unwrap();
    assert_eq!(checked.state, TunnelLifecycleState::Running);
    assert_eq!(
        checked.active_backend,
        TunnelActiveBackend::MixedPortSidecar
    );
    assert!(!checked.tun_elevated);
    assert!(!checked.fail_closed_active);
    assert!(
        emitted
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.active_backend == TunnelActiveBackend::MixedPortSidecar && !s.tun_elevated)
    );

    backend.stop().await.unwrap();
}

#[tokio::test]
async fn e2e_4_stop_and_pac_compat_clear_ne_and_quarantined_fail_closed() {
    let dir = tempdir().unwrap();
    let rt_dir = dir.path().join("tunnel");
    let (bin, sha) = create_dummy_mihomo(dir.path());
    let ne_ctrl = Arc::new(FakeMacOsNeController::new());

    let backend = Arc::new(
        AppleNeTunnelBackend::new(dir.path().to_path_buf(), rt_dir.clone())
            .with_expected_sha256(sha)
            .with_gate_probe(signed_gate())
            .with_controller(ne_ctrl.clone())
            .with_readiness_timeout(Duration::from_secs(2)),
    );
    let cfg = sample_tunnel_config(CoreTunnelMode::FullVpnExceptRu);
    let _clash = spawn_mock_clash_version_server(cfg.controller_port, &cfg.controller_secret);

    // A. Stop from active AppleNeTunnel
    backend.start(&cfg).await.unwrap();
    assert!(backend.status().await.unwrap().tun_elevated);
    backend.stop().await.unwrap();
    assert_eq!(ne_ctrl.stop_count(), 1);
    let stopped = backend.status().await.unwrap();
    assert_eq!(stopped.state, TunnelLifecycleState::Stopped);
    assert!(!stopped.tun_elevated);
    assert!(!stopped.fail_closed_active);

    // B. Switch to PacCompat from active AppleNeTunnel
    backend.start(&cfg).await.unwrap();
    let mut pac_cfg = cfg.clone();
    pac_cfg.transport = CoreTunnelTransportMode::PacCompat;
    backend.start(&pac_cfg).await.unwrap();
    assert_eq!(ne_ctrl.stop_count(), 2);
    let pac_st = backend.status().await.unwrap();
    assert_eq!(pac_st.state, TunnelLifecycleState::Stopped);
    assert_eq!(pac_st.active_backend, TunnelActiveBackend::PacCompat);
    assert!(!pac_st.fail_closed_active);

    // C. Escape Quarantined fail-closed via stop_tunnel_core and set_tunnel_transport_mode_core(PacCompat)
    fs::remove_file(&bin).unwrap();
    let state = AppState::new_in_memory();
    let runtime = TunnelRuntime::with_backend(backend.clone());
    import_tunnel_profile_core(
        "vless://11111111-2222-3333-4444-555555555555@185.10.10.1:443?type=tcp&security=reality&pbk=PUBKEY#NL-1".to_string(),
        &state,
        &runtime,
    )
    .await
    .unwrap();
    assert!(start_tunnel_core(&state, None, &runtime).await.is_err());
    let q = get_tunnel_status_core(&state, None, &runtime)
        .await
        .unwrap();
    assert_eq!(q.state, "quarantined");
    assert!(q.fail_closed_active);

    let cleared_stop = stop_tunnel_core(&state, None, &runtime).await.unwrap();
    assert_eq!(cleared_stop.state, "stopped");
    assert!(!cleared_stop.fail_closed_active);
    assert_eq!(cleared_stop.integrity_error, None);

    assert!(start_tunnel_core(&state, None, &runtime).await.is_err());
    let cleared_pac =
        set_tunnel_transport_mode_core(CoreTunnelTransportMode::PacCompat, &state, None, &runtime)
            .await
            .unwrap();
    assert_eq!(cleared_pac.state, "stopped");
    assert_eq!(cleared_pac.active_backend, "pac_compat");
    assert!(!cleared_pac.fail_closed_active);
    assert_eq!(cleared_pac.integrity_error, None);
}

#[tokio::test]
async fn e2e_6_excluded_cidrs_always_include_rfc1918_and_loopback_preventing_loop() {
    let dir = tempdir().unwrap();
    let rt_dir = dir.path().join("tunnel");
    let (_bin, sha) = create_dummy_mihomo(dir.path());
    let ne_ctrl = Arc::new(FakeMacOsNeController::new());

    let backend = AppleNeTunnelBackend::new(dir.path().to_path_buf(), rt_dir)
        .with_expected_sha256(sha)
        .with_gate_probe(signed_gate())
        .with_controller(ne_ctrl.clone())
        .with_readiness_timeout(Duration::from_secs(2));

    for mode in [
        CoreTunnelMode::SmartAiTunnel,
        CoreTunnelMode::FullVpnExceptRu,
    ] {
        let cfg = sample_tunnel_config(mode);
        let _clash = spawn_mock_clash_version_server(cfg.controller_port, &cfg.controller_secret);
        backend.start(&cfg).await.unwrap();
        backend.stop().await.unwrap();
    }

    let calls = ne_ctrl.start_calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].tunnel_mode, "smart_ai_tunnel");
    assert_eq!(calls[1].tunnel_mode, "full_vpn_except_ru");

    for call in &calls {
        for required in [
            "127.0.0.0/8",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
            "::1/128",
            "fc00::/7",
            "fe80::/10",
            "185.10.10.1/32",
        ] {
            assert!(
                call.excluded_cidrs.iter().any(|c| c == required),
                "missing excluded CIDR {required} in {:?}",
                call.excluded_cidrs
            );
        }
    }
}
