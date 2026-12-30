use super::*;
use std::io::{ErrorKind, Read, Write};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use zastava_lib::commands::tunnel::{
    TunnelRuntime, get_tunnel_status_core, import_tunnel_profile_core,
    set_tunnel_transport_mode_core, start_tunnel_core, stop_tunnel_core,
};
use zastava_lib::state::AppState;
use zastava_lib::tunnel::{NeControlResponse, TunnelActiveBackend};

pub(super) struct MockClashGuard {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
    controller_port: u16,
    mixed_port: u16,
}

impl Drop for MockClashGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

pub(super) fn spawn_mock_mihomo_listeners(cfg: &TunnelConfig) -> MockClashGuard {
    spawn_mock_clash_and_mixed_servers(
        cfg.controller_port,
        &cfg.controller_secret,
        Some(cfg.mixed_port),
    )
}

fn read_http_request(stream: &mut std::net::TcpStream) -> String {
    let mut raw = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    let mut header_end: Option<usize> = None;
    let mut content_len: usize = 0;
    loop {
        let n = stream.read(&mut chunk).unwrap_or(0);
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&chunk[..n]);
        if header_end.is_none()
            && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
        {
            let end = pos + 4;
            header_end = Some(end);
            let hdr = String::from_utf8_lossy(&raw[..end]);
            for line in hdr.lines() {
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
        }
        if let Some(end) = header_end
            && raw.len() >= end + content_len
        {
            break;
        }
    }
    String::from_utf8_lossy(&raw).into_owned()
}

fn spawn_mock_clash_and_mixed_servers(
    port: u16,
    expected_secret: &str,
    mixed_port: Option<u16>,
) -> MockClashGuard {
    spawn_mock_clash_with_put_capture(port, expected_secret, mixed_port, None)
}

fn spawn_mock_clash_with_put_capture(
    port: u16,
    expected_secret: &str,
    mixed_port: Option<u16>,
    put_bodies: Option<Arc<Mutex<Vec<String>>>>,
) -> MockClashGuard {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);
    let secret = expected_secret.to_string();
    let listener = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    let actual_ctrl_port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let mixed_listener = mixed_port.map(|mp| {
        let l = std::net::TcpListener::bind(("127.0.0.1", mp)).unwrap();
        l.set_nonblocking(true).unwrap();
        l
    });
    let actual_mixed_port = mixed_listener
        .as_ref()
        .map(|l| l.local_addr().unwrap().port())
        .unwrap_or(0);

    let thread = std::thread::spawn(move || {
        while !stop_flag.load(Ordering::SeqCst) {
            if let Some(ref ml) = mixed_listener {
                let _ = ml.accept();
            }
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                    let req = read_http_request(&mut stream);
                    let auth_ok = secret.is_empty()
                        || req.lines().any(|l| {
                            l.eq_ignore_ascii_case(&format!("authorization: Bearer {secret}"))
                        });
                    if !auth_ok {
                        let _ = stream
                            .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n");
                    } else if req.starts_with("PUT /configs") {
                        let raw_body = req.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
                        let valid_envelope = serde_json::from_str::<serde_json::Value>(raw_body)
                            .ok()
                            .and_then(|v| {
                                v.as_object()
                                    .and_then(|m| m.get("payload"))
                                    .and_then(|p| p.as_str())
                                    .map(str::to_string)
                            });
                        if valid_envelope.is_some() {
                            if let Some(ref sink) = put_bodies {
                                sink.lock().unwrap().push(raw_body.to_string());
                            }
                            let _ = stream
                                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n");
                        } else {
                            let err =
                                b"{\"message\":\"expected JSON object with string payload field\"}";
                            let resp = format!(
                                "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                                err.len()
                            );
                            let _ = stream.write_all(resp.as_bytes());
                            let _ = stream.write_all(err);
                        }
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
        controller_port: actual_ctrl_port,
        mixed_port: actual_mixed_port,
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
    let _mock = spawn_mock_mihomo_listeners(&cfg);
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

    let cfg = sample_tunnel_config(CoreTunnelMode::FullVpnExceptRu);
    let _clash = spawn_mock_mihomo_listeners(&cfg);

    backend.start(&cfg).await.unwrap();

    let calls = ne_ctrl.start_calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].mixed_port, cfg.mixed_port);
    assert_eq!(calls[0].mtu, 1400);
    assert!(calls[0].dns_servers.is_empty());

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

    let cfg = sample_tunnel_config(CoreTunnelMode::FullVpnExceptRu);
    let _clash = spawn_mock_mihomo_listeners(&cfg);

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
    let _clash = spawn_mock_mihomo_listeners(&cfg);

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

    let smart_cfg = sample_tunnel_config(CoreTunnelMode::SmartAiTunnel);
    let _smart_clash = spawn_mock_mihomo_listeners(&smart_cfg);
    backend.start(&smart_cfg).await.unwrap();
    backend.stop().await.unwrap();

    let full_cfg = sample_tunnel_config(CoreTunnelMode::FullVpnExceptRu);
    let _full_clash = spawn_mock_mihomo_listeners(&full_cfg);
    backend.start(&full_cfg).await.unwrap();
    backend.stop().await.unwrap();

    let calls = ne_ctrl.start_calls();
    assert_eq!(
        calls.len(),
        1,
        "SmartAiTunnel must not start NE; only FullVpnExceptRu should"
    );
    assert_eq!(calls[0].tunnel_mode, "full_vpn_except_ru");

    for call in &calls {
        for required in [
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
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
        for forbidden in ["127.0.0.0/8", "::1/128", "198.18.0.1/32", "198.19.0.1/32"] {
            assert!(
                !call.excluded_cidrs.iter().any(|c| c == forbidden),
                "loopback/FakeIP CIDR {forbidden} must NOT be in NE excluded_cidrs: {:?}",
                call.excluded_cidrs
            );
        }
    }
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn e2e_7_reload_while_ne_active_retains_cached_primary_interface_preventing_loop() {
    let dir = tempdir().unwrap();
    let rt_dir = dir.path().join("tunnel");
    let (_bin, sha) = create_dummy_mihomo(dir.path());
    let ne_ctrl = Arc::new(FakeMacOsNeController::new().with_start_response(
        NeControlResponse::Started {
            utun_interface: "utun7".to_string(),
        },
    ));
    let probed_iface = Arc::new(Mutex::new(Some("en0".to_string())));
    let probe_ref = Arc::clone(&probed_iface);

    let backend = AppleNeTunnelBackend::new(dir.path().to_path_buf(), rt_dir.clone())
        .with_expected_sha256(sha)
        .with_gate_probe(signed_gate())
        .with_controller(ne_ctrl)
        .with_primary_interface_probe(Arc::new(move || probe_ref.lock().unwrap().clone()))
        .with_readiness_timeout(Duration::from_secs(2));

    let mut cfg = sample_tunnel_config(CoreTunnelMode::FullVpnExceptRu);
    let put_bodies = Arc::new(Mutex::new(Vec::new()));
    let clash = spawn_mock_clash_with_put_capture(
        0,
        &cfg.controller_secret,
        Some(0),
        Some(Arc::clone(&put_bodies)),
    );
    cfg.controller_port = clash.controller_port;
    cfg.mixed_port = clash.mixed_port;

    backend.start(&cfg).await.unwrap();
    assert!(backend.status().await.unwrap().tun_elevated);
    let initial_cfg: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(rt_dir.join("mihomo-runtime.json")).unwrap())
            .unwrap();
    assert_eq!(initial_cfg["interface-name"], "en0");

    // Simulate active utun holding default route so live re-detection returns None.
    *probed_iface.lock().unwrap() = None;
    backend.reload(&cfg).await.unwrap();
    assert!(backend.status().await.unwrap().tun_elevated);

    // Simulate Wi-Fi -> Ethernet interface switch while NE remains active.
    *probed_iface.lock().unwrap() = Some("en5".to_string());
    backend.reload(&cfg).await.unwrap();

    // Subsequent reload when live probe returns None retains updated "en5".
    *probed_iface.lock().unwrap() = None;
    backend.reload(&cfg).await.unwrap();

    let reloads: Vec<serde_json::Value> = put_bodies
        .lock()
        .unwrap()
        .iter()
        .map(|s| {
            let outer: serde_json::Value = serde_json::from_str(s).unwrap();
            assert!(outer.is_object(), "PUT /configs body must be JSON object");
            let inner = outer["payload"]
                .as_str()
                .expect("PUT /configs body must contain string field 'payload'");
            serde_json::from_str(inner).unwrap()
        })
        .collect();
    assert_eq!(reloads.len(), 3);
    assert_eq!(reloads[0]["interface-name"], "en0");
    assert_eq!(reloads[1]["interface-name"], "en5");
    assert_eq!(reloads[2]["interface-name"], "en5");
    let persisted_cfg: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(rt_dir.join("mihomo-runtime.json")).unwrap())
            .unwrap();
    assert_eq!(persisted_cfg["interface-name"], "en5");

    backend.stop().await.unwrap();
}

#[tokio::test]
async fn e2e_8_tunnel_start_failed_with_competing_vpn_emits_third_party_vpn_blocking() {
    let dir = tempdir().unwrap();
    let rt_dir = dir.path().join("tunnel");
    let (_bin, sha) = create_dummy_mihomo(dir.path());
    let ne_ctrl = Arc::new(FakeMacOsNeController::new().with_start_response(
        NeControlResponse::Error {
            code: "tunnel_start_failed".to_string(),
            message: "Packet tunnel failed to reach connected state (status=1)".to_string(),
        },
    ));

    let backend = AppleNeTunnelBackend::new(dir.path().to_path_buf(), rt_dir)
        .with_expected_sha256(sha)
        .with_gate_probe(signed_gate())
        .with_controller(ne_ctrl)
        .with_third_party_vpn_probe(Arc::new(|| Some("V2BOX Pro".to_string())))
        .with_readiness_timeout(Duration::from_secs(2));

    let mut cfg = sample_tunnel_config(CoreTunnelMode::FullVpnExceptRu);
    let clash = spawn_mock_mihomo_listeners(&cfg);
    cfg.controller_port = clash.controller_port;
    cfg.mixed_port = clash.mixed_port;

    backend.start(&cfg).await.unwrap();
    let st = backend.status().await.unwrap();
    assert_eq!(st.state, TunnelLifecycleState::Running);
    assert!(!st.tun_elevated);
    assert_eq!(st.active_backend, TunnelActiveBackend::MixedPortSidecar);
    assert_eq!(
        st.last_error.as_deref(),
        Some("THIRD_PARTY_VPN_BLOCKING:V2BOX Pro")
    );
    let diag_snap = zastava_lib::diagnostics::dump();
    assert!(
        diag_snap
            .iter()
            .any(|line| line.contains("tunnel_start_failed") && line.contains("status=1")),
        "raw NE failure must be preserved in diagnostics: {diag_snap:?}"
    );
    backend.stop().await.unwrap();

    // Without an active competing VPN, regular sanitized fallback is emitted instead.
    let dir2 = tempdir().unwrap();
    let (_bin2, sha2) = create_dummy_mihomo(dir2.path());
    let ne_ctrl2 = Arc::new(FakeMacOsNeController::new().with_start_response(
        NeControlResponse::Error {
            code: "tunnel_start_failed".to_string(),
            message: "Packet tunnel failed to reach connected state (status=1)".to_string(),
        },
    ));
    let backend2 = AppleNeTunnelBackend::new(dir2.path().to_path_buf(), dir2.path().join("t2"))
        .with_expected_sha256(sha2)
        .with_gate_probe(signed_gate())
        .with_controller(ne_ctrl2)
        .with_third_party_vpn_probe(Arc::new(|| None))
        .with_readiness_timeout(Duration::from_secs(2));
    let mut cfg2 = sample_tunnel_config(CoreTunnelMode::FullVpnExceptRu);
    let clash2 = spawn_mock_mihomo_listeners(&cfg2);
    cfg2.controller_port = clash2.controller_port;
    cfg2.mixed_port = clash2.mixed_port;
    backend2.start(&cfg2).await.unwrap();
    let st2 = backend2.status().await.unwrap();
    assert!(
        !st2.last_error
            .as_deref()
            .unwrap_or("")
            .starts_with("THIRD_PARTY_VPN_BLOCKING:")
    );
    backend2.stop().await.unwrap();
}
