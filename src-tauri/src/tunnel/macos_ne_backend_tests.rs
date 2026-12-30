use super::*;
#[cfg(unix)]
use crate::tunnel::fakes::FakeMacOsNeController;
#[cfg(unix)]
use crate::tunnel::integrity::sha256_file_hex;
#[cfg(unix)]
use crate::tunnel::{ParsedProxyNode, ProxyProtocol, TunnelActiveBackend};
#[cfg(unix)]
use std::io::{ErrorKind, Read, Write};

#[cfg(unix)]
struct MockClash(
    Arc<AtomicBool>,
    Option<std::thread::JoinHandle<()>>,
    u16,
    u16,
);
#[cfg(unix)]
impl Drop for MockClash {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
        if let Some(h) = self.1.take() {
            let _ = h.join();
        }
    }
}

#[cfg(unix)]
fn spawn_mock_clash() -> MockClash {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let ctrl_port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let mixed = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let mixed_port = mixed.local_addr().unwrap().port();
    mixed.set_nonblocking(true).unwrap();
    let thread = std::thread::spawn(move || {
        while !stop_c.load(Ordering::SeqCst) {
            let _ = mixed.accept();
            match listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
                    let mut raw = Vec::with_capacity(2048);
                    let mut buf = [0u8; 1024];
                    let mut header_end: Option<usize> = None;
                    let mut content_len: usize = 0;
                    loop {
                        let n = s.read(&mut buf).unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        raw.extend_from_slice(&buf[..n]);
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
                    let req = String::from_utf8_lossy(&raw);
                    let resp: &[u8] = if req.starts_with("PUT /configs") {
                        let raw_body = req.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
                        let ok = serde_json::from_str::<serde_json::Value>(raw_body)
                            .ok()
                            .and_then(|v| v.get("payload").and_then(|p| p.as_str()).map(|_| ()))
                            .is_some();
                        if ok {
                            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"
                        } else {
                            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"
                        }
                    } else {
                        b"HTTP/1.1 200 OK\r\nContent-Length: 18\r\n\r\n{\"version\":\"1.19\"}"
                    };
                    let _ = s.write_all(resp);
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    MockClash(stop, Some(thread), ctrl_port, mixed_port)
}

#[cfg(unix)]
fn make_backend(
    dir: &std::path::Path,
    ne_ctrl: Arc<FakeMacOsNeController>,
) -> (AppleNeTunnelBackend, MockClash, TunnelConfig) {
    let bin = dir.join("mihomo");
    std::fs::write(&bin, "#!/bin/sh\nsleep 30\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let sha = sha256_file_hex(&bin).unwrap();
    let mock = spawn_mock_clash();
    let backend = AppleNeTunnelBackend::new(dir.to_path_buf(), dir.join("rt"))
        .with_expected_sha256(sha)
        .with_gate_probe(Arc::new(|| TunnelCapabilities {
            supports_tun: true,
            supports_mixed_port: true,
            signing_gate_reason: None,
        }))
        .with_controller(ne_ctrl)
        .with_readiness_timeout(Duration::from_secs(2));
    let cfg = TunnelConfig {
        nodes: vec![ParsedProxyNode::new(
            "NL-1",
            ProxyProtocol::Vless,
            "185.10.10.1",
            443,
        )],
        mode: CoreTunnelMode::FullVpnExceptRu,
        transport: CoreTunnelTransportMode::Auto,
        mixed_port: mock.3,
        controller_port: mock.2,
        controller_secret: "wave2a-secret".to_string(),
        tun_enabled: true,
        ..TunnelConfig::default()
    };
    (backend, mock, cfg)
}

#[cfg(unix)]
#[tokio::test]
async fn full_vpn_start_suppresses_premature_non_elevated_running_status() {
    let dir = tempfile::tempdir().unwrap();
    let ne_ctrl = Arc::new(FakeMacOsNeController::new().with_start_response(
        NeControlResponse::Started {
            utun_interface: "utun9".to_string(),
        },
    ));
    let (backend, _mock, cfg) = make_backend(dir.path(), ne_ctrl);
    let emitted = Arc::new(Mutex::new(Vec::<TunnelStatus>::new()));
    let emitted_c = Arc::clone(&emitted);
    backend.set_status_callback(Arc::new(move |st| {
        emitted_c.lock().unwrap().push(st);
    }));

    backend.start(&cfg).await.unwrap();
    let events = emitted.lock().unwrap().clone();
    assert_eq!(
        events.len(),
        1,
        "expected exactly 1 settled status, got {events:?}"
    );
    assert_eq!(events[0].state, TunnelLifecycleState::Running);
    assert_eq!(events[0].active_backend, TunnelActiveBackend::TunGated);
    assert!(events[0].tun_elevated);
    backend.stop().await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn reload_switches_smart_to_full_vpn_starts_ne_and_back_stops_ne() {
    let dir = tempfile::tempdir().unwrap();
    let ne_ctrl = Arc::new(FakeMacOsNeController::new().with_start_response(
        NeControlResponse::Error {
            code: "init_failed".to_string(),
            message: "temporary failure".to_string(),
        },
    ));
    let (backend, _mock, mut cfg) = make_backend(dir.path(), Arc::clone(&ne_ctrl));
    cfg.mode = CoreTunnelMode::SmartAiTunnel;

    // Start in SmartAiTunnel -> NE must NOT be invoked, fallback_notice stays None.
    backend.start(&cfg).await.unwrap();
    assert!(!backend.is_ne_active());
    assert_eq!(ne_ctrl.start_calls().len(), 0);
    assert_eq!(backend.status().await.unwrap().last_error, None);

    // Switching to FullVpnExceptRu via reload starts NE and clears fallback_notice.
    ne_ctrl.set_start_response(NeControlResponse::Started {
        utun_interface: "utun10".to_string(),
    });
    let emitted = Arc::new(Mutex::new(Vec::<TunnelStatus>::new()));
    let emitted_c = Arc::clone(&emitted);
    backend.set_status_callback(Arc::new(move |st| {
        emitted_c.lock().unwrap().push(st);
    }));
    cfg.mode = CoreTunnelMode::FullVpnExceptRu;
    backend.reload(&cfg).await.unwrap();

    assert_eq!(ne_ctrl.start_calls().len(), 1);
    assert_eq!(ne_ctrl.start_calls()[0].tunnel_mode, "full_vpn_except_ru");
    let st_full = backend.status().await.unwrap();
    assert!(st_full.tun_elevated);
    assert_eq!(st_full.active_backend, TunnelActiveBackend::TunGated);
    assert_eq!(st_full.last_error, None);
    assert_eq!(backend.ne_utun_interface().as_deref(), Some("utun10"));
    assert_eq!(emitted.lock().unwrap().len(), 1);

    // Switching back to SmartAiTunnel stops NE cleanly without emitting stale tun_elevated=true.
    emitted.lock().unwrap().clear();
    let stops_before = ne_ctrl.stop_count();
    cfg.mode = CoreTunnelMode::SmartAiTunnel;
    backend.reload(&cfg).await.unwrap();

    assert_eq!(ne_ctrl.stop_count(), stops_before + 1);
    assert!(!backend.is_ne_active());
    let st_smart = backend.status().await.unwrap();
    assert!(!st_smart.tun_elevated);
    assert_eq!(
        st_smart.active_backend,
        TunnelActiveBackend::MixedPortSidecar
    );
    {
        let events = emitted.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert!(!events[0].tun_elevated);
    }
    backend.stop().await.unwrap();
}

#[test]
fn select_competing_connected_vpns_excludes_zastava_and_disconnected_entries() {
    use crate::sysproxy::platform::VpnConnection;
    let list = vec![
        VpnConnection {
            name: "Zastava".to_string(),
            connected: true,
        },
        VpnConnection {
            name: "zastava".to_string(),
            connected: true,
        },
        VpnConnection {
            name: "Zastava Packet Tunnel".to_string(),
            connected: true,
        },
        VpnConnection {
            name: "io.zastava.desktop.packet-tunnel".to_string(),
            connected: true,
        },
        VpnConnection {
            name: "Happ".to_string(),
            connected: false,
        },
        VpnConnection {
            name: "V2Box".to_string(),
            connected: true,
        },
        VpnConnection {
            name: "v2box".to_string(),
            connected: true,
        },
        VpnConnection {
            name: "WireGuard Work".to_string(),
            connected: true,
        },
        VpnConnection {
            name: "  ".to_string(),
            connected: true,
        },
    ];
    assert_eq!(
        select_competing_connected_vpns(&list),
        vec!["V2Box".to_string(), "WireGuard Work".to_string()]
    );
}
