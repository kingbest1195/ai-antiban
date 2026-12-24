use std::fs;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::json;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use zastava_lib::auditor::Auditor;
use zastava_lib::commands::tunnel::{
    TunnelRuntime, active_mixed_port_addr, get_tunnel_status_core, import_tunnel_profile_core,
    resume_tunnel_if_eligible, select_tunnel_node_core, set_tunnel_failover_policy_core,
    set_tunnel_transport_mode_core, start_tunnel_core, stop_tunnel_core,
    suspend_tunnel_for_fail_closed,
};
use zastava_lib::core::pro_token::ProAccessStatus;
use zastava_lib::licensing::{now_unix_secs, resolve_pro_access_from_state};
use zastava_lib::proxy::hold_queue::HoldQueue;
use zastava_lib::proxy::{NetworkGuard, ProxyServer, Transit};
use zastava_lib::state::{AppState, CoreTunnelTransportMode, FailoverPolicy};
use zastava_lib::tunnel::backend::TunnelStatusCallback;
use zastava_lib::tunnel::fakes::FakeTunnelBackend;
use zastava_lib::tunnel::{
    ClashApiClient, TunnelBackend, TunnelCapabilities, TunnelConfig, TunnelError, TunnelFuture,
    TunnelLifecycleState, TunnelStatus, active_profile_path, cleanup_tunnel_on_uninstall,
    profile_store::{
        is_tunnel_fail_closed, set_tunnel_fail_closed, sync_active_mixed_port_from_status,
    },
    record_sidecar_sha256, set_active_mixed_port, sha256_file_hex, verify_and_read_sidecar_sha256,
};

use super::MockClashServer;

pub(super) static MIXED_PORT_GLOBAL_TEST_LOCK: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());

pub(super) struct MixedPortGuard;
impl Drop for MixedPortGuard {
    fn drop(&mut self) {
        set_active_mixed_port(None);
        set_tunnel_fail_closed(false);
    }
}

#[tokio::test]
async fn e2e_profile_store_atomic_0600_and_restart_hydration() {
    let _lock = MIXED_PORT_GLOBAL_TEST_LOCK.lock().await;
    let _guard = MixedPortGuard;
    let dir = tempdir().unwrap();
    let rt_dir = dir.path().join("tunnel");
    let state = AppState::new_in_memory();

    let rt1 = TunnelRuntime::with_backend(Arc::new(FakeTunnelBackend::new()))
        .with_runtime_dir(rt_dir.clone());
    let imported = import_tunnel_profile_core(
        "vless://11111111-2222-3333-4444-555555555555@185.10.10.1:443?type=tcp&security=reality&pbk=PUBKEY_SECRET#NL-Primary\nvless://22222222-3333-4444-5555-666666666666@185.10.10.2:443?type=xhttp&security=tls#FI-Backup".to_string(),
        &state,
        &rt1,
    )
    .await
    .unwrap();
    assert_eq!(imported.node_count, 2);

    let persisted_path = active_profile_path(&rt_dir);
    assert!(persisted_path.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&persisted_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "active_profile.json must have 0600 mode");
    }

    // Simulate app restart: fresh TunnelRuntime hydrates automatically when V50State.tunnel_profile_id matches
    let rt2 = TunnelRuntime::with_backend(Arc::new(FakeTunnelBackend::new()))
        .with_runtime_dir(rt_dir.clone());
    let status = get_tunnel_status_core(&state, None, &rt2).await.unwrap();
    assert_eq!(status.profile_id.as_deref(), Some(imported.id.as_str()));
    assert_eq!(status.node_count, 2);
    assert_eq!(
        status.available_nodes,
        vec!["NL-Primary".to_string(), "FI-Backup".to_string()]
    );

    // Mismatched tunnel_profile_id must NOT hydrate stale profile
    state.write().await.v50.tunnel_profile_id = Some("tun-other-id".to_string());
    let rt3 =
        TunnelRuntime::with_backend(Arc::new(FakeTunnelBackend::new())).with_runtime_dir(rt_dir);
    let status_mismatch = get_tunnel_status_core(&state, None, &rt3).await.unwrap();
    assert_eq!(status_mismatch.node_count, 0);
    assert!(status_mismatch.available_nodes.is_empty());
}

#[tokio::test]
async fn e2e_start_stop_failover_policy_select_node_and_sha256_record() {
    let _lock = MIXED_PORT_GLOBAL_TEST_LOCK.lock().await;
    let _guard = MixedPortGuard;

    let dir = tempdir().unwrap();
    let stub_bin = dir.path().join("mihomo-stub");
    fs::write(&stub_bin, b"stub-binary-content").unwrap();
    let sha = sha256_file_hex(&stub_bin).unwrap();
    assert_eq!(
        verify_and_read_sidecar_sha256(&stub_bin, Some(&sha))
            .unwrap()
            .as_deref(),
        Some(sha.as_str())
    );
    assert!(verify_and_read_sidecar_sha256(&stub_bin, Some(&"f".repeat(64))).is_err());

    let secret = "node-select-sec";
    let clash_srv = MockClashServer::start(secret, json!({"connections": []}), json!({})).await;
    let api = ClashApiClient::from_loopback_port(clash_srv.addr.port(), secret).unwrap();

    let state = AppState::new_in_memory();
    record_sidecar_sha256(&state, &sha).await.unwrap();
    assert_eq!(
        state.get_data().await.v50.last_sidecar_sha256.as_deref(),
        Some(sha.as_str())
    );

    let fake = Arc::new(FakeTunnelBackend::new().with_clash_api(api));
    let rt = TunnelRuntime::with_backend(fake.clone());

    // Starting before profile import fails cleanly
    let empty_err = start_tunnel_core(&state, None, &rt).await.unwrap_err();
    assert!(!empty_err.is_empty());

    import_tunnel_profile_core(
        "vless://11111111-2222-3333-4444-555555555555@185.10.10.1:443?type=tcp&security=reality&pbk=PUBKEY#NL-Primary\nvless://22222222-3333-4444-5555-666666666666@185.10.10.2:443?type=xhttp&security=tls#FI-Backup".to_string(),
        &state,
        &rt,
    )
    .await
    .unwrap();

    let started = start_tunnel_core(&state, None, &rt).await.unwrap();
    assert_eq!(started.state, "running");
    assert_eq!(started.active_backend, "mixed_port_sidecar");
    assert!(started.mixed_port.is_some());
    assert_eq!(started.active_node.as_deref(), Some("NL-Primary"));
    assert_eq!(
        started.available_nodes,
        vec!["NL-Primary".to_string(), "FI-Backup".to_string()]
    );
    assert!(!started.tun_elevated);
    assert_eq!(
        active_mixed_port_addr().map(|a| a.port()),
        started.mixed_port
    );

    // Failover policy hot-reload
    let pol_dto = set_tunnel_failover_policy_core(FailoverPolicy::Manual, &state, None, &rt)
        .await
        .unwrap();
    assert_eq!(pol_dto.failover_policy, FailoverPolicy::Manual);
    assert_eq!(pol_dto.channel_status, "manual");

    // Manual node selection sends PUT /proxies/ZASTAVA_PROXY and updates active_node
    let sel_dto = select_tunnel_node_core("FI-Backup", &state, None, &rt)
        .await
        .unwrap();
    assert_eq!(sel_dto.active_node.as_deref(), Some("FI-Backup"));
    let reqs = clash_srv.requests.lock().unwrap().clone();
    assert!(reqs.iter().any(|r| {
        r.method == "PUT" && r.target == "/proxies/ZASTAVA_PROXY" && r.body.contains("FI-Backup")
    }));

    // Stop clears active_mixed_port_addr
    let stopped = stop_tunnel_core(&state, None, &rt).await.unwrap();
    assert_eq!(stopped.state, "stopped");
    assert_eq!(stopped.mixed_port, None);
    assert_eq!(active_mixed_port_addr(), None);
}

#[tokio::test]
async fn e2e_zastava_pro_token_verification_and_sub_url_ssrf() {
    let state = AppState::new_in_memory();
    let rt = TunnelRuntime::with_backend(Arc::new(FakeTunnelBackend::new()));

    // 1. Unsafe loopback sub_url in zastava:// must fail closed
    let bad_sub_json = json!({
        "v": 2,
        "id": "z-bad-sub",
        "label": "Bad Sub",
        "sub_url": "https://127.0.0.1/sub",
        "entry": [{"proto": "https", "host": "185.10.10.2", "port": 443, "username": "u", "password": "p"}]
    });
    let bad_key = format!(
        "zastava://{}",
        URL_SAFE_NO_PAD.encode(bad_sub_json.to_string().as_bytes())
    );
    let err = import_tunnel_profile_core(bad_key, &state, &rt)
        .await
        .unwrap_err();
    assert!(
        err.to_ascii_lowercase().contains("unsafe subscription url") || err.contains("sub_url"),
        "unexpected error for loopback sub_url: {err}"
    );

    // 2. Tampered/unverified pro_token must NEVER activate Pro
    let fake_pro_json = json!({
        "v": 2,
        "id": "z-fake-pro",
        "label": "NL Relay",
        "pro_token": "zastava://pro/eyJ2IjoxLCJraWQiOiJwMSIsInBsYW4iOiJwcm8ifQ.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "entry": [{"proto": "https", "host": "185.10.10.2", "port": 443, "username": "u", "password": "p"}]
    });
    let fake_pro_key = format!(
        "zastava://{}",
        URL_SAFE_NO_PAD.encode(fake_pro_json.to_string().as_bytes())
    );
    let imported = import_tunnel_profile_core(fake_pro_key, &state, &rt)
        .await
        .unwrap();
    assert_eq!(imported.node_count, 1);
    let access =
        resolve_pro_access_from_state(&state.get_data().await.v43.pro_entitlement, now_unix_secs());
    assert_eq!(access, ProAccessStatus::Free);
}

#[tokio::test]
async fn e2e_live_proxy_server_routes_ai_via_active_mixed_port_and_zero_regression_when_none() {
    let _lock = MIXED_PORT_GLOBAL_TEST_LOCK.lock().await;
    let _guard = MixedPortGuard;

    // Mock loopback mixed-port HTTP CONNECT server recording requested targets
    let seen_targets: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let mixed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mixed_addr = mixed_listener.local_addr().unwrap();
    let seen_clone = Arc::clone(&seen_targets);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = mixed_listener.accept().await {
            let seen_clone = Arc::clone(&seen_clone);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let target = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("")
                    .to_string();
                seen_clone.lock().unwrap().push(target);
                let _ = stream
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await;
                let mut echo_buf = [0u8; 128];
                if let Ok(m) = stream.read(&mut echo_buf).await
                    && m > 0
                {
                    let _ = stream.write_all(&echo_buf[..m]).await;
                }
            });
        }
    });

    // Fallback v4.3.0 chained HTTP CONNECT proxy server (used ONLY when mixed_port is None)
    let fallback_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fallback_addr = fallback_listener.local_addr().unwrap();
    let fallback_hits = Arc::new(Mutex::new(0usize));
    let fallback_hits_c = Arc::clone(&fallback_hits);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = fallback_listener.accept().await {
            let fallback_hits_c = Arc::clone(&fallback_hits_c);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                *fallback_hits_c.lock().unwrap() += 1;
                let _ = stream
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await;
                let mut echo_buf = [0u8; 128];
                if let Ok(m) = stream.read(&mut echo_buf).await
                    && m > 0
                {
                    let _ = stream.write_all(&echo_buf[..m]).await;
                }
            });
        }
    });

    let state = AppState::new_in_memory();
    state.allow_provider_for_session("openai").await.unwrap();
    let auditor = Auditor::new().unwrap();
    let hold_queue = Arc::new(HoldQueue::new());
    let transit = Transit::system().with_chained(Arc::new(move || Some(fallback_addr.to_string())));
    let server = Arc::new(
        ProxyServer::bind_ephemeral(auditor, state, hold_queue, None)
            .await
            .unwrap()
            .with_transit(transit),
    );
    let proxy_addr = server.bound_addr;
    let srv_task = tokio::spawn(Arc::clone(&server).run());

    // 1. With active_mixed_port_addr() = Some(mixed_addr), AI CONNECT routes through mixed_port
    set_active_mixed_port(Some(mixed_addr.port()));
    let resp = send_connect_and_ping(proxy_addr, "api.openai.com:443", b"PING_MIXED").await;
    assert_eq!(resp, b"PING_MIXED");
    assert_eq!(
        seen_targets.lock().unwrap().as_slice(),
        &["api.openai.com:443".to_string()]
    );

    // 2. When mixed_port is unreachable, AI CONNECT FAILS CLOSED (never falls back to direct)
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = dead_listener.local_addr().unwrap().port();
    drop(dead_listener);
    set_active_mixed_port(Some(dead_port));
    let status_line = send_connect_expect_status(proxy_addr, "api.openai.com:443").await;
    assert!(
        status_line.contains("502"),
        "expected fail-closed 502 when mixed_port is dead, got: {status_line}"
    );
    assert_eq!(*fallback_hits.lock().unwrap(), 0);

    // 3. When active_mixed_port_addr() is None AND backend is Error/Quarantined, AI CONNECT FAILS CLOSED
    for bad_state in [
        TunnelLifecycleState::Error,
        TunnelLifecycleState::Quarantined,
    ] {
        sync_active_mixed_port_from_status(&TunnelStatus {
            state: bad_state,
            fail_closed_active: true,
            ..TunnelStatus::default()
        });
        assert_eq!(active_mixed_port_addr(), None);
        assert!(is_tunnel_fail_closed());
        let fc_status = send_connect_expect_status(proxy_addr, "api.openai.com:443").await;
        assert!(
            fc_status.contains("502"),
            "expected fail-closed 502 in {bad_state:?}, got: {fc_status}"
        );
        assert_eq!(*fallback_hits.lock().unwrap(), 0);
    }

    // 4. Healthy Running status clears TUNNEL_FAIL_CLOSED and restores mixed_port routing
    sync_active_mixed_port_from_status(&TunnelStatus {
        state: TunnelLifecycleState::Running,
        active_backend: zastava_lib::tunnel::TunnelActiveBackend::MixedPortSidecar,
        mixed_port: Some(mixed_addr.port()),
        fail_closed_active: false,
        ..TunnelStatus::default()
    });
    assert!(!is_tunnel_fail_closed());
    let resp_recovered =
        send_connect_and_ping(proxy_addr, "api.openai.com:443", b"PING_RECOVERED").await;
    assert_eq!(resp_recovered, b"PING_RECOVERED");

    // 5. Explicit stop_tunnel_core clears TUNNEL_FAIL_CLOSED even after Error/Quarantined
    sync_active_mixed_port_from_status(&TunnelStatus {
        state: TunnelLifecycleState::Error,
        fail_closed_active: true,
        ..TunnelStatus::default()
    });
    assert!(is_tunnel_fail_closed());
    let stop_rt = TunnelRuntime::with_backend(Arc::new(FakeTunnelBackend::new()));
    let stop_state = AppState::new_in_memory();
    stop_tunnel_core(&stop_state, None, &stop_rt).await.unwrap();
    assert!(!is_tunnel_fail_closed());

    // 6. When active_mixed_port_addr() is None (stopped / PacCompat) and not fail-closed, v4.3.0 behavior is preserved
    set_active_mixed_port(None);
    let resp_v43 = send_connect_and_ping(proxy_addr, "api.openai.com:443", b"PING_V43").await;
    assert_eq!(resp_v43, b"PING_V43");
    assert_eq!(*fallback_hits.lock().unwrap(), 1);

    srv_task.abort();
}

pub(super) async fn send_connect_and_ping(
    proxy_addr: SocketAddr,
    target: &str,
    payload: &[u8],
) -> Vec<u8> {
    let mut s = TcpStream::connect(proxy_addr).await.unwrap();
    let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    let mut head = vec![0u8; 512];
    let n = s.read(&mut head).await.unwrap();
    let head_str = String::from_utf8_lossy(&head[..n]);
    assert!(
        head_str.contains("200 Connection Established"),
        "expected 200, got: {head_str}"
    );
    s.write_all(payload).await.unwrap();
    let mut out = vec![0u8; payload.len()];
    s.read_exact(&mut out).await.unwrap();
    out
}

pub(super) async fn send_connect_expect_status(proxy_addr: SocketAddr, target: &str) -> String {
    let mut s = TcpStream::connect(proxy_addr).await.unwrap();
    let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = vec![0u8; 512];
    let n = s.read(&mut buf).await.unwrap();
    String::from_utf8_lossy(&buf[..n])
        .lines()
        .next()
        .unwrap_or("")
        .to_string()
}

#[tokio::test]
async fn e2e_fail_closed_suspend_and_resume_hooks_and_uninstall_cleanup() {
    let _lock = MIXED_PORT_GLOBAL_TEST_LOCK.lock().await;
    let _guard = MixedPortGuard;

    let dir = tempdir().unwrap();
    let state = AppState::new_in_memory();
    let guard = NetworkGuard::new();
    let fake = Arc::new(FakeTunnelBackend::new());
    let rt = TunnelRuntime::with_backend(fake.clone());

    import_tunnel_profile_core(
        "vless://11111111-2222-3333-4444-555555555555@185.10.10.1:443?type=tcp&security=reality&pbk=PUBKEY#NL-1".to_string(),
        &state,
        &rt,
    )
    .await
    .unwrap();
    let started = start_tunnel_core(&state, Some(&guard), &rt).await.unwrap();
    assert_eq!(started.state, "running");
    assert!(active_mixed_port_addr().is_some());

    // Engage manual killswitch -> suspend stops sidecar & clears active_mixed_port_addr
    guard.set_manual_killswitch(true, &state).await;
    let suspended = suspend_tunnel_for_fail_closed(&state, Some(&guard), &rt)
        .await
        .unwrap();
    assert_eq!(suspended.state, "stopped");
    assert!(suspended.fail_closed_active);
    assert_eq!(active_mixed_port_addr(), None);

    // Cannot resume while killswitch is still active
    assert!(
        resume_tunnel_if_eligible(&state, Some(&guard), &rt)
            .await
            .is_none()
    );

    // Release killswitch -> resume restarts tunnel cleanly
    guard.set_manual_killswitch(false, &state).await;
    let resumed = resume_tunnel_if_eligible(&state, Some(&guard), &rt)
        .await
        .unwrap();
    assert_eq!(resumed.state, "running");
    assert!(active_mixed_port_addr().is_some());

    // Explicit stop clears suspension so resume does NOT restart user-stopped tunnel
    stop_tunnel_core(&state, Some(&guard), &rt).await.unwrap();
    assert!(
        resume_tunnel_if_eligible(&state, Some(&guard), &rt)
            .await
            .is_none()
    );

    // Switching to PacCompat disables resume
    set_tunnel_transport_mode_core(
        CoreTunnelTransportMode::PacCompat,
        &state,
        Some(&guard),
        &rt,
    )
    .await
    .unwrap();
    assert_eq!(active_mixed_port_addr(), None);

    // Non-Core-Tunnel (v4.3.0 baseline: Stopped backend, active_mixed_port_addr() == None)
    // must NEVER latch TUNNEL_FAIL_CLOSED = true when kill-switch / suspend / resume runs.
    let v43_rt = TunnelRuntime::with_backend(Arc::new(FakeTunnelBackend::new()));
    guard.set_manual_killswitch(true, &state).await;
    zastava_lib::tunnel::notify_tunnel_fail_closed_suspend();
    assert!(!is_tunnel_fail_closed());
    assert!(
        suspend_tunnel_for_fail_closed(&state, Some(&guard), &v43_rt)
            .await
            .is_none()
    );
    assert!(!is_tunnel_fail_closed());
    guard.set_manual_killswitch(false, &state).await;
    zastava_lib::tunnel::notify_tunnel_fail_closed_resume();
    assert!(
        resume_tunnel_if_eligible(&state, Some(&guard), &v43_rt)
            .await
            .is_none()
    );
    assert!(!is_tunnel_fail_closed());

    // --cleanup --wait helper cleans stale runtime config and clears mixed_port
    let tunnel_dir = dir.path().join("tunnel");
    fs::create_dir_all(&tunnel_dir).unwrap();
    let stale_cfg = tunnel_dir.join("mihomo-runtime.json");
    fs::write(&stale_cfg, "{}").unwrap();
    set_active_mixed_port(Some(49999));
    cleanup_tunnel_on_uninstall(dir.path());
    assert!(!stale_cfg.exists());
    assert_eq!(active_mixed_port_addr(), None);
}

#[tokio::test]
async fn e2e_lifecycle_lock_serializes_concurrent_suspend_and_resume_without_double_spawn() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct SlowCountingBackend {
        inner: FakeTunnelBackend,
        in_flight: AtomicUsize,
        max_in_flight: AtomicUsize,
        start_calls: AtomicUsize,
    }

    impl SlowCountingBackend {
        fn enter(&self) {
            let cur = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_in_flight.fetch_max(cur, Ordering::SeqCst);
        }
        fn exit(&self) {
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
        }
    }

    impl TunnelBackend for SlowCountingBackend {
        fn capabilities(&self) -> TunnelCapabilities {
            self.inner.capabilities()
        }
        fn start<'a>(&'a self, cfg: &'a TunnelConfig) -> TunnelFuture<'a, Result<(), TunnelError>> {
            Box::pin(async move {
                self.enter();
                self.start_calls.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(std::time::Duration::from_millis(35)).await;
                let res = self.inner.start(cfg).await;
                self.exit();
                res
            })
        }
        fn reload<'a>(
            &'a self,
            cfg: &'a TunnelConfig,
        ) -> TunnelFuture<'a, Result<(), TunnelError>> {
            self.inner.reload(cfg)
        }
        fn select_node<'a>(
            &'a self,
            group: &'a str,
            node: &'a str,
        ) -> TunnelFuture<'a, Result<(), TunnelError>> {
            self.inner.select_node(group, node)
        }
        fn reset_connections<'a>(
            &'a self,
            hosts: &'a [String],
        ) -> TunnelFuture<'a, Result<usize, TunnelError>> {
            self.inner.reset_connections(hosts)
        }
        fn stop<'a>(&'a self) -> TunnelFuture<'a, Result<(), TunnelError>> {
            Box::pin(async move {
                self.enter();
                tokio::time::sleep(std::time::Duration::from_millis(35)).await;
                let res = self.inner.stop().await;
                self.exit();
                res
            })
        }
        fn stop_keeping_fail_closed<'a>(
            &'a self,
            reason: &'a str,
        ) -> TunnelFuture<'a, Result<(), TunnelError>> {
            Box::pin(async move {
                self.enter();
                tokio::time::sleep(std::time::Duration::from_millis(35)).await;
                let res = self.inner.stop_keeping_fail_closed(reason).await;
                self.exit();
                res
            })
        }
        fn status<'a>(&'a self) -> TunnelFuture<'a, Result<TunnelStatus, TunnelError>> {
            self.inner.status()
        }
        fn set_status_callback(&self, cb: TunnelStatusCallback) {
            self.inner.set_status_callback(cb);
        }
    }

    let _lock = MIXED_PORT_GLOBAL_TEST_LOCK.lock().await;
    let _guard = MixedPortGuard;

    let state = AppState::new_in_memory();
    let guard = NetworkGuard::new();
    let backend = Arc::new(SlowCountingBackend {
        inner: FakeTunnelBackend::new(),
        in_flight: AtomicUsize::new(0),
        max_in_flight: AtomicUsize::new(0),
        start_calls: AtomicUsize::new(0),
    });
    let rt = TunnelRuntime::with_backend(backend.clone());
    import_tunnel_profile_core(
        "vless://11111111-2222-3333-4444-555555555555@185.10.10.1:443?type=tcp&security=reality&pbk=PUBKEY#NL-1".to_string(),
        &state,
        &rt,
    )
    .await
    .unwrap();
    start_tunnel_core(&state, Some(&guard), &rt).await.unwrap();
    assert_eq!(backend.start_calls.load(Ordering::SeqCst), 1);

    // Suspend while guard is blocked, then race two concurrent resume calls
    guard.set_manual_killswitch(true, &state).await;
    suspend_tunnel_for_fail_closed(&state, Some(&guard), &rt)
        .await
        .unwrap();
    guard.set_manual_killswitch(false, &state).await;

    let (r1, r2) = tokio::join!(
        resume_tunnel_if_eligible(&state, Some(&guard), &rt),
        resume_tunnel_if_eligible(&state, Some(&guard), &rt),
    );
    assert_eq!(
        [r1.is_some(), r2.is_some()]
            .into_iter()
            .filter(|b| *b)
            .count(),
        1,
        "only one concurrent resume may start the backend"
    );
    assert_eq!(backend.start_calls.load(Ordering::SeqCst), 2);
    assert_eq!(backend.max_in_flight.load(Ordering::SeqCst), 1);
}
