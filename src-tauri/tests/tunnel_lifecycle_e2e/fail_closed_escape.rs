use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use zastava_lib::auditor::Auditor;
use zastava_lib::commands::tunnel::{
    TunnelRuntime, active_mixed_port_addr, get_tunnel_status_core, import_tunnel_profile_core,
    set_tunnel_transport_mode_core, start_tunnel_core, stop_tunnel_core,
};
use zastava_lib::proxy::hold_queue::HoldQueue;
use zastava_lib::proxy::{NetworkGuard, ProxyServer, Transit};
use zastava_lib::state::{AppState, CoreTunnelTransportMode};
use zastava_lib::tunnel::fakes::FakeTunnelBackend;
use zastava_lib::tunnel::profile_store::is_tunnel_fail_closed;
use zastava_lib::tunnel::{
    FailClosedSnapshot, MihomoSidecarManager, TunnelBackend, TunnelConfig, TunnelLifecycleState,
    cleanup_tunnel_on_uninstall,
};

use super::wave2a_lifecycle_proxy::{
    MIXED_PORT_GLOBAL_TEST_LOCK, MixedPortGuard, send_connect_and_ping, send_connect_expect_status,
};

#[tokio::test]
async fn e2e_pac_compat_and_stop_escape_quarantined_and_error_fail_closed_for_proxy() {
    let _lock = MIXED_PORT_GLOBAL_TEST_LOCK.lock().await;
    let _guard = MixedPortGuard;

    let fallback_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fallback_addr = fallback_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = fallback_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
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
        ProxyServer::bind_ephemeral(auditor, state.clone(), hold_queue, None)
            .await
            .unwrap()
            .with_transit(transit),
    );
    let proxy_addr = server.bound_addr;
    let srv_task = tokio::spawn(Arc::clone(&server).run());

    // 1. Quarantined sidecar -> fail-closed blocks AI proxy -> switching to PacCompat clears it permanently
    let dir = tempdir().unwrap();
    let missing_bin = dir.path().join("missing-mihomo");
    let rt_dir = dir.path().join("tunnel");
    let mgr = Arc::new(
        MihomoSidecarManager::new(missing_bin, rt_dir.clone()).with_expected_sha256("a".repeat(64)),
    );
    let rt = TunnelRuntime::with_backend(mgr.clone()).with_runtime_dir(rt_dir);
    import_tunnel_profile_core(
        "vless://11111111-2222-3333-4444-555555555555@185.10.10.1:443?type=tcp&security=reality&pbk=PUBKEY#NL-1".to_string(),
        &state,
        &rt,
    )
    .await
    .unwrap();

    assert!(start_tunnel_core(&state, None, &rt).await.is_err());
    let quarantined = get_tunnel_status_core(&state, None, &rt).await.unwrap();
    assert_eq!(quarantined.state, "quarantined");
    assert!(quarantined.fail_closed_active);
    assert!(is_tunnel_fail_closed());
    assert!(
        send_connect_expect_status(proxy_addr, "api.openai.com:443")
            .await
            .contains("502")
    );

    let pac_dto =
        set_tunnel_transport_mode_core(CoreTunnelTransportMode::PacCompat, &state, None, &rt)
            .await
            .unwrap();
    assert_eq!(pac_dto.state, "stopped");
    assert_eq!(pac_dto.active_backend, "pac_compat");
    assert!(!pac_dto.fail_closed_active);
    assert_eq!(pac_dto.integrity_error, None);
    assert_eq!(pac_dto.last_error, None);
    assert!(!is_tunnel_fail_closed());
    assert_eq!(active_mixed_port_addr(), None);

    // Subsequent status poll must NOT re-arm TUNNEL_FAIL_CLOSED
    let polled_pac = get_tunnel_status_core(&state, None, &rt).await.unwrap();
    assert_eq!(polled_pac.state, "stopped");
    assert!(!polled_pac.fail_closed_active);
    assert!(!is_tunnel_fail_closed());
    assert_eq!(
        send_connect_and_ping(proxy_addr, "api.openai.com:443", b"PING_PAC_OK").await,
        b"PING_PAC_OK"
    );

    // Direct PacCompat start on missing binary must NOT quarantine
    mgr.start(&TunnelConfig {
        transport: CoreTunnelTransportMode::PacCompat,
        ..TunnelConfig::default()
    })
    .await
    .unwrap();
    let after_pac_start = mgr.status().await.unwrap();
    assert_eq!(after_pac_start.state, TunnelLifecycleState::Stopped);
    assert!(!after_pac_start.fail_closed_active);

    // 2. Error / fail_closed_active=true -> stop_tunnel_core clears fail-closed across subsequent polls
    let fake = Arc::new(FakeTunnelBackend::new());
    let stop_state = AppState::new_in_memory();
    let stop_rt = TunnelRuntime::with_backend(fake.clone());
    import_tunnel_profile_core(
        "vless://11111111-2222-3333-4444-555555555555@185.10.10.1:443?type=tcp&security=reality&pbk=PUBKEY#NL-1".to_string(),
        &stop_state,
        &stop_rt,
    )
    .await
    .unwrap();
    start_tunnel_core(&stop_state, None, &stop_rt)
        .await
        .unwrap();
    fake.simulate_crash("simulated sidecar exit").await.unwrap();
    let crashed = get_tunnel_status_core(&stop_state, None, &stop_rt)
        .await
        .unwrap();
    assert_eq!(crashed.state, "error");
    assert!(crashed.fail_closed_active);
    assert!(is_tunnel_fail_closed());
    assert!(
        send_connect_expect_status(proxy_addr, "api.openai.com:443")
            .await
            .contains("502")
    );

    let stopped = stop_tunnel_core(&stop_state, None, &stop_rt).await.unwrap();
    assert_eq!(stopped.state, "stopped");
    assert!(!stopped.fail_closed_active);
    assert_eq!(stopped.last_error, None);
    assert!(!is_tunnel_fail_closed());

    let polled_stopped = get_tunnel_status_core(&stop_state, None, &stop_rt)
        .await
        .unwrap();
    assert_eq!(polled_stopped.state, "stopped");
    assert!(!polled_stopped.fail_closed_active);
    assert!(!is_tunnel_fail_closed());
    assert_eq!(
        send_connect_and_ping(proxy_addr, "api.openai.com:443", b"PING_STOP_OK").await,
        b"PING_STOP_OK"
    );

    // 3. Stopped + fail_closed_active=true (abort_if_fail_closed) -> stop_tunnel_core clears it
    let _ = fake
        .start(&TunnelConfig {
            fail_closed_guard: FailClosedSnapshot {
                manual_killswitch: true,
                ip_change_cooldown_active: false,
                strict_pinning_blocked: false,
            },
            ..TunnelConfig::default()
        })
        .await;
    let fc_only = get_tunnel_status_core(&stop_state, None, &stop_rt)
        .await
        .unwrap();
    assert!(fc_only.fail_closed_active);
    assert!(is_tunnel_fail_closed());
    let cleared = stop_tunnel_core(&stop_state, None, &stop_rt).await.unwrap();
    assert_eq!(cleared.state, "stopped");
    assert!(!cleared.fail_closed_active);
    assert!(!is_tunnel_fail_closed());

    // 4. Even if NetworkGuard is unused/clear, stop_tunnel_core with Some(&guard) keeps fail-closed false
    let guard = NetworkGuard::new();
    let _ = fake.simulate_crash("post-crash").await;
    assert!(
        get_tunnel_status_core(&stop_state, Some(&guard), &stop_rt)
            .await
            .unwrap()
            .fail_closed_active
    );
    let cleared_g = stop_tunnel_core(&stop_state, Some(&guard), &stop_rt)
        .await
        .unwrap();
    assert_eq!(cleared_g.state, "stopped");
    assert!(!cleared_g.fail_closed_active);
    assert!(!is_tunnel_fail_closed());

    srv_task.abort();
}

#[test]
fn e2e_cleanup_tunnel_on_uninstall_signals_helper_stop_and_cleans_stale_files() {
    let dir = tempdir().unwrap();
    let tunnel_dir = dir.path().join("tunnel");
    fs::create_dir_all(&tunnel_dir).unwrap();

    let pid_file = tunnel_dir.join("tunnel-helper.pid");
    let stop_file = tunnel_dir.join("tunnel-helper.stop");
    let secret_file = tunnel_dir.join("tunnel-helper.secret");
    let runtime_cfg = tunnel_dir.join("mihomo-runtime.json");

    fs::write(
        &pid_file,
        r#"{"helper_pid":99991,"mihomo_pid":99992,"controller_port":19090,"started_at_unix":1}"#,
    )
    .unwrap();
    fs::write(&secret_file, "secret-token").unwrap();
    fs::write(&runtime_cfg, "{}").unwrap();

    let saw_stop = Arc::new(AtomicBool::new(false));
    let saw_stop_c = Arc::clone(&saw_stop);
    let stop_watch = stop_file.clone();
    let pid_watch = pid_file.clone();
    let watcher = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while std::time::Instant::now() < deadline {
            if stop_watch.exists() {
                saw_stop_c.store(true, Ordering::SeqCst);
                let _ = fs::remove_file(&pid_watch);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(15));
        }
    });

    cleanup_tunnel_on_uninstall(dir.path());
    watcher.join().unwrap();

    assert!(saw_stop.load(Ordering::SeqCst));
    assert!(!pid_file.exists());
    assert!(!stop_file.exists());
    assert!(!secret_file.exists());
    assert!(!runtime_cfg.exists());

    fs::write(&stop_file, b"stale").unwrap();
    fs::write(&secret_file, b"stale").unwrap();
    cleanup_tunnel_on_uninstall(dir.path());
    assert!(!stop_file.exists());
    assert!(!secret_file.exists());
}
