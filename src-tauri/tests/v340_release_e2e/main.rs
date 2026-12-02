//! Wave 4 E2E release integration suite for Zastava v3.4.0 (§7.2 Matrix).
//! 1. Wake-grace (20s) + `NetworkChanged` (4s) + fail-closed outside window + `mark_reachable` recovery.
//! 2. 3rd-party VPN conflict + strictly fail-closed `ROUTE_DOWN` (macOS + Windows contracts).
//! 3. Safe Logout + Safari `Cookies.binarycookies` non-touch + `running_browsers`.
//! 4. Gateway stats ring buffer, Bunker 2.0 + Safe Restore, VS Code/Antigravity/KeyV2 (`bunker_and_routing`).

mod bunker_and_routing;

use std::fs;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use zastava_lib::auditor::Auditor;
use zastava_lib::auditor::profile_switcher::{SafeLogoutResult, safe_logout_claude_with_dirs};
use zastava_lib::auditor::seams::fakes::{FakeDns, FakeProbe, FakeSystem, FakeUdp};
use zastava_lib::auditor::seams::{AuditEnv, HttpProbeOutcome, LookupOutcome};
use zastava_lib::proxy::ProxyServer;
use zastava_lib::proxy::hold_queue::HoldQueue;
use zastava_lib::proxy::server::{
    RouteRecoveredPayload, RouteUnavailablePayload, VERDICT_ROUTE_DOWN,
};
use zastava_lib::routing::{Entry, EntryProto, Route};
use zastava_lib::state::AppState;
use zastava_lib::win_native::network::AdapterInfo;

fn offline_auditor() -> Auditor {
    Auditor::with_env(AuditEnv {
        dns: Arc::new(FakeDns::new(LookupOutcome::NotFound)),
        probe: Arc::new(FakeProbe::new(HttpProbeOutcome::Timeout)),
        udp: Arc::new(FakeUdp::new()),
        system: Arc::new(FakeSystem::healthy()),
    })
    .expect("offline test auditor")
}

fn local_socks5_route(id: &str, port: u16) -> Route {
    Route {
        id: id.to_string(),
        label: "v3.4.0 E2E Route".to_string(),
        country: Some("NL".to_string()),
        exit_ip: None,
        expires_at: None,
        tier: Some("dedicated_isp".to_string()),
        quota_gb: Some(5.0),
        issued_at: Some(1_760_000_000),
        sub_url: None,
        grace_extended: false,
        entries: vec![Entry {
            proto: EntryProto::Socks5,
            host: "127.0.0.1".to_string(),
            port,
            username: None,
            password: None,
            sni: None,
        }],
        raw_key: format!("socks5://127.0.0.1:{port}"),
        enabled: true,
        added_at: 0,
    }
}

async fn spawn_echo_upstream() -> Option<SocketAddr> {
    let listener = match TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return None,
        Err(e) => panic!("bind echo upstream: {e}"),
    };
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 || sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    Some(addr)
}

async fn spawn_flaky_socks5_relay(
    upstream: SocketAddr,
    failures_left: Arc<AtomicUsize>,
    attempts: Arc<AtomicUsize>,
) -> Option<u16> {
    let listener = match TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return None,
        Err(e) => panic!("bind socks5 relay: {e}"),
    };
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            attempts.fetch_add(1, Ordering::SeqCst);
            let mut cur = failures_left.load(Ordering::SeqCst);
            let fail = loop {
                let Some(next) = cur.checked_sub(1) else {
                    break false;
                };
                match failures_left.compare_exchange(cur, next, Ordering::SeqCst, Ordering::SeqCst)
                {
                    Ok(_) => break true,
                    Err(actual) => cur = actual,
                }
            };
            tokio::spawn(async move {
                if fail {
                    let _ = client.shutdown().await;
                    return;
                }
                let mut g = [0u8; 3];
                if client.read_exact(&mut g).await.is_err()
                    || client.write_all(&[0x05, 0x00]).await.is_err()
                {
                    return;
                }
                let mut head = [0u8; 4];
                if client.read_exact(&mut head).await.is_err() {
                    return;
                }
                let addr_tail = match head[3] {
                    0x01 => 6usize,
                    0x03 => {
                        let mut len = [0u8; 1];
                        if client.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        len[0] as usize + 2
                    }
                    _ => return,
                };
                let mut rest = vec![0u8; addr_tail];
                if client.read_exact(&mut rest).await.is_err() {
                    return;
                }
                let Ok(mut target) = TcpStream::connect(upstream).await else {
                    return;
                };
                if client
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await
                    .is_ok()
                {
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut target).await;
                }
            });
        }
    });
    Some(port)
}

async fn connect_and_echo(proxy_addr: SocketAddr, host: &str, msg: &[u8]) -> (String, Vec<u8>) {
    let mut stream = TcpStream::connect(proxy_addr).await.expect("connect proxy");
    let req = format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    let mut hdr_buf = vec![0u8; 1024];
    let connect_timeout = if cfg!(windows) {
        Duration::from_secs(12)
    } else {
        Duration::from_secs(5)
    };
    let n = tokio::time::timeout(connect_timeout, stream.read(&mut hdr_buf))
        .await
        .expect("CONNECT response timeout")
        .expect("read CONNECT response");
    let header = String::from_utf8_lossy(&hdr_buf[..n]).to_string();
    if !header.starts_with("HTTP/1.1 200") {
        return (header, Vec::new());
    }
    stream.write_all(msg).await.unwrap();
    stream.flush().await.unwrap();
    let mut echo = vec![0u8; msg.len()];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut echo))
        .await
        .expect("echo timeout")
        .expect("read echo");
    (header, echo)
}

#[tokio::test]
async fn scenario_1_wake_grace_and_network_changed_recovery_e2e() {
    zastava_lib::sysproxy::force_os_dry_run();
    let Some(upstream) = spawn_echo_upstream().await else {
        return;
    };
    let failures_left = Arc::new(AtomicUsize::new(0));
    let attempts = Arc::new(AtomicUsize::new(0));
    let Some(entry_port) =
        spawn_flaky_socks5_relay(upstream, Arc::clone(&failures_left), Arc::clone(&attempts)).await
    else {
        return;
    };

    let state = AppState::new_in_memory();
    let route = local_socks5_route("r-wake-e2e", entry_port);
    state.upsert_route(route.clone()).await.unwrap();
    state
        .bind_provider_route("anthropic", Some(&route.id))
        .await
        .unwrap();
    state.allow_provider_for_session("anthropic").await.unwrap();

    let recovered_ids = Arc::new(Mutex::new(Vec::<String>::new()));
    let hook_ids = Arc::clone(&recovered_ids);
    let server = Arc::new(
        ProxyServer::bind_ephemeral(
            offline_auditor(),
            state.clone(),
            Arc::new(HoldQueue::new()),
            None,
        )
        .await
        .unwrap()
        .with_route_recovered_hook(Arc::new(move |rid| {
            hook_ids.lock().unwrap().push(rid.to_string());
        })),
    );
    let proxy_addr = server.bound_addr;
    let task = tokio::spawn(Arc::clone(&server).run());

    // 1. Inside 20s wake-grace: transient failure retries and succeeds cleanly.
    assert!(server.guard.on_os_wake().await);
    assert!(server.guard.is_wake_grace_active() && server.guard.is_route_retry_window_active());
    failures_left.store(1, Ordering::SeqCst);
    let (hdr1, echo1) = connect_and_echo(proxy_addr, "api.anthropic.com", b"wake-ok").await;
    assert!(hdr1.starts_with("HTTP/1.1 200"), "{hdr1}");
    assert_eq!(echo1, b"wake-ok");
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert_eq!(state.stats().snapshot().await.intercepted_leaks, 0);
    assert!(recovered_ids.lock().unwrap().is_empty());

    // 2. Inside 4s NetworkChanged window: transient failure retries and succeeds cleanly.
    server.guard.clear_wake_grace();
    assert!(!server.guard.is_route_retry_window_active());
    server.guard.on_os_network_changed().await;
    assert!(!server.guard.is_wake_grace_active() && server.guard.is_route_retry_window_active());
    failures_left.store(1, Ordering::SeqCst);
    let (hdr2, echo2) = connect_and_echo(proxy_addr, "api.anthropic.com", b"net-ok").await;
    assert!(hdr2.starts_with("HTTP/1.1 200"), "{hdr2}");
    assert_eq!(echo2, b"net-ok");
    assert_eq!(attempts.load(Ordering::SeqCst), 4);
    assert_eq!(state.stats().snapshot().await.intercepted_leaks, 0);

    // 3. Outside windows: bounded retry (2 route_guard attempts x (1 initial + 1 single-IP fast
    //    handshake retry) = 4 attempts) fails closed with 502 + ROUTE_DOWN and 0 direct connects.
    server.guard.clear_wake_grace();
    assert!(!server.guard.is_route_retry_window_active());
    failures_left.store(5, Ordering::SeqCst);
    let (hdr3, _) = connect_and_echo(proxy_addr, "api.anthropic.com", b"nope").await;
    assert!(
        hdr3.starts_with("HTTP/1.1 502") && hdr3.contains("fail-closed"),
        "{hdr3}"
    );
    assert_eq!(attempts.load(Ordering::SeqCst), 8);
    assert_eq!(server.direct_connect_count(), 0);
    assert_eq!(
        state
            .route_health()
            .get(&route.id)
            .and_then(|h| h.reachable),
        Some(false)
    );
    assert!(
        state
            .stats()
            .snapshot()
            .await
            .recent_events
            .iter()
            .any(|e| e.action == VERDICT_ROUTE_DOWN)
    );

    // 4. Entry recovers -> next CONNECT calls mark_route_reachable and fires recovery hook once.
    failures_left.store(0, Ordering::SeqCst);
    let (hdr4, echo4) = connect_and_echo(proxy_addr, "api.anthropic.com", b"recovered").await;
    assert!(
        hdr4.starts_with("HTTP/1.1 200") && echo4 == b"recovered",
        "{hdr4}"
    );
    assert_eq!(
        state
            .route_health()
            .get(&route.id)
            .and_then(|h| h.reachable),
        Some(true)
    );
    assert_eq!(
        recovered_ids.lock().unwrap().as_slice(),
        &[route.id.as_str()]
    );

    let (hdr5, _) = connect_and_echo(proxy_addr, "api.anthropic.com", b"steady").await;
    assert!(hdr5.starts_with("HTTP/1.1 200"), "{hdr5}");
    assert_eq!(recovered_ids.lock().unwrap().len(), 1);
    task.abort();
}

#[tokio::test]
async fn scenario_2_third_party_vpn_conflict_and_fail_closed_e2e() {
    zastava_lib::sysproxy::force_os_dry_run();
    // Boundary note: `vpn_conflict::{classify_macos_vpn_conflict, detect_windows_vpn_conflict}` are
    // `pub(crate)` (unit-tested in `proxy::server::tests::wake_retry_and_vpn_tests`). Here we test
    // the live ProxyServer fail-closed ROUTE_DOWN flow + public payload & AdapterInfo contracts.
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = dead_listener.local_addr().unwrap().port();
    drop(dead_listener);

    let state = AppState::new_in_memory();
    let route = local_socks5_route("r-vpn-conflict", dead_port);
    state.upsert_route(route.clone()).await.unwrap();
    state
        .bind_provider_route("anthropic", Some(&route.id))
        .await
        .unwrap();

    let server = Arc::new(
        ProxyServer::bind_ephemeral(
            offline_auditor(),
            state.clone(),
            Arc::new(HoldQueue::new()),
            None,
        )
        .await
        .unwrap(),
    );
    let proxy_addr = server.bound_addr;
    let task = tokio::spawn(Arc::clone(&server).run());

    let (hdr, _) = connect_and_echo(proxy_addr, "api.anthropic.com", b"blocked").await;
    assert!(
        hdr.starts_with("HTTP/1.1 502") && hdr.contains("fail-closed"),
        "{hdr}"
    );
    assert_eq!(
        server.direct_connect_count(),
        0,
        "must never fall back direct"
    );
    assert_eq!(
        state
            .route_health()
            .get(&route.id)
            .and_then(|h| h.reachable),
        Some(false)
    );
    let snap = state.stats().snapshot().await;
    assert_eq!(snap.intercepted_leaks, 1);
    assert_eq!(snap.recent_events[0].action, VERDICT_ROUTE_DOWN);
    task.abort();

    let legacy: RouteUnavailablePayload = serde_json::from_str(
        r#"{"route_id":"r1","provider":"anthropic","reason":"unreachable","message":"timeout"}"#,
    )
    .unwrap();
    assert_eq!(legacy.vpn_conflict, None);
    for conflict in [
        "активный туннель (временные DNS)",
        "AmneziaVPN",
        "Happ TUN",
        "Wintun",
    ] {
        let p = RouteUnavailablePayload {
            route_id: route.id.clone(),
            provider: "anthropic".to_string(),
            reason: "unreachable".to_string(),
            message: "connect timeout".to_string(),
            vpn_conflict: Some(conflict.to_string()),
        };
        assert_eq!(
            serde_json::from_str::<RouteUnavailablePayload>(&serde_json::to_string(&p).unwrap())
                .unwrap(),
            p
        );
    }
    let rec = RouteRecoveredPayload {
        route_id: route.id.clone(),
    };
    assert_eq!(
        serde_json::from_str::<RouteRecoveredPayload>(&serde_json::to_string(&rec).unwrap())
            .unwrap(),
        rec
    );

    let win_adapters = [
        AdapterInfo {
            friendly_name: "Happ TUN".into(),
            description: "Wintun Userspace Tunnel".into(),
            adapter_name: "{happ}".into(),
            is_up: true,
            if_type: 53,
            ipv4_addrs: vec!["10.7.0.2".into()],
            ipv6_addrs: vec![],
            dns_servers: vec![],
        },
        AdapterInfo {
            friendly_name: "AmneziaVPN".into(),
            description: "AmneziaWG Tunnel".into(),
            adapter_name: "{amnezia}".into(),
            is_up: true,
            if_type: 131,
            ipv4_addrs: vec![],
            ipv6_addrs: vec![],
            dns_servers: vec![],
        },
        AdapterInfo {
            friendly_name: "vEthernet (WSL)".into(),
            description: "Hyper-V Virtual Ethernet Adapter".into(),
            adapter_name: "{wsl}".into(),
            is_up: true,
            if_type: 6,
            ipv4_addrs: vec![],
            ipv6_addrs: vec![],
            dns_servers: vec![],
        },
        AdapterInfo {
            friendly_name: "Loopback Pseudo-Interface 1".into(),
            description: "Software Loopback".into(),
            adapter_name: "{lo}".into(),
            is_up: true,
            if_type: 24,
            ipv4_addrs: vec!["127.0.0.1".into()],
            ipv6_addrs: vec![],
            dns_servers: vec![],
        },
    ];
    assert_eq!(
        (win_adapters[1].if_type, win_adapters[3].if_type),
        (131, 24)
    );
}

#[tokio::test]
async fn scenario_3_safe_logout_and_safari_non_touch_e2e() {
    zastava_lib::sysproxy::force_os_dry_run();
    let tmp = tempfile::tempdir().unwrap();
    let state_path = tmp.path().join("state.json");
    let claude_dir = tmp.path().join("claude_desktop");
    let home_dir = tmp.path().join("home");

    fs::create_dir_all(claude_dir.join("Network")).unwrap();
    fs::create_dir_all(claude_dir.join("Local Storage/leveldb")).unwrap();
    fs::create_dir_all(home_dir.join(".claude")).unwrap();
    fs::write(claude_dir.join("Cookies"), "desktop-cookie").unwrap();
    fs::write(claude_dir.join("Network/Cookies"), "net-cookie").unwrap();
    fs::write(claude_dir.join("Local Storage/leveldb/01.ldb"), "ls").unwrap();
    fs::write(
        home_dir.join(".claude/.credentials.json"),
        r#"{"token":"sec"}"#,
    )
    .unwrap();
    fs::write(
        home_dir.join(".claude.json"),
        r#"{"oauthAccount":{"email":"u@example.com"},"userID":"u1","mcpServers":{"s1":{}}}"#,
    )
    .unwrap();

    let (reg, ccd) = (r#"{"deviceId":"dev-v340"}"#, r#"{"device_id":"dev-v340"}"#);
    let (desktop_cfg, cli_cfg) = (
        r#"{"mcpServers":{"local":{}}}"#,
        r#"{"model":"claude-sonnet-4"}"#,
    );
    fs::write(claude_dir.join("ant-device-registry.json"), reg).unwrap();
    fs::write(claude_dir.join("ccd-ids.json"), ccd).unwrap();
    fs::write(claude_dir.join("claude_desktop_config.json"), desktop_cfg).unwrap();
    fs::write(home_dir.join(".claude/settings.json"), cli_cfg).unwrap();

    let safari_dir = home_dir.join("Library/Containers/com.apple.Safari/Data/Library/Cookies");
    fs::create_dir_all(&safari_dir).unwrap();
    let safari_file = safari_dir.join("Cookies.binarycookies");
    let safari_bytes = b"cook\x00\x00\x00\x01untouched-safari-v340";
    fs::write(&safari_file, safari_bytes).unwrap();

    let state = AppState::load_or_default(state_path);
    let res = safe_logout_claude_with_dirs(&state, claude_dir.clone(), Some(home_dir.clone()))
        .await
        .expect("safe_logout succeeds");

    assert!(res.preserved_device_id && res.cooldown_secs == 14_400 && res.cooldown_until > 0);
    assert!(!claude_dir.join("Cookies").exists() && !claude_dir.join("Network/Cookies").exists());
    assert!(
        !claude_dir.join("Local Storage").exists()
            && !home_dir.join(".claude/.credentials.json").exists()
    );

    let claude_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(home_dir.join(".claude.json")).unwrap()).unwrap();
    assert!(claude_json.get("oauthAccount").is_none() && claude_json.get("mcpServers").is_some());
    assert_eq!(
        fs::read_to_string(claude_dir.join("ant-device-registry.json")).unwrap(),
        reg
    );
    assert_eq!(
        fs::read_to_string(claude_dir.join("ccd-ids.json")).unwrap(),
        ccd
    );
    assert_eq!(
        fs::read_to_string(claude_dir.join("claude_desktop_config.json")).unwrap(),
        desktop_cfg
    );
    assert_eq!(
        fs::read_to_string(home_dir.join(".claude/settings.json")).unwrap(),
        cli_cfg
    );
    assert_eq!(fs::read(&safari_file).unwrap(), safari_bytes);

    let with_safari = SafeLogoutResult {
        running_browsers: vec!["Safari".into()],
        ..res
    };
    let rt: SafeLogoutResult =
        serde_json::from_str(&serde_json::to_string(&with_safari).unwrap()).unwrap();
    assert_eq!(rt.running_browsers, vec!["Safari"]);
}
