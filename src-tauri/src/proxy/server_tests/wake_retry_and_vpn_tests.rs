use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::super::vpn_conflict::{classify_macos_vpn_conflict, detect_windows_vpn_conflict};
use super::super::*;
use super::coverage_and_holds_tests::offline_test_auditor;
use crate::auditor::geo_matrix::ProviderId;
use crate::proxy::hold_queue::HoldQueue;
use crate::proxy::upstream::{
    is_fast_retry_handshake_error, is_transient_entry_error, wake_retry_backoff,
};
use crate::routing::{Entry, EntryProto, Route, RouteDownReason, RouteHealthRegistry};
use crate::state::AppState;
use crate::win_native::network::AdapterInfo;

pub(super) fn socks5_route(id: &str, port: u16) -> Route {
    Route {
        id: id.to_string(),
        label: "Wake Test".to_string(),
        country: Some("NL".to_string()),
        exit_ip: None,
        expires_at: None,
        tier: None,
        quota_gb: None,
        issued_at: None,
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

pub(super) async fn spawn_flaky_socks5_server(fail_first_n: usize) -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_bg = Arc::clone(&attempts);
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let n = attempts_bg.fetch_add(1, Ordering::SeqCst) + 1;
            tokio::spawn(async move {
                if n <= fail_first_n {
                    let _ = sock.shutdown().await;
                    return;
                }
                let mut g = [0u8; 3];
                if sock.read_exact(&mut g).await.is_err() {
                    return;
                }
                let _ = sock.write_all(&[0x05, 0x00]).await;
                let mut head = [0u8; 4];
                if sock.read_exact(&mut head).await.is_err() {
                    return;
                }
                if head[3] == 0x03 {
                    let mut len = [0u8; 1];
                    if sock.read_exact(&mut len).await.is_err() {
                        return;
                    }
                    let mut rest = vec![0u8; len[0] as usize + 2];
                    if sock.read_exact(&mut rest).await.is_err() {
                        return;
                    }
                }
                let _ = sock
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                tokio::time::sleep(Duration::from_millis(50)).await;
            });
        }
    });
    (port, attempts)
}

#[test]
fn wake_retry_backoff_respects_attempts_and_remaining_budget() {
    assert_eq!(wake_retry_backoff(0, 10, Duration::from_secs(5)), None);
    let d1 = wake_retry_backoff(1, 50, Duration::from_secs(5)).expect("attempt 1 backoff");
    assert_eq!(d1, Duration::from_millis(300));
    let d2 = wake_retry_backoff(2, 20, Duration::from_secs(5)).expect("attempt 2 backoff");
    assert_eq!(d2, Duration::from_millis(520));
    assert_eq!(wake_retry_backoff(3, 10, Duration::from_secs(5)), None);
    assert_eq!(
        wake_retry_backoff(1, 50, Duration::from_millis(350)),
        None,
        "must not sleep if insufficient attempt budget remains"
    );
}

#[test]
fn is_transient_entry_error_skips_auth_and_invalid_input() {
    let transient = std::io::Error::new(std::io::ErrorKind::TimedOut, "timed out");
    let eof = std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "eof");
    let auth = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "407");
    let invalid = std::io::Error::new(std::io::ErrorKind::InvalidInput, "bad host");
    let missing = std::io::Error::new(std::io::ErrorKind::NotFound, "no entries");
    assert!(is_transient_entry_error(&transient));
    assert!(is_transient_entry_error(&eof));
    assert!(!is_transient_entry_error(&auth));
    assert!(!is_transient_entry_error(&invalid));
    assert!(!is_transient_entry_error(&missing));
}

#[test]
fn fast_retry_handshake_error_includes_windows_connection_aborted() {
    assert!(is_fast_retry_handshake_error(
        std::io::ErrorKind::UnexpectedEof
    ));
    assert!(is_fast_retry_handshake_error(
        std::io::ErrorKind::ConnectionReset
    ));
    assert!(is_fast_retry_handshake_error(
        std::io::ErrorKind::ConnectionAborted
    ));
    assert!(is_fast_retry_handshake_error(
        std::io::ErrorKind::BrokenPipe
    ));
    assert!(!is_fast_retry_handshake_error(
        std::io::ErrorKind::PermissionDenied
    ));
    assert!(!is_fast_retry_handshake_error(
        std::io::ErrorKind::InvalidData
    ));
    assert!(!is_fast_retry_handshake_error(std::io::ErrorKind::TimedOut));
}

#[tokio::test]
async fn wake_and_network_changed_windows_retry_succeeds_before_route_down() {
    crate::sysproxy::force_os_dry_run();
    for trigger_wake in [true, false] {
        let (port, attempts) = spawn_flaky_socks5_server(1).await;
        let server = Arc::new(
            ProxyServer::bind_ephemeral(
                offline_test_auditor(),
                AppState::new_in_memory(),
                Arc::new(HoldQueue::new()),
                None,
            )
            .await
            .unwrap(),
        );
        if trigger_wake {
            assert!(server.guard.on_os_wake().await);
        } else {
            server.guard.on_os_network_changed().await;
        }
        assert!(server.guard.is_route_retry_window_active());

        let route = socks5_route("wake-retry-ok", port);
        let res = server
            .connect_route_with_wake_retry(
                &route,
                "api.anthropic.com",
                443,
                Duration::from_secs(5),
                0,
                None,
            )
            .await;
        if let Err(e) = &res
            && e.kind() == std::io::ErrorKind::PermissionDenied
        {
            return;
        }
        assert!(res.is_ok(), "expected retry recovery, got {:?}", res.err());
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert!(
            server.state.route_health().get(&route.id).is_none(),
            "route must not be marked unreachable when wake retry recovers"
        );
    }
}

#[tokio::test]
async fn outside_wake_window_retries_bounded_and_fails_closed_when_exhausted() {
    crate::sysproxy::force_os_dry_run();
    // Single transient EOF recovers cleanly outside wake/NetworkChanged windows.
    let (port_ok, attempts_ok) = spawn_flaky_socks5_server(1).await;
    let server = Arc::new(
        ProxyServer::bind_ephemeral(
            offline_test_auditor(),
            AppState::new_in_memory(),
            Arc::new(HoldQueue::new()),
            None,
        )
        .await
        .unwrap(),
    );
    assert!(!server.guard.is_route_retry_window_active());
    let route_ok = socks5_route("no-wake-recover-ok", port_ok);
    let res_ok = server
        .connect_route_with_wake_retry(
            &route_ok,
            "api.anthropic.com",
            443,
            Duration::from_secs(5),
            0,
            None,
        )
        .await;
    if let Err(e) = &res_ok
        && e.kind() == std::io::ErrorKind::PermissionDenied
    {
        return;
    }
    assert!(res_ok.is_ok(), "transient error outside wake must recover");
    assert_eq!(attempts_ok.load(Ordering::SeqCst), 2);

    // Persistent failure fails closed after bounded attempts (no infinite retry / no direct fallback).
    let (port_fail, attempts_fail) = spawn_flaky_socks5_server(10).await;
    let route_fail = socks5_route("no-wake-fail-closed", port_fail);
    let res_fail = server
        .connect_route_with_wake_retry(
            &route_fail,
            "api.anthropic.com",
            443,
            Duration::from_secs(5),
            0,
            None,
        )
        .await;
    assert!(res_fail.is_err());
    assert!(
        attempts_fail.load(Ordering::SeqCst) <= 4,
        "outside-wake retries must be tightly bounded, got {}",
        attempts_fail.load(Ordering::SeqCst)
    );
}

#[tokio::test]
async fn route_health_mark_reachable_and_hook_fire_only_on_recovery() {
    let reg = RouteHealthRegistry::default();
    assert!(!reg.mark_reachable("r1"));
    assert!(!reg.mark_reachable("r1"));
    reg.mark_unreachable("r1", "timed out");
    assert!(reg.mark_reachable("r1"));
    assert!(!reg.mark_reachable("r1"));

    let recovered_ids = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let hook_ids = Arc::clone(&recovered_ids);
    let server = ProxyServer::bind_ephemeral(
        offline_test_auditor(),
        AppState::new_in_memory(),
        Arc::new(HoldQueue::new()),
        None,
    )
    .await
    .unwrap()
    .with_route_recovered_hook(Arc::new(move |rid| {
        hook_ids.lock().unwrap().push(rid.to_string());
    }));

    server.mark_route_reachable("r2");
    assert!(recovered_ids.lock().unwrap().is_empty());

    let sink = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sink_addr = sink.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = sink.accept().await {
            let _ = s.shutdown().await;
        }
    });
    let mut client = TcpStream::connect(sink_addr).await.unwrap();
    let _ = server
        .refuse_route_down(
            &mut client,
            "api.anthropic.com",
            ProviderId::Anthropic,
            "r2",
            RouteDownReason::Unreachable,
            Some("timeout"),
            false,
        )
        .await;
    assert_eq!(
        server
            .state
            .route_health()
            .get("r2")
            .and_then(|h| h.reachable),
        Some(false)
    );

    server.mark_route_reachable("r2");
    server.mark_route_reachable("r2");
    assert_eq!(recovered_ids.lock().unwrap().as_slice(), &["r2"]);
}

#[test]
fn route_unavailable_payload_serde_is_backwards_compatible() {
    let legacy_json =
        r#"{"route_id":"k1","provider":"anthropic","reason":"unreachable","message":"timeout"}"#;
    let parsed: RouteUnavailablePayload = serde_json::from_str(legacy_json).unwrap();
    assert_eq!(parsed.route_id, "k1");
    assert_eq!(parsed.vpn_conflict, None);

    let with_vpn = RouteUnavailablePayload {
        route_id: "k1".to_string(),
        provider: "anthropic".to_string(),
        reason: "unreachable".to_string(),
        message: "timeout".to_string(),
        vpn_conflict: Some("AmneziaVPN".to_string()),
    };
    let encoded = serde_json::to_string(&with_vpn).unwrap();
    let decoded: RouteUnavailablePayload = serde_json::from_str(&encoded).unwrap();
    assert_eq!(decoded, with_vpn);
}

fn adapter(friendly: &str, desc: &str, name: &str, is_up: bool, if_type: u32) -> AdapterInfo {
    AdapterInfo {
        friendly_name: friendly.to_string(),
        description: desc.to_string(),
        adapter_name: name.to_string(),
        is_up,
        if_type,
        ipv4_addrs: vec![],
        ipv6_addrs: vec![],
        dns_servers: vec![],
    }
}

#[test]
fn windows_vpn_conflict_classifier_handles_markers_tunnel_type_and_noise() {
    let normal_only = vec![
        adapter("Ethernet", "Intel Ethernet", "{eth}", true, 6),
        adapter(
            "Teredo Tunneling Pseudo-Interface",
            "Microsoft Teredo",
            "{ter}",
            true,
            131,
        ),
        adapter(
            "vEthernet (WSL)",
            "Hyper-V Virtual Ethernet Adapter",
            "{wsl}",
            true,
            6,
        ),
        adapter("AmneziaVPN", "AmneziaWG Tunnel", "{amz-down}", false, 53),
    ];
    assert_eq!(detect_windows_vpn_conflict(&normal_only), None);

    for marker in [
        "Wintun Userspace Tunnel",
        "WireGuard Tunnel",
        "TAP-Windows Adapter V9",
        "OpenVPN Data Channel",
        "AmneziaVPN",
        "Happ TUN",
        "Hiddify Next",
        "sing-box TUN",
        "Clash Meta",
        "xray-tun",
        "v2rayN",
        "NordLynx",
        "ProtonVPN",
        "Mullvad Tunnel",
        "ExpressVPN Tap",
        "Outline-TAP",
    ] {
        let list = vec![
            adapter("Wi-Fi", "Intel Wi-Fi", "{wifi}", true, 71),
            adapter("VPN", marker, "{vpn}", true, 53),
        ];
        assert_eq!(
            detect_windows_vpn_conflict(&list).as_deref(),
            Some("VPN"),
            "marker {marker} must trigger conflict"
        );
    }

    let tunnel_type = vec![adapter("CustomTunnel", "Some Adapter", "{tun}", true, 131)];
    assert_eq!(
        detect_windows_vpn_conflict(&tunnel_type).as_deref(),
        Some("CustomTunnel")
    );
}

#[test]
fn macos_vpn_conflict_classifier_handles_names_and_temp_dns() {
    assert_eq!(classify_macos_vpn_conflict(&[], false), None);
    assert_eq!(
        classify_macos_vpn_conflict(&[], true).as_deref(),
        Some("активный туннель (временные DNS)")
    );
    assert_eq!(
        classify_macos_vpn_conflict(&["AmneziaVPN".to_string(), "WireGuard".to_string()], true)
            .as_deref(),
        Some("AmneziaVPN, WireGuard")
    );
}

#[tokio::test]
async fn f5_route_alerts_shared_with_alias_and_preserved_across_intermittent_recovery() {
    let recovered_ids = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let hook_ids = Arc::clone(&recovered_ids);
    let server = ProxyServer::bind_ephemeral(
        offline_test_auditor(),
        AppState::new_in_memory(),
        Arc::new(HoldQueue::new()),
        None,
    )
    .await
    .unwrap()
    .with_route_recovered_hook(Arc::new(move |rid| {
        hook_ids.lock().unwrap().push(rid.to_string());
    }));

    let alias = server
        .bind_alias_on(
            Some("r-shared".to_string()),
            Some(ProviderId::Anthropic),
            None,
            None,
        )
        .await
        .unwrap();
    assert!(
        Arc::ptr_eq(&server.route_alerts, &alias.route_alerts),
        "Clean Room alias must share route_alerts Arc with main ProxyServer"
    );

    // Main server alert suppresses alias alert for the same route within 30s.
    assert!(
        server
            .emit_route_unavailable(
                "r-shared",
                "anthropic",
                RouteDownReason::Unreachable,
                Some("timeout 1"),
            )
            .await
    );
    assert!(
        !alias
            .emit_route_unavailable(
                "r-shared",
                "anthropic",
                RouteDownReason::Unreachable,
                Some("timeout 2"),
            )
            .await,
        "alias must respect 30s throttle started by main server"
    );

    // Alias alert on a different route suppresses main server alert within 30s.
    assert!(
        alias
            .emit_route_unavailable(
                "r-alias-only",
                "gemini",
                RouteDownReason::Unreachable,
                Some("timeout 3"),
            )
            .await
    );
    assert!(
        !server
            .emit_route_unavailable(
                "r-alias-only",
                "gemini",
                RouteDownReason::Unreachable,
                Some("timeout 4"),
            )
            .await,
        "main server must respect 30s throttle started by alias"
    );

    // Intermittent success (`mark_route_reachable`) recovers health state,
    // but must NOT wipe the 30s `route_alerts` throttle window.
    server
        .state
        .route_health()
        .mark_unreachable("r-shared", "transient fail");
    server.mark_route_reachable("r-shared");
    assert_eq!(recovered_ids.lock().unwrap().as_slice(), &["r-shared"]);
    assert!(
        !server
            .emit_route_unavailable(
                "r-shared",
                "anthropic",
                RouteDownReason::Unreachable,
                Some("timeout after intermittent ok"),
            )
            .await,
        "intermittent recovery must not reset 30s route_alerts throttle window"
    );
    assert!(
        !alias
            .emit_route_unavailable(
                "r-shared",
                "anthropic",
                RouteDownReason::Unreachable,
                Some("alias timeout after intermittent ok"),
            )
            .await
    );
}

static RETRY_POLICY_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

async fn spawn_slow_socks5_server(delay: Duration) -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_bg = Arc::clone(&attempts);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            attempts_bg.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut g = [0u8; 3];
                if sock.read_exact(&mut g).await.is_err() {
                    return;
                }
                let _ = sock.write_all(&[0x05, 0x00]).await;
                let mut head = [0u8; 4];
                if sock.read_exact(&mut head).await.is_err() {
                    return;
                }
                if head[3] == 0x03 {
                    let mut len = [0u8; 1];
                    if sock.read_exact(&mut len).await.is_err() {
                        return;
                    }
                    let mut rest = vec![0u8; len[0] as usize + 2];
                    if sock.read_exact(&mut rest).await.is_err() {
                        return;
                    }
                }
                tokio::time::sleep(delay).await;
                let _ = sock
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                tokio::time::sleep(Duration::from_millis(100)).await;
            });
        }
    });
    (port, attempts)
}

#[test]
fn b1_2_adaptive_first_attempt_cap_and_selective_dns_policy() {
    use super::super::route_retry_policy::{
        RetryDnsAction, classify_retry_dns_action, clear_third_party_vpn_hint_for_test,
        first_attempt_cap, is_double_tunnel_active, record_third_party_vpn_hint,
        route_entry_timeout,
    };
    let _lock = RETRY_POLICY_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    clear_third_party_vpn_hint_for_test();
    crate::auditor::network::clear_fake_ip_tun_observed();

    let mut zastava_route = socks5_route("zst-pub", 443);
    zastava_route.raw_key = "zastava://entry.example.com:443".to_string();
    zastava_route.entries[0].proto = EntryProto::Https;
    zastava_route.entries[0].host = "entry.example.com".to_string();

    let custom_socks = socks5_route("custom-socks", 1080);

    // Direct mode (no VPN, no chained proxy, no FakeIP): 5s cap (8s for custom socks5), 12s total.
    assert!(!is_double_tunnel_active(None));
    assert_eq!(
        first_attempt_cap(&zastava_route, false),
        Duration::from_secs(5)
    );
    assert_eq!(
        first_attempt_cap(&custom_socks, false),
        Duration::from_secs(8)
    );
    assert_eq!(route_entry_timeout(None), Duration::from_secs(12));

    // Chained proxy / FakeIP TUN / cached 3rd-party VPN: 9s cap and 15s total (non-blocking).
    assert!(is_double_tunnel_active(Some("127.0.0.1:10808")));
    assert_eq!(
        first_attempt_cap(&zastava_route, true),
        Duration::from_secs(9)
    );
    assert_eq!(
        route_entry_timeout(Some("127.0.0.1:10808")),
        Duration::from_secs(15)
    );

    crate::auditor::network::record_fake_ip_tun_observed();
    assert!(is_double_tunnel_active(None));
    crate::auditor::network::clear_fake_ip_tun_observed();

    record_third_party_vpn_hint(true);
    assert!(is_double_tunnel_active(None));
    clear_third_party_vpn_hint_for_test();

    // Slow nested tunnel timeout must NEVER wipe global DNS cache.
    let timeout_err = std::io::Error::new(std::io::ErrorKind::TimedOut, "TLS handshake timed out");
    let dns_err = std::io::Error::new(std::io::ErrorKind::TimedOut, "entry DNS lookup timed out");
    let refused_err = std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "refused");
    assert_eq!(
        classify_retry_dns_action(&zastava_route, &timeout_err, true),
        RetryDnsAction::None
    );
    assert_eq!(
        classify_retry_dns_action(&zastava_route, &dns_err, true),
        RetryDnsAction::ClearFakeIpOnly
    );
    assert_eq!(
        classify_retry_dns_action(&zastava_route, &refused_err, false),
        RetryDnsAction::ClearAll
    );
    // IP literal routes never touch DNS cache.
    assert_eq!(
        classify_retry_dns_action(&custom_socks, &refused_err, false),
        RetryDnsAction::None
    );
}

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn b1_2_slow_nested_tunnel_succeeds_attempt_1_without_5s_cutoff() {
    use super::super::route_retry_policy::{
        clear_third_party_vpn_hint_for_test, record_third_party_vpn_hint, route_entry_timeout,
    };
    crate::sysproxy::force_os_dry_run();
    let _lock = RETRY_POLICY_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    clear_third_party_vpn_hint_for_test();
    crate::auditor::network::clear_fake_ip_tun_observed();

    let (port, attempts) = spawn_slow_socks5_server(Duration::from_millis(5500)).await;
    let server = Arc::new(
        ProxyServer::bind_ephemeral(
            offline_test_auditor(),
            AppState::new_in_memory(),
            Arc::new(HoldQueue::new()),
            None,
        )
        .await
        .unwrap(),
    );
    let mut route = socks5_route("slow-nested-tunnel", port);
    // Two entries => `is_single_entry_custom_socks5 == false`, so direct cap would be 5s and fail.
    // Second entry is unreachable port 1 so only entry #1 hits `spawn_slow_socks5_server`.
    let mut dead_entry = route.entries[0].clone();
    dead_entry.port = 1;
    route.entries.push(dead_entry);
    assert!(!super::super::route_retry_policy::is_single_entry_custom_socks5(&route));
    // Simulate a 3rd-party VPN / FakeIP TUN without chained proxy; 5.5s handshake must pass Attempt #1.
    record_third_party_vpn_hint(true);
    let started = std::time::Instant::now();
    let res = server
        .connect_route_with_wake_retry(
            &route,
            "api.anthropic.com",
            443,
            route_entry_timeout(None),
            0,
            None,
        )
        .await;
    let elapsed = started.elapsed();
    clear_third_party_vpn_hint_for_test();
    assert!(
        res.is_ok(),
        "5.5s nested tunnel must succeed on Attempt #1 without 5s abort: {:?}",
        res.err()
    );
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
    assert!(
        elapsed >= Duration::from_millis(5400) && elapsed < Duration::from_secs(9),
        "expected single 5.5s attempt, got {elapsed:?}"
    );
}
