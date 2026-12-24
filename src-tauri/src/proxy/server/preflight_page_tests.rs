use super::*;
use crate::auditor::Auditor;
use crate::auditor::network::NetworkTelemetry;
use crate::proxy::hold_queue::HoldQueue;
use crate::state::AppState;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn send_raw(addr: SocketAddr, req: &str) -> String {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.unwrap();
    String::from_utf8_lossy(&buf).into_owned()
}

#[tokio::test]
async fn preflight_html_probe_and_loopback_guards() {
    assert_eq!(
        sanitize_https_target(Some("https://claude.ai/chats")),
        Some("https://claude.ai/chats".into())
    );
    assert_eq!(sanitize_https_target(Some("http://claude.ai")), None);
    assert_eq!(sanitize_https_target(Some("javascript:alert(1)")), None);
    assert_eq!(sanitize_https_target(Some("data:text/html,hi")), None);

    let auditor = Auditor::new().expect("auditor");
    auditor
        .resolver
        .set_cached(NetworkTelemetry {
            ip: "198.51.100.42".into(),
            country_code: "US".into(),
            hostname: None,
            asn: Some(13335),
            org: None,
            isp: None,
            timezone: Some("America/New_York".into()),
            resolved_at: crate::auditor::network::current_timestamp(),
        })
        .await;
    let srv = Arc::new(
        ProxyServer::bind_ephemeral(
            auditor,
            AppState::new_in_memory(),
            Arc::new(HoldQueue::new()),
            None,
        )
        .await
        .unwrap(),
    );
    let addr = srv.bound_addr;
    tokio::spawn(Arc::clone(&srv).run());

    let html_resp = send_raw(
        addr,
        "GET /zastava-preflight?target=https%3A%2F%2Fclaude.ai HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    )
    .await;
    assert!(html_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(
        html_resp.contains("Cache-Control: no-store")
            && html_resp.contains("X-Content-Type-Options: nosniff")
    );
    assert!(html_resp.contains("Проверка чистой комнаты перед стартом"));
    assert!(!html_resp.contains("stun.l.google.com"));
    assert!(html_resp.contains("iceServers:[]"));
    assert!(html_resp.contains("<meta name=\"referrer\" content=\"no-referrer\">"));
    assert!(html_resp.contains("id=\"open-btn\" rel=\"noreferrer\""));
    assert!(html_resp.contains("class=\"q\" rel=\"noreferrer\""));

    let json_resp = send_raw(
        addr,
        "GET /zastava-preflight/probe.json?target=javascript:alert(1) HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    )
    .await;
    assert!(
        json_resp.starts_with("HTTP/1.1 200 OK") && json_resp.contains("Cache-Control: no-store")
    );
    let v: serde_json::Value =
        serde_json::from_str(json_resp.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["live_verified"], true);
    assert_eq!(v["ip"], "198.51.100.42");
    assert_eq!(v["country_code"], "US");
    assert_eq!(v["expected_timezone"], "America/New_York");
    assert_eq!(v["expected_lang"], "en-US");
    assert!(v["target_url"].is_null());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client_end = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut server_end, _) = listener.accept().await.unwrap();
    let non_loopback: SocketAddr = "192.168.1.50:55555".parse().unwrap();
    assert!(
        maybe_handle(
            &srv,
            &mut server_end,
            non_loopback,
            "GET",
            "/zastava-preflight",
            "GET /zastava-preflight HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
        )
        .await
        .is_some()
    );
    drop(server_end);
    let mut err_buf = Vec::new();
    client_end.read_to_end(&mut err_buf).await.unwrap();
    assert!(String::from_utf8_lossy(&err_buf).starts_with("HTTP/1.1 403 Forbidden"));
}

#[tokio::test]
async fn preflight_rejects_dns_rebinding_host_headers() {
    for good in [
        "127.0.0.1",
        "127.0.0.1:8899",
        "localhost",
        "LOCALHOST:8899",
        "[::1]",
        "[::1]:8899",
    ] {
        assert!(
            is_allowed_loopback_host_header(good),
            "expected allowed Host: {good}"
        );
    }
    for bad in [
        "",
        "evil.com",
        "evil.com:8899",
        "127.0.0.1.evil.com",
        "evil.localhost",
        "evil@127.0.0.1",
        "::1",
        "127.0.0.1:0",
        "127.0.0.1:abc",
        "[::1]extra",
        "[::1]:0",
    ] {
        assert!(
            !is_allowed_loopback_host_header(bad),
            "expected rejected Host: {bad}"
        );
    }

    let auditor = Auditor::new().expect("auditor");
    let srv = Arc::new(
        ProxyServer::bind_ephemeral(
            auditor,
            AppState::new_in_memory(),
            Arc::new(HoldQueue::new()),
            None,
        )
        .await
        .unwrap(),
    );
    let addr = srv.bound_addr;
    tokio::spawn(Arc::clone(&srv).run());

    for valid_host in [
        format!("127.0.0.1:{}", addr.port()),
        "localhost".to_string(),
        format!("[::1]:{}", addr.port()),
    ] {
        let resp = send_raw(
            addr,
            &format!("GET /zastava-preflight HTTP/1.1\r\nHost: {valid_host}\r\n\r\n"),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 200 OK"),
            "Host {valid_host} should succeed, got: {resp}"
        );
    }
    for req in [
        "GET /zastava-preflight HTTP/1.1\r\nHost: evil.example.com\r\n\r\n",
        "GET /zastava-preflight/probe.json HTTP/1.1\r\nHost: rebind.attacker.test:8899\r\n\r\n",
        "GET /zastava-preflight HTTP/1.1\r\nHost: 127.0.0.1.evil.com\r\n\r\n",
        "GET /zastava-preflight HTTP/1.1\r\n\r\n",
        "GET /zastava-preflight/probe.json HTTP/1.1\r\nHost: 127.0.0.1\r\nHost: evil.com\r\n\r\n",
    ] {
        let resp = send_raw(addr, req).await;
        assert!(
            resp.starts_with("HTTP/1.1 403 Forbidden"),
            "expected 403 for {req:?}, got: {resp}"
        );
    }
}

#[tokio::test]
async fn preflight_probe_never_reports_ok_from_stale_cache_on_dead_route() {
    use crate::routing::{Entry, EntryProto, Route};
    use crate::state::CleanRoomProfile;

    let auditor = Auditor::new().expect("auditor");
    let dead_route = Route {
        id: "dead-socks5".into(),
        label: "Dead SOCKS5".into(),
        country: Some("NL".into()),
        exit_ip: Some("198.51.100.77".into()),
        expires_at: None,
        tier: None,
        quota_gb: None,
        issued_at: None,
        sub_url: None,
        grace_extended: false,
        entries: vec![Entry {
            proto: EntryProto::Socks5,
            host: "127.0.0.1".into(),
            port: 1,
            username: None,
            password: None,
            sni: None,
        }],
        raw_key: "socks5://127.0.0.1:1".into(),
        enabled: true,
        added_at: 1_700_000_000,
    };
    auditor
        .resolver
        .set_cached_for_route(
            Some(dead_route.id.clone()),
            NetworkTelemetry {
                ip: "198.51.100.77".into(),
                country_code: "NL".into(),
                hostname: None,
                asn: Some(13335),
                org: None,
                isp: None,
                timezone: Some("Europe/Amsterdam".into()),
                resolved_at: 1, // stale so resolve_with_route must probe live and fail
            },
        )
        .await;

    let state = AppState::new_in_memory();
    state.upsert_route(dead_route.clone()).await.unwrap();
    {
        let mut w = state.write().await;
        w.clean_room.profiles.push(CleanRoomProfile {
            id: "cr-dead".into(),
            label: "Dead CR".into(),
            provider: "anthropic".into(),
            browser_engine: "chrome".into(),
            bound_route_id: Some(dead_route.id.clone()),
            last_exit_ip: Some("198.51.100.77".into()),
            last_exit_country: Some("NL".into()),
            status: crate::state::CleanProfileStatus::Active,
            created_at: 1_700_000_000,
            last_opened_at: Some(1_700_000_010),
            warmup_started_at: None,
            launchpad_step: 1,
            completed_checklist: Vec::new(),
            post_payment_quarantine: None,
        });
    }

    let srv = Arc::new(
        ProxyServer::bind_ephemeral(auditor, state, Arc::new(HoldQueue::new()), None)
            .await
            .unwrap(),
    );
    let addr = srv.bound_addr;
    tokio::spawn(Arc::clone(&srv).run());

    let resp = send_raw(
        addr,
        "GET /zastava-preflight/probe.json?profile=cr-dead HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
    let v: serde_json::Value =
        serde_json::from_str(resp.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert_eq!(v["proxy_active"], true);
    assert_eq!(v["live_verified"], false);
    assert_eq!(
        v["ok"], false,
        "stale cache on dead route must never report ok=true: {v}"
    );
    assert_eq!(v["ip"], "198.51.100.77");
}
