use super::install::{configure_rollback_builder, validate_windows_rollback_compatibility};
use super::*;
use crate::routing::{Entry, EntryProto, Route};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tauri::test::{MockRuntime, mock_builder, mock_context, noop_assets};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const PAYLOAD_A: &[u8] = b"zastava-test-update-payload-A";
const PAYLOAD_TAMPERED: &[u8] = b"zastava-test-update-payload-TAMPERED";
const PUBKEY_A: &str = "dW50cnVzdGVkIGNvbW1lbnQ6IG1pbmlzaWduIHB1YmxpYyBrZXk6IDI2NUI3MTNCMDEyMkMyQ0YKUldUUHdpSUJPM0ZiSnRlWkRmMjBXdlRrc0pLWmx6SWJ6U0sxZ3hHUmpKMG9PZTVFbXNHbng3U2EK";
const SIG_A: &str = "dW50cnVzdGVkIGNvbW1lbnQ6IHNpZ25hdHVyZSBmcm9tIHRhdXJpIHNlY3JldCBrZXkKUlVUUHdpSUJPM0ZiSmpocXgxZUJONUxzL01vemtQOGZvNDVuMHVXRFlKR1pIRFNsZkY0bUZiWWdEa3JCMXNmMXR1Y3RjZ1NaWmdBY2lnalZhcWw5MFQ0V0pHZUJ3NVFTUFFJPQp0cnVzdGVkIGNvbW1lbnQ6IHRpbWVzdGFtcDoxNzk0NDc0MTE4CWZpbGU6cGF5bG9hZF9hLmJpbgpvM2o5ckloR05yRVpQM3Y4WWtUN2RoZThnT0tnaWRhTGNSTkVwaklqczJML3NXTU9FQTJBWHUrSklIUkNoaTNZRmtFSjBGeDI4NW9FWVpqUWpDN2tDdz09Cg==";
const TEST_TARGET: &str = "darwin-aarch64";

fn mock_app() -> tauri::App<MockRuntime> {
    let mut ctx = mock_context(noop_assets());
    ctx.config_mut().plugins.0.insert(
        "updater".to_string(),
        serde_json::json!({
            "pubkey": PUBKEY_A,
            "endpoints": [],
            "dangerousInsecureTransportProtocol": true
        }),
    );
    mock_builder()
        .plugin(tauri_plugin_updater::Builder::new().build())
        .build(ctx)
        .unwrap()
}

fn dead_port() -> u16 {
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    std_listener.local_addr().unwrap().port()
}

fn manifest_bytes(version: &str, url_port: u16, pkg_path: &str) -> Vec<u8> {
    serde_json::json!({
        "version": version,
        "notes": "routed test",
        "platforms": {
            TEST_TARGET: {
                "url": format!("http://127.0.0.1:{url_port}{pkg_path}"),
                "signature": SIG_A
            }
        }
    })
    .to_string()
    .into_bytes()
}

/// Spawns a local authenticated SOCKS5 proxy forwarding all connections to `upstream_addr`.
async fn spawn_mock_socks5_route(
    upstream_addr: std::net::SocketAddr,
    hits: Arc<AtomicUsize>,
) -> Route {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                break;
            };
            let hits = hits.clone();
            tokio::spawn(async move {
                // Method greeting: VER=5, NMETHODS, METHODS...
                let mut hdr = [0u8; 2];
                if client.read_exact(&mut hdr).await.is_err() || hdr[0] != 5 {
                    return;
                }
                let mut methods = vec![0u8; hdr[1] as usize];
                if client.read_exact(&mut methods).await.is_err() {
                    return;
                }
                // Require username/password auth (0x02)
                if client.write_all(&[0x05, 0x02]).await.is_err() {
                    return;
                }
                // RFC 1929 subnegotiation
                let mut auth_ver = [0u8; 2];
                if client.read_exact(&mut auth_ver).await.is_err() {
                    return;
                }
                let mut u = vec![0u8; auth_ver[1] as usize];
                if client.read_exact(&mut u).await.is_err() {
                    return;
                }
                let mut plen = [0u8; 1];
                if client.read_exact(&mut plen).await.is_err() {
                    return;
                }
                let mut p = vec![0u8; plen[0] as usize];
                if client.read_exact(&mut p).await.is_err() {
                    return;
                }
                if u != b"u1" || p != b"p1" {
                    let _ = client.write_all(&[0x01, 0x01]).await;
                    return;
                }
                if client.write_all(&[0x01, 0x00]).await.is_err() {
                    return;
                }
                // CONNECT request
                let mut req = [0u8; 4];
                if client.read_exact(&mut req).await.is_err() {
                    return;
                }
                let skip_len = match req[3] {
                    0x01 => 6,
                    0x04 => 18,
                    0x03 => {
                        let mut l = [0u8; 1];
                        if client.read_exact(&mut l).await.is_err() {
                            return;
                        }
                        l[0] as usize + 2
                    }
                    _ => return,
                };
                let mut sink = vec![0u8; skip_len];
                if client.read_exact(&mut sink).await.is_err() {
                    return;
                }
                let Ok(mut upstream) = tokio::net::TcpStream::connect(upstream_addr).await else {
                    return;
                };
                hits.fetch_add(1, Ordering::SeqCst);
                let _ = client
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                    .await;
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });

    Route {
        id: "r-socks-test".to_string(),
        label: "Mock SOCKS5".to_string(),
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
            port: proxy_port,
            username: Some("u1".to_string()),
            password: Some("p1".to_string()),
            sni: None,
        }],
        raw_key: format!("socks5://u1:p1@127.0.0.1:{proxy_port}"),
        enabled: true,
        added_at: 0,
    }
}

async fn spawn_http_manifest_server(manifest: Vec<u8>, payload: Vec<u8>) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let manifest = manifest.clone();
            let payload = payload.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let (status, body) = if path.ends_with("/latest.json") {
                    ("200 OK", manifest.as_slice())
                } else if path.ends_with("/pkg.bin") {
                    ("200 OK", payload.as_slice())
                } else {
                    ("404 Not Found", b"not found".as_slice())
                };
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(body).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    addr
}

#[test]
fn explicit_updater_timeouts_and_no_noproxy_regression() {
    assert_eq!(UPDATE_CHECK_TIMEOUT, std::time::Duration::from_secs(15));
    assert_eq!(UPDATE_DOWNLOAD_TIMEOUT, std::time::Duration::from_secs(120));

    let has_noproxy_call = |src: &str| {
        src.lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .any(|l| l.contains(".no_proxy()"))
    };
    assert!(
        !has_noproxy_call(include_str!("github.rs")),
        "github.rs must not hardcode .no_proxy()"
    );
    assert!(
        !has_noproxy_call(include_str!("install.rs")),
        "install.rs must not hardcode .no_proxy()"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn updater_check_and_download_fallback_via_socks5_route_preserves_minisign() {
    let app = mock_app();
    let blocked_port = dead_port();
    let manifest = manifest_bytes("9.9.9", blocked_port, "/pkg.bin");
    let server_addr = spawn_http_manifest_server(manifest, PAYLOAD_A.to_vec()).await;

    let route_hits = Arc::new(AtomicUsize::new(0));
    let route = spawn_mock_socks5_route(server_addr, route_hits.clone()).await;

    let dead_url: url::Url = format!("http://127.0.0.1:{blocked_port}/latest.json")
        .parse()
        .unwrap();

    // 1. Direct fails with Network when no active Route is available.
    let err = check_update_with_fallback(app.handle(), (None, 0), |a, proxy| {
        let mut b = updater_builder(a)
            .endpoints(vec![dead_url.clone()])
            .unwrap()
            .pubkey(PUBKEY_A)
            .target(TEST_TARGET);
        if let Some(p) = proxy {
            b = b.proxy(p);
        }
        Ok(b)
    })
    .await
    .err()
    .expect("dead direct endpoint without route must fail");
    assert_eq!(err, UpdateFailure::Network);

    // 2. With active SOCKS5 Route, check falls back through RouteUpdaterRelay and succeeds.
    let (update_opt, relay) =
        check_update_with_fallback(app.handle(), (Some(route), 0), |a, proxy| {
            let mut b = updater_builder(a)
                .endpoints(vec![dead_url.clone()])
                .unwrap()
                .pubkey(PUBKEY_A)
                .target(TEST_TARGET);
            if let Some(p) = proxy {
                b = b.proxy(p);
            }
            Ok(b)
        })
        .await
        .expect("route fallback must fetch latest.json");
    let mut update = update_opt.expect("update must be available");
    assert!(relay.is_some());
    assert!(route_hits.load(Ordering::SeqCst) >= 1);

    // 3. Download through the same active Route verifies minisign signature before install.
    update.timeout = Some(UPDATE_DOWNLOAD_TIMEOUT);
    let installed = Arc::new(AtomicUsize::new(0));
    let installed_c = installed.clone();
    download_verify_install(
        &update,
        |_, _| {},
        || {},
        |_, bytes| {
            assert_eq!(bytes, PAYLOAD_A);
            installed_c.fetch_add(1, Ordering::SeqCst);
            Ok(())
        },
        || RestoreOutcome::NotNeeded,
    )
    .await
    .expect("valid signed payload via route must pass minisign");
    assert_eq!(installed.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn updater_route_fallback_rejects_tampered_payload_signature() {
    let app = mock_app();
    let blocked_port = dead_port();
    let manifest = manifest_bytes("9.9.9", blocked_port, "/pkg.bin");
    let server_addr = spawn_http_manifest_server(manifest, PAYLOAD_TAMPERED.to_vec()).await;
    let route = spawn_mock_socks5_route(server_addr, Arc::new(AtomicUsize::new(0))).await;
    let dead_url: url::Url = format!("http://127.0.0.1:{blocked_port}/latest.json")
        .parse()
        .unwrap();

    let (update_opt, _relay) =
        check_update_with_fallback(app.handle(), (Some(route), 0), |a, proxy| {
            let mut b = updater_builder(a)
                .endpoints(vec![dead_url.clone()])
                .unwrap()
                .pubkey(PUBKEY_A)
                .target(TEST_TARGET);
            if let Some(p) = proxy {
                b = b.proxy(p);
            }
            Ok(b)
        })
        .await
        .unwrap();
    let update = update_opt.unwrap();

    let teardown_calls = Arc::new(AtomicUsize::new(0));
    let tc = teardown_calls.clone();
    let res = download_verify_install(
        &update,
        |_, _| {},
        || {
            tc.fetch_add(1, Ordering::SeqCst);
        },
        |_, _| Ok(()),
        || RestoreOutcome::NotNeeded,
    )
    .await;
    assert_eq!(res, Err(UpdateFailure::Signature));
    assert_eq!(
        teardown_calls.load(Ordering::SeqCst),
        0,
        "protection must never be touched when minisign fails"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn rollback_builder_allows_route_proxy_and_list_rollback_falls_back_to_route() {
    let app = mock_app();
    let blocked_port = dead_port();
    let manifest = manifest_bytes("3.1.1", blocked_port, "/pkg.bin");
    let server_addr = spawn_http_manifest_server(manifest, PAYLOAD_A.to_vec()).await;
    let route = spawn_mock_socks5_route(server_addr, Arc::new(AtomicUsize::new(0))).await;
    let dead_manifest_url: url::Url = format!("http://127.0.0.1:{blocked_port}/latest.json")
        .parse()
        .unwrap();

    // If configure_rollback_builder still called .no_proxy(), .proxy(relay) would be ignored.
    let (update_opt, _relay) =
        check_update_with_fallback(app.handle(), (Some(route.clone()), 0), |a, proxy| {
            let mut b = configure_rollback_builder(
                a,
                dead_manifest_url.clone(),
                "3.1.1".to_string(),
                None,
            )?
            .target(TEST_TARGET);
            if let Some(p) = proxy {
                b = b.proxy(p);
            }
            Ok(b)
        })
        .await
        .expect("rollback check must succeed via route when direct fails");
    assert_eq!(update_opt.unwrap().version, "3.1.1");
    assert!(
        validate_windows_rollback_compatibility(super::install::WindowsInstallKind::Nsis, "3.1.1")
            .is_ok()
    );

    // Now test list_rollback_versions_from_url_with_route fallback via HTTP proxy Route.
    let api_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_proxy_addr = api_listener.local_addr().unwrap();
    let releases_json = serde_json::json!([
        {
            "tag_name": "v2.1.0",
            "name": "Zastava 2.1.0",
            "draft": false,
            "prerelease": false,
            "assets": [{ "name": "latest.json" }]
        }
    ])
    .to_string();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = api_listener.accept().await {
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                releases_json.len(),
                releases_json
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.shutdown().await;
        }
    });

    let dead_api_url = format!("http://127.0.0.1:{}/releases", dead_port());
    assert_eq!(
        list_rollback_versions_from_url_with_route(&dead_api_url, None, 0).await,
        Err(UpdateFailure::Network)
    );
    let http_route = Route {
        id: "r-http-test".to_string(),
        label: "HTTP Proxy".to_string(),
        country: Some("DE".to_string()),
        exit_ip: None,
        expires_at: None,
        tier: None,
        quota_gb: None,
        issued_at: None,
        sub_url: None,
        grace_extended: false,
        entries: vec![Entry {
            proto: EntryProto::Http,
            host: "127.0.0.1".to_string(),
            port: api_proxy_addr.port(),
            username: None,
            password: None,
            sni: None,
        }],
        raw_key: format!("http://127.0.0.1:{}", api_proxy_addr.port()),
        enabled: true,
        added_at: 0,
    };
    let items = list_rollback_versions_from_url_with_route(&dead_api_url, Some(&http_route), 0)
        .await
        .expect("list_rollback_versions must fall back to Route");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].version, "2.1.0");
}

#[tokio::test(flavor = "multi_thread")]
async fn dropping_route_updater_relay_cancels_active_tunnel_tasks() {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64_STD;

    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let (eof_tx, eof_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = upstream_listener.accept().await {
            let _ = sock.write_all(b"Z").await;
            let mut buf = [0u8; 64];
            while let Ok(n) = sock.read(&mut buf).await {
                if n == 0 {
                    break;
                }
            }
            let _ = eof_tx.send(());
        }
    });

    let route = spawn_mock_socks5_route(upstream_addr, Arc::new(AtomicUsize::new(0))).await;
    let relay = RouteUpdaterRelay::start(route, 0, std::time::Duration::from_secs(5))
        .await
        .unwrap();
    let proxy_url = relay.proxy_url().clone();
    let port = proxy_url.port().unwrap();
    let creds = format!(
        "{}:{}",
        proxy_url.username(),
        proxy_url.password().unwrap_or("")
    );
    let auth_header = format!("Basic {}", BASE64_STD.encode(creds));

    let mut client = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let req = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Authorization: {auth_header}\r\n\r\n",
        upstream_addr.port(),
        upstream_addr.port(),
    );
    client.write_all(req.as_bytes()).await.unwrap();

    let mut resp = Vec::new();
    let mut byte = [0u8; 1];
    while !resp.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = client.read(&mut byte).await.unwrap();
        assert!(n > 0, "unexpected EOF before CONNECT response");
        resp.push(byte[0]);
    }
    let resp_str = String::from_utf8_lossy(&resp);
    assert!(resp_str.starts_with("HTTP/1.1 200"), "resp={resp_str}");

    // Confirm copy_bidirectional is actively forwarding data.
    let mut marker = [0u8; 1];
    client.read_exact(&mut marker).await.unwrap();
    assert_eq!(&marker, b"Z");

    // Dropping the relay must cancel the active copy_bidirectional task and close both sockets.
    drop(relay);

    let mut tail = [0u8; 16];
    let inbound_eof =
        tokio::time::timeout(std::time::Duration::from_secs(2), client.read(&mut tail))
            .await
            .expect("inbound tunnel must close promptly after relay Drop");
    assert!(
        matches!(inbound_eof, Ok(0) | Err(_)),
        "expected closed inbound socket, got {inbound_eof:?}"
    );

    tokio::time::timeout(std::time::Duration::from_secs(2), eof_rx)
        .await
        .expect("outbound upstream must observe EOF promptly after relay Drop")
        .unwrap();
}
