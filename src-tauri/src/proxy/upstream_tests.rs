use super::*;
use crate::routing::{Entry, EntryProto};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn assert_parsed(input: &str, exp: (&str, &str, u16, Option<&str>, Option<&str>, Option<&str>)) {
    let cfg = parse_upstream_key(input).expect("parse failed");
    assert!(cfg.enabled);
    assert_eq!(
        (cfg.protocol.as_str(), cfg.host.as_str(), cfg.port),
        (exp.0, exp.1, exp.2)
    );
    assert_eq!(
        (
            cfg.username.as_deref(),
            cfg.password.as_deref(),
            cfg.label.as_deref()
        ),
        (exp.3, exp.4, exp.5)
    );
}

#[test]
fn test_parse_socks5_url_direct() {
    let e = (
        "socks5",
        "185.10.10.1",
        1080,
        Some("user"),
        Some("pass"),
        Some("Zastava 2-Hop (NL)"),
    );
    assert_parsed(
        "socks5://user:pass@185.10.10.1:1080#Zastava%202-Hop%20(NL)",
        e,
    );
}

#[test]
fn test_parse_socks5h_and_unescaped_label() {
    assert!(parse_upstream_key("socks5h://169.254.169.254:9050#Custom Gateway").is_err());
    let e = (
        "socks5",
        "95.217.1.100",
        9050,
        None,
        None,
        Some("Custom Gateway"),
    );
    assert_parsed("socks5h://95.217.1.100:9050#Custom Gateway", e);
}

#[test]
fn test_parse_http_url_direct() {
    let e = (
        "http",
        "proxy.org",
        8080,
        Some("admin"),
        Some("secret"),
        Some("HTTP Gate"),
    );
    assert_parsed("http://admin:secret@proxy.org:8080#HTTP Gate", e);
}

#[test]
fn test_parse_zastava_json_base64_standard() {
    let json = r#"{"protocol":"socks5","host":"45.1.2.3","port":1080,"username":"u1","password":"p1","label":"NL-Fast"}"#;
    let input = format!("zastava://{}", STANDARD.encode(json.as_bytes()));
    let e = (
        "socks5",
        "45.1.2.3",
        1080,
        Some("u1"),
        Some("p1"),
        Some("NL-Fast"),
    );
    assert_parsed(&input, e);
    assert_eq!(parse_upstream_key(&input).unwrap().raw_key, input);
}

#[test]
fn test_parse_zastava_url_base64_url_safe_no_pad() {
    let url = "socks5://u2:p2@nl-node.example.com:1085#Zastava 2-Hop";
    let input = format!("zastava://{}", URL_SAFE_NO_PAD.encode(url.as_bytes()));
    let e = (
        "socks5",
        "nl-node.example.com",
        1085,
        Some("u2"),
        Some("p2"),
        Some("Zastava 2-Hop"),
    );
    assert_parsed(&input, e);
}

#[test]
fn test_parse_invalid_keys() {
    assert!(parse_upstream_key("").is_err());
    assert!(parse_upstream_key("   ").is_err());
    assert!(parse_upstream_key("ftp://1.2.3.4:21").is_err());
    assert!(parse_upstream_key("zastava://not-valid-base64???").is_err());
}

fn mk_cfg(proto: &str, port: u16, auth: Option<(&str, &str)>) -> UpstreamProxyConfig {
    let raw_key = match auth {
        Some((u, p)) => format!("{proto}://{u}:{p}@127.0.0.1:{port}"),
        None => format!("{proto}://127.0.0.1:{port}"),
    };
    UpstreamProxyConfig {
        enabled: true,
        raw_key,
        protocol: proto.to_string(),
        host: "127.0.0.1".to_string(),
        port,
        username: auth.map(|(u, _)| u.to_string()),
        password: auth.map(|(_, p)| p.to_string()),
        label: None,
    }
}

#[tokio::test]
async fn test_connect_via_upstream_socks5_no_auth() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    // Spawn mock SOCKS5 server
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        // Read greeting [0x05, 0x01, 0x00]
        let mut greeting = [0u8; 3];
        socket.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting[0], 0x05);
        // Select NO_AUTH (0x00)
        socket.write_all(&[0x05, 0x00]).await.unwrap();

        // Read connect request [0x05, 0x01, 0x00, 0x03, domain_len, ...domain, port]
        let mut req_head = [0u8; 4];
        socket.read_exact(&mut req_head).await.unwrap();
        assert_eq!(req_head[0], 0x05);
        assert_eq!(req_head[1], 0x01); // CONNECT
        assert_eq!(req_head[3], 0x03); // Domain

        let mut dlen = [0u8; 1];
        socket.read_exact(&mut dlen).await.unwrap();
        let mut domain = vec![0u8; dlen[0] as usize];
        socket.read_exact(&mut domain).await.unwrap();
        let mut port_bytes = [0u8; 2];
        socket.read_exact(&mut port_bytes).await.unwrap();

        assert_eq!(String::from_utf8_lossy(&domain), "api.anthropic.com");
        assert_eq!(u16::from_be_bytes(port_bytes), 443);

        // Send success reply (IPv4 bind 0.0.0.0:0)
        socket
            .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();

        // Echo test
        let mut buf = [0u8; 4];
        socket.read_exact(&mut buf).await.unwrap();
        socket.write_all(&buf).await.unwrap();
    });

    let cfg = mk_cfg("socks5", port, None);

    let stream_res =
        connect_via_upstream(&cfg, "api.anthropic.com", 443, Duration::from_secs(3)).await;
    let mut stream = match stream_res {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            eprintln!("Skipping test due to sandbox network restrictions: {e}");
            return;
        }
        Err(e) => panic!("socks5 connection failed: {e}"),
    };

    stream.write_all(b"ping").await.unwrap();
    let mut resp = [0u8; 4];
    stream.read_exact(&mut resp).await.unwrap();
    assert_eq!(&resp, b"ping");
}

async fn read_socks5_user_pass(socket: &mut tokio::net::TcpStream) -> (String, String) {
    let mut greeting = [0u8; 4];
    socket.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting[0], 0x05);
    socket.write_all(&[0x05, 0x02]).await.unwrap();
    let mut ver = [0u8; 2];
    socket.read_exact(&mut ver).await.unwrap();
    assert_eq!(ver[0], 0x01);
    let mut uname = vec![0u8; ver[1] as usize];
    socket.read_exact(&mut uname).await.unwrap();
    let mut plen = [0u8; 1];
    socket.read_exact(&mut plen).await.unwrap();
    let mut pword = vec![0u8; plen[0] as usize];
    socket.read_exact(&mut pword).await.unwrap();
    (
        String::from_utf8_lossy(&uname).into_owned(),
        String::from_utf8_lossy(&pword).into_owned(),
    )
}

#[tokio::test]
async fn test_connect_via_upstream_socks5_with_auth() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let (u, p) = read_socks5_user_pass(&mut socket).await;
        assert_eq!((u.as_str(), p.as_str()), ("testuser", "testpass"));
        socket.write_all(&[0x01, 0x00]).await.unwrap();
        let mut req_head = [0u8; 4];
        socket.read_exact(&mut req_head).await.unwrap();
        assert_eq!(req_head[1], 0x01);
        let mut dlen = [0u8; 1];
        socket.read_exact(&mut dlen).await.unwrap();
        let mut domain = vec![0u8; dlen[0] as usize + 2];
        socket.read_exact(&mut domain).await.unwrap();
        socket
            .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
    });
    let cfg = mk_cfg("socks5", port, Some(("testuser", "testpass")));
    match connect_via_upstream(&cfg, "api.openai.com", 443, Duration::from_secs(3)).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return,
        Err(e) => panic!("authenticated socks5 connect failed: {e}"),
    }
}

#[tokio::test]
async fn test_connect_via_upstream_socks5_auth_rejection() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let _ = read_socks5_user_pass(&mut socket).await;
        socket.write_all(&[0x01, 0x01]).await.unwrap();
    });
    let cfg = mk_cfg("socks5", port, Some(("bad", "wrong")));
    assert!(
        connect_via_upstream(&cfg, "api.openai.com", 443, Duration::from_secs(3))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn test_connect_via_upstream_http_with_basic_auth() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 1024];
        let n = socket.read(&mut buf).await.unwrap();
        let req = String::from_utf8_lossy(&buf[..n]);
        assert!(req.starts_with("CONNECT api.openai.com:443 HTTP/1.1"));
        assert!(req.contains("Proxy-Authorization: Basic YWRtaW46c2VjcmV0"));
        socket
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();
        let mut echo_buf = [0u8; 5];
        socket.read_exact(&mut echo_buf).await.unwrap();
        socket.write_all(&echo_buf).await.unwrap();
    });
    let cfg = mk_cfg("http", port, Some(("admin", "secret")));
    let mut stream =
        match connect_via_upstream(&cfg, "api.openai.com", 443, Duration::from_secs(3)).await {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return,
            Err(e) => panic!("http connect failed: {e}"),
        };
    stream.write_all(b"hello").await.unwrap();
    let mut echo = [0u8; 5];
    stream.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"hello");
}

#[tokio::test]
async fn test_connect_via_upstream_http_forbidden() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 1024];
        let _ = socket.read(&mut buf).await;
        let resp = "HTTP/1.1 403 Forbidden\r\n\r\n";
        socket.write_all(resp.as_bytes()).await.unwrap();
    });

    let cfg = mk_cfg("http", port, None);

    let res = connect_via_upstream(&cfg, "api.openai.com", 443, Duration::from_secs(3)).await;
    assert!(res.is_err());
}

// --- HTTPS (TLS) entry tests: local stub with a throwaway CA ---

use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

struct TestCa {
    cert: rcgen::Certificate,
    key: rcgen::KeyPair,
}

fn make_ca() -> TestCa {
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Zastava Test CA");
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    TestCa { cert, key }
}

fn leaf(ca: &TestCa) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let params =
        rcgen::CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = params.signed_by(&key, &ca.cert, &ca.key).unwrap();
    (
        cert.der().clone(),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    )
}

/// Test-only client config trusting `ca` (the production path has no such hook).
fn client_cfg_trusting(ca: &TestCa) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(ca.cert.der().clone()).unwrap();
    Arc::new(build_tls_config(roots).unwrap())
}

#[derive(Clone, Copy)]
enum StubReply {
    Ok,
    AuthRequired,
    Forbidden,
    DropFirstThenOk,
}

/// TLS CONNECT proxy stub: checks Basic auth, answers per `reply`, then echoes.
async fn spawn_tls_proxy(ca: &TestCa, expected_auth: &'static str, reply: StubReply) -> u16 {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let (cert, key) = leaf(ca);
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(AtomicUsize::new(0));
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            let n = seen.fetch_add(1, Ordering::SeqCst) + 1;
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if matches!(reply, StubReply::DropFirstThenOk) && n == 1 {
                    let _ = tcp.shutdown().await;
                    return;
                }
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut head = Vec::new();
                let mut b = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if tls.read(&mut b).await.unwrap_or(0) == 0 {
                        return;
                    }
                    head.push(b[0]);
                }
                let req = String::from_utf8_lossy(&head).to_string();
                assert!(
                    req.starts_with("CONNECT api.anthropic.com:443 HTTP/1.1"),
                    "{req}"
                );
                let authed =
                    req.contains(&format!("Proxy-Authorization: Basic {expected_auth}\r\n"));
                let resp: &[u8] = match (reply, authed) {
                    (StubReply::Forbidden, _) => b"HTTP/1.1 403 Forbidden\r\n\r\n",
                    (StubReply::AuthRequired, _)
                    | (StubReply::Ok | StubReply::DropFirstThenOk, false) => {
                        b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"
                    }
                    (StubReply::Ok | StubReply::DropFirstThenOk, true) => {
                        b"HTTP/1.1 200 Connection Established\r\n\r\n"
                    }
                };
                let _ = tls.write_all(resp).await;
                let mut buf = [0u8; 64];
                while let Ok(n) = tls.read(&mut buf).await {
                    if n == 0 || tls.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

fn https_entry(port: u16, password: &str) -> Entry {
    Entry {
        proto: EntryProto::Https,
        host: "127.0.0.1".to_string(),
        port,
        username: Some("alice".to_string()),
        password: Some(password.to_string()),
        sni: Some("localhost".to_string()),
    }
}

fn route_of(entries: Vec<Entry>) -> Route {
    Route {
        id: "test".into(),
        label: "test".into(),
        country: None,
        exit_ip: None,
        expires_at: None,
        tier: None,
        quota_gb: None,
        issued_at: None,
        sub_url: None,
        grace_extended: false,
        entries,
        raw_key: String::new(),
        enabled: true,
        added_at: 0,
    }
}

// base64("alice:wonderland")
const ALICE_AUTH: &str = "YWxpY2U6d29uZGVybGFuZA==";

fn sandboxed(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::PermissionDenied && !e.to_string().contains("40")
}

#[tokio::test]
async fn test_https_entry_connect_with_basic_auth() {
    let ca = make_ca();
    let port = spawn_tls_proxy(&ca, ALICE_AUTH, StubReply::Ok).await;
    let route = route_of(vec![https_entry(port, "wonderland")]);
    let res = connect_via_route_with(
        &route,
        "api.anthropic.com",
        443,
        Duration::from_secs(3),
        &client_cfg_trusting(&ca),
        0,
    )
    .await;
    let mut s = match res {
        Ok(s) => s,
        Err(e) if sandboxed(&e) => return,
        Err(e) => panic!("https connect failed: {e}"),
    };
    assert!(matches!(s, UpstreamStream::Tls(_)));
    s.write_all(b"ping").await.unwrap();
    let mut echo = [0u8; 4];
    s.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"ping");
}

#[tokio::test]
async fn test_https_entry_407_and_403() {
    let ca = make_ca();
    let cfg = client_cfg_trusting(&ca);
    for (reply, pwd, needle, kind) in [
        (
            StubReply::Ok,
            "WrongSecret77",
            "407",
            io::ErrorKind::PermissionDenied,
        ),
        (
            StubReply::AuthRequired,
            "wonderland",
            "407",
            io::ErrorKind::PermissionDenied,
        ),
        (
            StubReply::Forbidden,
            "wonderland",
            "403",
            io::ErrorKind::PermissionDenied,
        ),
    ] {
        let port = spawn_tls_proxy(&ca, ALICE_AUTH, reply).await;
        let route = route_of(vec![https_entry(port, pwd)]);
        let err = connect_via_route_with(
            &route,
            "api.anthropic.com",
            443,
            Duration::from_secs(3),
            &cfg,
            0,
        )
        .await
        .err()
        .expect("expected auth/forbidden error");
        assert!(err.to_string().contains(needle), "{err}");
        assert!(!err.to_string().contains("WrongSecret77"));
        assert_eq!(err.kind(), kind);
    }
}

#[tokio::test]
async fn test_https_entry_rejects_untrusted_certificate() {
    let ca = make_ca();
    let other_ca = make_ca();
    let port = spawn_tls_proxy(&ca, ALICE_AUTH, StubReply::Ok).await;
    let route = route_of(vec![https_entry(port, "wonderland")]);

    // Client trusts a different CA.
    let err = connect_via_route_with(
        &route,
        "api.anthropic.com",
        443,
        Duration::from_secs(3),
        &client_cfg_trusting(&other_ca),
        0,
    )
    .await
    .err()
    .expect("untrusted cert must fail");
    assert!(err.to_string().contains("TLS handshake failed"), "{err}");

    // Production path (public roots only) rejects the private CA as well.
    let err = connect_via_route(&route, "api.anthropic.com", 443, Duration::from_secs(3), 0)
        .await
        .err()
        .expect("production roots must reject a private CA");
    assert!(err.to_string().contains("TLS handshake failed"), "{err}");

    let mut bad_sni = https_entry(port, "wonderland");
    bad_sni.sni = Some("evil.example.com".to_string());
    let err = connect_via_route_with(
        &route_of(vec![bad_sni]),
        "api.anthropic.com",
        443,
        Duration::from_secs(3),
        &client_cfg_trusting(&ca),
        0,
    )
    .await
    .err()
    .expect("name mismatch must fail");
    assert!(err.to_string().contains("TLS handshake failed"), "{err}");
}

#[tokio::test]
async fn test_route_failover_to_second_entry() {
    let ca = make_ca();
    let good = spawn_tls_proxy(&ca, ALICE_AUTH, StubReply::Ok).await;
    let closed = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let route = route_of(vec![
        https_entry(closed, "wonderland"),
        https_entry(good, "wonderland"),
    ]);
    let mut s = match connect_via_route_with(
        &route,
        "api.anthropic.com",
        443,
        Duration::from_secs(3),
        &client_cfg_trusting(&ca),
        0,
    )
    .await
    {
        Ok(s) => s,
        Err(e) if sandboxed(&e) => return,
        Err(e) => panic!("failover failed: {e}"),
    };
    s.write_all(b"pong").await.unwrap();
    let mut echo = [0u8; 4];
    s.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"pong");

    let down = route_of(vec![
        https_entry(closed, "wonderland"),
        https_entry(closed, "wonderland"),
    ]);
    let err = connect_via_route_with(
        &down,
        "api.anthropic.com",
        443,
        Duration::from_secs(1),
        &client_cfg_trusting(&ca),
        0,
    )
    .await
    .err()
    .expect("all down must fail");
    let msg = err.to_string();
    assert!(
        msg.contains("entry #1") && msg.contains("entry #2"),
        "{msg}"
    );
    assert!(!msg.contains("wonderland"));
}

#[tokio::test]
async fn test_multi_ip_handshake_fallback_and_single_ip_fast_retry() {
    use std::net::SocketAddr;

    let ca = make_ca();
    let cfg = client_cfg_trusting(&ca);
    let good_port = spawn_tls_proxy(&ca, ALICE_AUTH, StubReply::Ok).await;
    let bad_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bad_port = bad_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = bad_listener.accept().await {
            let _ = s.shutdown().await;
        }
    });

    let addrs = vec![
        SocketAddr::from(([127, 0, 0, 1], bad_port)),
        SocketAddr::from(([127, 0, 0, 1], good_port)),
    ];
    let mut s = match connect_direct_addrs_and_handshake(
        addrs,
        &https_entry(bad_port, "wonderland"),
        "api.anthropic.com",
        443,
        Duration::from_secs(3),
        &cfg,
        None,
    )
    .await
    {
        Ok(s) => s,
        Err(e) if sandboxed(&e.err) => return,
        Err(e) => panic!("multi-IP fallback failed: {}", e.err),
    };
    s.write_all(b"ping").await.unwrap();
    let mut echo = [0u8; 4];
    s.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"ping");

    let auth_port = spawn_tls_proxy(&ca, ALICE_AUTH, StubReply::AuthRequired).await;
    let err = connect_direct_addrs_and_handshake(
        vec![
            SocketAddr::from(([127, 0, 0, 1], auth_port)),
            SocketAddr::from(([127, 0, 0, 1], good_port)),
        ],
        &https_entry(auth_port, "wonderland"),
        "api.anthropic.com",
        443,
        Duration::from_secs(3),
        &cfg,
        None,
    )
    .await
    .err()
    .expect("407 must not fall back across IPs");
    assert_eq!(err.err.kind(), io::ErrorKind::PermissionDenied);

    let flaky_port = spawn_tls_proxy(&ca, ALICE_AUTH, StubReply::DropFirstThenOk).await;
    let route = route_of(vec![https_entry(flaky_port, "wonderland")]);
    let mut s2 = connect_via_route_with(
        &route,
        "api.anthropic.com",
        443,
        Duration::from_secs(3),
        &cfg,
        0,
    )
    .await
    .expect("single-IP fast retry must recover after 1 handshake EOF");
    s2.write_all(b"pong").await.unwrap();
    s2.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"pong");
}
