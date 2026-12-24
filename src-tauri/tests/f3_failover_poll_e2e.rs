//! End-to-end tests for Wave 2B (`F3` Live Failover Poller, `select_node`,
//! `ClashGroupStatus` health parsing, `strict_pinning` `exit_ip`, and zero-leak cancellation).

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
#[cfg(unix)]
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use zastava_lib::core::pro_token::{ProAccessStatus, ProPlan};
use zastava_lib::state::FailoverPolicy;
use zastava_lib::tunnel::backend::TunnelLiveSnapshot;
use zastava_lib::tunnel::failover::{build_failover_chain, classify_channel_status};
use zastava_lib::tunnel::fakes::FakeTunnelBackend;
use zastava_lib::tunnel::{
    ClashApiClient, ParsedProxyNode, ProxyProtocol, RealityOptions, SecurityKind, TransportKind,
    TunnelBackend, TunnelChannelStatus, TunnelConfig, TunnelError, TunnelStatus, XhttpOptions,
    parse_profile,
};
#[cfg(unix)]
use zastava_lib::tunnel::{MihomoSidecarManager, TunnelLifecycleState, sha256_file_hex};

#[derive(Debug, Clone)]
struct RecordedReq {
    method: String,
    target: String,
    auth: Option<String>,
    body: String,
}

#[derive(Clone)]
struct GroupMockState {
    now: Option<String>,
    all: Vec<String>,
    alive: Option<bool>,
    delay_ms: Option<u32>,
}

struct MockFailoverClashServer {
    addr: SocketAddr,
    #[cfg_attr(not(unix), allow(dead_code))]
    group_state: Arc<Mutex<GroupMockState>>,
    requests: Arc<Mutex<Vec<RecordedReq>>>,
    #[cfg_attr(not(unix), allow(dead_code))]
    get_proxy_hits: Arc<AtomicUsize>,
}

impl MockFailoverClashServer {
    async fn start(secret: &str, initial: GroupMockState) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let group_state = Arc::new(Mutex::new(initial));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let get_proxy_hits = Arc::new(AtomicUsize::new(0));

        let st_ref = Arc::clone(&group_state);
        let req_ref = Arc::clone(&requests);
        let hits_ref = Arc::clone(&get_proxy_hits);
        let secret = secret.to_string();

        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let st_ref = Arc::clone(&st_ref);
                let req_ref = Arc::clone(&req_ref);
                let hits_ref = Arc::clone(&hits_ref);
                let secret = secret.clone();

                tokio::spawn(async move {
                    let mut buf = vec![0u8; 32 * 1024];
                    let mut filled = 0usize;
                    let mut header_end = None;
                    while filled < buf.len() {
                        let Ok(n) = stream.read(&mut buf[filled..]).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        filled += n;
                        if let Some(pos) = buf[..filled].windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = Some(pos + 4);
                            break;
                        }
                    }
                    let Some(h_end) = header_end else { return };
                    let header_text = String::from_utf8_lossy(&buf[..h_end]);
                    let mut lines = header_text.split("\r\n");
                    let req_line = lines.next().unwrap_or_default();
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or_default().to_string();
                    let target = parts.next().unwrap_or_default().to_string();

                    let mut content_len = 0usize;
                    let mut auth = None;
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.eq_ignore_ascii_case("content-length") {
                                content_len = v.trim().parse().unwrap_or(0);
                            } else if k.eq_ignore_ascii_case("authorization") {
                                auth = Some(v.trim().to_string());
                            }
                        }
                    }
                    let mut body_bytes = buf[h_end..filled].to_vec();
                    while body_bytes.len() < content_len {
                        let mut extra = vec![0u8; content_len - body_bytes.len()];
                        match stream.read(&mut extra).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => body_bytes.extend_from_slice(&extra[..n]),
                        }
                    }
                    let body =
                        String::from_utf8_lossy(&body_bytes[..content_len.min(body_bytes.len())])
                            .to_string();

                    if !secret.is_empty() && auth.as_deref() != Some(&format!("Bearer {secret}")) {
                        let _ = stream
                            .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
                            .await;
                        return;
                    }

                    req_ref.lock().unwrap().push(RecordedReq {
                        method: method.clone(),
                        target: target.clone(),
                        auth,
                        body: body.clone(),
                    });

                    let (status, resp_body) = match (method.as_str(), target.as_str()) {
                        ("GET", p) if p.starts_with("/proxies/") => {
                            hits_ref.fetch_add(1, Ordering::SeqCst);
                            let g = st_ref.lock().unwrap().clone();
                            let history = g
                                .delay_ms
                                .map(|d| json!([{ "delay": d }]))
                                .unwrap_or_else(|| json!([]));
                            let payload = json!({
                                "name": "ZASTAVA_PROXY",
                                "type": "Fallback",
                                "now": g.now,
                                "all": g.all,
                                "alive": g.alive,
                                "history": history,
                            });
                            ("200 OK", payload.to_string())
                        }
                        ("PUT", p) if p.starts_with("/proxies/") => {
                            if let Ok(v) = serde_json::from_str::<Value>(&body)
                                && let Some(selected) = v.get("name").and_then(Value::as_str)
                            {
                                st_ref.lock().unwrap().now = Some(selected.to_string());
                            }
                            ("204 No Content", String::new())
                        }
                        ("PUT", "/configs?force=true") => ("204 No Content", String::new()),
                        _ => ("404 Not Found", "{}".to_string()),
                    };

                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                        resp_body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        Self {
            addr,
            group_state,
            requests,
            get_proxy_hits,
        }
    }

    #[cfg(unix)]
    fn set_now(&self, now: &str) {
        self.group_state.lock().unwrap().now = Some(now.to_string());
    }
}

fn sample_nodes() -> Vec<ParsedProxyNode> {
    let mut reality = ParsedProxyNode::new("NL-Reality", ProxyProtocol::Vless, "185.10.10.1", 443);
    reality.uuid = Some("11111111-2222-3333-4444-555555555555".to_string());
    reality.transport = TransportKind::Tcp;
    reality.security = SecurityKind::Reality;
    reality.reality = Some(RealityOptions::default());

    let mut frag = sample_reality_clone("DE-Frag");
    frag.fragment = Some("10-20,10-30,tlshello".to_string());

    let mut xhttp = ParsedProxyNode::new("FI-XHTTP", ProxyProtocol::Vless, "cdn.example.com", 443);
    xhttp.uuid = Some("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".to_string());
    xhttp.transport = TransportKind::Xhttp;
    xhttp.security = SecurityKind::Tls;
    xhttp.xhttp = Some(XhttpOptions::default());

    vec![xhttp, frag, reality]
}

fn sample_reality_clone(name: &str) -> ParsedProxyNode {
    let mut n = ParsedProxyNode::new(name, ProxyProtocol::Vless, "185.10.10.2", 443);
    n.uuid = Some("22222222-2222-3333-4444-555555555555".to_string());
    n.transport = TransportKind::Tcp;
    n.security = SecurityKind::Reality;
    n.reality = Some(RealityOptions::default());
    n
}

#[cfg(unix)]
fn write_stub_binary(
    dir: &std::path::Path,
    name: &str,
    body: &str,
) -> (std::path::PathBuf, String) {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.path_buf_or_join(name);
    std::fs::write(&path, body).unwrap();
    let mut perms = std::fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&path, perms).unwrap();
    let sha = sha256_file_hex(&path).unwrap();
    (path, sha)
}

#[cfg(unix)]
trait DirExt {
    fn path_buf_or_join(&self, name: &str) -> std::path::PathBuf;
}

#[cfg(unix)]
impl DirExt for std::path::Path {
    fn path_buf_or_join(&self, name: &str) -> std::path::PathBuf {
        self.join(name)
    }
}

#[cfg(unix)]
async fn wait_for_len(events: &Arc<Mutex<Vec<TunnelStatus>>>, target: usize) {
    for _ in 0..80 {
        if events.lock().unwrap().len() >= target {
            return;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    panic!(
        "timed out waiting for {target} status callbacks; got {}: {:?}",
        events.lock().unwrap().len(),
        events.lock().unwrap()
    );
}

#[cfg(unix)]
async fn wait_for_state(events: &Arc<Mutex<Vec<TunnelStatus>>>, state: TunnelLifecycleState) {
    for _ in 0..80 {
        if events.lock().unwrap().iter().any(|s| s.state == state) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    panic!(
        "timed out waiting for state {state:?}; got: {:?}",
        events.lock().unwrap()
    );
}

#[cfg(unix)]
#[tokio::test]
async fn e2e_poller_transitions_primary_backup_primary_without_spam_and_stops_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let (bin_path, sha) = write_stub_binary(dir.path(), "mihomo-stub", "#!/bin/sh\nsleep 30\n");

    let server = MockFailoverClashServer::start(
        "poll-secret",
        GroupMockState {
            now: Some("NL-Reality".to_string()),
            all: vec![
                "NL-Reality".to_string(),
                "DE-Frag".to_string(),
                "FI-XHTTP".to_string(),
            ],
            alive: Some(true),
            delay_ms: Some(42),
        },
    )
    .await;

    let events: Arc<Mutex<Vec<TunnelStatus>>> = Arc::new(Mutex::new(Vec::new()));
    let events_cb = Arc::clone(&events);
    let mgr = MihomoSidecarManager::new(bin_path, dir.path().join("rt"))
        .with_expected_sha256(sha)
        .with_readiness_check_for_test(false)
        .with_poll_interval(Duration::from_millis(20))
        .with_status_callback(Arc::new(move |st| {
            events_cb.lock().unwrap().push(st);
        }));

    let cfg = TunnelConfig {
        nodes: sample_nodes(),
        mixed_port: 49310,
        controller_port: server.addr.port(),
        controller_secret: "poll-secret".to_string(),
        is_pro_allowed: true,
        failover_policy: FailoverPolicy::AutoFallback,
        ..TunnelConfig::default()
    };

    mgr.start(&cfg).await.unwrap();
    wait_for_len(&events, 1).await;
    let first = events.lock().unwrap()[0].clone();
    assert_eq!(first.state, TunnelLifecycleState::Running);
    assert_eq!(first.active_node.as_deref(), Some("NL-Reality"));
    assert_eq!(first.channel_status, TunnelChannelStatus::Primary);
    assert_eq!(first.mixed_port, Some(49310));
    assert!(!first.tun_elevated);
    assert_eq!(
        first.available_nodes,
        vec!["NL-Reality", "DE-Frag", "FI-XHTTP"]
    );

    // Let several poll cycles pass with identical state: callback must NOT spam.
    while server.get_proxy_hits.load(Ordering::SeqCst) < 3 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(events.lock().unwrap().len(), 1);

    // Failover: Primary -> BackupStable (FI-XHTTP)
    server.set_now("FI-XHTTP");
    wait_for_len(&events, 2).await;
    let second = events.lock().unwrap()[1].clone();
    assert_eq!(second.active_node.as_deref(), Some("FI-XHTTP"));
    assert_eq!(second.channel_status, TunnelChannelStatus::BackupStable);
    assert_eq!(second.mixed_port, Some(49310));

    let hits_before_hold = server.get_proxy_hits.load(Ordering::SeqCst);
    while server.get_proxy_hits.load(Ordering::SeqCst) < hits_before_hold + 2 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(events.lock().unwrap().len(), 2);

    // Recovery: BackupStable -> Primary (NL-Reality)
    server.set_now("NL-Reality");
    wait_for_len(&events, 3).await;
    let third = events.lock().unwrap()[2].clone();
    assert_eq!(third.active_node.as_deref(), Some("NL-Reality"));
    assert_eq!(third.channel_status, TunnelChannelStatus::Primary);

    // Stop cancels poller immediately: zero HTTP requests after stop() returns.
    mgr.stop().await.unwrap();
    wait_for_len(&events, 4).await;
    let stopped = events.lock().unwrap()[3].clone();
    assert_eq!(stopped.state, TunnelLifecycleState::Stopped);
    assert_eq!(stopped.channel_status, TunnelChannelStatus::Inactive);
    assert_eq!(stopped.mixed_port, None);
    assert_eq!(stopped.active_node, None);
    assert!(stopped.available_nodes.is_empty());

    let hits_at_stop = server.get_proxy_hits.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        server.get_proxy_hits.load(Ordering::SeqCst),
        hits_at_stop,
        "poller must emit zero HTTP requests after stop()"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn e2e_poller_cancels_on_drop_and_on_unexpected_exit() {
    let dir = tempfile::tempdir().unwrap();
    let (bin_sleep, sha_sleep) =
        write_stub_binary(dir.path(), "mihomo-sleep", "#!/bin/sh\nsleep 30\n");

    let server = MockFailoverClashServer::start(
        "drop-sec",
        GroupMockState {
            now: Some("NL-Reality".to_string()),
            all: vec!["NL-Reality".to_string()],
            alive: Some(true),
            delay_ms: Some(15),
        },
    )
    .await;

    let mgr = MihomoSidecarManager::new(bin_sleep, dir.path().join("rt-drop"))
        .with_expected_sha256(sha_sleep)
        .with_readiness_check_for_test(false)
        .with_poll_interval(Duration::from_millis(20));
    let cfg = TunnelConfig {
        nodes: sample_nodes(),
        mixed_port: 49311,
        controller_port: server.addr.port(),
        controller_secret: "drop-sec".to_string(),
        is_pro_allowed: true,
        ..TunnelConfig::default()
    };
    mgr.start(&cfg).await.unwrap();
    while server.get_proxy_hits.load(Ordering::SeqCst) < 2 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    drop(mgr);
    let hits_after_drop = server.get_proxy_hits.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        server.get_proxy_hits.load(Ordering::SeqCst),
        hits_after_drop,
        "Drop must cancel poller with zero leaked tasks"
    );

    // Crash test: stub exits quickly -> watchdog sets Error, clears mixed_port, cancels poller.
    let (bin_crash, sha_crash) = write_stub_binary(
        dir.path(),
        "mihomo-crash",
        "#!/bin/sh\nsleep 0.08\nexit 1\n",
    );
    let crash_events: Arc<Mutex<Vec<TunnelStatus>>> = Arc::new(Mutex::new(Vec::new()));
    let crash_cb = Arc::clone(&crash_events);
    let mgr_crash = MihomoSidecarManager::new(bin_crash, dir.path().join("rt-crash"))
        .with_expected_sha256(sha_crash)
        .with_readiness_check_for_test(false)
        .with_poll_interval(Duration::from_millis(20))
        .with_status_callback(Arc::new(move |st| {
            crash_cb.lock().unwrap().push(st);
        }));
    mgr_crash.start(&cfg).await.unwrap();
    wait_for_state(&crash_events, TunnelLifecycleState::Error).await;

    let err_status = mgr_crash.status().await.unwrap();
    assert_eq!(err_status.state, TunnelLifecycleState::Error);
    assert_eq!(err_status.mixed_port, None);
    assert!(err_status.fail_closed_active);
    assert!(err_status.last_error.is_some());

    let hits_after_crash = server.get_proxy_hits.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        server.get_proxy_hits.load(Ordering::SeqCst),
        hits_after_crash,
        "crash must cancel poller with zero leaked requests"
    );
}

#[tokio::test]
async fn e2e_select_node_url_encoding_group_health_and_fake_backend_callbacks() {
    let server = MockFailoverClashServer::start(
        "sel-secret",
        GroupMockState {
            now: Some("NL-Reality".to_string()),
            all: vec!["NL-Reality".to_string(), "FI-XHTTP".to_string()],
            alive: Some(true),
            delay_ms: Some(33),
        },
    )
    .await;
    let client = ClashApiClient::from_loopback_port(server.addr.port(), "sel-secret").unwrap();

    // Verify get_group_status health fields
    let group_status = client.get_group_status("ZASTAVA_PROXY").await.unwrap();
    assert_eq!(group_status.now.as_deref(), Some("NL-Reality"));
    assert_eq!(group_status.all, vec!["NL-Reality", "FI-XHTTP"]);
    assert_eq!(group_status.alive, Some(true));
    assert_eq!(group_status.delay_ms, Some(33));
    assert!(group_status.is_healthy());

    // Verify path-segment URL encoding for group names with spaces/slashes
    client
        .select_proxy_node("ZASTAVA PROXY / edge", "FI-XHTTP")
        .await
        .unwrap();
    let reqs = server.requests.lock().unwrap().clone();
    let put_req = reqs.iter().rfind(|r| r.method == "PUT").unwrap();
    assert_eq!(put_req.target, "/proxies/ZASTAVA%20PROXY%20%2F%20edge");
    assert_eq!(put_req.auth.as_deref(), Some("Bearer sel-secret"));
    assert_eq!(
        serde_json::from_str::<Value>(&put_req.body).unwrap(),
        json!({ "name": "FI-XHTTP" })
    );

    // FakeTunnelBackend select_node + status callback deduplication
    let recorded: Arc<Mutex<Vec<TunnelStatus>>> = Arc::new(Mutex::new(Vec::new()));
    let rec_cb = Arc::clone(&recorded);
    let fake = FakeTunnelBackend::new()
        .with_clash_api(client)
        .with_status_callback(Arc::new(move |st| {
            rec_cb.lock().unwrap().push(st);
        }));

    assert!(matches!(
        fake.select_node("ZASTAVA_PROXY", "FI-XHTTP")
            .await
            .unwrap_err(),
        TunnelError::NotRunning
    ));

    fake.start(&TunnelConfig {
        nodes: sample_nodes(),
        mixed_port: 49320,
        controller_port: server.addr.port(),
        controller_secret: "sel-secret".to_string(),
        is_pro_allowed: true,
        failover_policy: FailoverPolicy::AutoFallback,
        ..TunnelConfig::default()
    })
    .await
    .unwrap();

    fake.select_node("ZASTAVA_PROXY", "FI-XHTTP").await.unwrap();
    let st = fake.status().await.unwrap();
    assert_eq!(st.active_node.as_deref(), Some("FI-XHTTP"));
    assert_eq!(st.channel_status, TunnelChannelStatus::BackupStable);
    assert_eq!(st.mixed_port, Some(49320));
    assert_eq!(
        TunnelLiveSnapshot::from(&st).active_node.as_deref(),
        Some("FI-XHTTP")
    );

    // Selecting the already-active node emits no duplicate callback
    fake.select_node("ZASTAVA_PROXY", "FI-XHTTP").await.unwrap();
    assert_eq!(recorded.lock().unwrap().len(), 2);

    let last_put = server
        .requests
        .lock()
        .unwrap()
        .iter()
        .rfind(|r| r.method == "PUT")
        .unwrap()
        .clone();
    assert_eq!(last_put.target, "/proxies/ZASTAVA_PROXY");
}

#[test]
fn e2e_strict_pinning_filters_sub_nodes_by_exit_ip_and_classify_channel_status() {
    let sub_payload = [
        "# exit_ip=185.10.10.20",
        "vless://11111111-2222-3333-4444-555555555555@185.10.10.10:443?type=tcp&security=reality&pbk=PBK#Sub-Match-URI",
        "vless://22222222-2222-3333-4444-555555555555@cdn.example.com:443?type=xhttp&security=tls&exit_ip=185.10.10.99#Sub-Mismatch-URI",
        "vless://33333333-2222-3333-4444-555555555555@cdn2.example.com:443?type=xhttp&security=tls&exit_ip=185.10.10.20#Sub-Match-XHTTP",
    ]
    .join("\n");
    let parsed = parse_profile(&sub_payload).unwrap();
    assert_eq!(parsed.nodes[0].exit_ip.as_deref(), Some("185.10.10.20"));
    assert_eq!(parsed.nodes[1].exit_ip.as_deref(), Some("185.10.10.99"));
    assert_eq!(parsed.nodes[2].exit_ip.as_deref(), Some("185.10.10.20"));

    let pro = ProAccessStatus::ProActive {
        plan: ProPlan::Pro,
        expires_at: u64::MAX,
    };
    let plan = build_failover_chain(
        &parsed.nodes,
        pro,
        FailoverPolicy::AutoFallback,
        true,
        Some("185.10.10.20"),
    );
    assert!(!plan.strict_pinning_blocked);
    assert_eq!(
        plan.ordered_proxy_names,
        vec!["Sub-Match-URI", "Sub-Match-XHTTP"]
    );

    // Clash YAML subscription with exit-ip metadata also honors strict_pinning_enabled
    let clash_yaml = r#"
proxies:
  - name: YAML-Match
    type: vless
    server: 185.10.10.20
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    exit-ip: 185.10.10.20
  - name: YAML-Mismatch
    type: trojan
    server: 185.10.10.21
    port: 443
    password: pw
    exit_ip: 185.10.10.88
"#;
    let yaml_prof = parse_profile(clash_yaml).unwrap();
    let yaml_plan = build_failover_chain(
        &yaml_prof.nodes,
        pro,
        FailoverPolicy::AutoFallback,
        true,
        Some("185.10.10.20"),
    );
    assert_eq!(yaml_plan.ordered_proxy_names, vec!["YAML-Match"]);

    // Direct classify_channel_status verification
    assert_eq!(
        classify_channel_status(
            FailoverPolicy::Manual,
            Some("NL-Reality"),
            Some("FI-XHTTP"),
            |_| true,
        ),
        TunnelChannelStatus::Manual
    );
    assert_eq!(
        classify_channel_status(
            FailoverPolicy::AutoFallback,
            Some("NL-Reality"),
            Some("NL-Reality"),
            |_| false,
        ),
        TunnelChannelStatus::Primary
    );
    assert_eq!(
        classify_channel_status(
            FailoverPolicy::AutoFallback,
            Some("NL-Reality"),
            Some("FI-XHTTP"),
            |n| n == "FI-XHTTP",
        ),
        TunnelChannelStatus::BackupStable
    );
}
