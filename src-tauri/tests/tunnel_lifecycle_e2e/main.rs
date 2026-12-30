//! End-to-end lifecycle tests for F2, F3, F4 (`TunnelBackend`, `MihomoSidecarManager`,
//! `ClashApiClient`, SHA-256 integrity guard, Pro auto-failover, Layer 3 commands, and
//! static `Zero-LOLBin` / GPLv3 boundary checks).

use std::collections::HashSet;

mod fail_closed_escape;
mod failover_and_static_checks;
mod security_fixes;
mod wave2a_lifecycle_proxy;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use zastava_lib::commands::tunnel::{
    TunnelRuntime, import_tunnel_profile_core, reset_ai_tunnel_connections_core,
    set_tunnel_mode_core,
};
use zastava_lib::routing::{Entry, EntryProto, Route};
use zastava_lib::state::{AppState, CoreTunnelMode};
use zastava_lib::tunnel::fakes::FakeTunnelBackend;
use zastava_lib::tunnel::{
    ClashApiClient, ParsedProxyNode, ProxyProtocol, RealityOptions, SecurityKind, TransportKind,
    TunnelBackend, TunnelConfig, XhttpOptions, default_ai_reset_hosts,
};

#[derive(Debug, Clone)]
struct RecordedHttpRequest {
    method: String,
    target: String,
    auth: Option<String>,
    body: String,
}

struct MockClashServer {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<RecordedHttpRequest>>>,
    deleted_ids: Arc<Mutex<Vec<String>>>,
}

impl MockClashServer {
    async fn start(expected_secret: &str, connections_json: Value, group_json: Value) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let deleted_ids = Arc::new(Mutex::new(Vec::new()));

        let req_log = Arc::clone(&requests);
        let del_log = Arc::clone(&deleted_ids);
        let secret = expected_secret.to_string();

        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let req_log = Arc::clone(&req_log);
                let del_log = Arc::clone(&del_log);
                let secret = secret.clone();
                let conns_body = connections_json.to_string();
                let group_body = group_json.to_string();

                tokio::spawn(async move {
                    let mut buf = vec![0u8; 64 * 1024];
                    let mut filled = 0usize;
                    let mut header_end = None;
                    while filled < buf.len() {
                        let n = match stream.read(&mut buf[filled..]).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => n,
                        };
                        filled += n;
                        if let Some(pos) = find_subslice(&buf[..filled], b"\r\n\r\n") {
                            header_end = Some(pos + 4);
                            break;
                        }
                    }
                    let Some(h_end) = header_end else {
                        return;
                    };
                    let header_text = String::from_utf8_lossy(&buf[..h_end]).to_string();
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
                        let resp = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n";
                        let _ = stream.write_all(resp.as_bytes()).await;
                        return;
                    }

                    req_log.lock().unwrap().push(RecordedHttpRequest {
                        method: method.clone(),
                        target: target.clone(),
                        auth,
                        body,
                    });

                    let (status, resp_body) = match (method.as_str(), target.as_str()) {
                        ("PUT", "/configs?force=true") => ("204 No Content", String::new()),
                        ("GET", "/connections") => ("200 OK", conns_body),
                        ("DELETE", p) if p.starts_with("/connections/") => {
                            let id = p.trim_start_matches("/connections/").to_string();
                            del_log.lock().unwrap().push(id);
                            ("204 No Content", String::new())
                        }
                        ("GET", p) if p.starts_with("/proxies/") => ("200 OK", group_body),
                        ("PUT", p) if p.starts_with("/proxies/") => {
                            ("204 No Content", String::new())
                        }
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
            requests,
            deleted_ids,
        }
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn make_route(name: &str, host: &str, exit_ip: &str) -> Route {
    Route {
        id: format!("r-{name}"),
        label: name.to_string(),
        country: Some("NL".to_string()),
        exit_ip: Some(exit_ip.to_string()),
        expires_at: None,
        tier: None,
        quota_gb: None,
        issued_at: None,
        sub_url: None,
        grace_extended: false,
        entries: vec![Entry {
            proto: EntryProto::Https,
            host: host.to_string(),
            port: 443,
            username: None,
            password: None,
            sni: None,
        }],
        raw_key: "raw-secret".to_string(),
        enabled: true,
        added_at: 1,
    }
}

fn sample_reality_node(name: &str, exit_ip: Option<&str>) -> ParsedProxyNode {
    let mut node = ParsedProxyNode::new(name, ProxyProtocol::Vless, "185.10.10.1", 443);
    node.uuid = Some("11111111-2222-3333-4444-555555555555".to_string());
    node.flow = Some("xtls-rprx-vision".to_string());
    node.transport = TransportKind::Tcp;
    node.security = SecurityKind::Reality;
    node.sni = Some("www.microsoft.com".to_string());
    node.reality = Some(RealityOptions {
        public_key: "PUBKEY_SECRET".to_string(),
        short_id: Some("ab12".to_string()),
        spider_x: None,
        fingerprint: Some("chrome".to_string()),
    });
    if let Some(ip) = exit_ip {
        node.zastava_route = Some(make_route(name, "185.10.10.1", ip));
    }
    node
}

fn sample_fragment_node(name: &str) -> ParsedProxyNode {
    let mut node = sample_reality_node(name, None);
    node.fragment = Some("10-20,10-30,tlshello".to_string());
    node
}

fn sample_xhttp_node(name: &str, exit_ip: Option<&str>) -> ParsedProxyNode {
    let mut node = ParsedProxyNode::new(name, ProxyProtocol::Vless, "cdn.example.com", 443);
    node.uuid = Some("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".to_string());
    node.transport = TransportKind::Xhttp;
    node.security = SecurityKind::Tls;
    node.sni = Some("cdn.example.com".to_string());
    node.xhttp = Some(XhttpOptions {
        mode: Some("stream-one".to_string()),
        path: Some("/xhttp".to_string()),
        host: Some("cdn.example.com".to_string()),
        extra: None,
    });
    if let Some(ip) = exit_ip {
        node.zastava_route = Some(make_route(name, "cdn.example.com", ip));
    }
    node
}

#[tokio::test]
async fn e2e_mode_switch_triggers_put_configs_force_without_stop() {
    let _lock = wave2a_lifecycle_proxy::MIXED_PORT_GLOBAL_TEST_LOCK
        .lock()
        .await;
    let _guard = wave2a_lifecycle_proxy::MixedPortGuard;
    let secret = "session-secret-xyz";
    let server = MockClashServer::start(secret, json!({"connections": []}), json!({})).await;
    let client = ClashApiClient::from_loopback_port(server.addr.port(), secret).unwrap();

    let fake_backend = Arc::new(FakeTunnelBackend::new().with_clash_api(client));
    let runtime = TunnelRuntime::with_backend(fake_backend.clone());
    let state = AppState::new_in_memory();

    let imported = import_tunnel_profile_core(
        "vless://11111111-2222-3333-4444-555555555555@185.10.10.1:443?type=tcp&security=reality&pbk=PUBKEY_SECRET#NL-Primary".to_string(),
        &state,
        &runtime,
    )
    .await
    .unwrap();
    assert_eq!(imported.node_count, 1);
    assert_eq!(imported.protocols_summary, "VLESS");
    assert!(!imported.protocols_summary.contains("PUBKEY_SECRET"));
    assert!(!imported.protocols_summary.contains("11111111"));

    let cfg = TunnelConfig {
        controller_port: server.addr.port(),
        controller_secret: secret.to_string(),
        nodes: vec![sample_reality_node("NL-Primary", None)],
        ..TunnelConfig::default()
    };
    fake_backend.start(&cfg).await.unwrap();

    let dto1 = set_tunnel_mode_core(CoreTunnelMode::FullVpnExceptRu, &state, None, &runtime)
        .await
        .unwrap();
    assert_eq!(dto1.tunnel_mode, CoreTunnelMode::FullVpnExceptRu);
    assert_eq!(dto1.state, "running");

    let dto2 = set_tunnel_mode_core(CoreTunnelMode::SmartAiTunnel, &state, None, &runtime)
        .await
        .unwrap();
    assert_eq!(dto2.tunnel_mode, CoreTunnelMode::SmartAiTunnel);

    let log = fake_backend.call_log().await;
    assert_eq!(log.stop_calls, 0, "mode hot-swap must NOT call stop()");
    assert_eq!(
        log.reload_modes,
        vec![
            CoreTunnelMode::FullVpnExceptRu,
            CoreTunnelMode::SmartAiTunnel
        ]
    );

    let reqs = server.requests.lock().unwrap().clone();
    assert_eq!(reqs.len(), 2);
    assert_eq!(reqs[0].method, "PUT");
    assert_eq!(reqs[0].target, "/configs?force=true");
    assert_eq!(reqs[0].auth.as_deref(), Some("Bearer session-secret-xyz"));
    let outer0: Value = serde_json::from_str(&reqs[0].body).unwrap();
    let inner0 = outer0["payload"]
        .as_str()
        .expect("PUT /configs?force=true must wrap payload string");
    let body0: Value = serde_json::from_str(inner0).unwrap();
    assert!(
        body0["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "MATCH,ZASTAVA_PROXY")
    );
    let outer1: Value = serde_json::from_str(&reqs[1].body).unwrap();
    let inner1 = outer1["payload"]
        .as_str()
        .expect("PUT /configs?force=true must wrap payload string");
    let body1: Value = serde_json::from_str(inner1).unwrap();
    assert!(
        body1["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "MATCH,DIRECT")
    );
}

#[tokio::test]
async fn e2e_account_switch_resets_only_ai_hosts_via_clash_api() {
    let secret = "reset-secret-123";
    let conns = json!({
        "connections": [
            { "id": "c-openai", "metadata": { "host": "api.openai.com", "destinationIP": "1.1.1.1" } },
            { "id": "c-chatgpt", "metadata": { "host": "chatgpt.com", "destinationIP": "1.1.1.2" } },
            { "id": "c-anthropic", "metadata": { "host": "api.anthropic.com", "destinationIP": "1.1.1.3" } },
            { "id": "c-claude", "metadata": { "host": "claude.ai", "destinationIP": "1.1.1.4" } },
            { "id": "c-gemini", "metadata": { "host": "generativelanguage.googleapis.com", "destinationIP": "1.1.1.5" } },
            { "id": "c-bank", "metadata": { "host": "online.sberbank.ru", "destinationIP": "2.2.2.2" } },
            { "id": "c-unrelated", "metadata": { "host": "example.com", "destinationIP": "93.184.216.34" } }
        ]
    });
    let server = MockClashServer::start(secret, conns, json!({})).await;
    let client = ClashApiClient::from_loopback_port(server.addr.port(), secret).unwrap();

    let fake_backend = Arc::new(FakeTunnelBackend::new().with_clash_api(client));
    let runtime = TunnelRuntime::with_backend(fake_backend.clone());
    fake_backend
        .start(&TunnelConfig {
            nodes: vec![sample_reality_node("NL-1", None)],
            controller_port: server.addr.port(),
            controller_secret: secret.to_string(),
            ..TunnelConfig::default()
        })
        .await
        .unwrap();

    let closed = reset_ai_tunnel_connections_core(&runtime).await.unwrap();
    assert_eq!(closed, 5);

    let deleted: HashSet<String> = server.deleted_ids.lock().unwrap().iter().cloned().collect();
    let expected: HashSet<String> = [
        "c-openai",
        "c-chatgpt",
        "c-anthropic",
        "c-claude",
        "c-gemini",
    ]
    .into_iter()
    .map(ToString::to_string)
    .collect();
    assert_eq!(deleted, expected);
    assert!(!deleted.contains("c-bank"));
    assert!(!deleted.contains("c-unrelated"));
    assert!(
        default_ai_reset_hosts()
            .iter()
            .any(|h| h == "generativelanguage.googleapis.com")
    );
}
