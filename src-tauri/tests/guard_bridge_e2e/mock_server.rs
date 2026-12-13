use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

use zastava_lib::guard_bridge::{ALLOWED_EVENT_PAYLOAD_KEYS, ALLOWED_EVENT_TYPES};

#[derive(Debug, Clone)]
pub struct RecordedReq {
    pub method_path: String,
    pub auth: Option<String>,
    pub body: serde_json::Value,
    pub status_code: u16,
}

pub struct MockGuardServer {
    pub base_url: String,
    pub total_hits: Arc<AtomicUsize>,
    pub requests: Arc<Mutex<Vec<RecordedReq>>>,
    pub poll_queue: Arc<Mutex<Vec<serde_json::Value>>>,
    pub fail_event_attempts: Arc<AtomicUsize>,
}

pub fn has_forbidden_markers(s: &str) -> bool {
    let low = s.to_ascii_lowercase();
    [
        "://",
        "http:",
        "https:",
        "prompt",
        "system_prompt",
        "/users/",
        "/home/",
        "c:\\",
        "\\",
    ]
    .iter()
    .any(|m| low.contains(m))
}

pub fn validate_short_text(s: &str, max_chars: usize, allow_newlines: bool) -> bool {
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed.chars().count() > max_chars {
        return false;
    }
    if trimmed
        .chars()
        .any(|c| c == '\x7f' || ((c as u32) < 32 && !(allow_newlines && c == '\n')))
    {
        return false;
    }
    !has_forbidden_markers(trimmed)
}

fn validate_flat_dict(
    v: &serde_json::Value,
    allowed_keys: &[&str],
    max_keys: usize,
    allow_newlines_keys: &[&str],
    max_len_1024_keys: &[&str],
    max_len_256_keys: &[&str],
) -> bool {
    let Some(obj) = v.as_object() else {
        return false;
    };
    if obj.len() > max_keys {
        return false;
    }
    obj.iter().all(|(k, val)| {
        allowed_keys.contains(&k.as_str())
            && match val {
                serde_json::Value::Null
                | serde_json::Value::Bool(_)
                | serde_json::Value::Number(_) => true,
                serde_json::Value::String(s) => {
                    if s.trim().is_empty() {
                        return true;
                    }
                    let max_len = if max_len_1024_keys.contains(&k.as_str()) {
                        1024
                    } else if max_len_256_keys.contains(&k.as_str()) {
                        256
                    } else {
                        128
                    };
                    validate_short_text(s, max_len, allow_newlines_keys.contains(&k.as_str()))
                }
                _ => false,
            }
    })
}

fn validate_pair_body(v: &serde_json::Value) -> bool {
    let Some(obj) = v.as_object() else {
        return false;
    };
    if !obj.keys().all(|k| {
        matches!(
            k.as_str(),
            "pairing_code" | "device_label" | "device_fingerprint_hash"
        )
    }) {
        return false;
    }
    let fp_ok = obj
        .get("device_fingerprint_hash")
        .filter(|x| !x.is_null())
        .is_none_or(|x| {
            x.as_str().is_some_and(|s| {
                !s.is_empty()
                    && s.len() <= 128
                    && s.chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-'))
            })
        });
    obj.get("pairing_code")
        .and_then(|x| x.as_str())
        .is_some_and(|s| !s.is_empty() && s.len() <= 16)
        && obj.get("device_label").is_none_or(|x| {
            x.as_str()
                .is_some_and(|s| !s.is_empty() && s.chars().count() <= 128)
        })
        && fp_ok
}

fn validate_heartbeat_body(v: &serde_json::Value) -> bool {
    const KEYS: &[&str] = &[
        "active_route_id",
        "active_route_label",
        "route_kind",
        "provider_routes_summary",
        "quarantine_profiles_count",
        "killswitch_active",
        "protection_score",
        "zero_leak_streak_days",
        "uptime_seconds",
        "app_version",
        "os_name",
        "tunnel_healthy",
        "latency_ms",
    ];
    let Some(obj) = v.as_object() else {
        return false;
    };
    if !obj.keys().all(|k| KEYS.contains(&k.as_str())) {
        return false;
    }
    if let Some(id) = obj.get("active_route_id").filter(|x| !x.is_null()) {
        let Some(s) = id.as_str() else { return false };
        if s.is_empty()
            || s.len() > 64
            || !s
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            return false;
        }
    }
    if let Some(lbl) = obj.get("active_route_label").filter(|x| !x.is_null())
        && !lbl
            .as_str()
            .is_some_and(|s| validate_short_text(s, 128, false))
    {
        return false;
    }
    if let Some(rk) = obj.get("route_kind").filter(|x| !x.is_null())
        && !rk.as_str().is_some_and(|s| {
            matches!(
                s,
                "system_vpn" | "zastava_route" | "direct" | "proxy" | "vpn" | "unknown"
            )
        })
    {
        return false;
    }
    if let Some(prs) = obj.get("provider_routes_summary").filter(|x| !x.is_null())
        && !prs
            .as_str()
            .is_some_and(|s| validate_short_text(s, 256, false))
    {
        return false;
    }
    if !obj.get("killswitch_active").is_some_and(|x| x.is_boolean()) {
        return false;
    }
    if let Some(os) = obj.get("os_name").filter(|x| !x.is_null())
        && !os
            .as_str()
            .is_some_and(|s| matches!(s, "macOS" | "Windows" | "Linux" | "unknown"))
    {
        return false;
    }
    obj.get("quarantine_profiles_count")
        .filter(|x| !x.is_null())
        .is_none_or(|x| x.as_u64().is_some_and(|n| n <= 1000))
        && obj
            .get("protection_score")
            .filter(|x| !x.is_null())
            .is_none_or(|x| x.as_u64().is_some_and(|n| n <= 100))
        && obj
            .get("zero_leak_streak_days")
            .filter(|x| !x.is_null())
            .is_none_or(|x| x.as_u64().is_some_and(|n| n <= 36_500))
        && obj
            .get("uptime_seconds")
            .filter(|x| !x.is_null())
            .is_none_or(|x| x.as_u64().is_some_and(|n| n <= 315_360_000))
        && obj
            .get("latency_ms")
            .filter(|x| !x.is_null())
            .is_none_or(|x| x.as_u64().is_some_and(|n| n <= 60_000))
}

fn validate_event_body(v: &serde_json::Value) -> bool {
    let Some(obj) = v.as_object() else {
        return false;
    };
    if !obj
        .keys()
        .all(|k| matches!(k.as_str(), "event_type" | "payload" | "details"))
    {
        return false;
    }
    if !obj
        .get("event_type")
        .and_then(|x| x.as_str())
        .is_some_and(|t| ALLOWED_EVENT_TYPES.contains(&t))
    {
        return false;
    }
    obj.get("payload")
        .filter(|x| !x.is_null())
        .is_none_or(|p| validate_flat_dict(p, ALLOWED_EVENT_PAYLOAD_KEYS, 12, &[], &[], &[]))
        && obj
            .get("details")
            .filter(|x| !x.is_null())
            .is_none_or(|d| validate_flat_dict(d, ALLOWED_EVENT_PAYLOAD_KEYS, 12, &[], &[], &[]))
}

fn validate_ack_body(v: &serde_json::Value) -> bool {
    const ALLOWED_RESULT_KEYS: &[&str] = &[
        "route_id",
        "route_label",
        "route_kind",
        "killswitch_active",
        "score",
        "zero_leak_streak_days",
        "uptime_minutes",
        "provider_routes_summary",
        "gateway_feed_lines",
        "backup_path_label",
        "teleport_summary",
        "preflight_verdict",
        "restarted_app",
    ];
    let Some(obj) = v.as_object() else {
        return false;
    };
    if !obj
        .keys()
        .all(|k| matches!(k.as_str(), "command_id" | "ok" | "status_text" | "result"))
    {
        return false;
    }
    if obj
        .get("command_id")
        .is_none_or(|x| x.as_u64().is_none_or(|n| n < 1))
    {
        return false;
    }
    if !obj.get("ok").is_some_and(|x| x.is_boolean()) {
        return false;
    }
    if let Some(st) = obj.get("status_text").filter(|x| !x.is_null())
        && !st
            .as_str()
            .is_some_and(|s| validate_short_text(s, 256, false))
    {
        return false;
    }
    obj.get("result").filter(|x| !x.is_null()).is_none_or(|r| {
        validate_flat_dict(
            r,
            ALLOWED_RESULT_KEYS,
            16,
            &["gateway_feed_lines", "teleport_summary"],
            &["gateway_feed_lines", "teleport_summary"],
            &["provider_routes_summary"],
        )
    })
}

fn validate_quarantine_body(v: &serde_json::Value) -> bool {
    let Some(obj) = v.as_object() else {
        return false;
    };
    if !obj
        .keys()
        .all(|k| matches!(k.as_str(), "action" | "profile_label" | "started_at"))
    {
        return false;
    }
    obj.get("action")
        .and_then(|x| x.as_str())
        .is_some_and(|s| matches!(s, "start" | "stop"))
        && obj
            .get("profile_label")
            .and_then(|x| x.as_str())
            .is_some_and(|s| validate_short_text(s, 64, false))
        && obj
            .get("started_at")
            .filter(|x| !x.is_null())
            .is_none_or(|x| x.as_str().is_some_and(|s| s.contains('T')))
}

async fn read_http_request(
    sock: &mut tokio::net::TcpStream,
) -> Option<(String, Option<String>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    let header_end;
    loop {
        let n = sock.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if buf.len() > 64 * 1024 {
            return None;
        }
    }
    let head = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = head.lines();
    let first_line = lines.next()?.trim().to_string();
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
    while buf.len() < header_end + content_len {
        let n = sock.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = buf[header_end..(header_end + content_len).min(buf.len())].to_vec();
    Some((first_line, auth, body))
}

pub async fn spawn_mock_guard_server() -> MockGuardServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let total_hits = Arc::new(AtomicUsize::new(0));
    let requests = Arc::new(Mutex::new(Vec::new()));
    let poll_queue = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
    let fail_event_attempts = Arc::new(AtomicUsize::new(0));

    let (hits_bg, reqs_bg, queue_bg, fail_ev_bg) = (
        Arc::clone(&total_hits),
        Arc::clone(&requests),
        Arc::clone(&poll_queue),
        Arc::clone(&fail_event_attempts),
    );
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let (hits, reqs, queue, fail_ev) = (
                Arc::clone(&hits_bg),
                Arc::clone(&reqs_bg),
                Arc::clone(&queue_bg),
                Arc::clone(&fail_ev_bg),
            );
            tokio::spawn(async move {
                let Some((first_line, auth, raw_body)) = read_http_request(&mut sock).await else {
                    return;
                };
                hits.fetch_add(1, Ordering::SeqCst);
                let method_path = first_line
                    .split_whitespace()
                    .take(2)
                    .collect::<Vec<_>>()
                    .join(" ");
                let parsed_body = serde_json::from_slice::<serde_json::Value>(&raw_body)
                    .unwrap_or(serde_json::Value::Null);

                let (status_code, status_line, resp_body) = if method_path == "POST /guard/pair" {
                    if !validate_pair_body(&parsed_body) {
                        (
                            422,
                            "422 Unprocessable Entity",
                            r#"{"detail":"invalid pair"}"#.to_string(),
                        )
                    } else {
                        (200, "200 OK", serde_json::json!({"device_token": "tok-e2e-999", "binding_id": 7, "device_label": "MacBook Pro"}).to_string())
                    }
                } else if method_path == "GET /guard/poll" {
                    let next = {
                        let mut q = queue.lock().await;
                        if q.is_empty() {
                            None
                        } else {
                            Some(q.remove(0))
                        }
                    };
                    match next {
                        Some(cmd) => (
                            200,
                            "200 OK",
                            serde_json::json!({"command": cmd}).to_string(),
                        ),
                        None => {
                            tokio::time::sleep(Duration::from_millis(80)).await;
                            (200, "200 OK", r#"{"command":null}"#.to_string())
                        }
                    }
                } else if method_path == "POST /guard/event" {
                    if !validate_event_body(&parsed_body) {
                        (
                            422,
                            "422 Unprocessable Entity",
                            r#"{"detail":"invalid GuardEventRequest"}"#.to_string(),
                        )
                    } else {
                        let should_fail = {
                            let mut cur = fail_ev.load(Ordering::SeqCst);
                            loop {
                                if cur == 0 {
                                    break false;
                                }
                                match fail_ev.compare_exchange(
                                    cur,
                                    cur - 1,
                                    Ordering::SeqCst,
                                    Ordering::SeqCst,
                                ) {
                                    Ok(_) => break true,
                                    Err(next) => cur = next,
                                }
                            }
                        };
                        if should_fail {
                            (
                                503,
                                "503 Service Unavailable",
                                r#"{"ok":false}"#.to_string(),
                            )
                        } else {
                            (
                                200,
                                "200 OK",
                                r#"{"ok":true,"event_id":1,"debounced":false,"notified":true}"#
                                    .to_string(),
                            )
                        }
                    }
                } else if method_path == "POST /guard/heartbeat" {
                    if !validate_heartbeat_body(&parsed_body) {
                        (
                            422,
                            "422 Unprocessable Entity",
                            r#"{"detail":"invalid GuardHeartbeatPayload"}"#.to_string(),
                        )
                    } else {
                        (
                            200,
                            "200 OK",
                            r#"{"ok":true,"binding_id":7,"last_heartbeat_at":null}"#.to_string(),
                        )
                    }
                } else if method_path == "POST /guard/ack" {
                    if !validate_ack_body(&parsed_body) {
                        (
                            422,
                            "422 Unprocessable Entity",
                            r#"{"detail":"invalid GuardAckRequest"}"#.to_string(),
                        )
                    } else {
                        (
                            200,
                            "200 OK",
                            r#"{"ok":true,"command_id":1,"status":"acked","card_updated":true}"#
                                .to_string(),
                        )
                    }
                } else if method_path == "POST /guard/quarantine" {
                    if !validate_quarantine_body(&parsed_body) {
                        (
                            422,
                            "422 Unprocessable Entity",
                            r#"{"detail":"invalid GuardQuarantineRequest"}"#.to_string(),
                        )
                    } else {
                        (200, "200 OK", r#"{"ok":true,"active":true}"#.to_string())
                    }
                } else {
                    (
                        404,
                        "404 Not Found",
                        r#"{"detail":"not found"}"#.to_string(),
                    )
                };

                reqs.lock().await.push(RecordedReq {
                    method_path,
                    auth,
                    body: parsed_body,
                    status_code,
                });
                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    MockGuardServer {
        base_url: format!("http://127.0.0.1:{port}"),
        total_hits,
        requests,
        poll_queue,
        fail_event_attempts,
    }
}
