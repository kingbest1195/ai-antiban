use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use ring::digest::{Context, SHA1_FOR_LEGACY_USE_ONLY};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::cdp_tz::{DEVTOOLS_ACTIVE_PORT_FILE, spawn_cdp_tz_sync_with_fallback};
use super::win_tz_sandbox::{
    WinTzPlatform, apply_sandbox_windows_tz_with, guard_file_path, read_tz_guard_state,
    recover_sandbox_tz_on_start_with, register_sandbox_pid_for_tz_guard,
    release_sandbox_windows_tz_with,
};

struct MockWinTzPlatform {
    current_tz: Mutex<Option<String>>,
    fail_next_set: Mutex<Option<String>>,
    set_history: Mutex<Vec<String>>,
}

impl MockWinTzPlatform {
    fn new(initial: &str) -> Self {
        Self {
            current_tz: Mutex::new(Some(initial.to_string())),
            fail_next_set: Mutex::new(None),
            set_history: Mutex::new(Vec::new()),
        }
    }
}

impl WinTzPlatform for MockWinTzPlatform {
    fn current_windows_tz_id(&self) -> Result<Option<String>, String> {
        Ok(self.current_tz.lock().unwrap().clone())
    }

    fn set_windows_tz_id(&self, win_tz_id: &str) -> Result<(), String> {
        if let Some(err) = self.fail_next_set.lock().unwrap().take() {
            return Err(err);
        }
        *self.current_tz.lock().unwrap() = Some(win_tz_id.to_string());
        self.set_history.lock().unwrap().push(win_tz_id.to_string());
        Ok(())
    }
}

#[test]
fn native_win_tz_sandbox_lifecycle_refcount_rollback_and_crash_recovery() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let platform = MockWinTzPlatform::new("Russian Standard Time");

    // 1. Failure during SetDynamicTimeZoneInformation rolls back guard file cleanly
    *platform.fail_next_set.lock().unwrap() =
        Some("ACCESS_DENIED: SeTimeZonePrivilege not assigned".to_string());
    let err =
        apply_sandbox_windows_tz_with(&platform, dir, "prof-1", "America/New_York").unwrap_err();
    assert!(err.contains("ACCESS_DENIED"));
    assert!(!guard_file_path(dir).exists());
    assert_eq!(
        platform.current_windows_tz_id().unwrap().as_deref(),
        Some("Russian Standard Time")
    );

    // 2. Apply for prof-1 + prof-2 (refcounted), release prof-1 -> keeps Eastern Standard Time,
    //    release prof-2 -> restores Russian Standard Time and removes guard file.
    assert!(apply_sandbox_windows_tz_with(&platform, dir, "prof-1", "America/New_York").unwrap());
    register_sandbox_pid_for_tz_guard(dir, "prof-1", 1111);
    assert_eq!(
        platform.current_windows_tz_id().unwrap().as_deref(),
        Some("Eastern Standard Time")
    );
    assert!(apply_sandbox_windows_tz_with(&platform, dir, "prof-2", "America/New_York").unwrap());
    register_sandbox_pid_for_tz_guard(dir, "prof-2", 2222);

    assert!(!release_sandbox_windows_tz_with(&platform, dir, "prof-1").unwrap());
    assert_eq!(
        platform.current_windows_tz_id().unwrap().as_deref(),
        Some("Eastern Standard Time")
    );
    assert!(guard_file_path(dir).exists());

    assert!(release_sandbox_windows_tz_with(&platform, dir, "prof-2").unwrap());
    assert_eq!(
        platform.current_windows_tz_id().unwrap().as_deref(),
        Some("Russian Standard Time")
    );
    assert!(!guard_file_path(dir).exists());

    // 3. Crash recovery: guard file left behind with dead PID restores original TZ on startup
    assert!(apply_sandbox_windows_tz_with(&platform, dir, "prof-crash", "Europe/Berlin").unwrap());
    register_sandbox_pid_for_tz_guard(dir, "prof-crash", 999_991);
    assert_eq!(
        platform.current_windows_tz_id().unwrap().as_deref(),
        Some("W. Europe Standard Time")
    );
    // Alive PID -> keeps guard intact
    assert!(!recover_sandbox_tz_on_start_with(&platform, dir, |pid| pid == 999_991).unwrap());
    assert!(read_tz_guard_state(dir).unwrap().is_some());
    // Dead PID -> restores Russian Standard Time and removes guard file
    assert!(recover_sandbox_tz_on_start_with(&platform, dir, |_| false).unwrap());
    assert_eq!(
        platform.current_windows_tz_id().unwrap().as_deref(),
        Some("Russian Standard Time")
    );
    assert!(!guard_file_path(dir).exists());
}

fn encode_ws_text(payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x81];
    if payload.len() < 126 {
        out.push(payload.len() as u8);
    } else {
        out.push(126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(payload);
    out
}

async fn read_ws_frame(s: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 2];
    s.read_exact(&mut hdr).await.ok()?;
    let len = match hdr[1] & 0x7f {
        126 => {
            let mut b = [0u8; 2];
            s.read_exact(&mut b).await.ok()?;
            u16::from_be_bytes(b) as usize
        }
        n => n as usize,
    };
    let (mut mask, mut payload) = ([0u8; 4], vec![0u8; len]);
    s.read_exact(&mut mask).await.ok()?;
    s.read_exact(&mut payload).await.ok()?;
    for (i, b) in payload.iter_mut().enumerate() {
        *b ^= mask[i & 3];
    }
    Some((hdr[0] & 0x0f, payload))
}

async fn accept_ws(listener: &TcpListener) -> Option<TcpStream> {
    let (mut s, _) = listener.accept().await.ok()?;
    let (mut req, mut tmp) = (Vec::new(), [0u8; 1024]);
    while !req.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = s.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        req.extend_from_slice(&tmp[..n]);
    }
    let key = String::from_utf8_lossy(&req).lines().find_map(|l| {
        l.split_once(':')
            .filter(|(k, _)| k.trim().eq_ignore_ascii_case("sec-websocket-key"))
            .map(|(_, v)| v.trim().to_string())
    })?;
    let mut ctx = Context::new(&SHA1_FOR_LEGACY_USE_ONLY);
    ctx.update(key.as_bytes());
    ctx.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let accept = STANDARD.encode(ctx.finish().as_ref());
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    s.write_all(resp.as_bytes()).await.ok()?;
    Some(s)
}

#[tokio::test]
async fn cdp_tz_skips_turnstile_oopif_and_auto_reconnects_after_ws_eof() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let cmds = Arc::new(tokio::sync::Mutex::new(Vec::<(usize, Value)>::new()));
    let cmds_c = Arc::clone(&cmds);

    tokio::spawn(async move {
        // Connection 1: attach page-1 + Cloudflare Turnstile iframe, then drop TCP (WS EOF)!
        if let Some(mut s1) = accept_ws(&listener).await {
            while let Some((op, payload)) = read_ws_frame(&mut s1).await {
                if op != 0x1 {
                    continue;
                }
                let msg: Value = serde_json::from_slice(&payload).unwrap();
                let method = msg["method"].as_str().unwrap_or("");
                let id = msg["id"].as_u64().unwrap_or(0);
                let sid = msg["sessionId"].as_str();
                cmds_c.lock().await.push((1, msg.clone()));
                let send_v = |v: Value| encode_ws_text(v.to_string().as_bytes());
                match (method, sid) {
                    ("Target.setAutoAttach", None) => {
                        let _ = s1.write_all(&send_v(json!({"id": id, "result": {}}))).await;
                        let _ = s1.write_all(&send_v(json!({
                            "method": "Target.attachedToTarget",
                            "params": {
                                "sessionId": "sess-page-1",
                                "targetInfo": {"targetId": "tgt-page-1", "type": "page", "url": "https://claude.ai"},
                                "waitingForDebugger": true
                            }
                        }))).await;
                    }
                    ("Target.setAutoAttach", Some("sess-page-1")) => {
                        let _ = s1.write_all(&send_v(json!({"id": id, "result": {}}))).await;
                        let _ = s1.write_all(&send_v(json!({
                            "method": "Target.attachedToTarget",
                            "sessionId": "sess-page-1",
                            "params": {
                                "sessionId": "sess-cf-turnstile",
                                "targetInfo": {"targetId": "tgt-cf", "type": "iframe", "url": "https://challenges.cloudflare.com/turnstile/v0"},
                                "waitingForDebugger": true
                            }
                        }))).await;
                    }
                    ("Target.getTargets", None) => {
                        let _ = s1.write_all(&send_v(json!({
                            "id": id,
                            "result": {"targetInfos": [
                                {"targetId": "tgt-cf-2", "type": "iframe", "url": "https://challenges.cloudflare.com/cdn-cgi/challenge-platform", "attached": false}
                            ]}
                        }))).await;
                    }
                    ("Target.detachFromTarget", None) => {
                        let _ = s1.write_all(&send_v(json!({"id": id, "result": {}}))).await;
                        // Drop socket cleanly (WS EOF) right after Turnstile was resumed & detached!
                        drop(s1);
                        break;
                    }
                    _ => {
                        let _ = s1.write_all(&send_v(json!({"id": id, "result": {}}))).await;
                    }
                }
            }
        }

        // Connection 2: after WS EOF, client must auto-reconnect and apply TZ to new page-2!
        if let Some(mut s2) = accept_ws(&listener).await {
            while let Some((op, payload)) = read_ws_frame(&mut s2).await {
                if op == 0x8 {
                    let _ = s2.write_all(&[0x88, 0x00]).await;
                    break;
                }
                if op != 0x1 {
                    continue;
                }
                let msg: Value = serde_json::from_slice(&payload).unwrap();
                let method = msg["method"].as_str().unwrap_or("");
                let id = msg["id"].as_u64().unwrap_or(0);
                let sid = msg["sessionId"].as_str();
                cmds_c.lock().await.push((2, msg.clone()));
                let send_v = |v: Value| encode_ws_text(v.to_string().as_bytes());
                match (method, sid) {
                    ("Target.getTargets", None) => {
                        let _ = s2.write_all(&send_v(json!({
                            "id": id,
                            "result": {"targetInfos": [
                                {"targetId": "tgt-page-2", "type": "page", "url": "https://claude.ai/chat", "attached": false}
                            ]}
                        }))).await;
                    }
                    ("Target.attachToTarget", None) => {
                        let _ = s2
                            .write_all(&send_v(
                                json!({"id": id, "result": {"sessionId": "sess-page-2"}}),
                            ))
                            .await;
                    }
                    _ => {
                        let _ = s2.write_all(&send_v(json!({"id": id, "result": {}}))).await;
                    }
                }
            }
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(
        tmp.path().join(DEVTOOLS_ACTIVE_PORT_FILE),
        format!("{port}\n/devtools/browser/mock\n"),
    )
    .unwrap();
    let handle = spawn_cdp_tz_sync_with_fallback(
        tmp.path().to_path_buf(),
        "Europe/Berlin".into(),
        Some("https://claude.ai".into()),
        None,
    )
    .unwrap();

    tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            let g = cmds.lock().await;
            let got_reconnected_tz = g.iter().any(|(conn, m)| {
                *conn == 2
                    && m["method"].as_str() == Some("Emulation.setTimezoneOverride")
                    && m["sessionId"].as_str() == Some("sess-page-2")
            });
            if got_reconnected_tz {
                break;
            }
            drop(g);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("CDP client must reconnect on WS EOF and apply TZ to new targets");

    let recorded = cmds.lock().await.clone();
    // Turnstile iframe MUST NOT get Emulation.setTimezoneOverride, Target.setAutoAttach, or Target.attachToTarget
    assert!(!recorded.iter().any(|(_, m)| {
        m["sessionId"].as_str() == Some("sess-cf-turnstile")
            && matches!(
                m["method"].as_str(),
                Some("Emulation.setTimezoneOverride" | "Target.setAutoAttach")
            )
    }));
    assert!(!recorded.iter().any(|(_, m)| {
        m["method"].as_str() == Some("Target.attachToTarget")
            && m["params"]["targetId"].as_str() == Some("tgt-cf-2")
    }));
    // Turnstile iframe WAS resumed so it doesn't freeze, and then detached
    assert!(recorded.iter().any(|(_, m)| {
        m["sessionId"].as_str() == Some("sess-cf-turnstile")
            && m["method"].as_str() == Some("Runtime.runIfWaitingForDebugger")
    }));
    assert!(recorded.iter().any(|(_, m)| {
        m["method"].as_str() == Some("Target.detachFromTarget")
            && m["params"]["sessionId"].as_str() == Some("sess-cf-turnstile")
    }));
    // Page.navigate fired ONLY on connection 1, NOT re-fired on reconnect connection 2
    assert_eq!(
        recorded
            .iter()
            .filter(|(c, m)| *c == 1 && m["method"].as_str() == Some("Page.navigate"))
            .count(),
        1
    );
    assert_eq!(
        recorded
            .iter()
            .filter(|(c, m)| *c == 2 && m["method"].as_str() == Some("Page.navigate"))
            .count(),
        0
    );

    handle.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(2), handle.join()).await;
}
