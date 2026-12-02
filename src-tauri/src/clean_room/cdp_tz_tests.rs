use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use ring::digest::{Context, SHA1_FOR_LEGACY_USE_ONLY};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

use super::browser_sandbox::{
    RunningSandboxProcess, SandboxProcessRegistry, build_hardened_chromium_args_with_cdp,
    write_local_state,
};
use super::cdp_tz::{DEVTOOLS_ACTIVE_PORT_FILE, spawn_cdp_tz_sync};
use super::detector::{DetectorInput, run_clean_room_audit_with};
use super::tests::{FakeDetectorEnv, sample_report};
use super::tz_guard::{evaluate_tz_guard, resolve_target_tz_for_spawn};
use crate::auditor::geo_matrix::ProviderId;
use crate::state::AppStateData;

fn encode_ws(fin: bool, op: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![if fin { 0x80 } else { 0x00 } | (op & 0x0f)];
    match payload.len() {
        n if n < 126 => out.push(n as u8),
        n if n <= u16::MAX as usize => {
            out.push(126);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            out.push(127);
            out.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    out.extend_from_slice(payload);
    out
}

async fn read_masked_ws(s: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 2];
    s.read_exact(&mut hdr).await.ok()?;
    assert_ne!(hdr[1] & 0x80, 0, "client WS frames MUST be masked");
    let len = match hdr[1] & 0x7f {
        126 => {
            let mut b = [0u8; 2];
            s.read_exact(&mut b).await.ok()?;
            u16::from_be_bytes(b) as usize
        }
        127 => {
            let mut b = [0u8; 8];
            s.read_exact(&mut b).await.ok()?;
            u64::from_be_bytes(b) as usize
        }
        n => n as usize,
    };
    let (mut mask, mut payload) = ([0u8; 4], vec![0u8; len]);
    s.read_exact(&mut mask).await.ok()?;
    s.read_exact(&mut payload).await.ok()?;
    payload
        .iter_mut()
        .enumerate()
        .for_each(|(i, b)| *b ^= mask[i & 3]);
    Some((hdr[0] & 0x0f, payload))
}

async fn spawn_mock_cdp_server() -> (u16, Arc<Mutex<Vec<Value>>>, Arc<Mutex<Vec<Vec<u8>>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (cmds, pongs) = (
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(Mutex::new(Vec::new())),
    );
    let (cmds_c, pongs_c) = (Arc::clone(&cmds), Arc::clone(&pongs));

    tokio::spawn(async move {
        let Ok((mut s, _)) = listener.accept().await else {
            return;
        };
        let (mut req, mut tmp) = (Vec::new(), [0u8; 1024]);
        while !req.windows(4).any(|w| w == b"\r\n\r\n") {
            let Ok(n) = s.read(&mut tmp).await else {
                return;
            };
            if n == 0 {
                return;
            }
            req.extend_from_slice(&tmp[..n]);
        }
        let key = String::from_utf8_lossy(&req)
            .lines()
            .find_map(|l| {
                l.split_once(':')
                    .filter(|(k, _)| k.trim().eq_ignore_ascii_case("sec-websocket-key"))
                    .map(|(_, v)| v.trim().to_string())
            })
            .unwrap();
        let mut ctx = Context::new(&SHA1_FOR_LEGACY_USE_ONLY);
        ctx.update(key.as_bytes());
        ctx.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
        let accept = STANDARD.encode(ctx.finish().as_ref());

        let mut resp = format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").into_bytes();
        resp.extend_from_slice(&encode_ws(true, 0x9, b"hb-ping"));
        let _ = s.write_all(&resp).await;

        while let Some((op, payload)) = read_masked_ws(&mut s).await {
            if op == 0x8 {
                let _ = s.write_all(&encode_ws(true, 0x8, &[])).await;
                break;
            }
            if op == 0xA {
                pongs_c.lock().await.push(payload);
                continue;
            }
            if op != 0x1 {
                continue;
            }
            let msg: Value = serde_json::from_slice(&payload).unwrap();
            let (method, id) = (
                msg["method"].as_str().unwrap_or(""),
                msg["id"].as_u64().unwrap_or(0),
            );
            cmds_c.lock().await.push(msg.clone());
            let send_v = |v: Value| encode_ws(true, 0x1, v.to_string().as_bytes());
            if method == "Target.setAutoAttach" {
                let _ = s
                    .write_all(&send_v(json!({ "id": id, "result": {} })))
                    .await;
                let ev1 = json!({ "method": "Target.attachedToTarget", "params": { "sessionId": "sess-page-1", "targetInfo": { "targetId": "tgt-page-1", "type": "page" }, "waitingForDebugger": true } }).to_string();
                let mid = ev1.len() / 2;
                let _ = s
                    .write_all(&encode_ws(false, 0x1, &ev1.as_bytes()[..mid]))
                    .await;
                let _ = s
                    .write_all(&encode_ws(true, 0x0, &ev1.as_bytes()[mid..]))
                    .await;
                let _ = s.write_all(&send_v(json!({ "method": "Target.attachedToTarget", "params": { "sessionId": "sess-worker-1", "targetInfo": { "targetId": "tgt-worker-1", "type": "worker" }, "waitingForDebugger": false } }))).await;
            } else if method == "Target.getTargets" {
                let _ = s.write_all(&send_v(json!({ "id": id, "result": { "targetInfos": [{ "targetId": "tgt-page-1", "type": "page", "attached": true }, { "targetId": "tgt-popup-2", "type": "page", "attached": false }] } }))).await;
            } else if method == "Target.attachToTarget"
                && msg["params"]["targetId"].as_str() == Some("tgt-popup-2")
            {
                let _ = s.write_all(&send_v(json!({ "method": "Target.attachedToTarget", "params": { "sessionId": "sess-popup-2", "targetInfo": { "targetId": "tgt-popup-2", "type": "page" }, "waitingForDebugger": true } }))).await;
            }
        }
    });
    (port, cmds, pongs)
}

#[tokio::test]
async fn cdp_tz_e2e_polls_port_syncs_targets_and_resumes_debugger() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    let (port, cmds, pongs) = spawn_mock_cdp_server().await;
    let handle = spawn_cdp_tz_sync(dir.clone(), "America/New_York".into()).unwrap();

    tokio::time::sleep(Duration::from_millis(120)).await;
    std::fs::write(
        dir.join(DEVTOOLS_ACTIVE_PORT_FILE),
        format!("{port}\n/devtools/browser/mock\n"),
    )
    .unwrap();

    tokio::time::timeout(Duration::from_secs(3), async {
        while cmds
            .lock()
            .await
            .iter()
            .filter(|c| c["method"].as_str() == Some("Runtime.runIfWaitingForDebugger"))
            .count()
            < 2
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("CDP sync must attach, override TZ, and resume waiting targets");

    assert_eq!(pongs.lock().await.as_slice(), &[b"hb-ping".to_vec()]);
    let recorded = cmds.lock().await.clone();
    for sid in ["sess-page-1", "sess-worker-1", "sess-popup-2"] {
        assert!(
            recorded.iter().any(
                |c| c["method"].as_str() == Some("Emulation.setTimezoneOverride")
                    && c["sessionId"].as_str() == Some(sid)
                    && c["params"]["timezoneId"].as_str() == Some("America/New_York")
            ),
            "missing TZ override for {sid}"
        );
    }
    let pos = |m: &str, sid: &str| {
        recorded
            .iter()
            .position(|c| c["method"].as_str() == Some(m) && c["sessionId"].as_str() == Some(sid))
    };
    assert!(
        pos("Emulation.setTimezoneOverride", "sess-page-1")
            < pos("Runtime.runIfWaitingForDebugger", "sess-page-1")
    );
    assert!(
        pos("Emulation.setTimezoneOverride", "sess-popup-2")
            < pos("Runtime.runIfWaitingForDebugger", "sess-popup-2")
    );
    assert!(pos("Runtime.runIfWaitingForDebugger", "sess-worker-1").is_none());

    handle.cancel();
    tokio::time::timeout(Duration::from_secs(2), handle.join())
        .await
        .expect("clean cancel");
}

#[tokio::test]
async fn cdp_tz_registry_cancels_tasks_on_remove_stale_port_and_drain_all() {
    let tmp = tempfile::tempdir().unwrap();
    let reg = SandboxProcessRegistry::new();
    let info = |port| RunningSandboxProcess {
        pid: 12345,
        alias_port: port,
        browser_engine: "chrome".into(),
    };

    let h1 = spawn_cdp_tz_sync(tmp.path().join("p1"), "Europe/Berlin".into()).unwrap();
    reg.record_with_cdp("p1", info(41001), Some(h1));
    assert!(
        reg.has_cdp_handle("p1")
            && reg.take_if_stale_port("p1", 41002).is_some()
            && !reg.has_cdp_handle("p1")
    );

    let h2 = spawn_cdp_tz_sync(tmp.path().join("p2"), "Europe/Berlin".into()).unwrap();
    reg.record_with_cdp("p2", info(41003), Some(h2));
    assert!(reg.remove("p2").is_some() && !reg.has_cdp_handle("p2"));

    let h3 = spawn_cdp_tz_sync(tmp.path().join("p3"), "America/New_York".into()).unwrap();
    reg.record_with_cdp("p3", info(41004), Some(h3));
    assert_eq!(reg.drain_all().len(), 1);
    assert!(!reg.has_cdp_handle("p3"));
}

#[test]
fn local_state_and_cdp_args_preserve_existing_keys() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("cr-local-state");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("Local State"), br#"{"browser":{"enabled_labs_experiments":["flag@1"]},"dns_over_https":{"templates":"https://keep.invalid"}}"#).unwrap();

    let ls_path = write_local_state(&dir).unwrap();
    let ls: Value = serde_json::from_str(&std::fs::read_to_string(ls_path).unwrap()).unwrap();
    assert_eq!(ls["dns_over_https"]["mode"], "off");
    assert_eq!(ls["dns_over_https"]["templates"], "https://keep.invalid");
    assert_eq!(ls["async_dns"]["enabled"], false);
    assert_eq!(ls["browser"]["enabled_labs_experiments"][0], "flag@1");

    let args = build_hardened_chromium_args_with_cdp(
        &dir,
        45555,
        Some("https://chatgpt.com"),
        "chrome",
        true,
    );
    assert!(
        args.iter().position(|a| a == "--remote-debugging-port=0")
            < args.iter().position(|a| a == "https://chatgpt.com")
    );
    assert!(
        args.iter()
            .any(|a| a == "--disable-features=DnsOverHttps,AsyncDns")
    );
}

#[test]
fn windows_many_to_one_zones_and_requires_os_sync_serialization() {
    let ams_ber = evaluate_tz_guard(true, Some("Europe/Amsterdam"), Some("Europe/Berlin"));
    assert!(ams_ber.os_tz_matches_exit && !ams_ber.requires_os_sync);
    assert_eq!(
        resolve_target_tz_for_spawn(true, Some("Europe/Kiev")).as_deref(),
        Some("Europe/Kyiv")
    );
    assert_eq!(
        resolve_target_tz_for_spawn(true, Some("Europe/Moscow")),
        None
    );

    let env = FakeDetectorEnv {
        existing: HashSet::new(),
        running: vec![],
        browsers: vec![],
        claude_dirs: vec![],
        chatgpt_dirs: vec![],
        cursor_dirs: vec![],
        windows: true,
    };
    let st = AppStateData::default();
    let r_de = sample_report("198.51.100.77", "DE", Some("Europe/Berlin"));
    let audit_cdp = run_clean_room_audit_with(
        &env,
        &DetectorInput {
            target_provider: ProviderId::Anthropic,
            target_profile_id: None,
            risk_report: Some(&r_de),
            audit_error: None,
            state_data: &st,
            claude_profiles: &[],
            os_tz: Some("Europe/Moscow"),
            now_secs: 10,
        },
    );
    assert_eq!(
        serde_json::to_value(&audit_cdp).unwrap()["requires_os_sync"],
        false
    );

    let r_none = sample_report("198.51.100.77", "DE", None);
    let audit_no_tz = run_clean_room_audit_with(
        &env,
        &DetectorInput {
            target_provider: ProviderId::Anthropic,
            target_profile_id: None,
            risk_report: Some(&r_none),
            audit_error: None,
            state_data: &st,
            claude_profiles: &[],
            os_tz: Some("Europe/Moscow"),
            now_secs: 10,
        },
    );
    assert_eq!(
        serde_json::to_value(&audit_no_tz).unwrap()["requires_os_sync"],
        true
    );
}
