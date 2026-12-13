use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use ring::digest::{Context, SHA1_FOR_LEGACY_USE_ONLY};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

use super::browser_sandbox::{
    RunningSandboxProcess, SandboxProcessRegistry, build_hardened_chromium_args_for_os,
    build_hardened_chromium_args_with_cdp, should_enable_cdp_tz, should_enable_cdp_tz_with_opt_in,
    write_local_state,
};
use super::cdp_tz::{
    DEVTOOLS_ACTIVE_PORT_FILE, is_excluded_cdp_target, run_cdp_tz_sync_with_url, spawn_cdp_tz_sync,
    spawn_cdp_tz_sync_with_fallback,
};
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

async fn accept_ws_handshake(listener: &TcpListener) -> Option<TcpStream> {
    let Ok((mut s, _)) = listener.accept().await else {
        return None;
    };
    let (mut req, mut tmp) = (Vec::new(), [0u8; 1024]);
    while !req.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = s.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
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
    Some(s)
}

async fn spawn_mock_cdp_server(
    preexisting_only: bool,
) -> (u16, Arc<Mutex<Vec<Value>>>, Arc<Mutex<Vec<Vec<u8>>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (cmds, pongs) = (
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(Mutex::new(Vec::new())),
    );
    let (cmds_c, pongs_c) = (Arc::clone(&cmds), Arc::clone(&pongs));

    tokio::spawn(async move {
        let Some(mut s) = accept_ws_handshake(&listener).await else {
            return;
        };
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
            let (method, id, sid) = (
                msg["method"].as_str().unwrap_or(""),
                msg["id"].as_u64().unwrap_or(0),
                msg["sessionId"].as_str(),
            );
            cmds_c.lock().await.push(msg.clone());
            let send_v = |v: Value| encode_ws(true, 0x1, v.to_string().as_bytes());

            match (method, sid) {
                ("Target.setAutoAttach", None) => {
                    let _ = s
                        .write_all(&send_v(json!({ "id": id, "result": {} })))
                        .await;
                    if !preexisting_only {
                        let ev1 = json!({ "method": "Target.attachedToTarget", "params": { "sessionId": "sess-page-1", "targetInfo": { "targetId": "tgt-page-1", "type": "page" }, "waitingForDebugger": true } }).to_string();
                        let mid = ev1.len() / 2;
                        let _ = s
                            .write_all(&encode_ws(false, 0x1, &ev1.as_bytes()[..mid]))
                            .await;
                        let _ = s
                            .write_all(&encode_ws(true, 0x0, &ev1.as_bytes()[mid..]))
                            .await;
                    }
                }
                ("Target.setAutoAttach", Some("sess-page-1")) => {
                    let _ = s
                        .write_all(&send_v(json!({ "id": id, "result": {} })))
                        .await;
                    if !preexisting_only {
                        let _ = s.write_all(&send_v(json!({ "method": "Target.attachedToTarget", "sessionId": "sess-page-1", "params": { "sessionId": "sess-iframe-1", "targetInfo": { "targetId": "tgt-iframe-1", "type": "iframe", "url": "https://example.com/embed" }, "waitingForDebugger": true } }))).await;
                    }
                }
                ("Target.setAutoAttach", Some("sess-iframe-1")) => {
                    let _ = s
                        .write_all(&send_v(json!({ "id": id, "result": {} })))
                        .await;
                    let _ = s.write_all(&send_v(json!({ "method": "Target.attachedToTarget", "sessionId": "sess-iframe-1", "params": { "sessionId": "sess-worker-1", "targetInfo": { "targetId": "tgt-worker-1", "type": "worker" }, "waitingForDebugger": true } }))).await;
                    let _ = s.write_all(&send_v(json!({ "method": "Target.attachedToTarget", "sessionId": "sess-iframe-1", "params": { "sessionId": "sess-sw-1", "targetInfo": { "targetId": "tgt-sw-1", "type": "service_worker" }, "waitingForDebugger": false } }))).await;
                }
                ("Target.setAutoAttach", Some(_)) => {
                    let _ = s
                        .write_all(&send_v(json!({ "id": id, "result": {} })))
                        .await;
                }
                ("Target.getTargets", None) => {
                    let infos = if preexisting_only {
                        json!([{ "targetId": "tgt-page-1", "type": "page", "attached": false }])
                    } else {
                        json!([{ "targetId": "tgt-page-1", "type": "page", "attached": true }, { "targetId": "tgt-popup-2", "type": "page", "attached": false }])
                    };
                    let _ = s
                        .write_all(&send_v(
                            json!({ "id": id, "result": { "targetInfos": infos } }),
                        ))
                        .await;
                }
                ("Target.attachToTarget", None) => {
                    let tid = msg["params"]["targetId"].as_str().unwrap_or("");
                    let (out_sid, wfd) = if tid == "tgt-page-1" {
                        ("sess-page-1", false)
                    } else {
                        ("sess-popup-2", true)
                    };
                    let _ = s.write_all(&send_v(json!({ "method": "Target.attachedToTarget", "params": { "sessionId": out_sid, "targetInfo": { "targetId": tid, "type": "page" }, "waitingForDebugger": wfd } }))).await;
                    let _ = s
                        .write_all(&send_v(
                            json!({ "id": id, "result": { "sessionId": out_sid } }),
                        ))
                        .await;
                }
                ("Emulation.setTimezoneOverride", Some("sess-popup-2")) => {
                    let _ = s.write_all(&send_v(json!({ "id": id, "error": { "code": -32601, "message": "TZ unsupported on secondary" } }))).await;
                }
                ("Emulation.setTimezoneOverride", _)
                | ("Page.navigate", _)
                | ("Runtime.runIfWaitingForDebugger", _) => {
                    let _ = s
                        .write_all(&send_v(json!({ "id": id, "result": {} })))
                        .await;
                }
                _ => {}
            }
        }
    });
    (port, cmds, pongs)
}

#[tokio::test]
async fn cdp_tz_e2e_recursive_oopif_workers_navigate_and_error_handling() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    let (port, cmds, pongs) = spawn_mock_cdp_server(false).await;
    let handle = spawn_cdp_tz_sync_with_fallback(
        dir.clone(),
        "America/New_York".into(),
        Some("https://claude.ai".into()),
        None,
    )
    .unwrap();

    tokio::time::sleep(Duration::from_millis(80)).await;
    std::fs::write(
        dir.join(DEVTOOLS_ACTIVE_PORT_FILE),
        format!("{port}\n/devtools/browser/mock\n"),
    )
    .unwrap();

    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let guard = cmds.lock().await;
            let resumed = guard
                .iter()
                .filter(|c| c["method"].as_str() == Some("Runtime.runIfWaitingForDebugger"))
                .count();
            let navigated = guard
                .iter()
                .any(|c| c["method"].as_str() == Some("Page.navigate"));
            if resumed >= 4 && navigated {
                break;
            }
            drop(guard);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("CDP sync must recursively override page, OOPIF iframe, workers, and navigate");

    assert_eq!(pongs.lock().await.as_slice(), &[b"hb-ping".to_vec()]);
    let recorded = cmds.lock().await.clone();

    // Must NOT emit invalid browser-level Emulation.setTimezoneOverride on sid = None.
    assert!(!recorded.iter().any(|c| c["method"].as_str()
        == Some("Emulation.setTimezoneOverride")
        && c["sessionId"].is_null()));

    for sid in [
        "sess-page-1",
        "sess-iframe-1",
        "sess-worker-1",
        "sess-sw-1",
        "sess-popup-2",
    ] {
        assert!(
            recorded.iter().any(
                |c| c["method"].as_str() == Some("Emulation.setTimezoneOverride")
                    && c["sessionId"].as_str() == Some(sid)
                    && c["params"]["timezoneId"].as_str() == Some("America/New_York")
            ),
            "missing TZ override for {sid}"
        );
    }

    let pos = |m: &str, sid: Option<&str>| {
        recorded
            .iter()
            .position(|c| c["method"].as_str() == Some(m) && c["sessionId"].as_str() == sid)
    };

    // Page & OOPIF iframe: both Emulation.setTimezoneOverride and recursive Target.setAutoAttach precede Runtime.runIfWaitingForDebugger.
    for sid in ["sess-page-1", "sess-iframe-1", "sess-popup-2"] {
        let resume_idx = pos("Runtime.runIfWaitingForDebugger", Some(sid)).unwrap();
        assert!(
            pos("Emulation.setTimezoneOverride", Some(sid)).unwrap() < resume_idx,
            "{sid}: TZ before resume"
        );
        assert!(
            pos("Target.setAutoAttach", Some(sid)).unwrap() < resume_idx,
            "{sid}: recursive setAutoAttach before resume"
        );
    }

    // Worker: Emulation.setTimezoneOverride precedes Runtime.runIfWaitingForDebugger; service_worker was not waiting.
    assert!(
        pos("Emulation.setTimezoneOverride", Some("sess-worker-1"))
            < pos("Runtime.runIfWaitingForDebugger", Some("sess-worker-1"))
    );
    assert!(pos("Runtime.runIfWaitingForDebugger", Some("sess-sw-1")).is_none());

    // Page.navigate fires ONLY once on initial sess-page-1 AFTER TZ override and recursive Target.setAutoAttach.
    let nav_cmds: Vec<_> = recorded
        .iter()
        .filter(|c| c["method"].as_str() == Some("Page.navigate"))
        .collect();
    assert_eq!(nav_cmds.len(), 1);
    assert_eq!(nav_cmds[0]["sessionId"].as_str(), Some("sess-page-1"));
    assert_eq!(
        nav_cmds[0]["params"]["url"].as_str(),
        Some("https://claude.ai")
    );
    let nav_idx = pos("Page.navigate", Some("sess-page-1")).unwrap();
    assert!(pos("Emulation.setTimezoneOverride", Some("sess-page-1")).unwrap() < nav_idx);
    assert!(pos("Target.setAutoAttach", Some("sess-page-1")).unwrap() < nav_idx);

    // JSON-RPC error on sess-popup-2 logged to diagnostics without hanging.
    let diag = crate::diagnostics::dump();
    assert!(
        diag.iter()
            .any(|l| l.contains("clean_room:cdp_tz") && l.contains("TZ unsupported on secondary"))
    );

    handle.cancel();
    tokio::time::timeout(Duration::from_secs(2), handle.join())
        .await
        .expect("clean cancel");
}

#[tokio::test]
async fn cdp_tz_attaches_preexisting_target_and_triggers_fallback_on_timeout() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    let (port, cmds, _) = spawn_mock_cdp_server(true).await;
    std::fs::write(
        dir.join(DEVTOOLS_ACTIVE_PORT_FILE),
        format!("{port}\n/devtools/browser/mock\n"),
    )
    .unwrap();

    let (tx, mut rx) = tokio::sync::watch::channel(false);
    let cmds_c = Arc::clone(&cmds);
    let dir_c = dir.clone();
    let runner = tokio::spawn(async move {
        run_cdp_tz_sync_with_url(
            &dir_c,
            "Europe/Berlin",
            Some("https://claude.ai"),
            Duration::from_secs(2),
            &mut rx,
        )
        .await
    });

    tokio::time::timeout(Duration::from_secs(2), async {
        while !cmds_c
            .lock()
            .await
            .iter()
            .any(|c| c["method"].as_str() == Some("Page.navigate"))
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("must attach pre-existing page via Target.getTargets and issue Page.navigate");
    let _ = tx.send(true);
    let res = runner.await.unwrap();
    assert_eq!(res, Ok(true));

    // Fallback test when DevToolsActivePort never appears.
    let empty_dir = tmp.path().join("missing-port");
    std::fs::create_dir_all(&empty_dir).unwrap();
    let (tx2, mut rx2) = tokio::sync::watch::channel(false);
    let err_res = run_cdp_tz_sync_with_url(
        &empty_dir,
        "Europe/Berlin",
        Some("https://claude.ai"),
        Duration::from_millis(80),
        &mut rx2,
    )
    .await;
    assert!(err_res.is_err());
    drop(tx2);

    // Verify spawn_cdp_tz_sync_with_fallback invokes callback when WS fails to connect (port 1).
    let bad_dir = tmp.path().join("bad-port");
    std::fs::create_dir_all(&bad_dir).unwrap();
    std::fs::write(
        bad_dir.join(DEVTOOLS_ACTIVE_PORT_FILE),
        "1\n/devtools/browser/bad\n",
    )
    .unwrap();
    let called = Arc::new(AtomicBool::new(false));
    let called_c = Arc::clone(&called);
    let h = spawn_cdp_tz_sync_with_fallback(
        bad_dir,
        "Europe/Berlin".into(),
        Some("https://claude.ai".into()),
        Some(Box::new(move |url| {
            if url == "https://claude.ai" {
                called_c.store(true, Ordering::SeqCst);
            }
        })),
    )
    .unwrap();
    tokio::time::timeout(Duration::from_secs(3), h.join())
        .await
        .expect("fallback completes");
    assert!(
        called.load(Ordering::SeqCst),
        "fallback must trigger if CDP fails"
    );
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
            < args.iter().position(|a| a == "about:blank")
    );
    assert!(!args.iter().any(|a| a == "https://chatgpt.com"));
    assert!(
        args.iter()
            .any(|a| a == "--disable-features=DnsOverHttps,AsyncDns")
    );
}

#[test]
fn sandbox_cdp_args_and_os_tz_match_gating() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("cr-gating");

    // Windows + OS TZ differs from exit TZ -> enable CDP + about:blank + --remote-debugging-port=0.
    let enable_mismatch = should_enable_cdp_tz(true, Some("America/New_York"), false);
    assert!(enable_mismatch);
    let args_mismatch = build_hardened_chromium_args_with_cdp(
        &dir,
        46666,
        Some("https://claude.ai"),
        "chrome",
        enable_mismatch,
    );
    assert!(
        args_mismatch
            .iter()
            .any(|a| a == "--remote-debugging-port=0")
    );
    assert!(args_mismatch.iter().any(|a| a == "about:blank"));
    assert!(!args_mismatch.iter().any(|a| a == "https://claude.ai"));

    // Windows + OS TZ already matches exit TZ -> NO --remote-debugging-port=0, direct target_url.
    let enable_matched = should_enable_cdp_tz(true, Some("Europe/Berlin"), true);
    assert!(!enable_matched);
    let args_matched = build_hardened_chromium_args_with_cdp(
        &dir,
        46666,
        Some("https://claude.ai"),
        "chrome",
        enable_matched,
    );
    assert!(
        !args_matched
            .iter()
            .any(|a| a.starts_with("--remote-debugging-port"))
    );
    assert!(!args_matched.iter().any(|a| a == "about:blank"));
    assert!(args_matched.iter().any(|a| a == "https://claude.ai"));

    // macOS -> never enables CDP even when OS TZ differs.
    assert!(!should_enable_cdp_tz(
        false,
        Some("America/New_York"),
        false
    ));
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

#[test]
fn windows_default_flags_omit_cdp_and_simulate_outdated_opt_in_enables_cdp() {
    let dir = std::path::Path::new(r"C:\Users\alice\AppData\Local\Zastava\clean-profiles\cr-win");

    // By default (`use_cdp_tz_fallback = false`), Windows must NOT enable CDP.
    assert!(!should_enable_cdp_tz_with_opt_in(
        true,
        Some("America/New_York"),
        false,
        false
    ));
    let win_default = build_hardened_chromium_args_for_os(
        dir,
        45123,
        Some("https://claude.ai"),
        "chrome",
        false,
        true,
    );
    assert!(
        !win_default
            .iter()
            .any(|a| a.starts_with("--remote-debugging-port")),
        "Windows default must omit --remote-debugging-port: {win_default:?}"
    );
    assert!(
        !win_default
            .iter()
            .any(|a| a.starts_with("--simulate-outdated-no-au")),
        "Windows must omit --simulate-outdated-no-au: {win_default:?}"
    );
    assert!(win_default.iter().any(|a| a == "https://claude.ai"));

    // Opt-in (`use_cdp_tz_fallback = true`) re-enables --remote-debugging-port=0 & about:blank,
    // while still omitting --simulate-outdated-no-au on Windows.
    assert!(should_enable_cdp_tz_with_opt_in(
        true,
        Some("America/New_York"),
        false,
        true
    ));
    let win_opt_in = build_hardened_chromium_args_for_os(
        dir,
        45123,
        Some("https://claude.ai"),
        "chrome",
        true,
        true,
    );
    assert!(win_opt_in.iter().any(|a| a == "--remote-debugging-port=0"));
    assert!(win_opt_in.iter().any(|a| a == "about:blank"));
    assert!(
        !win_opt_in
            .iter()
            .any(|a| a.starts_with("--simulate-outdated-no-au"))
    );

    // Excluded Turnstile / Cloudflare challenge targets filter
    assert!(is_excluded_cdp_target(
        "iframe",
        "https://challenges.cloudflare.com/cdn-cgi/challenge-platform/h/b/turnstile/if/ov2/av0"
    ));
    assert!(is_excluded_cdp_target(
        "iframe",
        "https://turnstile.cloudflare.com/v0/api.js"
    ));
    assert!(!is_excluded_cdp_target(
        "iframe",
        "https://example.com/embed"
    ));
    assert!(!is_excluded_cdp_target("page", "https://claude.ai/new"));
}
