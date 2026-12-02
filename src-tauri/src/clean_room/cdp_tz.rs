//! RFC 6455 loopback CDP client for Windows Chromium timezone sync (`Emulation.setTimezoneOverride`).

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use ring::digest::{Context, SHA1_FOR_LEGACY_USE_ONLY};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::watch,
};

pub const DEVTOOLS_ACTIVE_PORT_FILE: &str = "DevToolsActivePort";
const MAX_WS_LEN: usize = 8 * 1024 * 1024;
const CANCEL: &str = "__cdp_cancelled__";
const SET_TZ: &str = "Emulation.setTimezoneOverride";

fn ensure(ok: bool, msg: &str) -> Result<(), String> {
    ok.then_some(()).ok_or_else(|| msg.to_string())
}

#[derive(Debug)]
pub struct CdpTzSyncHandle {
    cancel_tx: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl CdpTzSyncHandle {
    pub fn cancel(&self) {
        let _ = self.cancel_tx.send(true);
    }
    pub async fn join(mut self) {
        if let Some(t) = self.task.take() {
            let _ = t.await;
        }
    }
}

impl Drop for CdpTzSyncHandle {
    fn drop(&mut self) {
        self.cancel();
    }
}

pub fn spawn_cdp_tz_sync(profile_dir: PathBuf, timezone_id: String) -> Option<CdpTzSyncHandle> {
    let rt = tokio::runtime::Handle::try_current().ok()?;
    let (cancel_tx, mut rx) = watch::channel(false);
    let task = rt.spawn(async move {
        let dl = Duration::from_secs(5);
        let _ = run_cdp_tz_sync(&profile_dir, &timezone_id, dl, &mut rx).await;
    });
    Some(CdpTzSyncHandle {
        cancel_tx,
        task: Some(task),
    })
}

pub async fn run_cdp_tz_sync(
    profile_dir: &Path,
    timezone_id: &str,
    poll_timeout: Duration,
    rx: &mut watch::Receiver<bool>,
) -> Result<(), String> {
    let file = profile_dir.join(DEVTOOLS_ACTIVE_PORT_FILE);
    let deadline = Instant::now() + poll_timeout;
    let (port, path) = loop {
        if *rx.borrow() {
            return Ok(());
        }
        if let Ok(raw) = tokio::fs::read_to_string(&file).await {
            let mut lines = raw.lines().map(str::trim).filter(|l| !l.is_empty());
            if let (Some(p_str), Some(ws)) = (lines.next(), lines.next())
                && let Ok(p) = p_str.parse::<u16>().map(|v| (v, ws.to_string()))
                && p.0 > 0
                && p.1.starts_with('/')
            {
                break p;
            }
        }
        let rem = deadline
            .checked_duration_since(Instant::now())
            .ok_or("DevToolsActivePort timeout")?;
        let step = rem.min(Duration::from_millis(50));
        tokio::select! { _ = rx.changed() => return Ok(()), _ = tokio::time::sleep(step) => {} }
    };
    let s = tokio::select! {
        _ = rx.changed() => return Ok(()),
        r = TcpStream::connect(("127.0.0.1", port)) => r.map_err(|e| e.to_string())?,
    };
    let mut ws = WsConn {
        s,
        buf: vec![],
        id: 1,
        rx,
    };
    match ws.run(port, &path, timezone_id).await {
        Err(ref e) if e == CANCEL => Ok(()),
        other => other,
    }
}

struct WsConn<'a> {
    s: TcpStream,
    buf: Vec<u8>,
    id: u64,
    rx: &'a mut watch::Receiver<bool>,
}

impl WsConn<'_> {
    async fn run(&mut self, port: u16, path: &str, tz: &str) -> Result<(), String> {
        self.handshake(port, path).await?;
        let tz_p = json!({ "timezoneId": tz });
        self.cdp(SET_TZ, tz_p.clone(), None).await?;
        let aa = json!({ "autoAttach": true, "waitForDebuggerOnStart": true, "flatten": true });
        self.cdp("Target.setAutoAttach", aa, None).await?;
        let targets_id = self.cdp("Target.getTargets", json!({}), None).await?;
        let (mut seen, mut synced) = (HashSet::new(), HashSet::new());

        loop {
            let raw = match self.read_text().await {
                Ok(Some(t)) => t,
                Ok(None) => return Ok(()),
                Err(e) if e == CANCEL => {
                    let _ = self.write_frame(0x8, &1000u16.to_be_bytes()).await;
                    return Err(e);
                }
                Err(e) => return Err(e),
            };
            let Ok(msg) = serde_json::from_str::<Value>(&raw) else {
                continue;
            };
            if msg["method"].as_str() == Some("Target.attachedToTarget") {
                let p = &msg["params"];
                if let Some(tid) = p["targetInfo"]["targetId"].as_str() {
                    seen.insert(tid.to_string());
                }
                if let Some(sid) = p["sessionId"].as_str().or(msg["sessionId"].as_str()) {
                    if synced.insert(sid.to_string()) {
                        self.cdp(SET_TZ, tz_p.clone(), Some(sid)).await?;
                    }
                    if p["waitingForDebugger"].as_bool() == Some(true) {
                        self.cdp("Runtime.runIfWaitingForDebugger", json!({}), Some(sid))
                            .await?;
                    }
                }
            } else if msg["id"].as_u64() == Some(targets_id)
                && let Some(arr) = msg["result"]["targetInfos"].as_array()
            {
                for info in arr {
                    if let Some(tid) = info["targetId"].as_str()
                        && info["attached"].as_bool() != Some(true)
                        && info["type"].as_str() != Some("browser")
                        && seen.insert(tid.to_string())
                    {
                        let p = json!({ "targetId": tid, "flatten": true });
                        self.cdp("Target.attachToTarget", p, None).await?;
                    }
                }
            } else if let Some(sid) = msg["result"]["sessionId"].as_str()
                && synced.insert(sid.to_string())
            {
                self.cdp(SET_TZ, tz_p.clone(), Some(sid)).await?;
            }
        }
    }

    async fn read_sock(&mut self) -> Result<(), String> {
        ensure(!*self.rx.borrow(), CANCEL)?;
        let mut tmp = [0u8; 4096];
        let got = tokio::select! {
            _ = self.rx.changed() => return Err(CANCEL.into()),
            r = self.s.read(&mut tmp) => r.map_err(|e| e.to_string())?,
        };
        ensure(got > 0, "WS EOF")?;
        self.buf.extend_from_slice(&tmp[..got]);
        Ok(())
    }

    async fn handshake(&mut self, port: u16, path: &str) -> Result<(), String> {
        let key = STANDARD.encode(uuid::Uuid::new_v4().as_bytes());
        let mut ctx = Context::new(&SHA1_FOR_LEGACY_USE_ONLY);
        ctx.update(format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes());
        let expected = STANDARD.encode(ctx.finish().as_ref());
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        self.s
            .write_all(req.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        let end = loop {
            if let Some(p) = self.buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break p;
            }
            ensure(self.buf.len() < 16 * 1024, "WS headers too large")?;
            self.read_sock().await?;
        };
        let head = std::str::from_utf8(&self.buf[..end]).map_err(|_| "WS non-UTF8")?;
        let mut lines = head.split("\r\n");
        let status = lines.next().unwrap_or("");
        let (mut acc, mut upg, mut conn) = (false, false, false);
        for (k, v) in lines.filter_map(|l| l.split_once(':')) {
            let (kl, vt) = (k.trim().to_ascii_lowercase(), v.trim());
            acc |= kl == "sec-websocket-accept" && vt == expected;
            upg |= kl == "upgrade" && vt.eq_ignore_ascii_case("websocket");
            conn |= kl == "connection" && vt.to_ascii_lowercase().contains("upgrade");
        }
        ensure(
            (status.contains(" 101 ") || status.ends_with(" 101")) && acc && upg && conn,
            "WS handshake rejected",
        )?;
        self.buf = self.buf.split_off(end + 4);
        Ok(())
    }

    async fn write_frame(&mut self, op: u8, payload: &[u8]) -> Result<(), String> {
        let mut f = Vec::with_capacity(14 + payload.len());
        f.push(0x80 | (op & 0x0f));
        let n = payload.len();
        if n < 126 {
            f.push(0x80 | n as u8);
        } else if n <= 65535 {
            f.extend_from_slice(&[0xfe, (n >> 8) as u8, n as u8]);
        } else {
            f.push(0xff);
            f.extend_from_slice(&(n as u64).to_be_bytes());
        }
        let mask = *uuid::Uuid::new_v4().as_bytes();
        f.extend_from_slice(&mask[..4]);
        f.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i & 3]));
        self.s.write_all(&f).await.map_err(|e| e.to_string())
    }

    async fn read_n(&mut self, n: usize) -> Result<Vec<u8>, String> {
        while self.buf.len() < n {
            self.read_sock().await?;
        }
        let rest = self.buf.split_off(n);
        Ok(std::mem::replace(&mut self.buf, rest))
    }

    async fn read_text(&mut self) -> Result<Option<String>, String> {
        let (mut frag_op, mut frag_buf) = (None, Vec::new());
        loop {
            let hdr = self.read_n(2).await?;
            let (fin, op, b) = ((hdr[0] & 0x80) != 0, hdr[0] & 0x0f, hdr[1] & 0x7f);
            let len: usize = if b < 126 {
                b as usize
            } else {
                let raw = self.read_n(if b == 126 { 2 } else { 8 }).await?;
                usize::try_from(raw.iter().fold(0u64, |a, &x| (a << 8) | x as u64))
                    .map_err(|_| "WS size")?
            };
            ensure(len <= MAX_WS_LEN, "WS frame too large")?;
            let mask = if (hdr[1] & 0x80) != 0 {
                self.read_n(4).await?
            } else {
                vec![]
            };
            let mut payload = self.read_n(len).await?;
            if !mask.is_empty() {
                payload
                    .iter_mut()
                    .enumerate()
                    .for_each(|(i, x)| *x ^= mask[i & 3]);
            }
            if op == 0x8 {
                let _ = self
                    .write_frame(0x8, &payload[..payload.len().min(2)])
                    .await;
                return Ok(None);
            }
            if op == 0x9 {
                self.write_frame(0xA, &payload).await?;
                continue;
            }
            if op == 0xA {
                continue;
            }
            ensure(op <= 0x2, "WS unsupported opcode")?;
            if op != 0 {
                frag_op = Some(op);
                frag_buf.clear();
            } else {
                ensure(frag_op.is_some(), "WS continuation")?;
            }
            ensure(frag_buf.len() + payload.len() <= MAX_WS_LEN, "WS overflow")?;
            frag_buf.extend_from_slice(&payload);
            if fin && frag_op.take() == Some(0x1) {
                return String::from_utf8(std::mem::take(&mut frag_buf))
                    .map(Some)
                    .map_err(|_| "WS UTF-8".into());
            }
        }
    }

    async fn cdp(&mut self, method: &str, params: Value, sid: Option<&str>) -> Result<u64, String> {
        let id = self.id;
        self.id += 1;
        let mut cmd = json!({ "id": id, "method": method, "params": params });
        if let Some(s) = sid {
            cmd["sessionId"] = Value::String(s.into());
        }
        self.write_frame(0x1, cmd.to_string().as_bytes()).await?;
        Ok(id)
    }
}
