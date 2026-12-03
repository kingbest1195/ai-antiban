//! RFC 6455 loopback CDP client for Windows Chromium timezone sync (`Emulation.setTimezoneOverride`).

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use ring::digest::{Context, SHA1_FOR_LEGACY_USE_ONLY};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

pub const DEVTOOLS_ACTIVE_PORT_FILE: &str = "DevToolsActivePort";
const MAX_WS_LEN: usize = 8 * 1024 * 1024;
const CANCEL: &str = "__cdp_cancelled__";
const FRAME_TIMEOUT: &str = "__cdp_frame_timeout__";
const SET_TZ: &str = "Emulation.setTimezoneOverride";
const SET_AA: &str = "Target.setAutoAttach";
const NEED_TZ: u8 = 1;
const NEED_AA: u8 = 2;
const SYNC_TIMEOUT: Duration = Duration::from_millis(1500);
const NAV_TIMEOUT: Duration = Duration::from_secs(4);
const POLL_TIMEOUT: Duration = Duration::from_secs(8);

fn ensure(ok: bool, msg: &str) -> Result<(), String> {
    ok.then_some(()).ok_or_else(|| msg.to_string())
}

pub type CdpNavigateFallback = Box<dyn FnOnce(String) + Send + 'static>;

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
    spawn_cdp_tz_sync_with_fallback(profile_dir, timezone_id, None, None)
}

pub(crate) fn spawn_cdp_tz_sync_with_fallback(
    profile_dir: PathBuf,
    timezone_id: String,
    target_url: Option<String>,
    on_navigate_fallback: Option<CdpNavigateFallback>,
) -> Option<CdpTzSyncHandle> {
    let rt = tokio::runtime::Handle::try_current().ok()?;
    let (cancel_tx, mut rx) = watch::channel(false);
    let task = rt.spawn(async move {
        let url = target_url.as_deref();
        let res =
            run_cdp_tz_sync_with_url(&profile_dir, &timezone_id, url, POLL_TIMEOUT, &mut rx).await;
        if let Err(ref err) = res {
            crate::diagnostics::record("clean_room:cdp_tz", &format!("CDP TZ sync stopped: {err}"));
        }
        if let Some(u) = target_url
            && !matches!(res, Ok(true))
            && !*rx.borrow()
            && let Some(fb) = on_navigate_fallback
        {
            crate::diagnostics::record("clean_room:cdp_tz", "CDP navigation fallback triggered");
            fb(u);
        }
    });
    Some(CdpTzSyncHandle {
        cancel_tx,
        task: Some(task),
    })
}

pub async fn run_cdp_tz_sync_with_url(
    profile_dir: &Path,
    timezone_id: &str,
    target_url: Option<&str>,
    poll_timeout: Duration,
    rx: &mut watch::Receiver<bool>,
) -> Result<bool, String> {
    let file = profile_dir.join(DEVTOOLS_ACTIVE_PORT_FILE);
    let deadline = Instant::now() + poll_timeout;
    let (port, path) = loop {
        if *rx.borrow() {
            return Ok(false);
        }
        if let Ok(raw) = tokio::fs::read_to_string(&file).await {
            let mut lines = raw.lines().map(str::trim).filter(|l| !l.is_empty());
            if let (Some(ps), Some(ws)) = (lines.next(), lines.next())
                && let Ok(port) = ps.parse::<u16>()
                && port > 0
                && ws.starts_with('/')
            {
                break (port, ws.to_string());
            }
        }
        let rem = deadline
            .checked_duration_since(Instant::now())
            .ok_or("DevToolsActivePort timeout")?;
        tokio::select! {
            _ = rx.changed() => return Ok(false),
            _ = tokio::time::sleep(rem.min(Duration::from_millis(50))) => {}
        }
    };
    let s = tokio::select! {
        _ = rx.changed() => return Ok(false),
        r = TcpStream::connect(("127.0.0.1", port)) => r.map_err(|e| e.to_string())?,
    };
    let pending_url = target_url
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .map(str::to_string);
    let mut ws = WsConn {
        s,
        rx,
        tz: timezone_id,
        id: 1,
        pending_url,
        st: State::default(),
    };
    match ws.run(port, &path).await {
        Err(ref e) if e == CANCEL => Ok(ws.st.navigated),
        Ok(()) => Ok(ws.st.navigated),
        Err(e) => Err(e),
    }
}

#[derive(Default)]
struct State {
    buf: Vec<u8>,
    frag_op: Option<u8>,
    frag_buf: Vec<u8>,
    pending: HashMap<u64, (&'static str, Option<String>, Option<String>)>,
    sessions: HashMap<String, (bool, u8, bool, Instant)>,
    seen: HashSet<String>,
    synced: HashSet<String>,
    navigated: bool,
}

struct WsConn<'a> {
    s: TcpStream,
    id: u64,
    rx: &'a mut watch::Receiver<bool>,
    tz: &'a str,
    pending_url: Option<String>,
    st: State,
}

impl WsConn<'_> {
    async fn run(&mut self, port: u16, path: &str) -> Result<(), String> {
        self.handshake(port, path).await?;
        let nav_dl = self
            .pending_url
            .as_ref()
            .map(|_| Instant::now() + NAV_TIMEOUT);
        let aa = json!({ "autoAttach": true, "waitForDebuggerOnStart": true, "flatten": true });
        self.cmd(SET_AA, aa, None).await?;
        let targets_id = self.cmd("Target.getTargets", json!({}), None).await?;

        loop {
            let now = Instant::now();
            let stalled: Vec<String> = self
                .st
                .sessions
                .iter()
                .filter(|(_, s)| s.1 != 0 && now >= s.3 + SYNC_TIMEOUT)
                .map(|(k, _)| k.clone())
                .collect();
            for sid in stalled {
                crate::diagnostics::record(
                    "clean_room:cdp_tz",
                    &format!("session {sid} timed out"),
                );
                if let Some(st) = self.st.sessions.get_mut(&sid) {
                    st.1 = 0;
                }
                self.advance(&sid).await?;
            }
            if let (Some(_), Some(dl)) = (self.pending_url.as_ref(), nav_dl)
                && now >= dl
            {
                return Err("initial page target attach timeout".to_string());
            }
            let next_dl = self
                .st
                .sessions
                .values()
                .filter(|s| s.1 != 0)
                .fold(self.pending_url.as_ref().and(nav_dl), |acc, s| {
                    Some(acc.map_or(s.3 + SYNC_TIMEOUT, |c| c.min(s.3 + SYNC_TIMEOUT)))
                });
            let raw = match self.read_text_until(next_dl).await {
                Ok(Some(t)) => t,
                Ok(None) => return Ok(()),
                Err(e) if e == FRAME_TIMEOUT => continue,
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
                    self.st.seen.insert(tid.to_string());
                }
                if let Some(sid) = p["sessionId"].as_str() {
                    let ttype = p["targetInfo"]["type"].as_str().unwrap_or("");
                    let wfd = p["waitingForDebugger"].as_bool() == Some(true);
                    self.on_attached(sid, ttype, wfd).await?;
                }
                continue;
            }
            let Some(resp_id) = msg["id"].as_u64() else {
                continue;
            };
            let Some((method, sid_opt, ttype_opt)) = self.st.pending.remove(&resp_id) else {
                continue;
            };
            if let Some(err) = msg.get("error").filter(|v| !v.is_null()) {
                let s = sid_opt.as_deref().unwrap_or("browser");
                crate::diagnostics::record(
                    "clean_room:cdp_tz",
                    &format!("CDP {method} ({s}): {err}"),
                );
            }
            if resp_id == targets_id
                && let Some(arr) = msg["result"]["targetInfos"].as_array()
            {
                for info in arr {
                    let Some(tid) = info["targetId"].as_str() else {
                        continue;
                    };
                    let tt = info["type"].as_str().unwrap_or("");
                    let attached = info["attached"].as_bool() == Some(true);
                    if tt != "browser"
                        && (!attached || tt == "page")
                        && self.st.seen.insert(tid.into())
                    {
                        let p = json!({ "targetId": tid, "flatten": true });
                        let cid = self.cmd("Target.attachToTarget", p, None).await?;
                        if let Some(slot) = self.st.pending.get_mut(&cid) {
                            slot.2 = Some(tt.to_string());
                        }
                    }
                }
            } else if method == "Target.attachToTarget"
                && let Some(sid) = msg["result"]["sessionId"].as_str()
            {
                self.on_attached(sid, ttype_opt.as_deref().unwrap_or("page"), false)
                    .await?;
            } else if let Some(sid) = sid_opt.as_deref()
                && let Some(st) = self.st.sessions.get_mut(sid)
            {
                if method == SET_TZ {
                    st.1 &= !NEED_TZ;
                }
                if method == SET_AA {
                    st.1 &= !NEED_AA;
                }
                self.advance(sid).await?;
            }
        }
    }

    async fn on_attached(&mut self, sid: &str, ttype: &str, waiting: bool) -> Result<(), String> {
        if !self.st.synced.insert(sid.to_string()) {
            if waiting && let Some(st) = self.st.sessions.get_mut(sid) {
                st.2 = true;
                self.advance(sid).await?;
            }
            return Ok(());
        }
        let is_page = ttype == "page";
        let is_container = is_page || ttype == "iframe";
        let is_worker = matches!(ttype, "worker" | "service_worker" | "shared_worker");
        let mut ops = 0u8;
        if is_container || is_worker {
            let p = json!({ "timezoneId": self.tz });
            self.cmd(SET_TZ, p, Some(sid)).await?;
            ops |= NEED_TZ;
        }
        if is_container {
            let aa = json!({ "autoAttach": true, "waitForDebuggerOnStart": true, "flatten": true });
            self.cmd(SET_AA, aa, Some(sid)).await?;
            ops |= NEED_AA;
        }
        self.st
            .sessions
            .insert(sid.to_string(), (is_page, ops, waiting, Instant::now()));
        self.advance(sid).await
    }

    async fn advance(&mut self, sid: &str) -> Result<(), String> {
        let Some(st) = self.st.sessions.get_mut(sid) else {
            return Ok(());
        };
        if st.1 != 0 {
            return Ok(());
        }
        let (resume, nav_page) = (std::mem::take(&mut st.2), st.0);
        if resume {
            self.cmd("Runtime.runIfWaitingForDebugger", json!({}), Some(sid))
                .await?;
        }
        if nav_page && let Some(url) = self.pending_url.take() {
            self.st.navigated = true;
            let p = json!({ "url": url });
            self.cmd("Page.navigate", p, Some(sid)).await?;
        }
        Ok(())
    }

    async fn read_sock(&mut self, deadline: Option<Instant>) -> Result<(), String> {
        ensure(!*self.rx.borrow(), CANCEL)?;
        let mut tmp = [0u8; 4096];
        let sleep = async {
            match deadline {
                Some(dl) => tokio::time::sleep_until(dl.into()).await,
                None => std::future::pending::<()>().await,
            }
        };
        let got = tokio::select! {
            _ = self.rx.changed() => return Err(CANCEL.into()),
            _ = sleep => return Err(FRAME_TIMEOUT.into()),
            r = self.s.read(&mut tmp) => r.map_err(|e| e.to_string())?,
        };
        ensure(got > 0, "WS EOF")?;
        self.st.buf.extend_from_slice(&tmp[..got]);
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
            if let Some(p) = self.st.buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break p;
            }
            ensure(self.st.buf.len() < 16 * 1024, "WS headers too large")?;
            self.read_sock(None).await?;
        };
        let head = std::str::from_utf8(&self.st.buf[..end]).map_err(|_| "WS non-UTF8")?;
        let mut lines = head.split("\r\n");
        let status = lines.next().unwrap_or("");
        let (mut acc, mut upg, mut conn) = (false, false, false);
        for (k, v) in lines.filter_map(|l| l.split_once(':')) {
            let (kl, vt) = (k.trim().to_ascii_lowercase(), v.trim());
            acc |= kl == "sec-websocket-accept" && vt == expected;
            upg |= kl == "upgrade" && vt.eq_ignore_ascii_case("websocket");
            conn |= kl == "connection" && vt.to_ascii_lowercase().contains("upgrade");
        }
        let ok_status = status.contains(" 101 ") || status.ends_with(" 101");
        ensure(ok_status && acc && upg && conn, "WS handshake rejected")?;
        self.st.buf = self.st.buf.split_off(end + 4);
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

    fn try_pop_frame(&mut self) -> Result<Option<(bool, u8, Vec<u8>)>, String> {
        let buf = &mut self.st.buf;
        if buf.len() < 2 {
            return Ok(None);
        }
        let (fin, op, b) = ((buf[0] & 0x80) != 0, buf[0] & 0x0f, buf[1] & 0x7f);
        let mut hdr = 2usize;
        let len: usize = if b < 126 {
            b as usize
        } else {
            let ext = if b == 126 { 2 } else { 8 };
            if buf.len() < hdr + ext {
                return Ok(None);
            }
            let raw = &buf[hdr..hdr + ext];
            hdr += ext;
            usize::try_from(raw.iter().fold(0u64, |a, &x| (a << 8) | x as u64))
                .map_err(|_| "WS size")?
        };
        ensure(len <= MAX_WS_LEN, "WS frame too large")?;
        let mask_len = if (buf[1] & 0x80) != 0 { 4 } else { 0 };
        if buf.len() < hdr + mask_len + len {
            return Ok(None);
        }
        let mut payload = buf[hdr + mask_len..hdr + mask_len + len].to_vec();
        if mask_len == 4 {
            let mask = &buf[hdr..hdr + 4];
            payload
                .iter_mut()
                .enumerate()
                .for_each(|(i, x)| *x ^= mask[i & 3]);
        }
        buf.drain(..hdr + mask_len + len);
        Ok(Some((fin, op, payload)))
    }

    async fn read_text_until(&mut self, dl: Option<Instant>) -> Result<Option<String>, String> {
        loop {
            while let Some((fin, op, payload)) = self.try_pop_frame()? {
                match op {
                    0x8 => {
                        let _ = self
                            .write_frame(0x8, &payload[..payload.len().min(2)])
                            .await;
                        return Ok(None);
                    }
                    0x9 => {
                        self.write_frame(0xA, &payload).await?;
                        continue;
                    }
                    0xA => continue,
                    0..=2 => {
                        if op != 0 {
                            self.st.frag_op = Some(op);
                            self.st.frag_buf.clear();
                        } else {
                            ensure(self.st.frag_op.is_some(), "WS continuation")?;
                        }
                        ensure(
                            self.st.frag_buf.len() + payload.len() <= MAX_WS_LEN,
                            "WS overflow",
                        )?;
                        self.st.frag_buf.extend_from_slice(&payload);
                        if fin && self.st.frag_op.take() == Some(0x1) {
                            let bytes = std::mem::take(&mut self.st.frag_buf);
                            return String::from_utf8(bytes)
                                .map(Some)
                                .map_err(|_| "WS UTF-8".into());
                        }
                    }
                    _ => return Err("WS unsupported opcode".into()),
                }
            }
            self.read_sock(dl).await?;
        }
    }

    async fn cmd(
        &mut self,
        method: &'static str,
        params: Value,
        sid: Option<&str>,
    ) -> Result<u64, String> {
        let id = self.id;
        self.id += 1;
        let mut cmd = json!({ "id": id, "method": method, "params": params });
        if let Some(s) = sid {
            cmd["sessionId"] = Value::String(s.into());
        }
        self.write_frame(0x1, cmd.to_string().as_bytes()).await?;
        let sid_owned = sid.map(str::to_string);
        self.st.pending.insert(id, (method, sid_owned, None));
        Ok(id)
    }
}
