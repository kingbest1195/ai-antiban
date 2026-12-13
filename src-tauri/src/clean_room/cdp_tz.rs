//! RFC 6455 loopback CDP client for Windows Chromium timezone sync (`Emulation.setTimezoneOverride`).

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio::sync::watch;

use super::cdp_ws::{CANCEL, FRAME_TIMEOUT, WsFrameState, handshake, read_text_until, write_frame};

pub const DEVTOOLS_ACTIVE_PORT_FILE: &str = "DevToolsActivePort";
const SET_TZ: &str = "Emulation.setTimezoneOverride";
const SET_AA: &str = "Target.setAutoAttach";
const NEED_TZ: u8 = 1;
const NEED_AA: u8 = 2;
const SYNC_TIMEOUT: Duration = Duration::from_millis(1500);
const NAV_TIMEOUT: Duration = Duration::from_secs(4);
const POLL_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_RECONNECT_FAILURES: u32 = 5;

/// Returns `true` for Cloudflare Turnstile / anti-bot challenge OOPIFs and sub-targets that
/// must never receive `Target.attachToTarget`, `Target.setAutoAttach`, or `Emulation.setTimezoneOverride`.
pub fn is_excluded_cdp_target(target_type: &str, url: &str) -> bool {
    if target_type == "browser" {
        return false;
    }
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    let host = url::Url::parse(&lower)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_default();
    if host == "challenges.cloudflare.com"
        || host.ends_with(".challenges.cloudflare.com")
        || host == "turnstile.cloudflare.com"
        || host.ends_with(".turnstile.workers.dev")
    {
        return true;
    }
    (host == "cloudflare.com" || host.ends_with(".cloudflare.com"))
        && (lower.contains("/cdn-cgi/challenge-platform") || lower.contains("/turnstile"))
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

async fn read_devtools_port(
    file: &Path,
    poll_timeout: Duration,
    rx: &mut watch::Receiver<bool>,
) -> Result<Option<(u16, String)>, String> {
    let deadline = Instant::now() + poll_timeout;
    loop {
        if *rx.borrow() {
            return Ok(None);
        }
        if let Ok(raw) = tokio::fs::read_to_string(file).await {
            let mut lines = raw.lines().map(str::trim).filter(|l| !l.is_empty());
            if let (Some(ps), Some(ws)) = (lines.next(), lines.next())
                && let Ok(port) = ps.parse::<u16>()
                && port > 0
                && ws.starts_with('/')
            {
                return Ok(Some((port, ws.to_string())));
            }
        }
        let rem = deadline
            .checked_duration_since(Instant::now())
            .ok_or("DevToolsActivePort timeout")?;
        tokio::select! {
            _ = rx.changed() => return Ok(None),
            _ = tokio::time::sleep(rem.min(Duration::from_millis(50))) => {}
        }
    }
}

pub async fn run_cdp_tz_sync_with_url(
    profile_dir: &Path,
    timezone_id: &str,
    target_url: Option<&str>,
    poll_timeout: Duration,
    rx: &mut watch::Receiver<bool>,
) -> Result<bool, String> {
    let file = profile_dir.join(DEVTOOLS_ACTIVE_PORT_FILE);
    let Some((mut port, mut path)) = read_devtools_port(&file, poll_timeout, rx).await? else {
        return Ok(false);
    };
    let initial_url = target_url
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .map(str::to_string);
    let mut ever_connected = false;
    let mut navigated = false;
    let mut reconnect_failures = 0u32;

    loop {
        if *rx.borrow() {
            return Ok(navigated);
        }
        let s = match tokio::select! {
            _ = rx.changed() => return Ok(navigated),
            r = TcpStream::connect(("127.0.0.1", port)) => r,
        } {
            Ok(stream) => stream,
            Err(err) => {
                if !ever_connected {
                    return Err(err.to_string());
                }
                reconnect_failures += 1;
                if reconnect_failures >= MAX_RECONNECT_FAILURES {
                    crate::diagnostics::record(
                        "clean_room:cdp_tz",
                        &format!("CDP reconnect limit reached after WS EOF: {err}"),
                    );
                    return Ok(navigated);
                }
                let backoff = Duration::from_millis(60 * (1u64 << reconnect_failures.min(3)));
                tokio::select! {
                    _ = rx.changed() => return Ok(navigated),
                    _ = tokio::time::sleep(backoff) => {}
                }
                if let Ok(Some((p, ws_path))) =
                    read_devtools_port(&file, Duration::from_millis(200), rx).await
                {
                    port = p;
                    path = ws_path;
                }
                continue;
            }
        };

        let pending_url = if navigated { None } else { initial_url.clone() };
        let mut ws = WsConn {
            s,
            rx,
            tz: timezone_id,
            id: 1,
            pending_url,
            st: State::default(),
        };
        if let Err(err) = handshake(&mut ws.s, ws.rx, &mut ws.st.ws.buf, port, &path).await {
            if err == CANCEL {
                return Ok(navigated);
            }
            if !ever_connected {
                return Err(err);
            }
            reconnect_failures += 1;
            if reconnect_failures >= MAX_RECONNECT_FAILURES {
                return Ok(navigated);
            }
            let backoff = Duration::from_millis(60 * (1u64 << reconnect_failures.min(3)));
            tokio::select! {
                _ = ws.rx.changed() => return Ok(navigated),
                _ = tokio::time::sleep(backoff) => {}
            }
            continue;
        }
        ever_connected = true;
        reconnect_failures = 0;

        let res = ws.run_session().await;
        navigated |= ws.st.navigated;
        match res {
            Err(ref e) if e == CANCEL => return Ok(navigated),
            Err(e)
                if initial_url.is_some()
                    && !navigated
                    && e == "initial page target attach timeout" =>
            {
                return Err(e);
            }
            Ok(()) | Err(_) => {
                if *rx.borrow() {
                    return Ok(navigated);
                }
                crate::diagnostics::record(
                    "clean_room:cdp_tz",
                    "CDP WebSocket disconnected (WS EOF), attempting reconnect",
                );
                tokio::select! {
                    _ = rx.changed() => return Ok(navigated),
                    _ = tokio::time::sleep(Duration::from_millis(60)) => {}
                }
                if let Ok(Some((p, ws_path))) =
                    read_devtools_port(&file, Duration::from_millis(200), rx).await
                {
                    port = p;
                    path = ws_path;
                }
            }
        }
    }
}

#[derive(Default)]
struct State {
    ws: WsFrameState,
    pending: HashMap<u64, (&'static str, Option<String>, Option<String>)>,
    sessions: HashMap<String, (bool, u8, bool, Instant)>,
    seen: HashSet<String>,
    synced: HashSet<String>,
    detach_after_resume: HashSet<String>,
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
    async fn run_session(&mut self) -> Result<(), String> {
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
            let raw = match read_text_until(&mut self.s, self.rx, &mut self.st.ws, next_dl).await {
                Ok(Some(t)) => t,
                Ok(None) => return Ok(()),
                Err(e) if e == FRAME_TIMEOUT => continue,
                Err(e) if e == CANCEL => {
                    let _ = write_frame(&mut self.s, 0x8, &1000u16.to_be_bytes()).await;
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
                    let url = p["targetInfo"]["url"].as_str().unwrap_or("");
                    let wfd = p["waitingForDebugger"].as_bool() == Some(true);
                    self.on_attached(sid, ttype, url, wfd).await?;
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
                    let url = info["url"].as_str().unwrap_or("");
                    let attached = info["attached"].as_bool() == Some(true);
                    if tt != "browser"
                        && !is_excluded_cdp_target(tt, url)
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
                self.on_attached(sid, ttype_opt.as_deref().unwrap_or("page"), "", false)
                    .await?;
            } else if method == "Runtime.runIfWaitingForDebugger"
                && let Some(sid) = sid_opt.as_deref()
                && self.st.detach_after_resume.remove(sid)
            {
                self.cmd("Target.detachFromTarget", json!({ "sessionId": sid }), None)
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

    async fn on_attached(
        &mut self,
        sid: &str,
        ttype: &str,
        url: &str,
        waiting: bool,
    ) -> Result<(), String> {
        if is_excluded_cdp_target(ttype, url) {
            crate::diagnostics::record(
                "clean_room:cdp_tz",
                &format!("skipped excluded CDP target ({ttype}): {url}"),
            );
            if waiting {
                self.st.detach_after_resume.insert(sid.to_string());
                self.cmd("Runtime.runIfWaitingForDebugger", json!({}), Some(sid))
                    .await?;
            } else {
                self.cmd("Target.detachFromTarget", json!({ "sessionId": sid }), None)
                    .await?;
            }
            return Ok(());
        }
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
        write_frame(&mut self.s, 0x1, cmd.to_string().as_bytes()).await?;
        let sid_owned = sid.map(str::to_string);
        self.st.pending.insert(id, (method, sid_owned, None));
        Ok(id)
    }
}
