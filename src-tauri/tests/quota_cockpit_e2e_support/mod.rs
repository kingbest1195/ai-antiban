#![allow(dead_code)]

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener as AsyncTcpListener, TcpStream};
use tokio::task::JoinHandle;
use zastava_lib::auditor::quota_cockpit::ProviderBaseUrls;
use zastava_lib::commands::quota_cockpit::QuotaCockpitEnv;
use zastava_lib::routing::{Entry, EntryProto, Route};
use zastava_lib::state::{AppState, CleanProfileStatus, CleanRoomProfile, ProEntitlementStatus};
use zastava_lib::sysproxy::{force_os_dry_run, set_chained_proxy};

pub struct SysProxyLockGuard<'a> {
    _guard: tokio::sync::MutexGuard<'a, ()>,
}

impl Drop for SysProxyLockGuard<'_> {
    fn drop(&mut self) {
        set_chained_proxy(None);
    }
}

pub async fn acquire_sys_lock() -> SysProxyLockGuard<'static> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    force_os_dry_run();
    let guard = LOCK
        .get_or_init(|| tokio::sync::Mutex::new(()))
        .lock()
        .await;
    set_chained_proxy(None);
    SysProxyLockGuard { _guard: guard }
}

pub struct MockHttpServer {
    pub base_url: String,
    pub addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl MockHttpServer {
    pub fn start<F>(handler: F) -> Self
    where
        F: Fn(&str, &str) -> (u16, String) + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (hits_c, stop_c, handler) = (Arc::clone(&hits), Arc::clone(&stop), Arc::new(handler));
        let handle = std::thread::spawn(move || {
            while !stop_c.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 8192];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]).to_string();
                        let path = req
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("/");
                        let body = req.split("\r\n\r\n").nth(1).unwrap_or("");
                        hits_c.fetch_add(1, Ordering::SeqCst);
                        let (code, resp_body) = handler(path, body);
                        let reason = if code == 200 { "OK" } else { "Error" };
                        let resp = format!(
                            "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                            resp_body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.flush();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            base_url: format!("http://127.0.0.1:{}", addr.port()),
            addr,
            hits,
            stop,
            handle: Some(handle),
        }
    }

    pub fn hit_count(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for MockHttpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

pub struct MockForwardProxy {
    pub addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Drop for MockForwardProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MockForwardProxy {
    pub async fn spawn(target_addr: SocketAddr) -> Self {
        let listener = AsyncTcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_c = Arc::clone(&hits);
        let task = tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                let hits = Arc::clone(&hits_c);
                tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    let Ok(n) = client.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    hits.fetch_add(1, Ordering::SeqCst);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let method = parts.next().unwrap_or("GET");
                    let target = parts.next().unwrap_or("/");
                    let Ok(mut upstream) = TcpStream::connect(target_addr).await else {
                        let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                        return;
                    };
                    if method.eq_ignore_ascii_case("CONNECT") {
                        let _ = client
                            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                            .await;
                    } else {
                        let path = url::Url::parse(target)
                            .map(|u| match u.query() {
                                Some(q) => format!("{}?{q}", u.path()),
                                None => u.path().to_string(),
                            })
                            .unwrap_or_else(|_| target.to_string());
                        let rest = req.split_once("\r\n").map(|(_, r)| r).unwrap_or("");
                        let rewritten = format!("{method} {path} HTTP/1.1\r\n{rest}");
                        let _ = upstream.write_all(rewritten.as_bytes()).await;
                    }
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                });
            }
        });
        Self { addr, hits, task }
    }

    pub fn http_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn hit_count(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

pub fn make_local_http_route(id: &str, proxy_addr: SocketAddr) -> Route {
    Route {
        id: id.to_string(),
        label: "Test Local Route".to_string(),
        country: Some("NL".to_string()),
        exit_ip: None,
        expires_at: None,
        tier: None,
        quota_gb: None,
        issued_at: None,
        sub_url: None,
        grace_extended: false,
        entries: vec![Entry {
            proto: EntryProto::Http,
            host: "127.0.0.1".to_string(),
            port: proxy_addr.port(),
            username: None,
            password: None,
            sni: None,
        }],
        raw_key: format!("http://127.0.0.1:{}", proxy_addr.port()),
        enabled: true,
        added_at: 0,
    }
}

pub async fn bind_local_mock_route(state: &AppState, id: &str, proxy_addr: SocketAddr) {
    state
        .upsert_route(make_local_http_route(id, proxy_addr))
        .await
        .unwrap();
    state.set_default_route(Some(id)).await.unwrap();
}

pub fn make_cockpit_env(
    home: &Path,
    base_url: &str,
    ag_endpoints: Vec<String>,
    now: u64,
) -> QuotaCockpitEnv {
    QuotaCockpitEnv {
        home_dir: home.to_path_buf(),
        codex_home: home.join(".codex"),
        secret_dir: Some(home.to_path_buf()),
        base_urls: ProviderBaseUrls {
            deepseek: base_url.to_string(),
            openrouter: base_url.to_string(),
        },
        ag_endpoints,
        now_secs: Some(now),
        gateway_port: 0,
    }
}

pub fn make_clean_room(id: &str, label: &str, now: u64) -> CleanRoomProfile {
    CleanRoomProfile {
        id: id.to_string(),
        label: label.to_string(),
        provider: "anthropic".to_string(),
        browser_engine: "chrome".to_string(),
        bound_route_id: None,
        last_exit_ip: None,
        last_exit_country: None,
        status: CleanProfileStatus::Ready,
        created_at: now,
        last_opened_at: None,
        warmup_started_at: None,
        launchpad_step: 1,
        completed_checklist: vec![],
        post_payment_quarantine: None,
    }
}

pub fn activate_pro_in_state(data: &mut zastava_lib::state::AppStateData, now: u64) {
    data.v43.pro_entitlement.status = ProEntitlementStatus::Active;
    data.v43.pro_entitlement.plan = Some("pro".to_string());
    data.v43.pro_entitlement.expires_at = Some(now + 86_400 * 30);
    data.v43.pro_entitlement.grace_hours = 72;
}

pub fn write_codex_rollout(codex_home: &Path, pad_kb: usize, used_pct: f64, resets_at: u64) {
    let dir = codex_home.join("sessions/2026/12/15");
    fs::create_dir_all(&dir).unwrap();
    let file_path = dir.join("rollout-2026-12-15T16-00-00-test.jsonl");
    let mut content = String::new();
    let pad_line = "{\"type\":\"response_item\",\"payload\":{\"text\":\"привет-мир-тест-0123456789abcdef\"}}\n";
    let target_bytes = pad_kb * 1024;
    while content.len() < target_bytes {
        content.push_str(pad_line);
    }
    let event = serde_json::json!({
        "timestamp": "2026-12-15T16:10:00Z",
        "type": "event_msg",
        "payload": {
            "type": "token_count",
            "rate_limits": {
                "limit_id": "codex",
                "primary": { "used_percent": used_pct, "window_minutes": 300, "resets_at": resets_at },
                "secondary": { "used_percent": 44.0, "window_minutes": 10080, "resets_at": resets_at + 500_000 },
                "credits": { "has_credits": true, "unlimited": false, "balance": "12.50" },
                "plan_type": "plus"
            }
        }
    });
    content.push_str(&event.to_string());
    content.push('\n');
    fs::write(&file_path, content).unwrap();
}
