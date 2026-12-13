//! Background long-poll and event/heartbeat worker for `GuardBridge`.
//! Zero tasks are spawned and zero HTTP calls occur while `v42.guard_bridge.enabled == false`.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::time::{Duration, Instant};

use tauri::{Emitter, Manager};
use tokio::sync::{Mutex, broadcast, watch};
use tokio::task::JoinHandle;

use crate::auditor::Auditor;
use crate::auditor::geo_matrix::ProviderId;
use crate::proxy::{Gate, NetworkGuard};
use crate::routing::DIRECT_ROUTE_ID;
use crate::state::AppState;

use super::{
    GuardBridgeExecCtx, GuardBridgeHostOps, GuardCommandKind, compute_guard_protection_score,
    execute_command_with_ctx, is_permanent_client_error, poll_once, resolve_guard_api_base,
    sanitize_route_id, sanitize_safe_short_text, send_ack, send_event, send_heartbeat_with_uptime,
};

const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(60);
const POLL_RETRY_MIN: Duration = Duration::from_secs(2);
const POLL_RETRY_MAX: Duration = Duration::from_secs(30);
const MAX_CRITICAL_QUEUE: usize = 8;
const MAX_CRITICAL_ATTEMPTS: usize = 20;
const CRITICAL_RETRY_DELAYS: [Duration; 3] = [
    Duration::from_secs(2),
    Duration::from_secs(5),
    Duration::from_secs(10),
];

struct PendingCriticalEvent {
    event_type: &'static str,
    detail: serde_json::Value,
    attempts: usize,
}

fn critical_retry_delay(attempts: usize) -> Duration {
    CRITICAL_RETRY_DELAYS[attempts.saturating_sub(1).min(CRITICAL_RETRY_DELAYS.len() - 1)]
}

async fn build_killswitch_event_payload(state: &AppState, reason: &'static str) -> serde_json::Value {
    let data = state.get_data().await;
    let mut map = serde_json::Map::new();
    map.insert("reason".to_string(), serde_json::Value::String(reason.to_string()));
    map.insert("score".to_string(), serde_json::Value::from(compute_guard_protection_score(&data)));
    map.insert("blocked_leaks".to_string(), serde_json::Value::from(data.v42.survival.blocked_leaks_count));
    if let Some(raw_id) = data.default_route_id.as_deref().map(str::trim).filter(|id| !id.is_empty() && *id != DIRECT_ROUTE_ID) {
        if let Some(id) = sanitize_route_id(raw_id) {
            map.insert("route_id".to_string(), serde_json::Value::String(id));
        }
        if let Some(label) = data.routes.iter().find(|r| r.id == raw_id).and_then(|r| sanitize_safe_short_text(&r.label, 128)) {
            map.insert("route_label".to_string(), serde_json::Value::String(label));
        }
    }
    serde_json::Value::Object(map)
}

async fn build_route_degraded_event_payload(state: &AppState, route_id: &str) -> serde_json::Value {
    let data = state.get_data().await;
    let mut map = serde_json::Map::new();
    if let Some(clean_id) = sanitize_route_id(route_id) {
        map.insert("route_id".to_string(), serde_json::Value::String(clean_id));
    }
    if let Some(route) = data.routes.iter().find(|r| r.id == route_id) {
        if let Some(label) = sanitize_safe_short_text(&route.label, 128) {
            map.insert("route_label".to_string(), serde_json::Value::String(label));
        }
        if let Some(country) = route.country.as_deref().and_then(|c| sanitize_safe_short_text(c, 16)) {
            map.insert("country".to_string(), serde_json::Value::String(country));
        }
    }
    map.insert("reason".to_string(), serde_json::Value::String("route_unreachable".to_string()));
    serde_json::Value::Object(map)
}

struct ActiveHandle {
    creds: (String, String),
    stop_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

struct EventSubs {
    kill_rx: watch::Receiver<bool>,
    gate_rx: watch::Receiver<Gate>,
    provider_rxs: [watch::Receiver<Gate>; 4],
    degraded_rx: broadcast::Receiver<String>,
    initial_kill: bool,
    initial_blocked: bool,
}

pub struct GuardBridgeRuntime {
    state: AppState,
    guard: Arc<NetworkGuard>,
    started_at: Instant,
    gateway_port: AtomicU16,
    app: Mutex<Option<tauri::AppHandle>>,
    data_dir: Mutex<Option<PathBuf>>,
    auditor: Mutex<Option<Auditor>>,
    host_ops: Mutex<Option<Arc<dyn GuardBridgeHostOps>>>,
    active: Mutex<Option<ActiveHandle>>,
    running: AtomicBool,
}

impl GuardBridgeRuntime {
    pub fn new(state: AppState, guard: Arc<NetworkGuard>) -> Arc<Self> {
        Arc::new(Self {
            state,
            guard,
            started_at: Instant::now(),
            gateway_port: AtomicU16::new(0),
            app: Mutex::new(None),
            data_dir: Mutex::new(None),
            auditor: Mutex::new(None),
            host_ops: Mutex::new(None),
            active: Mutex::new(None),
            running: AtomicBool::new(false),
        })
    }

    pub async fn attach_app(&self, app: tauri::AppHandle, gateway_port: u16) {
        self.gateway_port.store(gateway_port, Ordering::SeqCst);
        if let Ok(dir) = app.path().app_data_dir() {
            *self.data_dir.lock().await = Some(dir);
        }
        *self.app.lock().await = Some(app);
    }

    pub async fn attach_services(
        &self,
        data_dir: Option<PathBuf>,
        auditor: Option<Auditor>,
        host_ops: Option<Arc<dyn GuardBridgeHostOps>>,
    ) {
        if data_dir.is_some() {
            *self.data_dir.lock().await = data_dir;
        }
        if auditor.is_some() {
            *self.auditor.lock().await = auditor;
        }
        if host_ops.is_some() {
            *self.host_ops.lock().await = host_ops;
        }
    }

    pub fn is_worker_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    fn uptime_seconds(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    pub async fn notify_event(&self, event_type: &str, detail: serde_json::Value) -> Result<bool, String> {
        send_event(&self.state, &self.guard, event_type, detail, self.gateway_port.load(Ordering::SeqCst)).await
    }

    pub async fn poll_and_handle_once(&self) -> Result<bool, String> {
        let port = self.gateway_port.load(Ordering::SeqCst);
        let Some(cmd) = poll_once(&self.state, port).await? else { return Ok(false); };
        let data_dir = self.data_dir.lock().await.clone();
        let auditor = self.auditor.lock().await.clone();
        let host_ops = self.host_ops.lock().await.clone();
        let ctx = GuardBridgeExecCtx {
            state: &self.state,
            guard: &self.guard,
            uptime_seconds: Some(self.uptime_seconds()),
            gateway_port: port,
            data_dir: data_dir.as_deref(),
            auditor: auditor.as_ref(),
            host_ops: host_ops.as_deref(),
        };
        let ack = execute_command_with_ctx(&cmd, &ctx).await;
        let _ = send_ack(&self.state, &ack, port).await;
        if ack.ok { self.emit_ui_updates(&cmd.kind).await; }
        Ok(true)
    }

    async fn emit_ui_updates(&self, kind: &GuardCommandKind) {
        let Some(app) = self.app.lock().await.clone() else { return; };
        match kind {
            GuardCommandKind::SwitchRoute { .. } | GuardCommandKind::SwitchProviderRoute { .. } => {
                let _ = app.emit("routes://changed", &());
                let _ = app.emit("tray://state-changed", &());
            }
            GuardCommandKind::EnableKillswitch => {
                let _ = app.emit("tray://killswitch-toggled", true);
                let _ = app.emit("tray://state-changed", &());
            }
            GuardCommandKind::CreateBunkerBackup => {
                let _ = app.emit("bunker://changed", &());
            }
            _ => {}
        }
        let _ = app.emit("guard-bridge://changed", &());
    }

    pub async fn sync_from_state(self: &Arc<Self>) {
        let data = self.state.get_data().await;
        let desired = if data.v42.guard_bridge.enabled {
            data.v42.guard_bridge.device_token_enc.as_deref().map(str::trim).filter(|t| !t.is_empty())
                .map(|tok| (resolve_guard_api_base(Some(&data.v42.guard_bridge.endpoint_url)), tok.to_string()))
        } else { None };
        let Some(creds) = desired else { self.stop().await; return; };
        let mut active = self.active.lock().await;
        if let Some(ref cur) = *active && cur.creds == creds && !cur.task.is_finished() { return; }
        if let Some(prev) = active.take() { let _ = prev.stop_tx.send(true); prev.task.abort(); }
        let mut kill_rx = self.guard.subscribe_killswitch();
        let mut gate_rx = self.guard.subscribe();
        let mut provider_rxs = [
            self.guard.subscribe_for(ProviderId::Anthropic),
            self.guard.subscribe_for(ProviderId::Openai),
            self.guard.subscribe_for(ProviderId::Gemini),
            self.guard.subscribe_for(ProviderId::Antigravity),
        ];
        let initial_kill = *kill_rx.borrow_and_update();
        let _ = *gate_rx.borrow_and_update();
        for rx in &mut provider_rxs { let _ = *rx.borrow_and_update(); }
        let subs = EventSubs {
            kill_rx, gate_rx, provider_rxs,
            degraded_rx: self.state.route_health().subscribe_degraded(),
            initial_kill, initial_blocked: self.guard.any_provider_gate_blocked(),
        };
        let (stop_tx, stop_rx) = watch::channel(false);
        let rt = Arc::clone(self);
        self.running.store(true, Ordering::SeqCst);
        let task = tokio::spawn(async move { rt.run_worker(stop_rx, subs).await; });
        *active = Some(ActiveHandle { creds, stop_tx, task });
    }

    pub async fn stop(&self) {
        let prev = self.active.lock().await.take();
        self.running.store(false, Ordering::SeqCst);
        if let Some(h) = prev { let _ = h.stop_tx.send(true); h.task.abort(); let _ = h.task.await; }
    }

    async fn run_worker(self: Arc<Self>, stop_rx: watch::Receiver<bool>, subs: EventSubs) {
        let (mut poll_stop, mut event_stop) = (stop_rx.clone(), stop_rx);
        let (rt_poll, rt_ev) = (Arc::clone(&self), Arc::clone(&self));
        tokio::join!(async move { rt_poll.poll_loop(&mut poll_stop).await; }, async move { rt_ev.event_loop(&mut event_stop, subs).await; });
        self.running.store(false, Ordering::SeqCst);
    }

    async fn poll_loop(&self, stop_rx: &mut watch::Receiver<bool>) {
        let mut backoff = POLL_RETRY_MIN;
        loop {
            if *stop_rx.borrow_and_update() { break; }
            let res = tokio::select! { biased; _ = wait_stop(stop_rx) => break, r = self.poll_and_handle_once() => r };
            match res {
                Ok(_) => backoff = POLL_RETRY_MIN,
                Err(_) => {
                    tokio::select! { biased; _ = wait_stop(stop_rx) => break, _ = tokio::time::sleep(backoff) => {} }
                    backoff = (backoff * 2).min(POLL_RETRY_MAX);
                }
            }
        }
    }

    async fn dispatch_or_queue_critical(
        &self,
        stop_rx: &mut watch::Receiver<bool>,
        queue: &mut VecDeque<PendingCriticalEvent>,
        next_retry: &mut Option<tokio::time::Instant>,
        event_type: &'static str,
        detail: serde_json::Value,
    ) -> bool {
        let port = self.gateway_port.load(Ordering::SeqCst);
        if queue.is_empty() {
            let res = tokio::select! {
                biased; _ = wait_stop(stop_rx) => return false,
                r = send_event(&self.state, &self.guard, event_type, detail.clone(), port) => r,
            };
            match res {
                Ok(_) => return true,
                Err(ref err) if is_permanent_client_error(err) => return true,
                Err(_) => {
                    queue.push_back(PendingCriticalEvent { event_type, detail, attempts: 1 });
                    *next_retry = Some(tokio::time::Instant::now() + critical_retry_delay(1));
                    return true;
                }
            }
        }
        if queue.len() >= MAX_CRITICAL_QUEUE { queue.pop_front(); }
        queue.push_back(PendingCriticalEvent { event_type, detail, attempts: 0 });
        if next_retry.is_none() {
            *next_retry = Some(tokio::time::Instant::now() + critical_retry_delay(1));
        }
        true
    }

    async fn flush_critical_queue(
        &self,
        stop_rx: &mut watch::Receiver<bool>,
        queue: &mut VecDeque<PendingCriticalEvent>,
        next_retry: &mut Option<tokio::time::Instant>,
    ) -> bool {
        while let Some(front) = queue.front_mut() {
            let port = self.gateway_port.load(Ordering::SeqCst);
            let res = tokio::select! {
                biased; _ = wait_stop(stop_rx) => return false,
                r = send_event(&self.state, &self.guard, front.event_type, front.detail.clone(), port) => r,
            };
            match res {
                Ok(_) => { queue.pop_front(); }
                Err(ref err) if is_permanent_client_error(err) => { queue.pop_front(); }
                Err(_) => {
                    front.attempts = front.attempts.saturating_add(1);
                    if front.attempts >= MAX_CRITICAL_ATTEMPTS { queue.pop_front(); continue; }
                    *next_retry = Some(tokio::time::Instant::now() + critical_retry_delay(front.attempts));
                    return true;
                }
            }
        }
        *next_retry = None;
        true
    }

    async fn send_immediate_heartbeat(&self, stop_rx: &mut watch::Receiver<bool>, port: u16) -> bool {
        tokio::select! {
            biased;
            _ = wait_stop(stop_rx) => false,
            _ = send_heartbeat_with_uptime(&self.state, &self.guard, port, Some(self.uptime_seconds())) => true,
        }
    }

    async fn event_loop(&self, stop_rx: &mut watch::Receiver<bool>, mut subs: EventSubs) {
        let (mut was_kill, mut was_blocked) = (subs.initial_kill, subs.initial_blocked);
        let mut critical_queue: VecDeque<PendingCriticalEvent> = VecDeque::with_capacity(MAX_CRITICAL_QUEUE);
        let mut next_retry: Option<tokio::time::Instant> = None;
        let mut hb = tokio::time::interval(HEARTBEAT_INTERVAL);
        hb.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        hb.tick().await;
        loop {
            let port = self.gateway_port.load(Ordering::SeqCst);
            tokio::select! {
                biased;
                _ = wait_stop(stop_rx) => break,
                res = subs.kill_rx.changed() => {
                    if res.is_err() { break; }
                    let now_kill = *subs.kill_rx.borrow_and_update();
                    if !was_kill && now_kill {
                        let detail = build_killswitch_event_payload(&self.state, "manual_killswitch").await;
                        if !self.dispatch_or_queue_critical(stop_rx, &mut critical_queue, &mut next_retry, "killswitch_tripped", detail).await { break; }
                    }
                    if was_kill != now_kill && !self.send_immediate_heartbeat(stop_rx, port).await { break; }
                    was_kill = now_kill;
                }
                ok = wait_any_gate_change(&mut subs.gate_rx, &mut subs.provider_rxs) => {
                    if !ok { break; }
                    let now_blocked = self.guard.any_provider_gate_blocked();
                    if !was_blocked && now_blocked && !self.guard.is_manual_killswitch() {
                        let detail = build_killswitch_event_payload(&self.state, "auto_guard_blocked").await;
                        if !self.dispatch_or_queue_critical(stop_rx, &mut critical_queue, &mut next_retry, "killswitch_tripped", detail).await { break; }
                    }
                    if was_blocked != now_blocked && !self.send_immediate_heartbeat(stop_rx, port).await { break; }
                    was_blocked = now_blocked;
                }
                res = subs.degraded_rx.recv() => {
                    if let Ok(route_id) = res {
                        let detail = build_route_degraded_event_payload(&self.state, &route_id).await;
                        if !self.dispatch_or_queue_critical(stop_rx, &mut critical_queue, &mut next_retry, "route_degraded", detail).await { break; }
                        if !self.send_immediate_heartbeat(stop_rx, port).await { break; }
                    }
                }
                _ = sleep_until_opt(next_retry) => {
                    if !self.flush_critical_queue(stop_rx, &mut critical_queue, &mut next_retry).await { break; }
                }
                _ = hb.tick() => {
                    let _ = send_heartbeat_with_uptime(&self.state, &self.guard, port, Some(self.uptime_seconds())).await;
                }
            }
        }
    }
}

async fn wait_any_gate_change(gate_rx: &mut watch::Receiver<Gate>, provider_rxs: &mut [watch::Receiver<Gate>; 4]) -> bool {
    let [r0, r1, r2, r3] = provider_rxs;
    let res = tokio::select! {
        r = gate_rx.changed() => r, r = r0.changed() => r, r = r1.changed() => r, r = r2.changed() => r, r = r3.changed() => r,
    };
    let _ = *gate_rx.borrow_and_update();
    for rx in [r0, r1, r2, r3] { let _ = *rx.borrow_and_update(); }
    res.is_ok()
}

async fn sleep_until_opt(target: Option<tokio::time::Instant>) {
    match target { Some(t) => tokio::time::sleep_until(t).await, None => std::future::pending::<()>().await }
}

async fn wait_stop(stop_rx: &mut watch::Receiver<bool>) {
    while !*stop_rx.borrow_and_update() { if stop_rx.changed().await.is_err() { break; } }
}
