//! Internal state types, probe helpers, watchdog/poller task spawners, and elevated
//! helper stop orchestration shared by [`super::sidecar_core::SidecarCore`].

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::process::Child;
use tokio::sync::{Mutex, watch};
use tokio::task::JoinHandle;

use super::backend::{
    TunnelChannelStatus, TunnelConfig, TunnelDnsJournalPort, TunnelLifecycleState,
    TunnelLiveSnapshot, TunnelStatus, TunnelStatusCallback,
};
use super::clash_api::ClashApiClient;
use super::failover::{CompiledSidecarSetup, FailoverTier, classify_channel_status};
use super::outline_prefix::OutlinePrefixForwarder;
use super::sidecar::read_helper_pid_metadata;
use crate::state::FailoverPolicy;

pub(super) struct PollerHandle {
    pub cancel_tx: watch::Sender<bool>,
    pub task: JoinHandle<()>,
}

#[derive(Clone)]
pub(super) struct ElevatedHelperSession {
    pub pid_file: PathBuf,
    pub stop_flag_path: PathBuf,
    pub secret_file: Option<PathBuf>,
    pub controller_port: u16,
    pub controller_secret: String,
    pub pid_liveness_check: Option<Arc<dyn Fn(u32) -> bool + Send + Sync>>,
}

pub(super) enum SidecarProcessHandle {
    Direct(Option<Child>),
    ElevatedHelper(ElevatedHelperSession),
}

pub(super) fn is_helper_pid_alive(
    pid: u32,
    check: Option<&Arc<dyn Fn(u32) -> bool + Send + Sync>>,
) -> bool {
    if let Some(f) = check {
        return f(pid);
    }
    #[cfg(target_os = "windows")]
    {
        crate::win_native::process::is_pid_alive(pid)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = pid;
        true
    }
}

pub(super) fn build_probe_client(timeout: Duration) -> Option<reqwest::Client> {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(timeout)
        .build()
        .ok()
}

pub(super) async fn probe_controller_version(
    client: &reqwest::Client,
    port: u16,
    secret: &str,
) -> bool {
    let mut req = client.get(format!("http://127.0.0.1:{port}/version"));
    if !secret.is_empty() {
        req = req.bearer_auth(secret);
    }
    req.send().await.is_ok_and(|r| r.status().is_success())
}

#[derive(Default)]
pub(super) struct SidecarInner {
    pub status: TunnelStatus,
    pub child: Option<Child>,
    pub helper_session: Option<ElevatedHelperSession>,
    pub forwarders: Vec<OutlinePrefixForwarder>,
    pub clash_api: Option<ClashApiClient>,
    pub primary_node: Option<String>,
    pub node_tiers: BTreeMap<String, FailoverTier>,
    pub failover_policy: FailoverPolicy,
    pub is_pro_allowed: bool,
    pub runtime_config_path: Option<PathBuf>,
    pub last_compiled_yaml: Option<String>,
    pub intentional_stop: bool,
    pub last_emitted: Option<TunnelLiveSnapshot>,
}

impl SidecarInner {
    pub fn take_changed(&mut self) -> Option<TunnelStatus> {
        let snap = TunnelLiveSnapshot::from(&self.status);
        let prev = self
            .last_emitted
            .get_or_insert_with(TunnelLiveSnapshot::default);
        if *prev == snap {
            None
        } else {
            *prev = snap;
            Some(self.status.clone())
        }
    }

    pub fn clear_runtime(&mut self) {
        self.status.channel_status = TunnelChannelStatus::Inactive;
        self.status.mixed_port = None;
        self.status.controller_addr = None;
        self.status.active_node = None;
        self.status.available_nodes.clear();
        self.status.tun_elevated = false;
        self.clash_api = None;
        self.primary_node = None;
    }

    pub fn apply_setup(
        &mut self,
        setup: CompiledSidecarSetup,
        cfg: &TunnelConfig,
        tun_elevated: bool,
    ) {
        self.status.channel_status = setup.channel;
        self.status.active_node = setup.active_node.clone();
        self.status.available_nodes = setup.available_nodes;
        self.status.tun_elevated = tun_elevated;
        self.status.fail_closed_active = false;
        self.status.last_error = None;
        self.last_compiled_yaml = Some(setup.yaml);
        self.forwarders = setup.forwarders;
        self.primary_node = setup.active_node;
        self.node_tiers = setup.node_tiers;
        self.failover_policy = cfg.failover_policy;
        self.is_pro_allowed = cfg.is_pro_allowed;
    }

    pub fn apply_unexpected_exit(&mut self, reason: &str) -> Option<TunnelStatus> {
        self.child = None;
        self.helper_session = None;
        self.status.state = TunnelLifecycleState::Error;
        self.clear_runtime();
        self.status.fail_closed_active = true;
        self.status.last_error = Some(reason.to_string());
        self.take_changed()
    }

    pub fn recompute_live_channel(&mut self) {
        let policy = if self.is_pro_allowed {
            self.failover_policy
        } else {
            FailoverPolicy::Manual
        };
        let (primary, active, tiers) = (
            self.primary_node.clone(),
            self.status.active_node.clone(),
            &self.node_tiers,
        );
        self.status.channel_status =
            classify_channel_status(policy, primary.as_deref(), active.as_deref(), |name| {
                tiers.get(name).is_some_and(|t| t.is_backup_tier())
            });
    }
}

/// Tracks consecutive watchdog `/version` probe failures before declaring tunnel dead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct WatchdogStreak {
    consecutive_failures: u32,
    threshold: u32,
}

impl WatchdogStreak {
    pub(super) const DEFAULT_THRESHOLD: u32 = 5;

    pub(super) fn new(threshold: u32) -> Self {
        Self {
            consecutive_failures: 0,
            threshold: threshold.max(1),
        }
    }

    pub(super) fn record_success(&mut self) {
        self.consecutive_failures = 0;
    }

    /// Records a failed probe; returns `true` once consecutive failures reach `threshold`.
    pub(super) fn record_failure(&mut self) -> bool {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        self.consecutive_failures >= self.threshold
    }
}

pub(super) fn spawn_watchdog_task(
    runtime_dir: PathBuf,
    inner: Arc<Mutex<SidecarInner>>,
    dns_journal: Arc<dyn TunnelDnsJournalPort>,
    poller: Arc<std::sync::Mutex<Option<PollerHandle>>>,
    callback: Arc<std::sync::Mutex<Option<TunnelStatusCallback>>>,
) -> JoinHandle<()> {
    let probe_client = build_probe_client(Duration::from_millis(1500));
    tokio::spawn(async move {
        let (mut saw_pid_file, mut ticks) = (false, 0u32);
        let mut streak = WatchdogStreak::new(WatchdogStreak::DEFAULT_THRESHOLD);
        loop {
            tokio::time::sleep(Duration::from_millis(200)).await;
            ticks = ticks.wrapping_add(1);
            let (mut exited, mut probe_target) = (None, None);
            {
                let mut g = inner.lock().await;
                if g.intentional_stop {
                    break;
                } else if let Some(child) = g.child.as_mut() {
                    match child.try_wait() {
                        Ok(Some(st)) => {
                            exited = Some(g.apply_unexpected_exit(&format!(
                                "sidecar exited unexpectedly: {st}"
                            )))
                        }
                        Ok(None) => {}
                        Err(e) => {
                            exited = Some(
                                g.apply_unexpected_exit(&format!("sidecar watchdog error: {e}")),
                            )
                        }
                    }
                } else if let Some(session) = g.helper_session.clone() {
                    if let Some(reason) = check_helper_liveness(&session, &mut saw_pid_file) {
                        exited = Some(g.apply_unexpected_exit(&reason));
                    } else if ticks.is_multiple_of(10) {
                        probe_target = Some((session.controller_port, session.controller_secret));
                    }
                } else {
                    break;
                }
            }
            if exited.is_none()
                && let (Some(client), Some((port, secret))) = (probe_client.as_ref(), probe_target)
            {
                if probe_controller_version(client, port, &secret).await {
                    streak.record_success();
                } else if streak.record_failure() {
                    let mut g = inner.lock().await;
                    if g.intentional_stop || g.helper_session.is_none() {
                        break;
                    }
                    exited = Some(
                        g.apply_unexpected_exit("elevated tunnel controller stopped responding"),
                    );
                }
            }
            if let Some(ch) = exited {
                abort_poller(&poller, false).await;
                super::unix_orphan::remove_sidecar_pid_file(&runtime_dir);
                emit_callback(&callback, ch);
                let _ = dns_journal.rollback();
                break;
            }
        }
    })
}

pub(super) fn spawn_failover_poller_task(
    clash_api: ClashApiClient,
    inner: Arc<Mutex<SidecarInner>>,
    callback: Arc<std::sync::Mutex<Option<TunnelStatusCallback>>>,
    interval: Duration,
) -> PollerHandle {
    let (cancel_tx, mut cancel_rx) = watch::channel(false);
    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                changed = cancel_rx.changed() => if changed.is_err() || *cancel_rx.borrow() { break; },
                _ = tokio::time::sleep(interval) => {}
            }
            if *cancel_rx.borrow() {
                break;
            }
            let Ok(group) = clash_api.get_group_status("ZASTAVA_PROXY").await else {
                continue;
            };
            if *cancel_rx.borrow() {
                break;
            }
            let changed = {
                let mut g = inner.lock().await;
                if g.intentional_stop || g.status.state != TunnelLifecycleState::Running {
                    break;
                }
                if !group.all.is_empty() {
                    g.status.available_nodes = group.all;
                }
                if let Some(now) = group.now.filter(|s| !s.trim().is_empty()) {
                    g.status.active_node = Some(now);
                }
                g.recompute_live_channel();
                g.take_changed()
            };
            emit_callback(&callback, changed);
        }
    });
    PollerHandle { cancel_tx, task }
}

fn check_helper_liveness(
    session: &ElevatedHelperSession,
    saw_pid_file: &mut bool,
) -> Option<String> {
    if let Some(meta) = read_helper_pid_metadata(&session.pid_file) {
        *saw_pid_file = true;
        if !is_helper_pid_alive(meta.helper_pid, session.pid_liveness_check.as_ref())
            || !is_helper_pid_alive(meta.mihomo_pid, session.pid_liveness_check.as_ref())
        {
            return Some("elevated tunnel helper or mihomo exited unexpectedly".to_string());
        }
    } else if *saw_pid_file && !session.pid_file.exists() {
        return Some("elevated tunnel helper exited unexpectedly".to_string());
    }
    None
}

pub(super) async fn abort_poller(
    poller: &std::sync::Mutex<Option<PollerHandle>>,
    await_task: bool,
) {
    let taken = poller.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(p) = taken {
        let _ = p.cancel_tx.send(true);
        p.task.abort();
        if await_task {
            let _ = p.task.await;
        }
    }
}

pub(super) async fn stop_elevated_helper_session(session: &ElevatedHelperSession) -> bool {
    let meta = read_helper_pid_metadata(&session.pid_file);
    let port = meta
        .as_ref()
        .map(|m| m.controller_port)
        .filter(|&p| p > 0)
        .unwrap_or(session.controller_port);
    if port > 0 {
        let secret = session.controller_secret.clone();
        let patched = tokio::task::spawn_blocking(move || {
            super::clash_api::patch_tun_enabled_sync(port, &secret, false).is_ok()
        })
        .await
        .unwrap_or(false);
        if patched {
            tokio::time::sleep(super::wintun_helper_ops::TUN_DISABLE_SETTLE_DELAY).await;
        }
    }
    let _ = tokio::fs::write(&session.stop_flag_path, b"stop\n").await;
    let mut exited = false;
    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline {
        let pid_gone = !session.pid_file.exists();
        let helper_dead = meta.as_ref().is_none_or(|m| {
            !is_helper_pid_alive(m.helper_pid, session.pid_liveness_check.as_ref())
        });
        if pid_gone && helper_dead {
            exited = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    if exited {
        let _ = tokio::fs::remove_file(&session.stop_flag_path).await;
        let _ = tokio::fs::remove_file(&session.pid_file).await;
    }
    if let Some(ref secret_file) = session.secret_file {
        let _ = tokio::fs::remove_file(secret_file).await;
    }
    exited
}

pub(super) fn emit_callback(
    slot: &std::sync::Mutex<Option<TunnelStatusCallback>>,
    status: Option<TunnelStatus>,
) {
    let Some(st) = status else { return };
    if let Some(f) = slot
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .cloned()
    {
        f(st);
    }
}

#[cfg(test)]
#[path = "sidecar_core_helpers_tests.rs"]
mod tests;
