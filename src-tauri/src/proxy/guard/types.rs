use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::Weak;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tauri::Emitter;
use tokio::sync::{Mutex, watch};
use tokio::task::{AbortHandle, JoinHandle};

use crate::auditor::geo_matrix::ProviderId;
use crate::auditor::{Auditor, NetworkTelemetry, RiskReport};
use crate::proxy::hold_queue::HoldQueue;
use crate::state::AppState;

/// Fast kernel routing / interface / DNS table check interval (250ms cadence).
pub const ROUTE_CHECK_INTERVAL_MS: u64 = 250;
/// Remote IP probe interval when route fingerprint has not changed.
pub const PROBE_INTERVAL_MS: u64 = 1000;
/// Minimum gap between two remote HTTP probes.
pub const PROBE_MIN_GAP_MS: u64 = 1000;
/// How long an established tunnel may stall before it is dropped (looks like a dead network).
pub const MAX_STALL_SECS: u64 = 90;
/// Upper bound for the audit of a new network; a longer audit counts as failed (traffic stays blocked).
pub const AUDIT_TIMEOUT_SECS: u64 = 25;
/// Pseudo provider id used for network-wide holds.
pub const ALL_PROVIDERS: &str = "all";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    /// Traffic flows normally.
    Open,
    /// Network changed, waiting for the user's decision.
    Pending,
    /// User refused the new network: traffic stays frozen until the IP is restored or confirmed.
    Blocked,
}

/// Protection pause mode tracked by [`NetworkGuard`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PauseMode {
    /// Active protection / normal operation (no global pause engaged).
    None,
    /// Traffic stays paused/blocked until the next network interface or exit IP change (or cache invalidation).
    UntilNetworkChange,
    /// Manual kill-switch: stays blocked across network changes until explicitly released.
    Manual,
}

/// Snapshot of [`NetworkGuard`]'s current gate, pause mode, and `gate_reason`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardPauseStatus {
    pub paused: bool,
    pub mode: PauseMode,
    pub gate: String,
    pub gate_reason: Option<String>,
    pub manual_killswitch: bool,
    #[serde(default)]
    pub pending_providers: Vec<String>,
    #[serde(default)]
    pub blocked_providers: Vec<String>,
    /// True when a ready/failed risk-alert popup is currently active in `HoldQueue`.
    #[serde(default)]
    pub has_active_risk_alert: bool,
}

/// Payload emitted on `guard://recovered-to-trusted` when traffic recovers to a trusted/pinned IP.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GuardRecoveredPayload {
    pub ip: String,
    pub country: Option<String>,
    pub pinned: bool,
    pub restored_count: usize,
}

#[derive(Clone)]
pub struct GuardCtx {
    pub auditor: Auditor,
    pub state: AppState,
    pub hold_queue: Arc<HoldQueue>,
    pub app: tauri::AppHandle,
}

type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// Audit of one provider (`force_refresh` = fresh geo lookup). Production: `Auditor::evaluate_all`;
/// tests substitute it to control timing and failures.
pub type AuditFn =
    Arc<dyn Fn(ProviderId, bool) -> BoxFuture<Result<RiskReport, String>> + Send + Sync>;
/// Fetches the current egress IP; `None` when offline. Production: [`NetworkGuard::probe_ip`].
pub type ProbeFn = Arc<dyn Fn() -> BoxFuture<Option<String>> + Send + Sync>;
/// Egress telemetry for a manual override (`accept_current`). Production: the resolver.
pub type ResolveFn = Arc<dyn Fn() -> BoxFuture<Result<NetworkTelemetry, String>> + Send + Sync>;
/// Test-support override for computing the local route fingerprint.
#[cfg(any(test, feature = "test-support"))]
pub type RouteFpFn = Arc<dyn Fn(Option<&str>) -> String + Send + Sync>;
/// Outcome of [`audit_all`]: one entry per provider in the fixed order anthropic, openai, gemini.
pub type AuditResults = Vec<(ProviderId, Result<RiskReport, String>)>;

/// Everything the guard does to the outside world besides the gate itself (events, windows, tray).
/// Window and tray work must happen on the main thread: implementations dispatch there.
pub(crate) trait GuardIo: Send + Sync {
    fn emit(&self, event: &str, payload: serde_json::Value);
    /// Shows the alert popup; `timing` = `(alert id, detection instant)` for `ZASTAVA_TIMING`.
    fn show_alert_popup(&self, timing: Option<(String, Instant)>);
    fn show_alert_popup_if_main_unfocused(&self) {}
    fn hide_alert_popup(&self);
    fn tray_report(&self, report: &RiskReport, is_pinned: bool, has_blocked: bool);
    fn tray_status(&self, color: &str, title: Option<&str>);
    fn tray_guard_status(&self, _status: &GuardPauseStatus) {}
}

pub(super) struct TauriIo {
    app: tauri::AppHandle,
}

impl GuardIo for TauriIo {
    fn emit(&self, event: &str, payload: serde_json::Value) {
        let _ = self.app.emit(event, payload);
    }

    fn show_alert_popup(&self, timing: Option<(String, Instant)>) {
        crate::proxy::popup_port::show_alert_popup(&self.app, timing);
    }

    fn show_alert_popup_if_main_unfocused(&self) {
        let app = self.app.clone();
        let _ = self.app.run_on_main_thread(move || {
            let main_focused = tauri::Manager::get_webview_window(&app, "main")
                .and_then(|w| w.is_focused().ok())
                .unwrap_or(false);
            if !main_focused {
                crate::proxy::popup_port::show_alert_popup(
                    &app,
                    Some(("recovered".to_string(), Instant::now())),
                );
            }
        });
    }

    fn hide_alert_popup(&self) {
        crate::proxy::popup_port::hide_alert_popup(&self.app);
    }

    fn tray_report(&self, report: &RiskReport, is_pinned: bool, has_blocked: bool) {
        crate::proxy::popup_port::update_tray_from_report(
            &self.app,
            report,
            is_pinned,
            has_blocked,
        );
    }

    fn tray_status(&self, color: &str, title: Option<&str>) {
        crate::proxy::popup_port::update_tray_status(&self.app, color, title);
    }

    fn tray_guard_status(&self, status: &GuardPauseStatus) {
        crate::proxy::popup_port::update_tray_from_guard_status(&self.app, status);
    }
}

/// Dependencies of the guard once it runs (built from [`GuardCtx`]; tests build their own).
#[derive(Clone)]
pub(crate) struct Env {
    pub(super) auditor: Auditor,
    pub(super) state: AppState,
    pub(super) hold_queue: Arc<HoldQueue>,
    pub(super) io: Arc<dyn GuardIo>,
    pub(super) audit: AuditFn,
    pub(super) probe: Option<ProbeFn>,
    pub(super) resolve: Option<ResolveFn>,
    pub(super) audit_timeout: Duration,
}

impl Env {
    pub(super) fn from_ctx(ctx: GuardCtx) -> Self {
        let (auditor, state) = (ctx.auditor.clone(), ctx.state.clone());
        let audit: AuditFn = Arc::new(move |provider, force| {
            let (auditor, state) = (auditor.clone(), state.clone());
            Box::pin(async move { auditor.evaluate_all(provider, &state, force).await })
        });
        Self {
            auditor: ctx.auditor,
            state: ctx.state,
            hold_queue: ctx.hold_queue,
            io: Arc::new(TauriIo { app: ctx.app }),
            audit,
            probe: None,
            resolve: None,
            audit_timeout: Duration::from_secs(AUDIT_TIMEOUT_SECS),
        }
    }

    pub(super) async fn resolve_telemetry(&self) -> Result<NetworkTelemetry, String> {
        match &self.resolve {
            Some(resolve) => resolve().await,
            None => self.auditor.resolve_direct(false).await,
        }
    }

    pub(super) fn emit<T: Serialize>(&self, event: &str, payload: &T) {
        self.io.emit(
            event,
            serde_json::to_value(payload).unwrap_or(serde_json::Value::Null),
        );
    }
}

#[derive(Clone)]
pub(super) struct Baseline {
    pub(super) ip: String,
    pub(super) country: Option<String>,
    /// True only if the baseline was either user-confirmed or verified non-sanctioned.
    /// Prevents a VPN drop back to an initial sanctioned IP (e.g. RU at boot) from auto-opening the gate.
    pub(super) trusted: bool,
}

pub(super) struct Pending {
    pub(super) id: String,
    /// `Inner::epoch` at the moment this alert was registered.
    pub(super) epoch: u64,
    /// Target egress IP this pending audit / alert was started for (prevents 1s probe loops
    /// from aborting and restarting an in-flight audit for the same IP).
    pub(super) target_ip: String,
    /// Telemetry of the new network; `None` until the audit has finished (or when it failed).
    pub(super) tel: Option<NetworkTelemetry>,
    /// Background clean-up of the old network's session allowances. Whoever decides for this
    /// alert awaits it first, so the clean-up can never land after the decision's own writes.
    pub(super) clear_old_state: Option<JoinHandle<()>>,
    /// Newly affected enabled unrouted providers whose verdict requires blocking/holding.
    pub(super) affected_providers: Vec<&'static str>,
    /// Providers that were already blocked before this check (preserved if user allows newly affected ones).
    pub(super) already_blocked_providers: Vec<&'static str>,
    /// Enabled unrouted providers whose audit passed (`no_critical_and_geo_ok` or trusted exception).
    pub(super) healthy_providers: Vec<&'static str>,
    /// True once an alert popup has been emitted/queued to `HoldQueue` and UI.
    pub(super) alert_emitted: bool,
}

#[derive(Default)]
pub(super) struct Inner {
    pub(super) baseline: Option<Baseline>,
    pub(super) observed_ip: Option<String>,
    /// IP of the network the user has already been asked about (avoids popup loops).
    pub(super) handled_ip: Option<String>,
    pub(super) pending: Option<Pending>,
    pub(super) last_probe: Option<Instant>,
    pub(super) last_route_fp: Option<String>,
    /// Unrouted enabled providers seen on the previous tick (a provider becoming unrouted/enabled re-arms checks).
    pub(super) last_unrouted: Option<Vec<&'static str>>,
    /// Set when a provider unbinds its route or re-enables monitoring so same-IP ticks do not skip re-audit.
    pub(super) needs_reaudit: bool,
    /// Grows on every change / accept / restore / withdrawn alert. A background audit or a
    /// decision is applied only while its alert id AND epoch are still the current ones.
    pub(super) epoch: u64,
    /// `check_route_fingerprint_sync` saw the route change and already closed the gate: the next
    /// tick must handle it at once (no `PROBE_MIN_GAP_MS` wait).
    pub(super) route_dirty: bool,
    /// When `route_dirty` was raised (only for the `ZASTAVA_TIMING` log).
    pub(super) dirty_since: Option<Instant>,
    /// Timestamp of the last observed route fingerprint change (for burst settling).
    pub(super) last_fp_change_at: Option<Instant>,
    /// Latest route fingerprint seen while an in-flight `ProbeChanged` probe or audit was running.
    pub(super) deferred_recheck_fp: Option<String>,
    /// Background audit of the current alert (cancelled when the alert is superseded).
    pub(super) audit_abort: Option<AbortHandle>,
    /// True while a `ProbeChanged` background probe task is actively resolving the egress IP.
    pub(super) probe_in_flight: bool,
    /// Background probe+audit task for `ProbeChanged` (cancelled on newer route change or kill-switch).
    pub(super) probe_abort: Option<AbortHandle>,
    /// Background `verify_and_restore_baseline` task (cancelled on newer route change or alert invalidation).
    pub(super) verify_abort: Option<AbortHandle>,
    /// Exit IP currently being verified by `verify_abort`.
    pub(super) verify_ip: Option<String>,
    /// Exit IP on which `PauseMode::UntilNetworkChange` was engaged (unchanged ticks stay paused).
    pub(super) paused_ip: Option<String>,
    /// True when `PauseMode::UntilNetworkChange` was engaged during `phase: "detecting"` before
    /// the new route's egress IP was resolved; the first completed probe on `paused_route_fp`
    /// binds `paused_ip = Some(probed_ip)` without clearing the pause or re-opening the popup.
    pub(super) pending_pause_ip_bind: bool,
    /// Route fingerprint active when `pending_pause_ip_bind` was armed.
    pub(super) paused_route_fp: Option<String>,
    /// Consecutive failed regular IP probes while default UDP route was unchanged.
    pub(super) consecutive_probe_failures: u32,
    /// True when the pending `route_dirty` / `ProbeChanged` transition saw a default UDP route move/drop.
    pub(super) default_route_moved: bool,
    /// Alert id for which `show_alert_popup` was already triggered (prevents duplicate shows).
    pub(super) popup_shown_alert_id: Option<String>,
    /// Last popup reason key and timestamp — survives `invalidate_alert()` to throttle UUID flaps.
    pub(super) last_popup_reason_key: Option<String>,
    pub(super) last_popup_shown_at: Option<Instant>,
    /// True when `PauseMode::UntilNetworkChange` was entered by a transient offline drop (not user block).
    pub(super) paused_due_to_offline: bool,
    /// Alert id whose `PHASE_DETECTING` preloader was hidden by the UI (e.g. 5s timeout);
    /// blocks duplicate `PHASE_DETECTING` re-shows while allowing `ready`/`failed` to re-open.
    pub(super) popup_hidden_detecting_id: Option<String>,
    /// Monotonic pause epoch bumped whenever pause/manual killswitch is engaged.
    pub(super) pause_epoch: u64,
    /// Consecutive transient pinned-provider errors on the current IP (drives backoff).
    pub(super) transient_pinned_reaudit_streak: u32,
    /// Earliest instant for the next re-audit after repeated transient pinned errors.
    pub(super) transient_pinned_backoff_until: Option<tokio::time::Instant>,
    /// Timestamp of the most recent `regular_probe_offline` gate freeze / tunnel abort.
    pub(super) last_regular_probe_offline_at: Option<Instant>,
    /// Total `regular_probe_offline` freeze/abort transitions recorded on this guard.
    pub(super) regular_probe_offline_events: u64,
}

impl Inner {
    /// Withdraws the current alert: its id and epoch stop being valid, its probe/audit is cancelled.
    /// The caller removes the returned alert from the hold queue.
    pub(super) fn invalidate_alert(&mut self) -> Option<Pending> {
        self.epoch = self.epoch.wrapping_add(1);
        self.probe_in_flight = false;
        if let Some(abort) = self.probe_abort.take() {
            abort.abort();
        }
        if let Some(abort) = self.audit_abort.take() {
            abort.abort();
        }
        if let Some(abort) = self.verify_abort.take() {
            abort.abort();
        }
        self.verify_ip = None;
        self.popup_shown_alert_id = None;
        self.popup_hidden_detecting_id = None;
        self.pending.take()
    }

    /// Withdraws the current alert and cancels any in-flight audit while allowing an already
    /// running `ProbeChanged` IP probe to finish so it can bind `paused_ip` for
    /// `PauseMode::UntilNetworkChange`.
    pub(super) fn invalidate_alert_keep_probe(&mut self) -> Option<Pending> {
        self.epoch = self.epoch.wrapping_add(1);
        if let Some(abort) = self.audit_abort.take() {
            abort.abort();
        }
        if let Some(abort) = self.verify_abort.take() {
            abort.abort();
        }
        self.verify_ip = None;
        self.popup_shown_alert_id = None;
        self.popup_hidden_detecting_id = None;
        self.pending.take()
    }

    pub(super) fn is_current(&self, id: &str, epoch: u64) -> bool {
        self.epoch == epoch
            && self
                .pending
                .as_ref()
                .is_some_and(|p| p.id == id && p.epoch == epoch)
    }

    pub(super) fn trusted_baseline_ip(&self) -> Option<&str> {
        self.baseline
            .as_ref()
            .filter(|b| b.trusted)
            .map(|b| b.ip.as_str())
    }

    pub(super) fn is_transient_pinned_backoff_active(&self) -> bool {
        self.transient_pinned_backoff_until
            .is_some_and(|until| tokio::time::Instant::now() < until)
    }

    pub(super) fn transient_pinned_backoff_expired(&self) -> bool {
        self.transient_pinned_backoff_until
            .is_some_and(|until| tokio::time::Instant::now() >= until)
    }

    pub(super) fn reset_transient_pinned_backoff(&mut self) {
        self.transient_pinned_reaudit_streak = 0;
        self.transient_pinned_backoff_until = None;
    }

    pub(super) fn arm_transient_pinned_reaudit(&mut self, ip: &str) {
        self.transient_pinned_reaudit_streak =
            self.transient_pinned_reaudit_streak.saturating_add(1);
        let delay = match self.transient_pinned_reaudit_streak {
            0 | 1 => Duration::ZERO,
            2 => Duration::from_secs(2),
            3 => Duration::from_secs(5),
            4 => Duration::from_secs(10),
            _ => Duration::from_secs(30),
        };
        if delay.is_zero() {
            self.transient_pinned_backoff_until = None;
            self.handled_ip = None;
            self.needs_reaudit = true;
        } else {
            self.transient_pinned_backoff_until = Some(tokio::time::Instant::now() + delay);
            self.handled_ip = Some(ip.to_string());
            self.needs_reaudit = false;
        }
    }
}

pub struct NetworkGuard {
    pub(super) gate_tx: watch::Sender<Gate>,
    /// Per-provider automatic gates so a critical verdict on one unrouted provider does not
    /// freeze or block unrelated healthy providers.
    pub(super) provider_gates: HashMap<ProviderId, watch::Sender<Gate>>,
    pub(super) tunnel_abort_tx: watch::Sender<u64>,
    /// Manual kill-switch. Unlike the automatic gate it also stops routed providers.
    pub(super) kill_tx: watch::Sender<bool>,
    /// Process-exit tunnel abort flag: stops ALL tunnels (`FollowGate`, `KillSwitchOnly`, `transit_tunnel`).
    pub(super) shutdown_abort_tx: watch::Sender<bool>,
    /// Serialises every gate write with the kill flag: while the manual kill-switch is engaged the
    /// gate can never be anything but `Blocked`, no matter which task (tick, accept, restore,
    /// popup resolution) races with it.
    pub(super) gate_lock: std::sync::Mutex<()>,
    pub(super) pause_mode: std::sync::Mutex<PauseMode>,
    pub(super) gate_reason: std::sync::Mutex<Option<String>>,
    pub(super) inner: Mutex<Inner>,
    /// One route check at a time (as when `inner` was held across the probe): a CONNECT waits for
    /// the check in flight and then sees its verdict. `inner` itself is only held in short sections.
    pub(super) tick_lock: Mutex<()>,
    pub(super) env: OnceLock<Env>,
    pub(super) self_weak: OnceLock<Weak<NetworkGuard>>,
    pub(super) wake_notify: Arc<tokio::sync::Notify>,
    pub(super) loop_running: AtomicBool,
    /// Prevents concurrent `ProbeRegular` runs from `ensure_fresh()` and `probe_loop`.
    pub(super) regular_probe_in_flight: AtomicBool,
    /// Prevents overlapping background `refresh_if_services_changed` / `reconcile_browser_pac_prefs` runs.
    #[cfg_attr(test, allow(dead_code))]
    pub(super) sysproxy_sync_in_flight: AtomicBool,
    /// Lock-free re-audit flag set by `kick_reaudit` / `sync_provider_route_change` /
    /// `sync_provider_monitoring_enabled` so signals are never dropped when `inner` is locked.
    pub(super) force_reaudit: AtomicBool,
    /// Lock-free queue of `(provider, routed)` route-change syncs applied as soon as `inner` is
    /// acquired (`plan_tick`, `finish_audit`, `sync_gates_with_state`, etc.).
    pub(super) pending_route_sync: std::sync::Mutex<HashMap<String, bool>>,
    /// Monotonic epoch bumped whenever the guard cleanly restores or accepts a network.
    /// Per-provider `HoldQueue` entries record this epoch on registration so expired 60s holds
    /// from an earlier network cannot re-block after recovery.
    pub(super) restore_epoch: AtomicU64,
    /// Non-zero while `verify_and_restore_baseline` or `spawn_verify_restored_baseline` is active.
    pub(super) verify_in_flight: AtomicUsize,
    pub(super) client: reqwest::Client,
    /// Cached client configured with the current `chained_proxy` so ticks do not rebuild it.
    pub(super) chained_client: std::sync::Mutex<Option<(String, reqwest::Client)>>,
    pub(super) wake_grace: std::sync::Mutex<super::wake_grace::WakeGraceState>,
    pub(super) ai_dna: OnceLock<crate::state::AiDnaStore>,
    #[cfg(any(test, feature = "test-support"))]
    pub(super) test_fp_fn: std::sync::Mutex<Option<RouteFpFn>>,
}

impl Default for NetworkGuard {
    fn default() -> Self {
        Self::new()
    }
}

/// What the first (short, locked) part of a tick decided.
pub(super) enum TickPlan {
    Done,
    /// The route changed (or was reported changed by a CONNECT): probe at once, ignore the min gap.
    ProbeChanged(Instant, String),
    /// Regular periodic probe. Both carry the route fingerprint the plan was made for.
    ProbeRegular(String),
}

pub(super) struct NetworkAlertSpec<'a> {
    pub(super) existing_id: Option<String>,
    pub(super) target_ip: String,
    pub(super) tel: Option<crate::auditor::NetworkTelemetry>,
    pub(super) clear_old_state: Option<JoinHandle<()>>,
    pub(super) affected_providers: &'a [&'static str],
    pub(super) already_blocked_providers: &'a [&'static str],
    pub(super) healthy_providers: &'a [&'static str],
    pub(super) provider: ProviderId,
    pub(super) report: Option<RiskReport>,
    pub(super) network_change: crate::proxy::hold_queue::NetworkChange,
    pub(super) phase: &'a str,
    pub(super) gate_reason: String,
    pub(super) timing_label: &'static str,
    pub(super) emit_pause_status: bool,
    pub(super) emit_network_changed: bool,
    pub(super) popup_already_visible: bool,
    pub(super) t0: Instant,
}
