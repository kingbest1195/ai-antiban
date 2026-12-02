use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

#[cfg(any(test, feature = "test-support"))]
use crate::auditor::{Auditor, RiskReport};
#[cfg(any(test, feature = "test-support"))]
use crate::proxy::hold_queue::HoldQueue;
#[cfg(any(test, feature = "test-support"))]
use crate::state::AppState;

use super::diag;
use super::fingerprint::{default_udp_route_changed, is_default_udp_route_dropped};
#[cfg(any(test, feature = "test-support"))]
use super::types::{AUDIT_TIMEOUT_SECS, AuditFn, GuardIo, ProbeFn, ResolveFn};
use super::types::{
    Env, Gate, GuardCtx, NetworkGuard, PROBE_MIN_GAP_MS, ROUTE_CHECK_INTERVAL_MS, TickPlan,
};

struct RegularProbeInFlightGuard<'a>(&'a std::sync::atomic::AtomicBool);

impl<'a> RegularProbeInFlightGuard<'a> {
    fn try_enter(flag: &'a std::sync::atomic::AtomicBool) -> Option<Self> {
        (!flag.swap(true, Ordering::SeqCst)).then_some(Self(flag))
    }
}

impl Drop for RegularProbeInFlightGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

impl NetworkGuard {
    /// Starts the background monitor (call once from the Tauri setup hook).
    pub fn start(self: &Arc<Self>, ctx: GuardCtx) {
        self.register_self_weak();
        if !self.install_env(Env::from_ctx(ctx)) {
            return;
        }
        self.start_loop();
    }

    #[cfg(test)]
    pub(crate) fn start_with_env(self: &Arc<Self>, env: Env) {
        self.register_self_weak();
        self.install_env(env);
        self.start_loop();
    }

    /// Integration-test seam: installs an offline [`Env`] wired to `auditor.evaluate_all`,
    /// optional `probe`, and optional `resolve` without starting a wall-clock background loop;
    /// drive ticks deterministically via [`Self::tick_test`] or `ensure_fresh`.
    #[cfg(any(test, feature = "test-support"))]
    pub fn start_with_test_env(
        self: &Arc<Self>,
        auditor: Auditor,
        state: AppState,
        hold_queue: Arc<HoldQueue>,
        probe: Option<ProbeFn>,
        resolve: Option<ResolveFn>,
    ) {
        struct TestNoopIo;
        impl GuardIo for TestNoopIo {
            fn emit(&self, _event: &str, _payload: serde_json::Value) {}
            fn show_alert_popup(&self, _timing: Option<(String, Instant)>) {}
            fn hide_alert_popup(&self) {}
            fn tray_report(&self, _report: &RiskReport, _is_pinned: bool, _has_blocked: bool) {}
            fn tray_status(&self, _color: &str, _title: Option<&str>) {}
        }
        let audit_auditor = auditor.clone();
        let audit_state = state.clone();
        let audit: AuditFn = Arc::new(move |provider, force| {
            let (auditor, state) = (audit_auditor.clone(), audit_state.clone());
            Box::pin(async move { auditor.evaluate_all(provider, &state, force).await })
        });
        self.register_self_weak();
        let _ = self.install_env(Env {
            auditor,
            state,
            hold_queue,
            io: Arc::new(TestNoopIo),
            audit,
            probe,
            resolve,
            audit_timeout: Duration::from_secs(AUDIT_TIMEOUT_SECS),
        });
    }

    /// Deterministic integration-test driver for one full guard route/IP/audit tick.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn tick_test(self: &Arc<Self>) {
        self.register_self_weak();
        self.inner.lock().await.last_probe = None;
        if let Some(env) = self.env.get() {
            self.check_route_and_tick(env).await;
            self.wait_tick_settled_for_test().await;
        }
    }

    /// Integration-test driver to start the background `probe_loop` with a test `Env`.
    #[cfg(any(test, feature = "test-support"))]
    pub fn start_loop_for_test(self: &Arc<Self>) {
        self.register_self_weak();
        self.start_loop();
    }

    #[cfg(any(test, feature = "test-support"))]
    pub async fn reset_probe_timer_for_test(&self) {
        self.inner.lock().await.last_probe = None;
    }

    pub(super) fn start_loop(self: &Arc<Self>) {
        if self.loop_running.swap(true, Ordering::SeqCst) {
            return;
        }
        let guard = Arc::clone(self);
        let task = async move {
            let mut clock_jump = super::wake_grace::ClockJumpDetector::new();
            #[cfg(not(test))]
            let mut n: u64 = 0;
            #[cfg(not(test))]
            let mut sync_tracker = super::fingerprint::PeriodicSysproxySync::default();
            loop {
                if let Some(jump) = clock_jump.check() {
                    crate::diagnostics::record_startup(
                        "power",
                        &format!("clock_jump_{:?}_{:.1}s", jump.kind, jump.delta_secs),
                    );
                    guard.on_os_wake().await;
                }
                if let Some(env) = guard.env.get() {
                    let current_fp = guard.check_route_and_tick_with_fp(env).await;
                    #[cfg(not(test))]
                    {
                        let sysproxy_active = crate::sysproxy::is_sysproxy_active();
                        let os_pac_deferred = crate::sysproxy::is_os_pac_deferred();
                        let sync_busy = guard.sysproxy_sync_in_flight.load(Ordering::SeqCst);
                        let needs_refresh = !sync_busy
                            && sync_tracker.should_refresh(
                                &current_fp,
                                sysproxy_active,
                                os_pac_deferred,
                            );
                        let should_reconcile_prefs =
                            !sync_busy && !cfg!(target_os = "windows") && n.is_multiple_of(40);

                        if needs_refresh || should_reconcile_prefs {
                            if !guard.sysproxy_sync_in_flight.swap(true, Ordering::SeqCst) {
                                let guard_sync = Arc::clone(&guard);
                                let env_sync = env.clone();
                                tauri::async_runtime::spawn(async move {
                                    struct ResetFlag<'a>(&'a std::sync::atomic::AtomicBool);
                                    impl Drop for ResetFlag<'_> {
                                        fn drop(&mut self) {
                                            self.0.store(false, Ordering::SeqCst);
                                        }
                                    }
                                    let _reset = ResetFlag(&guard_sync.sysproxy_sync_in_flight);
                                    let _ = tokio::task::spawn_blocking(move || {
                                        if needs_refresh {
                                            crate::sysproxy::refresh_if_services_changed();
                                        }
                                        if should_reconcile_prefs {
                                            crate::sysproxy::reconcile_browser_pac_prefs(None);
                                        }
                                    })
                                    .await;
                                    let flags =
                                        crate::sysproxy::read_runtime_protection_flags().await;
                                    env_sync.auditor.set_protection_flags(flags);
                                });
                            }
                        } else if n.is_multiple_of(40) {
                            let flags = crate::sysproxy::read_runtime_protection_flags().await;
                            env.auditor.set_protection_flags(flags);
                        }
                    }
                    #[cfg(test)]
                    let _ = current_fp;
                }
                #[cfg(not(test))]
                {
                    n = n.wrapping_add(1);
                }
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_millis(ROUTE_CHECK_INTERVAL_MS)) => {}
                    _ = guard.wake_notify.notified() => {}
                }
            }
        };
        if tokio::runtime::Handle::try_current().is_ok() {
            tokio::spawn(task);
        } else {
            tauri::async_runtime::spawn(task);
        }
    }

    /// Stores the dependencies; `false` when they were already set.
    pub(super) fn install_env(&self, env: Env) -> bool {
        self.env.set(env).is_ok()
    }

    /// Cheap pre-flight check used by every new CONNECT (no-op when the monitor is not running).
    pub async fn ensure_fresh(self: &Arc<Self>) {
        self.register_self_weak();
        if let Some(env) = self.env.get() {
            self.check_route_and_tick(env).await;
        }
    }

    /// First part of a tick, under the `inner` lock (no network I/O).
    pub(super) async fn plan_tick(
        &self,
        env: &Env,
        current_fp: String,
        st_data: &crate::state::AppStateData,
        unrouted: &[&'static str],
    ) -> TickPlan {
        let mut inner = self.inner.lock().await;
        self.drain_pending_route_sync_locked(Some(env), &mut inner)
            .await;
        let deferred_dirty = if !inner.probe_in_flight && inner.audit_abort.is_none() {
            inner.deferred_recheck_fp.take().is_some()
        } else {
            false
        };
        let dirty = std::mem::take(&mut inner.route_dirty) || deferred_dirty;
        let dirty_since = inner.dirty_since.take();

        if inner
            .last_route_fp
            .as_ref()
            .is_some_and(|old| *old != current_fp)
        {
            crate::routing::net::clear_entry_dns_cache();
            crate::proxy::transit::invalidate_all_dns_caches();
            self.on_os_network_changed().await;
        }

        // A provider that just lost its route or re-enabled monitoring must be re-checked.
        let gained_unrouted = inner
            .last_unrouted
            .as_ref()
            .map(|prev| unrouted.iter().any(|p| !prev.contains(p)))
            .unwrap_or(false);
        if gained_unrouted {
            inner.handled_ip = None;
            inner.needs_reaudit = true;
        }
        inner.last_unrouted = Some(unrouted.to_vec());

        // Manual kill-switch: nothing to decide until the user lifts it.
        if self.is_manual_killswitch() {
            inner.last_route_fp = Some(current_fp);
            return TickPlan::Done;
        }

        // Every enabled provider has a fixed exit (or all disabled): local network changes are irrelevant.
        if unrouted.is_empty() {
            inner.last_route_fp = Some(current_fp);
            if self.gate() != Gate::Open
                || self.any_provider_gate_closed()
                || inner.pending.is_some()
                || env
                    .hold_queue
                    .has_active_non_checkout_alerts_or_holds()
                    .await
            {
                let had_non_checkout = inner.invalidate_alert().is_some()
                    || env
                        .hold_queue
                        .has_active_non_checkout_alerts_or_holds()
                        .await;
                self.restore_epoch.fetch_add(1, Ordering::SeqCst);
                let cancelled = env.hold_queue.cancel_all_superseded().await;
                self.set_gate(Gate::Open);
                if had_non_checkout || cancelled > 0 {
                    self.hide_popup(env);
                }
            }
            return TickPlan::Done;
        }

        if self.force_reaudit.swap(false, Ordering::SeqCst) {
            inner.handled_ip = None;
            inner.last_probe = None;
            inner.needs_reaudit = true;
        }

        if st_data.split_tunnel_mode {
            // In split-tunnel / PAC mode, general interface / 1.1.1.1 jitter is expected:
            // never hold gates in `Gate::Pending` (keep any explicit `Blocked` providers synced),
            // and run telemetry probes on regular cadence.
            inner.last_route_fp = Some(current_fp.clone());
            if self.any_provider_gate_pending() {
                self.sync_gates_with_state_and_pending(st_data, None);
            }
            if let Some(t) = inner.last_probe
                && t.elapsed() < Duration::from_millis(PROBE_MIN_GAP_MS)
            {
                return TickPlan::Done;
            }
            return TickPlan::ProbeRegular(current_fp);
        }

        let fp_moved = inner
            .last_route_fp
            .as_ref()
            .is_some_and(|old_fp| *old_fp != current_fp);
        let route_changed = if inner.baseline.is_some() {
            dirty || fp_moved
        } else {
            false
        };

        if route_changed {
            if !fp_moved {
                self.on_os_network_changed().await;
            }
            let default_moved = inner.default_route_moved
                || inner.last_route_fp.as_ref().is_some_and(|old_fp| {
                    default_udp_route_changed(old_fp, &current_fp)
                        || is_default_udp_route_dropped(&current_fp)
                });
            if fp_moved && let Some(ref old_fp) = inner.last_route_fp {
                diag::record_fp_change(old_fp, &current_fp);
            }
            inner.default_route_moved = default_moved;
            inner.last_route_fp = Some(current_fp.clone());
            if fp_moved {
                inner.last_fp_change_at = Some(Instant::now());
            }
            // Do not kill an already in-flight Pending probe/audit on intermediate utun/IPv6/DNS
            // flaps: record the latest fingerprint for deferred settling/re-check instead.
            let already_probing_pending = inner.probe_in_flight
                || (self.any_provider_gate_pending() && inner.audit_abort.is_some());
            if already_probing_pending {
                if !self.is_manual_killswitch()
                    && inner.pending_pause_ip_bind
                    && self.pause_mode() == super::types::PauseMode::UntilNetworkChange
                {
                    inner.paused_route_fp = Some(current_fp.clone());
                }
                inner.deferred_recheck_fp = Some(current_fp);
                return TickPlan::Done;
            }
            // Immediately freeze ONLY non-already-blocked enabled unrouted providers (Pending).
            return TickPlan::ProbeChanged(dirty_since.unwrap_or_else(Instant::now), current_fp);
        }

        inner.default_route_moved = false;
        inner.last_route_fp = Some(current_fp.clone());

        if inner.probe_in_flight || self.regular_probe_in_flight.load(Ordering::SeqCst) {
            return TickPlan::Done;
        }
        if let Some(t) = inner.last_probe
            && t.elapsed() < Duration::from_millis(PROBE_MIN_GAP_MS)
        {
            return TickPlan::Done;
        }
        inner.last_probe = Some(Instant::now());
        TickPlan::ProbeRegular(current_fp)
    }

    pub(super) async fn check_route_and_tick(self: &Arc<Self>, env: &Env) {
        let _ = self.check_route_and_tick_with_fp(env).await;
    }

    pub(super) async fn check_route_and_tick_with_fp(self: &Arc<Self>, env: &Env) -> String {
        self.register_self_weak();
        let tick_guard = self.tick_lock.lock().await;
        // Include external system proxy (`chained_proxy`) so switching Clash/v2rayN/Happ
        // triggers immediate re-audit and DNS cache invalidation even if local IP is unchanged.
        let current_fp = self.current_local_route_fingerprint();
        let st_data = env.state.get_data().await;
        let enabled_unrouted = st_data.enabled_unrouted_providers();
        self.unblock_disabled_and_routed(env, &st_data).await;
        // Capture before `plan_tick` transitions any gates.
        let was_blocked = self.any_provider_gate_blocked() || !st_data.blocked_providers.is_empty();

        match self
            .plan_tick(env, current_fp.clone(), &st_data, &enabled_unrouted)
            .await
        {
            TickPlan::Done => {}
            TickPlan::ProbeChanged(t0, planned_fp) => {
                // Window-first: freeze gates, emit risk-detected (`phase: detecting`),
                // and spawn the background probe + audit without holding `tick_lock` or `inner`.
                self.begin_changed_probe(env, t0, planned_fp, was_blocked)
                    .await;
            }
            TickPlan::ProbeRegular(planned_fp) => {
                let Some(_regular_guard) =
                    RegularProbeInFlightGuard::try_enter(&self.regular_probe_in_flight)
                else {
                    return current_fp;
                };
                drop(tick_guard);
                let mut fp_interval =
                    tokio::time::interval(Duration::from_millis(ROUTE_CHECK_INTERVAL_MS));
                fp_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                fp_interval.tick().await;
                let probe_fut = self.probe(env);
                tokio::pin!(probe_fut);
                let probed = loop {
                    tokio::select! {
                        res = &mut probe_fut => break Some(res),
                        _ = fp_interval.tick() => {
                            let cur_fp = self.current_local_route_fingerprint();
                            if default_udp_route_changed(&planned_fp, &cur_fp)
                                || is_default_udp_route_dropped(&cur_fp)
                            {
                                break None;
                            }
                        }
                    }
                };
                match probed {
                    Some(ip_opt) => {
                        self.apply_regular_probe_unlocked(env, ip_opt, &planned_fp, was_blocked)
                            .await;
                    }
                    None => {
                        self.on_os_network_changed().await;
                        self.handle_fp_moved_during_regular_probe(env, was_blocked)
                            .await;
                    }
                }
            }
        }
        current_fp
    }
}
