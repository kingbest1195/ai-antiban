use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;
#[cfg(any(test, feature = "test-support"))]
use std::time::Duration;
use std::time::Instant;

use tokio::task::JoinHandle;

use crate::proxy::hold_queue::PHASE_DETECTING;
use crate::state::KNOWN_PROVIDERS;

use super::diag;
use super::policy::{all_pinned_or_excepted_for, any_blocked_pinned_or_excepted_for, ips_equal};
use super::types::{Baseline, Env, Gate, GuardCtx, Inner, NetworkGuard};

pub(super) fn format_effective_upstream_key(
    proxy_url: Option<String>,
    active_node: Option<String>,
) -> Option<String> {
    match (proxy_url, active_node) {
        (Some(p), Some(n)) => Some(format!("{p}#node:{n}")),
        (Some(p), None) => Some(p),
        (None, Some(n)) => Some(format!("node:{n}")),
        (None, None) => None,
    }
}

/// Resolves the canonical upstream key shared by `NetworkGuard` route fingerprint checks
/// (`orchestrator`) and per-CONNECT pre-checks (`server::connect`) so active Core Tunnel
/// traffic never triggers `upstream=changed` ping-pong aborts.
pub fn resolve_effective_upstream_key(chained_proxy: Option<&str>) -> Option<String> {
    let proxy_url = crate::auditor::network::NetworkResolver::effective_local_proxy_url_from(
        crate::tunnel::active_mixed_port_addr(),
        chained_proxy.map(ToString::to_string),
    );
    format_effective_upstream_key(proxy_url, crate::tunnel::active_tunnel_node())
}

impl NetworkGuard {
    #[cfg(test)]
    pub(super) fn local_route_fingerprint_with(
        &self,
        proxy_url: Option<String>,
        active_node: Option<String>,
    ) -> String {
        let upstream = format_effective_upstream_key(proxy_url, active_node);
        self.compute_route_fp(upstream.as_deref())
    }

    /// Computes the current local route fingerprint, isolating unit tests from global
    /// `sysproxy::set_chained_proxy` mutations in parallel `sysproxy` unit test threads.
    pub(super) fn current_local_route_fingerprint(&self) -> String {
        #[cfg(test)]
        let chained: Option<String> = None;
        #[cfg(not(test))]
        let chained = crate::sysproxy::get_chained_proxy();
        let upstream = resolve_effective_upstream_key(chained.as_deref());
        self.compute_route_fp(upstream.as_deref())
    }

    /// Fast synchronous check (<0.1ms, zero subprocesses) returning `true` when the local
    /// route/DNS/interface fingerprint differs from `last_route_fp` or `route_dirty` is set.
    pub fn has_route_fingerprint_changed(&self) -> bool {
        let Ok(g) = self.inner.try_lock() else {
            return false;
        };
        if g.route_dirty {
            return true;
        }
        let Some(ref last_fp) = g.last_route_fp else {
            return false;
        };
        self.current_local_route_fingerprint() != *last_fp
    }

    #[cfg(test)]
    pub(crate) async fn seed_route_fingerprint_for_test(&self, fp: String) {
        let mut g = self.inner.lock().await;
        g.last_route_fp = Some(fp);
        g.route_dirty = false;
    }

    #[cfg(test)]
    pub(crate) fn current_local_route_fingerprint_for_test(&self) -> String {
        self.current_local_route_fingerprint()
    }

    /// True when the route moved (or a CONNECT flagged it) while a probe was in flight. Such a
    /// probe may have travelled over the old route, so it must never open the gate: the gate is
    /// kept closed and the next tick (fingerprint differs / `route_dirty`) handles the change.
    pub(super) fn probe_is_stale(&self, inner: &Inner, planned_fp: &str) -> bool {
        let stale = inner.route_dirty
            || inner.deferred_recheck_fp.is_some()
            || self.current_local_route_fingerprint() != planned_fp;
        if stale && self.gate() == Gate::Open {
            self.set_gate(Gate::Pending);
        }
        stale
    }

    pub(super) async fn unblock_disabled_and_routed(
        &self,
        env: &Env,
        st: &crate::state::AppStateData,
    ) {
        if self.is_manual_killswitch() {
            return;
        }
        let enabled_unrouted = st.enabled_unrouted_providers();
        for p in KNOWN_PROVIDERS {
            if st.blocked_providers.contains(p) && !enabled_unrouted.contains(&p) {
                let _ = env.state.unblock_provider(p).await;
            }
        }
    }

    pub async fn tick(self: &Arc<Self>, ctx: &GuardCtx) {
        match self.env.get() {
            Some(env) => self.check_route_and_tick(env).await,
            None => self.check_route_and_tick(&Env::from_ctx(ctx.clone())).await,
        }
    }

    /// Waits for an asynchronous `ProbeChanged` probe task to finish (test helper).
    #[cfg(any(test, feature = "test-support"))]
    pub async fn wait_probe_settled_for_test(&self) {
        for _ in 0..200 {
            if !self.inner.lock().await.probe_in_flight && !self.is_verify_in_flight() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// Waits for an asynchronous probe, background audit, and baseline verification to finish.
    #[cfg(any(test, feature = "test-support"))]
    pub(super) async fn wait_tick_settled_for_test(&self) {
        for _ in 0..400 {
            let busy = {
                let inner = self.inner.lock().await;
                inner.probe_in_flight || inner.audit_abort.is_some()
            };
            if !busy && !self.is_verify_in_flight() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// Integration-test seam: seeds a trusted baseline and matching route fingerprint without
    /// installing `Env` (so `ensure_fresh` stays a no-op when testing `connect.rs` pre-checks).
    #[cfg(any(test, feature = "test-support"))]
    pub async fn seed_baseline_for_test(&self, ip: &str, cc: &str, upstream_key: Option<&str>) {
        let mut inner = self.inner.lock().await;
        inner.baseline = Some(Baseline {
            ip: ip.to_string(),
            country: Some(cc.to_string()),
            trusted: true,
        });
        inner.last_route_fp = Some(self.compute_route_fp(upstream_key));
        inner.route_dirty = false;
    }

    /// Persists "the previous temporary session allowances belonged to the old network" in the
    /// background. Neither `trusted_exceptions` nor `blocked_providers` is cleared here:
    /// persistent exceptions always survive network switches, and `apply_audit_outcome_locked`
    /// keeps or silently unblocks `blocked_providers` based on the new network's audit.
    pub(super) fn clear_old_if_ip_changed(
        self: &Arc<Self>,
        env: &Env,
        old_baseline: Option<&Baseline>,
        new_ip: &str,
    ) -> Option<JoinHandle<()>> {
        old_baseline
            .is_some_and(|b| !ips_equal(&b.ip, new_ip))
            .then(|| self.spawn_clear_old_network_state(env))
    }

    pub(super) fn spawn_clear_old_network_state(self: &Arc<Self>, env: &Env) -> JoinHandle<()> {
        let state = env.state.clone();
        tokio::spawn(async move {
            let _ = state.clear_session_allowed_providers().await;
        })
    }

    pub(super) fn collect_was_blocked_set(
        &self,
        inner: &Inner,
        st: &crate::state::AppStateData,
    ) -> HashSet<String> {
        let mut set = self.currently_blocked_set(st);
        if let Some(p) = inner.pending.as_ref() {
            for b in &p.already_blocked_providers {
                set.insert((*b).to_string());
            }
        }
        set
    }

    pub(super) async fn handle_change_locked(
        self: &Arc<Self>,
        env: &Env,
        inner: &mut Inner,
        new_ip: String,
        t0: Instant,
    ) {
        self.drain_pending_route_sync_locked(Some(env), inner).await;
        if inner
            .observed_ip
            .as_deref()
            .is_some_and(|obs| !ips_equal(obs, &new_ip))
        {
            inner.reset_transient_pinned_backoff();
        }
        let st = env.state.get_data().await;
        self.unblock_disabled_and_routed(env, &st).await;
        let enabled_unrouted = st.enabled_unrouted_providers();
        if enabled_unrouted.is_empty() {
            // Every enabled provider is routed (or all providers disabled): local network change
            // does not trigger alerts or block traffic, nor hide an active PayShield checkout alert.
            let had_alert = inner.invalidate_alert().is_some()
                || env
                    .hold_queue
                    .has_active_non_checkout_alerts_or_holds()
                    .await;
            self.restore_epoch.fetch_add(1, Ordering::SeqCst);
            let cancelled = env.hold_queue.cancel_all_superseded().await;
            inner.handled_ip = Some(new_ip);
            inner.needs_reaudit = false;
            self.sync_gates_with_state_and_pending(&st, None);
            if had_alert || cancelled > 0 {
                self.hide_popup(env);
            }
            return;
        }

        let old = inner.baseline.clone();
        let all_pinned = all_pinned_or_excepted_for(&st, &enabled_unrouted, &new_ip);
        let has_blocked_pin_match =
            any_blocked_pinned_or_excepted_for(&st, &enabled_unrouted, &new_ip);
        let paused_until_change = self.pause_mode() == super::types::PauseMode::UntilNetworkChange;
        // Never abort/restart an in-flight audit or already-handled check for the exact same IP
        // unless `needs_reaudit` was explicitly armed, pause is re-checking a changed IP, or a
        // blocked provider matches pin/exception.
        if !inner.needs_reaudit
            && !has_blocked_pin_match
            && (!paused_until_change || inner.paused_ip.as_deref() == Some(new_ip.as_str()))
            && (inner
                .pending
                .as_ref()
                .is_some_and(|p| p.target_ip == new_ip)
                || (old.as_ref().map(|b| b.ip.as_str()) == Some(new_ip.as_str())
                    && inner.handled_ip.as_deref() == Some(new_ip.as_str())))
        {
            self.sync_gates_with_state_and_pending(&st, inner.pending.as_ref());
            return;
        }

        // Fast-path 1 & 2: persistent trusted exception or return-to-pinned IP with non-sanctioned geo.
        if self
            .try_fast_restore_pinned_or_excepted_locked(
                env,
                inner,
                &st,
                &enabled_unrouted,
                &new_ip,
                false,
            )
            .await
        {
            return;
        }

        // Capture which enabled unrouted providers are ALREADY blocked before touching gates,
        // then freeze ONLY allowed enabled unrouted providers to Pending while auditing runs.
        let was_blocked_set = self.collect_was_blocked_set(inner, &st);
        let already_blocked_vec: Vec<&'static str> = enabled_unrouted
            .iter()
            .copied()
            .filter(|p| was_blocked_set.contains(*p))
            .collect();
        let non_blocked: Vec<&'static str> = enabled_unrouted
            .iter()
            .copied()
            .filter(|p| !was_blocked_set.contains(*p))
            .collect();

        self.freeze_providers_pending_quiet(&st, &non_blocked, &was_blocked_set);
        if !non_blocked.is_empty() {
            diag::record_gate_freeze("confirmed_ip_change", &non_blocked);
            diag::record_tunnel_abort("confirmed_ip_change");
        }
        let keep_visible_detecting = inner.popup_shown_alert_id.is_some()
            && inner.pending.as_ref().is_some_and(|p| p.alert_emitted)
            && env
                .hold_queue
                .current_alert()
                .is_some_and(|a| a.phase == PHASE_DETECTING);
        self.abort_active_tunnels();
        if let Some(p) = inner.invalidate_alert() {
            env.hold_queue.remove(&p.id).await;
        }
        env.auditor.resolver.invalidate_direct_cache().await;

        // Instant alert-first for AskPopup when at least one enabled unrouted provider was open
        // and the new IP is not pinned/excepted; silent/pinned modes keep zero popup and load
        // the audit asynchronously under `Pending.target_ip` protection (no 1s probe starvation!).
        if st.interception_behavior == crate::state::InterceptionBehavior::AskPopup
            && !all_pinned
            && !non_blocked.is_empty()
        {
            self.alert_first_locked(
                env,
                inner,
                new_ip,
                &old,
                &enabled_unrouted,
                &non_blocked,
                &already_blocked_vec,
                keep_visible_detecting,
                t0,
            )
            .await;
            return;
        }

        if all_pinned {
            self.hide_popup(env);
        }
        self.spawn_silent_audit_locked(
            env,
            inner,
            new_ip,
            &st,
            &enabled_unrouted,
            &non_blocked,
            &already_blocked_vec,
            all_pinned,
            t0,
        )
        .await;
    }
}
