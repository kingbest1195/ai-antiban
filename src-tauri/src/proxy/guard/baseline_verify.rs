use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use super::audit_summary::{audit_enabled, summarize_for_state};
use super::baseline_restore::VerifyInFlightGuard;
use super::policy::all_pinned_or_excepted_for;
use super::types::{Env, Inner, NetworkGuard};

impl NetworkGuard {
    /// Returns the most recently observed egress IP, if any.
    pub async fn current_observed_ip(&self) -> Option<String> {
        let inner = self.inner.lock().await;
        inner
            .observed_ip
            .clone()
            .or_else(|| inner.baseline.as_ref().map(|b| b.ip.clone()))
    }

    /// Emits the current `GuardPauseStatus` (including `has_active_risk_alert`) to the tray and UI.
    pub fn notify_pause_status(&self) {
        self.emit_pause_status();
    }

    /// Returns `true` when any background baseline verification task is currently active.
    pub(super) fn is_verify_in_flight(&self) -> bool {
        self.verify_in_flight.load(Ordering::SeqCst) > 0
    }

    /// Non-blocking check whether a route transition, probe, or baseline verification is active.
    pub fn is_network_transition_active(&self) -> bool {
        self.any_provider_gate_pending()
            || self.is_verify_in_flight()
            || self
                .inner
                .try_lock()
                .is_ok_and(|g| g.probe_in_flight || g.route_dirty)
    }

    pub fn is_env_installed(&self) -> bool {
        self.env.get().is_some()
    }

    pub async fn has_baseline(&self) -> bool {
        self.inner.lock().await.baseline.is_some()
    }

    /// Handles a route-fingerprint change detected while `ProbeRegular` was in flight.
    pub(super) async fn handle_fp_moved_during_regular_probe(
        self: &Arc<Self>,
        env: &Env,
        was_blocked: bool,
    ) {
        if env.state.is_split_tunnel_mode().await {
            let new_fp = self.current_local_route_fingerprint();
            let st = env.state.get_data().await;
            let mut inner = self.inner.lock().await;
            self.finish_split_tunnel_route_move_locked(env, &mut inner, &st, new_fp)
                .await;
            return;
        }
        let t0 = Instant::now();
        let new_fp = self.current_local_route_fingerprint();
        let (already_in_flight, default_moved) = {
            let mut inner = self.inner.lock().await;
            let default_moved = inner.last_route_fp.as_ref().is_none_or(|old| {
                super::fingerprint::default_udp_route_changed(old, &new_fp)
                    || super::fingerprint::is_default_udp_route_dropped(&new_fp)
            });
            if let Some(ref old) = inner.last_route_fp
                && *old != new_fp
            {
                super::diag::record_fp_change(old, &new_fp);
            }
            inner.last_route_fp = Some(new_fp.clone());
            inner.last_fp_change_at = Some(t0);
            inner.default_route_moved = default_moved;
            if let Some(abort) = inner.verify_abort.take() {
                abort.abort();
            }
            inner.verify_ip = None;
            let in_flight = inner.probe_in_flight
                || (self.any_provider_gate_pending() && inner.audit_abort.is_some());
            if in_flight {
                inner.deferred_recheck_fp = Some(new_fp.clone());
            }
            (in_flight, default_moved)
        };
        if !self.is_manual_killswitch() {
            self.freeze_open_gates_pending();
            if already_in_flight && default_moved {
                super::diag::record_tunnel_abort("fp_moved_during_regular_probe");
                self.abort_active_tunnels();
            }
            if !already_in_flight {
                self.begin_changed_probe(env, t0, new_fp, was_blocked).await;
            }
        }
    }

    /// Spawns `verify_and_restore_baseline` as a cancellable background task so `probe_loop`
    /// never blocks for `AUDIT_TIMEOUT_SECS` (25s) and keeps polling `fingerprint` every 150ms.
    pub(super) fn spawn_verify_and_restore_baseline(
        self: &Arc<Self>,
        env: &Env,
        inner: &mut Inner,
        baseline_ip: String,
        was_blocked: bool,
    ) {
        if self.is_verify_in_flight()
            && inner.verify_ip.as_deref() == Some(baseline_ip.as_str())
            && !self.force_reaudit.load(Ordering::SeqCst)
        {
            return;
        }
        if let Some(old_abort) = inner.verify_abort.take() {
            old_abort.abort();
        }
        inner.verify_ip = Some(baseline_ip.clone());
        let verify_guard = VerifyInFlightGuard::enter(Arc::clone(self));
        let guard = Arc::clone(self);
        let env = env.clone();
        let handle = tokio::spawn(async move {
            let _verify_guard = verify_guard;
            guard
                .verify_and_restore_baseline(&env, &baseline_ip, was_blocked)
                .await;
        });
        inner.verify_abort = Some(handle.abort_handle());
    }

    /// Background verification spawned immediately after instant auto-recovery onto a verified
    /// baseline or pinned/excepted IP. Updates tray & Direct IP history; only re-blocks if a real
    /// non-travel critical violation (`Ok(Red)`) is reported for the restored network.
    pub(super) fn spawn_verify_restored_baseline(
        self: &Arc<Self>,
        env: &Env,
        ip: String,
        epoch: u64,
    ) {
        let verify_guard = VerifyInFlightGuard::enter(Arc::clone(self));
        let guard = Arc::clone(self);
        let env = env.clone();
        tokio::spawn(async move {
            let _verify_guard = verify_guard;
            let st_before = env.state.get_data().await;
            let enabled_unrouted = st_before.enabled_unrouted_providers();
            if enabled_unrouted.is_empty() {
                return;
            }
            let audited = tokio::time::timeout(
                env.audit_timeout,
                audit_enabled(&env.audit, &st_before.disabled_providers),
            )
            .await;
            let Ok(results) = audited else {
                let mut inner = guard.inner.lock().await;
                if inner.epoch == epoch
                    && !guard.is_manual_killswitch()
                    && inner.observed_ip.as_deref() == Some(ip.as_str())
                {
                    let st = env.state.get_data().await;
                    let cur_unrouted = st.enabled_unrouted_providers();
                    if all_pinned_or_excepted_for(&st, &cur_unrouted, &ip) {
                        inner.handled_ip = None;
                        inner.needs_reaudit = true;
                    }
                }
                return;
            };
            let mut inner = guard.inner.lock().await;
            if inner.epoch != epoch
                || guard.is_manual_killswitch()
                || inner.observed_ip.as_deref() != Some(ip.as_str())
            {
                return;
            }
            let st = env.state.get_data().await;
            let cur_unrouted = st.enabled_unrouted_providers();
            let trusted_base = inner.trusted_baseline_ip().map(str::to_string);
            let Some(summary) =
                summarize_for_state(&results, &cur_unrouted, &st, trusted_base.as_deref())
            else {
                if all_pinned_or_excepted_for(&st, &cur_unrouted, &ip) {
                    inner.handled_ip = None;
                    inner.needs_reaudit = true;
                }
                return;
            };
            guard.update_tray(&env, &summary.tray).await;
            let any_transient_pinned = summary
                .affected_providers
                .iter()
                .any(|p| summary.is_transient_pinned_error(&st, p, &ip));
            let real_violations: Vec<&'static str> = summary
                .affected_providers
                .iter()
                .copied()
                .filter(|p| {
                    !summary.failed_providers.contains(p)
                        && !summary.is_transient_pinned_error(&st, p, &ip)
                })
                .collect();
            if real_violations.is_empty() {
                if !summary.failed_providers.is_empty() || any_transient_pinned {
                    inner.handled_ip = None;
                    inner.needs_reaudit = true;
                } else if let Some(b) = inner.baseline.as_mut()
                    && b.ip == ip
                {
                    b.country = Some(summary.tel.country_code.clone());
                    b.trusted = true;
                }
                summary.record_healthy_history(&env.state, &st).await;
                return;
            }

            let old = inner.baseline.clone();
            let empty_blocked = HashSet::new();
            guard
                .apply_audit_outcome_locked(
                    &env,
                    &mut inner,
                    ip,
                    old.as_ref(),
                    &results,
                    &empty_blocked,
                    None,
                    false,
                    None,
                    Instant::now(),
                )
                .await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auditor::seams::LookupOutcome;
    use crate::auditor::seams::fakes::{FakeDns, FakeProbe, FakeSystem, FakeUdp};
    use crate::auditor::{AuditEnv, Auditor};
    use crate::proxy::HoldQueue;
    use crate::state::AppState;

    #[tokio::test]
    async fn verify_abort_before_first_poll_resets_verify_in_flight() {
        let auditor = Auditor::with_env(AuditEnv {
            dns: Arc::new(FakeDns::new(LookupOutcome::NotFound)),
            probe: Arc::new(FakeProbe::body(200, "fl=1\nip=1.2.3.4\nloc=GB\ncolo=LHR\n")),
            udp: Arc::new(FakeUdp::new()),
            system: Arc::new(FakeSystem::healthy()),
        })
        .unwrap();
        let state = AppState::new_in_memory();
        let hold_queue = Arc::new(HoldQueue::new());
        let guard = Arc::new(NetworkGuard::new());
        guard.start_with_test_env(auditor, state, hold_queue, None, None);
        let env = guard.env.get().unwrap().clone();

        {
            let mut inner = guard.inner.lock().await;
            guard.spawn_verify_and_restore_baseline(&env, &mut inner, "1.2.3.4".into(), true);
            assert!(guard.is_verify_in_flight());
            // Abort BEFORE yielding to Tokio so the spawned task is dropped without ever polling.
            if let Some(abort) = inner.verify_abort.take() {
                abort.abort();
            }
        }
        // Yield once so Tokio drops the aborted task.
        tokio::task::yield_now().await;
        assert!(
            !guard.is_verify_in_flight(),
            "verify_in_flight must reset to false even when aborted before first poll"
        );
    }
}
