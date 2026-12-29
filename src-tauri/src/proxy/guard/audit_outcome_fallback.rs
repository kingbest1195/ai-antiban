use std::collections::HashSet;
use std::sync::Arc;
use std::time::Instant;

use super::audit_outcome::AuditOutcomeMode;
use super::audit_reconfirm::ip_changed_since_baseline_or_pause;
use super::policy::is_provider_pinned_or_excepted;
use super::types::{Baseline, Env, Inner, NetworkGuard, PauseMode};

impl NetworkGuard {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn apply_missing_summary_outcome_locked(
        self: &Arc<Self>,
        env: &Env,
        inner: &mut Inner,
        new_ip: String,
        old_baseline: Option<&Baseline>,
        st: &crate::state::AppStateData,
        enabled_unrouted: &[&'static str],
        was_blocked_set: &HashSet<String>,
        existing_id: Option<String>,
        existing_alert_emitted: bool,
        all_pinned: bool,
        any_pinned: bool,
        mode: AuditOutcomeMode,
        t0: Instant,
    ) {
        if let AuditOutcomeMode::BaselineRestore { was_blocked } = mode {
            if all_pinned && let Some(p) = inner.invalidate_alert() {
                env.hold_queue.remove(&p.id).await;
                self.hide_popup(env);
            }
            inner.handled_ip = None;
            inner.needs_reaudit = true;
            if was_blocked || self.any_provider_gate_closed() {
                self.sync_gates_with_state_and_pending(st, inner.pending.as_ref());
            }
            return;
        }
        let unpinned_newly_failed: Vec<&'static str> = enabled_unrouted
            .iter()
            .copied()
            .filter(|p| {
                !was_blocked_set.contains(*p)
                    && !st.blocked_providers.contains(*p)
                    && !is_provider_pinned_or_excepted(st, p, &new_ip)
            })
            .collect();
        let already_blocked_vec: Vec<&'static str> = enabled_unrouted
            .iter()
            .copied()
            .filter(|p| was_blocked_set.contains(*p) || st.blocked_providers.contains(*p))
            .collect();
        if all_pinned {
            // Never latch handled_ip or pop a failed-audit alert on a pinned IP during
            // transient VPN handshake failures; retry on subsequent ticks!
            if let Some(p) = inner.invalidate_alert() {
                env.hold_queue.remove(&p.id).await;
            }
            inner.arm_transient_pinned_reaudit(&new_ip);
            self.sync_gates_with_state_and_pending(st, None);
            if existing_alert_emitted {
                self.hide_popup(env);
            }
            return;
        }
        if self.is_wake_grace_active() {
            // During 20s wake-recovery grace, hold unrouted providers fail-closed in Pending
            // without transitioning to PHASE_FAILED or PauseMode::UntilNetworkChange.
            if let Some(p) = inner.invalidate_alert() {
                env.hold_queue.remove(&p.id).await;
            }
            inner.handled_ip = None;
            inner.needs_reaudit = true;
            let blocked_set = self.collect_was_blocked_set(inner, st);
            self.freeze_providers_pending_quiet(st, &unpinned_newly_failed, &blocked_set);
            self.set_gate_reason(Some(
                "Восстановление сети после сна — ждём стабилизации VPN".to_string(),
            ));
            self.emit_pause_status();
            if existing_alert_emitted {
                self.hide_popup(env);
            }
            return;
        }
        for p in &already_blocked_vec {
            if !st.blocked_providers.contains(*p) {
                let _ = env.state.block_provider(p).await;
            }
        }
        let paused_until_change =
            self.pause_mode() == PauseMode::UntilNetworkChange && !self.is_manual_killswitch();
        let ip_changed =
            ip_changed_since_baseline_or_pause(old_baseline, inner.paused_ip.as_deref(), &new_ip);
        let ask_popup_unpause = st.interception_behavior
            == crate::state::InterceptionBehavior::AskPopup
            && !self.is_manual_killswitch()
            && ip_changed
            && !paused_until_change;
        if unpinned_newly_failed.is_empty() {
            if let Some(p) = inner.invalidate_alert() {
                env.hold_queue.remove(&p.id).await;
            }
            if any_pinned {
                inner.arm_transient_pinned_reaudit(&new_ip);
                if st.interception_behavior == crate::state::InterceptionBehavior::AskPopup
                    && !self.is_manual_killswitch()
                    && !already_blocked_vec.is_empty()
                {
                    self.set_pause_mode_raw(PauseMode::UntilNetworkChange);
                    inner.paused_ip = Some(new_ip);
                    inner.paused_route_fp = inner.last_route_fp.clone();
                }
            } else {
                inner.reset_transient_pinned_backoff();
                inner.handled_ip = Some(new_ip.clone());
                inner.needs_reaudit = false;
                if !self.is_manual_killswitch() {
                    self.set_pause_mode_raw(PauseMode::UntilNetworkChange);
                    inner.paused_ip = Some(new_ip);
                    inner.paused_route_fp = inner.last_route_fp.clone();
                }
            }
            let st_after = env.state.get_data().await;
            self.sync_gates_with_state_and_pending(&st_after, None);
            self.hide_popup(env);
        } else if st.interception_behavior == crate::state::InterceptionBehavior::AskPopup
            && (!paused_until_change || ask_popup_unpause)
        {
            if !self.is_manual_killswitch() {
                self.clear_until_network_change_locked(inner);
            }
            if existing_alert_emitted && let Some(ref alert_id) = existing_id {
                self.enrich_failed_alert_locked(
                    env,
                    inner,
                    old_baseline,
                    new_ip,
                    alert_id,
                    &already_blocked_vec,
                    &unpinned_newly_failed,
                    &[],
                    t0,
                )
                .await;
            } else {
                self.emit_failed_network_alert_locked(
                    env,
                    inner,
                    old_baseline,
                    new_ip,
                    &already_blocked_vec,
                    &unpinned_newly_failed,
                    &[],
                    existing_id,
                    t0,
                )
                .await;
            }
        } else {
            if let Some(p) = inner.invalidate_alert() {
                env.hold_queue.remove(&p.id).await;
            }
            self.set_gate_reason(Some(
                "Не удалось проверить новую сеть после смены IP — запросы временно остановлены"
                    .to_string(),
            ));
            for p in &unpinned_newly_failed {
                let _ = env.state.block_provider(p).await;
            }
            let st_after = env.state.get_data().await;
            let all_blocked = enabled_unrouted
                .iter()
                .all(|p| st_after.blocked_providers.contains(*p));
            if any_pinned {
                inner.arm_transient_pinned_reaudit(&new_ip);
                if !self.is_manual_killswitch()
                    && st.interception_behavior == crate::state::InterceptionBehavior::AskPopup
                    && (all_blocked || paused_until_change)
                {
                    self.set_pause_mode_raw(PauseMode::UntilNetworkChange);
                    inner.paused_ip = Some(new_ip.clone());
                    inner.paused_route_fp = inner.last_route_fp.clone();
                }
            } else {
                inner.reset_transient_pinned_backoff();
                if all_blocked && !self.is_manual_killswitch() {
                    self.set_pause_mode_raw(PauseMode::UntilNetworkChange);
                    inner.paused_ip = Some(new_ip.clone());
                    inner.paused_route_fp = inner.last_route_fp.clone();
                } else if paused_until_change {
                    inner.paused_ip = Some(new_ip.clone());
                    inner.paused_route_fp = inner.last_route_fp.clone();
                }
                inner.handled_ip = Some(new_ip);
                inner.needs_reaudit = false;
            }
            self.sync_gates_with_state_and_pending(&st_after, None);
            self.hide_popup(env);
            env.emit("network://changed", &());
        }
    }
}
