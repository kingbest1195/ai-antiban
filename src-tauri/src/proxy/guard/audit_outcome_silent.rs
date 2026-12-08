use std::sync::Arc;

use super::audit_reconfirm::has_real_critical_for;
use super::audit_summary::AuditSummary;
use super::policy::{
    any_blocked_pinned_or_excepted_for, network_change, resolve_gate_reason_with_cooldown,
};
use super::types::{Baseline, Env, Inner, NetworkGuard, PauseMode};

impl NetworkGuard {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn apply_silent_or_auto_outcome_locked(
        self: &Arc<Self>,
        env: &Env,
        inner: &mut Inner,
        new_ip: String,
        old_baseline: Option<&Baseline>,
        summary: &AuditSummary,
        st: &crate::state::AppStateData,
        enabled_unrouted: &[&'static str],
        already_blocked: &[&'static str],
        newly_affected: &[&'static str],
        has_newly_report: bool,
        worst_newly: &crate::auditor::RiskReport,
        all_pinned: bool,
        has_transient_pinned: bool,
        paused_until_change: bool,
        cooldown_reason: Option<&str>,
    ) {
        if let Some(p) = inner.invalidate_alert() {
            env.hold_queue.remove(&p.id).await;
        }
        let reason = if has_newly_report {
            let change = network_change(
                old_baseline,
                Some(worst_newly.telemetry.ip.clone()),
                Some(worst_newly.telemetry.country_code.clone()),
            );
            resolve_gate_reason_with_cooldown(worst_newly, &change, cooldown_reason)
        } else {
            "Не удалось проверить новую сеть после смены IP — запросы временно остановлены"
                .to_string()
        };
        self.set_gate_reason(Some(reason));
        for p in newly_affected {
            let _ = env.state.block_provider(p).await;
        }
        for p in already_blocked {
            if !st.blocked_providers.contains(*p) {
                let _ = env.state.block_provider(p).await;
            }
        }
        let st_after = env.state.get_data().await;
        let all_blocked = enabled_unrouted
            .iter()
            .all(|p| st_after.blocked_providers.contains(*p));
        let any_blocked_pinned =
            any_blocked_pinned_or_excepted_for(&st_after, enabled_unrouted, &new_ip);
        let transient_pinned_only = (all_pinned || any_blocked_pinned)
            && !has_real_critical_for(summary, newly_affected)
            && !has_real_critical_for(summary, already_blocked);
        if (all_pinned && !summary.failed_providers.is_empty())
            || has_transient_pinned
            || transient_pinned_only
        {
            inner.arm_transient_pinned_reaudit(&new_ip);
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
        if has_newly_report {
            self.update_tray(env, worst_newly).await;
            env.emit("network://changed", worst_newly);
        } else {
            self.update_tray(env, &summary.tray).await;
            env.emit("network://changed", &summary.tray);
        }
    }
}
