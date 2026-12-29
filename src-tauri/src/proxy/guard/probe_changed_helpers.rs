use std::sync::atomic::Ordering;

use super::policy::{any_blocked_pinned_or_excepted_for, ips_equal};
use super::types::{Env, Inner, NetworkGuard, PauseMode};

impl NetworkGuard {
    pub(super) fn should_skip_background_audit_locked(
        &self,
        inner: &Inner,
        st: &crate::state::AppStateData,
        enabled_unrouted: &[&'static str],
        new_ip: &str,
        all_pinned: bool,
        needs_reaudit: bool,
    ) -> bool {
        let has_blocked_match = any_blocked_pinned_or_excepted_for(st, enabled_unrouted, new_ip);
        let paused_ip_moved = inner
            .paused_ip
            .as_deref()
            .is_some_and(|p| !ips_equal(p, new_ip));
        let same_paused_unpinned = self.pause_mode() == PauseMode::UntilNetworkChange
            && !self.is_manual_killswitch()
            && inner
                .paused_ip
                .as_deref()
                .is_some_and(|p| ips_equal(p, new_ip))
            && !all_pinned
            && !has_blocked_match;
        same_paused_unpinned
            || (inner
                .handled_ip
                .as_deref()
                .is_some_and(|h| ips_equal(h, new_ip))
                && !needs_reaudit
                && !has_blocked_match
                && !paused_ip_moved)
    }

    /// Cleans up any stale alert/holds and records the new fingerprint when a route move is
    /// observed while `split_tunnel_mode` is enabled, without freezing gates or flashing a popup.
    pub(super) async fn finish_split_tunnel_route_move_locked(
        &self,
        env: &Env,
        inner: &mut Inner,
        st: &crate::state::AppStateData,
        new_fp: String,
    ) {
        let had_alert = inner.invalidate_alert().is_some()
            || env
                .hold_queue
                .has_active_non_checkout_alerts_or_holds()
                .await;
        if had_alert {
            self.restore_epoch.fetch_add(1, Ordering::SeqCst);
        }
        let cancelled = env.hold_queue.cancel_all_superseded().await;
        inner.last_route_fp = Some(new_fp);
        inner.default_route_moved = false;
        inner.handled_ip = None;
        inner.needs_reaudit = false;
        self.sync_gates_with_state_and_pending(st, None);
        if had_alert || cancelled > 0 {
            self.hide_popup(env);
        }
    }
}
