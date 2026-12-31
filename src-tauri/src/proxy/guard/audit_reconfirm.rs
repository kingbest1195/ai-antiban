use std::sync::Arc;
use std::sync::atomic::Ordering;

use uuid::Uuid;

use crate::auditor::geo_matrix::ProviderId;
use crate::proxy::hold_queue::{PHASE_DETECTING, RiskInterceptPayload, build_gate_reason};
use crate::state::AppState;

use super::audit_summary::AuditSummary;
use super::policy::{
    all_pinned_or_excepted_for, has_non_travel_critical_checks, ips_equal, is_blocked_geo_code,
    is_pinned_transient_unknown_geo, network_change, now_unix_ms, report_allowed_for_state,
};
use super::types::{ALL_PROVIDERS, Baseline, Env, Inner, NetworkGuard, PauseMode, Pending};

pub(super) fn has_real_critical_for(summary: &AuditSummary, providers: &[&'static str]) -> bool {
    providers.iter().any(|p| {
        summary.reports.get(p).is_some_and(|r| {
            has_non_travel_critical_checks(r)
                || is_blocked_geo_code(&r.telemetry.country_code)
                || matches!(
                    r.asn_result.detail.as_ref().and_then(|d| d.ip_type),
                    Some(crate::auditor::IpType::Tor | crate::auditor::IpType::Vpn)
                )
        })
    })
}

pub(super) fn ip_changed_since_baseline_or_pause(
    old_baseline: Option<&Baseline>,
    paused_ip: Option<&str>,
    new_ip: &str,
) -> bool {
    old_baseline.is_some_and(|b| !ips_equal(&b.ip, new_ip))
        || paused_ip.is_some_and(|p| !ips_equal(p, new_ip))
}

/// Collects previously blocked providers that must be re-presented to the user under `AskPopup`
/// when the IP changed: includes clean networks (`report_allowed_for_state`), warnings (`Yellow`),
/// unknown-geo networks, and non-sanctioned travel-critical hops so they never stay silently paused.
pub(super) fn collect_ask_popup_reconfirm(
    st: &crate::state::AppStateData,
    summary: &AuditSummary,
    already_blocked: &[&'static str],
    ip_changed: bool,
    paused_until_change: bool,
) -> Vec<&'static str> {
    if paused_until_change
        || st.interception_behavior != crate::state::InterceptionBehavior::AskPopup
        || !ip_changed
    {
        return Vec::new();
    }
    already_blocked
        .iter()
        .copied()
        .filter(|p| {
            summary.reports.get(p).is_some_and(|r| {
                if is_pinned_transient_unknown_geo(r, st, false) {
                    return false;
                }
                if st.strict_pinning_enabled
                    && !st.pinned_ips_for_provider(p, false).is_empty()
                    && !st.is_ip_pinned_for_provider(p, false, &r.telemetry.ip)
                {
                    return false;
                }
                if report_allowed_for_state(r, st, false) {
                    return true;
                }
                if is_blocked_geo_code(&r.telemetry.country_code)
                    || r.geo_result.status.is_critical()
                    || has_non_travel_critical_checks(r)
                {
                    return false;
                }
                let is_travel_critical = r.travel_result.code == "IMPOSSIBLE_TRAVEL_CRITICAL"
                    || r.checks
                        .iter()
                        .any(|c| c.code == "IMPOSSIBLE_TRAVEL_CRITICAL");
                r.overall_status != crate::auditor::OverallStatus::Red
                    || r.geo_result.status.is_unknown()
                    || is_travel_critical
            })
        })
        .collect()
}

pub(super) enum RegularPauseCheck {
    KeepPaused,
    ClearAndContinue {
        pause_cleared: bool,
        paused_recheck: bool,
    },
}

impl NetworkGuard {
    /// Clears stale `PauseMode::UntilNetworkChange` (never `PauseMode::Manual`), resets
    /// `handled_ip`/`last_probe`, marks `needs_reaudit = true`, and kicks a fresh re-audit after
    /// pinning/unpinning/strict-pinning settings change.
    pub async fn on_pinning_change_reaudit(&self, clear_until_change: bool) {
        if self.is_manual_killswitch() || self.pause_mode() == PauseMode::Manual {
            return;
        }
        let pause_cleared = {
            let mut inner = self.inner.lock().await;
            let cleared = if clear_until_change {
                self.clear_until_network_change_locked(&mut inner)
            } else {
                false
            };
            inner.handled_ip = None;
            inner.last_probe = None;
            inner.needs_reaudit = true;
            inner.reset_transient_pinned_backoff();
            cleared
        };
        if pause_cleared {
            self.emit_pause_status();
        }
        self.kick_reaudit();
    }

    /// Sets `gate_reason` (preserving manual kill-switch reason), syncs per-provider gates from
    /// `state`, and emits `guard://pause-status-changed` for silent `AutoLockSilent` /
    /// `AutoAllowTrusted` auto-locks.
    pub async fn lock_provider_with_reason(&self, state: &AppState, reason: String) {
        if !self.is_manual_killswitch() {
            self.set_gate_reason(Some(reason));
        }
        self.sync_gates_with_state_quiet(state).await;
        self.emit_pause_status();
    }

    /// Evaluates `PauseMode::UntilNetworkChange` state during a regular periodic probe without
    /// permanently wedging `paused_ip` after pin/unpin or IP changes.
    pub(super) async fn evaluate_regular_pause_locked(
        &self,
        env: &Env,
        inner: &mut Inner,
        ip: String,
        prev_paused_ip: Option<&str>,
    ) -> RegularPauseCheck {
        if self.pause_mode() != PauseMode::UntilNetworkChange {
            return RegularPauseCheck::ClearAndContinue {
                pause_cleared: self.clear_until_network_change_locked(inner),
                paused_recheck: false,
            };
        }
        let st_pause = env.state.get_data().await;
        let unrouted_pause = st_pause.enabled_unrouted_providers();
        let all_match_pin = all_pinned_or_excepted_for(&st_pause, &unrouted_pause, &ip);
        let any_blocked_match =
            super::policy::any_blocked_pinned_or_excepted_for(&st_pause, &unrouted_pause, &ip);
        let same_paused_ip = prev_paused_ip.is_some_and(|p| ips_equal(p, &ip));
        let returned_to_trusted_after_offline = same_paused_ip
            && inner.paused_due_to_offline
            && !self.is_manual_killswitch()
            && inner
                .trusted_baseline_ip()
                .is_some_and(|b| ips_equal(b, &ip));
        if returned_to_trusted_after_offline {
            inner.needs_reaudit = true;
            return RegularPauseCheck::ClearAndContinue {
                pause_cleared: false,
                paused_recheck: true,
            };
        }
        if same_paused_ip && (self.is_manual_killswitch() || (!all_match_pin && !any_blocked_match))
        {
            inner.observed_ip = Some(ip);
            inner.needs_reaudit = false;
            self.force_reaudit.store(false, Ordering::SeqCst);
            return RegularPauseCheck::KeepPaused;
        }
        if same_paused_ip && !inner.needs_reaudit && !self.force_reaudit.load(Ordering::SeqCst) {
            if inner.is_transient_pinned_backoff_active() {
                inner.observed_ip = Some(ip);
                return RegularPauseCheck::KeepPaused;
            }
            inner.needs_reaudit = true;
            return RegularPauseCheck::ClearAndContinue {
                pause_cleared: false,
                paused_recheck: true,
            };
        }
        if !self.is_manual_killswitch() && all_match_pin {
            // Keep `PauseMode::UntilNetworkChange` active until `verify_and_restore_baseline` /
            // `audit_outcome` confirms the new pinned/excepted IP cleanly (zero tray flash).
            inner.needs_reaudit = true;
            return RegularPauseCheck::ClearAndContinue {
                pause_cleared: false,
                paused_recheck: true,
            };
        }
        inner.needs_reaudit = true;
        RegularPauseCheck::ClearAndContinue {
            pause_cleared: false,
            paused_recheck: true,
        }
    }

    /// Returns `(pending_id, affected_providers)` for the active pending network alert, if any.
    pub(crate) async fn current_pending_alert_snapshot(&self) -> Option<(String, Vec<String>)> {
        let inner = self.inner.lock().await;
        inner.pending.as_ref().map(|p| {
            (
                p.id.clone(),
                p.affected_providers
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
            )
        })
    }

    pub(super) fn try_sync_settled_same_ip_locked(
        &self,
        inner: &Inner,
        st: &crate::state::AppStateData,
        enabled_unrouted: &[&'static str],
        ip: &str,
        needs_reaudit: bool,
        returning_from_other_ip: bool,
    ) -> bool {
        let explicit_reaudit = self.force_reaudit.load(Ordering::SeqCst);
        let already_settled_same_ip = !needs_reaudit
            && !explicit_reaudit
            && !returning_from_other_ip
            && inner.pending.is_none()
            && !self.any_provider_gate_pending()
            && !inner.transient_pinned_backoff_expired()
            && inner.handled_ip.as_deref() == Some(ip);
        if already_settled_same_ip
            && (self.is_manual_killswitch()
                || !super::policy::any_blocked_pinned_or_excepted_for(st, enabled_unrouted, ip)
                || inner.is_transient_pinned_backoff_active())
        {
            self.sync_gates_with_state_and_pending_inner(st, None, false);
            return true;
        }
        false
    }

    /// Promotes a silent `Pending` audit into `hold_queue` (`PHASE_DETECTING`) when a real CONNECT
    /// stalls > 1200ms, STRICTLY ONLY for unresolved non-pinned `AskPopup` stalls. Never promotes
    /// for `all_pinned`, `AutoLockSilent`, `AutoAllowTrusted`, or paused/kill-switch states.
    pub(super) async fn try_promote_silent_pending_to_detecting(&self, env: &Env) -> bool {
        if self.is_manual_killswitch() || self.is_paused() {
            return false;
        }
        let st = env.state.get_data().await;
        if st.interception_behavior != crate::state::InterceptionBehavior::AskPopup {
            return false;
        }
        let enabled_unrouted = st.enabled_unrouted_providers();
        let mut inner = self.inner.lock().await;
        if self.is_manual_killswitch() || self.is_paused() {
            return false;
        }
        let Some(p) = inner.pending.as_mut() else {
            return false;
        };
        if p.alert_emitted
            || (p.affected_providers.is_empty() && p.already_blocked_providers.is_empty())
        {
            return false;
        }
        if !p.target_ip.is_empty()
            && all_pinned_or_excepted_for(&st, &enabled_unrouted, &p.target_ip)
        {
            return false;
        }
        let id = p.id.clone();
        let epoch = p.epoch;
        let target_ip = p.target_ip.clone();
        let affected = p.affected_providers.clone();
        p.alert_emitted = true;
        let old_baseline = inner.baseline.clone();

        let rx = env.hold_queue.register(id.clone(), ALL_PROVIDERS).await;
        let provider = affected
            .iter()
            .find_map(|name| ProviderId::from_id(name))
            .unwrap_or(ProviderId::Anthropic);
        let new_ip_opt = (!target_ip.is_empty()).then_some(target_ip);
        let net_change = network_change(old_baseline.as_ref(), new_ip_opt, None);
        let reason = build_gate_reason(None, Some(&net_change), false);
        self.set_gate_reason(Some(reason.clone()));
        let payload = RiskInterceptPayload {
            id: id.clone(),
            provider,
            host: "Смена сети · все ИИ-сервисы".to_string(),
            report: None,
            ttl_seconds: crate::proxy::hold_queue::DEFAULT_HOLD_TTL_SECS,
            scope: "network".to_string(),
            network_change: Some(net_change),
            is_simulation: false,
            detected_at_ms: now_unix_ms(),
            phase: PHASE_DETECTING.to_string(),
            gate_reason: Some(reason),
            checkout_risk: None,
            affected_providers: Vec::new(),
        };
        env.hold_queue.set_alert(payload.clone());
        env.emit("interceptor://risk-detected", &payload);
        self.emit_pause_status();
        if let Some(guard) = self.self_weak.get().and_then(std::sync::Weak::upgrade) {
            guard.spawn_decision_waiter(env, id, epoch, rx);
        }
        true
    }

    pub(super) fn prepare_silent_pending_locked(
        self: &Arc<Self>,
        env: &Env,
        inner: &mut Inner,
        new_ip: &str,
        non_blocked: &[&'static str],
        already_blocked: &[&'static str],
    ) -> (String, u64) {
        let (silent_id, silent_epoch) = (Uuid::new_v4().to_string(), inner.epoch);
        inner.needs_reaudit = false;
        let clear_old_state = self.clear_old_if_ip_changed(env, inner.baseline.as_ref(), new_ip);
        inner.pending = Some(Pending {
            id: silent_id.clone(),
            epoch: silent_epoch,
            target_ip: new_ip.to_string(),
            tel: None,
            clear_old_state,
            affected_providers: non_blocked.to_vec(),
            already_blocked_providers: already_blocked.to_vec(),
            healthy_providers: Vec::new(),
            alert_emitted: false,
        });
        (silent_id, silent_epoch)
    }

    /// Resolves fast-path recovery when all enabled unrouted providers match a persistent
    /// trusted exception or pinned IP with known non-blocked geo. Returns `true` if restored.
    pub(super) async fn try_fast_restore_pinned_or_excepted_locked(
        self: &Arc<Self>,
        env: &Env,
        inner: &mut Inner,
        st: &crate::state::AppStateData,
        enabled_unrouted: &[&'static str],
        new_ip: &str,
        clear_session_on_change: bool,
    ) -> bool {
        let baseline_changed = inner
            .baseline
            .as_ref()
            .is_some_and(|b| !ips_equal(&b.ip, new_ip));
        if super::policy::all_excepted(st, enabled_unrouted, new_ip) {
            self.clear_until_network_change_locked(inner);
            if clear_session_on_change && baseline_changed {
                let _ = env.state.clear_session_allowed_providers().await;
            }
            inner.baseline = Some(Baseline {
                ip: new_ip.to_string(),
                country: None,
                trusted: true,
            });
            self.restore_locked(env, inner).await;
            let epoch = inner.epoch;
            self.spawn_verify_restored_baseline(env, new_ip.to_string(), epoch);
            return true;
        }
        if !all_pinned_or_excepted_for(st, enabled_unrouted, new_ip) {
            return false;
        }
        let cached_cc = match env.auditor.resolver.cached_direct_country(new_ip).await {
            Some(cc) => Some(cc),
            None => {
                env.auditor
                    .resolver
                    .cached_verified_pinned_country(new_ip)
                    .await
            }
        };
        if cached_cc
            .as_deref()
            .is_some_and(|c| !is_blocked_geo_code(c))
        {
            self.clear_until_network_change_locked(inner);
            if clear_session_on_change && baseline_changed {
                let _ = env.state.clear_session_allowed_providers().await;
            }
            inner.baseline = Some(Baseline {
                ip: new_ip.to_string(),
                country: cached_cc,
                trusted: true,
            });
            self.restore_locked(env, inner).await;
            let epoch = inner.epoch;
            self.spawn_verify_restored_baseline(env, new_ip.to_string(), epoch);
            return true;
        }
        false
    }
}
