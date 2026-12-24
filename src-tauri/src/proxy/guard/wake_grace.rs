//! Native OS sleep/wake lifecycle coordinator, clock-jump fallback detector,
//! wake-event deduplicator, and 20s wake-recovery grace window.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

#[path = "wake_clocks.rs"]
mod wake_clocks;
pub use wake_clocks::{
    CLOCK_JUMP_THRESHOLD_SECS, ClockJumpDetector, ClockJumpEvent, ClockJumpKind,
    WAKE_EVENT_DEDUP_WINDOW_SECS, WakeEventDeduplicator,
};

use super::diag;
use super::types::{Env, Inner, NetworkGuard};

/// Post-wake recovery grace window during which transient offline/DNS errors keep
/// traffic fail-closed in `Gate::Pending` without emitting premature `PHASE_FAILED`
/// or engaging `PauseMode::UntilNetworkChange`.
pub const WAKE_RECOVERY_GRACE_SECS: u64 = 20;

/// Short post-`NetworkChanged` grace window during which route entry connections perform
/// jittered retries before failing closed into `route://unavailable`.
pub const NETWORK_CHANGE_RETRY_WINDOW_SECS: u64 = 4;

const DEFAULT_OFFLINE_PROBE_BUDGET_SECS: u64 = 3;

#[derive(Debug, Default)]
pub(super) struct WakeGraceState {
    sleeping: bool,
    grace_until: Option<tokio::time::Instant>,
    network_changed_until: Option<tokio::time::Instant>,
    dedup: WakeEventDeduplicator,
}

fn current_tokio_instant() -> tokio::time::Instant {
    if tokio::runtime::Handle::try_current().is_ok() {
        tokio::time::Instant::now()
    } else {
        tokio::time::Instant::from_std(Instant::now())
    }
}

/// Clears ONLY `IFACE_CACHE` and `DNS_CACHE`, leaving `UTUN_DEBOUNCE` (and future
/// `WIN_IFACE_DEBOUNCE`) intact so transient network-change churn does not reset debounce state.
pub(super) fn invalidate_os_sig_caches() {
    for cell in [
        &super::fingerprint_os::IFACE_CACHE,
        &super::fingerprint_os::DNS_CACHE,
    ] {
        if let Some(lock) = cell.get() {
            let mut g = lock.lock().unwrap_or_else(|p| p.into_inner());
            g.value.clear();
            g.updated_at = None;
        }
    }
}

pub(super) fn invalidate_all_global_caches() {
    super::fingerprint_os::invalidate_os_caches();
    crate::routing::net::clear_entry_dns_cache();
    crate::proxy::transit::invalidate_all_dns_caches();
    crate::proxy::server::invalidate_all_route_reports();
    crate::proxy::server::invalidate_all_checkout_guards();
    crate::proxy::upstream::handshakes::reset_ipv6_probe_cache();
    crate::sysproxy::reset_heal_guards();
    crate::proxy::route_watch::wake_all_route_watches();
}

impl NetworkGuard {
    pub fn set_ai_dna(&self, ai_dna: crate::state::AiDnaStore) {
        let _ = self.ai_dna.set(ai_dna);
    }

    pub fn is_sleeping(&self) -> bool {
        self.wake_grace
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .sleeping
    }

    pub fn is_wake_grace_active(&self) -> bool {
        let mut st = self.wake_grace.lock().unwrap_or_else(|p| p.into_inner());
        let Some(until) = st.grace_until else {
            return false;
        };
        if current_tokio_instant() < until {
            true
        } else {
            st.grace_until = None;
            false
        }
    }

    pub fn clear_wake_grace(&self) {
        let mut st = self.wake_grace.lock().unwrap_or_else(|p| p.into_inner());
        st.sleeping = false;
        st.grace_until = None;
        st.network_changed_until = None;
    }

    /// Returns `true` during the 20s OS wake grace window or the 4s window after `NetworkChanged`.
    pub fn is_route_retry_window_active(&self) -> bool {
        let now = current_tokio_instant();
        let mut st = self.wake_grace.lock().unwrap_or_else(|p| p.into_inner());
        let wake_active = match st.grace_until {
            Some(until) if now < until => true,
            Some(_) => {
                st.grace_until = None;
                false
            }
            None => false,
        };
        let net_active = match st.network_changed_until {
            Some(until) if now < until => true,
            Some(_) => {
                st.network_changed_until = None;
                false
            }
            None => false,
        };
        wake_active || net_active
    }

    pub(super) fn effective_offline_probe_budget(
        &self,
        retry_start: tokio::time::Instant,
    ) -> Duration {
        let default = Duration::from_secs(DEFAULT_OFFLINE_PROBE_BUDGET_SECS);
        let mut st = self.wake_grace.lock().unwrap_or_else(|p| p.into_inner());
        let Some(until) = st.grace_until else {
            return default;
        };
        if current_tokio_instant() >= until {
            st.grace_until = None;
            return default;
        }
        until
            .saturating_duration_since(retry_start)
            .min(Duration::from_secs(WAKE_RECOVERY_GRACE_SECS))
            .max(default)
    }

    async fn freeze_unrouted_for_lifecycle(&self, env: &Env, reason: &str) {
        let mut inner = self.inner.lock().await;
        if let Some(p) = inner.invalidate_alert() {
            env.hold_queue.remove(&p.id).await;
        }
        inner.needs_reaudit = true;
        inner.handled_ip = None;
        inner.last_probe = None;
        inner.consecutive_probe_failures = 0;

        let st_data = env.state.get_data().await;
        let blocked = self.currently_blocked_set(&st_data);
        let to_freeze: Vec<&'static str> = st_data
            .enabled_unrouted_providers()
            .into_iter()
            .filter(|p| !blocked.contains(*p))
            .collect();
        if !to_freeze.is_empty() {
            self.freeze_providers_pending_quiet(&st_data, &to_freeze, &blocked);
            if !self.is_manual_killswitch() {
                self.set_gate_reason(Some(reason.to_string()));
            }
            self.emit_pause_status();
        }
    }

    fn spawn_wake_sysproxy_refresh(&self, env: &Env) {
        if !crate::sysproxy::os_effects_enabled()
            || !crate::sysproxy::is_sysproxy_active()
            || crate::sysproxy::is_configd_backoff_active()
            || self.sysproxy_sync_in_flight.swap(true, Ordering::SeqCst)
        {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            self.sysproxy_sync_in_flight.store(false, Ordering::SeqCst);
            return;
        };
        struct ResetFlag(Option<std::sync::Weak<NetworkGuard>>);
        impl Drop for ResetFlag {
            fn drop(&mut self) {
                if let Some(weak) = &self.0
                    && let Some(g) = weak.upgrade()
                {
                    g.sysproxy_sync_in_flight.store(false, Ordering::SeqCst);
                }
            }
        }
        let reset = ResetFlag(self.self_weak.get().cloned());
        let env_clone = env.clone();
        handle.spawn(async move {
            let _reset = reset;
            #[cfg(target_os = "macos")]
            tokio::time::sleep(Duration::from_millis(2500)).await;
            if !crate::sysproxy::is_shutdown_cleanup_completed()
                && !crate::sysproxy::is_configd_backoff_active()
                && crate::sysproxy::is_sysproxy_active()
            {
                let _ =
                    tokio::task::spawn_blocking(crate::sysproxy::refresh_if_services_changed).await;
                let flags = crate::sysproxy::read_runtime_protection_flags().await;
                env_clone.auditor.set_protection_flags(flags);
            }
        });
    }

    /// Handles OS suspend/sleep: flushes AI DNA, aborts unrouted tunnels, revokes session
    /// allowances, clears `last_route_client`, and moves unrouted gates to fail-closed `Pending`.
    pub async fn on_os_sleep(&self) {
        {
            let mut st = self.wake_grace.lock().unwrap_or_else(|p| p.into_inner());
            st.sleeping = true;
            st.grace_until = None;
            st.network_changed_until = None;
            st.dedup.record_sleep();
        }
        crate::diagnostics::record_startup("power", "os_sleep: fail_closed_pending");
        if let Some(ai_dna) = self.ai_dna.get() {
            let _ = ai_dna.flush_now();
        }
        self.abort_active_tunnels();

        let Some(env) = self.env.get() else {
            if !self.is_manual_killswitch() {
                self.freeze_open_gates_pending();
            }
            return;
        };
        env.auditor.resolver.clear_last_route_client().await;
        let _ = env.state.clear_session_allowed_providers().await;
        self.freeze_unrouted_for_lifecycle(
            env,
            "Переход в режим сна — ИИ-трафик приостановлен до проверки сети",
        )
        .await;
        self.hide_popup(env);
    }

    /// Handles OS wake (or clock-jump fallback): deduplicates 3s bursts, invalidates all
    /// monotonic caches, activates 20s wake-recovery grace, refreshes sysproxy, wakes
    /// `RouteWatch` + `probe_loop`, and emits `system://wake`.
    pub async fn on_os_wake(&self) -> bool {
        {
            let mut st = self.wake_grace.lock().unwrap_or_else(|p| p.into_inner());
            if !st.dedup.should_accept_wake(Instant::now()) {
                return false;
            }
            st.sleeping = false;
            st.grace_until =
                Some(current_tokio_instant() + Duration::from_secs(WAKE_RECOVERY_GRACE_SECS));
        }
        crate::diagnostics::record_startup("power", "os_wake: caches_invalidated_grace_20s");
        invalidate_all_global_caches();
        self.abort_active_tunnels();

        if let Some(env) = self.env.get() {
            env.auditor.resolver.invalidate_cache().await;
            let _ = env.state.clear_session_allowed_providers().await;
            self.freeze_unrouted_for_lifecycle(
                env,
                "Восстановление сети после сна — проверяем VPN и подключение",
            )
            .await;
            self.hide_popup(env);
            env.emit(
                "system://wake",
                &serde_json::json!({ "grace_secs": WAKE_RECOVERY_GRACE_SECS }),
            );
            self.spawn_wake_sysproxy_refresh(env);
        } else if !self.is_manual_killswitch() {
            self.freeze_open_gates_pending();
        }

        self.wake();
        true
    }

    /// Clears stale OS signature and DNS caches, opens the 4s `NetworkChanged` retry window,
    /// and wakes route watches without calling `self.wake()` (for internal `probe_loop` calls).
    pub(super) async fn on_route_change_detected_internal(&self) {
        {
            let mut st = self.wake_grace.lock().unwrap_or_else(|p| p.into_inner());
            st.network_changed_until = Some(
                current_tokio_instant() + Duration::from_secs(NETWORK_CHANGE_RETRY_WINDOW_SECS),
            );
        }
        invalidate_os_sig_caches();
        crate::routing::net::clear_entry_dns_cache();
        crate::proxy::transit::invalidate_all_dns_caches();
        crate::proxy::route_watch::wake_all_route_watches();
    }

    /// Wakes route checks and clears stale OS/DNS caches on an OS network change notification.
    pub async fn on_os_network_changed(&self) {
        self.on_route_change_detected_internal().await;
        self.wake();
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn handle_changed_probe_offline_locked(
        self: &Arc<Self>,
        env: &Env,
        inner: &mut Inner,
        alert_id: Option<String>,
        already_blocked: &[&'static str],
        non_blocked: &[&'static str],
        st: &crate::state::AppStateData,
        t0: Instant,
    ) {
        if st.split_tunnel_mode || self.is_manual_killswitch() {
            return;
        }
        inner.last_probe = Some(Instant::now());
        inner.consecutive_probe_failures = inner.consecutive_probe_failures.saturating_add(1);
        diag::record_tunnel_abort("probe_changed_offline");
        self.abort_active_tunnels();
        env.auditor.resolver.invalidate_direct_cache().await;
        let enabled_unrouted = st.enabled_unrouted_providers();
        if inner.consecutive_probe_failures >= 2 && !self.is_wake_grace_active() {
            Self::revoke_unrouted_session_allows(env, &enabled_unrouted).await;
        }
        inner.handled_ip = None;
        inner.needs_reaudit = true;

        if self.is_wake_grace_active() {
            let blocked_set = self.collect_was_blocked_set(inner, st);
            self.freeze_providers_pending_quiet(st, non_blocked, &blocked_set);
            self.set_gate_reason(Some(
                "Восстановление сети после сна — ждём подключения Wi-Fi / VPN".to_string(),
            ));
            self.emit_pause_status();
            return;
        }

        if let Some(id) = alert_id {
            let old_baseline = inner.baseline.clone();
            self.enrich_offline_failed_alert_locked(
                env,
                inner,
                old_baseline.as_ref(),
                &id,
                already_blocked,
                non_blocked,
                t0,
            )
            .await;
        } else if !non_blocked.is_empty() {
            if st.interception_behavior == crate::state::InterceptionBehavior::AskPopup
                && self.pause_mode() != super::types::PauseMode::UntilNetworkChange
            {
                if let Some(p) = inner.invalidate_alert() {
                    env.hold_queue.remove(&p.id).await;
                }
                let old_baseline = inner.baseline.clone();
                let blocked_set = self.collect_was_blocked_set(inner, st);
                self.freeze_providers_pending_quiet(st, non_blocked, &blocked_set);
                let provider = non_blocked
                    .iter()
                    .find_map(|p| crate::auditor::geo_matrix::ProviderId::from_id(p))
                    .unwrap_or(crate::auditor::geo_matrix::ProviderId::Anthropic);
                let net_change = super::policy::network_change(old_baseline.as_ref(), None, None);
                let reason =
                    "Нет подключения к сети после смены маршрута — запросы временно остановлены"
                        .to_string();
                self.register_and_emit_network_alert_locked(
                    env,
                    inner,
                    super::alerts::NetworkAlertSpec {
                        existing_id: None,
                        target_ip: String::new(),
                        tel: None,
                        clear_old_state: None,
                        affected_providers: non_blocked,
                        already_blocked_providers: already_blocked,
                        healthy_providers: &[],
                        provider,
                        report: None,
                        network_change: net_change,
                        phase: crate::proxy::hold_queue::PHASE_FAILED,
                        gate_reason: reason,
                        timing_label: "offline_wake_grace_expired_failed",
                        emit_pause_status: true,
                        emit_network_changed: false,
                        popup_already_visible: false,
                        t0,
                    },
                )
                .await;
            } else {
                let reason = match st.interception_behavior {
                    crate::state::InterceptionBehavior::AutoLockSilent => {
                        "Нет подключения к сети — трафик заблокирован до восстановления подключения"
                    }
                    _ => {
                        "Нет подключения к сети — трафик приостановлен до восстановления подключения"
                    }
                };
                self.set_gate_reason(Some(reason.to_string()));
                if st.interception_behavior == crate::state::InterceptionBehavior::AutoLockSilent {
                    for p in non_blocked {
                        let _ = env.state.block_provider(p).await;
                    }
                    let st_after = env.state.get_data().await;
                    self.sync_gates_with_state_and_pending(&st_after, None);
                } else {
                    let blocked_set = self.collect_was_blocked_set(inner, st);
                    self.freeze_providers_pending(st, non_blocked, &blocked_set);
                }
                self.hide_popup(env);
            }
        } else {
            self.emit_pause_status();
        }
    }
}

#[cfg(test)]
#[path = "../guard_tests/wake_grace_tests.rs"]
mod tests;
