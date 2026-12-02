//! Native OS sleep/wake lifecycle coordinator, clock-jump fallback detector,
//! wake-event deduplicator, and 20s wake-recovery grace window.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime};

use super::diag;
use super::types::{Env, Inner, NetworkGuard};

/// Post-wake recovery grace window during which transient offline/DNS errors keep
/// traffic fail-closed in `Gate::Pending` without emitting premature `PHASE_FAILED`
/// or engaging `PauseMode::UntilNetworkChange`.
pub const WAKE_RECOVERY_GRACE_SECS: u64 = 20;
/// Wall-clock vs monotonic drift threshold that triggers fallback `on_os_wake()`.
pub const CLOCK_JUMP_THRESHOLD_SECS: u64 = 15;
/// Deduplication window for paired OS resume events (e.g. Windows
/// `PBT_APMRESUMEAUTOMATIC` + `PBT_APMRESUMESUSPEND`).
pub const WAKE_EVENT_DEDUP_WINDOW_SECS: u64 = 3;

/// Short post-`NetworkChanged` grace window during which route entry connections perform
/// jittered retries before failing closed into `route://unavailable`.
pub const NETWORK_CHANGE_RETRY_WINDOW_SECS: u64 = 4;

const DEFAULT_OFFLINE_PROBE_BUDGET_SECS: u64 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockJumpKind {
    Forward,
    Backward,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ClockJumpEvent {
    pub kind: ClockJumpKind,
    pub delta_secs: f64,
}

/// Detects OS sleep or NTP clock jumps by comparing `SystemTime` and `Instant` deltas.
/// Critical on macOS where `Instant` (`mach_absolute_time`) freezes during sleep.
#[derive(Debug, Clone)]
pub struct ClockJumpDetector {
    last_instant: Instant,
    last_system: SystemTime,
}

impl Default for ClockJumpDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl ClockJumpDetector {
    pub fn new() -> Self {
        Self::with_clocks(Instant::now(), SystemTime::now())
    }

    pub fn with_clocks(instant: Instant, system: SystemTime) -> Self {
        Self {
            last_instant: instant,
            last_system: system,
        }
    }

    pub fn check(&mut self) -> Option<ClockJumpEvent> {
        self.check_at(Instant::now(), SystemTime::now())
    }

    pub fn check_at(&mut self, now_inst: Instant, now_sys: SystemTime) -> Option<ClockJumpEvent> {
        let inst_secs = now_inst
            .saturating_duration_since(self.last_instant)
            .as_secs_f64();
        let sys_secs = match now_sys.duration_since(self.last_system) {
            Ok(d) => d.as_secs_f64(),
            Err(e) => -e.duration().as_secs_f64(),
        };
        self.last_instant = now_inst;
        self.last_system = now_sys;

        let drift = sys_secs - inst_secs;
        if drift.abs() > CLOCK_JUMP_THRESHOLD_SECS as f64 {
            Some(ClockJumpEvent {
                kind: if drift >= 0.0 {
                    ClockJumpKind::Forward
                } else {
                    ClockJumpKind::Backward
                },
                delta_secs: drift.abs(),
            })
        } else {
            None
        }
    }
}

/// Deduplicates duplicate OS resume notifications within [`WAKE_EVENT_DEDUP_WINDOW_SECS`].
#[derive(Debug, Default)]
pub struct WakeEventDeduplicator {
    last_wake: Option<Instant>,
}

impl WakeEventDeduplicator {
    pub fn new() -> Self {
        Self::default()
    }

    /// Resets deduplication on actual sleep so rapid sleep->wake cycles are never dropped.
    pub fn record_sleep(&mut self) {
        self.last_wake = None;
    }

    /// Returns `true` when this wake event should be processed (not a duplicate within 3s).
    pub fn should_accept_wake(&mut self, now: Instant) -> bool {
        let window = Duration::from_secs(WAKE_EVENT_DEDUP_WINDOW_SECS);
        if self
            .last_wake
            .is_some_and(|prev| now.saturating_duration_since(prev) < window)
        {
            return false;
        }
        self.last_wake = Some(now);
        true
    }
}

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
            || self.sysproxy_sync_in_flight.swap(true, Ordering::SeqCst)
        {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            self.sysproxy_sync_in_flight.store(false, Ordering::SeqCst);
            return;
        };
        let env_clone = env.clone();
        let guard_weak = self.self_weak.get().cloned();
        handle.spawn(async move {
            let _ = tokio::task::spawn_blocking(crate::sysproxy::refresh_if_services_changed).await;
            let flags = crate::sysproxy::read_runtime_protection_flags().await;
            env_clone.auditor.set_protection_flags(flags);
            if let Some(weak) = guard_weak
                && let Some(g) = weak.upgrade()
            {
                g.sysproxy_sync_in_flight.store(false, Ordering::SeqCst);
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

    /// Wakes route checks and clears stale OS/DNS caches on an OS network change notification.
    pub async fn on_os_network_changed(&self) {
        {
            let mut st = self.wake_grace.lock().unwrap_or_else(|p| p.into_inner());
            st.network_changed_until = Some(
                current_tokio_instant() + Duration::from_secs(NETWORK_CHANGE_RETRY_WINDOW_SECS),
            );
        }
        super::fingerprint_os::invalidate_os_caches();
        crate::routing::net::clear_entry_dns_cache();
        crate::proxy::transit::invalidate_all_dns_caches();
        crate::proxy::route_watch::wake_all_route_watches();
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
        diag::record_tunnel_abort("probe_changed_offline");
        self.abort_active_tunnels();
        env.auditor.resolver.invalidate_direct_cache().await;
        let enabled_unrouted = st.enabled_unrouted_providers();
        Self::revoke_unrouted_session_allows(env, &enabled_unrouted).await;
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
