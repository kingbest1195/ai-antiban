use std::sync::atomic::Ordering;
use std::time::Duration;

use tokio::sync::watch;

use crate::auditor::geo_matrix::ProviderId;
use crate::proxy::hold_queue::DEFAULT_HOLD_TTL_SECS;
use crate::state::{AppState, KNOWN_PROVIDERS};

use super::types::{Gate, GuardPauseStatus, Inner, MAX_STALL_SECS, NetworkGuard, PauseMode};

/// Waits until the gate is open. Returns `false` immediately when blocked or stall limit is exceeded.
pub async fn wait_open(rx: &mut watch::Receiver<Gate>) -> bool {
    let fut = async {
        loop {
            match *rx.borrow_and_update() {
                Gate::Open => return true,
                Gate::Blocked => return false,
                Gate::Pending => {}
            }
            if rx.changed().await.is_err() {
                return false;
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(MAX_STALL_SECS), fut)
        .await
        .unwrap_or(false)
}

/// Completes as soon as the gate leaves the `Open` state.
pub async fn gate_closed(rx: &mut watch::Receiver<Gate>) {
    loop {
        if *rx.borrow_and_update() != Gate::Open {
            return;
        }
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// Completes as soon as shutdown tunnel abort is signalled.
pub async fn shutdown_aborted(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

impl NetworkGuard {
    /// Engages the kill flag and blocks the gate as one step with respect to `set_gate`.
    fn engage_kill(&self) {
        {
            let _g = self.gate_lock.lock().unwrap_or_else(|p| p.into_inner());
            self.kill_tx.send_replace(true);
            self.set_pause_mode_raw(PauseMode::Manual);
            self.set_gate_reason(Some(
                "Включён ручной Kill-Switch — все ИИ-запросы остановлены".to_string(),
            ));
            self.gate_tx.send_replace(Gate::Blocked);
            for tx in self.provider_gates.values() {
                tx.send_replace(Gate::Blocked);
            }
        }
        self.emit_pause_status();
    }

    /// Lifts the kill flag and opens the gate as one step with respect to `set_gate`.
    fn release_kill(&self) {
        {
            let _g = self.gate_lock.lock().unwrap_or_else(|p| p.into_inner());
            self.kill_tx.send_replace(false);
            self.set_pause_mode_raw(PauseMode::None);
            self.set_gate_reason(None);
            self.gate_tx.send_replace(Gate::Open);
            for tx in self.provider_gates.values() {
                tx.send_replace(Gate::Open);
            }
        }
        self.emit_pause_status();
    }

    /// Puts the guard in `PauseMode::UntilNetworkChange`: unrouted AI traffic stays paused
    /// (`Gate::Blocked`) until the network interface/IP changes or `invalidate_cache` clears it.
    /// Does not override an active manual kill-switch.
    pub async fn pause_until_network_change(
        &self,
        state: &AppState,
        reason: Option<String>,
    ) -> GuardPauseStatus {
        if self.is_manual_killswitch() {
            return self.pause_status();
        }
        let cleaned_reason = reason
            .map(|r| r.trim().to_string())
            .filter(|r| !r.is_empty())
            .unwrap_or_else(|| "Защита поставлена на паузу до следующей смены сети".to_string());
        self.set_pause_mode_raw(PauseMode::UntilNetworkChange);
        self.set_gate_reason(Some(cleaned_reason.clone()));

        let enabled_unrouted = state.enabled_unrouted_providers().await;
        for p in &enabled_unrouted {
            let _ = state.block_provider(p).await;
        }
        let st = state.get_data().await;
        let should_abort_tunnels = {
            let mut inner = self.inner.lock().await;
            let already_waiting_bind = inner.pending_pause_ip_bind;
            inner.pause_epoch = inner.pause_epoch.wrapping_add(1);
            let target_ip = inner.pending.as_ref().map(|p| p.target_ip.clone());
            let detecting_unresolved = inner.probe_in_flight
                || inner.route_dirty
                || inner
                    .pending
                    .as_ref()
                    .is_some_and(|p| p.target_ip.is_empty());
            let removed = if detecting_unresolved {
                inner.invalidate_alert_keep_probe()
            } else {
                inner.invalidate_alert()
            };
            if let (Some(p), Some(env)) = (removed, self.env.get()) {
                env.hold_queue.remove(&p.id).await;
            }
            self.bind_pause_ip_locked(&mut inner, target_ip.as_deref(), detecting_unresolved);
            self.sync_gates_with_state_and_pending(&st, inner.pending.as_ref());
            !already_waiting_bind && !detecting_unresolved
        };
        if should_abort_tunnels {
            self.abort_active_tunnels();
        }
        if let Some(env) = self.env.get() {
            self.hide_popup(env);
        }
        self.pause_status()
    }

    /// Marks `PauseMode::UntilNetworkChange` when an alert is blocked until network change
    /// without clearing `blocked_providers` or overriding explicit target selections.
    pub async fn mark_paused_until_network_change(&self, reason: Option<String>) {
        if self.is_manual_killswitch() {
            return;
        }
        if let Some(r) = reason
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        {
            self.set_gate_reason(Some(r));
        } else if self.gate_reason().is_none() {
            self.set_gate_reason(Some("Защита на паузе до следующей смены сети".to_string()));
        }
        self.set_pause_mode_raw(PauseMode::UntilNetworkChange);
        let mut inner = self.inner.lock().await;
        inner.pause_epoch = inner.pause_epoch.wrapping_add(1);
        let target_ip = inner.pending.as_ref().map(|p| p.target_ip.clone());
        let detecting_unresolved = inner.probe_in_flight
            || inner.route_dirty
            || inner
                .pending
                .as_ref()
                .is_some_and(|p| p.target_ip.is_empty());
        self.bind_pause_ip_locked(&mut inner, target_ip.as_deref(), detecting_unresolved);
        if let Some(env) = self.env.get() {
            let st = env.state.get_data().await;
            self.sync_gates_with_state_and_pending(&st, inner.pending.as_ref());
            self.hide_popup(env);
        } else {
            self.set_gate(Gate::Blocked);
        }
    }

    /// Binds `paused_ip` for `PauseMode::UntilNetworkChange`. When paused during `phase: "detecting"`
    /// before the new route's egress IP is resolved, leaves `paused_ip = None` and arms
    /// `pending_pause_ip_bind = true` so the first probe response on `paused_route_fp` binds the
    /// new IP instead of trapping the stale pre-change `observed_ip`.
    pub(super) fn bind_pause_ip_locked(
        &self,
        inner: &mut Inner,
        known_target_ip: Option<&str>,
        detecting_unresolved: bool,
    ) {
        if let Some(ip) = known_target_ip
            .filter(|s| !s.is_empty())
            .map(str::to_string)
        {
            inner.paused_ip = Some(ip.clone());
            inner.handled_ip = Some(ip);
            inner.pending_pause_ip_bind = false;
            inner.paused_route_fp = inner.last_route_fp.clone();
            return;
        }
        if detecting_unresolved || inner.pending_pause_ip_bind {
            inner.paused_ip = None;
            inner.pending_pause_ip_bind = true;
            inner.paused_route_fp = inner.last_route_fp.clone();
            return;
        }
        let current_ip = inner
            .observed_ip
            .clone()
            .or_else(|| inner.handled_ip.clone())
            .or_else(|| inner.baseline.as_ref().map(|b| b.ip.clone()));
        inner.paused_ip = current_ip.clone();
        if inner.handled_ip.is_none() {
            inner.handled_ip = current_ip;
        }
        inner.pending_pause_ip_bind = false;
        inner.paused_route_fp = inner.last_route_fp.clone();
    }

    pub(super) fn clear_until_network_change_locked(&self, inner: &mut Inner) -> bool {
        if self.is_manual_killswitch() {
            return false;
        }
        let mut pm = self.pause_mode.lock().unwrap_or_else(|p| p.into_inner());
        let was_until_change = *pm == PauseMode::UntilNetworkChange;
        if was_until_change {
            *pm = PauseMode::None;
        }
        drop(pm);
        inner.paused_ip = None;
        inner.pending_pause_ip_bind = false;
        inner.paused_route_fp = None;
        if was_until_change {
            self.set_gate_reason(None);
        }
        was_until_change
    }

    /// Clears `PauseMode::UntilNetworkChange` on network change or cache invalidation.
    /// Never lifts a manual kill-switch. Returns `true` when an `UntilNetworkChange` pause was cleared.
    pub async fn clear_pause_on_network_change(
        &self,
        state: Option<&AppState>,
        open_gate_if_blocked: bool,
    ) -> bool {
        if self.is_manual_killswitch() {
            return false;
        }
        let cleared = {
            let mut inner = self.inner.lock().await;
            let cleared = self.clear_until_network_change_locked(&mut inner);
            if cleared {
                inner.handled_ip = None;
            }
            cleared
        };
        if cleared {
            if let Some(st) = state {
                let _ = st.clear_blocked_providers().await;
                if open_gate_if_blocked && self.any_provider_gate_blocked() {
                    self.sync_gates_with_state(st).await;
                }
            } else if open_gate_if_blocked && self.any_provider_gate_blocked() {
                self.set_gate(Gate::Open);
            }
        }
        cleared
    }

    /// Invalidates cached network telemetry and automatically clears any `UntilNetworkChange` pause.
    #[cfg(test)]
    pub async fn invalidate_cache_and_clear_pause(
        &self,
        resolver: &crate::auditor::network::NetworkResolver,
        state: Option<&AppState>,
    ) -> bool {
        resolver.invalidate_cache().await;
        self.clear_pause_on_network_change(state, true).await
    }

    /// Clears automatic provider blocks, `PauseMode::UntilNetworkChange`, and pending alerts
    /// when `!is_manual_killswitch()`, opens gates, and triggers an immediate re-audit.
    /// Used when the user clicks "Снять СТОП СЕТИ" in the tray or UI while only automatic blocks
    /// (never the manual kill-switch) are active.
    pub async fn clear_stop_and_reaudit(&self, state: &AppState) {
        if self.is_manual_killswitch() {
            return;
        }
        {
            let mut inner = self.inner.lock().await;
            self.clear_until_network_change_locked(&mut inner);
            self.restore_epoch.fetch_add(1, Ordering::SeqCst);
            if let (Some(p), Some(env)) = (inner.invalidate_alert(), self.env.get()) {
                env.hold_queue.remove(&p.id).await;
            }
            if let Some(env) = self.env.get() {
                env.hold_queue.cancel_all_superseded().await;
            }
            inner.handled_ip = None;
            inner.last_probe = None;
            inner.needs_reaudit = true;
        }
        self.set_gate_reason(None);
        let _ = state.clear_blocked_providers().await;
        let st = state.get_data().await;
        self.sync_gates_with_state_and_pending(&st, None);
        if let Some(env) = self.env.get() {
            self.hide_popup(env);
        }
        self.kick_reaudit();
    }

    /// Re-engages a manual kill-switch saved by a previous run (a restart must not lift it).
    /// Returns whether it is engaged.
    pub async fn restore_manual_killswitch(&self, state: &AppState) -> bool {
        if state.is_manual_killswitch_saved().await {
            self.engage_kill();
            true
        } else {
            false
        }
    }

    #[cfg(test)]
    pub fn is_gate_blocked(&self) -> bool {
        self.gate() == Gate::Blocked
    }

    pub async fn set_manual_killswitch(&self, freeze: bool, state: &AppState) -> bool {
        if freeze {
            self.engage_kill();
            self.abort_active_tunnels();
            if let Err(e) = state.set_manual_killswitch_saved(true).await {
                eprintln!("Warning: could not persist the kill-switch: {e}");
            }
            let mut inner = self.inner.lock().await;
            inner.pause_epoch = inner.pause_epoch.wrapping_add(1);
            if let (Some(p), Some(env)) = (inner.invalidate_alert(), self.env.get()) {
                env.hold_queue.remove(&p.id).await;
            }
            drop(inner);
            for p in KNOWN_PROVIDERS {
                let _ = state.block_provider(p).await;
            }
            if let Some(env) = self.env.get() {
                self.hide_popup(env);
            }
            true
        } else {
            self.release_kill();
            if let Err(e) = state.set_manual_killswitch_saved(false).await {
                eprintln!("Warning: could not persist the kill-switch: {e}");
            }
            let mut inner = self.inner.lock().await;
            self.restore_epoch.fetch_add(1, Ordering::SeqCst);
            if let (Some(p), Some(env)) = (inner.invalidate_alert(), self.env.get()) {
                env.hold_queue.remove(&p.id).await;
            }
            if let Some(env) = self.env.get() {
                env.hold_queue.cancel_all_superseded().await;
            }
            inner.paused_ip = None;
            inner.pending_pause_ip_bind = false;
            inner.paused_route_fp = None;
            inner.handled_ip = None;
            inner.needs_reaudit = false;
            drop(inner);
            let _ = state.clear_blocked_providers().await;
            if let Some(env) = self.env.get() {
                self.hide_popup(env);
            }
            false
        }
    }

    pub async fn freeze_for_test(&self) {
        self.set_gate(Gate::Blocked);
        self.abort_active_tunnels();
        if let Some(env) = self.env.get() {
            env.io.show_alert_popup(None);
        }
    }

    fn has_active_interactive_popup(&self) -> bool {
        !self.is_paused()
            && self.env.get().is_some_and(|env| {
                env.hold_queue
                    .current_alert()
                    .is_some_and(|a| a.scope != "checkout")
            })
    }

    fn is_probe_in_flight_nonblocking(&self) -> bool {
        self.inner
            .try_lock()
            .map(|g| g.probe_in_flight)
            .unwrap_or(true)
    }

    async fn await_gate_rx_with_limit(
        rx: &mut watch::Receiver<Gate>,
        shutdown_rx: &mut watch::Receiver<bool>,
        limit: Duration,
    ) -> Option<Gate> {
        let fut = async {
            loop {
                if *shutdown_rx.borrow_and_update() {
                    return Gate::Blocked;
                }
                let g = *rx.borrow_and_update();
                if g != Gate::Pending {
                    return g;
                }
                tokio::select! {
                    changed = rx.changed() => {
                        if changed.is_err() {
                            return Gate::Blocked;
                        }
                    }
                    _ = shutdown_aborted(shutdown_rx) => return Gate::Blocked,
                }
            }
        };
        tokio::time::timeout(limit, fut).await.ok()
    }

    #[cfg(test)]
    async fn await_gate_rx(&self, mut rx: watch::Receiver<Gate>) -> Gate {
        let mut shutdown_rx = self.subscribe_shutdown_abort();
        let total_limit = Duration::from_secs(DEFAULT_HOLD_TTL_SECS + 15);
        Self::await_gate_rx_with_limit(&mut rx, &mut shutdown_rx, total_limit)
            .await
            .unwrap_or(Gate::Blocked)
    }

    /// Used by new CONNECT requests: waits for the user's decision while the gate is pending.
    #[cfg(test)]
    pub async fn await_decision(&self) -> Gate {
        self.await_gate_rx(self.gate_tx.subscribe()).await
    }

    /// Waits for a specific provider's gate decision while pending.
    /// If the gate stays `Pending` (`detecting`) past 1200ms while a real AI CONNECT is held,
    /// surfaces the deferred `alert-popup`. When no interactive `AskPopup` is open (and outside
    /// active `WakeGrace` / live `probe_in_flight`), bounds waiting to a short settle window
    /// instead of hanging CONNECT for 75s.
    pub async fn await_decision_for(&self, provider: ProviderId) -> Gate {
        let mut rx = self.subscribe_for(provider);
        let mut shutdown_rx = self.subscribe_shutdown_abort();
        let grace = Duration::from_millis(1200);
        if let Some(g) = Self::await_gate_rx_with_limit(&mut rx, &mut shutdown_rx, grace).await {
            return g;
        }
        self.show_detecting_popup_if_pending().await;

        let total_deadline = tokio::time::Instant::now()
            + Duration::from_secs(DEFAULT_HOLD_TTL_SECS + 15).saturating_sub(grace);
        let settle_window = Duration::from_millis(4500);
        let poll_step = Duration::from_millis(250);
        let mut quiet_since: Option<tokio::time::Instant> = None;

        loop {
            if *shutdown_rx.borrow_and_update() {
                return Gate::Blocked;
            }
            let g = *rx.borrow_and_update();
            if g != Gate::Pending {
                return g;
            }
            let now = tokio::time::Instant::now();
            if now >= total_deadline {
                return Gate::Blocked;
            }
            let hold_open = self.has_active_interactive_popup()
                || self.is_wake_grace_active()
                || self.is_probe_in_flight_nonblocking();
            let step = if hold_open {
                quiet_since = None;
                poll_step.min(total_deadline.saturating_duration_since(now))
            } else {
                let q_start = *quiet_since.get_or_insert(now);
                let settle_rem =
                    settle_window.saturating_sub(now.saturating_duration_since(q_start));
                if settle_rem.is_zero() {
                    return Gate::Blocked;
                }
                settle_rem
                    .min(poll_step)
                    .min(total_deadline.saturating_duration_since(now))
            };
            tokio::select! {
                changed = rx.changed() => {
                    if changed.is_err() {
                        return Gate::Blocked;
                    }
                }
                _ = shutdown_aborted(&mut shutdown_rx) => return Gate::Blocked,
                _ = tokio::time::sleep(step) => {}
            }
        }
    }
}
