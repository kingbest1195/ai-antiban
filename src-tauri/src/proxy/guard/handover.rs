use std::collections::HashMap;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use crate::state::AppState;

use tokio::sync::watch;

use super::types::{Gate, MAX_STALL_SECS, NetworkGuard};

const MANUAL_TUNNEL_HANDOVER_WINDOW: Duration = Duration::from_secs(15);

pub(super) static MANUAL_TUNNEL_HANDOVER_UNTIL: LazyLock<
    std::sync::Mutex<HashMap<usize, Instant>>,
> = LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

impl NetworkGuard {
    /// Arms a short handover window during an explicit manual tunnel start when
    /// `!is_manual_killswitch()`, lifting any pre-tunnel `PauseMode::UntilNetworkChange` and
    /// clearing pre-tunnel `blocked_providers` so `emit_pause_status()` does not immediately
    /// self-kill the newly started tunnel on the stale home IP.
    pub async fn prepare_for_manual_tunnel_start(&self, state: &AppState) -> bool {
        if self.is_manual_killswitch() {
            return false;
        }
        let now = Instant::now();
        let deadline = now + MANUAL_TUNNEL_HANDOVER_WINDOW;
        {
            let mut map = MANUAL_TUNNEL_HANDOVER_UNTIL
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            map.retain(|_, v| *v > now);
            map.insert(self as *const Self as usize, deadline);
        }
        let was_paused = self.is_paused();
        let was_blocked_or_paused = was_paused || self.any_provider_gate_blocked();
        {
            let mut inner = self.inner.lock().await;
            self.clear_until_network_change_locked(&mut inner);
            if let (Some(p), Some(env)) = (inner.invalidate_alert(), self.env.get()) {
                env.hold_queue.remove(&p.id).await;
            }
            inner.handled_ip = None;
            inner.last_probe = None;
            inner.needs_reaudit = true;
        }
        let _ = state.clear_blocked_providers().await;
        if was_blocked_or_paused || self.any_provider_gate_blocked() {
            let mut moved_any = false;
            {
                let _g = self.gate_lock.lock().unwrap_or_else(|p| p.into_inner());
                if !*self.kill_tx.borrow() {
                    self.set_gate_reason(Some(
                        "Переключение на туннель — проверяем новый IP…".to_string(),
                    ));
                    if was_paused || *self.gate_tx.borrow() == Gate::Blocked {
                        self.gate_tx.send_replace(Gate::Pending);
                        for tx in self.provider_gates.values() {
                            tx.send_replace(Gate::Pending);
                        }
                        moved_any = true;
                    } else {
                        for tx in self.provider_gates.values() {
                            if *tx.borrow() == Gate::Blocked {
                                tx.send_replace(Gate::Pending);
                                moved_any = true;
                            }
                        }
                    }
                }
            }
            if moved_any {
                self.emit_pause_status();
            }
        }
        true
    }

    /// Returns `true` while an explicit manual tunnel handover window is active for this guard.
    pub fn is_manual_tunnel_handover_active(&self) -> bool {
        let now = Instant::now();
        let key = self as *const Self as usize;
        let mut map = MANUAL_TUNNEL_HANDOVER_UNTIL
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.retain(|_, v| *v > now);
        map.get(&key).is_some_and(|&until| until > now)
    }

    /// Clears any active manual tunnel handover window for this guard.
    pub fn clear_manual_tunnel_handover(&self) {
        let key = self as *const Self as usize;
        MANUAL_TUNNEL_HANDOVER_UNTIL
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&key);
    }
}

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
