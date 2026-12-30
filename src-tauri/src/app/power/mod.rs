//! Native OS sleep/wake, network interface, and WinINet proxy change monitors (Layer 3).

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "windows")]
mod windows;

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;

use crate::proxy::NetworkGuard;
use crate::{state, sysproxy};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerEvent {
    WillSleep,
    DidWake,
    NetworkChanged,
    #[cfg(target_os = "windows")]
    SysproxyChanged,
}

const GUARD_NET_CHANGE_DEBOUNCE: Duration = Duration::from_millis(350);
const NETWORK_REFRESH_DEBOUNCE: Duration =
    Duration::from_millis(crate::tunnel::network_refresh::NETWORK_REFRESH_DEBOUNCE_MS);
#[cfg(target_os = "macos")]
const TEMP_DNS_CACHE_DEBOUNCE: Duration = Duration::from_millis(1200);
#[cfg(not(target_os = "macos"))]
const TEMP_DNS_CACHE_DEBOUNCE: Duration = Duration::from_millis(350);
#[cfg(target_os = "windows")]
const SYSPROXY_CHANGE_DEBOUNCE: Duration = Duration::from_millis(350);

/// Leading + trailing edge debouncer: fires immediately on the leading edge when idle, and
/// schedules at most one trailing execution at `last_fired_at + window` so follow-up events
/// inside the window (e.g. `T=500ms` inside `1200ms`) are never silently dropped.
#[derive(Debug, Clone)]
pub(super) struct LeadingTrailingDebounce {
    window: Duration,
    last_fired_at: Option<tokio::time::Instant>,
    trailing_due: Option<tokio::time::Instant>,
}

impl LeadingTrailingDebounce {
    pub(super) fn new(window: Duration) -> Self {
        Self {
            window,
            last_fired_at: None,
            trailing_due: None,
        }
    }

    pub(super) fn on_event(&mut self, now: tokio::time::Instant) -> bool {
        if self
            .last_fired_at
            .is_none_or(|t| now.saturating_duration_since(t) >= self.window)
        {
            self.last_fired_at = Some(now);
            self.trailing_due = None;
            true
        } else {
            if self.trailing_due.is_none()
                && let Some(last) = self.last_fired_at
            {
                self.trailing_due = Some(last + self.window);
            }
            false
        }
    }

    pub(super) fn next_deadline(&self) -> Option<tokio::time::Instant> {
        self.trailing_due
    }

    pub(super) fn take_due(&mut self, now: tokio::time::Instant) -> bool {
        if self.trailing_due.is_some_and(|due| now >= due) {
            self.last_fired_at = Some(now);
            self.trailing_due = None;
            true
        } else {
            false
        }
    }

    pub(super) fn mark_fired(&mut self, now: tokio::time::Instant) {
        self.last_fired_at = Some(now);
        self.trailing_due = None;
    }

    pub(super) fn clear_pending(&mut self) {
        self.trailing_due = None;
    }
}

/// Resumes a suspended Core Tunnel right after `on_os_wake()` freezes unrouted gates to
/// fail-closed `Gate::Pending` so `MixedPortSidecar` users with no external VPN can probe
/// their post-wake egress IP through `active_mixed_port_addr()` without deadlocking.
pub fn should_resume_tunnel_after_wake(guard: &NetworkGuard) -> bool {
    !guard.is_manual_killswitch() && !guard.is_paused() && !guard.any_provider_gate_blocked()
}

fn spawn_debounced_network_refresh() {
    if crate::tunnel::network_refresh::is_os_sleep_active()
        || crate::tunnel::network_refresh::is_tunnel_sleeping()
    {
        return;
    }
    let Some(cfg) = crate::tunnel::network_refresh::last_tunnel_config() else {
        return;
    };
    let rt = crate::commands::tunnel::global_tunnel_runtime_for(None);
    tauri::async_runtime::spawn(async move {
        let Ok(_lifecycle_guard) = rt.lifecycle_lock.try_lock() else {
            crate::diagnostics::record(
                "tunnel:refresh",
                "Skipping debounced network_changed refresh: lifecycle transition in progress",
            );
            return;
        };
        let _ = crate::tunnel::network_refresh::handle_wake_or_network_change(
            rt.backend(),
            &cfg,
            "network_changed",
        )
        .await;
    });
}

/// Starts the platform-native OS power and network change observers in dedicated
/// background threads and dispatches events to [`NetworkGuard`].
pub fn spawn_power_event_monitor(guard: Arc<NetworkGuard>, ai_dna: state::AiDnaStore) {
    guard.set_ai_dna(ai_dna.clone());
    if !sysproxy::os_effects_enabled() {
        return;
    }

    let (tx, mut rx) = mpsc::unbounded_channel::<PowerEvent>();

    #[cfg(target_os = "macos")]
    macos::spawn_macos_power_monitor(tx.clone());
    #[cfg(target_os = "windows")]
    windows::spawn_windows_power_monitor(tx.clone());
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let _ = tx;

    tauri::async_runtime::spawn(async move {
        let mut guard_net_debounce = LeadingTrailingDebounce::new(GUARD_NET_CHANGE_DEBOUNCE);
        let mut temp_dns_debounce = LeadingTrailingDebounce::new(TEMP_DNS_CACHE_DEBOUNCE);
        let mut network_refresh_debounce = LeadingTrailingDebounce::new(NETWORK_REFRESH_DEBOUNCE);
        #[cfg(target_os = "windows")]
        let mut sysproxy_debounce = LeadingTrailingDebounce::new(SYSPROXY_CHANGE_DEBOUNCE);

        loop {
            let next_deadline = [
                guard_net_debounce.next_deadline(),
                temp_dns_debounce.next_deadline(),
                network_refresh_debounce.next_deadline(),
                #[cfg(target_os = "windows")]
                sysproxy_debounce.next_deadline(),
            ]
            .into_iter()
            .flatten()
            .min();

            tokio::select! {
                maybe_ev = rx.recv() => {
                    let Some(ev) = maybe_ev else {
                        break;
                    };
                    if crate::startup::is_shutting_down_global() {
                        break;
                    }
                    let now = tokio::time::Instant::now();
                    match ev {
                        PowerEvent::WillSleep => {
                            guard_net_debounce.clear_pending();
                            temp_dns_debounce.clear_pending();
                            network_refresh_debounce.clear_pending();
                            #[cfg(target_os = "windows")]
                            sysproxy_debounce.clear_pending();
                            let _ = ai_dna.flush_now();
                            crate::tunnel::network_refresh::set_os_sleep_active(true);
                            crate::tunnel::notify_tunnel_fail_closed_suspend();
                            guard.on_os_sleep().await;
                        }
                        PowerEvent::DidWake => {
                            guard_net_debounce.clear_pending();
                            temp_dns_debounce.mark_fired(now);
                            network_refresh_debounce.mark_fired(now);
                            #[cfg(target_os = "windows")]
                            sysproxy_debounce.clear_pending();
                            crate::tunnel::network_refresh::set_os_sleep_active(false);
                            crate::sysproxy::platform::invalidate_temp_dns_cache();
                            let _ = guard.on_os_wake().await;
                            if should_resume_tunnel_after_wake(&guard) {
                                crate::tunnel::notify_tunnel_fail_closed_resume();
                            }
                        }
                        PowerEvent::NetworkChanged => {
                            if temp_dns_debounce.on_event(now) {
                                crate::sysproxy::platform::invalidate_temp_dns_cache();
                            }
                            if guard_net_debounce.on_event(now) {
                                guard.on_os_network_changed().await;
                            }
                            if network_refresh_debounce.on_event(now) {
                                spawn_debounced_network_refresh();
                            }
                        }
                        #[cfg(target_os = "windows")]
                        PowerEvent::SysproxyChanged => {
                            if sysproxy_debounce.on_event(now) {
                                if sysproxy::os_effects_enabled() && sysproxy::is_sysproxy_active() {
                                    let _ = tokio::task::spawn_blocking(
                                        sysproxy::refresh_if_services_changed,
                                    )
                                    .await;
                                }
                                guard.wake();
                            }
                        }
                    }
                }
                _ = async {
                    match next_deadline {
                        Some(deadline) => tokio::time::sleep_until(deadline).await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    if crate::startup::is_shutting_down_global() {
                        break;
                    }
                    let now = tokio::time::Instant::now();
                    if temp_dns_debounce.take_due(now) {
                        crate::sysproxy::platform::invalidate_temp_dns_cache();
                    }
                    if guard_net_debounce.take_due(now) {
                        guard.on_os_network_changed().await;
                    }
                    if network_refresh_debounce.take_due(now) {
                        spawn_debounced_network_refresh();
                    }
                    #[cfg(target_os = "windows")]
                    if sysproxy_debounce.take_due(now) {
                        if sysproxy::os_effects_enabled() && sysproxy::is_sysproxy_active() {
                            let _ = tokio::task::spawn_blocking(
                                sysproxy::refresh_if_services_changed,
                            )
                            .await;
                        }
                        guard.wake();
                    }
                }
            }
        }
    });
}

#[cfg(test)]
mod tests;
