//! Native OS sleep/wake, network interface, and WinINet proxy change monitors (Layer 3).

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "windows")]
mod windows;

use std::sync::Arc;
use std::time::{Duration, Instant};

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

const CHANGE_DEBOUNCE: Duration = Duration::from_millis(350);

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
        let mut last_net_at: Option<Instant> = None;
        #[cfg(target_os = "windows")]
        let mut last_sysproxy_at: Option<Instant> = None;

        while let Some(ev) = rx.recv().await {
            if crate::startup::is_shutting_down_global() {
                break;
            }
            match ev {
                PowerEvent::WillSleep => {
                    let _ = ai_dna.flush_now();
                    crate::tunnel::notify_tunnel_fail_closed_suspend();
                    guard.on_os_sleep().await;
                }
                PowerEvent::DidWake => {
                    crate::sysproxy::platform::invalidate_temp_dns_cache();
                    let _ = guard.on_os_wake().await;
                    if !guard.is_manual_killswitch()
                        && !guard.is_paused()
                        && !guard.any_provider_gate_blocked()
                    {
                        crate::tunnel::notify_tunnel_fail_closed_resume();
                    }
                }
                PowerEvent::NetworkChanged => {
                    let now = Instant::now();
                    if last_net_at
                        .is_some_and(|t| now.saturating_duration_since(t) < CHANGE_DEBOUNCE)
                    {
                        continue;
                    }
                    last_net_at = Some(now);
                    crate::sysproxy::platform::invalidate_temp_dns_cache();
                    guard.on_os_network_changed().await;
                }
                #[cfg(target_os = "windows")]
                PowerEvent::SysproxyChanged => {
                    let now = Instant::now();
                    if last_sysproxy_at
                        .is_some_and(|t| now.saturating_duration_since(t) < CHANGE_DEBOUNCE)
                    {
                        continue;
                    }
                    last_sysproxy_at = Some(now);
                    if sysproxy::os_effects_enabled() && sysproxy::is_sysproxy_active() {
                        let _ = tokio::task::spawn_blocking(sysproxy::refresh_if_services_changed)
                            .await;
                    }
                    guard.wake();
                }
            }
        }
    });
}
