//! Fail-closed suspend/resume lifecycle hooks, Clash provider hot-sync, and status emitters.

use std::sync::{Arc, atomic::Ordering};

use tauri::{Emitter, Manager};

use super::super::AppContext;
use super::super::tunnel_lifecycle::{
    TunnelStatusDto, get_tunnel_status_core, start_tunnel_locked,
};
use super::{TunnelRuntime, global_tunnel_runtime_for};
use crate::proxy::NetworkGuard;
use crate::state::{AppState, CoreTunnelTransportMode};
use crate::tunnel::{
    TunnelLifecycleState, fail_closed_snapshot_from, profile_store::set_tunnel_fail_closed,
    set_active_mixed_port, set_active_tunnel_node, sync_active_mixed_port_from_status,
};

/// Suspends an active tunnel when fail-closed protection engages (kill-switch, NetworkGuard
/// pause/cooldown, or OS sleep), remembering suspension so unlock/wake can resume cleanly.
pub async fn suspend_tunnel_for_fail_closed(
    state: &AppState,
    guard: Option<&NetworkGuard>,
    runtime: &TunnelRuntime,
) -> Option<TunnelStatusDto> {
    let had_active_port = crate::tunnel::active_mixed_port_addr().is_some();
    if had_active_port {
        set_tunnel_fail_closed(true);
    }
    set_active_mixed_port(None);
    set_active_tunnel_node(None);
    let _lifecycle_guard = runtime.lifecycle_lock.lock().await;
    let st = runtime.backend().status().await.ok()?;
    let was_running = matches!(
        st.state,
        TunnelLifecycleState::Running | TunnelLifecycleState::Starting
    );
    let is_error_or_quarantined = matches!(
        st.state,
        TunnelLifecycleState::Error | TunnelLifecycleState::Quarantined
    );
    if !was_running {
        if !is_error_or_quarantined && !st.fail_closed_active {
            set_tunnel_fail_closed(false);
        } else {
            sync_active_mixed_port_from_status(&st);
        }
        return None;
    }
    set_tunnel_fail_closed(true);
    let data = state.get_data().await;
    let fc = fail_closed_snapshot_from(&data, guard);
    let reason = fc
        .block_reason()
        .unwrap_or("tunnel suspended by fail-closed protection");
    runtime
        .suspended_by_fail_closed
        .store(true, Ordering::SeqCst);
    // On OS sleep without a hard kill-switch/pause/blocked gate, keep the elevated WinTun
    // helper or macOS NE process alive to avoid UAC prompts on every wake while fail-closed
    // remains armed until post-wake rebind validates the network.
    let hard_block = data.manual_killswitch
        || guard.is_some_and(|g| {
            g.is_manual_killswitch() || g.is_paused() || g.any_provider_gate_blocked()
        });
    if crate::tunnel::network_refresh::is_os_sleep_active() && !hard_block {
        crate::tunnel::network_refresh::set_tunnel_sleeping(true);
        drop(data);
        return get_tunnel_status_core(state, guard, runtime).await.ok();
    }
    state.write().await.v50.tunnel_active_primary = false;
    let _ = runtime.backend().stop_keeping_fail_closed(reason).await;
    get_tunnel_status_core(state, guard, runtime).await.ok()
}

/// Resumes a tunnel that was suspended by fail-closed protection once all fail-closed conditions
/// have cleared and `transport_mode != PacCompat`.
pub async fn resume_tunnel_if_eligible(
    state: &AppState,
    guard: Option<&NetworkGuard>,
    runtime: &TunnelRuntime,
) -> Option<TunnelStatusDto> {
    let _lifecycle_guard = runtime.lifecycle_lock.lock().await;
    if !runtime.suspended_by_fail_closed.load(Ordering::SeqCst) {
        if !crate::tunnel::network_refresh::is_tunnel_sleeping()
            && !crate::tunnel::network_refresh::is_wake_rebind_in_flight()
            && let Ok(st) = runtime.backend().status().await
            && !matches!(
                st.state,
                TunnelLifecycleState::Error | TunnelLifecycleState::Quarantined
            )
            && !st.fail_closed_active
        {
            sync_active_mixed_port_from_status(&st);
            set_tunnel_fail_closed(false);
        }
        return None;
    }
    let data = state.get_data().await;
    if data.v50.transport_mode == CoreTunnelTransportMode::PacCompat {
        runtime
            .suspended_by_fail_closed
            .store(false, Ordering::SeqCst);
        crate::tunnel::network_refresh::clear_sleep_state();
        return None;
    }
    if fail_closed_snapshot_from(&data, guard).is_blocked() {
        return None;
    }
    drop(data);
    // Keep-alive wake path: rebind in place if the backend survived sleep; only fall back to
    // full `start_tunnel_locked()` restart when the sidecar/NE genuinely died during sleep.
    let mut wake_guard = Some(crate::tunnel::network_refresh::enter_wake_rebind());
    let was_sleeping = crate::tunnel::network_refresh::take_tunnel_sleeping();
    if was_sleeping {
        let cfg = super::build_tunnel_config(state, guard, runtime).await;
        match crate::tunnel::network_refresh::handle_wake_or_network_change(
            runtime.backend(),
            &cfg,
            "os_wake",
        )
        .await
        {
            crate::tunnel::network_refresh::NetworkRefreshAction::Rebound { .. } => {
                runtime
                    .suspended_by_fail_closed
                    .store(false, Ordering::SeqCst);
                if let Ok(st) = runtime.backend().status().await {
                    sync_active_mixed_port_from_status(&st);
                }
                set_tunnel_fail_closed(false);
                drop(wake_guard.take());
                if let Some(g) = guard {
                    g.wake();
                }
                return get_tunnel_status_core(state, guard, runtime).await.ok();
            }
            crate::tunnel::network_refresh::NetworkRefreshAction::Noop => {
                crate::tunnel::network_refresh::set_tunnel_sleeping(true);
                drop(wake_guard.take());
                return get_tunnel_status_core(state, guard, runtime).await.ok();
            }
            crate::tunnel::network_refresh::NetworkRefreshAction::RestartRequired => {}
        }
    } else {
        drop(wake_guard.take());
    }
    let dto = match start_tunnel_locked(state, guard, runtime, false, false).await {
        Ok(dto) => dto,
        Err(_) => {
            if was_sleeping {
                crate::tunnel::network_refresh::set_tunnel_sleeping(true);
            }
            return None;
        }
    };
    let needs_post_wake_sync = wake_guard.take().is_some();
    let dto = if needs_post_wake_sync && dto.state == "running" {
        get_tunnel_status_core(state, guard, runtime)
            .await
            .unwrap_or(dto)
    } else {
        dto
    };
    if dto.state == "running"
        && let Some(g) = guard
    {
        g.wake();
    }
    Some(dto)
}

impl TunnelRuntime {
    /// Hot-switches `ZASTAVA_<PROVIDER>` via Clash API when the Core Tunnel is running.
    pub async fn sync_provider_group_if_running(
        &self,
        provider: &str,
        target: &str,
    ) -> Result<(), String> {
        let (_, group_name) = super::tunnel_nodes::provider_group_name(provider)?;
        let st = self.backend().status().await.map_err(|e| e.to_string())?;
        if st.state == TunnelLifecycleState::Running {
            self.backend()
                .select_node(group_name, target)
                .await
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

pub fn emit_status_changed_if_app(app: &tauri::AppHandle, dto: &TunnelStatusDto) {
    let _ = app.emit("tunnel://status-changed", dto);
}

pub async fn refresh_and_emit_status_for_app(app: &tauri::AppHandle) {
    let Some(state) = app.try_state::<AppContext>() else {
        return;
    };
    let guard = app.try_state::<std::sync::Arc<NetworkGuard>>();
    let runtime = global_tunnel_runtime_for(Some(app));
    if let Ok(dto) =
        get_tunnel_status_core(&state, guard.as_ref().map(|g| g.inner().as_ref()), runtime).await
    {
        emit_status_changed_if_app(app, &dto);
    }
}

/// Reloads an already-initialized running Core Tunnel when pinning or strict-pinning changes
/// so `ZASTAVA_PROXY` failover membership never lags behind `AppState`.
pub async fn reload_running_tunnel_if_active(
    app: &tauri::AppHandle,
    runtime: Option<&TunnelRuntime>,
) {
    let Some(rt) = runtime else {
        return;
    };
    let Some(state) = app.try_state::<AppContext>() else {
        return;
    };
    let guard = app.try_state::<Arc<NetworkGuard>>();
    let guard_ref = guard.as_ref().map(|g| g.inner().as_ref());
    let _lifecycle_guard = rt.lifecycle_lock.lock().await;
    let Ok(st) = rt.backend().status().await else {
        return;
    };
    let transport = state.get_data().await.v50.transport_mode;
    if st.state == TunnelLifecycleState::Running && transport != CoreTunnelTransportMode::PacCompat
    {
        let cfg = super::build_tunnel_config(&state, guard_ref, rt).await;
        let _ = rt.backend().reload(&cfg).await;
        if let Ok(dto) = get_tunnel_status_core(&state, guard_ref, rt).await {
            emit_status_changed_if_app(app, &dto);
        }
    }
}
