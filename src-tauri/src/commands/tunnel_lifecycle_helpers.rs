use std::sync::atomic::Ordering;

use super::{TunnelStatusDto, get_tunnel_status_core};
use crate::commands::tunnel::tunnel_pinning::{
    format_tunnel_error_ru, invalidate_third_party_vpn_conflict_cache,
};
use crate::commands::tunnel::{TunnelRuntime, build_tunnel_config, hydrate_profile_if_needed};
use crate::proxy::NetworkGuard;
use crate::state::{AppState, CoreTunnelMode, CoreTunnelTransportMode, FailoverPolicy};
use crate::tunnel::{
    TunnelError, TunnelLifecycleState, network_refresh, profile_store::set_tunnel_fail_closed,
    set_active_mixed_port, set_active_tunnel_node,
};

pub(super) fn clear_runtime_stop_flags(runtime: &TunnelRuntime) {
    runtime.desired_running.store(false, Ordering::SeqCst);
    runtime
        .suspended_by_fail_closed
        .store(false, Ordering::SeqCst);
    network_refresh::clear_sleep_state();
    invalidate_third_party_vpn_conflict_cache();
    set_active_mixed_port(None);
    set_active_tunnel_node(None);
}

pub async fn stop_tunnel_core(
    state: &AppState,
    guard: Option<&NetworkGuard>,
    runtime: &TunnelRuntime,
) -> Result<TunnelStatusDto, String> {
    let _lifecycle_guard = runtime.lifecycle_lock.lock().await;
    if let Some(g) = guard {
        g.clear_manual_tunnel_handover();
    }
    clear_runtime_stop_flags(runtime);
    runtime
        .backend()
        .stop()
        .await
        .map_err(|e| format_tunnel_error_ru(&e))?;
    set_tunnel_fail_closed(false);
    state.write().await.v50.tunnel_active_primary = false;
    let _ = state.save_async().await;
    crate::diagnostics::record("tunnel:stop", "tunnel stopped");
    get_tunnel_status_core(state, guard, runtime).await
}

pub(super) async fn clear_non_killswitch_cooldown_if_present(
    state: &AppState,
    guard: Option<&NetworkGuard>,
    log_tag: &str,
) {
    let manual_ks =
        state.get_data().await.manual_killswitch || guard.is_some_and(|g| g.is_manual_killswitch());
    if manual_ks {
        return;
    }
    let cleared_cooldown = {
        let mut w = state.write().await;
        if w.ip_change_cooldown_until.is_some() || w.ip_change_cooldown_reason.is_some() {
            w.clear_ip_change_cooldown();
            true
        } else {
            false
        }
    };
    if cleared_cooldown {
        let _ = state.save_async().await;
        crate::diagnostics::record(log_tag, "cleared stale/non-killswitch ip_change_cooldown");
    }
    if let Some(g) = guard {
        g.wake();
    }
}

pub(super) async fn reload_if_running(
    state: &AppState,
    guard: Option<&NetworkGuard>,
    runtime: &TunnelRuntime,
) -> Result<(), String> {
    reload_if_running_with(state, guard, runtime, false)
        .await
        .map(|_| ())
}

async fn reload_if_running_with(
    state: &AppState,
    guard: Option<&NetworkGuard>,
    runtime: &TunnelRuntime,
    manual_mode_switch: bool,
) -> Result<bool, String> {
    let st = runtime
        .backend()
        .status()
        .await
        .map_err(|e| format_tunnel_error_ru(&e))?;
    let transport = state.get_data().await.v50.transport_mode;
    if st.state == TunnelLifecycleState::Running && transport != CoreTunnelTransportMode::PacCompat
    {
        let mut cfg = build_tunnel_config(state, guard, runtime).await;
        let manual_ks = cfg.fail_closed_guard.manual_killswitch
            || guard.is_some_and(|g| g.is_manual_killswitch());
        if manual_mode_switch && !manual_ks {
            cfg.fail_closed_guard.ip_change_cooldown_active = false;
            cfg.fail_closed_guard.strict_pinning_blocked = false;
            set_tunnel_fail_closed(false);
        }
        if let Err(err) = runtime.backend().reload(&cfg).await {
            if matches!(err, TunnelError::ElevationDeclined(_)) {
                runtime.mark_tun_uac_declined(true);
            }
            return Err(format_tunnel_error_ru(&err));
        }
        if cfg.tun_enabled
            && runtime
                .backend()
                .status()
                .await
                .is_ok_and(|s| !s.tun_elevated && s.last_error.is_none())
        {
            runtime.mark_tun_uac_declined(true);
        }
        return Ok(true);
    }
    Ok(false)
}

pub async fn set_tunnel_mode_core(
    mode: CoreTunnelMode,
    state: &AppState,
    guard: Option<&NetworkGuard>,
    runtime: &TunnelRuntime,
) -> Result<TunnelStatusDto, String> {
    let _lifecycle_guard = runtime.lifecycle_lock.lock().await;
    hydrate_profile_if_needed(state, runtime).await;
    if mode == CoreTunnelMode::FullVpnExceptRu {
        runtime.mark_tun_uac_declined(false);
    }
    state.write().await.v50.tunnel_mode = mode;
    state.save_async().await.map_err(|e| e.to_string())?;
    let reloaded = reload_if_running_with(state, guard, runtime, true).await?;
    if reloaded {
        clear_non_killswitch_cooldown_if_present(state, guard, "tunnel:mode_switch").await;
    }
    get_tunnel_status_core(state, guard, runtime).await
}

pub async fn set_tunnel_transport_mode_core(
    transport: CoreTunnelTransportMode,
    state: &AppState,
    guard: Option<&NetworkGuard>,
    runtime: &TunnelRuntime,
) -> Result<TunnelStatusDto, String> {
    let _lifecycle_guard = runtime.lifecycle_lock.lock().await;
    hydrate_profile_if_needed(state, runtime).await;
    {
        let mut w = state.write().await;
        w.v50.transport_mode = transport;
        if transport == CoreTunnelTransportMode::PacCompat {
            w.v50.tunnel_active_primary = false;
        }
    }
    state.save_async().await.map_err(|e| e.to_string())?;

    if transport == CoreTunnelTransportMode::PacCompat {
        clear_runtime_stop_flags(runtime);
        runtime.backend().stop().await.map_err(|e| e.to_string())?;
        set_tunnel_fail_closed(false);
    }
    get_tunnel_status_core(state, guard, runtime).await
}

pub async fn set_tunnel_failover_policy_core(
    policy: FailoverPolicy,
    state: &AppState,
    guard: Option<&NetworkGuard>,
    runtime: &TunnelRuntime,
) -> Result<TunnelStatusDto, String> {
    let _lifecycle_guard = runtime.lifecycle_lock.lock().await;
    hydrate_profile_if_needed(state, runtime).await;
    state.write().await.v50.failover_policy = policy;
    state.save_async().await.map_err(|e| e.to_string())?;
    reload_if_running(state, guard, runtime).await?;
    get_tunnel_status_core(state, guard, runtime).await
}
