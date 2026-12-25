//! Interception resolution/simulation, behavior & popup position settings, network kill-switch.

mod helpers;
mod sim;
mod stop_helper;

use super::AppContext;
use crate::popup::show_and_position_alert_popup;
use crate::{auditor, proxy, state};
use helpers::{ResolveInterceptionParams, resolve_interception_with_params};
use sim::build_simulated_risk_report;
use tauri::{Emitter, Manager};

pub(crate) use sim::build_simulation_network_change;
pub(crate) use stop_helper::toggle_or_clear_stop_core;

#[derive(serde::Serialize, Clone)]
struct InterceptorResolvedPayload<'a> {
    id: &'a str,
    provider: &'a str,
    decision: &'static str,
    should_reaudit: bool,
}

fn interception_decision_meta(action: &proxy::InterceptionAction) -> (&'static str, bool) {
    match action {
        proxy::InterceptionAction::AllowSession => ("allow_session", true),
        proxy::InterceptionAction::BlockUntilNetworkChange => ("block_until_network_change", false),
        proxy::InterceptionAction::OpenGuideAndBlock => ("block", false),
    }
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
pub async fn resolve_interception(
    id: String,
    action: proxy::InterceptionAction,
    provider: String,
    scope: Option<String>,
    persist_exception: Option<bool>,
    confirm_cooldown_override: Option<bool>,
    proxy_manager: tauri::State<'_, proxy::ProxyManager>,
    state: tauri::State<'_, state::AppState>,
    auditor: tauri::State<'_, auditor::Auditor>,
    app: tauri::AppHandle,
) -> Result<bool, proxy::AllowError> {
    let (decision, should_reaudit) = interception_decision_meta(&action);
    let is_simulation = scope.as_deref() == Some("simulation") || id.starts_with("sim-");
    if is_simulation {
        let resolution = match action {
            proxy::InterceptionAction::AllowSession => proxy::HoldResolution::Allow,
            proxy::InterceptionAction::BlockUntilNetworkChange
            | proxy::InterceptionAction::OpenGuideAndBlock => proxy::HoldResolution::Block,
        };
        proxy_manager.hold_queue.resolve(&id, resolution).await;
        if matches!(action, proxy::InterceptionAction::OpenGuideAndBlock)
            && let Some(main_win) = app.get_webview_window("main")
        {
            let _ = main_win.show();
            let _ = main_win.set_focus();
            let _ = app.emit("interceptor://open-guide", "01-personal-vpn-15min");
        }
        crate::popup::hide_alert_popup(&app);
        let _ = app.emit(
            "interceptor://resolved",
            InterceptorResolvedPayload {
                id: &id,
                provider: &provider,
                decision,
                should_reaudit,
            },
        );
        return Ok(true);
    }

    let is_block_pause = matches!(action, proxy::InterceptionAction::BlockUntilNetworkChange);
    let is_allow_session = matches!(action, proxy::InterceptionAction::AllowSession);
    let outcome_res = Box::pin(resolve_interception_with_params(
        ResolveInterceptionParams {
            id: &id,
            action,
            provider: &provider,
            scope: scope.as_deref(),
            persist_exception: persist_exception.unwrap_or(false),
            confirm_cooldown_override: confirm_cooldown_override.unwrap_or(false),
            proxy_manager: &proxy_manager,
            state: &state,
            auditor: &auditor,
        },
    ))
    .await;
    if is_block_pause {
        crate::popup::hide_alert_popup(&app);
    }
    let outcome = outcome_res?;

    if let Some(ref pause_status) = outcome.pause_status {
        emit_guard_pause_status(&app, pause_status);
    } else if is_allow_session {
        emit_guard_pause_status(&app, &proxy_manager.guard.pause_status());
    }
    if is_allow_session {
        let _ = app.emit("network://changed", &());
    }
    if outcome.open_guide
        && let Some(main_win) = app.get_webview_window("main")
    {
        let _ = main_win.show();
        let _ = main_win.set_focus();
        let _ = app.emit("interceptor://open-guide", "01-personal-vpn-15min");
    }

    crate::popup::hide_alert_popup(&app);
    let _ = app.emit(
        "interceptor://resolved",
        InterceptorResolvedPayload {
            id: &id,
            provider: &provider,
            decision,
            should_reaudit,
        },
    );

    Ok(outcome.applied)
}

#[tauri::command]
pub async fn simulate_interception(
    provider: Option<String>,
    app: tauri::AppHandle,
    state: tauri::State<'_, state::AppState>,
    auditor: tauri::State<'_, auditor::Auditor>,
    proxy_manager: tauri::State<'_, proxy::ProxyManager>,
) -> Result<(), String> {
    let prov = provider.unwrap_or_else(|| "anthropic".to_string());
    let provider_id = auditor::ProviderId::from_id(&prov).unwrap_or(auditor::ProviderId::Anthropic);
    let report = build_simulated_risk_report(provider_id, &auditor).await;

    let hold_id = format!("sim-{}", uuid::Uuid::new_v4());
    let _rx = proxy_manager
        .hold_queue
        .register(hold_id.clone(), provider_id.as_str())
        .await;

    let data = state.get_data().await;
    let network_change = Some(build_simulation_network_change(&data, provider_id.as_str()));
    let gate_reason = Some(proxy::hold_queue::build_gate_reason(
        Some(&report),
        network_change.as_ref(),
        true,
    ));

    let payload = proxy::RiskInterceptPayload {
        id: hold_id,
        provider: provider_id,
        host: "ДЕМО-ТЕСТ: api.anthropic.com:443".to_string(),
        report: Some(report),
        ttl_seconds: proxy::hold_queue::DEFAULT_HOLD_TTL_SECS,
        scope: "simulation".to_string(),
        network_change,
        is_simulation: true,
        detected_at_ms: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0),
        phase: proxy::hold_queue::PHASE_READY.to_string(),
        gate_reason,
        checkout_risk: None,
        affected_providers: Vec::new(),
    };

    // Emit first, then show: the hidden window must not display its placeholder content.
    proxy_manager.hold_queue.set_alert(payload.clone());
    let _ = app.emit("interceptor://risk-detected", &payload);
    show_and_position_alert_popup(&app);

    Ok(())
}

/// Snapshot of the alert that is waiting for a decision (or `None`). The alert popup calls it
/// after its event listeners are registered: a hidden window can miss the first
/// `interceptor://risk-detected`. The snapshot carries everything known so far (`phase`,
/// `report`, `network_change`); it is not consumed and disappears once the hold is resolved.
#[tauri::command]
pub fn take_pending_alert(
    proxy_manager: tauri::State<'_, proxy::ProxyManager>,
) -> Option<proxy::RiskInterceptPayload> {
    proxy_manager.hold_queue.current_alert()
}

/// Hides `alert-popup` natively (independent of frontend window ACL), enables cursor pass-through,
/// and notifies `NetworkGuard` so an active `detecting` alert can re-show on `ready`/`failed`.
#[tauri::command]
pub async fn hide_alert_popup_cmd(
    app: tauri::AppHandle,
    guard: tauri::State<'_, std::sync::Arc<proxy::NetworkGuard>>,
) -> Result<(), String> {
    crate::popup::hide_alert_popup(&app);
    guard.mark_popup_hidden_by_ui().await;
    Ok(())
}

#[tauri::command]
pub async fn get_interception_behavior_cmd(
    state: tauri::State<'_, state::AppState>,
) -> Result<state::InterceptionBehavior, String> {
    Ok(state.get_interception_behavior().await)
}

#[tauri::command]
pub async fn set_interception_behavior_cmd(
    behavior: state::InterceptionBehavior,
    state: tauri::State<'_, state::AppState>,
) -> Result<(), String> {
    state
        .set_interception_behavior(behavior)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn get_popup_position_cmd(
    state: tauri::State<'_, state::AppState>,
) -> Result<state::PopupPosition, String> {
    Ok(state.get_popup_position().await)
}

#[tauri::command]
pub async fn set_popup_position_cmd(
    position: state::PopupPosition,
    state: tauri::State<'_, state::AppState>,
) -> Result<(), String> {
    state
        .set_popup_position(position)
        .await
        .map_err(|e| e.to_string())
}

fn emit_guard_pause_status(app: &tauri::AppHandle, status: &proxy::guard::GuardPauseStatus) {
    let _ = app.emit("guard://pause-status-changed", status);
}

pub(crate) async fn toggle_killswitch_shared(
    freeze: Option<bool>,
    guard: &std::sync::Arc<proxy::NetworkGuard>,
    state: &state::AppState,
    app: &tauri::AppHandle,
) -> bool {
    let (now_frozen, should_emit_network_changed) =
        toggle_or_clear_stop_core(freeze, guard, state).await;
    crate::tray::update_tray_killswitch(app, now_frozen);
    let _ = app.emit("tray://killswitch-toggled", now_frozen);
    let _ = app.emit("tray://state-changed", ());
    emit_guard_pause_status(app, &guard.pause_status());
    if should_emit_network_changed {
        let _ = app.emit("network://changed", &());
    }
    let runtime = super::tunnel::global_tunnel_runtime_for(Some(app));
    if now_frozen {
        if let Some(dto) =
            super::tunnel::suspend_tunnel_for_fail_closed(state, Some(guard.as_ref()), runtime)
                .await
        {
            super::tunnel::emit_status_changed_if_app(app, &dto);
        }
    } else if let Some(dto) =
        super::tunnel::resume_tunnel_if_eligible(state, Some(guard.as_ref()), runtime).await
    {
        super::tunnel::emit_status_changed_if_app(app, &dto);
    }
    now_frozen
}

#[tauri::command]
pub async fn toggle_network_killswitch_cmd(
    freeze: Option<bool>,
    guard: tauri::State<'_, std::sync::Arc<proxy::NetworkGuard>>,
    state: tauri::State<'_, AppContext>,
    app: tauri::AppHandle,
) -> Result<bool, String> {
    Ok(toggle_killswitch_shared(freeze, &guard, &state, &app).await)
}

#[tauri::command]
pub async fn get_network_killswitch_status_cmd(
    guard: tauri::State<'_, std::sync::Arc<proxy::NetworkGuard>>,
) -> Result<bool, String> {
    Ok(guard.is_manual_killswitch())
}

#[tauri::command]
pub async fn pause_until_network_change_cmd(
    reason: Option<String>,
    guard: tauri::State<'_, std::sync::Arc<proxy::NetworkGuard>>,
    state: tauri::State<'_, AppContext>,
    app: tauri::AppHandle,
) -> Result<proxy::guard::GuardPauseStatus, String> {
    let status = guard.pause_until_network_change(&state, reason).await;
    if let Some(dto) = super::tunnel::suspend_tunnel_for_fail_closed(
        &state,
        Some(guard.inner()),
        super::tunnel::global_tunnel_runtime_for(Some(&app)),
    )
    .await
    {
        super::tunnel::emit_status_changed_if_app(&app, &dto);
    }
    let _ = app.emit("tray://state-changed", ());
    Ok(status)
}

#[tauri::command]
pub async fn set_guard_pause_mode_cmd(
    mode: proxy::guard::PauseMode,
    reason: Option<String>,
    guard: tauri::State<'_, std::sync::Arc<proxy::NetworkGuard>>,
    state: tauri::State<'_, AppContext>,
    app: tauri::AppHandle,
) -> Result<proxy::guard::GuardPauseStatus, String> {
    let was_manual = guard.is_manual_killswitch();
    let runtime = super::tunnel::global_tunnel_runtime_for(Some(&app));
    let status = match mode {
        proxy::guard::PauseMode::None => {
            if was_manual {
                guard.set_manual_killswitch(false, &state).await;
            }
            guard
                .clear_pause_on_network_change(Some(&state), false)
                .await;
            guard.sync_gates_with_state(&state).await;
            if let Some(dto) =
                super::tunnel::resume_tunnel_if_eligible(&state, Some(guard.inner()), runtime).await
            {
                super::tunnel::emit_status_changed_if_app(&app, &dto);
            }
            guard.pause_status()
        }
        proxy::guard::PauseMode::UntilNetworkChange => {
            let st = guard.pause_until_network_change(&state, reason).await;
            if let Some(dto) =
                super::tunnel::suspend_tunnel_for_fail_closed(&state, Some(guard.inner()), runtime)
                    .await
            {
                super::tunnel::emit_status_changed_if_app(&app, &dto);
            }
            st
        }
        proxy::guard::PauseMode::Manual => {
            guard.set_manual_killswitch(true, &state).await;
            if let Some(dto) =
                super::tunnel::suspend_tunnel_for_fail_closed(&state, Some(guard.inner()), runtime)
                    .await
            {
                super::tunnel::emit_status_changed_if_app(&app, &dto);
            }
            let st = guard.pause_status();
            emit_guard_pause_status(&app, &st);
            st
        }
    };
    if status.manual_killswitch != was_manual {
        crate::tray::update_tray_killswitch(&app, status.manual_killswitch);
        let _ = app.emit("tray://killswitch-toggled", status.manual_killswitch);
    }
    let _ = app.emit("tray://state-changed", ());
    Ok(status)
}

#[tauri::command]
pub async fn get_guard_pause_status_cmd(
    guard: tauri::State<'_, std::sync::Arc<proxy::NetworkGuard>>,
) -> Result<proxy::guard::GuardPauseStatus, String> {
    Ok(guard.pause_status())
}

#[cfg(test)]
#[path = "../interception_tests.rs"]
mod tests;
