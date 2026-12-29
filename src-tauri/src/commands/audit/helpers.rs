//! Internal pinning, session allow/unblock, and provider monitoring helpers for audit commands.

use crate::{auditor, proxy, state};
use std::sync::Arc;

/// Payload of [`super::AUDIT_PROGRESS_EVENT`]: `run_id` tells the interface which call it belongs to.
#[derive(serde::Serialize, Clone)]
pub(crate) struct AuditProgressEvent<'a> {
    pub(crate) run_id: &'a str,
    pub(crate) provider: &'a str,
    #[serde(flatten)]
    pub(crate) progress: auditor::AuditProgress,
}

pub(crate) use proxy::guard::is_ip_pinned_for_state;

pub(crate) fn finalize_audit_report_for_state(
    st: &state::AppStateData,
    provider_id: auditor::ProviderId,
    report: &mut auditor::RiskReport,
) -> bool {
    let is_pinned = is_ip_pinned_for_state(st, provider_id, &report.telemetry.ip);
    auditor::history::apply_pinned_travel_grace(report, is_pinned);
    is_pinned
}

pub(crate) async fn maybe_clear_cooldown_on_green_pinned_audit(
    state: &state::AppState,
    manual_killswitch: bool,
    provider_id: auditor::ProviderId,
    report: &auditor::RiskReport,
    now_secs: i64,
) -> bool {
    if manual_killswitch || report.overall_status != auditor::OverallStatus::Green {
        return false;
    }
    let st = state.get_data().await;
    if !is_ip_pinned_for_state(&st, provider_id, &report.telemetry.ip) {
        return false;
    }
    let reason = st.effective_ip_change_cooldown_reason(now_secs);
    if reason.is_none() || reason.as_deref() == Some("safe_logout") {
        return false;
    }
    state.clear_ip_change_cooldown().await.is_ok()
}

fn resolve_pin_scope_for_state(
    st: &state::AppStateData,
    provider: Option<&str>,
) -> Result<String, String> {
    let Some(raw) = provider.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok("default".to_string());
    };
    if raw.eq_ignore_ascii_case("default") {
        return Ok("default".to_string());
    }
    let pid =
        auditor::ProviderId::from_id(raw).ok_or_else(|| format!("Неизвестный провайдер: {raw}"))?;
    let is_routed = matches!(
        crate::routing::select_route(st, pid.as_str()),
        crate::routing::RouteSelection::Route(_)
    );
    if is_routed || st.has_explicit_pinned_ip(pid.as_str()) {
        Ok(pid.as_str().to_string())
    } else {
        Ok("default".to_string())
    }
}

async fn resolve_pin_scope(
    state: &state::AppState,
    provider: Option<&str>,
) -> Result<String, String> {
    let st = state.get_data().await;
    resolve_pin_scope_for_state(&st, provider)
}

pub(crate) async fn pin_ip_inner(
    state: &state::AppState,
    ip: String,
    provider: Option<String>,
) -> Result<(), String> {
    let scope = resolve_pin_scope(state, provider.as_deref()).await?;
    if ip.contains(',') {
        let ips: Vec<String> = ip
            .split(',')
            .map(state::normalize_ip_str)
            .filter(|s| !s.is_empty())
            .collect();
        if ips.is_empty() {
            return Err("Указан некорректный IP-адрес".to_string());
        }
        return state
            .set_pinned_ips_for(&scope, ips)
            .await
            .map_err(|e| e.to_string());
    }
    let norm = state::normalize_ip_str(&ip);
    if norm.is_empty() {
        return Err("Указан некорректный IP-адрес".to_string());
    }
    state
        .set_pinned_ip_for(&scope, Some(norm))
        .await
        .map_err(|e| e.to_string())
}

pub(crate) async fn unpin_ip_inner(
    state: &state::AppState,
    provider: Option<String>,
) -> Result<(), String> {
    match provider.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => state
            .clear_all_pinned_ips()
            .await
            .map_err(|e| e.to_string()),
        Some(_) => {
            let scope = resolve_pin_scope(state, provider.as_deref()).await?;
            state
                .set_pinned_ip_for(&scope, None)
                .await
                .map_err(|e| e.to_string())
        }
    }
}

pub(crate) fn pin_affects_anthropic(st: &state::AppStateData, provider: Option<&str>) -> bool {
    match resolve_pin_scope_for_state(st, provider) {
        Ok(scope) if scope == "anthropic" => true,
        Ok(scope) if scope == "default" => {
            !st.is_provider_disabled("anthropic")
                && crate::routing::select_route_id(st, "anthropic").is_none()
                && !st.has_explicit_pinned_ip("anthropic")
        }
        _ => false,
    }
}

pub(crate) async fn pin_ip_and_reaudit(
    state: &state::AppState,
    guard: &proxy::NetworkGuard,
    ip: String,
    provider: Option<String>,
) -> Result<(), String> {
    pin_ip_inner(state, ip, provider).await?;
    guard.on_pinning_change_reaudit(true).await;
    Ok(())
}

pub(crate) async fn pin_ip_and_reaudit_with_confirm(
    state: &state::AppState,
    guard: &proxy::NetworkGuard,
    ip: String,
    provider: Option<String>,
    confirm_cooldown_override: bool,
) -> Result<(), String> {
    let st = state.get_data().await;
    if pin_affects_anthropic(&st, provider.as_deref()) {
        state
            .check_anthropic_cooldown_override(confirm_cooldown_override)
            .await?;
    }
    pin_ip_and_reaudit(state, guard, ip, provider).await
}

pub(crate) async fn unblock_provider_inner(
    provider: &str,
    confirm_cooldown_override: bool,
    state: &state::AppState,
    auditor: &auditor::Auditor,
    proxy_manager: &proxy::ProxyManager,
) -> Result<(), String> {
    let canonical = auditor::ProviderId::from_id(provider)
        .map(|p| p.as_str())
        .unwrap_or(provider);
    if canonical == "anthropic" {
        state
            .check_anthropic_cooldown_override(confirm_cooldown_override)
            .await?;
    }
    state
        .unblock_provider(canonical)
        .await
        .map_err(|e| e.to_string())?;

    let (tel_opt, _ip_opt) =
        resolve_exit_ip_for_provider(canonical, state, auditor, proxy_manager).await;

    let st_now = state.get_data().await;
    let is_routed = crate::routing::select_route_id(&st_now, canonical).is_some();
    let non_standard_exit = !is_routed
        && tel_opt.as_ref().is_none_or(|t| {
            crate::core::sanctions::is_blocked_geo_code(&t.country_code)
                || !st_now.is_ip_pinned_for_provider(canonical, false, &t.ip)
        });
    if non_standard_exit && !proxy_manager.guard.is_manual_killswitch() {
        state
            .allow_provider_for_session(canonical)
            .await
            .map_err(|e| e.to_string())?;
    }

    if !proxy_manager.guard.is_manual_killswitch() {
        proxy_manager
            .guard
            .confirm_provider_session(canonical, tel_opt.as_ref())
            .await;
    }
    Ok(())
}

pub(crate) async fn unpin_ip_and_reaudit(
    state: &state::AppState,
    guard: &proxy::NetworkGuard,
    provider: Option<String>,
) -> Result<(), String> {
    unpin_ip_inner(state, provider).await?;
    guard.on_pinning_change_reaudit(true).await;
    Ok(())
}

pub(crate) async fn toggle_strict_pinning_and_reaudit(
    state: &state::AppState,
    guard: &proxy::NetworkGuard,
    enabled: bool,
) -> Result<(), String> {
    state
        .set_strict_pinning_enabled(enabled)
        .await
        .map_err(|e| e.to_string())?;
    guard.on_pinning_change_reaudit(true).await;
    Ok(())
}

pub(super) async fn resolve_exit_ip_for_provider(
    provider: &str,
    state: &state::AppState,
    auditor: &auditor::Auditor,
    _proxy_manager: &proxy::ProxyManager,
) -> (Option<auditor::NetworkTelemetry>, Option<String>) {
    let mut tel_opt = None;
    let mut ip_opt = None;
    if let Some(provider_id) = auditor::ProviderId::from_id(provider) {
        let data = state.get_data().await;
        let selection = crate::routing::select_route(&data, provider_id.as_str());
        let is_direct = matches!(selection, crate::routing::RouteSelection::Direct);
        if let Ok(tel) = auditor
            .resolve_for_provider(provider_id, state, false)
            .await
        {
            let entry = state::IpHistoryEntry::new(
                tel.ip.clone(),
                tel.country_code.clone(),
                tel.asn,
                tel.resolved_at,
            );
            let _ = state
                .record_ip_history_for_selection(provider_id.as_str(), &selection, entry)
                .await;
            ip_opt = Some(tel.ip.clone());
            if is_direct {
                tel_opt = Some(tel);
            }
        }
    }
    (tel_opt, ip_opt)
}

pub(crate) async fn allow_provider_session_inner(
    provider: &str,
    persist_exception: bool,
    state: &state::AppState,
    auditor: &auditor::Auditor,
    proxy_manager: &proxy::ProxyManager,
) -> Result<(), String> {
    if proxy_manager.guard.is_manual_killswitch() {
        return Err(
            "blocked_by_manual_killswitch: включён ручной «СТОП СЕТИ». Отключите его, чтобы разрешить запросы."
                .to_string(),
        );
    }
    let canonical = auditor::ProviderId::from_id(provider)
        .map(|p| p.as_str())
        .unwrap_or(provider);
    let (tel_opt, ip_opt) =
        resolve_exit_ip_for_provider(canonical, state, auditor, proxy_manager).await;

    state
        .allow_provider_for_session(canonical)
        .await
        .map_err(|e| e.to_string())?;
    state
        .unblock_provider(canonical)
        .await
        .map_err(|e| e.to_string())?;
    if persist_exception
        && let Some(ip) = ip_opt
        && !ip.trim().is_empty()
    {
        state
            .add_trusted_exception(canonical, &ip)
            .await
            .map_err(|e| e.to_string())?;
    }

    proxy_manager
        .hold_queue
        .resolve_all_for_provider(canonical, proxy::HoldResolution::Allow)
        .await;

    // Scoped per-provider session confirmation: never clears unrelated providers' blocks and sets
    // `baseline.trusted = true` even when telemetry could not be resolved.
    proxy_manager
        .guard
        .confirm_provider_session(canonical, tel_opt.as_ref())
        .await;

    Ok(())
}

pub(crate) async fn set_provider_monitoring_inner(
    state: &state::AppState,
    guard: &Arc<proxy::NetworkGuard>,
    provider: &str,
    enabled: bool,
) -> Result<state::AppStateData, String> {
    let provider_id = auditor::ProviderId::from_id(provider)
        .ok_or_else(|| format!("Неизвестный провайдер: {provider}"))?;
    state
        .set_provider_monitoring(provider_id.as_str(), enabled)
        .await
        .map_err(|e| e.to_string())?;
    if enabled {
        guard
            .sync_provider_monitoring_enabled(provider_id.as_str())
            .await;
    } else {
        guard
            .sync_provider_disabled(provider_id.as_str(), state)
            .await;
    }
    Ok(state.get_data().await.redacted_for_ui())
}

pub(crate) async fn remove_trusted_exception_inner(
    state: &state::AppState,
    guard: &Arc<proxy::NetworkGuard>,
    provider: &str,
    ip: &str,
) -> Result<state::AppStateData, String> {
    let provider_id = auditor::ProviderId::from_id(provider)
        .ok_or_else(|| format!("Неизвестный провайдер: {provider}"))?;
    state
        .remove_trusted_exception(provider_id.as_str(), ip)
        .await
        .map_err(|e| e.to_string())?;
    let _ = state
        .revoke_provider_session_allowance(Some(provider_id.as_str()))
        .await;
    guard.kick_reaudit();
    Ok(state.get_data().await.redacted_for_ui())
}

pub(crate) async fn clear_trusted_exceptions_inner(
    state: &state::AppState,
    guard: &Arc<proxy::NetworkGuard>,
    provider: Option<&str>,
) -> Result<state::AppStateData, String> {
    let canonical = match provider {
        Some(p) => Some(
            auditor::ProviderId::from_id(p)
                .ok_or_else(|| format!("Неизвестный провайдер: {p}"))?
                .as_str(),
        ),
        None => None,
    };
    state
        .clear_trusted_exceptions(canonical)
        .await
        .map_err(|e| e.to_string())?;
    state
        .revoke_provider_session_allowance(canonical)
        .await
        .map_err(|e| e.to_string())?;
    guard.kick_reaudit();
    Ok(state.get_data().await.redacted_for_ui())
}

pub(crate) fn should_verify_unblock(
    manual_killswitch: bool,
    report: &auditor::RiskReport,
    st: &state::AppStateData,
    routed: bool,
) -> bool {
    if manual_killswitch {
        return false;
    }
    proxy::guard::report_allowed_for_state(report, st, routed)
}

pub(crate) fn sync_tray_with_guard_priority(
    app: &tauri::AppHandle,
    guard: &proxy::NetworkGuard,
    st: &state::AppStateData,
    report: &auditor::RiskReport,
    is_pinned: bool,
) {
    let has_blocked = !st.blocked_providers.is_empty() || guard.any_provider_gate_blocked();
    let tray_report = proxy::guard::effective_tray_report(report, has_blocked, st);
    crate::tray::update_tray_from_report(app, &tray_report, is_pinned, has_blocked);
}
