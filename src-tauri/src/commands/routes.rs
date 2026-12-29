//! Route (key) management commands. Responses never contain passwords or raw keys.

use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::AppContext;
use crate::auditor::network::current_timestamp;
use crate::routing::{self, RouteView, RoutesSnapshot};
use crate::{auditor, proxy};

/// Target used by `test_route` to measure the tunnel setup latency.
const TEST_TARGET_HOST: &str = "1.1.1.1";
const TEST_TARGET_PORT: u16 = 443;
const TEST_ENTRY_TIMEOUT_SECS: u64 = 8;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RouteTestResult {
    pub ok: bool,
    pub exit_ip: Option<String>,
    pub country: Option<String>,
    pub latency_ms: Option<u64>,
    /// `None` when the key declares no `exit_ip`.
    pub exit_ip_matches: Option<bool>,
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_reputation: Option<auditor::CheckResult>,
    #[serde(default)]
    pub grace_extended: bool,
}

async fn snapshot(state: &AppContext) -> RoutesSnapshot {
    let data = state.get_data().await;
    routing::snapshot(&data, state.route_health(), current_timestamp())
}

/// Providers that just got a fixed exit no longer need blocks left by the network guard
/// ("until network change"). The manual kill-switch is never lifted here.
async fn release_routed_blocks(state: &AppContext, guard: &proxy::NetworkGuard) {
    if guard.is_manual_killswitch() || state.is_manual_killswitch_saved().await {
        return;
    }
    let routed = state.routed_providers().await;
    for p in &routed {
        let _ = state.unblock_provider(p).await;
    }
    guard.open_routed_providers(&routed);
}

fn canonical_provider(provider: &str) -> Result<&'static str, String> {
    auditor::ProviderId::from_id(provider)
        .map(|p| p.as_str())
        .ok_or_else(|| format!("Неизвестный провайдер: {provider}"))
}

#[tauri::command]
pub async fn list_routes(state: tauri::State<'_, AppContext>) -> Result<RoutesSnapshot, String> {
    Ok(snapshot(&state).await)
}

#[tauri::command]
pub async fn add_route(
    key: String,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
    auditor: tauri::State<'_, auditor::Auditor>,
    guard: tauri::State<'_, std::sync::Arc<proxy::NetworkGuard>>,
) -> Result<RouteView, String> {
    let route = routing::parse_route_key(&key, current_timestamp())?;
    let _runtime_lock = super::claude::lock_profile_runtime().await;
    let raw_key = route.raw_key.clone();
    let id = state.upsert_route(route).await.map_err(|e| e.to_string())?;
    if let Some(pro_tok) = routing::key::extract_pro_token_from_route_key(&key) {
        crate::licensing::ingest_pro_token_into_state(&state, &pro_tok, "key_v2").await;
    }
    auditor.resolver.invalidate_route(&id).await;
    match auditor::profile_switcher::sync_profiles_for_route_update(&id, Some(&raw_key)) {
        Ok(Some(active_key)) => {
            crate::commands::claude::sync_active_profile_route_to_runtime(
                &state,
                &guard,
                active_key.as_deref(),
            )
            .await?;
            crate::tray::menu::refresh_profiles_submenu(&app);
        }
        Ok(None) => {
            crate::tray::menu::refresh_profiles_submenu(&app);
        }
        Err(err) => {
            crate::diagnostics::record("routes", &err);
        }
    }
    let data = state.get_data().await;
    let route = data
        .routes
        .iter()
        .find(|r| r.id == id)
        .ok_or("Маршрут не сохранён")?;
    Ok(routing::route_view(
        route,
        &data,
        state.route_health().get(&id),
        current_timestamp(),
    ))
}

#[tauri::command]
pub async fn remove_route(
    id: String,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
    auditor: tauri::State<'_, auditor::Auditor>,
    guard: tauri::State<'_, std::sync::Arc<proxy::NetworkGuard>>,
    proxy_manager: tauri::State<'_, proxy::ProxyManager>,
) -> Result<RoutesSnapshot, String> {
    let _runtime_lock = super::claude::lock_profile_runtime().await;
    let was_active_profile_route =
        state.get_data().await.profile_route_id.as_deref() == Some(id.as_str());
    if !state.remove_route(&id).await.map_err(|e| e.to_string())? {
        return Err(format!("Маршрут не найден: {id}"));
    }
    proxy_manager.stop_aliases_for_route(&id).await;
    auditor.resolver.invalidate_route(&id).await;

    let profile_sync = auditor::profile_switcher::mark_profiles_route_removed(&id);
    let active_profile_affected = match &profile_sync {
        Ok(affected) => *affected || was_active_profile_route,
        Err(err) => {
            crate::diagnostics::record("routes", err);
            was_active_profile_route
        }
    };
    if active_profile_affected {
        // Fail-closed: preserve `profile_route_id = Some(id)` so `select_route("anthropic")`
        // returns `RouteSelection::Missing(id)` (`DanglingBinding`, 403) instead of falling back
        // to Direct / `default_route_id`.
        state
            .set_profile_route_dangling(id.clone())
            .await
            .map_err(|e| e.to_string())?;
    }
    if profile_sync.is_ok() {
        crate::tray::menu::refresh_profiles_submenu(&app);
    }

    let anthropic_routed = matches!(
        state
            .route_selection(crate::state::PROVIDER_ANTHROPIC)
            .await,
        routing::RouteSelection::Route(_)
    );
    guard.sync_provider_route_change(crate::state::PROVIDER_ANTHROPIC, anthropic_routed);
    let data = state.get_data().await;
    sync_route_change_runtime(&data, Some(&app)).await;
    Ok(snapshot(&state).await)
}

async fn sync_route_change_runtime(
    data: &crate::state::AppStateData,
    app: Option<&tauri::AppHandle>,
) {
    use tauri::{Emitter, Manager};
    if crate::commands::tray_window::should_suppress_vpn_conflict(data) {
        crate::sysproxy::clear_third_party_vpn_conflict();
    }
    if let Some(app_handle) = app {
        if let Some(pm) = app_handle.try_state::<proxy::ProxyManager>() {
            pm.coverage.invalidate_facts();
        }
        if crate::sysproxy::is_sysproxy_active() {
            let _ = tokio::task::spawn_blocking(|| {
                let _ = crate::sysproxy::refresh_if_services_changed();
                crate::sysproxy::reconcile_browser_pac_prefs(None);
            })
            .await;
            if crate::commands::tray_window::should_suppress_vpn_conflict(data) {
                crate::sysproxy::clear_third_party_vpn_conflict();
            }
        }
        let _ = app_handle.emit("tray://state-changed", ());
        let _ = app_handle.emit("sysproxy://changed", ());
    }
}

#[tauri::command]
pub async fn set_route_enabled(
    id: String,
    enabled: bool,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
) -> Result<RoutesSnapshot, String> {
    if !state
        .set_route_enabled(&id, enabled)
        .await
        .map_err(|e| e.to_string())?
    {
        return Err(format!("Маршрут не найден: {id}"));
    }
    let data = state.get_data().await;
    sync_route_change_runtime(&data, Some(&app)).await;
    Ok(snapshot(&state).await)
}

pub async fn bind_provider_route_core(
    provider: &str,
    route_id: Option<&str>,
    state: &AppContext,
    guard: &proxy::NetworkGuard,
    runtime: &super::tunnel::TunnelRuntime,
) -> Result<RoutesSnapshot, String> {
    bind_provider_route_core_with_vpn_probe(
        provider,
        route_id,
        state,
        guard,
        runtime,
        detect_external_vpn_alongside_tun,
    )
    .await
}

async fn bind_provider_route_core_with_vpn_probe<F>(
    provider: &str,
    route_id: Option<&str>,
    state: &AppContext,
    guard: &proxy::NetworkGuard,
    runtime: &super::tunnel::TunnelRuntime,
    external_tun_probe: F,
) -> Result<RoutesSnapshot, String>
where
    F: FnOnce() -> bool,
{
    let provider = canonical_provider(provider)?;
    let _lifecycle_guard = runtime.lifecycle_lock.lock().await;
    let mut stop_conflicting_tun = false;
    if route_id == Some(routing::DIRECT_ROUTE_ID) {
        let st = runtime
            .backend()
            .status()
            .await
            .map_err(|e| e.to_string())?;
        if st.state == crate::tunnel::TunnelLifecycleState::Running {
            let split_tunnel_mode = state.get_data().await.split_tunnel_mode;
            let tun_mode = st.tun_elevated
                || st.active_backend == crate::tunnel::TunnelActiveBackend::TunGated;
            let split_sidecar = st.active_backend
                == crate::tunnel::TunnelActiveBackend::MixedPortSidecar
                && split_tunnel_mode;
            let has_explicit_external = crate::sysproxy::get_chained_proxy().is_some()
                || crate::sysproxy::is_os_pac_deferred();
            let has_external_vpn = has_explicit_external
                || if tun_mode {
                    external_tun_probe()
                } else {
                    crate::proxy::coverage::is_vpn_connected()
                };
            if (tun_mode || split_sidecar) && !has_external_vpn {
                return Err(
                    "Отключите встроенный туннель или выберите сервер — «Через ваш VPN» без внешнего VPN отправит запросы с домашнего IP"
                        .to_string(),
                );
            }
            if tun_mode && has_external_vpn {
                stop_conflicting_tun = true;
            }
        }
    }
    if stop_conflicting_tun {
        runtime.backend().stop().await.map_err(|e| e.to_string())?;
        crate::tunnel::profile_store::set_tunnel_fail_closed(false);
        state.write().await.v50.tunnel_active_primary = false;
        let _ = state.save_async().await;
        crate::diagnostics::record(
            "routes",
            "stopped conflicting tun_mode backend after switching provider to DIRECT_ROUTE_ID with external VPN/TUN",
        );
    }
    {
        let mut w = state.write().await;
        if let Some(id) = route_id {
            if id != routing::DIRECT_ROUTE_ID && !w.routes.iter().any(|r| r.id == id) {
                return Err(format!("unknown route id: {id}"));
            }
            w.provider_routes
                .insert(provider.to_string(), id.to_string());
        } else {
            w.provider_routes.remove(provider);
        }
        w.v50.provider_tunnel_nodes.remove(provider);
    }
    state
        .bind_provider_route(provider, route_id)
        .await
        .map_err(|e| e.to_string())?;
    release_routed_blocks(state, guard).await;
    let is_routed = matches!(
        state.route_selection(provider).await,
        routing::RouteSelection::Route(_)
    );
    guard.sync_provider_route_change(provider, is_routed);
    if !stop_conflicting_tun {
        let clash_target = if route_id == Some(routing::DIRECT_ROUTE_ID) {
            "DIRECT"
        } else {
            "ZASTAVA_PROXY"
        };
        runtime
            .sync_provider_group_if_running(provider, clash_target)
            .await?;
    }
    Ok(snapshot(state).await)
}

#[tauri::command]
pub async fn bind_provider_route(
    provider: String,
    route_id: Option<String>,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
    guard: tauri::State<'_, std::sync::Arc<proxy::NetworkGuard>>,
) -> Result<RoutesSnapshot, String> {
    let runtime = super::tunnel::global_tunnel_runtime_for(Some(&app));
    let snap =
        bind_provider_route_core(&provider, route_id.as_deref(), &state, &guard, runtime).await?;
    let data = state.get_data().await;
    sync_route_change_runtime(&data, Some(&app)).await;
    Ok(snap)
}

#[tauri::command]
pub async fn set_default_route(
    route_id: Option<String>,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
    guard: tauri::State<'_, std::sync::Arc<proxy::NetworkGuard>>,
) -> Result<RoutesSnapshot, String> {
    state
        .set_default_route(route_id.as_deref())
        .await
        .map_err(|e| e.to_string())?;
    release_routed_blocks(&state, &guard).await;
    for provider in crate::state::KNOWN_PROVIDERS {
        let is_routed = matches!(
            state.route_selection(provider).await,
            routing::RouteSelection::Route(_)
        );
        guard.sync_provider_route_change(provider, is_routed);
    }
    let data = state.get_data().await;
    sync_route_change_runtime(&data, Some(&app)).await;
    Ok(snapshot(&state).await)
}

#[tauri::command]
pub async fn test_route(
    id: String,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
    auditor: tauri::State<'_, auditor::Auditor>,
    guard: tauri::State<'_, std::sync::Arc<proxy::NetworkGuard>>,
) -> Result<RouteTestResult, String> {
    // The manual kill-switch stops everything: a test must not open a tunnel either.
    if guard.is_manual_killswitch() {
        return Err(
            "Включён «СТОП СЕТИ»: проверка маршрута отключена, пока блокировка не снята"
                .to_string(),
        );
    }
    let mut route = state
        .get_route(&id)
        .await
        .ok_or_else(|| format!("Маршрут не найден: {id}"))?;

    if route.sub_url.is_some()
        && matches!(
            super::routes_sub::refresh_route_subscription_inner(&state, &id, None, None).await,
            Ok(true)
        )
    {
        auditor.resolver.invalidate_route(&id).await;
        if let Some(refreshed) = state.get_route(&id).await {
            route = refreshed;
        }
    }

    let started = Instant::now();
    let tunnel = proxy::upstream::connect_via_route(
        &route,
        TEST_TARGET_HOST,
        TEST_TARGET_PORT,
        Duration::from_secs(TEST_ENTRY_TIMEOUT_SECS),
        auditor.resolver.gateway_port(),
    )
    .await;
    let latency_ms = started.elapsed().as_millis() as u64;
    if let Err(e) = tunnel {
        let msg = e.to_string();
        state.route_health().mark_unreachable(&id, &msg);
        return Ok(RouteTestResult {
            ok: false,
            exit_ip: None,
            country: None,
            latency_ms: None,
            exit_ip_matches: None,
            error: Some(msg),
            ip_reputation: None,
            grace_extended: false,
        });
    }
    drop(tunnel);
    if state.route_health().mark_reachable(&id) {
        use tauri::Emitter;
        let _ = app.emit(
            "route://recovered",
            &proxy::server::RouteRecoveredPayload {
                route_id: id.clone(),
            },
        );
    }
    state.route_health().record_latency(&id, latency_ms);

    let now = current_timestamp();
    let mut grace_extended = route.grace_extended;
    if route.sub_url.is_none()
        && route.is_raw_expired_at(now)
        && !route.grace_extended
        && matches!(state.mark_route_grace_extended(&id, true).await, Ok(true))
    {
        grace_extended = true;
        if let Some(updated) = state.get_route(&id).await {
            route = updated;
        }
    }

    match auditor.resolve_route(&route, &state, true).await {
        Ok(tel) => {
            let reputation = evaluate_route_exit_reputation(&auditor, &route, &tel).await;
            Ok(RouteTestResult {
                ok: true,
                exit_ip_matches: route
                    .exit_ip
                    .as_deref()
                    .map(|expected| routing::ip_equal(expected, &tel.ip)),
                exit_ip: Some(tel.ip),
                country: Some(tel.country_code),
                latency_ms: Some(latency_ms),
                error: None,
                ip_reputation: Some(reputation),
                grace_extended,
            })
        }
        // The tunnel works but the geo lookup through it failed: report it, keep the route reachable.
        Err(e) => Ok(RouteTestResult {
            ok: false,
            exit_ip: None,
            country: None,
            latency_ms: Some(latency_ms),
            exit_ip_matches: None,
            error: Some(e),
            ip_reputation: None,
            grace_extended,
        }),
    }
}

#[path = "routes_helpers.rs"]
mod helpers;
use helpers::{detect_external_vpn_alongside_tun, evaluate_route_exit_reputation};

#[cfg(test)]
#[path = "routes_tests.rs"]
mod tests;
