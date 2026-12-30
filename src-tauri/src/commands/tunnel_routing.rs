//! IPC commands for v2box/Happ routing presets, custom rules, rule import, and Geo-DB assets.

use std::collections::HashSet;
use std::sync::Arc;

use tauri::Emitter;

use super::AppContext;
use super::tunnel::tunnel_pinning::format_tunnel_error_ru;
use super::tunnel::{
    TunnelRuntime, build_tunnel_config, global_tunnel_runtime_for, hydrate_profile_if_needed,
    refresh_and_emit_status_for_app,
};
use crate::proxy::NetworkGuard;
use crate::state::{
    AppState, CoreTunnelTransportMode, GeoSourceConfig, RoutingRuleType, TunnelRoutingConfig,
    sanitize_rule_remark, validate_custom_rule, validate_geo_source_config,
};
pub use crate::tunnel::{GeoAssetsStatusDto, ImportRoutingResultDto};
use crate::tunnel::{
    TunnelLifecycleState, download_geo_assets_for_source, download_geo_assets_from_urls,
    geo_assets_status_with_source, import_local_geo_asset as import_local_geo_asset_file,
    merge_imported_routing_rules, parse_external_routing_rules,
};

const MAX_CUSTOM_ROUTING_RULES: usize = 500;

pub fn has_geo_rules(config: &TunnelRoutingConfig) -> bool {
    config.presets.ru_direct
        || config.presets.ads_reject
        || config.custom_rules.iter().any(|r| {
            r.enabled
                && matches!(
                    r.rule_type,
                    RoutingRuleType::GeoSite | RoutingRuleType::GeoIp
                )
        })
}

fn status_for_runtime_and_source(
    runtime: &TunnelRuntime,
    source: &GeoSourceConfig,
) -> GeoAssetsStatusDto {
    runtime
        .runtime_dir_path()
        .map(|dir| geo_assets_status_with_source(&dir, source))
        .unwrap_or_else(|| GeoAssetsStatusDto {
            preset: source.preset,
            custom_geosite_url: source.custom_geosite_url.clone(),
            custom_geoip_url: source.custom_geoip_url.clone(),
            ..Default::default()
        })
}

async fn reload_active_tunnel_if_needed(
    state: &AppState,
    guard: Option<&NetworkGuard>,
    runtime: &TunnelRuntime,
    only_if_geo_rules: bool,
) -> Result<(), String> {
    let st = runtime
        .backend()
        .status()
        .await
        .map_err(|e| format_tunnel_error_ru(&e))?;
    let data = state.get_data().await;
    let should_reload = st.state == TunnelLifecycleState::Running
        && data.v50.transport_mode != CoreTunnelTransportMode::PacCompat
        && (!only_if_geo_rules || has_geo_rules(&data.v50.routing_rules));
    if should_reload {
        let cfg = build_tunnel_config(state, guard, runtime).await;
        runtime
            .backend()
            .reload(&cfg)
            .await
            .map_err(|e| format_tunnel_error_ru(&e))?;
    }
    Ok(())
}

pub async fn get_geo_assets_status_core(
    state: &AppState,
    runtime: &TunnelRuntime,
) -> Result<GeoAssetsStatusDto, String> {
    let source = state.get_data().await.v50.routing_rules.geo_source;
    Ok(status_for_runtime_and_source(runtime, &source))
}

pub async fn set_geo_source_core(
    mut source: GeoSourceConfig,
    state: &AppState,
    runtime: &TunnelRuntime,
) -> Result<GeoAssetsStatusDto, String> {
    validate_geo_source_config(&mut source)?;
    state.write().await.v50.routing_rules.geo_source = source.clone();
    state.save_async().await.map_err(|e| e.to_string())?;
    crate::diagnostics::record(
        "tunnel:geo",
        &format!("set geo_source preset={:?}", source.preset),
    );
    Ok(status_for_runtime_and_source(runtime, &source))
}

pub async fn download_geo_assets_with_urls_core(
    state: &AppState,
    guard: Option<&NetworkGuard>,
    runtime: &TunnelRuntime,
    geosite_url: &str,
    geoip_url: &str,
) -> Result<GeoAssetsStatusDto, String> {
    let dir = runtime
        .runtime_dir_path()
        .ok_or_else(|| "Каталог данных туннеля не инициализирован.".to_string())?;
    let _ = download_geo_assets_from_urls(&dir, geosite_url, geoip_url).await?;

    let _lifecycle_guard = runtime.lifecycle_lock.lock().await;
    hydrate_profile_if_needed(state, runtime).await;
    reload_active_tunnel_if_needed(state, guard, runtime, true).await?;
    let source = state.get_data().await.v50.routing_rules.geo_source;
    Ok(geo_assets_status_with_source(&dir, &source))
}

pub async fn download_geo_assets_core(
    source: Option<GeoSourceConfig>,
    state: &AppState,
    guard: Option<&NetworkGuard>,
    runtime: &TunnelRuntime,
) -> Result<GeoAssetsStatusDto, String> {
    let dir = runtime
        .runtime_dir_path()
        .ok_or_else(|| "Каталог данных туннеля не инициализирован.".to_string())?;
    let effective_source = if let Some(mut incoming) = source {
        validate_geo_source_config(&mut incoming)?;
        state.write().await.v50.routing_rules.geo_source = incoming.clone();
        state.save_async().await.map_err(|e| e.to_string())?;
        incoming
    } else {
        state.get_data().await.v50.routing_rules.geo_source
    };

    let status = download_geo_assets_for_source(&dir, &effective_source).await?;
    let _lifecycle_guard = runtime.lifecycle_lock.lock().await;
    hydrate_profile_if_needed(state, runtime).await;
    reload_active_tunnel_if_needed(state, guard, runtime, true).await?;
    Ok(status)
}

pub async fn import_local_geo_asset_core(
    kind: String,
    file_path: String,
    state: &AppState,
    guard: Option<&NetworkGuard>,
    runtime: &TunnelRuntime,
) -> Result<GeoAssetsStatusDto, String> {
    let dir = runtime
        .runtime_dir_path()
        .ok_or_else(|| "Каталог данных туннеля не инициализирован.".to_string())?;
    let source = state.get_data().await.v50.routing_rules.geo_source;
    let status = tokio::task::spawn_blocking(move || {
        import_local_geo_asset_file(&dir, &kind, &file_path, &source)
    })
    .await
    .map_err(|e| format!("Ошибка фонового импорта Geo-DB: {e}"))??;

    let _lifecycle_guard = runtime.lifecycle_lock.lock().await;
    hydrate_profile_if_needed(state, runtime).await;
    reload_active_tunnel_if_needed(state, guard, runtime, true).await?;
    Ok(status)
}

pub async fn get_routing_rules_core(state: &AppState) -> Result<TunnelRoutingConfig, String> {
    Ok(state.get_data().await.v50.routing_rules)
}

pub async fn save_routing_rules_core(
    mut config: TunnelRoutingConfig,
    state: &AppState,
    guard: Option<&NetworkGuard>,
    runtime: &TunnelRuntime,
) -> Result<TunnelRoutingConfig, String> {
    if config.custom_rules.len() > MAX_CUSTOM_ROUTING_RULES {
        return Err(format!(
            "Превышен лимит пользовательских правил (максимум {MAX_CUSTOM_ROUTING_RULES})."
        ));
    }
    validate_geo_source_config(&mut config.geo_source)?;
    let mut seen_ids = HashSet::new();
    for rule in &mut config.custom_rules {
        rule.remark = sanitize_rule_remark(rule.remark.as_deref());
        validate_custom_rule(rule)?;
        rule.pattern = rule.pattern.trim().to_string();
        let trimmed_id = rule.id.trim().to_string();
        if trimmed_id.is_empty() || !seen_ids.insert(trimmed_id.clone()) {
            let generated = format!("rule-{}", uuid::Uuid::new_v4().simple());
            seen_ids.insert(generated.clone());
            rule.id = generated;
        } else {
            rule.id = trimmed_id;
        }
    }
    config.presets.lan_direct = true;

    let _lifecycle_guard = runtime.lifecycle_lock.lock().await;
    hydrate_profile_if_needed(state, runtime).await;
    state.write().await.v50.routing_rules = config.clone();
    state.save_async().await.map_err(|e| e.to_string())?;

    crate::diagnostics::record(
        "tunnel:routing",
        &format!(
            "saved presets(ru={},social={},ads={}) custom_rules={}",
            config.presets.ru_direct,
            config.presets.social_proxy,
            config.presets.ads_reject,
            config.custom_rules.len()
        ),
    );

    reload_active_tunnel_if_needed(state, guard, runtime, false).await?;
    Ok(config)
}

pub async fn import_routing_rules_core(
    raw: String,
    state: &AppState,
    guard: Option<&NetworkGuard>,
    runtime: &TunnelRuntime,
) -> Result<ImportRoutingResultDto, String> {
    let parsed = parse_external_routing_rules(&raw)?;
    let _lifecycle_guard = runtime.lifecycle_lock.lock().await;
    hydrate_profile_if_needed(state, runtime).await;

    let mut routing = state.get_data().await.v50.routing_rules;
    let result = merge_imported_routing_rules(&mut routing, parsed, MAX_CUSTOM_ROUTING_RULES)?;

    if result.added > 0 {
        state.write().await.v50.routing_rules = routing;
        state.save_async().await.map_err(|e| e.to_string())?;
        crate::diagnostics::record(
            "tunnel:routing",
            &format!(
                "imported rules added={} dup={} unsupported={}",
                result.added, result.skipped_duplicates, result.skipped_unsupported
            ),
        );
        reload_active_tunnel_if_needed(state, guard, runtime, false).await?;
    }
    Ok(result)
}

#[tauri::command]
pub async fn get_geo_assets_status(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
) -> Result<GeoAssetsStatusDto, String> {
    get_geo_assets_status_core(&state, global_tunnel_runtime_for(Some(&app))).await
}

#[tauri::command]
pub async fn set_geo_source(
    source: GeoSourceConfig,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
) -> Result<GeoAssetsStatusDto, String> {
    let status = set_geo_source_core(source, &state, global_tunnel_runtime_for(Some(&app))).await?;
    let _ = app.emit("tunnel://geo-assets-updated", &status);
    let updated_cfg = get_routing_rules_core(&state).await?;
    let _ = app.emit("tunnel://routing-updated", &updated_cfg);
    Ok(status)
}

#[tauri::command]
pub async fn download_geo_assets(
    source: Option<GeoSourceConfig>,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
    guard: tauri::State<'_, Arc<NetworkGuard>>,
) -> Result<GeoAssetsStatusDto, String> {
    let status = download_geo_assets_core(
        source,
        &state,
        Some(guard.inner()),
        global_tunnel_runtime_for(Some(&app)),
    )
    .await?;
    let _ = app.emit("tunnel://geo-assets-updated", &status);
    refresh_and_emit_status_for_app(&app).await;
    Ok(status)
}

#[tauri::command]
pub async fn import_local_geo_asset(
    kind: String,
    file_path: String,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
    guard: tauri::State<'_, Arc<NetworkGuard>>,
) -> Result<GeoAssetsStatusDto, String> {
    let status = import_local_geo_asset_core(
        kind,
        file_path,
        &state,
        Some(guard.inner()),
        global_tunnel_runtime_for(Some(&app)),
    )
    .await?;
    let _ = app.emit("tunnel://geo-assets-updated", &status);
    refresh_and_emit_status_for_app(&app).await;
    Ok(status)
}

#[tauri::command]
pub async fn get_routing_rules(
    state: tauri::State<'_, AppContext>,
) -> Result<TunnelRoutingConfig, String> {
    get_routing_rules_core(&state).await
}

#[tauri::command]
pub async fn save_routing_rules(
    config: TunnelRoutingConfig,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
    guard: tauri::State<'_, Arc<NetworkGuard>>,
) -> Result<TunnelRoutingConfig, String> {
    let saved = save_routing_rules_core(
        config,
        &state,
        Some(guard.inner()),
        global_tunnel_runtime_for(Some(&app)),
    )
    .await?;
    let _ = app.emit("tunnel://routing-updated", &saved);
    refresh_and_emit_status_for_app(&app).await;
    Ok(saved)
}

#[tauri::command]
pub async fn import_routing_rules(
    raw: String,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
    guard: tauri::State<'_, Arc<NetworkGuard>>,
) -> Result<ImportRoutingResultDto, String> {
    let res = import_routing_rules_core(
        raw,
        &state,
        Some(guard.inner()),
        global_tunnel_runtime_for(Some(&app)),
    )
    .await?;
    if res.added > 0 {
        let _ = app.emit("tunnel://routing-updated", &res.config);
        refresh_and_emit_status_for_app(&app).await;
    }
    Ok(res)
}
