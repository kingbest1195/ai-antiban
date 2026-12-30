//! Node metadata, country inference, concurrent latency ping, subscription refresh,
//! and per-AI-provider node routing IPC commands for the v5.0 Core Tunnel Engine.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use super::super::AppContext;
use super::super::tunnel_lifecycle::{TunnelStatusDto, get_tunnel_status_core};
#[path = "tunnel_country.rs"]
mod tunnel_country;
use super::tunnel_library::persist_library_files;
pub use super::tunnel_ping::{TunnelNodePingDto, ping_tunnel_nodes_core};
use super::tunnel_pinning::format_tunnel_error_ru;
use super::{
    TunnelRuntime, build_tunnel_config, emit_status_changed_if_app, global_tunnel_runtime_for,
    hydrate_profile_if_needed,
};
use crate::licensing::{ingest_pro_token_into_state, now_unix_secs};
use crate::proxy::NetworkGuard;
use crate::state::{AppState, CoreTunnelTransportMode};
use crate::tunnel::failover::{classify_node_tier, deduplicated_node_names};
use crate::tunnel::{
    MergedLibraryNode, ParsedProxyNode, ParsedUpstreamProfile, ProxyProtocol, TunnelLifecycleState,
    TunnelProfile, fail_closed_snapshot_from, fetch_subscription_profile, infer_profile_kind,
    merge_library_nodes,
};
pub use tunnel_country::infer_country_code;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TunnelNodeDto {
    pub name: String,
    #[serde(default)]
    pub display_name: String,
    pub protocol: String,
    pub country_code: Option<String>,
    #[serde(default)]
    pub exit_ip: Option<String>,
    #[serde(default)]
    pub profile_id: Option<String>,
    pub delay_ms: Option<u32>,
    pub alive: Option<bool>,
    pub is_backup: bool,
}

pub(crate) fn provider_group_name(provider: &str) -> Result<(&'static str, &'static str), String> {
    match provider.trim().to_ascii_lowercase().as_str() {
        "anthropic" => Ok(("anthropic", "ZASTAVA_ANTHROPIC")),
        "openai" => Ok(("openai", "ZASTAVA_OPENAI")),
        "gemini" => Ok(("gemini", "ZASTAVA_GEMINI")),
        "antigravity" => Ok(("antigravity", "ZASTAVA_ANTIGRAVITY")),
        other => Err(format!("Неизвестный AI-провайдер: {other}")),
    }
}

pub(crate) fn format_protocol_label(proto: ProxyProtocol) -> &'static str {
    match proto {
        ProxyProtocol::Zastava => "Zastava",
        ProxyProtocol::Vless => "VLESS",
        ProxyProtocol::Vmess => "VMess",
        ProxyProtocol::Trojan => "Trojan",
        ProxyProtocol::Shadowsocks => "Shadowsocks",
        ProxyProtocol::Hysteria2 => "Hysteria2",
        ProxyProtocol::Tuic => "TUIC",
        ProxyProtocol::WireGuard => "WireGuard",
        ProxyProtocol::AmneziaWg => "AmneziaWG",
    }
}

pub(crate) fn build_tunnel_node_dtos_from_merged(
    merged: &[MergedLibraryNode],
    pings: &BTreeMap<String, (Option<u32>, bool)>,
) -> Vec<TunnelNodeDto> {
    merged
        .iter()
        .map(|item| {
            let (delay_ms, alive) = match pings.get(&item.unique_name) {
                Some((d, a)) => (*d, Some(*a)),
                None => (None, None),
            };
            let exit_ip = item
                .node
                .exit_ip
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .or_else(|| {
                    item.node
                        .zastava_route
                        .as_ref()
                        .and_then(|r| r.exit_ip.clone())
                });
            TunnelNodeDto {
                country_code: infer_country_code(&item.display_name),
                protocol: format_protocol_label(item.node.protocol).to_string(),
                is_backup: classify_node_tier(&item.node).is_backup_tier(),
                name: item.unique_name.clone(),
                display_name: item.display_name.clone(),
                exit_ip,
                profile_id: Some(item.profile_id.clone()),
                delay_ms,
                alive,
            }
        })
        .collect()
}

#[allow(dead_code)]
pub(crate) fn build_tunnel_node_dtos(
    nodes: &[ParsedProxyNode],
    pings: &BTreeMap<String, (Option<u32>, bool)>,
) -> Vec<TunnelNodeDto> {
    let names = deduplicated_node_names(nodes);
    nodes
        .iter()
        .zip(names)
        .map(|(node, name)| {
            let (delay_ms, alive) = match pings.get(&name) {
                Some((d, a)) => (*d, Some(*a)),
                None => (None, None),
            };
            TunnelNodeDto {
                country_code: infer_country_code(&name),
                protocol: format_protocol_label(node.protocol).to_string(),
                is_backup: classify_node_tier(node).is_backup_tier(),
                display_name: name.clone(),
                exit_ip: node.exit_ip.clone(),
                profile_id: None,
                name,
                delay_ms,
                alive,
            }
        })
        .collect()
}

pub(crate) async fn apply_refreshed_subscription_profile(
    fetched: ParsedUpstreamProfile,
    source_url: String,
    state: &AppState,
    guard: Option<&NetworkGuard>,
    runtime: &TunnelRuntime,
) -> Result<TunnelStatusDto, String> {
    let active_id = {
        let cur = state.get_data().await.v50.tunnel_profile_id;
        let lib = runtime.effective_library(cur.as_deref()).await;
        lib.active_profile()
            .map(|p| p.id.clone())
            .unwrap_or_else(|| format!("tun-{}", uuid::Uuid::new_v4().simple()))
    };
    apply_refreshed_profile_for_id(&active_id, fetched, source_url, state, guard, runtime).await
}

pub(crate) async fn apply_refreshed_profile_for_id(
    target_profile_id: &str,
    fetched: ParsedUpstreamProfile,
    source_url: String,
    state: &AppState,
    guard: Option<&NetworkGuard>,
    runtime: &TunnelRuntime,
) -> Result<TunnelStatusDto, String> {
    if fetched.nodes.is_empty() {
        return Err("Подписка не вернула ни одного поддерживаемого узла.".to_string());
    }
    if let Some(ref raw_pro) = fetched.pro_token {
        ingest_pro_token_into_state(state, raw_pro, "key_v2").await;
    }

    let _lifecycle_guard = runtime.lifecycle_lock.lock().await;
    let cur_id = state.get_data().await.v50.tunnel_profile_id;
    let mut lib = runtime.effective_library(cur_id.as_deref()).await;
    let existing_name = lib
        .profiles
        .iter()
        .find(|p| p.id == target_profile_id)
        .map(|p| p.name.clone());
    let name = fetched
        .profile_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or(existing_name)
        .unwrap_or_else(|| "Подписка".to_string());
    let updated_at = now_unix_secs();
    let kind = infer_profile_kind(Some(&source_url), fetched.nodes.len());

    if let Some(existing) = lib.profiles.iter_mut().find(|p| p.id == target_profile_id) {
        existing.name = name;
        existing.kind = kind;
        existing.nodes = fetched.nodes;
        existing.source_url = Some(source_url);
        existing.updated_at = updated_at;
    } else {
        lib.upsert_profile(TunnelProfile {
            id: target_profile_id.to_string(),
            name,
            kind,
            nodes: fetched.nodes,
            source_url: Some(source_url),
            updated_at,
        });
    }
    if lib.active_profile_id.is_none() {
        lib.active_profile_id = Some(target_profile_id.to_string());
    }

    persist_library_files(runtime, &lib).await?;
    runtime.sync_runtime_library(&lib).await;

    let merged = merge_library_nodes(&lib.profiles);
    let valid_names: HashSet<String> = merged.iter().map(|m| m.unique_name.clone()).collect();
    {
        let mut pings = runtime.node_pings.write().await;
        pings.retain(|k, _| valid_names.contains(k));
        for item in merged.iter().filter(|m| m.profile_id == target_profile_id) {
            pings.remove(&item.unique_name);
        }
    }

    {
        let mut w = state.write().await;
        if w.v50.tunnel_profile_id.is_none() {
            w.v50.tunnel_profile_id = lib.active_profile_id.clone();
        }
        if let Some(ref sel) = w.v50.selected_tunnel_node
            && !valid_names.contains(sel)
        {
            w.v50.selected_tunnel_node = None;
        }
        w.v50
            .provider_tunnel_nodes
            .retain(|_, node_name| valid_names.contains(node_name));
    }
    state.save_async().await.map_err(|e| e.to_string())?;
    crate::diagnostics::record(
        "tunnel:sub_refresh",
        &format!(
            "profile_id={target_profile_id} total_nodes={}",
            valid_names.len()
        ),
    );

    let st = runtime
        .backend()
        .status()
        .await
        .map_err(|e| format_tunnel_error_ru(&e))?;
    let transport = state.get_data().await.v50.transport_mode;
    if st.state == TunnelLifecycleState::Running && transport != CoreTunnelTransportMode::PacCompat
    {
        let cfg = build_tunnel_config(state, guard, runtime).await;
        runtime
            .backend()
            .reload(&cfg)
            .await
            .map_err(|e| format_tunnel_error_ru(&e))?;
    }

    get_tunnel_status_core(state, guard, runtime).await
}

pub async fn refresh_tunnel_subscription_core(
    state: &AppState,
    guard: Option<&NetworkGuard>,
    runtime: &TunnelRuntime,
) -> Result<TunnelStatusDto, String> {
    hydrate_profile_if_needed(state, runtime).await;
    let data = state.get_data().await;
    let fc = fail_closed_snapshot_from(&data, guard);
    if fc.is_blocked() {
        let reason = fc
            .block_reason()
            .map(crate::tunnel::backend::localize_fail_closed_reason_ru)
            .unwrap_or_else(|| {
                "Обновление подписки заблокировано политикой fail-closed.".to_string()
            });
        return Err(reason);
    }
    let source_url = {
        let guard_prof = runtime.active_profile.read().await;
        guard_prof
            .as_ref()
            .and_then(|p| p.source_url.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    }
    .ok_or_else(|| "У текущего профиля нет URL подписки для обновления.".to_string())?;

    let fetched = fetch_subscription_profile(&source_url)
        .await
        .map_err(|e| e.to_string())?;
    apply_refreshed_subscription_profile(fetched, source_url, state, guard, runtime).await
}

pub async fn set_provider_tunnel_node_core(
    provider: String,
    node: Option<String>,
    state: &AppState,
    guard: Option<&NetworkGuard>,
    runtime: &TunnelRuntime,
) -> Result<TunnelStatusDto, String> {
    let (provider_key, group_name) = provider_group_name(&provider)?;
    let target_node = node
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let _lifecycle_guard = runtime.lifecycle_lock.lock().await;
    hydrate_profile_if_needed(state, runtime).await;

    let st = runtime
        .backend()
        .status()
        .await
        .map_err(|e| format_tunnel_error_ru(&e))?;
    if let Some(ref wanted) = target_node {
        let cur_id = state.get_data().await.v50.tunnel_profile_id;
        let lib = runtime.effective_library(cur_id.as_deref()).await;
        let merged = merge_library_nodes(&lib.profiles);
        let valid = if !merged.is_empty() {
            merged.iter().any(|m| m.unique_name == *wanted)
        } else if st.state == TunnelLifecycleState::Running && !st.available_nodes.is_empty() {
            st.available_nodes.iter().any(|n| n == wanted)
        } else {
            return Err("Сначала импортируйте профиль туннеля.".to_string());
        };
        if !valid {
            return Err(format!("Узел '{wanted}' не найден в библиотеке профилей."));
        }
    }

    let had_provider_route = {
        let mut w = state.write().await;
        match target_node {
            Some(ref n) => {
                w.v50
                    .provider_tunnel_nodes
                    .insert(provider_key.to_string(), n.clone());
                w.provider_routes.remove(provider_key).is_some()
            }
            None => {
                w.v50.provider_tunnel_nodes.remove(provider_key);
                false
            }
        }
    };
    if had_provider_route {
        state
            .bind_provider_route(provider_key, None)
            .await
            .map_err(|e| e.to_string())?;
    } else {
        state.save_async().await.map_err(|e| e.to_string())?;
    }

    if st.state == TunnelLifecycleState::Running {
        let clash_target = target_node.as_deref().unwrap_or("ZASTAVA_PROXY");
        runtime
            .backend()
            .select_node(group_name, clash_target)
            .await
            .map_err(|e| e.to_string())?;
    }

    get_tunnel_status_core(state, guard, runtime).await
}

#[tauri::command]
pub async fn ping_tunnel_nodes(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
    guard: tauri::State<'_, Arc<NetworkGuard>>,
) -> Result<Vec<TunnelNodePingDto>, String> {
    let runtime = global_tunnel_runtime_for(Some(&app));
    let res = ping_tunnel_nodes_core(&state, Some(guard.inner()), runtime).await?;
    if let Ok(dto) = get_tunnel_status_core(&state, Some(guard.inner()), runtime).await {
        emit_status_changed_if_app(&app, &dto);
    }
    Ok(res)
}

#[tauri::command]
pub async fn refresh_tunnel_subscription(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
    guard: tauri::State<'_, Arc<NetworkGuard>>,
) -> Result<TunnelStatusDto, String> {
    let dto = refresh_tunnel_subscription_core(
        &state,
        Some(guard.inner()),
        global_tunnel_runtime_for(Some(&app)),
    )
    .await?;
    emit_status_changed_if_app(&app, &dto);
    Ok(dto)
}

#[tauri::command]
pub async fn set_provider_tunnel_node(
    provider: String,
    node: Option<String>,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
    guard: tauri::State<'_, Arc<NetworkGuard>>,
) -> Result<TunnelStatusDto, String> {
    let dto = set_provider_tunnel_node_core(
        provider,
        node,
        &state,
        Some(guard.inner()),
        global_tunnel_runtime_for(Some(&app)),
    )
    .await?;
    emit_status_changed_if_app(&app, &dto);
    Ok(dto)
}
