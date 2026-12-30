//! Multi-profile library management IPC commands (`delete_tunnel_profile`, `delete_tunnel_node`,
//! `refresh_tunnel_profile`, `ping_tunnel_profile`, `select_tunnel_node_in_profile`) and
//! grouped summary DTO builders.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use super::super::AppContext;
use super::super::tunnel_lifecycle::{
    TunnelStatusDto, get_tunnel_status_core, select_tunnel_node_core_with_repin,
};
use super::tunnel_nodes::{
    apply_refreshed_profile_for_id, format_protocol_label, infer_country_code,
};
use super::tunnel_ping::{TunnelNodePingDto, ping_targets_for_library};
use super::tunnel_pinning::format_tunnel_error_ru;
use super::{
    TunnelRuntime, build_tunnel_config, emit_status_changed_if_app, global_tunnel_runtime_for,
    hydrate_profile_if_needed,
};
use crate::proxy::NetworkGuard;
use crate::state::{AppState, CoreTunnelTransportMode};
use crate::tunnel::{
    MergedLibraryNode, TunnelLifecycleState, TunnelProfile, TunnelProfilesLibrary,
    active_profile_path, fail_closed_snapshot_from, fetch_subscription_profile, infer_profile_kind,
    merge_library_nodes, now_unix_secs_u64, profile_store::set_tunnel_fail_closed,
    save_active_profile, save_profiles_library, set_active_mixed_port, set_active_tunnel_node,
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TunnelNodeSummaryDto {
    pub name: String,
    pub display_name: String,
    pub protocol: String,
    pub country_code: Option<String>,
    pub exit_ip: Option<String>,
    pub latency_ms: Option<u32>,
    pub profile_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TunnelProfileSummaryDto {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub has_source_url: bool,
    pub updated_at: u64,
    pub nodes: Vec<TunnelNodeSummaryDto>,
}

pub(in super::super) fn build_grouped_profile_summaries(
    lib: &TunnelProfilesLibrary,
    merged: &[MergedLibraryNode],
    pings: &BTreeMap<String, (Option<u32>, bool)>,
) -> Vec<TunnelProfileSummaryDto> {
    lib.profiles
        .iter()
        .map(|prof| {
            let nodes = merged
                .iter()
                .filter(|m| m.profile_id == prof.id)
                .map(|m| {
                    let latency_ms = pings.get(&m.unique_name).and_then(|(d, _)| *d);
                    let exit_ip = m
                        .node
                        .exit_ip
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string)
                        .or_else(|| {
                            m.node
                                .zastava_route
                                .as_ref()
                                .and_then(|r| r.exit_ip.clone())
                        });
                    TunnelNodeSummaryDto {
                        name: m.unique_name.clone(),
                        display_name: m.display_name.clone(),
                        protocol: format_protocol_label(m.node.protocol).to_string(),
                        country_code: infer_country_code(&m.display_name),
                        exit_ip,
                        latency_ms,
                        profile_id: prof.id.clone(),
                    }
                })
                .collect();
            TunnelProfileSummaryDto {
                id: prof.id.clone(),
                name: prof.name.clone(),
                kind: prof.kind.clone(),
                has_source_url: prof
                    .source_url
                    .as_deref()
                    .is_some_and(|u| !u.trim().is_empty()),
                updated_at: prof.updated_at,
                nodes,
            }
        })
        .collect()
}

impl TunnelRuntime {
    pub(in super::super) async fn effective_library(
        &self,
        active_id_hint: Option<&str>,
    ) -> TunnelProfilesLibrary {
        let profiles = self.profiles.read().await.clone();
        if !profiles.is_empty() {
            let active_profile_id = active_id_hint
                .map(str::trim)
                .filter(|id| !id.is_empty() && profiles.iter().any(|p| p.id == *id))
                .map(ToString::to_string)
                .or_else(|| profiles.first().map(|p| p.id.clone()));
            return TunnelProfilesLibrary {
                version: crate::tunnel::PROFILES_LIBRARY_VERSION,
                active_profile_id,
                profiles,
            };
        }
        if let Some(active) = self.active_profile.read().await.clone() {
            let kind = infer_profile_kind(active.source_url.as_deref(), active.nodes.len());
            let id = active.id.clone();
            return TunnelProfilesLibrary {
                version: crate::tunnel::PROFILES_LIBRARY_VERSION,
                active_profile_id: Some(id.clone()),
                profiles: vec![TunnelProfile {
                    id,
                    name: active.name,
                    kind,
                    nodes: active.nodes,
                    source_url: active.source_url,
                    updated_at: now_unix_secs_u64(),
                }],
            };
        }
        TunnelProfilesLibrary::default()
    }

    pub(in super::super) async fn sync_runtime_library(&self, lib: &TunnelProfilesLibrary) {
        *self.profiles.write().await = lib.profiles.clone();
        let active = lib.active_profile().map(|p| super::ActiveTunnelProfile {
            id: p.id.clone(),
            name: p.name.clone(),
            nodes: p.nodes.clone(),
            source_url: p.source_url.clone(),
        });
        *self.active_profile.write().await = active;
    }
}

pub(in super::super) async fn persist_library_files(
    runtime: &TunnelRuntime,
    lib: &TunnelProfilesLibrary,
) -> Result<(), String> {
    let Some(dir) = runtime.runtime_dir_path() else {
        return Ok(());
    };
    let lib_save = lib.clone();
    let active_save = lib.active_profile().map(|p| p.to_persisted_active());
    tokio::task::spawn_blocking(move || {
        save_profiles_library(&dir, &lib_save)?;
        if let Some(active) = active_save {
            save_active_profile(&dir, &active)?;
        } else {
            let _ = std::fs::remove_file(active_profile_path(&dir));
        }
        Ok::<(), crate::tunnel::TunnelError>(())
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| e.to_string())
}

async fn sync_after_library_mutation(
    lib: &TunnelProfilesLibrary,
    state: &AppState,
    guard: Option<&NetworkGuard>,
    runtime: &TunnelRuntime,
) -> Result<(), String> {
    persist_library_files(runtime, lib).await?;
    runtime.sync_runtime_library(lib).await;

    let merged = merge_library_nodes(&lib.profiles);
    let valid_names: HashSet<String> = merged.iter().map(|m| m.unique_name.clone()).collect();
    runtime
        .node_pings
        .write()
        .await
        .retain(|k, _| valid_names.contains(k));

    {
        let mut w = state.write().await;
        w.v50.tunnel_profile_id = lib.active_profile_id.clone();
        if let Some(ref sel) = w.v50.selected_tunnel_node
            && !valid_names.contains(sel)
        {
            w.v50.selected_tunnel_node = lib
                .active_profile_id
                .as_deref()
                .and_then(|aid| merged.iter().find(|m| m.profile_id == aid))
                .or_else(|| merged.first())
                .map(|m| m.unique_name.clone());
        }
        w.v50
            .provider_tunnel_nodes
            .retain(|_, node_name| valid_names.contains(node_name));
    }

    let st = runtime
        .backend()
        .status()
        .await
        .map_err(|e| format_tunnel_error_ru(&e))?;
    if st.state == TunnelLifecycleState::Running {
        if merged.is_empty() {
            runtime
                .desired_running
                .store(false, std::sync::atomic::Ordering::SeqCst);
            set_active_mixed_port(None);
            set_active_tunnel_node(None);
            runtime
                .backend()
                .stop()
                .await
                .map_err(|e| format_tunnel_error_ru(&e))?;
            set_tunnel_fail_closed(false);
            state.write().await.v50.tunnel_active_primary = false;
        } else if state.get_data().await.v50.transport_mode != CoreTunnelTransportMode::PacCompat {
            let cfg = build_tunnel_config(state, guard, runtime).await;
            runtime
                .backend()
                .reload(&cfg)
                .await
                .map_err(|e| format_tunnel_error_ru(&e))?;
        }
    }

    state.save_async().await.map_err(|e| e.to_string())?;
    Ok(())
}

pub async fn delete_tunnel_profile_core(
    profile_id: &str,
    state: &AppState,
    guard: Option<&NetworkGuard>,
    runtime: &TunnelRuntime,
) -> Result<TunnelStatusDto, String> {
    let trimmed = profile_id.trim();
    if trimmed.is_empty() {
        return Err("Идентификатор профиля не может быть пустым.".to_string());
    }
    let _lifecycle_guard = runtime.lifecycle_lock.lock().await;
    hydrate_profile_if_needed(state, runtime).await;

    let current_id = state.get_data().await.v50.tunnel_profile_id;
    let mut lib = runtime.effective_library(current_id.as_deref()).await;
    if !lib.remove_profile(trimmed) {
        return Err("Профиль туннеля не найден в библиотеке.".to_string());
    }

    sync_after_library_mutation(&lib, state, guard, runtime).await?;
    crate::diagnostics::record("tunnel:library", &format!("deleted profile_id={trimmed}"));
    get_tunnel_status_core(state, guard, runtime).await
}

pub async fn delete_tunnel_node_core(
    profile_id: &str,
    node_name: &str,
    state: &AppState,
    guard: Option<&NetworkGuard>,
    runtime: &TunnelRuntime,
) -> Result<TunnelStatusDto, String> {
    let pid = profile_id.trim();
    let nname = node_name.trim();
    if pid.is_empty() || nname.is_empty() {
        return Err("Профиль и имя узла не могут быть пустыми.".to_string());
    }
    let _lifecycle_guard = runtime.lifecycle_lock.lock().await;
    hydrate_profile_if_needed(state, runtime).await;

    let current_id = state.get_data().await.v50.tunnel_profile_id;
    let mut lib = runtime.effective_library(current_id.as_deref()).await;
    if !lib.remove_node(pid, nname)? {
        return Err(format!("Узел '{nname}' не найден в выбранном профиле."));
    }

    sync_after_library_mutation(&lib, state, guard, runtime).await?;
    crate::diagnostics::record(
        "tunnel:library",
        &format!("deleted node={nname} profile_id={pid}"),
    );
    get_tunnel_status_core(state, guard, runtime).await
}

pub async fn refresh_tunnel_profile_core(
    profile_id: &str,
    state: &AppState,
    guard: Option<&NetworkGuard>,
    runtime: &TunnelRuntime,
) -> Result<TunnelStatusDto, String> {
    let pid = profile_id.trim();
    if pid.is_empty() {
        return Err("Идентификатор профиля не может быть пустым.".to_string());
    }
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

    let lib = runtime
        .effective_library(data.v50.tunnel_profile_id.as_deref())
        .await;
    let prof = lib
        .profiles
        .iter()
        .find(|p| p.id == pid)
        .ok_or_else(|| "Профиль туннеля не найден в библиотеке.".to_string())?;
    let source_url = prof
        .source_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .ok_or_else(|| "У выбранного профиля нет URL подписки для обновления.".to_string())?;

    let fetched = fetch_subscription_profile(&source_url)
        .await
        .map_err(|e| format!("Не удалось обновить подписку: {e}"))?;
    apply_refreshed_profile_for_id(pid, fetched, source_url, state, guard, runtime).await
}

pub async fn ping_tunnel_profile_core(
    profile_id: &str,
    state: &AppState,
    guard: Option<&NetworkGuard>,
    runtime: &TunnelRuntime,
) -> Result<Vec<TunnelNodePingDto>, String> {
    let pid = profile_id.trim();
    if pid.is_empty() {
        return Err("Идентификатор профиля не может быть пустым.".to_string());
    }
    hydrate_profile_if_needed(state, runtime).await;
    let current_id = state.get_data().await.v50.tunnel_profile_id;
    let lib = runtime.effective_library(current_id.as_deref()).await;
    if !lib.profiles.iter().any(|p| p.id == pid) {
        return Err("Профиль туннеля не найден в библиотеке.".to_string());
    }
    ping_targets_for_library(Some(pid), state, guard, runtime).await
}

pub async fn select_tunnel_node_in_profile_core(
    profile_id: &str,
    node_name: &str,
    allow_repin: bool,
    state: &AppState,
    guard: Option<&NetworkGuard>,
    runtime: &TunnelRuntime,
) -> Result<TunnelStatusDto, String> {
    let pid = profile_id.trim();
    let nname = node_name.trim();
    if pid.is_empty() || nname.is_empty() {
        return Err("Профиль и имя узла не могут быть пустыми.".to_string());
    }
    hydrate_profile_if_needed(state, runtime).await;

    let current_id = state.get_data().await.v50.tunnel_profile_id;
    let lib = runtime.effective_library(current_id.as_deref()).await;
    let merged = merge_library_nodes(&lib.profiles);
    let target = merged
        .iter()
        .find(|m| m.profile_id == pid && (m.unique_name == nname || m.display_name == nname))
        .ok_or_else(|| format!("Узел '{nname}' не найден в выбранном профиле."))?
        .unique_name
        .clone();

    select_tunnel_node_core_with_repin(&target, allow_repin, state, guard, runtime).await
}

#[tauri::command]
pub async fn delete_tunnel_profile(
    profile_id: String,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
    guard: tauri::State<'_, Arc<NetworkGuard>>,
) -> Result<TunnelStatusDto, String> {
    let dto = delete_tunnel_profile_core(
        &profile_id,
        &state,
        Some(guard.inner()),
        global_tunnel_runtime_for(Some(&app)),
    )
    .await?;
    emit_status_changed_if_app(&app, &dto);
    Ok(dto)
}

#[tauri::command]
pub async fn delete_tunnel_node(
    profile_id: String,
    node_name: String,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
    guard: tauri::State<'_, Arc<NetworkGuard>>,
) -> Result<TunnelStatusDto, String> {
    let dto = delete_tunnel_node_core(
        &profile_id,
        &node_name,
        &state,
        Some(guard.inner()),
        global_tunnel_runtime_for(Some(&app)),
    )
    .await?;
    emit_status_changed_if_app(&app, &dto);
    Ok(dto)
}

#[tauri::command]
pub async fn refresh_tunnel_profile(
    profile_id: String,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
    guard: tauri::State<'_, Arc<NetworkGuard>>,
) -> Result<TunnelStatusDto, String> {
    let dto = refresh_tunnel_profile_core(
        &profile_id,
        &state,
        Some(guard.inner()),
        global_tunnel_runtime_for(Some(&app)),
    )
    .await?;
    emit_status_changed_if_app(&app, &dto);
    Ok(dto)
}

#[tauri::command]
pub async fn ping_tunnel_profile(
    profile_id: String,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
    guard: tauri::State<'_, Arc<NetworkGuard>>,
) -> Result<Vec<TunnelNodePingDto>, String> {
    let runtime = global_tunnel_runtime_for(Some(&app));
    let res = ping_tunnel_profile_core(&profile_id, &state, Some(guard.inner()), runtime).await?;
    if let Ok(dto) = get_tunnel_status_core(&state, Some(guard.inner()), runtime).await {
        emit_status_changed_if_app(&app, &dto);
    }
    Ok(res)
}

#[tauri::command]
pub async fn select_tunnel_node_in_profile(
    profile_id: String,
    node_name: String,
    allow_repin: Option<bool>,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppContext>,
    guard: tauri::State<'_, Arc<NetworkGuard>>,
) -> Result<TunnelStatusDto, String> {
    let dto = select_tunnel_node_in_profile_core(
        &profile_id,
        &node_name,
        allow_repin.unwrap_or(false),
        &state,
        Some(guard.inner()),
        global_tunnel_runtime_for(Some(&app)),
    )
    .await?;
    emit_status_changed_if_app(&app, &dto);
    Ok(dto)
}
