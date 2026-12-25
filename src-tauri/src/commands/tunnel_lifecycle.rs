//! Lifecycle core logic for the v5.0 Core Tunnel Engine (`F2`, `F3`, `F4`).

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

pub use super::tunnel::tunnel_library::{TunnelNodeSummaryDto, TunnelProfileSummaryDto};
use super::tunnel::tunnel_library::{build_grouped_profile_summaries, persist_library_files};
use super::tunnel::tunnel_nodes::TunnelNodeDto;
use super::tunnel::tunnel_nodes::build_tunnel_node_dtos_from_merged;
use super::tunnel::tunnel_pinning::{
    check_or_apply_strict_pin, detect_full_vpn_third_party_conflict, detect_macos_sysext_enabled,
    format_tunnel_error_ru,
};
use super::tunnel::{TunnelRuntime, build_tunnel_config, hydrate_profile_if_needed};
use crate::proxy::NetworkGuard;
use crate::state::{AppState, CoreTunnelMode, CoreTunnelTransportMode, FailoverPolicy};
use crate::tunnel::{
    TunnelActiveBackend, TunnelChannelStatus, TunnelError, TunnelLifecycleState,
    default_ai_reset_hosts, fail_closed_snapshot_from, merge_library_nodes,
    profile_store::set_tunnel_fail_closed, record_sidecar_sha256, set_active_mixed_port,
    set_active_tunnel_node, sync_active_mixed_port_from_status, verify_and_read_sidecar_sha256,
};

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct TunnelStatusDto {
    pub state: String,
    pub active_backend: String,
    pub tunnel_mode: CoreTunnelMode,
    pub transport_mode: CoreTunnelTransportMode,
    pub failover_policy: FailoverPolicy,
    pub channel_status: String,
    pub tun_available: bool,
    pub signing_gate_reason: Option<String>,
    pub profile_id: Option<String>,
    pub profile_name: Option<String>,
    pub node_count: usize,
    pub integrity_error: Option<String>,
    pub fail_closed_active: bool,
    pub active_node: Option<String>,
    pub available_nodes: Vec<String>,
    pub last_error: Option<String>,
    pub mixed_port: Option<u16>,
    pub tun_elevated: bool,
    #[serde(default)]
    pub nodes: Vec<TunnelNodeDto>,
    #[serde(default)]
    pub profiles: Vec<TunnelProfileSummaryDto>,
    #[serde(default)]
    pub source_url_present: bool,
    #[serde(default)]
    pub provider_nodes: BTreeMap<String, String>,
    #[serde(default)]
    pub third_party_vpn_conflict: Option<String>,
    #[serde(default)]
    pub macos_sysext_enabled: Option<bool>,
}

pub fn parse_failover_policy(raw: &str) -> Result<FailoverPolicy, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "auto_fallback" | "auto" => Ok(FailoverPolicy::AutoFallback),
        "manual" => Ok(FailoverPolicy::Manual),
        other => Err(format!("Неизвестная политика переключения узлов: {other}")),
    }
}

pub async fn get_tunnel_status_core(
    state: &AppState,
    guard: Option<&NetworkGuard>,
    runtime: &TunnelRuntime,
) -> Result<TunnelStatusDto, String> {
    hydrate_profile_if_needed(state, runtime).await;

    let data = state.get_data().await;
    let caps = runtime.backend().capabilities();
    let backend_status = runtime
        .backend()
        .status()
        .await
        .map_err(|e| e.to_string())?;
    sync_active_mixed_port_from_status(&backend_status);
    let fail_closed_snap = fail_closed_snapshot_from(&data, guard);

    let lib = runtime
        .effective_library(data.v50.tunnel_profile_id.as_deref())
        .await;
    let merged = merge_library_nodes(&lib.profiles);
    let pings = runtime.node_pings.read().await;
    let profiles = build_grouped_profile_summaries(&lib, &merged, &pings);
    let rich_nodes = build_tunnel_node_dtos_from_merged(&merged, &pings);
    drop(pings);
    let profile_nodes: Vec<String> = merged.iter().map(|m| m.unique_name.clone()).collect();
    let node_count = merged.len();
    let active_prof = lib.active_profile();
    let profile_name = active_prof.map(|p| p.name.clone());
    let source_url_present = active_prof.is_some_and(|p| {
        p.source_url
            .as_deref()
            .is_some_and(|u| !u.trim().is_empty())
    });

    let effective_backend = if data.v50.transport_mode == CoreTunnelTransportMode::PacCompat {
        TunnelActiveBackend::PacCompat
    } else if backend_status.state == TunnelLifecycleState::Running {
        backend_status.active_backend
    } else if caps.supports_tun {
        TunnelActiveBackend::MixedPortSidecar
    } else {
        TunnelActiveBackend::PacCompat
    };

    let channel_status = if backend_status.state == TunnelLifecycleState::Running {
        backend_status.channel_status
    } else {
        TunnelChannelStatus::Inactive
    };

    let available_nodes = if !backend_status.available_nodes.is_empty() {
        backend_status.available_nodes
    } else {
        profile_nodes
    };
    let active_node = backend_status.active_node.or_else(|| {
        data.v50
            .selected_tunnel_node
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && available_nodes.iter().any(|n| n == s))
            .map(ToString::to_string)
    });

    let running = backend_status.state == TunnelLifecycleState::Running;
    let desired_running = runtime.desired_running.load(Ordering::SeqCst);
    let third_party_vpn_conflict = if data.v50.tunnel_mode == CoreTunnelMode::FullVpnExceptRu
        && data.v50.transport_mode != CoreTunnelTransportMode::PacCompat
        && (running || desired_running)
    {
        detect_full_vpn_third_party_conflict(
            runtime.backend().active_utun_interface(),
            backend_status.tun_elevated,
        )
        .await
    } else {
        None
    };
    let macos_sysext_enabled = if data.v50.tunnel_mode == CoreTunnelMode::FullVpnExceptRu
        && !backend_status.tun_elevated
    {
        detect_macos_sysext_enabled().await
    } else {
        None
    };

    Ok(TunnelStatusDto {
        state: backend_status.state.as_str().to_string(),
        active_backend: effective_backend.as_str().to_string(),
        tunnel_mode: data.v50.tunnel_mode,
        transport_mode: data.v50.transport_mode,
        failover_policy: data.v50.failover_policy,
        channel_status: channel_status.as_str().to_string(),
        tun_available: caps.supports_tun,
        signing_gate_reason: caps.signing_gate_reason,
        profile_id: data.v50.tunnel_profile_id.clone(),
        profile_name,
        node_count,
        integrity_error: backend_status.integrity_error,
        fail_closed_active: backend_status.fail_closed_active || fail_closed_snap.is_blocked(),
        active_node,
        available_nodes,
        last_error: backend_status.last_error,
        mixed_port: backend_status.mixed_port,
        tun_elevated: backend_status.tun_elevated,
        nodes: rich_nodes,
        profiles,
        source_url_present,
        provider_nodes: data.v50.provider_tunnel_nodes,
        third_party_vpn_conflict,
        macos_sysext_enabled,
    })
}

pub async fn start_tunnel_core(
    state: &AppState,
    guard: Option<&NetworkGuard>,
    runtime: &TunnelRuntime,
) -> Result<TunnelStatusDto, String> {
    start_tunnel_core_with_repin(state, guard, runtime, false).await
}

pub async fn start_tunnel_core_with_repin(
    state: &AppState,
    guard: Option<&NetworkGuard>,
    runtime: &TunnelRuntime,
    allow_repin: bool,
) -> Result<TunnelStatusDto, String> {
    let _lifecycle_guard = runtime.lifecycle_lock.lock().await;
    runtime.mark_tun_uac_declined(false);
    start_tunnel_locked(state, guard, runtime, allow_repin).await
}

pub(super) async fn start_tunnel_locked(
    state: &AppState,
    guard: Option<&NetworkGuard>,
    runtime: &TunnelRuntime,
    allow_repin: bool,
) -> Result<TunnelStatusDto, String> {
    hydrate_profile_if_needed(state, runtime).await;

    let data = state.get_data().await;
    let lib = runtime
        .effective_library(data.v50.tunnel_profile_id.as_deref())
        .await;
    let merged = merge_library_nodes(&lib.profiles);
    if data.v50.transport_mode != CoreTunnelTransportMode::PacCompat && merged.is_empty() {
        return Err("Сначала импортируйте профиль туннеля (ключ или подписку).".to_string());
    }

    let primary_target = data
        .v50
        .selected_tunnel_node
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|sel| merged.iter().find(|m| m.unique_name == sel))
        .or_else(|| merged.first());
    if let Some(target) = primary_target {
        check_or_apply_strict_pin(state, target, &merged, allow_repin).await?;
    }

    let cfg = build_tunnel_config(state, guard, runtime).await;

    // Clear suspension before starting while holding `lifecycle_lock` so concurrent
    // resume/pause hooks cannot race into duplicate spawns or UAC prompts.
    runtime
        .suspended_by_fail_closed
        .store(false, Ordering::SeqCst);

    match runtime.backend().start(&cfg).await {
        Ok(()) => {}
        Err(TunnelError::ElevationDeclined(reason)) => {
            crate::diagnostics::record("tunnel:uac", &reason);
            runtime.mark_tun_uac_declined(true);
            let mut mixed_cfg = cfg.clone();
            mixed_cfg.tun_enabled = false;
            mixed_cfg.transport = CoreTunnelTransportMode::Auto;
            if let Err(mixed_err) = runtime.backend().start(&mixed_cfg).await {
                crate::diagnostics::record("tunnel:start_error", &mixed_err.to_string());
                let mut pac_cfg = cfg.clone();
                pac_cfg.tun_enabled = false;
                pac_cfg.transport = CoreTunnelTransportMode::PacCompat;
                if let Err(pac_err) = runtime.backend().start(&pac_cfg).await {
                    crate::diagnostics::record("tunnel:start_error", &pac_err.to_string());
                    return Err(format_tunnel_error_ru(&pac_err));
                }
                state.write().await.v50.transport_mode = CoreTunnelTransportMode::PacCompat;
                let _ = state.save_async().await;
            }
        }
        Err(e) => {
            crate::diagnostics::record("tunnel:start_error", &e.to_string());
            return Err(format_tunnel_error_ru(&e));
        }
    }
    runtime.desired_running.store(true, Ordering::SeqCst);
    {
        let mut w = state.write().await;
        w.v50.tunnel_active_primary = true;
    }
    let _ = state.save_async().await;
    crate::diagnostics::record(
        "tunnel:start",
        &format!(
            "mode={:?} nodes={} selected={}",
            cfg.mode,
            cfg.nodes.len(),
            cfg.selected_node.as_deref().unwrap_or("auto")
        ),
    );

    if let Some((bin_path, expected)) = runtime.sidecar_manifest_paths() {
        let verified = tokio::task::spawn_blocking(move || {
            verify_and_read_sidecar_sha256(&bin_path, expected.as_deref())
        })
        .await
        .map_err(|e| e.to_string())?;
        if let Ok(Some(sha)) = verified {
            let _ = record_sidecar_sha256(state, &sha).await;
        }
    }

    get_tunnel_status_core(state, guard, runtime).await
}

pub async fn stop_tunnel_core(
    state: &AppState,
    guard: Option<&NetworkGuard>,
    runtime: &TunnelRuntime,
) -> Result<TunnelStatusDto, String> {
    let _lifecycle_guard = runtime.lifecycle_lock.lock().await;
    runtime.desired_running.store(false, Ordering::SeqCst);
    runtime
        .suspended_by_fail_closed
        .store(false, Ordering::SeqCst);
    set_active_mixed_port(None);
    set_active_tunnel_node(None);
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

async fn reload_if_running(
    state: &AppState,
    guard: Option<&NetworkGuard>,
    runtime: &TunnelRuntime,
) -> Result<(), String> {
    let st = runtime
        .backend()
        .status()
        .await
        .map_err(|e| e.to_string())?;
    let transport = state.get_data().await.v50.transport_mode;
    if st.state == TunnelLifecycleState::Running && transport != CoreTunnelTransportMode::PacCompat
    {
        let cfg = build_tunnel_config(state, guard, runtime).await;
        runtime
            .backend()
            .reload(&cfg)
            .await
            .map_err(|e| e.to_string())?;
        if cfg.tun_enabled
            && !runtime
                .backend()
                .status()
                .await
                .is_ok_and(|s| s.tun_elevated)
        {
            runtime.mark_tun_uac_declined(true);
        }
    }
    Ok(())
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
    reload_if_running(state, guard, runtime).await?;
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
        runtime.desired_running.store(false, Ordering::SeqCst);
        runtime
            .suspended_by_fail_closed
            .store(false, Ordering::SeqCst);
        set_active_mixed_port(None);
        set_active_tunnel_node(None);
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

pub async fn select_tunnel_node_core(
    node: &str,
    state: &AppState,
    guard: Option<&NetworkGuard>,
    runtime: &TunnelRuntime,
) -> Result<TunnelStatusDto, String> {
    select_tunnel_node_core_with_repin(node, false, state, guard, runtime).await
}

pub async fn select_tunnel_node_core_with_repin(
    node: &str,
    allow_repin: bool,
    state: &AppState,
    guard: Option<&NetworkGuard>,
    runtime: &TunnelRuntime,
) -> Result<TunnelStatusDto, String> {
    let trimmed = node.trim();
    if trimmed.is_empty() {
        return Err("Имя узла не может быть пустым.".to_string());
    }
    let _lifecycle_guard = runtime.lifecycle_lock.lock().await;
    hydrate_profile_if_needed(state, runtime).await;

    let st = runtime
        .backend()
        .status()
        .await
        .map_err(|e| format_tunnel_error_ru(&e))?;
    let current_id = state.get_data().await.v50.tunnel_profile_id;
    let mut lib = runtime.effective_library(current_id.as_deref()).await;
    let merged = merge_library_nodes(&lib.profiles);

    let target_opt = merged.iter().find(|m| m.unique_name == trimmed);
    if target_opt.is_none() {
        let running_match = st.state == TunnelLifecycleState::Running
            && (st.available_nodes.is_empty() || st.available_nodes.iter().any(|n| n == trimmed));
        if !running_match {
            if merged.is_empty() {
                return Err("Сначала импортируйте профиль туннеля.".to_string());
            }
            return Err(format!("Узел '{trimmed}' не найден в библиотеке профилей."));
        }
    }

    if let Some(target) = target_opt {
        check_or_apply_strict_pin(state, target, &merged, allow_repin).await?;
        let new_profile_id = target.profile_id.clone();
        if lib.active_profile_id.as_deref() != Some(new_profile_id.as_str()) {
            lib.active_profile_id = Some(new_profile_id.clone());
            runtime.sync_runtime_library(&lib).await;
            persist_library_files(runtime, &lib).await?;
        }
        state.write().await.v50.tunnel_profile_id = Some(new_profile_id);
    }

    state.write().await.v50.selected_tunnel_node = Some(trimmed.to_string());
    state.save_async().await.map_err(|e| e.to_string())?;

    if st.state == TunnelLifecycleState::Running {
        if allow_repin || !st.available_nodes.iter().any(|n| n == trimmed) {
            let cfg = build_tunnel_config(state, guard, runtime).await;
            runtime
                .backend()
                .reload(&cfg)
                .await
                .map_err(|e| format_tunnel_error_ru(&e))?;
        }
        runtime
            .backend()
            .select_node("ZASTAVA_PROXY", trimmed)
            .await
            .map_err(|e| format_tunnel_error_ru(&e))?;
    }
    get_tunnel_status_core(state, guard, runtime).await
}

pub async fn reset_ai_tunnel_connections_core(runtime: &TunnelRuntime) -> Result<usize, String> {
    let st = runtime
        .backend()
        .status()
        .await
        .map_err(|e| e.to_string())?;
    if st.state != TunnelLifecycleState::Running {
        return Ok(0);
    }
    runtime
        .backend()
        .reset_connections(&default_ai_reset_hosts())
        .await
        .map_err(|e| e.to_string())
}
