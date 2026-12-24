//! Lifecycle core logic for the v5.0 Core Tunnel Engine (`F2`, `F3`, `F4`).

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

use tauri::{Emitter, Manager};

use super::AppContext;
use super::tunnel::tunnel_nodes::{TunnelNodeDto, build_tunnel_node_dtos};
use super::tunnel::{
    TunnelRuntime, build_tunnel_config, global_tunnel_runtime_for, hydrate_profile_if_needed,
};
use crate::proxy::NetworkGuard;
use crate::state::{AppState, CoreTunnelMode, CoreTunnelTransportMode, FailoverPolicy};
use crate::tunnel::failover::deduplicated_node_names;
use crate::tunnel::{
    TunnelActiveBackend, TunnelChannelStatus, TunnelError, TunnelLifecycleState,
    default_ai_reset_hosts, fail_closed_snapshot_from, profile_store::set_tunnel_fail_closed,
    record_sidecar_sha256, set_active_mixed_port, set_active_tunnel_node,
    sync_active_mixed_port_from_status, verify_and_read_sidecar_sha256,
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
    pub source_url_present: bool,
    #[serde(default)]
    pub provider_nodes: BTreeMap<String, String>,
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

    let (profile_name, node_count, profile_nodes, rich_nodes, source_url_present) = {
        let prof_guard = runtime.active_profile.read().await;
        let pings = runtime.node_pings.read().await;
        match prof_guard.as_ref() {
            Some(prof) => (
                Some(prof.name.clone()),
                prof.nodes.len(),
                deduplicated_node_names(&prof.nodes),
                build_tunnel_node_dtos(&prof.nodes, &pings),
                prof.source_url
                    .as_deref()
                    .is_some_and(|u| !u.trim().is_empty()),
            ),
            None => (None, 0, Vec::new(), Vec::new(), false),
        }
    };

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
        source_url_present,
        provider_nodes: data.v50.provider_tunnel_nodes,
    })
}

pub async fn start_tunnel_core(
    state: &AppState,
    guard: Option<&NetworkGuard>,
    runtime: &TunnelRuntime,
) -> Result<TunnelStatusDto, String> {
    let _lifecycle_guard = runtime.lifecycle_lock.lock().await;
    start_tunnel_locked(state, guard, runtime).await
}

async fn start_tunnel_locked(
    state: &AppState,
    guard: Option<&NetworkGuard>,
    runtime: &TunnelRuntime,
) -> Result<TunnelStatusDto, String> {
    hydrate_profile_if_needed(state, runtime).await;

    let cfg = build_tunnel_config(state, guard, runtime).await;
    if cfg.transport != CoreTunnelTransportMode::PacCompat && cfg.nodes.is_empty() {
        return Err("Сначала импортируйте профиль туннеля (ключ или подписку).".to_string());
    }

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
            if runtime.backend().start(&mixed_cfg).await.is_err() {
                let mut pac_cfg = cfg;
                pac_cfg.tun_enabled = false;
                pac_cfg.transport = CoreTunnelTransportMode::PacCompat;
                runtime
                    .backend()
                    .start(&pac_cfg)
                    .await
                    .map_err(|e| e.to_string())?;
                state.write().await.v50.transport_mode = CoreTunnelTransportMode::PacCompat;
                let _ = state.save_async().await;
            }
        }
        Err(e) => return Err(e.to_string()),
    }
    runtime.desired_running.store(true, Ordering::SeqCst);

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
    runtime.backend().stop().await.map_err(|e| e.to_string())?;
    set_tunnel_fail_closed(false);
    get_tunnel_status_core(state, guard, runtime).await
}

pub async fn set_tunnel_mode_core(
    mode: CoreTunnelMode,
    state: &AppState,
    guard: Option<&NetworkGuard>,
    runtime: &TunnelRuntime,
) -> Result<TunnelStatusDto, String> {
    let _lifecycle_guard = runtime.lifecycle_lock.lock().await;
    hydrate_profile_if_needed(state, runtime).await;
    state.write().await.v50.tunnel_mode = mode;
    state.save_async().await.map_err(|e| e.to_string())?;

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
    state.write().await.v50.transport_mode = transport;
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
    }
    get_tunnel_status_core(state, guard, runtime).await
}

pub async fn select_tunnel_node_core(
    node: &str,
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
        .map_err(|e| e.to_string())?;
    let valid = match runtime.active_profile.read().await.as_ref() {
        Some(prof) => deduplicated_node_names(&prof.nodes)
            .into_iter()
            .any(|n| n == trimmed),
        None if st.state == TunnelLifecycleState::Running => {
            st.available_nodes.is_empty() || st.available_nodes.iter().any(|n| n == trimmed)
        }
        None => return Err("Сначала импортируйте профиль туннеля.".to_string()),
    };
    if !valid {
        return Err(format!("Узел '{trimmed}' не найден в активном профиле."));
    }

    state.write().await.v50.selected_tunnel_node = Some(trimmed.to_string());
    state.save_async().await.map_err(|e| e.to_string())?;

    if st.state == TunnelLifecycleState::Running {
        runtime
            .backend()
            .select_node("ZASTAVA_PROXY", trimmed)
            .await
            .map_err(|e| e.to_string())?;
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
        if let Ok(st) = runtime.backend().status().await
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
        return None;
    }
    if fail_closed_snapshot_from(&data, guard).is_blocked() {
        return None;
    }
    drop(data);
    let dto = start_tunnel_locked(state, guard, runtime).await.ok()?;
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
        let (_, group_name) = super::tunnel::tunnel_nodes::provider_group_name(provider)?;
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
