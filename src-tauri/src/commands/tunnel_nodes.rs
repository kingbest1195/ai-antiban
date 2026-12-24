//! Node metadata, country inference, concurrent latency ping, subscription refresh,
//! and per-AI-provider node routing IPC commands for the v5.0 Core Tunnel Engine.

use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::net::{TcpStream, lookup_host};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use super::super::AppContext;
use super::super::tunnel_lifecycle::{TunnelStatusDto, get_tunnel_status_core};
#[path = "tunnel_country.rs"]
mod tunnel_country;
use super::{
    ActiveTunnelProfile, TunnelRuntime, build_tunnel_config, emit_status_changed_if_app,
    global_tunnel_runtime_for, hydrate_profile_if_needed,
};
use crate::core::net_safety::{is_forbidden_ip, is_internal_hostname};
use crate::licensing::ingest_pro_token_into_state;
use crate::proxy::NetworkGuard;
use crate::state::{AppState, CoreTunnelTransportMode};
use crate::tunnel::failover::{classify_node_tier, deduplicated_node_names};
use crate::tunnel::{
    ParsedProxyNode, ParsedUpstreamProfile, PersistedTunnelProfile, ProxyProtocol,
    TunnelLifecycleState, fail_closed_snapshot_from, fetch_subscription_profile,
    save_active_profile,
};
pub use tunnel_country::infer_country_code;

const NODE_PING_TIMEOUT: Duration = Duration::from_millis(2_500);
const NODE_PING_TIMEOUT_MS: u32 = 2_500;
const MAX_CONCURRENT_PINGS: usize = 12;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TunnelNodeDto {
    pub name: String,
    pub protocol: String,
    pub country_code: Option<String>,
    pub delay_ms: Option<u32>,
    pub alive: Option<bool>,
    pub is_backup: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TunnelNodePingDto {
    pub name: String,
    pub delay_ms: Option<u32>,
    pub alive: bool,
    pub error: Option<String>,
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
                name,
                delay_ms,
                alive,
            }
        })
        .collect()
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

async fn probe_node_tcp_latency(server: &str, port: u16) -> Result<u32, String> {
    let host = server.trim().trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() || port == 0 {
        return Err("Некорректный адрес или порт узла.".to_string());
    }
    if is_internal_hostname(host) {
        return Err("SSRF: запрещённый внутренний хост.".to_string());
    }
    let addr: SocketAddr = if let Ok(ip) = host.parse::<IpAddr>() {
        if is_forbidden_ip(&ip) {
            return Err("SSRF: запрещённый IP-адрес узла.".to_string());
        }
        SocketAddr::new(ip, port)
    } else {
        let resolved: Vec<SocketAddr> =
            tokio::time::timeout(NODE_PING_TIMEOUT, lookup_host((host, port)))
                .await
                .map_err(|_| "Таймаут DNS-резолва узла.".to_string())?
                .map_err(|_| "Не удалось разрешить DNS узла.".to_string())?
                .collect();
        if resolved.is_empty() {
            return Err("DNS не вернул ни одного адреса.".to_string());
        }
        if resolved.iter().any(|a| is_forbidden_ip(&a.ip())) {
            return Err("SSRF: домен узла разрешился в запрещённый IP.".to_string());
        }
        resolved[0]
    };

    let started = Instant::now();
    let stream = tokio::time::timeout(NODE_PING_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| "Таймаут TCP-подключения (2.5s).".to_string())?
        .map_err(|e| format!("Ошибка подключения: {e}"))?;
    drop(stream);
    let ms = u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX);
    Ok(ms.max(1))
}

pub async fn ping_tunnel_nodes_core(
    state: &AppState,
    guard: Option<&NetworkGuard>,
    runtime: &TunnelRuntime,
) -> Result<Vec<TunnelNodePingDto>, String> {
    hydrate_profile_if_needed(state, runtime).await;

    let data = state.get_data().await;
    let fc = fail_closed_snapshot_from(&data, guard);
    let st = runtime
        .backend()
        .status()
        .await
        .map_err(|e| e.to_string())?;
    if fc.is_blocked()
        || st.fail_closed_active
        || matches!(
            st.state,
            TunnelLifecycleState::Error | TunnelLifecycleState::Quarantined
        )
    {
        return Err(fc
            .block_reason()
            .unwrap_or("Проверка узлов заблокирована политикой fail-closed.")
            .to_string());
    }

    let targets: Vec<(String, String, u16)> = {
        let guard_prof = runtime.active_profile.read().await;
        let Some(prof) = guard_prof.as_ref() else {
            return Ok(Vec::new());
        };
        if prof.nodes.is_empty() {
            return Ok(Vec::new());
        }
        let names = deduplicated_node_names(&prof.nodes);
        prof.nodes
            .iter()
            .zip(names)
            .map(|(n, name)| (name, n.server.clone(), n.port))
            .collect()
    };

    let is_running = st.state == TunnelLifecycleState::Running;
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_PINGS));
    let mut set = JoinSet::new();

    for (idx, (name, server, port)) in targets.into_iter().enumerate() {
        let permit = Arc::clone(&sem);
        let backend = Arc::clone(runtime.backend());
        set.spawn(async move {
            let _guard = permit.acquire().await;
            let res = if is_running {
                backend
                    .test_node_delay(&name, NODE_PING_TIMEOUT_MS)
                    .await
                    .map_err(|e| e.to_string())
            } else {
                probe_node_tcp_latency(&server, port).await
            };
            let dto = match res {
                Ok(ms) => TunnelNodePingDto {
                    name,
                    delay_ms: Some(ms),
                    alive: true,
                    error: None,
                },
                Err(err) => TunnelNodePingDto {
                    name,
                    delay_ms: None,
                    alive: false,
                    error: Some(err),
                },
            };
            (idx, dto)
        });
    }

    let mut ordered: Vec<(usize, TunnelNodePingDto)> = Vec::new();
    while let Some(joined) = set.join_next().await {
        if let Ok(item) = joined {
            ordered.push(item);
        }
    }
    ordered.sort_by_key(|(idx, _)| *idx);
    let results: Vec<TunnelNodePingDto> = ordered.into_iter().map(|(_, dto)| dto).collect();

    {
        let mut cache = runtime.node_pings.write().await;
        cache.clear();
        for item in &results {
            cache.insert(item.name.clone(), (item.delay_ms, item.alive));
        }
    }

    Ok(results)
}

pub(crate) async fn apply_refreshed_subscription_profile(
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
    let existing = runtime.active_profile.read().await.clone();
    let id = existing
        .as_ref()
        .map(|p| p.id.clone())
        .unwrap_or_else(|| format!("tun-{}", uuid::Uuid::new_v4().simple()));
    let name = fetched
        .profile_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| existing.map(|p| p.name))
        .unwrap_or_else(|| "Подписка".to_string());

    let valid_names: HashSet<String> = deduplicated_node_names(&fetched.nodes)
        .into_iter()
        .collect();
    {
        let mut w = state.write().await;
        w.v50.tunnel_profile_id = Some(id.clone());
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

    if let Some(dir) = runtime.runtime_dir_path() {
        let persisted = PersistedTunnelProfile {
            id: id.clone(),
            name: name.clone(),
            nodes: fetched.nodes.clone(),
            source_url: Some(source_url.clone()),
        };
        tokio::task::spawn_blocking(move || save_active_profile(&dir, &persisted))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
    }

    runtime.node_pings.write().await.clear();
    *runtime.active_profile.write().await = Some(ActiveTunnelProfile {
        id,
        name,
        nodes: fetched.nodes,
        source_url: Some(source_url),
    });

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

pub async fn refresh_tunnel_subscription_core(
    state: &AppState,
    guard: Option<&NetworkGuard>,
    runtime: &TunnelRuntime,
) -> Result<TunnelStatusDto, String> {
    hydrate_profile_if_needed(state, runtime).await;
    let data = state.get_data().await;
    let fc = fail_closed_snapshot_from(&data, guard);
    if fc.is_blocked() {
        return Err(fc
            .block_reason()
            .unwrap_or("Обновление подписки заблокировано политикой fail-closed.")
            .to_string());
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
        .map_err(|e| e.to_string())?;
    if let Some(ref wanted) = target_node {
        let valid = match runtime.active_profile.read().await.as_ref() {
            Some(prof) => deduplicated_node_names(&prof.nodes)
                .into_iter()
                .any(|n| n == *wanted),
            None if st.state == TunnelLifecycleState::Running && !st.available_nodes.is_empty() => {
                st.available_nodes.iter().any(|n| n == wanted)
            }
            None => return Err("Сначала импортируйте профиль туннеля.".to_string()),
        };
        if !valid {
            return Err(format!("Узел '{wanted}' не найден в активном профиле."));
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
