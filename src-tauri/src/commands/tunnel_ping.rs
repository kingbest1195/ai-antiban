//! Concurrent node TCP/Clash latency probing with SSRF and fail-closed guards.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::net::{TcpStream, lookup_host};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use super::tunnel_pinning::format_tunnel_error_ru;
use super::{TunnelRuntime, hydrate_profile_if_needed};
use crate::core::net_safety::{is_forbidden_ip, is_internal_hostname};
use crate::proxy::NetworkGuard;
use crate::state::AppState;
use crate::tunnel::{TunnelLifecycleState, fail_closed_snapshot_from, merge_library_nodes};

const NODE_PING_TIMEOUT: Duration = Duration::from_millis(2_500);
const NODE_PING_TIMEOUT_MS: u32 = 2_500;
const MAX_CONCURRENT_PINGS: usize = 12;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TunnelNodePingDto {
    pub name: String,
    pub delay_ms: Option<u32>,
    pub alive: bool,
    pub error: Option<String>,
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
    ping_targets_for_library(None, state, guard, runtime).await
}

pub(super) async fn ping_targets_for_library(
    profile_filter: Option<&str>,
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
        .map_err(|e| format_tunnel_error_ru(&e))?;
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

    let lib = runtime
        .effective_library(data.v50.tunnel_profile_id.as_deref())
        .await;
    let merged = merge_library_nodes(&lib.profiles);
    let targets: Vec<(String, String, u16)> = merged
        .into_iter()
        .filter(|m| profile_filter.is_none_or(|pid| m.profile_id == pid))
        .map(|m| (m.unique_name, m.node.server, m.node.port))
        .collect();
    if targets.is_empty() {
        return Ok(Vec::new());
    }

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
        if profile_filter.is_none() {
            cache.clear();
        }
        for item in &results {
            cache.insert(item.name.clone(), (item.delay_ms, item.alive));
        }
    }

    Ok(results)
}
