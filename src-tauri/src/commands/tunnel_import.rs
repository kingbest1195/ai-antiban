//! Profile import, `zastava://` `sub_url` fetch, `pro_token` ingestion, and restart hydration.

use std::collections::{BTreeSet, HashSet};
use std::sync::atomic::Ordering;

use serde::{Deserialize, Serialize};

use super::tunnel::tunnel_nodes::format_protocol_label;
use super::tunnel::{TunnelRuntime, global_tunnel_runtime_for};
use crate::licensing::{ingest_pro_token_into_state, now_unix_secs, resolve_pro_access_from_state};
use crate::proxy::NetworkGuard;
use crate::state::{AppState, CoreTunnelMode, CoreTunnelTransportMode};
use crate::tunnel::{
    ParsedProxyNode, ParsedUpstreamProfile, TunnelConfig, TunnelParseError, TunnelProfile,
    active_mixed_port_addr, collect_route_bypass_ips, fail_closed_snapshot_from,
    fetch_subscription_profile, infer_profile_kind, load_profiles_library, merge_library_nodes,
    parse_profile, save_active_profile, save_profiles_library,
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImportedTunnelProfileDto {
    pub id: String,
    pub name: String,
    pub source_kind: String,
    pub node_count: usize,
    pub has_outline_prefix: bool,
    pub protocols_summary: String,
    pub error_code: Option<String>,
}

/// Lazily initializes `TunnelRuntime` in the background and hydrates any persisted profile
/// matching `V50State.tunnel_profile_id` without blocking window startup.
pub async fn init_tunnel_runtime_lazy(app: &tauri::AppHandle, state: &AppState) {
    let runtime = global_tunnel_runtime_for(Some(app));
    hydrate_profile_if_needed(state, runtime).await;
}

/// Hydrates `runtime.profiles` and `runtime.active_profile` from `<runtime_dir>/profiles_library.json`
/// (migrating legacy `active_profile.json` if needed) when `V50State.tunnel_profile_id` matches.
pub async fn hydrate_profile_if_needed(state: &AppState, runtime: &TunnelRuntime) {
    if !runtime.profiles.read().await.is_empty() || runtime.active_profile.read().await.is_some() {
        return;
    }
    let Some(dir) = runtime.runtime_dir_path() else {
        return;
    };
    if runtime.mark_hydration_attempted() {
        return;
    }
    let data = state.get_data().await;
    if active_mixed_port_addr().is_none() && data.v50.tunnel_active_primary {
        state.write().await.v50.tunnel_active_primary = false;
    }
    let Some(profile_id) = data.v50.tunnel_profile_id else {
        return;
    };
    let loaded = tokio::task::spawn_blocking(move || load_profiles_library(&dir)).await;
    if let Ok(Ok(mut lib)) = loaded
        && lib.profiles.iter().any(|p| p.id == profile_id)
    {
        lib.active_profile_id = Some(profile_id);
        runtime.sync_runtime_library(&lib).await;
    }
}

fn detect_source_kind(raw: &str, profile: &ParsedUpstreamProfile) -> String {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("happ://add/") {
        "happ_open".to_string()
    } else if profile.source_url.is_some()
        || lower.starts_with("https://")
        || lower.starts_with("http://")
    {
        "subscription_url".to_string()
    } else if lower.starts_with("zastava://") {
        "zastava".to_string()
    } else if trimmed.starts_with('{') || trimmed.starts_with('[') {
        "singbox_json".to_string()
    } else if lower.contains("[interface]") && lower.contains("[peer]") {
        "amnezia_wg".to_string()
    } else if lower.contains("proxies:") {
        "clash_yaml".to_string()
    } else {
        "uri_list".to_string()
    }
}

fn build_protocols_summary(nodes: &[ParsedProxyNode]) -> String {
    nodes
        .iter()
        .map(|n| format_protocol_label(n.protocol))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>()
        .join(", ")
}

fn percent_decode_ascii(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            )
        {
            out.push(((h << 4) | l) as u8);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn is_remote_subscription_input(raw: &str) -> bool {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("https://") || lower.starts_with("http://") {
        return true;
    }
    let prefix = "happ://add/";
    if lower.starts_with(prefix) {
        let rest = trimmed[prefix.len()..].trim();
        let rest_lower = rest.to_ascii_lowercase();
        let decoded = percent_decode_ascii(rest).to_ascii_lowercase();
        return rest_lower.starts_with("https://")
            || rest_lower.starts_with("http://")
            || decoded.starts_with("https://")
            || decoded.starts_with("http://");
    }
    false
}

fn merge_subscription_nodes(
    base_nodes: Vec<ParsedProxyNode>,
    sub_nodes: Vec<ParsedProxyNode>,
) -> Vec<ParsedProxyNode> {
    if sub_nodes.is_empty() {
        return base_nodes;
    }
    let mut seen: HashSet<(String, String, u16)> = HashSet::new();
    let mut merged = Vec::with_capacity(sub_nodes.len() + base_nodes.len());
    for node in sub_nodes.into_iter().chain(base_nodes) {
        let key = (
            format!("{:?}", node.protocol),
            node.server.to_ascii_lowercase(),
            node.port,
        );
        if seen.insert(key) {
            merged.push(node);
        }
    }
    merged
}

pub async fn import_tunnel_profile_core(
    raw: String,
    state: &AppState,
    runtime: &TunnelRuntime,
) -> Result<ImportedTunnelProfileDto, String> {
    hydrate_profile_if_needed(state, runtime).await;

    let mut parsed = if is_remote_subscription_input(&raw) {
        fetch_subscription_profile(&raw).await
    } else {
        parse_profile(&raw)
    }
    .map_err(|err| match err {
        TunnelParseError::ProprietaryEncryptedHapp => {
            "PROPRIETARY_HAPP: Зашифрованные ссылки happ://crypt* не могут быть импортированы офлайн.".to_string()
        }
        other => other.to_string(),
    })?;

    if let Some(ref raw_pro) = parsed.pro_token {
        ingest_pro_token_into_state(state, raw_pro, "key_v2").await;
    }

    if let Some(ref sub_url) = parsed.sub_url {
        match fetch_subscription_profile(sub_url).await {
            Ok(sub_prof) => {
                if let Some(ref tok) = sub_prof.pro_token {
                    ingest_pro_token_into_state(state, tok, "key_v2").await;
                }
                if !sub_prof.nodes.is_empty() {
                    parsed.nodes = merge_subscription_nodes(parsed.nodes, sub_prof.nodes);
                }
                if parsed.profile_name.is_none() {
                    parsed.profile_name = sub_prof.profile_name;
                }
                if parsed.source_url.is_none() {
                    parsed.source_url = sub_prof.source_url.or_else(|| Some(sub_url.clone()));
                }
            }
            Err(TunnelParseError::UnsafeSubscriptionUrl(msg)) => {
                return Err(TunnelParseError::UnsafeSubscriptionUrl(msg).to_string());
            }
            Err(err) => {
                if parsed.source_url.is_none() {
                    parsed.source_url = Some(sub_url.clone());
                }
                crate::diagnostics::record(
                    "tunnel:sub_fetch",
                    &format!("zastava sub_url fallback to inline nodes: {err}"),
                );
            }
        }
    }

    if parsed.nodes.is_empty() {
        return Err("Профиль не содержит поддерживаемых узлов.".to_string());
    }

    let persisted_source_url = parsed
        .source_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let id = format!("tun-{}", uuid::Uuid::new_v4().simple());
    let name = parsed
        .profile_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| {
            parsed
                .nodes
                .first()
                .map(|n| n.name.trim())
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
        })
        .unwrap_or_else(|| "Профиль маршрута".to_string());

    let source_kind = detect_source_kind(&raw, &parsed);
    let node_count = parsed.nodes.len();
    let has_outline_prefix = parsed.nodes.iter().any(|n| n.outline_prefix.is_some());
    let protocols_summary = build_protocols_summary(&parsed.nodes);
    let kind = infer_profile_kind(persisted_source_url.as_deref(), node_count);
    let updated_at = now_unix_secs();

    let incoming = TunnelProfile {
        id,
        name: name.clone(),
        kind,
        nodes: parsed.nodes,
        source_url: persisted_source_url,
        updated_at,
    };

    let current_id = state.get_data().await.v50.tunnel_profile_id;
    let mut lib = runtime.effective_library(current_id.as_deref()).await;
    let active_id = lib.upsert_profile(incoming);

    if let Some(dir) = runtime.runtime_dir_path() {
        let lib_to_save = lib.clone();
        let active_to_save = lib.active_profile().map(|p| p.to_persisted_active());
        tokio::task::spawn_blocking(move || {
            save_profiles_library(&dir, &lib_to_save)?;
            if let Some(active) = active_to_save {
                save_active_profile(&dir, &active)?;
            }
            Ok::<(), crate::tunnel::TunnelError>(())
        })
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    }

    runtime.hydration_attempted.store(true, Ordering::SeqCst);
    runtime.sync_runtime_library(&lib).await;

    let merged = merge_library_nodes(&lib.profiles);
    let valid_names: HashSet<String> = merged.iter().map(|m| m.unique_name.clone()).collect();
    let first_imported_node = merged
        .iter()
        .find(|m| m.profile_id == active_id)
        .map(|m| m.unique_name.clone());

    {
        let mut pings = runtime.node_pings.write().await;
        pings.retain(|k, _| valid_names.contains(k));
        for item in merged.iter().filter(|m| m.profile_id == active_id) {
            pings.remove(&item.unique_name);
        }
    }

    {
        let mut w = state.write().await;
        w.v50.tunnel_profile_id = Some(active_id.clone());
        w.v50.selected_tunnel_node = first_imported_node;
        w.v50
            .provider_tunnel_nodes
            .retain(|_, node_name| valid_names.contains(node_name));
    }
    state.save_async().await.map_err(|e| e.to_string())?;
    crate::diagnostics::record(
        "tunnel:import",
        &format!("profile_id={active_id} nodes={node_count} kind={source_kind}"),
    );

    Ok(ImportedTunnelProfileDto {
        id: active_id,
        name,
        source_kind,
        node_count,
        has_outline_prefix,
        protocols_summary,
        error_code: None,
    })
}

pub async fn build_tunnel_config(
    state: &AppState,
    guard: Option<&NetworkGuard>,
    runtime: &TunnelRuntime,
) -> TunnelConfig {
    let data = state.get_data().await;
    let lib = runtime
        .effective_library(data.v50.tunnel_profile_id.as_deref())
        .await;
    let profile_name = lib.active_profile().map(|p| p.name.clone());
    let nodes: Vec<ParsedProxyNode> = merge_library_nodes(&lib.profiles)
        .into_iter()
        .map(|m| m.node)
        .collect();
    let pro_access = resolve_pro_access_from_state(&data.v43.pro_entitlement, now_unix_secs());
    let (mixed_port, controller_port, dns_port) = runtime.session_ports();
    let tun_enabled = data.v50.transport_mode == CoreTunnelTransportMode::Auto
        && data.v50.tunnel_mode == CoreTunnelMode::FullVpnExceptRu
        && runtime.backend().capabilities().supports_tun
        && !runtime.is_tun_uac_declined();
    let mut disabled_providers: Vec<String> = data.disabled_providers.iter().cloned().collect();
    disabled_providers.sort();
    let effective_pinned_ip = data
        .pinned_ip
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            data.pinned_ips
                .get("anthropic")
                .cloned()
                .filter(|s| !s.trim().is_empty())
        });
    let cfg = TunnelConfig {
        profile_id: data.v50.tunnel_profile_id.clone(),
        profile_name,
        nodes,
        mode: data.v50.tunnel_mode,
        transport: data.v50.transport_mode,
        failover_policy: data.v50.failover_policy,
        custom_ai_domains: data.custom_ai_domains.clone(),
        creator_preset_enabled: data.v43.creator_preset_enabled,
        proxy_github_oauth: data.proxy_github_oauth,
        proxy_x_oauth: data.proxy_x_oauth,
        proxy_perplexity: data.v4.proxy_perplexity,
        mixed_port,
        controller_port,
        dns_port: Some(dns_port),
        primary_interface: crate::tunnel::network_refresh::detect_primary_physical_interface(),
        controller_secret: runtime.controller_secret.clone(),
        tun_enabled,
        is_pro_allowed: pro_access.is_pro_allowed(),
        strict_pinning_enabled: data.strict_pinning_enabled,
        pinned_ip: effective_pinned_ip,
        fail_closed_guard: fail_closed_snapshot_from(&data, guard),
        selected_node: data.v50.selected_tunnel_node.clone(),
        provider_nodes: data.v50.provider_tunnel_nodes.clone(),
        provider_routes: data
            .provider_routes
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        disabled_providers,
        claude_silence_enabled: data.v4.claude_telemetry.profile.is_active(),
        bypass_ips: collect_route_bypass_ips(&data.routes),
        routing_rules: data.v50.routing_rules,
        geo_dir: runtime.runtime_dir_path(),
    };
    crate::tunnel::network_refresh::record_last_tunnel_config(&cfg);
    cfg
}
