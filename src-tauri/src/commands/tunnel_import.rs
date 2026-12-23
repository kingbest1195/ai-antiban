//! Profile import, `zastava://` `sub_url` fetch, `pro_token` ingestion, and restart hydration.

use std::collections::{BTreeSet, HashSet};
use std::sync::atomic::Ordering;

use serde::{Deserialize, Serialize};

use super::tunnel::{ActiveTunnelProfile, TunnelRuntime, global_tunnel_runtime_for};
use crate::licensing::ingest_pro_token_into_state;
use crate::state::AppState;
use crate::tunnel::{
    ParsedProxyNode, ParsedUpstreamProfile, PersistedTunnelProfile, ProxyProtocol,
    TunnelParseError, fetch_subscription_profile, load_active_profile, parse_profile,
    save_active_profile,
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

/// Hydrates `runtime.active_profile` from `<runtime_dir>/active_profile.json` once if
/// `active_profile` is empty and `V50State.tunnel_profile_id` is set.
pub async fn hydrate_profile_if_needed(state: &AppState, runtime: &TunnelRuntime) {
    if runtime.active_profile.read().await.is_some() {
        return;
    }
    let Some(dir) = runtime.runtime_dir_path() else {
        return;
    };
    if runtime.mark_hydration_attempted() {
        return;
    }
    let expected_id = state.get_data().await.v50.tunnel_profile_id;
    let Some(profile_id) = expected_id else {
        return;
    };
    let loaded =
        tokio::task::spawn_blocking(move || load_active_profile(&dir, Some(&profile_id))).await;
    if let Ok(Ok(Some(persisted))) = loaded {
        let mut guard = runtime.active_profile.write().await;
        if guard.is_none() {
            *guard = Some(ActiveTunnelProfile {
                id: persisted.id,
                name: persisted.name,
                nodes: persisted.nodes,
            });
        }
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

fn format_protocol_label(proto: ProxyProtocol) -> &'static str {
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
    for node in sub_nodes.into_iter().chain(base_nodes.into_iter()) {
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
            }
            Err(TunnelParseError::UnsafeSubscriptionUrl(msg)) => {
                return Err(TunnelParseError::UnsafeSubscriptionUrl(msg).to_string());
            }
            Err(err) => {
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

    if let Some(dir) = runtime.runtime_dir_path() {
        let persisted = PersistedTunnelProfile {
            id: id.clone(),
            name: name.clone(),
            nodes: parsed.nodes.clone(),
        };
        tokio::task::spawn_blocking(move || save_active_profile(&dir, &persisted))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
    }

    runtime.hydration_attempted.store(true, Ordering::SeqCst);
    *runtime.active_profile.write().await = Some(ActiveTunnelProfile {
        id: id.clone(),
        name: name.clone(),
        nodes: parsed.nodes,
    });
    state.write().await.v50.tunnel_profile_id = Some(id.clone());
    state.save_async().await.map_err(|e| e.to_string())?;

    Ok(ImportedTunnelProfileDto {
        id,
        name,
        source_kind,
        node_count,
        has_outline_prefix,
        protocols_summary,
        error_code: None,
    })
}
