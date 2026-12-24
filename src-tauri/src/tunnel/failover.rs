//! `F3` Pro client auto-failover chain builder and human-readable channel status resolver.
//!
//! When `ProAccessStatus` is `ProActive` or `ProGrace` (`ProTokenV1`) and the profile contains
//! Reality TCP / TLS Fragment / XHTTP nodes, builds a `Reality TCP` -> `TLS Fragment` ->
//! `XHTTP :443` `fallback` chain while honoring `strict_pinning_enabled` and `pinned_ip`.
//! Free users retain full access to their own keys/profiles with manual node selection.

use std::collections::{BTreeMap, HashSet};

use serde_json::{Value, json};

use super::backend::{TunnelChannelStatus, TunnelConfig, TunnelError};
use super::compile_mihomo::{MihomoCompileOptions, compile_mihomo, promote_selected_node};
use super::outline_prefix::OutlinePrefixForwarder;
use super::parser::{ParsedProxyNode, ProxyProtocol, SecurityKind, TransportKind};
use crate::core::pro_token::{ProAccessStatus, ProPlan};
use crate::state::FailoverPolicy;

const DEFAULT_HEALTHCHECK_URL: &str = "https://www.gstatic.com/generate_204";
const PRO_FAILOVER_INTERVAL_SECS: u64 = 30;

/// Transport resilience tier used to order Pro auto-failover chains.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FailoverTier {
    RealityTcp = 0,
    TlsFragment = 1,
    Xhttp443 = 2,
    XhttpOther = 3,
    Other = 4,
}

impl FailoverTier {
    /// Returns true when the tier represents a backup resilience transport (`TLS Fragment` or `XHTTP`).
    pub fn is_backup_tier(self) -> bool {
        matches!(self, Self::TlsFragment | Self::Xhttp443 | Self::XhttpOther)
    }
}

/// Resolved `ZASTAVA_PROXY` failover plan produced by [`build_failover_chain`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailoverChainPlan {
    pub enabled: bool,
    pub group_type: &'static str,
    pub ordered_proxy_names: Vec<String>,
    pub strict_pinning_blocked: bool,
    pub pinned_exit_ip: Option<String>,
    pub test_url: String,
    pub interval_secs: u64,
}

/// Classifies a normalized node into its transport failover tier (`Reality TCP` -> `TLS Fragment` -> `XHTTP :443`).
pub fn classify_node_tier(node: &ParsedProxyNode) -> FailoverTier {
    if node.fragment.is_some() {
        return FailoverTier::TlsFragment;
    }
    if node.transport == TransportKind::Xhttp {
        return if node.port == 443 {
            FailoverTier::Xhttp443
        } else {
            FailoverTier::XhttpOther
        };
    }
    if node.protocol == ProxyProtocol::Vless
        && node.security == SecurityKind::Reality
        && node.transport == TransportKind::Tcp
    {
        return FailoverTier::RealityTcp;
    }
    FailoverTier::Other
}

/// Deduplicates node names deterministically matching `compile_mihomo`.
pub fn deduplicated_node_names(nodes: &[ParsedProxyNode]) -> Vec<String> {
    let mut used = HashSet::new();
    let mut out = Vec::with_capacity(nodes.len());
    for node in nodes {
        let base = if node.name.trim().is_empty() {
            "node"
        } else {
            node.name.as_str()
        };
        if used.insert(base.to_string()) {
            out.push(base.to_string());
            continue;
        }
        let mut n = 2usize;
        loop {
            let candidate = format!("{base} #{n}");
            if used.insert(candidate.clone()) {
                out.push(candidate);
                break;
            }
            n += 1;
        }
    }
    out
}

/// Builds a Pro auto-failover chain (or manual selection plan for Free / `FailoverPolicy::Manual`),
/// respecting `strict_pinning_enabled` and `pinned_ip`.
pub fn build_failover_chain(
    nodes: &[ParsedProxyNode],
    pro_access: ProAccessStatus,
    policy: FailoverPolicy,
    strict_pinning_enabled: bool,
    pinned_ip: Option<&str>,
) -> FailoverChainPlan {
    build_failover_chain_with_exits(
        nodes,
        &BTreeMap::new(),
        pro_access,
        policy,
        strict_pinning_enabled,
        pinned_ip,
    )
}

/// Builds a failover chain with an optional explicit `node_name -> exit_ip` map alongside
/// `node.zastava_route.exit_ip`.
pub fn build_failover_chain_with_exits(
    nodes: &[ParsedProxyNode],
    explicit_exit_ips: &BTreeMap<String, String>,
    pro_access: ProAccessStatus,
    policy: FailoverPolicy,
    strict_pinning_enabled: bool,
    pinned_ip: Option<&str>,
) -> FailoverChainPlan {
    let names = deduplicated_node_names(nodes);
    let pin_norm = pinned_ip
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let mut eligible: Vec<(usize, FailoverTier, String)> = Vec::with_capacity(nodes.len());
    for (idx, (node, unique_name)) in nodes.iter().zip(names).enumerate() {
        if strict_pinning_enabled && let Some(ref target_pin) = pin_norm {
            match node_declared_exit_ip(node, &unique_name, explicit_exit_ips) {
                Some(node_exit) if exit_ip_matches(&node_exit, target_pin) => {}
                _ => continue,
            }
        }
        eligible.push((idx, classify_node_tier(node), unique_name));
    }

    let strict_pinning_blocked =
        strict_pinning_enabled && pin_norm.is_some() && !nodes.is_empty() && eligible.is_empty();

    let pro_auto_allowed = pro_access.is_pro_allowed()
        && policy == FailoverPolicy::AutoFallback
        && !eligible.is_empty();

    if pro_auto_allowed {
        eligible.sort_by_key(|(idx, tier, _)| (*tier, *idx));
        let ordered_proxy_names = eligible.into_iter().map(|(_, _, name)| name).collect();
        FailoverChainPlan {
            enabled: true,
            group_type: "fallback",
            ordered_proxy_names,
            strict_pinning_blocked,
            pinned_exit_ip: pin_norm,
            test_url: DEFAULT_HEALTHCHECK_URL.to_string(),
            interval_secs: PRO_FAILOVER_INTERVAL_SECS,
        }
    } else {
        let ordered_proxy_names = eligible.into_iter().map(|(_, _, name)| name).collect();
        FailoverChainPlan {
            enabled: false,
            group_type: "select",
            ordered_proxy_names,
            strict_pinning_blocked,
            pinned_exit_ip: pin_norm,
            test_url: DEFAULT_HEALTHCHECK_URL.to_string(),
            interval_secs: PRO_FAILOVER_INTERVAL_SECS,
        }
    }
}

/// Emits the `ZASTAVA_PROXY` group object for `mihomo` configuration injection.
pub fn build_failover_proxy_group_json(plan: &FailoverChainPlan) -> Value {
    let members: Vec<Value> = if plan.ordered_proxy_names.is_empty() {
        vec![json!("DIRECT")]
    } else {
        plan.ordered_proxy_names.iter().map(|n| json!(n)).collect()
    };
    if plan.enabled {
        json!({
            "name": "ZASTAVA_PROXY",
            "type": plan.group_type,
            "proxies": members,
            "url": plan.test_url,
            "interval": plan.interval_secs,
        })
    } else {
        json!({
            "name": "ZASTAVA_PROXY",
            "type": "select",
            "proxies": members,
        })
    }
}

/// Builds a map from deduplicated proxy name -> [`FailoverTier`] for live poller lookups.
pub fn build_failover_tier_map(nodes: &[ParsedProxyNode]) -> BTreeMap<String, FailoverTier> {
    let names = deduplicated_node_names(nodes);
    nodes
        .iter()
        .zip(names)
        .map(|(node, unique_name)| (unique_name, classify_node_tier(node)))
        .collect()
}

/// Classifies the live [`TunnelChannelStatus`] from failover policy, primary node name,
/// active node reported by Clash REST API, and a backup-tier predicate.
pub fn classify_channel_status<F>(
    policy: FailoverPolicy,
    primary_name: Option<&str>,
    active_node: Option<&str>,
    is_backup_fn: F,
) -> TunnelChannelStatus
where
    F: FnOnce(&str) -> bool,
{
    if policy == FailoverPolicy::Manual {
        return TunnelChannelStatus::Manual;
    }
    let Some(active) = active_node.map(str::trim).filter(|s| !s.is_empty()) else {
        return TunnelChannelStatus::Primary;
    };
    if is_backup_fn(active) {
        return TunnelChannelStatus::BackupStable;
    }
    if let Some(primary) = primary_name.map(str::trim).filter(|s| !s.is_empty())
        && active != primary
    {
        return TunnelChannelStatus::BackupStable;
    }
    TunnelChannelStatus::Primary
}

/// Resolves the UI-facing non-jargon channel status from runtime state and active node tier.
pub fn resolve_channel_status(
    is_running: bool,
    policy: FailoverPolicy,
    pro_access: ProAccessStatus,
    active_node: Option<&str>,
    nodes: &[ParsedProxyNode],
) -> TunnelChannelStatus {
    if !is_running {
        return TunnelChannelStatus::Inactive;
    }
    let effective_policy = if pro_access.is_pro_allowed() {
        policy
    } else {
        FailoverPolicy::Manual
    };
    let names = deduplicated_node_names(nodes);
    classify_channel_status(effective_policy, None, active_node, |active| {
        nodes.iter().zip(names.iter()).any(|(node, unique_name)| {
            (unique_name == active || node.name == active)
                && classify_node_tier(node).is_backup_tier()
        })
    })
}

fn exit_ip_matches(lhs: &str, rhs: &str) -> bool {
    match (
        lhs.trim().parse::<std::net::IpAddr>(),
        rhs.trim().parse::<std::net::IpAddr>(),
    ) {
        (Ok(a), Ok(b)) => a == b,
        _ => lhs.trim().eq_ignore_ascii_case(rhs.trim()),
    }
}

pub(super) struct CompiledSidecarSetup {
    pub yaml: String,
    pub forwarders: Vec<OutlinePrefixForwarder>,
    pub channel: TunnelChannelStatus,
    pub active_node: Option<String>,
    pub available_nodes: Vec<String>,
    pub node_tiers: BTreeMap<String, FailoverTier>,
}

/// Compiles `mihomo` JSON/YAML, starts Outline loopback forwarders, and resolves initial failover state.
pub(super) async fn prepare_sidecar_setup(
    cfg: &TunnelConfig,
) -> Result<CompiledSidecarSetup, TunnelError> {
    prepare_sidecar_setup_with_tun(cfg, false).await
}

/// Compiles `mihomo` JSON/YAML with explicit `tun_enabled` control, starts Outline loopback
/// forwarders, and resolves initial failover state.
pub(super) async fn prepare_sidecar_setup_with_tun(
    cfg: &TunnelConfig,
    tun_enabled: bool,
) -> Result<CompiledSidecarSetup, TunnelError> {
    let mut forwarders = Vec::new();
    let mut outline_loopbacks = BTreeMap::new();
    let mut outline_upstream_ips = Vec::new();
    for (idx, node) in cfg.nodes.iter().enumerate() {
        if let Some(prefix) = &node.outline_prefix {
            let upstream = OutlinePrefixForwarder::resolve_upstream(&node.server, node.port)
                .await
                .map_err(TunnelError::InvalidConfig)?;
            if !outline_upstream_ips.contains(&upstream.ip()) {
                outline_upstream_ips.push(upstream.ip());
            }
            let fwd = OutlinePrefixForwarder::start(upstream, prefix.clone()).await?;
            outline_loopbacks.insert(idx, fwd.local_addr());
            forwarders.push(fwd);
        }
    }
    let pro_access = if cfg.is_pro_allowed {
        ProAccessStatus::ProActive {
            plan: ProPlan::Pro,
            expires_at: u64::MAX,
        }
    } else {
        ProAccessStatus::Free
    };
    let mut plan = build_failover_chain(
        &cfg.nodes,
        pro_access,
        cfg.failover_policy,
        cfg.strict_pinning_enabled,
        cfg.pinned_ip.as_deref(),
    );
    if plan.strict_pinning_blocked {
        return Err(TunnelError::FailClosedActive(
            "strict IP pinning excluded all available tunnel nodes".to_string(),
        ));
    }
    promote_selected_node(&mut plan.ordered_proxy_names, cfg.selected_node.as_deref());
    let effective_policy = if plan.enabled {
        cfg.failover_policy
    } else {
        FailoverPolicy::Manual
    };
    let mut compiled = compile_mihomo(
        &cfg.nodes,
        &MihomoCompileOptions {
            mixed_port: cfg.mixed_port,
            controller_port: cfg.controller_port,
            controller_secret: cfg.controller_secret.clone(),
            mode: cfg.mode,
            tun_enabled,
            tun_stack: "system".to_string(),
            failover_policy: effective_policy,
            outline_loopbacks,
            outline_upstream_ips,
            custom_ai_domains: cfg.custom_ai_domains.clone(),
            provider_routes: cfg
                .provider_routes
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            disabled_providers: cfg.disabled_providers.iter().cloned().collect(),
            selected_node: cfg.selected_node.clone(),
            provider_nodes: cfg.provider_nodes.clone(),
            claude_silence_enabled: cfg.claude_silence_enabled,
            bypass_ips: cfg.bypass_ips.clone(),
            ..MihomoCompileOptions::default()
        },
    );
    if let Some(groups) = compiled
        .value
        .get_mut("proxy-groups")
        .and_then(Value::as_array_mut)
        && !groups.is_empty()
    {
        groups[0] = build_failover_proxy_group_json(&plan);
        compiled.yaml = serde_json::to_string_pretty(&compiled.value)
            .map_err(|e| TunnelError::InvalidConfig(e.to_string()))?;
    }
    let active_node = plan.ordered_proxy_names.first().cloned();
    let channel = resolve_channel_status(
        true,
        cfg.failover_policy,
        pro_access,
        active_node.as_deref(),
        &cfg.nodes,
    );
    Ok(CompiledSidecarSetup {
        yaml: compiled.yaml,
        forwarders,
        channel,
        active_node,
        available_nodes: plan.ordered_proxy_names,
        node_tiers: build_failover_tier_map(&cfg.nodes),
    })
}

fn node_declared_exit_ip(
    node: &ParsedProxyNode,
    unique_name: &str,
    explicit_exit_ips: &BTreeMap<String, String>,
) -> Option<String> {
    if let Some(ip) = explicit_exit_ips
        .get(unique_name)
        .or_else(|| explicit_exit_ips.get(&node.name))
    {
        let trimmed = ip.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    if let Some(ip) = node
        .exit_ip
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(ip.to_string());
    }
    node.zastava_route
        .as_ref()
        .and_then(|r| r.exit_ip.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}
