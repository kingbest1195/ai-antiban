//! `F3` Pro client auto-failover chain builder and human-readable channel status resolver.
//!
//! When `ProAccessStatus` is `ProActive` or `ProGrace` (`ProTokenV1`) and the profile contains
//! Reality TCP / TLS Fragment / XHTTP nodes, builds a `Reality TCP` -> `TLS Fragment` ->
//! `XHTTP :443` `fallback` chain while honoring `strict_pinning_enabled` and `pinned_ip`.
//! Free users retain full access to their own keys/profiles with manual node selection.

use std::collections::{BTreeMap, HashSet};

use serde_json::{Value, json};

use super::backend::{TunnelChannelStatus, TunnelConfig};
use super::compile_mihomo::promote_selected_node;
use super::parser::{ParsedProxyNode, ProxyProtocol, SecurityKind, TransportKind};
pub(super) use super::sidecar_setup::{
    CompiledSidecarSetup, prepare_sidecar_setup, prepare_sidecar_setup_with_tun,
};
use crate::core::pro_token::ProAccessStatus;
use crate::state::FailoverPolicy;

pub const DEFAULT_HEALTHCHECK_URL: &str = "https://www.gstatic.com/generate_204";
pub const FALLBACK_HEALTHCHECK_URL: &str = "https://cp.cloudflare.com/generate_204";
pub const HEALTHCHECK_URLS: &[&str] = &[DEFAULT_HEALTHCHECK_URL, FALLBACK_HEALTHCHECK_URL];
pub const PRO_FAILOVER_INTERVAL_SECS: u64 = 60;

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
                Some(_) => continue,
                None if policy == FailoverPolicy::Manual => {}
                None => continue,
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

/// Builds the failover/select plan for a concrete [`TunnelConfig`]:
/// - Under `FailoverPolicy::Manual`: never excludes the user-selected `primary` node because
///   `exit_ip.is_none()`. When `strict_pinning_enabled && pinned_ip.is_some()`, `ZASTAVA_PROXY`
///   contains ONLY the single user-selected `primary` node (zero silent failover).
/// - Under `FailoverPolicy::AutoFallback`: allows the confirmed `selected_node` primary (unless
///   its declared `exit_ip` explicitly conflicts), while keeping backup/fallback candidates
///   strictly filtered by `pinned_ip`.
pub fn build_failover_chain_for_config(
    cfg: &TunnelConfig,
    explicit_exit_ips: &BTreeMap<String, String>,
    pro_access: ProAccessStatus,
) -> FailoverChainPlan {
    let mut plan = build_failover_chain_with_exits(
        &cfg.nodes,
        explicit_exit_ips,
        pro_access,
        cfg.failover_policy,
        cfg.strict_pinning_enabled,
        cfg.pinned_ip.as_deref(),
    );
    let names = deduplicated_node_names(&cfg.nodes);

    if cfg.failover_policy == FailoverPolicy::Manual {
        promote_selected_node(&mut plan.ordered_proxy_names, cfg.selected_node.as_deref());
        if cfg.strict_pinning_enabled
            && plan.pinned_exit_ip.is_some()
            && let Some(first) = plan.ordered_proxy_names.first().cloned()
        {
            plan.ordered_proxy_names = vec![first];
        }
        return plan;
    }

    if cfg.strict_pinning_enabled
        && let Some(ref target_pin) = plan.pinned_exit_ip
        && let Some(sel) = cfg
            .selected_node
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        && let Some(pos) = names.iter().position(|n| n == sel)
    {
        let primary = &cfg.nodes[pos];
        let primary_conflicts = node_declared_exit_ip(primary, sel, explicit_exit_ips)
            .is_some_and(|ip| !exit_ip_matches(&ip, target_pin));
        if !primary_conflicts && !plan.ordered_proxy_names.iter().any(|n| n == sel) {
            plan.ordered_proxy_names.insert(0, sel.to_string());
        }
        plan.strict_pinning_blocked = !cfg.nodes.is_empty() && plan.ordered_proxy_names.is_empty();
        plan.enabled = pro_access.is_pro_allowed() && !plan.ordered_proxy_names.is_empty();
        plan.group_type = if plan.enabled { "fallback" } else { "select" };
    } else if cfg.strict_pinning_enabled && plan.pinned_exit_ip.is_none() {
        restrict_unpinned_strict_primary(cfg, &names, explicit_exit_ips, pro_access, &mut plan);
    }

    promote_selected_node(&mut plan.ordered_proxy_names, cfg.selected_node.as_deref());
    plan
}

fn restrict_unpinned_strict_primary(
    cfg: &TunnelConfig,
    names: &[String],
    explicit_exit_ips: &BTreeMap<String, String>,
    pro_access: ProAccessStatus,
    plan: &mut FailoverChainPlan,
) {
    let primary_pos = cfg
        .selected_node
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|sel| names.iter().position(|n| n == sel))
        .or_else(|| (!names.is_empty()).then_some(0));
    let Some(pos) = primary_pos else {
        return;
    };
    let primary_name = &names[pos];
    let primary_exit = node_declared_exit_ip(&cfg.nodes[pos], primary_name, explicit_exit_ips);
    if let Some(ref pexit) = primary_exit {
        let mut filtered = vec![primary_name.clone()];
        for name in &plan.ordered_proxy_names {
            if name != primary_name
                && let Some(n_pos) = names.iter().position(|n| n == name)
                && node_declared_exit_ip(&cfg.nodes[n_pos], name, explicit_exit_ips)
                    .is_some_and(|ip| exit_ip_matches(&ip, pexit))
            {
                filtered.push(name.clone());
            }
        }
        plan.ordered_proxy_names = filtered;
        plan.enabled = pro_access.is_pro_allowed() && plan.ordered_proxy_names.len() > 1;
        plan.group_type = if plan.enabled { "fallback" } else { "select" };
    } else {
        // Without a pinned IP or declared exit IP on the primary node, forbid silent failover.
        plan.ordered_proxy_names = vec![primary_name.clone()];
        plan.enabled = false;
        plan.group_type = "select";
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
            "lazy": true,
            "max-failed-times": 3,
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
