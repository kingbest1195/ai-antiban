//! Sidecar YAML compilation, Outline prefix loopback setup, and initial failover planning.

use std::collections::BTreeMap;

use serde_json::Value;

use super::backend::{TunnelChannelStatus, TunnelConfig, TunnelError};
use super::compile_mihomo::{MihomoCompileOptions, compile_mihomo};
use super::failover::{
    FailoverTier, build_failover_chain_for_config, build_failover_proxy_group_json,
    build_failover_tier_map, resolve_channel_status,
};
use super::outline_prefix::OutlinePrefixForwarder;
use crate::core::pro_token::{ProAccessStatus, ProPlan};
use crate::state::FailoverPolicy;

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
    let plan = build_failover_chain_for_config(cfg, &BTreeMap::new(), pro_access);
    if plan.strict_pinning_blocked {
        return Err(TunnelError::FailClosedActive(
            "strict IP pinning excluded all available tunnel nodes".to_string(),
        ));
    }
    let effective_policy = if plan.enabled {
        cfg.failover_policy
    } else {
        FailoverPolicy::Manual
    };
    let mut bypass_ips = cfg.bypass_ips.clone();
    if tun_enabled {
        // Resolve domain-based proxy nodes before compiling TUN config so their /32 IPs are
        // added to `tun.route-exclude-address` and `IP-CIDR,...,DIRECT,no-resolve`.
        for ip in super::network_refresh::resolve_proxy_node_ips(cfg).await {
            let text = ip.to_string();
            if !bypass_ips.contains(&text) {
                bypass_ips.push(text);
            }
        }
    }
    let mut compiled = compile_mihomo(
        &cfg.nodes,
        &MihomoCompileOptions {
            mixed_port: cfg.mixed_port,
            controller_port: cfg.controller_port,
            dns_port: cfg.dns_port,
            primary_interface: cfg.primary_interface.clone(),
            controller_secret: cfg.controller_secret.clone(),
            mode: cfg.mode,
            tun_enabled,
            tun_stack: "system".to_string(),
            failover_policy: effective_policy,
            outline_loopbacks,
            outline_upstream_ips,
            custom_ai_domains: cfg.custom_ai_domains.clone(),
            creator_preset_enabled: cfg.creator_preset_enabled,
            proxy_github_oauth: cfg.proxy_github_oauth,
            proxy_x_oauth: cfg.proxy_x_oauth,
            proxy_perplexity: cfg.proxy_perplexity,
            provider_routes: cfg
                .provider_routes
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            disabled_providers: cfg.disabled_providers.iter().cloned().collect(),
            selected_node: cfg.selected_node.clone(),
            provider_nodes: cfg.provider_nodes.clone(),
            claude_silence_enabled: cfg.claude_silence_enabled,
            bypass_ips,
            routing_rules: cfg.routing_rules.clone(),
            geo_dir: cfg.geo_dir.clone(),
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

pub(super) async fn write_private_config(
    path: &std::path::Path,
    bytes: &[u8],
) -> Result<(), TunnelError> {
    let owned_path = path.to_path_buf();
    let owned_bytes = bytes.to_vec();
    tokio::task::spawn_blocking(move || {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&owned_path)?;
        f.write_all(&owned_bytes)?;
        f.sync_all()
    })
    .await
    .map_err(|e| TunnelError::Io(std::io::Error::other(e)))??;
    Ok(())
}
