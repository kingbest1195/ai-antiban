//! Deterministic, YAML-injection-proof `mihomo` configuration compiler (`Layer 2`).
//!
//! All configuration documents are constructed strictly as structured `serde_json::Value` trees
//! and emitted as canonical JSON (valid YAML 1.2 for `mihomo`), eliminating string-interpolation
//! YAML injection vectors in proxy names, paths, SNIs, or custom domains.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use serde_json::{Map, Value, json};

use super::compile_mihomo_proxies::node_to_mihomo_proxy;
use super::compile_mihomo_rules::{
    build_dns_block_for_os, build_rules_for_os, build_tun_block_for_os,
};
use super::geo_assets::inspect_geo_dir;
use super::parser::ParsedProxyNode;
use crate::routing::DIRECT_ROUTE_ID;
use crate::state::{AppStateData, CoreTunnelMode, FailoverPolicy, TunnelRoutingConfig};

/// Inputs for compiling a `mihomo` runtime configuration.
#[derive(Debug, Clone)]
pub struct MihomoCompileOptions {
    pub mixed_port: u16,
    pub controller_port: u16,
    pub dns_port: Option<u16>,
    pub primary_interface: Option<String>,
    pub controller_secret: String,
    pub mode: CoreTunnelMode,
    pub tun_enabled: bool,
    pub tun_stack: String,
    pub failover_policy: FailoverPolicy,
    /// Maps index in `nodes` -> loopback address from `OutlinePrefixForwarder`.
    pub outline_loopbacks: BTreeMap<usize, SocketAddr>,
    /// Resolved upstream IPs for Outline forwarders, bypassed in TUN mode before `MATCH`.
    pub outline_upstream_ips: Vec<IpAddr>,
    pub custom_ai_domains: Vec<String>,
    pub creator_preset_enabled: bool,
    pub proxy_github_oauth: bool,
    pub proxy_x_oauth: bool,
    pub proxy_perplexity: bool,
    pub provider_routes: HashMap<String, String>,
    pub disabled_providers: HashSet<String>,
    pub selected_node: Option<String>,
    pub provider_nodes: BTreeMap<String, String>,
    pub claude_silence_enabled: bool,
    pub bypass_ips: Vec<String>,
    pub routing_rules: TunnelRoutingConfig,
    pub geo_dir: Option<PathBuf>,
}

/// Alias matching `spec-v5.0.0.md` naming for compiler inputs.
pub type CompileInputs = MihomoCompileOptions;

impl Default for MihomoCompileOptions {
    fn default() -> Self {
        Self {
            mixed_port: 18080,
            controller_port: 19090,
            dns_port: None,
            primary_interface: None,
            controller_secret: String::new(),
            mode: CoreTunnelMode::SmartAiTunnel,
            tun_enabled: false,
            tun_stack: "system".to_string(),
            failover_policy: FailoverPolicy::Manual,
            outline_loopbacks: BTreeMap::new(),
            outline_upstream_ips: Vec::new(),
            custom_ai_domains: Vec::new(),
            creator_preset_enabled: false,
            proxy_github_oauth: false,
            proxy_x_oauth: false,
            proxy_perplexity: false,
            provider_routes: HashMap::new(),
            disabled_providers: HashSet::new(),
            selected_node: None,
            provider_nodes: BTreeMap::new(),
            claude_silence_enabled: true,
            bypass_ips: Vec::new(),
            routing_rules: TunnelRoutingConfig::default(),
            geo_dir: None,
        }
    }
}

impl MihomoCompileOptions {
    /// Populates routing toggles, custom domains, provider routes, and mode from `AppStateData`.
    pub fn apply_app_state(&mut self, data: &AppStateData) {
        self.mode = data.v50.tunnel_mode;
        self.failover_policy = data.v50.failover_policy;
        self.custom_ai_domains = data.custom_ai_domains.clone();
        self.creator_preset_enabled = data.v43.creator_preset_enabled;
        self.proxy_github_oauth = data.proxy_github_oauth;
        self.proxy_x_oauth = data.proxy_x_oauth;
        self.proxy_perplexity = data.v4.proxy_perplexity;
        self.provider_routes = data.provider_routes.clone();
        self.disabled_providers = data.disabled_providers.clone();
        self.selected_node = data.v50.selected_tunnel_node.clone();
        self.provider_nodes = data.v50.provider_tunnel_nodes.clone();
        self.claude_silence_enabled = data.v4.claude_telemetry.profile.is_active();
        self.bypass_ips = super::compile_mihomo_rules::collect_route_bypass_ips(&data.routes);
        self.routing_rules = data.v50.routing_rules.clone();
    }
}

/// Output of `compile_mihomo`: structured JSON tree + canonical YAML 1.2 string.
#[derive(Debug, Clone)]
pub struct CompiledMihomoConfig {
    pub value: Value,
    pub yaml: String,
    pub proxy_names: Vec<String>,
}

/// Selects `find-process-mode` per OS/mode: macOS NE `FullVpnExceptRu` without TUN proxies
/// via loopback `mixed-port` (`"off"` avoids unnecessary process lookup overhead), while
/// `SmartAiTunnel` and Windows keep `"strict"`.
pub(crate) fn find_process_mode_for_os(
    is_macos: bool,
    mode: CoreTunnelMode,
    tun_enabled: bool,
) -> &'static str {
    if is_macos && mode == CoreTunnelMode::FullVpnExceptRu && !tun_enabled {
        "off"
    } else {
        "strict"
    }
}

/// Returns `true` when Windows Wintun must claim IPv6 routes (`::/0`) and immediately
/// reject non-local IPv6 traffic so IPv6 never leaks over the physical adapter.
/// macOS NE (`tun_enabled = false`) and `SmartAiTunnel` keep root `ipv6: false`.
pub(crate) fn should_capture_and_reject_ipv6_tun(
    mode: CoreTunnelMode,
    tun_enabled: bool,
    is_windows: bool,
) -> bool {
    is_windows && mode == CoreTunnelMode::FullVpnExceptRu && tun_enabled
}

/// Compiles normalized upstream nodes and tunnel policy into a deterministic, injection-proof
/// `mihomo` configuration for the host OS.
pub fn compile_mihomo(
    nodes: &[ParsedProxyNode],
    opts: &MihomoCompileOptions,
) -> CompiledMihomoConfig {
    compile_mihomo_for_os(
        nodes,
        opts,
        cfg!(target_os = "macos"),
        cfg!(target_os = "windows"),
    )
}

/// Parameterized compiler entry point allowing cross-platform unit tests to verify both
/// macOS and Windows output identically to production builds.
pub(crate) fn compile_mihomo_for_os(
    nodes: &[ParsedProxyNode],
    opts: &MihomoCompileOptions,
    is_macos: bool,
    is_windows: bool,
) -> CompiledMihomoConfig {
    let mut used_names = HashSet::new();
    let mut proxy_names = Vec::with_capacity(nodes.len());
    let mut compiled_nodes: Vec<(String, Option<&str>)> = Vec::with_capacity(nodes.len());
    let mut proxies = Vec::with_capacity(nodes.len());

    for (idx, node) in nodes.iter().enumerate() {
        let unique_name = deduplicate_name(&node.name, &mut used_names);
        if let Some(proxy_obj) = node_to_mihomo_proxy(
            node,
            &unique_name,
            opts.outline_loopbacks.get(&idx).copied(),
        ) {
            proxy_names.push(unique_name.clone());
            compiled_nodes.push((
                unique_name,
                node.zastava_route.as_ref().map(|r| r.id.as_str()),
            ));
            proxies.push(proxy_obj);
        }
    }

    let geo_avail = inspect_geo_dir(opts.geo_dir.as_deref());
    let proxy_groups = build_proxy_groups(&proxy_names, &compiled_nodes, opts);
    let rules = build_rules_for_os(nodes, opts, geo_avail, is_windows);
    let dns = build_dns_block_for_os(nodes, opts, is_macos, is_windows);
    let tun = build_tun_block_for_os(nodes, opts, is_windows);

    let mut root = Map::new();
    root.insert("mixed-port".to_string(), json!(opts.mixed_port));
    if opts.mode == CoreTunnelMode::FullVpnExceptRu
        && let Some(iface) = opts
            .primary_interface
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        root.insert("interface-name".to_string(), json!(iface));
    }
    root.insert("allow-lan".to_string(), json!(false));
    root.insert(
        "ipv6".to_string(),
        json!(should_capture_and_reject_ipv6_tun(
            opts.mode,
            opts.tun_enabled,
            is_windows
        )),
    );
    root.insert("mode".to_string(), json!("rule"));
    root.insert("log-level".to_string(), json!("warning"));
    root.insert("tcp-concurrent".to_string(), json!(true));
    root.insert("keep-alive-interval".to_string(), json!(15));
    root.insert("unified-delay".to_string(), json!(true));
    root.insert(
        "find-process-mode".to_string(),
        json!(find_process_mode_for_os(
            is_macos,
            opts.mode,
            opts.tun_enabled
        )),
    );
    root.insert(
        "profile".to_string(),
        json!({
            "store-selected": false,
            "store-fake-ip": false
        }),
    );
    root.insert(
        "sniffer".to_string(),
        json!({
            "enable": true,
            "force-dns-mapping": true,
            "parse-pure-ip": true,
            "override-destination": false,
            "sniff": {
                "TLS": { "ports": [443, 8443] },
                "HTTP": { "ports": [80, "8080-8880"], "override-destination": false },
                "QUIC": { "ports": [443, 8443] }
            },
            "skip-domain": ["+.push.apple.com", "Mijia Cloud"]
        }),
    );
    if geo_avail.geosite_available || geo_avail.geoip_available {
        root.insert("geodata-mode".to_string(), json!(true));
        root.insert("geodata-loader".to_string(), json!("memconservative"));
    }
    root.insert(
        "external-controller".to_string(),
        json!(format!("127.0.0.1:{}", opts.controller_port)),
    );
    if !opts.controller_secret.is_empty() {
        root.insert("secret".to_string(), json!(opts.controller_secret));
    }
    root.insert("dns".to_string(), dns);
    root.insert("tun".to_string(), tun);
    root.insert("proxies".to_string(), Value::Array(proxies));
    root.insert("proxy-groups".to_string(), Value::Array(proxy_groups));
    root.insert("rules".to_string(), Value::Array(rules));

    let value = Value::Object(root);
    let yaml = serde_json::to_string_pretty(&value).unwrap_or_else(|_| "{}".to_string());
    CompiledMihomoConfig {
        value,
        yaml,
        proxy_names,
    }
}

fn deduplicate_name(base: &str, used: &mut HashSet<String>) -> String {
    let trimmed = if base.trim().is_empty() { "node" } else { base };
    if used.insert(trimmed.to_string()) {
        return trimmed.to_string();
    }
    let mut n = 2usize;
    loop {
        let candidate = format!("{trimmed} #{n}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
        n += 1;
    }
}

pub(crate) fn promote_selected_node(names: &mut Vec<String>, selected: Option<&str>) {
    let Some(sel) = selected.map(str::trim).filter(|s| !s.is_empty()) else {
        return;
    };
    if let Some(pos) = names.iter().position(|n| n == sel)
        && pos > 0
    {
        let chosen = names.remove(pos);
        names.insert(0, chosen);
    }
}

fn build_proxy_groups(
    proxy_names: &[String],
    compiled_nodes: &[(String, Option<&str>)],
    opts: &MihomoCompileOptions,
) -> Vec<Value> {
    let mut main_names = proxy_names.to_vec();
    promote_selected_node(&mut main_names, opts.selected_node.as_deref());

    let group_members: Vec<Value> = if main_names.is_empty() {
        vec![json!("DIRECT")]
    } else {
        main_names.iter().map(|n| json!(n)).collect()
    };

    let main_group = match opts.failover_policy {
        FailoverPolicy::AutoFallback => json!({
            "name": "ZASTAVA_PROXY",
            "type": "url-test",
            "proxies": group_members,
            "url": super::failover::DEFAULT_HEALTHCHECK_URL,
            "interval": super::failover::PRO_FAILOVER_INTERVAL_SECS,
            "tolerance": 150,
            "lazy": true,
            "max-failed-times": 3
        }),
        FailoverPolicy::Manual => json!({
            "name": "ZASTAVA_PROXY",
            "type": "select",
            "proxies": group_members
        }),
    };

    let disabled_norm: HashSet<String> = opts
        .disabled_providers
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();
    let routes_norm: HashMap<String, &str> = opts
        .provider_routes
        .iter()
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim()))
        .collect();
    let provider_nodes_norm: HashMap<String, &str> = opts
        .provider_nodes
        .iter()
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim()))
        .collect();

    let mut groups = vec![main_group];
    for (provider_key, zastava_group, legacy_group) in [
        ("anthropic", "ZASTAVA_ANTHROPIC", "ANTHROPIC"),
        ("openai", "ZASTAVA_OPENAI", "OPENAI"),
        ("gemini", "ZASTAVA_GEMINI", "GEMINI"),
        ("antigravity", "ZASTAVA_ANTIGRAVITY", "ANTIGRAVITY"),
    ] {
        let members = provider_group_members(
            provider_key,
            proxy_names,
            compiled_nodes,
            &disabled_norm,
            &routes_norm,
            &provider_nodes_norm,
        );
        groups.push(json!({
            "name": zastava_group,
            "type": "select",
            "proxies": members
        }));
        groups.push(json!({
            "name": legacy_group,
            "type": "select",
            "proxies": members
        }));
    }
    groups
}

fn provider_group_members(
    provider_key: &str,
    proxy_names: &[String],
    compiled_nodes: &[(String, Option<&str>)],
    disabled_norm: &HashSet<String>,
    routes_norm: &HashMap<String, &str>,
    provider_nodes_norm: &HashMap<String, &str>,
) -> Vec<Value> {
    let explicit_node = provider_nodes_norm
        .get(provider_key)
        .copied()
        .filter(|s| !s.is_empty())
        .and_then(|target| {
            proxy_names
                .iter()
                .find(|n| n.as_str() == target)
                .map(String::as_str)
        });

    let route_val = routes_norm.get(provider_key).copied().unwrap_or("");
    let is_direct = explicit_node.is_none()
        && (disabled_norm.contains(provider_key)
            || route_val == DIRECT_ROUTE_ID
            || route_val.eq_ignore_ascii_case("direct"));

    let matched_proxy = if is_direct {
        None
    } else {
        explicit_node.or_else(|| {
            (!route_val.is_empty())
                .then(|| {
                    compiled_nodes
                        .iter()
                        .find(|(name, route_id)| {
                            name == route_val || route_id.is_some_and(|rid| rid == route_val)
                        })
                        .map(|(name, _)| name.as_str())
                })
                .flatten()
        })
    };

    let mut ordered: Vec<String> = Vec::with_capacity(proxy_names.len() + 2);
    if is_direct {
        ordered.push("DIRECT".to_string());
    } else if let Some(first) = matched_proxy {
        ordered.push(first.to_string());
    }
    ordered.push("ZASTAVA_PROXY".to_string());
    for name in proxy_names {
        if !ordered.iter().any(|existing| existing == name) {
            ordered.push(name.clone());
        }
    }
    if !is_direct && !ordered.iter().any(|existing| existing == "DIRECT") {
        ordered.push("DIRECT".to_string());
    }
    ordered.into_iter().map(Value::String).collect()
}
