//! Rule tables, DNS block, and TUN block builders for [`super::compile_mihomo::compile_mihomo`].

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::OnceLock;

use serde_json::{Value, json};

use super::compile_mihomo::MihomoCompileOptions;
use super::compile_mihomo_presets::{push_custom_rules, push_preset_rules};
use super::geo_assets::GeoAssetsAvailability;
use super::os_bypass_presets::{
    DEFAULT_NAMESERVERS, DIRECT_NAMESERVERS, OS_DIRECT_CIDRS, PRIMARY_NAMESERVERS,
    PROXY_SERVER_NAMESERVERS, SMART_DEFAULT_NAMESERVERS, bind_nameservers_to_interface,
    build_fake_ip_filter, build_nameserver_policy, node_supports_udp_443, push_os_bypass_rules,
    push_os_direct_cidr_rules,
};
use super::parser::ParsedProxyNode;
use crate::auditor::rules::{ProviderMatrix, with_runtime_provider_matrix};
use crate::core::net_safety::is_forbidden_ip;
use crate::state::CoreTunnelMode;

static BUNDLED_PROVIDER_MATRIX: OnceLock<Option<ProviderMatrix>> = OnceLock::new();

const LAN_DIRECT_DOMAIN_RULES: &[&str] = &["DOMAIN-SUFFIX,local,DIRECT", "DOMAIN,localhost,DIRECT"];

const AI_PROCESS_RULES: &[&str] = &[
    r"PROCESS-PATH-REGEX,(?i).*[/\\]WindowsApps[/\\].*Codex.*,ZASTAVA_OPENAI",
    "PROCESS-NAME,Codex.exe,ZASTAVA_OPENAI",
    "PROCESS-NAME,Codex,ZASTAVA_OPENAI",
    "PROCESS-NAME,codex,ZASTAVA_OPENAI",
    "PROCESS-NAME,codex.exe,ZASTAVA_OPENAI",
    r"PROCESS-PATH-REGEX,(?i).*[/\\]WindowsApps[/\\].*ChatGPT.*,ZASTAVA_OPENAI",
    "PROCESS-NAME,ChatGPT.exe,ZASTAVA_OPENAI",
    "PROCESS-NAME,ChatGPT,ZASTAVA_OPENAI",
    r"PROCESS-PATH-REGEX,(?i).*[/\\]WindowsApps[/\\].*Claude.*,ZASTAVA_ANTHROPIC",
    "PROCESS-NAME,Claude.exe,ZASTAVA_ANTHROPIC",
    "PROCESS-NAME,Claude,ZASTAVA_ANTHROPIC",
    "PROCESS-NAME,Claude Helper,ZASTAVA_ANTHROPIC",
    "PROCESS-NAME,claude,ZASTAVA_ANTHROPIC",
    "PROCESS-NAME,claude.exe,ZASTAVA_ANTHROPIC",
    "PROCESS-NAME,claude-code,ZASTAVA_ANTHROPIC",
    "PROCESS-NAME,claude-code.exe,ZASTAVA_ANTHROPIC",
    "PROCESS-NAME,Antigravity.exe,ZASTAVA_ANTIGRAVITY",
    "PROCESS-NAME,Antigravity,ZASTAVA_ANTIGRAVITY",
    r"PROCESS-NAME-REGEX,(?i)^language_server.*,ZASTAVA_ANTIGRAVITY",
    "PROCESS-NAME,Cursor.exe,ZASTAVA_PROXY",
    "PROCESS-NAME,Cursor,ZASTAVA_PROXY",
    "PROCESS-NAME,Cursor Helper,ZASTAVA_PROXY",
    "PROCESS-NAME,Windsurf.exe,ZASTAVA_PROXY",
    "PROCESS-NAME,Windsurf,ZASTAVA_PROXY",
    "PROCESS-NAME,Windsurf Helper,ZASTAVA_PROXY",
    r"PROCESS-PATH-REGEX,(?i).*[/\\]JetBrains[/\\].*,ZASTAVA_PROXY",
    r"PROCESS-NAME-REGEX,(?i)^(idea|pycharm|webstorm|goland|clion|rider|rustrover|phpstorm|rubymine|datagrip|fleet)(64)?(\.exe)?$,ZASTAVA_PROXY",
];

const CREATOR_PRESET_SUFFIXES: &[&str] = &[
    "midjourney.com",
    "higgsfield.ai",
    "suno.com",
    "suno.ai",
    "runwayml.com",
    "klingai.com",
];

const GITHUB_OAUTH_SUFFIXES: &[&str] = &["github.com", "api.github.com"];
const X_OAUTH_SUFFIXES: &[&str] = &["x.com", "twitter.com", "api.x.com", "api.twitter.com"];
const PERPLEXITY_SUFFIXES: &[&str] = &["perplexity.ai", "pplx.ai"];

const CLAUDE_TELEMETRY_REJECT_HOSTS: &[&str] = &[
    "ingest.sentry.io",
    "ingest.us.sentry.io",
    "ingest.de.sentry.io",
    "browser-intake-datadoghq.com",
    "http-intake.logs.datadoghq.com",
    "api.segment.io",
    "api.honeycomb.io",
];

const REGIONAL_GOOGLE_AI_REGEX_RULES: &[&str] = &[
    r"DOMAIN-REGEX,(?i)^[a-z0-9][a-z0-9-]*-aiplatform\.googleapis\.com$,ZASTAVA_GEMINI",
    r"DOMAIN-REGEX,(?i)^[a-z0-9-]*cloudcode-pa[a-z0-9.-]*\.googleapis\.com$,ZASTAVA_ANTIGRAVITY",
];

const ZASTAVA_PROBE_RULES: &[&str] = &[
    "DOMAIN,api.ipify.org,ZASTAVA_PROXY",
    "DOMAIN,ipwho.is,ZASTAVA_PROXY",
    "DOMAIN,ipinfo.io,ZASTAVA_PROXY",
    "DOMAIN,freeipapi.com,ZASTAVA_PROXY",
    "DOMAIN,cloudflare.com,ZASTAVA_PROXY",
    "DOMAIN,www.cloudflare.com,ZASTAVA_PROXY",
    "AND,((IP-CIDR,1.1.1.1/32,no-resolve),(DST-PORT,443)),ZASTAVA_PROXY",
];

/// Collects valid public IP literals from configured `data.routes` entries for TUN bypass.
pub(crate) fn collect_route_bypass_ips(routes: &[crate::routing::Route]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for route in routes {
        for entry in &route.entries {
            let host = entry
                .host
                .trim()
                .trim_start_matches('[')
                .trim_end_matches(']');
            if let Ok(ip) = host.parse::<IpAddr>()
                && !is_forbidden_ip(&ip)
                && seen.insert(ip)
            {
                out.push(ip.to_string());
            }
        }
    }
    out
}

pub(super) fn build_tun_block(opts: &MihomoCompileOptions) -> Value {
    let stack = if opts.tun_stack.trim().is_empty() {
        "system"
    } else {
        opts.tun_stack.trim()
    };
    if opts.tun_enabled {
        json!({
            "enable": true,
            "stack": stack,
            "mtu": 1400,
            "endpoint-independent-nat": true,
            "auto-route": true,
            "auto-detect-interface": true,
            "strict-route": true,
            "dns-hijack": ["any:53", "tcp://any:53"],
            "route-exclude-address": OS_DIRECT_CIDRS
        })
    } else {
        json!({
            "enable": false,
            "stack": stack,
            "mtu": 1400,
            "endpoint-independent-nat": true,
            "auto-route": false,
            "auto-detect-interface": false,
            "strict-route": false,
            "dns-hijack": ["any:53", "tcp://any:53"]
        })
    }
}

pub(super) fn collect_proxy_server_domains(nodes: &[ParsedProxyNode]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for node in nodes {
        let host = node
            .server
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']');
        if host.parse::<IpAddr>().is_ok() {
            continue;
        }
        if let Some(dom) = sanitize_rule_domain(host)
            && dom != "localhost"
            && seen.insert(dom.clone())
        {
            out.push(dom);
        }
    }
    out
}

pub(super) fn build_dns_block(nodes: &[ParsedProxyNode], opts: &MihomoCompileOptions) -> Value {
    let mut dns = serde_json::Map::new();
    dns.insert("enable".to_string(), json!(true));
    if let Some(port) = opts.dns_port.filter(|&p| p > 0) {
        dns.insert("listen".to_string(), json!(format!("127.0.0.1:{port}")));
    }
    dns.insert("ipv6".to_string(), json!(false));
    dns.insert("enhanced-mode".to_string(), json!("fake-ip"));
    dns.insert("fake-ip-range".to_string(), json!("198.18.0.1/16"));
    dns.insert("respect-rules".to_string(), json!(true));
    let bind_iface = if cfg!(target_os = "macos") && opts.mode == CoreTunnelMode::FullVpnExceptRu {
        opts.primary_interface
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    } else {
        None
    };
    dns.insert(
        "default-nameserver".to_string(),
        json!(bind_nameservers_to_interface(
            DEFAULT_NAMESERVERS,
            bind_iface
        )),
    );
    dns.insert(
        "proxy-server-nameserver".to_string(),
        json!(bind_nameservers_to_interface(
            PROXY_SERVER_NAMESERVERS,
            bind_iface
        )),
    );
    dns.insert(
        "direct-nameserver".to_string(),
        json!(bind_nameservers_to_interface(
            DIRECT_NAMESERVERS,
            bind_iface
        )),
    );
    let (default_ns, ai_dns_domains) = match opts.mode {
        CoreTunnelMode::FullVpnExceptRu => (PRIMARY_NAMESERVERS, Vec::new()),
        CoreTunnelMode::SmartAiTunnel => (SMART_DEFAULT_NAMESERVERS, collect_ai_dns_domains(opts)),
    };
    dns.insert("nameserver".to_string(), json!(default_ns));
    let node_domains = collect_proxy_server_domains(nodes);
    dns.insert(
        "fake-ip-filter".to_string(),
        json!(build_fake_ip_filter(&node_domains)),
    );
    dns.insert(
        "nameserver-policy".to_string(),
        build_nameserver_policy(&ai_dns_domains),
    );
    Value::Object(dns)
}

pub(super) fn build_rules(
    nodes: &[ParsedProxyNode],
    opts: &MihomoCompileOptions,
    geo: GeoAssetsAvailability,
) -> Vec<Value> {
    let mut rules: Vec<String> = Vec::new();
    // 1. Unified OS direct CIDRs + proxy node servers + bypass IPs -> DIRECT (always enforced).
    push_os_direct_cidr_rules(&mut rules);
    let mut seen_bypass_ips = HashSet::new();
    let mut seen_bypass_domains = HashSet::new();
    for ip in opts.outline_upstream_ips.iter().copied() {
        if !ip.is_loopback() && !ip.is_unspecified() && seen_bypass_ips.insert(ip) {
            rules.push(super::outline_prefix::direct_bypass_rule(ip));
        }
    }
    for node in nodes {
        let host = node
            .server
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']');
        if let Ok(ip) = host.parse::<IpAddr>() {
            if !ip.is_loopback() && !ip.is_unspecified() && seen_bypass_ips.insert(ip) {
                rules.push(super::outline_prefix::direct_bypass_rule(ip));
            }
        } else if let Some(dom) = sanitize_rule_domain(host)
            && dom != "localhost"
            && seen_bypass_domains.insert(dom.clone())
        {
            rules.push(format!("DOMAIN,{dom},DIRECT"));
        }
    }
    for raw_ip in &opts.bypass_ips {
        let trimmed = raw_ip.trim().trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = trimmed.parse::<IpAddr>()
            && !is_forbidden_ip(&ip)
            && seen_bypass_ips.insert(ip)
        {
            rules.push(super::outline_prefix::direct_bypass_rule(ip));
        }
    }
    for r in LAN_DIRECT_DOMAIN_RULES {
        rules.push((*r).to_string());
    }
    push_os_bypass_rules(&mut rules);

    // 2. AI Telemetry -> REJECT (always on when silence enabled).
    if opts.claude_silence_enabled {
        for host in CLAUDE_TELEMETRY_REJECT_HOSTS {
            rules.push(format!("DOMAIN-SUFFIX,{host},REJECT"));
        }
    }

    // 3. Mandatory ProviderMatrix (Claude / OpenAI / Gemini / Antigravity) + AI processes/toggles.
    push_provider_matrix_domain_rules(&mut rules, opts.claude_silence_enabled);
    for r in REGIONAL_GOOGLE_AI_REGEX_RULES {
        rules.push((*r).to_string());
    }
    for r in AI_PROCESS_RULES {
        rules.push((*r).to_string());
    }
    if opts.creator_preset_enabled {
        for suffix in CREATOR_PRESET_SUFFIXES {
            rules.push(format!("DOMAIN-SUFFIX,{suffix},ZASTAVA_PROXY"));
        }
    }
    if opts.proxy_github_oauth {
        for suffix in GITHUB_OAUTH_SUFFIXES {
            rules.push(format!("DOMAIN-SUFFIX,{suffix},ZASTAVA_PROXY"));
        }
    }
    if opts.proxy_x_oauth {
        for suffix in X_OAUTH_SUFFIXES {
            rules.push(format!("DOMAIN-SUFFIX,{suffix},ZASTAVA_PROXY"));
        }
    }
    if opts.proxy_perplexity {
        for suffix in PERPLEXITY_SUFFIXES {
            rules.push(format!("DOMAIN-SUFFIX,{suffix},ZASTAVA_PROXY"));
        }
    }
    for raw in &opts.custom_ai_domains {
        if let Some(dom) = sanitize_rule_domain(raw) {
            rules.push(format!("DOMAIN-SUFFIX,{dom},ZASTAVA_PROXY"));
        }
    }

    // 4. Validated enabled user custom rules (GeoSite/GeoIP emitted ONLY if DBs are installed).
    push_custom_rules(&mut rules, &opts.routing_rules.custom_rules, geo);

    // 5. Curated offline presets (plus GeoSite/GeoIP enhancement when DBs are installed).
    push_preset_rules(&mut rules, &opts.routing_rules.presets, geo);

    // 5.5. Zastava IP/geo self-check probes -> ZASTAVA_PROXY (before MATCH in both modes).
    // Note: 1.1.1.1 is matched ONLY on port 443 for /cdn-cgi/trace; UDP/53 DNS stays untouched.
    for r in ZASTAVA_PROBE_RULES {
        rules.push((*r).to_string());
    }

    // 6. Final catch-all. QUIC fast-reject ONLY in FullVpnExceptRu, AFTER all DIRECT rules.
    if opts.mode == CoreTunnelMode::FullVpnExceptRu
        && !nodes.is_empty()
        && nodes.iter().all(|n| !node_supports_udp_443(n))
    {
        rules.push("AND,((NETWORK,UDP),(DST-PORT,443)),REJECT".to_string());
    }
    let match_rule = match opts.mode {
        CoreTunnelMode::SmartAiTunnel => "MATCH,DIRECT",
        CoreTunnelMode::FullVpnExceptRu => "MATCH,ZASTAVA_PROXY",
    };
    rules.push(match_rule.to_string());
    rules.into_iter().map(Value::String).collect()
}

fn sanitize_rule_domain(raw: &str) -> Option<String> {
    let dom = raw.trim().trim_start_matches('.').to_ascii_lowercase();
    if !dom.is_empty()
        && dom.len() <= 253
        && dom
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        Some(dom)
    } else {
        None
    }
}

fn collect_matrix_domains(
    matrix: &ProviderMatrix,
    claude_silence_enabled: bool,
) -> Vec<(String, &'static str)> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    if claude_silence_enabled {
        for host in CLAUDE_TELEMETRY_REJECT_HOSTS {
            seen.insert((*host).to_string());
        }
    }
    for (provider_id, group_name) in [
        ("anthropic", "ZASTAVA_ANTHROPIC"),
        ("openai", "ZASTAVA_OPENAI"),
        ("gemini", "ZASTAVA_GEMINI"),
        ("antigravity", "ZASTAVA_ANTIGRAVITY"),
    ] {
        let Some(provider) = matrix.get_provider_rules(provider_id) else {
            continue;
        };
        for raw in &provider.domains {
            if let Some(dom) = sanitize_rule_domain(raw)
                && seen.insert(dom.clone())
            {
                out.push((dom, group_name));
            }
        }
    }
    for raw in &matrix.payment_kyc_domains {
        if let Some(dom) = sanitize_rule_domain(raw)
            && seen.insert(dom.clone())
        {
            out.push((dom, "ZASTAVA_PROXY"));
        }
    }
    out
}

fn with_active_matrix_domains(claude_silence_enabled: bool) -> Vec<(String, &'static str)> {
    let mut out = Vec::new();
    let used_runtime = with_runtime_provider_matrix(|maybe| {
        let Some(matrix) = maybe else {
            return false;
        };
        out = collect_matrix_domains(matrix, claude_silence_enabled);
        true
    });
    if !used_runtime
        && let Some(matrix) =
            BUNDLED_PROVIDER_MATRIX.get_or_init(|| ProviderMatrix::load_bundled().ok())
    {
        out = collect_matrix_domains(matrix, claude_silence_enabled);
    }
    out
}

fn collect_ai_dns_domains(opts: &MihomoCompileOptions) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for (dom, _) in with_active_matrix_domains(opts.claude_silence_enabled) {
        if seen.insert(dom.clone()) {
            out.push(dom);
        }
    }
    let extra_groups: [(bool, &[&str]); 4] = [
        (opts.creator_preset_enabled, CREATOR_PRESET_SUFFIXES),
        (opts.proxy_github_oauth, GITHUB_OAUTH_SUFFIXES),
        (opts.proxy_x_oauth, X_OAUTH_SUFFIXES),
        (opts.proxy_perplexity, PERPLEXITY_SUFFIXES),
    ];
    for (enabled, suffixes) in extra_groups {
        if enabled {
            for suffix in suffixes {
                if let Some(dom) = sanitize_rule_domain(suffix)
                    && seen.insert(dom.clone())
                {
                    out.push(dom);
                }
            }
        }
    }
    for raw in &opts.custom_ai_domains {
        if let Some(dom) = sanitize_rule_domain(raw)
            && seen.insert(dom.clone())
        {
            out.push(dom);
        }
    }
    out
}

fn push_provider_matrix_domain_rules(rules: &mut Vec<String>, claude_silence_enabled: bool) {
    for (dom, group_name) in with_active_matrix_domains(claude_silence_enabled) {
        rules.push(format!("DOMAIN-SUFFIX,{dom},{group_name}"));
    }
}
