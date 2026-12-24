//! Rule tables, DNS block, and TUN block builders for [`super::compile_mihomo::compile_mihomo`].

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::OnceLock;

use serde_json::{Value, json};

use super::compile_mihomo::MihomoCompileOptions;
use super::compile_mihomo_presets::{push_custom_rules, push_preset_rules};
use super::geo_assets::GeoAssetsAvailability;
use super::parser::ParsedProxyNode;
use crate::auditor::rules::{ProviderMatrix, with_runtime_provider_matrix};
use crate::core::net_safety::is_forbidden_ip;
use crate::state::CoreTunnelMode;

static BUNDLED_PROVIDER_MATRIX: OnceLock<Option<ProviderMatrix>> = OnceLock::new();

const DIRECT_CIDR_RULES: &[&str] = &[
    "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
    "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
    "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
    "IP-CIDR,::1/128,DIRECT,no-resolve",
    "IP-CIDR,fc00::/7,DIRECT,no-resolve",
    "IP-CIDR,fe80::/10,DIRECT,no-resolve",
];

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

const TUN_EXCLUDE_CIDRS: &[&str] = &[
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
];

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
            "auto-route": true,
            "auto-detect-interface": true,
            "strict-route": true,
            "dns-hijack": ["any:53"],
            "route-exclude-address": TUN_EXCLUDE_CIDRS
        })
    } else {
        json!({
            "enable": false,
            "stack": stack,
            "auto-route": false,
            "auto-detect-interface": false,
            "strict-route": false,
            "dns-hijack": ["any:53"]
        })
    }
}

pub(super) fn build_dns_block(dns_port: Option<u16>) -> Value {
    let mut dns = serde_json::Map::new();
    dns.insert("enable".to_string(), json!(true));
    if let Some(port) = dns_port.filter(|&p| p > 0) {
        dns.insert("listen".to_string(), json!(format!("127.0.0.1:{port}")));
    }
    dns.insert("ipv6".to_string(), json!(false));
    dns.insert("enhanced-mode".to_string(), json!("fake-ip"));
    dns.insert("fake-ip-range".to_string(), json!("198.18.0.1/16"));
    dns.insert(
        "fake-ip-filter".to_string(),
        json!([
            "*.lan",
            "*.local",
            "*.ru",
            "*.su",
            "*.xn--p1ai",
            "localhost.ptlogin2.qq.com",
            "+.sberbank.ru",
            "+.tbank.ru",
            "+.tinkoff.ru",
            "+.vtb.ru",
            "+.alfabank.ru",
            "+.gosuslugi.ru",
            "+.nalog.ru",
            "+.mos.ru"
        ]),
    );
    dns.insert("nameserver".to_string(), json!(["1.1.1.1", "8.8.8.8"]));
    dns.insert(
        "nameserver-policy".to_string(),
        json!({
            "+.ru": "77.88.8.8",
            "+.su": "77.88.8.8",
            "+.xn--p1ai": "77.88.8.8"
        }),
    );
    Value::Object(dns)
}

pub(super) fn build_rules(
    nodes: &[ParsedProxyNode],
    opts: &MihomoCompileOptions,
    geo: GeoAssetsAvailability,
) -> Vec<Value> {
    let mut rules: Vec<String> = Vec::new();
    // 1. LAN / RFC1918 / localhost / link-local + TUN bypass IPs -> DIRECT (always enforced).
    for r in DIRECT_CIDR_RULES {
        rules.push((*r).to_string());
    }
    let mut seen_bypass_ips = HashSet::new();
    if opts.tun_enabled {
        let node_ips = nodes
            .iter()
            .filter(|n| n.outline_prefix.is_some())
            .filter_map(|n| {
                n.server
                    .trim()
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<IpAddr>()
                    .ok()
            });
        for ip in opts.outline_upstream_ips.iter().copied().chain(node_ips) {
            if !ip.is_loopback() && !ip.is_unspecified() && seen_bypass_ips.insert(ip) {
                rules.push(super::outline_prefix::direct_bypass_rule(ip));
            }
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

    // 6. Final catch-all.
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

fn emit_matrix_domains(
    matrix: &ProviderMatrix,
    rules: &mut Vec<String>,
    claude_silence_enabled: bool,
) {
    let mut seen: HashSet<String> = HashSet::new();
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
                rules.push(format!("DOMAIN-SUFFIX,{dom},{group_name}"));
            }
        }
    }
    for raw in &matrix.payment_kyc_domains {
        if let Some(dom) = sanitize_rule_domain(raw)
            && seen.insert(dom.clone())
        {
            rules.push(format!("DOMAIN-SUFFIX,{dom},ZASTAVA_PROXY"));
        }
    }
}

fn push_provider_matrix_domain_rules(rules: &mut Vec<String>, claude_silence_enabled: bool) {
    let used_runtime = with_runtime_provider_matrix(|maybe| {
        let Some(matrix) = maybe else {
            return false;
        };
        emit_matrix_domains(matrix, rules, claude_silence_enabled);
        true
    });
    if !used_runtime
        && let Some(matrix) =
            BUNDLED_PROVIDER_MATRIX.get_or_init(|| ProviderMatrix::load_bundled().ok())
    {
        emit_matrix_domains(matrix, rules, claude_silence_enabled);
    }
}
