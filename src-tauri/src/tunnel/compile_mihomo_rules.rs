//! Rule tables, DNS block, and TUN block builders for [`super::compile_mihomo::compile_mihomo`].

use std::collections::HashSet;
use std::net::IpAddr;

use serde_json::{Value, json};

use super::compile_mihomo::MihomoCompileOptions;
use super::parser::ParsedProxyNode;
use crate::state::CoreTunnelMode;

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

const DIRECT_DOMAIN_RULES: &[&str] = &[
    "DOMAIN-SUFFIX,local,DIRECT",
    "DOMAIN,localhost,DIRECT",
    "DOMAIN-SUFFIX,ru,DIRECT",
    "DOMAIN-SUFFIX,su,DIRECT",
    "DOMAIN-SUFFIX,xn--p1ai,DIRECT",
    "DOMAIN-SUFFIX,sberbank.ru,DIRECT",
    "DOMAIN-SUFFIX,tbank.ru,DIRECT",
    "DOMAIN-SUFFIX,tinkoff.ru,DIRECT",
    "DOMAIN-SUFFIX,vtb.ru,DIRECT",
    "DOMAIN-SUFFIX,alfabank.ru,DIRECT",
    "DOMAIN-SUFFIX,gosuslugi.ru,DIRECT",
];

const AI_DOMAIN_RULES: &[(&str, &str)] = &[
    ("anthropic.com", "ANTHROPIC"),
    ("claude.ai", "ANTHROPIC"),
    ("claude.com", "ANTHROPIC"),
    ("claudeusercontent.com", "ANTHROPIC"),
    ("console.anthropic.com", "ANTHROPIC"),
    ("clau.de", "ANTHROPIC"),
    ("cursor.sh", "ANTHROPIC"),
    ("cursor.com", "ANTHROPIC"),
    ("cursorapi.com", "ANTHROPIC"),
    ("openai.com", "OPENAI"),
    ("chatgpt.com", "OPENAI"),
    ("chat.com", "OPENAI"),
    ("oaistatic.com", "OPENAI"),
    ("oaiusercontent.com", "OPENAI"),
    ("auth0.com", "OPENAI"),
    ("sora.com", "OPENAI"),
    ("windsurf.com", "OPENAI"),
    ("codeium.com", "OPENAI"),
    ("generativelanguage.googleapis.com", "GEMINI"),
    ("aistudio.google.com", "GEMINI"),
    ("gemini.google.com", "GEMINI"),
    ("makersuite.google.com", "GEMINI"),
    ("aiplatform.googleapis.com", "GEMINI"),
    ("ai.google.dev", "GEMINI"),
    ("daily-cloudcode-pa.googleapis.com", "ANTIGRAVITY"),
    ("cloudcode-pa.googleapis.com", "ANTIGRAVITY"),
    ("cloudaicompanion.googleapis.com", "ANTIGRAVITY"),
    ("antigravity.google", "ANTIGRAVITY"),
    ("antigravity.google.com", "ANTIGRAVITY"),
];

const AI_PROCESS_RULES: &[&str] = &[
    r"PROCESS-PATH-REGEX,(?i).*[/\\]WindowsApps[/\\].*Codex.*,OPENAI",
    "PROCESS-NAME,Codex.exe,OPENAI",
    "PROCESS-NAME,Codex,OPENAI",
    "PROCESS-NAME,codex,OPENAI",
    "PROCESS-NAME,codex.exe,OPENAI",
    r"PROCESS-PATH-REGEX,(?i).*[/\\]WindowsApps[/\\].*ChatGPT.*,OPENAI",
    "PROCESS-NAME,ChatGPT.exe,OPENAI",
    "PROCESS-NAME,ChatGPT,OPENAI",
    r"PROCESS-PATH-REGEX,(?i).*[/\\]WindowsApps[/\\].*Claude.*,ANTHROPIC",
    "PROCESS-NAME,Claude.exe,ANTHROPIC",
    "PROCESS-NAME,Claude,ANTHROPIC",
    "PROCESS-NAME,Claude Helper,ANTHROPIC",
    "PROCESS-NAME,claude,ANTHROPIC",
    "PROCESS-NAME,claude.exe,ANTHROPIC",
    "PROCESS-NAME,claude-code,ANTHROPIC",
    "PROCESS-NAME,claude-code.exe,ANTHROPIC",
    "PROCESS-NAME,Antigravity.exe,ANTIGRAVITY",
    "PROCESS-NAME,Antigravity,ANTIGRAVITY",
    r"PROCESS-NAME-REGEX,(?i)^language_server.*,ANTIGRAVITY",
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
            "strict-route": false,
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

pub(super) fn build_dns_block() -> Value {
    json!({
        "enable": true,
        "ipv6": false,
        "enhanced-mode": "fake-ip",
        "fake-ip-range": "198.18.0.1/16",
        "fake-ip-filter": [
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
        ],
        "nameserver": ["1.1.1.1", "8.8.8.8"],
        "nameserver-policy": {
            "+.ru": "77.88.8.8",
            "+.su": "77.88.8.8",
            "+.xn--p1ai": "77.88.8.8"
        }
    })
}

pub(super) fn build_rules(nodes: &[ParsedProxyNode], opts: &MihomoCompileOptions) -> Vec<Value> {
    let mut rules: Vec<String> = Vec::new();
    for r in DIRECT_CIDR_RULES {
        rules.push((*r).to_string());
    }
    if opts.tun_enabled {
        let mut seen = HashSet::new();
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
            if !ip.is_loopback() && !ip.is_unspecified() && seen.insert(ip) {
                rules.push(super::outline_prefix::direct_bypass_rule(ip));
            }
        }
    }
    for r in DIRECT_DOMAIN_RULES {
        rules.push((*r).to_string());
    }
    for (suffix, group) in AI_DOMAIN_RULES {
        rules.push(format!("DOMAIN-SUFFIX,{suffix},{group}"));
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
        let dom = raw.trim().trim_start_matches('.').to_ascii_lowercase();
        if !dom.is_empty()
            && dom.len() <= 253
            && dom
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        {
            rules.push(format!("DOMAIN-SUFFIX,{dom},ZASTAVA_PROXY"));
        }
    }

    let match_rule = match opts.mode {
        CoreTunnelMode::SmartAiTunnel => "MATCH,DIRECT",
        CoreTunnelMode::FullVpnExceptRu => "MATCH,ZASTAVA_PROXY",
    };
    rules.push(match_rule.to_string());
    rules.into_iter().map(Value::String).collect()
}
