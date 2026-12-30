//! AI rule tables, active ProviderMatrix resolution, and custom DIRECT fake-ip-filter guards
//! for [`super::compile_mihomo_rules`].

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::OnceLock;

use super::compile_mihomo::MihomoCompileOptions;
use crate::auditor::geo_matrix::{
    ProviderId, SHARED_COMPANION_DOMAINS, SHARED_GOOGLE_AUTH_DOMAINS, is_shared_google_auth_host,
};
use crate::auditor::rules::{ProviderMatrix, with_runtime_provider_matrix};
use crate::state::{RoutingRuleAction, RoutingRuleType, validate_custom_rule};

static BUNDLED_PROVIDER_MATRIX: OnceLock<Option<ProviderMatrix>> = OnceLock::new();

const AI_PROCESS_RULES_COMMON: &[&str] = &[
    "PROCESS-NAME,Codex,ZASTAVA_OPENAI",
    "PROCESS-NAME,codex,ZASTAVA_OPENAI",
    "PROCESS-NAME,ChatGPT,ZASTAVA_OPENAI",
    "PROCESS-NAME,Claude,ZASTAVA_ANTHROPIC",
    "PROCESS-NAME,Claude Helper,ZASTAVA_ANTHROPIC",
    "PROCESS-NAME,claude,ZASTAVA_ANTHROPIC",
    "PROCESS-NAME,claude-code,ZASTAVA_ANTHROPIC",
    "PROCESS-NAME,Antigravity,ZASTAVA_ANTIGRAVITY",
    r"PROCESS-NAME-REGEX,(?i)^language_server.*,ZASTAVA_ANTIGRAVITY",
    "PROCESS-NAME,Cursor,ZASTAVA_PROXY",
    "PROCESS-NAME,Cursor Helper,ZASTAVA_PROXY",
    "PROCESS-NAME,Windsurf,ZASTAVA_PROXY",
    "PROCESS-NAME,Windsurf Helper,ZASTAVA_PROXY",
    r"PROCESS-PATH-REGEX,(?i).*[/\\]JetBrains[/\\].*,ZASTAVA_PROXY",
];

const AI_PROCESS_RULES_WINDOWS: &[&str] = &[
    r"PROCESS-PATH-REGEX,(?i).*[/\\]WindowsApps[/\\].*Codex.*,ZASTAVA_OPENAI",
    "PROCESS-NAME,Codex.exe,ZASTAVA_OPENAI",
    "PROCESS-NAME,codex.exe,ZASTAVA_OPENAI",
    r"PROCESS-PATH-REGEX,(?i).*[/\\]WindowsApps[/\\].*ChatGPT.*,ZASTAVA_OPENAI",
    "PROCESS-NAME,ChatGPT.exe,ZASTAVA_OPENAI",
    r"PROCESS-PATH-REGEX,(?i).*[/\\]WindowsApps[/\\].*Claude.*,ZASTAVA_ANTHROPIC",
    "PROCESS-NAME,Claude.exe,ZASTAVA_ANTHROPIC",
    "PROCESS-NAME,claude.exe,ZASTAVA_ANTHROPIC",
    "PROCESS-NAME,claude-code.exe,ZASTAVA_ANTHROPIC",
    "PROCESS-NAME,Antigravity.exe,ZASTAVA_ANTIGRAVITY",
    "PROCESS-NAME,Cursor.exe,ZASTAVA_PROXY",
    "PROCESS-NAME,Windsurf.exe,ZASTAVA_PROXY",
];

const AI_JETBRAINS_NAME_REGEX_COMMON: &str = r"PROCESS-NAME-REGEX,(?i)^(idea|pycharm|webstorm|goland|clion|rider|rustrover|phpstorm|rubymine|datagrip|fleet)(64)?$,ZASTAVA_PROXY";
const AI_JETBRAINS_NAME_REGEX_WINDOWS: &str = r"PROCESS-NAME-REGEX,(?i)^(idea|pycharm|webstorm|goland|clion|rider|rustrover|phpstorm|rubymine|datagrip|fleet)(64)?(\.exe)?$,ZASTAVA_PROXY";

pub(super) const CREATOR_PRESET_SUFFIXES: &[&str] = &[
    "midjourney.com",
    "higgsfield.ai",
    "suno.com",
    "suno.ai",
    "runwayml.com",
    "klingai.com",
];

pub(super) const GITHUB_OAUTH_SUFFIXES: &[&str] = &["github.com", "api.github.com"];
pub(super) const X_OAUTH_SUFFIXES: &[&str] =
    &["x.com", "twitter.com", "api.x.com", "api.twitter.com"];
pub(super) const PERPLEXITY_SUFFIXES: &[&str] = &["perplexity.ai", "pplx.ai"];

pub(super) const CLAUDE_TELEMETRY_REJECT_HOSTS: &[&str] = &[
    "ingest.sentry.io",
    "ingest.us.sentry.io",
    "ingest.de.sentry.io",
    "browser-intake-datadoghq.com",
    "browser-intake-us5-datadoghq.com",
    "http-intake.logs.datadoghq.com",
    "api.segment.io",
    "api.honeycomb.io",
];

pub(super) const REGIONAL_GOOGLE_AI_REGEX_RULES: &[&str] = &[
    r"DOMAIN-REGEX,(?i)^[a-z0-9][a-z0-9-]*-aiplatform\.googleapis\.com$,ZASTAVA_GEMINI",
    r"DOMAIN-REGEX,(?i)^[a-z0-9-]*cloudcode-pa[a-z0-9.-]*\.googleapis\.com$,ZASTAVA_ANTIGRAVITY",
];

pub(super) const ZASTAVA_PROBE_RULES: &[&str] = &[
    "DOMAIN,api.ipify.org,ZASTAVA_PROXY",
    "DOMAIN,ipwho.is,ZASTAVA_PROXY",
    "DOMAIN,ipinfo.io,ZASTAVA_PROXY",
    "DOMAIN,freeipapi.com,ZASTAVA_PROXY",
    "DOMAIN,cloudflare.com,ZASTAVA_PROXY",
    "DOMAIN,www.cloudflare.com,ZASTAVA_PROXY",
    "AND,((IP-CIDR,1.1.1.1/32,no-resolve),(DST-PORT,443)),ZASTAVA_PROXY",
];

pub(super) fn push_ai_process_rules_for_os(rules: &mut Vec<String>, is_windows: bool) {
    for r in AI_PROCESS_RULES_COMMON {
        rules.push((*r).to_string());
    }
    if is_windows {
        for r in AI_PROCESS_RULES_WINDOWS {
            rules.push((*r).to_string());
        }
        rules.push(AI_JETBRAINS_NAME_REGEX_WINDOWS.to_string());
    } else {
        rules.push(AI_JETBRAINS_NAME_REGEX_COMMON.to_string());
    }
}

pub(super) fn sanitize_rule_domain(raw: &str) -> Option<String> {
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

fn domain_conflicts_with_ai_suffix(dom: &str, rule_type: RoutingRuleType, suffix: &str) -> bool {
    if dom == suffix || dom.ends_with(&format!(".{suffix}")) {
        return true;
    }
    rule_type == RoutingRuleType::DomainSuffix && suffix.ends_with(&format!(".{dom}"))
}

pub(super) fn collect_custom_direct_fake_ip_domains(opts: &MihomoCompileOptions) -> Vec<String> {
    let protected_suffixes = collect_ai_dns_domains(opts);
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for rule in &opts.routing_rules.custom_rules {
        if !rule.enabled
            || rule.action != RoutingRuleAction::Direct
            || validate_custom_rule(rule).is_err()
        {
            continue;
        }
        let prefix = match rule.rule_type {
            RoutingRuleType::Domain => "",
            RoutingRuleType::DomainSuffix => "+.",
            _ => continue,
        };
        let Some(dom) = sanitize_rule_domain(&rule.pattern) else {
            continue;
        };
        if !dom.contains('.') || dom.parse::<IpAddr>().is_ok() {
            continue;
        }
        if protected_suffixes
            .iter()
            .any(|suffix| domain_conflicts_with_ai_suffix(&dom, rule.rule_type, suffix))
        {
            continue;
        }
        let entry = format!("{prefix}{dom}");
        if seen.insert(entry.clone()) {
            out.push(entry);
        }
    }
    out
}

fn collect_matrix_domains(
    matrix: &ProviderMatrix,
    claude_silence_enabled: bool,
    disabled_providers: Option<&HashSet<String>>,
) -> Vec<(String, &'static str)> {
    let disabled: HashSet<String> = disabled_providers
        .into_iter()
        .flatten()
        .filter_map(|p| {
            let trimmed = p.trim();
            if trimmed.is_empty() {
                None
            } else if let Some(pid) = ProviderId::from_id(trimmed) {
                Some(pid.as_str().to_string())
            } else {
                Some(trimmed.to_ascii_lowercase())
            }
        })
        .collect();
    let keep_shared_google_auth = !disabled.contains("gemini") || !disabled.contains("antigravity");
    let any_ai_provider_enabled = !disabled.contains("anthropic")
        || !disabled.contains("openai")
        || !disabled.contains("gemini")
        || !disabled.contains("antigravity");
    let shared_google_group = if !disabled.contains("gemini") || disabled.contains("antigravity") {
        "ZASTAVA_GEMINI"
    } else {
        "ZASTAVA_ANTIGRAVITY"
    };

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
        if disabled.contains(provider_id) {
            continue;
        }
        let Some(provider) = matrix.get_provider_rules(provider_id) else {
            continue;
        };
        for raw in &provider.domains {
            if let Some(dom) = sanitize_rule_domain(raw)
                && seen.insert(dom.clone())
            {
                let target = if is_shared_google_auth_host(&dom) {
                    if !keep_shared_google_auth {
                        continue;
                    }
                    shared_google_group
                } else {
                    group_name
                };
                out.push((dom, target));
            }
        }
    }
    if keep_shared_google_auth {
        for raw in SHARED_GOOGLE_AUTH_DOMAINS {
            if let Some(dom) = sanitize_rule_domain(raw)
                && seen.insert(dom.clone())
            {
                out.push((dom, shared_google_group));
            }
        }
    }
    if any_ai_provider_enabled {
        for raw in SHARED_COMPANION_DOMAINS {
            if let Some(dom) = sanitize_rule_domain(raw)
                && seen.insert(dom.clone())
            {
                out.push((dom, "ZASTAVA_PROXY"));
            }
        }
        for raw in &matrix.payment_kyc_domains {
            if let Some(dom) = sanitize_rule_domain(raw)
                && seen.insert(dom.clone())
            {
                out.push((dom, "ZASTAVA_PROXY"));
            }
        }
    }
    out
}

fn with_active_matrix_domains(
    claude_silence_enabled: bool,
    disabled_providers: Option<&HashSet<String>>,
) -> Vec<(String, &'static str)> {
    let mut out = Vec::new();
    let used_runtime = with_runtime_provider_matrix(|maybe| {
        let Some(matrix) = maybe else {
            return false;
        };
        out = collect_matrix_domains(matrix, claude_silence_enabled, disabled_providers);
        true
    });
    if !used_runtime
        && let Some(matrix) =
            BUNDLED_PROVIDER_MATRIX.get_or_init(|| ProviderMatrix::load_bundled().ok())
    {
        out = collect_matrix_domains(matrix, claude_silence_enabled, disabled_providers);
    }
    out
}

pub(super) fn collect_ai_dns_domains(opts: &MihomoCompileOptions) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for (dom, _) in
        with_active_matrix_domains(opts.claude_silence_enabled, Some(&opts.disabled_providers))
    {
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

pub(super) fn push_provider_matrix_domain_rules(
    rules: &mut Vec<String>,
    claude_silence_enabled: bool,
) {
    for (dom, group_name) in with_active_matrix_domains(claude_silence_enabled, None) {
        rules.push(format!("DOMAIN-SUFFIX,{dom},{group_name}"));
    }
}
