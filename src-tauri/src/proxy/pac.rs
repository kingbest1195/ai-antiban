use crate::auditor::geo_matrix::{
    GITHUB_OAUTH_DOMAINS, PAYMENT_AND_KYC_DOMAINS, ProviderId, SHARED_GOOGLE_AUTH_DOMAINS,
    is_shared_google_auth_host,
};
use crate::auditor::rules::ProviderMatrix;
use std::collections::HashSet;

pub const DEFAULT_AI_DOMAINS: &[&str] = &[
    // Anthropic / Claude / Cursor / OpenRouter / Perplexity
    "claude.ai",
    "claude.com",
    "anthropic.com",
    "claudeusercontent.com",
    "console.anthropic.com",
    "statsig.anthropic.com",
    "cursor.sh",
    "api2.cursor.sh",
    "api3.cursor.sh",
    "cursor.com",
    "cursor-cdn.com",
    "openrouter.ai",
    "poe.com",
    "perplexity.ai",
    "pplx.ai",
    "clau.de",
    "cursorapi.com",
    "statsigapi.net",
    "featuregates.org",
    "ingest.sentry.io",
    "ingest.us.sentry.io",
    "ingest.de.sentry.io",
    "api.segment.io",
    "api-iam.intercom.io",
    "workos.com",
    "authkit.com",
    // OpenAI / ChatGPT / Microsoft Copilot / DeepSeek / Mistral / Grok
    "chatgpt.com",
    "openai.com",
    "oaistatic.com",
    "oaiusercontent.com",
    "auth0.openai.com",
    "platform.openai.com",
    "chat.openai.com",
    "copilot.microsoft.com",
    "sydney.bing.com",
    "edgeservices.bing.com",
    "copilot.cloud.microsoft",
    "officecopilot.microsoft.com",
    "githubcopilot.com",
    "api.githubcopilot.com",
    "copilot-proxy.githubusercontent.com",
    "default.exp-tas.com",
    "codeium.com",
    "windsurf.com",
    "codeiumdata.com",
    "supermaven.com",
    "deepseek.com",
    "chat.deepseek.com",
    "api.deepseek.com",
    "grok.com",
    "x.ai",
    "api.x.ai",
    "mistral.ai",
    "chat.mistral.ai",
    "sora.com",
    "featureassets.org",
    "prodregistryv2.org",
    "livekit.cloud",
    "exafunction.com",
    // VS Code / Microsoft Auth / Marketplace
    "vscode.dev",
    "code.visualstudio.com",
    "update.code.visualstudio.com",
    "marketplace.visualstudio.com",
    "gallery.vsassets.io",
    "vscode-sync.trafficmanager.net",
    "login.microsoftonline.com",
    "login.live.com",
    "dc.services.visualstudio.com",
    // Google Gemini / AI Studio / Cloud Code / Antigravity / Labs
    "gemini.google.com",
    "gemini.google",
    "clients6.google.com",
    "aistudio.google.com",
    "makersuite.google.com",
    "generativelanguage.googleapis.com",
    "aisandbox-pa.googleapis.com",
    "aiplatform.googleapis.com",
    "cloudaicompanion.googleapis.com",
    "alkalimakersuite-pa.clients6.google.com",
    "ai.google.dev",
    "bard.google.com",
    "deepmind.google",
    "jules.google.com",
    "accounts.google.com",
    "daily-cloudcode-pa.googleapis.com",
    "cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.sandbox.googleapis.com",
    "autopush-cloudcode-pa.sandbox.googleapis.com",
    "preprod-daily-cloudcode-pa.sandbox.googleapis.com",
    "aicode.googleapis.com",
    "autopush-aicode.sandbox.googleapis.com",
    "preprod-aicode.sandbox.googleapis.com",
    "alkalimakersuiteapplets.pa.googleapis.com",
    "antigravity.google",
    "antigravity.google.com",
    "share.gemini.google",
    "notebooklm.google",
    "notebooklm.google.com",
    "idx.google.com",
    "opal.google.com",
    "labs.google",
    "oauth2.googleapis.com",
    "iamcredentials.googleapis.com",
    "jnn-pa.googleapis.com",
    "signaler-pa.googleapis.com",
    "apis.google.com",
    "autopush-cloudcode-pa.googleapis.com",
    "geller-pa.googleapis.com",
    "cloudresourcemanager.googleapis.com",
    "serviceusage.googleapis.com",
    "daily-antigravity.sandbox.googleapis.com",
    "antigravity-unleash.goog",
    "stitch.withgoogle.com",
    "firebase.studio",
];

fn append_unique_domains<'a>(domains: &mut Vec<String>, extra: impl IntoIterator<Item = &'a str>) {
    if domains.is_empty() {
        return;
    }
    for d in extra {
        if !domains
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(d))
        {
            domains.push(d.to_string());
        }
    }
}

fn append_payment_and_kyc_domains(domains: &mut Vec<String>) {
    let used_runtime = crate::auditor::rules::with_runtime_provider_matrix(|matrix| {
        if let Some(m) = matrix
            && !m.payment_kyc_domains.is_empty()
        {
            append_unique_domains(domains, m.payment_kyc_domains.iter().map(String::as_str));
            true
        } else {
            false
        }
    });
    if !used_runtime {
        append_unique_domains(domains, PAYMENT_AND_KYC_DOMAINS.iter().copied());
    }
}

fn append_matrix_payment_and_kyc_domains(matrix: &ProviderMatrix, domains: &mut Vec<String>) {
    append_unique_domains(
        domains,
        matrix.payment_kyc_domains.iter().map(String::as_str),
    );
    if matrix.payment_kyc_domains.is_empty() {
        append_payment_and_kyc_domains(domains);
    }
}

/// Collects all configured AI domains from the matrix.
pub fn get_all_ai_domains(matrix: &ProviderMatrix) -> Vec<String> {
    let mut domains = Vec::new();
    for provider in matrix.providers.values() {
        for domain in &provider.domains {
            if !domains.contains(domain) {
                domains.push(domain.clone());
            }
        }
    }

    if domains.is_empty() {
        domains = DEFAULT_AI_DOMAINS.iter().map(|s| s.to_string()).collect();
    }
    append_matrix_payment_and_kyc_domains(matrix, &mut domains);
    domains
}

/// Collects all configured AI domains from the matrix merged with user-defined custom domains.
pub fn get_all_ai_domains_with_custom(
    matrix: &ProviderMatrix,
    custom_domains: &[String],
) -> Vec<String> {
    get_all_ai_domains_filtered(matrix, custom_domains, &HashSet::new())
}

/// Collects configured AI domains and custom domains, excluding any provider in `disabled_providers`
/// so disabled services go DIRECT cleanly.
pub fn get_all_ai_domains_filtered(
    matrix: &ProviderMatrix,
    custom_domains: &[String],
    disabled_providers: &HashSet<String>,
) -> Vec<String> {
    get_all_ai_domains_filtered_with_options(matrix, custom_domains, disabled_providers, false)
}

/// Same as [`get_all_ai_domains_filtered`], plus optional `proxy_github_oauth` routing for
/// `github.com` / `api.github.com`.
pub fn get_all_ai_domains_filtered_with_options(
    matrix: &ProviderMatrix,
    custom_domains: &[String],
    disabled_providers: &HashSet<String>,
    proxy_github_oauth: bool,
) -> Vec<String> {
    let disabled: HashSet<String> = disabled_providers
        .iter()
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
    let keep_shared_google_auth =
        !disabled.contains("gemini") || !disabled.contains("antigravity");

    let mut domains = Vec::new();
    if matrix.providers.is_empty() {
        for &d in DEFAULT_AI_DOMAINS {
            let include = if is_shared_google_auth_host(d) {
                keep_shared_google_auth
            } else {
                !ProviderId::from_host(d).is_some_and(|p| disabled.contains(p.as_str()))
            };
            if include {
                domains.push(d.to_string());
            }
        }
    } else {
        for (provider_id, provider) in &matrix.providers {
            let key = ProviderId::from_id(provider_id)
                .map(|p| p.as_str().to_string())
                .unwrap_or_else(|| provider_id.trim().to_ascii_lowercase());
            let provider_disabled = disabled.contains(&key);
            for domain in &provider.domains {
                let is_shared = is_shared_google_auth_host(domain);
                let include = if is_shared {
                    keep_shared_google_auth
                } else {
                    !provider_disabled
                };
                if !include {
                    continue;
                }
                if !domains.iter().any(|d| d.eq_ignore_ascii_case(domain)) {
                    domains.push(domain.clone());
                }
            }
        }
        if keep_shared_google_auth && !domains.is_empty() {
            append_unique_domains(&mut domains, SHARED_GOOGLE_AUTH_DOMAINS.iter().copied());
        }
    }

    for cd in custom_domains {
        let clean = cd
            .trim()
            .trim_start_matches("*.")
            .trim_start_matches('.')
            .to_lowercase();
        if clean.is_empty() {
            continue;
        }
        let owner_disabled =
            ProviderId::from_host_with_custom(&clean, std::slice::from_ref(&clean))
                .map(|p| disabled.contains(p.as_str()))
                .unwrap_or(false);
        if !owner_disabled && !domains.iter().any(|d| d.eq_ignore_ascii_case(&clean)) {
            domains.push(clean);
        }
    }
    if proxy_github_oauth {
        append_unique_domains(&mut domains, GITHUB_OAUTH_DOMAINS.iter().copied());
    }
    append_matrix_payment_and_kyc_domains(matrix, &mut domains);
    domains
}

/// The first rule of every PAC script: the local network never goes through a proxy (printers
/// over AirPrint / IPP, the router, `*.local`, loopback). It comes before the chained upstream
/// and before the AI-domain matrix, so nothing can override it.
///
/// `isInNet()` resolves a host *name* through DNS before comparing, which would make the browser
/// look up every AI domain on its own before the gateway ever sees it (a DNS leak and extra
/// latency). It is therefore only applied to IPv4 literals; names are covered by the plain-host
/// and `*.local` checks.
const LOCAL_DIRECT_RULE: &str = r#"    // Local network first: printers (AirPrint / IPP), router, Bonjour, loopback.
    if (isPlainHostName(host) ||
        shExpMatch(host, "*.local") ||
        host === "::1" || host === "[::1]") {
        return "DIRECT";
    }
    if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host) &&
        (isInNet(host, "10.0.0.0", "255.0.0.0") ||
         isInNet(host, "172.16.0.0", "255.240.0.0") ||
         isInNet(host, "192.168.0.0", "255.255.0.0") ||
         isInNet(host, "169.254.0.0", "255.255.0.0") ||
         isInNet(host, "127.0.0.0", "255.0.0.0"))) {
        return "DIRECT";
    }
"#;

/// Formats a chained proxy URL or `host:port` into a PAC fallback directive.
fn format_pac_fallback(chained_proxy: Option<&str>) -> String {
    let Some(raw) = chained_proxy.map(str::trim).filter(|s| !s.is_empty()) else {
        return "DIRECT".to_string();
    };
    let lower = raw.to_ascii_lowercase();
    if let Some(rest) = lower
        .strip_prefix("socks5h://")
        .or_else(|| lower.strip_prefix("socks5://"))
    {
        let offset = raw.len() - rest.len();
        let addr = raw[offset..].trim();
        return if addr.is_empty() {
            "DIRECT".to_string()
        } else {
            format!("SOCKS5 {addr}; DIRECT")
        };
    }
    let addr = if let Some(rest) = lower.strip_prefix("http://") {
        let offset = raw.len() - rest.len();
        raw[offset..].trim()
    } else {
        raw
    };
    if addr.is_empty() {
        "DIRECT".to_string()
    } else {
        format!("PROXY {addr}; DIRECT")
    }
}

/// Generates a standard Proxy Auto-Configuration (PAC) script routing AI domains to proxy.
/// Local-network addresses always return `DIRECT` first (see [`LOCAL_DIRECT_RULE`]).
/// If `chained_proxy` is specified, non-AI traffic falls back to `PROXY host:port; DIRECT`
/// or `SOCKS5 host:port; DIRECT` (matching its scheme).
/// Otherwise, non-AI traffic falls back directly to `DIRECT`.
pub fn generate_pac_script(
    domains: &[String],
    proxy_host_port: &str,
    chained_proxy: Option<&str>,
) -> String {
    let mut effective_domains = domains.to_vec();
    append_payment_and_kyc_domains(&mut effective_domains);
    let domains_json =
        serde_json::to_string_pretty(&effective_domains).unwrap_or_else(|_| "[]".to_string());
    let fallback = format_pac_fallback(chained_proxy);

    format!(
        r#"// Zastava Selective PAC Script
// Automatically routes known AI domains through local hold proxy, keeping everything else chained or DIRECT.
function FindProxyForURL(url, host) {{
    var aiDomains = {domains_json};
    host = (host || "").toLowerCase();
{LOCAL_DIRECT_RULE}
    for (var i = 0; i < aiDomains.length; i++) {{
        var d = aiDomains[i];
        if (host === d || shExpMatch(host, "*." + d)) {{
            return "PROXY {proxy_host_port}";
        }}
    }}
    return "{fallback}";
}}
"#
    )
}

#[cfg(test)]
#[path = "pac_tests.rs"]
mod tests;
