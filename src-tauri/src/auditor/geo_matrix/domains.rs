//! Provider domain-to-provider mapping (`from_host` / `from_host_with_custom`).

use super::ProviderId;

/// Payment, KYC, antifraud, and wallet checkout domains that must share the active
/// AI egress route (closing checkout Split-IP between AI app and Stripe/Persona/Captcha).
pub const PAYMENT_AND_KYC_DOMAINS: &[&str] = &[
    "stripe.com",
    "js.stripe.com",
    "api.stripe.com",
    "checkout.stripe.com",
    "billing.stripe.com",
    "m.stripe.com",
    "m.stripe.network",
    "r.stripe.com",
    "q.stripe.com",
    "hooks.stripe.com",
    "link.com",
    "b.stripecdn.com",
    "withpersona.com",
    "inquiry.withpersona.com",
    "challenges.cloudflare.com",
    "hcaptcha.com",
    "js.hcaptcha.com",
    "newassets.hcaptcha.com",
    "arkoselabs.com",
    "pay.google.com",
    "payments.google.com",
    "paddle.com",
    "stripe.network",
    "stripecdn.com",
    "funcaptcha.com",
    "recaptcha.net",
    "lemonsqueezy.com",
    "veriff.com",
    "veriff.me",
    "sumsub.com",
    "onfido.com",
];

const ANTHROPIC_DOMAINS: &[&str] = &[
    "canary-test.anthropic.zastava.local",
    "claude.ai",
    "claude.com",
    "anthropic.com",
    "claudeusercontent.com",
    "console.anthropic.com",
    "statsig.anthropic.com",
    "claudemcpclient.com",
    "claudemcpcontent.com",
    "cursor.sh",
    "api2.cursor.sh",
    "api3.cursor.sh",
    "cursor.com",
    "cursor-cdn.com",
    "cursorvm.com",
    "anysphere-binaries.s3.us-east-1.amazonaws.com",
    "openrouter.ai",
    "poe.com",
    "clau.de",
    "cursorapi.com",
    "statsigapi.net",
    "featuregates.org",
    "ingest.sentry.io",
    "ingest.us.sentry.io",
    "ingest.de.sentry.io",
    "api.segment.io",
    "api-iam.intercom.io",
    "widget.intercom.io",
    "intercom.io",
    "intercomcdn.com",
    "browser-intake-datadoghq.com",
    "browser-intake-us5-datadoghq.com",
    "datadoghq.com",
    "clientstream.launchdarkly.com",
    "launchdarkly.com",
    "api.statsig.com",
    "statsig.com",
    "api.honeycomb.io",
    "workos.com",
    "authkit.com",
];

const OPENAI_DOMAINS: &[&str] = &[
    "chatgpt.com",
    "chat.com",
    "openai.com",
    "oaistatic.com",
    "oaistatsig.com",
    "oaiusercontent.com",
    "codex.com",
    "oai.chat",
    "auth0.openai.com",
    "platform.openai.com",
    "chat.openai.com",
    "openaiapi-site.azureedge.net",
    "openaicom.imgix.net",
    "openaicom-api-bdcpf8c6d2e9atf6.z01.azurefd.net",
    "openaicomproductionae4b.blob.core.windows.net",
    "production-openaicom-storage.azureedge.net",
    "copilot.microsoft.com",
    "sydney.bing.com",
    "edgeservices.bing.com",
    "copilot.cloud.microsoft",
    "officecopilot.microsoft.com",
    "githubcopilot.com",
    "api.githubcopilot.com",
    "collector.github.com",
    "copilot-proxy.githubusercontent.com",
    "copilot-telemetry.githubusercontent.com",
    "origin-tracker.githubusercontent.com",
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
    "vscode.dev",
    "code.visualstudio.com",
    "update.code.visualstudio.com",
    "marketplace.visualstudio.com",
    "gallery.vsassets.io",
    "vscode-sync.trafficmanager.net",
    "login.microsoftonline.com",
    "login.live.com",
    "dc.services.visualstudio.com",
];

pub const AI_STUDIO_DOMAINS: &[&str] = &[
    "aistudio.google.com",
    "generativelanguage.googleapis.com",
    "aiplatform.googleapis.com",
];

pub const SHARED_GOOGLE_AUTH_DOMAINS: &[&str] = &["accounts.google.com", "oauth2.googleapis.com"];

pub const GITHUB_OAUTH_DOMAINS: &[&str] = &["github.com", "api.github.com"];

pub const X_OAUTH_DOMAINS: &[&str] = &["x.com", "twitter.com", "api.x.com", "api.twitter.com"];

pub const PERPLEXITY_DOMAINS: &[&str] = &["perplexity.ai", "pplx.ai"];

/// Creator AI domains (image/video/audio generation) enabled independently via `v43.creator_preset_enabled`.
pub const CREATOR_PRESET_DOMAINS: &[&str] = &[
    "midjourney.com",
    "higgsfield.ai",
    "suno.com",
    "suno.ai",
    "runwayml.com",
    "app.runwayml.com",
    "klingai.com",
];

/// Shared telemetry, feature-flag, and support-widget domains used across multiple AI providers.
pub const SHARED_COMPANION_DOMAINS: &[&str] = &[
    "statsigapi.net",
    "api.statsig.com",
    "statsig.com",
    "featuregates.org",
    "featureassets.org",
    "prodregistryv2.org",
    "ingest.sentry.io",
    "ingest.us.sentry.io",
    "ingest.de.sentry.io",
    "api.segment.io",
    "api-iam.intercom.io",
    "widget.intercom.io",
    "intercom.io",
    "intercomcdn.com",
    "browser-intake-datadoghq.com",
    "browser-intake-us5-datadoghq.com",
    "datadoghq.com",
    "clientstream.launchdarkly.com",
    "launchdarkly.com",
    "api.honeycomb.io",
];

const ANTIGRAVITY_DOMAINS: &[&str] = &[
    "antigravity.google",
    "antigravity.google.com",
    "daily-antigravity.sandbox.googleapis.com",
    "antigravity-unleash.goog",
    "cloudaicompanion.googleapis.com",
    "daily-cloudcode-pa.googleapis.com",
    "cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.sandbox.googleapis.com",
    "autopush-cloudcode-pa.sandbox.googleapis.com",
    "autopush-daily-cloudcode-pa.sandbox.googleapis.com",
    "preprod-daily-cloudcode-pa.sandbox.googleapis.com",
    "autopush-cloudcode-pa.googleapis.com",
    "antigravity.googleapis.com",
    "aicode.googleapis.com",
    "businessaicode.googleapis.com",
    "autopush-aicode.sandbox.googleapis.com",
    "preprod-aicode.sandbox.googleapis.com",
];

const GEMINI_DOMAINS: &[&str] = &[
    "gemini.google.com",
    "gemini.google",
    "clients6.google.com",
    "aistudio.google.com",
    "makersuite.google.com",
    "generativelanguage.googleapis.com",
    "aisandbox-pa.googleapis.com",
    "aiplatform.googleapis.com",
    "alkalimakersuite-pa.clients6.google.com",
    "ai.google.dev",
    "bard.google.com",
    "deepmind.google",
    "jules.google.com",
    "accounts.google.com",
    "alkalimakersuiteapplets.pa.googleapis.com",
    "share.gemini.google",
    "notebooklm.google",
    "notebooklm.google.com",
    "idx.google.com",
    "opal.google.com",
    "labs.google",
    "flow.google",
    "oauth2.googleapis.com",
    "sts.googleapis.com",
    "auth.cloud.google",
    "proactivebackend-pa.googleapis.com",
    "iamcredentials.googleapis.com",
    "jnn-pa.googleapis.com",
    "signaler-pa.googleapis.com",
    "apis.google.com",
    "geller-pa.googleapis.com",
    "cloudresourcemanager.googleapis.com",
    "serviceusage.googleapis.com",
    "stitch.withgoogle.com",
    "firebase.studio",
    "waa-pa.googleapis.com",
    "consent.google.com",
    "myaccount.google.com",
    "identitytoolkit.googleapis.com",
    "securetoken.googleapis.com",
];

fn normalize_host(raw_host: &str) -> String {
    let without_port = if let Some(bracketed) = raw_host.strip_prefix('[') {
        bracketed.split(']').next().unwrap_or(raw_host)
    } else {
        raw_host.split(':').next().unwrap_or(raw_host)
    };
    without_port
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.')
        .to_lowercase()
}

fn matches_domain(host: &str, domain: &str) -> bool {
    host == domain
        || (host.len() > domain.len()
            && host.ends_with(domain)
            && host.as_bytes()[host.len() - domain.len() - 1] == b'.')
}

fn normalize_domain_entry(raw: &str) -> String {
    raw.trim()
        .trim_start_matches("*.")
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn matches_any_domain(host: &str, domains: &[String]) -> bool {
    domains.iter().any(|raw| {
        let d = normalize_domain_entry(raw);
        !d.is_empty() && matches_domain(host, &d)
    })
}

pub fn is_payment_or_kyc_host(raw_host: &str) -> bool {
    let host = normalize_host(raw_host);
    if host.is_empty() {
        return false;
    }
    crate::auditor::rules::with_runtime_provider_matrix(|matrix| {
        if let Some(m) = matrix
            && !m.payment_kyc_domains.is_empty()
        {
            return matches_any_domain(&host, &m.payment_kyc_domains);
        }
        PAYMENT_AND_KYC_DOMAINS
            .iter()
            .any(|d| matches_domain(&host, d))
    })
}

pub fn is_ai_studio_host(raw_host: &str) -> bool {
    let host = normalize_host(raw_host);
    !host.is_empty() && AI_STUDIO_DOMAINS.iter().any(|d| matches_domain(&host, d))
}

pub fn is_shared_google_auth_host(raw_host: &str) -> bool {
    let host = normalize_host(raw_host);
    !host.is_empty()
        && SHARED_GOOGLE_AUTH_DOMAINS
            .iter()
            .any(|d| matches_domain(&host, d))
}

pub fn is_github_oauth_host(raw_host: &str) -> bool {
    let host = normalize_host(raw_host);
    !host.is_empty()
        && GITHUB_OAUTH_DOMAINS
            .iter()
            .any(|d| matches_domain(&host, d))
}

pub fn is_x_oauth_host(raw_host: &str) -> bool {
    let host = normalize_host(raw_host);
    !host.is_empty() && X_OAUTH_DOMAINS.iter().any(|d| matches_domain(&host, d))
}

pub fn is_perplexity_host(raw_host: &str) -> bool {
    let host = normalize_host(raw_host);
    !host.is_empty() && PERPLEXITY_DOMAINS.iter().any(|d| matches_domain(&host, d))
}

pub fn is_creator_preset_host(raw_host: &str) -> bool {
    let host = normalize_host(raw_host);
    !host.is_empty()
        && CREATOR_PRESET_DOMAINS
            .iter()
            .any(|d| matches_domain(&host, d))
}

pub fn is_shared_companion_host(raw_host: &str) -> bool {
    let host = normalize_host(raw_host);
    !host.is_empty()
        && SHARED_COMPANION_DOMAINS
            .iter()
            .any(|d| matches_domain(&host, d))
}

/// Returns `true` for regional Vertex AI endpoints (`<region>-aiplatform.googleapis.com`).
pub fn is_regional_aiplatform_googleapis(raw_host: &str) -> bool {
    let host = normalize_host(raw_host);
    let Some(prefix) = host.strip_suffix("-aiplatform.googleapis.com") else {
        return false;
    };
    !prefix.is_empty()
        && !prefix.starts_with('-')
        && prefix
            .as_bytes()
            .last()
            .is_some_and(u8::is_ascii_alphanumeric)
}

/// Returns `true` when `raw_host` matches any user-configured custom AI domain.
pub fn is_custom_ai_host(raw_host: &str, custom_domains: &[String]) -> bool {
    let host = normalize_host(raw_host);
    !host.is_empty() && matches_any_domain(&host, custom_domains)
}

fn is_cloudcode_pa_googleapis(host: &str) -> bool {
    matches_domain(host, "googleapis.com") && host.contains("cloudcode-pa")
}

pub(super) fn match_provider_host(raw_host: &str) -> Option<ProviderId> {
    let host = normalize_host(raw_host);
    if host.is_empty() {
        return None;
    }
    if host == "canary-test.anthropic.zastava.local" {
        return Some(ProviderId::Anthropic);
    }
    if is_cloudcode_pa_googleapis(&host) {
        return Some(ProviderId::Antigravity);
    }
    if is_regional_aiplatform_googleapis(&host) {
        return Some(ProviderId::Gemini);
    }
    crate::auditor::rules::with_runtime_provider_matrix(|matrix| {
        if let Some(m) = matrix
            && !m.providers.is_empty()
        {
            for (key, pid) in [
                ("anthropic", ProviderId::Anthropic),
                ("openai", ProviderId::Openai),
                ("antigravity", ProviderId::Antigravity),
                ("gemini", ProviderId::Gemini),
            ] {
                if let Some(rules) = m.providers.get(key)
                    && matches_any_domain(&host, &rules.domains)
                {
                    return Some(pid);
                }
            }
            for (key, rules) in &m.providers {
                if matches!(
                    key.as_str(),
                    "anthropic" | "openai" | "antigravity" | "gemini"
                ) {
                    continue;
                }
                if let Some(pid) = ProviderId::from_id(key)
                    && matches_any_domain(&host, &rules.domains)
                {
                    return Some(pid);
                }
            }
            return None;
        }
        if ANTHROPIC_DOMAINS.iter().any(|d| matches_domain(&host, d)) {
            return Some(ProviderId::Anthropic);
        }
        if OPENAI_DOMAINS.iter().any(|d| matches_domain(&host, d)) {
            return Some(ProviderId::Openai);
        }
        if ANTIGRAVITY_DOMAINS.iter().any(|d| matches_domain(&host, d)) {
            return Some(ProviderId::Antigravity);
        }
        if GEMINI_DOMAINS.iter().any(|d| matches_domain(&host, d)) {
            return Some(ProviderId::Gemini);
        }
        None
    })
}

pub(super) fn match_provider_host_with_custom(
    raw_host: &str,
    custom_domains: &[String],
) -> Option<ProviderId> {
    if let Some(p) = match_provider_host(raw_host) {
        return Some(p);
    }
    if is_custom_ai_host(raw_host, custom_domains) {
        return Some(ProviderId::Anthropic);
    }
    None
}
