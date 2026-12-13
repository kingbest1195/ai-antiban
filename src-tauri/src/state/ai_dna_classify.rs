//! Pure Zero-MITM host & gateway-hint classification into AI product buckets.

use std::net::IpAddr;

const IGNORED_TELEMETRY_HOSTS: &[&str] = &[
    "ab.chatgpt.com",
    "oaistatic.com",
    "oaiusercontent.com",
    "statsig.anthropic.com",
];

#[rustfmt::skip]
const PRODUCT_BUCKETS: [(&str, &[&str]); 6] = [
    ("antigravity", &["antigravity.google", "antigravity.google.com", "daily-antigravity.sandbox.googleapis.com", "antigravity-unleash.goog", "cloudcode-pa.googleapis.com", "daily-cloudcode-pa.googleapis.com", "daily-cloudcode-pa.sandbox.googleapis.com", "autopush-cloudcode-pa.sandbox.googleapis.com", "preprod-daily-cloudcode-pa.sandbox.googleapis.com", "autopush-cloudcode-pa.googleapis.com", "aicode.googleapis.com", "autopush-aicode.sandbox.googleapis.com", "preprod-aicode.sandbox.googleapis.com", "antigravity.googleapis.com"]),
    ("cursor", &["cursor.sh", "api2.cursor.sh", "api3.cursor.sh", "cursor.com", "cursor-cdn.com", "cursorapi.com"]),
    ("codex", &["codex.openai.com", "codex.chatgpt.com", "codex.com"]),
    ("claude", &["claude.ai", "claude.com", "anthropic.com", "claudeusercontent.com", "console.anthropic.com", "clau.de"]),
    ("chatgpt", &["chatgpt.com", "chat.com", "openai.com", "auth0.openai.com", "platform.openai.com", "chat.openai.com", "sora.com"]),
    ("gemini", &["gemini.google.com", "gemini.google", "clients6.google.com", "aistudio.google.com", "makersuite.google.com", "generativelanguage.googleapis.com", "aisandbox-pa.googleapis.com", "aiplatform.googleapis.com", "cloudaicompanion.googleapis.com", "alkalimakersuite-pa.clients6.google.com", "ai.google.dev", "bard.google.com", "deepmind.google", "jules.google.com", "share.gemini.google", "notebooklm.google", "notebooklm.google.com", "idx.google.com", "opal.google.com", "labs.google", "alkalimakersuiteapplets.pa.googleapis.com", "stitch.withgoogle.com", "firebase.studio"]),
];

/// Normalizes a `host[:port]` string by stripping ports, brackets, and trailing dots.
pub fn normalize_host(raw_host: &str) -> String {
    let without_port = if let Some(b) = raw_host.strip_prefix('[') {
        b.split(']').next().unwrap_or(raw_host)
    } else {
        raw_host.split(':').next().unwrap_or(raw_host)
    };
    without_port
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

/// Returns `true` for crash-test canaries, internal probes, localhost, and raw IP targets.
pub fn is_synthetic_probe(normalized_host: &str) -> bool {
    normalized_host.is_empty()
        || normalized_host.starts_with("canary-test.")
        || normalized_host.contains("canary-test.")
        || normalized_host == "zastava.local"
        || normalized_host.ends_with(".zastava.local")
        || normalized_host == "localhost"
        || normalized_host.parse::<IpAddr>().is_ok()
}

fn matches_domain(host: &str, domain: &str) -> bool {
    host == domain
        || (host.len() > domain.len()
            && host.ends_with(domain)
            && host.as_bytes()[host.len() - domain.len() - 1] == b'.')
}

/// Maps a target host into one of the 6 AI product buckets (`claude`, `antigravity`,
/// `chatgpt`, `gemini`, `cursor`, `codex`), ignoring canary/synthetic probes.
pub fn classify_ai_product(raw_host: &str) -> Option<&'static str> {
    let host = normalize_host(raw_host);
    if is_synthetic_probe(&host)
        || IGNORED_TELEMETRY_HOSTS
            .iter()
            .any(|h| matches_domain(&host, h))
    {
        return None;
    }
    PRODUCT_BUCKETS.iter().find_map(|(bucket, domains)| {
        domains
            .iter()
            .any(|d| matches_domain(&host, d))
            .then_some(*bucket)
    })
}

fn tag_mentions_codex(tag: &str) -> bool {
    tag.contains("codex-cli")
        || tag.contains("codex_cli")
        || tag.contains("codex-desktop")
        || tag.contains("openai.codex")
        || tag.contains("codex/")
        || tag == "codex"
}

fn tag_mentions_cursor(tag: &str) -> bool {
    tag.contains("cursor")
}

fn tag_mentions_antigravity(tag: &str) -> bool {
    tag.contains("antigravity")
}

fn tag_mentions_claude_code(tag: &str) -> bool {
    tag.contains("claude-code") || tag.contains("claude_code") || tag.contains("claude-cli")
}

/// Zero-MITM classification combining the target SNI/CONNECT host with optional gateway client
/// hints (`User-Agent` or process/app tag from `TrafficTracker`).
///
/// Separates `codex` (Codex CLI / Codex Desktop hitting `api.openai.com` or `chatgpt.com`) from
/// `chatgpt`, and `cursor` (hitting `api.anthropic.com` / `api.openai.com`) from `claude` / `chatgpt`.
pub fn classify_ai_product_with_hint(
    raw_host: &str,
    user_agent: Option<&str>,
    app_hint: Option<&str>,
) -> Option<&'static str> {
    let base = classify_ai_product(raw_host)?;
    let hint_lower = app_hint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let ua_lower = user_agent
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    let has_tag = |pred: fn(&str) -> bool| -> bool {
        hint_lower.as_deref().is_some_and(pred) || ua_lower.as_deref().is_some_and(pred)
    };

    if matches!(base, "chatgpt" | "codex") && has_tag(tag_mentions_codex) {
        return Some("codex");
    }
    if matches!(base, "claude" | "chatgpt" | "cursor") && has_tag(tag_mentions_cursor) {
        return Some("cursor");
    }
    if matches!(base, "gemini" | "antigravity") && has_tag(tag_mentions_antigravity) {
        return Some("antigravity");
    }
    if base == "claude" && has_tag(tag_mentions_claude_code) {
        return Some("claude");
    }
    Some(base)
}
