//! Zero-MITM SNI/Host telemetry shield for Claude Code and Claude Desktop (§9.1, §9.2).
//!
//! Runs before route selection in `connect.rs`, `alias.rs`, and `http_handler.rs`: returns an
//! immediate `403 Forbidden` and increments `telemetry_blocked_count` without triggering
//! `AlertWindow` or `ai_dna.record_intercepted_leak`.

use tokio::net::TcpStream;

use crate::state::ClaudeTelemetryProfile;

use super::ProxyServer;
use super::responses::send_forbidden;

const SAFE_EXACT_OR_SUBDOMAIN: &[&str] = &[
    "browser-intake-datadoghq.com",
    "browser-intake-us5-datadoghq.com",
    "http-intake.logs.datadoghq.com",
    "api.segment.io",
    "api.honeycomb.io",
];

const SAFE_SENTRY_INGEST_BASES: &[&str] = &[
    "ingest.sentry.io",
    "ingest.us.sentry.io",
    "ingest.de.sentry.io",
];

const STRICT_EXTRA_EXACT_OR_SUBDOMAIN: &[&str] = &[
    "statsig.anthropic.com",
    "statsigapi.net",
    "api.statsig.com",
    "featuregates.org",
];

fn normalize_host(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn matches_host_or_subdomain(host: &str, base: &str) -> bool {
    host == base
        || (host.len() > base.len()
            && host.ends_with(base)
            && host.as_bytes()[host.len() - base.len() - 1] == b'.')
}

/// Returns `true` when `host` must be blocked under `profile` (`Safe` or `Strict`).
///
/// Explicitly preserves `api.anthropic.com`, `sentry.io`, and `api.sentry.io` so Anthropic
/// inference and user Sentry MCP servers never break.
pub fn should_block_host(raw_host: &str, profile: ClaudeTelemetryProfile) -> bool {
    if !profile.is_active() {
        return false;
    }
    let host = normalize_host(raw_host);
    if host.is_empty() {
        return false;
    }
    if host == "api.anthropic.com" || host == "sentry.io" || host == "api.sentry.io" {
        return false;
    }
    if SAFE_SENTRY_INGEST_BASES
        .iter()
        .any(|base| matches_host_or_subdomain(&host, base))
    {
        return true;
    }
    if SAFE_EXACT_OR_SUBDOMAIN
        .iter()
        .any(|base| matches_host_or_subdomain(&host, base))
    {
        return true;
    }
    if profile == ClaudeTelemetryProfile::Strict
        && STRICT_EXTRA_EXACT_OR_SUBDOMAIN
            .iter()
            .any(|base| matches_host_or_subdomain(&host, base))
    {
        return true;
    }
    false
}

impl ProxyServer {
    /// Returns the number of telemetry requests blocked by the network shield.
    pub fn telemetry_blocked_count(&self) -> u64 {
        self.state.stats().telemetry_blocked_count()
    }

    /// Checks the telemetry shield for `host` under the current `ClaudeTelemetryProfile`.
    /// Returns `Ok(true)` if allowed, `Ok(false)` if blocked (`403 Forbidden` already sent).
    pub(super) async fn check_telemetry_shield(
        &self,
        client: &mut TcpStream,
        host: &str,
    ) -> Result<bool, std::io::Error> {
        let profile = self.state.get_data().await.v4.claude_telemetry.profile;
        self.check_telemetry_shield_with(client, host, profile)
            .await
    }

    /// Variant of [`Self::check_telemetry_shield`] using an already-fetched `profile`.
    pub(super) async fn check_telemetry_shield_with(
        &self,
        client: &mut TcpStream,
        host: &str,
        profile: ClaudeTelemetryProfile,
    ) -> Result<bool, std::io::Error> {
        if !should_block_host(host, profile) {
            return Ok(true);
        }
        self.state.stats().record_telemetry_blocked();
        send_forbidden(client, "Blocked by Zastava Claude Telemetry Shield.").await?;
        Ok(false)
    }
}
