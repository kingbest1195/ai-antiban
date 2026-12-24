//! TLS-MITM error classification (`TlsUntrustedIssuer`), per-host cooldowns, and GeoIP cascade helpers.
//!
//! Strictly `Zero-MITM`: untrusted TLS certificates are NEVER accepted (`webpki-roots` stays active);
//! this module only classifies certificate-issuer rejections separately from network/timeout errors.

use std::collections::HashMap;
use std::error::Error as StdError;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use tokio_rustls::rustls::{CertificateError, Error as RustlsError};

use super::cascade_models::IpWhoIsResponse;
use super::exit_probe::parse_cloudflare_trace;
use super::resolver::NetworkResolver;
#[cfg(any(test, feature = "test-support"))]
use super::resolver::{CacheKey, direct_chained_fingerprint};
use super::{NetworkTelemetry, REQUEST_TIMEOUT_MS, current_timestamp};
use crate::auditor::seams::{HttpProbeOutcome, IpProbe};

pub(crate) const MITM_HOST_COOLDOWN: Duration = Duration::from_secs(60);
const MAX_COOLDOWN_ENTRIES: usize = 128;

pub(crate) fn host_port_key(url: &str) -> String {
    if let Ok(parsed) = url::Url::parse(url)
        && let Some(host) = parsed.host_str()
    {
        let host_lc = host.to_ascii_lowercase();
        return match parsed.port() {
            Some(port) => format!("{host_lc}:{port}"),
            None => host_lc,
        };
    }
    url.trim().to_ascii_lowercase()
}

fn is_untrusted_cert_err(cert_err: &CertificateError) -> bool {
    matches!(
        cert_err,
        CertificateError::UnknownIssuer
            | CertificateError::BadSignature
            | CertificateError::Other(_)
    )
}

fn has_untrusted_issuer_marker(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("unknownissuer")
        || lower.contains("unknown issuer")
        || lower.contains("invalid peer certificate")
        || lower.contains("self-signed certificate")
        || lower.contains("self signed certificate")
        || lower.contains("certificate verify failed")
        || lower.contains("badsignature")
        || (lower.contains("invalidcertificate") && lower.contains("issuer"))
}

/// Walks the `std::error::Error::source()` chain to classify untrusted TLS issuer errors
/// (e.g. antivirus HTTPS inspection / Kaspersky Root CA) separately from network/timeout failures.
pub(crate) fn is_tls_untrusted_issuer_error(err: &(dyn StdError + 'static)) -> bool {
    let mut cur: Option<&(dyn StdError + 'static)> = Some(err);
    let mut depth = 0usize;
    while let Some(e) = cur {
        if depth >= 16 {
            break;
        }
        if let Some(RustlsError::InvalidCertificate(cert_err)) = e.downcast_ref::<RustlsError>()
            && is_untrusted_cert_err(cert_err)
        {
            return true;
        }
        if has_untrusted_issuer_marker(&e.to_string()) {
            return true;
        }
        cur = e.source();
        depth += 1;
    }
    false
}

/// Classifies a `reqwest::Error` as `TlsUntrustedIssuer` (never true on timeouts).
pub(crate) fn is_reqwest_tls_mitm(err: &reqwest::Error) -> bool {
    if err.is_timeout() {
        return false;
    }
    is_tls_untrusted_issuer_error(err)
}

#[derive(Default)]
pub(crate) struct HostMitmCooldown {
    entries: Mutex<HashMap<String, Instant>>,
}

impl HostMitmCooldown {
    pub(crate) fn is_active(&self, key: &str, now: Instant) -> bool {
        let mut map = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        let Some(&until) = map.get(key) else {
            return false;
        };
        if now < until {
            true
        } else {
            map.remove(key);
            false
        }
    }

    pub(crate) fn record(&self, key: String, now: Instant, ttl: Duration) {
        let mut map = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        if map.len() >= MAX_COOLDOWN_ENTRIES {
            map.retain(|_, until| now < *until);
            if map.len() >= MAX_COOLDOWN_ENTRIES {
                map.clear();
            }
        }
        map.insert(key, now + ttl);
    }

    pub(crate) fn clear_prefix(&self, prefix: &str) {
        let mut map = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        map.retain(|k, _| !k.starts_with(prefix));
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn clear(&self) {
        let mut map = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        map.clear();
    }
}

static CASCADE_MITM_COOLDOWN: OnceLock<HostMitmCooldown> = OnceLock::new();

fn cascade_cooldown() -> &'static HostMitmCooldown {
    CASCADE_MITM_COOLDOWN.get_or_init(HostMitmCooldown::default)
}

#[cfg(any(test, feature = "test-support"))]
pub fn reset_cascade_mitm_cooldowns_for_test() {
    cascade_cooldown().clear();
}

pub(super) enum GeoQueryError {
    TlsMitm { host: String, message: String },
    Other(String),
}

pub(super) struct CascadeSuccess {
    pub(super) telemetry: NetworkTelemetry,
    pub(super) meta_blocked_by_tls_mitm: bool,
}

pub(super) struct CascadeFailure {
    pub(super) message: String,
    pub(super) tls_mitm_only: bool,
}

pub(super) async fn fetch_text_with_mitm_check(
    client: &reqwest::Client,
    scope: &str,
    url: &str,
) -> Result<String, GeoQueryError> {
    let host = host_port_key(url);
    let cd_key = format!("{scope}:{host}");
    let now = Instant::now();
    if cascade_cooldown().is_active(&cd_key, now) {
        return Err(GeoQueryError::TlsMitm {
            message: format!("{host} skipped (TLS-MITM cooldown)"),
            host,
        });
    }

    let resp = client.get(url).send().await.map_err(|e| {
        let msg = format_probe_reqwest_error(&e);
        if is_reqwest_tls_mitm(&e) {
            cascade_cooldown().record(cd_key.clone(), Instant::now(), MITM_HOST_COOLDOWN);
            GeoQueryError::TlsMitm {
                host: host.clone(),
                message: msg,
            }
        } else {
            GeoQueryError::Other(msg)
        }
    })?;

    resp.text().await.map_err(|e| {
        let msg = format_probe_reqwest_error(&e);
        if is_reqwest_tls_mitm(&e) {
            cascade_cooldown().record(cd_key, Instant::now(), MITM_HOST_COOLDOWN);
            GeoQueryError::TlsMitm { host, message: msg }
        } else {
            GeoQueryError::Other(msg)
        }
    })
}

pub(super) fn record_cascade_tls_mitm_diag(hosts: &[String], fallback_ok: bool) {
    if hosts.is_empty() {
        return;
    }
    let clean_hosts = hosts.join(",");
    let suffix = if fallback_ok {
        "fallback=1.1.1.1_ttl_15s"
    } else {
        "fallback=none_skip_dualstack_retry"
    };
    crate::diagnostics::record(
        "auditor",
        &format!("tls_mitm_detected hosts={clean_hosts} {suffix}"),
    );
}

use super::exit_probe::format_probe_reqwest_error;

impl NetworkResolver {
    #[cfg(test)]
    pub(super) async fn resolve_cached_or_fetch<F, Fut>(
        &self,
        key: CacheKey,
        fp: Option<u64>,
        force_refresh: bool,
        fetch: F,
    ) -> Result<NetworkTelemetry, String>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<NetworkTelemetry, String>>,
    {
        self.resolve_cached_or_fetch_meta(key, fp, force_refresh, || async {
            fetch().await.map(|t| (t, false))
        })
        .await
    }

    /// Resolve direct egress telemetry using a pluggable `IpProbe` (for offline tests with
    /// `Auditor::with_env`), honoring `cache[&None]` so pre-seeded `set_cached` telemetry works.
    pub async fn resolve_direct_via_probe(
        &self,
        probe: &dyn IpProbe,
        force_refresh: bool,
    ) -> Result<NetworkTelemetry, String> {
        self.resolve_cached_or_fetch_meta(None, None, force_refresh, || async {
            let limit = Duration::from_millis(REQUEST_TIMEOUT_MS);
            if let HttpProbeOutcome::Response {
                status: 200..=299,
                body,
            } = probe.get("https://ipwho.is/", limit).await
                && let Ok(parsed) = serde_json::from_str::<IpWhoIsResponse>(&body)
                && let (Some(ip), Some(cc)) = (parsed.ip, parsed.country_code)
            {
                let (asn, org, isp, hostname) = match parsed.connection {
                    Some(conn) => (conn.asn, conn.org, conn.isp, conn.domain),
                    None => (None, None, None, None),
                };
                return Ok((
                    NetworkTelemetry {
                        ip,
                        country_code: cc.to_uppercase(),
                        hostname,
                        asn,
                        org,
                        isp,
                        timezone: parsed.timezone.and_then(|tz| tz.id),
                        resolved_at: current_timestamp(),
                    },
                    false,
                ));
            }

            if let HttpProbeOutcome::Response {
                status: 200..=299,
                body,
            } = probe.get("https://1.1.1.1/cdn-cgi/trace", limit).await
                && let Some(trace) = parse_cloudflare_trace(&body)
                && let Some(cc) = trace.loc
            {
                return Ok((
                    NetworkTelemetry {
                        ip: trace.ip,
                        country_code: cc.to_uppercase(),
                        hostname: None,
                        asn: None,
                        org: None,
                        isp: None,
                        timezone: None,
                        resolved_at: current_timestamp(),
                    },
                    false,
                ));
            }

            Err("All offline geo probes failed".to_string())
        })
        .await
    }
}

#[cfg(any(test, feature = "test-support"))]
impl NetworkResolver {
    /// Test-only direct telemetry resolver parameterized by custom `[ipwhois, ipinfo, freeipapi, cf_trace]`
    /// URLs, exercising the exact `resolve_cached_or_fetch_meta`, `ipv4_client -> client` skip-on-MITM,
    /// and 15s-vs-2s TTL cache logic against local stubs.
    pub async fn resolve_direct_with_urls_for_test(
        &self,
        force_refresh: bool,
        urls: [&str; 4],
    ) -> Result<NetworkTelemetry, String> {
        let key: CacheKey = None;
        let fp = Some(direct_chained_fingerprint(None));
        self.resolve_cached_or_fetch_meta(key, fp, force_refresh, || async {
            match self
                .cascade_query_with_urls(&self.ipv4_client, "direct", urls)
                .await
            {
                Ok(s) => Ok((s.telemetry, s.meta_blocked_by_tls_mitm)),
                Err(e) if e.tls_mitm_only => Err(e.message),
                Err(_) => self
                    .cascade_query_with_urls(&self.client, "direct", urls)
                    .await
                    .map(|s| (s.telemetry, s.meta_blocked_by_tls_mitm))
                    .map_err(|e| e.message),
            }
        })
        .await
    }
}

#[cfg(test)]
#[path = "tls_mitm_tests.rs"]
mod tests;
