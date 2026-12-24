//! Egress IP HTTP probes with concurrent race, 60s TLS-MITM cooldown, and structured diagnostics.

use std::net::IpAddr;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use crate::auditor::network::tls_mitm::{
    HostMitmCooldown, MITM_HOST_COOLDOWN, host_port_key, is_reqwest_tls_mitm,
};

use super::diag;
use super::probe_mitm::{
    ProbeOutcome, clear_last_probe_outcome, get_test_probe_urls, record_last_probe_outcome,
};
use super::types::{Env, NetworkGuard};

const CF_TRACE_URL: &str = "https://1.1.1.1/cdn-cgi/trace";
const IPIFY_URL: &str = "https://api.ipify.org";

static PROBE_MITM_COOLDOWN: OnceLock<HostMitmCooldown> = OnceLock::new();

fn probe_cooldown() -> &'static HostMitmCooldown {
    PROBE_MITM_COOLDOWN.get_or_init(HostMitmCooldown::default)
}

pub(super) fn clear_guard_probe_mitm_cooldowns(guard: &NetworkGuard) {
    let prefix = format!("g:{}:", guard as *const NetworkGuard as usize);
    probe_cooldown().clear_prefix(&prefix);
}

#[cfg(any(test, feature = "test-support"))]
pub fn reset_probe_mitm_cooldowns_for_test() {
    probe_cooldown().clear();
    crate::auditor::network::tls_mitm::reset_cascade_mitm_cooldowns_for_test();
}

pub(super) fn build_probe_client(
    proxy: Option<reqwest::Proxy>,
) -> Result<reqwest::Client, reqwest::Error> {
    let mut builder = reqwest::Client::builder()
        .connect_timeout(Duration::from_millis(2500))
        .timeout(Duration::from_millis(4000))
        .tcp_nodelay(true)
        .pool_max_idle_per_host(0)
        .user_agent(crate::auditor::network::NEUTRAL_USER_AGENT);
    if let Some(p) = proxy {
        builder = builder.proxy(p);
    }
    builder.build()
}

enum SingleProbeResult {
    Ip(String),
    TlsMitm(String),
    NetworkError,
    CooldownHit(String),
}

fn parse_probe_body(is_trace: bool, text: &str) -> Option<String> {
    if is_trace {
        for line in text.lines() {
            if let Some(val) = line.strip_prefix("ip=") {
                let val = val.trim();
                if val.parse::<IpAddr>().is_ok() {
                    return Some(val.to_string());
                }
            }
        }
        None
    } else {
        let val = text.trim();
        val.parse::<IpAddr>().ok().map(|_| val.to_string())
    }
}

async fn probe_single_host(
    client: &reqwest::Client,
    scope: &str,
    url: &str,
    is_trace: bool,
) -> SingleProbeResult {
    let host = host_port_key(url);
    let cd_key = format!("{scope}:{host}");
    let now = Instant::now();
    if probe_cooldown().is_active(&cd_key, now) {
        return SingleProbeResult::CooldownHit(host);
    }

    let t0 = Instant::now();
    let label = if is_trace { "1.1.1.1" } else { "api.ipify.org" };
    let resp = match client.get(url).send().await {
        Ok(r) => r,
        Err(err) => {
            if is_reqwest_tls_mitm(&err) {
                probe_cooldown().record(cd_key, Instant::now(), MITM_HOST_COOLDOWN);
                diag::record_probe_failure(
                    label,
                    &format!("tls_mitm: {err}"),
                    t0.elapsed().as_millis(),
                    0,
                );
                return SingleProbeResult::TlsMitm(host);
            }
            diag::record_probe_failure(label, &err.to_string(), t0.elapsed().as_millis(), 0);
            return SingleProbeResult::NetworkError;
        }
    };

    let text = match resp.text().await {
        Ok(t) => t,
        Err(err) => {
            if is_reqwest_tls_mitm(&err) {
                probe_cooldown().record(cd_key, Instant::now(), MITM_HOST_COOLDOWN);
                diag::record_probe_failure(
                    label,
                    &format!("tls_mitm: {err}"),
                    t0.elapsed().as_millis(),
                    0,
                );
                return SingleProbeResult::TlsMitm(host);
            }
            diag::record_probe_failure(label, &err.to_string(), t0.elapsed().as_millis(), 0);
            return SingleProbeResult::NetworkError;
        }
    };

    if let Some(ip) = parse_probe_body(is_trace, &text) {
        return SingleProbeResult::Ip(ip);
    }

    let reason = if is_trace {
        "invalid trace body"
    } else {
        "invalid ipify body"
    };
    diag::record_probe_failure(label, reason, t0.elapsed().as_millis(), 0);
    SingleProbeResult::NetworkError
}

fn collect_probe_outcome(cf_res: SingleProbeResult, ipify_res: SingleProbeResult) -> ProbeOutcome {
    let mut outcome = ProbeOutcome::default();
    for res in [cf_res, ipify_res] {
        match res {
            SingleProbeResult::Ip(ip) => {
                if outcome.ip.is_none() {
                    outcome.ip = Some(ip);
                }
            }
            SingleProbeResult::TlsMitm(host) | SingleProbeResult::CooldownHit(host) => {
                if !outcome.tls_mitm_hosts.contains(&host) {
                    outcome.tls_mitm_hosts.push(host);
                }
            }
            SingleProbeResult::NetworkError => {
                outcome.network_error = true;
            }
        }
    }
    outcome
}

/// Races `trace_url` (`1.1.1.1`) and `ipify_url` (`api.ipify.org`) concurrently while enforcing
/// a 60s per-host cooldown on endpoints whose TLS certificate was issued by an untrusted CA.
#[cfg(any(test, feature = "test-support"))]
pub async fn probe_ip_urls(
    client: &reqwest::Client,
    trace_url: &str,
    ipify_url: &str,
) -> ProbeOutcome {
    probe_ip_urls_scoped(client, "standalone", trace_url, ipify_url).await
}

async fn probe_ip_urls_scoped(
    client: &reqwest::Client,
    scope: &str,
    trace_url: &str,
    ipify_url: &str,
) -> ProbeOutcome {
    let mut cf_fut = std::pin::pin!(probe_single_host(client, scope, trace_url, true));
    let mut ipify_fut = std::pin::pin!(probe_single_host(client, scope, ipify_url, false));
    let (cf_res, ipify_res) = tokio::select! {
        res = &mut cf_fut => match res {
            SingleProbeResult::Ip(ip) => {
                return ProbeOutcome {
                    ip: Some(ip),
                    tls_mitm_hosts: Vec::new(),
                    network_error: false,
                };
            }
            other => (other, ipify_fut.await),
        },
        res = &mut ipify_fut => match res {
            SingleProbeResult::Ip(ip) => {
                return ProbeOutcome {
                    ip: Some(ip),
                    tls_mitm_hosts: Vec::new(),
                    network_error: false,
                };
            }
            other => (cf_fut.await, other),
        },
    };
    collect_probe_outcome(cf_res, ipify_res)
}

impl NetworkGuard {
    pub(super) async fn probe_ip_outcome(&self) -> ProbeOutcome {
        let local_proxy = crate::auditor::network::NetworkResolver::effective_local_proxy_url();
        self.probe_ip_outcome_with_proxy(local_proxy).await
    }

    pub(super) async fn probe_ip_outcome_with_proxy(
        &self,
        local_proxy: Option<String>,
    ) -> ProbeOutcome {
        let proxied = match local_proxy {
            Some(cp) => {
                let cached = {
                    let cache = self
                        .chained_client
                        .lock()
                        .unwrap_or_else(|p| p.into_inner());
                    cache
                        .as_ref()
                        .filter(|(cached_cp, _)| *cached_cp == cp)
                        .map(|(_, client)| client.clone())
                };
                if let Some(client) = cached {
                    Some(client)
                } else {
                    reqwest::Proxy::all(&cp).ok().and_then(|proxy| {
                        let client = build_probe_client(Some(proxy)).ok()?;
                        let mut cache = self
                            .chained_client
                            .lock()
                            .unwrap_or_else(|p| p.into_inner());
                        *cache = Some((cp, client.clone()));
                        Some(client)
                    })
                }
            }
            None => {
                let mut cache = self
                    .chained_client
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                *cache = None;
                None
            }
        };
        let scope_kind = if proxied.is_some() {
            "chained"
        } else {
            "direct"
        };
        let scope = format!("g:{}:{scope_kind}", self as *const NetworkGuard as usize);
        let client = proxied.as_ref().unwrap_or(&self.client);
        if let Some((trace_url, ipify_url)) = get_test_probe_urls(self) {
            probe_ip_urls_scoped(client, &scope, &trace_url, &ipify_url).await
        } else {
            probe_ip_urls_scoped(client, &scope, CF_TRACE_URL, IPIFY_URL).await
        }
    }

    pub(super) async fn probe(&self, env: &Env) -> Option<String> {
        match &env.probe {
            Some(probe) => {
                clear_last_probe_outcome(self);
                probe().await
            }
            None => {
                let outcome = self.probe_ip_outcome().await;
                let ip = outcome.ip.clone();
                record_last_probe_outcome(self, outcome);
                ip
            }
        }
    }
}

#[cfg(test)]
#[path = "probe_http_tests.rs"]
mod tests;
