//! Entry-node HTTP client builders and cascading geo-telemetry queries.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

#[cfg(test)]
pub(super) use super::cascade_models::{parse_as_org, pick_freeipapi_timezone};
use super::cascade_sources::{
    DEFAULT_CASCADE_URLS, query_cloudflare_trace, query_freeipapi, query_ipinfo, query_ipwhois,
};
use super::exit_probe::format_probe_reqwest_error;
use super::resolver::NetworkResolver;
use super::tls_mitm::{
    CascadeFailure, CascadeSuccess, GeoQueryError, record_cascade_tls_mitm_diag,
};
use super::{NEUTRAL_USER_AGENT, NetworkTelemetry, REQUEST_TIMEOUT_MS, ROUTE_REQUEST_TIMEOUT_MS};
use crate::routing::net::resolve_entry_checked;
use crate::routing::{Entry, EntryProto, Route};
use crate::state::UpstreamProxyConfig;

/// Builds a `reqwest::Client` that routes all traffic through a legacy single upstream proxy.
/// The upstream host must be an IP literal here (no name resolution takes place).
pub fn build_upstream_client(cfg: &UpstreamProxyConfig) -> Result<reqwest::Client, String> {
    let route = Route::from_legacy(cfg, 0)
        .ok_or_else(|| format!("Unsupported upstream proxy protocol: {}", cfg.protocol))?;
    let entry = route.entries.first().ok_or("route has no entries")?;
    let ip: IpAddr = entry
        .host
        .parse()
        .map_err(|_| "The legacy upstream client needs an IP address".to_string())?;
    let builder = entry_client_builder(entry, SocketAddr::new(ip, entry.port))?;
    builder.build().map_err(|e| {
        format!(
            "Failed to build proxy reqwest client: {}",
            format_probe_reqwest_error(&e)
        )
    })
}

fn url_host(host: &str) -> String {
    if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

/// reqwest builder going through `entry`, mirroring the gateway transport. `addr` is the entry
/// address that was already resolved and checked: the client connects to it and never resolves the
/// entry name on its own.
/// * `socks5` -> `socks5h://` (target names resolved by the node, like the gateway's ATYP=domain);
/// * `http`   -> `http://` proxy with `Proxy-Authorization: Basic`;
/// * `https`  -> `https://` proxy: reqwest 0.12 (`rustls-tls`, webpki roots) opens TLS to the proxy
///   with full certificate verification and ALPN http/1.1, then sends `CONNECT` with Basic auth.
///   The proxy URL host is the TLS server name and a DNS override pins it to `addr`.
///
/// Credentials never go into error messages.
fn entry_client_builder(entry: &Entry, addr: SocketAddr) -> Result<reqwest::ClientBuilder, String> {
    entry_client_builder_with(entry, addr, REQUEST_TIMEOUT_MS, 0, false)
}

fn entry_client_builder_with(
    entry: &Entry,
    addr: SocketAddr,
    timeout_ms: u64,
    pool_idle_per_host: usize,
    force_http_plain: bool,
) -> Result<reqwest::ClientBuilder, String> {
    let eff_proto = if force_http_plain {
        EntryProto::Http
    } else {
        entry.proto
    };
    let scheme = match eff_proto {
        EntryProto::Socks5 => "socks5h",
        EntryProto::Http => "http",
        EntryProto::Https => "https",
    };
    let url_name = match eff_proto {
        EntryProto::Https => url_host(entry.tls_server_name()),
        _ => url_host(&addr.ip().to_string()),
    };
    let mut proxy_url = url::Url::parse(&format!("{scheme}://{url_name}:{}", addr.port()))
        .map_err(|_| "Invalid entry address for the audit client".to_string())?;

    if eff_proto == EntryProto::Socks5 {
        // reqwest takes SOCKS credentials from the URL userinfo only, and requires
        // `url.password().is_some()` (even `Some("")`) or it silently drops SOCKS5 auth.
        if let Some(u) = entry.username.as_deref() {
            proxy_url
                .set_username(u)
                .map_err(|_| "Invalid entry username".to_string())?;
            proxy_url
                .set_password(Some(entry.password.as_deref().unwrap_or("")))
                .map_err(|_| "Invalid entry password".to_string())?;
        }
    }

    let mut proxy = reqwest::Proxy::all(proxy_url.as_str())
        .map_err(|_| format!("Failed to configure {scheme} entry proxy for the audit client"))?;
    if eff_proto != EntryProto::Socks5
        && let Some(u) = entry.username.as_deref()
    {
        proxy = proxy.basic_auth(u, entry.password.as_deref().unwrap_or(""));
    }

    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_millis(timeout_ms))
        .pool_max_idle_per_host(pool_idle_per_host)
        .user_agent(NEUTRAL_USER_AGENT)
        .proxy(proxy);
    if eff_proto == EntryProto::Https {
        let name = entry.tls_server_name();
        if name.parse::<IpAddr>().is_err() {
            builder = builder.resolve(name, addr);
        }
    }
    Ok(builder)
}

async fn build_entry_client_with(
    entry: &Entry,
    allow_local: bool,
    gateway_port: u16,
    timeout_ms: u64,
    pool_idle_per_host: usize,
) -> Result<reqwest::Client, String> {
    if let Some(cp) = crate::sysproxy::get_chained_proxy().filter(|cp| {
        !crate::sysproxy::is_gateway_host_port(cp, (gateway_port > 0).then_some(gateway_port))
    }) && let Some(relay_addr) =
        super::entry_relay::spawn_entry_relay(entry, &cp, allow_local, gateway_port).await?
    {
        let ip_literal_https =
            entry.proto == EntryProto::Https && entry.tls_server_name().parse::<IpAddr>().is_ok();
        return entry_client_builder_with(
            entry,
            relay_addr,
            timeout_ms,
            pool_idle_per_host,
            ip_literal_https,
        )?
        .build()
        .map_err(|e| {
            format!(
                "Failed to build chained audit client: {}",
                format_probe_reqwest_error(&e)
            )
        });
    }
    let addr = checked_entry_addr(entry, allow_local, gateway_port).await?;
    entry_client_builder_with(entry, addr, timeout_ms, pool_idle_per_host, false)?
        .build()
        .map_err(|e| {
            format!(
                "Failed to build audit client: {}",
                format_probe_reqwest_error(&e)
            )
        })
}

/// Audit client going through the given route entry (same entry the gateway uses). The entry host
/// is resolved here, every address is checked against the entry policy (see
/// [`crate::routing::net`]) and the client is pinned to the checked address.
/// Uses extended routed timeouts and keep-alive connection pooling within the audit pass.
pub async fn build_entry_client(
    entry: &Entry,
    allow_local: bool,
    gateway_port: u16,
) -> Result<reqwest::Client, String> {
    build_entry_client_with(
        entry,
        allow_local,
        gateway_port,
        ROUTE_REQUEST_TIMEOUT_MS,
        4,
    )
    .await
}

/// Builds a one-shot `reqwest::Client` routed through `route` (trying entries in order) with
/// an explicit request timeout. Reuses [`entry_client_builder_with`] and chained-proxy relay.
pub async fn build_route_client(
    route: &Route,
    gateway_port: u16,
    timeout: Duration,
) -> Result<reqwest::Client, String> {
    if route.entries.is_empty() {
        return Err("route has no entry nodes".to_string());
    }
    let allow_local = route.allows_local_entries();
    let timeout_ms = u64::try_from(timeout.as_millis().max(1)).unwrap_or(u64::MAX);
    let mut last_err = "route has no usable entry nodes".to_string();
    for entry in &route.entries {
        match build_entry_client_with(entry, allow_local, gateway_port, timeout_ms, 0).await {
            Ok(client) => return Ok(client),
            Err(err) => last_err = err,
        }
    }
    Err(last_err)
}

pub(super) fn format_checked_entry_error(endpoint: &str, err: &std::io::Error) -> String {
    if err.kind() == std::io::ErrorKind::PermissionDenied {
        format!("Entry node {endpoint} rejected: {err}")
    } else {
        format!("Entry node {endpoint} DNS lookup failed: {err}")
    }
}

async fn checked_entry_addr(
    entry: &Entry,
    allow_local: bool,
    gateway_port: u16,
) -> Result<SocketAddr, String> {
    let addrs = resolve_entry_checked(entry, allow_local, gateway_port)
        .await
        .map_err(|e| format_checked_entry_error(&entry.endpoint(), &e))?;
    addrs
        .first()
        .copied()
        .ok_or_else(|| format!("Entry {} did not resolve", entry.endpoint()))
}

/// Test-only: same as [`build_entry_client`] but trusting an extra root (local TLS stub).
#[cfg(test)]
pub(super) async fn build_entry_client_with_root(
    entry: &Entry,
    root: reqwest::Certificate,
) -> Result<reqwest::Client, String> {
    let addr = checked_entry_addr(entry, true, 0).await?;
    entry_client_builder(entry, addr)?
        .add_root_certificate(root)
        .build()
        .map_err(|e| format!("Failed to build audit client: {e}"))
}

const CASCADE_STAGGER: Duration = Duration::from_millis(900);
const CASCADE_PROBE_TIMEOUT: Duration = Duration::from_millis(4500);
const ROUTE_CASCADE_PROBE_TIMEOUT: Duration =
    Duration::from_millis(super::ROUTE_CASCADE_PROBE_TIMEOUT_MS);

pub(super) fn effective_cascade_probe_timeout(
    scope: &str,
    has_chained_proxy: bool,
    fake_ip_tun_active: bool,
) -> Duration {
    if scope == "route" || has_chained_proxy || fake_ip_tun_active {
        ROUTE_CASCADE_PROBE_TIMEOUT
    } else {
        CASCADE_PROBE_TIMEOUT
    }
}

impl NetworkResolver {
    fn active_chained_fp(&self) -> u64 {
        let gw = self.gateway_port();
        let cp = crate::sysproxy::get_chained_proxy()
            .filter(|cp| !crate::sysproxy::is_gateway_host_port(cp, (gw > 0).then_some(gw)));
        super::resolver::direct_chained_fingerprint(cp.as_deref())
    }

    pub(crate) async fn client_for_route(&self, route: &Route) -> Option<reqwest::Client> {
        let chained_fp = self.active_chained_fp();
        if let Some(cached) = self.get_cached_route_client(route, chained_fp).await {
            return Some(cached);
        }
        let allow_local = route.allows_local_entries();
        let gateway_port = self.gateway_port();
        for entry in &route.entries {
            if let Ok(client) = build_entry_client(entry, allow_local, gateway_port).await {
                self.set_cached_route_client(route, chained_fp, client.clone())
                    .await;
                return Some(client);
            }
        }
        None
    }

    pub(super) async fn cascade_via_route(&self, route: &Route) -> Result<CascadeSuccess, String> {
        if route.entries.is_empty() {
            return Err("route has no entry nodes".to_string());
        }
        let mut errors = Vec::new();
        let allow_local = route.allows_local_entries();
        let gateway_port = self.gateway_port();
        let chained_fp = self.active_chained_fp();
        for (i, entry) in route.entries.iter().enumerate() {
            let res = match build_entry_client(entry, allow_local, gateway_port).await {
                Ok(client) => {
                    self.set_cached_route_client(route, chained_fp, client.clone())
                        .await;
                    self.cascade_query_detailed(&client, "route")
                        .await
                        .map_err(|e| e.message)
                }
                Err(e) => Err(e),
            };
            match res {
                Ok(t) => return Ok(t),
                Err(e) => errors.push(format!("entry #{} {}: {e}", i + 1, entry.endpoint())),
            }
        }
        Err(format!("Route egress lookup failed: {}", errors.join("; ")))
    }

    pub(super) async fn cascade_query_detailed(
        &self,
        client: &reqwest::Client,
        scope: &str,
    ) -> Result<CascadeSuccess, CascadeFailure> {
        self.cascade_query_with_urls(client, scope, DEFAULT_CASCADE_URLS)
            .await
    }

    pub(super) async fn cascade_query_with_urls(
        &self,
        client: &reqwest::Client,
        scope: &str,
        urls: [&str; 4],
    ) -> Result<CascadeSuccess, CascadeFailure> {
        let mut errors = Vec::new();
        let mut tls_mitm_hosts: Vec<String> = Vec::new();
        let mut geo_other_errors = 0usize;
        let mut no_meta_fallback: Option<NetworkTelemetry> = None;
        let mut best_meta_without_tz: Option<NetworkTelemetry> = None;
        let mut set: tokio::task::JoinSet<(&'static str, Result<NetworkTelemetry, GeoQueryError>)> =
            tokio::task::JoinSet::new();

        let probe_timeout = effective_cascade_probe_timeout(
            scope,
            self.active_chained_fp() != 0,
            super::is_fake_ip_tun_observed(),
        );
        let spawn_source = |set: &mut tokio::task::JoinSet<_>, idx: usize| {
            let c = client.clone();
            let sc = scope.to_string();
            let u = urls[idx].to_string();
            set.spawn(async move {
                let name = match idx {
                    0 => "ipwho.is",
                    1 => "ipinfo.io",
                    _ => "freeipapi.com",
                };
                let res = match idx {
                    0 => tokio::time::timeout(probe_timeout, query_ipwhois(&c, &sc, &u)).await,
                    1 => tokio::time::timeout(probe_timeout, query_ipinfo(&c, &sc, &u)).await,
                    _ => tokio::time::timeout(probe_timeout, query_freeipapi(&c, &sc, &u)).await,
                };
                (
                    name,
                    match res {
                        Ok(inner) => inner,
                        Err(_) => Err(GeoQueryError::Other(format!("{name} timed out"))),
                    },
                )
            });
        };

        let mut next_idx = 0usize;
        spawn_source(&mut set, next_idx);
        next_idx += 1;

        while !set.is_empty() || next_idx < 3 {
            let has_more = next_idx < 3;
            tokio::select! {
                joined = set.join_next(), if !set.is_empty() => {
                    match joined {
                        Some(Ok((_name, Ok(mut t)))) if t.has_provider_metadata() => {
                            if let Some(mut best) = best_meta_without_tz.take() {
                                if let Some(tz) = t.timezone.take() {
                                    best.timezone = Some(tz);
                                    return Ok(CascadeSuccess {
                                        telemetry: best,
                                        meta_blocked_by_tls_mitm: false,
                                    });
                                }
                                best_meta_without_tz = Some(best);
                            } else if t.timezone.is_some() {
                                return Ok(CascadeSuccess {
                                    telemetry: t,
                                    meta_blocked_by_tls_mitm: false,
                                });
                            } else if let Some(tz) = no_meta_fallback
                                .as_ref()
                                .and_then(|f| f.timezone.clone())
                            {
                                t.timezone = Some(tz);
                                return Ok(CascadeSuccess {
                                    telemetry: t,
                                    meta_blocked_by_tls_mitm: false,
                                });
                            } else {
                                best_meta_without_tz = Some(t);
                            }
                        }
                        Some(Ok((_name, Ok(t)))) => {
                            if let Some(tz) = t.timezone.as_ref()
                                && let Some(mut best) = best_meta_without_tz.take()
                            {
                                best.timezone = Some(tz.clone());
                                return Ok(CascadeSuccess {
                                    telemetry: best,
                                    meta_blocked_by_tls_mitm: false,
                                });
                            }
                            if no_meta_fallback.is_none() {
                                no_meta_fallback = Some(t);
                            }
                        }
                        Some(Ok((name, Err(GeoQueryError::TlsMitm { host, message })))) => {
                            if !tls_mitm_hosts.contains(&host) {
                                tls_mitm_hosts.push(host);
                            }
                            errors.push(format!("{name} tls_mitm: {message}"));
                        }
                        Some(Ok((name, Err(GeoQueryError::Other(e))))) => {
                            geo_other_errors += 1;
                            errors.push(format!("{name} failed: {e}"));
                        }
                        Some(Err(e)) => {
                            geo_other_errors += 1;
                            errors.push(format!("geo task failed: {e}"));
                        }
                        None => {}
                    }
                    if next_idx < 3 {
                        spawn_source(&mut set, next_idx);
                        next_idx += 1;
                    }
                }
                _ = tokio::time::sleep(CASCADE_STAGGER), if has_more => {
                    spawn_source(&mut set, next_idx);
                    next_idx += 1;
                }
            }
        }

        if let Some(t) = best_meta_without_tz {
            return Ok(CascadeSuccess {
                telemetry: t,
                meta_blocked_by_tls_mitm: false,
            });
        }

        if let Some(t) = no_meta_fallback {
            let meta_blocked = !tls_mitm_hosts.is_empty();
            if meta_blocked {
                record_cascade_tls_mitm_diag(&tls_mitm_hosts, true);
            }
            return Ok(CascadeSuccess {
                telemetry: t,
                meta_blocked_by_tls_mitm: meta_blocked,
            });
        }

        // 4. Last resort (no ASN/ISP/org): 1.1.1.1/cdn-cgi/trace
        let mut cf_was_tls_mitm = false;
        match tokio::time::timeout(
            probe_timeout,
            query_cloudflare_trace(client, scope, urls[3]),
        )
        .await
        {
            Ok(Ok(t)) => {
                let meta_blocked = !tls_mitm_hosts.is_empty();
                if meta_blocked {
                    record_cascade_tls_mitm_diag(&tls_mitm_hosts, true);
                }
                return Ok(CascadeSuccess {
                    telemetry: t,
                    meta_blocked_by_tls_mitm: meta_blocked,
                });
            }
            Ok(Err(GeoQueryError::TlsMitm { host, message })) => {
                cf_was_tls_mitm = true;
                if !tls_mitm_hosts.contains(&host) {
                    tls_mitm_hosts.push(host);
                }
                errors.push(format!("1.1.1.1/cdn-cgi/trace tls_mitm: {message}"));
            }
            Ok(Err(GeoQueryError::Other(e))) => {
                errors.push(format!("1.1.1.1/cdn-cgi/trace failed: {e}"));
            }
            Err(_) => errors.push("1.1.1.1/cdn-cgi/trace timed out".to_string()),
        }

        let tls_mitm_only = cf_was_tls_mitm
            && !tls_mitm_hosts.is_empty()
            && (geo_other_errors == 0 || tls_mitm_hosts.len() >= 2);
        if tls_mitm_only {
            record_cascade_tls_mitm_diag(&tls_mitm_hosts, false);
        }
        Err(CascadeFailure {
            message: format!("All geo resolvers failed: {}", errors.join("; ")),
            tls_mitm_only,
        })
    }
}
