//! Loopback-only HTTP client for the `mihomo` Clash REST API (`127.0.0.1:<port>`).
//!
//! Strictly rejects non-loopback controller URLs, disables proxy chaining (`no_proxy`), and
//! authenticates via per-session Bearer `secret` without exposing secrets in `Debug` or errors.

use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use reqwest::Client;
use serde::{Deserialize, Serialize};
use url::Url;

use super::backend::TunnelError;
use super::failover::{DEFAULT_HEALTHCHECK_URL, FALLBACK_HEALTHCHECK_URL};

pub use super::clash_api_sync::patch_tun_enabled_sync;

const CLASH_API_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) const CLASH_TUN_PATCH_TIMEOUT: Duration = Duration::from_millis(1500);

/// Latest latency sample from Clash `/proxies/{group}` `history`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClashProxyHistoryEntry {
    #[serde(default)]
    pub delay: u32,
}

/// Active proxy group state returned by `GET /proxies/{group}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClashGroupStatus {
    pub group_name: String,
    pub group_type: String,
    pub now: Option<String>,
    pub all: Vec<String>,
    #[serde(default)]
    pub alive: Option<bool>,
    #[serde(default)]
    pub delay_ms: Option<u32>,
}

impl ClashGroupStatus {
    /// Returns true if the group reports healthy (`alive != Some(false)`) with an active node.
    pub fn is_healthy(&self) -> bool {
        self.alive.unwrap_or(true) && self.now.as_deref().is_some_and(|n| !n.trim().is_empty())
    }
}

#[derive(Debug, Deserialize)]
struct ConnectionsResponse {
    #[serde(default)]
    connections: Vec<ClashConnectionEntry>,
}

#[derive(Debug, Deserialize)]
struct ClashConnectionEntry {
    id: String,
    #[serde(default)]
    metadata: ClashConnectionMetadata,
}

#[derive(Debug, Default, Deserialize)]
struct ClashConnectionMetadata {
    #[serde(default)]
    host: String,
    #[serde(default, rename = "destinationIP")]
    destination_ip: String,
}

#[derive(Debug, Deserialize)]
struct ProxyDelayResponse {
    #[serde(default)]
    delay: Option<u32>,
    #[serde(default)]
    message: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawProxyGroupResponse {
    #[serde(default)]
    name: String,
    #[serde(default, rename = "type")]
    group_type: String,
    #[serde(default)]
    now: Option<String>,
    #[serde(default)]
    all: Vec<String>,
    #[serde(default)]
    alive: Option<bool>,
    #[serde(default)]
    history: Vec<ClashProxyHistoryEntry>,
}

/// Loopback-only Clash REST API client.
#[derive(Clone)]
pub struct ClashApiClient {
    base_url: String,
    secret: String,
    client: Client,
}

impl fmt::Debug for ClashApiClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClashApiClient")
            .field("base_url", &self.base_url)
            .field(
                "secret",
                &if self.secret.is_empty() {
                    "<empty>"
                } else {
                    "***"
                },
            )
            .finish()
    }
}

impl ClashApiClient {
    /// Creates a loopback-only client from a controller URL (e.g. `http://127.0.0.1:19090`).
    /// Rejects any non-`http` scheme, missing port, hostname, or non-loopback IP address.
    pub fn new(base_url: &str, secret: impl Into<String>) -> Result<Self, TunnelError> {
        let parsed = Url::parse(base_url.trim())
            .map_err(|e| TunnelError::InvalidConfig(format!("invalid controller URL: {e}")))?;
        if parsed.scheme() != "http" {
            return Err(TunnelError::InvalidConfig(
                "controller URL must use http:// on loopback".to_string(),
            ));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(TunnelError::InvalidConfig(
                "controller URL must not embed credentials".to_string(),
            ));
        }
        let host_str = parsed
            .host_str()
            .ok_or_else(|| TunnelError::InvalidConfig("controller URL missing host".to_string()))?;
        let trimmed_host = host_str.trim_start_matches('[').trim_end_matches(']');
        let ip: IpAddr = trimmed_host.parse().map_err(|_| {
            TunnelError::InvalidConfig(format!(
                "controller host must be a loopback IP literal, got '{host_str}'"
            ))
        })?;
        if !ip.is_loopback() {
            return Err(TunnelError::InvalidConfig(format!(
                "non-loopback controller address rejected: {ip}"
            )));
        }
        let port = parsed.port().ok_or_else(|| {
            TunnelError::InvalidConfig("controller URL must specify an explicit port".to_string())
        })?;
        if port == 0 {
            return Err(TunnelError::InvalidConfig(
                "controller port must be non-zero".to_string(),
            ));
        }

        let normalized_base = match ip {
            IpAddr::V4(v4) => format!("http://{v4}:{port}"),
            IpAddr::V6(v6) => format!("http://[{v6}]:{port}"),
        };

        let client = Client::builder()
            .no_proxy()
            .timeout(CLASH_API_TIMEOUT)
            .build()
            .map_err(|e| TunnelError::ClashApiError(format!("http client init failed: {e}")))?;

        Ok(Self {
            base_url: normalized_base,
            secret: secret.into(),
            client,
        })
    }

    /// Convenience constructor for `http://127.0.0.1:<port>`.
    pub fn from_loopback_port(port: u16, secret: impl Into<String>) -> Result<Self, TunnelError> {
        Self::new(&format!("http://127.0.0.1:{port}"), secret)
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    fn endpoint_url(&self, segments: &[&str]) -> Result<Url, TunnelError> {
        let mut url = Url::parse(&self.base_url)
            .map_err(|e| TunnelError::InvalidConfig(format!("invalid base url: {e}")))?;
        {
            let mut segs = url.path_segments_mut().map_err(|_| {
                TunnelError::InvalidConfig("cannot append path segments to base url".to_string())
            })?;
            for seg in segments {
                segs.push(seg);
            }
        }
        Ok(url)
    }

    fn apply_auth(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if self.secret.is_empty() {
            req
        } else {
            req.bearer_auth(&self.secret)
        }
    }

    /// Hot-reloads the `mihomo` configuration (`PUT /configs?force=true`) without restarting TUN.
    ///
    /// Wraps the document in `{"payload": "<config>"}` as required by `mihomo` REST API
    /// (sending raw YAML/JSON returns HTTP 204 and is silently ignored by `mihomo`).
    pub async fn put_config_force(&self, payload_json: &str) -> Result<(), TunnelError> {
        let url = format!("{}/configs?force=true", self.base_url);
        let wrapped_body = serde_json::json!({ "payload": payload_json }).to_string();
        let resp = self
            .apply_auth(
                self.client
                    .put(url)
                    .header(reqwest::header::CONTENT_TYPE, "application/json")
                    .body(wrapped_body),
            )
            .send()
            .await
            .map_err(|e| TunnelError::ClashApiError(format!("PUT /configs failed: {e}")))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(TunnelError::ClashApiError(format!(
                "PUT /configs?force=true returned HTTP {status}: {body}"
            )));
        }
        Ok(())
    }

    /// Toggles `mihomo` TUN dynamically (`PATCH /configs` with `{"tun":{"enable":...}}`)
    /// using a 1.5s timeout so graceful shutdown never stalls.
    pub async fn patch_tun_enabled(&self, enabled: bool) -> Result<(), TunnelError> {
        let url = format!("{}/configs", self.base_url);
        let body = serde_json::json!({ "tun": { "enable": enabled } }).to_string();
        let resp = self
            .apply_auth(
                self.client
                    .patch(url)
                    .timeout(CLASH_TUN_PATCH_TIMEOUT)
                    .header(reqwest::header::CONTENT_TYPE, "application/json")
                    .body(body),
            )
            .send()
            .await
            .map_err(|e| TunnelError::ClashApiError(format!("PATCH /configs failed: {e}")))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let resp_body = resp.text().await.unwrap_or_default();
            return Err(TunnelError::ClashApiError(format!(
                "PATCH /configs returned HTTP {status}: {resp_body}"
            )));
        }
        Ok(())
    }

    /// Closes active connections (`GET /connections` -> `DELETE /connections/{id}`) whose target
    /// host matches any entry in `hosts` (exact match or subdomain suffix).
    pub async fn reset_connections_for_hosts(
        &self,
        hosts: &[String],
    ) -> Result<usize, TunnelError> {
        let normalized_targets: Vec<String> = hosts
            .iter()
            .map(|h| h.trim().trim_start_matches('.').to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect();
        if normalized_targets.is_empty() {
            return Ok(0);
        }

        let list_url = format!("{}/connections", self.base_url);
        let resp = self
            .apply_auth(self.client.get(list_url))
            .send()
            .await
            .map_err(|e| TunnelError::ClashApiError(format!("GET /connections failed: {e}")))?;

        if !resp.status().is_success() {
            let status = resp.status();
            return Err(TunnelError::ClashApiError(format!(
                "GET /connections returned HTTP {status}"
            )));
        }

        let parsed: ConnectionsResponse = resp.json().await.map_err(|e| {
            TunnelError::ClashApiError(format!("invalid GET /connections payload: {e}"))
        })?;

        let mut closed = 0usize;
        for conn in parsed.connections {
            let host = conn.metadata.host.trim().to_ascii_lowercase();
            let dest_ip = conn.metadata.destination_ip.trim().to_ascii_lowercase();
            let matched = normalized_targets.iter().any(|target| {
                host_matches_target(&host, target) || (!dest_ip.is_empty() && dest_ip == *target)
            });
            if !matched {
                continue;
            }
            if conn.id.trim().is_empty() || conn.id.contains('/') || conn.id.contains("..") {
                continue;
            }
            let del_url = self.endpoint_url(&["connections", &conn.id])?;
            let del_resp = self
                .apply_auth(self.client.delete(del_url))
                .send()
                .await
                .map_err(|e| {
                    TunnelError::ClashApiError(format!(
                        "DELETE /connections/{} failed: {e}",
                        conn.id
                    ))
                })?;
            if del_resp.status().is_success() {
                closed += 1;
            } else {
                let status = del_resp.status();
                return Err(TunnelError::ClashApiError(format!(
                    "DELETE /connections/{} returned HTTP {status}",
                    conn.id
                )));
            }
        }

        Ok(closed)
    }

    /// Queries the current active node and failover list of `group` (`GET /proxies/{group}`).
    pub async fn get_group_status(&self, group: &str) -> Result<ClashGroupStatus, TunnelError> {
        let trimmed = group.trim();
        if trimmed.is_empty() {
            return Err(TunnelError::InvalidConfig(
                "proxy group name must not be empty".to_string(),
            ));
        }
        let url = self.endpoint_url(&["proxies", trimmed])?;

        let resp = self
            .apply_auth(self.client.get(url))
            .send()
            .await
            .map_err(|e| TunnelError::ClashApiError(format!("GET /proxies failed: {e}")))?;

        if !resp.status().is_success() {
            let status = resp.status();
            return Err(TunnelError::ClashApiError(format!(
                "GET /proxies/{trimmed} returned HTTP {status}"
            )));
        }

        let raw: RawProxyGroupResponse = resp.json().await.map_err(|e| {
            TunnelError::ClashApiError(format!("invalid GET /proxies response: {e}"))
        })?;
        Ok(ClashGroupStatus {
            group_name: if raw.name.is_empty() {
                trimmed.to_string()
            } else {
                raw.name
            },
            group_type: raw.group_type,
            now: raw.now,
            all: raw.all,
            alive: raw.alive,
            delay_ms: raw.history.last().map(|h| h.delay),
        })
    }

    /// Switches the active node of selector/fallback group `group` (`PUT /proxies/{group}`).
    pub async fn select_proxy_node(&self, group: &str, node: &str) -> Result<(), TunnelError> {
        let trimmed_group = group.trim();
        if trimmed_group.is_empty() {
            return Err(TunnelError::InvalidConfig(
                "proxy group name must not be empty".to_string(),
            ));
        }
        let trimmed_node = node.trim();
        if trimmed_node.is_empty() {
            return Err(TunnelError::InvalidConfig(
                "proxy node name must not be empty".to_string(),
            ));
        }
        let url = self.endpoint_url(&["proxies", trimmed_group])?;
        let payload = serde_json::json!({ "name": trimmed_node }).to_string();
        let resp = self
            .apply_auth(
                self.client
                    .put(url)
                    .header(reqwest::header::CONTENT_TYPE, "application/json")
                    .body(payload),
            )
            .send()
            .await
            .map_err(|e| TunnelError::ClashApiError(format!("PUT /proxies failed: {e}")))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(TunnelError::ClashApiError(format!(
                "PUT /proxies/{trimmed_group} returned HTTP {status}: {body}"
            )));
        }
        Ok(())
    }

    /// Measures latency (ms) of a single proxy node via `GET /proxies/{name}/delay`,
    /// falling back from Google `generate_204` to Cloudflare `generate_204` if the primary probe fails.
    pub async fn test_proxy_delay(
        &self,
        proxy_name: &str,
        timeout_ms: u32,
    ) -> Result<u32, TunnelError> {
        let trimmed = proxy_name.trim();
        if trimmed.is_empty() {
            return Err(TunnelError::InvalidConfig(
                "proxy node name must not be empty".to_string(),
            ));
        }
        let clamped_timeout = timeout_ms.clamp(250, 15_000);
        match self
            .test_proxy_delay_url(trimmed, clamped_timeout, DEFAULT_HEALTHCHECK_URL)
            .await
        {
            Ok(ms) => Ok(ms),
            Err(primary_err) => self
                .test_proxy_delay_url(trimmed, clamped_timeout, FALLBACK_HEALTHCHECK_URL)
                .await
                .map_err(|_| primary_err),
        }
    }

    async fn test_proxy_delay_url(
        &self,
        trimmed: &str,
        clamped_timeout: u32,
        probe_url: &str,
    ) -> Result<u32, TunnelError> {
        let mut url = self.endpoint_url(&["proxies", trimmed, "delay"])?;
        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("timeout", &clamped_timeout.to_string());
            pairs.append_pair("url", probe_url);
        }
        let req_timeout = Duration::from_millis(u64::from(clamped_timeout).saturating_add(1_500))
            .max(CLASH_API_TIMEOUT);
        let resp = self
            .apply_auth(self.client.get(url).timeout(req_timeout))
            .send()
            .await
            .map_err(|e| TunnelError::ClashApiError(format!("GET /proxies/delay failed: {e}")))?;

        let status = resp.status();
        let parsed: Option<ProxyDelayResponse> = resp.json().await.ok();
        if !status.is_success() {
            let msg = parsed
                .and_then(|p| p.message)
                .unwrap_or_else(|| format!("HTTP {status}"));
            return Err(TunnelError::ClashApiError(format!(
                "GET /proxies/{trimmed}/delay failed: {msg}"
            )));
        }
        parsed.and_then(|p| p.delay).ok_or_else(|| {
            TunnelError::ClashApiError("missing delay field in response".to_string())
        })
    }
}

fn host_matches_target(host: &str, target: &str) -> bool {
    if host.is_empty() || target.is_empty() {
        return false;
    }
    if host == target {
        return true;
    }
    host.strip_suffix(target)
        .is_some_and(|prefix| prefix.ends_with('.'))
}
