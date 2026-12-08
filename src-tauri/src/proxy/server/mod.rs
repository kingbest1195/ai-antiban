mod alias;
mod cancel;
mod cancel_detecting;
pub mod checkout_guard;
mod connect;
mod connect_hold;
mod connect_routing;
mod http_handler;
mod responses;
mod route_audit;
mod route_guard;
mod route_retry_policy;
mod ssrf;
pub mod telemetry_shield;
mod tunnel;
mod tunnel_relay;
mod vpn_conflict;

pub use checkout_guard::{CheckoutGuardState, invalidate_all_checkout_guards};
#[cfg(any(test, feature = "test-support"))]
pub use route_audit::RouteReportCache;
pub use route_audit::invalidate_all_route_reports;

pub use ssrf::{
    DEFAULT_PROXY_PORT, FALLBACK_PROXY_PORT, embedded_ipv4, is_forbidden_ip, is_internal_hostname,
    is_tun_fake_ip, parse_host_port, validate_tunnel_target,
};

use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

use crate::auditor::Auditor;
use crate::auditor::geo_matrix::ProviderId;
use crate::proxy::guard::NetworkGuard;
use crate::proxy::hold_queue::{DEFAULT_HOLD_TTL_SECS, HoldQueue};
use crate::proxy::transit::Transit;
use crate::state::{AiDnaStore, AppState};
use tauri::Manager;

use responses::{is_absolute_http_target, send_gateway_info};

#[cfg(test)]
use crate::proxy::guard::Gate;
#[cfg(test)]
use crate::proxy::hold_queue::HoldResolution;
#[cfg(test)]
use std::net::IpAddr;

const FIRST_REQUEST_TIMEOUT_SECS: u64 = 10;
const UPSTREAM_CONNECT_TIMEOUT_SECS: u64 = 15;
/// A plain HTTP exchange with no byte from either side for this long is abandoned. Not applied to
/// CONNECT tunnels (long downloads, SSH and the like may be silent).
const PLAIN_HTTP_IDLE_TIMEOUT_SECS: u64 = 60;
/// Connect (+ CONNECT handshake) timeout for the chained proxy; after it transit traffic falls
/// back to a direct connection once.
const CHAINED_CONNECT_TIMEOUT_SECS: u64 = 8;
pub const MAX_CONCURRENT_CONNECTIONS: usize = 1024;
pub const HALF_CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_secs(45);
/// Extended half-close drain timeout when the client closed its write side and is waiting on a
/// slow server response (e.g. long thinking / streaming AI turns).
pub const HALF_CLOSE_SERVER_DRAIN_TIMEOUT: Duration = Duration::from_secs(300);
/// Per-entry connect timeout when tunneling through a route (DNS + direct + optional chained fallback).
const ROUTE_ENTRY_TIMEOUT_SECS: u64 = 12;
/// The crash-test canary is only reported as PROTECTED when its route really carries a tunnel.
const CANARY_PROBE_TIMEOUT_MS: u64 = 2500;
const CANARY_PROBE_HOST: &str = "1.1.1.1";
/// Stats verdict for connections refused because their route is down (fail-closed).
pub const VERDICT_ROUTE_DOWN: &str = "ROUTE_DOWN";

/// Payload of the `route://unavailable` event (no secrets).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RouteUnavailablePayload {
    pub route_id: String,
    pub provider: String,
    /// `disabled` | `expired` | `no_entries` | `missing` | `unreachable`
    pub reason: String,
    pub message: String,
    #[serde(default)]
    pub vpn_conflict: Option<String>,
}

#[cfg(any(test, feature = "test-support"))]
type RouteRecoveredHook = Arc<dyn Fn(&str) + Send + Sync>;

/// Payload of the `route://recovered` event.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RouteRecoveredPayload {
    pub route_id: String,
}

/// How an established tunnel reacts to the network guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TunnelPolicy {
    /// Direct traffic: frozen while the gate is closed, aborted on network change or kill-switch.
    FollowGate,
    /// Routed traffic (fixed exit): only the manual kill-switch stops it.
    KillSwitchOnly,
    // Both policies additionally end when the provider's routing changes (see `RouteWatch`).
}

pub struct ProxyServer {
    pub bound_addr: SocketAddr,
    listener: std::sync::Mutex<Option<TcpListener>>,
    auditor: Auditor,
    state: AppState,
    pub ai_dna: AiDnaStore,
    pub hold_queue: Arc<HoldQueue>,
    pub guard: Arc<NetworkGuard>,
    pub coverage: Arc<crate::proxy::CoverageTracker>,
    pub checkout_guard: Arc<CheckoutGuardState>,
    app_handle: Option<tauri::AppHandle>,
    pub upstream_redirect: Option<SocketAddr>,
    conn_limiter: Arc<Semaphore>,
    route_alerts: Arc<std::sync::Mutex<route_retry_policy::RouteAlertThrottle>>,
    route_reports: Arc<route_audit::RouteReportCache>,
    direct_connects: AtomicU64,
    /// Outbound side for transit (non-AI) traffic: DNS cache, Happy Eyeballs, chained proxy.
    transit: Arc<Transit>,
    hold_ttl: Duration,
    started_at: Instant,
    startup_grace: Duration,
    is_alias: bool,
    alias_route_id: Option<String>,
    alias_provider: Option<ProviderId>,
    alias_stop_rx: Option<tokio::sync::watch::Receiver<bool>>,
    #[cfg(any(test, feature = "test-support"))]
    route_tls_override: Option<Arc<tokio_rustls::rustls::ClientConfig>>,
    #[cfg(any(test, feature = "test-support"))]
    half_close_drain_timeout: Duration,
    #[cfg(any(test, feature = "test-support"))]
    route_recovered_hook: Option<RouteRecoveredHook>,
}

impl Drop for ProxyServer {
    fn drop(&mut self) {
        if self.is_alias {
            crate::core::net_safety::unregister_alias_port(self.bound_addr.port());
        }
    }
}

impl ProxyServer {
    /// Attempts to bind to 127.0.0.1:8899, with fallback to 8900 or ephemeral port.
    pub async fn bind(
        auditor: Auditor,
        state: AppState,
        hold_queue: Arc<HoldQueue>,
        app_handle: Option<tauri::AppHandle>,
    ) -> Result<Self, std::io::Error> {
        let listener = match TcpListener::bind(format!("127.0.0.1:{DEFAULT_PROXY_PORT}")).await {
            Ok(l) => l,
            Err(_) => match TcpListener::bind(format!("127.0.0.1:{FALLBACK_PROXY_PORT}")).await {
                Ok(l) => l,
                Err(_) => TcpListener::bind("127.0.0.1:0").await?,
            },
        };

        let bound_addr = listener.local_addr()?;
        auditor.resolver.set_gateway_port(bound_addr.port());
        let coverage = Arc::new(crate::proxy::CoverageTracker::new());
        coverage.set_gateway_addr(bound_addr);
        let ai_dna = app_handle
            .as_ref()
            .and_then(|h| h.try_state::<AiDnaStore>())
            .map(|s| s.inner().clone())
            .unwrap_or_else(AiDnaStore::new_in_memory);

        let guard = Arc::new(NetworkGuard::new());
        guard.set_ai_dna(ai_dna.clone());

        Ok(Self {
            bound_addr,
            listener: std::sync::Mutex::new(Some(listener)),
            auditor,
            state,
            ai_dna,
            hold_queue,
            guard,
            coverage,
            checkout_guard: Arc::new(CheckoutGuardState::new()),
            app_handle,
            upstream_redirect: None,
            conn_limiter: Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS)),
            route_alerts: Arc::new(std::sync::Mutex::new(
                route_retry_policy::RouteAlertThrottle::default(),
            )),
            route_reports: Arc::new(route_audit::RouteReportCache::default()),
            direct_connects: AtomicU64::new(0),
            transit: Arc::new(Transit::system()),
            hold_ttl: Duration::from_secs(DEFAULT_HOLD_TTL_SECS),
            started_at: Instant::now(),
            startup_grace: Duration::from_secs(4),
            is_alias: false,
            alias_route_id: None,
            alias_provider: None,
            alias_stop_rx: None,
            #[cfg(any(test, feature = "test-support"))]
            route_tls_override: None,
            #[cfg(any(test, feature = "test-support"))]
            half_close_drain_timeout: HALF_CLOSE_DRAIN_TIMEOUT,
            #[cfg(any(test, feature = "test-support"))]
            route_recovered_hook: None,
        })
    }

    /// Binds to an ephemeral port (127.0.0.1:0) for isolated integration testing.
    pub async fn bind_ephemeral(
        auditor: Auditor,
        state: AppState,
        hold_queue: Arc<HoldQueue>,
        upstream_redirect: Option<SocketAddr>,
    ) -> Result<Self, std::io::Error> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let bound_addr = listener.local_addr()?;
        auditor.resolver.set_gateway_port(bound_addr.port());
        let coverage = Arc::new(crate::proxy::CoverageTracker::new());
        coverage.set_gateway_addr(bound_addr);

        let guard = Arc::new(NetworkGuard::new());
        let ai_dna = AiDnaStore::new_in_memory();
        guard.set_ai_dna(ai_dna.clone());
        Ok(Self {
            bound_addr,
            listener: std::sync::Mutex::new(Some(listener)),
            auditor,
            state,
            ai_dna,
            hold_queue,
            guard,
            coverage,
            checkout_guard: Arc::new(CheckoutGuardState::new()),
            app_handle: None,
            upstream_redirect,
            conn_limiter: Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS)),
            route_alerts: Arc::new(std::sync::Mutex::new(
                route_retry_policy::RouteAlertThrottle::default(),
            )),
            route_reports: Arc::new(route_audit::RouteReportCache::default()),
            direct_connects: AtomicU64::new(0),
            transit: Arc::new(Transit::system()),
            hold_ttl: Duration::from_secs(DEFAULT_HOLD_TTL_SECS),
            started_at: Instant::now(),
            startup_grace: Duration::ZERO,
            is_alias: false,
            alias_route_id: None,
            alias_provider: None,
            alias_stop_rx: None,
            #[cfg(any(test, feature = "test-support"))]
            route_tls_override: None,
            #[cfg(any(test, feature = "test-support"))]
            half_close_drain_timeout: HALF_CLOSE_DRAIN_TIMEOUT,
            #[cfg(any(test, feature = "test-support"))]
            route_recovered_hook: None,
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_hold_ttl(mut self, ttl: Duration) -> Self {
        self.hold_ttl = ttl;
        self
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_startup_grace(mut self, grace: Duration) -> Self {
        self.startup_grace = grace;
        self
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_route_tls_config(mut self, cfg: Arc<tokio_rustls::rustls::ClientConfig>) -> Self {
        self.route_tls_override = Some(cfg);
        self
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_max_concurrent_connections(mut self, max: usize) -> Self {
        self.conn_limiter = Arc::new(Semaphore::new(max));
        self
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_half_close_drain_timeout(mut self, timeout: Duration) -> Self {
        self.half_close_drain_timeout = timeout;
        self
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_route_recovered_hook(mut self, hook: RouteRecoveredHook) -> Self {
        self.route_recovered_hook = Some(hook);
        self
    }

    /// Replaces the outbound side for transit traffic (test seam: resolver, dialer, clock and
    /// chained proxy are injected; the SSRF policy itself is not part of it).
    pub fn with_transit(mut self, transit: Transit) -> Self {
        self.transit = Arc::new(transit);
        self
    }

    /// Overrides the AI DNA store (test seam for verifying proxy hooks).
    pub fn with_ai_dna(mut self, ai_dna: AiDnaStore) -> Self {
        self.ai_dna = ai_dna;
        self
    }

    /// Binds a dedicated loopback alias listener for a Clean Room profile, preferring
    /// `preferred_port` (if given and free) and falling back to an ephemeral port (`127.0.0.1:0`).
    pub async fn bind_alias_on(
        &self,
        bound_route_id: Option<String>,
        alias_provider: Option<ProviderId>,
        preferred_port: Option<u16>,
        alias_stop_rx: Option<tokio::sync::watch::Receiver<bool>>,
    ) -> Result<Self, std::io::Error> {
        let listener = match preferred_port.filter(|&p| p != 0) {
            Some(port) => match TcpListener::bind(("127.0.0.1", port)).await {
                Ok(l) => l,
                Err(_) => TcpListener::bind("127.0.0.1:0").await?,
            },
            None => TcpListener::bind("127.0.0.1:0").await?,
        };
        let bound_addr = listener.local_addr()?;
        crate::core::net_safety::register_alias_port(bound_addr.port());
        Ok(Self {
            bound_addr,
            listener: std::sync::Mutex::new(Some(listener)),
            auditor: self.auditor.clone(),
            state: self.state.clone(),
            ai_dna: self.ai_dna.clone(),
            hold_queue: Arc::clone(&self.hold_queue),
            guard: Arc::clone(&self.guard),
            coverage: Arc::clone(&self.coverage),
            checkout_guard: Arc::clone(&self.checkout_guard),
            app_handle: self.app_handle.clone(),
            upstream_redirect: self.upstream_redirect,
            conn_limiter: Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS)),
            route_alerts: Arc::clone(&self.route_alerts),
            route_reports: Arc::clone(&self.route_reports),
            direct_connects: AtomicU64::new(0),
            transit: Arc::clone(&self.transit),
            hold_ttl: self.hold_ttl,
            started_at: self.started_at,
            startup_grace: self.startup_grace,
            is_alias: true,
            alias_route_id: bound_route_id,
            alias_provider,
            alias_stop_rx,
            #[cfg(any(test, feature = "test-support"))]
            route_tls_override: self.route_tls_override.clone(),
            #[cfg(any(test, feature = "test-support"))]
            half_close_drain_timeout: self.half_close_drain_timeout,
            #[cfg(any(test, feature = "test-support"))]
            route_recovered_hook: self.route_recovered_hook.clone(),
        })
    }

    pub async fn bind_alias(&self, bound_route_id: Option<String>) -> Result<Self, std::io::Error> {
        self.bind_alias_on(bound_route_id, None, None, None).await
    }

    /// Number of direct (non-routed) outbound connections attempted, including the test redirect.
    pub fn direct_connect_count(&self) -> u64 {
        self.direct_connects.load(Ordering::SeqCst)
    }

    /// Runs the proxy accept loop in the background.
    pub async fn run(self: Arc<Self>) {
        // Move TcpListener out so stopping the accept loop drops the listening socket immediately
        // even while active handle_connection tasks still hold Arc<ProxyServer>.
        let Some(listener) = self
            .listener
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        else {
            return;
        };
        let mut stop_rx = self.alias_stop_rx.clone();
        loop {
            let accept_res = tokio::select! {
                res = listener.accept() => res,
                _ = cancel::wait_optional_stop(&mut stop_rx) => return,
            };
            match accept_res {
                Ok((stream, client_addr)) => {
                    let permit = match Arc::clone(&self.conn_limiter).try_acquire_owned() {
                        Ok(p) => p,
                        Err(_) => {
                            eprintln!(
                                "Proxy connection limit reached, returning 503 to {client_addr}"
                            );
                            tokio::spawn(async move {
                                let mut stream = stream;
                                let _ = tokio::time::timeout(Duration::from_secs(2), async {
                                    let mut discard = [0u8; 1024];
                                    let _ = stream.try_read(&mut discard);
                                    let _ = responses::send_status(
                                        &mut stream,
                                        "503 Service Unavailable",
                                        "Превышен лимит одновременных подключений шлюза Заставы.",
                                    )
                                    .await;
                                    let _ = stream.try_read(&mut discard);
                                    let _ = stream.shutdown().await;
                                })
                                .await;
                            });
                            continue;
                        }
                    };
                    let server = Arc::clone(&self);
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Err(err) = server.handle_connection(stream, client_addr).await {
                            eprintln!("Proxy connection error from {client_addr}: {err}");
                        }
                    });
                }
                Err(e) => {
                    eprintln!("Proxy accept error: {e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }

    async fn handle_connection(
        &self,
        mut client: TcpStream,
        client_addr: SocketAddr,
    ) -> Result<(), std::io::Error> {
        let mut buffer = [0u8; 4096];
        let bytes_read = match tokio::time::timeout(
            Duration::from_secs(FIRST_REQUEST_TIMEOUT_SECS),
            client.read(&mut buffer),
        )
        .await
        {
            Ok(res) => res?,
            Err(_) => return Ok(()), // idle / slow client: drop silently
        };
        if bytes_read == 0 {
            return Ok(());
        }

        let request_str = String::from_utf8_lossy(&buffer[..bytes_read]);
        let mut lines = request_str.lines();
        let request_line = match lines.next() {
            Some(l) => l,
            None => return Ok(()),
        };

        let user_agent = lines
            .find(|line| line.to_ascii_lowercase().starts_with("user-agent:"))
            .and_then(|line| line.split_once(':').map(|(_, v)| v.trim().to_string()));

        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let target = parts.next().unwrap_or("");

        // 1. Route GET /proxy.pac or /pac.js (supports relative "/proxy.pac" or full "http://127.0.0.1:8899/proxy.pac").
        // An absolute URI counts only when it points at the gateway itself: a request for some
        // other site's /proxy.pac is plain HTTP to forward.
        if method == "GET" && self.is_pac_target(target) {
            // A PAC download is counted apart from AI requests.
            self.coverage.record_incoming(
                client_addr.port(),
                user_agent,
                crate::proxy::coverage::TrafficKind::PacFetch,
            );
            return self.handle_pac_request(&mut client).await;
        }

        // 2. Route CONNECT <host>:<port>
        if method == "CONNECT" {
            return self
                .handle_connect_request(&mut client, target, client_addr.port(), user_agent)
                .await;
        }

        // 3. Absolute-form request (`GET http://host/path`): plain HTTP through the gateway.
        if is_absolute_http_target(target) {
            return self
                .handle_plain_http(&mut client, &buffer[..bytes_read], client_addr.port())
                .await;
        }

        // 4. Generic HTTP health / info response: only for requests to the gateway itself
        // (origin-form `GET /` and the like).
        send_gateway_info(&mut client).await
    }
}

#[cfg(test)]
#[path = "../server_tests/mod.rs"]
mod tests;
