use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::auditor::geo_matrix::ProviderId;
use crate::proxy::http_forward::{
    MAX_HEAD_BYTES, ParsedRequest, RequestForm, find_head_end, parse_request, relay_exchange,
    split_authority,
};
use crate::proxy::pac::generate_pac_script;
use crate::proxy::upstream::{
    UpstreamStream, connect_chained_tcp, connect_via_chained_proxy, is_socks5_chained,
};
use crate::routing::RouteSelection;

use super::responses::{
    KILLSWITCH_MESSAGE, is_absolute_http_target, is_peer_gone, killswitch_engaged,
    killswitch_stopped, send_bad_gateway, send_forbidden, send_gateway_info, send_status,
};
use super::ssrf::validate_tunnel_target;
use super::{
    CHAINED_CONNECT_TIMEOUT_SECS, FIRST_REQUEST_TIMEOUT_SECS, PLAIN_HTTP_IDLE_TIMEOUT_SECS,
    ProxyServer,
};

impl ProxyServer {
    /// Builds the live PAC script excluding domains of any disabled providers.
    pub async fn build_pac_script(&self) -> String {
        let runtime_snap = crate::auditor::rules::runtime_provider_matrix_snapshot();
        let matrix_guard = self.auditor.rules.provider_matrix.read().await;
        let matrix = runtime_snap.as_deref().unwrap_or(&matrix_guard);
        let st = self.state.get_data().await;
        let domains = crate::proxy::pac::get_all_ai_domains_filtered_with_pac_options(
            matrix,
            &st.custom_ai_domains,
            &st.disabled_providers,
            crate::proxy::pac_options::PacFilterOptions {
                proxy_github_oauth: st.proxy_github_oauth,
                proxy_x_oauth: st.proxy_x_oauth,
                proxy_perplexity: st.v4.proxy_perplexity,
                creator_preset_enabled: st.v43.creator_preset_enabled,
            },
        );

        let gateway_port = self.bound_addr.port();
        let chained_proxy = crate::sysproxy::get_chained_proxy().filter(|cp| {
            let port = cp
                .rsplit_once(':')
                .and_then(|(_, p)| p.parse::<u16>().ok())
                .unwrap_or(0);
            port != gateway_port && port != 0
        });

        generate_pac_script(
            &domains,
            &self.bound_addr.to_string(),
            chained_proxy.as_deref(),
        )
    }

    pub(super) async fn handle_pac_request(
        &self,
        client: &mut TcpStream,
    ) -> Result<(), std::io::Error> {
        let pac_script = self.build_pac_script().await;

        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nCache-Control: no-store, no-cache, must-revalidate\r\nPragma: no-cache\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            pac_script.len(),
            pac_script
        );

        client.write_all(response.as_bytes()).await?;
        client.flush().await?;
        Ok(())
    }

    /// True for `/proxy.pac` / `/pac.js` asked of the gateway: origin-form, or an absolute URI whose
    /// authority is the gateway.
    pub(super) fn is_pac_target(&self, target: &str) -> bool {
        let path = if is_absolute_http_target(target) {
            let rest = &target[7..];
            let (authority, path) = match rest.find('/') {
                Some(i) => (&rest[..i], &rest[i..]),
                None => (rest, ""),
            };
            if !self.is_gateway_authority(authority) {
                return false;
            }
            path
        } else {
            target
        };
        path.starts_with("/proxy.pac")
            || path.contains("/proxy.pac")
            || path.starts_with("/pac.js")
            || path.contains("/pac.js")
    }

    /// True when `authority` (`host[:port]`) addresses this gateway (loopback name / address with
    /// the bound port).
    fn is_gateway_authority(&self, authority: &str) -> bool {
        let Some((host, port)) = split_authority(authority) else {
            return false;
        };
        if port.unwrap_or(80) != self.bound_addr.port() {
            return false;
        }
        host == "localhost"
            || host
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback() || ip == self.bound_addr.ip())
    }

    /// Plain HTTP forwarding (`GET http://host/path`, POST, HEAD, ...) for public non-AI hosts.
    /// Hosts of AI services are never forwarded this way: they work over HTTPS and must pass the
    /// gateway's policy (audit, route, gate). Requests addressed to the gateway itself are not
    /// forwarded (loop) and get the info page.
    pub(super) async fn handle_plain_http(
        &self,
        client: &mut TcpStream,
        first: &[u8],
        _peer_port: u16,
    ) -> Result<(), std::io::Error> {
        let mut buf = first.to_vec();
        let head_end = loop {
            if let Some(n) = find_head_end(&buf) {
                break n;
            }
            if buf.len() >= MAX_HEAD_BYTES {
                return send_status(
                    client,
                    "431 Request Header Fields Too Large",
                    "Request head is too large.",
                )
                .await;
            }
            let mut chunk = [0u8; 4096];
            let n = match tokio::time::timeout(
                Duration::from_secs(FIRST_REQUEST_TIMEOUT_SECS),
                client.read(&mut chunk),
            )
            .await
            {
                Ok(res) => res?,
                Err(_) => return Ok(()),
            };
            if n == 0 {
                return Ok(());
            }
            buf.extend_from_slice(&chunk[..n]);
        };

        let req = match parse_request(&buf[..head_end]) {
            Ok(r) => r,
            Err(e) => {
                let status = match e {
                    crate::proxy::http_forward::HeadError::Malformed(_) => "400 Bad Request",
                    crate::proxy::http_forward::HeadError::Unsupported(_) => "501 Not Implemented",
                };
                return send_status(client, status, e.message()).await;
            }
        };
        let (host, port) = (req.host.clone(), req.port);

        // A request for the gateway's own address: the info page, never a forward (no loop).
        let own_authority = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        if self.is_gateway_authority(&own_authority) {
            return send_gateway_info(client).await;
        }

        // Same policy as a CONNECT to this host: port, internal names, loopback / private IPs.
        // The port list (80 / 443 / 8443) is deliberately not widened for plain HTTP: the gateway
        // must not become a port scanner or a bridge to arbitrary local-style services.
        if let Err(reason) = validate_tunnel_target(&host, port, self.bound_addr.port()) {
            return send_forbidden(client, reason).await;
        }

        let st_snapshot = self.state.get_data().await;
        if !self
            .check_telemetry_shield_with(client, &host, st_snapshot.v4.claude_telemetry.profile)
            .await?
        {
            return Ok(());
        }
        if let Some(provider) = resolve_ai_host_provider(&host, &st_snapshot) {
            self.state
                .stats()
                .record_intercepted(&host, provider.as_str(), "BLOCKED", "??");
            self.ai_dna.record_intercepted_leak(&host);
            return send_forbidden(
                client,
                "AI services are reachable over HTTPS only: Zastava does not forward plain HTTP requests to them.",
            )
            .await;
        }

        if self.is_alias {
            return self
                .handle_alias_plain_http(client, &req, &buf[head_end..])
                .await;
        }

        if !crate::auditor::geo_matrix::is_payment_or_kyc_host(&host)
            && ProviderId::from_host(&host).is_none()
        {
            crate::proxy::domain_drift::observe_direct_host_for(
                &host,
                st_snapshot.v4.proxy_perplexity,
            );
        }
        self.state.stats().record_direct_bypassed_host(&host);
        self.forward_plain_http(client, &req, &buf[head_end..])
            .await
    }

    /// Connects to the chained proxy and sends the request head (`Absolute` for HTTP proxy,
    /// `Origin` inside a SOCKS5 tunnel for SOCKS5 proxy). `None` when there is no chained proxy
    /// or it cannot be reached (the caller then goes direct, once).
    async fn open_chained_plain(&self, req: &ParsedRequest) -> Option<TcpStream> {
        if self.upstream_redirect.is_some() {
            return None;
        }
        let gateway_port = self.bound_addr.port();
        let cp = self.transit.chained_proxy(gateway_port)?;
        let timeout = Duration::from_secs(CHAINED_CONNECT_TIMEOUT_SECS);
        if is_socks5_chained(&cp) {
            let Ok(UpstreamStream::Plain(mut s)) =
                connect_via_chained_proxy(&cp, &req.host, req.port, timeout, gateway_port).await
            else {
                return None;
            };
            s.write_all(&req.build_head(RequestForm::Origin))
                .await
                .ok()?;
            return Some(s);
        }
        let mut s = connect_chained_tcp(&cp, timeout, gateway_port).await.ok()?;
        s.write_all(&req.build_head(RequestForm::Absolute))
            .await
            .ok()?;
        Some(s)
    }

    async fn forward_plain_http(
        &self,
        client: &mut TcpStream,
        req: &ParsedRequest,
        body_prefix: &[u8],
    ) -> Result<(), std::io::Error> {
        // Scope `manual_killswitch` strictly to AI/payment/KYC hosts — never block or 503
        // non-AI plain HTTP traffic (Discord, PUBG, RDP). Shutdown still aborts transfers.
        let guard_kill = crate::auditor::geo_matrix::is_payment_or_kyc_host(&req.host);
        let mut kill_rx = self.guard.subscribe_killswitch();
        let mut shutdown_rx = self.guard.subscribe_shutdown_abort();
        if *shutdown_rx.borrow_and_update() || (guard_kill && *kill_rx.borrow_and_update()) {
            return send_status(client, "503 Service Unavailable", KILLSWITCH_MESSAGE).await;
        }

        // Through active Zastava Key for payment/KYC hosts first; otherwise chained proxy or direct.
        let pay_sel = if guard_kill {
            let st_snapshot = self.state.get_data().await;
            active_payment_route_selection(&self.state, &st_snapshot)
                .await
                .map(|(_, s)| s)
        } else {
            None
        };
        let mut upstream = match pay_sel {
            Some(sel) => match self.open_payment_plain_route(client, req, &sel).await? {
                Some(s) => s,
                None => return Ok(()),
            },
            None => match self.open_chained_plain(req).await {
                Some(s) => UpstreamStream::Plain(s),
                None => UpstreamStream::Plain(self.open_direct_plain(client, req).await?),
            },
        };

        // Transit traffic is not tied to the gate: a network re-check never cuts a transfer.
        // Non-AI traffic is not cut by `manual_killswitch` either; payment/KYC hosts and shutdown still cut it.
        let relay = relay_exchange(
            client,
            &mut upstream,
            &req.body,
            body_prefix,
            Duration::from_secs(PLAIN_HTTP_IDLE_TIMEOUT_SECS),
        );
        let res = if guard_kill {
            tokio::select! {
                res = relay => res,
                _ = killswitch_engaged(&mut kill_rx) => Err(killswitch_stopped()),
                _ = crate::proxy::guard::shutdown_aborted(&mut shutdown_rx) => Err(killswitch_stopped()),
            }
        } else {
            tokio::select! {
                res = relay => res,
                _ = crate::proxy::guard::shutdown_aborted(&mut shutdown_rx) => Err(killswitch_stopped()),
            }
        };
        match res {
            Err(e) if is_peer_gone(&e) => Ok(()),
            other => other,
        }
    }

    pub(super) async fn handle_payment_connect(
        &self,
        client: &mut TcpStream,
        host: &str,
        port: u16,
        st_snapshot: &crate::state::AppStateData,
        is_canary: bool,
    ) -> Result<(), std::io::Error> {
        let Some((matched_provider, pay_selection)) =
            active_payment_route_selection(&self.state, st_snapshot).await
        else {
            return self
                .tunnel_to_target(
                    client,
                    host,
                    port,
                    None,
                    &crate::routing::RouteSelection::Direct,
                )
                .await;
        };
        match &pay_selection {
            crate::routing::RouteSelection::Missing(id) => {
                return self
                    .refuse_route_down(
                        client,
                        host,
                        matched_provider,
                        id,
                        crate::routing::RouteDownReason::Missing,
                        None,
                        is_canary,
                    )
                    .await;
            }
            crate::routing::RouteSelection::Invalid(why) => {
                return self
                    .refuse_route_down(
                        client,
                        host,
                        matched_provider,
                        crate::routing::INVALID_PROFILE_ROUTE_ID,
                        crate::routing::RouteDownReason::Invalid,
                        Some(why),
                        is_canary,
                    )
                    .await;
            }
            crate::routing::RouteSelection::Route(r) => {
                if let Err(reason) = r.check_usable(crate::auditor::network::current_timestamp()) {
                    return self
                        .refuse_route_down(
                            client,
                            host,
                            matched_provider,
                            &r.id,
                            reason,
                            None,
                            is_canary,
                        )
                        .await;
                }
            }
            crate::routing::RouteSelection::Direct => {}
        }
        self.tunnel_to_target(client, host, port, Some(matched_provider), &pay_selection)
            .await
    }

    async fn open_direct_plain(
        &self,
        client: &mut TcpStream,
        req: &ParsedRequest,
    ) -> Result<TcpStream, std::io::Error> {
        let connected = if let Some(redirect_addr) = self.upstream_redirect {
            self.direct_connects.fetch_add(1, Ordering::SeqCst);
            TcpStream::connect(redirect_addr).await
        } else {
            self.connect_direct(&req.host, req.port).await
        };
        let mut s = match connected {
            Ok(s) => s,
            Err(e) => {
                let msg = format!("Failed to connect to target {}:{}: {e}", req.host, req.port);
                send_bad_gateway(client, &msg).await?;
                return Err(e);
            }
        };
        if let Err(e) = s.write_all(&req.build_head(RequestForm::Origin)).await {
            send_bad_gateway(client, "Failed to send the request to the target.").await?;
            return Err(e);
        }
        Ok(s)
    }

    async fn open_payment_plain_route(
        &self,
        client: &mut TcpStream,
        req: &ParsedRequest,
        sel: &RouteSelection,
    ) -> Result<Option<UpstreamStream>, std::io::Error> {
        let r = match sel {
            RouteSelection::Route(r) => r,
            RouteSelection::Direct => {
                return Ok(Some(UpstreamStream::Plain(
                    self.open_direct_plain(client, req).await?,
                )));
            }
            RouteSelection::Missing(_) | RouteSelection::Invalid(_) => {
                send_forbidden(client, "Payment route unavailable.").await?;
                return Ok(None);
            }
        };
        if let Err(reason) = r.check_usable(crate::auditor::network::current_timestamp()) {
            send_forbidden(client, reason.message()).await?;
            return Ok(None);
        }
        let gw_port = self.bound_addr.port();
        let chained = self.transit.chained_proxy(gw_port);
        let mut s = match self
            .connect_route_with_wake_retry(
                r,
                &req.host,
                req.port,
                super::route_retry_policy::route_entry_timeout(chained.as_deref()),
                gw_port,
                chained.as_deref(),
            )
            .await
        {
            Ok(s) => s,
            Err(e) => {
                let msg = format!(
                    "Payment route unreachable for {}:{}: {e}",
                    req.host, req.port
                );
                send_bad_gateway(client, &msg).await?;
                return Err(std::io::Error::other(msg));
            }
        };
        self.mark_route_reachable(&r.id);
        if let Err(e) = s.write_all(&req.build_head(RequestForm::Origin)).await {
            send_bad_gateway(client, "Failed to send the request to the target.").await?;
            return Err(e);
        }
        Ok(Some(s))
    }

    pub(super) async fn should_hold_studio_session(
        &self,
        provider: ProviderId,
        host: &str,
        report: &crate::auditor::RiskReport,
        st: &crate::state::AppStateData,
    ) -> bool {
        let studio_rule = self
            .auditor
            .rules
            .provider_matrix
            .read()
            .await
            .get_provider_rules("gemini")
            .is_some_and(|r| r.session_ip_stability_for_studio);
        crate::proxy::guard::should_hold_ai_studio_session(provider, host, report, st, studio_rule)
    }
}

pub(super) use super::connect_routing::{
    active_payment_route_selection, is_creator_or_custom_host, is_shared_or_custom_host,
    resolve_ai_host_provider, resolve_connect_provider,
};
