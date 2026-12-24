//! Per-profile loopback alias routing (P0 Zero Non-AI Split-IP Leak).
//!
//! Traffic arriving on a profile alias listener NEVER falls back to `transit_tunnel` or
//! `RouteSelection::Direct`. All AI and non-AI `CONNECT` and `plain HTTP` requests route
//! strictly through `alias_route_id` (or `FollowGate` when explicitly bound to `DIRECT_ROUTE_ID`).

use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use crate::auditor::geo_matrix::ProviderId;
use crate::auditor::network::current_timestamp;
use crate::proxy::guard::{Gate, shutdown_aborted};
use crate::proxy::http_forward::{ParsedRequest, RequestForm, relay_exchange};
use crate::proxy::upstream::UpstreamStream;
use crate::routing::{DIRECT_ROUTE_ID, Route, RouteDownReason, RouteSelection};

use super::cancel::{
    alias_route_changed, alias_route_is_stale, wait_alias_route_stale,
    wait_optional_alias_route_stale, wait_optional_stop,
};
use super::responses::{
    KILLSWITCH_MESSAGE, is_peer_gone, killswitch_engaged, killswitch_stopped, send_bad_gateway,
    send_canary_intercepted, send_forbidden, send_routing_changed, send_status,
};
use super::route_retry_policy::{is_single_entry_custom_socks5, route_entry_timeout};
use super::tunnel_relay::pump;
use super::{
    PLAIN_HTTP_IDLE_TIMEOUT_SECS, ProxyServer, TunnelPolicy, UPSTREAM_CONNECT_TIMEOUT_SECS,
};

const ALIAS_CUSTOM_SOCKS5_TIMEOUT_SECS: u64 = 15;

fn alias_route_connect_timeout(route: &Route, chained_proxy: Option<&str>) -> Duration {
    if is_single_entry_custom_socks5(route) {
        Duration::from_secs(ALIAS_CUSTOM_SOCKS5_TIMEOUT_SECS)
    } else {
        route_entry_timeout(chained_proxy)
    }
}

fn is_target_level_socks5_rejection(err: &std::io::Error) -> bool {
    let msg = err.to_string();
    msg.contains("SOCKS5 connect failed:")
        && (msg.contains("(code: 0x04)") || msg.contains("(code: 0x05)"))
}

impl ProxyServer {
    pub(super) async fn resolve_alias_selection(
        &self,
    ) -> Result<RouteSelection, (RouteDownReason, String)> {
        let Some(route_id) = self.alias_route_id.as_deref() else {
            return Err((RouteDownReason::Missing, "unassigned".to_string()));
        };
        if route_id == DIRECT_ROUTE_ID {
            return Ok(RouteSelection::Direct);
        }
        let Some(route) = self.state.get_route(route_id).await else {
            return Err((RouteDownReason::Missing, route_id.to_string()));
        };
        if let Err(reason) = route.check_usable(current_timestamp()) {
            return Err((reason, route.id));
        }
        Ok(RouteSelection::Route(route))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn handle_alias_connect(
        &self,
        client: &mut TcpStream,
        host: &str,
        port: u16,
        provider_opt: Option<ProviderId>,
        is_canary: bool,
        peer_port: u16,
        user_agent: Option<&str>,
    ) -> Result<(), std::io::Error> {
        if !self.check_telemetry_shield(client, host).await? {
            return Ok(());
        }
        if self.guard.is_manual_killswitch() {
            if is_canary {
                return send_canary_intercepted(client).await;
            }
            return send_forbidden(
                client,
                "Network kill-switch is engaged in Zastava: alias traffic is stopped.",
            )
            .await;
        }

        if !self.check_checkout_guard(client, host).await? {
            return Ok(());
        }

        let provider = provider_opt.or(self.alias_provider);
        let mut routing_rx = self.state.subscribe_routing();
        let mut stop_rx = self.alias_stop_rx.clone();
        let selection = match self.resolve_alias_selection().await {
            Ok(sel) => sel,
            Err((reason, route_id)) => {
                return self
                    .refuse_route_down_scoped(
                        client, host, provider, &route_id, reason, None, is_canary,
                    )
                    .await;
            }
        };

        match selection {
            RouteSelection::Route(r) => {
                let gw_port = self.main_gateway_port();
                let chained = self.transit.chained_proxy(gw_port);
                let Some(route_res) = self
                    .race_alias_connect(
                        client,
                        Some(&r),
                        &mut routing_rx,
                        &mut stop_rx,
                        is_canary,
                        false,
                        Box::pin(self.connect_route_with_wake_retry(
                            &r,
                            host,
                            port,
                            alias_route_connect_timeout(&r, chained.as_deref()),
                            gw_port,
                            chained.as_deref(),
                        )),
                    )
                    .await?
                else {
                    return Ok(());
                };
                let mut target = match route_res {
                    Ok(s) => s,
                    Err(e) => {
                        if is_target_level_socks5_rejection(&e) {
                            let sanitized =
                                crate::diagnostics::sanitize_diagnostic_text(&e.to_string());
                            crate::proxy::upstream::record_route_diag_throttled(
                                &format!("alias-target-reject:{}:{host}:{port}", r.id),
                                &format!(
                                    "alias target_socks5_reject route={} host={host} port={port} detail={sanitized}",
                                    r.id
                                ),
                            );
                            if is_canary {
                                return send_canary_intercepted(client).await;
                            }
                            let msg = format!(
                                "Target {host}:{port} rejected by upstream SOCKS5 proxy (target unreachable/refused)."
                            );
                            return send_bad_gateway(client, &msg).await;
                        }
                        let detail = e.to_string();
                        return self
                            .refuse_route_down_scoped(
                                client,
                                host,
                                provider,
                                &r.id,
                                RouteDownReason::Unreachable,
                                Some(&detail),
                                is_canary,
                            )
                            .await;
                    }
                };
                self.mark_route_reachable(&r.id);
                if self.guard.is_manual_killswitch() {
                    return send_forbidden(client, "Network kill-switch is engaged in Zastava.")
                        .await;
                }
                if alias_route_is_stale(&self.state, &r).await {
                    return send_routing_changed(client).await;
                }
                if !is_canary {
                    let app_hint = self.coverage.cached_app_hint(peer_port, user_agent);
                    self.ai_dna
                        .record_domain_hit_with_hint(host, user_agent, app_hint.as_deref());
                }
                client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await?;
                client.flush().await?;
                tokio::select! {
                    res = pump(
                        client,
                        &mut target,
                        &self.guard,
                        TunnelPolicy::KillSwitchOnly,
                        provider_opt,
                        None,
                    ) => res,
                    _ = wait_alias_route_stale(&self.state, &r, &mut routing_rx) => {
                        Err(alias_route_changed())
                    }
                    _ = wait_optional_stop(&mut stop_rx) => {
                        Err(alias_route_changed())
                    }
                }
            }
            RouteSelection::Direct => {
                self.guard.ensure_fresh().await;
                let gate_open = match provider {
                    Some(p) => self.guard.gate_for(p) == Gate::Open,
                    None => self.guard.gate() == Gate::Open,
                };
                if !gate_open {
                    return send_forbidden(
                        client,
                        "Alias direct gate is closed by Zastava Network Guard.",
                    )
                    .await;
                }
                let Some(direct_res) = self
                    .race_alias_connect(
                        client,
                        None,
                        &mut routing_rx,
                        &mut stop_rx,
                        is_canary,
                        false,
                        Box::pin(self.connect_alias_direct(host, port)),
                    )
                    .await?
                else {
                    return Ok(());
                };
                let mut target = match direct_res {
                    Ok(s) => s,
                    Err(e) => {
                        let msg = format!("Failed to connect to target {host}:{port}: {e}");
                        send_bad_gateway(client, &msg).await?;
                        return Err(e);
                    }
                };
                if !is_canary {
                    let app_hint = self.coverage.cached_app_hint(peer_port, user_agent);
                    self.ai_dna
                        .record_domain_hit_with_hint(host, user_agent, app_hint.as_deref());
                }
                client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await?;
                client.flush().await?;
                tokio::select! {
                    res = pump(
                        client,
                        &mut target,
                        &self.guard,
                        TunnelPolicy::FollowGate,
                        provider_opt.or(self.alias_provider),
                        None,
                    ) => res,
                    _ = wait_optional_stop(&mut stop_rx) => {
                        Err(alias_route_changed())
                    }
                }
            }
            RouteSelection::Missing(id) => {
                self.refuse_route_down_scoped(
                    client,
                    host,
                    provider,
                    &id,
                    RouteDownReason::Missing,
                    None,
                    is_canary,
                )
                .await
            }
            RouteSelection::Invalid(why) => {
                self.refuse_route_down_scoped(
                    client,
                    host,
                    provider,
                    "invalid",
                    RouteDownReason::Invalid,
                    Some(&why),
                    is_canary,
                )
                .await
            }
        }
    }

    pub(super) async fn handle_alias_plain_http(
        &self,
        client: &mut TcpStream,
        req: &ParsedRequest,
        body_prefix: &[u8],
    ) -> Result<(), std::io::Error> {
        if !self.check_telemetry_shield(client, &req.host).await? {
            return Ok(());
        }
        let mut kill_rx = self.guard.subscribe_killswitch();
        let mut shutdown_rx = self.guard.subscribe_shutdown_abort();
        if *kill_rx.borrow_and_update() || *shutdown_rx.borrow_and_update() {
            return send_status(client, "503 Service Unavailable", KILLSWITCH_MESSAGE).await;
        }
        let mut routing_rx = self.state.subscribe_routing();
        let mut stop_rx = self.alias_stop_rx.clone();

        let selection = match self.resolve_alias_selection().await {
            Ok(sel) => sel,
            Err((reason, _)) => {
                return send_forbidden(
                    client,
                    &format!(
                        "Zastava alias route unavailable: {}. Connection NOT sent directly.",
                        reason.message()
                    ),
                )
                .await;
            }
        };

        let (mut target, route_snapshot) = match selection {
            RouteSelection::Route(r) => {
                let gw_port = self.main_gateway_port();
                let chained = self.transit.chained_proxy(gw_port);
                let Some(route_res) = self
                    .race_alias_connect(
                        client,
                        Some(&r),
                        &mut routing_rx,
                        &mut stop_rx,
                        false,
                        true,
                        Box::pin(self.connect_route_with_wake_retry(
                            &r,
                            &req.host,
                            req.port,
                            alias_route_connect_timeout(&r, chained.as_deref()),
                            gw_port,
                            chained.as_deref(),
                        )),
                    )
                    .await?
                else {
                    return Ok(());
                };
                match route_res {
                    Ok(s) => {
                        self.mark_route_reachable(&r.id);
                        if alias_route_is_stale(&self.state, &r).await {
                            return send_routing_changed(client).await;
                        }
                        (s, Some(r))
                    }
                    Err(e) => {
                        let msg = format!(
                            "Zastava alias route {} unreachable for {}:{}: {e}",
                            r.id, req.host, req.port
                        );
                        send_bad_gateway(client, &msg).await?;
                        return Err(std::io::Error::other(msg));
                    }
                }
            }
            RouteSelection::Direct => {
                self.guard.ensure_fresh().await;
                let gate_open = match self.alias_provider {
                    Some(p) => self.guard.gate_for(p) == Gate::Open,
                    None => self.guard.gate() == Gate::Open,
                };
                if !gate_open {
                    return send_forbidden(
                        client,
                        "Alias direct gate is closed by Zastava Network Guard.",
                    )
                    .await;
                }
                let Some(direct_res) = self
                    .race_alias_connect(
                        client,
                        None,
                        &mut routing_rx,
                        &mut stop_rx,
                        false,
                        true,
                        Box::pin(self.connect_alias_direct(&req.host, req.port)),
                    )
                    .await?
                else {
                    return Ok(());
                };
                match direct_res {
                    Ok(s) => (s, None),
                    Err(e) => {
                        let msg =
                            format!("Failed to connect to target {}:{}: {e}", req.host, req.port);
                        send_bad_gateway(client, &msg).await?;
                        return Err(e);
                    }
                }
            }
            RouteSelection::Missing(_) | RouteSelection::Invalid(_) => {
                return send_forbidden(client, "Zastava alias route unavailable.").await;
            }
        };

        let head = req.build_head(RequestForm::Origin);
        let write_res = target.write_all(&head).await;
        if let Err(e) = write_res {
            send_bad_gateway(client, "Failed to send request to target via alias.").await?;
            return Err(e);
        }

        let relay_res = {
            let relay = relay_exchange(
                client,
                &mut target,
                &req.body,
                body_prefix,
                Duration::from_secs(PLAIN_HTTP_IDLE_TIMEOUT_SECS),
            );
            tokio::select! {
                res = relay => res,
                _ = killswitch_engaged(&mut kill_rx) => Err(killswitch_stopped()),
                _ = shutdown_aborted(&mut shutdown_rx) => Err(alias_route_changed()),
                _ = wait_optional_alias_route_stale(&self.state, route_snapshot.as_ref(), &mut routing_rx) => {
                    Err(alias_route_changed())
                }
                _ = wait_optional_stop(&mut stop_rx) => {
                    Err(alias_route_changed())
                }
            }
        };

        match relay_res {
            Err(e) if is_peer_gone(&e) => Ok(()),
            other => other,
        }
    }

    fn main_gateway_port(&self) -> u16 {
        let gw = self.auditor.resolver.gateway_port();
        if gw != 0 { gw } else { self.bound_addr.port() }
    }

    async fn connect_alias_direct(
        &self,
        host: &str,
        port: u16,
    ) -> Result<UpstreamStream, std::io::Error> {
        if let Some(redirect_addr) = self.upstream_redirect {
            self.direct_connects.fetch_add(1, Ordering::SeqCst);
            tokio::time::timeout(
                Duration::from_secs(UPSTREAM_CONNECT_TIMEOUT_SECS),
                TcpStream::connect(redirect_addr),
            )
            .await
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "upstream redirect connect timeout",
                )
            })
            .and_then(|r| r)
            .map(UpstreamStream::Plain)
        } else {
            self.connect_via_chained_or_direct(host, port, self.main_gateway_port(), false)
                .await
        }
    }
}

#[cfg(test)]
#[path = "alias_tests.rs"]
mod tests;
