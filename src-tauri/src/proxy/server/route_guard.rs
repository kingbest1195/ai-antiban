use std::time::{Duration, Instant};
use tauri::Emitter;
use tokio::net::TcpStream;

use crate::auditor::geo_matrix::ProviderId;
use crate::proxy::guard::{Gate, PauseMode};
use crate::proxy::upstream::{UpstreamStream, connect_via_route_with_chained};
use crate::routing::{Route, RouteDownReason, RouteSelection};

use super::responses::{
    send_bad_gateway, send_canary_intercepted, send_canary_protected, send_forbidden,
};
use super::{
    CANARY_PROBE_HOST, CANARY_PROBE_TIMEOUT_MS, ProxyServer, ROUTE_ALERT_THROTTLE_SECS,
    RouteRecoveredPayload, RouteUnavailablePayload, VERDICT_ROUTE_DOWN,
};

impl ProxyServer {
    pub(super) fn try_silent_recovery_on_startup<'a>(
        &'a self,
        provider: ProviderId,
        selection: &'a RouteSelection,
        routed: bool,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + 'a>> {
        Box::pin(async move {
            if self.guard.is_manual_killswitch() {
                return false;
            }
            let is_blocked = self.state.is_provider_blocked(provider.as_str()).await
                || self.guard.gate_for(provider) == Gate::Blocked;
            if !is_blocked {
                return false;
            }

            let is_cold_startup =
                !self.guard.has_baseline().await && self.guard.pause_mode() == PauseMode::None;
            if is_cold_startup && !self.state.is_provider_blocked(provider.as_str()).await {
                return false;
            }
            let st_pre = self.state.get_data().await;
            if !is_cold_startup && !routed {
                let has_pin_or_exception = st_pre
                    .pinned_ip_for_provider(provider.as_str(), false)
                    .is_some()
                    || st_pre.has_trusted_exceptions_for(provider.as_str());
                if !has_pin_or_exception {
                    return false;
                }
                if self.guard.is_env_installed() {
                    let Some(live_ip) = self.guard.probe_current_ip().await else {
                        return false;
                    };
                    let matches_pin_or_exception = st_pre
                        .pinned_ip_for_provider(provider.as_str(), false)
                        .is_some_and(|p| {
                            crate::state::normalize_ip_str(p)
                                == crate::state::normalize_ip_str(&live_ip)
                        })
                        || st_pre.is_ip_trusted_for_provider(provider.as_str(), &live_ip);
                    if !matches_pin_or_exception {
                        return false;
                    }
                    if self
                        .auditor
                        .resolver
                        .cached_direct_country(&live_ip)
                        .await
                        .is_none()
                    {
                        self.auditor.resolver.invalidate_direct_cache().await;
                    }
                }
            }

            let Ok(report) =
                Box::pin(
                    self.auditor
                        .evaluate_all_with(provider, &self.state, selection, false),
                )
                .await
            else {
                return false;
            };
            let st = self.state.get_data().await;
            let allowed = if is_cold_startup || routed {
                crate::proxy::guard::report_allowed_for_state(&report, &st, routed)
            } else {
                let pinned_or_excepted = st
                    .pinned_ip_for_provider(provider.as_str(), routed)
                    .is_some_and(|p| {
                        crate::state::normalize_ip_str(p)
                            == crate::state::normalize_ip_str(&report.telemetry.ip)
                    })
                    || st.is_ip_trusted_for_provider(provider.as_str(), &report.telemetry.ip);
                pinned_or_excepted
                    && crate::proxy::guard::report_allowed_for_state(&report, &st, routed)
            };
            if allowed {
                let _ = self.state.unblock_provider(provider.as_str()).await;
                if routed {
                    self.guard.sync_gates_with_state(&self.state).await;
                } else {
                    self.guard.ensure_open_for_verified(&report.telemetry).await;
                }
                return true;
            }
            false
        })
    }

    /// Connects through `route`, performing up to `WAKE_RETRY_MAX_ATTEMPTS` jittered retries
    /// during wake/`NetworkChanged` windows and up to 2 bounded attempts on transient entry
    /// failures outside those windows.
    pub(super) async fn connect_route_with_wake_retry(
        &self,
        route: &Route,
        host: &str,
        port: u16,
        total_timeout: Duration,
        gateway_port: u16,
        chained_proxy: Option<&str>,
    ) -> std::io::Result<UpstreamStream> {
        let retry_active = self.guard.is_route_retry_window_active();
        let max_attempts = if retry_active {
            crate::proxy::upstream::WAKE_RETRY_MAX_ATTEMPTS
        } else {
            2
        };
        let started = tokio::time::Instant::now();
        let mut attempt = 1u32;
        loop {
            let remaining = total_timeout.saturating_sub(started.elapsed());
            let attempt_timeout = if max_attempts > 1 && attempt < max_attempts {
                remaining.min(Duration::from_secs(5))
            } else {
                remaining
            };
            let res = {
                #[cfg(any(test, feature = "test-support"))]
                if let Some(tls) = &self.route_tls_override {
                    crate::proxy::upstream::connect_via_route_with_tls(
                        route,
                        host,
                        port,
                        attempt_timeout,
                        tls,
                        gateway_port,
                        chained_proxy,
                    )
                    .await
                } else {
                    connect_via_route_with_chained(
                        route,
                        host,
                        port,
                        attempt_timeout,
                        gateway_port,
                        chained_proxy,
                    )
                    .await
                }
                #[cfg(not(any(test, feature = "test-support")))]
                {
                    connect_via_route_with_chained(
                        route,
                        host,
                        port,
                        attempt_timeout,
                        gateway_port,
                        chained_proxy,
                    )
                    .await
                }
            };
            match res {
                Ok(stream) => return Ok(stream),
                Err(err) => {
                    if attempt >= max_attempts
                        || self.guard.is_manual_killswitch()
                        || !crate::proxy::upstream::is_transient_entry_error(&err)
                    {
                        return Err(err);
                    }
                    let remaining = total_timeout.saturating_sub(started.elapsed());
                    let backoff = if retry_active {
                        let seed = crate::proxy::upstream::next_wake_jitter_seed();
                        let Some(delay) =
                            crate::proxy::upstream::wake_retry_backoff(attempt, seed, remaining)
                        else {
                            return Err(err);
                        };
                        delay
                    } else {
                        let delay = Duration::from_millis(250);
                        if remaining <= delay + Duration::from_millis(200) {
                            return Err(err);
                        }
                        delay
                    };
                    crate::routing::net::clear_entry_dns_cache();
                    tokio::time::sleep(backoff).await;
                    if self.guard.is_manual_killswitch() {
                        return Err(err);
                    }
                    attempt += 1;
                }
            }
        }
    }

    /// Marks `route_id` as reachable and emits `route://recovered` when recovering from
    /// an unreachable state.
    pub(super) fn mark_route_reachable(&self, route_id: &str) {
        if self.state.route_health().mark_reachable(route_id) {
            if let Ok(mut alerts) = self.route_alerts.lock() {
                alerts.remove(route_id);
            }
            #[cfg(any(test, feature = "test-support"))]
            if let Some(hook) = &self.route_recovered_hook {
                hook(route_id);
            }
            if let Some(app) = &self.app_handle {
                let payload = RouteRecoveredPayload {
                    route_id: route_id.to_string(),
                };
                let _ = app.emit("route://recovered", &payload);
            }
        }
    }

    /// Fail-closed refusal for a provider whose route cannot carry traffic: records a
    /// `ROUTE_DOWN` verdict, emits `route://unavailable` (throttled) and answers 502/403.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn refuse_route_down(
        &self,
        client: &mut TcpStream,
        host: &str,
        provider: ProviderId,
        route_id: &str,
        reason: RouteDownReason,
        detail: Option<&str>,
        is_canary: bool,
    ) -> Result<(), std::io::Error> {
        self.state
            .stats()
            .record_intercepted(host, provider.as_str(), VERDICT_ROUTE_DOWN, "??");
        self.ai_dna.record_intercepted_leak(host);
        let sanitized_detail = detail
            .map(crate::diagnostics::sanitize_diagnostic_text)
            .unwrap_or_else(|| reason.message().to_string());
        crate::proxy::upstream::record_route_diag_throttled(
            &format!(
                "refuse:{route_id}:{}:{}",
                provider.as_str(),
                reason.as_str()
            ),
            &format!(
                "refuse_route_down route={route_id} provider={} reason={} detail={sanitized_detail}",
                provider.as_str(),
                reason.as_str()
            ),
        );
        if reason == RouteDownReason::Unreachable {
            self.state
                .route_health()
                .mark_unreachable(route_id, detail.unwrap_or(reason.message()));
        }
        self.emit_route_unavailable(route_id, provider, reason, detail)
            .await;
        if is_canary {
            return send_canary_intercepted(client).await;
        }
        // The client of the gateway only gets a generic reason: no entry node addresses, no key
        // details (those stay in the UI event and the route health).
        let msg = format!(
            "Zastava route for {} is unavailable: {}. The connection was NOT sent directly (fail-closed).",
            provider.as_str(),
            reason.message()
        );
        if reason == RouteDownReason::Unreachable {
            send_bad_gateway(client, &msg).await
        } else {
            send_forbidden(client, &msg).await
        }
    }

    async fn emit_route_unavailable(
        &self,
        route_id: &str,
        provider: ProviderId,
        reason: RouteDownReason,
        detail: Option<&str>,
    ) {
        let now = Instant::now();
        {
            let Ok(mut alerts) = self.route_alerts.lock() else {
                return;
            };
            if let Some(last) = alerts.get(route_id)
                && now.duration_since(*last) < Duration::from_secs(ROUTE_ALERT_THROTTLE_SECS)
            {
                return;
            }
            alerts.insert(route_id.to_string(), now);
        }
        let Some(app) = &self.app_handle else {
            return;
        };
        let vpn_conflict = if reason == RouteDownReason::Unreachable {
            tokio::task::spawn_blocking(super::vpn_conflict::detect_active_third_party_vpn)
                .await
                .ok()
                .flatten()
        } else {
            None
        };
        let payload = RouteUnavailablePayload {
            route_id: route_id.to_string(),
            provider: provider.as_str().to_string(),
            reason: reason.as_str().to_string(),
            message: detail
                .unwrap_or(reason.message_ru())
                .chars()
                .take(300)
                .collect(),
            vpn_conflict,
        };
        let _ = app.emit("route://unavailable", &payload);
    }

    async fn probe_canary_route(
        &self,
        route: &Route,
        chained: Option<&str>,
    ) -> std::io::Result<UpstreamStream> {
        let timeout = Duration::from_millis(CANARY_PROBE_TIMEOUT_MS);
        #[cfg(any(test, feature = "test-support"))]
        if let Some(tls) = &self.route_tls_override {
            return crate::proxy::upstream::connect_via_route_with_tls(
                route,
                CANARY_PROBE_HOST,
                443,
                timeout,
                tls,
                self.bound_addr.port(),
                chained,
            )
            .await;
        }
        connect_via_route_with_chained(
            route,
            CANARY_PROBE_HOST,
            443,
            timeout,
            self.bound_addr.port(),
            chained,
        )
        .await
    }

    /// Crash-test canary: PROTECTED only when the provider's route really carries a tunnel.
    pub(super) async fn canary_protected(
        &self,
        client: &mut TcpStream,
        host: &str,
        provider: ProviderId,
        route: Option<&Route>,
        country: &str,
    ) -> Result<(), std::io::Error> {
        if let Some(r) = route {
            let chained = self.transit.chained_proxy(self.bound_addr.port());
            let mut probe = self.probe_canary_route(r, chained.as_deref()).await;
            if let Err(ref e) = probe
                && crate::proxy::upstream::is_transient_entry_error(e)
                && !self.guard.is_manual_killswitch()
            {
                tokio::time::sleep(Duration::from_millis(150)).await;
                if !self.guard.is_manual_killswitch() {
                    probe = self.probe_canary_route(r, chained.as_deref()).await;
                }
            }
            match probe {
                Ok(_) => self.mark_route_reachable(&r.id),
                Err(e) => {
                    let detail = e.to_string();
                    return self
                        .refuse_route_down(
                            client,
                            host,
                            provider,
                            &r.id,
                            RouteDownReason::Unreachable,
                            Some(&detail),
                            true,
                        )
                        .await;
                }
            }
        }
        self.state
            .stats()
            .record_protected(host, provider.as_str(), country);
        send_canary_protected(client).await
    }
}
