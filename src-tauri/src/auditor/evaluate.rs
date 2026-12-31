//! Full 14-point audit execution (`evaluate_all_inner`) with per-check isolation and streaming progress.

use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};

use super::cache::{IPV6_TTL, OS_TTL, cached_check};
use super::evaluate_checks::{
    CHECK_LIMIT_IO, CHECK_LIMIT_IO_ROUTED, CHECK_LIMIT_LOCAL, evaluate_google_exit_from_telemetry,
    reconcile_key_exit_external_lists, run_dns_resolver_check, run_locale_check,
    run_reverse_dns_check, run_timezone_check, run_udp_stun_check, tracked,
};
use super::evaluate_helpers::{run_asn_check, run_dns_country_check, run_dnsbl_check};
use super::run_check::{blocking_check, run_check};
use super::{
    AuditProgress, AuditProtectionContext, AuditProtectionFlags, Auditor, ProgressSink, ProviderId,
    RiskReport, check_ipv6_leak_with_route, check_os_location_services_with, evaluate_provider_geo,
    leaks, network, score_checks,
};
use crate::routing::RouteSelection;
use crate::state::AppState;

impl Auditor {
    pub(super) fn evaluate_all_inner<'a>(
        &'a self,
        provider: ProviderId,
        state: &'a AppState,
        selection: &'a RouteSelection,
        force_refresh_telemetry: bool,
        sink: Option<ProgressSink>,
        protection_flags: AuditProtectionFlags,
    ) -> Pin<Box<dyn Future<Output = Result<RiskReport, String>> + Send + 'a>> {
        Box::pin(async move {
            if force_refresh_telemetry {
                self.resolver.check_cache().os.clear().await;
            }
            let tel_started = std::time::Instant::now();
            let telemetry = self
                .resolve_for_selection(provider, state, selection, force_refresh_telemetry)
                .await?;
            let tel_elapsed_ms = tel_started.elapsed().as_millis() as u64;
            if let Some(sink) = &sink {
                sink(AuditProgress::Telemetry {
                    telemetry: telemetry.clone(),
                });
            }

            let matrix = Arc::new(self.rules.provider_matrix.read().await.clone());
            let dangerous_asns = Arc::new(self.rules.dangerous_asns.read().await.clone());
            let state_data = state.get_data().await;
            let cache = self.resolver.check_cache().clone();
            let env = self.env.clone();

            let bound_route = match selection {
                RouteSelection::Route(r) => Some(r),
                _ => None,
            };
            let route_usable =
                bound_route.is_some_and(|r| r.check_usable(network::current_timestamp()).is_ok());
            let via_zastava_key = bound_route.is_some() && route_usable;
            let check_limit_io = if via_zastava_key {
                CHECK_LIMIT_IO_ROUTED
            } else {
                CHECK_LIMIT_IO
            };
            let route_client = if !self.use_env_probe_for_direct
                && let Some(r) = bound_route
            {
                self.resolver.client_for_route(r).await
            } else {
                None
            };
            let dns_protection = AuditProtectionContext::from_flags(route_usable, protection_flags);
            let route_label = bound_route.map(|r| r.label.clone());
            let (pinning_verdict, is_pinned) =
                crate::auditor::history::evaluate_ip_pinning_for_state(
                    &state_data,
                    provider,
                    &telemetry.ip,
                    route_label.as_deref(),
                );

            // The effective zone (None while the switch is off): flipping the switch changes the cache
            // keys below, so the checks never show a stale verdict until the TTL runs out.
            let sync_ai_tz_enabled = state_data.sync_ai_tz_enabled;
            let synced_tz = state_data.effective_sync_tz();
            let synced_key = synced_tz.clone().unwrap_or_default();
            let country = telemetry.country_code.clone();
            let dnsbl_label = Arc::new(Mutex::new("Не проверено".to_string()));
            let ipv6_exit = telemetry
                .ip
                .trim()
                .parse::<std::net::IpAddr>()
                .is_ok_and(|a| a.is_ipv6());

            // Every check runs isolated (own task, own time limit): a slow or panicking check ends
            // as `Unknown` and the others still finish.
            let geo = tracked(
                &sink,
                0,
                run_check("Geo Matrix", CHECK_LIMIT_LOCAL, {
                    let (matrix, country) = (matrix.clone(), country.clone());
                    async move { evaluate_provider_geo(&matrix, provider, &country) }
                }),
            );
            let pinning = tracked(
                &sink,
                1,
                run_check(
                    "IP Pinning",
                    CHECK_LIMIT_LOCAL,
                    async move { pinning_verdict },
                ),
            );
            let geo_allows_travel_grace = {
                let geo = evaluate_provider_geo(&matrix, provider, &country);
                !country.trim().is_empty() && !geo.status.is_critical() && !geo.status.is_unknown()
            };
            let travel = tracked(
                &sink,
                2,
                run_check("Impossible Travel", CHECK_LIMIT_LOCAL, {
                    let history = state_data.ip_history_for_selection(provider.as_str(), selection);
                    let state_for_travel = state_data.clone();
                    let (country, resolved_at) = (country.clone(), telemetry.resolved_at);
                    let current_ip = telemetry.ip.clone();
                    let current_asn = telemetry.asn;
                    let is_routed = bound_route.is_some();
                    let pinned_for_travel = is_pinned && geo_allows_travel_grace;
                    let studio_stability = matrix
                        .get_provider_rules(provider.as_str())
                        .is_some_and(|r| r.session_ip_stability_for_studio);
                    async move {
                        if geo_allows_travel_grace && !is_routed {
                            crate::auditor::history::evaluate_impossible_travel_for_state(
                                &history,
                                &state_for_travel,
                                &country,
                                Some(&current_ip),
                                current_asn,
                                resolved_at,
                                provider,
                                false,
                                studio_stability,
                            )
                        } else {
                            crate::auditor::history::evaluate_impossible_travel_with_pin_exit_and_studio(
                            &history,
                            &country,
                            Some(&current_ip),
                            current_asn,
                            resolved_at,
                            provider,
                            pinned_for_travel,
                            studio_stability,
                        )
                        }
                    }
                }),
            );
            let dnsbl = tracked(
                &sink,
                3,
                run_dnsbl_check(
                    cache.clone(),
                    dangerous_asns.clone(),
                    telemetry.ip.clone(),
                    dnsbl_label.clone(),
                    env.clone(),
                    via_zastava_key,
                    self.use_env_probe_for_direct,
                    route_client.clone(),
                ),
            );
            let asn = tracked(
                &sink,
                4,
                run_asn_check(
                    cache.clone(),
                    dangerous_asns.clone(),
                    telemetry.clone(),
                    env.clone(),
                    route_client.clone(),
                    check_limit_io,
                    is_pinned,
                ),
            );
            let ipv6 = tracked(
                &sink,
                5,
                run_check("IPv6 Leak", CHECK_LIMIT_IO, {
                    let ipv4_cc = country.trim().to_ascii_uppercase();
                    let ipv4_is_non_blocked = ipv4_cc.len() == 2
                        && ipv4_cc.bytes().all(|b| b.is_ascii_uppercase())
                        && !matches!(ipv4_cc.as_str(), "XX" | "ZZ")
                        && !matrix
                            .global_blocked_countries
                            .iter()
                            .any(|c| c.eq_ignore_ascii_case(&ipv4_cc));
                    let smart_ai_sidecar_active = state_data.v50.tunnel_mode
                        == crate::state::CoreTunnelMode::SmartAiTunnel
                        && state_data.v50.transport_mode
                            != crate::state::CoreTunnelTransportMode::PacCompat
                        && crate::tunnel::active_mixed_port_addr().is_some()
                        && !crate::tunnel::profile_store::is_tunnel_fail_closed();
                    let ipv6_tcp_isolated =
                        via_zastava_key || (smart_ai_sidecar_active && ipv4_is_non_blocked);
                    let (cache, matrix, country, env, split_tunnel_mode) = (
                        cache.clone(),
                        matrix.clone(),
                        country.clone(),
                        env.clone(),
                        state_data.split_tunnel_mode,
                    );
                    async move {
                        let key = format!(
                            "{country}|split={split_tunnel_mode}|routed={via_zastava_key}|smart_ai={smart_ai_sidecar_active}|iso={ipv6_tcp_isolated}"
                        );
                        cached_check(&cache.ipv6, &key, IPV6_TTL, async {
                            check_ipv6_leak_with_route(
                                &*env.probe,
                                &*env.system,
                                leaks::IPV6_CHECK_URL,
                                Duration::from_millis(leaks::IPV6_CHECK_TIMEOUT_MS),
                                &country,
                                &matrix.global_blocked_countries,
                                split_tunnel_mode,
                                ipv6_tcp_isolated,
                            )
                            .await
                        })
                        .await
                    }
                }),
            );
            let dns = tracked(
                &sink,
                6,
                run_dns_resolver_check(
                    cache.clone(),
                    dangerous_asns.clone(),
                    country.clone(),
                    env.clone(),
                    via_zastava_key,
                    dns_protection,
                ),
            );
            let timezone = tracked(
                &sink,
                7,
                run_timezone_check(
                    cache.clone(),
                    telemetry.timezone.clone(),
                    synced_tz.clone(),
                    env.clone(),
                    sync_ai_tz_enabled,
                ),
            );
            let location = tracked(
                &sink,
                8,
                run_check("OS Location", CHECK_LIMIT_IO, {
                    let (cache, env) = (cache.clone(), env.clone());
                    async move {
                        cached_check(&cache.os, "location", OS_TTL, async {
                            let system = env.system.clone();
                            blocking_check(move || check_os_location_services_with(&*system)).await
                        })
                        .await
                    }
                }),
            );
            let reverse_dns = tracked(
                &sink,
                9,
                run_reverse_dns_check(cache.clone(), telemetry.clone(), env.dns.clone()),
            );
            // Country of the resolver that sees the requests (whoami) against the exit country.
            let dns_country = tracked(
                &sink,
                10,
                run_dns_country_check(
                    cache.clone(),
                    country.clone(),
                    env.clone(),
                    via_zastava_key,
                    dns_protection,
                    CHECK_LIMIT_IO,
                ),
            );
            let locale = tracked(
                &sink,
                11,
                run_locale_check(
                    cache.clone(),
                    env.clone(),
                    synced_tz.clone(),
                    synced_key,
                    sync_ai_tz_enabled,
                ),
            );

            // UDP leaves through the same address as HTTP? (STUN, per exit address, rare requests)
            let udp_stun = tracked(
                &sink,
                12,
                run_udp_stun_check(
                    cache.clone(),
                    env.clone(),
                    telemetry.ip.trim().to_string(),
                    self.resolver.clone(),
                    via_zastava_key,
                ),
            );

            // Real AI provider exit verification (index 13, 14th check).
            let exit_latency_ms = Arc::new(std::sync::atomic::AtomicU64::new(u64::MAX));
            let use_cached_gemini_route_exit =
                matches!(provider, ProviderId::Gemini | ProviderId::Antigravity)
                    && via_zastava_key
                    && !self.use_env_probe_for_direct
                    && !force_refresh_telemetry
                    && telemetry.is_fresh(network::CACHE_TTL_SECONDS);
            let claude_exit = tracked(
                &sink,
                13,
                run_check("Provider Exit", check_limit_io, {
                    let resolver = self.resolver.clone();
                    let bound_route = match selection {
                        RouteSelection::Route(r) => Some(r.clone()),
                        _ => None,
                    };
                    let tel = telemetry.clone();
                    let matrix = matrix.clone();
                    let probe = self.use_env_probe_for_direct.then(|| env.probe.clone());
                    let cached_route_client = route_client.clone();
                    let latency_slot = exit_latency_ms.clone();
                    async move {
                        if use_cached_gemini_route_exit {
                            latency_slot
                                .store(tel_elapsed_ms, std::sync::atomic::Ordering::Relaxed);
                            return evaluate_google_exit_from_telemetry(&tel, &matrix, provider);
                        }
                        let started = std::time::Instant::now();
                        let res = resolver
                            .probe_provider_exit_with_client(
                                provider,
                                bound_route.as_ref(),
                                &tel,
                                &matrix,
                                probe.as_deref(),
                                cached_route_client.as_ref(),
                            )
                            .await;
                        if !res.is_unknown() {
                            latency_slot.store(
                                started.elapsed().as_millis() as u64,
                                std::sync::atomic::Ordering::Relaxed,
                            );
                        }
                        res
                    }
                }),
            );

            let (
                geo_result,
                pinning_result,
                travel_result,
                mut dnsbl_result,
                mut asn_result,
                ipv6_result,
                dns_result,
                timezone_result,
                location_result,
                reverse_dns_result,
                dns_country_result,
                locale_result,
                udp_stun_result,
                claude_exit_result,
            ) = tokio::join!(
                geo,
                pinning,
                travel,
                dnsbl,
                asn,
                ipv6,
                dns,
                timezone,
                location,
                reverse_dns,
                dns_country,
                locale,
                udp_stun,
                claude_exit
            );
            reconcile_key_exit_external_lists(
                via_zastava_key,
                route_usable,
                &geo_result,
                &travel_result,
                &ipv6_result,
                &claude_exit_result,
                &mut dnsbl_result,
                &mut asn_result,
            );
            let measured_exit_ms = match exit_latency_ms.load(std::sync::atomic::Ordering::Relaxed)
            {
                u64::MAX => force_refresh_telemetry.then_some(tel_elapsed_ms),
                ms => Some(ms),
            };
            let dnsbl_clean_count = dnsbl_label
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();

            let checks = vec![
                geo_result.clone(),
                pinning_result.clone(),
                travel_result.clone(),
                dnsbl_result.clone(),
                asn_result.clone(),
                ipv6_result.clone(),
                dns_result,
                timezone_result.clone(),
                location_result,
                reverse_dns_result,
                dns_country_result,
                locale_result,
                // Index 12: not a core check.
                udp_stun_result,
                // Index 13 (`claude_exit`): provider-specific exit verification.
                claude_exit_result,
            ];
            let verdict = score_checks(&checks, is_pinned);
            self.journal_incomplete(provider, &checks);

            Ok(RiskReport {
                provider,
                overall_status: verdict.overall_status,
                trust_score: verdict.trust_score,
                telemetry,
                geo_result,
                pinning_result,
                travel_result,
                dnsbl_result,
                dnsbl_clean_count,
                asn_result,
                ipv6_result,
                timezone_result,
                ipv6_exit,
                checks,
                unknown_count: verdict.unknown_count,
                applicable_count: verdict.applicable_count,
                incomplete: verdict.incomplete,
                effective_passed_count: verdict.effective_passed_count,
                effective_total_count: verdict.effective_total_count,
                dns_probe_exempt_count: verdict.dns_probe_exempt_count,
                dns_probe_exempt: verdict.dns_probe_exempt,
                gateway_latency_ms: measured_exit_ms,
            })
        })
    }
}
