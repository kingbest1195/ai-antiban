//! Real AI provider exit verification probes and trace parsing.

use std::time::Duration;

#[path = "exit_probe_helpers.rs"]
mod helpers;

#[cfg(test)]
#[path = "exit_probe_tests.rs"]
mod tests;

use super::NetworkTelemetry;
use super::cascade::build_entry_client;
use super::resolver::NetworkResolver;
use super::{REQUEST_TIMEOUT_MS, ROUTE_REQUEST_TIMEOUT_MS};
use crate::auditor::geo_matrix::{
    CheckResult, CheckStatus, ProviderId, UnknownReason, evaluate_provider_geo,
};
use crate::auditor::rules::ProviderMatrix;
use crate::auditor::seams::{HttpProbeOutcome, IpProbe};
use crate::routing::Route;

pub(super) use helpers::build_chained_probe_client;
#[cfg(test)]
pub(super) use helpers::default_exit_probe_url;
pub use helpers::{CloudflareTrace, parse_cloudflare_trace};
use helpers::{
    NEUTRAL_EXIT_PROBE_URL, ProbeFetchError, default_exit_probe_urls, is_provider_domain_url,
    looks_like_html, parse_exit_probe_body, probe_url_inner, via_host_for_url,
};

/// Splits `remaining` across `items_left` while keeping enough connect headroom for
/// Windows loopback/SYN-retry `WSAECONNREFUSED` (~2.0-2.2s) when the total budget allows.
pub(super) fn split_timeout_budget(remaining: Duration, items_left: u32) -> Duration {
    if items_left <= 1 {
        return remaining;
    }
    let fair = (remaining / items_left).max(Duration::from_millis(1));
    const CONNECT_FLOOR: Duration = Duration::from_millis(3200);
    const MIN_TAIL_PER_ITEM: Duration = Duration::from_millis(800);
    let reserve = MIN_TAIL_PER_ITEM.saturating_mul(items_left - 1);
    if remaining > reserve + CONNECT_FLOOR / 2 && fair < CONNECT_FLOOR {
        let max_with_reserve = remaining.saturating_sub(reserve);
        fair.max(CONNECT_FLOOR.min(max_with_reserve))
    } else {
        fair
    }
}

impl NetworkResolver {
    /// Probes the actual exit observed by the active AI provider (via its bound route if any,
    /// or the system direct client otherwise) to catch split-tunnel / QUIC / PAC leaks.
    pub async fn probe_provider_exit(
        &self,
        provider: ProviderId,
        route: Option<&Route>,
        telemetry: &NetworkTelemetry,
        matrix: &ProviderMatrix,
    ) -> CheckResult {
        self.probe_provider_exit_with_probe(provider, route, telemetry, matrix, None)
            .await
    }

    /// Variant of [`Self::probe_provider_exit`] that routes direct (unbound) probes through an
    /// injected [`IpProbe`] when provided by `Auditor::with_env` tests.
    pub async fn probe_provider_exit_with_probe(
        &self,
        provider: ProviderId,
        route: Option<&Route>,
        telemetry: &NetworkTelemetry,
        matrix: &ProviderMatrix,
        direct_probe: Option<&dyn IpProbe>,
    ) -> CheckResult {
        self.probe_provider_exit_with_client(provider, route, telemetry, matrix, direct_probe, None)
            .await
    }

    /// Variant of [`Self::probe_provider_exit_with_probe`] reusing a keep-alive `route_client`.
    pub async fn probe_provider_exit_with_client(
        &self,
        provider: ProviderId,
        route: Option<&Route>,
        telemetry: &NetworkTelemetry,
        matrix: &ProviderMatrix,
        direct_probe: Option<&dyn IpProbe>,
        route_client: Option<&reqwest::Client>,
    ) -> CheckResult {
        let probe_urls = default_exit_probe_urls(provider, route.is_some());
        let timeout_ms = if route.is_some() {
            ROUTE_REQUEST_TIMEOUT_MS
        } else {
            REQUEST_TIMEOUT_MS
        };
        self.probe_provider_exit_inner(
            provider,
            route,
            telemetry,
            matrix,
            probe_urls,
            route_client,
            direct_probe,
            Duration::from_millis(timeout_ms),
        )
        .await
    }

    /// Testable core of [`Self::probe_provider_exit`]: probes `probe_url` directly or through
    /// `route`'s entry nodes (falling back to `client_override` / custom `timeout` in tests).
    #[allow(clippy::too_many_arguments)]
    pub async fn probe_provider_exit_with_url(
        &self,
        provider: ProviderId,
        route: Option<&Route>,
        telemetry: &NetworkTelemetry,
        matrix: &ProviderMatrix,
        probe_url: &str,
        client_override: Option<&reqwest::Client>,
        timeout: Duration,
    ) -> CheckResult {
        self.probe_provider_exit_inner(
            provider,
            route,
            telemetry,
            matrix,
            &[probe_url],
            client_override,
            None,
            timeout,
        )
        .await
    }

    /// Testable multi-endpoint variant of [`Self::probe_provider_exit_with_url`].
    #[allow(clippy::too_many_arguments)]
    pub async fn probe_provider_exit_with_urls(
        &self,
        provider: ProviderId,
        route: Option<&Route>,
        telemetry: &NetworkTelemetry,
        matrix: &ProviderMatrix,
        probe_urls: &[&str],
        client_override: Option<&reqwest::Client>,
        timeout: Duration,
    ) -> CheckResult {
        self.probe_provider_exit_inner(
            provider,
            route,
            telemetry,
            matrix,
            probe_urls,
            client_override,
            None,
            timeout,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn probe_provider_exit_inner(
        &self,
        provider: ProviderId,
        route: Option<&Route>,
        telemetry: &NetworkTelemetry,
        matrix: &ProviderMatrix,
        probe_urls: &[&str],
        client_override: Option<&reqwest::Client>,
        direct_probe: Option<&dyn IpProbe>,
        timeout: Duration,
    ) -> CheckResult {
        if matches!(provider, ProviderId::Gemini | ProviderId::Antigravity) && route.is_none() {
            let label = if provider == ProviderId::Antigravity {
                "antigravity (без отдельного маршрута)"
            } else {
                "gemini (без отдельного маршрута)"
            };
            return CheckResult::unknown(
                "PROVIDER_EXIT_NOT_APPLICABLE",
                format!(
                    "Выход не проверен напрямую: {} не отдает /cdn-cgi/trace на прямом маршруте.",
                    provider.display_name()
                ),
                UnknownReason::NotApplicable,
            )
            .with_measured_via(label);
        }

        let gateway_port = self.gateway_port();
        let chained_client =
            if route.is_none() && client_override.is_none() && direct_probe.is_none() {
                crate::sysproxy::get_chained_proxy()
                    .filter(|cp| {
                        !crate::sysproxy::is_gateway_host_port(
                            cp,
                            (gateway_port > 0).then_some(gateway_port),
                        )
                    })
                    .and_then(|cp| build_chained_probe_client(&cp, timeout))
            } else {
                None
            };

        // Pre-check empty route entries when no `client_override` is given.
        if let Some(r) = route
            && client_override.is_none()
            && r.entries.is_empty()
        {
            let first_url = probe_urls
                .first()
                .copied()
                .unwrap_or(NEUTRAL_EXIT_PROBE_URL);
            let via_host = via_host_for_url(provider, true, first_url);
            return CheckResult::unknown(
                "PROVIDER_EXIT_NO_ROUTE_ENTRY",
                format!(
                    "Не удалось проверить реальный выход {}: у маршрута нет входных узлов.",
                    provider.display_name()
                ),
                UnknownReason::NoData,
            )
            .with_measured_via(format!("{via_host} (маршрут ключа)"));
        }

        let mut last_failure: Option<CheckResult> = None;
        let deadline = tokio::time::Instant::now() + timeout;

        for (idx, &raw_url) in probe_urls.iter().enumerate() {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            let urls_left = (probe_urls.len() - idx) as u32;
            let per_url_cap = split_timeout_budget(remaining, urls_left);
            let url_timeout = remaining.min(per_url_cap);
            // Never send unbound (route: None) probes to provider domains (claude.ai / chatgpt.com)
            // from the user's real IP; use neutral IP/geo endpoints (or chained proxy if configured).
            let effective_url = if route.is_none() && is_provider_domain_url(raw_url) {
                NEUTRAL_EXIT_PROBE_URL
            } else {
                raw_url
            };

            let via_host = via_host_for_url(provider, route.is_some(), effective_url);
            let via_label = if route.is_some() {
                format!("{via_host} (маршрут ключа)")
            } else if chained_client.is_some() {
                format!("{via_host} (chained proxy)")
            } else {
                via_host.to_string()
            };

            let response = self
                .fetch_probe_url(
                    effective_url,
                    route,
                    client_override,
                    direct_probe,
                    chained_client.as_ref(),
                    gateway_port,
                    url_timeout,
                )
                .await;

            let (status, body) = match response {
                Ok(pair) => pair,
                Err(ProbeFetchError::Timeout) => {
                    last_failure = Some(
                        CheckResult::unknown(
                            "PROVIDER_EXIT_TIMEOUT",
                            format!(
                                "Таймаут проверки реального выхода {} через {}: источник не ответил вовремя.",
                                provider.display_name(),
                                via_host
                            ),
                            UnknownReason::Timeout,
                        )
                        .with_measured_via(via_label),
                    );
                    continue;
                }
                Err(
                    ref err @ (ProbeFetchError::Unreachable(ref e)
                    | ProbeFetchError::ProxyConnectFailed(ref e)),
                ) => {
                    let is_proxy_connect = matches!(err, ProbeFetchError::ProxyConnectFailed(_));
                    last_failure = Some(
                        CheckResult::unknown(
                            "PROVIDER_EXIT_UNREACHABLE",
                            format!(
                                "Не удалось проверить реальный выход {} через {}: {e}",
                                provider.display_name(),
                                via_host
                            ),
                            UnknownReason::NetworkError,
                        )
                        .with_measured_via(via_label),
                    );
                    if is_proxy_connect {
                        break;
                    }
                    continue;
                }
            };

            if status == 403 || !(200..300).contains(&status) || looks_like_html(&body) {
                last_failure = Some(
                    CheckResult::unknown(
                        "PROVIDER_EXIT_REFUSED",
                        format!(
                            "Источник {} отклонил проверку реального выхода (HTTP {status} или anti-bot страница).",
                            via_host
                        ),
                        UnknownReason::SourceRefused,
                    )
                    .with_measured_via(via_label),
                );
                continue;
            }

            let Some(parsed) = parse_exit_probe_body(provider, &body) else {
                let msg = if matches!(provider, ProviderId::Gemini | ProviderId::Antigravity) {
                    format!("Не удалось разобрать ответ проверки реального выхода {via_host}.")
                } else {
                    format!(
                        "Ответ {via_host} не содержит корректного поля ip= для проверки выхода."
                    )
                };
                last_failure = Some(
                    CheckResult::unknown(
                        "PROVIDER_EXIT_REFUSED",
                        msg,
                        UnknownReason::SourceRefused,
                    )
                    .with_measured_via(via_label),
                );
                continue;
            };

            return evaluate_parsed_exit(
                provider, route, telemetry, matrix, via_host, via_label, parsed,
            );
        }

        last_failure.unwrap_or_else(|| {
            CheckResult::unknown(
                "PROVIDER_EXIT_UNREACHABLE",
                format!(
                    "Не удалось проверить реальный выход {}: нет доступных источников.",
                    provider.display_name()
                ),
                UnknownReason::NetworkError,
            )
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn fetch_probe_url(
        &self,
        effective_url: &str,
        route: Option<&Route>,
        client_override: Option<&reqwest::Client>,
        direct_probe: Option<&dyn IpProbe>,
        chained_client: Option<&reqwest::Client>,
        gateway_port: u16,
        timeout: Duration,
    ) -> Result<(u16, String), ProbeFetchError> {
        if let Some(c) = client_override {
            probe_url_inner(c, effective_url, timeout, route.is_some()).await
        } else if let Some(r) = route {
            let allow_local = r.allows_local_entries();
            let entry_deadline = tokio::time::Instant::now() + timeout;
            let mut last_non_connect_err: Option<ProbeFetchError> = None;
            let mut last_connect_err: Option<ProbeFetchError> = None;
            for (idx, entry) in r.entries.iter().enumerate() {
                let entry_rem =
                    entry_deadline.saturating_duration_since(tokio::time::Instant::now());
                if entry_rem.is_zero() {
                    last_non_connect_err.get_or_insert(ProbeFetchError::Timeout);
                    break;
                }
                let entries_left = (r.entries.len() - idx) as u32;
                let entry_cap = split_timeout_budget(entry_rem, entries_left);
                let err = match build_entry_client(entry, allow_local, gateway_port).await {
                    Ok(c) => {
                        let req_rem =
                            entry_deadline.saturating_duration_since(tokio::time::Instant::now());
                        if req_rem.is_zero() {
                            ProbeFetchError::Timeout
                        } else {
                            match probe_url_inner(&c, effective_url, entry_cap.min(req_rem), true)
                                .await
                            {
                                Ok(payload) => return Ok(payload),
                                Err(e) => e,
                            }
                        }
                    }
                    Err(e) => ProbeFetchError::ProxyConnectFailed(e),
                };
                match err {
                    ProbeFetchError::ProxyConnectFailed(_) => last_connect_err = Some(err),
                    other => last_non_connect_err = Some(other),
                }
            }
            if let Some(err) = last_non_connect_err {
                Err(err)
            } else if let Some(err) = last_connect_err {
                Err(err)
            } else {
                Err(ProbeFetchError::Unreachable(
                    "no route entry attempted".into(),
                ))
            }
        } else if let Some(probe) = direct_probe {
            match probe.get(effective_url, timeout).await {
                HttpProbeOutcome::Response { status, body } => Ok((status, body)),
                HttpProbeOutcome::Timeout => Err(ProbeFetchError::Timeout),
                HttpProbeOutcome::ConnectFailed
                | HttpProbeOutcome::ReadFailed
                | HttpProbeOutcome::ClientError => {
                    Err(ProbeFetchError::Unreachable("probe transport error".into()))
                }
            }
        } else if let Some(c) = chained_client {
            probe_url_inner(c, effective_url, timeout, false).await
        } else {
            probe_url_inner(&self.client, effective_url, timeout, false).await
        }
    }
}

fn evaluate_parsed_exit(
    provider: ProviderId,
    route: Option<&Route>,
    telemetry: &NetworkTelemetry,
    matrix: &ProviderMatrix,
    via_host: &str,
    via_label: String,
    parsed: helpers::ParsedExitProbe,
) -> CheckResult {
    let exit_ip = parsed.ip;
    let effective_cc = parsed
        .loc
        .as_deref()
        .filter(|cc| !cc.is_empty() && !matches!(*cc, "XX" | "ZZ"))
        .unwrap_or(&telemetry.country_code);
    let geo = evaluate_provider_geo(matrix, provider, effective_cc);
    if geo.status == CheckStatus::Critical {
        return CheckResult::critical(
            "PROVIDER_EXIT_BLOCKED_COUNTRY",
            format!(
                "Реальный выход {} ({}) определен как {} ({exit_ip}): {}",
                provider.display_name(),
                via_host,
                effective_cc,
                geo.message
            ),
            geo.guide_ref,
        )
        .with_measured_via(via_label);
    }

    if route.is_none() && exit_ip != telemetry.ip {
        return CheckResult::warning(
            "PROVIDER_EXIT_SPLIT_MISMATCH",
            format!(
                "Маршрут ИИ ({exit_ip}, {effective_cc}) и общий выход ({}) различаются (split tunnel/PAC) — проверьте настройки прокси и QUIC/DoH.",
                telemetry.ip
            ),
            geo.guide_ref,
        )
        .with_measured_via(via_label);
    }

    if geo.status == CheckStatus::Warning {
        return CheckResult::warning(
            "PROVIDER_EXIT_GEO_WARNING",
            format!(
                "Реальный выход {} ({exit_ip}, {effective_cc}): {}",
                via_host, geo.message
            ),
            geo.guide_ref,
        )
        .with_measured_via(via_label);
    }

    let colo_note = parsed
        .colo
        .as_deref()
        .map(|c| format!(", POP {c}"))
        .unwrap_or_default();
    let route_note = if route.is_some() && exit_ip != telemetry.ip {
        format!("; отличается от общей телеметрии маршрута {}", telemetry.ip)
    } else {
        String::new()
    };
    CheckResult::ok(
        "PROVIDER_EXIT_VERIFIED",
        format!(
            "Реальный выход {} подтвержден: {exit_ip} ({effective_cc}{colo_note}){route_note}.",
            provider.display_name()
        ),
    )
    .with_measured_via(via_label)
}
