//! Dual-stack exit probe evaluation and chained-proxy IPv4 identity alignment helpers.

use std::net::IpAddr;
use std::time::Duration;

use super::NetworkTelemetry;
use super::helpers::{ParsedExitProbe, parse_cloudflare_trace};
use crate::auditor::geo_matrix::{CheckResult, CheckStatus, ProviderId, evaluate_provider_geo};
use crate::auditor::rules::ProviderMatrix;
use crate::routing::Route;

const CHAINED_IPV4_ALIGN_TIMEOUT: Duration = Duration::from_millis(2500);
const CHAINED_CF_TRACE_URL: &str = "https://1.1.1.1/cdn-cgi/trace";
const CHAINED_IPIFY_URL: &str = "https://api.ipify.org";

pub(super) fn same_ip_family(a: &str, b: &str) -> bool {
    match (a.trim().parse::<IpAddr>(), b.trim().parse::<IpAddr>()) {
        (Ok(ip_a), Ok(ip_b)) => ip_a.is_ipv4() == ip_b.is_ipv4(),
        _ => true,
    }
}

pub(in crate::auditor::network) fn evaluate_parsed_exit(
    provider: ProviderId,
    route: Option<&Route>,
    telemetry: &NetworkTelemetry,
    matrix: &ProviderMatrix,
    via_host: &str,
    via_label: String,
    parsed: ParsedExitProbe,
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

    let norm_exit = crate::state::normalize_ip_str(&exit_ip);
    let norm_tel = crate::state::normalize_ip_str(&telemetry.ip);
    let ips_differ = norm_exit != norm_tel;
    let cross_family_same_country = !same_ip_family(&norm_exit, &norm_tel)
        && effective_cc.eq_ignore_ascii_case(telemetry.country_code.trim());

    if route.is_none() && ips_differ && !cross_family_same_country {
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
    let route_note = if route.is_some() && ips_differ {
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

/// Aligns IPv6 `NetworkTelemetry` resolved through a dual-stack `chained_proxy` (where JSON GeoIP
/// endpoints like `ipwho.is` may resolve AAAA) with the proxy's IPv4 egress identity so telemetry
/// matches IPv4-only `probe_ip()`, exit probes, and IPv4 pins. Preserves IPv6 on IPv6-only exits
/// or when IPv4 exits in a different country.
pub(in crate::auditor::network) async fn align_chained_ipv4_identity(
    client: &reqwest::Client,
    telemetry: NetworkTelemetry,
) -> NetworkTelemetry {
    align_chained_ipv4_identity_with_urls(
        client,
        telemetry,
        CHAINED_CF_TRACE_URL,
        CHAINED_IPIFY_URL,
    )
    .await
}

pub(in crate::auditor::network) async fn align_chained_ipv4_identity_with_urls(
    client: &reqwest::Client,
    mut telemetry: NetworkTelemetry,
    trace_url: &str,
    ipify_url: &str,
) -> NetworkTelemetry {
    let is_v6 = telemetry
        .ip
        .trim()
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_ipv6());
    if !is_v6 {
        return telemetry;
    }

    if let Ok(resp) = client
        .get(trace_url)
        .timeout(CHAINED_IPV4_ALIGN_TIMEOUT)
        .send()
        .await
        && resp.status().is_success()
        && let Ok(body) = resp.text().await
        && let Some(trace) = parse_cloudflare_trace(&body)
        && trace.ip.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv4())
    {
        let tel_cc = telemetry.country_code.trim();
        let country_matches = trace.loc.as_deref().is_none_or(|cc| {
            cc.is_empty()
                || matches!(cc, "XX" | "ZZ")
                || tel_cc.is_empty()
                || cc.eq_ignore_ascii_case(tel_cc)
        });
        if country_matches {
            telemetry.ip = trace.ip;
        }
        return telemetry;
    }

    if let Ok(resp) = client
        .get(ipify_url)
        .timeout(CHAINED_IPV4_ALIGN_TIMEOUT)
        .send()
        .await
        && resp.status().is_success()
        && let Ok(body) = resp.text().await
        && let Ok(IpAddr::V4(v4)) = body.trim().parse::<IpAddr>()
    {
        telemetry.ip = v4.to_string();
    }

    telemetry
}
