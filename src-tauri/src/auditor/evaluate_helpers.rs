//! DNSBL and address-reputation check helpers extracted from [`super::evaluate`].

use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::cache::{CheckCache, DNSBL_TTL, EXTERNAL_LIST_UNKNOWN_TTL};
use super::evaluate_checks::{CHECK_LIMIT_IO_ROUTED, resolver_view};
use super::ip_type::ExitIdentity;
use super::rules::DangerousAsns;
use super::run_check::run_check;
use super::{
    AuditEnv, CheckResult, NetworkTelemetry, check_all_dnsbl_with_doh, dnsbl,
    evaluate_dnsbl_report, evaluate_ip_reputation, lookup_tor, seams,
};

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_dnsbl_check(
    cache: Arc<CheckCache>,
    dangerous_asns: Arc<DangerousAsns>,
    ip: String,
    dnsbl_label: Arc<Mutex<String>>,
    env: AuditEnv,
    via_zastava_key: bool,
    use_env_probe_for_direct: bool,
    route_client: Option<reqwest::Client>,
) -> CheckResult {
    let limit = if via_zastava_key {
        CHECK_LIMIT_IO_ROUTED
    } else {
        Duration::from_secs(5)
    };
    let dns = env.dns.clone();
    let doh_dns = if use_env_probe_for_direct {
        Some(Arc::new(dnsbl::DohDns::with_probe(env.probe.clone())) as Arc<dyn seams::DnsLookup>)
    } else if let Some(client) = route_client {
        Some(Arc::new(dnsbl::DohDns::with_client(client)) as Arc<dyn seams::DnsLookup>)
    } else {
        dnsbl::DohDns::real()
            .ok()
            .map(|d| Arc::new(d) as Arc<dyn seams::DnsLookup>)
    };
    run_check("DNSBL", limit, async move {
        let (result, summary) = cache
            .dnsbl
            .get_or_compute_with_unknown_ttl(
                &ip,
                DNSBL_TTL,
                EXTERNAL_LIST_UNKNOWN_TTL,
                |(r, _)| !r.is_unknown(),
                async {
                    let report = check_all_dnsbl_with_doh(dns, doh_dns, &ip, &dangerous_asns).await;
                    (evaluate_dnsbl_report(&report), report.summary_label)
                },
            )
            .await;
        *dnsbl_label.lock().unwrap_or_else(|e| e.into_inner()) = summary;
        result
    })
    .await
}

pub(super) async fn run_asn_check(
    cache: Arc<CheckCache>,
    dangerous_asns: Arc<DangerousAsns>,
    telemetry: NetworkTelemetry,
    env: AuditEnv,
    route_client: Option<reqwest::Client>,
    check_limit_io: Duration,
    is_pinned: bool,
) -> CheckResult {
    let tor_probe = match route_client {
        Some(client) => Arc::new(seams::ClientIpProbe(client)) as Arc<dyn seams::IpProbe>,
        None => env.probe,
    };
    run_check("Address Reputation", check_limit_io, async move {
        let tor = lookup_tor(&cache.tor, &*tor_probe, &telemetry.ip).await;
        evaluate_ip_reputation(
            &ExitIdentity {
                ip: &telemetry.ip,
                country_code: &telemetry.country_code,
                asn: telemetry.asn,
                isp: telemetry.isp.as_deref(),
                org: telemetry.org.as_deref(),
            },
            &dangerous_asns,
            tor,
            is_pinned,
        )
    })
    .await
}

pub(super) async fn run_dns_country_check(
    cache: Arc<CheckCache>,
    country: String,
    env: AuditEnv,
    via_zastava_key: bool,
    dns_protection: super::AuditProtectionContext,
    check_limit_io: Duration,
) -> CheckResult {
    run_check("DNS Country", check_limit_io, async move {
        let view = resolver_view(&env, &cache).await;
        super::probes::whoami::evaluate_dns_country_for_route_with_protection(
            &view,
            &country,
            via_zastava_key,
            dns_protection,
        )
    })
    .await
}
