use std::sync::Arc;

use crate::{auditor, routing};

pub(super) fn detect_external_vpn_alongside_tun() -> bool {
    if !crate::sysproxy::os_effects_enabled() {
        return false;
    }
    #[cfg(target_os = "macos")]
    {
        let (names, temp_dns) = crate::proxy::coverage::detect_macos_vpn_state(
            &crate::sysproxy::platform::RealPlatform,
        );
        let non_zastava_utun =
            crate::sysproxy::platform::detect_non_zastava_utun_default_route(None);
        crate::sysproxy::platform::classify_full_vpn_third_party_conflict(
            &names,
            temp_dns,
            non_zastava_utun.as_deref(),
        )
        .is_some()
    }
    #[cfg(target_os = "windows")]
    {
        crate::win_native::network::get_adapters_addresses()
            .ok()
            .is_some_and(|adapters| {
                crate::proxy::server::vpn_conflict::detect_windows_vpn_conflict_for_tunnel(
                    &adapters, true,
                )
                .is_some()
            })
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        false
    }
}

pub(super) async fn evaluate_route_exit_reputation(
    auditor: &auditor::Auditor,
    route: &routing::Route,
    tel: &auditor::NetworkTelemetry,
) -> auditor::CheckResult {
    let asns = auditor.rules.dangerous_asns.read().await.clone();
    let tor_probe: Arc<dyn auditor::seams::IpProbe> =
        match auditor.resolver.client_for_route(route).await {
            Some(c) => Arc::new(auditor::seams::ClientIpProbe(c)),
            None => auditor.env_probe_for_routes(),
        };
    let tor = auditor::lookup_tor(&auditor.resolver.check_cache().tor, &*tor_probe, &tel.ip).await;
    auditor::evaluate_ip_reputation(
        &auditor::ExitIdentity {
            ip: &tel.ip,
            country_code: &tel.country_code,
            asn: tel.asn,
            isp: tel.isp.as_deref(),
            org: tel.org.as_deref(),
        },
        &asns,
        tor,
        false,
    )
}
