//! Sanitized diagnostic bundle and copyable error report builders.

pub use crate::core::redact::{mask_ip_address, sanitize_diagnostic_text};
use crate::{auditor, routing, state, sysproxy};
use std::collections::{BTreeMap, HashMap};

/// Sanitized route binding summary for a provider (never contains URLs, hosts, ports, or keys).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DiagnosticProviderRoute {
    pub mode: String,
    pub route_id: Option<String>,
    pub name: Option<String>,
    pub country: Option<String>,
    pub enabled: bool,
    pub is_default: bool,
    pub is_profile_route: bool,
}

/// Sanitized check entry inside [`DiagnosticProviderAudit`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DiagnosticCheckSummary {
    pub code: String,
    pub status: auditor::CheckStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<auditor::UnknownReason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub measured_via: Option<String>,
    pub message: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_addrs_masked: Vec<String>,
}

/// Sanitized audit status per AI provider (`anthropic`, `openai`, `gemini`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DiagnosticProviderAudit {
    pub status: String,
    pub trust_score: Option<u8>,
    pub incomplete: bool,
    pub unknown_count: u8,
    pub applicable_count: u8,
    pub exit_ip_masked: Option<String>,
    pub exit_country: Option<String>,
    pub asn: Option<u32>,
    pub checks: Vec<DiagnosticCheckSummary>,
    pub last_history_country: Option<String>,
    pub last_history_ip_masked: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Sanitized gateway counters included in [`DiagnosticBundle`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DiagnosticGatewayStats {
    pub protected_ai_requests: u64,
    pub intercepted_leaks: u64,
    pub direct_bypassed_requests: u64,
    pub active_ai_tunnels: u64,
    pub uptime_seconds: u64,
}

/// Sanitized v5.0 core tunnel state summary (never includes raw credentials, tokens, or `source_url`).
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub struct DiagnosticV50Summary {
    pub tunnel_mode: state::CoreTunnelMode,
    pub failover_policy: state::FailoverPolicy,
    pub tunnel_profile_id: Option<String>,
    pub selected_tunnel_node: Option<String>,
    #[serde(default)]
    pub provider_tunnel_nodes: BTreeMap<String, String>,
    pub active_mixed_port: Option<u16>,
    #[serde(default)]
    pub tunnel_state: Option<String>,
    #[serde(default)]
    pub active_backend: Option<String>,
    #[serde(default)]
    pub transport_mode: state::CoreTunnelTransportMode,
    #[serde(default)]
    pub tun_elevated: bool,
    #[serde(default)]
    pub tunnel_active_primary: bool,
    #[serde(default)]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TunnelDiagnosticSnapshot {
    state: String,
    active_backend: String,
    tun_elevated: bool,
    last_error: Option<String>,
}

static LAST_TUNNEL_DIAG_SNAPSHOT: std::sync::RwLock<Option<TunnelDiagnosticSnapshot>> =
    std::sync::RwLock::new(None);

/// Records the latest sanitized core tunnel lifecycle snapshot for diagnostic bundles.
pub fn record_tunnel_status_snapshot(
    state: &str,
    active_backend: &str,
    tun_elevated: bool,
    last_error: Option<&str>,
) {
    let snap = TunnelDiagnosticSnapshot {
        state: state.to_string(),
        active_backend: active_backend.to_string(),
        tun_elevated,
        last_error: last_error.map(sanitize_diagnostic_text),
    };
    if let Ok(mut g) = LAST_TUNNEL_DIAG_SNAPSHOT.write() {
        *g = Some(snap);
    }
}

fn read_tunnel_status_snapshot() -> Option<TunnelDiagnosticSnapshot> {
    LAST_TUNNEL_DIAG_SNAPSHOT
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// Sanitized, shareable diagnostic report produced by `export_diagnostic_bundle_cmd`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DiagnosticBundle {
    pub app_version: String,
    pub os: String,
    pub arch: String,
    pub os_version: Option<String>,
    pub sysproxy_enabled: bool,
    pub cli_protection_enabled: bool,
    pub cli_mode: state::CliMode,
    pub split_tunnel_mode: bool,
    pub sync_ai_tz_enabled: bool,
    pub synced_ai_timezone: Option<String>,
    pub hide_ip_mode: bool,
    pub strict_pinning_enabled: bool,
    pub manual_killswitch: bool,
    pub interception_behavior: state::InterceptionBehavior,
    pub gateway_port: u16,
    pub blocked_providers: Vec<String>,
    pub session_allowed_providers: Vec<String>,
    pub provider_routes: BTreeMap<String, DiagnosticProviderRoute>,
    pub audit_reports: BTreeMap<String, DiagnosticProviderAudit>,
    pub gateway_stats: DiagnosticGatewayStats,
    pub recent_diagnostics: Vec<String>,
    #[serde(default)]
    pub unmapped_companion_domains: Vec<String>,
    #[serde(default)]
    pub third_party_vpn_conflict: Option<sysproxy::VpnConflictInfo>,
    #[serde(default)]
    pub os_pac_effective: Option<bool>,
    #[serde(default)]
    pub os_pac_physical_applied: Option<bool>,
    #[serde(default)]
    pub v50_summary: DiagnosticV50Summary,
    #[serde(default)]
    pub pinned_ips: BTreeMap<String, String>,
    #[serde(default)]
    pub route_count: usize,
    #[serde(default)]
    pub default_route_id: Option<String>,
}

fn pac_url_matches_gateway(url: Option<&str>, expected: &str) -> bool {
    url.is_some_and(|u| {
        u.trim()
            .trim_end_matches('/')
            .eq_ignore_ascii_case(expected)
    })
}

fn read_os_pac_effective_with(
    platform: &dyn sysproxy::platform::Platform,
    gateway_port: u16,
) -> Option<bool> {
    if gateway_port == 0 {
        return None;
    }
    let eff = platform.effective_proxy().ok()?;
    let expected = format!("http://127.0.0.1:{gateway_port}/proxy.pac");
    Some(
        eff.pac_enabled == Some(true) && pac_url_matches_gateway(eff.pac_url.as_deref(), &expected),
    )
}

fn read_os_pac_physical_applied_with(
    platform: &dyn sysproxy::platform::Platform,
    gateway_port: u16,
) -> Option<bool> {
    if gateway_port == 0 {
        return None;
    }
    let expected = format!("http://127.0.0.1:{gateway_port}/proxy.pac");
    let enabled: Vec<sysproxy::platform::ServiceId> = platform
        .list_services()
        .ok()?
        .into_iter()
        .filter(|s| s.enabled)
        .collect();
    let active_devices = platform.active_physical_devices();
    let physical: Vec<sysproxy::platform::ServiceId> =
        sysproxy::platform::classify_services(platform, &enabled)
            .into_iter()
            .filter_map(|(svc, kind)| {
                if kind != sysproxy::platform::ServiceKind::Physical
                    || sysproxy::platform::is_virtual_or_non_routable_service(&svc)
                {
                    return None;
                }
                if let Some(ref devs) = active_devices
                    && !devs.contains(&svc.device)
                {
                    return None;
                }
                Some(svc)
            })
            .collect();
    if physical.is_empty() {
        return None;
    }
    let mut saw_readable = false;
    let mut all_applied = true;
    for svc in physical {
        let Ok(pac) = platform.get_pac(&svc) else {
            continue;
        };
        saw_readable = true;
        if !(pac.enabled == Some(true) && pac_url_matches_gateway(pac.url.as_deref(), &expected)) {
            all_applied = false;
        }
    }
    saw_readable.then_some(all_applied)
}

pub fn build_error_diagnostics_report(
    error_title: Option<&str>,
    error_message: Option<&str>,
    gateway_port: u16,
    os_lines: &[String],
    entries: &[String],
) -> String {
    let mut out = Vec::new();
    out.push(format!(
        "Zastava v{} ({}/{})",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH
    ));
    if let Some(title) = error_title.map(str::trim).filter(|s| !s.is_empty()) {
        out.push(format!("Error title: {title}"));
    }
    if let Some(msg) = error_message.map(str::trim).filter(|s| !s.is_empty()) {
        out.push(format!("Error text: {msg}"));
    }
    out.push(format!(
        "State: sysproxy_active={}, cli_active={}, gateway_port={}, chained_proxy_set={}",
        sysproxy::is_sysproxy_active(),
        sysproxy::is_cli_protection_enabled(),
        gateway_port,
        sysproxy::get_chained_proxy().is_some()
    ));

    if let Some(conflict) = sysproxy::third_party_vpn_conflict() {
        out.push(format!(
            "Third-party VPN conflict: {} (pac_enabled={:?}, url_matches={})",
            sanitize_diagnostic_text(&conflict.vpn_name),
            conflict.effective_pac_enabled,
            conflict.effective_url_matches
        ));
    }

    if !os_lines.is_empty() {
        out.push("--- OS Network Snapshot ---".to_string());
        out.extend(os_lines.iter().cloned());
    }

    out.push("--- Diagnostic Log ---".to_string());
    if entries.is_empty() {
        out.push("(no recorded events in this session)".to_string());
    } else {
        out.extend(entries.iter().cloned());
    }

    out.join("\n")
}

fn sanitize_report_entry(
    report: &auditor::RiskReport,
    last_history: Option<&state::IpHistoryEntry>,
) -> DiagnosticProviderAudit {
    let status = match report.overall_status {
        auditor::OverallStatus::Green => "green",
        auditor::OverallStatus::Yellow => "yellow",
        auditor::OverallStatus::Red => "red",
    }
    .to_string();

    let exit_ip_masked =
        (!report.telemetry.ip.trim().is_empty()).then(|| mask_ip_address(&report.telemetry.ip));
    let exit_country = (!report.telemetry.country_code.trim().is_empty())
        .then(|| report.telemetry.country_code.trim().to_uppercase());

    let checks = report
        .checks
        .iter()
        .map(|c| {
            let source_addrs_masked = c
                .detail
                .as_ref()
                .map(|d| {
                    d.sources
                        .iter()
                        .filter_map(|s| s.addr.as_deref())
                        .map(mask_ip_address)
                        .collect()
                })
                .unwrap_or_default();
            DiagnosticCheckSummary {
                code: c.code.clone(),
                status: c.status,
                reason: c.reason,
                measured_via: c.measured_via.as_deref().map(sanitize_diagnostic_text),
                message: sanitize_diagnostic_text(&c.message),
                source_addrs_masked,
            }
        })
        .collect();

    DiagnosticProviderAudit {
        status,
        trust_score: Some(report.trust_score),
        incomplete: report.incomplete,
        unknown_count: report.unknown_count,
        applicable_count: report.applicable_count,
        exit_ip_masked,
        exit_country,
        asn: report.telemetry.asn,
        checks,
        last_history_country: last_history.map(|h| h.country_code.clone()),
        last_history_ip_masked: last_history.map(|h| mask_ip_address(&h.ip)),
        error: None,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn build_sanitized_diagnostic_bundle(
    data: &state::AppStateData,
    stats: &state::GatewayStatsSnapshot,
    provider_reports: &HashMap<String, Result<auditor::RiskReport, String>>,
    sysproxy_enabled: bool,
    cli_protection_enabled: bool,
    gateway_port: u16,
    os_version: Option<String>,
    diag_entries: &[String],
) -> DiagnosticBundle {
    build_sanitized_diagnostic_bundle_with_platform(
        data,
        stats,
        provider_reports,
        sysproxy_enabled,
        cli_protection_enabled,
        gateway_port,
        os_version,
        diag_entries,
        &sysproxy::platform::RealPlatform,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_sanitized_diagnostic_bundle_with_platform(
    data: &state::AppStateData,
    stats: &state::GatewayStatsSnapshot,
    provider_reports: &HashMap<String, Result<auditor::RiskReport, String>>,
    sysproxy_enabled: bool,
    cli_protection_enabled: bool,
    gateway_port: u16,
    os_version: Option<String>,
    diag_entries: &[String],
    platform: &dyn sysproxy::platform::Platform,
) -> DiagnosticBundle {
    let mut blocked_providers: Vec<String> = data.blocked_providers.iter().cloned().collect();
    blocked_providers.sort();
    let mut session_allowed_providers: Vec<String> =
        data.session_allowed_providers.iter().cloned().collect();
    session_allowed_providers.sort();

    let mut provider_routes = BTreeMap::new();
    let mut audit_reports = BTreeMap::new();

    for provider in state::KNOWN_PROVIDERS {
        let selection = routing::select_route(data, provider);
        let route_summary = match selection {
            routing::RouteSelection::Direct => DiagnosticProviderRoute {
                mode: "direct".to_string(),
                route_id: None,
                name: None,
                country: None,
                enabled: true,
                is_default: false,
                is_profile_route: false,
            },
            routing::RouteSelection::Route(r) => DiagnosticProviderRoute {
                mode: "route".to_string(),
                route_id: Some(r.id.clone()),
                name: Some(sanitize_diagnostic_text(&r.label)),
                country: r.country.clone(),
                enabled: r.enabled,
                is_default: data.default_route_id.as_deref() == Some(r.id.as_str()),
                is_profile_route: data.profile_route_id.as_deref() == Some(r.id.as_str()),
            },
            routing::RouteSelection::Missing(id) => DiagnosticProviderRoute {
                mode: "missing".to_string(),
                route_id: Some(sanitize_diagnostic_text(&id)),
                name: None,
                country: None,
                enabled: false,
                is_default: false,
                is_profile_route: false,
            },
            routing::RouteSelection::Invalid(_) => DiagnosticProviderRoute {
                mode: "invalid".to_string(),
                route_id: Some(routing::INVALID_PROFILE_ROUTE_ID.to_string()),
                name: None,
                country: None,
                enabled: false,
                is_default: false,
                is_profile_route: true,
            },
        };
        provider_routes.insert(provider.to_string(), route_summary);

        let scoped_key = data.ip_history_key_for_provider(provider);
        let last_history = data
            .ip_history
            .get(&scoped_key)
            .and_then(|h| h.last())
            .or_else(|| data.ip_history.get(provider).and_then(|h| h.last()));
        let audit_summary = match provider_reports.get(provider) {
            Some(Ok(report)) => sanitize_report_entry(report, last_history),
            Some(Err(err)) => DiagnosticProviderAudit {
                status: "unavailable".to_string(),
                trust_score: None,
                incomplete: true,
                unknown_count: 0,
                applicable_count: 0,
                exit_ip_masked: None,
                exit_country: None,
                asn: last_history.and_then(|h| h.asn),
                checks: Vec::new(),
                last_history_country: last_history.map(|h| h.country_code.clone()),
                last_history_ip_masked: last_history.map(|h| mask_ip_address(&h.ip)),
                error: Some(sanitize_diagnostic_text(err)),
            },
            None => DiagnosticProviderAudit {
                status: "unavailable".to_string(),
                trust_score: None,
                incomplete: true,
                unknown_count: 0,
                applicable_count: 0,
                exit_ip_masked: None,
                exit_country: None,
                asn: last_history.and_then(|h| h.asn),
                checks: Vec::new(),
                last_history_country: last_history.map(|h| h.country_code.clone()),
                last_history_ip_masked: last_history.map(|h| mask_ip_address(&h.ip)),
                error: None,
            },
        };
        audit_reports.insert(provider.to_string(), audit_summary);
    }

    DiagnosticBundle {
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        os_version: os_version.map(|v| sanitize_diagnostic_text(&v)),
        sysproxy_enabled,
        cli_protection_enabled,
        cli_mode: data.cli_mode,
        split_tunnel_mode: data.split_tunnel_mode,
        sync_ai_tz_enabled: data.sync_ai_tz_enabled,
        synced_ai_timezone: data.synced_ai_timezone.clone(),
        hide_ip_mode: data.hide_ip_mode,
        strict_pinning_enabled: data.strict_pinning_enabled,
        manual_killswitch: data.manual_killswitch,
        interception_behavior: data.interception_behavior,
        gateway_port,
        blocked_providers,
        session_allowed_providers,
        provider_routes,
        audit_reports,
        gateway_stats: DiagnosticGatewayStats {
            protected_ai_requests: stats.protected_ai_requests,
            intercepted_leaks: stats.intercepted_leaks,
            direct_bypassed_requests: stats.direct_bypassed_requests,
            active_ai_tunnels: stats.active_ai_tunnels,
            uptime_seconds: stats.uptime_seconds,
        },
        recent_diagnostics: diag_entries
            .iter()
            .map(|line| sanitize_diagnostic_text(line))
            .collect(),
        unmapped_companion_domains:
            crate::proxy::domain_drift::recorded_unmapped_companion_domains()
                .into_iter()
                .map(|h| sanitize_diagnostic_text(&h))
                .collect(),
        third_party_vpn_conflict: sysproxy::third_party_vpn_conflict(),
        os_pac_effective: read_os_pac_effective_with(platform, gateway_port),
        os_pac_physical_applied: read_os_pac_physical_applied_with(platform, gateway_port),
        v50_summary: {
            let active_mixed_port = crate::tunnel::active_mixed_port_addr().map(|a| a.port());
            let snap = read_tunnel_status_snapshot();
            DiagnosticV50Summary {
                tunnel_mode: data.v50.tunnel_mode,
                failover_policy: data.v50.failover_policy,
                tunnel_profile_id: data
                    .v50
                    .tunnel_profile_id
                    .as_deref()
                    .map(sanitize_diagnostic_text),
                selected_tunnel_node: data
                    .v50
                    .selected_tunnel_node
                    .as_deref()
                    .map(sanitize_diagnostic_text),
                provider_tunnel_nodes: data
                    .v50
                    .provider_tunnel_nodes
                    .iter()
                    .map(|(k, v)| (sanitize_diagnostic_text(k), sanitize_diagnostic_text(v)))
                    .collect(),
                active_mixed_port,
                tunnel_state: snap
                    .as_ref()
                    .map(|s| s.state.clone())
                    .or_else(|| active_mixed_port.map(|_| "running".to_string())),
                active_backend: snap.as_ref().map(|s| s.active_backend.clone()),
                transport_mode: data.v50.transport_mode,
                tun_elevated: snap.as_ref().is_some_and(|s| s.tun_elevated),
                tunnel_active_primary: data.v50.tunnel_active_primary,
                last_error: snap.and_then(|s| s.last_error),
            }
        },
        pinned_ips: collect_masked_pinned_ips(data),
        route_count: data.routes.len(),
        default_route_id: data
            .default_route_id
            .as_deref()
            .map(sanitize_diagnostic_text),
    }
}

fn collect_masked_pinned_ips(data: &state::AppStateData) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (scope, ip) in &data.pinned_ips {
        let masked = mask_ip_address(ip);
        if !masked.is_empty() {
            out.insert(sanitize_diagnostic_text(scope), masked);
        }
    }
    if let Some(ip) = data.pinned_ip.as_deref()
        && !out.contains_key("default")
    {
        let masked = mask_ip_address(ip);
        if !masked.is_empty() {
            out.insert("default".to_string(), masked);
        }
    }
    for (scope, ips) in &data.pinned_ips_multi {
        let clean_scope = sanitize_diagnostic_text(scope);
        let masked: Vec<String> = ips
            .iter()
            .map(|ip| mask_ip_address(ip))
            .filter(|m| !m.is_empty())
            .collect();
        if !masked.is_empty() && !out.contains_key(&clean_scope) {
            out.insert(clean_scope, masked.join(", "));
        }
    }
    out
}

pub fn extract_os_version_from_snapshot(lines: &[String]) -> Option<String> {
    lines
        .iter()
        .find_map(|l| l.strip_prefix("macos_version: "))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

#[cfg(test)]
#[path = "bundle_tests.rs"]
mod tests;

#[cfg(test)]
mod wave2a_tests {
    use super::*;
    use crate::sysproxy::platform::{FakePlatform, PacState, ServiceId};

    #[test]
    fn v50_summary_and_os_pac_physical_applied_populate_and_keep_serde_compat() {
        let mut data = state::AppStateData::default();
        data.v50.transport_mode = state::CoreTunnelTransportMode::Auto;
        data.v50.tunnel_active_primary = true;
        record_tunnel_status_snapshot("running", "tun_gated", true, Some("err from 203.0.113.7"));

        let platform = FakePlatform::new();
        // Global scutil --proxy points to V2Box/VPN while Wi-Fi has Zastava PAC applied.
        platform.set_effective_pac(Some("http://10.0.0.2:1080/vpn.pac"), true);
        let wifi = ServiceId::new("en0", "Wi-Fi", "Wi-Fi");
        platform.add_service(wifi.clone());
        platform.set_active_physical_devices(&["en0"]);
        platform.seed_pac(
            &wifi,
            PacState {
                enabled: Some(true),
                url: Some("http://127.0.0.1:8899/proxy.pac".to_string()),
            },
        );
        let stats = state::GatewayStatsSnapshot {
            protected_ai_requests: 0,
            intercepted_leaks: 0,
            direct_bypassed_requests: 0,
            active_ai_tunnels: 0,
            uptime_seconds: 1,
            last_protected_host: None,
            recent_events: Vec::new(),
        };

        let bundle = build_sanitized_diagnostic_bundle_with_platform(
            &data,
            &stats,
            &HashMap::new(),
            true,
            false,
            8899,
            None,
            &[],
            &platform,
        );
        assert_eq!(bundle.os_pac_effective, Some(false));
        assert_eq!(bundle.os_pac_physical_applied, Some(true));
        assert_eq!(bundle.v50_summary.tunnel_state.as_deref(), Some("running"));
        assert_eq!(
            bundle.v50_summary.active_backend.as_deref(),
            Some("tun_gated")
        );
        assert_eq!(
            bundle.v50_summary.transport_mode,
            state::CoreTunnelTransportMode::Auto
        );
        assert!(bundle.v50_summary.tun_elevated);
        assert!(bundle.v50_summary.tunnel_active_primary);
        assert!(
            bundle
                .v50_summary
                .last_error
                .as_deref()
                .is_some_and(|e| !e.contains("203.0.113.7")),
            "last_error must mask IP addresses: {:?}",
            bundle.v50_summary.last_error
        );

        // Legacy JSON missing all new v50_summary fields and os_pac_physical_applied deserializes cleanly.
        let mut json = serde_json::to_value(&bundle).unwrap();
        let obj = json.as_object_mut().unwrap();
        obj.remove("os_pac_physical_applied");
        let v50 = obj["v50_summary"].as_object_mut().unwrap();
        for k in [
            "tunnel_state",
            "active_backend",
            "transport_mode",
            "tun_elevated",
            "tunnel_active_primary",
            "last_error",
        ] {
            v50.remove(k);
        }
        let legacy: DiagnosticBundle = serde_json::from_value(json).unwrap();
        assert_eq!(legacy.os_pac_physical_applied, None);
        assert_eq!(legacy.v50_summary.tunnel_state, None);
        assert_eq!(legacy.v50_summary.active_backend, None);
        assert!(!legacy.v50_summary.tun_elevated);
        assert!(!legacy.v50_summary.tunnel_active_primary);
        assert_eq!(legacy.v50_summary.last_error, None);
    }
}
