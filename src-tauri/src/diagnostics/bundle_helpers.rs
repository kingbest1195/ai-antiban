use std::collections::BTreeMap;

use super::{
    DiagnosticCheckSummary, DiagnosticProviderAudit, mask_ip_address, sanitize_diagnostic_text,
};
use crate::{auditor, state, sysproxy};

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

pub(super) fn sanitize_report_entry(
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

pub(super) fn collect_masked_pinned_ips(data: &state::AppStateData) -> BTreeMap<String, String> {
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
