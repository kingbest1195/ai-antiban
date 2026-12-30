use crate::auditor::geo_matrix::{CheckResult, GUIDE_PERSONAL_VPN, ProviderId, UnknownReason};
use crate::state::{AppStateData, IpHistoryEntry, normalize_ip_str};

pub const IMPOSSIBLE_TRAVEL_WINDOW_SECS: u64 = 4 * 3600; // 4 hours

fn evaluate_ip_pinning_slice(
    pinned_ips: &[&str],
    strict_enabled: bool,
    current_ip: &str,
) -> CheckResult {
    let current_raw = current_ip.trim();
    let current_norm = normalize_ip_str(current_raw);
    let pins: Vec<String> = pinned_ips
        .iter()
        .map(|s| normalize_ip_str(s))
        .filter(|s| !s.is_empty())
        .collect();
    let matched = !current_norm.is_empty() && pins.iter().any(|p| p == &current_norm);

    if strict_enabled {
        if pins.is_empty() {
            CheckResult::warning(
                "PINNED_IP_NOT_CONFIGURED",
                "Строгая привязка IP активна, но эталонный VPS не задан. Нажмите «Закрепить IP», чтобы зафиксировать безопасный сервер.",
                Some(GUIDE_PERSONAL_VPN.to_string()),
            )
        } else if matched {
            CheckResult::ok(
                "PINNED_IP_MATCH",
                format!("Трафик идет через ваш закрепленный личный VPS ({current_raw})."),
            )
        } else {
            let joined = pins.join(", ");
            CheckResult::critical(
                "PINNED_IP_MISMATCH",
                format!(
                    "Текущий адрес ({current_raw}) отличается от закреплённого ({joined}). Запрос приостановлен для защиты аккаунта.",
                ),
                Some(GUIDE_PERSONAL_VPN.to_string()),
            )
        }
    } else if matched {
        CheckResult::ok(
            "PINNED_IP_MATCH",
            format!("Подключено через закрепленный личный VPS ({current_raw})."),
        )
    } else {
        // Nothing is enforced and nothing was compared: not a "pass", the check just does not apply.
        CheckResult::unknown(
            "STRICT_PINNING_DISABLED",
            "Строгая привязка IP отключена: IP не сверялся с закрепленным (консультативный режим).",
            UnknownReason::NotApplicable,
        )
    }
}

/// Evaluates IP Pinning rule (single-IP backwards-compatible wrapper).
pub fn evaluate_ip_pinning(
    pinned_ip: Option<&str>,
    strict_enabled: bool,
    current_ip: &str,
) -> CheckResult {
    let slice: &[&str] = match pinned_ip.map(str::trim).filter(|s| !s.is_empty()) {
        Some(p) => &[p],
        None => &[],
    };
    evaluate_ip_pinning_slice(slice, strict_enabled, current_ip)
}

/// Evaluates IP Pinning against a multi-IP / 2-relay list of trusted pinned exit IPs.
pub fn evaluate_ip_pinning_multi(
    pinned_ips: &[String],
    strict_enabled: bool,
    current_ip: &str,
) -> CheckResult {
    let refs: Vec<&str> = pinned_ips.iter().map(String::as_str).collect();
    evaluate_ip_pinning_slice(&refs, strict_enabled, current_ip)
}

/// Evaluates IP pinning taking per-provider Zastava key routing into account.
///
/// When `route_label` is `Some(label)` (the provider is routed via a bound Zastava key), the
/// provider's exit IP is NEVER compared against the global/VPN `pinned_ip` (`global_pinned_ip`).
/// Only an explicit per-provider pin (`provider_pinned_ip`) is checked if present; otherwise the
/// active Zastava key itself acts as the IP pin (`PINNED_BY_ZASTAVA_KEY`, `is_pinned = true`).
pub fn evaluate_ip_pinning_for_route(
    provider_pinned_ip: Option<&str>,
    global_pinned_ip: Option<&str>,
    strict_enabled: bool,
    current_ip: &str,
    route_label: Option<&str>,
) -> (CheckResult, bool) {
    let to_vec = |o: Option<&str>| {
        o.map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| vec![s.to_string()])
            .unwrap_or_default()
    };
    evaluate_ip_pinning_for_route_multi(
        &to_vec(provider_pinned_ip),
        &to_vec(global_pinned_ip),
        strict_enabled,
        current_ip,
        route_label,
    )
}

/// Multi-IP / 2-relay variant of [`evaluate_ip_pinning_for_route`].
pub fn evaluate_ip_pinning_for_route_multi(
    provider_pinned_ips: &[String],
    global_pinned_ips: &[String],
    strict_enabled: bool,
    current_ip: &str,
    route_label: Option<&str>,
) -> (CheckResult, bool) {
    let current_raw = current_ip.trim();
    let current_norm = normalize_ip_str(current_raw);
    let matches_any = |list: &[String]| {
        !current_norm.is_empty() && list.iter().any(|p| normalize_ip_str(p) == current_norm)
    };
    let has_any = |list: &[String]| list.iter().any(|p| !normalize_ip_str(p).is_empty());

    if let Some(label) = route_label {
        if has_any(provider_pinned_ips) {
            let res = evaluate_ip_pinning_multi(provider_pinned_ips, strict_enabled, current_raw);
            return (res, matches_any(provider_pinned_ips));
        }
        let (label_clean, msg) = (label.trim(), current_raw);
        let text = if label_clean.is_empty() {
            format!("IP закреплён ключом Заставы ({msg}).")
        } else {
            format!("IP закреплён ключом Заставы «{label_clean}» ({msg}).")
        };
        return (CheckResult::ok("PINNED_BY_ZASTAVA_KEY", text), true);
    }

    let effective = if has_any(provider_pinned_ips) {
        provider_pinned_ips
    } else {
        global_pinned_ips
    };
    let res = evaluate_ip_pinning_multi(effective, strict_enabled, current_raw);
    let is_pinned = matches_any(effective);
    (res, is_pinned)
}

/// Evaluates IP pinning using `AppStateData`'s multi-IP pins (`pinned_ips_multi` / `pinned_ips` /
/// `pinned_ip`) and `trusted_exceptions`.
pub fn evaluate_ip_pinning_for_state(
    state_data: &AppStateData,
    provider: ProviderId,
    current_ip: &str,
    route_label: Option<&str>,
) -> (CheckResult, bool) {
    let pid = provider.as_str();
    let (provider_pins, global_pins) = (
        state_data.pinned_ips_for_provider(pid, true),
        state_data.pinned_ips_for_provider("default", false),
    );
    let (res, is_pinned) = evaluate_ip_pinning_for_route_multi(
        &provider_pins,
        &global_pins,
        state_data.strict_pinning_enabled,
        current_ip,
        route_label,
    );
    if !is_pinned && state_data.is_ip_trusted_for_provider(pid, current_ip) {
        let msg = format!("Подключено через доверенный выход ({}).", current_ip.trim());
        return (CheckResult::ok("PINNED_IP_MATCH", msg), true);
    }
    (res, is_pinned)
}

fn format_elapsed(elapsed_secs: u64) -> String {
    let elapsed_hours = elapsed_secs / 3600;
    let elapsed_mins = (elapsed_secs % 3600) / 60;
    if elapsed_hours > 0 {
        format!("{elapsed_hours}ч {elapsed_mins}м")
    } else {
        format!("{elapsed_mins}м")
    }
}

/// Evaluates impossible geographical travel based on provider's session history.
pub fn evaluate_impossible_travel(
    history: &[IpHistoryEntry],
    current_country_raw: &str,
    current_timestamp: u64,
    provider: ProviderId,
) -> CheckResult {
    evaluate_impossible_travel_with_exit(
        history,
        current_country_raw,
        None,
        None,
        current_timestamp,
        provider,
    )
}

/// Evaluates impossible geographical travel and same-country ASN/datacenter jumps based on
/// provider's session history and the current exit IP / ASN.
pub fn evaluate_impossible_travel_with_exit(
    history: &[IpHistoryEntry],
    current_country_raw: &str,
    current_ip_raw: Option<&str>,
    current_asn: Option<u32>,
    current_timestamp: u64,
    provider: ProviderId,
) -> CheckResult {
    let current_country = current_country_raw.trim().to_uppercase();

    // Look at the most recent historical entry
    let prev = match history.last() {
        Some(entry) => entry,
        None => {
            return CheckResult::unknown(
                "HISTORY_FIRST_SESSION",
                "Первая сессия для этого провайдера: истории стран для сравнения еще нет.",
                UnknownReason::NotApplicable,
            );
        }
    };

    let prev_country = prev.country_code.trim().to_uppercase();
    let elapsed_secs = current_timestamp.saturating_sub(prev.timestamp);

    if prev_country != current_country {
        if elapsed_secs < IMPOSSIBLE_TRAVEL_WINDOW_SECS {
            let time_str = format_elapsed(elapsed_secs);

            let provider_name = provider.display_name();
            let msg = format!(
                "Аномалия Impossible Travel: резкая смена страны ({prev_country} -> {current_country}) за {time_str} ({prev_country} to {current_country}). Антифрод {provider_name} банит за прыжки между странами.",
            );

            // Anthropic is especially strict on rapid location hops
            if provider == ProviderId::Anthropic {
                return CheckResult::critical(
                    "IMPOSSIBLE_TRAVEL_CRITICAL",
                    msg,
                    Some(GUIDE_PERSONAL_VPN.to_string()),
                );
            } else {
                return CheckResult::warning(
                    "IMPOSSIBLE_TRAVEL_WARNING",
                    msg,
                    Some(GUIDE_PERSONAL_VPN.to_string()),
                );
            }
        }
    } else if !current_country.is_empty() && elapsed_secs < IMPOSSIBLE_TRAVEL_WINDOW_SECS {
        let prev_asn = prev.asn.filter(|&a| a > 0);
        let cur_asn = current_asn.filter(|&a| a > 0);
        let prev_ip = normalize_ip_str(&prev.ip);
        let cur_ip = current_ip_raw.map(normalize_ip_str).unwrap_or_default();
        if let (Some(pa), Some(ca)) = (prev_asn, cur_asn)
            && pa != ca
            && !prev_ip.is_empty()
            && !cur_ip.is_empty()
            && prev_ip != cur_ip
        {
            let time_str = format_elapsed(elapsed_secs);
            return CheckResult::warning(
                "TRAVEL_ASN_JUMP_SAME_COUNTRY",
                format!(
                    "Резкая смена дата-центра/ASN внутри {current_country} (AS{pa} -> AS{ca}, {prev_ip} -> {cur_ip}) за {time_str} без 4-часовой паузы. Антифрод отслеживает переходы между разными провайдерами в одной стране."
                ),
                Some(GUIDE_PERSONAL_VPN.to_string()),
            );
        }
    }

    let text = if prev_country == current_country {
        format!("Страна выхода ({current_country}) совпадает со страной последней записи истории.")
    } else {
        format!(
            "Страна сменилась ({prev_country} -> {current_country}), но с последней записи истории прошло больше 4 ч."
        )
    };
    CheckResult::ok("TRAVEL_NORMAL", text)
}

fn is_blocked_country_for_travel_grace(country_raw: &str) -> bool {
    let cc = country_raw.trim();
    crate::is_sanctioned_or_blocked_country(cc)
        || cc.eq_ignore_ascii_case("HK")
        || cc.eq_ignore_ascii_case("CN")
        || cc.eq_ignore_ascii_case("MO")
}

fn is_travel_anomaly_code(code: &str) -> bool {
    matches!(
        code,
        "IMPOSSIBLE_TRAVEL_CRITICAL"
            | "IMPOSSIBLE_TRAVEL_WARNING"
            | "TRAVEL_ASN_JUMP_SAME_COUNTRY"
            | "AI_STUDIO_IP_UNSTABLE"
    )
}

/// Evaluates impossible travel / ASN jump, plus same-country IP stability for Gemini AI Studio
/// when `session_ip_stability_for_studio` is enabled.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_impossible_travel_with_pin_exit_and_studio(
    history: &[IpHistoryEntry],
    current_country_raw: &str,
    current_ip_raw: Option<&str>,
    current_asn: Option<u32>,
    current_timestamp: u64,
    provider: ProviderId,
    is_pinned: bool,
    session_ip_stability_for_studio: bool,
) -> CheckResult {
    let res = evaluate_impossible_travel_with_pin_and_exit(
        history,
        current_country_raw,
        current_ip_raw,
        current_asn,
        current_timestamp,
        provider,
        is_pinned,
    );
    if !session_ip_stability_for_studio
        || provider != ProviderId::Gemini
        || is_pinned
        || res.code != "TRAVEL_NORMAL"
    {
        return res;
    }
    if let Some(prev) = history.last() {
        let elapsed_secs = current_timestamp.saturating_sub(prev.timestamp);
        let prev_ip = normalize_ip_str(&prev.ip);
        let cur_ip = current_ip_raw.map(normalize_ip_str).unwrap_or_default();
        if elapsed_secs < IMPOSSIBLE_TRAVEL_WINDOW_SECS
            && !prev_ip.is_empty()
            && !cur_ip.is_empty()
            && prev_ip != cur_ip
        {
            return CheckResult::warning(
                "AI_STUDIO_IP_UNSTABLE",
                format!(
                    "Смена IP во время активной сессии AI Studio ({prev_ip} -> {cur_ip}). Для aistudio.google.com, generativelanguage.googleapis.com и aiplatform.googleapis.com сохраняйте стабильный IP/ASN."
                ),
                Some(GUIDE_PERSONAL_VPN.to_string()),
            );
        }
    }
    res
}

/// Pin-aware variant of [`evaluate_impossible_travel`]: returning to an explicitly pinned IP on
/// a non-sanctioned/non-blocked country within `<4h` does not trigger travel/ASN-jump warnings.
pub fn evaluate_impossible_travel_with_pin(
    history: &[IpHistoryEntry],
    current_country_raw: &str,
    current_timestamp: u64,
    provider: ProviderId,
    is_pinned: bool,
) -> CheckResult {
    evaluate_impossible_travel_with_pin_and_exit(
        history,
        current_country_raw,
        None,
        None,
        current_timestamp,
        provider,
        is_pinned,
    )
}

/// Pin-aware variant of [`evaluate_impossible_travel_with_exit`].
pub fn evaluate_impossible_travel_with_pin_and_exit(
    history: &[IpHistoryEntry],
    current_country_raw: &str,
    current_ip_raw: Option<&str>,
    current_asn: Option<u32>,
    current_timestamp: u64,
    provider: ProviderId,
    is_pinned: bool,
) -> CheckResult {
    let res = evaluate_impossible_travel_with_exit(
        history,
        current_country_raw,
        current_ip_raw,
        current_asn,
        current_timestamp,
        provider,
    );
    if is_pinned
        && !is_blocked_country_for_travel_grace(current_country_raw)
        && is_travel_anomaly_code(&res.code)
    {
        let cc = current_country_raw.trim().to_uppercase();
        return CheckResult::ok(
            "TRAVEL_PINNED_RETURN",
            format!(
                "Возврат на ваш закреплённый IP в {cc}: смена страны или ASN относительно предыдущего VPN допустима."
            ),
        );
    }
    res
}

/// State-aware travel check that treats multi-IP pins (`pinned_ips_multi` / `pinned_ips` /
/// `pinned_ip`) and `trusted_exceptions` identically so switching `IP_A <-> IP_B` across ASNs in
/// the same non-blocked country never produces `TRAVEL_ASN_JUMP_SAME_COUNTRY`.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_impossible_travel_for_state(
    history: &[IpHistoryEntry],
    state_data: &AppStateData,
    current_country_raw: &str,
    current_ip_raw: Option<&str>,
    current_asn: Option<u32>,
    current_timestamp: u64,
    provider: ProviderId,
    is_routed: bool,
    session_ip_stability_for_studio: bool,
) -> CheckResult {
    let trusted_exit = current_ip_raw
        .is_some_and(|ip| state_data.is_ip_pinned_or_trusted(provider.as_str(), is_routed, ip));
    evaluate_impossible_travel_with_pin_exit_and_studio(
        history,
        current_country_raw,
        current_ip_raw,
        current_asn,
        current_timestamp,
        provider,
        trusted_exit,
        session_ip_stability_for_studio,
    )
}

/// Downgrades `IMPOSSIBLE_TRAVEL_CRITICAL` / `IMPOSSIBLE_TRAVEL_WARNING` in `report` when
/// `is_pinned` is `true`, exit geo is non-sanctioned/non-blocked (neither `Critical` nor `Unknown`),
/// and no other check is `Critical`. Recomputes `overall_status`, `trust_score`, and counts.
pub fn apply_pinned_travel_grace(report: &mut crate::auditor::RiskReport, is_pinned: bool) -> bool {
    if !is_pinned {
        return false;
    }
    let cc = report.telemetry.country_code.trim();
    if cc.is_empty()
        || is_blocked_country_for_travel_grace(cc)
        || report.geo_result.status.is_critical()
        || report.geo_result.status.is_unknown()
    {
        return false;
    }

    let has_other_critical = report
        .checks
        .iter()
        .any(|c| c.status.is_critical() && !is_travel_anomaly_code(&c.code))
        || (report.pinning_result.status.is_critical()
            && !is_travel_anomaly_code(&report.pinning_result.code))
        || report.dnsbl_result.status.is_critical()
        || report.asn_result.status.is_critical()
        || report.ipv6_result.status.is_critical();
    let has_travel_anomaly = is_travel_anomaly_code(&report.travel_result.code)
        || report
            .checks
            .iter()
            .any(|c| is_travel_anomaly_code(&c.code));
    if has_other_critical || !has_travel_anomaly {
        return false;
    }

    let grace = CheckResult::ok(
        "TRAVEL_PINNED_RETURN",
        format!(
            "Возврат на ваш закреплённый IP в {}: смена страны относительно предыдущего VPN допустима.",
            cc.to_uppercase()
        ),
    );
    if is_travel_anomaly_code(&report.travel_result.code) {
        report.travel_result = grace.clone();
    }
    for check in &mut report.checks {
        if is_travel_anomaly_code(&check.code) {
            *check = grace.clone();
        }
    }
    if report.checks.is_empty() {
        report.overall_status = crate::auditor::OverallStatus::Green;
        report.trust_score = 100;
    } else {
        let verdict = crate::auditor::score_checks(&report.checks, true);
        report.overall_status = verdict.overall_status;
        report.trust_score = verdict.trust_score;
        report.unknown_count = verdict.unknown_count;
        report.applicable_count = verdict.applicable_count;
        report.incomplete = verdict.incomplete;
        report.effective_passed_count = verdict.effective_passed_count;
        report.effective_total_count = verdict.effective_total_count;
        report.dns_probe_exempt_count = verdict.dns_probe_exempt_count;
        report.dns_probe_exempt = verdict.dns_probe_exempt;
    }
    true
}

#[cfg(test)]
#[path = "history_tests.rs"]
mod tests;
