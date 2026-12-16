//! 4-vector Antigravity Reanimator diagnostics (F3).

use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::auditor::Auditor;
use crate::auditor::antigravity_cleaner::{
    resolve_antigravity_scan_dirs_in_home, scan_antigravity_locks_and_caches,
    scan_antigravity_locks_and_caches_in_dirs,
};
use crate::auditor::geo_matrix::{ProviderId, evaluate_provider_geo};
use crate::auditor::leaks::{AuditProtectionContext, IPV6_CHECK_URL, check_ipv6_leak_with_route};
use crate::auditor::network::current_timestamp;
use crate::auditor::seams::{ClientIpProbe, HttpProbeOutcome, IpProbe, LookupOutcome};
use crate::routing::RouteSelection;
use crate::state::AppState;

use super::antigravity_reanimator_checks::{
    detect_country_jump_in_room_and_history, detect_running_conflicting_oauth_tools,
    is_failed_precondition, is_route_refused_or_geo_403,
};
use super::antigravity_shield::{
    AntigravityVectorReport, AntigravityVectorStatus, SHIELD_STEP_TIMEOUT, resolve_ag_exit_context,
    vec_report,
};

pub use super::antigravity_reanimator_checks::classify_conflicting_oauth_tools;

const CLOUDCODE_PROBE_URL: &str = "https://cloudcode-pa.googleapis.com/";
const DAILY_CLOUDCODE_PROBE_URL: &str = "https://daily-cloudcode-pa.googleapis.com/";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AntigravityReanimatorReport {
    pub checked_at: u64,
    pub overall_ok: bool,
    pub pac_only_warning: bool,
    pub failed_precondition_detected: bool,
    pub ipv6_leak_detected: bool,
    pub clean_room_country_jump: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_country: Option<String>,
    #[serde(default)]
    pub detected_locks: Vec<String>,
    #[serde(default)]
    pub detected_region_caches: Vec<String>,
    #[serde(default)]
    pub conflicting_tools: Vec<String>,
    pub vectors: Vec<AntigravityVectorReport>,
}

pub async fn evaluate_antigravity_reanimator(
    auditor: &Auditor,
    state: &AppState,
) -> AntigravityReanimatorReport {
    evaluate_antigravity_reanimator_with_inputs(auditor, state, None, None).await
}

/// Testable 4-vector Reanimator evaluator with optional `home_override` and `process_names_override`.
pub async fn evaluate_antigravity_reanimator_with_inputs(
    auditor: &Auditor,
    state: &AppState,
    home_override: Option<&Path>,
    process_names_override: Option<&[&str]>,
) -> AntigravityReanimatorReport {
    let now = current_timestamp();
    let (data, ag_sel, ag_id, ag_usable, gm_id, exit_ip, exit_cc, _) =
        resolve_ag_exit_context(auditor, state).await;
    let matrix = auditor.rules.provider_matrix.read().await.clone();
    let protection =
        AuditProtectionContext::from_flags(ag_usable, auditor.current_protection_flags());
    let providers_enabled =
        !data.is_provider_disabled("antigravity") && !data.is_provider_disabled("gemini");
    let geo_ok = !exit_cc.is_empty()
        && evaluate_provider_geo(&matrix, ProviderId::Antigravity, &exit_cc)
            .status
            .is_ok();
    let shared_direct_vpn = providers_enabled && ag_id.is_none() && gm_id.is_none() && geo_ok;
    let pac_only_warning = matches!(ag_sel, RouteSelection::Route(_))
        || (protection.sysproxy_active && !shared_direct_vpn);
    let probe_client: Arc<dyn IpProbe> = if !auditor.use_env_probe_for_direct
        && ag_usable
        && let RouteSelection::Route(r) = &ag_sel
        && let Some(c) = auditor.resolver.client_for_route(r).await
    {
        Arc::new(ClientIpProbe(c))
    } else {
        auditor.env.probe.clone()
    };

    let home_buf = home_override.map(Path::to_path_buf);
    let mut proxy_vals: Vec<String> = [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ]
    .into_iter()
    .filter_map(|k| auditor.env.system.env_var(k))
    .collect();
    if let Some(cp) = crate::sysproxy::get_chained_proxy() {
        proxy_vals.push(cp);
    }
    let proc_owned: Option<Vec<String>> =
        process_names_override.map(|s| s.iter().map(|x| (*x).to_string()).collect());

    let (dns_v6, ipv6_chk, cc_probe, daily_probe, scan_res, tools_res) = tokio::join!(
        auditor
            .env
            .dns
            .lookup("cloudcode-pa.googleapis.com", Duration::from_millis(1200)),
        check_ipv6_leak_with_route(
            &*auditor.env.probe,
            &*auditor.env.system,
            IPV6_CHECK_URL,
            Duration::from_millis(800),
            &exit_cc,
            &matrix.global_blocked_countries,
            false,
            false
        ),
        probe_client.get(CLOUDCODE_PROBE_URL, SHIELD_STEP_TIMEOUT),
        probe_client.get(DAILY_CLOUDCODE_PROBE_URL, SHIELD_STEP_TIMEOUT),
        tokio::task::spawn_blocking(move || match home_buf {
            Some(h) => {
                let (c, e) = resolve_antigravity_scan_dirs_in_home(&h, None, None);
                scan_antigravity_locks_and_caches_in_dirs(&c, &e)
            }
            None => scan_antigravity_locks_and_caches(),
        }),
        tokio::task::spawn_blocking(move || -> Vec<String> {
            let p_refs: Vec<&str> = proxy_vals.iter().map(String::as_str).collect();
            match proc_owned {
                Some(names) => {
                    let n: Vec<&str> = names.iter().map(String::as_str).collect();
                    classify_conflicting_oauth_tools(&n, &p_refs)
                }
                None => detect_running_conflicting_oauth_tools(&p_refs),
            }
        }),
    );
    let (scan, conflicting_tools) = (scan_res.unwrap_or_default(), tools_res.unwrap_or_default());

    let cloudcode_has_v6 = matches!(dns_v6, LookupOutcome::Addrs(addrs) if addrs.iter().any(|a| matches!(a, IpAddr::V6(v6) if !v6.is_loopback() && !v6.is_unspecified())));
    let v1_fix_hint = Some("Отключите IPv6 в настройках сети или включите «Через ваш VPN».".into());
    let (v1_st, ipv6_leak_detected, v1_sum, v1_hint) =
        if auditor.env.system.has_global_ipv6() == Some(false) {
            (
                AntigravityVectorStatus::Ok,
                false,
                "IPv6 не мешает — запросы Google не пойдут мимо вашего VPN.".into(),
                None,
            )
        } else if ipv6_chk.status.is_critical() || ipv6_chk.status.is_warning() {
            (
                AntigravityVectorStatus::from(ipv6_chk.status),
                true,
                "Обнаружен локальный IPv6 — запросы Google могут уходить мимо VPN.".into(),
                v1_fix_hint,
            )
        } else if matches!(
            ipv6_chk.code.as_str(),
            "IPV6_BLOCKED_OR_TIMEOUT" | "IPV6_UNREACHABLE_SAFE" | "IPV6_ENCAPSULATED"
        ) {
            (
                AntigravityVectorStatus::Ok,
                false,
                "IPv6 не мешает — запросы Google не пойдут мимо вашего VPN.".into(),
                None,
            )
        } else if auditor.env.system.has_global_ipv6() == Some(true) && cloudcode_has_v6 {
            (
                AntigravityVectorStatus::Warning,
                true,
                "Обнаружен локальный IPv6 — запросы Google могут уходить мимо VPN.".into(),
                v1_fix_hint,
            )
        } else if ipv6_chk.status.is_ok() {
            (
                AntigravityVectorStatus::Ok,
                false,
                "IPv6 не мешает — запросы Google не пойдут мимо вашего VPN.".into(),
                None,
            )
        } else {
            (
                AntigravityVectorStatus::from(ipv6_chk.status),
                false,
                "Не удалось проверить IPv6 для сервисов Google.".into(),
                None,
            )
        };
    let v1 = vec_report(
        "ipv6_leak",
        "Проверка IPv6 для сервисов Google",
        v1_st,
        v1_sum,
        v1_hint,
    );

    let stale_session_count = scan.locks.len() + scan.region_caches.len();
    let (v2_st, v2_sum, v2_hint) = if stale_session_count > 0 {
        (
            AntigravityVectorStatus::Warning,
            format!(
                "Найдены старые файлы сессии Antigravity ({stale_session_count}) — Google может помнить прежнюю страну. Нажмите «Реанимировать», чтобы безопасно их сбросить."
            ),
            None,
        )
    } else {
        (
            AntigravityVectorStatus::Ok,
            "Зависших файлов и старого кэша страны не найдено.".into(),
            None,
        )
    };
    let v2 = vec_report(
        "locks_and_region_cache",
        "Старый кэш страны и зависшие файлы",
        v2_st,
        v2_sum,
        v2_hint,
    );

    let failed_precondition_detected =
        is_failed_precondition(&cc_probe) || is_failed_precondition(&daily_probe);
    let refused =
        is_route_refused_or_geo_403(&cc_probe) || is_route_refused_or_geo_403(&daily_probe);
    let (v3_st, v3_sum, v3_hint) = if failed_precondition_detected {
        (AntigravityVectorStatus::Critical, "Серверы Antigravity отклонили регион входа (ошибка 400) или сохранилась старая сессия.".into(), Some("Нажмите «Реанимировать» и переключитесь на полный VPN («Через ваш VPN») с подходящей страной.".into()))
    } else if refused {
        (AntigravityVectorStatus::Critical, "Серверы Antigravity сейчас не отвечают по этому маршруту. Проверьте подключение или переключитесь на полный VPN («Через ваш VPN»).".into(), None)
    } else if pac_only_warning {
        (AntigravityVectorStatus::Warning, "Серверы Antigravity отвечают, но при ошибке 400 в самом редакторе переключитесь на «Через ваш VPN».".into(), None)
    } else if matches!(cc_probe, HttpProbeOutcome::Response { .. })
        && matches!(daily_probe, HttpProbeOutcome::Response { .. })
    {
        (
            AntigravityVectorStatus::Ok,
            "Серверы Antigravity доступны без ограничений по стране.".into(),
            None,
        )
    } else {
        (
            AntigravityVectorStatus::Unknown,
            "Не удалось проверить доступность серверов Antigravity.".into(),
            Some("Повторите проверку после стабилизации подключения.".into()),
        )
    };
    let v3 = vec_report(
        "cloudcode_health",
        "Доступность серверов Antigravity",
        v3_st,
        v3_sum,
        v3_hint,
    );

    let (clean_room_country_jump, hist_jump, jump_detail) =
        detect_country_jump_in_room_and_history(&data, &exit_cc, now);
    let (v4_st, v4_sum, v4_hint) = if clean_room_country_jump || !conflicting_tools.is_empty() {
        let mut reasons = Vec::new();
        if let Some(d) = jump_detail {
            reasons.push(d);
        }
        if !conflicting_tools.is_empty() {
            reasons.push(format!(
                "Запущены мешающие прокси-программы ({}).",
                conflicting_tools.join(", ")
            ));
        }
        (
            AntigravityVectorStatus::Critical,
            format!("Риск ограничения Google-аккаунта: {}", reasons.join(" ")),
            Some(
                "Закройте сторонние прокси-программы и не меняйте страну в одной Чистой комнате."
                    .into(),
            ),
        )
    } else if hist_jump {
        (
            AntigravityVectorStatus::Warning,
            jump_detail
                .unwrap_or_else(|| "За последние 4 часа менялась страна подключения.".into()),
            Some("Старайтесь использовать одну страну для Antigravity.".into()),
        )
    } else {
        (
            AntigravityVectorStatus::Ok,
            "Резкой смены страны и конфликтующих программ не обнаружено.".into(),
            None,
        )
    };
    let v4 = vec_report(
        "google_account_ban_risk",
        "Стабильность страны для Google-аккаунта",
        v4_st,
        v4_sum,
        v4_hint,
    );
    let vectors = vec![v1, v2, v3, v4];
    AntigravityReanimatorReport {
        checked_at: now,
        overall_ok: vectors
            .iter()
            .all(|v| v.status == AntigravityVectorStatus::Ok),
        pac_only_warning,
        failed_precondition_detected,
        ipv6_leak_detected,
        clean_room_country_jump,
        exit_ip,
        exit_country: (!exit_cc.is_empty()).then_some(exit_cc),
        detected_locks: scan.locks,
        detected_region_caches: scan.region_caches,
        conflicting_tools,
        vectors,
    }
}
