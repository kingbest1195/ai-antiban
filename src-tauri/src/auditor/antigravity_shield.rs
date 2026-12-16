//! Antigravity Shield (§10.1) & re-exports for 4-vector Antigravity Reanimator diagnostics (F3).

use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::auditor::geo_matrix::{CheckStatus, ProviderId, evaluate_provider_geo};
use crate::auditor::leaks::{AuditProtectionContext, check_dns_leak_with};
use crate::auditor::network::current_timestamp;
use crate::auditor::os_env::evaluate_locale_env_hygiene_with;
use crate::auditor::probes::stun;
use crate::auditor::{Auditor, run_check};
use crate::os_tz;
use crate::routing::RouteSelection;
use crate::state::{AppState, AppStateData};

pub use super::antigravity_reanimator::{
    AntigravityReanimatorReport, classify_conflicting_oauth_tools, evaluate_antigravity_reanimator,
    evaluate_antigravity_reanimator_with_inputs,
};

pub(crate) const SHIELD_STEP_TIMEOUT: Duration = Duration::from_millis(1600);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AntigravityVectorStatus {
    Ok,
    Warning,
    Critical,
    Unknown,
}

impl From<CheckStatus> for AntigravityVectorStatus {
    fn from(s: CheckStatus) -> Self {
        match s {
            CheckStatus::Ok => Self::Ok,
            CheckStatus::Warning => Self::Warning,
            CheckStatus::Critical => Self::Critical,
            CheckStatus::Unknown => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AntigravityVectorReport {
    pub id: String,
    pub title: String,
    pub status: AntigravityVectorStatus,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_hint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AntigravityShieldReport {
    pub checked_at: u64,
    pub overall_ok: bool,
    pub antigravity_full_active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_country: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_timezone: Option<String>,
    pub os_tz_synced: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_os_tz: Option<String>,
    pub ru_banks_direct: bool,
    pub vectors: Vec<AntigravityVectorReport>,
    pub billing_400_hint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reanimator: Option<AntigravityReanimatorReport>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AntigravityBillingDiagnosis {
    pub network_clean: bool,
    pub likely_billing_region_mismatch: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_country: Option<String>,
    pub title: String,
    pub explanation: String,
    pub recommended_steps: Vec<String>,
}

pub(crate) fn vec_report(
    id: &str,
    title: &str,
    status: AntigravityVectorStatus,
    summary: String,
    action_hint: Option<String>,
) -> AntigravityVectorReport {
    AntigravityVectorReport {
        id: id.to_string(),
        title: title.to_string(),
        status,
        summary,
        action_hint,
    }
}

/// Applies the composite `antigravity_full` preset: binds both `antigravity` and `gemini`
/// (`accounts.google.com` + `oauth2.googleapis.com`) to the same usable route while keeping RU banks `DIRECT`.
pub async fn apply_antigravity_full_preset(
    state: &AppState,
    auditor: &Auditor,
    route_id: Option<&str>,
) -> Result<String, String> {
    let data = state.get_data().await;
    let now = current_timestamp();
    let usable = |r: &&crate::routing::Route| r.enabled && r.check_usable(now).is_ok();
    let target_id = match route_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(id) => {
            let r = data.routes.iter().find(|r| r.id == id)
                .ok_or_else(|| format!("Маршрут «{id}» не найден."))?;
            r.check_usable(now).map_err(|e| e.message_ru().to_string())?;
            r.id.clone()
        }
        None => data.default_route_id.as_deref()
            .and_then(|id| data.routes.iter().find(|r| r.id == id && usable(r)))
            .or_else(|| data.routes.iter().find(usable))
            .map(|r| r.id.clone())
            .ok_or_else(|| "Нет доступного маршрута для пресета Antigravity + Gemini. Добавьте ключ в разделе «Подключение».".to_string())?,
    };
    for provider in ["antigravity", "gemini"] {
        state
            .set_provider_monitoring(provider, true)
            .await
            .map_err(|e| e.to_string())?;
        state
            .bind_provider_route(provider, Some(&target_id))
            .await
            .map_err(|e| e.to_string())?;
    }
    auditor.resolver.invalidate_route(&target_id).await;
    Ok(target_id)
}

/// Honest non-blocking diagnosis for HTTP `400` / billing region errors when network is clean.
pub fn diagnose_google_400(
    network_clean: bool,
    http_status: Option<u16>,
    exit_country: Option<&str>,
    os_tz_matches: bool,
) -> AntigravityBillingDiagnosis {
    let cc_opt = exit_country.map(str::trim).filter(|s| !s.is_empty());
    if !network_clean {
        return AntigravityBillingDiagnosis {
            network_clean: false, likely_billing_region_mismatch: false, http_status,
            exit_country: cc_opt.map(str::to_string),
            title: "Сначала устраните сетевые замечания Antigravity-щита".to_string(),
            explanation: "До диагностики платёжного региона Google нужно исправить маршрут, DNS или часовой пояс (векторы 1–4).".to_string(),
            recommended_steps: vec!["Включите «Единый маршрут Antigravity» и проверьте DNS/STUN.".to_string()],
        };
    }
    let exit_prefix = cc_opt.map_or_else(
        || "Маршрут выхода, DNS и время ОС в порядке".to_string(),
        |cc| format!("Выход ({cc}), DNS и время ОС в порядке"),
    );
    AntigravityBillingDiagnosis {
        network_clean: true,
        likely_billing_region_mismatch: matches!(http_status, Some(400 | 403) | None),
        http_status,
        exit_country: cc_opt.map(str::to_string),
        title: "Сеть чистая — регион зависит от платёжного профиля Google".to_string(),
        explanation: format!("{exit_prefix}, но при ошибке 400 Google ориентируется на страну платёжного профиля (Google Payments / Play и привязанный номер +7), которую не меняет никакой VPN."),
        recommended_steps: vec![
            "Проверьте страну профиля в payments.google.com или используйте чистый аккаунт с регионом выхода.".to_string(),
            if os_tz_matches { "Часовой пояс ОС уже совпадает с выходом." } else { "Синхронизируйте часовой пояс ОС с регионом выхода в 1 клик." }.to_string(),
        ],
    }
}

pub(crate) async fn resolve_ag_exit_context(
    auditor: &Auditor,
    state: &AppState,
) -> (
    AppStateData,
    RouteSelection,
    Option<String>,
    bool,
    Option<String>,
    Option<String>,
    String,
    Option<String>,
) {
    let now = current_timestamp();
    let data = state.get_data().await;
    let ag_sel = state.route_selection("antigravity").await;
    let gm_sel = state.route_selection("gemini").await;
    let (ag_id, ag_usable) = match &ag_sel {
        RouteSelection::Route(r) => (Some(r.id.clone()), r.check_usable(now).is_ok()),
        _ => (None, false),
    };
    let gm_id = match &gm_sel {
        RouteSelection::Route(r) => Some(r.id.clone()),
        _ => None,
    };
    let tel = tokio::time::timeout(
        SHIELD_STEP_TIMEOUT,
        auditor.resolve_for_selection(ProviderId::Antigravity, state, &ag_sel, false),
    )
    .await
    .ok()
    .and_then(Result::ok);
    let route_health = ag_id.as_deref().and_then(|id| state.route_health().get(id));
    let route_ref = match &ag_sel {
        RouteSelection::Route(r) => Some(r),
        _ => None,
    };
    let exit_ip = tel
        .as_ref()
        .map(|t| t.ip.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            route_health
                .as_ref()
                .and_then(|h| h.observed_exit_ip.clone())
        })
        .or_else(|| route_ref.and_then(|r| r.exit_ip.clone()));
    let exit_cc = tel
        .as_ref()
        .map(|t| t.country_code.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            route_health
                .as_ref()
                .and_then(|h| h.observed_country.clone())
        })
        .or_else(|| route_ref.and_then(|r| r.country.clone()))
        .unwrap_or_default();
    let exit_tz = tel.as_ref().and_then(|t| t.timezone.clone());
    (
        data, ag_sel, ag_id, ag_usable, gm_id, exit_ip, exit_cc, exit_tz,
    )
}

/// Evaluates all 5 vectors of the Antigravity Shield in parallel within a bounded timeout.
pub async fn evaluate_antigravity_shield(
    auditor: &Auditor,
    state: &AppState,
    data_dir: &Path,
) -> AntigravityShieldReport {
    let now = current_timestamp();
    let (data, _ag_sel, ag_id, ag_usable, gm_id, exit_ip, exit_cc, exit_tz) =
        resolve_ag_exit_context(auditor, state).await;
    let providers_enabled =
        !data.is_provider_disabled("antigravity") && !data.is_provider_disabled("gemini");
    let same_zastava_route = providers_enabled && ag_usable && ag_id.is_some() && ag_id == gm_id;
    let matrix = auditor.rules.provider_matrix.read().await.clone();
    let asns = auditor.rules.dangerous_asns.read().await.clone();
    let protection =
        AuditProtectionContext::from_flags(ag_usable, auditor.current_protection_flags());
    let (sys, udp, sys2) = (
        auditor.env.system.clone(),
        auditor.env.udp.clone(),
        auditor.env.system.clone(),
    );
    let (cc_dns, kw_dns, ip_stun) = (
        exit_cc.clone(),
        asns.russian_isp_keywords.clone(),
        exit_ip.clone().unwrap_or_default(),
    );
    let (dir_tz, target_tz, stz) = (
        data_dir.to_path_buf(),
        exit_tz.clone(),
        data.effective_sync_tz(),
    );

    let (dns_res, stun_res, tz_res, loc_res) = tokio::join!(
        run_check::blocking_check(move || check_dns_leak_with(&*sys, &cc_dns, &kw_dns)),
        tokio::time::timeout(
            SHIELD_STEP_TIMEOUT,
            stun::probe_servers(&*udp, Duration::from_millis(1200))
        ),
        tokio::task::spawn_blocking(move || os_tz::get_os_timezone_sync_status_for_target(
            &dir_tz,
            target_tz.as_deref()
        )),
        run_check::blocking_check(move || evaluate_locale_env_hygiene_with(&*sys2, stz.as_deref())),
    );

    let geo_ok = !exit_cc.is_empty()
        && evaluate_provider_geo(&matrix, ProviderId::Antigravity, &exit_cc)
            .status
            .is_ok();
    let shared_direct_vpn = providers_enabled && ag_id.is_none() && gm_id.is_none() && geo_ok;
    let antigravity_full_active = same_zastava_route || shared_direct_vpn;
    let v1_st = if antigravity_full_active && (geo_ok || exit_cc.is_empty()) {
        AntigravityVectorStatus::Ok
    } else if ag_usable && geo_ok {
        AntigravityVectorStatus::Warning
    } else {
        AntigravityVectorStatus::Critical
    };
    let v1_summary = if shared_direct_vpn {
        format!(
            "Antigravity и Gemini идут через ваш текущий VPN ({exit_cc}) — разброса IP при входе в Google нет."
        )
    } else if same_zastava_route {
        "Antigravity, Gemini и вход Google (accounts.google.com / oauth2) идут по одному маршруту; банки и Госуслуги остаются напрямую.".into()
    } else {
        "Antigravity и Gemini не сведены на один маршрут — возможен разброс IP при входе Google OAuth.".into()
    };
    let v1 = vec_report(
        "route_google_oauth",
        "Маршрут Google AI + OAuth",
        v1_st,
        v1_summary,
        (!antigravity_full_active)
            .then(|| "Включите «Единый маршрут Antigravity» в 1 клик.".into()),
    );
    let dns_ok = (ag_usable && protection.zastava_dns_isolated() && exit_cc != "RU")
        || dns_res.status.is_ok();
    let v2 = vec_report(
        "dns_doh",
        "DNS / DoH для *.googleapis.com",
        if dns_ok {
            AntigravityVectorStatus::Ok
        } else {
            AntigravityVectorStatus::from(dns_res.status)
        },
        if dns_ok {
            "Домены *.googleapis.com и *.google не утекают на провайдерский DNS.".into()
        } else {
            dns_res.message
        },
        (!dns_ok).then(|| "Включите защиту Заставы для изоляции DNS.".into()),
    );
    let stun_chk = stun::evaluate_udp_stun_for_route(
        stun_res.as_deref().unwrap_or(&[]),
        &ip_stun,
        ag_usable,
        None,
    );
    let v3 = vec_report(
        "webrtc_stun",
        "WebRTC / STUN (UDP)",
        AntigravityVectorStatus::from(stun_chk.status),
        stun_chk.message,
        (!stun_chk.status.is_ok())
            .then(|| "Отключите сторонний VPN или используйте маршрут Заставы.".into()),
    );
    let (os_tz_synced, current_os_tz, tz_match) = match tz_res {
        Ok(Ok(st)) => (
            st.synced,
            st.current_os_tz,
            st.synced || st.already_matches_target,
        ),
        _ => (false, None, false),
    };
    let v4_ok = tz_match && loc_res.status.is_ok();
    let v4_sum = if v4_ok {
        format!(
            "Часовой пояс ОС ({}) и локаль согласованы с регионом выхода.",
            current_os_tz.as_deref().unwrap_or("—")
        )
    } else if let Some(tz) = exit_tz.as_deref().filter(|s| !s.is_empty()) {
        format!(
            "Пояс ОС ({}) отличается от региона выхода ({tz}).",
            current_os_tz.as_deref().unwrap_or("неизвестен")
        )
    } else {
        format!(
            "Часовой пояс ОС ({}) — регион выхода ещё не определён.",
            current_os_tz.as_deref().unwrap_or("неизвестен")
        )
    };
    let v4 = vec_report(
        "os_tz_locale",
        "Часовой пояс и локаль ОС",
        if v4_ok {
            AntigravityVectorStatus::Ok
        } else {
            AntigravityVectorStatus::Warning
        },
        v4_sum,
        (!tz_match).then(|| "Синхронизируйте часовой пояс ОС в 1 клик.".into()),
    );
    let net_clean = v1.status == AntigravityVectorStatus::Ok
        && v2.status == AntigravityVectorStatus::Ok
        && matches!(
            v3.status,
            AntigravityVectorStatus::Ok
                | AntigravityVectorStatus::Warning
                | AntigravityVectorStatus::Unknown
        );
    let diag = diagnose_google_400(
        net_clean,
        None,
        (!exit_cc.is_empty()).then_some(exit_cc.as_str()),
        tz_match,
    );
    let v5 = vec_report(
        "google_billing_400",
        "Регион платёжного профиля Google (400)",
        if net_clean {
            AntigravityVectorStatus::Ok
        } else {
            AntigravityVectorStatus::Warning
        },
        if net_clean {
            "Сеть и время в порядке. Если Google всё равно выдаёт ошибку 400 — проверьте страну профиля Google.".into()
        } else {
            diag.explanation.clone()
        },
        if net_clean {
            None
        } else {
            diag.recommended_steps.first().cloned()
        },
    );

    AntigravityShieldReport {
        checked_at: now,
        overall_ok: net_clean && v4.status == AntigravityVectorStatus::Ok,
        antigravity_full_active,
        route_id: ag_id,
        exit_ip,
        exit_country: (!exit_cc.is_empty()).then_some(exit_cc),
        exit_timezone: exit_tz,
        os_tz_synced,
        current_os_tz,
        ru_banks_direct: true,
        vectors: vec![v1, v2, v3, v4, v5],
        billing_400_hint: diag.explanation,
        reanimator: None,
    }
}
