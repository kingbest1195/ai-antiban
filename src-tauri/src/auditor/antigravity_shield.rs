//! Antigravity Shield (§10.1) & 4-vector Antigravity Reanimator diagnostics (F3).

use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::auditor::antigravity_cleaner::{
    resolve_antigravity_scan_dirs_in_home, scan_antigravity_locks_and_caches,
    scan_antigravity_locks_and_caches_in_dirs,
};
use crate::auditor::geo_matrix::{CheckStatus, ProviderId, evaluate_provider_geo};
use crate::auditor::history::IMPOSSIBLE_TRAVEL_WINDOW_SECS;
use crate::auditor::leaks::{
    AuditProtectionContext, IPV6_CHECK_URL, check_dns_leak_with, check_ipv6_leak_with_route,
};
use crate::auditor::network::current_timestamp;
use crate::auditor::os_env::evaluate_locale_env_hygiene_with;
use crate::auditor::probes::stun;
use crate::auditor::seams::{ClientIpProbe, HttpProbeOutcome, IpProbe, LookupOutcome};
use crate::auditor::{Auditor, run_check};
use crate::os_tz;
use crate::routing::RouteSelection;
use crate::state::{AppState, AppStateData};

const SHIELD_STEP_TIMEOUT: Duration = Duration::from_millis(1600);
const CLOUDCODE_PROBE_URL: &str = "https://cloudcode-pa.googleapis.com/";
const DAILY_CLOUDCODE_PROBE_URL: &str = "https://daily-cloudcode-pa.googleapis.com/";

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

fn vec_report(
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

async fn resolve_ag_exit_context(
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

fn is_failed_precondition(out: &HttpProbeOutcome) -> bool {
    let HttpProbeOutcome::Response { status, body } = out else {
        return false;
    };
    let low = body.to_ascii_lowercase();
    *status == 400
        || low.contains("failed_precondition")
        || low.contains("user location is not supported")
}

fn is_route_refused_or_geo_403(out: &HttpProbeOutcome) -> bool {
    match out {
        HttpProbeOutcome::ConnectFailed | HttpProbeOutcome::Timeout => true,
        HttpProbeOutcome::Response { status, body } if *status == 403 => {
            let l = body.to_ascii_lowercase();
            l.contains("location")
                || l.contains("region")
                || l.contains("country")
                || l.contains("unsupported")
        }
        _ => false,
    }
}

fn detect_country_jump_in_room_and_history(
    data: &AppStateData,
    exit_cc: &str,
    now: u64,
) -> (bool, bool, Option<String>) {
    let cur = exit_cc.trim().to_ascii_uppercase();
    let mut room_jump = false;
    let mut detail = None;
    for p in &data.clean_room.profiles {
        let relevant = data.clean_room.active_profile_id.as_deref() == Some(p.id.as_str())
            || matches!(p.provider.as_str(), "antigravity" | "gemini");
        if relevant
            && !cur.is_empty()
            && let Some(prev) = p
                .last_exit_country
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            && !prev.eq_ignore_ascii_case(&cur)
        {
            room_jump = true;
            detail = Some(format!(
                "В Чистой комнате «{}» сменилась страна выхода ({} → {cur}).",
                p.label,
                prev.to_ascii_uppercase()
            ));
            break;
        }
        if let Some(q) = &p.post_payment_quarantine
            && q.overridden_at.is_none()
            && now < q.expires_at
            && !cur.is_empty()
            && let Some(pin_cc) = q
                .pinned_country
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            && !pin_cc.eq_ignore_ascii_case(&cur)
        {
            room_jump = true;
            detail = Some(format!(
                "Карантинная комната «{}» закреплена за {}, а выход сейчас из {cur}.",
                p.label,
                pin_cc.to_ascii_uppercase()
            ));
            break;
        }
    }
    let mut hist_jump = false;
    for key in ["antigravity", "gemini"] {
        if let Some(entries) = data.ip_history.get(key) {
            hist_jump |= entries.windows(2).any(|w| {
                w[1].timestamp.saturating_sub(w[0].timestamp) < IMPOSSIBLE_TRAVEL_WINDOW_SECS
                    && !w[0].country_code.eq_ignore_ascii_case(&w[1].country_code)
            });
            if !cur.is_empty()
                && let Some(last) = entries.last()
                && now.saturating_sub(last.timestamp) < IMPOSSIBLE_TRAVEL_WINDOW_SECS
                && !last.country_code.eq_ignore_ascii_case(&cur)
            {
                hist_jump = true;
                detail.get_or_insert_with(|| {
                    format!(
                        "Резкая смена страны выхода ({} → {cur}) менее чем за 4 часа.",
                        last.country_code.to_ascii_uppercase()
                    )
                });
            }
        }
    }
    (room_jump, hist_jump, detail)
}

const CONFLICTING_OAUTH_TOOLS: &[(&str, &str)] = &[
    ("cliproxyapi", "CLIProxyAPI"),
    ("cli-proxy-api", "CLIProxyAPI"),
    ("cliproxy", "CLIProxyAPI"),
    ("antigravity-proxy", "antigravity-proxy"),
    ("ag-proxy", "ag-proxy"),
    ("gemini-proxy", "gemini-proxy"),
    ("code-assist-proxy", "code-assist-proxy"),
    ("mitmproxy", "mitmproxy"),
    ("mitmdump", "mitmproxy"),
    ("mitmweb", "mitmproxy"),
    ("charles", "Charles Proxy"),
    ("proxyman", "Proxyman"),
    ("fiddler", "Fiddler"),
    ("whistle", "Whistle"),
];

/// Pure classifier of conflicting OAuth/MITM tools from process names and proxy env values (no secrets read).
pub fn classify_conflicting_oauth_tools(
    process_names: &[&str],
    proxy_env_values: &[&str],
) -> Vec<String> {
    let mut found = Vec::new();
    let mut push = |lbl: &str| {
        if !found.iter().any(|x| x == lbl) {
            found.push(lbl.to_string());
        }
    };
    for raw in process_names {
        let base = raw
            .trim()
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        let stem = base.strip_suffix(".exe").unwrap_or(&base);
        for &(needle, label) in CONFLICTING_OAUTH_TOOLS {
            if stem == needle || stem.starts_with(&format!("{needle}-")) || stem.contains(needle) {
                push(label);
            }
        }
    }
    for raw in proxy_env_values {
        let l = raw.trim().to_ascii_lowercase();
        if l.is_empty() || l.contains(":8899") || l.contains(":8900") {
            continue;
        }
        if l.contains(":8317") || l.contains("cliproxy") {
            push("CLIProxyAPI (localhost:8317)");
        } else if l.contains(":8888") {
            push("Локальный прокси-перехватчик (:8888)");
        } else if l.contains(":8080") && l.contains("mitm") {
            push("mitmproxy (:8080)");
        }
    }
    found
}

fn detect_running_conflicting_oauth_tools(proxy_env_values: &[&str]) -> Vec<String> {
    if !crate::sysproxy::os_effects_enabled() {
        return classify_conflicting_oauth_tools(&[], proxy_env_values);
    }
    let mut names = Vec::new();
    #[cfg(target_os = "windows")]
    if let Ok(entries) = crate::win_native::process::list_processes() {
        names = entries.into_iter().map(|p| p.exe_name).collect();
    }
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    if let Ok(out) = crate::sysproxy::silent_command("ps")
        .args(["-axo", "comm="])
        .output()
        && out.status.success()
    {
        names = String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect();
    }
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    classify_conflicting_oauth_tools(&refs, proxy_env_values)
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
