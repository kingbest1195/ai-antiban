//! Strictly read-only Clean Room pre-flight trace detector.
//!
//! Safety Charter invariant: NEVER reads Windows Credential Manager, DPAPI keys,
//! SQLite `Cookies` contents, macOS Keychain, or session tokens. Only inspects
//! filesystem metadata/existence and process lists.

use std::path::{Path, PathBuf};

use crate::auditor::RiskReport;
use crate::auditor::geo_matrix::{CheckStatus, ProviderId};
use crate::auditor::profile_switcher::ClaudeProfile;
use crate::state::AppStateData;

pub use super::detector_env::{DetectorEnv, RealDetectorEnv};
use super::tz_guard::evaluate_tz_guard;
use super::{CleanRoomAuditReport, CleanRoomFinding, CleanRoomFixAction, TraceSeverity};

pub const IP_COLLISION_WINDOW_SECS: u64 = 30 * 86_400;

const CLAUDE_TRACE_FILES: &[&str] = &[
    "Cookies",
    "Network/Cookies",
    "Local Storage",
    "ant-device-registry.json",
    "ccd-ids.json",
    "dispatch-footprint-census.json",
];

const CHATGPT_TRACE_FILES: &[&str] = &["Cookies", "Network/Cookies", "Local Storage"];

pub struct DetectorInput<'a> {
    pub target_provider: ProviderId,
    pub target_profile_id: Option<&'a str>,
    pub risk_report: Option<&'a RiskReport>,
    pub audit_error: Option<&'a str>,
    pub state_data: &'a AppStateData,
    pub claude_profiles: &'a [ClaudeProfile],
    pub os_tz: Option<&'a str>,
    pub now_secs: u64,
}

pub fn run_clean_room_audit_with<E: DetectorEnv>(
    env: &E,
    input: &DetectorInput<'_>,
) -> CleanRoomAuditReport {
    let mut findings = Vec::new();

    check_browser_traces(env, input.target_provider, &mut findings);
    check_desktop_app_traces(env, input.target_provider, &mut findings);
    check_cursor_traces(env, &mut findings);
    check_running_processes(env, input.target_provider, &mut findings);

    let exit_ip = input.risk_report.map(|r| r.telemetry.ip.clone());
    let exit_country = input.risk_report.map(|r| r.telemetry.country_code.clone());
    let exit_timezone = input.risk_report.and_then(|r| r.telemetry.timezone.clone());

    let ip_is_tainted = check_ip_collision(input, exit_ip.as_deref(), &mut findings);
    let tz_eval = evaluate_tz_guard(env.is_windows(), input.os_tz, exit_timezone.as_deref());
    let target_tz =
        super::tz_guard::resolve_target_tz_for_spawn(env.is_windows(), exit_timezone.as_deref());
    let auto_tz_sync_available = target_tz.as_deref().is_some_and(|tz| {
        input.state_data.v42.clean_room.use_cdp_tz_fallback
            || crate::os_tz::iana_to_windows_tz(tz).is_some()
    });
    let requires_os_sync = env.is_windows() && tz_eval.requires_os_sync && !auto_tz_sync_available;
    check_network_and_os_hygiene(
        input.risk_report,
        input.audit_error,
        &tz_eval,
        &mut findings,
    );

    if input.state_data.manual_killswitch {
        findings.push(CleanRoomFinding::simple(
            "manual_killswitch_active",
            "network_leak",
            "Включена ручная блокировка сети",
            "Выключите ручную блокировку сети перед запуском изолированного окна браузера.",
            TraceSeverity::Critical,
            None,
            Some(CleanRoomFixAction::SwitchRouteOrVpn),
        ));
    }

    let critical_count = findings
        .iter()
        .filter(|f| f.severity == TraceSeverity::Critical)
        .count();
    let warning_count = findings
        .iter()
        .filter(|f| {
            f.severity == TraceSeverity::Warning
                && (requires_os_sync || f.id != "windows_os_tz_mismatch")
        })
        .count();
    let ready_to_launch = critical_count == 0 && !input.state_data.manual_killswitch;

    CleanRoomAuditReport {
        checked_at: input.now_secs,
        exit_ip,
        exit_country,
        exit_timezone,
        ip_is_tainted,
        os_tz_matches_exit: tz_eval.os_tz_matches_exit,
        requires_os_sync,
        findings,
        critical_count,
        warning_count,
        ready_to_launch,
        route_reachable: None,
        route_disabled: None,
        route_missing: None,
        route_error: None,
    }
}

fn check_browser_traces<E: DetectorEnv>(
    env: &E,
    target_provider: ProviderId,
    findings: &mut Vec<CleanRoomFinding>,
) {
    let found: Vec<&'static str> = env
        .browser_profile_dirs()
        .into_iter()
        .filter(|(_, p)| env.path_exists(p))
        .map(|(name, _)| name)
        .collect();
    if !found.is_empty() {
        let detail = if target_provider == ProviderId::Gemini {
            format!(
                "Найдены обычные браузеры ({}). В личном браузере и старом РФ-аккаунте (куки PREF/NID, регион Google Play, номер +7) Gemini, AI Studio и NotebookLM часто блокируются по стране даже с VPN, а при привязке карты срабатывает проверка платежей (OR-CCSEH-21 / OR-HDT-16). Работайте в окне «Чистой комнаты» и не регистрируйте аккаунты на одноразовые виртуальные SMS.",
                found.join(", ")
            )
        } else {
            format!(
                "На компьютере найдены профили ({}). Для нового аккаунта используйте изолированное окно «Чистой комнаты» вместо личного браузера.",
                found.join(", ")
            )
        };
        findings.push(CleanRoomFinding::simple(
            "personal_browsers_present",
            "browser",
            "Обнаружены обычные браузеры",
            detail,
            TraceSeverity::Warning,
            None,
            Some(CleanRoomFixAction::AcknowledgeSandboxIsolation),
        ));
    }
}

fn check_desktop_app_traces<E: DetectorEnv>(
    env: &E,
    target_provider: ProviderId,
    findings: &mut Vec<CleanRoomFinding>,
) {
    let claude_hits: Vec<PathBuf> = env
        .claude_data_dirs()
        .into_iter()
        .filter(|dir| {
            CLAUDE_TRACE_FILES
                .iter()
                .any(|f| env.path_exists(&dir.join(f)))
        })
        .collect();
    if !claude_hits.is_empty() {
        let severity = if target_provider == ProviderId::Anthropic {
            TraceSeverity::Critical
        } else {
            TraceSeverity::Warning
        };
        findings.push(CleanRoomFinding::simple(
            "claude_desktop_traces",
            "desktop_traces",
            "Найдены следы прошлой сессии в приложении Claude",
            "В папке приложения Claude Desktop сохранились куки, локальное хранилище или идентификатор устройства.",
            severity,
            Some(mask_path_hint(&claude_hits[0])),
            Some(CleanRoomFixAction::CleanAppCache {
                provider: "anthropic".to_string(),
            }),
        ));
    }

    let chatgpt_hits: Vec<PathBuf> = env
        .chatgpt_data_dirs()
        .into_iter()
        .filter(|dir| {
            CHATGPT_TRACE_FILES
                .iter()
                .any(|f| env.path_exists(&dir.join(f)))
        })
        .collect();
    if !chatgpt_hits.is_empty() {
        let severity = if target_provider == ProviderId::Openai {
            TraceSeverity::Critical
        } else {
            TraceSeverity::Warning
        };
        findings.push(CleanRoomFinding::simple(
            "chatgpt_desktop_traces",
            "desktop_traces",
            "Найдены следы прошлой сессии в приложении ChatGPT",
            "В папке приложения ChatGPT Desktop сохранились куки или локальное хранилище.",
            severity,
            Some(mask_path_hint(&chatgpt_hits[0])),
            Some(CleanRoomFixAction::CleanAppCache {
                provider: "openai".to_string(),
            }),
        ));
    }
}

fn check_cursor_traces<E: DetectorEnv>(env: &E, findings: &mut Vec<CleanRoomFinding>) {
    if let Some(dir) = env
        .cursor_data_dirs()
        .into_iter()
        .find(|d| env.path_exists(d))
    {
        findings.push(CleanRoomFinding::simple(
            "cursor_ide_present",
            "desktop_traces",
            "Обнаружен профиль редактора Cursor",
            "Закройте Cursor или повторно войдите в нужный аккаунт перед сменой профиля ИИ.",
            TraceSeverity::Warning,
            Some(mask_path_hint(&dir)),
            Some(CleanRoomFixAction::CloseRunningApp {
                process_name: if env.is_windows() {
                    "Cursor.exe"
                } else {
                    "Cursor"
                }
                .to_string(),
            }),
        ));
    }

    if let Some((ide_name, storage_path)) = super::detector_env::detect_ide_machine_id_storage(env)
    {
        findings.push(CleanRoomFinding::simple(
            "ide_machine_id_note",
            "desktop_traces",
            format!("Редактор {ide_name} хранит идентификатор устройства локально"),
            format!(
                "В {ide_name} обнаружен файл storage.json с telemetry.machineId / devDeviceId (Застава не изменяет чужие файлы). Частая смена пробных аккаунтов на одном компьютере приводит к блокировке."
            ),
            TraceSeverity::Warning,
            Some(mask_path_hint(&storage_path)),
            None,
        ));
    }
}

fn check_running_processes<E: DetectorEnv>(
    env: &E,
    target_provider: ProviderId,
    findings: &mut Vec<CleanRoomFinding>,
) {
    let running = env.running_ai_processes();
    for proc_name in running {
        let lower = proc_name.to_ascii_lowercase();
        let is_claude = lower.contains("claude");
        let is_chatgpt = lower.contains("chatgpt");
        let is_target = (is_claude && target_provider == ProviderId::Anthropic)
            || (is_chatgpt && target_provider == ProviderId::Openai);
        let severity = if is_target {
            TraceSeverity::Critical
        } else {
            TraceSeverity::Warning
        };
        findings.push(CleanRoomFinding::simple(
            format!("running_app_{}", lower.replace(".exe", "")),
            "desktop_traces",
            format!("Сейчас запущено приложение {proc_name}"),
            "Открытое приложение удерживает блокировку файлов и активную сессию.",
            severity,
            None,
            Some(CleanRoomFixAction::CloseRunningApp {
                process_name: proc_name,
            }),
        ));
    }
}

fn check_ip_collision(
    input: &DetectorInput<'_>,
    exit_ip: Option<&str>,
    findings: &mut Vec<CleanRoomFinding>,
) -> bool {
    let Some(ip) = exit_ip.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let mut tainted = false;
    if input.state_data.clean_room.tainted_ips.contains_key(ip) {
        tainted = true;
        findings.push(CleanRoomFinding::simple(
            "exit_ip_tainted",
            "ip_collision",
            "Выходной IP помечен после блокировки",
            format!(
                "Адрес {ip} ранее был отмечен после бана или проверки личности. Смените ключ или снимите отметку, если это ошибка."
            ),
            TraceSeverity::Critical,
            None,
            Some(CleanRoomFixAction::SwitchRouteOrVpn),
        ));
    }

    let cutoff = input.now_secs.saturating_sub(IP_COLLISION_WINDOW_SECS);
    let conflicting_clean = input.state_data.clean_room.profiles.iter().find(|p| {
        Some(p.id.as_str()) != input.target_profile_id
            && p.last_exit_ip.as_deref() == Some(ip)
            && p.last_opened_at.unwrap_or(p.created_at) >= cutoff
    });
    let conflicting_claude = input
        .claude_profiles
        .iter()
        .find(|p| !p.is_active && p.bound_ip.as_deref() == Some(ip) && p.last_used_at >= cutoff);
    let used_in_history = input
        .state_data
        .ip_history
        .values()
        .flatten()
        .any(|entry| entry.ip == ip && entry.timestamp >= cutoff);

    if let Some(conflict) = conflicting_clean {
        findings.push(
            CleanRoomFinding::simple(
                "ip_used_by_other_profile",
                "ip_collision",
                "Этот IP уже использовался другим аккаунтом",
                format!(
                    "Адрес {ip} уже закреплён за комнатой «{}» за последние 30 дней (в ней работают все ИИ сразу). Откройте её или выберите другой маршрут.",
                    conflict.label
                ),
                TraceSeverity::Critical,
                None,
                Some(CleanRoomFixAction::SwitchRouteOrVpn),
            )
            .with_conflict(
                conflict.id.clone(),
                conflict.label.clone(),
                conflict.last_opened_at,
            ),
        );
    } else if let Some(conflict) = conflicting_claude {
        findings.push(
            CleanRoomFinding::simple(
                "ip_used_by_other_profile",
                "ip_collision",
                "Этот IP уже использовался другим аккаунтом",
                format!(
                    "Адрес {ip} применялся в профиле «{}» за последние 30 дней. Для нового аккаунта используйте отдельный адрес.",
                    conflict.name
                ),
                TraceSeverity::Critical,
                None,
                Some(CleanRoomFixAction::SwitchRouteOrVpn),
            )
            .with_conflict(
                conflict.id.clone(),
                conflict.name.clone(),
                Some(conflict.last_used_at),
            ),
        );
    } else if used_in_history && !tainted {
        findings.push(CleanRoomFinding::simple(
            "ip_seen_in_history",
            "ip_collision",
            "Этот IP уже встречался в истории подключений",
            format!("Адрес {ip} зафиксирован в истории подключений за последние 30 дней. Для нового аккаунта лучше сменить IP/ключ; если этот аккаунт уже использовался на данном IP — допустимо."),
            TraceSeverity::Warning,
            None,
            Some(CleanRoomFixAction::SwitchRouteOrVpn),
        ));
    }

    tainted
}

fn check_network_and_os_hygiene(
    report: Option<&RiskReport>,
    audit_error: Option<&str>,
    tz_eval: &super::tz_guard::TzGuardEvaluation,
    findings: &mut Vec<CleanRoomFinding>,
) {
    if let Some(r) = report {
        let mut add_if_critical = |id: &str, title: &str, check: &crate::auditor::CheckResult| {
            if check.status == CheckStatus::Critical {
                findings.push(CleanRoomFinding::simple(
                    id,
                    "network_leak",
                    title,
                    check.message.clone(),
                    TraceSeverity::Critical,
                    None,
                    Some(CleanRoomFixAction::SwitchRouteOrVpn),
                ));
            }
        };
        add_if_critical(
            "geo_sanctioned",
            "Регион выходного IP не поддерживается ИИ-провайдером",
            &r.geo_result,
        );
        add_if_critical("ipv6_leak", "Обнаружена утечка IPv6", &r.ipv6_result);
        add_if_critical(
            "dnsbl_red",
            "Выходной IP попал в списки блокировки",
            &r.dnsbl_result,
        );
        for c in &r.checks {
            let lower = c.code.to_ascii_lowercase();
            if c.status == CheckStatus::Critical
                && (lower.contains("dns") || lower.contains("stun") || lower.contains("udp"))
            {
                findings.push(CleanRoomFinding::simple(
                    format!("net_check_{lower}"),
                    "network_leak",
                    format!("Нарушена защита сети ({})", c.code),
                    c.message.clone(),
                    TraceSeverity::Critical,
                    None,
                    Some(CleanRoomFixAction::SwitchRouteOrVpn),
                ));
            }
        }
    } else {
        let detail = audit_error
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| format!("Проверка маршрута не завершилась: {s}"))
            .unwrap_or_else(|| {
                "Проверка сети не смогла подтвердить чистый выходной IP; запуск заблокирован до успешной проверки маршрута."
                    .to_string()
            });
        findings.push(CleanRoomFinding::simple(
            "network_audit_failed",
            "network_leak",
            "Не удалось проверить выходной IP или выбранный маршрут",
            detail,
            TraceSeverity::Critical,
            None,
            Some(CleanRoomFixAction::SwitchRouteOrVpn),
        ));
    }

    if tz_eval.requires_os_sync {
        let target_iana = tz_eval
            .target_iana
            .clone()
            .unwrap_or_else(|| "America/New_York".to_string());
        findings.push(CleanRoomFinding::simple(
            "windows_os_tz_mismatch",
            "os_tz_locale",
            "Часовой пояс Windows отличается от региона выхода",
            "Браузер на Windows берёт часовой пояс из настроек системы. Запуск песочницы не заблокирован, но для нового аккаунта лучше синхронизировать время Windows в 1 клик.",
            TraceSeverity::Warning,
            None,
            Some(CleanRoomFixAction::SyncOsTimezone { target_iana }),
        ));
    }
}

fn mask_path_hint(path: &Path) -> String {
    let s = path.to_string_lossy();
    if let Some(idx) = s.find("AppData") {
        return format!("~/{}", s[idx..].replace('\\', "/"));
    }
    if let Some(idx) = s.find("Library") {
        return format!("~/{}", &s[idx..]);
    }
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "profile-dir".to_string())
}
