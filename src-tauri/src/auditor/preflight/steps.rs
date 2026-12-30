//! Step builders (`1..=5`) for Pre-Flight Guard (§10.2).

use crate::auditor::geo_matrix::CheckResult;
use crate::auditor::probes::stun::{self, ServerAnswer, StunServer};
use crate::claude_telemetry::{ClaudePrivacyVerificationStatus, ClaudeTelemetryStatus};
use crate::core::preflight::{PreflightStepResult, PreflightStepStatus, PreflightTargetAi};
use crate::cowork_guard::claude_autostart::ClaudeAutostartStatus;
use crate::os_tz::OsTzSyncStatus;
use crate::routing::RouteSelection;

fn step(
    n: u8,
    id: &str,
    title: &str,
    status: PreflightStepStatus,
    summary: String,
    hint: Option<String>,
) -> PreflightStepResult {
    PreflightStepResult {
        step: n,
        id: id.to_string(),
        title: title.to_string(),
        status,
        summary,
        action_hint: hint,
        auto_fixed: false,
    }
}

pub(super) fn should_warn_codex_msix_bypass(
    target: PreflightTargetAi,
    is_windows: bool,
    codex_desktop_installed: bool,
    tun_elevated: bool,
) -> bool {
    target == PreflightTargetAi::Codex && is_windows && codex_desktop_installed && !tun_elevated
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_step1(
    target: PreflightTargetAi,
    sysproxy_on: bool,
    tunnel_active: bool,
    selection: &RouteSelection,
    geo: Option<&CheckResult>,
    exit_cc: &str,
    codex_desktop_installed: bool,
    tun_elevated: bool,
) -> PreflightStepResult {
    build_step1_for_os(
        target,
        sysproxy_on,
        tunnel_active,
        selection,
        geo,
        exit_cc,
        cfg!(target_os = "windows"),
        codex_desktop_installed,
        tun_elevated,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_step1_for_os(
    target: PreflightTargetAi,
    sysproxy_on: bool,
    tunnel_active: bool,
    selection: &RouteSelection,
    geo: Option<&CheckResult>,
    exit_cc: &str,
    is_windows: bool,
    codex_desktop_installed: bool,
    tun_elevated: bool,
) -> PreflightStepResult {
    let routed = tunnel_active || matches!(selection, RouteSelection::Route(_));
    let connection_on = sysproxy_on || tunnel_active;
    let geo_ok = geo.is_some_and(|g| g.status.is_ok());
    let (mut status, mut summary, mut hint) = match (connection_on, geo, routed) {
        (true, Some(g), _) if g.status.is_ok() => (
            PreflightStepStatus::Ok,
            format!(
                "{} защищён, страна выхода: {exit_cc}.",
                target.display_name()
            ),
            None,
        ),
        (false, _, _) => (
            PreflightStepStatus::Blocked,
            "Главный переключатель защиты Заставы выключен.".to_string(),
            Some("Включите защиту или нажмите «Проверить и подготовить».".to_string()),
        ),
        (_, Some(g), false) if g.status.is_critical() => (
            PreflightStepStatus::Blocked,
            format!(
                "Текущая страна ({exit_cc}) блокируется {} — нужен зарубежный маршрут.",
                target.display_name()
            ),
            Some("Привяжите рабочий зарубежный ключ.".to_string()),
        ),
        (_, Some(g), true) if g.status.is_critical() => (
            PreflightStepStatus::Blocked,
            format!(
                "Текущая страна ({exit_cc}) блокируется {} — выберите другой сервер.",
                target.display_name()
            ),
            Some("Выберите зарубежный сервер в разделе «Подключение».".to_string()),
        ),
        (true, None, true) if tunnel_active => (
            PreflightStepStatus::Ok,
            format!(
                "{} работает через активное встроенное подключение.",
                target.display_name()
            ),
            None,
        ),
        (_, None, _) if !routed => (
            PreflightStepStatus::Warning,
            "Не удалось определить страну выхода без активного маршрута.".to_string(),
            Some("Выберите маршрут или проверьте подключение.".to_string()),
        ),
        _ if geo_ok => (
            PreflightStepStatus::Ok,
            format!("Страна выхода: {exit_cc}."),
            None,
        ),
        _ => (
            PreflightStepStatus::Warning,
            "Проверьте выбранный маршрут для целевого ИИ.".to_string(),
            None,
        ),
    };
    if status == PreflightStepStatus::Ok
        && should_warn_codex_msix_bypass(target, is_windows, codex_desktop_installed, tun_elevated)
    {
        status = PreflightStepStatus::Warning;
        summary = crate::proxy::coverage::CODEX_MSIX_BYPASS_DETAIL.to_string();
        hint = Some(
            "Включите режим «Весь интернет (TUN)» с правами администратора либо используйте Codex CLI, VS Code или Cursor."
                .to_string(),
        );
    }
    step(
        1,
        "connection_exit",
        "Подключение и страна выхода",
        status,
        summary,
        hint,
    )
}

pub(super) fn build_step2(
    sysproxy_on: bool,
    via_key: bool,
    dns_res: &CheckResult,
    ipv6_res: &CheckResult,
    stun_answers: Option<&[(&'static StunServer, ServerAnswer)]>,
    exit_ip: &str,
) -> PreflightStepResult {
    let stun_ok = match stun_answers {
        Some(ans) => {
            let r = stun::evaluate_udp_stun_for_route(ans, exit_ip, via_key, None);
            r.status.is_ok() || r.status.is_warning() || r.status.is_unknown()
        }
        None => true,
    };
    let dns_ok = (sysproxy_on && via_key) || dns_res.status.is_ok();
    let ipv6_ok = ipv6_res.status.is_ok() || ipv6_res.status.is_unknown();
    if sysproxy_on && dns_ok && ipv6_ok && stun_ok {
        step(
            2,
            "dns_webrtc",
            "Скрытие DNS и звонков браузера",
            PreflightStepStatus::Ok,
            "DNS, IPv6 и WebRTC/STUN защищены от утечки.".to_string(),
            None,
        )
    } else {
        step(
            2,
            "dns_webrtc",
            "Скрытие DNS и звонков браузера",
            if !sysproxy_on {
                PreflightStepStatus::Blocked
            } else {
                PreflightStepStatus::Warning
            },
            if !sysproxy_on {
                "Защита браузера и DNS не активирована.".to_string()
            } else {
                dns_res.message.clone()
            },
            Some("Включите защиту Заставы и используйте маршрут ключа.".to_string()),
        )
    }
}

pub(super) fn build_step3(
    tz_status: &Result<OsTzSyncStatus, String>,
    locale_res: &CheckResult,
    exit_tz: Option<&str>,
) -> PreflightStepResult {
    let tz_ok = tz_status
        .as_ref()
        .is_ok_and(|s| s.synced || s.already_matches_target);
    let cur = tz_status
        .as_ref()
        .ok()
        .and_then(|s| s.current_os_tz.as_deref())
        .unwrap_or("—");
    if tz_ok && locale_res.status.is_ok() {
        step(
            3,
            "os_tz_locale",
            "Время и язык системы",
            PreflightStepStatus::Ok,
            format!("Часовой пояс ({cur}) и локаль согласованы с выходом."),
            None,
        )
    } else {
        step(
            3,
            "os_tz_locale",
            "Время и язык системы",
            PreflightStepStatus::Warning,
            format!(
                "Пояс ОС ({cur}) отличается от выхода ({}).",
                exit_tz.unwrap_or("—")
            ),
            Some("Синхронизируйте часовой пояс с регионом выхода.".to_string()),
        )
    }
}

pub(super) fn build_step4(
    via_key: bool,
    geo_ok: bool,
    conflict_vpn: Option<&str>,
) -> PreflightStepResult {
    if !via_key {
        return step(
            4,
            "vpn_conflict",
            "Конфликт других VPN / прокси",
            PreflightStepStatus::Ok,
            "Работает через ваш VPN — конфликтов нет.".to_string(),
            None,
        );
    }
    if geo_ok {
        return step(
            4,
            "vpn_conflict",
            "Конфликт других VPN / прокси",
            PreflightStepStatus::Ok,
            "Маршрут работает стабильно, сторонний VPN не мешает.".to_string(),
            None,
        );
    }
    match conflict_vpn {
        Some(name) => step(
            4,
            "vpn_conflict",
            "Конфликт других VPN / прокси",
            PreflightStepStatus::NeedsUserAction,
            format!("Обнаружен активный сторонний VPN ({name})."),
            Some(format!(
                "Выключите «{name}» вручную или включите режим двойного маршрута — Застава не закрывает чужие программы."
            )),
        ),
        None => step(
            4,
            "vpn_conflict",
            "Конфликт других VPN / прокси",
            PreflightStepStatus::Ok,
            "Конфликтующих сторонних VPN и прокси-хвостов не обнаружено.".to_string(),
            None,
        ),
    }
}

pub(super) fn should_warn_claude_autostart(
    target: PreflightTargetAi,
    ca: Option<&ClaudeAutostartStatus>,
) -> bool {
    if target != PreflightTargetAi::Claude {
        return false;
    }
    let Some(ca) = ca else {
        return false;
    };
    ca.installed
        && ca.enabled == Some(true)
        && ca.platform != "macos"
        && ca.startup_proof.as_deref() != Some("after_protection")
}

pub(super) fn build_step5(
    target: PreflightTargetAi,
    status: &ClaudeTelemetryStatus,
    claude_autostart: Option<&ClaudeAutostartStatus>,
) -> PreflightStepResult {
    let telemetry_ok = matches!(
        status.verification,
        ClaudePrivacyVerificationStatus::Protected
            | ClaudePrivacyVerificationStatus::PartialRestartNeeded
    ) && status.profile.is_active();
    let autostart_warn = should_warn_claude_autostart(target, claude_autostart);
    let policy_locked = claude_autostart.is_some_and(|ca| ca.policy_locked);

    match (telemetry_ok, autostart_warn) {
        (true, false) => step(
            5,
            "client_privacy",
            "Приватность клиента",
            PreflightStepStatus::Ok,
            "Режим «Безопасная тишина» включён в settings.json без поломки Remote Control."
                .to_string(),
            None,
        ),
        (true, true) => step(
            5,
            "client_privacy",
            "Приватность клиента",
            PreflightStepStatus::Warning,
            "Режим «Безопасная тишина» включён, но активен автозапуск Claude Desktop (может стартовать до Заставы)."
                .to_string(),
            Some(if policy_locked {
                "Автозапуск Claude задан системной политикой — отключение недоступно без администратора."
                    .to_string()
            } else {
                "Отключите автозапуск Claude в 1 клик перед запуском.".to_string()
            }),
        ),
        (false, false) => step(
            5,
            "client_privacy",
            "Приватность клиента",
            PreflightStepStatus::Warning,
            "Телеметрия Claude Code не отключена.".to_string(),
            Some("Включите «Безопасную тишину» в 1 клик.".to_string()),
        ),
        (false, true) => step(
            5,
            "client_privacy",
            "Приватность клиента",
            PreflightStepStatus::Warning,
            "Телеметрия Claude Code не отключена и активен автозапуск Claude Desktop.".to_string(),
            Some(if policy_locked {
                "Включите «Безопасную тишину» (автозапуск Claude задан системной политикой)."
                    .to_string()
            } else {
                "Включите «Безопасную тишину» и отключите автозапуск Claude в 1 клик.".to_string()
            }),
        ),
    }
}
