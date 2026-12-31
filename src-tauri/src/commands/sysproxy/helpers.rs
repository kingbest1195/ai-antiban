//! Internal helpers for system proxy, CLI/IDE protection, and timezone sync commands.

use super::CliSettings;
use crate::sanctions::is_sanctioned_or_blocked_country;
use crate::{auditor, os_tz, proxy, state, sysproxy};

/// Text for a failed (partial) restore: nothing is lost, the records stay in the journal.
pub(super) const PARTIAL_RESTORE_TEXT: &str = "Часть системных настроек сейчас восстановить нельзя (например, активный VPN \
держит временные настройки DNS, или журнал занят). Они сохранены и будут восстановлены при \
следующем запуске Заставы или после отключения VPN.";

/// Returned when turning protection off stopped all Zastava routing and the only un-restored
/// OS items are physical PAC/chain entries deferred solely because an active VPN holds temp DNS.
pub(super) const TEMP_DNS_DEFERRED_TEXT: &str = "TEMP_DNS_DEFERRED:Системный прокси (OS PAC) остаётся \
активным, пока VPN удерживает временный DNS. Он отключится после отключения VPN или при следующем запуске Заставы.";

/// Prefix returned when turning protection off stopped Zastava routing, but macOS requested
/// administrator authorization to clear the system proxy on a protected network interface.
pub(super) const DISABLE_ADMIN_AUTH_PREFIX: &str = "DISABLE_ADMIN_AUTH:";
pub(super) const DISABLE_ADMIN_AUTH_MESSAGE: &str = "Защита остановлена, но macOS запрашивает \
пароль администратора для снятия системного прокси на защищённом интерфейсе. Снять его можно \
с паролем или при выходе из Заставы.";

fn extract_safe_telemetry_tz(tel: &auditor::NetworkTelemetry) -> Option<String> {
    if is_sanctioned_or_blocked_country(&tel.country_code) {
        return None;
    }
    let raw_tz = tel.timezone.as_deref()?;
    let clean = sysproxy::sanitize_timezone(raw_tz)?;
    if os_tz::validate_iana_tz(&clean).is_err()
        || auditor::os_env::is_russian_or_belarusian_timezone(&clean)
    {
        return None;
    }
    Some(clean)
}

/// Detects a safe (non-sanctioned, non-RU/BY) IANA timezone across providers, falling back from
/// `Anthropic` to `Openai` and `Gemini` when earlier providers have no telemetry or timezone yet.
/// Returns `Err(blocked_cc)` only when no safe provider timezone was found and at least one
/// provider reported a sanctioned/blocked country.
pub(super) async fn detect_safe_provider_timezone(
    state: &state::AppState,
    auditor: &auditor::Auditor,
) -> Result<Option<String>, String> {
    const PROVIDERS: [auditor::ProviderId; 3] = [
        auditor::ProviderId::Anthropic,
        auditor::ProviderId::Openai,
        auditor::ProviderId::Gemini,
    ];
    let mut saw_blocked_country: Option<String> = None;
    for pid in PROVIDERS {
        let Ok(tel) = auditor.resolve_for_provider(pid, state, false).await else {
            continue;
        };
        if is_sanctioned_or_blocked_country(&tel.country_code) {
            saw_blocked_country.get_or_insert(tel.country_code);
            continue;
        }
        if let Some(clean) = extract_safe_telemetry_tz(&tel) {
            return Ok(Some(clean));
        }
    }
    if let Some(cc) = saw_blocked_country {
        return Err(cc);
    }
    Ok(None)
}

async fn cached_live_exit_tz_state(
    data: &state::AppStateData,
    auditor: &auditor::Auditor,
) -> (Option<String>, bool) {
    let mut saw_live_exit = false;
    for pid in [
        auditor::ProviderId::Anthropic,
        auditor::ProviderId::Openai,
        auditor::ProviderId::Gemini,
        auditor::ProviderId::Antigravity,
    ] {
        if data.is_provider_disabled(pid.as_str()) {
            continue;
        }
        let tel = match crate::routing::select_route(data, pid.as_str()) {
            crate::routing::RouteSelection::Route(r) => {
                auditor.resolver.last_known_telemetry_for_route(&r).await
            }
            crate::routing::RouteSelection::Direct => {
                auditor.resolver.last_known_direct_telemetry().await
            }
            _ => None,
        };
        if let Some(t) = tel.as_ref() {
            saw_live_exit = true;
            if let Some(clean) = extract_safe_telemetry_tz(t) {
                return (Some(clean), true);
            }
        }
    }
    if let Some(t) = auditor.resolver.last_known_direct_telemetry().await {
        saw_live_exit = true;
        if let Some(clean) = extract_safe_telemetry_tz(&t) {
            return (Some(clean), true);
        }
    }
    (None, saw_live_exit)
}

/// The zone to put into the AI tools' environment, for `enabled == true`: prefers the zone of
/// the first healthy provider's live exit IP (persisted in state), falling back to the stored
/// zone only when no live exit telemetry is present. Returns `None` when disabled, when the
/// live exit is in a blocked country, or when no zone is known.
pub(super) async fn sync_tz_for(
    enabled: bool,
    state: &state::AppState,
    auditor: &auditor::Auditor,
) -> Option<String> {
    if !enabled {
        return None;
    }
    match detect_safe_provider_timezone(state, auditor).await {
        Ok(Some(detected)) => {
            let _ = state.set_synced_ai_timezone(Some(detected.clone())).await;
            return Some(detected);
        }
        Err(_) => return None,
        Ok(None) => {}
    }
    let data = state.get_data().await;
    let (_, saw_live_exit) = cached_live_exit_tz_state(&data, auditor).await;
    if saw_live_exit {
        return None;
    }
    data.synced_ai_timezone
        .as_deref()
        .and_then(sysproxy::sanitize_timezone)
}

pub(super) async fn enable_sysproxy_with(
    privileged: bool,
    state: &state::AppState,
    auditor: &auditor::Auditor,
    proxy_manager: &proxy::ProxyManager,
) -> Result<bool, String> {
    let pac_url = format!("http://{}/proxy.pac", proxy_manager.server.bound_addr);
    let res = if privileged {
        sysproxy::enable_sysproxy_privileged(&pac_url)
    } else {
        sysproxy::enable_sysproxy(&pac_url)
    };
    match res {
        Ok(status) => {
            crate::diagnostics::mark_protection_on();
            if status.os_pac_deferred {
                crate::diagnostics::record(
                    if privileged {
                        "cmd:toggle_sysproxy_privileged"
                    } else {
                        "cmd:toggle_sysproxy"
                    },
                    "enabled with os_pac_deferred=true (browser policies & CLI active)",
                );
            }
        }
        Err(err) => {
            crate::diagnostics::record(
                if privileged {
                    "cmd:toggle_sysproxy_privileged"
                } else {
                    "cmd:toggle_sysproxy"
                },
                &err,
            );
            return Err(err);
        }
    }
    let data = state.get_data().await;
    let tz = sync_tz_for(data.sync_ai_tz_enabled, state, auditor).await;
    let report =
        sysproxy::enable_cli_and_ide_protection_with(&pac_url, data.cli_mode, tz.as_deref());
    if let Some(err) = report.error {
        crate::diagnostics::record("cmd:cli_follow_up", &err);
    }
    proxy_manager
        .coverage
        .sync_cli_protection_enabled(report.enabled);
    proxy_manager.coverage.invalidate_facts();
    Ok(true)
}

/// Post-enable hook for `toggle_sysproxy_shared(true)` and `toggle_sysproxy_privileged`:
/// records sysproxy active and, unless `PauseMode::Manual` (manual Kill-Switch) is engaged,
/// clears stale `PauseMode::UntilNetworkChange` / `paused_ip` / `handled_ip` and re-audits.
pub(super) async fn activate_protection_after_enable(
    state: &state::AppState,
    proxy_manager: &proxy::ProxyManager,
    app: &tauri::AppHandle,
) {
    super::restore_feedback::note_sysproxy_enabled(app);
    if !proxy_manager.guard.is_manual_killswitch()
        && proxy_manager.guard.pause_mode() != proxy::PauseMode::Manual
    {
        crate::tray::update_tray_checking(app);
        proxy_manager.guard.clear_stop_and_reaudit(state).await;
    }
}

pub(super) async fn read_cli_settings(state: &state::AppState) -> Result<CliSettings, String> {
    let data = state.get_data().await;
    let enabled = tokio::task::spawn_blocking(sysproxy::is_cli_protection_enabled)
        .await
        .map_err(|e| format!("cli status task failed: {e}"))?;
    Ok(CliSettings {
        cli_mode: data.cli_mode,
        sync_ai_tz_enabled: data.sync_ai_tz_enabled,
        cli_protection_enabled: enabled,
        synced_ai_timezone: data.synced_ai_timezone,
    })
}

pub(super) async fn resolve_os_tz_target(
    state: &state::AppState,
    auditor: &auditor::Auditor,
    target_tz: Option<String>,
) -> Result<String, String> {
    if let Some(raw) = target_tz
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return os_tz::validate_iana_tz(raw);
    }

    match detect_safe_provider_timezone(state, auditor).await {
        Ok(Some(clean)) => return Ok(clean),
        Err(cc) => {
            return Err(format!(
                "Текущий выходной IP относится к заблокированной стране ({cc}). Подключите безопасный VPN перед синхронизацией системного часового пояса."
            ));
        }
        Ok(None) => {}
    }

    let data = state.get_data().await;
    let (_, saw_live_exit) = cached_live_exit_tz_state(&data, auditor).await;
    if !saw_live_exit
        && let Some(stored) = data.synced_ai_timezone
        && let Ok(clean) = os_tz::validate_iana_tz(&stored)
        && !auditor::os_env::is_russian_or_belarusian_timezone(&clean)
    {
        return Ok(clean);
    }

    Err("Не удалось определить часовой пояс выходного IP. Проверьте подключение или обновите аудит.".to_string())
}

use std::future::Future;

pub(super) async fn disable_protection_core_with<
    FRestore,
    FRestFut,
    FClear,
    FClearFut,
    FClean,
    FCov,
    FAudit,
    FAuditFut,
    FFin,
>(
    keep_tz: bool,
    restore_tz: FRestore,
    clear_resolver_os_cache: FClear,
    cleanup_os: FClean,
    invalidate_coverage: FCov,
    set_auditor_flags: FAudit,
    finalize_report: FFin,
) -> Result<(), String>
where
    FRestore: FnOnce() -> FRestFut,
    FRestFut: Future<Output = Result<bool, String>>,
    FClear: FnOnce() -> FClearFut,
    FClearFut: Future<Output = ()>,
    FClean: FnOnce() -> sysproxy::journal::RecoveryReport,
    FCov: FnOnce(),
    FAudit: FnOnce() -> FAuditFut,
    FAuditFut: Future<Output = ()>,
    FFin: FnOnce(&sysproxy::journal::RecoveryReport) -> Result<(), String>,
{
    if !keep_tz {
        match restore_tz().await {
            Ok(true) => {
                clear_resolver_os_cache().await;
                eprintln!("Застава: системный часовой пояс ОС восстановлен при выключении защиты.");
            }
            Ok(false) => {}
            Err(err) => {
                crate::diagnostics::record("cmd:os_tz_restore_on_disable", &err);
                eprintln!(
                    "Застава: не удалось восстановить часовой пояс ОС при выключении защиты: {err}"
                );
            }
        }
    }
    let report = cleanup_os();
    invalidate_coverage();
    set_auditor_flags().await;
    finalize_report(&report)
}

pub(super) async fn apply_synced_os_tz_state_with(
    state: &state::AppState,
    status: &os_tz::OsTzSyncStatus,
    fallback_tz: &str,
    apply_cli: impl FnOnce(state::CliMode, Option<&str>) -> sysproxy::CliApplied,
) {
    if status.synced
        && let Some(orig) = status.original_os_tz.clone()
    {
        let _ = state.set_home_tz(Some(orig)).await;
    }
    if !(status.synced || status.already_matches_target) {
        return;
    }
    let applied_tz = status
        .synced_target_tz
        .clone()
        .or_else(|| status.current_os_tz.clone())
        .or_else(|| status.target_tz.clone())
        .unwrap_or_else(|| fallback_tz.to_string());
    let _ = state.set_synced_ai_timezone(Some(applied_tz.clone())).await;
    let _ = state.set_sync_ai_tz_enabled(true).await;
    let mode = state.get_cli_mode().await;
    let applied = apply_cli(mode, Some(&applied_tz));
    if let Some(err) = applied.error {
        crate::diagnostics::record("cmd:os_tz_sync_cli", &err);
    }
}

pub(super) async fn apply_restored_os_tz_state_with(
    state: &state::AppState,
    apply_cli: impl FnOnce(state::CliMode, Option<&str>) -> sysproxy::CliApplied,
) {
    let _ = state.set_synced_ai_timezone(None).await;
    let _ = state.set_sync_ai_tz_enabled(false).await;
    let mode = state.get_cli_mode().await;
    let applied = apply_cli(mode, None);
    if let Some(err) = applied.error {
        crate::diagnostics::record("cmd:os_tz_restore_cli", &err);
    }
}

/// Shared protection-disable path for `toggle_sysproxy_shared(false)` and `force_clean_os_proxy_cmd`:
/// restores OS timezone (unless preserved), cleans journaled OS/CLI settings, invalidates coverage
/// facts, updates auditor protection flags, and updates tray/feedback while keeping `ProxyServer`
/// (`127.0.0.1:8899`) alive (§2.4).
pub(super) async fn disable_protection_shared(
    state: &state::AppState,
    auditor: &auditor::Auditor,
    proxy_manager: &proxy::ProxyManager,
    app: &tauri::AppHandle,
    source: &str,
) -> Result<(), String> {
    crate::startup::note_user_off(app);
    let keep_tz = state.get_keep_system_tz_on_exit().await;
    let dir = os_tz::resolve_app_data_dir(Some(app));
    disable_protection_core_with(
        keep_tz,
        || {
            super::restore_os_tz_on_disable_with(state, dir.as_deref(), |d| {
                os_tz::restore_if_synced_on_disable(d)
            })
        },
        || auditor.resolver.check_cache().os.clear(),
        sysproxy::cleanup_all_persistent_settings,
        || proxy_manager.coverage.invalidate_facts(),
        || async {
            auditor.set_protection_flags(
                crate::commands::audit::read_runtime_protection_flags().await,
            );
        },
        |report| super::restore_feedback::finalize_disable_report(app, report, source, true),
    )
    .await
}

pub(super) async fn resolve_os_tz_target_cached(
    state: &state::AppState,
    auditor: &auditor::Auditor,
    target_tz: Option<String>,
) -> Option<String> {
    if let Some(tz) = target_tz
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| os_tz::validate_iana_tz(s).ok())
    {
        return Some(tz);
    }
    let data = state.get_data().await;
    let (live_tz, saw_live_exit) = cached_live_exit_tz_state(&data, auditor).await;
    if live_tz.is_some() {
        return live_tz;
    }
    if saw_live_exit {
        return None;
    }
    data.synced_ai_timezone
        .as_deref()
        .and_then(|s| os_tz::validate_iana_tz(s).ok())
        .filter(|clean| !auditor::os_env::is_russian_or_belarusian_timezone(clean))
}

#[cfg(test)]
#[path = "helpers_tests.rs"]
mod helpers_tests;
