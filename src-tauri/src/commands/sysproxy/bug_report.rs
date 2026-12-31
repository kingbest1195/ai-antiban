//! Diagnostic file save and Telegram bug-report submission commands.

use crate::auditor::network::{NEUTRAL_USER_AGENT, active_chained_proxy, build_route_client};
use crate::commands::error_fmt::cmd_err;
use crate::{diagnostics, proxy, state, sysproxy};
use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;
use tauri::Manager;

pub const BUG_REPORT_URL: &str = "https://zastava.site/bug-report";
pub const BUG_REPORT_TIMEOUT: Duration = Duration::from_secs(15);
pub const BUG_REPORT_DIRECT_TIMEOUT: Duration = Duration::from_secs(8);
pub const BUG_REPORT_SYSTEM_TIMEOUT: Duration = Duration::from_secs(8);
pub const BUG_REPORT_ROUTE_TIMEOUT: Duration = Duration::from_secs(12);
const BUG_REPORT_MIN_LEN: usize = 5;
const BUG_REPORT_MAX_LEN: usize = 2000;

/// Result returned by `save_diagnostic_bundle_cmd`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SavedDiagnosticResult {
    pub path: String,
    pub filename: String,
}

/// Result returned by `send_bug_report_cmd`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SendBugReportResult {
    pub ok: bool,
    pub message: String,
}

#[derive(Debug, Clone, serde::Serialize)]
struct SavedDiagnosticDocument {
    saved_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    telegram_handle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    bundle: diagnostics::DiagnosticBundle,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct BugReportPayload {
    pub description: String,
    pub telegram_handle: Option<String>,
    pub bundle: diagnostics::DiagnosticBundle,
}

/// Trims and validates user bug description (`5..=2000` characters).
pub fn validate_bug_description(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let len = trimmed.chars().count();
    if len < BUG_REPORT_MIN_LEN {
        return Err(cmd_err(
            "BUG_REPORT_VALIDATION",
            "Опишите проблему чуть подробнее (минимум 5 символов).",
        ));
    }
    if len > BUG_REPORT_MAX_LEN {
        return Err(cmd_err(
            "BUG_REPORT_VALIDATION",
            "Описание проблемы слишком длинное (максимум 2000 символов).",
        ));
    }
    Ok(trimmed.to_string())
}

/// Validates and normalizes an optional Telegram handle (`@?[A-Za-z0-9_]{3,32}` -> `@handle`).
pub fn normalize_telegram_handle(raw: Option<&str>) -> Result<Option<String>, String> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let without_at = trimmed.strip_prefix('@').unwrap_or(trimmed);
    let len = without_at.chars().count();
    let valid = (3..=32).contains(&len)
        && without_at
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if !valid {
        return Err(cmd_err(
            "BUG_REPORT_VALIDATION",
            "Некорректный Telegram-ник: укажите 3–32 латинские буквы, цифры или «_» (например, @username).",
        ));
    }
    Ok(Some(format!("@{without_at}")))
}

/// Formats a sanitized `windows_vpn_advisory` diagnostic line for inclusion in `DiagnosticBundle`.
pub fn format_sanitized_windows_vpn_advisory(
    advisory: &crate::proxy::coverage::WindowsVpnAdvisory,
) -> String {
    let adapters: Vec<String> = advisory
        .adapters
        .iter()
        .map(|a| diagnostics::sanitize_diagnostic_text(a.trim()))
        .filter(|a| !a.is_empty())
        .collect();
    let summary = advisory
        .summary
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(diagnostics::sanitize_diagnostic_text)
        .unwrap_or_else(|| "none".to_string());
    format!(
        "windows_vpn_advisory: adapters=[{}], outline_service_running={}, wininet_heal_suspended={}, summary={}",
        adapters.join(", "),
        advisory.outline_service_running,
        advisory.wininet_heal_suspended,
        summary
    )
}

/// Appends sanitized `windows_vpn_advisory` (if present) into diagnostic entries for bug reports.
pub fn append_sanitized_windows_vpn_advisory(
    diag_entries: &mut Vec<String>,
    advisory: Option<&crate::proxy::coverage::WindowsVpnAdvisory>,
) {
    if let Some(adv) = advisory {
        diag_entries.push(format_sanitized_windows_vpn_advisory(adv));
    }
}

/// Collects a sanitized `DiagnosticBundle` without blocking on live network audits.
pub async fn collect_diagnostic_bundle(
    state: &state::AppState,
    gateway_port: u16,
) -> Result<diagnostics::DiagnosticBundle, String> {
    collect_diagnostic_bundle_with_reports(state, gateway_port, &HashMap::new()).await
}

/// Applies sanitized Windows VPN advisory fallback and `mihomo-wintun.log` tail onto a bundle.
pub(super) fn attach_windows_diagnostics_to_bundle(
    bundle: &mut diagnostics::DiagnosticBundle,
    windows_vpn_advisory: Option<&crate::proxy::coverage::WindowsVpnAdvisory>,
    mihomo_log_tail: Option<String>,
) {
    if bundle.third_party_vpn_conflict.is_none()
        && let Some(mut conflict) =
            crate::proxy::server::vpn_conflict::vpn_conflict_info_from_windows_advisory(
                windows_vpn_advisory,
                false,
            )
    {
        conflict.vpn_name = diagnostics::sanitize_diagnostic_text(&conflict.vpn_name);
        conflict.vpn_names = conflict
            .vpn_names
            .into_iter()
            .map(|n| diagnostics::sanitize_diagnostic_text(&n))
            .collect();
        conflict.summary = diagnostics::sanitize_diagnostic_text(&conflict.summary);
        bundle.third_party_vpn_conflict = Some(conflict);
    }
    bundle.mihomo_wintun_log_tail = diagnostics::sanitize_mihomo_wintun_log_tail(mihomo_log_tail);
}

/// Collects a sanitized `DiagnosticBundle` including cached latest `provider_reports`.
pub async fn collect_diagnostic_bundle_with_reports(
    state: &state::AppState,
    gateway_port: u16,
    provider_reports: &HashMap<String, Result<crate::auditor::RiskReport, String>>,
) -> Result<diagnostics::DiagnosticBundle, String> {
    let data = state.get_data().await;
    let stats = state.get_gateway_stats().await;
    let sysproxy_enabled = sysproxy::is_sysproxy_active();
    let (cli_protection_enabled, os_lines, windows_vpn_advisory, mihomo_log_tail) =
        tokio::task::spawn_blocking(|| {
            (
                sysproxy::is_cli_protection_enabled(),
                sysproxy::platform::collect_os_diagnostic_snapshot(),
                crate::proxy::server::vpn_conflict::detect_windows_vpn_advisory(),
                crate::tunnel::read_mihomo_wintun_log_head_and_tail(
                    diagnostics::MIHOMO_WINTUN_LOG_HEAD_BYTES,
                    diagnostics::MIHOMO_WINTUN_LOG_TAIL_BYTES,
                ),
            )
        })
        .await
        .map_err(|e| format!("Не удалось собрать системную диагностику: {e}"))?;

    let os_version = diagnostics::extract_os_version_from_snapshot(&os_lines);
    let mut diag_entries = diagnostics::dump();
    append_sanitized_windows_vpn_advisory(&mut diag_entries, windows_vpn_advisory.as_ref());
    let mut bundle = diagnostics::build_sanitized_diagnostic_bundle(
        &data,
        &stats,
        provider_reports,
        sysproxy_enabled,
        cli_protection_enabled,
        gateway_port,
        os_version,
        &diag_entries,
    );
    attach_windows_diagnostics_to_bundle(
        &mut bundle,
        windows_vpn_advisory.as_ref(),
        mihomo_log_tail,
    );
    Ok(bundle)
}

fn sanitize_optional_description(raw: Option<&str>) -> Option<String> {
    let trimmed = raw.map(str::trim).filter(|s| !s.is_empty())?;
    let clean = diagnostics::sanitize_diagnostic_text(trimmed);
    (!clean.trim().is_empty()).then_some(clean)
}

fn resolve_unique_diag_path(
    dir: &Path,
    stem: &str,
) -> Result<(std::path::PathBuf, String), String> {
    for suffix in 0u8..=99 {
        let filename = if suffix == 0 {
            format!("{stem}.json")
        } else {
            format!("{stem}-{suffix}.json")
        };
        let candidate = dir.join(&filename);
        if !candidate.exists() {
            return Ok((candidate, filename));
        }
    }
    Err("Не удалось подобрать уникальное имя для файла диагностики.".to_string())
}

/// Saves a sanitized diagnostic JSON file (`zastava-diag-YYYYMMDD-HHMMSS.json`) into `dir`.
pub async fn save_diagnostic_bundle_to_dir(
    dir: &Path,
    state: &state::AppState,
    gateway_port: u16,
    description: Option<String>,
    telegram_handle: Option<String>,
) -> Result<SavedDiagnosticResult, String> {
    save_diagnostic_bundle_to_dir_with_reports(
        dir,
        state,
        gateway_port,
        description,
        telegram_handle,
        &HashMap::new(),
    )
    .await
}

async fn save_diagnostic_bundle_to_dir_with_reports(
    dir: &Path,
    state: &state::AppState,
    gateway_port: u16,
    description: Option<String>,
    telegram_handle: Option<String>,
    provider_reports: &HashMap<String, Result<crate::auditor::RiskReport, String>>,
) -> Result<SavedDiagnosticResult, String> {
    let clean_handle = normalize_telegram_handle(telegram_handle.as_deref())?;
    let clean_desc = sanitize_optional_description(description.as_deref());
    let bundle =
        collect_diagnostic_bundle_with_reports(state, gateway_port, provider_reports).await?;

    let doc = SavedDiagnosticDocument {
        saved_at: chrono::Utc::now().to_rfc3339(),
        telegram_handle: clean_handle,
        description: clean_desc,
        bundle,
    };
    let json_bytes = serde_json::to_vec_pretty(&doc)
        .map_err(|e| format!("Не удалось сериализовать диагностику: {e}"))?;

    let dir_buf = dir.to_path_buf();
    let stem = chrono::Local::now()
        .format("zastava-diag-%Y%m%d-%H%M%S")
        .to_string();

    tokio::task::spawn_blocking(move || {
        std::fs::create_dir_all(&dir_buf)
            .map_err(|e| format!("Не удалось подготовить папку для сохранения: {e}"))?;
        let (target_path, filename) = resolve_unique_diag_path(&dir_buf, &stem)?;
        std::fs::write(&target_path, &json_bytes)
            .map_err(|e| format!("Не удалось сохранить файл диагностики: {e}"))?;
        Ok(SavedDiagnosticResult {
            path: target_path.to_string_lossy().into_owned(),
            filename,
        })
    })
    .await
    .map_err(|e| format!("Ошибка задачи сохранения диагностики: {e}"))?
}

#[path = "bug_report_clients.rs"]
mod clients;
use clients::{
    build_active_route_bug_report_client, has_configured_system_proxy, try_post_bug_report_once,
};
pub use clients::{post_bug_report_with_client_attempts, post_bug_report_with_clients};

/// Validates input, builds a sanitized bundle, and POSTs a bug report to `url`
/// (trying `.no_proxy()` first, then system proxy if configured, then the active Zastava
/// tunnel/route/chained proxy on transport errors).
pub async fn send_bug_report_to_url(
    url: &str,
    state: &state::AppState,
    gateway_port: u16,
    description: String,
    telegram_handle: Option<String>,
) -> Result<SendBugReportResult, String> {
    send_bug_report_to_url_with_reports(
        url,
        state,
        gateway_port,
        description,
        telegram_handle,
        &HashMap::new(),
    )
    .await
}

async fn send_bug_report_to_url_with_reports(
    url: &str,
    state: &state::AppState,
    gateway_port: u16,
    description: String,
    telegram_handle: Option<String>,
    provider_reports: &HashMap<String, Result<crate::auditor::RiskReport, String>>,
) -> Result<SendBugReportResult, String> {
    let clean_desc = validate_bug_description(&description)?;
    let clean_handle = normalize_telegram_handle(telegram_handle.as_deref())?;
    let bundle =
        collect_diagnostic_bundle_with_reports(state, gateway_port, provider_reports).await?;

    let payload = BugReportPayload {
        description: clean_desc,
        telegram_handle: clean_handle,
        bundle,
    };

    let direct_client = reqwest::Client::builder()
        .timeout(BUG_REPORT_DIRECT_TIMEOUT)
        .user_agent(NEUTRAL_USER_AGENT)
        .no_proxy()
        .build()
        .map_err(|e| format!("Не удалось создать HTTP-клиент: {e}"))?;

    if let Some(res) = try_post_bug_report_once(url, &payload, "direct", &direct_client).await {
        return res;
    }

    if has_configured_system_proxy() {
        match reqwest::Client::builder()
            .timeout(BUG_REPORT_SYSTEM_TIMEOUT)
            .user_agent(NEUTRAL_USER_AGENT)
            .build()
        {
            Ok(system_client) => {
                if let Some(res) =
                    try_post_bug_report_once(url, &payload, "system", &system_client).await
                {
                    return res;
                }
            }
            Err(_) => {
                diagnostics::record(
                    "bug_report",
                    "attempt=system failed error_class=client_build",
                );
            }
        }
    }

    if let Some((stage, route_client)) =
        build_active_route_bug_report_client(state, gateway_port).await
        && let Some(res) = try_post_bug_report_once(url, &payload, stage, &route_client).await
    {
        return res;
    }

    Err(cmd_err(
        "BUG_REPORT_NETWORK",
        "Не удалось подключиться к серверу отчётов (zastava.site). Сохраните файл локально и отправьте его вручную.",
    ))
}

/// Saves a sanitized diagnostic JSON bundle directly to Downloads -> Desktop -> AppData.
#[tauri::command]
pub async fn save_diagnostic_bundle_cmd(
    app: tauri::AppHandle,
    state: tauri::State<'_, state::AppState>,
    description: Option<String>,
    telegram_handle: Option<String>,
) -> Result<SavedDiagnosticResult, String> {
    let target_dir = app
        .path()
        .download_dir()
        .or_else(|_| app.path().desktop_dir())
        .or_else(|_| app.path().app_data_dir())
        .map_err(|e| format!("Не удалось определить папку для сохранения диагностики: {e}"))?;

    let gateway_port = app
        .try_state::<proxy::ProxyManager>()
        .map(|pm| pm.server.bound_addr.port())
        .unwrap_or(0);
    let provider_reports = app
        .try_state::<crate::auditor::Auditor>()
        .map(|a| a.latest_reports_snapshot())
        .unwrap_or_default();

    save_diagnostic_bundle_to_dir_with_reports(
        &target_dir,
        &state,
        gateway_port,
        description,
        telegram_handle,
        &provider_reports,
    )
    .await
}

/// Validates and sends a sanitized bug report directly to `https://zastava.site/bug-report`.
#[tauri::command]
pub async fn send_bug_report_cmd(
    app: tauri::AppHandle,
    state: tauri::State<'_, state::AppState>,
    description: String,
    telegram_handle: Option<String>,
) -> Result<SendBugReportResult, String> {
    let gateway_port = app
        .try_state::<proxy::ProxyManager>()
        .map(|pm| pm.server.bound_addr.port())
        .unwrap_or(0);
    let provider_reports = app
        .try_state::<crate::auditor::Auditor>()
        .map(|a| a.latest_reports_snapshot())
        .unwrap_or_default();

    send_bug_report_to_url_with_reports(
        BUG_REPORT_URL,
        &state,
        gateway_port,
        description,
        telegram_handle,
        &provider_reports,
    )
    .await
}

#[cfg(test)]
#[path = "bug_report_tests.rs"]
mod tests;
