//! Diagnostic file save and Telegram bug-report submission commands.

use crate::auditor::network::NEUTRAL_USER_AGENT;
use crate::{diagnostics, proxy, state, sysproxy};
use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;
use tauri::Manager;

pub const BUG_REPORT_URL: &str = "https://zastava.site/bug-report";
pub const BUG_REPORT_TIMEOUT: Duration = Duration::from_secs(15);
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
        return Err("Опишите проблему чуть подробнее (минимум 5 символов).".to_string());
    }
    if len > BUG_REPORT_MAX_LEN {
        return Err("Описание проблемы слишком длинное (максимум 2000 символов).".to_string());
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
        return Err(
            "Некорректный Telegram-ник: укажите 3–32 латинские буквы, цифры или «_» (например, @username)."
                .to_string(),
        );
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

/// Collects a sanitized `DiagnosticBundle` including cached latest `provider_reports`.
pub async fn collect_diagnostic_bundle_with_reports(
    state: &state::AppState,
    gateway_port: u16,
    provider_reports: &HashMap<String, Result<crate::auditor::RiskReport, String>>,
) -> Result<diagnostics::DiagnosticBundle, String> {
    let data = state.get_data().await;
    let stats = state.get_gateway_stats().await;
    let sysproxy_enabled = sysproxy::is_sysproxy_active();
    let (cli_protection_enabled, os_lines, windows_vpn_advisory) =
        tokio::task::spawn_blocking(|| {
            (
                sysproxy::is_cli_protection_enabled(),
                sysproxy::platform::collect_os_diagnostic_snapshot(),
                crate::proxy::server::vpn_conflict::detect_windows_vpn_advisory(),
            )
        })
        .await
        .map_err(|e| format!("Не удалось собрать системную диагностику: {e}"))?;

    let os_version = diagnostics::extract_os_version_from_snapshot(&os_lines);
    let mut diag_entries = diagnostics::dump();
    append_sanitized_windows_vpn_advisory(&mut diag_entries, windows_vpn_advisory.as_ref());
    Ok(diagnostics::build_sanitized_diagnostic_bundle(
        &data,
        &stats,
        provider_reports,
        sysproxy_enabled,
        cli_protection_enabled,
        gateway_port,
        os_version,
        &diag_entries,
    ))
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

fn map_bug_report_response(status: reqwest::StatusCode) -> Result<SendBugReportResult, String> {
    if status.is_success() {
        return Ok(SendBugReportResult {
            ok: true,
            message: "Отчёт отправлен разработчику в Telegram".to_string(),
        });
    }
    match status.as_u16() {
        429 => Err("Слишком много отправок, подождите минуту и попробуйте снова".to_string()),
        413 => Err(
            "Отчёт слишком большой для прямой отправки. Сохраните файл локально и отправьте его вручную."
                .to_string(),
        ),
        400 | 422 => Err(
            "Некорректные данные отчёта. Проверьте описание и Telegram-ник.".to_string(),
        ),
        code if (500..=599).contains(&code) => Err(format!(
            "Сервер приёма отчётов временно недоступен (HTTP {code}). Сохраните файл и отправьте его вручную."
        )),
        code => Err(format!(
            "Не удалось отправить отчёт (HTTP {code}). Попробуйте сохранить файл и отправить его вручную."
        )),
    }
}

/// Sends `payload` via `primary_client` first, falling back to `fallback_client` on transport error.
pub async fn post_bug_report_with_clients(
    url: &str,
    payload: &BugReportPayload,
    primary_client: &reqwest::Client,
    fallback_client: &reqwest::Client,
) -> Result<SendBugReportResult, String> {
    let resp = match primary_client
        .post(url)
        .header(reqwest::header::ACCEPT, "application/json")
        .json(payload)
        .send()
        .await
    {
        Ok(r) => r,
        Err(_) => fallback_client
            .post(url)
            .header(reqwest::header::ACCEPT, "application/json")
            .json(payload)
            .send()
            .await
            .map_err(|_| {
                "Не удалось подключиться к серверу отчётов (zastava.site). Сохраните файл локально и отправьте его вручную."
                    .to_string()
            })?,
    };
    map_bug_report_response(resp.status())
}

/// Validates input, builds a sanitized bundle, and POSTs a bug report to `url`
/// (trying `.no_proxy()` first, then falling back to the system proxy client on transport errors).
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
        .timeout(BUG_REPORT_TIMEOUT)
        .user_agent(NEUTRAL_USER_AGENT)
        .no_proxy()
        .build()
        .map_err(|e| format!("Не удалось создать HTTP-клиент: {e}"))?;

    let system_client = reqwest::Client::builder()
        .timeout(BUG_REPORT_TIMEOUT)
        .user_agent(NEUTRAL_USER_AGENT)
        .build()
        .map_err(|e| format!("Не удалось создать системный HTTP-клиент: {e}"))?;

    post_bug_report_with_clients(url, &payload, &direct_client, &system_client).await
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
