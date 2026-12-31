use super::super::error_fmt::{cmd_err, cmd_task_err};
use super::ProtectionChangePreviewItem;
use crate::{auditor, diagnostics, proxy, state, sysproxy};
use std::collections::HashMap;
use std::time::Duration;

#[tauri::command]
pub async fn copy_text_to_clipboard(text: String) -> Result<(), String> {
    tokio::task::spawn_blocking(move || sysproxy::platform::write_text_to_clipboard(&text))
        .await
        .map_err(|e| cmd_err("CLIPBOARD_ERROR", format!("Clipboard task failed: {e}")))?
}

/// Exports a sanitized diagnostic bundle as pretty-printed JSON for support/issue reports.
/// Masks all IPv4/IPv6 addresses and strips all proxy URLs, credentials, and `zastava://` keys.
#[tauri::command]
pub async fn export_diagnostic_bundle_cmd(
    reports: Option<HashMap<String, auditor::RiskReport>>,
    state: tauri::State<'_, state::AppState>,
    auditor: tauri::State<'_, auditor::Auditor>,
    proxy_manager: tauri::State<'_, proxy::ProxyManager>,
) -> Result<String, String> {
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
        .map_err(|e| cmd_task_err("diagnostic probe", e))?;

    let os_version = diagnostics::extract_os_version_from_snapshot(&os_lines);
    let mut provider_reports: HashMap<String, Result<auditor::RiskReport, String>> = HashMap::new();

    for provider in state::KNOWN_PROVIDERS {
        if let Some(provided) = reports.as_ref().and_then(|m| m.get(provider)) {
            provider_reports.insert(provider.to_string(), Ok(provided.clone()));
            continue;
        }
        if let Some(pid) = auditor::ProviderId::from_id(provider) {
            let res = match tokio::time::timeout(
                Duration::from_millis(2500),
                auditor.evaluate_all(pid, &state, false),
            )
            .await
            {
                Ok(inner) => inner,
                Err(_) => Err(cmd_err("UPSTREAM_TIMEOUT", "audit evaluation timed out")),
            };
            provider_reports.insert(provider.to_string(), res);
        }
    }

    let mut diag_entries = diagnostics::dump();
    super::bug_report::append_sanitized_windows_vpn_advisory(
        &mut diag_entries,
        windows_vpn_advisory.as_ref(),
    );
    let mut bundle = diagnostics::build_sanitized_diagnostic_bundle(
        &data,
        &stats,
        &provider_reports,
        sysproxy_enabled,
        cli_protection_enabled,
        proxy_manager.server.bound_addr.port(),
        os_version,
        &diag_entries,
    );
    super::bug_report::attach_windows_diagnostics_to_bundle(
        &mut bundle,
        windows_vpn_advisory.as_ref(),
        mihomo_log_tail,
    );
    serde_json::to_string_pretty(&bundle).map_err(|e| {
        cmd_err(
            "CLIPBOARD_ERROR",
            format!("Failed to serialize diagnostic bundle: {e}"),
        )
    })
}

/// Returns a structured preview of all system, browser, shell RC, CLI, and IDE settings
/// Zastava configures or monitors (all Zastava-managed changes are journaled and reversible).
#[tauri::command]
pub async fn preview_protection_changes_cmd(
    proxy_manager: tauri::State<'_, proxy::ProxyManager>,
    state: tauri::State<'_, state::AppState>,
) -> Result<Vec<ProtectionChangePreviewItem>, String> {
    let data = state.get_data().await;
    let detected_ides = tokio::task::spawn_blocking(sysproxy::candidate_ide_settings_paths)
        .await
        .unwrap_or_default();
    Ok(diagnostics::build_protection_changes_preview(
        proxy_manager.server.bound_addr.port(),
        data.cli_mode,
        data.sync_ai_tz_enabled,
        &detected_ides,
    ))
}
