//! Post-disable restore feedback: honest tray status, `TEMP_DNS_DEFERRED` retention tracking,
//! and `Outcome::Skipped("browser_running")` warning emission.

use super::helpers::{PARTIAL_RESTORE_TEXT, TEMP_DNS_DEFERRED_TEXT};
use crate::sysproxy;
use crate::sysproxy::journal::{Outcome, RecoveryReport};
use tauri::Emitter;

pub(super) const OS_PAC_DEFERRED_CHANGED_EVENT: &str = "sysproxy://os-pac-deferred-changed";
pub(super) const BROWSER_RUNNING_WARNING_EVENT: &str = "sysproxy://browser-running-warning";
pub(super) const BROWSER_RUNNING_WARNING_TEXT: &str = "Некоторые браузеры сейчас открыты — их настройки PAC снимутся после закрытия браузера (или перезапустите браузер).";

pub(super) fn note_sysproxy_enabled(app: &tauri::AppHandle) {
    sysproxy::set_os_pac_retained_by_vpn_dns(false);
    let _ = app.emit_to("main", OS_PAC_DEFERRED_CHANGED_EVENT, false);
}

pub(super) fn has_browser_running_skip(report: &RecoveryReport) -> bool {
    report
        .items
        .iter()
        .any(|i| matches!(i.outcome, Outcome::Skipped("browser_running")))
}

pub(super) fn finalize_disable_report(
    app: &tauri::AppHandle,
    report: &RecoveryReport,
    source: &str,
    update_tray: bool,
) -> Result<(), String> {
    let os_pac_retained = report.restore_deferred_by_vpn_dns();
    sysproxy::set_os_pac_retained_by_vpn_dns(os_pac_retained);
    let _ = app.emit_to("main", OS_PAC_DEFERRED_CHANGED_EVENT, os_pac_retained);

    if update_tray && !sysproxy::is_sysproxy_active() {
        if os_pac_retained {
            crate::tray::update_tray_os_pac_deferred(app);
        } else {
            crate::tray::update_tray_protection_off(app);
        }
    }

    if has_browser_running_skip(report) {
        crate::diagnostics::record(
            source,
            "browser_running: browser PAC prefs deferred until browser restarts",
        );
        let _ = app.emit_to(
            "main",
            BROWSER_RUNNING_WARNING_EVENT,
            BROWSER_RUNNING_WARNING_TEXT,
        );
    }

    if report.has_failures() {
        crate::diagnostics::record(source, &format!("partial restore: {}", report.summary()));
        if report.is_only_vpn_dns_deferred() {
            return Err(TEMP_DNS_DEFERRED_TEXT.to_string());
        }
        return Err(PARTIAL_RESTORE_TEXT.to_string());
    }
    Ok(())
}
