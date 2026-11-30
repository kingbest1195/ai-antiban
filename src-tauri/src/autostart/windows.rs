//! Windows autostart via `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` (Zero-LOLBin).

use std::path::Path;

use super::MINIMIZED_ARG;

pub const WINDOWS_RUN_REG_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
#[cfg(target_os = "windows")]
const WINDOWS_RUN_REG_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
pub const WINDOWS_RUN_VALUE_NAME: &str = "Zastava";

/// Formats the Windows `HKCU\...\Run` command value (`"<exe>" --minimized`).
pub fn windows_run_value(exe_path: &Path) -> String {
    format!("\"{}\" {}", exe_path.to_string_lossy(), MINIMIZED_ARG)
}

/// Returns `true` when the saved `HKCU\...\Run\Zastava` value is missing or points elsewhere.
pub fn windows_run_needs_repair(current_value: Option<&str>, exe_path: &Path) -> bool {
    let expected = windows_run_value(exe_path);
    match current_value.map(str::trim) {
        Some(v) if !v.is_empty() => !v.eq_ignore_ascii_case(&expected),
        _ => true,
    }
}

#[cfg(target_os = "windows")]
pub fn read_windows_run_value() -> Option<String> {
    crate::win_reg::get_string(
        crate::win_reg::RootKey::HkeyCurrentUser,
        WINDOWS_RUN_REG_SUBKEY,
        WINDOWS_RUN_VALUE_NAME,
    )
    .ok()
    .flatten()
    .map(|v| v.trim().to_string())
    .filter(|v| !v.is_empty())
}

#[cfg(not(target_os = "windows"))]
pub fn read_windows_run_value() -> Option<String> {
    None
}

pub fn is_windows_run_installed() -> bool {
    read_windows_run_value().is_some()
}

#[cfg(target_os = "windows")]
pub fn set_windows_run_entry(exe_path: &Path, enabled: bool) -> Result<bool, String> {
    if enabled {
        let value = windows_run_value(exe_path);
        crate::win_reg::set_sz(
            crate::win_reg::RootKey::HkeyCurrentUser,
            WINDOWS_RUN_REG_SUBKEY,
            WINDOWS_RUN_VALUE_NAME,
            &value,
        )
        .map_err(|e| format!("Не удалось записать ключ автозапуска: {e}"))?;
        Ok(true)
    } else {
        crate::win_reg::delete_value(
            crate::win_reg::RootKey::HkeyCurrentUser,
            WINDOWS_RUN_REG_SUBKEY,
            WINDOWS_RUN_VALUE_NAME,
        )
        .map_err(|e| format!("Не удалось удалить ключ автозапуска: {e}"))?;
        Ok(false)
    }
}

#[cfg(not(target_os = "windows"))]
pub fn set_windows_run_entry(_exe_path: &Path, _enabled: bool) -> Result<bool, String> {
    Err("Реестр автозапуска доступен только на Windows".to_string())
}
