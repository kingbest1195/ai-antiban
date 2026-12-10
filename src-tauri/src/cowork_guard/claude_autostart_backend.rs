use std::fs;
use std::path::{Path, PathBuf};

#[cfg(target_os = "macos")]
use super::evaluate_macos_probe;
use super::{
    CLAUDE_AUTOSTART_ROLLBACK_FILE, ClaudeAutostartMsixRollback, ClaudeAutostartRollback,
    ClaudeAutostartRunRollback, ClaudeAutostartStatus, ClaudeOsBackend, WindowsClaudeProbe,
    WindowsRunEntry, current_claude_platform, evaluate_windows_probe,
    parse_startup_approved_enabled, query_claude_startup_proof_live, query_macos_installed_paths,
    query_status_with,
};
#[cfg(target_os = "windows")]
use super::{
    CLAUDE_STARTUP_STATE_VALUE, CLAUDE_STARTUP_SUBKEY_NAME, RUN_SUBKEY,
    STARTUP_APPROVED_RUN_SUBKEY, SYSTEM_APP_DATA_SUBKEY, WindowsMsixStartupEntry,
    is_claude_msix_package_name, is_claude_run_entry,
};
use crate::core::sanitize::write_private_file;

/// Disables Claude Desktop autostart via `backend` and returns the reversible rollback payload.
pub fn disable_claude_autostart_with(
    backend: &dyn ClaudeOsBackend,
    startup_proof: Option<String>,
) -> Result<(ClaudeAutostartRollback, ClaudeAutostartStatus), String> {
    if backend.platform() != "windows" {
        return Ok((
            ClaudeAutostartRollback::default(),
            query_status_with(backend, startup_proof),
        ));
    }

    let probe = backend.probe_windows(startup_proof.clone());
    let mut msix_to_disable = Vec::new();
    let mut has_policy_locked_enabled = false;
    for entry in &probe.msix_entries {
        match entry.state {
            Some(2) => msix_to_disable.push(entry.package_family_name.clone()),
            Some(4) => has_policy_locked_enabled = true,
            _ => {}
        }
    }

    let run_to_disable: Vec<&WindowsRunEntry> = probe
        .run_entries
        .iter()
        .filter(|e| parse_startup_approved_enabled(e.startup_approved_bytes.as_deref()))
        .collect();

    if msix_to_disable.is_empty() && run_to_disable.is_empty() {
        if has_policy_locked_enabled {
            return Err(
                "Автозапуск Claude Desktop включён системной политикой (EnabledByPolicy) и не может быть отключён без администратора."
                    .to_string(),
            );
        }
        return Ok((
            ClaudeAutostartRollback::default(),
            evaluate_windows_probe(&probe),
        ));
    }

    let mut rollback = ClaudeAutostartRollback::default();
    for pkg in msix_to_disable {
        backend.set_msix_state(&pkg, 1)?;
        rollback.msix_entries.push(ClaudeAutostartMsixRollback {
            package_family_name: pkg,
            previous_state: 2,
        });
    }
    for entry in run_to_disable {
        backend.delete_run_value(&entry.name)?;
        rollback.run_entries.push(ClaudeAutostartRunRollback {
            name: entry.name.clone(),
            value: entry.value.clone(),
            is_expand_sz: entry.is_expand_sz,
        });
    }

    let refreshed = evaluate_windows_probe(&backend.probe_windows(startup_proof));
    Ok((rollback, refreshed))
}

/// Restores Claude Desktop autostart entries from `rollback` via `backend`.
pub fn restore_claude_autostart_with(
    backend: &dyn ClaudeOsBackend,
    rollback: &ClaudeAutostartRollback,
    startup_proof: Option<String>,
) -> Result<ClaudeAutostartStatus, String> {
    if backend.platform() != "windows" {
        return Ok(query_status_with(backend, startup_proof));
    }
    for m in &rollback.msix_entries {
        backend.set_msix_state(&m.package_family_name, m.previous_state)?;
    }
    for r in &rollback.run_entries {
        backend.set_run_value(&r.name, &r.value, r.is_expand_sz)?;
    }
    Ok(evaluate_windows_probe(
        &backend.probe_windows(startup_proof),
    ))
}

pub fn disable_claude_autostart_in_dir(
    backend: &dyn ClaudeOsBackend,
    data_dir: Option<&Path>,
    startup_proof: Option<String>,
) -> Result<ClaudeAutostartStatus, String> {
    let (rollback, status) = disable_claude_autostart_with(backend, startup_proof)?;
    if !rollback.is_empty()
        && let Some(dir) = data_dir
    {
        let json = serde_json::to_vec_pretty(&rollback)
            .map_err(|e| format!("Не удалось сериализовать откат автозапуска Claude: {e}"))?;
        write_private_file(&dir.join(CLAUDE_AUTOSTART_ROLLBACK_FILE), &json)?;
    }
    Ok(status)
}

pub fn restore_claude_autostart_in_dir(
    backend: &dyn ClaudeOsBackend,
    data_dir: &Path,
    startup_proof: Option<String>,
) -> Result<ClaudeAutostartStatus, String> {
    let path = data_dir.join(CLAUDE_AUTOSTART_ROLLBACK_FILE);
    if !path.is_file() {
        return Err("Снимок отката автозапуска Claude не найден.".to_string());
    }
    let raw = fs::read_to_string(&path)
        .map_err(|e| format!("Не удалось прочитать откат автозапуска Claude: {e}"))?;
    let rollback: ClaudeAutostartRollback = serde_json::from_str(&raw)
        .map_err(|e| format!("Повреждён файл отката автозапуска Claude: {e}"))?;
    let status = restore_claude_autostart_with(backend, &rollback, startup_proof)?;
    let _ = fs::remove_file(&path);
    Ok(status)
}

pub struct RealClaudeOsBackend;

#[cfg(target_os = "windows")]
fn msix_claude_startup_subkey(package_family_name: &str) -> String {
    format!("{SYSTEM_APP_DATA_SUBKEY}\\{package_family_name}\\{CLAUDE_STARTUP_SUBKEY_NAME}")
}

impl ClaudeOsBackend for RealClaudeOsBackend {
    fn platform(&self) -> &'static str {
        current_claude_platform()
    }

    fn probe_windows(&self, startup_proof: Option<String>) -> WindowsClaudeProbe {
        #[cfg(target_os = "windows")]
        {
            use crate::win_reg::{
                REG_EXPAND_SZ, REG_SZ, RootKey, decode_utf16_le_string, enum_subkey_names,
                enum_value_names, get_dword, is_not_found_status, read_raw,
            };

            let appdata_dir = std::env::var_os("APPDATA")
                .map(|p| PathBuf::from(p).join("Claude"))
                .is_some_and(|p| p.is_dir());
            let local_dir = std::env::var_os("LOCALAPPDATA")
                .map(|p| PathBuf::from(p).join("AnthropicClaude"))
                .is_some_and(|p| p.is_dir());

            let msix_entries = enum_subkey_names(RootKey::HkeyCurrentUser, SYSTEM_APP_DATA_SUBKEY)
                .unwrap_or_default()
                .into_iter()
                .filter(|name| is_claude_msix_package_name(name))
                .map(|pkg| {
                    let sub = msix_claude_startup_subkey(&pkg);
                    let state =
                        get_dword(RootKey::HkeyCurrentUser, &sub, CLAUDE_STARTUP_STATE_VALUE)
                            .ok()
                            .flatten();
                    WindowsMsixStartupEntry {
                        package_family_name: pkg,
                        state,
                    }
                })
                .collect();

            let mut run_entries = Vec::new();
            if let Ok(names) = enum_value_names(RootKey::HkeyCurrentUser, RUN_SUBKEY) {
                for name in names {
                    let raw = read_raw(RootKey::HkeyCurrentUser, RUN_SUBKEY, &name);
                    if raw.status != 0
                        || is_not_found_status(raw.status)
                        || (raw.kind != REG_SZ && raw.kind != REG_EXPAND_SZ)
                    {
                        continue;
                    }
                    let Ok(val) = decode_utf16_le_string(&raw.data) else {
                        continue;
                    };
                    if !is_claude_run_entry(&name, &val) {
                        continue;
                    }
                    let approved =
                        read_raw(RootKey::HkeyCurrentUser, STARTUP_APPROVED_RUN_SUBKEY, &name);
                    let startup_approved_bytes = (approved.status == 0).then_some(approved.data);
                    run_entries.push(WindowsRunEntry {
                        name,
                        value: val,
                        is_expand_sz: raw.kind == REG_EXPAND_SZ,
                        startup_approved_bytes,
                    });
                }
            }

            WindowsClaudeProbe {
                has_claude_appdata_dir: appdata_dir || local_dir,
                msix_entries,
                run_entries,
                startup_proof,
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            WindowsClaudeProbe {
                startup_proof,
                ..Default::default()
            }
        }
    }

    fn set_msix_state(&self, package_family_name: &str, state: u32) -> Result<(), String> {
        #[cfg(target_os = "windows")]
        {
            let sub = msix_claude_startup_subkey(package_family_name);
            crate::win_reg::set_dword(
                crate::win_reg::RootKey::HkeyCurrentUser,
                &sub,
                CLAUDE_STARTUP_STATE_VALUE,
                state,
            )
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (package_family_name, state);
            Err("Windows Registry доступен только на Windows".to_string())
        }
    }

    fn delete_run_value(&self, name: &str) -> Result<(), String> {
        #[cfg(target_os = "windows")]
        {
            crate::win_reg::delete_value(crate::win_reg::RootKey::HkeyCurrentUser, RUN_SUBKEY, name)
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = name;
            Err("Windows Registry доступен только на Windows".to_string())
        }
    }

    fn set_run_value(&self, name: &str, value: &str, is_expand_sz: bool) -> Result<(), String> {
        #[cfg(target_os = "windows")]
        {
            if is_expand_sz {
                crate::win_reg::set_expand_sz(
                    crate::win_reg::RootKey::HkeyCurrentUser,
                    RUN_SUBKEY,
                    name,
                    value,
                )
            } else {
                crate::win_reg::set_sz(
                    crate::win_reg::RootKey::HkeyCurrentUser,
                    RUN_SUBKEY,
                    name,
                    value,
                )
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (name, value, is_expand_sz);
            Err("Windows Registry доступен только на Windows".to_string())
        }
    }

    fn query_macos_installed(&self) -> bool {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        query_macos_installed_paths(home.as_deref())
    }
}

fn dry_run_status() -> ClaudeAutostartStatus {
    ClaudeAutostartStatus {
        installed: false,
        platform: current_claude_platform().to_string(),
        enabled: None,
        policy_locked: false,
        source: None,
        startup_proof: None,
        can_disable_one_click: false,
        detail: Some("Проверка автозапуска Claude (dry-run).".to_string()),
    }
}

/// Fast (<5 ms), non-blocking status inspection for Claude Desktop autostart.
pub fn get_claude_autostart_status() -> ClaudeAutostartStatus {
    if !crate::sysproxy::os_effects_enabled() {
        return dry_run_status();
    }
    #[cfg(target_os = "macos")]
    {
        let installed = RealClaudeOsBackend.query_macos_installed();
        let proof = if installed {
            query_claude_startup_proof_live()
        } else {
            None
        };
        evaluate_macos_probe(installed, proof)
    }
    #[cfg(target_os = "windows")]
    {
        let mut probe = RealClaudeOsBackend.probe_windows(None);
        if probe.has_claude_appdata_dir
            || !probe.msix_entries.is_empty()
            || !probe.run_entries.is_empty()
        {
            probe.startup_proof = query_claude_startup_proof_live();
        }
        evaluate_windows_probe(&probe)
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        query_status_with(&RealClaudeOsBackend, None)
    }
}

/// Disables Claude Desktop autostart on Windows without UAC (`State = 1` / removes `Run` value)
/// and persists rollback data to `data_dir/claude_autostart_rollback.json`.
pub fn disable_claude_autostart(data_dir: Option<&Path>) -> Result<ClaudeAutostartStatus, String> {
    if !crate::sysproxy::os_effects_enabled() {
        return Ok(dry_run_status());
    }
    let proof = query_claude_startup_proof_live();
    disable_claude_autostart_in_dir(&RealClaudeOsBackend, data_dir, proof)
}

/// Restores Claude Desktop autostart from `data_dir/claude_autostart_rollback.json`.
pub fn restore_claude_autostart(data_dir: &Path) -> Result<ClaudeAutostartStatus, String> {
    if !crate::sysproxy::os_effects_enabled() {
        return Ok(dry_run_status());
    }
    let proof = query_claude_startup_proof_live();
    restore_claude_autostart_in_dir(&RealClaudeOsBackend, data_dir, proof)
}

/// Opens OS Login Items / Startup Apps settings natively without LOLBin or AppleScript/TCC.
pub fn open_os_login_items_settings() -> Result<(), String> {
    if !crate::sysproxy::os_effects_enabled() {
        return Ok(());
    }
    #[cfg(target_os = "macos")]
    {
        crate::autostart::macos_sm::open_system_settings_login_items();
        Ok(())
    }
    #[cfg(target_os = "windows")]
    {
        crate::sysproxy::open_windows_settings_uri("ms-settings:startupapps", "startup apps")
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        Ok(())
    }
}
