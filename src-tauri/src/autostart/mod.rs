//! OS-level autostart management (`SMAppService` / `LaunchAgent` on macOS + Registry Run on Windows).
//!
//! All real OS mutations respect [`crate::sysproxy::os_effects_enabled`] (`ZASTAVA_OS_DRY_RUN=1`),
//! so unit and integration tests never touch the user's real Login Items, LaunchAgents, or Registry.

pub mod macos;
pub mod macos_sm;
pub mod windows;

#[cfg(test)]
mod tests;

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

pub use macos::{
    APPLICATIONS_APP_EXE, LAUNCH_AGENT_LABEL, LAUNCH_AGENT_PLIST_NAME, build_launch_agent_plist,
    is_launch_agent_installed_in, launch_agent_plist_path_in, set_launch_agent_in,
};
pub use windows::{WINDOWS_RUN_REG_KEY, WINDOWS_RUN_VALUE_NAME, windows_run_value};

pub const MINIMIZED_ARG: &str = "--minimized";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AutostartStatus {
    pub supported: bool,
    pub enabled: bool,
    pub active_in_os: bool,
    pub platform: String,
    pub detail: String,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub requires_approval: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchMode {
    Interactive,
    MinimizedCliArg,
    MinimizedLoginItem,
}

impl LaunchMode {
    pub fn is_minimized(self) -> bool {
        !matches!(self, Self::Interactive)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Interactive => "interactive",
            Self::MinimizedCliArg => "minimized(--minimized)",
            Self::MinimizedLoginItem => "minimized(login-item:lgit)",
        }
    }
}

/// Detects whether this launch should start minimized in the tray.
/// Interactive launches from Finder/Dock/Start Menu always return [`LaunchMode::Interactive`].
pub fn detect_launch_mode_with(args: &[String], is_login_item_ae: bool) -> LaunchMode {
    if args.iter().any(|a| a == MINIMIZED_ARG) {
        LaunchMode::MinimizedCliArg
    } else if is_login_item_ae {
        LaunchMode::MinimizedLoginItem
    } else {
        LaunchMode::Interactive
    }
}

pub fn detect_launch_mode() -> LaunchMode {
    let args: Vec<String> = std::env::args().collect();
    let is_lgit = cfg!(target_os = "macos") && macos_sm::launched_as_macos_login_item();
    detect_launch_mode_with(&args, is_lgit)
}

pub fn current_platform_name() -> &'static str {
    if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else {
        "linux"
    }
}

pub fn is_supported_platform() -> bool {
    cfg!(any(target_os = "macos", target_os = "windows"))
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn user_home_dir() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from)
    }
    #[cfg(not(target_os = "windows"))]
    {
        std::env::var_os("HOME").map(PathBuf::from)
    }
}

/// Checks OS autostart presence honestly without mutating anything.
pub fn query_os_autostart_active() -> bool {
    if !crate::sysproxy::os_effects_enabled() {
        return false;
    }
    #[cfg(target_os = "macos")]
    {
        macos::probe_macos_autostart(user_home_dir().as_deref()).active_in_os
    }
    #[cfg(target_os = "windows")]
    {
        windows::is_windows_run_installed()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        false
    }
}

/// Applies or removes OS autostart. Respects `os_effects_enabled()` (dry-run skips OS writes).
pub fn apply_os_autostart(enabled: bool) -> Result<bool, String> {
    if !crate::sysproxy::os_effects_enabled() {
        return Ok(enabled && is_supported_platform());
    }
    let exe_path = std::env::current_exe()
        .map_err(|e| format!("Не удалось определить путь к исполняемому файлу: {e}"))?;

    #[cfg(target_os = "macos")]
    {
        let home = user_home_dir()
            .ok_or_else(|| "Не удалось определить домашнюю папку пользователя".to_string())?;
        macos::apply_macos_autostart(&home, &exe_path, enabled)
    }
    #[cfg(target_os = "windows")]
    {
        windows::set_windows_run_entry(&exe_path, enabled)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = (exe_path, enabled);
        Err("Автозапуск поддерживается только на macOS и Windows".to_string())
    }
}

pub fn build_status(saved_enabled: bool, active_in_os: bool) -> AutostartStatus {
    let supported = is_supported_platform();
    let platform = current_platform_name().to_string();
    let os_effects = crate::sysproxy::os_effects_enabled();

    if !supported {
        return AutostartStatus {
            supported,
            enabled: saved_enabled,
            active_in_os: false,
            platform,
            detail: "Автозапуск через настройки поддерживается на macOS и Windows.".to_string(),
            target: None,
            requires_approval: false,
        };
    }

    if cfg!(target_os = "macos") {
        if os_effects {
            let probe = macos::probe_macos_autostart(user_home_dir().as_deref());
            return AutostartStatus {
                supported,
                enabled: saved_enabled,
                active_in_os: probe.active_in_os || active_in_os,
                platform,
                detail: probe.detail,
                target: probe.target,
                requires_approval: probe.requires_approval,
            };
        }
        let active = saved_enabled;
        return AutostartStatus {
            supported,
            enabled: saved_enabled,
            active_in_os: active,
            platform,
            detail: String::new(),
            target: None,
            requires_approval: false,
        };
    }

    let active = if os_effects {
        active_in_os
    } else {
        saved_enabled
    };
    AutostartStatus {
        supported,
        enabled: saved_enabled,
        active_in_os: active,
        platform,
        detail: String::new(),
        target: None,
        requires_approval: false,
    }
}

pub fn get_status(saved_enabled: bool) -> AutostartStatus {
    let active_in_os = query_os_autostart_active();
    build_status(saved_enabled, active_in_os)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutostartReconcileOutcome {
    SkippedDryRun,
    NotEnabledInState,
    Healthy(String),
    Repaired(String),
    NeedsApproval,
    SkippedUntrustedLocation(String),
    Failed(String),
}

/// Verifies `saved_enabled` against actual OS registration and repairs stale/missing entries
/// (for instance after an app update or moving `Zastava.app` into `/Applications`).
pub fn reconcile_on_startup(saved_enabled: bool) -> AutostartReconcileOutcome {
    if !crate::sysproxy::os_effects_enabled() {
        return AutostartReconcileOutcome::SkippedDryRun;
    }
    if !saved_enabled {
        return AutostartReconcileOutcome::NotEnabledInState;
    }
    if !is_supported_platform() {
        return AutostartReconcileOutcome::NotEnabledInState;
    }

    #[cfg(target_os = "macos")]
    {
        let Ok(exe_path) = std::env::current_exe() else {
            return AutostartReconcileOutcome::Failed("current_exe unavailable".to_string());
        };
        let bundle = macos_sm::current_bundle_path()
            .or_else(|| macos_sm::enclosing_app_bundle_from_exe(&exe_path));
        let apps_exists = std::path::Path::new(APPLICATIONS_APP_EXE).exists();
        if let Err(msg) =
            macos::validate_install_location(&exe_path, bundle.as_deref(), apps_exists)
        {
            return AutostartReconcileOutcome::SkippedUntrustedLocation(msg);
        }
        if let Some(home) = user_home_dir() {
            let _ = macos::cleanup_legacy_macos_launch_agent_once(&home);
        }
        let probe = macos::probe_macos_autostart(user_home_dir().as_deref());
        if probe.requires_approval {
            return AutostartReconcileOutcome::NeedsApproval;
        }
        if probe.active_in_os {
            // Upgrade legacy LaunchAgent to SMAppService seamlessly when available on macOS 13+.
            if probe.mechanism == macos::MacOsMechanism::LaunchAgent
                && bundle.is_some()
                && macos_sm::sm_status().is_available()
                && macos_sm::sm_register().is_ok_and(|s| s.is_enabled())
                && let Some(home) = user_home_dir()
            {
                let _ = set_launch_agent_in(&home, &exe_path, false);
                return AutostartReconcileOutcome::Repaired(
                    "migrated LaunchAgent -> SMAppService.mainApp".to_string(),
                );
            }
            return AutostartReconcileOutcome::Healthy(probe.technical_detail);
        }
        match apply_os_autostart(true) {
            Ok(true) => AutostartReconcileOutcome::Repaired("re-registered macOS autostart".into()),
            Ok(false) => AutostartReconcileOutcome::Failed("autostart remained inactive".into()),
            Err(e) => AutostartReconcileOutcome::Failed(e),
        }
    }

    #[cfg(target_os = "windows")]
    {
        let Ok(exe_path) = std::env::current_exe() else {
            return AutostartReconcileOutcome::Failed("current_exe unavailable".to_string());
        };
        let cur = windows::read_windows_run_value();
        if !windows::windows_run_needs_repair(cur.as_deref(), &exe_path) {
            return AutostartReconcileOutcome::Healthy(cur.unwrap_or_default());
        }
        match windows::set_windows_run_entry(&exe_path, true) {
            Ok(true) => {
                AutostartReconcileOutcome::Repaired("repaired Windows HKCU Run entry".into())
            }
            Ok(false) => AutostartReconcileOutcome::Failed("Windows Run entry inactive".into()),
            Err(e) => AutostartReconcileOutcome::Failed(e),
        }
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        AutostartReconcileOutcome::NotEnabledInState
    }
}
