//! System proxy and CLI/IDE protection.
//!
//! Layout: `platform` (the only code that talks to `networksetup` / `launchctl` / `reg` / `scutil`),
//! `journal` + `fs` (ownership journal: what Zastava changed and what was there before),
//! `macos` / `windows` (PAC, chained proxy and WinINet through the journal), `shell_rc`
//! (zsh/bash/PowerShell blocks), `ide` (editor settings.json), `ai_cli` (Claude Code / Gemini CLI
//! settings), `jsonc` (point editor for JSONC), `cli_protection` (enable/disable/status
//! orchestration), `cleanup` (exit guard, signals, restore of the journal, one-time legacy
//! migration).
//! Zastava restores only what it changed itself: every system setting and every key / block in a
//! user file goes through the journal. Files are reached through [`FileCtx`] (file system, home,
//! editor roots), runtime flags live in [`SysState`]; the no-argument public functions use the
//! process-wide instances of both.

mod ai_cli;
pub(crate) mod browser_policies;
mod cleanup;
mod cli_protection;
mod exit_notice;
pub mod fs;
mod ide;
pub mod journal;
pub(crate) mod jsonc;
mod macos;
pub mod platform;
mod process_probe;
pub mod relaunch;
mod shell_rc;
mod windows;

pub(crate) use ai_cli::acquire_claude_settings_lock;
pub use browser_policies::PolicyApplyReport;
pub use cleanup::{
    SHUTDOWN_PROGRESS_EVENT, SHUTDOWN_PROGRESS_TOTAL, ShutdownCleanupGuard,
    ShutdownProgressPayload, cleaned_components, cleanup_all_persistent_settings,
    cleanup_on_shutdown_after_step1, cleanup_on_shutdown_once, force_clean_all_os_proxy_traces,
    is_shutdown_cleanup_completed, legacy_env_plan, legacy_env_plan_with_gateway,
    record_gateway_launched_app, register_clean_exit_guard, reset_shutdown_cleanup_guard,
    spawn_signal_cleanup_watcher, try_claim_async_shutdown,
};
pub use cli_protection::{
    CliApplied, apply_cli_settings, disable_cli_and_ide_runtime_settings, disable_cli_protection,
    enable_cli_and_ide_protection, enable_cli_and_ide_protection_with, is_cli_protection_enabled,
    sync_ai_tz_active,
};
pub use exit_notice::{
    AMNEZIA_EXIT_WARNING_TEXT, notify_amnezia_exit_warning_if_needed, should_warn_amnezia_exit_with,
};
pub(crate) use exit_notice::{is_os_pac_retained_by_vpn_dns, set_os_pac_retained_by_vpn_dns};
pub use ide::{candidate_ide_settings_paths, sanitize_jsonc};
pub use process_probe::{Os, RealProbe, SystemProbe};
pub use shell_rc::{
    build_powershell_guard_block_with_tz, build_shell_rc_guard_block,
    build_shell_rc_guard_block_with_tz, get_windows_powershell_profile_paths,
    remove_shell_rc_block, sanitize_timezone, upsert_powershell_profile_content_with_tz,
    upsert_shell_rc_content, upsert_shell_rc_content_with_tz,
};
pub(crate) use shell_rc::{find_marked_block, remove_marked_block, upsert_marked_block};

/// Broadcasts `WM_SETTINGCHANGE` (`"Environment"`) on Windows (no-op on other OSes or dry-run).
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) fn broadcast_user_env_change() {
    if !os_effects_enabled() {
        note_dry_run_blocked("SendMessageTimeoutW");
    } else {
        #[cfg(target_os = "windows")]
        platform::env_broadcast();
    }
}

mod admin_auth;
mod app_lock;
mod orchestrator;
mod parsing;
mod state;

pub use admin_auth::register_admin_auth_required_hook;
pub use orchestrator::{
    clear_third_party_vpn_conflict, enable_sysproxy, enable_sysproxy_privileged,
    is_browser_pac_policy_active, is_os_pac_deferred, is_sysproxy_active,
    is_wininet_heal_suspended, reapply_browser_policies, recover_ownership_on_start,
    refresh_if_services_changed, run_cleanup_cli, run_cleanup_cli_mode, set_data_dir,
    third_party_vpn_conflict,
};
pub use platform::is_configd_backoff_active;

/// Resets self-heal rewrite cooldowns on OS wake so post-sleep reconfiguration is never suppressed.
pub fn reset_heal_guards() {
    orchestrator::HEAL.reset();
    orchestrator::WIN_HEAL.reset();
}
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
pub use parsing::{
    get_chained_proxy, is_gateway_host_port, is_gateway_target, parse_gateway_port_from_pac_url,
    parse_networksetup_webproxy_output, parse_reg_dword, parse_reg_sz,
    parse_windows_proxy_override, parse_windows_proxy_server, set_chained_proxy,
    windows_proxy_override_bypasses_all,
};
#[cfg(any(test, feature = "test-support"))]
pub use state::force_os_dry_run;
pub use state::{
    APP_IDENTIFIER, OS_DRY_RUN_ENV, VpnConflictInfo, default_app_data_dir, dry_run_blocked_calls,
    dry_run_blocked_programs, os_effects_enabled,
};

#[cfg(target_os = "windows")]
pub(crate) use orchestrator::real_user_env;
pub(crate) use orchestrator::{
    EnableReport, Run, journal_base_dir, journal_failure_text, restore_pass, with_files,
    with_journal,
};
#[cfg(target_os = "windows")]
#[allow(unused_imports)]
pub(crate) use state::user_appdata_dir;
#[allow(unused_imports)]
pub(crate) use state::{
    FileCtx, KNOWN_NO_PROXY_VALUES, NO_PROXY_VALUE, NO_PROXY_VALUE_2_0, SysState, ZASTAVA_RC_END,
    ZASTAVA_RC_START, is_known_no_proxy_value, note_dry_run_blocked, state, user_home_dir,
};

use orchestrator::data_dir;
use serde::{Deserialize, Serialize};
#[cfg(target_os = "macos")]
use std::sync::atomic::{AtomicBool, Ordering};

/// Spawns a Command configured on Windows with `CREATE_NO_WINDOW` (0x08000000)
/// to completely prevent cmd.exe / PowerShell / Terminal console windows flashing.
/// In dry-run mode (see [`os_effects_enabled`]) the real program is never started: the command
/// becomes `true` (`cmd /c exit 0` on Windows) and the call is counted.
pub fn silent_command<S: AsRef<std::ffi::OsStr>>(program: S) -> std::process::Command {
    if !os_effects_enabled() {
        note_dry_run_blocked(&program.as_ref().to_string_lossy());
        #[cfg(all(target_os = "windows", any(test, feature = "test-support")))]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x08000000;
            let mut cmd = std::process::Command::new("cmd");
            cmd.args(["/c", "exit", "0"])
                .creation_flags(CREATE_NO_WINDOW);
            return cmd;
        }
        #[cfg(all(target_os = "windows", not(any(test, feature = "test-support"))))]
        return std::process::Command::new("zastava-dry-run-noop");
        #[cfg(not(target_os = "windows"))]
        return std::process::Command::new("true");
    }
    #[allow(unused_mut)]
    let mut cmd = std::process::Command::new(program);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SysproxyStatus {
    pub enabled: bool,
    pub pac_url: Option<String>,
    pub services_configured: Vec<String>,
    /// Connected (or unclassifiable) VPN services that were deliberately not changed.
    #[serde(default)]
    pub vpn_untouched: Vec<String>,
    /// `true` on macOS when system `networksetup` PAC was deferred due to temporary VPN DNS
    /// (browser PAC policies and CLI/IDE protection are active).
    #[serde(default)]
    pub os_pac_deferred: bool,
    /// Detected third-party VPN conflict (`scutil --proxy` overridden while VPN is active).
    #[serde(default)]
    pub third_party_vpn_conflict: Option<VpnConflictInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliProtectionReport {
    /// `false` when nothing was switched on (e.g. the ownership journal could not be opened).
    pub enabled: bool,
    pub proxy_url: String,
    pub configured_targets: Vec<String>,
    pub shell_command: String,
    /// Notes for the user, Russian, no values (e.g. an old block that could not be removed).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    /// Why `enabled` is `false`, Russian, no values.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Restores everything Zastava changed in the system (PAC, chained proxy, WinINet, user
/// environment) from the ownership journal and cleans the CLI/IDE files. Kept under its
/// historical name for existing callers; it is [`cleanup_all_persistent_settings`].
pub fn disable_all_sysproxy() {
    let _ = cleanup_all_persistent_settings();
}

/// Removes stale Zastava `127.0.0.1:<any>/proxy.pac` entries from non-running Chromium profile
/// `Preferences` files (used at startup when protection is OFF).
pub fn clear_stale_browser_pac_prefs() -> usize {
    if !os_effects_enabled() {
        note_dry_run_blocked("clear_stale_browser_pac_prefs");
        return 0;
    }
    let Some(ctx) = FileCtx::real() else {
        return 0;
    };
    browser_policies::clear_stale_browser_pac_prefs_in(
        &ctx,
        crate::sysproxy::Os::current(),
        &crate::sysproxy::RealProbe,
    )
}

/// Reconciles Chromium `Preferences` for browsers that have exited since protection was toggled:
/// when protection is ON, injects `"proxy"` into newly exited browsers; when protection is OFF,
/// restores any deferred journaled `BrowserPacPref` entries and clears stale Zastava PAC prefs.
pub fn reconcile_browser_pac_prefs(pac_url: Option<&str>) -> bool {
    if !os_effects_enabled() {
        note_dry_run_blocked("reconcile_browser_pac_prefs");
        return false;
    }
    let os = crate::sysproxy::Os::current();
    let probe = crate::sysproxy::RealProbe;
    let st = state();
    if st.sys_proxy_active() {
        let resolved_pac = pac_url
            .map(str::trim)
            .filter(|u| !u.is_empty())
            .map(str::to_string)
            .or_else(|| st.last_pac_url());
        let Some(url) = resolved_pac else {
            return false;
        };
        let Some(ctx) = FileCtx::real() else {
            return false;
        };
        if !browser_policies::any_non_running_browser_needs_pac_sync_in(&ctx, os, &probe, &url) {
            return false;
        }
        matches!(
            with_files("reconcile_browser_pac_prefs", |j, p, file_ctx| {
                browser_policies::reconcile_browser_pac_prefs_in(
                    j,
                    p,
                    Some(&url),
                    file_ctx,
                    os,
                    &probe,
                )
            }),
            Run::Done(true)
        )
    } else {
        let has_journal_entries = data_dir().is_some_and(|dir| {
            journal_base_dir(&dir)
                .join("ownership")
                .join("journal.json")
                .exists()
        });
        if has_journal_entries {
            matches!(
                with_files("reconcile_browser_pac_prefs_off", |j, p, file_ctx| {
                    browser_policies::reconcile_browser_pac_prefs_in(
                        j, p, None, file_ctx, os, &probe,
                    )
                }),
                Run::Done(true)
            )
        } else {
            clear_stale_browser_pac_prefs() > 0
        }
    }
}

/// Gracefully quits running Chromium browsers that still need PAC, patches all their profile
/// `Preferences` files via the journal, and relaunches them with `--proxy-pac-url=<pac_url>`.
pub fn relaunch_browsers_with_pac(
    pac_url: &str,
) -> Result<browser_policies::RelaunchSummary, String> {
    let os = crate::sysproxy::Os::current();
    let timing = relaunch::QuitTiming {
        timeout: browser_policies::BROWSER_QUIT_TIMEOUT,
        interval: browser_policies::BROWSER_QUIT_POLL_INTERVAL,
    };
    match with_files("relaunch_browsers_with_pac", |j, p, ctx| {
        browser_policies::relaunch_browsers_with_pac_with(
            j,
            p,
            pac_url,
            ctx,
            os,
            &crate::sysproxy::RealProbe,
            &relaunch::RealLauncher,
            timing,
        )
    }) {
        Run::Blocked => Ok(browser_policies::RelaunchSummary::default()),
        Run::Failed(e) => Err(journal_failure_text(&e)),
        Run::Done(summary) => Ok(summary),
    }
}

/// Shown when Quit could not put the PAC back because of a VPN with temporary DNS settings.
/// No addresses, no values; no quotes either (it goes into an AppleScript string).
pub const RESTORE_DEFERRED_TEXT: &str = "Застава закрыта, но адрес автонастройки прокси вернётся при следующем запуске: сейчас активен VPN с временными настройками DNS. Запустите Заставу или отключите VPN.";

/// Tells the user that the restore was deferred (macOS: a dialog that disappears by itself after
/// a minute, started detached so it outlives the quitting process; other systems have no such
/// state). Goes through [`silent_command`], so dry-run mode starts nothing.
pub fn notify_restore_deferred() {
    // Quit goes through the tray handler and then through the exit events: tell the user once.
    #[cfg(target_os = "macos")]
    {
        static TOLD: AtomicBool = AtomicBool::new(false);
        if !TOLD.swap(true, Ordering::SeqCst) {
            let script = format!(
                "display dialog \"{RESTORE_DEFERRED_TEXT}\" with title \"Застава\" buttons {{\"OK\"}} default button \"OK\" with icon caution giving up after 60"
            );
            let _ = silent_command("osascript").args(["-e", &script]).spawn();
        }
    }
}

pub struct SysProxy;

impl SysProxy {
    pub fn enable(pac_url: &str) -> Result<SysproxyStatus, String> {
        enable_sysproxy(pac_url)
    }

    pub fn disable() {
        let _ = cleanup_all_persistent_settings();
    }

    pub fn is_active() -> bool {
        is_sysproxy_active()
    }
}

/// Spawns the native OS date and time settings panel.
pub fn open_os_datetime_settings() -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        run_macos_open_settings(
            "x-apple.systempreferences:com.apple.preference.datetime",
            "date & time",
        )
    }
    #[cfg(target_os = "windows")]
    {
        open_windows_settings_uri("ms-settings:dateandtime", "date & time")
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        Ok(())
    }
}

/// Opens the network, extensions, or VPN page of the system settings.
pub fn open_os_network_settings_pane(pane: Option<&str>) -> Result<(), String> {
    let key = pane.map(str::trim).filter(|s| !s.is_empty());
    #[cfg(target_os = "macos")]
    {
        const NET: &str = "x-apple.systempreferences:com.apple.Network-Settings.extension";
        const EXT: &str = "x-apple.systempreferences:com.apple.LoginItems-Settings.extension";
        const VPN: &str =
            "x-apple.systempreferences:com.apple.NetworkExtensionSettingsUI.NESettingsUIExtension";
        match key {
            Some(p) if p.eq_ignore_ascii_case("extensions") => {
                run_macos_open_settings(EXT, "extensions")
            }
            Some(p) if p.eq_ignore_ascii_case("vpn") => run_macos_open_settings(VPN, "VPN")
                .or_else(|_| run_macos_open_settings(NET, "network")),
            _ => run_macos_open_settings(NET, "network"),
        }
    }
    #[cfg(target_os = "windows")]
    {
        let (uri, label) = match key {
            Some(p) if p.eq_ignore_ascii_case("vpn") => ("ms-settings:network-vpn", "VPN"),
            _ => ("ms-settings:network", "network"),
        };
        open_windows_settings_uri(uri, label)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = key;
        Ok(())
    }
}

/// Opens the default network page of the system settings (where DNS servers are set).
pub fn open_os_network_settings() -> Result<(), String> {
    open_os_network_settings_pane(None)
}

#[cfg(target_os = "macos")]
fn run_macos_open_settings(uri: &str, label: &str) -> Result<(), String> {
    let out = silent_command("open")
        .arg(uri)
        .output()
        .map_err(|e| format!("Failed to open macOS {label} settings: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    let detail = if stderr.is_empty() {
        format!("exit status {}", out.status)
    } else {
        stderr
    };
    Err(format!("Failed to open macOS {label} settings: {detail}"))
}

#[cfg(target_os = "windows")]
pub fn open_windows_settings_uri(uri: &str, label: &str) -> Result<(), String> {
    use core::ffi::c_void;

    if !os_effects_enabled() {
        note_dry_run_blocked(uri);
        return Ok(());
    }

    const SW_SHOWNORMAL: i32 = 1;

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn ShellExecuteW(
            hwnd: *mut c_void,
            lp_operation: *const u16,
            lp_file: *const u16,
            lp_parameters: *const u16,
            lp_directory: *const u16,
            n_show_cmd: i32,
        ) -> isize;
    }

    let op = crate::win_reg::encode_utf16_nul("open");
    let file = crate::win_reg::encode_utf16_nul(uri);
    // SAFETY: `op` and `file` are NUL-terminated UTF-16 buffers valid for the duration of the call.
    let rc = unsafe {
        ShellExecuteW(
            core::ptr::null_mut(),
            op.as_ptr(),
            file.as_ptr(),
            core::ptr::null(),
            core::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    if rc > 32 {
        Ok(())
    } else {
        Err(format!(
            "Failed to open Windows {label} settings (ShellExecuteW code {rc})"
        ))
    }
}

fn read_os_pac_deferred() -> bool {
    #[cfg(target_os = "macos")]
    {
        if !os_effects_enabled() || !is_sysproxy_active() {
            return false;
        }
        if platform::is_configd_backoff_active() {
            return state().os_pac_deferred();
        }
        use platform::{Platform, RealPlatform};
        !matches!(RealPlatform.temp_dns_overrides(), Ok(false))
    }
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

pub(crate) async fn read_runtime_protection_flags() -> crate::auditor::AuditProtectionFlags {
    tokio::task::spawn_blocking(|| crate::auditor::AuditProtectionFlags {
        sysproxy_active: is_sysproxy_active(),
        cli_or_sandbox_protection_active: is_cli_protection_enabled()
            || is_browser_pac_policy_active(),
        os_pac_deferred: read_os_pac_deferred(),
    })
    .await
    .unwrap_or_default()
}

#[cfg(test)]
#[path = "mod_tests.rs"]
mod tests;

#[cfg(test)]
#[allow(unused_imports)]
use orchestrator::take_app_lock;
#[cfg(test)]
#[allow(unused_imports)]
pub(crate) use orchestrator::{cleanup_cli_gate, hold_app_lock, local_journal_base};
#[cfg(test)]
#[allow(unused_imports)]
use orchestrator::{enable_with, recover_in, refresh_with};
#[cfg(test)]
#[allow(unused_imports)]
use std::path::PathBuf;
#[cfg(test)]
#[allow(unused_imports)]
use std::sync::Arc;
