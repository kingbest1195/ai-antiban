//! Hardened Chromium sandbox launcher and stale-port process lifecycle manager.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use super::CleanProfileId;
use super::LaunchCleanBrowserResult;
use super::cdp_tz::{
    CdpNavigateFallback, DEVTOOLS_ACTIVE_PORT_FILE, spawn_cdp_tz_sync_with_fallback,
};
pub use super::sandbox_prefs::{
    SANDBOX_META_FILENAME, SandboxMeta, accept_languages_for_country,
    cleanup_stale_singleton_files, ensure_private_dir, read_sandbox_meta,
    write_fail_closed_preferences, write_fail_closed_preferences_with_country,
    write_first_run_sentinel, write_local_state, write_sandbox_meta,
};
pub use super::sandbox_proc::{
    find_sandbox_pids_for_profile, is_sandbox_browser_cmdline, parse_ps_pids_for_profile,
    terminate_all_sandboxes, terminate_all_sandboxes_on_exit, terminate_sandbox_for_profile,
    terminate_sandbox_pid,
};
pub use super::sandbox_registry::{RunningSandboxProcess, SandboxProcessRegistry};

pub fn clean_profile_dir(app_data_dir: &Path, profile_id: &CleanProfileId) -> PathBuf {
    app_data_dir
        .join("clean-profiles")
        .join(profile_id.as_str())
}

fn percent_encode_query(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.as_bytes() {
        let keep =
            matches!(byte, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~');
        if keep {
            out.push(*byte as char);
        } else {
            out.push_str(&format!("%{:02X}", byte));
        }
    }
    out
}

/// Validates an optional `https://` target URL and builds the local preflight verification URL.
pub fn build_preflight_url(alias_port: u16, profile_id: &str, target_url: Option<&str>) -> String {
    let mut url = format!(
        "http://127.0.0.1:{alias_port}/zastava-preflight?profile={}",
        percent_encode_query(profile_id)
    );
    if let Some(raw) = target_url.map(str::trim).filter(|u| {
        u.starts_with("https://")
            && !u.chars().any(|c| c.is_control() || c.is_whitespace())
            && u.len() > 8
    }) {
        url.push_str("&target=");
        url.push_str(&percent_encode_query(raw));
    }
    url
}

/// Builds the mandatory hardened Chromium launch flags without overriding browser UI language.
/// Explicitly omits `--disable-features=WebRtcHideLocalIpsWithMdns` so mDNS local-IP hiding
/// remains enabled.
pub fn build_hardened_chromium_args(
    profile_dir: &Path,
    alias_port: u16,
    target_url: Option<&str>,
) -> Vec<String> {
    build_hardened_chromium_args_for_engine(profile_dir, alias_port, target_url, "chrome")
}

/// Builds hardened Chromium launch flags tailored to `browser_engine` (suppressing Edge FRE
/// and AsyncDns without clobbering `DnsOverHttps`).
pub fn build_hardened_chromium_args_for_engine(
    profile_dir: &Path,
    alias_port: u16,
    target_url: Option<&str>,
    browser_engine: &str,
) -> Vec<String> {
    build_hardened_chromium_args_with_cdp(
        profile_dir,
        alias_port,
        target_url,
        browser_engine,
        false,
    )
}

/// Returns `true` when Windows CDP timezone sync conditions match (`is_windows && !os_tz_matches_exit && tz_for_spawn.is_some()`).
pub fn should_enable_cdp_tz(
    is_windows: bool,
    tz_for_spawn: Option<&str>,
    os_tz_matches_exit: bool,
) -> bool {
    is_windows && !os_tz_matches_exit && tz_for_spawn.is_some()
}

/// Returns `true` only when explicit opt-in `use_cdp_tz_fallback` is enabled on Windows.
pub fn should_enable_cdp_tz_with_opt_in(
    is_windows: bool,
    tz_for_spawn: Option<&str>,
    os_tz_matches_exit: bool,
    use_cdp_tz_fallback: bool,
) -> bool {
    use_cdp_tz_fallback && should_enable_cdp_tz(is_windows, tz_for_spawn, os_tz_matches_exit)
}

/// Builds hardened Chromium launch flags for the host OS (`cfg!(target_os = "windows")`).
pub fn build_hardened_chromium_args_with_cdp(
    profile_dir: &Path,
    alias_port: u16,
    target_url: Option<&str>,
    browser_engine: &str,
    enable_cdp_tz: bool,
) -> Vec<String> {
    build_hardened_chromium_args_for_os(
        profile_dir,
        alias_port,
        target_url,
        browser_engine,
        enable_cdp_tz,
        cfg!(target_os = "windows"),
    )
}

/// Builds hardened Chromium launch flags for explicit `is_windows` target:
/// on Windows, `--simulate-outdated-no-au` is omitted and `--remote-debugging-port=0` is
/// only added when opt-in `enable_cdp_tz` is `true`.
pub fn build_hardened_chromium_args_for_os(
    profile_dir: &Path,
    alias_port: u16,
    target_url: Option<&str>,
    browser_engine: &str,
    enable_cdp_tz: bool,
    is_windows: bool,
) -> Vec<String> {
    let disabled_features = if browser_engine.eq_ignore_ascii_case("edge") {
        "--disable-features=DnsOverHttps,AsyncDns,msEdgeFRE"
    } else {
        "--disable-features=DnsOverHttps,AsyncDns"
    };
    let mut args = vec![
        format!("--user-data-dir={}", profile_dir.display()),
        format!("--proxy-server=http://127.0.0.1:{alias_port}"),
        "--proxy-bypass-list=127.0.0.1;[::1]".into(),
        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1".into(),
        "--disable-quic".into(),
        disabled_features.into(),
        "--disable-background-networking".into(),
        "--disable-component-update".into(),
    ];
    if !is_windows {
        args.push("--simulate-outdated-no-au=Tue, 31 Dec 2099 23:59:59 GMT".into());
    }
    args.extend([
        "--no-service-autorun".into(),
        "--no-pings".into(),
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp".into(),
        "--no-first-run".into(),
        "--no-default-browser-check".into(),
        "--disable-sync".into(),
    ]);
    #[cfg(target_os = "macos")]
    args.push("--use-mock-keychain".into());
    #[cfg(target_os = "linux")]
    args.push("--password-store=basic".into());
    if enable_cdp_tz {
        args.push("--remote-debugging-port=0".into());
    }
    if let Some(url) = target_url.map(str::trim).filter(|u| !u.is_empty())
        && (url.starts_with("https://") || url.starts_with("http://"))
    {
        args.push(if enable_cdp_tz {
            "about:blank".into()
        } else {
            url.into()
        });
    }
    args
}

/// Prepares the sandbox directory + fail-closed `Preferences`, terminates any stale
/// sandbox browser processes first, and spawns the isolated Chromium process when
/// `os_effects_enabled()` is `true`.
#[allow(clippy::too_many_arguments)]
pub fn launch_hardened_sandbox(
    registry: &SandboxProcessRegistry,
    app_data_dir: &Path,
    profile_id: &CleanProfileId,
    browser_engine: &str,
    executable_path: &str,
    alias_port: u16,
    target_url: Option<&str>,
    tz_for_spawn: Option<&str>,
) -> Result<LaunchCleanBrowserResult, String> {
    launch_hardened_sandbox_with_country(
        registry,
        app_data_dir,
        profile_id,
        browser_engine,
        executable_path,
        alias_port,
        target_url,
        tz_for_spawn,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn launch_hardened_sandbox_with_country(
    registry: &SandboxProcessRegistry,
    app_data_dir: &Path,
    profile_id: &CleanProfileId,
    browser_engine: &str,
    executable_path: &str,
    alias_port: u16,
    target_url: Option<&str>,
    tz_for_spawn: Option<&str>,
    exit_country: Option<&str>,
) -> Result<LaunchCleanBrowserResult, String> {
    launch_hardened_sandbox_with_options(
        registry,
        app_data_dir,
        profile_id,
        browser_engine,
        executable_path,
        alias_port,
        target_url,
        tz_for_spawn,
        exit_country,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn launch_hardened_sandbox_with_options(
    registry: &SandboxProcessRegistry,
    app_data_dir: &Path,
    profile_id: &CleanProfileId,
    browser_engine: &str,
    executable_path: &str,
    alias_port: u16,
    target_url: Option<&str>,
    tz_for_spawn: Option<&str>,
    exit_country: Option<&str>,
    os_tz_matches_exit: bool,
) -> Result<LaunchCleanBrowserResult, String> {
    launch_hardened_sandbox_with_config(
        registry,
        app_data_dir,
        profile_id,
        browser_engine,
        executable_path,
        alias_port,
        target_url,
        tz_for_spawn,
        exit_country,
        os_tz_matches_exit,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn launch_hardened_sandbox_with_config(
    registry: &SandboxProcessRegistry,
    app_data_dir: &Path,
    profile_id: &CleanProfileId,
    browser_engine: &str,
    executable_path: &str,
    alias_port: u16,
    target_url: Option<&str>,
    tz_for_spawn: Option<&str>,
    exit_country: Option<&str>,
    os_tz_matches_exit: bool,
    use_cdp_tz_fallback: bool,
) -> Result<LaunchCleanBrowserResult, String> {
    super::win_tz_sandbox::set_app_data_dir(app_data_dir.to_path_buf());
    let profile_dir = clean_profile_dir(app_data_dir, profile_id);
    terminate_sandbox_for_profile(registry, &profile_dir, profile_id.as_str());
    cleanup_stale_singleton_files(&profile_dir);
    let _ = std::fs::remove_file(profile_dir.join(DEVTOOLS_ACTIVE_PORT_FILE));
    write_fail_closed_preferences_with_country(&profile_dir, alias_port, exit_country)?;
    write_local_state(&profile_dir)?;

    #[cfg(target_os = "windows")]
    if crate::sysproxy::os_effects_enabled() {
        let _ = crate::sysproxy::browser_policies::cleanup_stale_windows_proxy_policies(
            &crate::sysproxy::browser_policies::RealPolicyStore,
        );
    }

    let enable_cdp_tz = should_enable_cdp_tz_with_opt_in(
        cfg!(target_os = "windows"),
        tz_for_spawn,
        os_tz_matches_exit,
        use_cdp_tz_fallback,
    );
    let args = build_hardened_chromium_args_with_cdp(
        &profile_dir,
        alias_port,
        target_url,
        browser_engine,
        enable_cdp_tz,
    );
    let clean_url = target_url
        .map(str::trim)
        .filter(|u| u.starts_with("https://") || u.starts_with("http://"))
        .map(str::to_string);

    let pid = if crate::sysproxy::os_effects_enabled() {
        let use_native_win_tz =
            cfg!(target_os = "windows") && !enable_cdp_tz && !os_tz_matches_exit;
        let applied_native_tz = if use_native_win_tz && let Some(tz) = tz_for_spawn {
            super::win_tz_sandbox::apply_sandbox_windows_tz(app_data_dir, profile_id.as_str(), tz)?
        } else {
            false
        };
        let mut cmd = build_browser_command(executable_path, &args, tz_for_spawn);
        let child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                if applied_native_tz {
                    let _ = super::win_tz_sandbox::release_sandbox_windows_tz(
                        app_data_dir,
                        profile_id.as_str(),
                    );
                }
                return Err(format!(
                    "Не удалось запустить браузер {browser_engine} ({executable_path}): {e}"
                ));
            }
        };
        let child_pid = child.id();
        if applied_native_tz {
            super::win_tz_sandbox::register_sandbox_pid_for_tz_guard(
                app_data_dir,
                profile_id.as_str(),
                child_pid,
            );
            super::win_tz_sandbox::spawn_sandbox_tz_exit_watcher(
                app_data_dir.to_path_buf(),
                profile_id.as_str().to_string(),
                child_pid,
            );
        }
        let cdp_handle = enable_cdp_tz
            .then(|| {
                tz_for_spawn.and_then(|tz| {
                    let (fb_dir, fb_exe, fb_tz) = (
                        profile_dir.clone(),
                        executable_path.to_string(),
                        Some(tz.to_string()),
                    );
                    let fallback: CdpNavigateFallback = Box::new(move |url| {
                        if crate::sysproxy::os_effects_enabled()
                            && !find_sandbox_pids_for_profile(&fb_dir).is_empty()
                        {
                            let fb_args = [format!("--user-data-dir={}", fb_dir.display()), url];
                            let _ =
                                build_browser_command(&fb_exe, &fb_args, fb_tz.as_deref()).spawn();
                        }
                    });
                    spawn_cdp_tz_sync_with_fallback(
                        profile_dir.clone(),
                        tz.to_string(),
                        clean_url.clone(),
                        Some(fallback),
                    )
                })
            })
            .flatten();
        registry.record_with_cdp(
            profile_id.as_str(),
            RunningSandboxProcess {
                pid: child_pid,
                alias_port,
                browser_engine: browser_engine.to_string(),
            },
            cdp_handle,
        );
        let _ = write_sandbox_meta(
            &profile_dir,
            SandboxMeta {
                pid: child_pid,
                alias_port,
            },
        );
        Some(child_pid)
    } else {
        let _ = write_sandbox_meta(&profile_dir, SandboxMeta { pid: 0, alias_port });
        None
    };

    Ok(LaunchCleanBrowserResult {
        profile_id: profile_id.as_str().to_string(),
        browser_engine: browser_engine.to_string(),
        pid,
        alias_port,
        target_url: clean_url,
        tz_applied: tz_for_spawn.map(str::to_string),
        profile_dir: profile_dir.to_string_lossy().into_owned(),
    })
}

pub(crate) fn build_browser_command(
    executable_path: &str,
    args: &[String],
    tz_for_spawn: Option<&str>,
) -> Command {
    // GUI browsers are launched directly without CREATE_NO_WINDOW (`silent_command`)
    // so Windows Defender does not treat windowless Chromium spawning as suspicious.
    let mut cmd = Command::new(executable_path);

    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    if let Some(tz) = tz_for_spawn {
        cmd.env("TZ", tz);
    }
    cmd
}

#[cfg(any(test, feature = "test-support"))]
pub mod test_policy_bridge {
    pub use crate::sysproxy::browser_policies::{
        FakePolicyStore, KEY_DOH_MODE, KEY_PROXY_MODE, KEY_PROXY_PAC_URL, KEY_QUIC_ALLOWED,
        PolicyApplyReport, PolicyValue, WINDOWS_CHROMIUM_DOMAIN_NAMES,
        cleanup_stale_windows_proxy_policies, policy_specs_for_macos, policy_specs_for_windows,
    };

    struct EmptyProbe;
    impl crate::sysproxy::SystemProbe for EmptyProbe {
        fn run(&self, _: &str, _: &[&str]) -> Option<String> {
            Some(String::new())
        }
    }

    pub fn apply_windows_policies(
        j: &mut crate::sysproxy::journal::Journal,
        p: &dyn crate::sysproxy::platform::Platform,
        pac_url: Option<&str>,
    ) -> PolicyApplyReport {
        crate::sysproxy::browser_policies::apply_browser_policies_with_pac_in(
            j,
            p,
            pac_url,
            None,
            crate::sysproxy::Os::Windows,
            &EmptyProbe,
        )
    }
}
