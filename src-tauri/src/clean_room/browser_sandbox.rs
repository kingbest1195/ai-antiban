//! Hardened Chromium sandbox launcher and stale-port process lifecycle manager.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;

use super::CleanProfileId;
use super::LaunchCleanBrowserResult;
use super::cdp_tz::{
    CdpNavigateFallback, CdpTzSyncHandle, DEVTOOLS_ACTIVE_PORT_FILE,
    spawn_cdp_tz_sync_with_fallback,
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningSandboxProcess {
    pub pid: u32,
    pub alias_port: u16,
    pub browser_engine: String,
}

/// Tracks active Clean Room browser processes per `profile_id` so stale-port launches
/// cleanly terminate the old instance before restarting on the new alias port.
#[derive(Debug, Default)]
pub struct SandboxProcessRegistry {
    running: Mutex<HashMap<String, RunningSandboxProcess>>,
    cdp_handles: Mutex<HashMap<String, CdpTzSyncHandle>>,
}

impl SandboxProcessRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, profile_id: &str) -> Option<RunningSandboxProcess> {
        self.running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(profile_id)
            .cloned()
    }

    pub fn record(&self, profile_id: &str, info: RunningSandboxProcess) {
        self.record_with_cdp(profile_id, info, None);
    }

    pub fn record_with_cdp(
        &self,
        profile_id: &str,
        info: RunningSandboxProcess,
        cdp_handle: Option<CdpTzSyncHandle>,
    ) {
        self.running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(profile_id.to_string(), info);
        let mut handles = self.cdp_handles.lock().unwrap_or_else(|e| e.into_inner());
        let prev = match cdp_handle {
            Some(h) => handles.insert(profile_id.to_string(), h),
            None => handles.remove(profile_id),
        };
        if let Some(old) = prev {
            old.cancel();
        }
    }

    pub fn attach_cdp_handle(&self, profile_id: &str, handle: CdpTzSyncHandle) {
        let prev = self
            .cdp_handles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(profile_id.to_string(), handle);
        if let Some(old) = prev {
            old.cancel();
        }
    }

    pub fn has_cdp_handle(&self, profile_id: &str) -> bool {
        self.cdp_handles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(profile_id)
    }

    pub fn remove(&self, profile_id: &str) -> Option<RunningSandboxProcess> {
        let removed = self
            .running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(profile_id);
        if let Some(h) = self
            .cdp_handles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(profile_id)
        {
            h.cancel();
        }
        removed
    }

    /// Returns `Some(old_process)` if `profile_id` is currently tracked on a different `alias_port`.
    pub fn take_if_stale_port(
        &self,
        profile_id: &str,
        new_alias_port: u16,
    ) -> Option<RunningSandboxProcess> {
        let mut guard = self.running.lock().unwrap_or_else(|e| e.into_inner());
        let is_stale = guard
            .get(profile_id)
            .is_some_and(|p| p.alias_port != new_alias_port);
        if is_stale {
            let old = guard.remove(profile_id);
            drop(guard);
            if let Some(h) = self
                .cdp_handles
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(profile_id)
            {
                h.cancel();
            }
            old
        } else {
            None
        }
    }

    pub fn drain_all(&self) -> Vec<(String, RunningSandboxProcess)> {
        let drained = self
            .running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
            .collect();
        let handles: Vec<_> = self
            .cdp_handles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
            .collect();
        for (_, h) in handles {
            h.cancel();
        }
        drained
    }

    /// Returns `true` when `profile_id` has a tracked process whose PID is alive (evicts stale entries).
    pub fn is_profile_running_with(
        &self,
        profile_id: &str,
        is_alive: impl Fn(u32) -> bool,
    ) -> bool {
        let mut guard = self.running.lock().unwrap_or_else(|e| e.into_inner());
        let Some(pid) = guard.get(profile_id).map(|p| p.pid) else {
            return false;
        };
        if is_alive(pid) {
            return true;
        }
        guard.remove(profile_id);
        drop(guard);
        let cdp = self
            .cdp_handles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(profile_id);
        if let Some(h) = cdp {
            h.cancel();
        }
        false
    }
}

pub fn clean_profile_dir(app_data_dir: &Path, profile_id: &CleanProfileId) -> PathBuf {
    app_data_dir
        .join("clean-profiles")
        .join(profile_id.as_str())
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

/// Returns `true` when Windows CDP timezone sync should be enabled (only when Windows OS TZ
/// does not already match the exit timezone and a valid target IANA TZ is available).
pub fn should_enable_cdp_tz(
    is_windows: bool,
    tz_for_spawn: Option<&str>,
    os_tz_matches_exit: bool,
) -> bool {
    is_windows && !os_tz_matches_exit && tz_for_spawn.is_some()
}

/// Builds hardened Chromium launch flags, optionally enabling `--remote-debugging-port=0`
/// and starting on `about:blank` for loopback CDP timezone synchronization on Windows.
pub fn build_hardened_chromium_args_with_cdp(
    profile_dir: &Path,
    alias_port: u16,
    target_url: Option<&str>,
    browser_engine: &str,
    enable_cdp_tz: bool,
) -> Vec<String> {
    let disabled_features = if browser_engine.eq_ignore_ascii_case("edge") {
        "--disable-features=DnsOverHttps,AsyncDns,msEdgeFRE".to_string()
    } else {
        "--disable-features=DnsOverHttps,AsyncDns".to_string()
    };

    let mut args = vec![
        format!("--user-data-dir={}", profile_dir.display()),
        format!("--proxy-server=http://127.0.0.1:{alias_port}"),
        "--proxy-bypass-list=127.0.0.1;[::1]".to_string(),
        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1".to_string(),
        "--disable-quic".to_string(),
        disabled_features,
        "--disable-background-networking".to_string(),
        "--disable-component-update".to_string(),
        "--simulate-outdated-no-au=Tue, 31 Dec 2099 23:59:59 GMT".to_string(),
        "--no-service-autorun".to_string(),
        "--no-pings".to_string(),
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp".to_string(),
        "--no-first-run".to_string(),
        "--no-default-browser-check".to_string(),
        "--disable-sync".to_string(),
    ];

    #[cfg(target_os = "macos")]
    args.push("--use-mock-keychain".to_string());
    #[cfg(target_os = "linux")]
    args.push("--password-store=basic".to_string());

    if enable_cdp_tz {
        args.push("--remote-debugging-port=0".to_string());
    }

    if let Some(url) = target_url.map(str::trim).filter(|u| !u.is_empty())
        && (url.starts_with("https://") || url.starts_with("http://"))
    {
        args.push(if enable_cdp_tz {
            "about:blank".to_string()
        } else {
            url.to_string()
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
    let profile_dir = clean_profile_dir(app_data_dir, profile_id);
    // 1. FIRST: find & terminate ALL live sandbox browser processes for this profile_dir
    //    (registry + .zastava-sandbox.json + live OS cmdline scan) and wait up to 1500ms.
    terminate_sandbox_for_profile(registry, &profile_dir, profile_id.as_str());
    // 2. SECOND: remove stale Singleton* and DevToolsActivePort artifacts.
    cleanup_stale_singleton_files(&profile_dir);
    let _ = std::fs::remove_file(profile_dir.join(DEVTOOLS_ACTIVE_PORT_FILE));
    // 3. THIRD: write fail-closed Preferences + Local State before launch.
    write_fail_closed_preferences_with_country(&profile_dir, alias_port, exit_country)?;
    write_local_state(&profile_dir)?;

    // 4. FOURTH (Windows): remove any stale v3.3.1 HKCU ProxyMode/ProxyPacUrl leftovers so
    //    `--proxy-server=http://127.0.0.1:<alias_port>` is never overridden by Chromium policy.
    #[cfg(target_os = "windows")]
    if crate::sysproxy::os_effects_enabled() {
        let _ = crate::sysproxy::browser_policies::cleanup_stale_windows_proxy_policies(
            &crate::sysproxy::browser_policies::RealPolicyStore,
        );
    }

    let enable_cdp_tz = should_enable_cdp_tz(
        cfg!(target_os = "windows"),
        tz_for_spawn,
        os_tz_matches_exit,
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
        let mut cmd = build_browser_command(executable_path, &args, tz_for_spawn);
        let child = cmd.spawn().map_err(|e| {
            format!("Не удалось запустить браузер {browser_engine} ({executable_path}): {e}")
        })?;
        let child_pid = child.id();
        let cdp_handle = if enable_cdp_tz {
            tz_for_spawn.and_then(|tz| {
                let fb_dir = profile_dir.clone();
                let fb_exe = executable_path.to_string();
                let fb_tz = Some(tz.to_string());
                let fallback: CdpNavigateFallback = Box::new(move |url| {
                    if crate::sysproxy::os_effects_enabled()
                        && !find_sandbox_pids_for_profile(&fb_dir).is_empty()
                    {
                        let fb_args = [format!("--user-data-dir={}", fb_dir.display()), url];
                        let _ = build_browser_command(&fb_exe, &fb_args, fb_tz.as_deref()).spawn();
                    }
                });
                spawn_cdp_tz_sync_with_fallback(
                    profile_dir.clone(),
                    tz.to_string(),
                    clean_url.clone(),
                    Some(fallback),
                )
            })
        } else {
            None
        };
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
