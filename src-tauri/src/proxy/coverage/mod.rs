//! Application network coverage and incoming socket process auditing.
//!
//! A status is never guessed from an in-memory flag:
//! * `confirmed`  - the app made an AI request through the gateway within [`CONFIRM_TTL_MS`];
//! * `configured` - a fact read from the system says so (the PAC the OS hands out equals ours,
//!   `http.proxy` in the editor's `settings.json` points at the gateway port);
//! * `off`        - the fact was read and it says "not configured";
//! * `unknown`    - the app is there but there is nothing reliable to read (or reading failed);
//! * `not_installed`.
//!
//! Everything that touches the OS (`lsof` / `ss` / native Win32 APIs, `Platform`, files)
//! goes through a seam, so the tests feed canned output and fakes instead of starting processes.

mod catalog;
mod cli_scanners;
mod ide_scanners;
mod msix;
mod pac_verify;
mod process_lookup;
mod running_apps;
mod tracker;
mod types;

#[cfg(any(test, feature = "test-support"))]
pub use catalog::identify_by_user_agent;
pub use catalog::{
    KnownAppInfo, classify_process_name, classify_process_with_path, get_known_app_info,
    resolve_app_identity,
};
pub use cli_scanners::check_app_installed;
#[cfg(test)]
use cli_scanners::check_app_installed_in;
pub(crate) use ide_scanners::antigravity_app_path;
pub use ide_scanners::proxy_value_targets_gateway;
#[cfg(test)]
use ide_scanners::{AntigravityKind, antigravity_kind, jetbrains_fact, listing_has_antigravity};
#[cfg(target_os = "macos")]
pub(crate) use pac_verify::detect_macos_vpn_state;
pub(crate) use pac_verify::is_vpn_connected;
#[cfg(test)]
use process_lookup::lookup_process_with_pid_path;
pub use process_lookup::{
    lookup_process_name_by_port, lookup_process_name_by_port_sync, lookup_process_with,
    parse_lsof_owner, parse_netstat_pid, parse_ss_owner, parse_tasklist_name,
    resolve_windows_tcp_owner,
};
pub use running_apps::{ProcessScanner, RunningProcessSample, classify_running_process};
pub use tracker::CoverageTracker;
#[cfg(test)]
use tracker::Step;
pub(crate) use types::CoverageEnv;
pub use types::{
    ANTIGRAVITY_BYPASS_DETAIL, AppCategory, AppCoverageItem, BROWSER_RESTART_HINT,
    CODEX_MSIX_BYPASS_DETAIL, CONFIRM_TTL_MS, CoverageSnapshot, CoverageStatus,
    JETBRAINS_XML_CONFIRMED, KNOWN_IDS, OWN_FULL_VPN_DETAIL, Os, PacSource, RealProbe, SystemProbe,
    TERMINAL_REOPEN_HINT, TrafficKind, WindowsVpnAdvisory, pac_url_for, steps,
};

#[cfg(test)]
use crate::sysproxy::FileCtx;
#[cfg(test)]
use std::net::SocketAddr;
#[cfg(test)]
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::{Arc, Mutex};
#[cfg(test)]
use types::{
    Clock, FACTS_TTL_MS, LOOKUP_CACHE_TTL_MS, LOOKUP_NEGATIVE_TTL_MS, LOOKUP_RATE_MAX,
    LOOKUP_RATE_WINDOW_MS, PROCESS_CHECK_TTL_MS,
};

use crate::state::CliMode;
use ide_scanners::is_antigravity_agent_id;
use pac_verify::compute_config_facts;
use types::{AppTrafficStats, FACTS_TTL_MS as PROD_FACTS_TTL_MS};

impl CoverageTracker {
    /// Builds the snapshot. `force` ignores the cache of configuration facts (re-reads the OS
    /// and the files right now).
    pub(crate) fn snapshot(&self, env: &CoverageEnv<'_>, force: bool) -> CoverageSnapshot {
        let now = self.now_ms();
        let gateway = self.gateway_addr();
        let cli_mode = self.cli_mode();
        let cli_enabled_at_ms = self.sync_cli_protection_enabled(env.cli_protection_enabled);
        let running_map = self.running_apps_snapshot(now);

        let stats_map = self.stats.lock().map(|l| l.clone()).unwrap_or_default();
        let browser_confirmed = stats_map.iter().any(|(id, t)| {
            (id == "browsers" || t.category == "browser")
                && t.ai_requests > 0
                && now.saturating_sub(t.last_seen_ms) < CONFIRM_TTL_MS
        });

        let facts = {
            let mut guard = self.facts.lock().unwrap_or_else(|e| e.into_inner());
            let fresh = match &*guard {
                Some((at, confirmed, f)) => {
                    !force
                        && *confirmed == browser_confirmed
                        && now.saturating_sub(*at) < PROD_FACTS_TTL_MS
                        && f.gateway == gateway
                        && f.own_full_vpn_active == env.own_full_vpn_active
                }
                None => false,
            };
            if !fresh {
                *guard = Some((
                    now,
                    browser_confirmed,
                    compute_config_facts(
                        env,
                        gateway,
                        cli_mode,
                        self.os,
                        &*self.probe,
                        browser_confirmed,
                    ),
                ));
            }
            guard
                .as_ref()
                .map(|(_, _, f)| f.clone())
                .unwrap_or_default()
        };

        let mut apps = Vec::new();

        // The agent of Antigravity 2.x talks to the gateway under its own process name. It is
        // counted for Antigravity unless Windsurf (same `language_server*` binary) is installed.
        let windsurf_installed = facts.apps.get("windsurf").is_some_and(|f| f.installed);
        let antigravity_app = facts
            .apps
            .get("antigravity")
            .is_some_and(|f| f.watch_bypass);
        let merge_agent = antigravity_app && !windsurf_installed;
        let antigravity_traffic = merge_agent.then(|| {
            let mut sum = AppTrafficStats {
                ai_requests: 0,
                pac_fetches: 0,
                last_seen_ms: 0,
                detected_name: String::new(),
                category: String::new(),
            };
            for (id, t) in &stats_map {
                if id == "antigravity" || is_antigravity_agent_id(id) {
                    sum.ai_requests = sum.ai_requests.saturating_add(t.ai_requests);
                    sum.pac_fetches = sum.pac_fetches.saturating_add(t.pac_fetches);
                    if t.ai_requests > 0 {
                        sum.last_seen_ms = sum.last_seen_ms.max(t.last_seen_ms);
                    }
                }
            }
            sum
        });

        for app_id in KNOWN_IDS {
            let info = get_known_app_info(app_id).unwrap_or(KnownAppInfo {
                id: app_id,
                name: app_id,
                category: "desktop",
            });
            let traffic = match (&antigravity_traffic, app_id) {
                (Some(sum), "antigravity") => Some(sum),
                _ => stats_map.get(app_id),
            };
            let ai_requests = traffic.map(|t| t.ai_requests).unwrap_or(0);
            let pac_fetches = traffic.map(|t| t.pac_fetches).unwrap_or(0);
            let last_seen_ms = traffic
                .filter(|t| t.ai_requests > 0)
                .map(|t| t.last_seen_ms);
            let fact = facts.apps.get(app_id);
            let run_summary = running_map.as_ref().and_then(|m| m.get(app_id)).copied();
            let mut is_running = run_summary.is_some_and(|s| s.running);
            let installed =
                fact.map(|f| f.installed).unwrap_or(false) || ai_requests > 0 || is_running;
            let fresh = last_seen_ms.is_some_and(|t| now.saturating_sub(t) < CONFIRM_TTL_MS);

            let mut bypass_suspected = false;
            let mut needs_reopen_hint = None;
            if app_id == "browsers" && !facts.browsers_needing_restart.is_empty() {
                is_running = true;
                if env.sysproxy_enabled && !env.own_full_vpn_active {
                    needs_reopen_hint = Some(BROWSER_RESTART_HINT.to_string());
                }
            }

            let (status, manual_steps, detail) = if fresh {
                (
                    CoverageStatus::Confirmed,
                    Vec::new(),
                    format!("Подтверждено трафиком ({} запр.)", ai_requests),
                )
            } else if !installed {
                (
                    CoverageStatus::NotInstalled,
                    Vec::new(),
                    "Не установлено".to_string(),
                )
            } else if info.category == "terminal" {
                let (st, st_steps, st_detail, hint) = running_apps::terminal_fact(
                    env.cli_protection_enabled,
                    cli_mode,
                    is_running,
                    run_summary.and_then(|s| s.earliest_started_at_ms),
                    cli_enabled_at_ms,
                );
                needs_reopen_hint = hint;
                (st, st_steps, st_detail)
            } else if let Some(f) = fact.filter(|f| f.installed) {
                let (mut status, mut detail) = (f.status, f.detail.clone());
                if f.watch_bypass {
                    let bypass_running = if running_map.is_some() {
                        is_running
                    } else {
                        self.app_is_running_for(app_id, now)
                    };
                    if bypass_running {
                        is_running = true;
                        if env.own_full_vpn_active {
                            status = CoverageStatus::Configured;
                            detail = OWN_FULL_VPN_DETAIL.to_string();
                        } else {
                            // A running app whose requests never reach the gateway is not covered,
                            // even when the system PAC is ours: do not show "configured, waiting".
                            bypass_suspected = true;
                            status = CoverageStatus::Off;
                            if app_id == "antigravity" {
                                detail = ANTIGRAVITY_BYPASS_DETAIL.to_string();
                            }
                        }
                    }
                } else if (matches!(app_id, "claude-desktop" | "chatgpt-desktop")
                    && env.sysproxy_enabled
                    && !env.own_full_vpn_active
                    && is_running)
                    || (app_id == "opencode"
                        && cli_mode == CliMode::AiOnly
                        && status == CoverageStatus::Off)
                {
                    bypass_suspected = true;
                }
                (status, f.manual_steps.clone(), detail)
            } else if is_running && ai_requests == 0 {
                if env.own_full_vpn_active
                    && matches!(
                        app_id,
                        "claude-desktop" | "chatgpt-desktop" | "codex-desktop" | "antigravity"
                    )
                {
                    (
                        CoverageStatus::Configured,
                        Vec::new(),
                        OWN_FULL_VPN_DETAIL.to_string(),
                    )
                } else {
                    if matches!(
                        app_id,
                        "claude-desktop" | "chatgpt-desktop" | "codex-desktop" | "antigravity"
                    ) && env.sysproxy_enabled
                        && !env.own_full_vpn_active
                    {
                        bypass_suspected = true;
                    }
                    (
                        CoverageStatus::Unknown,
                        Vec::new(),
                        "Приложение запущено, ожидаем трафик".to_string(),
                    )
                }
            } else {
                // Seen on traffic earlier, but nothing to read now.
                (
                    CoverageStatus::Unknown,
                    Vec::new(),
                    "Подтверждение устарело".to_string(),
                )
            };

            apps.push(AppCoverageItem {
                id: info.id.to_string(),
                name: info.name.to_string(),
                category: info.category.to_string(),
                installed,
                status,
                requests_seen: ai_requests,
                ai_requests,
                pac_fetches,
                last_seen_ms,
                manual_steps,
                detail,
                bypass_suspected,
                running: is_running,
                needs_reopen_hint,
            });
        }

        // Processes seen on AI traffic that are not in the catalog (the merged agent is not one).
        let mut dynamic: Vec<_> = stats_map
            .iter()
            .filter(|(id, t)| {
                if KNOWN_IDS.contains(&id.as_str()) || t.ai_requests == 0 {
                    return false;
                }
                if merge_agent && is_antigravity_agent_id(id) {
                    return false;
                }
                !catalog::is_windows_noise_process(id)
                    && !catalog::is_windows_noise_process(&t.detected_name)
            })
            .collect();
        dynamic.sort_by(|a, b| a.0.cmp(b.0));
        for (id, t) in dynamic {
            let fresh = now.saturating_sub(t.last_seen_ms) < CONFIRM_TTL_MS;
            apps.push(AppCoverageItem {
                id: id.clone(),
                name: t.detected_name.clone(),
                category: t.category.clone(),
                installed: true,
                status: if fresh {
                    CoverageStatus::Confirmed
                } else {
                    CoverageStatus::Unknown
                },
                requests_seen: t.ai_requests,
                ai_requests: t.ai_requests,
                pac_fetches: t.pac_fetches,
                last_seen_ms: Some(t.last_seen_ms),
                manual_steps: Vec::new(),
                detail: format!("Подтверждено трафиком ({} запр.)", t.ai_requests),
                bypass_suspected: false,
                running: running_map
                    .as_ref()
                    .and_then(|m| m.get(id.as_str()))
                    .is_some_and(|s| s.running),
                needs_reopen_hint: None,
            });
        }

        let windows_vpn_advisory =
            crate::proxy::server::vpn_conflict::detect_windows_vpn_advisory();
        let third_party_vpn_conflict = crate::sysproxy::third_party_vpn_conflict().or_else(|| {
            crate::proxy::server::vpn_conflict::vpn_conflict_info_from_windows_advisory(
                windows_vpn_advisory.as_ref(),
                facts.browser_pac_policy_active,
            )
        });
        CoverageSnapshot {
            sysproxy_enabled: env.sysproxy_enabled,
            cli_protection_enabled: env.cli_protection_enabled,
            cli_mode,
            chained_proxy: env.chained_proxy.clone(),
            gateway_addr: facts.gateway.map(|g| g.to_string()),
            pac_url: facts.gateway.map(pac_url_for),
            generated_at_ms: now,
            apps,
            system_proxy_effective: if env.sysproxy_enabled && !env.own_full_vpn_active {
                facts.system_proxy_effective
            } else {
                None
            },
            vpn_connected: facts.vpn_connected.clone(),
            browser_pac_policy_active: facts.browser_pac_policy_active,
            browsers_needing_restart: facts.browsers_needing_restart.clone(),
            browsers_pac_active: facts.browsers_pac_active.clone(),
            third_party_vpn_conflict,
            windows_vpn_advisory,
            direct_vpn_compat_hint: env.direct_mode
                && !env.split_tunnel_mode
                && env.recent_regular_probe_offline,
            own_full_vpn_active: env.own_full_vpn_active,
        }
    }

    /// Computes whether Direct mode (no active `zastava://` key route / all enabled providers
    /// direct) + `!split_tunnel_mode` + `guard.has_recent_regular_probe_offline()` warrants the soft
    /// compatibility hint.
    pub fn compute_direct_vpn_compat_hint(
        data: &crate::state::AppStateData,
        guard: &crate::proxy::guard::NetworkGuard,
    ) -> (bool, bool, bool) {
        let direct_mode = matches!(
            crate::routing::select_any_active_route(data),
            crate::routing::RouteSelection::Direct
        );
        (
            direct_mode,
            data.split_tunnel_mode,
            guard.has_recent_regular_probe_offline(),
        )
    }

    /// Test-support helper so integration tests can evaluate full coverage snapshots with `FakeFs`
    /// and `FakePlatform` without exposing crate-internal `FileCtx`.
    #[cfg(any(test, feature = "test-support"))]
    #[allow(clippy::too_many_arguments)]
    pub fn snapshot_for_test(
        &self,
        fs: std::sync::Arc<dyn crate::sysproxy::fs::Fs>,
        home: std::path::PathBuf,
        ide_roots: Vec<std::path::PathBuf>,
        platform: &dyn crate::sysproxy::platform::Platform,
        pac_source: PacSource,
        sysproxy_enabled: bool,
        cli_protection_enabled: bool,
        force: bool,
    ) -> CoverageSnapshot {
        self.snapshot_for_test_with_compat(
            fs,
            home,
            ide_roots,
            platform,
            pac_source,
            sysproxy_enabled,
            cli_protection_enabled,
            false,
            false,
            false,
            force,
        )
    }

    /// Extended test-support helper exposing Direct/split-tunnel VPN compatibility flags.
    #[cfg(any(test, feature = "test-support"))]
    #[allow(clippy::too_many_arguments)]
    pub fn snapshot_for_test_with_compat(
        &self,
        fs: std::sync::Arc<dyn crate::sysproxy::fs::Fs>,
        home: std::path::PathBuf,
        ide_roots: Vec<std::path::PathBuf>,
        platform: &dyn crate::sysproxy::platform::Platform,
        pac_source: PacSource,
        sysproxy_enabled: bool,
        cli_protection_enabled: bool,
        direct_mode: bool,
        split_tunnel_mode: bool,
        recent_regular_probe_offline: bool,
        force: bool,
    ) -> CoverageSnapshot {
        let files = crate::sysproxy::FileCtx::new(fs, home, ide_roots);
        let policy_store = crate::sysproxy::browser_policies::FakePolicyStore::new();
        let env = CoverageEnv {
            platform,
            policy_store: &*policy_store,
            files: Some(&files),
            pac_source,
            sysproxy_enabled,
            cli_protection_enabled,
            chained_proxy: None,
            jetbrains_xml_confirmed: JETBRAINS_XML_CONFIRMED,
            direct_mode,
            split_tunnel_mode,
            recent_regular_probe_offline,
            own_full_vpn_active: false,
        };
        self.snapshot(&env, force)
    }
}

#[cfg(test)]
mod tests;
