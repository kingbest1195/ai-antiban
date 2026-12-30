use super::catalog::get_known_app_info;
use super::cli_scanners::{check_app_installed_in, cli_fact};
use super::ide_scanners::{
    AntigravityKind, antigravity_app_fact, antigravity_kind, ide_folders, ide_verdict,
    jetbrains_fact,
};
use super::msix::codex_desktop_app_fact;
use super::types::{
    AppFact, ConfigFacts, CoverageEnv, CoverageStatus, KNOWN_IDS, OWN_FULL_VPN_DETAIL, Os,
    PacSource, SystemProbe, Verdict, pac_url_for, steps, steps_of,
};
use crate::state::CliMode;
use crate::sysproxy::browser_policies::detect_browser_pac_status_with_confirmed;
use crate::sysproxy::platform::{Platform, PlatformError, ServiceKind, classify_services};
use std::collections::HashMap;
use std::net::SocketAddr;

pub(super) fn compute_config_facts(
    env: &CoverageEnv<'_>,
    gateway: Option<SocketAddr>,
    cli_mode: CliMode,
    os: Os,
    probe: &dyn SystemProbe,
    browser_traffic_confirmed: bool,
) -> ConfigFacts {
    let pac_url = gateway.map(pac_url_for);
    let browser_pac = detect_browser_pac_status_with_confirmed(
        env.files,
        os,
        probe,
        pac_url.as_deref(),
        env.policy_store,
        env.platform,
        browser_traffic_confirmed,
    );
    let browser_pac_policy_active = !browser_pac.browsers_pac_active.is_empty();

    let mut facts = ConfigFacts {
        gateway,
        apps: HashMap::new(),
        system_proxy_effective: None,
        vpn_connected: Vec::new(),
        browser_pac_policy_active,
        browsers_needing_restart: browser_pac.browsers_needing_restart.clone(),
        browsers_pac_active: browser_pac.browsers_pac_active.clone(),
        own_full_vpn_active: env.own_full_vpn_active,
    };

    // One PAC read serves browsers and desktop apps.
    let pac_verdict = match pac_url.as_deref() {
        Some(u) => read_os_pac(env.platform, env.pac_source, u),
        None => Verdict::Unknown,
    };

    let mut temp_dns_active = false;
    if env.pac_source == PacSource::Services {
        let (vpn_names, temp_dns) = detect_macos_vpn_state(env.platform);
        if env.own_full_vpn_active {
            // Zastava's own Full VPN tunnel holds the utun interface / temporary DNS; never report
            // empty top-level `scutil --proxy` or its own temp DNS as a third-party override.
            facts.vpn_connected = vpn_names
                .into_iter()
                .filter(|n| n != "активный туннель (временные DNS)")
                .collect();
            temp_dns_active = false;
            facts.system_proxy_effective = None;
        } else {
            facts.vpn_connected = vpn_names;
            temp_dns_active = temp_dns;
            facts.system_proxy_effective =
                gateway.and_then(|g| read_effective_pac(env.platform, g));
        }
    }

    for id in KNOWN_IDS {
        let Some(info) = get_known_app_info(id) else {
            continue;
        };
        let installed = match env.files {
            Some(ctx) => check_app_installed_in(id, ctx),
            None => matches!(id, "browsers" | "curl"),
        };
        if !installed {
            facts.apps.insert(
                id,
                AppFact {
                    installed: false,
                    status: CoverageStatus::NotInstalled,
                    manual_steps: Vec::new(),
                    detail: "Не установлено".to_string(),
                    watch_bypass: false,
                },
            );
            continue;
        }

        // Antigravity 2.x has no editor `User/settings.json`: the settings model does not apply.
        let desktop_antigravity = id == "antigravity"
            && env
                .files
                .and_then(antigravity_kind)
                .is_some_and(|k| k != AntigravityKind::Editor);

        let (status, manual_steps, detail) = match info.category {
            "desktop" if env.own_full_vpn_active => (
                CoverageStatus::Configured,
                Vec::new(),
                OWN_FULL_VPN_DETAIL.to_string(),
            ),
            "desktop" if id == "codex-desktop" => codex_desktop_app_fact(),
            "browser" if env.own_full_vpn_active && !browser_pac_policy_active => (
                CoverageStatus::Configured,
                Vec::new(),
                OWN_FULL_VPN_DETAIL.to_string(),
            ),
            "browser" | "desktop" => {
                if info.category == "browser" && browser_pac_policy_active {
                    let detail = if !facts.browsers_needing_restart.is_empty() {
                        format!(
                            "PAC активен ({}); нужен перезапуск: {}",
                            facts.browsers_pac_active.join(", "),
                            facts.browsers_needing_restart.join(", ")
                        )
                    } else if facts.system_proxy_effective == Some(false)
                        || pac_verdict != Verdict::Configured
                    {
                        if os == Os::Windows {
                            "Политики браузеров направляют трафик в Заставу поверх VPN".to_string()
                        } else {
                            "Настройки браузеров (Preferences) направляют трафик в Заставу поверх VPN"
                                .to_string()
                        }
                    } else {
                        "Настройки браузеров и системный PAC направляют трафик в Заставу, ждём первый запрос"
                            .to_string()
                    };
                    (CoverageStatus::Configured, Vec::new(), detail)
                } else if info.category == "browser"
                    && !facts.browsers_needing_restart.is_empty()
                    && (facts.system_proxy_effective == Some(false)
                        || pac_verdict != Verdict::Configured)
                {
                    (
                        CoverageStatus::Off,
                        steps_of(&[steps::ENABLE_PROTECTION]),
                        format!(
                            "Требуется перезапуск браузеров: {}",
                            facts.browsers_needing_restart.join(", ")
                        ),
                    )
                } else {
                    match pac_verdict {
                        Verdict::Configured => (
                            CoverageStatus::Configured,
                            Vec::new(),
                            "Системный PAC указывает на Заставу, ждём первый запрос".to_string(),
                        ),
                        Verdict::Off if env.sysproxy_enabled && temp_dns_active => (
                            CoverageStatus::Off,
                            steps_of(&[steps::SET_PAC_URL]),
                            "Системный PAC отложен: активный VPN (utun) держит временные DNS — приложения без своих настроек прокси идут мимо Заставы".to_string(),
                        ),
                        Verdict::Off => (
                            CoverageStatus::Off,
                            steps_of(&[steps::ENABLE_PROTECTION]),
                            "Системный PAC не указывает на Заставу".to_string(),
                        ),
                        Verdict::Unknown => (
                            CoverageStatus::Unknown,
                            steps_of(&[steps::ENABLE_PROTECTION, steps::SET_PAC_URL]),
                            "Не удалось прочитать системный PAC".to_string(),
                        ),
                    }
                }
            }
            "ide" if desktop_antigravity && id == "antigravity" && env.own_full_vpn_active => (
                CoverageStatus::Configured,
                Vec::new(),
                OWN_FULL_VPN_DETAIL.to_string(),
            ),
            "ide" if desktop_antigravity && id == "antigravity" => antigravity_app_fact(
                env.sysproxy_enabled,
                facts.system_proxy_effective,
                pac_verdict,
            ),
            "ide" if id == "jetbrains" => {
                jetbrains_fact(env.files, gateway, env.jetbrains_xml_confirmed)
            }
            "ide" => {
                let verdict = match (env.files, gateway) {
                    (Some(ctx), Some(g)) => ide_verdict(ctx, ide_folders(id), g.port()),
                    _ => Verdict::Unknown,
                };
                match verdict {
                    Verdict::Configured => (
                        CoverageStatus::Configured,
                        Vec::new(),
                        "В settings.json http.proxy указывает на Заставу".to_string(),
                    ),
                    Verdict::Off => (
                        CoverageStatus::Off,
                        steps_of(&[steps::ENABLE_PROTECTION, steps::SET_HTTP_PROXY]),
                        "В settings.json нет http.proxy с портом Заставы".to_string(),
                    ),
                    Verdict::Unknown => (
                        CoverageStatus::Unknown,
                        steps_of(&[steps::SET_HTTP_PROXY]),
                        "Не удалось прочитать settings.json".to_string(),
                    ),
                }
            }
            "cli" => cli_fact(id, env, gateway, cli_mode),
            "terminal" => (
                if env.cli_protection_enabled {
                    CoverageStatus::Configured
                } else {
                    CoverageStatus::Off
                },
                if env.cli_protection_enabled {
                    Vec::new()
                } else {
                    steps_of(&[steps::ENABLE_PROTECTION])
                },
                if env.cli_protection_enabled {
                    "Защита терминала включена".to_string()
                } else {
                    "Защита CLI не включена".to_string()
                },
            ),
            _ => (
                CoverageStatus::Unknown,
                Vec::new(),
                "Не удалось проверить".to_string(),
            ),
        };

        facts.apps.insert(
            id,
            AppFact {
                installed: true,
                status,
                manual_steps,
                detail,
                watch_bypass: !env.own_full_vpn_active
                    && ((id == "antigravity" && desktop_antigravity) || id == "codex-desktop"),
            },
        );
    }
    facts
}

pub(super) fn same_pac(a: &str, b: &str) -> bool {
    a.trim()
        .trim_end_matches('/')
        .eq_ignore_ascii_case(b.trim().trim_end_matches('/'))
}

/// Names of enabled connected VPN services on macOS plus whether temporary VPN DNS is active
/// (e.g. an `utun` daemon such as AmneziaVPN not listed by `scutil --nc list`). Read-only.
pub(crate) fn detect_macos_vpn_state(platform: &dyn Platform) -> (Vec<String>, bool) {
    let temp_dns = matches!(platform.temp_dns_overrides(), Ok(true));
    let mut names: Vec<String> = match platform.list_services() {
        Ok(services) => {
            let enabled: Vec<_> = services.into_iter().filter(|s| s.enabled).collect();
            classify_services(platform, &enabled)
                .into_iter()
                .filter(|(s, k)| {
                    *k == ServiceKind::Vpn { connected: true }
                        && !crate::sysproxy::platform::is_own_zastava_vpn_name(&s.name)
                })
                .map(|(s, _)| s.name)
                .collect()
        }
        Err(_) => Vec::new(),
    };
    if names.is_empty() && temp_dns {
        names.push("активный туннель (временные DNS)".to_string());
    }
    (names, temp_dns)
}

/// Fast read-only check whether a third-party/system VPN is currently active.
pub(crate) fn is_vpn_connected() -> bool {
    if crate::sysproxy::is_os_pac_deferred() || crate::sysproxy::get_chained_proxy().is_some() {
        return true;
    }
    if !crate::sysproxy::os_effects_enabled() {
        return false;
    }
    #[cfg(target_os = "macos")]
    {
        let p = crate::sysproxy::platform::RealPlatform;
        if p.has_active_kernel_tunnel_interface() {
            return true;
        }
        let (names, temp_dns) = detect_macos_vpn_state(&p);
        !names.is_empty() || temp_dns
    }
    #[cfg(target_os = "windows")]
    {
        crate::win_native::network::get_adapters_addresses()
            .ok()
            .is_some_and(|adapters| {
                adapters.iter().any(|a| {
                    a.is_up
                        && (a.if_type == 131
                            || [
                                "wintun",
                                "wireguard",
                                "openvpn",
                                "amnezia",
                                "happ",
                                "sing-box",
                                "clash",
                                "xray",
                                "v2ray",
                            ]
                            .iter()
                            .any(|m| {
                                a.friendly_name.to_ascii_lowercase().contains(m)
                                    || a.description.to_ascii_lowercase().contains(m)
                            }))
                })
            })
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        false
    }
}

/// `scutil --proxy` against our PAC: the proxy the system really applies, which follows the
/// primary service (so a VPN that took over shows up here although Wi-Fi carries our PAC).
/// `None` when it cannot be read.
fn read_effective_pac(platform: &dyn Platform, gateway: SocketAddr) -> Option<bool> {
    let eff = platform.effective_proxy().ok()?;
    Some(
        eff.pac_enabled == Some(true)
            && eff
                .pac_url
                .as_deref()
                .is_some_and(|u| same_pac(u, &pac_url_for(gateway))),
    )
}

/// Reads the PAC the OS hands out and compares it with ours. A failed read is `Unknown`,
/// never `Configured`.
fn read_os_pac(platform: &dyn Platform, source: PacSource, ours: &str) -> Verdict {
    match source {
        PacSource::Inet => match platform.get_inet("AutoConfigURL") {
            Ok(Some(v)) if same_pac(&v.data, ours) => Verdict::Configured,
            Ok(_) => Verdict::Off,
            Err(_) => Verdict::Unknown,
        },
        PacSource::Services => {
            let services = match platform.list_services() {
                Ok(s) => s,
                Err(_) => return Verdict::Unknown,
            };
            let mut readable = 0usize;
            let mut failed = 0usize;
            let enabled: Vec<_> = services.into_iter().filter(|s| s.enabled).collect();
            // A PAC in a VPN service is not Zastava's (it never writes there): not a verdict.
            for (svc, kind) in classify_services(platform, &enabled) {
                if !kind.is_physical() {
                    continue;
                }
                let svc = &svc;
                match platform.get_pac(svc) {
                    Ok(st) => {
                        readable += 1;
                        if st.enabled == Some(true)
                            && st.url.as_deref().is_some_and(|u| same_pac(u, ours))
                        {
                            return Verdict::Configured;
                        }
                    }
                    Err(PlatformError::NotFound(_)) => {}
                    Err(_) => failed += 1,
                }
            }
            if failed > 0 || readable == 0 {
                Verdict::Unknown
            } else {
                Verdict::Off
            }
        }
    }
}
