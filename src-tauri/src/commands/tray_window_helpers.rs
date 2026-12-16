use crate::clean_room::browser_sandbox::SandboxProcessRegistry;
use crate::{auditor, os_tz, routing, state, sysproxy, tray};

pub(crate) fn should_suppress_vpn_conflict(data: &state::AppStateData) -> bool {
    matches!(
        routing::select_any_active_route(data),
        routing::RouteSelection::Direct
    ) || routing::is_default_route_direct(data)
        || sysproxy::is_os_pac_deferred()
        || sysproxy::is_browser_pac_policy_active()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TrayExitStatus {
    pub ai_exit_label: Option<String>,
    pub ai_exit_country: Option<String>,
    pub ai_exit_tz: Option<String>,
    pub direct_exit_label: Option<String>,
    pub direct_exit_tz: Option<String>,
    pub is_selective_ai_route: bool,
    pub effective_target_tz: Option<String>,
    pub tz_matches_exit: bool,
    pub tz_exit_pending: bool,
}

#[allow(clippy::too_many_arguments)]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn resolve_tray_exit_status(
    data: &state::AppStateData,
    primary_provider: Option<auditor::ProviderId>,
    direct_telemetry: Option<&auditor::NetworkTelemetry>,
    direct_tz_cached: Option<&str>,
    route_telemetry: Option<&auditor::NetworkTelemetry>,
    tz_synced: bool,
    synced_target_tz: Option<&str>,
    current_os_tz: Option<&str>,
) -> TrayExitStatus {
    resolve_tray_exit_status_with_vpn(
        data,
        primary_provider,
        direct_telemetry,
        direct_tz_cached,
        route_telemetry,
        tz_synced,
        synced_target_tz,
        current_os_tz,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_tray_exit_status_with_vpn(
    data: &state::AppStateData,
    primary_provider: Option<auditor::ProviderId>,
    direct_telemetry: Option<&auditor::NetworkTelemetry>,
    direct_tz_cached: Option<&str>,
    route_telemetry: Option<&auditor::NetworkTelemetry>,
    tz_synced: bool,
    synced_target_tz: Option<&str>,
    current_os_tz: Option<&str>,
    vpn_connected: bool,
) -> TrayExitStatus {
    let selection = match primary_provider.map(|p| routing::select_route(data, p.as_str())) {
        Some(sel @ routing::RouteSelection::Route(_)) => sel,
        _ => routing::select_any_active_route(data),
    };

    let direct_tz = direct_tz_cached
        .map(os_tz::canonicalize_iana_tz)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            direct_telemetry
                .and_then(|t| t.timezone.as_deref())
                .map(os_tz::canonicalize_iana_tz)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        });
    let direct_country = direct_telemetry
        .map(|t| crate::core::country::normalize_country_code(&t.country_code))
        .filter(|c| !c.is_empty());

    let synced_target = synced_target_tz
        .map(os_tz::canonicalize_iana_tz)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    match selection {
        routing::RouteSelection::Route(route) => {
            let ai_exit_country = route_telemetry
                .map(|t| crate::core::country::normalize_country_code(&t.country_code))
                .filter(|c| !c.is_empty())
                .or_else(|| {
                    route
                        .country
                        .as_deref()
                        .map(crate::core::country::normalize_country_code)
                        .filter(|c| !c.is_empty())
                });
            let ai_exit_label = ai_exit_country
                .as_deref()
                .and_then(crate::core::country::country_name_ru)
                .map(str::to_string)
                .or_else(|| {
                    let lbl = route.label.trim();
                    (!lbl.is_empty()).then(|| lbl.to_string())
                })
                .or_else(|| Some("Ключ Zastava".to_string()));
            let ai_exit_tz = route_telemetry
                .and_then(|t| t.timezone.as_deref())
                .map(os_tz::canonicalize_iana_tz)
                .filter(|s| !s.is_empty())
                .map(str::to_string);

            let direct_exit_label = if vpn_connected {
                Some("Через ваш VPN".to_string())
            } else {
                direct_tz.as_deref().map(tray::tz_city_label).or_else(|| {
                    direct_country
                        .as_deref()
                        .and_then(crate::core::country::country_name_ru)
                        .map(str::to_string)
                })
            };

            let exit_tz_for_match = ai_exit_tz
                .as_deref()
                .or_else(|| tz_synced.then_some(synced_target.as_deref()).flatten());
            let tz_matches_exit = match (current_os_tz, exit_tz_for_match) {
                (Some(cur), Some(exit)) => os_tz::canonicalize_iana_tz(cur)
                    .eq_ignore_ascii_case(os_tz::canonicalize_iana_tz(exit)),
                _ => false,
            };
            let effective_target_tz = if tz_synced {
                synced_target.or_else(|| ai_exit_tz.clone())
            } else {
                ai_exit_tz.clone()
            };
            let tz_exit_pending = !tz_synced && effective_target_tz.is_none();

            TrayExitStatus {
                ai_exit_label,
                ai_exit_country,
                ai_exit_tz,
                direct_exit_label,
                direct_exit_tz: direct_tz,
                is_selective_ai_route: true,
                effective_target_tz,
                tz_matches_exit,
                tz_exit_pending,
            }
        }
        routing::RouteSelection::Direct
        | routing::RouteSelection::Missing(_)
        | routing::RouteSelection::Invalid(_) => {
            let exit_tz_for_match = direct_tz.as_deref().or(synced_target.as_deref());
            let tz_matches_exit = match (current_os_tz, exit_tz_for_match) {
                (Some(cur), Some(exit)) => os_tz::canonicalize_iana_tz(cur)
                    .eq_ignore_ascii_case(os_tz::canonicalize_iana_tz(exit)),
                _ => false,
            };
            let effective_target_tz = if tz_synced {
                synced_target.or_else(|| direct_tz.clone())
            } else {
                direct_tz.clone().or(synced_target)
            };
            let tz_exit_pending = !tz_synced && effective_target_tz.is_none();

            TrayExitStatus {
                ai_exit_label: Some("Через ваш VPN".to_string()),
                ai_exit_country: direct_country,
                ai_exit_tz: direct_tz,
                direct_exit_label: vpn_connected.then(|| "Через ваш VPN".to_string()),
                direct_exit_tz: None,
                is_selective_ai_route: false,
                effective_target_tz,
                tz_matches_exit,
                tz_exit_pending,
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TrayCleanRoomSummary {
    pub profile_id: Option<String>,
    pub profile_label: Option<String>,
    pub route_label: Option<String>,
    pub profile_status: Option<String>,
    pub sandbox_running: bool,
}

pub(crate) fn resolve_tray_clean_room_summary(
    data: &state::AppStateData,
    sandbox_registry: &SandboxProcessRegistry,
    is_pid_alive: impl Fn(u32) -> bool,
) -> TrayCleanRoomSummary {
    let active_profile = data
        .clean_room
        .active_profile_id
        .as_deref()
        .and_then(|id| data.clean_room.profiles.iter().find(|p| p.id == id))
        .or_else(|| data.clean_room.profiles.first());

    let Some(profile) = active_profile else {
        return TrayCleanRoomSummary {
            profile_id: None,
            profile_label: None,
            route_label: None,
            profile_status: None,
            sandbox_running: false,
        };
    };

    let route_label = match profile
        .bound_route_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != routing::DIRECT_ROUTE_ID)
    {
        Some(rid) => data
            .routes
            .iter()
            .find(|r| r.id == rid)
            .map(|r| {
                let lbl = r.label.trim();
                if lbl.is_empty() {
                    rid.to_string()
                } else {
                    lbl.to_string()
                }
            })
            .unwrap_or_else(|| "Маршрут не найден".to_string()),
        None => "Через ваш VPN".to_string(),
    };

    let profile_status = match profile.status {
        state::CleanProfileStatus::Tainted => "tainted",
        state::CleanProfileStatus::Active
        | state::CleanProfileStatus::WarmingUp
        | state::CleanProfileStatus::Ready => "clean",
    }
    .to_string();

    let sandbox_running = sandbox_registry.is_profile_running_with(&profile.id, is_pid_alive);

    TrayCleanRoomSummary {
        profile_id: Some(profile.id.clone()),
        profile_label: Some(profile.label.clone()),
        route_label: Some(route_label),
        profile_status: Some(profile_status),
        sandbox_running,
    }
}
