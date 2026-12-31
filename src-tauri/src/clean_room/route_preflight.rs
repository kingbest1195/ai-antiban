//! Pre-flight reachability check for Clean Room profile routes before/during sandbox launch.

use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::auditor::network::current_timestamp;
use crate::routing::{Route, RouteDownReason, RouteSelection};

const PREFLIGHT_CONNECT_TARGET_HOST: &str = "1.1.1.1";
const PREFLIGHT_CONNECT_TARGET_PORT: u16 = 443;
const PREFLIGHT_TIMEOUT: Duration = Duration::from_secs(4);
const ENTRY_TCP_PROBE_TIMEOUT: Duration = Duration::from_millis(1500);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanProfileRoutePreflight {
    pub reachable: bool,
    pub is_direct: bool,
    pub route_id: Option<String>,
    pub route_label: Option<String>,
    pub latency_ms: Option<u64>,
    #[serde(default)]
    pub route_disabled: bool,
    #[serde(default)]
    pub route_missing: bool,
    pub error: Option<String>,
}

fn unavailable_with(
    route_id: Option<String>,
    route_label: Option<String>,
    route_disabled: bool,
    route_missing: bool,
    message: impl Into<String>,
) -> CleanProfileRoutePreflight {
    CleanProfileRoutePreflight {
        reachable: false,
        is_direct: false,
        route_id,
        route_label,
        latency_ms: None,
        route_disabled,
        route_missing,
        error: Some(message.into()),
    }
}

fn unavailable(
    route_id: Option<String>,
    route_label: Option<String>,
    detail: impl std::fmt::Display,
) -> CleanProfileRoutePreflight {
    unavailable_with(
        route_id,
        route_label,
        false,
        false,
        format!("Маршрут профиля недоступен: {detail}"),
    )
}

fn missing_route(route_id: String) -> CleanProfileRoutePreflight {
    unavailable_with(
        Some(route_id),
        None,
        false,
        true,
        "Привязанный маршрут был удалён — выберите новый маршрут",
    )
}

fn unusable_route(route: &Route, reason: RouteDownReason) -> CleanProfileRoutePreflight {
    match reason {
        RouteDownReason::Disabled => unavailable_with(
            Some(route.id.clone()),
            Some(route.label.clone()),
            true,
            false,
            "Маршрут профиля отключён — включите его",
        ),
        _ => unavailable(
            Some(route.id.clone()),
            Some(route.label.clone()),
            reason.message_ru(),
        ),
    }
}

/// Checks full route usability + proxy tunnel handshake (`1.1.1.1:443`) for a Clean Room profile.
pub async fn preflight_route_selection(
    selection: &RouteSelection,
    manual_killswitch: bool,
) -> CleanProfileRoutePreflight {
    if manual_killswitch {
        return unavailable(None, None, "включена ручная блокировка сети");
    }

    match selection {
        RouteSelection::Direct => CleanProfileRoutePreflight {
            reachable: true,
            is_direct: true,
            route_id: None,
            route_label: None,
            latency_ms: None,
            route_disabled: false,
            route_missing: false,
            error: None,
        },
        RouteSelection::Missing(id) => missing_route(id.clone()),
        RouteSelection::Invalid(why) => unavailable(None, None, why),
        RouteSelection::Route(route) => {
            if let Err(reason) = route.check_usable(current_timestamp()) {
                return unusable_route(route, reason);
            }
            let started = Instant::now();
            match crate::proxy::upstream::connect_via_route(
                route,
                PREFLIGHT_CONNECT_TARGET_HOST,
                PREFLIGHT_CONNECT_TARGET_PORT,
                PREFLIGHT_TIMEOUT,
                0,
            )
            .await
            {
                Ok(stream) => {
                    drop(stream);
                    CleanProfileRoutePreflight {
                        reachable: true,
                        is_direct: false,
                        route_id: Some(route.id.clone()),
                        route_label: Some(route.label.clone()),
                        latency_ms: Some(started.elapsed().as_millis() as u64),
                        route_disabled: false,
                        route_missing: false,
                        error: None,
                    }
                }
                Err(err) => unavailable(Some(route.id.clone()), Some(route.label.clone()), err),
            }
        }
    }
}

/// Fast TCP reachability check of the route's entry node for `run_clean_room_audit`.
/// Catches dead local/remote proxy endpoints even when cached telemetry is present.
pub async fn preflight_route_entry_for_audit(
    selection: &RouteSelection,
    manual_killswitch: bool,
) -> CleanProfileRoutePreflight {
    if manual_killswitch {
        return unavailable(None, None, "включена ручная блокировка сети");
    }

    match selection {
        RouteSelection::Direct => CleanProfileRoutePreflight {
            reachable: true,
            is_direct: true,
            route_id: None,
            route_label: None,
            latency_ms: None,
            route_disabled: false,
            route_missing: false,
            error: None,
        },
        RouteSelection::Missing(id) => missing_route(id.clone()),
        RouteSelection::Invalid(why) => unavailable(None, None, why),
        RouteSelection::Route(route) => {
            if let Err(reason) = route.check_usable(current_timestamp()) {
                return unusable_route(route, reason);
            }
            probe_route_entry_tcp(route, ENTRY_TCP_PROBE_TIMEOUT).await
        }
    }
}

async fn probe_route_entry_tcp(route: &Route, timeout: Duration) -> CleanProfileRoutePreflight {
    let Some(entry) = route.entries.first() else {
        return unavailable(
            Some(route.id.clone()),
            Some(route.label.clone()),
            "у маршрута нет ни одного узла входа",
        );
    };
    let started = Instant::now();
    let addr = format!("{}:{}", entry.host, entry.port);
    match tokio::time::timeout(timeout, tokio::net::TcpStream::connect(&addr)).await {
        Ok(Ok(stream)) => {
            drop(stream);
            CleanProfileRoutePreflight {
                reachable: true,
                is_direct: false,
                route_id: Some(route.id.clone()),
                route_label: Some(route.label.clone()),
                latency_ms: Some(started.elapsed().as_millis() as u64),
                route_disabled: false,
                route_missing: false,
                error: None,
            }
        }
        Ok(Err(err)) => unavailable(
            Some(route.id.clone()),
            Some(route.label.clone()),
            format!("узел входа {addr} не отвечает ({err})"),
        ),
        Err(_) => unavailable(
            Some(route.id.clone()),
            Some(route.label.clone()),
            format!("таймаут подключения к узлу {addr}"),
        ),
    }
}

#[cfg(test)]
#[path = "route_preflight_tests.rs"]
mod tests;
