//! Honest effective routing, per-provider summary, heartbeat, ack, and snapshot builders.

use crate::auditor::network::current_timestamp;
use crate::diagnostics::survival::{AddressPurity, SurvivalFacts, compute_protection_score};
use crate::proxy::NetworkGuard;
use crate::routing::{RouteHealthRegistry, RouteSelection, select_any_active_route, select_route};
use crate::state::AppStateData;

use super::contract::{
    GuardAckResult, GuardHeartbeatPayload, GuardRouteSummary, GuardStatusSnapshot,
};
use super::sanitize::{sanitize_route_id, sanitize_safe_short_text};

pub const SYSTEM_VPN_LABEL: &str = "Ваш системный VPN";

const SERVICE_PROVIDER_PAIRS: [(&str, &str); 5] = [
    ("Claude", "anthropic"),
    ("ChatGPT", "openai"),
    ("Cursor", "anthropic"),
    ("Antigravity", "antigravity"),
    ("Codex", "openai"),
];

pub struct EffectiveGuardRoute {
    pub route_kind: String,
    pub active_route_id: Option<String>,
    pub active_route_label: Option<String>,
    pub provider_routes_summary: Option<String>,
    pub tunnel_healthy: bool,
    pub latency_ms: Option<u64>,
}

pub fn current_os_name() -> &'static str {
    if cfg!(target_os = "macos") {
        "macOS"
    } else if cfg!(target_os = "windows") {
        "Windows"
    } else if cfg!(target_os = "linux") {
        "Linux"
    } else {
        "unknown"
    }
}

pub fn compute_guard_protection_score(data: &AppStateData) -> u8 {
    let sys_on =
        crate::sysproxy::is_sysproxy_active() || crate::sysproxy::is_cli_protection_enabled();
    let usable_routes = data.routes.iter().filter(|r| r.enabled).count();
    data.v42
        .survival
        .last_xray_score
        .unwrap_or_else(|| {
            compute_protection_score(&SurvivalFacts {
                sysproxy_active: sys_on,
                address_purity: AddressPurity::Unknown,
                dns_clean: sys_on,
                webrtc_clean: sys_on,
                ipv6_clean: sys_on,
                timezone_aligned: data.effective_sync_tz().is_some(),
                ru_sites_direct: sys_on || data.split_tunnel_mode,
                claude_silence_active: data.v4.claude_telemetry.profile.is_active(),
                antigravity_shield_active: !data.is_provider_disabled("antigravity")
                    && !data.is_provider_disabled("gemini"),
                has_backup_route: usable_routes >= 2,
            })
        })
        .min(100)
}

fn short_route_label(raw: &str, max_chars: usize) -> String {
    sanitize_safe_short_text(raw, max_chars).unwrap_or_else(|| "Ключ Заставы".to_string())
}

pub fn summarize_provider_routes(data: &AppStateData) -> Option<String> {
    let now = current_timestamp();
    let mut parts = Vec::with_capacity(SERVICE_PROVIDER_PAIRS.len());
    for (service_name, provider_key) in SERVICE_PROVIDER_PAIRS {
        let mode_label = match select_route(data, provider_key) {
            RouteSelection::Direct => "системный VPN".to_string(),
            RouteSelection::Route(r) => {
                if r.check_usable(now).is_ok() {
                    short_route_label(&r.label, 24)
                } else {
                    "ключ отключён".to_string()
                }
            }
            RouteSelection::Missing(_) | RouteSelection::Invalid(_) => {
                "ключ недоступен".to_string()
            }
        };
        parts.push(format!("{service_name}: {mode_label}"));
    }
    sanitize_safe_short_text(&parts.join(" · "), 256)
}

pub fn count_active_quarantine_profiles(data: &AppStateData, now: u64) -> u32 {
    let is_active =
        |q: &crate::state::PostPaymentQuarantine| q.overridden_at.is_none() && now < q.expires_at;
    let mut count = data
        .clean_room
        .profiles
        .iter()
        .filter(|p| p.post_payment_quarantine.as_ref().is_some_and(is_active))
        .count() as u32;
    if data
        .clean_room
        .global_post_payment_quarantine
        .as_ref()
        .is_some_and(is_active)
    {
        count = count.saturating_add(1);
    }
    count.min(1000)
}

pub fn resolve_effective_guard_route(
    data: &AppStateData,
    guard: &NetworkGuard,
    route_health: &RouteHealthRegistry,
) -> EffectiveGuardRoute {
    let killswitch_active = guard.is_manual_killswitch() || guard.any_provider_gate_blocked();
    let provider_routes_summary = summarize_provider_routes(data);

    match select_any_active_route(data) {
        RouteSelection::Route(r) => {
            let active_route_id = sanitize_route_id(&r.id);
            let active_route_label = sanitize_safe_short_text(&r.label, 128)
                .or_else(|| Some("Маршрут Заставы".to_string()));
            let route_down = route_health
                .get(&r.id)
                .is_some_and(|h| h.reachable == Some(false));
            let latency_ms = route_health
                .get(&r.id)
                .and_then(|h| h.latency_ms)
                .map(|ms| ms.min(60_000));
            EffectiveGuardRoute {
                route_kind: "zastava_route".to_string(),
                active_route_id,
                active_route_label,
                provider_routes_summary,
                tunnel_healthy: !killswitch_active && !route_down,
                latency_ms,
            }
        }
        RouteSelection::Direct | RouteSelection::Missing(_) | RouteSelection::Invalid(_) => {
            EffectiveGuardRoute {
                route_kind: "system_vpn".to_string(),
                active_route_id: None,
                active_route_label: Some(SYSTEM_VPN_LABEL.to_string()),
                provider_routes_summary,
                tunnel_healthy: !killswitch_active,
                latency_ms: None,
            }
        }
    }
}

pub fn build_heartbeat_payload(
    data: &AppStateData,
    guard: &NetworkGuard,
    route_health: &RouteHealthRegistry,
    uptime_seconds: Option<u64>,
) -> GuardHeartbeatPayload {
    let eff = resolve_effective_guard_route(data, guard, route_health);
    let killswitch_active = guard.is_manual_killswitch() || guard.any_provider_gate_blocked();
    let now = current_timestamp();
    GuardHeartbeatPayload {
        active_route_id: eff.active_route_id,
        active_route_label: eff.active_route_label,
        route_kind: Some(eff.route_kind),
        provider_routes_summary: eff.provider_routes_summary,
        quarantine_profiles_count: Some(count_active_quarantine_profiles(data, now)),
        killswitch_active,
        protection_score: Some(compute_guard_protection_score(data)),
        zero_leak_streak_days: Some(data.v42.survival.zero_leak_streak_days.min(36_500)),
        uptime_seconds: uptime_seconds.map(|s| s.min(315_360_000)),
        app_version: sanitize_safe_short_text(env!("CARGO_PKG_VERSION"), 32),
        os_name: Some(current_os_name().to_string()),
        tunnel_healthy: Some(eff.tunnel_healthy),
        latency_ms: eff.latency_ms,
    }
}

pub fn build_ack_result(
    data: &AppStateData,
    guard: &NetworkGuard,
    route_health: &RouteHealthRegistry,
    uptime_seconds: Option<u64>,
) -> GuardAckResult {
    let eff = resolve_effective_guard_route(data, guard, route_health);
    GuardAckResult {
        route_id: eff.active_route_id,
        route_label: eff.active_route_label,
        route_kind: Some(eff.route_kind),
        killswitch_active: Some(guard.is_manual_killswitch() || guard.any_provider_gate_blocked()),
        score: Some(compute_guard_protection_score(data)),
        zero_leak_streak_days: Some(data.v42.survival.zero_leak_streak_days.min(36_500)),
        uptime_minutes: uptime_seconds.map(|s| s / 60),
        provider_routes_summary: eff.provider_routes_summary,
        ..GuardAckResult::default()
    }
}

pub fn build_status_snapshot(data: &AppStateData, guard: &NetworkGuard) -> GuardStatusSnapshot {
    let gb = &data.v42.guard_bridge;
    let has_token = gb
        .device_token_enc
        .as_deref()
        .is_some_and(|t| !t.trim().is_empty());
    let device_label = if gb.device_label.trim().is_empty() {
        super::default_device_label()
    } else {
        gb.device_label.clone()
    };
    let eff = resolve_effective_guard_route(data, guard, &RouteHealthRegistry::default());
    let routes = data
        .routes
        .iter()
        .filter(|r| r.enabled)
        .map(|r| GuardRouteSummary {
            id: r.id.clone(),
            label: r.label.clone(),
            country: r.country.clone(),
            is_default: eff.active_route_id.as_deref() == Some(r.id.as_str()),
        })
        .collect();
    GuardStatusSnapshot {
        connected: gb.enabled && has_token,
        device_label,
        manual_killswitch: guard.is_manual_killswitch(),
        paused: guard.is_paused(),
        active_route_id: eff.active_route_id,
        active_route_label: eff.active_route_label,
        protection_score: compute_guard_protection_score(data),
        zero_leak_streak_days: data.v42.survival.zero_leak_streak_days,
        blocked_leaks_count: data.v42.survival.blocked_leaks_count,
        routes,
    }
}
