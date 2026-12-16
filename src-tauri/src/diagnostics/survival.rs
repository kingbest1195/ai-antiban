//! F1 Survival Score (`0..=100`), zero-leak streak tracking, and Zero-Leak summary builder.

use serde::{Deserialize, Serialize};

use crate::auditor::Auditor;
use crate::auditor::geo_matrix::ProviderId;
use crate::auditor::ip_type::{ExitIdentity, IpType, TorLookup, classify};
use crate::auditor::network::{NetworkTelemetry, current_timestamp};
use crate::auditor::rules::DangerousAsns;
use crate::core::preflight::{PreflightReport, PreflightStepStatus};
use crate::routing::RouteSelection;
use crate::sanctions::is_blocked_geo_code;
use crate::state::{AiDnaStore, AppState, AppStateData, SurvivalStats};

const SECS_PER_DAY: u64 = 86_400;

/// Human-friendly classification of exit address purity (never exposes IP, ASN, ISP, or country).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AddressPurity {
    Residential,
    Hosting,
    DatacenterRisk,
    Unknown,
}

impl AddressPurity {
    pub fn label_ru(self) -> &'static str {
        match self {
            Self::Residential => "Обычный домашний адрес",
            Self::Hosting => "Серверный адрес (возможна проверка)",
            Self::DatacenterRisk => "Массовый узел (высокий риск проверки)",
            Self::Unknown => "Адрес ещё не проверен",
        }
    }
}

/// Local protection facts used to compute the 0..=100 protection score.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurvivalFacts {
    pub sysproxy_active: bool,
    pub address_purity: AddressPurity,
    pub dns_clean: bool,
    pub webrtc_clean: bool,
    pub ipv6_clean: bool,
    pub timezone_aligned: bool,
    pub ru_sites_direct: bool,
    pub claude_silence_active: bool,
    pub antigravity_shield_active: bool,
    pub has_backup_route: bool,
}

/// Strictly Zero-Leak summary returned to UI (`get_survival_summary`).
/// Contract: `last_xray_score` and `zero_leak_streak_days` feed `GuardBridge` heartbeat/status
/// (`guard_bridge/status.rs`) and internal diagnostics; they must NOT duplicate `trustScore`
/// in `OverviewHeroV4` or `PreFlightHeroCard`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SurvivalSummary {
    pub protection_score: u8,
    pub zero_leak_streak_days: u32,
    pub blocked_leaks_count: u32,
    pub failover_events_count: u32,
    pub last_xray_score: Option<u8>,
    pub last_xray_at: Option<u64>,
    pub address_purity: AddressPurity,
    pub address_purity_label: String,
    pub dns_webrtc_clean: bool,
    pub timezone_aligned: bool,
    pub ru_sites_direct: bool,
    pub claude_silence_active: bool,
    pub antigravity_shield_active: bool,
    pub has_backup_route: bool,
    pub active_ai_shields_count: u8,
    pub guardian_active: bool,
}

/// Pure `0..=100` protection level calculation from local protection facts.
pub fn compute_protection_score(facts: &SurvivalFacts) -> u8 {
    let purity_pts: u16 = match facts.address_purity {
        AddressPurity::Residential => 20,
        AddressPurity::Hosting => 15,
        AddressPurity::Unknown => 10,
        AddressPurity::DatacenterRisk => 0,
    };
    let score = u16::from(facts.sysproxy_active) * 10
        + purity_pts
        + u16::from(facts.dns_clean) * 10
        + u16::from(facts.webrtc_clean) * 8
        + u16::from(facts.ipv6_clean) * 7
        + u16::from(facts.timezone_aligned) * 10
        + u16::from(facts.ru_sites_direct) * 10
        + u16::from(facts.claude_silence_active) * 10
        + u16::from(facts.antigravity_shield_active) * 10
        + u16::from(facts.has_backup_route) * 5;
    score.min(100) as u8
}

/// Classifies exit address purity locally using ASN/keyword rules without leaking identifiers.
pub fn classify_address_purity(
    tel: Option<&NetworkTelemetry>,
    asns: &DangerousAsns,
) -> AddressPurity {
    let Some(t) = tel.filter(|t| !t.ip.trim().is_empty()) else {
        return AddressPurity::Unknown;
    };
    if !t.country_code.trim().is_empty() && is_blocked_geo_code(&t.country_code) {
        return AddressPurity::DatacenterRisk;
    }
    let id = ExitIdentity {
        ip: &t.ip,
        country_code: &t.country_code,
        asn: t.asn,
        isp: t.isp.as_deref(),
        org: t.org.as_deref(),
    };
    match classify(asns, &id, TorLookup::NotListed) {
        IpType::Residential => AddressPurity::Residential,
        IpType::Hosting => AddressPurity::Hosting,
        IpType::Tor | IpType::Vpn => AddressPurity::DatacenterRisk,
        IpType::Unknown => AddressPurity::Unknown,
    }
}

/// Advances or resets `zero_leak_streak_days`. Resets ONLY on a confirmed leak.
pub fn refresh_survival_streak(
    stats: &mut SurvivalStats,
    ai_dna_streak: u32,
    confirmed_leak: bool,
    now: u64,
) -> bool {
    if confirmed_leak {
        stats.zero_leak_streak_days = 0;
        stats.streak_started_at = Some(now);
        return true;
    }
    match stats.streak_started_at {
        None => {
            if stats.zero_leak_streak_days == 0 && ai_dna_streak > 0 {
                stats.zero_leak_streak_days = ai_dna_streak;
                stats.streak_started_at =
                    Some(now.saturating_sub(u64::from(ai_dna_streak) * SECS_PER_DAY));
            } else {
                stats.streak_started_at = Some(now);
            }
            true
        }
        Some(started) => {
            let elapsed =
                (now.saturating_sub(started) / SECS_PER_DAY).min(u64::from(u32::MAX)) as u32;
            let next = stats.zero_leak_streak_days.max(elapsed);
            if next != stats.zero_leak_streak_days {
                stats.zero_leak_streak_days = next;
                true
            } else {
                false
            }
        }
    }
}

/// Checks whether a Pre-Flight report observed a confirmed network/DNS/geo leak.
pub fn is_confirmed_leak_from_preflight(sysproxy_on: bool, report: &PreflightReport) -> bool {
    let geo_leak = report.steps.iter().any(|s| {
        s.id == "connection_exit"
            && s.status == PreflightStepStatus::Blocked
            && s.summary.contains("блокируется")
    });
    let dns_leak = sysproxy_on
        && report.steps.iter().any(|s| {
            s.id == "dns_webrtc"
                && matches!(
                    s.status,
                    PreflightStepStatus::Blocked | PreflightStepStatus::Warning
                )
                && !s.summary.contains("не успела")
                && !s.summary.contains("Не удалось")
        });
    geo_leak || dns_leak
}

fn is_antigravity_shield_active(
    data: &AppStateData,
    sysproxy_on: bool,
    tel: Option<&NetworkTelemetry>,
    now: u64,
) -> bool {
    if data.is_provider_disabled("antigravity") || data.is_provider_disabled("gemini") {
        return false;
    }
    match (
        crate::routing::select_route(data, "antigravity"),
        crate::routing::select_route(data, "gemini"),
    ) {
        (RouteSelection::Route(r1), RouteSelection::Route(r2)) => {
            r1.id == r2.id && r1.check_usable(now).is_ok()
        }
        (RouteSelection::Direct, RouteSelection::Direct) => {
            sysproxy_on && tel.is_none_or(|t| !is_blocked_geo_code(&t.country_code))
        }
        _ => false,
    }
}

/// Builds `SurvivalFacts` from local state, cached telemetry, and optional fresh `PreflightReport`.
pub fn build_local_facts(
    data: &AppStateData,
    tel: Option<&NetworkTelemetry>,
    asns: &DangerousAsns,
    sysproxy_on: bool,
    preflight: Option<&PreflightReport>,
    now: u64,
) -> SurvivalFacts {
    let usable_routes = data
        .routes
        .iter()
        .filter(|r| r.enabled && r.check_usable(now).is_ok())
        .count();
    let step_ok = |id: &str| {
        preflight
            .and_then(|r| r.steps.iter().find(|s| s.id == id))
            .map(|s| {
                matches!(
                    s.status,
                    PreflightStepStatus::Ok | PreflightStepStatus::Fixed
                )
            })
    };
    let net_ok = step_ok("dns_webrtc").unwrap_or(sysproxy_on);
    let tz_ok = step_ok("os_tz_locale").unwrap_or_else(|| data.effective_sync_tz().is_some());
    SurvivalFacts {
        sysproxy_active: sysproxy_on,
        address_purity: classify_address_purity(tel, asns),
        dns_clean: net_ok,
        webrtc_clean: net_ok,
        ipv6_clean: net_ok,
        timezone_aligned: tz_ok,
        ru_sites_direct: sysproxy_on || data.split_tunnel_mode,
        claude_silence_active: data.v4.claude_telemetry.profile.is_active(),
        antigravity_shield_active: is_antigravity_shield_active(data, sysproxy_on, tel, now),
        has_backup_route: usable_routes >= 2,
    }
}

async fn resolve_cached_telemetry(
    state: &AppState,
    auditor: &Auditor,
    key: &str,
) -> Option<NetworkTelemetry> {
    if let RouteSelection::Route(r) = state.route_selection(key).await
        && let Some(t) = auditor.resolver.last_known_telemetry_for_route(&r).await
    {
        return Some(t);
    }
    auditor.resolver.last_known_direct_telemetry().await
}

async fn sync_survival_state(
    state: &AppState,
    ai_dna_streak: u32,
    confirmed_leak: bool,
    xray_score: Option<u8>,
    now: u64,
) -> SurvivalStats {
    let delta = state.stats().drain_pending_survival_leaks();
    let (snapshot, changed) = {
        let mut w = state.write().await;
        let mut dirty = false;
        if delta > 0 {
            w.v42.survival.blocked_leaks_count =
                w.v42.survival.blocked_leaks_count.saturating_add(delta);
            dirty = true;
        }
        if let Some(score) = xray_score {
            w.v42.survival.last_xray_score = Some(score);
            w.v42.survival.last_xray_at = Some(now);
            dirty = true;
        }
        if refresh_survival_streak(&mut w.v42.survival, ai_dna_streak, confirmed_leak, now) {
            dirty = true;
        }
        (w.v42.survival.clone(), dirty)
    };
    if changed {
        let _ = state.save_async().await;
    }
    snapshot
}

fn assemble_summary(
    stats: &SurvivalStats,
    facts: &SurvivalFacts,
    guardian_active: bool,
) -> SurvivalSummary {
    let score = compute_protection_score(facts);
    let shields_count =
        u8::from(facts.claude_silence_active) + u8::from(facts.antigravity_shield_active);
    SurvivalSummary {
        protection_score: score,
        zero_leak_streak_days: stats.zero_leak_streak_days,
        blocked_leaks_count: stats.blocked_leaks_count,
        failover_events_count: stats.failover_events_count,
        last_xray_score: stats.last_xray_score,
        last_xray_at: stats.last_xray_at,
        address_purity: facts.address_purity,
        address_purity_label: facts.address_purity.label_ru().to_string(),
        dns_webrtc_clean: facts.dns_clean && facts.webrtc_clean && facts.ipv6_clean,
        timezone_aligned: facts.timezone_aligned,
        ru_sites_direct: facts.ru_sites_direct,
        claude_silence_active: facts.claude_silence_active,
        antigravity_shield_active: facts.antigravity_shield_active,
        has_backup_route: facts.has_backup_route,
        active_ai_shields_count: shields_count,
        guardian_active,
    }
}

async fn evaluate_survival(
    state: &AppState,
    auditor: &Auditor,
    ai_dna: &AiDnaStore,
    provider_key: &str,
    preflight: Option<&PreflightReport>,
) -> SurvivalSummary {
    let now = current_timestamp();
    let data = state.get_data().await;
    let sysproxy_on =
        crate::sysproxy::is_sysproxy_active() || crate::sysproxy::is_cli_protection_enabled();
    let tel = resolve_cached_telemetry(state, auditor, provider_key).await;
    let asns = auditor.rules.dangerous_asns.read().await.clone();
    let facts = build_local_facts(&data, tel.as_ref(), &asns, sysproxy_on, preflight, now);
    let (confirmed_leak, xray_score) = match preflight {
        Some(rep) => (
            is_confirmed_leak_from_preflight(sysproxy_on, rep),
            Some(compute_protection_score(&facts)),
        ),
        None => (false, None),
    };
    let stats = sync_survival_state(
        state,
        ai_dna.snapshot().leak_free_streak_days,
        confirmed_leak,
        xray_score,
        now,
    )
    .await;
    assemble_summary(&stats, &facts, data.v33.supporter.is_some())
}

/// Records Pre-Flight outcome (`last_xray_score`, `last_xray_at`, streak & blocked-leaks sync).
pub async fn record_preflight_survival(
    state: &AppState,
    auditor: &Auditor,
    ai_dna: &AiDnaStore,
    report: &PreflightReport,
) -> SurvivalSummary {
    evaluate_survival(
        state,
        auditor,
        ai_dna,
        report.target.provider_key(),
        Some(report),
    )
    .await
}

/// Collects fast local `SurvivalSummary` without triggering blocking network probes.
/// Feeds `GuardBridge` heartbeat (`last_xray_score`, `zero_leak_streak_days`) and internal diagnostics,
/// intentionally decoupled from `OverviewHeroV4` / `PreFlightHeroCard` `trustScore`.
pub async fn collect_survival_summary(
    state: &AppState,
    auditor: &Auditor,
    ai_dna: &AiDnaStore,
) -> SurvivalSummary {
    evaluate_survival(state, auditor, ai_dna, ProviderId::Anthropic.as_str(), None).await
}

/// Explicitly resets the zero-leak streak when a confirmed leak occurs outside Pre-Flight.
pub async fn record_confirmed_leak(state: &AppState, now: u64) {
    let _ = sync_survival_state(state, 0, true, None, now).await;
}

#[cfg(test)]
#[path = "survival_tests.rs"]
mod tests;
