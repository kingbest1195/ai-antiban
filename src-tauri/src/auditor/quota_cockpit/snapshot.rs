//! Snapshot orchestrator for AI Quota & Account Cockpit (`F2`).

use std::path::PathBuf;

use crate::auditor::network::current_timestamp;
use crate::licensing::resolve_pro_access_from_state;
use crate::proxy::NetworkGuard;
use crate::state::{AppState, ProviderQuotaSnapshot};

use super::antigravity::DEFAULT_AG_ENDPOINTS;
use super::{
    ProviderBaseUrls, QuotaCockpitSnapshot, build_tray_summary,
    cached_api_balances_blocked_by_killswitch, probe_antigravity_health, refresh_api_balances,
    resolve_codex_home, resolve_home_dir, scan_antigravity_quota_in, scan_claude_quota_in,
    scan_codex_quota_in,
};

#[derive(Debug, Clone)]
pub struct QuotaCockpitEnv {
    pub home_dir: PathBuf,
    pub codex_home: PathBuf,
    pub secret_dir: Option<PathBuf>,
    pub base_urls: ProviderBaseUrls,
    pub ag_endpoints: Vec<String>,
    pub now_secs: Option<u64>,
    pub gateway_port: u16,
}

impl QuotaCockpitEnv {
    pub fn from_system(secret_dir: Option<PathBuf>, gateway_port: u16) -> Result<Self, String> {
        let home_dir = resolve_home_dir()
            .ok_or_else(|| "Домашняя папка пользователя не найдена.".to_string())?;
        let codex_home = resolve_codex_home(&home_dir);
        Ok(Self {
            home_dir,
            codex_home,
            secret_dir,
            base_urls: ProviderBaseUrls::default(),
            ag_endpoints: DEFAULT_AG_ENDPOINTS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            now_secs: None,
            gateway_port,
        })
    }
}

pub async fn collect_quota_cockpit_snapshot_with_env(
    state: &AppState,
    guard: Option<&NetworkGuard>,
    include_network: bool,
    env: &QuotaCockpitEnv,
) -> Result<QuotaCockpitSnapshot, String> {
    let now_secs = env.now_secs.unwrap_or_else(current_timestamp);
    let data = state.get_data().await;
    let killswitch_active =
        guard.is_some_and(NetworkGuard::is_manual_killswitch) || data.manual_killswitch;
    let network_blocked = killswitch_active
        || !data.blocked_providers.is_empty()
        || guard.is_some_and(|g| g.is_paused() || g.any_provider_gate_closed());
    let effective_include_network = include_network && !network_blocked;
    let pro_allowed =
        resolve_pro_access_from_state(&data.v43.pro_entitlement, now_secs).is_pro_allowed();
    let prev_codex_remaining = data
        .v43
        .quota_cockpit_cache
        .codex
        .as_ref()
        .and_then(|c| c.remaining_pct);
    let mut cache = data.v43.quota_cockpit_cache.clone();
    let mut buckets = data.v43.claude_usage_buckets.clone();
    let keys = data.v43.quota_api_keys.clone();
    let ag_selection = state.route_selection("antigravity").await;
    let ds_selection = state.route_selection("deepseek").await;
    let or_selection = state.route_selection("openrouter").await;

    let (home_dir, codex_home) = (env.home_dir.clone(), env.codex_home.clone());
    let (codex, claude, mut ag, claude_changed, mut cache, buckets) =
        tokio::task::spawn_blocking(move || {
            let mut codex = scan_codex_quota_in(&codex_home, now_secs);
            let (claude, claude_changed) =
                scan_claude_quota_in(&home_dir, &mut cache, &mut buckets, now_secs);
            let ag = scan_antigravity_quota_in(&home_dir, now_secs);
            if let Some(orca_codex) =
                super::orca_cache::read_orca_usage_in_home(&home_dir, now_secs)
                    .and_then(|r| r.codex)
            {
                super::orca_cache::apply_orca_codex(&mut codex, &orca_codex, now_secs);
            }
            (codex, claude, ag, claude_changed, cache, buckets)
        })
        .await
        .map_err(|e| format!("Quota cockpit local scan failed: {e}"))?;

    if effective_include_network && !env.ag_endpoints.is_empty() {
        let ep_refs: Vec<&str> = env.ag_endpoints.iter().map(String::as_str).collect();
        ag.health_probes = probe_antigravity_health(
            &ep_refs,
            &ag_selection,
            guard,
            network_blocked,
            env.gateway_port,
            now_secs,
        )
        .await;
    }

    let (deepseek, openrouter, api_changed) = if killswitch_active {
        let (ds, or) =
            cached_api_balances_blocked_by_killswitch(&keys, &cache, pro_allowed, include_network);
        (ds, or, false)
    } else {
        refresh_api_balances(
            &keys,
            &mut cache,
            env.secret_dir.as_deref(),
            &env.base_urls,
            &ds_selection,
            &or_selection,
            env.gateway_port,
            network_blocked,
            pro_allowed,
            include_network,
            now_secs,
        )
        .await
    };

    let mut codex_changed = false;
    if codex.installed_or_seen && codex.primary_remaining_pct.is_some() {
        let snap = ProviderQuotaSnapshot {
            provider: "codex".to_string(),
            fetched_at: now_secs,
            remaining_pct: codex.primary_remaining_pct,
            balance_usd: codex.credits_balance,
            reset_at: codex.primary_resets_at,
            plan_label: codex.plan_type.clone(),
            status: "ok".to_string(),
            ..Default::default()
        };
        if cache
            .codex
            .as_ref()
            .is_none_or(|p| p.remaining_pct != snap.remaining_pct || p.reset_at != snap.reset_at)
        {
            cache.codex = Some(snap);
            codex_changed = true;
        }
    }

    if claude_changed || api_changed || codex_changed {
        cache.updated_at = Some(now_secs);
        {
            let mut w = state.write().await;
            w.v43.quota_cockpit_cache = cache;
            w.v43.claude_usage_buckets = buckets;
        }
        state.save_async().await.map_err(|e| e.to_string())?;
    }

    if !network_blocked && let Some(g) = guard {
        let _ = crate::guard_bridge::evaluate_quota_alerts_with(
            state,
            g,
            &codex,
            &ag,
            prev_codex_remaining,
            env.gateway_port,
            now_secs,
        )
        .await;
    }

    let tracker_outcome = super::reset_radar_tracker::process_quota_readings_in(
        state,
        state.storage_dir().as_deref(),
        &env.home_dir,
        &env.codex_home,
        &codex,
        &claude,
        &ag,
        network_blocked,
        now_secs,
    )
    .await;

    let tray_summary = build_tray_summary(&codex, &claude, &ag);
    Ok(QuotaCockpitSnapshot {
        collected_at: now_secs,
        pro_allowed,
        include_network: effective_include_network,
        network_paused: network_blocked,
        codex,
        claude,
        antigravity: ag,
        deepseek,
        openrouter,
        tray_summary,
        reset_radar_events: tracker_outcome.fired_events,
        plan_roi: tracker_outcome.plan_roi,
    })
}
