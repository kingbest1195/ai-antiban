//! Pro-only, strictly opt-in API balance checks for DeepSeek and OpenRouter.
//! Performs ZERO network requests when `!pro_allowed`, when no key is configured, or when `include_network == false`.

use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::auditor::network::{
    NEUTRAL_USER_AGENT, active_chained_proxy, build_chained_probe_client, build_route_client,
};
use crate::proxy::coverage::is_vpn_connected;
use crate::routing::{Route, RouteSelection};
use crate::state::{
    OptInProviderKeyRef, ProviderQuotaSnapshot, QuotaApiKeysState, QuotaCockpitCacheState,
};

use super::secret_store::{QuotaApiProvider, load_quota_secret};

const API_BALANCE_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_DEEPSEEK_BASE_URL: &str = "https://api.deepseek.com";
pub const DEFAULT_OPENROUTER_BASE_URL: &str = "https://openrouter.ai";

#[derive(Debug, Clone)]
pub struct ProviderBaseUrls {
    pub deepseek: String,
    pub openrouter: String,
}

impl Default for ProviderBaseUrls {
    fn default() -> Self {
        Self {
            deepseek: DEFAULT_DEEPSEEK_BASE_URL.to_string(),
            openrouter: DEFAULT_OPENROUTER_BASE_URL.to_string(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ApiBalanceStatus {
    pub provider: String,
    pub pro_required: bool,
    pub configured: bool,
    pub key_hint: Option<String>,
    pub balance_usd: Option<f64>,
    pub currency: Option<String>,
    pub limit_remaining_usd: Option<f64>,
    pub usage_daily_usd: Option<f64>,
    pub usage_weekly_usd: Option<f64>,
    pub fetched_at: Option<u64>,
    pub stale: bool,
    pub offline: bool,
    pub status: String,
    pub error: Option<String>,
}

fn from_cached_snapshot(
    provider: QuotaApiProvider,
    key_ref: &OptInProviderKeyRef,
    pro_allowed: bool,
    cached: Option<&ProviderQuotaSnapshot>,
    stale: bool,
    offline: bool,
    override_error: Option<String>,
) -> ApiBalanceStatus {
    let mut base = ApiBalanceStatus {
        provider: provider.as_str().to_string(),
        pro_required: !pro_allowed,
        configured: key_ref.enabled,
        key_hint: key_ref.key_hint.clone(),
        stale,
        offline,
        status: if !pro_allowed {
            "pro_required".to_string()
        } else if !key_ref.enabled {
            "not_configured".to_string()
        } else {
            "cached".to_string()
        },
        ..Default::default()
    };
    if let Some(snap) = cached {
        base.balance_usd = snap.balance_usd;
        base.currency = snap.currency.clone();
        base.limit_remaining_usd = snap.limit_usd.or(snap.balance_usd);
        base.usage_daily_usd = snap.used_usd;
        base.fetched_at = Some(snap.fetched_at);
        if override_error.is_none() && !stale {
            base.status = snap.status.clone();
        }
    }
    if let Some(err) = override_error {
        base.status = if cached.is_some() {
            "stale_offline".to_string()
        } else {
            "error".to_string()
        };
        base.error = Some(err);
    }
    base
}

fn parse_f64(val: Option<&serde_json::Value>) -> Option<f64> {
    match val? {
        serde_json::Value::Number(n) => n.as_f64(),
        serde_json::Value::String(s) => s.trim().parse::<f64>().ok(),
        _ => None,
    }
}

async fn build_api_client(
    route: Option<&Route>,
    gateway_port: u16,
    network_blocked: bool,
) -> Result<reqwest::Client, String> {
    if network_blocked {
        return Err("Сеть поставлена на паузу — показан локальный кэш.".to_string());
    }
    if let Some(r) = route {
        return build_route_client(r, gateway_port, API_BALANCE_TIMEOUT).await;
    }
    if let Some(cp) = active_chained_proxy(gateway_port) {
        return build_chained_probe_client(&cp, API_BALANCE_TIMEOUT)
            .ok_or_else(|| "Локальный прокси VPN недоступен — показан кэш.".to_string());
    }
    if !is_vpn_connected() {
        return Err("Нет активного VPN или маршрута — показан кэш.".to_string());
    }
    reqwest::Client::builder()
        .no_proxy()
        .timeout(API_BALANCE_TIMEOUT)
        .user_agent(NEUTRAL_USER_AGENT)
        .build()
        .map_err(|e| e.to_string())
}

async fn fetch_deepseek_balance(
    base_url: &str,
    api_key: &str,
    route: Option<&Route>,
    gateway_port: u16,
    network_blocked: bool,
    now_secs: u64,
) -> Result<(ApiBalanceStatus, ProviderQuotaSnapshot), String> {
    let client = build_api_client(route, gateway_port, network_blocked).await?;
    let url = format!("{}/user/balance", base_url.trim_end_matches('/'));
    let resp = client
        .get(&url)
        .bearer_auth(api_key)
        .send()
        .await
        .map_err(|_| "Сеть недоступна для DeepSeek.".to_string())?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("DeepSeek HTTP {}", status.as_u16()));
    }
    let body: serde_json::Value = resp
        .json()
        .await
        .map_err(|_| "Некорректный JSON от DeepSeek.".to_string())?;

    let info = body
        .get("balance_infos")
        .and_then(|v| v.as_array())
        .and_then(|arr| {
            arr.iter()
                .find(|x| x.get("currency").and_then(|c| c.as_str()) == Some("USD"))
                .or_else(|| arr.first())
        });
    let total_balance = info
        .and_then(|i| parse_f64(i.get("total_balance")))
        .or_else(|| parse_f64(body.get("total_balance")));
    let currency = info
        .and_then(|i| i.get("currency").and_then(|c| c.as_str()))
        .or_else(|| body.get("currency").and_then(|c| c.as_str()))
        .unwrap_or("USD")
        .to_string();

    let snap = ProviderQuotaSnapshot {
        provider: "deepseek".to_string(),
        fetched_at: now_secs,
        balance_usd: total_balance,
        currency: Some(currency.clone()),
        status: "ok".to_string(),
        ..Default::default()
    };
    let view = ApiBalanceStatus {
        provider: "deepseek".to_string(),
        pro_required: false,
        configured: true,
        key_hint: None,
        balance_usd: total_balance,
        currency: Some(currency),
        fetched_at: Some(now_secs),
        status: "ok".to_string(),
        ..Default::default()
    };
    Ok((view, snap))
}

async fn fetch_openrouter_balance(
    base_url: &str,
    api_key: &str,
    route: Option<&Route>,
    gateway_port: u16,
    network_blocked: bool,
    now_secs: u64,
) -> Result<(ApiBalanceStatus, ProviderQuotaSnapshot), String> {
    let client = build_api_client(route, gateway_port, network_blocked).await?;
    let trimmed_base = base_url.trim_end_matches('/');
    let key_url = format!("{trimmed_base}/api/v1/key");
    let resp = client
        .get(&key_url)
        .bearer_auth(api_key)
        .send()
        .await
        .map_err(|_| "Сеть недоступна для OpenRouter.".to_string())?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("OpenRouter HTTP {}", status.as_u16()));
    }
    let body: serde_json::Value = resp
        .json()
        .await
        .map_err(|_| "Некорректный JSON от OpenRouter.".to_string())?;
    let data = body.get("data").unwrap_or(&body);
    let mut limit_remaining = parse_f64(data.get("limit_remaining"));
    let usage_daily = parse_f64(data.get("usage_daily"));
    let usage_weekly = parse_f64(data.get("usage_weekly"));

    if limit_remaining.is_none()
        && let Ok(c_resp) = client
            .get(format!("{trimmed_base}/api/v1/credits"))
            .bearer_auth(api_key)
            .send()
            .await
        && c_resp.status().is_success()
        && let Ok(c_json) = c_resp.json::<serde_json::Value>().await
    {
        let c_data = c_json.get("data").unwrap_or(&c_json);
        if let (Some(total), Some(used)) = (
            parse_f64(c_data.get("total_credits")),
            parse_f64(c_data.get("total_usage")),
        ) {
            limit_remaining = Some((total - used).max(0.0));
        }
    }

    let snap = ProviderQuotaSnapshot {
        provider: "openrouter".to_string(),
        fetched_at: now_secs,
        balance_usd: limit_remaining,
        currency: Some("USD".to_string()),
        used_usd: usage_daily,
        limit_usd: limit_remaining,
        status: "ok".to_string(),
        ..Default::default()
    };
    let view = ApiBalanceStatus {
        provider: "openrouter".to_string(),
        pro_required: false,
        configured: true,
        key_hint: None,
        balance_usd: limit_remaining,
        currency: Some("USD".to_string()),
        limit_remaining_usd: limit_remaining,
        usage_daily_usd: usage_daily,
        usage_weekly_usd: usage_weekly,
        fetched_at: Some(now_secs),
        status: "ok".to_string(),
        ..Default::default()
    };
    Ok((view, snap))
}

#[allow(clippy::too_many_arguments)]
async fn refresh_single_provider(
    provider: QuotaApiProvider,
    key_ref: &OptInProviderKeyRef,
    cached: Option<&ProviderQuotaSnapshot>,
    secret_dir: Option<&Path>,
    base_url: &str,
    route_selection: &RouteSelection,
    gateway_port: u16,
    network_blocked: bool,
    pro_allowed: bool,
    include_network: bool,
    now_secs: u64,
) -> (ApiBalanceStatus, Option<ProviderQuotaSnapshot>) {
    if !pro_allowed || !key_ref.enabled {
        return (
            from_cached_snapshot(provider, key_ref, pro_allowed, cached, false, false, None),
            None,
        );
    }
    let raw_key = secret_dir.and_then(|d| load_quota_secret(d, provider));
    let Some(api_key) = raw_key else {
        let mut missing_ref = key_ref.clone();
        missing_ref.enabled = false;
        return (
            from_cached_snapshot(
                provider,
                &missing_ref,
                pro_allowed,
                None,
                false,
                false,
                None,
            ),
            None,
        );
    };
    if !include_network {
        return (
            from_cached_snapshot(provider, key_ref, pro_allowed, cached, false, false, None),
            None,
        );
    }
    if network_blocked {
        let mut view = from_cached_snapshot(
            provider,
            key_ref,
            pro_allowed,
            cached,
            cached.is_some(),
            true,
            Some("Сеть поставлена на паузу — показан локальный кэш.".to_string()),
        );
        view.status = "stale_offline".to_string();
        return (view, None);
    }
    let route_opt = match route_selection {
        RouteSelection::Route(r) => {
            if r.check_usable(now_secs).is_err() {
                let mut view = from_cached_snapshot(
                    provider,
                    key_ref,
                    pro_allowed,
                    cached,
                    cached.is_some(),
                    true,
                    Some("Выбранный маршрут истёк или отключён — показан кэш.".to_string()),
                );
                view.status = "stale_offline".to_string();
                return (view, None);
            }
            Some(r)
        }
        RouteSelection::Direct => {
            if active_chained_proxy(gateway_port).is_none() && !is_vpn_connected() {
                let mut view = from_cached_snapshot(
                    provider,
                    key_ref,
                    pro_allowed,
                    cached,
                    cached.is_some(),
                    true,
                    Some("Нет активного VPN или маршрута — показан кэш.".to_string()),
                );
                view.status = "stale_offline".to_string();
                return (view, None);
            }
            None
        }
        RouteSelection::Missing(_) | RouteSelection::Invalid(_) => {
            let mut view = from_cached_snapshot(
                provider,
                key_ref,
                pro_allowed,
                cached,
                cached.is_some(),
                true,
                Some("Выбранный маршрут недоступен — показан кэш.".to_string()),
            );
            view.status = "stale_offline".to_string();
            return (view, None);
        }
    };
    let fetched = match provider {
        QuotaApiProvider::Deepseek => {
            fetch_deepseek_balance(
                base_url,
                &api_key,
                route_opt,
                gateway_port,
                network_blocked,
                now_secs,
            )
            .await
        }
        QuotaApiProvider::Openrouter => {
            fetch_openrouter_balance(
                base_url,
                &api_key,
                route_opt,
                gateway_port,
                network_blocked,
                now_secs,
            )
            .await
        }
    };
    match fetched {
        Ok((mut view, snap)) => {
            view.key_hint = key_ref.key_hint.clone();
            (view, Some(snap))
        }
        Err(err) => (
            from_cached_snapshot(
                provider,
                key_ref,
                pro_allowed,
                cached,
                cached.is_some(),
                true,
                Some(err),
            ),
            None,
        ),
    }
}

/// Refreshes or reads cached balances for DeepSeek & OpenRouter.
/// Guarantees ZERO network calls unless `pro_allowed && include_network && !network_blocked && key_configured` and route is valid.
#[allow(clippy::too_many_arguments)]
pub async fn refresh_api_balances(
    keys: &QuotaApiKeysState,
    cache: &mut QuotaCockpitCacheState,
    secret_dir: Option<&Path>,
    base_urls: &ProviderBaseUrls,
    ds_route: &RouteSelection,
    or_route: &RouteSelection,
    gateway_port: u16,
    network_blocked: bool,
    pro_allowed: bool,
    include_network: bool,
    now_secs: u64,
) -> (ApiBalanceStatus, ApiBalanceStatus, bool) {
    let (ds_view, ds_snap) = refresh_single_provider(
        QuotaApiProvider::Deepseek,
        &keys.deepseek,
        cache.deepseek.as_ref(),
        secret_dir,
        &base_urls.deepseek,
        ds_route,
        gateway_port,
        network_blocked,
        pro_allowed,
        include_network,
        now_secs,
    )
    .await;
    let (or_view, or_snap) = refresh_single_provider(
        QuotaApiProvider::Openrouter,
        &keys.openrouter,
        cache.openrouter.as_ref(),
        secret_dir,
        &base_urls.openrouter,
        or_route,
        gateway_port,
        network_blocked,
        pro_allowed,
        include_network,
        now_secs,
    )
    .await;

    let mut changed = false;
    if let Some(s) = ds_snap {
        cache.deepseek = Some(s);
        changed = true;
    }
    if let Some(s) = or_snap {
        cache.openrouter = Some(s);
        changed = true;
    }
    (ds_view, or_view, changed)
}

/// Returns cached-only API balance statuses without making any network requests when
/// manual kill-switch («СТОП СЕТИ») is active.
pub fn cached_api_balances_blocked_by_killswitch(
    keys: &QuotaApiKeysState,
    cache: &QuotaCockpitCacheState,
    pro_allowed: bool,
    network_requested: bool,
) -> (ApiBalanceStatus, ApiBalanceStatus) {
    let build = |provider: QuotaApiProvider,
                 key_ref: &OptInProviderKeyRef,
                 cached: Option<&ProviderQuotaSnapshot>| {
        if !pro_allowed || !key_ref.enabled {
            return from_cached_snapshot(
                provider,
                key_ref,
                pro_allowed,
                cached,
                false,
                false,
                None,
            );
        }
        if network_requested {
            from_cached_snapshot(
                provider,
                key_ref,
                pro_allowed,
                cached,
                cached.is_some(),
                true,
                Some("Заблокировано режимом «СТОП СЕТИ» (kill switch).".to_string()),
            )
        } else {
            from_cached_snapshot(provider, key_ref, pro_allowed, cached, false, false, None)
        }
    };
    (
        build(
            QuotaApiProvider::Deepseek,
            &keys.deepseek,
            cache.deepseek.as_ref(),
        ),
        build(
            QuotaApiProvider::Openrouter,
            &keys.openrouter,
            cache.openrouter.as_ref(),
        ),
    )
}
