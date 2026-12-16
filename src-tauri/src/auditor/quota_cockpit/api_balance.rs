//! Pro-only, strictly opt-in API balance checks for DeepSeek and OpenRouter.
//! Performs ZERO network requests when `!pro_allowed`, when no key is configured, or when `include_network == false`.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::auditor::network::active_chained_proxy;
use crate::proxy::coverage::is_vpn_connected;
use crate::routing::RouteSelection;
use crate::state::{
    OptInProviderKeyRef, ProviderQuotaSnapshot, QuotaApiKeysState, QuotaCockpitCacheState,
};

use super::api_balance_providers::{fetch_deepseek_balance, fetch_openrouter_balance};
use super::secret_store::{QuotaApiProvider, load_quota_secret};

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
