//! HTTP clients and balance fetchers for DeepSeek and OpenRouter (`quota_cockpit`).

use std::time::Duration;

use crate::auditor::network::{
    NEUTRAL_USER_AGENT, active_chained_proxy, build_chained_probe_client, build_route_client,
};
use crate::proxy::coverage::is_vpn_connected;
use crate::routing::Route;
use crate::state::ProviderQuotaSnapshot;

use super::api_balance::ApiBalanceStatus;

const API_BALANCE_TIMEOUT: Duration = Duration::from_secs(5);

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

pub(super) async fn fetch_deepseek_balance(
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

pub(super) async fn fetch_openrouter_balance(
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
