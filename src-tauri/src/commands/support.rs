//! Layer 3 Tauri commands for Zero-PII donation goal progress (`goal2.json`, legacy `goal1.json`).

use super::AppContext;
use crate::auditor::network::{NEUTRAL_USER_AGENT, build_route_client};
use crate::routing::{Route, RouteSelection, select_any_active_route};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tauri::Manager;

pub const GOAL1_STATUS_URL: &str = "https://zastava.site/status/goal1.json";
pub const GOAL2_STATUS_URL: &str = "https://zastava.site/status/goal2.json";
pub const GOAL_PROGRESS_TIMEOUT: Duration = Duration::from_secs(8);
const GOAL_PROGRESS_MAX_BYTES: usize = 16 * 1024;

/// Public Zero-PII progress payload for Goal #2 (`https://zastava.site/status/goal2.json`)
/// with backward-compatible defaults for legacy Goal #1 payloads.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GoalProgress {
    pub goal_id: String,
    pub target_rub: f64,
    pub raised_rub: f64,
    #[serde(default)]
    pub carryover_rub: u64,
    #[serde(default)]
    pub supporters: u64,
    pub guardians_count: u64,
    pub percent: f64,
    #[serde(default)]
    pub goal1_completed: bool,
    #[serde(default)]
    pub goal1_target_rub: u64,
    #[serde(default)]
    pub goal1_raised_rub: u64,
    #[serde(default)]
    pub updated_at: u64,
    pub updated_at_utc: String,
}

/// Parses and validates the public Goal #1 JSON schema, dropping any unexpected fields.
pub fn parse_goal_progress(raw: &str) -> Result<GoalProgress, String> {
    let mut parsed: GoalProgress =
        serde_json::from_str(raw).map_err(|_| "Некорректный формат прогресса цели".to_string())?;
    parsed.goal_id = parsed.goal_id.trim().to_string();
    parsed.updated_at_utc = parsed.updated_at_utc.trim().to_string();
    if parsed.goal_id.is_empty()
        || !parsed.target_rub.is_finite()
        || parsed.target_rub <= 0.0
        || !parsed.raised_rub.is_finite()
        || parsed.raised_rub < 0.0
        || !parsed.percent.is_finite()
        || parsed.percent < 0.0
        || parsed.updated_at_utc.is_empty()
    {
        return Err("Некорректные значения прогресса цели".to_string());
    }
    Ok(parsed)
}

async fn fetch_goal_progress_once(
    client: &reqwest::Client,
    url: &str,
) -> Result<GoalProgress, String> {
    let resp = client
        .get(url)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|_| "Не удалось загрузить прогресс цели".to_string())?;
    if !resp.status().is_success() {
        return Err(format!(
            "Сервер статуса цели вернул HTTP {}",
            resp.status().as_u16()
        ));
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|_| "Не удалось прочитать ответ прогресса цели".to_string())?;
    if bytes.len() > GOAL_PROGRESS_MAX_BYTES {
        return Err("Ответ прогресса цели превышает допустимый размер".to_string());
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| "Ответ прогресса цели не является UTF-8".to_string())?;
    parse_goal_progress(text)
}

/// Fetches Goal #1 progress using the direct/system client first, then falls back to `route`
/// (reusing [`build_route_client`] / `entry_client_builder_with`) on failure.
pub async fn fetch_goal_progress_with_route(
    url: &str,
    route: Option<&Route>,
    gateway_port: u16,
) -> Result<GoalProgress, String> {
    let direct_client = reqwest::Client::builder()
        .timeout(GOAL_PROGRESS_TIMEOUT)
        .user_agent(NEUTRAL_USER_AGENT)
        .build()
        .map_err(|_| "Не удалось создать HTTP-клиент".to_string())?;

    match fetch_goal_progress_once(&direct_client, url).await {
        Ok(progress) => Ok(progress),
        Err(direct_err) => {
            let Some(active_route) = route else {
                return Err(direct_err);
            };
            let route_client =
                build_route_client(active_route, gateway_port, GOAL_PROGRESS_TIMEOUT).await?;
            fetch_goal_progress_once(&route_client, url).await
        }
    }
}

/// Zero-PII GET `https://zastava.site/status/goal2.json` (8s timeout, direct -> active Route fallback).
#[tauri::command]
pub async fn fetch_goal_progress(app: tauri::AppHandle) -> Result<GoalProgress, String> {
    let gateway_port = app
        .try_state::<crate::proxy::ProxyManager>()
        .map(|pm| pm.server.bound_addr.port())
        .unwrap_or(0);
    let route = match app.try_state::<AppContext>() {
        Some(state) => {
            let data = state.get_data().await;
            match select_any_active_route(&data) {
                RouteSelection::Route(r) => Some(r),
                _ => None,
            }
        }
        None => None,
    };
    fetch_goal_progress_with_route(GOAL2_STATUS_URL, route.as_ref(), gateway_port).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::routing::{Entry, EntryProto};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn sample_route(port: u16) -> Route {
        Route {
            id: "r-test".to_string(),
            label: "Test".to_string(),
            country: Some("NL".to_string()),
            exit_ip: None,
            expires_at: None,
            tier: None,
            quota_gb: None,
            issued_at: None,
            sub_url: None,
            grace_extended: false,
            entries: vec![Entry {
                proto: EntryProto::Http,
                host: "127.0.0.1".to_string(),
                port,
                username: None,
                password: None,
                sni: None,
            }],
            raw_key: format!("http://127.0.0.1:{port}"),
            enabled: true,
            added_at: 0,
        }
    }

    #[test]
    fn parse_goal_progress_validates_zero_pii_schema_and_drops_extra_fields() {
        let raw = serde_json::json!({
            "goal_id": "goal1_apple_dev",
            "target_rub": 10000,
            "raised_rub": 7000,
            "supporters": 12,
            "guardians_count": 5,
            "percent": 70,
            "updated_at": 1796900400,
            "updated_at_utc": "2026-12-10T11:00:00Z",
            "unexpected_pii": "should_be_ignored"
        })
        .to_string();

        let parsed = parse_goal_progress(&raw).unwrap();
        assert_eq!(parsed.goal_id, "goal1_apple_dev");
        assert_eq!(parsed.target_rub, 10000.0);
        assert_eq!(parsed.raised_rub, 7000.0);
        assert_eq!(parsed.carryover_rub, 0);
        assert!(!parsed.goal1_completed);
        assert_eq!(parsed.goal1_target_rub, 0);
        assert_eq!(parsed.goal1_raised_rub, 0);
        assert_eq!(parsed.supporters, 12);
        assert_eq!(parsed.guardians_count, 5);
        assert_eq!(parsed.percent, 70.0);
        assert_eq!(parsed.updated_at, 1796900400);
        assert_eq!(parsed.updated_at_utc, "2026-12-10T11:00:00Z");

        let serialized = serde_json::to_value(&parsed).unwrap();
        assert!(serialized.get("unexpected_pii").is_none());
    }

    #[test]
    fn parse_goal_progress_deserializes_goal2_with_carryover_and_goal1_completed() {
        let raw = serde_json::json!({
            "goal_id": "goal2_win_signing",
            "target_rub": 15000,
            "raised_rub": 4500,
            "carryover_rub": 1200,
            "supporters": 8,
            "guardians_count": 4,
            "percent": 30,
            "goal1_completed": true,
            "goal1_target_rub": 10000,
            "goal1_raised_rub": 10000,
            "updated_at": 1797852600,
            "updated_at_utc": "2026-12-21T11:30:00Z",
            "tg_username": "@should_drop"
        })
        .to_string();

        let parsed = parse_goal_progress(&raw).unwrap();
        assert_eq!(parsed.goal_id, "goal2_win_signing");
        assert_eq!(parsed.target_rub, 15000.0);
        assert_eq!(parsed.raised_rub, 4500.0);
        assert_eq!(parsed.carryover_rub, 1200);
        assert_eq!(parsed.supporters, 8);
        assert_eq!(parsed.guardians_count, 4);
        assert_eq!(parsed.percent, 30.0);
        assert!(parsed.goal1_completed);
        assert_eq!(parsed.goal1_target_rub, 10000);
        assert_eq!(parsed.goal1_raised_rub, 10000);

        let serialized = serde_json::to_value(&parsed).unwrap();
        assert!(serialized.get("tg_username").is_none());
    }

    #[test]
    fn parse_goal_progress_rejects_invalid_values() {
        for bad in [
            "{}",
            r#"{"goal_id":"","target_rub":100,"raised_rub":0,"guardians_count":0,"percent":0,"updated_at_utc":"2026-01-01T00:00:00Z"}"#,
            r#"{"goal_id":"g","target_rub":0,"raised_rub":0,"guardians_count":0,"percent":0,"updated_at_utc":"2026-01-01T00:00:00Z"}"#,
            r#"{"goal_id":"g","target_rub":100,"raised_rub":-1,"guardians_count":0,"percent":0,"updated_at_utc":"2026-01-01T00:00:00Z"}"#,
            r#"{"goal_id":"g","target_rub":100,"raised_rub":10,"guardians_count":0,"percent":10,"updated_at_utc":""}"#,
        ] {
            assert!(parse_goal_progress(bad).is_err(), "must reject {bad}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn fetch_goal_progress_falls_back_to_active_route_on_direct_failure() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let body = serde_json::json!({
            "goal_id": "goal1_apple_dev",
            "target_rub": 10000,
            "raised_rub": 7490,
            "supporters": 9,
            "guardians_count": 4,
            "percent": 75,
            "updated_at": 1796900500,
            "updated_at_utc": "2026-12-10T11:01:40Z"
        })
        .to_string();

        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });

        // Closed port causes direct connection refusal -> triggers fallback via local HTTP proxy Route.
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);
        let dead_url = format!("http://127.0.0.1:{closed_port}/status/goal1.json");

        assert!(
            fetch_goal_progress_with_route(&dead_url, None, 0)
                .await
                .is_err()
        );

        let route = sample_route(proxy_addr.port());
        let ok = fetch_goal_progress_with_route(&dead_url, Some(&route), 0)
            .await
            .expect("route fallback must fetch goal1.json");
        assert_eq!(ok.raised_rub, 7490.0);
        assert_eq!(ok.supporters, 9);
        assert_eq!(ok.guardians_count, 4);
    }
}
