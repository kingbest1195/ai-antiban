//! End-to-End tests for F0.5 Client GuardBridge Quota Alert Hygiene.

#[path = "quota_cockpit_e2e_support/mod.rs"]
mod support;

use std::fs;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use support::{MockHttpServer, activate_pro_in_state, write_codex_rollout};
use tempfile::TempDir;
use zastava_lib::auditor::quota_cockpit::FIVE_HOURS_SECS;
use zastava_lib::auditor::quota_cockpit::antigravity::{
    AntigravityQuotaStatus, scan_antigravity_quota_in,
};
use zastava_lib::auditor::quota_cockpit::codex::CodexQuotaStatus;
use zastava_lib::auditor::quota_cockpit::orca_cache::resolve_orca_readings_paths_for;
use zastava_lib::guard_bridge::quota_alerts::{
    AG_429_ALERT_DEBOUNCE_SECS, QUOTA_ALERT_DEBOUNCE_SECS, check_periodic_quota_alerts_in,
    evaluate_quota_alerts_with,
};
use zastava_lib::proxy::NetworkGuard;
use zastava_lib::state::AppState;

async fn make_paired_pro_state(dir: &TempDir, base_url: &str, now: u64) -> AppState {
    let state = AppState::load_or_default(dir.path().join("state.json"));
    let mut w = state.write().await;
    w.v42.guard_bridge.enabled = true;
    w.v42.guard_bridge.endpoint_url = base_url.to_string();
    w.v42.guard_bridge.device_token_enc = Some("dev-tok-f05".to_string());
    activate_pro_in_state(&mut w, now);
    drop(w);
    state
}

#[tokio::test(flavor = "multi_thread")]
async fn f05_codex_reset_never_fires_without_prior_codex_low() {
    let tmp = TempDir::new().unwrap();
    let now = 1_797_350_000u64;
    let gb_srv = MockHttpServer::start(|_, _| (200, r#"{"ok":true}"#.to_string()));
    let state = make_paired_pro_state(&tmp, &gb_srv.base_url, now).await;
    let guard = NetworkGuard::new();

    let codex_100 = CodexQuotaStatus {
        installed_or_seen: true,
        primary_remaining_pct: Some(100.0),
        ..Default::default()
    };
    let ag_ok = AntigravityQuotaStatus::default();

    // Even when prev_codex_remaining was < 99.5 (e.g. 85.0%), NO codex_reset may fire unless
    // alerts_state.codex_low is Some(_).
    let sent =
        evaluate_quota_alerts_with(&state, &guard, &codex_100, &ag_ok, Some(85.0), 0, now).await;
    assert!(sent.is_empty(), "false codex_reset fired: {sent:?}");
    assert_eq!(gb_srv.hit_count(), 0);

    // After an actual codex_low (< 15%), subsequent 100% triggers codex_reset exactly once.
    let codex_low = CodexQuotaStatus {
        installed_or_seen: true,
        primary_remaining_pct: Some(10.0),
        ..Default::default()
    };
    assert_eq!(
        evaluate_quota_alerts_with(&state, &guard, &codex_low, &ag_ok, None, 0, now).await,
        vec!["codex_low"]
    );
    assert_eq!(
        evaluate_quota_alerts_with(&state, &guard, &codex_100, &ag_ok, Some(10.0), 0, now + 60)
            .await,
        vec!["codex_reset"]
    );
    assert_eq!(gb_srv.hit_count(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn f05_ag_429_debounce_is_6h_strictly_above_5h_while_codex_stays_4h() {
    assert_eq!(QUOTA_ALERT_DEBOUNCE_SECS, 4 * 3600);
    assert_eq!(AG_429_ALERT_DEBOUNCE_SECS, 6 * 3600);
    assert!(std::hint::black_box(AG_429_ALERT_DEBOUNCE_SECS) > FIVE_HOURS_SECS);

    let tmp = TempDir::new().unwrap();
    let now = 1_797_350_000u64;
    let gb_srv = MockHttpServer::start(|_, _| (200, r#"{"ok":true}"#.to_string()));
    let state = make_paired_pro_state(&tmp, &gb_srv.base_url, now).await;
    let guard = NetworkGuard::new();

    let codex_low = CodexQuotaStatus {
        installed_or_seen: true,
        primary_remaining_pct: Some(12.0),
        ..Default::default()
    };
    let ag_429 = AntigravityQuotaStatus {
        installed_or_seen: true,
        rate_limited: true,
        ..Default::default()
    };

    assert_eq!(
        evaluate_quota_alerts_with(&state, &guard, &codex_low, &ag_429, None, 0, now).await,
        vec!["codex_low", "ag_429"]
    );
    assert_eq!(gb_srv.hit_count(), 2);

    // At +4h: codex_low fires again, ag_429 stays debounced!
    assert_eq!(
        evaluate_quota_alerts_with(
            &state,
            &guard,
            &codex_low,
            &ag_429,
            None,
            0,
            now + QUOTA_ALERT_DEBOUNCE_SECS,
        )
        .await,
        vec!["codex_low"]
    );
    assert_eq!(gb_srv.hit_count(), 3);

    // At +5h + 1s (past FIVE_HOURS_SECS): ag_429 MUST STILL be debounced.
    assert!(
        evaluate_quota_alerts_with(
            &state,
            &guard,
            &CodexQuotaStatus::default(),
            &ag_429,
            None,
            0,
            now + FIVE_HOURS_SECS + 1,
        )
        .await
        .is_empty()
    );
    assert_eq!(gb_srv.hit_count(), 3);

    // At +6h: ag_429 can fire again.
    assert_eq!(
        evaluate_quota_alerts_with(
            &state,
            &guard,
            &CodexQuotaStatus::default(),
            &ag_429,
            None,
            0,
            now + AG_429_ALERT_DEBOUNCE_SECS,
        )
        .await,
        vec!["ag_429"]
    );
    assert_eq!(gb_srv.hit_count(), 4);
}

#[test]
fn f05_cli_log_non_429_append_and_mtime_bump_do_not_extend_429_window() {
    let tmp = TempDir::new().unwrap();
    let cli_dir = tmp.path().join(".gemini").join("antigravity-cli");
    fs::create_dir_all(&cli_dir).unwrap();
    let log_path = cli_dir.join("cli.log");

    let t_429 = chrono::DateTime::parse_from_rfc3339("2026-12-15T12:00:00Z")
        .unwrap()
        .timestamp() as u64;

    // 1. Write timestamped 429 line -> active 1h later.
    let initial = [
        "2026-12-15T12:00:00Z http error status=429 Resource Exhausted",
        "un-timestamped stack line",
    ]
    .join("\n");
    fs::write(&log_path, format!("{initial}\n")).unwrap();
    let ag_1h = scan_antigravity_quota_in(tmp.path(), t_429 + 3600);
    assert!(ag_1h.rate_limited);
    assert_eq!(ag_1h.last_429_at, Some(t_429));

    // 2. Append unrelated non-429 lines 6h later and advance mtime -> must NOT extend 429 window!
    let t_6h = t_429 + 6 * 3600;
    let appended = format!(
        "{initial}\n2026-12-15T18:00:00Z info heartbeat ok\n2026-12-15T18:01:00Z model=\"gemini-4\"\n"
    );
    fs::write(&log_path, appended).unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&log_path)
        .unwrap()
        .set_modified(UNIX_EPOCH + Duration::from_secs(t_6h))
        .unwrap();

    let ag_6h = scan_antigravity_quota_in(tmp.path(), t_6h);
    assert_eq!(ag_6h.last_429_at, Some(t_429));
    assert!(!ag_6h.rate_limited);

    // 3. A 429 line with NO timestamp anywhere before it must NOT adopt file mtime!
    fs::write(
        &log_path,
        "http error status=429 without any timestamp\n2026-12-15T18:00:00Z ok\n",
    )
    .unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&log_path)
        .unwrap()
        .set_modified(SystemTime::now())
        .unwrap();
    let ag_no_ts = scan_antigravity_quota_in(tmp.path(), t_6h);
    assert_eq!(ag_no_ts.last_429_at, None);
    assert!(!ag_no_ts.rate_limited);
}

#[tokio::test(flavor = "multi_thread")]
async fn f05_concurrent_toctou_evaluate_quota_alerts_sends_strictly_one_event_and_rolls_back_on_fail()
 {
    let tmp = TempDir::new().unwrap();
    let now = 1_797_350_000u64;

    // 1. Rollback on send failure: closed local port forces send_event Err.
    let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_port = dead.local_addr().unwrap().port();
    drop(dead);
    let state_fail =
        make_paired_pro_state(&tmp, &format!("http://127.0.0.1:{dead_port}"), now).await;
    let guard = Arc::new(NetworkGuard::new());
    let codex_low = CodexQuotaStatus {
        installed_or_seen: true,
        primary_remaining_pct: Some(8.0),
        ..Default::default()
    };
    let ag_429 = AntigravityQuotaStatus {
        installed_or_seen: true,
        rate_limited: true,
        ..Default::default()
    };
    let failed_sent =
        evaluate_quota_alerts_with(&state_fail, &guard, &codex_low, &ag_429, None, 0, now).await;
    assert!(failed_sent.is_empty());
    let after_fail = state_fail.get_data().await;
    assert_eq!(after_fail.v43.last_quota_alerts.codex_low, None);
    assert_eq!(after_fail.v43.last_quota_alerts.ag_429, None);

    // 2. Concurrent race (8 callers) against slow mock server sends strictly 1 codex_low + 1 ag_429.
    let gb_srv = MockHttpServer::start(|_, _| {
        std::thread::sleep(Duration::from_millis(60));
        (200, r#"{"ok":true}"#.to_string())
    });
    let tmp2 = TempDir::new().unwrap();
    let state = Arc::new(make_paired_pro_state(&tmp2, &gb_srv.base_url, now).await);

    let mut handles = Vec::new();
    for _ in 0..8 {
        let s = Arc::clone(&state);
        let g = Arc::clone(&guard);
        let c = codex_low.clone();
        let a = ag_429.clone();
        handles.push(tokio::spawn(async move {
            evaluate_quota_alerts_with(&s, &g, &c, &a, None, 0, now).await
        }));
    }
    let mut total_sent = 0usize;
    for h in handles {
        total_sent += h.await.unwrap().len();
    }
    assert_eq!(
        total_sent, 2,
        "must dispatch strictly 1 codex_low + 1 ag_429"
    );
    assert_eq!(gb_srv.hit_count(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn f05_check_periodic_quota_alerts_unifies_orca_codex_cache_with_snapshot() {
    let tmp = TempDir::new().unwrap();
    let now = 1_797_355_000u64;
    let codex_home = tmp.path().join(".codex");
    // Rollout is expired (100% remaining), while fresh Orca cache reports 91% used (9% remaining).
    write_codex_rollout(&codex_home, 4, 16.0, now - 60);

    let orca_path = resolve_orca_readings_paths_for(Some(tmp.path()), None, std::env::consts::OS)
        .into_iter()
        .next()
        .unwrap();
    fs::create_dir_all(orca_path.parent().unwrap()).unwrap();
    let orca_payload = serde_json::json!({
        "version": 1,
        "series": {
            "local|codex|default|session": { "windowMinutes": 300, "points": [[now - 20, 91.0, now + 7200]] },
            "local|codex|default|weekly": { "windowMinutes": 10080, "points": [[now - 20, 40.0, now + 300_000]] }
        }
    });
    fs::write(&orca_path, orca_payload.to_string()).unwrap();

    let gb_srv = MockHttpServer::start(|_, _| (200, r#"{"ok":true}"#.to_string()));
    let state = make_paired_pro_state(&tmp, &gb_srv.base_url, now).await;
    let guard = NetworkGuard::new();

    check_periodic_quota_alerts_in(&state, &guard, tmp.path().to_path_buf(), codex_home, 0, now)
        .await;

    assert_eq!(
        gb_srv.hit_count(),
        1,
        "Orca Codex 9% remaining must trigger codex_low in periodic scan"
    );
    let data = state.get_data().await;
    assert_eq!(data.v43.last_quota_alerts.codex_low, Some(now));
    assert_eq!(
        data.v43
            .quota_cockpit_cache
            .codex
            .as_ref()
            .and_then(|c| c.remaining_pct),
        Some(9.0)
    );
}
