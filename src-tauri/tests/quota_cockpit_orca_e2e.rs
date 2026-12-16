//! E2E tests for Orca-Zastava quota alignment: Codex Orca cache merge, expired window resets,
//! glitchy-zero filtering, and rollout reset handling.

#[path = "quota_cockpit_e2e_support/mod.rs"]
mod support;

use std::fs;

use support::{make_cockpit_env, write_codex_rollout};
use tempfile::TempDir;
use zastava_lib::auditor::quota_cockpit::codex::scan_codex_quota_in;
use zastava_lib::auditor::quota_cockpit::orca_cache::{
    read_orca_usage_from_path, resolve_orca_readings_paths_for,
};
use zastava_lib::commands::quota_cockpit::get_quota_cockpit_snapshot_with_env;
use zastava_lib::state::AppState;

#[test]
fn orca_cache_parses_codex_resets_expired_windows_and_filters_glitchy_zeros() {
    let tmp = TempDir::new().unwrap();
    let now = 1_797_428_000u64;
    let orca_path = resolve_orca_readings_paths_for(Some(tmp.path()), None, "macos")
        .into_iter()
        .next()
        .unwrap();
    fs::create_dir_all(orca_path.parent().unwrap()).unwrap();

    let payload = serde_json::json!({
        "version": 1,
        "series": {
            "local|codex|default|session": {
                "windowMinutes": 300,
                "points": [[now - 90, 24.0, now + 7_200]]
            },
            "local|codex|default|weekly": {
                "windowMinutes": 10080,
                "points": [[now - 90, 48.0, now + 300_000]]
            },
            "local|antigravity|p1|gemini-5h": {
                "windowMinutes": 300,
                "points": [[now - 18_500, 62.0, now - 30]]
            },
            "local|antigravity|p1|gemini-weekly": {
                "windowMinutes": 10080,
                "points": [
                    [now - 900, 75.0, now + 400_000],
                    [now - 300, 81.0, now + 400_040],
                    [now - 60, 0.0, now + 400_000]
                ]
            },
            "local|claude|default|session": {
                "windowMinutes": 300,
                "points": [[now - 18_500, 40.0, now - 20]]
            },
            "local|claude|default|weekly": {
                "windowMinutes": 10080,
                "points": [[now - 120, 52.0, now + 200_000]]
            }
        }
    });
    fs::write(&orca_path, payload.to_string()).unwrap();

    let parsed = read_orca_usage_from_path(&orca_path, now).expect("parsed orca cache");
    let codex = parsed.codex.expect("codex cache present");
    assert_eq!(codex.updated_at, Some(now - 90));
    assert_eq!(codex.session.as_ref().map(|w| w.used_pct), Some(24.0));
    assert_eq!(
        codex.session.as_ref().and_then(|w| w.resets_at),
        Some(now + 7_200)
    );
    assert_eq!(codex.weekly.as_ref().map(|w| w.used_pct), Some(48.0));

    let ag = parsed.antigravity.expect("ag cache present");
    assert_eq!(ag.updated_at, Some(now - 300));
    let g5 = ag
        .gemini_5h
        .expect("expired gemini-5h preserved as 0% reset window");
    assert_eq!(g5.used_pct, 0.0);
    assert_eq!(g5.resets_at, None);
    let g7 = ag.gemini_7d.expect("gemini-weekly glitchy zero recovered");
    assert_eq!(g7.used_pct, 81.0);
    assert_eq!(g7.resets_at, Some(now + 400_040));

    let claude = parsed.claude.expect("claude cache present");
    assert_eq!(claude.updated_at, Some(now - 120));
    assert_eq!(claude.pct_5h, Some(0.0));
    assert_eq!(claude.resets_5h, None);
    assert_eq!(claude.pct_7d, Some(52.0));
}

#[test]
fn codex_rollout_resets_expired_primary_and_secondary_windows_to_zero() {
    let tmp = TempDir::new().unwrap();
    let now = 1_797_350_000u64;
    let dir = tmp.path().join("sessions/2026/12/16");
    fs::create_dir_all(&dir).unwrap();
    let file_path = dir.join("rollout-2026-12-16T10-00-00-expired.jsonl");
    let event = serde_json::json!({
        "timestamp": "2026-12-16T10:00:00Z",
        "type": "event_msg",
        "payload": {
            "type": "token_count",
            "rate_limits": {
                "primary": { "used_percent": 73.0, "window_minutes": 300, "resets_at": now - 15 },
                "secondary": { "used_percent": 91.0, "window_minutes": 10080, "resets_at": now - 5 },
                "credits": { "has_credits": true, "unlimited": false, "balance": "9.75" },
                "plan_type": "plus"
            }
        }
    });
    fs::write(&file_path, format!("{event}\n")).unwrap();

    let parsed = scan_codex_quota_in(tmp.path(), now);
    assert!(parsed.installed_or_seen);
    assert!(parsed.window_expired);
    assert_eq!(parsed.primary_used_percent, Some(0.0));
    assert_eq!(parsed.primary_remaining_pct, Some(100.0));
    assert_eq!(parsed.primary_resets_at, None);
    assert_eq!(parsed.primary_reset_in_secs, None);
    assert_eq!(parsed.secondary_used_percent, Some(0.0));
    assert_eq!(parsed.secondary_remaining_pct, Some(100.0));
    assert_eq!(parsed.secondary_resets_at, None);
    assert_eq!(parsed.secondary_reset_in_secs, None);
    assert_eq!(parsed.plan_type.as_deref(), Some("plus"));
    assert_eq!(parsed.credits_balance, Some(9.75));
}

#[tokio::test]
async fn snapshot_merges_fresher_orca_codex_without_losing_plan_type_or_credits() {
    let tmp = TempDir::new().unwrap();
    let state = AppState::load_or_default(tmp.path().join("state.json"));
    // Rollout event timestamp in write_codex_rollout is 2026-12-15T16:10:00Z = 1797351000
    let now = 1_797_355_000u64;
    write_codex_rollout(&tmp.path().join(".codex"), 4, 16.0, now - 60); // expired primary!

    let orca_path = resolve_orca_readings_paths_for(Some(tmp.path()), None, std::env::consts::OS)
        .into_iter()
        .next()
        .unwrap();
    fs::create_dir_all(orca_path.parent().unwrap()).unwrap();
    let orca_payload = serde_json::json!({
        "version": 1,
        "series": {
            "local|codex|default|session": { "windowMinutes": 300, "points": [[now - 30, 31.0, now + 14_400]] },
            "local|codex|default|weekly": { "windowMinutes": 10080, "points": [[now - 30, 55.0, now + 450_000]] }
        }
    });
    fs::write(&orca_path, orca_payload.to_string()).unwrap();

    let env = make_cockpit_env(tmp.path(), "http://127.0.0.1:9", vec![], now);
    let snap = get_quota_cockpit_snapshot_with_env(&state, None, false, &env)
        .await
        .unwrap();

    assert!(snap.codex.installed_or_seen);
    assert_eq!(snap.codex.primary_used_percent, Some(31.0));
    assert_eq!(snap.codex.primary_remaining_pct, Some(69.0));
    assert_eq!(snap.codex.primary_resets_at, Some(now + 14_400));
    assert_eq!(snap.codex.secondary_used_percent, Some(55.0));
    assert_eq!(snap.codex.secondary_resets_at, Some(now + 450_000));
    assert_eq!(snap.codex.updated_at, Some(now - 30));
    assert!(!snap.codex.window_expired);
    assert_eq!(snap.codex.plan_type.as_deref(), Some("plus"));
    assert_eq!(snap.codex.credits_balance, Some(12.5));
}
