//! Tests for Reset Radar, Plan ROI, corrupt history self-healing, and restart persistence.

use std::fs;

use tempfile::TempDir;

use crate::core::plan_roi::{
    PlanRoiVerdict, QUOTA_HISTORY_WINDOW_SECS, QuotaHistorySample, append_history_sample,
    compute_plan_roi,
};
use crate::core::reset_radar::{
    RESET_RADAR_CONFIRM_GAP_SECS, RESET_RADAR_PENDING_MAX_AGE_SECS, compute_anonymous_source_hash,
};
use crate::state::AppState;

use super::reset_radar_tracker::{
    QUOTA_HISTORY_CORRUPT_FILE_NAME, QUOTA_HISTORY_FILE_NAME, load_history_in,
    process_quota_readings_in,
};
use super::{AntigravityQuotaStatus, ClaudeQuotaStatus, CodexQuotaStatus};

fn codex_reading(used_pct: f64, resets_at: u64, expired: bool, plan: &str) -> CodexQuotaStatus {
    CodexQuotaStatus {
        installed_or_seen: true,
        plan_type: Some(plan.to_string()),
        primary_used_percent: Some(used_pct),
        primary_remaining_pct: Some(100.0 - used_pct),
        primary_resets_at: (!expired).then_some(resets_at),
        window_expired: expired,
        primary_window_expired: expired,
        ..Default::default()
    }
}

fn claude_reading(used_pct: f64, resets_at: u64, source: &str) -> ClaudeQuotaStatus {
    ClaudeQuotaStatus {
        installed_or_seen: true,
        orca_5h_used_pct: Some(used_pct),
        orca_5h_resets_at: Some(resets_at),
        orca_source: Some(source.to_string()),
        ..Default::default()
    }
}

#[tokio::test]
async fn reset_radar_filters_glitch_60_to_0_to_58_zero_events() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let codex_home = home.join(".codex");
    let state = AppState::load_or_default(tmp.path().join("state.json"));
    let t0 = 1_800_000_000u64;
    let reset_at = t0 + 7200;

    let r1 = process_quota_readings_in(
        &state,
        Some(tmp.path()),
        &home,
        &codex_home,
        &codex_reading(60.0, reset_at, false, "plus"),
        &ClaudeQuotaStatus::default(),
        &AntigravityQuotaStatus::default(),
        false,
        t0,
    )
    .await;
    assert!(r1.fired_events.is_empty());

    // Glitch reading 0% creates pending confirmation only.
    let r2 = process_quota_readings_in(
        &state,
        Some(tmp.path()),
        &home,
        &codex_home,
        &codex_reading(0.0, reset_at, false, "plus"),
        &ClaudeQuotaStatus::default(),
        &AntigravityQuotaStatus::default(),
        false,
        t0 + 60,
    )
    .await;
    assert!(r2.fired_events.is_empty());
    assert!(
        state
            .reset_radar_snapshot()
            .await
            .0
            .contains_key("codex:5h")
    );

    // Rebound to 58% clears pending and emits 0 events.
    let r3 = process_quota_readings_in(
        &state,
        Some(tmp.path()),
        &home,
        &codex_home,
        &codex_reading(58.0, reset_at, false, "plus"),
        &ClaudeQuotaStatus::default(),
        &AntigravityQuotaStatus::default(),
        false,
        t0 + 120,
    )
    .await;
    assert!(r3.fired_events.is_empty());
    assert!(state.reset_radar_snapshot().await.0.is_empty());
}

#[tokio::test]
async fn reset_radar_confirms_unexpected_reset_for_codex_and_claude_with_dedup() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let codex_home = home.join(".codex");
    let state = AppState::load_or_default(tmp.path().join("state.json"));
    let t0 = 1_800_000_000u64;
    let reset_at = t0 + 7200; // 2h ahead (> 1800s early margin)

    // Baseline 60% for both Codex and Claude.
    let _ = process_quota_readings_in(
        &state,
        Some(tmp.path()),
        &home,
        &codex_home,
        &codex_reading(60.0, reset_at, false, "pro"),
        &claude_reading(60.0, reset_at, "orca"),
        &AntigravityQuotaStatus::default(),
        false,
        t0,
    )
    .await;

    // First low observation (2%) -> pending only.
    let o1 = process_quota_readings_in(
        &state,
        Some(tmp.path()),
        &home,
        &codex_home,
        &codex_reading(2.0, reset_at, false, "pro"),
        &claude_reading(2.0, reset_at, "orca"),
        &AntigravityQuotaStatus::default(),
        false,
        t0 + 60,
    )
    .await;
    assert!(o1.fired_events.is_empty());

    // Too soon (< 30s gap) -> still pending.
    let o_early = process_quota_readings_in(
        &state,
        Some(tmp.path()),
        &home,
        &codex_home,
        &codex_reading(2.0, reset_at, false, "pro"),
        &claude_reading(2.0, reset_at, "orca"),
        &AntigravityQuotaStatus::default(),
        false,
        t0 + 60 + RESET_RADAR_CONFIRM_GAP_SECS - 1,
    )
    .await;
    assert!(o_early.fired_events.is_empty());

    // Confirmed (>= 30s gap) -> strictly 1 event for Codex and 1 for Claude.
    let o2 = process_quota_readings_in(
        &state,
        Some(tmp.path()),
        &home,
        &codex_home,
        &codex_reading(2.0, reset_at, false, "pro"),
        &claude_reading(2.0, reset_at, "orca"),
        &AntigravityQuotaStatus::default(),
        false,
        t0 + 60 + RESET_RADAR_CONFIRM_GAP_SECS,
    )
    .await;
    assert_eq!(o2.fired_events.len(), 2);
    assert!(o2.fired_events.iter().any(|e| e.provider == "codex"));
    assert!(o2.fired_events.iter().any(|e| e.provider == "claude"));

    // Subsequent poll for the same reset cycle is debounced -> 0 events.
    let o3 = process_quota_readings_in(
        &state,
        Some(tmp.path()),
        &home,
        &codex_home,
        &codex_reading(2.0, reset_at, false, "pro"),
        &claude_reading(2.0, reset_at, "orca"),
        &AntigravityQuotaStatus::default(),
        false,
        t0 + 180,
    )
    .await;
    assert!(o3.fired_events.is_empty());
}

#[tokio::test]
async fn reset_radar_persists_pending_across_restart_and_expires_after_45m() {
    let tmp = TempDir::new().unwrap();
    let state_path = tmp.path().join("state.json");
    let home = tmp.path().join("home");
    let codex_home = home.join(".codex");
    let t0 = 1_800_000_000u64;
    let reset_at = t0 + 7200;

    let state1 = AppState::load_or_default(state_path.clone());
    let _ = process_quota_readings_in(
        &state1,
        Some(tmp.path()),
        &home,
        &codex_home,
        &codex_reading(55.0, reset_at, false, "plus"),
        &ClaudeQuotaStatus::default(),
        &AntigravityQuotaStatus::default(),
        false,
        t0,
    )
    .await;
    let _ = process_quota_readings_in(
        &state1,
        Some(tmp.path()),
        &home,
        &codex_home,
        &codex_reading(1.0, reset_at, false, "plus"),
        &ClaudeQuotaStatus::default(),
        &AntigravityQuotaStatus::default(),
        false,
        t0 + 60,
    )
    .await;
    drop(state1);

    // Restart: reload state from disk; pending must survive.
    let state2 = AppState::load_or_default(state_path);
    assert!(
        state2
            .reset_radar_snapshot()
            .await
            .0
            .contains_key("codex:5h")
    );

    // Confirming past max_age (45m) silently drops pending with 0 events.
    let expired = process_quota_readings_in(
        &state2,
        Some(tmp.path()),
        &home,
        &codex_home,
        &codex_reading(1.0, reset_at, false, "plus"),
        &ClaudeQuotaStatus::default(),
        &AntigravityQuotaStatus::default(),
        false,
        t0 + 60 + RESET_RADAR_PENDING_MAX_AGE_SECS + 1,
    )
    .await;
    assert!(expired.fired_events.is_empty());
    assert!(state2.reset_radar_snapshot().await.0.is_empty());
}

#[tokio::test]
async fn reset_radar_source_hash_switch_drops_pending_and_prevents_false_reset() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let codex_home_a = home.join(".codex-a");
    let codex_home_b = home.join(".codex-b");
    let state = AppState::load_or_default(tmp.path().join("state.json"));
    let t0 = 1_800_000_000u64;
    let reset_at = t0 + 7200;

    let _ = process_quota_readings_in(
        &state,
        Some(tmp.path()),
        &home,
        &codex_home_a,
        &codex_reading(70.0, reset_at, false, "pro"),
        &ClaudeQuotaStatus::default(),
        &AntigravityQuotaStatus::default(),
        false,
        t0,
    )
    .await;
    let _ = process_quota_readings_in(
        &state,
        Some(tmp.path()),
        &home,
        &codex_home_a,
        &codex_reading(1.0, reset_at, false, "pro"),
        &ClaudeQuotaStatus::default(),
        &AntigravityQuotaStatus::default(),
        false,
        t0 + 60,
    )
    .await;
    assert!(
        state
            .reset_radar_snapshot()
            .await
            .0
            .contains_key("codex:5h")
    );

    // Account switch (different codex_home -> different source_hash) drops pending with 0 events.
    let switched = process_quota_readings_in(
        &state,
        Some(tmp.path()),
        &home,
        &codex_home_b,
        &codex_reading(1.0, reset_at, false, "pro"),
        &ClaudeQuotaStatus::default(),
        &AntigravityQuotaStatus::default(),
        false,
        t0 + 120,
    )
    .await;
    assert!(switched.fired_events.is_empty());
    assert!(state.reset_radar_snapshot().await.0.is_empty());

    // Hash must never expose raw paths or identifiers.
    let h = compute_anonymous_source_hash(&["codex", "/Users/alice/.codex", "alice@example.com"]);
    assert!(!h.contains("alice") && !h.contains(".codex") && h.len() == 64);
}

#[tokio::test]
async fn reset_radar_ignores_expired_window_and_past_scheduled_reset() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let codex_home = home.join(".codex");
    let state = AppState::load_or_default(tmp.path().join("state.json"));
    let t0 = 1_800_000_000u64;

    let _ = process_quota_readings_in(
        &state,
        Some(tmp.path()),
        &home,
        &codex_home,
        &codex_reading(80.0, t0 + 7200, false, "pro"),
        &ClaudeQuotaStatus::default(),
        &AntigravityQuotaStatus::default(),
        false,
        t0,
    )
    .await;

    // window_expired == true -> 0 events.
    let r_exp = process_quota_readings_in(
        &state,
        Some(tmp.path()),
        &home,
        &codex_home,
        &codex_reading(0.0, 0, true, "pro"),
        &ClaudeQuotaStatus::default(),
        &AntigravityQuotaStatus::default(),
        false,
        t0 + 60,
    )
    .await;
    assert!(r_exp.fired_events.is_empty());

    // scheduled_reset_at <= measured_at -> 0 events.
    let r_past = process_quota_readings_in(
        &state,
        Some(tmp.path()),
        &home,
        &codex_home,
        &codex_reading(0.0, t0 + 50, false, "pro"),
        &ClaudeQuotaStatus::default(),
        &AntigravityQuotaStatus::default(),
        false,
        t0 + 60,
    )
    .await;
    assert!(r_past.fired_events.is_empty());
}

#[test]
fn plan_roi_computes_all_four_verdicts() {
    let now = 1_800_500_000u64;
    let src = "hash1".to_string();
    let push_win = |samples: &mut Vec<QuotaHistorySample>, end_ago_h: u64, used: f64| {
        let reset = now - end_ago_h * 3600;
        let ts = reset - 1800;
        append_history_sample(
            samples,
            QuotaHistorySample {
                ts_utc: ts,
                provider: "codex".to_string(),
                window_kind: "5h".to_string(),
                source_hash: src.clone(),
                used_pct: used,
                scheduled_reset_at_utc: Some(reset),
            },
            true,
            now,
        );
    };

    // 1. CollectingData (< 3 completed windows AND < 5 days).
    let mut s1 = Vec::new();
    push_win(&mut s1, 2, 40.0);
    push_win(&mut s1, 8, 50.0);
    let v1 = compute_plan_roi("codex", &s1, now);
    assert_eq!(v1.verdict, PlanRoiVerdict::CollectingData);
    assert!(v1.label.contains("Копим данные:"));

    // 2. HittingCeiling (>= 3 hits >= 90%).
    let mut s2 = Vec::new();
    for (h, u) in [(2, 95.0), (8, 92.0), (14, 98.0), (20, 40.0)] {
        push_win(&mut s2, h, u);
    }
    let v2 = compute_plan_roi("codex", &s2, now);
    assert_eq!(v2.verdict, PlanRoiVerdict::HittingCeiling);
    assert_eq!(v2.label, "Часто упираетесь в 5ч-потолок");

    // 3. OverpayingReserve (idle_share >= 60% && avg_unused >= 55%).
    let mut s3 = Vec::new();
    for (h, u) in [(2, 10.0), (8, 15.0), (14, 20.0), (20, 50.0)] {
        push_win(&mut s3, h, u);
    }
    let v3 = compute_plan_roi("codex", &s3, now);
    assert_eq!(v3.verdict, PlanRoiVerdict::OverpayingReserve);
    assert_eq!(
        v3.label,
        "Есть запас — возможно хватит более простого тарифа"
    );

    // 4. Optimal.
    let mut s4 = Vec::new();
    for (h, u) in [(2, 55.0), (8, 65.0), (14, 70.0), (20, 60.0)] {
        push_win(&mut s4, h, u);
    }
    let v4 = compute_plan_roi("codex", &s4, now);
    assert_eq!(v4.verdict, PlanRoiVerdict::Optimal);
    assert_eq!(v4.label, "Тариф оптимален");

    // Old entry (> 30d) is pruned on append.
    let mut s_prune = vec![QuotaHistorySample {
        ts_utc: now - QUOTA_HISTORY_WINDOW_SECS - 10,
        provider: "codex".to_string(),
        window_kind: "5h".to_string(),
        source_hash: src.clone(),
        used_pct: 50.0,
        scheduled_reset_at_utc: None,
    }];
    push_win(&mut s_prune, 2, 30.0);
    assert_eq!(s_prune.len(), 1);
}

#[test]
fn corrupt_quota_history_is_quarantined_and_starts_clean() {
    let tmp = TempDir::new().unwrap();
    let hist = tmp.path().join(QUOTA_HISTORY_FILE_NAME);
    fs::write(&hist, b"{not valid json!!!").unwrap();

    let samples = load_history_in(tmp.path());
    assert!(samples.is_empty());
    assert!(!hist.exists());
    assert!(tmp.path().join(QUOTA_HISTORY_CORRUPT_FILE_NAME).exists());
}
