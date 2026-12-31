use super::*;
use crate::auditor::network::current_timestamp;

fn sample_tel(country: &str, tz: Option<&str>) -> auditor::NetworkTelemetry {
    auditor::NetworkTelemetry {
        ip: "198.51.100.42".to_string(),
        country_code: country.to_string(),
        hostname: None,
        asn: Some(396356),
        org: Some("Latitude.sh".to_string()),
        isp: Some("Latitude.sh".to_string()),
        timezone: tz.map(str::to_string),
        resolved_at: current_timestamp(),
    }
}

#[tokio::test]
async fn resolve_os_tz_target_cached_prefers_live_exit_over_stale_synced_tz() {
    let tmp = tempfile::tempdir().unwrap();
    let state = state::AppState::load_or_default(tmp.path().join("state.json"));
    state
        .set_synced_ai_timezone(Some("Europe/Amsterdam".to_string()))
        .await
        .unwrap();
    let auditor = auditor::Auditor::new().unwrap();
    auditor
        .resolver
        .set_cached(sample_tel("US", Some("America/New_York")))
        .await;

    let resolved = resolve_os_tz_target_cached(&state, &auditor, None).await;
    assert_eq!(resolved.as_deref(), Some("America/New_York"));
}

#[tokio::test]
async fn resolve_os_tz_target_cached_does_not_reuse_stale_tz_when_live_exit_has_no_tz() {
    let tmp = tempfile::tempdir().unwrap();
    let state = state::AppState::load_or_default(tmp.path().join("state.json"));
    state
        .set_synced_ai_timezone(Some("Europe/Amsterdam".to_string()))
        .await
        .unwrap();
    let auditor = auditor::Auditor::new().unwrap();
    auditor.resolver.set_cached(sample_tel("US", None)).await;

    let resolved = resolve_os_tz_target_cached(&state, &auditor, None).await;
    assert_eq!(resolved, None);

    let err = resolve_os_tz_target(&state, &auditor, None)
        .await
        .expect_err("must not blindly return stale Europe/Amsterdam for live US exit without TZ");
    assert!(!err.contains("Europe/Amsterdam"));

    let sync_tz = sync_tz_for(true, &state, &auditor).await;
    assert_eq!(sync_tz, None);
}

#[tokio::test]
async fn apply_synced_and_restored_os_tz_updates_state_and_cli_atomically() {
    let tmp = tempfile::tempdir().unwrap();
    let state = state::AppState::load_or_default(tmp.path().join("state.json"));
    state
        .set_synced_ai_timezone(Some("Europe/Stockholm".to_string()))
        .await
        .unwrap();

    let synced_status = os_tz::OsTzSyncStatus {
        synced: true,
        current_os_tz: Some("Europe/London".to_string()),
        original_os_tz: Some("Europe/Moscow".to_string()),
        synced_target_tz: Some("Europe/London".to_string()),
        auto_restore_pending: false,
        already_matches_target: false,
        target_tz: Some("Europe/London".to_string()),
    };

    let mut applied_calls: Vec<Option<String>> = Vec::new();
    apply_synced_os_tz_state_with(&state, &synced_status, "Europe/London", |_mode, tz| {
        applied_calls.push(tz.map(str::to_string));
        sysproxy::CliApplied {
            ok: true,
            ..Default::default()
        }
    })
    .await;

    let after_sync = state.get_data().await;
    assert_eq!(
        after_sync.synced_ai_timezone.as_deref(),
        Some("Europe/London")
    );
    assert!(after_sync.sync_ai_tz_enabled);
    assert_eq!(after_sync.home_tz(), Some("Europe/Moscow"));
    assert_eq!(applied_calls, vec![Some("Europe/London".to_string())]);

    let mut restore_calls: Vec<Option<String>> = Vec::new();
    apply_restored_os_tz_state_with(&state, |_mode, tz| {
        restore_calls.push(tz.map(str::to_string));
        sysproxy::CliApplied {
            ok: true,
            ..Default::default()
        }
    })
    .await;

    let after_restore = state.get_data().await;
    assert_eq!(after_restore.synced_ai_timezone, None);
    assert!(!after_restore.sync_ai_tz_enabled);
    assert_eq!(restore_calls, vec![None]);
}
