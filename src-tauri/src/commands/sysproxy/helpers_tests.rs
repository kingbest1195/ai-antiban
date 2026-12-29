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
