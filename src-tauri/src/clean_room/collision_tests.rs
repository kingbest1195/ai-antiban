use super::detector::{DetectorInput, run_clean_room_audit_with};
use super::tests::{FakeDetectorEnv, sample_report};
use super::{CleanRoomFinding, TraceSeverity};
use crate::auditor::geo_matrix::ProviderId;
use crate::state::{AppStateData, CleanProfileStatus, CleanRoomProfile};
use std::collections::HashSet;

fn empty_env() -> FakeDetectorEnv {
    FakeDetectorEnv {
        existing: HashSet::new(),
        running: vec![],
        browsers: vec![],
        claude_dirs: vec![],
        chatgpt_dirs: vec![],
        cursor_dirs: vec![],
        windows: false,
    }
}

#[test]
fn ip_collision_finding_includes_conflicting_room_metadata_without_weakening_gate() {
    let mut state = AppStateData::default();
    state.clean_room.profiles.push(CleanRoomProfile {
        id: "cr-main-1".to_string(),
        label: "Основная комната".to_string(),
        provider: "anthropic".to_string(),
        browser_engine: "chrome".to_string(),
        bound_route_id: Some("r1".to_string()),
        last_exit_ip: Some("203.0.113.55".to_string()),
        last_exit_country: Some("NL".to_string()),
        status: CleanProfileStatus::Ready,
        created_at: 1_700_000_000,
        last_opened_at: Some(1_700_000_080),
        warmup_started_at: None,
        launchpad_step: 1,
        completed_checklist: vec![],
        post_payment_quarantine: None,
    });

    let report = sample_report("203.0.113.55", "NL", Some("Europe/Amsterdam"));
    let env = empty_env();

    // Even when target_provider is Gemini (different from Anthropic), gate MUST still block
    // ("1 комната = 1 IP для всех AI сразу") and surface conflict metadata of `cr-main-1`.
    let audit = run_clean_room_audit_with(
        &env,
        &DetectorInput {
            target_provider: ProviderId::Gemini,
            target_profile_id: Some("cr-second-2"),
            risk_report: Some(&report),
            audit_error: None,
            state_data: &state,
            claude_profiles: &[],
            os_tz: Some("Europe/Amsterdam"),
            now_secs: 1_700_000_500,
        },
    );

    assert!(!audit.ready_to_launch);
    assert_eq!(audit.critical_count, 1);

    let f: &CleanRoomFinding = audit
        .findings
        .iter()
        .find(|item| item.id == "ip_used_by_other_profile")
        .expect("ip_used_by_other_profile finding");
    assert_eq!(f.severity, TraceSeverity::Critical);
    assert_eq!(f.conflict_profile_id.as_deref(), Some("cr-main-1"));
    assert_eq!(
        f.conflict_profile_label.as_deref(),
        Some("Основная комната")
    );
    assert_eq!(f.last_opened_at, Some(1_700_000_080));
    assert!(f.detail.contains("Основная комната"));
}

#[test]
fn ip_collision_preserves_none_last_opened_at_when_room_never_opened() {
    let mut state = AppStateData::default();
    state.clean_room.profiles.push(CleanRoomProfile {
        id: "cr-unused".to_string(),
        label: "Неиспользованная".to_string(),
        provider: "openai".to_string(),
        browser_engine: "chrome".to_string(),
        bound_route_id: None,
        last_exit_ip: Some("198.51.100.77".to_string()),
        last_exit_country: Some("DE".to_string()),
        status: CleanProfileStatus::Active,
        created_at: 1_700_000_100,
        last_opened_at: None,
        warmup_started_at: None,
        launchpad_step: 1,
        completed_checklist: vec![],
        post_payment_quarantine: None,
    });

    let report = sample_report("198.51.100.77", "DE", Some("Europe/Berlin"));
    let env = empty_env();
    let audit = run_clean_room_audit_with(
        &env,
        &DetectorInput {
            target_provider: ProviderId::Anthropic,
            target_profile_id: Some("cr-other"),
            risk_report: Some(&report),
            audit_error: None,
            state_data: &state,
            claude_profiles: &[],
            os_tz: Some("Europe/Berlin"),
            now_secs: 1_700_000_500,
        },
    );

    assert!(!audit.ready_to_launch);
    let f = audit
        .findings
        .iter()
        .find(|item| item.id == "ip_used_by_other_profile")
        .expect("ip_used_by_other_profile finding");
    assert_eq!(f.conflict_profile_id.as_deref(), Some("cr-unused"));
    assert_eq!(
        f.conflict_profile_label.as_deref(),
        Some("Неиспользованная")
    );
    assert_eq!(f.last_opened_at, None);
}
