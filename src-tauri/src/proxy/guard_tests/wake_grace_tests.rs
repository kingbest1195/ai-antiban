use super::super::types::Gate;
use super::*;

#[test]
fn clock_jump_detector_handles_frozen_instant_forward_and_ntp_rollback() {
    let t0_inst = Instant::now();
    let t0_sys = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let mut det = ClockJumpDetector::with_clocks(t0_inst, t0_sys);

    assert!(
        det.check_at(
            t0_inst + Duration::from_secs(1),
            t0_sys + Duration::from_secs(1)
        )
        .is_none()
    );

    let inst_sleep = t0_inst + Duration::from_millis(1100);
    let sys_sleep = t0_sys + Duration::from_secs(8 * 3600 + 1);
    let fwd = det
        .check_at(inst_sleep, sys_sleep)
        .expect("8h jump with frozen Instant must trigger");
    assert_eq!(fwd.kind, ClockJumpKind::Forward);
    assert!(fwd.delta_secs > 28_000.0);

    let back = det
        .check_at(
            inst_sleep + Duration::from_millis(500),
            sys_sleep - Duration::from_secs(30),
        )
        .expect("30s NTP rollback must trigger");
    assert_eq!(back.kind, ClockJumpKind::Backward);
    assert!(back.delta_secs > 30.0);
}

#[test]
fn wake_event_deduplicator_suppresses_3s_duplicates_and_resets_on_sleep() {
    let mut dedup = WakeEventDeduplicator::new();
    let t0 = Instant::now();
    assert!(dedup.should_accept_wake(t0));
    assert!(!dedup.should_accept_wake(t0 + Duration::from_millis(500)));
    assert!(!dedup.should_accept_wake(t0 + Duration::from_millis(2900)));
    assert!(dedup.should_accept_wake(t0 + Duration::from_secs(3)));

    dedup.record_sleep();
    assert!(dedup.should_accept_wake(t0 + Duration::from_secs(4)));
}

#[tokio::test]
async fn gate_stays_pending_on_sleep_even_without_env() {
    let guard = NetworkGuard::new();
    assert_eq!(guard.gate(), Gate::Open);
    guard.on_os_sleep().await;
    assert!(guard.is_sleeping());
    assert_eq!(guard.gate(), Gate::Pending);
}
