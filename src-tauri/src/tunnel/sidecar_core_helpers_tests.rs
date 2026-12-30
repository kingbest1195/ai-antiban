use super::WatchdogStreak;

#[test]
fn watchdog_streak_survives_four_failures_resets_and_triggers_on_fifth() {
    let mut s = WatchdogStreak::new(WatchdogStreak::DEFAULT_THRESHOLD);
    for _ in 0..4 {
        assert!(!s.record_failure());
    }
    s.record_success();
    for _ in 0..4 {
        assert!(!s.record_failure());
    }
    assert!(s.record_failure());
}
