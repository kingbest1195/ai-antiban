//! Scenario 4 E2E tests: OS sig-cache invalidation vs wake cache reset,
//! `0ms` fail-closed `utun` debounce invariants, and `bb2add3` 4s `NetworkChanged` retry window.

use std::sync::Arc;
use std::time::{Duration, Instant};

use zastava_lib::auditor::Auditor;
use zastava_lib::proxy::guard::{UtunDebounceState, stabilize_non_default_utun_for_test};
use zastava_lib::proxy::hold_queue::HoldQueue;
use zastava_lib::proxy::{NetworkGuard, os_caches_populated_for_test, seed_os_caches_for_test};
use zastava_lib::state::AppState;

#[tokio::test]
async fn scenario4_network_changed_clears_sig_caches_and_preserves_0ms_utun_and_wake_reset() {
    zastava_lib::sysproxy::force_os_dry_run();
    let auditor = Auditor::new().expect("auditor");
    let guard = Arc::new(NetworkGuard::new());
    guard.start_with_test_env(
        auditor,
        AppState::new_in_memory(),
        Arc::new(HoldQueue::new()),
        None,
        None,
    );

    // 1. OS network change clears IFACE_CACHE + DNS_CACHE without starting wake grace.
    seed_os_caches_for_test();
    assert_eq!(os_caches_populated_for_test(), (true, true));
    guard.on_os_network_changed().await;
    assert_eq!(os_caches_populated_for_test(), (false, false));
    assert!(guard.is_route_retry_window_active());
    assert!(!guard.is_wake_grace_active());

    // 2. Real OS wake clears OS caches (including UTUN_DEBOUNCE) and activates 20s wake grace.
    seed_os_caches_for_test();
    assert!(guard.on_os_wake().await);
    assert_eq!(os_caches_populated_for_test(), (false, false));
    assert!(guard.is_wake_grace_active());
    assert!(guard.is_route_retry_window_active());

    // 3. 0ms fail-closed on utun_dropped and udp_sig change remains intact.
    let mut utun = UtunDebounceState::default();
    let t0 = Instant::now();
    let udp_a = "192.168.1.10|192.168.1.10|none";
    assert_eq!(
        stabilize_non_default_utun_for_test(
            &mut utun,
            udp_a,
            vec!["en0=192.168.1.10".into()],
            vec!["utun4=10.8.0.2".into()],
            t0,
        ),
        "en0=192.168.1.10,utun4=10.8.0.2"
    );
    assert_eq!(
        stabilize_non_default_utun_for_test(
            &mut utun,
            udp_a,
            vec!["en0=192.168.1.10".into()],
            vec![],
            t0 + Duration::from_millis(1),
        ),
        "en0=192.168.1.10"
    );
}
