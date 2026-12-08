use std::sync::Arc;
use std::time::Duration;

use super::super::*;
use super::coverage_and_holds_tests::offline_test_auditor;
use crate::proxy::hold_queue::HoldQueue;
use crate::routing::RouteDownReason;
use crate::state::AppState;

#[tokio::test]
async fn startup_grace_suppresses_transient_route_unavailable_and_alerts_heal_on_mark_reachable() {
    let recovered_ids: Arc<std::sync::Mutex<Vec<String>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let hook_ids = Arc::clone(&recovered_ids);
    let server = ProxyServer::bind_ephemeral(
        offline_test_auditor(),
        AppState::new_in_memory(),
        Arc::new(HoldQueue::new()),
        None,
    )
    .await
    .unwrap()
    .with_startup_grace(Duration::from_secs(4))
    .with_route_recovered_hook(Arc::new(move |rid| {
        hook_ids.lock().unwrap().push(rid.to_string());
    }));

    // Transient Unreachable during startup grace window must be suppressed.
    assert!(
        !server
            .emit_route_unavailable(
                "r-boot",
                "anthropic",
                RouteDownReason::Unreachable,
                Some("startup transient"),
            )
            .await
    );
    // Permanent errors (e.g. Disabled) are NOT suppressed during startup grace.
    assert!(
        server
            .emit_route_unavailable("r-disabled", "anthropic", RouteDownReason::Disabled, None,)
            .await
    );
    // Clearing an active alert entry via mark_route_reachable fires route://recovered even if
    // route_health was not marked unreachable.
    server.mark_route_reachable("r-disabled");
    assert_eq!(recovered_ids.lock().unwrap().as_slice(), &["r-disabled"]);
}
