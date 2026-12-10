use super::*;
use crate::cowork_guard::CoworkGuardStatus;

fn status_fixture() -> CoworkGuardStatus {
    CoworkGuardStatus {
        platform: "windows".to_string(),
        supported: true,
        service_present: true,
        start_type: Some(3),
        service_running: false,
        task_installed: true,
        task_healthy: true,
        needs_repair: false,
        summary: String::new(),
        detected_ai_apps: Vec::new(),
    }
}

#[test]
fn triggers_when_start_type_is_automatic_2_even_with_claude_open() {
    let mut st = status_fixture();
    st.start_type = Some(2);
    st.needs_repair = true;

    assert!(should_trigger_cowork_guard(&st, false, true));
    assert!(should_trigger_cowork_guard(&st, true, true));
}

#[test]
fn triggers_when_service_running_and_claude_closed_but_not_when_claude_open() {
    let mut st = status_fixture();
    st.start_type = Some(3);
    st.service_running = true;
    st.needs_repair = false;

    // Claude closed -> MUST trigger guard task to stop CoworkVMService.
    assert!(should_trigger_cowork_guard(&st, false, true));
    // Claude open -> MUST NOT interrupt running CoworkVMService.
    assert!(!should_trigger_cowork_guard(&st, true, true));
}

#[test]
fn never_triggers_when_task_not_installed_or_unsupported_or_dry_run() {
    let mut no_task = status_fixture();
    no_task.task_installed = false;
    no_task.start_type = Some(2);
    no_task.service_running = true;
    no_task.needs_repair = true;
    assert!(!should_trigger_cowork_guard(&no_task, false, true));

    let mut unsupported = status_fixture();
    unsupported.supported = false;
    unsupported.start_type = Some(2);
    unsupported.service_running = true;
    assert!(!should_trigger_cowork_guard(&unsupported, false, true));

    let mut automatic = status_fixture();
    automatic.start_type = Some(2);
    automatic.service_running = true;
    automatic.needs_repair = true;
    // os_effects_enabled == false -> never triggers.
    assert!(!should_trigger_cowork_guard(&automatic, false, false));
}

#[test]
fn needs_repair_combinations_behave_deterministically() {
    // Healthy Start=3, service stopped -> no trigger.
    let stopped = status_fixture();
    assert!(!should_trigger_cowork_guard(&stopped, false, true));
    assert!(!should_trigger_cowork_guard(&stopped, true, true));

    // Unhealthy task XML with Start=3 and service stopped -> does not trigger /Run;
    // wait for user repair via UI banner.
    let mut unhealthy_stopped = status_fixture();
    unhealthy_stopped.task_healthy = false;
    unhealthy_stopped.needs_repair = true;
    assert!(!should_trigger_cowork_guard(
        &unhealthy_stopped,
        false,
        true
    ));

    // Unhealthy task XML + service running while Claude closed -> triggers guard task.
    let mut unhealthy_running = unhealthy_stopped;
    unhealthy_running.service_running = true;
    assert!(should_trigger_cowork_guard(&unhealthy_running, false, true));
    assert!(!should_trigger_cowork_guard(&unhealthy_running, true, true));
}

#[test]
fn is_claude_process_running_respects_dry_run() {
    crate::sysproxy::force_os_dry_run();
    assert!(!crate::sysproxy::os_effects_enabled());
    assert!(!is_claude_process_running());
}

#[tokio::test]
async fn lazy_paused_protection_flags_skips_fetch_unless_pinned_blocked_exists() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let app_state = state::AppState::new(state::AppStateData::default(), None);
    let guard = proxy::NetworkGuard::new();
    let fetch_calls = AtomicUsize::new(0);

    // 1. Not paused -> never fetches flags.
    let res = flags::lazy_paused_protection_flags(&app_state, &guard, || async {
        fetch_calls.fetch_add(1, Ordering::SeqCst);
        auditor::AuditProtectionFlags::default()
    })
    .await;
    assert!(res.is_none());
    assert_eq!(fetch_calls.load(Ordering::SeqCst), 0);

    // 2. Paused UntilNetworkChange, but no blocked providers -> never fetches flags.
    guard
        .pause_until_network_change(&app_state, Some("test".to_string()))
        .await;
    let res2 = flags::lazy_paused_protection_flags(&app_state, &guard, || async {
        fetch_calls.fetch_add(1, Ordering::SeqCst);
        auditor::AuditProtectionFlags::default()
    })
    .await;
    assert!(res2.is_none());
    assert_eq!(fetch_calls.load(Ordering::SeqCst), 0);

    // 3. Paused UntilNetworkChange + pinned blocked unrouted provider -> fetches flags once.
    app_state
        .set_pinned_ip_for("default", Some("1.2.3.4".to_string()))
        .await
        .unwrap();
    app_state.block_provider("anthropic").await.unwrap();
    let res3 = flags::lazy_paused_protection_flags(&app_state, &guard, || async {
        fetch_calls.fetch_add(1, Ordering::SeqCst);
        auditor::AuditProtectionFlags {
            sysproxy_active: true,
            ..Default::default()
        }
    })
    .await;
    assert!(res3.is_some_and(|f| f.sysproxy_active));
    assert_eq!(fetch_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn b1b_1_b1b_4_select_tray_watch_provider_prioritizes_unrouted_when_blocked() {
    let mut st = state::AppStateData::default();
    let mut route = crate::routing::parse_route_key("socks5://1.2.3.4:1080#nl", 1).unwrap();
    route.id = "nl-1".to_string();
    st.routes.push(route);
    st.provider_routes
        .insert("anthropic".to_string(), "nl-1".to_string());

    // When nothing is blocked, first enabled provider is returned.
    assert_eq!(
        flags::select_tray_watch_provider(&st),
        Some(auditor::ProviderId::Anthropic)
    );

    // Hybrid mode with blocked unrouted `openai`: must prioritize `Openai` over routed `Anthropic`.
    st.blocked_providers.insert("openai".to_string());
    assert_eq!(
        flags::select_tray_watch_provider(&st),
        Some(auditor::ProviderId::Openai)
    );
}

#[tokio::test]
async fn focus_sub_refresh_triggers_only_for_expired_with_sub_url_and_respects_debounce() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    let now_ts = 1_760_000_000u64;
    let base_instant = Instant::now();
    let gate = FocusSubRefreshGate::new();
    let calls = AtomicUsize::new(0);

    // 1. Fresh active route with sub_url -> no refresh, gate NOT consumed.
    let mut fresh_with_sub =
        crate::routing::parse_route_key("socks5://1.2.3.4:1080#fresh", 1).unwrap();
    fresh_with_sub.id = "zst_gift_fresh".to_string();
    fresh_with_sub.expires_at = Some(now_ts + 3600);
    fresh_with_sub.sub_url = Some("https://zastava.site/key-meta/tok1".to_string());
    let fresh_state = state::AppState::new(
        state::AppStateData {
            routes: vec![fresh_with_sub],
            ..Default::default()
        },
        None,
    );
    let ran_fresh = maybe_refresh_expired_subscriptions_on_focus_with(
        &fresh_state,
        &gate,
        now_ts,
        base_instant,
        FOCUS_SUB_REFRESH_DEBOUNCE,
        || async {
            calls.fetch_add(1, Ordering::SeqCst);
            true
        },
    )
    .await;
    assert!(!ran_fresh);
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // 2. Expired route WITHOUT sub_url -> no refresh, gate still untouched.
    let mut expired_no_sub =
        crate::routing::parse_route_key("socks5://1.2.3.4:1080#nosub", 1).unwrap();
    expired_no_sub.id = "zst_gift_nosub".to_string();
    expired_no_sub.expires_at = Some(now_ts - 60);
    expired_no_sub.sub_url = None;
    let no_sub_state = state::AppState::new(
        state::AppStateData {
            routes: vec![expired_no_sub],
            ..Default::default()
        },
        None,
    );
    let ran_no_sub = maybe_refresh_expired_subscriptions_on_focus_with(
        &no_sub_state,
        &gate,
        now_ts,
        base_instant,
        FOCUS_SUB_REFRESH_DEBOUNCE,
        || async {
            calls.fetch_add(1, Ordering::SeqCst);
            true
        },
    )
    .await;
    assert!(!ran_no_sub);
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // 3. Expired route WITH sub_url -> triggers refresh once.
    let mut expired_with_sub =
        crate::routing::parse_route_key("socks5://1.2.3.4:1080#exp", 1).unwrap();
    expired_with_sub.id = "zst_gift_exp".to_string();
    expired_with_sub.expires_at = Some(now_ts - 60);
    expired_with_sub.sub_url = Some("https://zastava.site/key-meta/tok2".to_string());
    let exp_state = state::AppState::new(
        state::AppStateData {
            routes: vec![expired_with_sub],
            ..Default::default()
        },
        None,
    );
    let ran_first = maybe_refresh_expired_subscriptions_on_focus_with(
        &exp_state,
        &gate,
        now_ts,
        base_instant + Duration::from_secs(1),
        FOCUS_SUB_REFRESH_DEBOUNCE,
        || async {
            calls.fetch_add(1, Ordering::SeqCst);
            true
        },
    )
    .await;
    assert!(ran_first);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // 4. Second focus within debounce window (< 20s) -> skipped.
    let ran_debounced = maybe_refresh_expired_subscriptions_on_focus_with(
        &exp_state,
        &gate,
        now_ts,
        base_instant + Duration::from_secs(10),
        FOCUS_SUB_REFRESH_DEBOUNCE,
        || async {
            calls.fetch_add(1, Ordering::SeqCst);
            true
        },
    )
    .await;
    assert!(!ran_debounced);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // 5. Focus after debounce window (>= 20s) -> triggers again.
    let ran_after_debounce = maybe_refresh_expired_subscriptions_on_focus_with(
        &exp_state,
        &gate,
        now_ts,
        base_instant + Duration::from_secs(22),
        FOCUS_SUB_REFRESH_DEBOUNCE,
        || async {
            calls.fetch_add(1, Ordering::SeqCst);
            true
        },
    )
    .await;
    assert!(ran_after_debounce);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}
