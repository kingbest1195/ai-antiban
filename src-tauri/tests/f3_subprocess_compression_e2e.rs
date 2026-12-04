//! Scenario 3 (§5 spec-v3.4.3.md) E2E tests for F3 sysproxy subprocess storm compression:
//! - Repeated ticks under `os_pac_deferred = true` preserve chained proxy detection without writes
//! - `FakePlatform::temp_dns_overrides()` is NEVER cached across ticks
//! - `invalidate_temp_dns_cache()` export stays intact

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use zastava_lib::sysproxy::fs::FakeFs;
use zastava_lib::sysproxy::journal::Journal;
use zastava_lib::sysproxy::platform::{
    ChainState, FakePlatform, PacState, ProxyEndpoint, ServiceId, invalidate_temp_dns_cache,
};
use zastava_lib::sysproxy::test_support::{
    TestHealGuard, apply_browser_policies_for_os, enable_macos_pac,
    open_journal_with_fake_policies, refresh_macos_pac, reset_sysproxy_state_for_test,
};
use zastava_lib::sysproxy::{
    force_os_dry_run, get_chained_proxy, is_os_pac_deferred, set_chained_proxy,
};

fn ep(enabled: bool, host: &str, port: u16) -> ProxyEndpoint {
    ProxyEndpoint {
        enabled: Some(enabled),
        server: Some(host.to_string()),
        port: Some(port),
        authenticated: Some(false),
    }
}

#[test]
fn scenario3_repeated_ticks_under_os_pac_deferred_and_fake_platform_non_cached() {
    force_os_dry_run();
    reset_sysproxy_state_for_test();
    set_chained_proxy(None);

    let pac_url = "http://127.0.0.1:8899/proxy.pac";
    let fs = Arc::new(FakeFs::new());
    let mut j: Journal = open_journal_with_fake_policies(fs, Path::new("/data-f3")).unwrap();

    let plat = FakePlatform::new();
    let wifi = ServiceId::new("en0", "Wi-Fi", "Wi-Fi");
    plat.add_service(wifi.clone());
    plat.seed_pac(
        &wifi,
        PacState {
            url: None,
            enabled: Some(false),
        },
    );
    plat.seed_chain(
        &wifi,
        ChainState {
            http: ep(true, "127.0.0.1", 2080),
            https: ep(true, "127.0.0.1", 2080),
            socks: ProxyEndpoint::default(),
        },
    );
    // Simulate AmneziaVPN setting temp_dns_overrides = true.
    plat.set_temp_dns(true);

    let enable_rep = enable_macos_pac(&mut j, &plat, pac_url).unwrap();
    assert!(enable_rep.os_pac_deferred);
    assert!(is_os_pac_deferred());
    assert_eq!(plat.os_writes(), 0);
    assert_eq!(
        get_chained_proxy().as_deref(),
        Some("http://127.0.0.1:2080")
    );

    // Simulate repeated periodic ticks while os_pac_deferred = true.
    let guard = TestHealGuard::new();
    let t0 = Instant::now();
    for tick in 1..=6u64 {
        plat.clear_calls();
        let rep = refresh_macos_pac(
            &mut j,
            &plat,
            pac_url,
            &guard,
            t0 + Duration::from_secs(tick),
        )
        .unwrap();
        assert!(rep.os_pac_deferred);
        assert_eq!(plat.os_writes(), 0);

        // Each planner tick calls temp_dns_overrides + list_services + vpn_connections + get_chain once.
        let calls = plat.calls();
        assert_eq!(
            calls
                .iter()
                .filter(|c| c.as_str() == "temp_dns_overrides")
                .count(),
            1,
            "tick {tick}: FakePlatform must NOT cache temp_dns_overrides: {calls:?}"
        );
        assert_eq!(
            calls
                .iter()
                .filter(|c| c.as_str() == "list_services")
                .count(),
            1,
            "tick {tick}: planner must call list_services once: {calls:?}"
        );
        assert_eq!(
            calls
                .iter()
                .filter(|c| c.as_str() == "vpn_connections")
                .count(),
            1,
            "tick {tick}: planner must call vpn_connections once: {calls:?}"
        );

        let policy_rep = apply_browser_policies_for_os(&mut j, &plat, Some(pac_url), true);
        assert_eq!(policy_rep.failed, 0);
    }

    // FakePlatform immediately reflects temp_dns_overrides=false without caching.
    plat.set_temp_dns(false);
    let rep_clear =
        refresh_macos_pac(&mut j, &plat, pac_url, &guard, t0 + Duration::from_secs(7)).unwrap();
    assert!(!rep_clear.os_pac_deferred);
    assert!(!is_os_pac_deferred());
    assert!(plat.os_writes() > 0);
    assert_eq!(plat.pac_of(&wifi).url.as_deref(), Some(pac_url));

    set_chained_proxy(None);
    reset_sysproxy_state_for_test();
}

#[test]
fn scenario3_cache_invalidation_api_is_safe_in_dry_run() {
    force_os_dry_run();
    // Public invalidation hook from sysproxy::platform works cleanly.
    invalidate_temp_dns_cache();
}
