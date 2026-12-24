use super::*;
use crate::sysproxy::platform::{FakePlatform, Platform, ServiceId};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::time::{Duration, Instant};

#[test]
fn ttl_cache_coalesces_repeated_reads_within_ttl_and_refreshes_after_expiry() {
    let cache = TtlSingleflightCache::new("temp_dns_overrides", TEMP_DNS_CACHE_TTL);
    let clock = Mutex::new(Instant::now());
    let now = || *clock.lock().unwrap();
    let calls = AtomicUsize::new(0);
    let value = Mutex::new(true);

    // First read populates cache.
    let r1 = cache
        .get_or_fetch_with(now, || {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(*value.lock().unwrap())
        })
        .unwrap();
    assert!(r1);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Repeated reads within TTL (2.5s) reuse cached value without re-fetching.
    for ms in [200u64, 1000, 2499] {
        *clock.lock().unwrap() += Duration::from_millis(ms - ms.saturating_sub(200));
        let r = cache
            .get_or_fetch_with(now, || {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(false)
            })
            .unwrap();
        assert!(r);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    // Advance past TEMP_DNS_CACHE_TTL -> refreshes from source.
    *clock.lock().unwrap() += TEMP_DNS_CACHE_TTL;
    *value.lock().unwrap() = false;
    let r2 = cache
        .get_or_fetch_with(now, || {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(*value.lock().unwrap())
        })
        .unwrap();
    assert!(!r2);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[test]
fn singleflight_coalesces_concurrent_callers_into_single_fetch() {
    let cache = Arc::new(TtlSingleflightCache::new(
        "temp_dns_overrides",
        TEMP_DNS_CACHE_TTL,
    ));
    let calls = Arc::new(AtomicUsize::new(0));
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));

    let leader_cache = Arc::clone(&cache);
    let leader_calls = Arc::clone(&calls);
    let leader_entered = Arc::clone(&entered);
    let leader_release = Arc::clone(&release);
    let leader = std::thread::spawn(move || {
        leader_cache.get_or_fetch(|| {
            leader_calls.fetch_add(1, Ordering::SeqCst);
            leader_entered.wait();
            leader_release.wait();
            Ok(true)
        })
    });

    // Wait until leader is inside `fetch()`, then launch 6 concurrent followers.
    entered.wait();
    let followers: Vec<_> = (0..6)
        .map(|_| {
            let c = Arc::clone(&cache);
            let k = Arc::clone(&calls);
            std::thread::spawn(move || {
                c.get_or_fetch(|| {
                    k.fetch_add(1, Ordering::SeqCst);
                    Ok(false)
                })
            })
        })
        .collect();

    std::thread::sleep(Duration::from_millis(25));
    release.wait();

    assert_eq!(leader.join().unwrap(), Ok(true));
    for h in followers {
        assert_eq!(h.join().unwrap(), Ok(true));
    }
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "concurrent callers must coalesce into 1 fetch"
    );
}

#[test]
fn invalidate_clears_cache_and_prevents_in_flight_stale_write() {
    let cache = Arc::new(TtlSingleflightCache::new(
        "temp_dns_overrides",
        TEMP_DNS_CACHE_TTL,
    ));
    let calls = Arc::new(AtomicUsize::new(0));

    // Populate and explicitly invalidate.
    assert_eq!(
        cache.get_or_fetch(|| {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(true)
        }),
        Ok(true)
    );
    cache.invalidate();
    assert_eq!(
        cache.get_or_fetch(|| {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(false)
        }),
        Ok(false)
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    cache.invalidate();

    // Start an in-flight fetch (returning stale `true`), invalidate mid-flight, then finish.
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let c2 = Arc::clone(&cache);
    let k2 = Arc::clone(&calls);
    let e2 = Arc::clone(&entered);
    let r2 = Arc::clone(&release);
    let stale_leader = std::thread::spawn(move || {
        c2.get_or_fetch(|| {
            k2.fetch_add(1, Ordering::SeqCst);
            e2.wait();
            r2.wait();
            Ok(true)
        })
    });

    entered.wait();
    cache.invalidate();
    release.wait();
    let _ = stale_leader.join().unwrap();

    // Post-invalidation fetch must run fresh and NOT read stale `true`.
    let fresh = cache
        .get_or_fetch(|| {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(false)
        })
        .unwrap();
    assert!(!fresh);
    assert_eq!(calls.load(Ordering::SeqCst), 4);
}

#[test]
fn concurrent_invalidate_and_get_or_fetch_does_not_stampede() {
    let cache = Arc::new(TtlSingleflightCache::new(
        "temp_dns_overrides",
        TEMP_DNS_CACHE_TTL,
    ));
    let calls = Arc::new(AtomicUsize::new(0));
    let active = Arc::new(AtomicUsize::new(0));
    let max_active = Arc::new(AtomicUsize::new(0));
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));

    let leader = {
        let c = Arc::clone(&cache);
        let k = Arc::clone(&calls);
        let a = Arc::clone(&active);
        let m = Arc::clone(&max_active);
        let e = Arc::clone(&entered);
        let r = Arc::clone(&release);
        std::thread::spawn(move || {
            c.get_or_fetch(|| {
                let cur = a.fetch_add(1, Ordering::SeqCst) + 1;
                m.fetch_max(cur, Ordering::SeqCst);
                k.fetch_add(1, Ordering::SeqCst);
                e.wait();
                r.wait();
                a.fetch_sub(1, Ordering::SeqCst);
                Ok(true)
            })
        })
    };

    entered.wait();
    cache.invalidate();
    cache.invalidate();

    let followers: Vec<_> = (0..6)
        .map(|_| {
            let c = Arc::clone(&cache);
            let k = Arc::clone(&calls);
            let a = Arc::clone(&active);
            let m = Arc::clone(&max_active);
            std::thread::spawn(move || {
                c.get_or_fetch(|| {
                    let cur = a.fetch_add(1, Ordering::SeqCst) + 1;
                    m.fetch_max(cur, Ordering::SeqCst);
                    k.fetch_add(1, Ordering::SeqCst);
                    a.fetch_sub(1, Ordering::SeqCst);
                    Ok(false)
                })
            })
        })
        .collect();

    std::thread::sleep(Duration::from_millis(25));
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "overlapping invalidate() + get_or_fetch() must not launch a second concurrent flight"
    );
    release.wait();

    assert_eq!(leader.join().unwrap(), Ok(true));
    for h in followers {
        assert_eq!(
            h.join().unwrap(),
            Ok(false),
            "post-invalidation followers must re-fetch fresh state instead of returning stale pre-invalidation Ok(true)"
        );
    }
    assert_eq!(max_active.load(Ordering::SeqCst), 1);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "overlapping followers must coalesce into 1 fresh post-invalidation fetch (1 pre + 1 post)"
    );

    // Next sequential fetch hits the fresh post-invalidation cached entry without extra fetch.
    let fresh = cache
        .get_or_fetch(|| {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(true)
        })
        .unwrap();
    assert!(!fresh);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[test]
fn abort_flight_on_panic_wakes_followers_without_deadlock() {
    let cache = Arc::new(TtlSingleflightCache::new(
        "temp_dns_overrides",
        TEMP_DNS_CACHE_TTL,
    ));
    let entered = Arc::new(Barrier::new(2));
    let e2 = Arc::clone(&entered);
    let c2 = Arc::clone(&cache);

    let panicking = std::thread::spawn(move || {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = c2.get_or_fetch(|| -> PResult<bool> {
                e2.wait();
                std::thread::sleep(Duration::from_millis(20));
                panic!("simulated fetch panic");
            });
        }));
    });

    entered.wait();
    let follower_res = cache.get_or_fetch(|| Ok(true));
    panicking.join().unwrap();

    assert_eq!(
        follower_res,
        Err(PlatformError::Failed("temp_dns_overrides"))
    );
    // Cache recovers cleanly for subsequent calls.
    assert_eq!(cache.get_or_fetch(|| Ok(true)), Ok(true));
}

#[test]
fn invalidate_hook_is_exported_and_safe_in_dry_run_tests() {
    let _guard = GLOBAL_CACHE_TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    crate::sysproxy::platform::invalidate_temp_dns_cache();
    super::super::real::invalidate_temp_dns_cache();
}

#[test]
fn fake_platform_is_never_cached_on_temp_dns_or_list_services() {
    let p = FakePlatform::new();
    let wifi = ServiceId::new("en0", "Wi-Fi", "Wi-Fi");
    p.add_service(wifi.clone());

    assert_eq!(p.temp_dns_overrides(), Ok(false));
    p.set_temp_dns(true);
    assert_eq!(p.temp_dns_overrides(), Ok(true));
    p.set_temp_dns(false);
    assert_eq!(p.temp_dns_overrides(), Ok(false));
    assert_eq!(
        p.calls()
            .iter()
            .filter(|c| c.as_str() == "temp_dns_overrides")
            .count(),
        3
    );

    assert_eq!(p.list_services().unwrap().len(), 1);
    p.add_service(ServiceId::new("en5", "USB LAN", "USB LAN"));
    assert_eq!(p.list_services().unwrap().len(), 2);
}

static GLOBAL_CACHE_TEST_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn global_cache_invalidation_clears_temp_dns_services_and_vpn_connections() {
    let _guard = GLOBAL_CACHE_TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    // Exercise the static global caches directly (independent of dry-run OS gates).
    invalidate_temp_dns_cache();
    let dns_calls = AtomicUsize::new(0);
    let svc_calls = AtomicUsize::new(0);
    let vpn_calls = AtomicUsize::new(0);

    let read_all = || {
        let d = get_or_fetch_temp_dns(|| {
            dns_calls.fetch_add(1, Ordering::SeqCst);
            Ok(true)
        })
        .unwrap();
        let s = get_or_fetch_services(|| {
            svc_calls.fetch_add(1, Ordering::SeqCst);
            Ok(vec![ServiceId::new("en0", "Wi-Fi", "Wi-Fi")])
        })
        .unwrap();
        let v = get_or_fetch_vpn_connections(|| {
            vpn_calls.fetch_add(1, Ordering::SeqCst);
            Ok(Vec::new())
        })
        .unwrap();
        (d, s, v)
    };

    read_all();
    read_all();
    read_all();
    assert_eq!(dns_calls.load(Ordering::SeqCst), 1);
    assert_eq!(svc_calls.load(Ordering::SeqCst), 1);
    assert_eq!(vpn_calls.load(Ordering::SeqCst), 1);

    invalidate_temp_dns_cache();
    read_all();
    assert_eq!(dns_calls.load(Ordering::SeqCst), 2);
    assert_eq!(svc_calls.load(Ordering::SeqCst), 2);
    assert_eq!(vpn_calls.load(Ordering::SeqCst), 2);
    invalidate_temp_dns_cache();
}

#[test]
fn real_platform_dry_run_isolation_and_cache_invalidation_api() {
    let _guard = GLOBAL_CACHE_TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    use crate::sysproxy::platform::{PlatformError, RealPlatform};
    use crate::sysproxy::{dry_run_blocked_calls, force_os_dry_run};

    force_os_dry_run();
    let before = dry_run_blocked_calls();
    let svc = ServiceId::new("en0", "Wi-Fi", "Wi-Fi");
    if cfg!(target_os = "macos") {
        assert_eq!(
            RealPlatform.temp_dns_overrides(),
            Err(PlatformError::DryRun)
        );
        assert_eq!(RealPlatform.list_services(), Err(PlatformError::DryRun));
        assert_eq!(RealPlatform.vpn_connections(), Err(PlatformError::DryRun));
        assert_eq!(RealPlatform.get_chain(&svc), Err(PlatformError::DryRun));
        assert!(dry_run_blocked_calls() >= before + 4);
    } else if cfg!(target_os = "windows") {
        assert_eq!(
            RealPlatform.temp_dns_overrides(),
            Err(PlatformError::Unsupported("temp_dns_overrides"))
        );
        assert_eq!(
            RealPlatform.list_services(),
            Err(PlatformError::Unsupported("list_services"))
        );
        assert_eq!(
            RealPlatform.vpn_connections(),
            Err(PlatformError::Unsupported("vpn_connections"))
        );
        assert_eq!(
            RealPlatform.get_chain(&svc),
            Err(PlatformError::Unsupported("get_chain"))
        );
        assert_eq!(
            RealPlatform.get_inet("ProxyEnable"),
            Err(PlatformError::DryRun)
        );
        assert_eq!(
            RealPlatform.list_user_env_names(),
            Err(PlatformError::DryRun)
        );
        assert_eq!(
            RealPlatform.get_user_env("HTTP_PROXY"),
            Err(PlatformError::DryRun)
        );
        assert_eq!(RealPlatform.delete_inet("ProxyEnable"), Ok(()));
        assert!(dry_run_blocked_calls() >= before + 4);
    }

    invalidate_temp_dns_cache();
}

#[test]
fn pre_invalidation_follower_loops_to_fresh_fetch_when_invalidated_mid_flight() {
    let cache = Arc::new(TtlSingleflightCache::new(
        "temp_dns_overrides",
        TEMP_DNS_CACHE_TTL,
    ));
    let calls = Arc::new(AtomicUsize::new(0));
    let leader_entered = Arc::new(Barrier::new(2));
    let leader_release = Arc::new(Barrier::new(2));

    let leader = {
        let c = Arc::clone(&cache);
        let k = Arc::clone(&calls);
        let e = Arc::clone(&leader_entered);
        let r = Arc::clone(&leader_release);
        std::thread::spawn(move || {
            c.get_or_fetch(|| {
                k.fetch_add(1, Ordering::SeqCst);
                e.wait();
                r.wait();
                Ok(true)
            })
        })
    };

    leader_entered.wait();

    // Follower joins BEFORE invalidate() (same flight_epoch as leader), then invalidate() runs
    // mid-flight. Once leader finishes with stale Ok(true), follower sees epoch mismatch and
    // re-fetches fresh Ok(false).
    let follower = {
        let c = Arc::clone(&cache);
        let k = Arc::clone(&calls);
        std::thread::spawn(move || {
            c.get_or_fetch(|| {
                k.fetch_add(1, Ordering::SeqCst);
                Ok(false)
            })
        })
    };

    std::thread::sleep(Duration::from_millis(20));
    cache.invalidate();
    leader_release.wait();

    assert_eq!(leader.join().unwrap(), Ok(true));
    assert_eq!(follower.join().unwrap(), Ok(false));
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}
