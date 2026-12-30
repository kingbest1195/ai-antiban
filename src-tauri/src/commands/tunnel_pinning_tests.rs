use super::*;
use std::time::{Duration, Instant};

#[test]
fn vpn_conflict_cache_uses_45s_ttl_when_ne_healthy_and_3s_otherwise() {
    assert_eq!(
        third_party_vpn_cache_ttl(true, None),
        Duration::from_secs(45)
    );
    assert_eq!(
        third_party_vpn_cache_ttl(false, None),
        Duration::from_secs(3)
    );
    assert_eq!(
        third_party_vpn_cache_ttl(true, Some("WireGuard")),
        Duration::from_secs(3)
    );
    assert_eq!(
        third_party_vpn_cache_ttl(false, Some("WireGuard")),
        Duration::from_secs(3)
    );

    let base = Instant::now();
    let healthy_key = (Some("utun4".to_string()), true);
    let non_elevated_key = (None, false);
    let mut cache = VpnConflictCache::default();

    // Healthy NE with no conflict stays cached past 3s and up to 45s.
    cache.store(healthy_key.clone(), 1, None, base);
    assert_eq!(
        cache.get(&healthy_key, 1, base + Duration::from_secs(10)),
        Some(None)
    );
    assert_eq!(
        cache.get(&healthy_key, 1, base + Duration::from_secs(44)),
        Some(None)
    );
    assert_eq!(
        cache.get(&healthy_key, 1, base + Duration::from_secs(45)),
        None
    );

    // Epoch bump invalidates immediately.
    assert_eq!(
        cache.get(&healthy_key, 2, base + Duration::from_secs(1)),
        None
    );

    // Key mismatch misses cache.
    assert_eq!(
        cache.get(&non_elevated_key, 1, base + Duration::from_secs(1)),
        None
    );

    // Non-elevated or conflict verdict expires at 3s.
    cache.store(healthy_key.clone(), 2, Some("V2BOX Pro".to_string()), base);
    assert_eq!(
        cache.get(&healthy_key, 2, base + Duration::from_secs(2)),
        Some(Some("V2BOX Pro".to_string()))
    );
    assert_eq!(
        cache.get(&healthy_key, 2, base + Duration::from_secs(3)),
        None
    );

    // Explicit clear helper wipes entry.
    cache.store(healthy_key.clone(), 3, None, base);
    assert_eq!(cache.get(&healthy_key, 3, base), Some(None));
    cache.clear();
    assert_eq!(cache.get(&healthy_key, 3, base), None);
}

#[test]
fn invalidate_third_party_vpn_conflict_cache_bumps_epoch_and_clears_entry() {
    let before = crate::tunnel::macos_ne_backend::third_party_vpn_conflict_cache_epoch();
    let key = (Some("utun9".to_string()), true);
    let now = Instant::now();
    THIRD_PARTY_VPN_CONFLICT_CACHE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .store(key.clone(), before, None, now);

    invalidate_third_party_vpn_conflict_cache();

    let after = crate::tunnel::macos_ne_backend::third_party_vpn_conflict_cache_epoch();
    assert!(after > before);
    assert_eq!(
        THIRD_PARTY_VPN_CONFLICT_CACHE
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key, after, now),
        None
    );
}
