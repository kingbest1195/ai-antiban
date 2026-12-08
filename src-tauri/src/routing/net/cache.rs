use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{OnceLock, RwLock};
use std::time::Duration;

use crate::core::net_safety::is_tun_fake_ip;

pub(super) const ENTRY_FAKE_IP_CACHE_TTL: Duration = Duration::from_secs(20);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct EntryCacheKey {
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) allow_local: bool,
    pub(super) gateway_port: u16,
}

#[derive(Debug, Clone)]
pub(super) struct CachedEntryAddrs {
    pub(super) addrs: Vec<SocketAddr>,
    pub(super) resolved_at: tokio::time::Instant,
    pub(super) stale: bool,
    pub(super) is_fake_ip: bool,
    pub(super) last_refresh_attempt: Option<tokio::time::Instant>,
}

#[derive(Default)]
pub(super) struct EntryDnsCache {
    pub(super) entries: RwLock<HashMap<EntryCacheKey, CachedEntryAddrs>>,
}

impl EntryDnsCache {
    fn effective_max_age(cached: &CachedEntryAddrs, max_age: Duration) -> Duration {
        if cached.is_fake_ip {
            max_age.min(ENTRY_FAKE_IP_CACHE_TTL)
        } else {
            max_age
        }
    }

    pub(super) fn get_fresh_within(
        &self,
        key: &EntryCacheKey,
        max_age: Duration,
    ) -> Option<Vec<SocketAddr>> {
        let now = tokio::time::Instant::now();
        let guard = self.entries.read().unwrap_or_else(|e| e.into_inner());
        let cached = guard.get(key)?;
        if cached.stale {
            return None;
        }
        let limit = Self::effective_max_age(cached, max_age);
        if now.saturating_duration_since(cached.resolved_at) < limit {
            Some(cached.addrs.clone())
        } else {
            None
        }
    }

    pub(super) fn get_within(
        &self,
        key: &EntryCacheKey,
        max_age: Duration,
    ) -> Option<Vec<SocketAddr>> {
        let now = tokio::time::Instant::now();
        let guard = self.entries.read().unwrap_or_else(|e| e.into_inner());
        let cached = guard.get(key)?;
        let limit = Self::effective_max_age(cached, max_age);
        if now.saturating_duration_since(cached.resolved_at) < limit {
            Some(cached.addrs.clone())
        } else {
            None
        }
    }

    pub(super) fn insert(&self, key: EntryCacheKey, addrs: Vec<SocketAddr>) {
        let is_fake_ip = addrs.iter().any(|a| is_tun_fake_ip(&a.ip()));
        let mut guard = self.entries.write().unwrap_or_else(|e| e.into_inner());
        let last_refresh_attempt = if is_fake_ip {
            guard
                .get(&key)
                .filter(|prev| prev.is_fake_ip)
                .and_then(|prev| prev.last_refresh_attempt)
        } else {
            None
        };
        guard.insert(
            key,
            CachedEntryAddrs {
                addrs,
                resolved_at: tokio::time::Instant::now(),
                stale: false,
                is_fake_ip,
                last_refresh_attempt,
            },
        );
    }

    pub(super) fn mark_stale_and_claim_refresh(
        &self,
        key: &EntryCacheKey,
        cooldown: Duration,
    ) -> bool {
        let now = tokio::time::Instant::now();
        let mut guard = self.entries.write().unwrap_or_else(|e| e.into_inner());
        let Some(cached) = guard.get_mut(key) else {
            return false;
        };
        cached.stale = true;
        let ready = cached
            .last_refresh_attempt
            .is_none_or(|last| now.saturating_duration_since(last) >= cooldown);
        if ready {
            cached.last_refresh_attempt = Some(now);
        }
        ready
    }

    pub(super) fn clear_fake_ip(&self) {
        let mut guard = self.entries.write().unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, v| !v.is_fake_ip);
    }

    pub(super) fn clear(&self) {
        let mut guard = self.entries.write().unwrap_or_else(|e| e.into_inner());
        guard.clear();
    }
}

pub(super) fn global_entry_dns_cache() -> &'static EntryDnsCache {
    static CACHE: OnceLock<EntryDnsCache> = OnceLock::new();
    CACHE.get_or_init(EntryDnsCache::default)
}

/// Clears only TUN FakeIP entries from the global entry DNS cache (preserving verified public IPs).
pub fn clear_fake_ip_entry_dns_cache() {
    global_entry_dns_cache().clear_fake_ip();
}

/// Clears the global entry DNS cache (called on VPN/network/upstream-proxy switches).
pub fn clear_entry_dns_cache() {
    global_entry_dns_cache().clear();
}

#[cfg(test)]
pub(crate) fn seed_global_entry_cache_for_test(host: &str, port: u16, addrs: Vec<SocketAddr>) {
    global_entry_dns_cache().insert(
        EntryCacheKey {
            host: host.to_ascii_lowercase(),
            port,
            allow_local: false,
            gateway_port: 8899,
        },
        addrs,
    );
}

#[cfg(test)]
pub(crate) fn has_global_entry_cache_for_test(host: &str, port: u16) -> bool {
    let key = EntryCacheKey {
        host: host.to_ascii_lowercase(),
        port,
        allow_local: false,
        gateway_port: 8899,
    };
    let guard = global_entry_dns_cache()
        .entries
        .read()
        .unwrap_or_else(|e| e.into_inner());
    guard.contains_key(&key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn fake_ip_cache_ttl_stale_filtering_and_selective_clear() {
        assert!(ENTRY_FAKE_IP_CACHE_TTL <= Duration::from_secs(30));
        let cache = EntryDnsCache::default();
        let fake_key = EntryCacheKey {
            host: "fake.example.test".into(),
            port: 443,
            allow_local: false,
            gateway_port: 8899,
        };
        let clean_key = EntryCacheKey {
            host: "clean.example.test".into(),
            port: 443,
            allow_local: false,
            gateway_port: 8899,
        };
        let fake_addr: SocketAddr = "198.18.0.42:443".parse().unwrap();
        let clean_addr: SocketAddr = "185.10.20.99:443".parse().unwrap();
        let normal_ttl = Duration::from_secs(300);
        let emergency_ttl = Duration::from_secs(7200);
        let cooldown = Duration::from_secs(30);

        cache.insert(fake_key.clone(), vec![fake_addr]);
        cache.insert(clean_key.clone(), vec![clean_addr]);
        {
            let entries = cache.entries.read().unwrap();
            assert!(entries[&fake_key].is_fake_ip);
            assert!(!entries[&clean_key].is_fake_ip);
        }

        tokio::time::advance(Duration::from_secs(10)).await;
        assert_eq!(
            cache.get_fresh_within(&fake_key, normal_ttl),
            Some(vec![fake_addr])
        );
        assert_eq!(
            cache.get_fresh_within(&clean_key, normal_ttl),
            Some(vec![clean_addr])
        );

        tokio::time::advance(Duration::from_secs(15)).await;
        assert_eq!(cache.get_fresh_within(&fake_key, normal_ttl), None);
        assert_eq!(cache.get_within(&fake_key, emergency_ttl), None);
        assert_eq!(
            cache.get_fresh_within(&clean_key, normal_ttl),
            Some(vec![clean_addr])
        );

        cache.insert(fake_key.clone(), vec![fake_addr]);
        assert!(cache.mark_stale_and_claim_refresh(&fake_key, cooldown));
        assert_eq!(cache.get_fresh_within(&fake_key, normal_ttl), None);
        cache.insert(fake_key.clone(), vec![fake_addr]);
        assert!(!cache.mark_stale_and_claim_refresh(&fake_key, cooldown));

        cache.clear_fake_ip();
        assert!(!cache.entries.read().unwrap().contains_key(&fake_key));
        assert_eq!(
            cache.get_fresh_within(&clean_key, normal_ttl),
            Some(vec![clean_addr])
        );
    }
}
