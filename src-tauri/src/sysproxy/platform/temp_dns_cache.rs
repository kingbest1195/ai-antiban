//! TTL + singleflight caching for macOS `RealPlatform` read probes (`temp_dns_overrides`,
//! `list_services`, `vpn_connections`). Never used by `FakePlatform`.

use super::{PResult, PlatformError, ServiceId, VpnConnection};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// Cache TTL (2–3s window per F3 spec) coalescing repeated ticks under `os_pac_deferred = true`.
pub(crate) const TEMP_DNS_CACHE_TTL: Duration = Duration::from_millis(2500);

struct FlightSlot<T> {
    done: Mutex<Option<PResult<T>>>,
    cv: Condvar,
}

struct CacheState<T> {
    cached: Option<(Instant, T)>,
    epoch: u64,
    in_flight: Option<(u64, Arc<FlightSlot<T>>)>,
}

/// Coalesces concurrent OS queries via singleflight and caches `Ok` results for `ttl`.
/// Calls to [`Self::invalidate`] increment the generation epoch so in-flight pre-invalidation
/// results never pollute post-invalidation reads.
pub(crate) struct TtlSingleflightCache<T: Clone> {
    op: &'static str,
    ttl: Duration,
    state: Mutex<CacheState<T>>,
}

struct LeaderGuard<'a, T: Clone> {
    cache: &'a TtlSingleflightCache<T>,
    epoch: u64,
    slot: Arc<FlightSlot<T>>,
    completed: bool,
}

impl<T: Clone> Drop for LeaderGuard<'_, T> {
    fn drop(&mut self) {
        if !self.completed {
            self.cache.abort_flight(self.epoch, &self.slot);
        }
    }
}

enum Claim<T> {
    Hit(T),
    Follower(u64, Arc<FlightSlot<T>>),
    Leader(u64, Arc<FlightSlot<T>>),
}

impl<T: Clone> TtlSingleflightCache<T> {
    pub(crate) const fn new(op: &'static str, ttl: Duration) -> Self {
        Self {
            op,
            ttl,
            state: Mutex::new(CacheState {
                cached: None,
                epoch: 0,
                in_flight: None,
            }),
        }
    }

    pub(crate) fn get_or_fetch(&self, fetch: impl FnOnce() -> PResult<T>) -> PResult<T> {
        self.get_or_fetch_with(Instant::now, fetch)
    }

    pub(crate) fn get_or_fetch_with(
        &self,
        now: impl Fn() -> Instant,
        fetch: impl FnOnce() -> PResult<T>,
    ) -> PResult<T> {
        let (my_epoch, flight_slot) = loop {
            let claim = {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let t_now = now();
                if let Some((fetched_at, ref val)) = st.cached {
                    if t_now.saturating_duration_since(fetched_at) < self.ttl {
                        Claim::Hit(val.clone())
                    } else {
                        st.cached = None;
                        Self::claim_flight(&mut st)
                    }
                } else {
                    Self::claim_flight(&mut st)
                }
            };

            match claim {
                Claim::Hit(v) => return Ok(v),
                Claim::Follower(flight_epoch, wait_slot) => {
                    let res = {
                        let mut done = wait_slot.done.lock().unwrap_or_else(|e| e.into_inner());
                        while done.is_none() {
                            done = wait_slot.cv.wait(done).unwrap_or_else(|e| e.into_inner());
                        }
                        done.clone().unwrap_or(Err(PlatformError::Failed(self.op)))
                    };
                    let current_epoch = {
                        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                        st.epoch
                    };
                    if flight_epoch != current_epoch {
                        continue;
                    }
                    return res;
                }
                Claim::Leader(ep, slot) => break (ep, slot),
            }
        };

        let mut guard = LeaderGuard {
            cache: self,
            epoch: my_epoch,
            slot: Arc::clone(&flight_slot),
            completed: false,
        };
        let res = fetch();

        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st
                .in_flight
                .as_ref()
                .is_some_and(|(ep, s)| *ep == my_epoch && Arc::ptr_eq(s, &flight_slot))
            {
                st.in_flight = None;
            }
            if st.epoch == my_epoch
                && let Ok(ref val) = res
            {
                st.cached = Some((now(), val.clone()));
            }
        }
        {
            let mut done = flight_slot.done.lock().unwrap_or_else(|e| e.into_inner());
            *done = Some(res.clone());
            flight_slot.cv.notify_all();
        }
        guard.completed = true;
        res
    }

    fn claim_flight(st: &mut CacheState<T>) -> Claim<T> {
        if let Some((flight_epoch, ref existing)) = st.in_flight {
            return Claim::Follower(flight_epoch, Arc::clone(existing));
        }
        let new_slot = Arc::new(FlightSlot {
            done: Mutex::new(None),
            cv: Condvar::new(),
        });
        let ep = st.epoch;
        st.in_flight = Some((ep, Arc::clone(&new_slot)));
        Claim::Leader(ep, new_slot)
    }

    pub(crate) fn invalidate(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.cached = None;
        st.epoch = st.epoch.wrapping_add(1);
        // Keep `st.in_flight` while a leader is active so overlapping invalidations during
        // Wi-Fi flaps never cause concurrent scutil/networksetup stampedes on configd.
    }

    fn abort_flight(&self, my_epoch: u64, flight_slot: &Arc<FlightSlot<T>>) {
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st
                .in_flight
                .as_ref()
                .is_some_and(|(ep, s)| *ep == my_epoch && Arc::ptr_eq(s, flight_slot))
            {
                st.in_flight = None;
            }
        }
        let mut done = flight_slot.done.lock().unwrap_or_else(|e| e.into_inner());
        if done.is_none() {
            *done = Some(Err(PlatformError::Failed(self.op)));
            flight_slot.cv.notify_all();
        }
    }
}

static TEMP_DNS_CACHE: TtlSingleflightCache<bool> =
    TtlSingleflightCache::new("temp_dns_overrides", TEMP_DNS_CACHE_TTL);
static SERVICES_CACHE: TtlSingleflightCache<Vec<ServiceId>> =
    TtlSingleflightCache::new("list_services", TEMP_DNS_CACHE_TTL);
static VPN_CONNS_CACHE: TtlSingleflightCache<Vec<VpnConnection>> =
    TtlSingleflightCache::new("vpn_connections", TEMP_DNS_CACHE_TTL);

pub(super) fn get_or_fetch_temp_dns(fetch: impl FnOnce() -> PResult<bool>) -> PResult<bool> {
    TEMP_DNS_CACHE.get_or_fetch(fetch)
}

pub(super) fn get_or_fetch_services(
    fetch: impl FnOnce() -> PResult<Vec<ServiceId>>,
) -> PResult<Vec<ServiceId>> {
    SERVICES_CACHE.get_or_fetch(fetch)
}

pub(super) fn get_or_fetch_vpn_connections(
    fetch: impl FnOnce() -> PResult<Vec<VpnConnection>>,
) -> PResult<Vec<VpnConnection>> {
    VPN_CONNS_CACHE.get_or_fetch(fetch)
}

pub(super) fn invalidate_services_cache() {
    SERVICES_CACHE.invalidate();
}

/// Invalidates `RealPlatform`'s short-lived `temp_dns_overrides`, `list_services`, and
/// `vpn_connections` caches (called on mutating proxy operations, `NetworkChanged`, and `DidWake`).
pub fn invalidate_temp_dns_cache() {
    TEMP_DNS_CACHE.invalidate();
    SERVICES_CACHE.invalidate();
    VPN_CONNS_CACHE.invalidate();
}

#[cfg(test)]
#[path = "temp_dns_cache_tests.rs"]
mod tests;
