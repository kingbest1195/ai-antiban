//! Non-blocking adaptive retry budgets and selective DNS-cache invalidation for routed connects.

use std::collections::HashMap;
use std::io::{self, ErrorKind};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::routing::{Route, RouteDownReason};

const DIRECT_FIRST_ATTEMPT_CAP: Duration = Duration::from_secs(5);
const CUSTOM_SOCKS5_FIRST_ATTEMPT_CAP: Duration = Duration::from_secs(8);
const DOUBLE_TUNNEL_FIRST_ATTEMPT_CAP: Duration = Duration::from_secs(9);
const ROUTE_ENTRY_TIMEOUT_VPN_SECS: u64 = 15;
const VPN_HINT_CACHE_TTL: Duration = Duration::from_secs(15);

#[derive(Default)]
struct VpnHintCache {
    value: Option<(Instant, bool)>,
}

static VPN_HINT_CACHE: OnceLock<Mutex<VpnHintCache>> = OnceLock::new();
static VPN_REFRESH_INFLIGHT: AtomicBool = AtomicBool::new(false);

fn vpn_hint_cache() -> &'static Mutex<VpnHintCache> {
    VPN_HINT_CACHE.get_or_init(|| Mutex::new(VpnHintCache::default()))
}

/// Records the latest observed 3rd-party VPN state into the non-blocking hint cache.
pub(super) fn record_third_party_vpn_hint(active: bool) {
    let mut guard = vpn_hint_cache().lock().unwrap_or_else(|e| e.into_inner());
    guard.value = Some((Instant::now(), active));
}

#[cfg(test)]
pub(super) fn clear_third_party_vpn_hint_for_test() {
    let mut guard = vpn_hint_cache().lock().unwrap_or_else(|e| e.into_inner());
    guard.value = None;
}

/// Fast non-blocking check of cached 3rd-party VPN state. When stale or cold in production,
/// triggers a background `spawn_blocking` refresh at most once per TTL without ever blocking `CONNECT`.
pub(super) fn cached_third_party_vpn_active() -> bool {
    let cached = {
        let guard = vpn_hint_cache().lock().unwrap_or_else(|e| e.into_inner());
        guard.value
    };
    if let Some((updated_at, active)) = cached
        && updated_at.elapsed() < VPN_HINT_CACHE_TTL
    {
        return active;
    }
    if crate::sysproxy::os_effects_enabled()
        && let Ok(handle) = tokio::runtime::Handle::try_current()
        && VPN_REFRESH_INFLIGHT
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    {
        handle.spawn(async {
            let detected =
                tokio::task::spawn_blocking(super::vpn_conflict::detect_active_third_party_vpn)
                    .await
                    .ok()
                    .flatten()
                    .is_some();
            record_third_party_vpn_hint(detected);
            VPN_REFRESH_INFLIGHT.store(false, Ordering::Release);
        });
    }
    cached.is_some_and(|(_, active)| active)
}

/// Returns `true` when traffic is likely traversing a nested tunnel (`chained_proxy`,
/// recent TUN FakeIP DNS answer, or cached active 3rd-party VPN). Never blocks.
pub(super) fn is_double_tunnel_active(chained_proxy: Option<&str>) -> bool {
    chained_proxy.is_some()
        || crate::auditor::network::is_fake_ip_tun_observed()
        || cached_third_party_vpn_active()
}

/// Returns `true` for a user-supplied single-entry SOCKS5 route whose Attempt #1 budget
/// is relaxed from 5s to 8s to accommodate slower residential SOCKS5 handshakes.
pub(super) fn is_single_entry_custom_socks5(route: &Route) -> bool {
    route.allows_local_entries()
        && route.entries.len() == 1
        && route.entries[0].proto == crate::routing::EntryProto::Socks5
}

/// Computes the Attempt #1 timeout cap without blocking:
/// - `9s` for active double-tunnel / 3rd-party VPN / FakeIP TUN;
/// - `8s` for `is_single_entry_custom_socks5`;
/// - `5s` for standard direct entry connections.
pub(super) fn first_attempt_cap(route: &Route, double_tunnel_active: bool) -> Duration {
    if double_tunnel_active {
        DOUBLE_TUNNEL_FIRST_ATTEMPT_CAP
    } else if is_single_entry_custom_socks5(route) {
        CUSTOM_SOCKS5_FIRST_ATTEMPT_CAP
    } else {
        DIRECT_FIRST_ATTEMPT_CAP
    }
}

/// Total per-route connect budget: extended to 15s when a double tunnel / 3rd-party VPN
/// is active so Attempt #2 still has room after a 9s Attempt #1; 12s in direct mode.
pub(super) fn route_entry_timeout(chained_proxy: Option<&str>) -> Duration {
    if is_double_tunnel_active(chained_proxy) {
        Duration::from_secs(ROUTE_ENTRY_TIMEOUT_VPN_SECS)
    } else {
        Duration::from_secs(super::ROUTE_ENTRY_TIMEOUT_SECS)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RetryDnsAction {
    /// Preserve cached DNS (e.g. slow nested tunnel timeout or IP-literal route).
    None,
    /// Clear only TUN FakeIP entries, keeping verified public IPs intact.
    ClearFakeIpOnly,
    /// Clear all cached entry DNS records (dead direct endpoint on hostname route).
    ClearAll,
}

pub(super) fn classify_retry_dns_action(
    route: &Route,
    err: &io::Error,
    double_tunnel_active: bool,
) -> RetryDnsAction {
    if route
        .entries
        .iter()
        .all(|e| e.host.parse::<IpAddr>().is_ok())
    {
        return RetryDnsAction::None;
    }
    let msg = err.to_string();
    let is_dns_err = msg.contains("DNS") || msg.contains("did not resolve");
    let is_endpoint_unreachable = matches!(
        err.kind(),
        ErrorKind::ConnectionRefused
            | ErrorKind::HostUnreachable
            | ErrorKind::NetworkUnreachable
            | ErrorKind::AddrNotAvailable
    );
    if double_tunnel_active {
        if is_dns_err || is_endpoint_unreachable {
            RetryDnsAction::ClearFakeIpOnly
        } else {
            RetryDnsAction::None
        }
    } else if is_endpoint_unreachable {
        RetryDnsAction::ClearAll
    } else if is_dns_err || err.kind() == ErrorKind::TimedOut {
        RetryDnsAction::ClearFakeIpOnly
    } else {
        RetryDnsAction::None
    }
}

/// Applies selective DNS cache invalidation before a retry instead of unconditionally wiping
/// the global cache on slow nested tunnels.
pub(super) fn apply_retry_dns_invalidation(
    route: &Route,
    err: &io::Error,
    double_tunnel_active: bool,
) {
    match classify_retry_dns_action(route, err, double_tunnel_active) {
        RetryDnsAction::None => {}
        RetryDnsAction::ClearFakeIpOnly => crate::routing::net::clear_fake_ip_entry_dns_cache(),
        RetryDnsAction::ClearAll => crate::routing::net::clear_entry_dns_cache(),
    }
}

const BASE_ROUTE_ALERT_THROTTLE_SECS: u64 = 30;
const MAX_ROUTE_ALERT_BACKOFF_EXP: u32 = 4;

#[derive(Debug, Clone)]
struct RouteAlertEntry {
    last_emitted_at: Instant,
    consecutive_failures: u32,
    offline_episode_notified: bool,
}

/// Per-route alert throttle:
/// - At most 1 notification per offline/sleep episode until `mark_reachable` resets it.
/// - Exponential backoff (30s -> 60s -> 120s -> 240s -> 480s) for repeated non-offline failures.
/// - `mark_reachable` resets the backoff exponent and offline episode lock while preserving
///   `last_emitted_at` so intermittent flapping within the 30s window cannot spam toasts.
#[derive(Debug, Default)]
pub(super) struct RouteAlertThrottle {
    entries: HashMap<String, RouteAlertEntry>,
}

pub(super) fn is_offline_or_sleep_detail(reason: RouteDownReason, detail: Option<&str>) -> bool {
    if reason != RouteDownReason::Unreachable {
        return false;
    }
    let Some(raw) = detail else {
        return false;
    };
    let lower = raw.to_ascii_lowercase();
    [
        "network is unreachable",
        "enetunreach",
        "no route to host",
        "ehostunreach",
        "host is down",
        "ehostdown",
        "can't assign requested address",
        "eaddrnotavail",
        "network is down",
        "enetdown",
        "software caused connection abort",
        "econnaborted",
        "failed to lookup address",
        "nodename nor servname",
        "name or service not known",
        "temporary failure in name resolution",
        "offline",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

impl RouteAlertThrottle {
    pub(super) fn should_emit(
        &mut self,
        route_id: &str,
        reason: RouteDownReason,
        detail: Option<&str>,
        now: Instant,
    ) -> bool {
        let offline = is_offline_or_sleep_detail(reason, detail);
        let Some(entry) = self.entries.get_mut(route_id) else {
            self.entries.insert(
                route_id.to_string(),
                RouteAlertEntry {
                    last_emitted_at: now,
                    consecutive_failures: 1,
                    offline_episode_notified: offline,
                },
            );
            return true;
        };

        if entry.offline_episode_notified && offline {
            return false;
        }

        let backoff_secs = if entry.consecutive_failures == 0 {
            BASE_ROUTE_ALERT_THROTTLE_SECS
        } else {
            let exp = (entry.consecutive_failures - 1).min(MAX_ROUTE_ALERT_BACKOFF_EXP);
            BASE_ROUTE_ALERT_THROTTLE_SECS.saturating_mul(1u64 << exp)
        };
        if now.saturating_duration_since(entry.last_emitted_at) < Duration::from_secs(backoff_secs)
        {
            return false;
        }

        entry.last_emitted_at = now;
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        if offline {
            entry.offline_episode_notified = true;
        }
        true
    }

    pub(super) fn mark_reachable(&mut self, route_id: &str) -> bool {
        let Some(entry) = self.entries.get_mut(route_id) else {
            return false;
        };
        let was_active = entry.consecutive_failures > 0 || entry.offline_episode_notified;
        entry.consecutive_failures = 0;
        entry.offline_episode_notified = false;
        was_active
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_episode_throttles_to_one_notification_until_mark_reachable() {
        let mut throttle = RouteAlertThrottle::default();
        let t0 = Instant::now();
        assert!(throttle.should_emit(
            "r1",
            RouteDownReason::Unreachable,
            Some("Network is unreachable (os error 51)"),
            t0,
        ));
        assert!(!throttle.should_emit(
            "r1",
            RouteDownReason::Unreachable,
            Some("Network is unreachable (os error 51)"),
            t0 + Duration::from_secs(35),
        ));
        assert!(!throttle.should_emit(
            "r1",
            RouteDownReason::Unreachable,
            Some("Software caused connection abort"),
            t0 + Duration::from_secs(600),
        ));

        throttle.mark_reachable("r1");
        assert!(throttle.should_emit(
            "r1",
            RouteDownReason::Unreachable,
            Some("Network is unreachable (os error 51)"),
            t0 + Duration::from_secs(601),
        ));
    }

    #[test]
    fn exponential_backoff_grows_and_resets_on_mark_reachable() {
        let mut throttle = RouteAlertThrottle::default();
        let t0 = Instant::now();
        assert!(throttle.should_emit("r2", RouteDownReason::Unreachable, Some("timeout 1"), t0));
        assert!(!throttle.should_emit(
            "r2",
            RouteDownReason::Unreachable,
            Some("timeout 2"),
            t0 + Duration::from_secs(29),
        ));
        // 30s passed -> 2nd emit, next backoff is 60s
        let t1 = t0 + Duration::from_secs(30);
        assert!(throttle.should_emit("r2", RouteDownReason::Unreachable, Some("timeout 3"), t1));
        assert!(!throttle.should_emit(
            "r2",
            RouteDownReason::Unreachable,
            Some("timeout 4"),
            t1 + Duration::from_secs(59),
        ));
        // 60s passed -> 3rd emit, next backoff is 120s
        let t2 = t1 + Duration::from_secs(60);
        assert!(throttle.should_emit("r2", RouteDownReason::Unreachable, Some("timeout 5"), t2));
        assert!(!throttle.should_emit(
            "r2",
            RouteDownReason::Unreachable,
            Some("timeout 6"),
            t2 + Duration::from_secs(119),
        ));

        // mark_reachable resets backoff exponent, while preserving the 30s window from t2
        assert!(throttle.mark_reachable("r2"));
        assert!(!throttle.mark_reachable("r2"));
        assert!(!throttle.mark_reachable("unknown-route"));
        assert!(!throttle.should_emit(
            "r2",
            RouteDownReason::Unreachable,
            Some("flapping"),
            t2 + Duration::from_secs(10),
        ));
        assert!(throttle.should_emit(
            "r2",
            RouteDownReason::Unreachable,
            Some("new episode"),
            t2 + Duration::from_secs(30),
        ));
    }
}
