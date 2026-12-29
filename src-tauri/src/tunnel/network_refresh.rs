//! Sleep/Wake keep-alive, debounced `NetworkChanged` rebind, physical adapter detection,
//! and DDNS/CDN route refresh for the v5.0 Core Tunnel Engine (`Layer 2`).
//!
//! Strictly Zero-LOLBin on Windows: uses native Win32 IP Helper (`GetAdaptersAddresses` via
//! `win_native::network`) and `dnsapi.dll` (`DnsFlushResolverCache` via `Win32DnsAdapterOps`).

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{LazyLock, Mutex, RwLock};
use std::time::Duration;

use super::backend::{TunnelBackend, TunnelConfig, TunnelError, TunnelLifecycleState};
use crate::state::CoreTunnelMode;

/// Debounce window (ms) for `PowerEvent::NetworkChanged` refreshes to prevent Wi-Fi flapping storms.
pub const NETWORK_REFRESH_DEBOUNCE_MS: u64 = 1500;

const DNS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);
const CLASH_CONN_DELETE_TIMEOUT: Duration = Duration::from_secs(3);
const WAKE_LIVENESS_TIMEOUT: Duration = Duration::from_millis(1500);

/// Win32 `MIB_IF_TYPE` / IANA interface type constants used for physical adapter filtering.
#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
const IF_TYPE_ETHERNET_CSMACD: u32 = 6;
#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
const IF_TYPE_IEEE80211: u32 = 71;
#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
const IF_TYPE_TUNNEL: u32 = 131;

/// Substrings that unambiguously identify virtual, container, packet-capture, or VPN adapters.
const VIRTUAL_ADAPTER_SUBSTRINGS: &[&str] = &[
    "vethernet",
    "wsl",
    "hyper-v",
    "docker",
    "wintun",
    "tailscale",
    "wireguard",
    "loopback",
    "vmware",
    "virtualbox",
    "npcap",
    "zastava tunnel",
    "zastava",
];

static OS_SLEEP_ACTIVE: AtomicBool = AtomicBool::new(false);
static TUNNEL_SLEEPING: AtomicBool = AtomicBool::new(false);
static WAKE_REBIND_DEPTH: AtomicUsize = AtomicUsize::new(0);
static LAST_TUNNEL_CONFIG: LazyLock<RwLock<Option<TunnelConfig>>> =
    LazyLock::new(|| RwLock::new(None));
type RouteSnapshot = (Option<String>, BTreeSet<IpAddr>);

static LAST_ROUTE_SNAPSHOT: LazyLock<Mutex<Option<RouteSnapshot>>> =
    LazyLock::new(|| Mutex::new(None));
static REFRESH_MUTEX: LazyLock<tokio::sync::Mutex<()>> =
    LazyLock::new(|| tokio::sync::Mutex::new(()));

/// Action chosen when waking from OS sleep based on live backend state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WakeAction {
    /// Sidecar / NE / WinTun helper survived sleep: rebind in place without restart/UAC.
    RebindOnly,
    /// Sidecar / NE genuinely died during sleep: full restart fallback required.
    RestartRequired,
    /// Integrity failure / quarantined state: do not auto-restart.
    Noop,
}

/// Outcome returned by [`handle_wake_or_network_change`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkRefreshAction {
    Noop,
    Rebound {
        reloaded: bool,
        primary_interface: Option<String>,
        resolved_ip_count: usize,
        connections_closed: bool,
        dns_flushed: bool,
    },
    RestartRequired,
}

/// Pure debounce predicate: returns `true` when no prior refresh fired or at least `window_ms`
/// have elapsed since `last_ms` (monotonic milliseconds).
pub fn should_trigger_refresh(last_ms: Option<u64>, now_ms: u64, window_ms: u64) -> bool {
    match last_ms {
        None => true,
        Some(prev) => now_ms.saturating_sub(prev) >= window_ms,
    }
}

/// Returns `true` when `state` allows lightweight in-place wake rebind vs full restart.
pub fn decide_wake_action(state: TunnelLifecycleState) -> WakeAction {
    match state {
        TunnelLifecycleState::Running | TunnelLifecycleState::Starting => WakeAction::RebindOnly,
        TunnelLifecycleState::Stopped | TunnelLifecycleState::Error => WakeAction::RestartRequired,
        TunnelLifecycleState::Quarantined => WakeAction::Noop,
    }
}

/// Pure wake decision helper: on `os_wake`, never accept a cached `Running` status when the
/// live loopback controller probe failed.
pub fn decide_wake_rebind_outcome(os_wake: bool, live_reachable: bool) -> bool {
    !os_wake || live_reachable
}

/// Probes the loopback Clash controller `/version` endpoint with a tight 1.5s timeout.
pub async fn probe_controller_live(controller_port: u16, controller_secret: &str) -> bool {
    if controller_port == 0 {
        return false;
    }
    let Some(client) = super::sidecar_core_helpers::build_probe_client(WAKE_LIVENESS_TIMEOUT)
    else {
        return false;
    };
    super::sidecar_core_helpers::probe_controller_version(
        &client,
        controller_port,
        controller_secret,
    )
    .await
}

/// Returns `true` when the primary interface or resolved node IP set changed.
pub fn has_route_inputs_changed(
    prev_iface: Option<&str>,
    prev_ips: &BTreeSet<IpAddr>,
    next_iface: Option<&str>,
    next_ips: &BTreeSet<IpAddr>,
) -> bool {
    prev_iface != next_iface || prev_ips != next_ips
}

fn contains_tap_token(lower: &str) -> bool {
    lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|tok| {
            tok == "tap" || (tok.starts_with("tap") && tok[3..].bytes().all(|b| b.is_ascii_digit()))
        })
}

/// Pure filter identifying virtual/tunnel/container/loopback Windows adapter names or descriptions.
pub fn is_virtual_adapter_name(name: &str, desc: &str) -> bool {
    let name_l = name.trim().to_ascii_lowercase();
    let desc_l = desc.trim().to_ascii_lowercase();
    VIRTUAL_ADAPTER_SUBSTRINGS
        .iter()
        .any(|pat| name_l.contains(pat) || desc_l.contains(pat))
        || contains_tap_token(&name_l)
        || contains_tap_token(&desc_l)
}

/// Pure filter determining whether a Windows `AdapterInfo` row is a valid physical uplink.
pub fn is_physical_adapter_candidate(
    if_type: u32,
    is_up: bool,
    friendly_name: &str,
    desc: &str,
    has_ip: bool,
) -> bool {
    is_up
        && has_ip
        && if_type != IF_TYPE_SOFTWARE_LOOPBACK
        && if_type != IF_TYPE_TUNNEL
        && !is_virtual_adapter_name(friendly_name, desc)
}

#[cfg(target_os = "windows")]
pub fn detect_windows_physical_adapter() -> Option<String> {
    let adapters = crate::win_native::network::get_adapters_addresses().ok()?;
    let mut best: Option<(u8, String)> = None;
    for a in adapters {
        let has_v4 = !a.ipv4_addrs.is_empty();
        let has_ip = has_v4 || !a.ipv6_addrs.is_empty();
        if !is_physical_adapter_candidate(
            a.if_type,
            a.is_up,
            &a.friendly_name,
            &a.description,
            has_ip,
        ) {
            continue;
        }
        let name = a.friendly_name.trim();
        if name.is_empty() {
            continue;
        }
        let is_std_phy = a.if_type == IF_TYPE_IEEE80211 || a.if_type == IF_TYPE_ETHERNET_CSMACD;
        let score = (u8::from(is_std_phy) << 1) | u8::from(has_v4);
        if best.as_ref().is_none_or(|(prev, _)| score > *prev) {
            best = Some((score, name.to_string()));
        }
    }
    best.map(|(_, name)| name)
}

#[cfg(not(target_os = "windows"))]
pub fn detect_windows_physical_adapter() -> Option<String> {
    None
}

/// Cross-platform primary physical non-virtual interface detector.
pub fn detect_primary_physical_interface() -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        detect_windows_physical_adapter()
    }
    #[cfg(not(target_os = "windows"))]
    {
        crate::sysproxy::platform::detect_primary_physical_interface()
    }
}

pub fn set_os_sleep_active(sleeping: bool) {
    OS_SLEEP_ACTIVE.store(sleeping, Ordering::SeqCst);
}

pub fn is_os_sleep_active() -> bool {
    OS_SLEEP_ACTIVE.load(Ordering::SeqCst)
}

pub fn set_tunnel_sleeping(sleeping: bool) {
    TUNNEL_SLEEPING.store(sleeping, Ordering::SeqCst);
}

pub fn is_tunnel_sleeping() -> bool {
    TUNNEL_SLEEPING.load(Ordering::SeqCst)
}

pub fn take_tunnel_sleeping() -> bool {
    TUNNEL_SLEEPING.swap(false, Ordering::SeqCst)
}

/// RAII guard marking an OS wake rebind (or fallback restart) in flight.
/// Uses a depth counter so overlapping wake calls never clear the flag prematurely.
pub struct WakeRebindGuard(());

impl Drop for WakeRebindGuard {
    fn drop(&mut self) {
        let mut cur = WAKE_REBIND_DEPTH.load(Ordering::SeqCst);
        while cur > 0 {
            match WAKE_REBIND_DEPTH.compare_exchange_weak(
                cur,
                cur - 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => break,
                Err(next) => cur = next,
            }
        }
    }
}

/// Marks wake rebind as in-flight until the returned guard is dropped.
pub fn enter_wake_rebind() -> WakeRebindGuard {
    WAKE_REBIND_DEPTH.fetch_add(1, Ordering::SeqCst);
    WakeRebindGuard(())
}

/// Returns `true` while any [`WakeRebindGuard`] is alive.
pub fn is_wake_rebind_in_flight() -> bool {
    WAKE_REBIND_DEPTH.load(Ordering::SeqCst) > 0
}

pub fn clear_sleep_state() {
    OS_SLEEP_ACTIVE.store(false, Ordering::SeqCst);
    TUNNEL_SLEEPING.store(false, Ordering::SeqCst);
}

pub fn record_last_tunnel_config(cfg: &TunnelConfig) {
    if let Ok(mut guard) = LAST_TUNNEL_CONFIG.write() {
        *guard = Some(cfg.clone());
    }
}

pub fn last_tunnel_config() -> Option<TunnelConfig> {
    LAST_TUNNEL_CONFIG.read().ok().and_then(|g| g.clone())
}

/// Closes all stale upstream connections on loopback Clash API (`DELETE /connections`).
pub async fn close_all_clash_connections(
    controller_port: u16,
    controller_secret: &str,
) -> Result<(), TunnelError> {
    if controller_port == 0 {
        return Err(TunnelError::InvalidConfig(
            "controller port must be non-zero".to_string(),
        ));
    }
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(CLASH_CONN_DELETE_TIMEOUT)
        .build()
        .map_err(|e| TunnelError::ClashApiError(format!("http client init failed: {e}")))?;
    let url = format!("http://127.0.0.1:{controller_port}/connections");
    let mut req = client.delete(url);
    if !controller_secret.is_empty() {
        req = req.bearer_auth(controller_secret);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| TunnelError::ClashApiError(format!("DELETE /connections failed: {e}")))?;
    if !resp.status().is_success() {
        return Err(TunnelError::ClashApiError(format!(
            "DELETE /connections returned HTTP {}",
            resp.status()
        )));
    }
    Ok(())
}

/// Flushes OS DNS resolver cache natively (Windows `dnsapi.dll`, macOS temp DNS cache invalidation).
pub fn flush_os_dns_cache() -> Result<(), TunnelError> {
    #[cfg(target_os = "windows")]
    {
        use super::win_dns_journal::{DnsAdapterOps, Win32DnsAdapterOps};
        Win32DnsAdapterOps.flush_dns_cache()
    }
    #[cfg(target_os = "macos")]
    {
        crate::sysproxy::platform::invalidate_temp_dns_cache();
        Ok(())
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        Ok(())
    }
}

/// Resolves domain-based proxy node endpoints (DDNS/CDN rotation) within a tight 2s budget.
pub async fn resolve_proxy_node_ips(cfg: &TunnelConfig) -> BTreeSet<IpAddr> {
    let mut targets: Vec<(String, u16)> = Vec::new();
    for node in &cfg.nodes {
        let host = node
            .server
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']');
        if host.is_empty() || host.parse::<IpAddr>().is_ok() {
            continue;
        }
        let port = if node.port == 0 { 443 } else { node.port };
        if !targets
            .iter()
            .any(|(h, p)| h.eq_ignore_ascii_case(host) && *p == port)
        {
            targets.push((host.to_string(), port));
        }
    }
    if targets.is_empty() {
        return BTreeSet::new();
    }
    let mut join_set = tokio::task::JoinSet::new();
    for (host, port) in targets {
        join_set.spawn(async move {
            tokio::time::timeout(DNS_LOOKUP_TIMEOUT, tokio::net::lookup_host((host, port)))
                .await
                .ok()
                .and_then(Result::ok)
                .map(|addrs| addrs.map(|a| a.ip()).collect::<Vec<_>>())
                .unwrap_or_default()
        });
    }
    let mut out = BTreeSet::new();
    let deadline = tokio::time::sleep(DNS_LOOKUP_TIMEOUT);
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            _ = &mut deadline => break,
            res = join_set.join_next() => {
                let Some(joined) = res else { break; };
                if let Ok(ips) = joined {
                    for ip in ips {
                        if !ip.is_loopback() && !ip.is_unspecified() {
                            out.insert(ip);
                        }
                    }
                }
            }
        }
    }
    out
}

fn resolve_route_snapshot(
    prev: Option<&RouteSnapshot>,
    cfg_primary_interface: Option<&str>,
    next_iface: Option<String>,
    next_ips: BTreeSet<IpAddr>,
    is_wake: bool,
) -> (RouteSnapshot, bool) {
    match prev {
        Some((pi, pips)) => {
            let eff_iface = if !is_wake && next_iface.is_none() && pi.is_some() {
                pi.clone()
            } else {
                next_iface
            };
            let eff_ips = if !is_wake && next_ips.is_empty() && !pips.is_empty() {
                pips.clone()
            } else {
                next_ips
            };
            let changed =
                has_route_inputs_changed(pi.as_deref(), pips, eff_iface.as_deref(), &eff_ips);
            ((eff_iface, eff_ips), changed)
        }
        None => {
            let eff_iface = if !is_wake && next_iface.is_none() && cfg_primary_interface.is_some() {
                cfg_primary_interface.map(str::to_string)
            } else {
                next_iface
            };
            let changed = cfg_primary_interface != eff_iface.as_deref();
            ((eff_iface, next_ips), changed)
        }
    }
}

/// Handles OS wake or debounced `NetworkChanged` without killing an alive elevated helper/NE.
pub async fn handle_wake_or_network_change(
    backend: &std::sync::Arc<dyn TunnelBackend>,
    cfg: &TunnelConfig,
    reason: &str,
) -> NetworkRefreshAction {
    handle_wake_or_network_change_inner(backend, cfg, reason, None).await
}

async fn handle_wake_or_network_change_inner(
    backend: &std::sync::Arc<dyn TunnelBackend>,
    cfg: &TunnelConfig,
    reason: &str,
    detected_inputs: Option<(Option<String>, BTreeSet<IpAddr>)>,
) -> NetworkRefreshAction {
    let _guard = REFRESH_MUTEX.lock().await;
    let Ok(st) = backend.status().await else {
        return NetworkRefreshAction::Noop;
    };
    let is_wake = reason == "os_wake";
    match decide_wake_action(st.state) {
        WakeAction::RestartRequired => {
            if is_wake {
                NetworkRefreshAction::RestartRequired
            } else {
                NetworkRefreshAction::Noop
            }
        }
        WakeAction::Noop => NetworkRefreshAction::Noop,
        WakeAction::RebindOnly => {
            if is_wake {
                let live_ok =
                    probe_controller_live(cfg.controller_port, &cfg.controller_secret).await;
                if !decide_wake_rebind_outcome(is_wake, live_ok) {
                    crate::diagnostics::record(
                        "tunnel:refresh",
                        &format!(
                            "reason={reason} live_probe=failed port={} action=restart_required",
                            cfg.controller_port
                        ),
                    );
                    return NetworkRefreshAction::RestartRequired;
                }
            }
            let (next_iface, next_ips) = match detected_inputs {
                Some(inputs) => inputs,
                None => {
                    let iface = detect_primary_physical_interface();
                    let ips =
                        if cfg.mode == CoreTunnelMode::FullVpnExceptRu || !cfg.nodes.is_empty() {
                            resolve_proxy_node_ips(cfg).await
                        } else {
                            BTreeSet::new()
                        };
                    (iface, ips)
                }
            };
            let prev = LAST_ROUTE_SNAPSHOT
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let ((eff_iface, eff_ips), changed) = resolve_route_snapshot(
                prev.as_ref(),
                cfg.primary_interface.as_deref(),
                next_iface,
                next_ips,
                is_wake,
            );
            let (connections_closed, dns_flushed) = if is_wake || changed {
                let closed =
                    close_all_clash_connections(cfg.controller_port, &cfg.controller_secret)
                        .await
                        .is_ok();
                let flushed = flush_os_dns_cache().is_ok();
                (closed, flushed)
            } else {
                (false, false)
            };
            let mut reloaded = false;
            if changed {
                let mut next_cfg = cfg.clone();
                next_cfg.primary_interface = eff_iface.clone();
                if backend.reload(&next_cfg).await.is_ok() {
                    reloaded = true;
                    record_last_tunnel_config(&next_cfg);
                }
            }
            if is_wake || changed || prev.is_none() {
                *LAST_ROUTE_SNAPSHOT
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) =
                    Some((eff_iface.clone(), eff_ips.clone()));
            }
            crate::diagnostics::record(
                "tunnel:refresh",
                &format!(
                    "reason={reason} reloaded={reloaded} iface={} ips={} closed={connections_closed} dns={dns_flushed}",
                    eff_iface.as_deref().unwrap_or("none"),
                    eff_ips.len()
                ),
            );
            NetworkRefreshAction::Rebound {
                reloaded,
                primary_interface: eff_iface,
                resolved_ip_count: eff_ips.len(),
                connections_closed,
                dns_flushed,
            }
        }
    }
}

#[cfg(test)]
#[path = "network_refresh_tests.rs"]
mod tests;
