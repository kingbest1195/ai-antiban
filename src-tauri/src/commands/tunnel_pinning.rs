//! Strict IP pinning (Decision A2) conflict detection, repin handling, and Russian error formatting.

use serde::Serialize;

use crate::commands::tunnel::tunnel_nodes::infer_country_code;
use crate::state::{AppState, AppStateData};
use crate::tunnel::{MergedLibraryNode, TunnelError};

#[derive(Serialize)]
struct StrictPinConflictPayload<'a> {
    pinned_ip: &'a str,
    pinned_country: Option<String>,
    target_name: &'a str,
    target_exit_ip: Option<&'a str>,
}

pub(super) fn ip_matches(lhs: &str, rhs: &str) -> bool {
    match (
        lhs.trim().parse::<std::net::IpAddr>(),
        rhs.trim().parse::<std::net::IpAddr>(),
    ) {
        (Ok(a), Ok(b)) => a == b,
        _ => lhs.trim().eq_ignore_ascii_case(rhs.trim()),
    }
}

pub(super) fn effective_pinned_ip_for_tunnel(data: &AppStateData) -> Option<String> {
    data.pinned_ips
        .get("anthropic")
        .or_else(|| data.pinned_ips.get("default"))
        .map(String::as_str)
        .or(data.pinned_ip.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn node_declared_exit_ip(item: &MergedLibraryNode) -> Option<&str> {
    item.node
        .exit_ip
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            item.node
                .zastava_route
                .as_ref()
                .and_then(|r| r.exit_ip.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
}

fn resolve_pinned_country(
    data: &AppStateData,
    pinned_ip: &str,
    merged: &[MergedLibraryNode],
) -> Option<String> {
    for hist in data.ip_history.values() {
        if let Some(entry) = hist.iter().rev().find(|e| ip_matches(&e.ip, pinned_ip)) {
            let cc = entry.country_code.trim();
            if !cc.is_empty() {
                return Some(cc.to_string());
            }
        }
    }
    for route in &data.routes {
        let matches_route = route
            .exit_ip
            .as_deref()
            .is_some_and(|ip| ip_matches(ip, pinned_ip))
            || route.entries.iter().any(|e| ip_matches(&e.host, pinned_ip));
        if matches_route {
            if let Some(cc) = route
                .country
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return Some(cc.to_string());
            }
            if let Some(cc) = infer_country_code(&route.label) {
                return Some(cc);
            }
        }
    }
    for item in merged {
        if node_declared_exit_ip(item).is_some_and(|ip| ip_matches(ip, pinned_ip))
            && let Some(cc) = infer_country_code(&item.display_name)
        {
            return Some(cc);
        }
    }
    None
}

fn ip_matches_any_pin(data: &AppStateData, target_exit: &str, primary_pinned: &str) -> bool {
    if ip_matches(target_exit, primary_pinned) {
        return true;
    }
    for scope in ["anthropic", "default"] {
        if let Some(list) = data.pinned_ips_multi.get(scope)
            && list.iter().any(|ip| ip_matches(target_exit, ip))
        {
            return true;
        }
    }
    false
}

fn pinned_belongs_to_legacy_route_or_other_node(
    data: &AppStateData,
    pinned: &str,
    target: &MergedLibraryNode,
    merged: &[MergedLibraryNode],
) -> bool {
    let matches_legacy_route = data.routes.iter().any(|r| {
        r.exit_ip
            .as_deref()
            .is_some_and(|ip| ip_matches(ip, pinned))
            || r.entries.iter().any(|e| ip_matches(&e.host, pinned))
    });
    if matches_legacy_route {
        return true;
    }
    merged.iter().any(|other| {
        other.unique_name != target.unique_name
            && node_declared_exit_ip(other).is_some_and(|ip| ip_matches(ip, pinned))
    })
}

/// Validates strict IP pinning for `target` before starting or switching tunnel nodes (Decision A2).
/// Returns `Err("STRICT_PIN_CONFLICT:<json>")` when conflicting and `!allow_repin`, or updates/clears
/// stale pins when `allow_repin` is `true`.
pub(in super::super) async fn check_or_apply_strict_pin(
    state: &AppState,
    target: &MergedLibraryNode,
    merged: &[MergedLibraryNode],
    allow_repin: bool,
) -> Result<(), String> {
    let data = state.get_data().await;
    if !data.strict_pinning_enabled {
        return Ok(());
    }
    let target_server = format!("{}:{}", target.node.server, target.node.port);
    let Some(pinned) = effective_pinned_ip_for_tunnel(&data) else {
        if data.v50.pinned_tunnel_node.as_deref() != Some(target.unique_name.as_str())
            || data.v50.pinned_tunnel_server.as_deref() != Some(target_server.as_str())
        {
            let mut w = state.write().await;
            w.v50.pinned_tunnel_node = Some(target.unique_name.clone());
            w.v50.pinned_tunnel_server = Some(target_server);
            drop(w);
            state.save_async().await.map_err(|e| e.to_string())?;
        }
        return Ok(());
    };

    let target_exit = node_declared_exit_ip(target);
    let conflicts = match target_exit {
        Some(texit) => !ip_matches_any_pin(&data, texit, &pinned),
        None => {
            if pinned_belongs_to_legacy_route_or_other_node(&data, &pinned, target, merged) {
                true
            } else {
                let same_node = data.v50.pinned_tunnel_node.as_deref()
                    == Some(target.unique_name.as_str())
                    || data.v50.pinned_tunnel_server.as_deref() == Some(target_server.as_str());
                !same_node
            }
        }
    };

    if !conflicts {
        if data.v50.pinned_tunnel_node.as_deref() != Some(target.unique_name.as_str())
            || data.v50.pinned_tunnel_server.as_deref() != Some(target_server.as_str())
        {
            let mut w = state.write().await;
            w.v50.pinned_tunnel_node = Some(target.unique_name.clone());
            w.v50.pinned_tunnel_server = Some(target_server);
            drop(w);
            state.save_async().await.map_err(|e| e.to_string())?;
        }
        return Ok(());
    }

    if !allow_repin {
        let pinned_country = resolve_pinned_country(&data, &pinned, merged);
        crate::diagnostics::record(
            "tunnel:pin_conflict",
            &format!(
                "target={} pinned_country={}",
                target.unique_name,
                pinned_country.as_deref().unwrap_or("unknown")
            ),
        );
        let payload = StrictPinConflictPayload {
            pinned_ip: &pinned,
            pinned_country,
            target_name: &target.unique_name,
            target_exit_ip: target_exit,
        };
        let json = serde_json::to_string(&payload).map_err(|e| e.to_string())?;
        return Err(format!("STRICT_PIN_CONFLICT:{json}"));
    }

    {
        let mut w = state.write().await;
        if let Some(texit) = target_exit {
            let ip = texit.to_string();
            w.pinned_ip = Some(ip.clone());
            w.pinned_ips.insert("default".to_string(), ip.clone());
            w.pinned_ips.insert("anthropic".to_string(), ip.clone());
            w.pinned_ips_multi
                .insert("default".to_string(), vec![ip.clone()]);
            w.pinned_ips_multi.insert("anthropic".to_string(), vec![ip]);
        } else {
            w.pinned_ip = None;
            w.pinned_ips.remove("default");
            w.pinned_ips.remove("anthropic");
            w.pinned_ips_multi.remove("default");
            w.pinned_ips_multi.remove("anthropic");
        }
        w.v50.pinned_tunnel_node = Some(target.unique_name.clone());
        w.v50.pinned_tunnel_server = Some(target_server);
    }
    state.save_async().await.map_err(|e| e.to_string())?;
    crate::diagnostics::record(
        "tunnel:repin",
        &format!(
            "target={} exit_ip_known={}",
            target.unique_name,
            target_exit.is_some()
        ),
    );
    Ok(())
}

type VpnConflictCacheKey = (Option<String>, bool);

#[derive(Debug, Clone)]
struct VpnConflictCacheEntry {
    cached_at: std::time::Instant,
    epoch: u64,
    key: VpnConflictCacheKey,
    value: Option<String>,
}

const THIRD_PARTY_VPN_CACHE_TTL_SHORT: std::time::Duration = std::time::Duration::from_secs(3);
const THIRD_PARTY_VPN_CACHE_TTL_HEALTHY_NE: std::time::Duration =
    std::time::Duration::from_secs(45);

fn third_party_vpn_cache_ttl(tun_elevated: bool, value: Option<&str>) -> std::time::Duration {
    if tun_elevated && value.is_none() {
        THIRD_PARTY_VPN_CACHE_TTL_HEALTHY_NE
    } else {
        THIRD_PARTY_VPN_CACHE_TTL_SHORT
    }
}

#[derive(Default)]
struct VpnConflictCache {
    entry: Option<VpnConflictCacheEntry>,
}

impl VpnConflictCache {
    fn get(
        &self,
        key: &VpnConflictCacheKey,
        epoch: u64,
        now: std::time::Instant,
    ) -> Option<Option<String>> {
        let entry = self.entry.as_ref()?;
        if entry.epoch != epoch || &entry.key != key {
            return None;
        }
        let ttl = third_party_vpn_cache_ttl(entry.key.1, entry.value.as_deref());
        if now.saturating_duration_since(entry.cached_at) < ttl {
            Some(entry.value.clone())
        } else {
            None
        }
    }

    fn store(
        &mut self,
        key: VpnConflictCacheKey,
        epoch: u64,
        value: Option<String>,
        now: std::time::Instant,
    ) {
        self.entry = Some(VpnConflictCacheEntry {
            cached_at: now,
            epoch,
            key,
            value,
        });
    }

    fn clear(&mut self) {
        self.entry = None;
    }
}

static THIRD_PARTY_VPN_CONFLICT_CACHE: std::sync::Mutex<VpnConflictCache> =
    std::sync::Mutex::new(VpnConflictCache { entry: None });

/// Clears the cached third-party VPN conflict verdict (e.g. on tunnel start/stop, network change,
/// or after auto-disconnecting competing macOS VPNs before starting `FullVpnExceptRu`).
pub(in super::super) fn invalidate_third_party_vpn_conflict_cache() {
    crate::tunnel::macos_ne_backend::invalidate_third_party_vpn_conflict_cache();
    THIRD_PARTY_VPN_CONFLICT_CACHE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
}

/// Probes third-party VPN conflicts with an explicit option to bypass the TTL cache.
#[allow(dead_code)]
pub(in super::super) async fn detect_full_vpn_third_party_conflict_fresh(
    zastava_utun: Option<String>,
    tun_elevated: bool,
) -> Option<String> {
    detect_full_vpn_third_party_conflict_inner(zastava_utun, tun_elevated, true).await
}

pub(in super::super) async fn detect_full_vpn_third_party_conflict(
    zastava_utun: Option<String>,
    tun_elevated: bool,
) -> Option<String> {
    detect_full_vpn_third_party_conflict_inner(zastava_utun, tun_elevated, false).await
}

async fn detect_full_vpn_third_party_conflict_inner(
    _zastava_utun: Option<String>,
    _tun_elevated: bool,
    _bypass_cache: bool,
) -> Option<String> {
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    {
        if !crate::sysproxy::os_effects_enabled() {
            return None;
        }
        let cache_key = (_zastava_utun.clone(), _tun_elevated);
        let cache_epoch = crate::tunnel::macos_ne_backend::third_party_vpn_conflict_cache_epoch();
        if !_bypass_cache
            && let Some(cached_res) = THIRD_PARTY_VPN_CONFLICT_CACHE
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&cache_key, cache_epoch, std::time::Instant::now())
        {
            return cached_res;
        }
        let res = tokio::time::timeout(
            std::time::Duration::from_millis(800),
            tokio::task::spawn_blocking(move || {
                #[cfg(target_os = "macos")]
                {
                    crate::tunnel::macos_ne_backend::detect_active_competing_macos_vpn(
                        _zastava_utun.as_deref(),
                    )
                }
                #[cfg(target_os = "windows")]
                {
                    let adapters = crate::win_native::network::get_adapters_addresses().ok()?;
                    crate::proxy::server::vpn_conflict::detect_windows_vpn_conflict_for_tunnel(
                        &adapters,
                        _tun_elevated,
                    )
                }
            }),
        )
        .await
        .ok()
        .and_then(Result::ok)
        .flatten();
        if crate::tunnel::macos_ne_backend::third_party_vpn_conflict_cache_epoch() == cache_epoch {
            THIRD_PARTY_VPN_CONFLICT_CACHE
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .store(
                    cache_key,
                    cache_epoch,
                    res.clone(),
                    std::time::Instant::now(),
                );
        }
        res
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        None
    }
}

#[cfg(target_os = "macos")]
static MACOS_SYSEXT_ENABLED_CACHE: std::sync::Mutex<Option<(std::time::Instant, Option<bool>)>> =
    std::sync::Mutex::new(None);

#[cfg(target_os = "macos")]
const MACOS_SYSEXT_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(2);

#[cfg(any(target_os = "macos", test))]
pub(super) fn parse_macos_sysext_enabled(stdout: &str) -> bool {
    stdout.lines().any(|line| {
        line.contains(crate::tunnel::macos_signing_gate::MACOS_SYSEXT_BUNDLE_ID)
            && line.contains("activated enabled")
    })
}

/// Side-effect-free cached (2s TTL) check whether Zastava's macOS Packet Tunnel System Extension
/// is `activated enabled` in `systemextensionsctl list` (never invokes `OSSystemExtensionRequest`).
pub(in super::super) async fn detect_macos_sysext_enabled() -> Option<bool> {
    #[cfg(target_os = "macos")]
    {
        if !crate::sysproxy::os_effects_enabled() {
            return None;
        }
        if let Some((cached_at, cached_res)) = MACOS_SYSEXT_ENABLED_CACHE
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            && cached_at.elapsed() < MACOS_SYSEXT_CACHE_TTL
        {
            return *cached_res;
        }
        let res = tokio::time::timeout(
            std::time::Duration::from_millis(800),
            tokio::task::spawn_blocking(|| {
                let output = std::process::Command::new("systemextensionsctl")
                    .arg("list")
                    .output()
                    .ok()?;
                if !output.status.success() {
                    return None;
                }
                let stdout = String::from_utf8_lossy(&output.stdout);
                Some(parse_macos_sysext_enabled(&stdout))
            }),
        )
        .await
        .ok()
        .and_then(Result::ok)
        .flatten();
        *MACOS_SYSEXT_ENABLED_CACHE
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some((std::time::Instant::now(), res));
        res
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

pub(in super::super) fn format_tunnel_error_ru(err: &TunnelError) -> String {
    match err {
        TunnelError::FailClosedActive(reason) => {
            format!(
                "Защита fail-closed заблокировала запуск туннеля: {}",
                crate::tunnel::backend::localize_fail_closed_reason_ru(reason)
            )
        }
        TunnelError::SigningGateBlocked(reason) => {
            format!("Системный TUN-интерфейс недоступен: {reason}")
        }
        TunnelError::SidecarQuarantined(reason) => {
            format!("Ядро туннеля изолировано проверкой целостности: {reason}")
        }
        TunnelError::IntegrityFailed(reason) => {
            format!("Ошибка проверки целостности ядра туннеля: {reason}")
        }
        TunnelError::ElevationDeclined(reason) => {
            format!("Отклонён запрос прав администратора для TUN: {reason}")
        }
        TunnelError::NotRunning => "Туннель сейчас не запущен.".to_string(),
        TunnelError::InvalidConfig(reason) => {
            format!("Некорректная конфигурация туннеля: {reason}")
        }
        other => format!("Ошибка туннеля: {other}"),
    }
}

#[cfg(test)]
#[path = "tunnel_pinning_tests.rs"]
mod tests;
