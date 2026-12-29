//! Route-update helpers, MTU/DNS constants, and live `update_routes` IPC for macOS NE.
//!
//! Extracted from `macos_ne_backend.rs` to keep every production module strictly under the
//! 500-line architecture budget while enabling zero-restart `excludedRoutes` updates.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

#[cfg(any(unix, test))]
use serde_json::json;

use super::backend::{TunnelConfig, TunnelError};
use super::macos_ne_ipc::{DEFAULT_NE_HOST_TIMEOUT, NeStartParams, ensure_ne_session_token};
use super::macos_ne_watchdog::{
    NeActiveState, build_ne_excluded_cidrs_with_resolved, resolve_node_server_ips,
};
use crate::state::CoreTunnelMode;

/// Unified default MTU matching the H1 tunnel config compiler and H3 `zastava-tun2socks`.
pub(super) const DEFAULT_NE_MTU: u16 = 1400;

/// Virtual FakeIP DNS endpoint configured inside `NEPacketTunnelProvider` L3 mode.
pub(super) const NE_TUNNEL_DNS_SERVER: &str = "198.19.0.2";

#[cfg(unix)]
const MAX_ROUTE_IPC_RESPONSE_BYTES: usize = 64 * 1024;

/// Returns the effective DNS server list advertised over NE IPC (avoiding dead hardcoded
/// public DNS values that contradict L3 FakeIP `198.19.0.2` or Smart AI Proxy mode).
pub(super) fn effective_ne_dns_servers(mode: CoreTunnelMode, dns_port: Option<u16>) -> Vec<String> {
    if mode == CoreTunnelMode::FullVpnExceptRu && dns_port.is_some() {
        vec![NE_TUNNEL_DNS_SERVER.to_string()]
    } else {
        Vec::new()
    }
}

pub(super) fn tunnel_mode_wire_name(mode: CoreTunnelMode) -> &'static str {
    match mode {
        CoreTunnelMode::SmartAiTunnel => "smart_ai_tunnel",
        CoreTunnelMode::FullVpnExceptRu => "full_vpn_except_ru",
    }
}

/// Builds `NeStartParams` for `AppleNeTunnelBackend::start_impl`.
pub(super) fn build_ne_start_params(
    cfg: &TunnelConfig,
    resolved_ips: &[std::net::IpAddr],
) -> NeStartParams {
    NeStartParams {
        mixed_port: cfg.mixed_port,
        dns_port: cfg.dns_port,
        tunnel_mode: tunnel_mode_wire_name(cfg.mode).to_string(),
        excluded_cidrs: build_ne_excluded_cidrs_with_resolved(cfg, resolved_ips),
        dns_servers: effective_ne_dns_servers(cfg.mode, cfg.dns_port),
        mtu: DEFAULT_NE_MTU,
    }
}

/// Returns `true` when the normalized CIDR sets differ (order-insensitive, trimmed).
pub(super) fn excluded_cidrs_changed(previous: &[String], next: &[String]) -> bool {
    let norm = |items: &[String]| -> BTreeSet<String> {
        items
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect()
    };
    norm(previous) != norm(next)
}

/// Encodes the live `"update_routes"` control message expected by `ZastavaNeHost` and
/// `PacketTunnelProvider.handleAppMessage`.
#[cfg(any(unix, test))]
pub(super) fn build_update_routes_request_json(
    session_token: &str,
    excluded_cidrs: &[String],
) -> Result<String, TunnelError> {
    serde_json::to_string(&json!({
        "type": "update_routes",
        "session_token": session_token,
        "excluded_cidrs": excluded_cidrs,
    }))
    .map_err(|e| TunnelError::InvalidConfig(format!("encode NE update_routes IPC: {e}")))
}

/// Parses the JSON response returned by `"update_routes"`.
#[cfg(any(unix, test))]
pub(super) fn parse_update_routes_response(bytes: &[u8]) -> Result<usize, String> {
    let val: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|e| format!("invalid update_routes JSON: {e}"))?;
    match val.get("type").and_then(serde_json::Value::as_str) {
        Some("routes_updated") => Ok(val
            .get("count")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0) as usize),
        Some("error") => {
            let code = val
                .get("code")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("error");
            let msg = val
                .get("message")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("unknown error");
            Err(format!("{code}: {msg}"))
        }
        Some(other) => Err(format!("unexpected update_routes response type: {other}")),
        None => Err("missing type in update_routes response".to_string()),
    }
}

/// Resolves updated node IPs and pushes `"update_routes"` to the active NE provider if and only
/// if `excluded_cidrs` changed compared to `ne_state.last_excluded_cidrs`.
pub(super) async fn sync_ne_routes_on_reload(
    cfg: &TunnelConfig,
    ne_state: &Mutex<NeActiveState>,
    dylib_path: Option<&Path>,
) {
    let resolved_ips = if cfg.mode == CoreTunnelMode::FullVpnExceptRu {
        resolve_node_server_ips(cfg).await
    } else {
        Vec::new()
    };
    let next_cidrs = build_ne_excluded_cidrs_with_resolved(cfg, &resolved_ips);
    let (is_active, changed) = {
        let g = ne_state.lock().unwrap_or_else(|e| e.into_inner());
        (
            g.active,
            excluded_cidrs_changed(&g.last_excluded_cidrs, &next_cidrs),
        )
    };
    if !is_active || !changed {
        return;
    }

    let Some(path) = dylib_path else {
        ne_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .last_excluded_cidrs = next_cidrs;
        return;
    };

    let token = ensure_ne_session_token(&super::macos_ne_ipc::ne_secret_path_for_socket(
        &super::macos_ne_ipc::default_ne_socket_path(),
    ))
    .unwrap_or_default();
    match push_update_routes_dylib(path, &token, &next_cidrs, DEFAULT_NE_HOST_TIMEOUT).await {
        Ok(Ok(count)) => {
            ne_state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .last_excluded_cidrs = next_cidrs;
            crate::diagnostics::record(
                "tunnel:ne",
                &format!("NE excluded routes updated live ({count} entries)"),
            );
        }
        Ok(Err(msg)) => {
            crate::diagnostics::record(
                "tunnel:ne",
                &format!("NE live route update skipped: {msg}"),
            );
        }
        Err(err) => {
            crate::diagnostics::record(
                "tunnel:ne",
                &format!("NE live route update IPC failed: {err}"),
            );
        }
    }
}

async fn push_update_routes_dylib(
    dylib_path: &Path,
    session_token: &str,
    excluded_cidrs: &[String],
    timeout: Duration,
) -> Result<Result<usize, String>, TunnelError> {
    #[cfg(not(unix))]
    {
        let _ = (dylib_path, session_token, excluded_cidrs, timeout);
        Ok(Err("macOS NE host dylib unavailable on this OS".to_string()))
    }
    #[cfg(unix)]
    {
        use std::ffi::CString;

        if !dylib_path.to_string_lossy().starts_with('@')
            && let Ok(meta) = std::fs::symlink_metadata(dylib_path)
            && meta.file_type().is_symlink()
        {
            return Err(TunnelError::InvalidConfig(format!(
                "refusing symlinked NE host dylib: {}",
                dylib_path.display()
            )));
        }
        let payload = build_update_routes_request_json(session_token, excluded_cidrs)?;
        let c_req = CString::new(payload)
            .map_err(|e| TunnelError::InvalidConfig(format!("NE request NUL: {e}")))?;
        let owned_path = dylib_path.to_path_buf();
        let timeout_ms = timeout.as_millis().clamp(50, u32::MAX as u128) as u32;
        tokio::task::spawn_blocking(move || invoke_raw_dylib(&owned_path, &c_req, timeout_ms))
            .await
            .map_err(|e| TunnelError::Io(std::io::Error::other(format!("NE task: {e}"))))?
    }
}

#[cfg(unix)]
fn invoke_raw_dylib(
    dylib_path: &Path,
    c_req: &std::ffi::CStr,
    timeout_ms: u32,
) -> Result<Result<usize, String>, TunnelError> {
    use std::ffi::{CStr, CString};
    use std::os::unix::ffi::OsStrExt;

    type ReqFn = unsafe extern "C" fn(*const libc::c_char, u32) -> *mut libc::c_char;
    type FreeFn = unsafe extern "C" fn(*mut libc::c_char);

    let c_path = CString::new(dylib_path.as_os_str().as_bytes())
        .map_err(|e| TunnelError::InvalidConfig(format!("NE dylib path NUL: {e}")))?;
    let handle = unsafe { libc::dlopen(c_path.as_ptr(), libc::RTLD_LAZY | libc::RTLD_LOCAL) };
    if handle.is_null() {
        let p = unsafe { libc::dlerror() };
        let err = if p.is_null() {
            "unknown dlopen error".into()
        } else {
            unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
        };
        return Ok(Err(format!("unavailable: {err}")));
    }
    let req_sym = unsafe { libc::dlsym(handle, c"zastava_ne_request_json".as_ptr()) };
    let free_sym = unsafe { libc::dlsym(handle, c"zastava_ne_free_string".as_ptr()) };
    if req_sym.is_null() || free_sym.is_null() {
        unsafe { libc::dlclose(handle) };
        return Ok(Err("missing C-ABI symbols in NE host dylib".to_string()));
    }
    let (req_fn, free_fn) = unsafe {
        (
            std::mem::transmute::<*mut libc::c_void, ReqFn>(req_sym),
            std::mem::transmute::<*mut libc::c_void, FreeFn>(free_sym),
        )
    };
    let out_ptr = unsafe { req_fn(c_req.as_ptr(), timeout_ms) };
    if out_ptr.is_null() {
        unsafe { libc::dlclose(handle) };
        return Ok(Err("zastava_ne_request_json returned null".to_string()));
    }
    let bytes = unsafe { CStr::from_ptr(out_ptr).to_bytes().to_vec() };
    unsafe {
        free_fn(out_ptr);
        libc::dlclose(handle);
    }
    if bytes.len() > MAX_ROUTE_IPC_RESPONSE_BYTES {
        return Err(TunnelError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "NE update_routes response exceeded 64 KiB limit",
        )));
    }
    Ok(parse_update_routes_response(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mtu_and_dns_servers_match_h2_contract() {
        assert_eq!(DEFAULT_NE_MTU, 1400);
        assert_eq!(
            effective_ne_dns_servers(CoreTunnelMode::FullVpnExceptRu, Some(53123)),
            vec!["198.19.0.2".to_string()]
        );
        assert!(effective_ne_dns_servers(CoreTunnelMode::FullVpnExceptRu, None).is_empty());
        assert!(effective_ne_dns_servers(CoreTunnelMode::SmartAiTunnel, Some(53123)).is_empty());
    }

    #[test]
    fn excluded_cidrs_changed_is_order_and_case_insensitive() {
        let a = vec!["100.64.0.0/10".into(), "ff00::/8".into()];
        let b = vec!["FF00::/8".into(), " 100.64.0.0/10 ".into()];
        let c = vec!["100.64.0.0/10".into(), "1.2.3.4/32".into()];
        assert!(!excluded_cidrs_changed(&a, &b));
        assert!(excluded_cidrs_changed(&a, &c));
    }

    #[test]
    fn update_routes_wire_round_trip() {
        let raw = build_update_routes_request_json("tok-1", &["100.64.0.0/10".into()]).unwrap();
        let val: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(val["type"], "update_routes");
        assert_eq!(val["session_token"], "tok-1");
        assert_eq!(val["excluded_cidrs"][0], "100.64.0.0/10");
        assert_eq!(
            parse_update_routes_response(br#"{"type":"routes_updated","count":1}"#),
            Ok(1)
        );
        assert!(
            parse_update_routes_response(
                br#"{"type":"error","code":"not_running","message":"stopped"}"#
            )
            .is_err()
        );
    }
}
