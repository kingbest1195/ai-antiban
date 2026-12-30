//! Synchronous loopback-only Clash REST API helper for sync Windows stop paths.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};

use super::backend::TunnelError;
use super::clash_api::CLASH_TUN_PATCH_TIMEOUT;

/// Synchronous loopback-only `PATCH /configs` (`{"tun":{"enable":...}}`) helper using a raw
/// `std::net::TcpStream` with 1.5s connect/read/write timeouts for sync Windows stop paths.
pub fn patch_tun_enabled_sync(
    controller_port: u16,
    secret: &str,
    enabled: bool,
) -> Result<(), TunnelError> {
    if controller_port == 0 {
        return Err(TunnelError::InvalidConfig(
            "controller port must be non-zero".to_string(),
        ));
    }
    if secret.chars().any(char::is_control) {
        return Err(TunnelError::InvalidConfig(
            "controller secret must not contain control characters".to_string(),
        ));
    }
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), controller_port);
    let mut stream = TcpStream::connect_timeout(&addr, CLASH_TUN_PATCH_TIMEOUT)
        .map_err(|e| TunnelError::ClashApiError(format!("PATCH /configs connect failed: {e}")))?;
    let _ = stream.set_read_timeout(Some(CLASH_TUN_PATCH_TIMEOUT));
    let _ = stream.set_write_timeout(Some(CLASH_TUN_PATCH_TIMEOUT));

    let body = serde_json::json!({ "tun": { "enable": enabled } }).to_string();
    let auth_header = if secret.is_empty() {
        String::new()
    } else {
        format!("Authorization: Bearer {secret}\r\n")
    };
    let req = format!(
        "PATCH /configs HTTP/1.1\r\n\
         Host: 127.0.0.1:{controller_port}\r\n\
         {auth_header}\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n\
         {body}",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| TunnelError::ClashApiError(format!("PATCH /configs write failed: {e}")))?;
    let _ = stream.flush();

    let mut buf = [0u8; 4096];
    let n = stream
        .read(&mut buf)
        .map_err(|e| TunnelError::ClashApiError(format!("PATCH /configs read failed: {e}")))?;
    let resp = String::from_utf8_lossy(&buf[..n]);
    let status_line = resp.lines().next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if !(200..300).contains(&status_code) {
        return Err(TunnelError::ClashApiError(format!(
            "PATCH /configs returned HTTP {status_code}: {status_line}"
        )));
    }
    Ok(())
}
