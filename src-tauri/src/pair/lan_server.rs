//! Layer 2 one-time LAN HTTP pairing server (`POST /pair/v2`) and native LAN IPv4 discovery.

#[cfg(test)]
#[path = "lan_server_tests.rs"]
mod tests;

use crate::core::pair_bundle::{
    PAIR_BUNDLE_VERSION, PairBundleV2, PairUriParams, decode_pair_bundle_zlib,
    encode_pair_bundle_zlib, format_pair_uri,
};
use crate::core::pair_crypto::{
    PairExchangeRequest, generate_ephemeral_x25519, generate_pair_nonce, generate_pair_pin,
    seal_pair_exchange_response, verify_pin_hmac,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::agreement::EphemeralPrivateKey;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use zeroize::{Zeroize, Zeroizing};

pub const PAIR_LAN_TTL_SECS: u64 = 120;
pub const PAIR_LAN_MAX_WRONG_PIN: u8 = 3;
pub const PAIR_LAN_MAX_REQ_BYTES: usize = 16 * 1024;
const READ_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CONNS: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanInterface {
    pub name: String,
    pub ip: Ipv4Addr,
    pub netmask: Ipv4Addr,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PairLanSessionStatus {
    #[default]
    Idle,
    Waiting,
    Completed,
    Expired,
    Exhausted,
    Cancelled,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PairLanSessionInfo {
    pub uri: String,
    pub pin: String,
    pub lan_ip: String,
    pub port: u16,
    pub expires_at_utc: u64,
    pub ttl_seconds: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PairLanStatusDto {
    pub active: bool,
    pub status: PairLanSessionStatus,
    pub expires_at_utc: Option<u64>,
    pub attempts_left: u8,
}
struct ActiveSecrets {
    server_sk: Option<EphemeralPrivateKey>,
    server_pk: [u8; 32],
    nonce: [u8; 16],
    pin: Zeroizing<String>,
    bundle_zlib: Zeroizing<Vec<u8>>,
}
impl ActiveSecrets {
    fn scrub(&mut self) {
        self.server_sk.take();
        self.server_pk.zeroize();
        self.nonce.zeroize();
        self.pin.zeroize();
        self.bundle_zlib.zeroize();
    }
}
impl Drop for ActiveSecrets {
    fn drop(&mut self) {
        self.scrub();
    }
}
struct SessionInner {
    status: PairLanSessionStatus,
    attempts_used: u8,
    exp_unix: u64,
    bind_ip: Ipv4Addr,
    netmask: Ipv4Addr,
    secrets: Option<ActiveSecrets>,
}
impl SessionInner {
    fn scrub_with_status(&mut self, next: PairLanSessionStatus) {
        self.status = next;
        if let Some(mut s) = self.secrets.take() {
            s.scrub();
        }
    }
    fn dto(&self) -> PairLanStatusDto {
        let active = self.status == PairLanSessionStatus::Waiting;
        PairLanStatusDto {
            active,
            status: self.status,
            expires_at_utc: Some(self.exp_unix),
            attempts_left: if active {
                PAIR_LAN_MAX_WRONG_PIN.saturating_sub(self.attempts_used)
            } else {
                0
            },
        }
    }
}
struct ActiveHandle {
    shared: Arc<Mutex<SessionInner>>,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}
/// Manages at most one active ephemeral LAN pairing session at a time.
#[derive(Default)]
pub struct PairLanManager {
    active: Mutex<Option<ActiveHandle>>,
    last_status: Mutex<Option<PairLanStatusDto>>,
}
impl PairLanManager {
    /// Selects a physical LAN IPv4 interface and starts a 120-second one-time pairing session.
    pub async fn start_session(&self, bundle: PairBundleV2) -> Result<PairLanSessionInfo, String> {
        let iface = select_lan_ipv4()?;
        self.start_session_on_addr(iface.ip, iface.netmask, bundle, PAIR_LAN_TTL_SECS)
            .await
    }
    /// Starts a one-time pairing session bound to `bind_ip:0` (also used by deterministic tests).
    pub async fn start_session_on_addr(
        &self,
        bind_ip: Ipv4Addr,
        netmask: Ipv4Addr,
        bundle: PairBundleV2,
        ttl_secs: u64,
    ) -> Result<PairLanSessionInfo, String> {
        if ttl_secs == 0 {
            return Err("TTL сессии сопряжения должен быть больше нуля".into());
        }
        let bundle_zlib =
            Zeroizing::new(encode_pair_bundle_zlib(&bundle).map_err(|e| e.to_string())?);
        self.stop_with_status(PairLanSessionStatus::Cancelled);
        let ephem = generate_ephemeral_x25519().map_err(|e| e.to_string())?;
        let (nonce, pin) = (
            generate_pair_nonce().map_err(|e| e.to_string())?,
            generate_pair_pin().map_err(|e| e.to_string())?,
        );
        let listener = TcpListener::bind(SocketAddr::from((bind_ip, 0)))
            .await
            .map_err(|e| format!("Не удалось открыть локальный порт сопряжения: {e}"))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("Ошибка порта сопряжения: {e}"))?
            .port();
        let exp_unix = now_unix().saturating_add(ttl_secs);
        let uri = format_pair_uri(&PairUriParams {
            version: PAIR_BUNDLE_VERSION,
            ip: IpAddr::V4(bind_ip),
            port,
            pk: ephem.public_key,
            nonce,
            exp_unix,
        });
        let info = PairLanSessionInfo {
            uri,
            pin: pin.to_string(),
            lan_ip: bind_ip.to_string(),
            port,
            expires_at_utc: exp_unix,
            ttl_seconds: ttl_secs,
        };
        let shared = Arc::new(Mutex::new(SessionInner {
            status: PairLanSessionStatus::Waiting,
            attempts_used: 0,
            exp_unix,
            bind_ip,
            netmask,
            secrets: Some(ActiveSecrets {
                server_sk: Some(ephem.private_key),
                server_pk: ephem.public_key,
                nonce,
                pin,
                bundle_zlib,
            }),
        }));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(run_accept_loop(
            listener,
            Arc::clone(&shared),
            shutdown_tx.clone(),
            shutdown_rx,
            Instant::now() + Duration::from_secs(ttl_secs),
        ));
        *lock_or_recover(&self.active) = Some(ActiveHandle {
            shared,
            shutdown_tx,
            task,
        });
        *lock_or_recover(&self.last_status) = None;
        Ok(info)
    }
    pub fn status(&self) -> PairLanStatusDto {
        let mut guard = lock_or_recover(&self.active);
        let Some(handle) = guard.as_ref() else {
            return lock_or_recover(&self.last_status)
                .clone()
                .unwrap_or(PairLanStatusDto {
                    active: false,
                    status: PairLanSessionStatus::Idle,
                    expires_at_utc: None,
                    attempts_left: 0,
                });
        };
        let mut st = lock_or_recover(&handle.shared);
        if st.status == PairLanSessionStatus::Waiting && now_unix() >= st.exp_unix {
            st.scrub_with_status(PairLanSessionStatus::Expired);
            let _ = handle.shutdown_tx.send(true);
        }
        let dto = st.dto();
        drop(st);
        if !dto.active {
            if let Some(h) = guard.take() {
                let _ = h.shutdown_tx.send(true);
            }
            *lock_or_recover(&self.last_status) = Some(dto.clone());
        }
        dto
    }
    /// Immediately cancels any active session, scrubs secrets, and closes the listener.
    pub fn stop(&self) -> PairLanStatusDto {
        self.stop_with_status(PairLanSessionStatus::Cancelled)
    }
    fn stop_with_status(&self, reason: PairLanSessionStatus) -> PairLanStatusDto {
        if let Some(handle) = lock_or_recover(&self.active).take() {
            let mut st = lock_or_recover(&handle.shared);
            if st.status == PairLanSessionStatus::Waiting {
                st.scrub_with_status(reason);
            }
            let dto = st.dto();
            drop(st);
            let _ = handle.shutdown_tx.send(true);
            handle.task.abort();
            *lock_or_recover(&self.last_status) = Some(dto.clone());
            return dto;
        }
        self.status()
    }
}
/// Returns `true` when `peer_ip` belongs to the same IPv4 subnet as `server_ip`/`netmask`.
pub fn is_peer_in_same_lan_subnet(server_ip: Ipv4Addr, netmask: Ipv4Addr, peer_ip: IpAddr) -> bool {
    let mask = u32::from(netmask);
    if mask == 0 {
        return false;
    }
    let peer_v4 = match peer_ip {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4,
            None => return false,
        },
    };
    (u32::from(server_ip) & mask) == (u32::from(peer_v4) & mask)
}

fn consider_lan_candidate(
    best: &mut Option<(u8, LanInterface)>,
    name: String,
    ip: Ipv4Addr,
    netmask: Ipv4Addr,
) {
    let [a, b, ..] = ip.octets();
    let bad = ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || (a == 100 && (64..=127).contains(&b));
    if bad {
        return;
    }
    let rank = if a == 192 && b == 168 {
        0
    } else if a == 172 && (16..=31).contains(&b) {
        1
    } else if a == 10 {
        2
    } else {
        return;
    };
    if best.as_ref().is_none_or(|(r, _)| rank < *r) {
        *best = Some((rank, LanInterface { name, ip, netmask }));
    }
}

#[cfg(target_os = "windows")]
pub fn select_lan_ipv4() -> Result<LanInterface, String> {
    const TOKENS: &[&str] = &[
        "wintun",
        "wireguard",
        "tun",
        "tap",
        "docker",
        "wsl",
        "vethernet",
        "hyper-v",
        "tailscale",
        "zerotier",
        "vpn",
        "zastava",
    ];
    let mut best = None;
    for ad in crate::win_native::network::get_adapters_addresses()? {
        let skip = [&ad.friendly_name, &ad.description, &ad.adapter_name]
            .iter()
            .any(|f| {
                let l = f.to_ascii_lowercase();
                TOKENS.iter().any(|t| l.contains(t))
            });
        if !ad.is_up || skip {
            continue;
        }
        for raw in ad.ipv4_addrs {
            if let Ok(ip) = raw.parse::<Ipv4Addr>() {
                consider_lan_candidate(
                    &mut best,
                    ad.friendly_name.clone(),
                    ip,
                    Ipv4Addr::new(255, 255, 255, 0),
                );
            }
        }
    }
    best.map(|(_, i)| i)
        .ok_or_else(|| "Не найден локальный LAN IPv4 интерфейс для сопряжения".into())
}

#[cfg(unix)]
pub fn select_lan_ipv4() -> Result<LanInterface, String> {
    use std::ffi::CStr;
    const PREFIXES: &[&str] = &[
        "lo",
        "utun",
        "tun",
        "tap",
        "awdl",
        "llw",
        "bridge",
        "docker",
        "veth",
        "tailscale",
        "wg",
        "gif",
        "stf",
        "anpi",
    ];
    struct IfAddrsGuard(*mut libc::ifaddrs);
    impl Drop for IfAddrsGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { libc::freeifaddrs(self.0) };
            }
        }
    }
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut ifap) } != 0 || ifap.is_null() {
        return Err("Не удалось получить список сетевых интерфейсов".into());
    }
    let _guard = IfAddrsGuard(ifap);
    let (mut best, mut cur) = (None, ifap);
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        let up = (ifa.ifa_flags & (libc::IFF_UP as u32)) != 0
            && (ifa.ifa_flags & (libc::IFF_LOOPBACK as u32)) == 0;
        if !up || ifa.ifa_addr.is_null() || ifa.ifa_name.is_null() {
            continue;
        }
        let name = unsafe { CStr::from_ptr(ifa.ifa_name) }.to_string_lossy();
        let lower = name.to_ascii_lowercase();
        if PREFIXES.iter().any(|p| lower.starts_with(p)) {
            continue;
        }
        if unsafe { (*ifa.ifa_addr).sa_family } as i32 != libc::AF_INET {
            continue;
        }
        let ip = Ipv4Addr::from(
            unsafe {
                (*(ifa.ifa_addr as *const libc::sockaddr_in))
                    .sin_addr
                    .s_addr
            }
            .to_ne_bytes(),
        );
        let mask = if !ifa.ifa_netmask.is_null()
            && unsafe { (*ifa.ifa_netmask).sa_family } as i32 == libc::AF_INET
        {
            Ipv4Addr::from(
                unsafe {
                    (*(ifa.ifa_netmask as *const libc::sockaddr_in))
                        .sin_addr
                        .s_addr
                }
                .to_ne_bytes(),
            )
        } else {
            Ipv4Addr::new(255, 255, 255, 0)
        };
        consider_lan_candidate(&mut best, name.into_owned(), ip, mask);
    }
    best.map(|(_, i)| i)
        .ok_or_else(|| "Не найден локальный LAN IPv4 интерфейс для сопряжения".into())
}

async fn run_accept_loop(
    listener: TcpListener,
    shared: Arc<Mutex<SessionInner>>,
    shutdown_tx: watch::Sender<bool>,
    mut shutdown_rx: watch::Receiver<bool>,
    deadline: Instant,
) {
    let permits = Arc::new(Semaphore::new(MAX_CONNS));
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => {
                let mut st = lock_or_recover(&shared);
                if st.status == PairLanSessionStatus::Waiting { st.scrub_with_status(PairLanSessionStatus::Expired); }
                let _ = shutdown_tx.send(true);
                break;
            }
            changed = shutdown_rx.changed() => { if changed.is_err() || *shutdown_rx.borrow() { break; } }
            accepted = listener.accept() => {
                let Ok((stream, peer)) = accepted else { break };
                let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else { continue };
                let (st, tx) = (Arc::clone(&shared), shutdown_tx.clone());
                tokio::spawn(async move { let _p = permit; handle_connection(stream, peer, st, tx).await; });
            }
        }
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    peer: SocketAddr,
    shared: Arc<Mutex<SessionInner>>,
    shutdown_tx: watch::Sender<bool>,
) {
    let (bind_ip, netmask) = {
        let st = lock_or_recover(&shared);
        (st.bind_ip, st.netmask)
    };
    if !is_peer_in_same_lan_subnet(bind_ip, netmask, peer.ip()) {
        return write_json_resp(
            &mut stream,
            "403 Forbidden",
            r#"{"error":"foreign_subnet"}"#,
        )
        .await;
    }
    let (method, path, body) =
        match tokio::time::timeout(READ_TIMEOUT, read_http_request(&mut stream)).await {
            Ok(Ok(req)) => req,
            Ok(Err((code, msg))) => {
                write_json_resp(&mut stream, code, msg).await;
                if code.starts_with("413") {
                    let _ = tokio::time::timeout(
                        Duration::from_millis(100),
                        tokio::io::copy(&mut (&mut stream).take(64 * 1024), &mut tokio::io::sink()),
                    )
                    .await;
                }
                return;
            }
            Err(_) => {
                return write_json_resp(
                    &mut stream,
                    "408 Request Timeout",
                    r#"{"error":"timeout"}"#,
                )
                .await;
            }
        };
    if method != "POST" {
        return write_json_resp(
            &mut stream,
            "405 Method Not Allowed",
            r#"{"error":"method_not_allowed"}"#,
        )
        .await;
    }
    if path != "/pair/v2" {
        return write_json_resp(&mut stream, "404 Not Found", r#"{"error":"not_found"}"#).await;
    }
    let Ok(pair_req) = serde_json::from_slice::<PairExchangeRequest>(&body) else {
        return write_json_resp(
            &mut stream,
            "400 Bad Request",
            r#"{"error":"invalid_json"}"#,
        )
        .await;
    };
    let (Ok(client_pk), Ok(pin_hmac)) = (
        decode_b64u_32(&pair_req.client_pk_b64u),
        decode_b64u_32(&pair_req.pin_hmac_b64u),
    ) else {
        return write_json_resp(
            &mut stream,
            "400 Bad Request",
            r#"{"error":"invalid_fields"}"#,
        )
        .await;
    };
    let outcome = {
        let mut st = lock_or_recover(&shared);
        if st.status == PairLanSessionStatus::Waiting && now_unix() >= st.exp_unix {
            st.scrub_with_status(PairLanSessionStatus::Expired);
            let _ = shutdown_tx.send(true);
            Err(("410 Gone", r#"{"error":"expired"}"#.to_string()))
        } else if st.status != PairLanSessionStatus::Waiting
            || st.attempts_used >= PAIR_LAN_MAX_WRONG_PIN
            || st.secrets.is_none()
        {
            Err(("410 Gone", r#"{"error":"session_closed"}"#.to_string()))
        } else {
            let verify_err = {
                let secrets = st.secrets.as_ref().expect("checked");
                verify_pin_hmac(
                    &secrets.pin,
                    &secrets.nonce,
                    &client_pk,
                    &secrets.server_pk,
                    &pin_hmac,
                )
                .is_err()
            };
            if verify_err {
                st.attempts_used = st.attempts_used.saturating_add(1);
                if st.attempts_used >= PAIR_LAN_MAX_WRONG_PIN {
                    st.scrub_with_status(PairLanSessionStatus::Exhausted);
                    let _ = shutdown_tx.send(true);
                    Err((
                        "410 Gone",
                        r#"{"error":"pin_attempts_exhausted"}"#.to_string(),
                    ))
                } else {
                    let left = PAIR_LAN_MAX_WRONG_PIN.saturating_sub(st.attempts_used);
                    Err((
                        "403 Forbidden",
                        format!(r#"{{"error":"invalid_pin","attempts_left":{left}}}"#),
                    ))
                }
            } else {
                let mut s = st.secrets.take().expect("checked");
                let sk = s.server_sk.take().expect("single-use key");
                let tuple = (
                    sk,
                    s.server_pk,
                    s.nonce,
                    Zeroizing::new(s.pin.to_string()),
                    Zeroizing::new(s.bundle_zlib.to_vec()),
                    st.exp_unix,
                );
                s.scrub();
                st.status = PairLanSessionStatus::Completed;
                let _ = shutdown_tx.send(true);
                Ok(tuple)
            }
        }
    };
    match outcome {
        Err((code, msg)) => write_json_resp(&mut stream, code, &msg).await,
        Ok((sk, pk, nonce, pin, zlib, exp)) => {
            let sealed = decode_pair_bundle_zlib(&zlib)
                .and_then(|b| {
                    seal_pair_exchange_response(sk, &pk, &pin, &nonce, exp, &pair_req, &b)
                })
                .and_then(|r| {
                    serde_json::to_string(&r).map_err(|e| {
                        crate::core::pair_bundle::PairBundleError::Serialization(e.to_string())
                    })
                });
            match sealed {
                Ok(json) => write_json_resp(&mut stream, "200 OK", &json).await,
                Err(_) => {
                    write_json_resp(
                        &mut stream,
                        "500 Internal Server Error",
                        r#"{"error":"seal_failed"}"#,
                    )
                    .await
                }
            }
        }
    }
}

async fn read_http_request(
    stream: &mut TcpStream,
) -> Result<(String, String, Vec<u8>), (&'static str, &'static str)> {
    let (mut buf, mut tmp) = (Vec::with_capacity(2048), [0u8; 2048]);
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() >= PAIR_LAN_MAX_REQ_BYTES {
            return Err(("413 Payload Too Large", r#"{"error":"request_too_large"}"#));
        }
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|_| ("400 Bad Request", r#"{"error":"read_failed"}"#))?;
        if n == 0 {
            return Err(("400 Bad Request", r#"{"error":"empty_request"}"#));
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let head = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| ("400 Bad Request", r#"{"error":"bad_headers"}"#))?;
    let mut lines = head.split("\r\n");
    let mut parts = lines
        .next()
        .ok_or(("400 Bad Request", r#"{"error":"missing_request_line"}"#))?
        .split_whitespace();
    let method = parts
        .next()
        .ok_or(("400 Bad Request", r#"{"error":"bad_request_line"}"#))?
        .to_string();
    let target = parts
        .next()
        .ok_or(("400 Bad Request", r#"{"error":"bad_request_line"}"#))?;
    let path = target.split('?').next().unwrap_or(target).to_string();
    let mut content_len: usize = 0;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("transfer-encoding") {
                return Err(("400 Bad Request", r#"{"error":"chunked_not_supported"}"#));
            }
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v
                    .trim()
                    .parse()
                    .map_err(|_| ("400 Bad Request", r#"{"error":"bad_content_length"}"#))?;
            }
        }
    }
    if content_len > PAIR_LAN_MAX_REQ_BYTES {
        return Err(("413 Payload Too Large", r#"{"error":"payload_too_large"}"#));
    }
    let body_start = header_end + 4;
    while buf.len() < body_start + content_len {
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|_| ("400 Bad Request", r#"{"error":"read_failed"}"#))?;
        if n == 0 {
            return Err(("400 Bad Request", r#"{"error":"truncated_body"}"#));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    Ok((
        method,
        path,
        buf[body_start..body_start + content_len].to_vec(),
    ))
}

async fn write_json_resp(stream: &mut TcpStream, status: &str, json: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
        json.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
}
fn decode_b64u_32(raw: &str) -> Result<[u8; 32], ()> {
    URL_SAFE_NO_PAD
        .decode(raw)
        .map_err(|_| ())?
        .try_into()
        .map_err(|_| ())
}
fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
fn lock_or_recover<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}
