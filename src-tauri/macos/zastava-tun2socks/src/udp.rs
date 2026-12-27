use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::AsyncReadExt;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Semaphore};
use tokio::task::spawn_local;
use tokio::time::{sleep, timeout};

use crate::packet::{
    build_udp_reply, max_udp_payload_for_mtu, normalize_ip, truncate_dns_response, ParsedUdp,
};
use crate::socks5::{
    decode_socks5_udp_frame, encode_socks5_udp_frame, socks5_udp_associate, Socks5Addr,
};
use crate::WriteSink;

const MAX_CONCURRENT_DNS: usize = 512;
const DNS_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_UDP_SESSIONS: usize = 512;
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const UDP_QUEUE_CAPACITY: usize = 256;

fn resolve_udp_reply_addr(
    addr: Socks5Addr,
    key_is_v6: bool,
    last_dst: Option<SocketAddr>,
) -> Option<SocketAddr> {
    match addr {
        Socks5Addr::Ip(sa) => {
            let ip = normalize_ip(sa.ip());
            if ip.is_ipv6() == key_is_v6 {
                Some(SocketAddr::new(ip, sa.port()))
            } else {
                None
            }
        }
        Socks5Addr::Domain(_, port) => last_dst.and_then(|dst| {
            let ip = normalize_ip(dst.ip());
            if dst.port() == port && ip.is_ipv6() == key_is_v6 {
                Some(SocketAddr::new(ip, port))
            } else {
                None
            }
        }),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct UdpClientKey {
    src_ip: IpAddr,
    src_port: u16,
    is_v6: bool,
}

struct UdpNatEntry {
    id: u64,
    tx: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    last_active: Instant,
}

pub struct UdpManager {
    mixed_port: u16,
    dns_port: u16,
    mtu: usize,
    write_sink: WriteSink,
    dns_sem: Arc<Semaphore>,
    sessions: Rc<RefCell<HashMap<UdpClientKey, UdpNatEntry>>>,
    next_id: u64,
}

impl UdpManager {
    pub fn new(mixed_port: u16, dns_port: u16, mtu: usize, write_sink: WriteSink) -> Self {
        Self {
            mixed_port,
            dns_port,
            mtu,
            write_sink,
            dns_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_DNS)),
            sessions: Rc::new(RefCell::new(HashMap::new())),
            next_id: 1,
        }
    }

    pub fn handle_packet(&mut self, pkt: ParsedUdp<'_>) {
        if pkt.dst_port == 53 {
            self.handle_dns(pkt);
        } else {
            self.handle_nat(pkt);
        }
    }

    fn handle_dns(&self, pkt: ParsedUdp<'_>) {
        if self.dns_port == 0 {
            return;
        }
        let Ok(permit) = self.dns_sem.clone().try_acquire_owned() else {
            return;
        };

        let dns_port = self.dns_port;
        let mtu = self.mtu;
        let write_sink = self.write_sink.clone();
        let query = pkt.payload.to_vec();
        let client_ip = pkt.src_ip;
        let client_port = pkt.src_port;
        let dns_ip = pkt.dst_ip;

        spawn_local(async move {
            let _permit = permit;
            let Ok(sock) = UdpSocket::bind("127.0.0.1:0").await else {
                return;
            };
            let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), dns_port);
            if sock.send_to(&query, target).await.is_err() {
                return;
            }
            let mut buf = vec![0u8; 4096];
            let Ok(Ok((n, _))) = timeout(DNS_TIMEOUT, sock.recv_from(&mut buf)).await else {
                return;
            };
            let max_payload = max_udp_payload_for_mtu(mtu, client_ip);
            let payload: Cow<'_, [u8]> = if n > max_payload {
                let Some(truncated) = truncate_dns_response(&buf[..n], max_payload) else {
                    return;
                };
                Cow::Owned(truncated)
            } else {
                Cow::Borrowed(&buf[..n])
            };
            if let Some(reply) = build_udp_reply(dns_ip, 53, client_ip, client_port, &payload) {
                write_sink.send(&reply);
            }
        });
    }

    fn handle_nat(&mut self, pkt: ParsedUdp<'_>) {
        let key = UdpClientKey {
            src_ip: pkt.src_ip,
            src_port: pkt.src_port,
            is_v6: pkt.src_ip.is_ipv6(),
        };
        let dst = SocketAddr::new(pkt.dst_ip, pkt.dst_port);
        let payload = pkt.payload.to_vec();
        let now = Instant::now();

        let existing_tx = {
            let mut map = self.sessions.borrow_mut();
            if let Some(entry) = map.get_mut(&key) {
                entry.last_active = now;
                Some(entry.tx.clone())
            } else {
                None
            }
        };

        if let Some(tx) = existing_tx {
            let _ = tx.try_send((dst, payload));
            return;
        }

        // Sweep expired entries first; if still at capacity, evict the oldest idle session.
        {
            let mut map = self.sessions.borrow_mut();
            map.retain(|_, entry| now.duration_since(entry.last_active) < UDP_IDLE_TIMEOUT);
            if map.len() >= MAX_UDP_SESSIONS {
                if let Some(oldest_key) = map
                    .iter()
                    .min_by_key(|(_, entry)| entry.last_active)
                    .map(|(k, _)| *k)
                {
                    map.remove(&oldest_key);
                }
            }
        }

        let (tx, rx) = mpsc::channel(UDP_QUEUE_CAPACITY);
        let session_id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);

        {
            let mut map = self.sessions.borrow_mut();
            map.insert(
                key,
                UdpNatEntry {
                    id: session_id,
                    tx: tx.clone(),
                    last_active: now,
                },
            );
        }

        let _ = tx.try_send((dst, payload));

        let mixed_port = self.mixed_port;
        let write_sink = self.write_sink.clone();
        let sessions = Rc::clone(&self.sessions);

        spawn_local(async move {
            run_udp_nat_session(mixed_port, key, session_id, rx, write_sink, sessions).await;
        });
    }
}

async fn run_udp_nat_session(
    mixed_port: u16,
    key: UdpClientKey,
    session_id: u64,
    mut rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    write_sink: WriteSink,
    sessions: Rc<RefCell<HashMap<UdpClientKey, UdpNatEntry>>>,
) {
    let cleanup = || {
        let mut map = sessions.borrow_mut();
        if map.get(&key).is_some_and(|e| e.id == session_id) {
            map.remove(&key);
        }
    };

    let Ok((mut ctrl_stream, relay_addr)) = socks5_udp_associate(mixed_port).await else {
        cleanup();
        return;
    };
    let Ok(udp_sock) = UdpSocket::bind("127.0.0.1:0").await else {
        cleanup();
        return;
    };

    let mut recv_buf = vec![0u8; 65535];
    let mut ctrl_buf = [0u8; 64];
    let mut last_dst: Option<SocketAddr> = None;
    let idle_sleep = sleep(UDP_IDLE_TIMEOUT);
    tokio::pin!(idle_sleep);

    loop {
        tokio::select! {
            maybe_pkt = rx.recv() => {
                let Some((dst, payload)) = maybe_pkt else {
                    break;
                };
                last_dst = Some(dst);
                let frame = encode_socks5_udp_frame(dst, &payload);
                if udp_sock.send_to(&frame, relay_addr).await.is_err() {
                    break;
                }
                idle_sleep.as_mut().reset(tokio::time::Instant::now() + UDP_IDLE_TIMEOUT);
                if let Some(entry) = sessions.borrow_mut().get_mut(&key) {
                    if entry.id == session_id {
                        entry.last_active = Instant::now();
                    }
                }
            }
            recv_res = udp_sock.recv_from(&mut recv_buf) => {
                let Ok((n, _)) = recv_res else {
                    break;
                };
                if let Some((remote_addr, data)) = decode_socks5_udp_frame(&recv_buf[..n]) {
                    if let Some(resolved) = resolve_udp_reply_addr(remote_addr, key.is_v6, last_dst) {
                        if let Some(pkt) = build_udp_reply(
                            resolved.ip(),
                            resolved.port(),
                            key.src_ip,
                            key.src_port,
                            data,
                        ) {
                            write_sink.send(&pkt);
                        }
                    }
                }
                idle_sleep.as_mut().reset(tokio::time::Instant::now() + UDP_IDLE_TIMEOUT);
                if let Some(entry) = sessions.borrow_mut().get_mut(&key) {
                    if entry.id == session_id {
                        entry.last_active = Instant::now();
                    }
                }
            }
            ctrl_res = ctrl_stream.read(&mut ctrl_buf) => {
                match ctrl_res {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            () = &mut idle_sleep => {
                break;
            }
        }
    }

    cleanup();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[test]
    fn udp_constants_match_h3_targets() {
        assert!(MAX_CONCURRENT_DNS >= 512);
        assert_eq!(MAX_UDP_SESSIONS, 512);
        assert!(UDP_QUEUE_CAPACITY >= 256);
    }

    #[test]
    fn resolve_udp_reply_addr_normalizes_v4_mapped_v6_and_handles_domain() {
        // IPv4-mapped IPv6 matches IPv4 client session.
        let mapped: SocketAddr = "[::ffff:8.8.4.4]:443".parse().unwrap();
        assert_eq!(
            resolve_udp_reply_addr(Socks5Addr::Ip(mapped), false, None),
            Some("8.8.4.4:443".parse().unwrap())
        );
        // Must not match IPv6 client session after normalization.
        assert_eq!(
            resolve_udp_reply_addr(Socks5Addr::Ip(mapped), true, None),
            None
        );

        // Plain IPv6 matches IPv6 session only.
        let v6 = SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 0x1111)),
            443,
        );
        assert_eq!(
            resolve_udp_reply_addr(Socks5Addr::Ip(v6), true, None),
            Some(v6)
        );
        assert_eq!(
            resolve_udp_reply_addr(Socks5Addr::Ip(v6), false, None),
            None
        );

        // ATYP_DOMAIN matches last_dst with same port & family.
        let last: SocketAddr = "1.1.1.1:443".parse().unwrap();
        assert_eq!(
            resolve_udp_reply_addr(
                Socks5Addr::Domain("one.one.one.one".into(), 443),
                false,
                Some(last)
            ),
            Some(last)
        );
        // Different port does not match.
        assert_eq!(
            resolve_udp_reply_addr(
                Socks5Addr::Domain("one.one.one.one".into(), 80),
                false,
                Some(last)
            ),
            None
        );
        // No last_dst returns None safely.
        assert_eq!(
            resolve_udp_reply_addr(Socks5Addr::Domain("example.com".into(), 443), false, None),
            None
        );
    }
}
