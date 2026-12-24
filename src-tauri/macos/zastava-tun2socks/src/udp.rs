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

use crate::packet::{build_udp_reply, ParsedUdp};
use crate::socks5::{decode_socks5_udp_frame, encode_socks5_udp_frame, socks5_udp_associate};
use crate::WriteSink;

const MAX_CONCURRENT_DNS: usize = 256;
const DNS_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_UDP_SESSIONS: usize = 256;
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const UDP_QUEUE_CAPACITY: usize = 64;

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
    write_sink: WriteSink,
    dns_sem: Arc<Semaphore>,
    sessions: Rc<RefCell<HashMap<UdpClientKey, UdpNatEntry>>>,
    next_id: u64,
}

impl UdpManager {
    pub fn new(mixed_port: u16, dns_port: u16, write_sink: WriteSink) -> Self {
        Self {
            mixed_port,
            dns_port,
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
            if let Some(reply) =
                build_udp_reply(dns_ip, 53, client_ip, client_port, &buf[..n])
            {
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
    let idle_sleep = sleep(UDP_IDLE_TIMEOUT);
    tokio::pin!(idle_sleep);

    loop {
        tokio::select! {
            maybe_pkt = rx.recv() => {
                let Some((dst, payload)) = maybe_pkt else {
                    break;
                };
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
                    if remote_addr.is_ipv6() == key.is_v6 {
                        if let Some(pkt) = build_udp_reply(
                            remote_addr.ip(),
                            remote_addr.port(),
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
