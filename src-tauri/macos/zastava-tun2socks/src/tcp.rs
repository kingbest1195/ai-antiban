use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll};
use std::time::Duration;

use smoltcp::iface::{Interface, SocketHandle, SocketSet};
use smoltcp::socket::tcp::{self, RecvError, SendError, SocketBuffer, State};
use smoltcp::time::Duration as SmolDuration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::Notify;
use tokio::task::spawn_local;
use tokio::time::timeout;

use crate::device::TunDevice;
use crate::packet::{to_smol_ip, TcpFourTuple};
use crate::socks5::socks5_connect;

pub const MAX_TCP_STREAMS: usize = 1024;
pub const TCP_RING_SIZE_FAST: usize = 262_144;
pub const TCP_RING_SIZE_MED: usize = 65_536;
pub const TCP_RING_SIZE_COMPACT: usize = 32_768;

/// Returns tiered TCP ring buffer size based on active stream count.
pub fn ring_size_for_stream_count(active_streams: usize) -> usize {
    if active_streams < 128 {
        TCP_RING_SIZE_FAST
    } else if active_streams < 512 {
        TCP_RING_SIZE_MED
    } else {
        TCP_RING_SIZE_COMPACT
    }
}
pub const TUNNEL_DNS_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 19, 0, 2));
const DNS_TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const TCP_SMOL_TIMEOUT: SmolDuration = SmolDuration::from_secs(60);
const RELAY_CHUNK_SIZE: usize = 16_384;

/// Returns true when a TCP connection targets the tunnel DNS IP (`198.19.0.2:53`)
/// and should be relayed directly to `127.0.0.1:<dns_port>` bypassing SOCKS5.
pub fn is_dns_tcp_intercept(tuple: &TcpFourTuple, dns_port: u16) -> bool {
    dns_port != 0 && tuple.dst_port == 53 && tuple.dst_ip == TUNNEL_DNS_IP
}

pub struct StackShared {
    pub iface: Interface,
    pub device: TunDevice,
    pub sockets: SocketSet<'static>,
    pub active_tcp: HashMap<TcpFourTuple, SocketHandle>,
    pub stack_notify: Rc<Notify>,
}

impl StackShared {
    pub fn reap_closed_sockets(&mut self) {
        self.active_tcp.retain(|_, &mut handle| {
            let state = self.sockets.get::<tcp::Socket>(handle).state();
            if state == State::Closed {
                self.sockets.remove(handle);
                false
            } else {
                true
            }
        });
    }

    pub fn reap_time_wait_if_full(&mut self) {
        if self.active_tcp.len() < MAX_TCP_STREAMS {
            return;
        }
        self.active_tcp.retain(|_, &mut handle| {
            let state = self.sockets.get::<tcp::Socket>(handle).state();
            if matches!(state, State::Closed | State::TimeWait) {
                self.sockets.remove(handle);
                false
            } else {
                true
            }
        });
    }
}

pub fn accept_syn_if_new(
    shared: &Rc<RefCell<StackShared>>,
    tuple: TcpFourTuple,
    mixed_port: u16,
    dns_port: u16,
) {
    let handle = {
        let mut st = shared.borrow_mut();
        if st.active_tcp.contains_key(&tuple) {
            return;
        }
        st.reap_closed_sockets();
        st.reap_time_wait_if_full();
        if st.active_tcp.len() >= MAX_TCP_STREAMS {
            return;
        }

        let ring_size = ring_size_for_stream_count(st.active_tcp.len());
        let rx = SocketBuffer::new(vec![0u8; ring_size]);
        let tx = SocketBuffer::new(vec![0u8; ring_size]);
        let mut sock = tcp::Socket::new(rx, tx);
        sock.set_nagle_enabled(false);
        sock.set_timeout(Some(TCP_SMOL_TIMEOUT));
        if sock
            .listen((to_smol_ip(tuple.dst_ip), tuple.dst_port))
            .is_err()
        {
            return;
        }
        let handle = st.sockets.add(sock);
        st.active_tcp.insert(tuple, handle);
        handle
    };

    let shared_clone = Rc::clone(shared);
    spawn_local(async move {
        run_tcp_relay(shared_clone, tuple, handle, mixed_port, dns_port).await;
    });
}

fn abort_and_notify(shared: &Rc<RefCell<StackShared>>, tuple: TcpFourTuple, handle: SocketHandle) {
    let mut st = shared.borrow_mut();
    if st.active_tcp.get(&tuple).copied() == Some(handle) {
        st.sockets.get_mut::<tcp::Socket>(handle).abort();
    }
    st.stack_notify.notify_one();
}

struct RelayBuffers {
    c2s: Vec<u8>,
    c2s_pos: usize,
    c2s_len: usize,
    c2s_fin_seen: bool,
    c2s_eof: bool,
    s2c: Vec<u8>,
    s2c_pos: usize,
    s2c_len: usize,
    s2c_fin_seen: bool,
    s2c_eof: bool,
}

impl RelayBuffers {
    fn new() -> Self {
        Self {
            c2s: vec![0u8; RELAY_CHUNK_SIZE],
            c2s_pos: 0,
            c2s_len: 0,
            c2s_fin_seen: false,
            c2s_eof: false,
            s2c: vec![0u8; RELAY_CHUNK_SIZE],
            s2c_pos: 0,
            s2c_len: 0,
            s2c_fin_seen: false,
            s2c_eof: false,
        }
    }

    fn step_c2s<W: AsyncWrite + Unpin>(
        &mut self,
        cx: &mut Context<'_>,
        wr: &mut W,
        shared: &Rc<RefCell<StackShared>>,
        handle: SocketHandle,
        woke_stack: &mut bool,
        made_progress: &mut bool,
    ) -> io::Result<bool> {
        if self.c2s_eof {
            return Ok(false);
        }

        if self.c2s_pos < self.c2s_len {
            match Pin::new(&mut *wr).poll_write(cx, &self.c2s[self.c2s_pos..self.c2s_len]) {
                Poll::Ready(Ok(0)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "upstream write zero",
                    ));
                }
                Poll::Ready(Ok(n)) => {
                    self.c2s_pos += n;
                    *made_progress = true;
                    if self.c2s_pos == self.c2s_len {
                        self.c2s_pos = 0;
                        self.c2s_len = 0;
                    }
                }
                Poll::Ready(Err(e)) => return Err(e),
                Poll::Pending => {}
            }
        }

        if self.c2s_len == 0 && !self.c2s_fin_seen {
            let mut st = shared.borrow_mut();
            let sock = st.sockets.get_mut::<tcp::Socket>(handle);
            if sock.state() == State::Closed {
                return Ok(true);
            }
            match sock.recv_slice(&mut self.c2s) {
                Ok(n) if n > 0 => {
                    self.c2s_pos = 0;
                    self.c2s_len = n;
                    *woke_stack = true;
                    *made_progress = true;
                }
                Ok(_) | Err(RecvError::InvalidState) => {
                    sock.register_recv_waker(cx.waker());
                }
                Err(RecvError::Finished) => {
                    self.c2s_fin_seen = true;
                    *made_progress = true;
                }
            }
        }

        if self.c2s_fin_seen && self.c2s_len == 0 && !self.c2s_eof {
            match Pin::new(&mut *wr).poll_shutdown(cx) {
                Poll::Ready(Ok(())) | Poll::Ready(Err(_)) => {
                    self.c2s_eof = true;
                    *made_progress = true;
                }
                Poll::Pending => {}
            }
        }

        Ok(false)
    }

    fn step_s2c<R: AsyncRead + Unpin>(
        &mut self,
        cx: &mut Context<'_>,
        rd: &mut R,
        shared: &Rc<RefCell<StackShared>>,
        handle: SocketHandle,
        woke_stack: &mut bool,
        made_progress: &mut bool,
    ) -> io::Result<()> {
        if self.s2c_eof {
            return Ok(());
        }

        if self.s2c_len == 0 && !self.s2c_fin_seen {
            let mut read_buf = tokio::io::ReadBuf::new(&mut self.s2c);
            match Pin::new(&mut *rd).poll_read(cx, &mut read_buf) {
                Poll::Ready(Ok(())) => {
                    let n = read_buf.filled().len();
                    if n == 0 {
                        self.s2c_fin_seen = true;
                    } else {
                        self.s2c_pos = 0;
                        self.s2c_len = n;
                    }
                    *made_progress = true;
                }
                Poll::Ready(Err(e)) => return Err(e),
                Poll::Pending => {}
            }
        }

        if self.s2c_pos < self.s2c_len {
            let mut st = shared.borrow_mut();
            let sock = st.sockets.get_mut::<tcp::Socket>(handle);
            let state = sock.state();
            if state == State::Closed {
                self.s2c_eof = true;
                return Ok(());
            }
            if matches!(
                state,
                State::Closing
                    | State::LastAck
                    | State::FinWait1
                    | State::FinWait2
                    | State::TimeWait
            ) {
                if sock.send_queue() > 0 {
                    // Wait for smoltcp to finish draining buffered s2c bytes before closing.
                    sock.register_send_waker(cx.waker());
                    return Ok(());
                }
                self.s2c_eof = true;
                return Ok(());
            }
            match sock.send_slice(&self.s2c[self.s2c_pos..self.s2c_len]) {
                Ok(n) if n > 0 => {
                    self.s2c_pos += n;
                    *woke_stack = true;
                    *made_progress = true;
                    if self.s2c_pos == self.s2c_len {
                        self.s2c_pos = 0;
                        self.s2c_len = 0;
                    }
                }
                Ok(_) | Err(SendError::InvalidState) => {
                    sock.register_send_waker(cx.waker());
                }
            }
        }

        if self.s2c_fin_seen && self.s2c_len == 0 && !self.s2c_eof {
            let mut st = shared.borrow_mut();
            let sock = st.sockets.get_mut::<tcp::Socket>(handle);
            match sock.state() {
                State::Established | State::CloseWait => {
                    sock.close();
                    *woke_stack = true;
                    if sock.send_queue() > 0 {
                        sock.register_send_waker(cx.waker());
                    } else {
                        self.s2c_eof = true;
                    }
                    *made_progress = true;
                }
                State::SynReceived | State::Listen => {
                    sock.register_send_waker(cx.waker());
                }
                State::Closed => {
                    self.s2c_eof = true;
                }
                _ => {
                    if sock.send_queue() > 0 {
                        sock.register_send_waker(cx.waker());
                    } else {
                        self.s2c_eof = true;
                    }
                }
            }
        }

        Ok(())
    }
}

async fn connect_upstream_dns_tcp(dns_port: u16) -> io::Result<TcpStream> {
    let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), dns_port);
    let stream = timeout(DNS_TCP_CONNECT_TIMEOUT, TcpStream::connect(target))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS TCP connect timed out"))??;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

async fn run_tcp_relay(
    shared: Rc<RefCell<StackShared>>,
    tuple: TcpFourTuple,
    handle: SocketHandle,
    mixed_port: u16,
    dns_port: u16,
) {
    let stream = if is_dns_tcp_intercept(&tuple, dns_port) {
        match connect_upstream_dns_tcp(dns_port).await {
            Ok(s) => s,
            Err(_) => {
                abort_and_notify(&shared, tuple, handle);
                return;
            }
        }
    } else {
        let dst = SocketAddr::new(tuple.dst_ip, tuple.dst_port);
        match socks5_connect(mixed_port, dst).await {
            Ok(s) => s,
            Err(_) => {
                abort_and_notify(&shared, tuple, handle);
                return;
            }
        }
    };

    let (mut rd, mut wr) = stream.into_split();
    let mut bufs = RelayBuffers::new();
    let last_activity = Cell::new(tokio::time::Instant::now());

    let relay_fut = poll_fn(|cx| {
        for _ in 0..16 {
            let mut woke_stack = false;
            let mut made_progress = false;

            let socket_gone = match bufs.step_c2s(
                cx,
                &mut wr,
                &shared,
                handle,
                &mut woke_stack,
                &mut made_progress,
            ) {
                Ok(gone) => gone,
                Err(e) => return Poll::Ready(Err(e)),
            };

            if !socket_gone {
                if let Err(e) = bufs.step_s2c(
                    cx,
                    &mut rd,
                    &shared,
                    handle,
                    &mut woke_stack,
                    &mut made_progress,
                ) {
                    if woke_stack {
                        shared.borrow().stack_notify.notify_one();
                    }
                    return Poll::Ready(Err(e));
                }
            }

            if woke_stack {
                shared.borrow().stack_notify.notify_one();
            }
            if made_progress {
                last_activity.set(tokio::time::Instant::now());
            }
            if socket_gone || (bufs.c2s_eof && bufs.s2c_eof) {
                return Poll::Ready(Ok(()));
            }
            if !made_progress {
                return Poll::Pending;
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    });

    tokio::pin!(relay_fut);

    let outcome = loop {
        let deadline = last_activity.get() + TCP_IDLE_TIMEOUT;
        match timeout(
            deadline.saturating_duration_since(tokio::time::Instant::now()),
            &mut relay_fut,
        )
        .await
        {
            Ok(res) => break res,
            Err(_) => {
                if tokio::time::Instant::now() >= last_activity.get() + TCP_IDLE_TIMEOUT {
                    break Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "TCP relay idle timeout",
                    ));
                }
            }
        }
    };

    if outcome.is_err() {
        abort_and_notify(&shared, tuple, handle);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoltcp::iface::{Config, Interface};
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::time::Instant as SmolInstant;
    use smoltcp::wire::{
        HardwareAddress, IpProtocol, Ipv4Address, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket,
        TcpRepr,
    };
    use std::net::Ipv6Addr;
    use std::task::{RawWaker, RawWakerVTable, Waker};

    fn noop_waker() -> Waker {
        fn clone(_: *const ()) -> RawWaker {
            RawWaker::new(std::ptr::null(), &VTABLE)
        }
        fn noop(_: *const ()) {}
        const VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
        unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) }
    }

    fn build_ipv4_tcp_packet(
        src: Ipv4Addr,
        src_port: u16,
        dst: Ipv4Addr,
        dst_port: u16,
        control: TcpControl,
        seq: u32,
        ack: Option<u32>,
    ) -> Vec<u8> {
        let tcp_repr = TcpRepr {
            src_port,
            dst_port,
            control,
            seq_number: smoltcp::wire::TcpSeqNumber(seq as i32),
            ack_number: ack.map(|a| smoltcp::wire::TcpSeqNumber(a as i32)),
            window_len: 65535,
            window_scale: None,
            max_seg_size: Some(1360),
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &[],
        };
        let ip_repr = Ipv4Repr {
            src_addr: src,
            dst_addr: dst,
            next_header: IpProtocol::Tcp,
            payload_len: tcp_repr.buffer_len(),
            hop_limit: 64,
        };
        let mut buf = vec![0u8; ip_repr.buffer_len() + tcp_repr.buffer_len()];
        let caps = ChecksumCapabilities::default();
        let mut ip_pkt = Ipv4Packet::new_unchecked(&mut buf);
        ip_repr.emit(&mut ip_pkt, &caps);
        let mut tcp_pkt = TcpPacket::new_unchecked(ip_pkt.payload_mut());
        tcp_repr.emit(
            &mut tcp_pkt,
            &smoltcp::wire::IpAddress::Ipv4(src),
            &smoltcp::wire::IpAddress::Ipv4(dst),
            &caps,
        );
        buf
    }

    #[test]
    fn tcp_constants_match_h3_targets() {
        assert_eq!(MAX_TCP_STREAMS, 1024);
        assert_eq!(TCP_RING_SIZE_FAST, 262_144);
        assert_eq!(TCP_RING_SIZE_MED, 65_536);
        assert_eq!(TCP_RING_SIZE_COMPACT, 32_768);
    }

    #[test]
    fn ring_size_tiers_scale_by_active_stream_count() {
        assert_eq!(ring_size_for_stream_count(0), TCP_RING_SIZE_FAST);
        assert_eq!(ring_size_for_stream_count(127), TCP_RING_SIZE_FAST);
        assert_eq!(ring_size_for_stream_count(128), TCP_RING_SIZE_MED);
        assert_eq!(ring_size_for_stream_count(511), TCP_RING_SIZE_MED);
        assert_eq!(ring_size_for_stream_count(512), TCP_RING_SIZE_COMPACT);
    }

    #[test]
    fn dns_tcp_intercept_matches_only_tunnel_dns_ip_port_53() {
        let mk = |dst_ip: IpAddr, dst_port: u16| TcpFourTuple {
            src_ip: IpAddr::V4(Ipv4Addr::new(198, 19, 0, 1)),
            src_port: 50000,
            dst_ip,
            dst_port,
        };

        assert!(is_dns_tcp_intercept(&mk(TUNNEL_DNS_IP, 53), 10053));
        assert!(!is_dns_tcp_intercept(&mk(TUNNEL_DNS_IP, 53), 0));
        assert!(!is_dns_tcp_intercept(&mk(TUNNEL_DNS_IP, 443), 10053));
        assert!(!is_dns_tcp_intercept(
            &mk(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
            10053
        ));
        assert!(!is_dns_tcp_intercept(
            &mk(IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2)), 53),
            10053
        ));
    }

    #[test]
    fn s2c_waits_for_fin_wait_tx_drain_before_eof() {
        let now = SmolInstant::from_millis(0);
        let mut device = TunDevice::new(1400);
        let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut device, now);
        iface.set_any_ip(true);
        iface.routes_mut().update(|routes| {
            let _ = routes.push(smoltcp::iface::Route::new_ipv4_gateway(Ipv4Address::new(
                198, 18, 0, 1,
            )));
        });

        let mut sock = tcp::Socket::new(
            SocketBuffer::new(vec![0u8; TCP_RING_SIZE_FAST]),
            SocketBuffer::new(vec![0u8; TCP_RING_SIZE_FAST]),
        );
        let client_ip = Ipv4Addr::new(198, 19, 0, 1);
        let server_ip = Ipv4Addr::new(93, 184, 216, 34);
        sock.listen((to_smol_ip(IpAddr::V4(server_ip)), 443))
            .unwrap();

        let shared = Rc::new(RefCell::new(StackShared {
            iface,
            device,
            sockets: SocketSet::new(Vec::new()),
            active_tcp: HashMap::new(),
            stack_notify: Rc::new(Notify::new()),
        }));
        let handle = shared.borrow_mut().sockets.add(sock);

        // Complete 3-way handshake into Established.
        let syn =
            build_ipv4_tcp_packet(client_ip, 51234, server_ip, 443, TcpControl::Syn, 100, None);
        shared.borrow_mut().device.enqueue_rx(syn);
        let synack_pkt = {
            let mut st = shared.borrow_mut();
            let StackShared {
                iface,
                device,
                sockets,
                ..
            } = &mut *st;
            let _ = iface.poll(now, device, sockets);
            device.drain_tx().into_iter().next().expect("SYN-ACK")
        };
        let ip = Ipv4Packet::new_checked(&synack_pkt).unwrap();
        let tcp_pkt = TcpPacket::new_checked(ip.payload()).unwrap();
        let s_seq_init = tcp_pkt.seq_number().0 as u32;
        let ack = build_ipv4_tcp_packet(
            client_ip,
            51234,
            server_ip,
            443,
            TcpControl::None,
            101,
            Some(s_seq_init.wrapping_add(1)),
        );
        shared.borrow_mut().device.enqueue_rx(ack);
        {
            let mut st = shared.borrow_mut();
            let StackShared {
                iface,
                device,
                sockets,
                ..
            } = &mut *st;
            let _ = iface.poll(now, device, sockets);
            let _ = device.drain_tx();
            let sock = sockets.get_mut::<tcp::Socket>(handle);
            assert_eq!(sock.state(), State::Established);
            // Enqueue server-to-client bytes, then close -> enters FinWait1 with send_queue() > 0.
            let n = sock.send_slice(b"hello-world").unwrap();
            assert_eq!(n, 11);
            sock.close();
            assert_eq!(sock.state(), State::FinWait1);
            assert!(sock.send_queue() > 0);
        }

        // Calling step_s2c with pending s2c bytes while FinWait1 has queued TX data must NOT set s2c_eof yet.
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut bufs = RelayBuffers::new();
        bufs.s2c[..4].copy_from_slice(b"tail");
        bufs.s2c_pos = 0;
        bufs.s2c_len = 4;
        let (mut rd, _wr) = tokio::io::duplex(64);
        let mut woke = false;
        let mut progressed = false;
        bufs.step_s2c(
            &mut cx,
            &mut rd,
            &shared,
            handle,
            &mut woke,
            &mut progressed,
        )
        .unwrap();
        assert!(!bufs.s2c_eof, "must wait for FinWait1 send_queue to drain");

        // Now flush smoltcp and have client ACK all 11 bytes + FIN.
        let data_pkts = {
            let mut st = shared.borrow_mut();
            let StackShared {
                iface,
                device,
                sockets,
                ..
            } = &mut *st;
            let _ = iface.poll(SmolInstant::from_millis(10), device, sockets);
            device.drain_tx()
        };
        assert!(!data_pkts.is_empty());
        let client_ack = build_ipv4_tcp_packet(
            client_ip,
            51234,
            server_ip,
            443,
            TcpControl::None,
            101,
            Some(s_seq_init.wrapping_add(1 + 11 + 1)),
        );
        {
            let mut st = shared.borrow_mut();
            st.device.enqueue_rx(client_ack);
            let StackShared {
                iface,
                device,
                sockets,
                ..
            } = &mut *st;
            let _ = iface.poll(SmolInstant::from_millis(20), device, sockets);
            let sock = sockets.get_mut::<tcp::Socket>(handle);
            assert_eq!(sock.send_queue(), 0);
        }

        // Once send_queue() == 0, step_s2c finishes cleanly.
        bufs.step_s2c(
            &mut cx,
            &mut rd,
            &shared,
            handle,
            &mut woke,
            &mut progressed,
        )
        .unwrap();
        assert!(bufs.s2c_eof);
    }
}
