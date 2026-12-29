use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use smoltcp::iface::{Interface, SocketHandle, SocketSet};
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::socket::tcp::{self, RecvError, SendError, SocketBuffer, State};
use smoltcp::time::{Duration as SmolDuration, Instant as SmolInstant};
use smoltcp::wire::{
    IpAddress, IpEndpoint, IpProtocol, IpVersion, Ipv4Packet, Ipv4Repr, Ipv6Packet, Ipv6Repr,
    TcpControl, TcpPacket, TcpRepr, TcpSeqNumber,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::Notify;
use tokio::task::spawn_local;
use tokio::time::timeout;

use crate::device::TunDevice;
use crate::packet::{to_smol_ip, TcpFourTuple};
use crate::socks5::socks5_connect;
use crate::WriteSink;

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
    pub pending_tcp: HashSet<TcpFourTuple>,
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
        if self.active_tcp.len() + self.pending_tcp.len() < MAX_TCP_STREAMS {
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

pub(crate) fn smol_now(start_instant: Instant) -> SmolInstant {
    let micros = start_instant.elapsed().as_micros().min(i64::MAX as u128) as i64;
    SmolInstant::from_micros(micros)
}

pub enum SynDisposition {
    /// Consumed by a new pending upstream connect, a duplicate pending SYN, or dropped at limit.
    Consumed,
    /// Retransmitted SYN matching an already-active socket; caller should enqueue and poll immediately.
    ExistingActive(Vec<u8>),
}

struct PendingGuard {
    shared: Rc<RefCell<StackShared>>,
    tuple: TcpFourTuple,
    armed: bool,
}

impl PendingGuard {
    fn new(shared: Rc<RefCell<StackShared>>, tuple: TcpFourTuple) -> Self {
        Self {
            shared,
            tuple,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        if self.armed {
            self.shared.borrow_mut().pending_tcp.remove(&self.tuple);
        }
    }
}

/// Builds a valid RFC 793 RST+ACK packet replying to an initial TCP SYN when upstream connect fails.
fn build_tcp_rst_for_syn(syn_pkt: &[u8]) -> Option<Vec<u8>> {
    let caps = ChecksumCapabilities::default();
    match IpVersion::of_packet(syn_pkt).ok()? {
        IpVersion::Ipv4 => {
            let ip = Ipv4Packet::new_checked(syn_pkt).ok()?;
            if ip.next_header() != IpProtocol::Tcp {
                return None;
            }
            let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
            let tcp_repr = TcpRepr {
                src_port: tcp.dst_port(),
                dst_port: tcp.src_port(),
                control: TcpControl::Rst,
                seq_number: TcpSeqNumber(0),
                ack_number: Some(TcpSeqNumber(tcp.seq_number().0.wrapping_add(1))),
                window_len: 0,
                window_scale: None,
                max_seg_size: None,
                sack_permitted: false,
                sack_ranges: [None; 3],
                timestamp: None,
                payload: &[],
            };
            let src = ip.dst_addr();
            let dst = ip.src_addr();
            let ip_repr = Ipv4Repr {
                src_addr: src,
                dst_addr: dst,
                next_header: IpProtocol::Tcp,
                payload_len: tcp_repr.buffer_len(),
                hop_limit: 64,
            };
            let mut buf = vec![0u8; ip_repr.buffer_len() + tcp_repr.buffer_len()];
            let mut out_ip = Ipv4Packet::new_unchecked(&mut buf);
            ip_repr.emit(&mut out_ip, &caps);
            let mut out_tcp = TcpPacket::new_unchecked(out_ip.payload_mut());
            tcp_repr.emit(
                &mut out_tcp,
                &IpAddress::Ipv4(src),
                &IpAddress::Ipv4(dst),
                &caps,
            );
            Some(buf)
        }
        IpVersion::Ipv6 => {
            let ip = Ipv6Packet::new_checked(syn_pkt).ok()?;
            if ip.next_header() != IpProtocol::Tcp {
                return None;
            }
            let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
            let tcp_repr = TcpRepr {
                src_port: tcp.dst_port(),
                dst_port: tcp.src_port(),
                control: TcpControl::Rst,
                seq_number: TcpSeqNumber(0),
                ack_number: Some(TcpSeqNumber(tcp.seq_number().0.wrapping_add(1))),
                window_len: 0,
                window_scale: None,
                max_seg_size: None,
                sack_permitted: false,
                sack_ranges: [None; 3],
                timestamp: None,
                payload: &[],
            };
            let src = ip.dst_addr();
            let dst = ip.src_addr();
            let ip_repr = Ipv6Repr {
                src_addr: src,
                dst_addr: dst,
                next_header: IpProtocol::Tcp,
                payload_len: tcp_repr.buffer_len(),
                hop_limit: 64,
            };
            let mut buf = vec![0u8; ip_repr.buffer_len() + tcp_repr.buffer_len()];
            let mut out_ip = Ipv6Packet::new_unchecked(&mut buf);
            ip_repr.emit(&mut out_ip);
            let mut out_tcp = TcpPacket::new_unchecked(out_ip.payload_mut());
            tcp_repr.emit(
                &mut out_tcp,
                &IpAddress::Ipv6(src),
                &IpAddress::Ipv6(dst),
                &caps,
            );
            Some(buf)
        }
    }
}

/// Checks whether a newly-polled smoltcp socket matches the expected 4-tuple and left `Listen`.
fn socket_matches_tuple(sock: &tcp::Socket, tuple: TcpFourTuple) -> bool {
    let expected_remote = IpEndpoint::new(to_smol_ip(tuple.src_ip), tuple.src_port);
    let expected_local = IpEndpoint::new(to_smol_ip(tuple.dst_ip), tuple.dst_port);
    let state = sock.state();
    state != State::Listen
        && state != State::Closed
        && sock.remote_endpoint() == Some(expected_remote)
        && sock.local_endpoint() == Some(expected_local)
}

/// Atomically flushes queued RX packets, opens a single `Listen` socket, enqueues `syn_pkt`,
/// polls smoltcp immediately, and verifies the bound 4-tuple before admitting the socket.
fn bind_syn_and_poll(
    shared: &Rc<RefCell<StackShared>>,
    tuple: TcpFourTuple,
    syn_pkt: Vec<u8>,
    start_instant: Instant,
    write_sink: &WriteSink,
) -> Option<SocketHandle> {
    let (bound_handle, tx_packets) = {
        let mut st = shared.borrow_mut();
        st.pending_tcp.remove(&tuple);

        // Drain any previously queued RX packets first so no queued packet (e.g. a retransmitted SYN)
        // can collide with the new `Listen` socket.
        let now = smol_now(start_instant);
        let mut tx_packets = {
            let StackShared {
                iface,
                device,
                sockets,
                ..
            } = &mut *st;
            let _ = iface.poll(now, device, sockets);
            device.drain_tx()
        };

        st.reap_closed_sockets();
        st.reap_time_wait_if_full();
        if st.active_tcp.contains_key(&tuple)
            || st.active_tcp.len() + st.pending_tcp.len() >= MAX_TCP_STREAMS
        {
            (None, tx_packets)
        } else {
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
                (None, tx_packets)
            } else {
                let handle = st.sockets.add(sock);
                st.device.enqueue_rx(syn_pkt);
                let now = smol_now(start_instant);
                let syn_tx = {
                    let StackShared {
                        iface,
                        device,
                        sockets,
                        ..
                    } = &mut *st;
                    let _ = iface.poll(now, device, sockets);
                    device.drain_tx()
                };

                let matches = socket_matches_tuple(st.sockets.get::<tcp::Socket>(handle), tuple);
                if matches {
                    st.active_tcp.insert(tuple, handle);
                    st.stack_notify.notify_one();
                    tx_packets.extend(syn_tx);
                    (Some(handle), tx_packets)
                } else {
                    st.sockets.get_mut::<tcp::Socket>(handle).abort();
                    st.sockets.remove(handle);
                    (None, tx_packets)
                }
            }
        }
    };

    for pkt in tx_packets {
        write_sink.send(&pkt);
    }

    bound_handle
}

/// Handles an incoming TCP SYN packet without emitting premature SYN-ACK or colliding `Listen`
/// sockets in the RX batch. Connects upstream first, then atomically listens, enqueues the SYN,
/// polls smoltcp immediately, and verifies `remote_endpoint()` matches the exact 4-tuple.
pub fn accept_syn_if_new(
    shared: &Rc<RefCell<StackShared>>,
    tuple: TcpFourTuple,
    syn_pkt: Vec<u8>,
    mixed_port: u16,
    dns_port: u16,
    start_instant: Instant,
    write_sink: WriteSink,
) -> SynDisposition {
    {
        let mut st = shared.borrow_mut();
        if let Some(&existing) = st.active_tcp.get(&tuple) {
            if st.sockets.get::<tcp::Socket>(existing).state() != State::Closed {
                return SynDisposition::ExistingActive(syn_pkt);
            }
            st.sockets.remove(existing);
            st.active_tcp.remove(&tuple);
        }
        if st.pending_tcp.contains(&tuple) {
            // Upstream connect is already in flight for this 4-tuple; ignore retransmitted SYN.
            return SynDisposition::Consumed;
        }
        st.reap_closed_sockets();
        st.reap_time_wait_if_full();
        if st.active_tcp.len() + st.pending_tcp.len() >= MAX_TCP_STREAMS {
            return SynDisposition::Consumed;
        }
        st.pending_tcp.insert(tuple);
    }

    let shared_clone = Rc::clone(shared);
    spawn_local(async move {
        run_tcp_relay(
            shared_clone,
            tuple,
            syn_pkt,
            mixed_port,
            dns_port,
            start_instant,
            write_sink,
        )
        .await;
    });
    SynDisposition::Consumed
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
    syn_pkt: Vec<u8>,
    mixed_port: u16,
    dns_port: u16,
    start_instant: Instant,
    write_sink: WriteSink,
) {
    let mut pending_guard = PendingGuard::new(Rc::clone(&shared), tuple);

    let stream = if is_dns_tcp_intercept(&tuple, dns_port) {
        match connect_upstream_dns_tcp(dns_port).await {
            Ok(s) => s,
            Err(_) => {
                if let Some(rst) = build_tcp_rst_for_syn(&syn_pkt) {
                    write_sink.send(&rst);
                }
                return;
            }
        }
    } else {
        let dst = SocketAddr::new(tuple.dst_ip, tuple.dst_port);
        match socks5_connect(mixed_port, dst).await {
            Ok(s) => s,
            Err(_) => {
                if let Some(rst) = build_tcp_rst_for_syn(&syn_pkt) {
                    write_sink.send(&rst);
                }
                return;
            }
        }
    };

    pending_guard.disarm();
    let Some(handle) = bind_syn_and_poll(&shared, tuple, syn_pkt, start_instant, &write_sink) else {
        return;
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
            pending_tcp: HashSet::new(),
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

    #[test]
    fn socket_matches_tuple_rejects_mismatched_endpoint_and_listen() {
        let now = SmolInstant::from_millis(0);
        let mut device = TunDevice::new(1400);
        let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut device, now);
        iface.set_any_ip(true);
        iface.routes_mut().update(|routes| {
            let _ = routes.push(smoltcp::iface::Route::new_ipv4_gateway(Ipv4Address::new(
                198, 18, 0, 1,
            )));
        });

        let client_ip = Ipv4Addr::new(198, 18, 0, 2);
        let server_ip = Ipv4Addr::new(198, 18, 5, 10);
        let tuple_p1 = TcpFourTuple {
            src_ip: IpAddr::V4(client_ip),
            src_port: 51001,
            dst_ip: IpAddr::V4(server_ip),
            dst_port: 443,
        };
        let tuple_p2 = TcpFourTuple {
            src_ip: IpAddr::V4(client_ip),
            src_port: 51002,
            dst_ip: IpAddr::V4(server_ip),
            dst_port: 443,
        };

        let mut sock = tcp::Socket::new(
            SocketBuffer::new(vec![0u8; TCP_RING_SIZE_COMPACT]),
            SocketBuffer::new(vec![0u8; TCP_RING_SIZE_COMPACT]),
        );
        sock.listen((to_smol_ip(IpAddr::V4(server_ip)), 443))
            .unwrap();
        assert!(!socket_matches_tuple(&sock, tuple_p1));

        let mut sockets = SocketSet::new(Vec::new());
        let handle = sockets.add(sock);
        let syn_p1 =
            build_ipv4_tcp_packet(client_ip, 51001, server_ip, 443, TcpControl::Syn, 10, None);
        device.enqueue_rx(syn_p1);
        let _ = iface.poll(now, &mut device, &mut sockets);
        let sock = sockets.get::<tcp::Socket>(handle);
        assert_eq!(sock.state(), State::SynReceived);
        assert!(socket_matches_tuple(sock, tuple_p1));
        assert!(!socket_matches_tuple(sock, tuple_p2));
    }

    #[test]
    fn build_tcp_rst_for_syn_emits_valid_rst_ack_for_v4_and_v6() {
        let src_v4 = Ipv4Addr::new(198, 18, 0, 2);
        let dst_v4 = Ipv4Addr::new(198, 18, 5, 10);
        let syn_v4 = build_ipv4_tcp_packet(src_v4, 51234, dst_v4, 443, TcpControl::Syn, 777, None);
        let rst_v4 = build_tcp_rst_for_syn(&syn_v4).expect("v4 rst");
        let ip = Ipv4Packet::new_checked(&rst_v4).unwrap();
        assert!(ip.verify_checksum());
        assert_eq!(ip.src_addr(), dst_v4);
        assert_eq!(ip.dst_addr(), src_v4);
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        assert!(tcp.verify_checksum(
            &IpAddress::Ipv4(ip.src_addr()),
            &IpAddress::Ipv4(ip.dst_addr())
        ));
        assert!(tcp.rst());
        assert!(tcp.ack());
        assert_eq!(tcp.src_port(), 443);
        assert_eq!(tcp.dst_port(), 51234);
        assert_eq!(tcp.ack_number().0 as u32, 778);

        let src_v6 = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
        let dst_v6 = Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 0x1111);
        let tcp_repr = TcpRepr {
            src_port: 51235,
            dst_port: 443,
            control: TcpControl::Syn,
            seq_number: TcpSeqNumber(999),
            ack_number: None,
            window_len: 65535,
            window_scale: None,
            max_seg_size: Some(1360),
            sack_permitted: false,
            sack_ranges: [None; 3],
            timestamp: None,
            payload: &[],
        };
        let ip6_repr = Ipv6Repr {
            src_addr: src_v6,
            dst_addr: dst_v6,
            next_header: IpProtocol::Tcp,
            payload_len: tcp_repr.buffer_len(),
            hop_limit: 64,
        };
        let caps = ChecksumCapabilities::default();
        let mut syn_v6 = vec![0u8; ip6_repr.buffer_len() + tcp_repr.buffer_len()];
        let mut ip6_pkt = Ipv6Packet::new_unchecked(&mut syn_v6);
        ip6_repr.emit(&mut ip6_pkt);
        let mut tcp6_pkt = TcpPacket::new_unchecked(ip6_pkt.payload_mut());
        tcp_repr.emit(
            &mut tcp6_pkt,
            &IpAddress::Ipv6(src_v6),
            &IpAddress::Ipv6(dst_v6),
            &caps,
        );
        let rst_v6 = build_tcp_rst_for_syn(&syn_v6).expect("v6 rst");
        let ip6 = Ipv6Packet::new_checked(&rst_v6).unwrap();
        assert_eq!(ip6.src_addr(), dst_v6);
        assert_eq!(ip6.dst_addr(), src_v6);
        let tcp6 = TcpPacket::new_checked(ip6.payload()).unwrap();
        assert!(tcp6.verify_checksum(
            &IpAddress::Ipv6(ip6.src_addr()),
            &IpAddress::Ipv6(ip6.dst_addr())
        ));
        assert!(tcp6.rst());
        assert!(tcp6.ack());
        assert_eq!(tcp6.src_port(), 443);
        assert_eq!(tcp6.dst_port(), 51235);
        assert_eq!(tcp6.ack_number().0 as u32, 1000);
    }
}
