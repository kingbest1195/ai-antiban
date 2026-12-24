use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll};
use std::time::Duration;

use smoltcp::iface::{Interface, SocketHandle, SocketSet};
use smoltcp::socket::tcp::{self, RecvError, SendError, SocketBuffer, State};
use smoltcp::time::Duration as SmolDuration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Notify;
use tokio::task::spawn_local;
use tokio::time::timeout;

use crate::device::TunDevice;
use crate::packet::{to_smol_ip, TcpFourTuple};
use crate::socks5::socks5_connect;

pub const MAX_TCP_STREAMS: usize = 256;
const TCP_RING_SIZE: usize = 65_536;
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const TCP_SMOL_TIMEOUT: SmolDuration = SmolDuration::from_secs(60);
const RELAY_CHUNK_SIZE: usize = 16_384;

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

        let rx = SocketBuffer::new(vec![0u8; TCP_RING_SIZE]);
        let tx = SocketBuffer::new(vec![0u8; TCP_RING_SIZE]);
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
        run_tcp_relay(shared_clone, tuple, handle, mixed_port).await;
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
                    return Err(io::Error::new(io::ErrorKind::WriteZero, "upstream write zero"));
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
            if matches!(
                state,
                State::Closed
                    | State::Closing
                    | State::LastAck
                    | State::FinWait1
                    | State::FinWait2
                    | State::TimeWait
            ) {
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
                    self.s2c_eof = true;
                    *made_progress = true;
                }
                State::SynReceived | State::Listen => {
                    sock.register_send_waker(cx.waker());
                }
                _ => {
                    self.s2c_eof = true;
                }
            }
        }

        Ok(())
    }
}

async fn run_tcp_relay(
    shared: Rc<RefCell<StackShared>>,
    tuple: TcpFourTuple,
    handle: SocketHandle,
    mixed_port: u16,
) {
    let dst = SocketAddr::new(tuple.dst_ip, tuple.dst_port);
    let stream = match socks5_connect(mixed_port, dst).await {
        Ok(s) => s,
        Err(_) => {
            abort_and_notify(&shared, tuple, handle);
            return;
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
