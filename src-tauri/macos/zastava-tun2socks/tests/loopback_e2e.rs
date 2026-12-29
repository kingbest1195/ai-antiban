mod common;

use std::ffi::c_void;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use common::{
    build_l3_tcp, build_l3_udp, parse_l3_tcp_reply, parse_verified_udp_reply, test_write_cb,
    OutboundPkt,
};
use smoltcp::wire::TcpControl;
use zastava_tun2socks::{zastava_tun_push_packet, zastava_tun_start, zastava_tun_stop};

fn run_tcp_roundtrip_case(src: SocketAddr, dst: SocketAddr, in_family: i32) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mixed_port = listener.local_addr().unwrap().port();
    let (req_tx, req_rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>();

    let srv = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut greeting = [0u8; 3];
        stream.read_exact(&mut greeting).unwrap();
        assert_eq!(greeting, [0x05, 0x01, 0x00]);
        stream.write_all(&[0x05, 0x00]).unwrap();

        let mut hdr = [0u8; 4];
        stream.read_exact(&mut hdr).unwrap();
        assert_eq!(&hdr[..2], &[0x05, 0x01]);
        let seen = match hdr[3] {
            0x01 => {
                let mut b = [0u8; 6];
                stream.read_exact(&mut b).unwrap();
                SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3])),
                    u16::from_be_bytes([b[4], b[5]]),
                )
            }
            0x04 => {
                let mut b = [0u8; 18];
                stream.read_exact(&mut b).unwrap();
                let o: [u8; 16] = b[..16].try_into().unwrap();
                SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::from(o)),
                    u16::from_be_bytes([b[16], b[17]]),
                )
            }
            other => panic!("unexpected ATYP {other}"),
        };
        stream
            .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
            .unwrap();

        let mut incoming = Vec::new();
        stream.read_to_end(&mut incoming).unwrap();
        req_tx.send((seen, incoming.clone())).unwrap();
        stream.write_all(b"HTTP/1.1 200 OK\r\n").unwrap();
        stream.write_all(&incoming).unwrap();
        let _ = stream.shutdown(std::net::Shutdown::Write);
    });

    let (tx, rx) = mpsc::channel::<OutboundPkt>();
    let ctx = Box::into_raw(Box::new(tx));
    let handle =
        unsafe { zastava_tun_start(mixed_port, 0, 1500, Some(test_write_cb), ctx as *mut c_void) };
    assert!(!handle.is_null());

    let mut c_seq = 1000u32;
    let syn = build_l3_tcp(src, dst, TcpControl::Syn, c_seq, None, &[]);
    unsafe { zastava_tun_push_packet(handle, syn.as_ptr(), syn.len(), in_family) };
    c_seq += 1;

    let (fam, pkt) = rx.recv_timeout(Duration::from_secs(3)).unwrap();
    let (is_syn, is_ack, _, s_seq_init, ack_no, _) = parse_l3_tcp_reply(fam, &pkt);
    assert!(is_syn && is_ack);
    assert_eq!(ack_no, c_seq);
    let mut s_seq = s_seq_init.wrapping_add(1);

    let ack = build_l3_tcp(src, dst, TcpControl::None, c_seq, Some(s_seq), &[]);
    unsafe { zastava_tun_push_packet(handle, ack.as_ptr(), ack.len(), in_family) };

    let payload = b"GET /zastava HTTP/1.1\r\nHost: claude.ai\r\n\r\n";
    let data_pkt = build_l3_tcp(src, dst, TcpControl::Psh, c_seq, Some(s_seq), payload);
    unsafe { zastava_tun_push_packet(handle, data_pkt.as_ptr(), data_pkt.len(), in_family) };
    c_seq += payload.len() as u32;

    let fin_pkt = build_l3_tcp(src, dst, TcpControl::Fin, c_seq, Some(s_seq), &[]);
    unsafe { zastava_tun_push_packet(handle, fin_pkt.as_ptr(), fin_pkt.len(), in_family) };
    c_seq += 1;

    let mut received = Vec::new();
    let mut saw_fin = false;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && !saw_fin {
        if let Ok((f, p)) = rx.recv_timeout(Duration::from_millis(300)) {
            let (_, _, is_fin, seq, _, data) = parse_l3_tcp_reply(f, &p);
            if !data.is_empty() && seq == s_seq {
                received.extend_from_slice(&data);
                s_seq = s_seq.wrapping_add(data.len() as u32);
            }
            if is_fin {
                saw_fin = true;
                s_seq = s_seq.wrapping_add(1);
            }
            let ack = build_l3_tcp(src, dst, TcpControl::None, c_seq, Some(s_seq), &[]);
            unsafe { zastava_tun_push_packet(handle, ack.as_ptr(), ack.len(), in_family) };
        }
    }

    let (seen_dst, seen_req) = req_rx.recv_timeout(Duration::from_secs(3)).unwrap();
    assert_eq!(seen_dst, dst);
    assert_eq!(seen_req, payload);
    assert!(saw_fin, "expected FIN from server side");
    let mut expected = b"HTTP/1.1 200 OK\r\n".to_vec();
    expected.extend_from_slice(payload);
    assert_eq!(received, expected);

    unsafe {
        zastava_tun_stop(handle);
        drop(Box::from_raw(ctx));
    }
    srv.join().unwrap();
}

#[test]
fn tcp_l3_syn_data_fin_roundtrip_via_socks5() {
    run_tcp_roundtrip_case(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2)), 51001),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 5, 10)), 443),
        2,
    );
    run_tcp_roundtrip_case(
        SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2)),
            51002,
        ),
        SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 0x1111)),
            443,
        ),
        30,
    );
}

#[test]
fn udp_dns_53_roundtrip_ipv4_and_ipv6() {
    let dns_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let dns_port = dns_sock.local_addr().unwrap().port();
    let dns_srv = thread::spawn(move || {
        let mut buf = [0u8; 512];
        for _ in 0..2 {
            let (n, peer) = dns_sock.recv_from(&mut buf).unwrap();
            let mut reply = buf[..n].to_vec();
            reply.extend_from_slice(b":resolved");
            dns_sock.send_to(&reply, peer).unwrap();
        }
    });

    let (tx, rx) = mpsc::channel::<OutboundPkt>();
    let ctx = Box::into_raw(Box::new(tx));
    let handle = unsafe {
        zastava_tun_start(
            1080,
            dns_port,
            1500,
            Some(test_write_cb),
            ctx as *mut c_void,
        )
    };
    assert!(!handle.is_null());

    let c4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2)), 53001);
    let d4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)), 53);
    let q4 = build_l3_udp(c4, d4, b"\xab\xcdquery4");
    unsafe { zastava_tun_push_packet(handle, q4.as_ptr(), q4.len(), 2) };
    let (f4, p4) = rx.recv_timeout(Duration::from_secs(3)).unwrap();
    let (rs, rd, payload) = parse_verified_udp_reply(f4, &p4);
    assert_eq!(
        (rs, rd, payload.as_slice()),
        (d4, c4, b"\xab\xcdquery4:resolved".as_slice())
    );

    let c6 = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2)),
        53002,
    );
    let d6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)), 53);
    let q6 = build_l3_udp(c6, d6, b"\x12\x34query6");
    unsafe { zastava_tun_push_packet(handle, q6.as_ptr(), q6.len(), 0) };
    let (f6, p6) = rx.recv_timeout(Duration::from_secs(3)).unwrap();
    let (rs, rd, payload) = parse_verified_udp_reply(f6, &p6);
    assert_eq!(
        (rs, rd, payload.as_slice()),
        (d6, c6, b"\x12\x34query6:resolved".as_slice())
    );

    unsafe {
        zastava_tun_stop(handle);
        drop(Box::from_raw(ctx));
    }
    dns_srv.join().unwrap();
}

#[test]
fn udp_non_53_socks5_udp_associate_roundtrip() {
    let tcp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mixed_port = tcp_listener.local_addr().unwrap().port();
    let udp_relay = UdpSocket::bind("127.0.0.1:0").unwrap();
    let relay_port = udp_relay.local_addr().unwrap().port();

    let srv = thread::spawn(move || {
        let (mut ctrl, _) = tcp_listener.accept().unwrap();
        let mut greeting = [0u8; 3];
        ctrl.read_exact(&mut greeting).unwrap();
        assert_eq!(greeting, [0x05, 0x01, 0x00]);
        ctrl.write_all(&[0x05, 0x00]).unwrap();

        let mut req = [0u8; 10];
        ctrl.read_exact(&mut req).unwrap();
        assert_eq!(&req[..4], &[0x05, 0x03, 0x00, 0x01]);
        let port_be = relay_port.to_be_bytes();
        ctrl.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, port_be[0], port_be[1]])
            .unwrap();

        let mut buf = [0u8; 1024];
        let (n, peer) = udp_relay.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..4], &[0x00, 0x00, 0x00, 0x01]);
        let mut reply = buf[..10].to_vec();
        reply.extend_from_slice(b"udp-pong:");
        reply.extend_from_slice(&buf[10..n]);
        udp_relay.send_to(&reply, peer).unwrap();

        let mut hold = [0u8; 8];
        let _ = ctrl.read(&mut hold);
    });

    let (tx, rx) = mpsc::channel::<OutboundPkt>();
    let ctx = Box::into_raw(Box::new(tx));
    let handle =
        unsafe { zastava_tun_start(mixed_port, 0, 1500, Some(test_write_cb), ctx as *mut c_void) };
    assert!(!handle.is_null());

    let client = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2)), 40001);
    let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4)), 443);
    let dgram = build_l3_udp(client, remote, b"quic-hello");
    unsafe { zastava_tun_push_packet(handle, dgram.as_ptr(), dgram.len(), 2) };

    let (fam, pkt) = rx.recv_timeout(Duration::from_secs(3)).unwrap();
    let (rs, rd, payload) = parse_verified_udp_reply(fam, &pkt);
    assert_eq!(
        (rs, rd, payload.as_slice()),
        (remote, client, b"udp-pong:quic-hello".as_slice())
    );

    unsafe {
        zastava_tun_stop(handle);
        drop(Box::from_raw(ctx));
    }
    srv.join().unwrap();
}

#[test]
fn start_push_stop_teardown_and_null_safety() {
    unsafe {
        zastava_tun_stop(std::ptr::null_mut());
        zastava_tun_push_packet(std::ptr::null_mut(), std::ptr::null(), 0, 2);
        assert!(zastava_tun_start(0, 0, 1500, Some(test_write_cb), std::ptr::null_mut()).is_null());
        assert!(zastava_tun_start(1080, 0, 1500, None, std::ptr::null_mut()).is_null());
    }

    let (tx, _rx) = mpsc::channel::<OutboundPkt>();
    let ctx = Box::into_raw(Box::new(tx));
    let started = Instant::now();
    let handle =
        unsafe { zastava_tun_start(1080, 5353, 0, Some(test_write_cb), ctx as *mut c_void) };
    assert!(!handle.is_null());

    let garbage = [0x45u8, 0x00, 0x00, 0x04];
    unsafe {
        zastava_tun_push_packet(handle, std::ptr::null(), 16, 2);
        zastava_tun_push_packet(handle, garbage.as_ptr(), 0, 2);
        zastava_tun_push_packet(handle, garbage.as_ptr(), garbage.len(), 2);
        zastava_tun_stop(handle);
        drop(Box::from_raw(ctx));
    }
    assert!(started.elapsed() < Duration::from_secs(2));
}

struct ParsedTcpFrame {
    dst_port: u16,
    syn: bool,
    ack: bool,
    fin: bool,
    rst: bool,
    seq: u32,
    ack_no: u32,
    payload: Vec<u8>,
}

fn parse_tcp_frame(family: i32, raw: &[u8]) -> ParsedTcpFrame {
    use smoltcp::wire::{IpAddress, IpProtocol, IpVersion, Ipv4Packet, Ipv6Packet, TcpPacket};

    let (src_addr, dst_addr, l4) = match IpVersion::of_packet(raw).unwrap() {
        IpVersion::Ipv4 => {
            assert_eq!(family, 2);
            let ip = Ipv4Packet::new_checked(raw).unwrap();
            assert!(ip.verify_checksum());
            assert_eq!(ip.next_header(), IpProtocol::Tcp);
            (
                IpAddress::Ipv4(ip.src_addr()),
                IpAddress::Ipv4(ip.dst_addr()),
                ip.payload().to_vec(),
            )
        }
        IpVersion::Ipv6 => {
            assert_eq!(family, 30);
            let ip = Ipv6Packet::new_checked(raw).unwrap();
            assert_eq!(ip.next_header(), IpProtocol::Tcp);
            (
                IpAddress::Ipv6(ip.src_addr()),
                IpAddress::Ipv6(ip.dst_addr()),
                ip.payload().to_vec(),
            )
        }
    };
    let tcp = TcpPacket::new_checked(&l4).unwrap();
    assert!(tcp.verify_checksum(&src_addr, &dst_addr));
    ParsedTcpFrame {
        dst_port: tcp.dst_port(),
        syn: tcp.syn(),
        ack: tcp.ack(),
        fin: tcp.fin(),
        rst: tcp.rst(),
        seq: tcp.seq_number().0 as u32,
        ack_no: tcp.ack_number().0 as u32,
        payload: tcp.payload().to_vec(),
    }
}

fn run_concurrent_syn_burst(
    num_streams: usize,
    base_src_port: u16,
    upstream_delay: Duration,
    send_retransmitted_syns: bool,
) {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let mixed_port = listener.local_addr().unwrap().port();
    let stop_accept = Arc::new(AtomicBool::new(false));
    let accepted_count = Arc::new(AtomicUsize::new(0));
    let stop_accept_srv = Arc::clone(&stop_accept);
    let accepted_count_srv = Arc::clone(&accepted_count);

    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 5, 10)), 443);

    let accept_thread = thread::spawn(move || {
        let mut workers = Vec::new();
        while !stop_accept_srv.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    accepted_count_srv.fetch_add(1, Ordering::SeqCst);
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_nodelay(true);
                    workers.push(thread::spawn(move || {
                        let mut greeting = [0u8; 3];
                        stream.read_exact(&mut greeting).unwrap();
                        assert_eq!(greeting, [0x05, 0x01, 0x00]);
                        stream.write_all(&[0x05, 0x00]).unwrap();

                        let mut hdr = [0u8; 4];
                        stream.read_exact(&mut hdr).unwrap();
                        assert_eq!(&hdr[..4], &[0x05, 0x01, 0x00, 0x01]);
                        let mut addr_buf = [0u8; 6];
                        stream.read_exact(&mut addr_buf).unwrap();
                        let seen = SocketAddr::new(
                            IpAddr::V4(Ipv4Addr::new(
                                addr_buf[0],
                                addr_buf[1],
                                addr_buf[2],
                                addr_buf[3],
                            )),
                            u16::from_be_bytes([addr_buf[4], addr_buf[5]]),
                        );
                        assert_eq!(seen, dst);

                        if !upstream_delay.is_zero() {
                            thread::sleep(upstream_delay);
                        }

                        stream
                            .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                            .unwrap();

                        let mut incoming = Vec::new();
                        stream.read_to_end(&mut incoming).unwrap();
                        stream.write_all(b"HTTP/1.1 200 OK\r\n").unwrap();
                        stream.write_all(&incoming).unwrap();
                        let _ = stream.shutdown(std::net::Shutdown::Write);
                    }));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(e) => panic!("accept error: {e}"),
            }
        }
        for w in workers {
            w.join().unwrap();
        }
    });

    struct StreamState {
        src: SocketAddr,
        c_seq: u32,
        s_seq: u32,
        syn_ack_at: Option<Instant>,
        received: Vec<u8>,
        saw_fin: bool,
        payload: Vec<u8>,
    }

    let (tx, rx) = mpsc::channel::<OutboundPkt>();
    let ctx = Box::into_raw(Box::new(tx));
    let handle =
        unsafe { zastava_tun_start(mixed_port, 0, 1500, Some(test_write_cb), ctx as *mut c_void) };
    assert!(!handle.is_null());

    let mut streams: HashMap<u16, StreamState> = HashMap::new();
    let burst_start = Instant::now();

    for i in 0..num_streams {
        let port = base_src_port + i as u16;
        let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2)), port);
        let init_seq = 10_000u32 + (i as u32) * 1_000;
        let syn = build_l3_tcp(src, dst, TcpControl::Syn, init_seq, None, &[]);
        unsafe { zastava_tun_push_packet(handle, syn.as_ptr(), syn.len(), 2) };
        streams.insert(
            port,
            StreamState {
                src,
                c_seq: init_seq + 1,
                s_seq: 0,
                syn_ack_at: None,
                received: Vec::new(),
                saw_fin: false,
                payload: format!("stream-{i:02}-payload-unique").into_bytes(),
            },
        );
    }

    if send_retransmitted_syns && !upstream_delay.is_zero() {
        thread::sleep(Duration::from_millis(50));
        for i in 0..num_streams.min(2) {
            let port = base_src_port + i as u16;
            let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2)), port);
            let init_seq = 10_000u32 + (i as u32) * 1_000;
            let dup_syn = build_l3_tcp(src, dst, TcpControl::Syn, init_seq, None, &[]);
            unsafe { zastava_tun_push_packet(handle, dup_syn.as_ptr(), dup_syn.len(), 2) };
        }
    }

    let deadline = Instant::now() + upstream_delay + Duration::from_secs(5);
    while Instant::now() < deadline && streams.values().any(|s| !s.saw_fin) {
        if let Ok((fam, pkt)) = rx.recv_timeout(Duration::from_millis(200)) {
            let frame = parse_tcp_frame(fam, &pkt);
            assert!(
                !frame.rst,
                "unexpected RST on stream dst_port={}",
                frame.dst_port
            );
            let st = streams
                .get_mut(&frame.dst_port)
                .unwrap_or_else(|| panic!("unknown stream dst_port={}", frame.dst_port));

            if frame.syn && frame.ack {
                assert_eq!(
                    frame.ack_no, st.c_seq,
                    "SYN-ACK ack mismatch on port {}",
                    frame.dst_port
                );
                if st.syn_ack_at.is_none() {
                    let now = Instant::now();
                    st.syn_ack_at = Some(now);
                    if !upstream_delay.is_zero() {
                        let elapsed = now.duration_since(burst_start);
                        let min_expected = upstream_delay.saturating_sub(Duration::from_millis(80));
                        assert!(
                            elapsed >= min_expected,
                            "premature SYN-ACK on port {} after {:?} (expected >= {:?})",
                            frame.dst_port,
                            elapsed,
                            min_expected
                        );
                    }
                    st.s_seq = frame.seq.wrapping_add(1);
                    let ack = build_l3_tcp(st.src, dst, TcpControl::None, st.c_seq, Some(st.s_seq), &[]);
                    unsafe { zastava_tun_push_packet(handle, ack.as_ptr(), ack.len(), 2) };

                    let data_pkt = build_l3_tcp(
                        st.src,
                        dst,
                        TcpControl::Psh,
                        st.c_seq,
                        Some(st.s_seq),
                        &st.payload,
                    );
                    unsafe { zastava_tun_push_packet(handle, data_pkt.as_ptr(), data_pkt.len(), 2) };
                    st.c_seq = st.c_seq.wrapping_add(st.payload.len() as u32);

                    let fin_pkt =
                        build_l3_tcp(st.src, dst, TcpControl::Fin, st.c_seq, Some(st.s_seq), &[]);
                    unsafe { zastava_tun_push_packet(handle, fin_pkt.as_ptr(), fin_pkt.len(), 2) };
                    st.c_seq = st.c_seq.wrapping_add(1);
                }
                continue;
            }

            if !frame.payload.is_empty() && frame.seq == st.s_seq {
                st.received.extend_from_slice(&frame.payload);
                st.s_seq = st.s_seq.wrapping_add(frame.payload.len() as u32);
            }
            if frame.fin && frame.seq == st.s_seq {
                st.saw_fin = true;
                st.s_seq = st.s_seq.wrapping_add(1);
            }
            if !frame.payload.is_empty() || frame.fin {
                let ack = build_l3_tcp(st.src, dst, TcpControl::None, st.c_seq, Some(st.s_seq), &[]);
                unsafe { zastava_tun_push_packet(handle, ack.as_ptr(), ack.len(), 2) };
            }
        }
    }

    stop_accept.store(true, Ordering::Relaxed);
    accept_thread.join().unwrap();

    assert_eq!(
        accepted_count.load(Ordering::SeqCst),
        num_streams,
        "expected exact upstream connection count without duplicate connects"
    );

    for i in 0..num_streams {
        let port = base_src_port + i as u16;
        let st = &streams[&port];
        assert!(st.syn_ack_at.is_some(), "missing SYN-ACK on port {port}");
        assert!(st.saw_fin, "missing FIN on port {port}");
        let mut expected = b"HTTP/1.1 200 OK\r\n".to_vec();
        expected.extend_from_slice(&st.payload);
        assert_eq!(
            st.received, expected,
            "payload mismatch / endpoint collision on port {port}"
        );
    }

    unsafe {
        zastava_tun_stop(handle);
        drop(Box::from_raw(ctx));
    }
}

#[test]
fn concurrent_syn_burst_same_dst_with_upstream_delay() {
    // Mirrors the live high-RTT failure mode (~855 ms) with parallel SYNs to one dst:port
    // plus retransmitted SYNs while upstream SOCKS5 connect is still in flight.
    run_concurrent_syn_burst(8, 52001, Duration::from_millis(855), true);
}

#[test]
fn concurrent_syn_burst_same_dst_zero_delay() {
    // Stresses tight RX batching where 16 SYNs hit the same dst:port back-to-back.
    run_concurrent_syn_burst(16, 52101, Duration::ZERO, false);
}

#[test]
fn failed_socks5_connect_emits_rst_without_premature_synack() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mixed_port = listener.local_addr().unwrap().port();
    let delay = Duration::from_millis(250);

    let srv = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut greeting = [0u8; 3];
        stream.read_exact(&mut greeting).unwrap();
        stream.write_all(&[0x05, 0x00]).unwrap();
        let mut req = [0u8; 10];
        stream.read_exact(&mut req).unwrap();
        thread::sleep(delay);
        // SOCKS5 REP=0x05 (connection refused)
        stream
            .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .unwrap();
    });

    let (tx, rx) = mpsc::channel::<OutboundPkt>();
    let ctx = Box::into_raw(Box::new(tx));
    let handle =
        unsafe { zastava_tun_start(mixed_port, 0, 1500, Some(test_write_cb), ctx as *mut c_void) };
    assert!(!handle.is_null());

    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2)), 52201);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 5, 10)), 443);
    let start = Instant::now();
    let syn = build_l3_tcp(src, dst, TcpControl::Syn, 42_000, None, &[]);
    unsafe { zastava_tun_push_packet(handle, syn.as_ptr(), syn.len(), 2) };

    let (fam, pkt) = rx.recv_timeout(Duration::from_secs(3)).unwrap();
    let elapsed = start.elapsed();
    let frame = parse_tcp_frame(fam, &pkt);
    assert!(!frame.syn, "must not emit premature SYN-ACK on failed connect");
    assert!(frame.rst, "expected RST on failed upstream connect");
    assert!(frame.ack, "expected RST+ACK on failed SYN");
    assert_eq!(frame.ack_no, 42_001);
    assert!(
        elapsed >= delay.saturating_sub(Duration::from_millis(60)),
        "expected RST only after upstream failed, got {elapsed:?}"
    );

    unsafe {
        zastava_tun_stop(handle);
        drop(Box::from_raw(ctx));
    }
    srv.join().unwrap();
}
