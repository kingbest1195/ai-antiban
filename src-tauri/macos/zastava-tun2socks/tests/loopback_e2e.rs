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
