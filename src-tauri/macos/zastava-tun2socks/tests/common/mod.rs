use std::ffi::c_void;
use std::net::{IpAddr, SocketAddr};
use std::sync::mpsc::Sender;

use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{
    IpAddress, IpProtocol, IpVersion, Ipv4Packet, Ipv4Repr, Ipv6Packet, Ipv6Repr, TcpControl,
    TcpPacket, TcpRepr, TcpSeqNumber, UdpPacket, UdpRepr,
};

pub type OutboundPkt = (i32, Vec<u8>);

/// Test callback forwarding packets to an `mpsc::Sender`.
///
/// # Safety
/// `ctx` must be a valid pointer to `Sender<OutboundPkt>`, and `data` must be valid for `len` bytes.
pub unsafe extern "C" fn test_write_cb(ctx: *mut c_void, data: *const u8, len: usize, family: i32) {
    let tx = &*(ctx as *const Sender<OutboundPkt>);
    let bytes = std::slice::from_raw_parts(data, len).to_vec();
    let _ = tx.send((family, bytes));
}

pub fn build_l3_tcp(
    src: SocketAddr,
    dst: SocketAddr,
    control: TcpControl,
    seq: u32,
    ack: Option<u32>,
    payload: &[u8],
) -> Vec<u8> {
    let tcp_repr = TcpRepr {
        src_port: src.port(),
        dst_port: dst.port(),
        control,
        seq_number: TcpSeqNumber(seq as i32),
        ack_number: ack.map(|a| TcpSeqNumber(a as i32)),
        window_len: 65535,
        window_scale: None,
        max_seg_size: (control == TcpControl::Syn).then_some(1460),
        sack_permitted: false,
        sack_ranges: [None; 3],
        timestamp: None,
        payload,
    };
    let caps = ChecksumCapabilities::default();
    let tcp_len = tcp_repr.buffer_len();
    match (src.ip(), dst.ip()) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let ip_repr = Ipv4Repr {
                src_addr: s,
                dst_addr: d,
                next_header: IpProtocol::Tcp,
                payload_len: tcp_len,
                hop_limit: 64,
            };
            let mut buf = vec![0u8; ip_repr.buffer_len() + tcp_len];
            let mut ip_pkt = Ipv4Packet::new_unchecked(&mut buf);
            ip_repr.emit(&mut ip_pkt, &caps);
            let mut tcp_pkt = TcpPacket::new_unchecked(ip_pkt.payload_mut());
            tcp_repr.emit(
                &mut tcp_pkt,
                &IpAddress::Ipv4(s),
                &IpAddress::Ipv4(d),
                &caps,
            );
            buf
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let ip_repr = Ipv6Repr {
                src_addr: s,
                dst_addr: d,
                next_header: IpProtocol::Tcp,
                payload_len: tcp_len,
                hop_limit: 64,
            };
            let mut buf = vec![0u8; ip_repr.buffer_len() + tcp_len];
            let mut ip_pkt = Ipv6Packet::new_unchecked(&mut buf);
            ip_repr.emit(&mut ip_pkt);
            let mut tcp_pkt = TcpPacket::new_unchecked(ip_pkt.payload_mut());
            tcp_repr.emit(
                &mut tcp_pkt,
                &IpAddress::Ipv6(s),
                &IpAddress::Ipv6(d),
                &caps,
            );
            buf
        }
        _ => panic!("mismatched IP families"),
    }
}

pub fn build_l3_udp(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let udp_repr = UdpRepr {
        src_port: src.port(),
        dst_port: dst.port(),
    };
    let caps = ChecksumCapabilities::default();
    let udp_len = udp_repr.header_len() + payload.len();
    match (src.ip(), dst.ip()) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let ip_repr = Ipv4Repr {
                src_addr: s,
                dst_addr: d,
                next_header: IpProtocol::Udp,
                payload_len: udp_len,
                hop_limit: 64,
            };
            let mut buf = vec![0u8; ip_repr.buffer_len() + udp_len];
            let mut ip_pkt = Ipv4Packet::new_unchecked(&mut buf);
            ip_repr.emit(&mut ip_pkt, &caps);
            let mut udp_pkt = UdpPacket::new_unchecked(ip_pkt.payload_mut());
            udp_repr.emit(
                &mut udp_pkt,
                &IpAddress::Ipv4(s),
                &IpAddress::Ipv4(d),
                payload.len(),
                |dst_b| dst_b.copy_from_slice(payload),
                &caps,
            );
            buf
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let ip_repr = Ipv6Repr {
                src_addr: s,
                dst_addr: d,
                next_header: IpProtocol::Udp,
                payload_len: udp_len,
                hop_limit: 64,
            };
            let mut buf = vec![0u8; ip_repr.buffer_len() + udp_len];
            let mut ip_pkt = Ipv6Packet::new_unchecked(&mut buf);
            ip_repr.emit(&mut ip_pkt);
            let mut udp_pkt = UdpPacket::new_unchecked(ip_pkt.payload_mut());
            udp_repr.emit(
                &mut udp_pkt,
                &IpAddress::Ipv6(s),
                &IpAddress::Ipv6(d),
                payload.len(),
                |dst_b| dst_b.copy_from_slice(payload),
                &caps,
            );
            buf
        }
        _ => panic!("mismatched IP families"),
    }
}

pub fn parse_verified_udp_reply(family: i32, raw: &[u8]) -> (SocketAddr, SocketAddr, Vec<u8>) {
    match IpVersion::of_packet(raw).expect("valid IP version") {
        IpVersion::Ipv4 => {
            assert_eq!(family, 2);
            let ip = Ipv4Packet::new_checked(raw).expect("valid ipv4");
            assert!(ip.verify_checksum(), "IPv4 header checksum invalid");
            assert_eq!(ip.next_header(), IpProtocol::Udp);
            let udp = UdpPacket::new_checked(ip.payload()).expect("valid udp");
            assert!(udp.verify_checksum(
                &IpAddress::Ipv4(ip.src_addr()),
                &IpAddress::Ipv4(ip.dst_addr())
            ));
            (
                SocketAddr::new(IpAddr::V4(ip.src_addr()), udp.src_port()),
                SocketAddr::new(IpAddr::V4(ip.dst_addr()), udp.dst_port()),
                udp.payload().to_vec(),
            )
        }
        IpVersion::Ipv6 => {
            assert_eq!(family, 30);
            let ip = Ipv6Packet::new_checked(raw).expect("valid ipv6");
            assert_eq!(ip.next_header(), IpProtocol::Udp);
            let udp = UdpPacket::new_checked(ip.payload()).expect("valid udp");
            assert_ne!(udp.checksum(), 0);
            assert!(udp.verify_checksum(
                &IpAddress::Ipv6(ip.src_addr()),
                &IpAddress::Ipv6(ip.dst_addr())
            ));
            (
                SocketAddr::new(IpAddr::V6(ip.src_addr()), udp.src_port()),
                SocketAddr::new(IpAddr::V6(ip.dst_addr()), udp.dst_port()),
                udp.payload().to_vec(),
            )
        }
    }
}

pub fn parse_l3_tcp_reply(family: i32, raw: &[u8]) -> (bool, bool, bool, u32, u32, Vec<u8>) {
    let (src_addr, dst_addr, payload) = match IpVersion::of_packet(raw).unwrap() {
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
    let tcp = TcpPacket::new_checked(&payload).unwrap();
    assert!(tcp.verify_checksum(&src_addr, &dst_addr));
    (
        tcp.syn(),
        tcp.ack(),
        tcp.fin(),
        tcp.seq_number().0 as u32,
        tcp.ack_number().0 as u32,
        tcp.payload().to_vec(),
    )
}
