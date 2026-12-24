use std::net::IpAddr;

use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{
    IpAddress, IpProtocol, IpVersion, Ipv4Packet, Ipv4Repr, Ipv6Packet, Ipv6Repr, TcpPacket,
    UdpPacket, UdpRepr,
};

pub const AF_INET_FAMILY: i32 = 2;
pub const AF_INET6_DARWIN_FAMILY: i32 = 30;
pub const AF_INET6_LINUX_FAMILY: i32 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TcpFourTuple {
    pub src_ip: IpAddr,
    pub src_port: u16,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
}

#[derive(Debug)]
pub struct ParsedUdp<'a> {
    pub src_ip: IpAddr,
    pub src_port: u16,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
    pub payload: &'a [u8],
}

/// Validates the caller-supplied address family against the IP version nibble.
/// Accepts Darwin `AF_INET` (2), Darwin `AF_INET6` (30), Linux `AF_INET6` (10),
/// or `0` (auto-detect from `data[0] >> 4`).
pub fn resolve_ip_version(family: i32, data: &[u8]) -> Option<IpVersion> {
    let version = IpVersion::of_packet(data).ok()?;
    match (family, version) {
        (0, v) => Some(v),
        (AF_INET_FAMILY, IpVersion::Ipv4) => Some(IpVersion::Ipv4),
        (AF_INET6_DARWIN_FAMILY | AF_INET6_LINUX_FAMILY, IpVersion::Ipv6) => Some(IpVersion::Ipv6),
        _ => None,
    }
}

pub fn family_for_packet(data: &[u8]) -> Option<i32> {
    match IpVersion::of_packet(data).ok()? {
        IpVersion::Ipv4 => Some(AF_INET_FAMILY),
        IpVersion::Ipv6 => Some(AF_INET6_DARWIN_FAMILY),
    }
}

pub fn to_smol_ip(addr: IpAddr) -> IpAddress {
    match addr {
        IpAddr::V4(v4) => IpAddress::Ipv4(v4),
        IpAddr::V6(v6) => IpAddress::Ipv6(v6),
    }
}

/// Parses an L3 IPv4 or IPv6 UDP packet, validating IPv4 header and UDP checksums.
/// Fragmented IPv4 UDP packets are ignored.
pub fn parse_udp_packet(raw: &[u8]) -> Option<ParsedUdp<'_>> {
    match IpVersion::of_packet(raw).ok()? {
        IpVersion::Ipv4 => {
            let ip = Ipv4Packet::new_checked(raw).ok()?;
            if !ip.verify_checksum() || ip.more_frags() || ip.frag_offset() != 0 {
                return None;
            }
            if ip.next_header() != IpProtocol::Udp {
                return None;
            }
            let src_ip = IpAddr::V4(ip.src_addr());
            let dst_ip = IpAddr::V4(ip.dst_addr());
            if src_ip.is_unspecified() || dst_ip.is_unspecified() || dst_ip.is_multicast() {
                return None;
            }
            let udp = UdpPacket::new_checked(ip.payload()).ok()?;
            if !udp.verify_checksum(&to_smol_ip(src_ip), &to_smol_ip(dst_ip)) {
                return None;
            }
            if udp.src_port() == 0 || udp.dst_port() == 0 {
                return None;
            }
            Some(ParsedUdp {
                src_ip,
                src_port: udp.src_port(),
                dst_ip,
                dst_port: udp.dst_port(),
                payload: udp.payload(),
            })
        }
        IpVersion::Ipv6 => {
            let ip = Ipv6Packet::new_checked(raw).ok()?;
            if ip.next_header() != IpProtocol::Udp {
                return None;
            }
            let src_ip = IpAddr::V6(ip.src_addr());
            let dst_ip = IpAddr::V6(ip.dst_addr());
            if src_ip.is_unspecified() || dst_ip.is_unspecified() || dst_ip.is_multicast() {
                return None;
            }
            let udp = UdpPacket::new_checked(ip.payload()).ok()?;
            if udp.checksum() == 0
                || !udp.verify_checksum(&to_smol_ip(src_ip), &to_smol_ip(dst_ip))
            {
                return None;
            }
            if udp.src_port() == 0 || udp.dst_port() == 0 {
                return None;
            }
            Some(ParsedUdp {
                src_ip,
                src_port: udp.src_port(),
                dst_ip,
                dst_port: udp.dst_port(),
                payload: udp.payload(),
            })
        }
    }
}

/// Builds a valid IPv4 or IPv6 + UDP packet with computed IPv4 header and UDP checksums.
pub fn build_udp_reply(
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let udp_repr = UdpRepr { src_port, dst_port };
    let udp_len = udp_repr.header_len() + payload.len();
    let checksum_caps = ChecksumCapabilities::default();

    match (src_ip, dst_ip) {
        (IpAddr::V4(src_v4), IpAddr::V4(dst_v4)) => {
            let ip_repr = Ipv4Repr {
                src_addr: src_v4,
                dst_addr: dst_v4,
                next_header: IpProtocol::Udp,
                payload_len: udp_len,
                hop_limit: 64,
            };
            let total_len = ip_repr.buffer_len() + udp_len;
            if total_len > u16::MAX as usize {
                return None;
            }
            let mut buf = vec![0u8; total_len];
            let mut ip_pkt = Ipv4Packet::new_unchecked(&mut buf);
            ip_repr.emit(&mut ip_pkt, &checksum_caps);
            let mut udp_pkt = UdpPacket::new_unchecked(ip_pkt.payload_mut());
            udp_repr.emit(
                &mut udp_pkt,
                &IpAddress::Ipv4(src_v4),
                &IpAddress::Ipv4(dst_v4),
                payload.len(),
                |dst| dst.copy_from_slice(payload),
                &checksum_caps,
            );
            Some(buf)
        }
        (IpAddr::V6(src_v6), IpAddr::V6(dst_v6)) => {
            let ip_repr = Ipv6Repr {
                src_addr: src_v6,
                dst_addr: dst_v6,
                next_header: IpProtocol::Udp,
                payload_len: udp_len,
                hop_limit: 64,
            };
            let total_len = ip_repr.buffer_len() + udp_len;
            if total_len > u16::MAX as usize + 40 {
                return None;
            }
            let mut buf = vec![0u8; total_len];
            let mut ip_pkt = Ipv6Packet::new_unchecked(&mut buf);
            ip_repr.emit(&mut ip_pkt);
            let mut udp_pkt = UdpPacket::new_unchecked(ip_pkt.payload_mut());
            udp_repr.emit(
                &mut udp_pkt,
                &IpAddress::Ipv6(src_v6),
                &IpAddress::Ipv6(dst_v6),
                payload.len(),
                |dst| dst.copy_from_slice(payload),
                &checksum_caps,
            );
            Some(buf)
        }
        _ => None,
    }
}

/// Extracts the 4-tuple if `raw` is an initial TCP SYN packet (SYN set, ACK and RST clear).
pub fn parse_tcp_syn(raw: &[u8]) -> Option<TcpFourTuple> {
    let (src_ip, dst_ip, payload) = match IpVersion::of_packet(raw).ok()? {
        IpVersion::Ipv4 => {
            let ip = Ipv4Packet::new_checked(raw).ok()?;
            if ip.next_header() != IpProtocol::Tcp || ip.more_frags() || ip.frag_offset() != 0 {
                return None;
            }
            let s = ip.src_addr();
            let d = ip.dst_addr();
            if s.is_unspecified() || d.is_unspecified() || d.is_multicast() || d.is_broadcast() {
                return None;
            }
            (IpAddr::V4(s), IpAddr::V4(d), ip.payload())
        }
        IpVersion::Ipv6 => {
            let ip = Ipv6Packet::new_checked(raw).ok()?;
            if ip.next_header() != IpProtocol::Tcp {
                return None;
            }
            let s = ip.src_addr();
            let d = ip.dst_addr();
            if s.is_unspecified() || d.is_unspecified() || d.is_multicast() {
                return None;
            }
            (IpAddr::V6(s), IpAddr::V6(d), ip.payload())
        }
    };

    let tcp = TcpPacket::new_checked(payload).ok()?;
    if tcp.syn() && !tcp.ack() && !tcp.rst() && tcp.src_port() != 0 && tcp.dst_port() != 0 {
        Some(TcpFourTuple {
            src_ip,
            src_port: tcp.src_port(),
            dst_ip,
            dst_port: tcp.dst_port(),
        })
    } else {
        None
    }
}
