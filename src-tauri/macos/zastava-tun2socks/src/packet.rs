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

/// Normalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to plain `IpAddr::V4`.
pub fn normalize_ip(addr: IpAddr) -> IpAddr {
    match addr {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 @ IpAddr::V4(_) => v4,
    }
}

/// Maximum unfragmented UDP payload size for the given L3 MTU and destination IP family.
/// Subtracts 28 bytes (20 IPv4 + 8 UDP) for IPv4, or 48 bytes (40 IPv6 + 8 UDP) for IPv6.
pub fn max_udp_payload_for_mtu(mtu: usize, dst_ip: IpAddr) -> usize {
    let overhead = match normalize_ip(dst_ip) {
        IpAddr::V4(_) => 28,
        IpAddr::V6(_) => 48,
    };
    mtu.saturating_sub(overhead)
}

/// Finds the end byte offset of the DNS question section (immediately after `qdcount` questions).
/// Returns `None` if the packet is truncated or contains an invalid label length.
fn dns_question_end(msg: &[u8], qdcount: usize) -> Option<usize> {
    let mut offset = 12usize;
    for _ in 0..qdcount {
        // Parse QNAME.
        loop {
            let &len_byte = msg.get(offset)?;
            if len_byte == 0 {
                offset += 1;
                break;
            }
            match len_byte & 0xC0 {
                0xC0 => {
                    // Compression pointer occupies 2 bytes and terminates QNAME.
                    offset = offset.checked_add(2)?;
                    if offset > msg.len() {
                        return None;
                    }
                    break;
                }
                0x00 => {
                    offset = offset.checked_add(1 + len_byte as usize)?;
                    if offset > msg.len() {
                        return None;
                    }
                }
                _ => return None,
            }
        }
        // Skip QTYPE (2 bytes) and QCLASS (2 bytes).
        offset = offset.checked_add(4)?;
        if offset > msg.len() {
            return None;
        }
    }
    Some(offset)
}

/// Builds a clean truncated DNS response (`TC=1`) fitting within `max_payload` bytes.
/// Preserves the 12-byte header and question section (when valid and within `max_payload`),
/// sets the `TC` bit (`0x02` in byte 2), and zeroes `ANCOUNT`, `NSCOUNT`, and `ARCOUNT`.
/// Returns `None` for malformed packets shorter than a DNS header or `max_payload < 12`.
pub fn truncate_dns_response(response: &[u8], max_payload: usize) -> Option<Vec<u8>> {
    if response.len() < 12 || max_payload < 12 {
        return None;
    }
    if response.len() <= max_payload {
        return Some(response.to_vec());
    }

    let qdcount = u16::from_be_bytes([response[4], response[5]]) as usize;
    let keep_end = match dns_question_end(response, qdcount) {
        Some(end) if end <= max_payload => end,
        _ => 12,
    };

    let mut out = response[..keep_end].to_vec();
    out[2] |= 0x02; // Set TC (truncated) bit.
    if keep_end == 12 {
        out[4] = 0;
        out[5] = 0;
    }
    out[6..12].fill(0); // ANCOUNT = NSCOUNT = ARCOUNT = 0.
    Some(out)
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
            if udp.checksum() == 0 || !udp.verify_checksum(&to_smol_ip(src_ip), &to_smol_ip(dst_ip))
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn make_dns_response_with_question(qname: &[u8], extra_payload_len: usize) -> Vec<u8> {
        let mut msg = vec![
            0x12, 0x34, // ID
            0x81, 0x80, // QR=1, RD=1, RA=1, TC=0
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x04, // ANCOUNT=4
            0x00, 0x02, // NSCOUNT=2
            0x00, 0x01, // ARCOUNT=1
        ];
        msg.extend_from_slice(qname);
        msg.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN
        msg.extend(std::iter::repeat(0xAA).take(extra_payload_len));
        msg
    }

    #[test]
    fn normalize_ip_maps_v4_mapped_v6() {
        let mapped: IpAddr = "::ffff:198.18.5.10".parse().unwrap();
        assert_eq!(
            normalize_ip(mapped),
            IpAddr::V4(Ipv4Addr::new(198, 18, 5, 10))
        );

        let plain_v6: IpAddr = "2606:4700::1111".parse().unwrap();
        assert_eq!(
            normalize_ip(plain_v6),
            IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 0x1111))
        );

        let plain_v4 = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
        assert_eq!(normalize_ip(plain_v4), plain_v4);
    }

    #[test]
    fn max_udp_payload_accounts_for_ip_and_udp_headers() {
        let v4 = IpAddr::V4(Ipv4Addr::new(198, 19, 0, 1));
        let v6 = IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1));
        assert_eq!(max_udp_payload_for_mtu(1400, v4), 1372);
        assert_eq!(max_udp_payload_for_mtu(1400, v6), 1352);
        assert_eq!(max_udp_payload_for_mtu(10, v4), 0);
    }

    #[test]
    fn truncate_dns_response_sets_tc_and_preserves_question() {
        let qname = b"\x07example\x03com\x00";
        let resp = make_dns_response_with_question(qname, 1400);
        assert!(resp.len() > 1372);

        let truncated = truncate_dns_response(&resp, 1372).expect("valid truncation");
        assert!(truncated.len() <= 1372);
        assert_eq!(truncated.len(), 12 + qname.len() + 4);
        assert_eq!(&truncated[0..2], &[0x12, 0x34]); // ID preserved
        assert_ne!(truncated[2] & 0x02, 0); // TC bit set
        assert_eq!(truncated[2] & 0x81, 0x81); // QR & RD preserved
        assert_eq!(u16::from_be_bytes([truncated[4], truncated[5]]), 1); // QDCOUNT preserved
        assert_eq!(&truncated[6..12], &[0; 6]); // ANCOUNT/NSCOUNT/ARCOUNT zeroed
        assert_eq!(&truncated[12..], &resp[12..12 + qname.len() + 4]);
    }

    #[test]
    fn truncate_dns_response_passthrough_when_within_limit() {
        let qname = b"\x07example\x03com\x00";
        let resp = make_dns_response_with_question(qname, 100);
        let out = truncate_dns_response(&resp, 1372).unwrap();
        assert_eq!(out, resp);
        assert_eq!(out[2] & 0x02, 0);
    }

    #[test]
    fn truncate_dns_response_handles_malformed_and_short_packets_safely() {
        assert_eq!(truncate_dns_response(&[], 1372), None);
        assert_eq!(truncate_dns_response(&[0u8; 11], 1372), None);
        assert_eq!(truncate_dns_response(&[0u8; 100], 11), None);

        // Corrupted label length longer than packet falls back cleanly to 12-byte TC=1 header.
        let mut malformed = vec![
            0xab, 0xcd, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        malformed.push(60); // claims 60-byte label
        malformed.extend(std::iter::repeat(b'a').take(1400));
        // Overwrite with invalid label flags so dns_question_end returns None.
        malformed[12] = 0x80;
        let out = truncate_dns_response(&malformed, 1372).unwrap();
        assert_eq!(out.len(), 12);
        assert_ne!(out[2] & 0x02, 0);
        assert_eq!(&out[4..12], &[0; 8]);

        // Valid compression pointer in question section.
        let mut compressed = vec![
            0x01, 0x02, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x03, b'w',
            b'w', b'w', 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01,
        ];
        compressed.extend(std::iter::repeat(0).take(1400));
        let out = truncate_dns_response(&compressed, 1372).unwrap();
        assert_eq!(out.len(), 22);
        assert_ne!(out[2] & 0x02, 0);
        assert_eq!(u16::from_be_bytes([out[4], out[5]]), 1);
        assert_eq!(&out[6..12], &[0; 6]);
    }
}
