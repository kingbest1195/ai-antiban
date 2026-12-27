use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::time::Duration;

use socket2::{SockRef, TcpKeepalive};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

const SOCKS5_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const TCP_KEEPALIVE_TIME: Duration = Duration::from_secs(60);
const TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
const SOCKS5_VERSION: u8 = 0x05;
const SOCKS5_AUTH_NONE: u8 = 0x00;
const SOCKS5_CMD_CONNECT: u8 = 0x01;
const SOCKS5_CMD_UDP_ASSOCIATE: u8 = 0x03;
const SOCKS5_ATYP_IPV4: u8 = 0x01;
const SOCKS5_ATYP_DOMAIN: u8 = 0x03;
const SOCKS5_ATYP_IPV6: u8 = 0x04;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Socks5Addr {
    Ip(SocketAddr),
    Domain(String, u16),
}

fn enable_tcp_keepalive(stream: &TcpStream) {
    let keepalive = TcpKeepalive::new()
        .with_time(TCP_KEEPALIVE_TIME)
        .with_interval(TCP_KEEPALIVE_INTERVAL);
    let sock_ref = SockRef::from(stream);
    if sock_ref.set_tcp_keepalive(&keepalive).is_err() {
        let _ = sock_ref.set_keepalive(true);
    }
}

async fn open_socks5_control(mixed_port: u16) -> io::Result<TcpStream> {
    let proxy_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), mixed_port);
    let mut stream = timeout(SOCKS5_CONNECT_TIMEOUT, TcpStream::connect(proxy_addr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 connect timed out"))??;
    let _ = stream.set_nodelay(true);
    enable_tcp_keepalive(&stream);

    // Method selection: VER=5, NMETHODS=1, METHOD=NO_AUTH (0x00)
    timeout(SOCKS5_CONNECT_TIMEOUT, async {
        stream
            .write_all(&[SOCKS5_VERSION, 0x01, SOCKS5_AUTH_NONE])
            .await?;
        let mut resp = [0u8; 2];
        stream.read_exact(&mut resp).await?;
        if resp[0] != SOCKS5_VERSION || resp[1] != SOCKS5_AUTH_NONE {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SOCKS5 rejected no-auth greeting",
            ));
        }
        Ok(())
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 greeting timed out"))??;

    Ok(stream)
}

fn push_socks5_addr(buf: &mut Vec<u8>, addr: SocketAddr) {
    match addr {
        SocketAddr::V4(v4) => {
            buf.push(SOCKS5_ATYP_IPV4);
            buf.extend_from_slice(&v4.ip().octets());
            buf.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            buf.push(SOCKS5_ATYP_IPV6);
            buf.extend_from_slice(&v6.ip().octets());
            buf.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
}

async fn read_socks5_reply(stream: &mut TcpStream) -> io::Result<SocketAddr> {
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != SOCKS5_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid SOCKS5 reply version",
        ));
    }
    if hdr[1] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("SOCKS5 request failed with code {:#04x}", hdr[1]),
        ));
    }

    match hdr[3] {
        SOCKS5_ATYP_IPV4 => {
            let mut body = [0u8; 6];
            stream.read_exact(&mut body).await?;
            let ip = Ipv4Addr::new(body[0], body[1], body[2], body[3]);
            let port = u16::from_be_bytes([body[4], body[5]]);
            Ok(SocketAddr::V4(SocketAddrV4::new(ip, port)))
        }
        SOCKS5_ATYP_IPV6 => {
            let mut body = [0u8; 18];
            stream.read_exact(&mut body).await?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&body[..16]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([body[16], body[17]]);
            Ok(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0)))
        }
        SOCKS5_ATYP_DOMAIN => {
            let mut len_buf = [0u8; 1];
            stream.read_exact(&mut len_buf).await?;
            let domain_len = len_buf[0] as usize;
            let mut rest = vec![0u8; domain_len + 2];
            stream.read_exact(&mut rest).await?;
            let port = u16::from_be_bytes([rest[domain_len], rest[domain_len + 1]]);
            Ok(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported SOCKS5 ATYP {other:#04x}"),
        )),
    }
}

/// Connects to `dst` through a local RFC 1928 SOCKS5 server on `127.0.0.1:<mixed_port>`.
pub async fn socks5_connect(mixed_port: u16, dst: SocketAddr) -> io::Result<TcpStream> {
    let mut stream = open_socks5_control(mixed_port).await?;

    let mut req = Vec::with_capacity(24);
    req.extend_from_slice(&[SOCKS5_VERSION, SOCKS5_CMD_CONNECT, 0x00]);
    push_socks5_addr(&mut req, dst);

    timeout(SOCKS5_CONNECT_TIMEOUT, async {
        stream.write_all(&req).await?;
        let _bnd = read_socks5_reply(&mut stream).await?;
        Ok::<(), io::Error>(())
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 CONNECT reply timed out"))??;

    Ok(stream)
}

/// Opens a SOCKS5 UDP ASSOCIATE session on `127.0.0.1:<mixed_port>`.
/// Returns the control `TcpStream` (which must stay open) and the relay UDP `SocketAddr`.
pub async fn socks5_udp_associate(mixed_port: u16) -> io::Result<(TcpStream, SocketAddr)> {
    let mut stream = open_socks5_control(mixed_port).await?;
    let req = [
        SOCKS5_VERSION,
        SOCKS5_CMD_UDP_ASSOCIATE,
        0x00,
        SOCKS5_ATYP_IPV4,
        0,
        0,
        0,
        0,
        0,
        0,
    ];

    let mut relay = timeout(SOCKS5_CONNECT_TIMEOUT, async {
        stream.write_all(&req).await?;
        read_socks5_reply(&mut stream).await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 UDP ASSOCIATE timed out"))??;

    if relay.ip().is_unspecified() {
        relay.set_ip(IpAddr::V4(Ipv4Addr::LOCALHOST));
    }
    if relay.port() == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SOCKS5 UDP ASSOCIATE returned port 0",
        ));
    }

    Ok((stream, relay))
}

/// Encodes a SOCKS5 UDP request header (RFC 1928 §7: RSV=0, FRAG=0, ATYP, DST.ADDR, DST.PORT, DATA).
pub fn encode_socks5_udp_frame(dst: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(22 + payload.len());
    out.extend_from_slice(&[0x00, 0x00, 0x00]); // RSV(2) + FRAG(1)
    push_socks5_addr(&mut out, dst);
    out.extend_from_slice(payload);
    out
}

/// Decodes a SOCKS5 UDP datagram (RFC 1928 §7). Fragmented packets (`FRAG != 0`) are dropped.
pub fn decode_socks5_udp_frame(datagram: &[u8]) -> Option<(Socks5Addr, &[u8])> {
    if datagram.len() < 4 || datagram[0] != 0 || datagram[1] != 0 || datagram[2] != 0 {
        return None;
    }
    match datagram[3] {
        SOCKS5_ATYP_IPV4 => {
            if datagram.len() < 10 {
                return None;
            }
            let ip = Ipv4Addr::new(datagram[4], datagram[5], datagram[6], datagram[7]);
            let port = u16::from_be_bytes([datagram[8], datagram[9]]);
            Some((
                Socks5Addr::Ip(SocketAddr::V4(SocketAddrV4::new(ip, port))),
                &datagram[10..],
            ))
        }
        SOCKS5_ATYP_DOMAIN => {
            if datagram.len() < 5 {
                return None;
            }
            let domain_len = datagram[4] as usize;
            let addr_end = 5usize.checked_add(domain_len)?;
            let header_end = addr_end.checked_add(2)?;
            if domain_len == 0 || datagram.len() < header_end {
                return None;
            }
            let domain = std::str::from_utf8(&datagram[5..addr_end]).ok()?;
            let port = u16::from_be_bytes([datagram[addr_end], datagram[addr_end + 1]]);
            if let Ok(ip) = domain.parse::<IpAddr>() {
                Some((
                    Socks5Addr::Ip(SocketAddr::new(ip, port)),
                    &datagram[header_end..],
                ))
            } else {
                Some((
                    Socks5Addr::Domain(domain.to_string(), port),
                    &datagram[header_end..],
                ))
            }
        }
        SOCKS5_ATYP_IPV6 => {
            if datagram.len() < 22 {
                return None;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&datagram[4..20]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([datagram[20], datagram[21]]);
            Some((
                Socks5Addr::Ip(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0))),
                &datagram[22..],
            ))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_socks5_udp_frame_supports_ipv4_ipv6_and_domain() {
        // IPv4
        let v4 = [
            0,
            0,
            0,
            SOCKS5_ATYP_IPV4,
            8,
            8,
            4,
            4,
            0x01,
            0xbb,
            b'h',
            b'i',
        ];
        let (addr, payload) = decode_socks5_udp_frame(&v4).unwrap();
        assert_eq!(addr, Socks5Addr::Ip("8.8.4.4:443".parse().unwrap()));
        assert_eq!(payload, b"hi");

        // IPv6
        let mut v6 = vec![0, 0, 0, SOCKS5_ATYP_IPV6];
        v6.extend_from_slice(&Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888).octets());
        v6.extend_from_slice(&53u16.to_be_bytes());
        v6.extend_from_slice(b"dns");
        let (addr, payload) = decode_socks5_udp_frame(&v6).unwrap();
        assert_eq!(
            addr,
            Socks5Addr::Ip("[2001:4860:4860::8888]:53".parse().unwrap())
        );
        assert_eq!(payload, b"dns");

        // Domain hostname
        let domain = b"example.com";
        let mut dom = vec![0, 0, 0, SOCKS5_ATYP_DOMAIN, domain.len() as u8];
        dom.extend_from_slice(domain);
        dom.extend_from_slice(&443u16.to_be_bytes());
        dom.extend_from_slice(b"ok");
        let (addr, payload) = decode_socks5_udp_frame(&dom).unwrap();
        assert_eq!(addr, Socks5Addr::Domain("example.com".to_string(), 443));
        assert_eq!(payload, b"ok");

        // Domain encoding a literal IP
        let ip_dom = b"1.1.1.1";
        let mut dom_ip = vec![0, 0, 0, SOCKS5_ATYP_DOMAIN, ip_dom.len() as u8];
        dom_ip.extend_from_slice(ip_dom);
        dom_ip.extend_from_slice(&53u16.to_be_bytes());
        dom_ip.extend_from_slice(b"p");
        let (addr, payload) = decode_socks5_udp_frame(&dom_ip).unwrap();
        assert_eq!(addr, Socks5Addr::Ip("1.1.1.1:53".parse().unwrap()));
        assert_eq!(payload, b"p");
    }

    #[test]
    fn decode_socks5_udp_frame_rejects_malformed_and_fragmented() {
        // Non-zero FRAG
        assert!(decode_socks5_udp_frame(&[0, 0, 1, SOCKS5_ATYP_IPV4, 1, 2, 3, 4, 0, 53]).is_none());
        // Truncated domain header / length
        assert!(decode_socks5_udp_frame(&[0, 0, 0, SOCKS5_ATYP_DOMAIN]).is_none());
        assert!(decode_socks5_udp_frame(&[0, 0, 0, SOCKS5_ATYP_DOMAIN, 0, 0, 53]).is_none());
        assert!(decode_socks5_udp_frame(&[0, 0, 0, SOCKS5_ATYP_DOMAIN, 10, b'a', b'b']).is_none());
        // Invalid UTF-8 in domain
        assert!(
            decode_socks5_udp_frame(&[0, 0, 0, SOCKS5_ATYP_DOMAIN, 2, 0xff, 0xfe, 0, 53]).is_none()
        );
    }
}
