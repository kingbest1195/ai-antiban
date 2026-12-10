//! Scoped loopback HTTP proxy relay forwarding `tauri-plugin-updater` traffic through an active `Route`.
//!
//! `tauri-plugin-updater` bundles `reqwest 0.13` without `socks`, so passing `socks5h://` directly
//! to `UpdaterBuilder::proxy` is unsupported. This short-lived authenticated loopback relay accepts
//! `HTTP CONNECT` (and plain `http://` proxy requests in tests) and tunnels via
//! [`crate::proxy::upstream::connect_via_route`], supporting `socks5`, `http`, `https`, multi-entry
//! failover, and `chained_proxy` uniformly.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::routing::Route;

const MAX_HEADER_BYTES: usize = 16 * 1024;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) struct RouteUpdaterRelay {
    proxy_url: url::Url,
    shutdown_tx: watch::Sender<bool>,
}

impl RouteUpdaterRelay {
    pub(super) async fn start(
        route: Route,
        gateway_port: u16,
        connect_timeout: Duration,
    ) -> Result<Self, String> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("Failed to bind updater relay: {e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("Failed to read updater relay addr: {e}"))?;
        let token = uuid::Uuid::new_v4().simple().to_string();
        let expected_auth = format!("Basic {}", BASE64_STD.encode(format!("zastava:{token}")));
        let proxy_url =
            url::Url::parse(&format!("http://zastava:{token}@127.0.0.1:{}", addr.port()))
                .map_err(|e| format!("Failed to build updater relay URL: {e}"))?;

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        tokio::spawn(async move {
            loop {
                if *shutdown_rx.borrow_and_update() {
                    break;
                }
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else {
                            break;
                        };
                        let r = route.clone();
                        let auth = expected_auth.clone();
                        let client_shutdown_rx = shutdown_rx.clone();
                        tokio::spawn(async move {
                            let _ = handle_client(
                                stream,
                                r,
                                gateway_port,
                                connect_timeout,
                                &auth,
                                client_shutdown_rx,
                            )
                            .await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            proxy_url,
            shutdown_tx,
        })
    }

    pub(super) fn proxy_url(&self) -> &url::Url {
        &self.proxy_url
    }
}

impl Drop for RouteUpdaterRelay {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow_and_update() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow_and_update() {
            return;
        }
    }
}

async fn handle_client(
    mut inbound: TcpStream,
    route: Route,
    gateway_port: u16,
    connect_timeout: Duration,
    expected_auth: &str,
    mut shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<()> {
    tokio::select! {
        biased;
        _ = wait_for_shutdown(&mut shutdown_rx) => Ok(()),
        res = handle_client_inner(&mut inbound, route, gateway_port, connect_timeout, expected_auth) => res,
    }
}

async fn handle_client_inner(
    inbound: &mut TcpStream,
    route: Route,
    gateway_port: u16,
    connect_timeout: Duration,
    expected_auth: &str,
) -> std::io::Result<()> {
    let Some((head, leftover)) = read_http_head(inbound).await? else {
        return Ok(());
    };
    let head_str = String::from_utf8_lossy(&head);
    let mut lines = head_str.split("\r\n");
    let Some(req_line) = lines.next() else {
        return send_simple_response(inbound, "400 Bad Request").await;
    };
    let mut parts = req_line.split_whitespace();
    let (Some(method), Some(target), Some(version)) = (parts.next(), parts.next(), parts.next())
    else {
        return send_simple_response(inbound, "400 Bad Request").await;
    };

    let mut authorized = false;
    let mut forward_headers = String::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((name, val)) = line.split_once(':') {
            let trimmed_name = name.trim();
            if trimmed_name.eq_ignore_ascii_case("proxy-authorization") {
                if val.trim() == expected_auth {
                    authorized = true;
                }
                continue;
            }
            if trimmed_name.eq_ignore_ascii_case("proxy-connection") {
                continue;
            }
        }
        forward_headers.push_str(line);
        forward_headers.push_str("\r\n");
    }

    if !authorized {
        inbound
            .write_all(
                b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"zastava-updater\"\r\nConnection: close\r\n\r\n",
            )
            .await?;
        return Ok(());
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let Some((host, port)) = parse_connect_authority(target) else {
            return send_simple_response(inbound, "400 Bad Request").await;
        };
        let Ok(mut outbound) = crate::proxy::upstream::connect_via_route(
            &route,
            &host,
            port,
            connect_timeout,
            gateway_port,
        )
        .await
        else {
            return send_simple_response(inbound, "502 Bad Gateway").await;
        };
        inbound
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        if !leftover.is_empty() {
            outbound.write_all(&leftover).await?;
        }
        let _ = tokio::io::copy_bidirectional(inbound, &mut outbound).await;
        return Ok(());
    }

    let Ok(url) = url::Url::parse(target) else {
        return send_simple_response(inbound, "400 Bad Request").await;
    };
    if url.scheme() != "http" {
        return send_simple_response(inbound, "400 Bad Request").await;
    }
    let Some(host) = url
        .host_str()
        .map(|h| h.trim_matches(['[', ']']).to_string())
    else {
        return send_simple_response(inbound, "400 Bad Request").await;
    };
    let port = url.port_or_known_default().unwrap_or(80);
    let mut origin_form = url.path().to_string();
    if let Some(q) = url.query() {
        origin_form.push('?');
        origin_form.push_str(q);
    }

    let Ok(mut outbound) = crate::proxy::upstream::connect_via_route(
        &route,
        &host,
        port,
        connect_timeout,
        gateway_port,
    )
    .await
    else {
        return send_simple_response(inbound, "502 Bad Gateway").await;
    };

    let rewritten = format!("{method} {origin_form} {version}\r\n{forward_headers}\r\n");
    outbound.write_all(rewritten.as_bytes()).await?;
    if !leftover.is_empty() {
        outbound.write_all(&leftover).await?;
    }
    let _ = tokio::io::copy_bidirectional(inbound, &mut outbound).await;
    Ok(())
}

async fn read_http_head(stream: &mut TcpStream) -> std::io::Result<Option<(Vec<u8>, Vec<u8>)>> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    tokio::time::timeout(HEADER_READ_TIMEOUT, async {
        loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let end = pos + 4;
                let leftover = buf[end..].to_vec();
                buf.truncate(end);
                return Ok(Some((buf, leftover)));
            }
            if buf.len() >= MAX_HEADER_BYTES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "relay HTTP header too large",
                ));
            }
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Ok(None);
            }
            buf.extend_from_slice(&chunk[..n]);
        }
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "relay header read timeout"))?
}

async fn send_simple_response(stream: &mut TcpStream, status: &str) -> std::io::Result<()> {
    let resp = format!("HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
    stream.write_all(resp.as_bytes()).await
}

fn parse_connect_authority(target: &str) -> Option<(String, u16)> {
    let t = target.trim();
    if let Some(rest) = t.strip_prefix('[') {
        let (host, tail) = rest.split_once("]:")?;
        let port = tail.parse::<u16>().ok().filter(|&p| p > 0)?;
        if host.is_empty() {
            return None;
        }
        return Some((host.to_string(), port));
    }
    let (host, port_str) = t.rsplit_once(':')?;
    let port = port_str.parse::<u16>().ok().filter(|&p| p > 0)?;
    if host.is_empty() {
        return None;
    }
    Some((host.to_string(), port))
}
