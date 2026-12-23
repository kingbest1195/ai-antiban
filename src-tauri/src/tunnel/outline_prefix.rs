//! Loopback TCP forwarder for Outline `ss://?prefix=...` connections (`Layer 2`).
//!
//! Mihomo does not natively prepend arbitrary Outline handshake prefix bytes on Shadowsocks
//! streams; this lightweight `127.0.0.1:0` listener accepts each local connection, opens the
//! upstream TCP socket, writes the exact decoded `prefix` bytes first, and relays bidirectionally.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::core::net_safety::is_forbidden_ip;

/// Active loopback forwarder handle for a single Outline `ss://?prefix=...` endpoint.
pub struct OutlinePrefixForwarder {
    local_addr: SocketAddr,
    upstream_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    accept_task: Option<JoinHandle<()>>,
}

/// Formats a `DIRECT,no-resolve` CIDR bypass rule for an Outline upstream IP so TUN
/// `auto-route` does not loop `zastava.exe`'s own forwarder socket back into `mihomo`.
pub fn direct_bypass_rule(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => format!("IP-CIDR,{v4}/32,DIRECT,no-resolve"),
        IpAddr::V6(v6) => format!("IP-CIDR6,{v6}/128,DIRECT,no-resolve"),
    }
}

impl OutlinePrefixForwarder {
    /// Resolves a public IP literal or domain hostname for Outline `ss://?prefix=` upstream
    /// connections via `tokio::net::lookup_host`, rejecting loopback/private/reserved IPs.
    pub async fn resolve_upstream(server: &str, port: u16) -> Result<SocketAddr, String> {
        let host = server.trim().trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = host.parse::<IpAddr>() {
            if is_forbidden_ip(&ip) {
                return Err(format!(
                    "Outline forwarder rejected forbidden upstream IP: {ip}"
                ));
            }
            return Ok(SocketAddr::new(ip, port));
        }
        let addrs = tokio::net::lookup_host((host, port))
            .await
            .map_err(|e| format!("Outline forwarder failed to resolve '{host}:{port}': {e}"))?;
        let mut first_public = None;
        for addr in addrs {
            if is_forbidden_ip(&addr.ip()) {
                return Err(format!(
                    "Outline forwarder rejected resolved forbidden IP for '{host}'"
                ));
            }
            if first_public.is_none() {
                first_public = Some(addr);
            }
        }
        first_public.ok_or_else(|| {
            format!("Outline forwarder DNS lookup returned no addresses for '{host}:{port}'")
        })
    }

    /// Binds `127.0.0.1:0` and forwards each accepted connection to `upstream` after prepending
    /// `prefix` bytes on the outbound TCP stream.
    pub async fn start(upstream: SocketAddr, prefix: Vec<u8>) -> io::Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let local_addr = listener.local_addr()?;
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let prefix = Arc::new(prefix);

        let accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((client, _)) = accepted else {
                            break;
                        };
                        let prefix = Arc::clone(&prefix);
                        let mut conn_shutdown = shutdown_rx.clone();
                        tokio::spawn(async move {
                            tokio::select! {
                                biased;
                                _ = conn_shutdown.changed() => {}
                                _ = relay_with_prefix(client, upstream, &prefix) => {}
                            }
                        });
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            upstream_addr: upstream,
            shutdown_tx,
            accept_task: Some(accept_task),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn local_port(&self) -> u16 {
        self.local_addr.port()
    }

    pub fn upstream_addr(&self) -> SocketAddr {
        self.upstream_addr
    }

    /// Gracefully stops the accept loop and aborts any remaining relay tasks.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.accept_task.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for OutlinePrefixForwarder {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.accept_task.take() {
            handle.abort();
        }
    }
}

async fn relay_with_prefix(
    mut client: TcpStream,
    upstream_addr: SocketAddr,
    prefix: &[u8],
) -> io::Result<()> {
    let mut upstream = TcpStream::connect(upstream_addr).await?;
    if !prefix.is_empty() {
        upstream.write_all(prefix).await?;
        upstream.flush().await?;
    }
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
    Ok(())
}
