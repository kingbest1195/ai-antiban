use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::ClientConfig;
use tokio_rustls::rustls::pki_types::ServerName;

use crate::diagnostics::sanitize_diagnostic_text;
use crate::routing::net::resolve_entry_checked;
use crate::routing::{Entry, EntryProto};

use super::chained::{
    ChainedError, connect_entry_tcp_via_chained, is_chained_eligible_for_entry,
    should_try_chained_for_entry,
};
use super::handshakes::{
    http_connect_handshake, socks5_handshake, tcp_connect_addrs, tcp_connect_addrs_with_v4_priority,
};
use super::{UpstreamStream, is_transient_entry_error};

#[derive(Clone, Copy)]
pub(super) enum RoutePhase {
    Dns,
    TcpDirect,
    TcpChained,
    Tls,
    Connect,
}

impl RoutePhase {
    fn as_str(self) -> &'static str {
        match self {
            RoutePhase::Dns => "dns",
            RoutePhase::TcpDirect => "tcp_direct",
            RoutePhase::TcpChained => "tcp_chained",
            RoutePhase::Tls => "tls",
            RoutePhase::Connect => "connect",
        }
    }
}

pub(super) struct PhaseError {
    phase: RoutePhase,
    pub(super) err: io::Error,
}

impl PhaseError {
    fn new(phase: RoutePhase, err: io::Error) -> Self {
        Self { phase, err }
    }
}

async fn handshake_on_stream(
    mut stream: UpstreamStream,
    entry: &Entry,
    target_host: &str,
    target_port: u16,
    tls: &Arc<ClientConfig>,
) -> Result<UpstreamStream, PhaseError> {
    match entry.proto {
        EntryProto::Socks5 => {
            socks5_handshake(&mut stream, entry, target_host, target_port)
                .await
                .map_err(|e| PhaseError::new(RoutePhase::Connect, e))?;
            Ok(stream)
        }
        EntryProto::Http => {
            let leftover = http_connect_handshake(&mut stream, entry, target_host, target_port)
                .await
                .map_err(|e| PhaseError::new(RoutePhase::Connect, e))?;
            Ok(stream.with_prefix(leftover))
        }
        EntryProto::Https => {
            let server_name =
                ServerName::try_from(entry.tls_server_name().to_string()).map_err(|_| {
                    PhaseError::new(
                        RoutePhase::Tls,
                        io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS server name"),
                    )
                })?;
            let mut tls_stream = TlsConnector::from(Arc::clone(tls))
                .connect(server_name, stream)
                .await
                .map_err(|e| {
                    PhaseError::new(
                        RoutePhase::Tls,
                        io::Error::new(e.kind(), format!("TLS handshake failed: {e}")),
                    )
                })?;
            let leftover = http_connect_handshake(&mut tls_stream, entry, target_host, target_port)
                .await
                .map_err(|e| PhaseError::new(RoutePhase::Connect, e))?;
            Ok(UpstreamStream::Tls(Box::new(tls_stream)).with_prefix(leftover))
        }
    }
}

fn record_route_phase(route_id: &str, phase: RoutePhase, entry: &Entry, note: &str) {
    let clean = sanitize_diagnostic_text(note);
    let status_tag = if note.starts_with("status=") {
        "ok"
    } else {
        "err"
    };
    let key = format!(
        "phase:{route_id}:{}:{}:{}",
        phase.as_str(),
        entry.endpoint(),
        status_tag
    );
    super::record_route_diag_throttled(
        &key,
        &format!(
            "route={route_id} phase={} proto={} endpoint={} {clean}",
            phase.as_str(),
            entry.proto.as_str(),
            entry.endpoint()
        ),
    );
}

const HEDGED_DIRECT_HEADSTART: Duration = Duration::from_millis(750);
const FAST_HANDSHAKE_RETRY_BACKOFF: Duration = Duration::from_millis(150);
const FAST_HANDSHAKE_RETRY_MIN_BUDGET: Duration = Duration::from_millis(200);

#[allow(clippy::too_many_arguments)]
async fn connect_chained_attempt(
    cp: &str,
    entry: &Entry,
    target_host: &str,
    target_port: u16,
    budget: Duration,
    tls: &Arc<ClientConfig>,
    gateway_port: u16,
) -> Result<UpstreamStream, PhaseError> {
    match tokio::time::timeout(budget, async {
        let stream = connect_entry_tcp_via_chained(cp, entry, budget, gateway_port)
            .await
            .map_err(|ce| match ce {
                ChainedError::Unreachable(e) => PhaseError::new(RoutePhase::TcpChained, e),
                ChainedError::Refused { status } => PhaseError::new(
                    RoutePhase::TcpChained,
                    io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        format!("chained proxy refused entry tunnel (status {status})"),
                    ),
                ),
            })?;
        handshake_on_stream(stream, entry, target_host, target_port, tls).await
    })
    .await
    {
        Ok(res) => res,
        Err(_) => Err(PhaseError::new(
            RoutePhase::TcpChained,
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "{} chained entry connection timed out",
                    entry.proto.as_str()
                ),
            ),
        )),
    }
}

fn per_ip_budget(rem: Duration, remaining_ips: usize) -> Duration {
    if remaining_ips > 1 {
        (rem / (remaining_ips as u32)).max(Duration::from_millis(250).min(rem))
    } else {
        rem
    }
}

fn record_chained_outcome(
    route_id: &str,
    entry: &Entry,
    res: Result<UpstreamStream, PhaseError>,
) -> io::Result<UpstreamStream> {
    match res {
        Ok(stream) => {
            record_route_phase(
                route_id,
                RoutePhase::TcpChained,
                entry,
                "status=recovered_via_chained",
            );
            Ok(stream)
        }
        Err(pe) => {
            record_route_phase(route_id, pe.phase, entry, &format!("err={}", pe.err));
            Err(pe.err)
        }
    }
}

/// Returns `true` when a single-IP handshake failure is a transient socket drop/abort
/// (including Windows `WSAECONNABORTED` / `os error 10053`) eligible for 1 fast retry.
pub(crate) fn is_fast_retry_handshake_error(kind: io::ErrorKind) -> bool {
    matches!(
        kind,
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
    )
}

/// Connects to `addrs` via Happy Eyeballs and runs the entry handshake, falling back through
/// remaining resolved IPs when a peer fails handshake with a transient error and allowing 1 fast
/// retry on transient `UnexpectedEof`/`ConnectionReset`/`ConnectionAborted`/`BrokenPipe` when only 1 IP resolved.
#[allow(clippy::too_many_arguments)]
pub(super) async fn connect_direct_addrs_and_handshake(
    addrs: Vec<SocketAddr>,
    entry: &Entry,
    target_host: &str,
    target_port: u16,
    budget: Duration,
    tls: &Arc<ClientConfig>,
    prefer_v4_hint: Option<bool>,
) -> Result<UpstreamStream, PhaseError> {
    let mut remaining: Vec<SocketAddr> = Vec::with_capacity(addrs.len());
    for addr in addrs {
        if !remaining.contains(&addr) {
            remaining.push(addr);
        }
    }
    let single_ip = remaining.len() == 1;
    let mut retried_single = false;
    let deadline = tokio::time::Instant::now() + budget;

    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() || remaining.is_empty() {
            return Err(PhaseError::new(
                RoutePhase::TcpDirect,
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("{} direct entry connection timed out", entry.proto.as_str()),
                ),
            ));
        }

        let attempt_budget = per_ip_budget(rem, remaining.len());
        let tcp_res = match prefer_v4_hint {
            Some(hint) => {
                tcp_connect_addrs_with_v4_priority(remaining.clone(), attempt_budget, hint).await
            }
            None => tcp_connect_addrs(remaining.clone(), attempt_budget).await,
        };
        let tcp = tcp_res.map_err(|e| PhaseError::new(RoutePhase::TcpDirect, e))?;

        let connected_peer = tcp.peer_addr().ok();
        let hs_rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        let hs_budget = per_ip_budget(hs_rem, remaining.len());
        let hs_res = tokio::time::timeout(
            hs_budget,
            handshake_on_stream(
                UpstreamStream::Plain(tcp),
                entry,
                target_host,
                target_port,
                tls,
            ),
        )
        .await
        .unwrap_or_else(|_| {
            let phase = if entry.proto == EntryProto::Https {
                RoutePhase::Tls
            } else {
                RoutePhase::Connect
            };
            Err(PhaseError::new(
                phase,
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("{} direct entry handshake timed out", entry.proto.as_str()),
                ),
            ))
        });

        match hs_res {
            Ok(stream) => return Ok(stream),
            Err(pe) => {
                if single_ip {
                    let can_fast_retry =
                        !retried_single && is_fast_retry_handshake_error(pe.err.kind());
                    let rem_after = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if can_fast_retry
                        && rem_after
                            > FAST_HANDSHAKE_RETRY_BACKOFF + FAST_HANDSHAKE_RETRY_MIN_BUDGET
                    {
                        retried_single = true;
                        tokio::time::sleep(FAST_HANDSHAKE_RETRY_BACKOFF).await;
                        continue;
                    }
                    return Err(pe);
                }
                if !is_transient_entry_error(&pe.err) {
                    return Err(pe);
                }
                if let Some(peer) = connected_peer {
                    let prev_len = remaining.len();
                    remaining.retain(|a| *a != peer);
                    if remaining.len() == prev_len {
                        remaining.remove(0);
                    }
                } else {
                    remaining.remove(0);
                }
                if remaining.is_empty() {
                    return Err(pe);
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn connect_entry_with(
    route_id: &str,
    entry: &Entry,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
    tls: &Arc<ClientConfig>,
    allow_local: bool,
    gateway_port: u16,
    chained_proxy: Option<&str>,
) -> io::Result<UpstreamStream> {
    let started = tokio::time::Instant::now();
    let mut resolved_addrs: Option<Vec<SocketAddr>> = None;

    let dns_rem = timeout.saturating_sub(started.elapsed());
    let dns_res = tokio::time::timeout(
        dns_rem,
        resolve_entry_checked(entry, allow_local, gateway_port),
    )
    .await;

    let direct_res: Result<UpstreamStream, PhaseError> = match dns_res {
        Ok(Ok(addrs)) => {
            resolved_addrs = Some(addrs.clone());
            let rem = timeout.saturating_sub(started.elapsed());
            if rem.is_zero() {
                Err(PhaseError::new(
                    RoutePhase::TcpDirect,
                    io::Error::new(io::ErrorKind::TimedOut, "entry connect budget exhausted"),
                ))
            } else if let Some(cp) = chained_proxy
                .filter(|cp| is_chained_eligible_for_entry(entry, Some(&addrs), gateway_port, cp))
            {
                let has_fake_ip = addrs
                    .iter()
                    .any(|a| crate::core::net_safety::is_tun_fake_ip(&a.ip()));
                let mut direct_fut = Box::pin(connect_direct_addrs_and_handshake(
                    addrs,
                    entry,
                    target_host,
                    target_port,
                    rem,
                    tls,
                    Some(has_fake_ip),
                ));

                let headstart = if has_fake_ip {
                    Duration::ZERO
                } else {
                    HEDGED_DIRECT_HEADSTART.min(rem)
                };
                match tokio::time::timeout(headstart, &mut direct_fut).await {
                    Ok(Ok(stream)) => return Ok(stream),
                    Ok(Err(pe)) => Err(pe),
                    Err(_) => {
                        let chain_rem = timeout.saturating_sub(started.elapsed());
                        let mut chained_fut = Box::pin(connect_chained_attempt(
                            cp,
                            entry,
                            target_host,
                            target_port,
                            chain_rem,
                            tls,
                            gateway_port,
                        ));
                        tokio::select! {
                            d = &mut direct_fut => match d {
                                Ok(stream) => return Ok(stream),
                                Err(pe) => {
                                    record_route_phase(route_id, pe.phase, entry, &format!("err={}", pe.err));
                                    return record_chained_outcome(route_id, entry, chained_fut.await);
                                }
                            },
                            c = &mut chained_fut => match c {
                                Ok(stream) => {
                                    record_route_phase(route_id, RoutePhase::TcpChained, entry, "status=recovered_via_chained");
                                    return Ok(stream);
                                }
                                Err(cpe) => {
                                    record_route_phase(route_id, cpe.phase, entry, &format!("err={}", cpe.err));
                                    return direct_fut.await.map_err(|pe| {
                                        record_route_phase(route_id, pe.phase, entry, &format!("err={}", pe.err));
                                        pe.err
                                    });
                                }
                            }
                        }
                    }
                }
            } else {
                connect_direct_addrs_and_handshake(
                    addrs,
                    entry,
                    target_host,
                    target_port,
                    rem,
                    tls,
                    None,
                )
                .await
            }
        }
        Ok(Err(e)) => Err(PhaseError::new(RoutePhase::Dns, e)),
        Err(_) => Err(PhaseError::new(
            RoutePhase::Dns,
            io::Error::new(io::ErrorKind::TimedOut, "entry DNS lookup timed out"),
        )),
    };

    let (direct_phase, direct_err) = match direct_res {
        Ok(stream) => return Ok(stream),
        Err(pe) => {
            record_route_phase(route_id, pe.phase, entry, &format!("err={}", pe.err));
            (pe.phase, pe.err)
        }
    };

    let allow_on_phase = matches!(direct_phase, RoutePhase::TcpDirect | RoutePhase::Tls)
        || (matches!(direct_phase, RoutePhase::Dns | RoutePhase::Connect)
            && direct_err.kind() != io::ErrorKind::PermissionDenied);

    let Some(cp) = chained_proxy.filter(|cp| {
        should_try_chained_for_entry(
            entry,
            resolved_addrs.as_deref(),
            gateway_port,
            cp,
            allow_on_phase,
        )
    }) else {
        return Err(direct_err);
    };

    let rem = timeout.saturating_sub(started.elapsed());
    if rem.is_zero() {
        let err = io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "{} entry connection timed out before chained fallback",
                entry.proto.as_str()
            ),
        );
        record_route_phase(
            route_id,
            RoutePhase::TcpChained,
            entry,
            &format!("err={err}"),
        );
        return Err(err);
    }

    let res =
        connect_chained_attempt(cp, entry, target_host, target_port, rem, tls, gateway_port).await;
    record_chained_outcome(route_id, entry, res)
}
