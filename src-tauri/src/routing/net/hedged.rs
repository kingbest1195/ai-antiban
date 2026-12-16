use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use super::cache::{EntryCacheKey, EntryDnsCache};
use super::{
    AddrsOutcome, EMERGENCY_REFRESH_COOLDOWN, EntryDnsBackend, SYSTEM_DNS_ATTEMPT_TIMEOUT,
    SYSTEM_DNS_RETRY_DELAY, SYSTEM_DNS_RETRY_TIMEOUT, classify_entry_addrs,
    spawn_background_dns_refresh,
};
use crate::routing::Entry;

pub(super) const HEDGED_DNS_DELAY: Duration = Duration::from_millis(800);

pub(super) enum PhaseOutcome {
    Clean(Vec<SocketAddr>),
    FakeIpFast(Vec<SocketAddr>),
    FakeIpCandidate(Vec<SocketAddr>),
    PolicyRejected(io::Error),
    Failed(io::Error),
}

pub(super) struct MergedLookup {
    pub(super) clean_or_fast: Option<Vec<SocketAddr>>,
    pub(super) fake_ip_candidate: Option<Vec<SocketAddr>>,
    pub(super) saw_policy_rejection: bool,
    pub(super) last_err: Option<io::Error>,
}

#[allow(clippy::too_many_arguments)]
async fn run_system_phase(
    entry: &Entry,
    allow_local: bool,
    gateway_port: u16,
    backend: &dyn EntryDnsBackend,
    cache: &EntryDnsCache,
    key: &EntryCacheKey,
    allow_bg_refresh: bool,
    fast_fake_ip_with_chained: bool,
) -> PhaseOutcome {
    let mut last_err: Option<io::Error> = None;
    for (attempt, attempt_timeout) in [SYSTEM_DNS_ATTEMPT_TIMEOUT, SYSTEM_DNS_RETRY_TIMEOUT]
        .into_iter()
        .enumerate()
    {
        if attempt > 0 {
            if last_err
                .as_ref()
                .is_some_and(|e| e.kind() == io::ErrorKind::TimedOut)
            {
                break;
            }
            tokio::time::sleep(SYSTEM_DNS_RETRY_DELAY).await;
        }
        match backend
            .system_lookup(&entry.host, entry.port, attempt_timeout)
            .await
        {
            Ok(addrs) if !addrs.is_empty() => {
                match classify_entry_addrs(&entry.host, addrs, allow_local, gateway_port, "system")
                {
                    Ok(AddrsOutcome::Clean(clean)) => {
                        cache.insert(key.clone(), clean.clone());
                        return PhaseOutcome::Clean(clean);
                    }
                    Ok(AddrsOutcome::FakeIp(fake)) => {
                        if fast_fake_ip_with_chained {
                            cache.insert(key.clone(), fake.clone());
                            if allow_bg_refresh
                                && cache
                                    .mark_stale_and_claim_refresh(key, EMERGENCY_REFRESH_COOLDOWN)
                            {
                                spawn_background_dns_refresh(
                                    entry.clone(),
                                    allow_local,
                                    gateway_port,
                                );
                            }
                            return PhaseOutcome::FakeIpFast(fake);
                        }
                        return PhaseOutcome::FakeIpCandidate(fake);
                    }
                    Err(e) => return PhaseOutcome::PolicyRejected(e),
                }
            }
            Ok(_) => {
                last_err = Some(io::Error::new(
                    io::ErrorKind::NotFound,
                    "entry host did not resolve to any address",
                ));
            }
            Err(e) => {
                last_err = Some(e);
            }
        }
    }
    PhaseOutcome::Failed(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "entry host did not resolve to any address",
        )
    }))
}

async fn run_fallback_phase(
    entry: &Entry,
    allow_local: bool,
    gateway_port: u16,
    backend: &dyn EntryDnsBackend,
    cache: &EntryDnsCache,
    key: &EntryCacheKey,
    hedged: bool,
) -> PhaseOutcome {
    match backend.fallback_lookup(&entry.host, entry.port).await {
        Ok(addrs) if !addrs.is_empty() => {
            match classify_entry_addrs(&entry.host, addrs, allow_local, gateway_port, "fallback") {
                Ok(AddrsOutcome::Clean(clean)) => {
                    cache.insert(key.clone(), clean.clone());
                    let msg = if hedged {
                        format!(
                            "entry {} resolved via hedged public DNS fallback after {}ms",
                            entry.host,
                            HEDGED_DNS_DELAY.as_millis()
                        )
                    } else {
                        format!(
                            "entry {} resolved via public DNS fallback after system lookup",
                            entry.host
                        )
                    };
                    crate::diagnostics::record("routing:dns", &msg);
                    PhaseOutcome::Clean(clean)
                }
                Ok(AddrsOutcome::FakeIp(fake)) => PhaseOutcome::FakeIpCandidate(fake),
                Err(e) => PhaseOutcome::PolicyRejected(e),
            }
        }
        Ok(_) => PhaseOutcome::Failed(io::Error::new(
            io::ErrorKind::NotFound,
            "entry host did not resolve to any address",
        )),
        Err(e) => PhaseOutcome::Failed(e),
    }
}

fn merge_outcomes(system: PhaseOutcome, fallback: PhaseOutcome) -> MergedLookup {
    let mut merged = MergedLookup {
        clean_or_fast: None,
        fake_ip_candidate: None,
        saw_policy_rejection: false,
        last_err: None,
    };
    for outcome in [system, fallback] {
        match outcome {
            PhaseOutcome::Clean(clean) | PhaseOutcome::FakeIpFast(clean) => {
                if merged.clean_or_fast.is_none() {
                    merged.clean_or_fast = Some(clean);
                }
            }
            PhaseOutcome::FakeIpCandidate(fake) => {
                if merged.fake_ip_candidate.is_none() {
                    merged.fake_ip_candidate = Some(fake);
                }
            }
            PhaseOutcome::PolicyRejected(e) => {
                merged.saw_policy_rejection = true;
                merged.last_err = Some(e);
            }
            PhaseOutcome::Failed(e) => {
                if merged.last_err.is_none() {
                    merged.last_err = Some(e);
                }
            }
        }
    }
    merged
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn resolve_hedged_with(
    entry: &Entry,
    allow_local: bool,
    gateway_port: u16,
    backend: &dyn EntryDnsBackend,
    cache: &EntryDnsCache,
    key: &EntryCacheKey,
    allow_bg_refresh: bool,
    fast_fake_ip_with_chained: bool,
) -> MergedLookup {
    let mut system_fut = Box::pin(run_system_phase(
        entry,
        allow_local,
        gateway_port,
        backend,
        cache,
        key,
        allow_bg_refresh,
        fast_fake_ip_with_chained,
    ));
    let hedge_timer = tokio::time::sleep(HEDGED_DNS_DELAY);
    tokio::pin!(hedge_timer);

    let early_system = tokio::select! {
        biased;
        res = &mut system_fut => Some(res),
        _ = &mut hedge_timer => None,
    };

    if let Some(sys_res) = early_system {
        match sys_res {
            PhaseOutcome::Clean(addrs) | PhaseOutcome::FakeIpFast(addrs) => {
                return MergedLookup {
                    clean_or_fast: Some(addrs),
                    fake_ip_candidate: None,
                    saw_policy_rejection: false,
                    last_err: None,
                };
            }
            other_sys => {
                let fb_res = run_fallback_phase(
                    entry,
                    allow_local,
                    gateway_port,
                    backend,
                    cache,
                    key,
                    false,
                )
                .await;
                return merge_outcomes(other_sys, fb_res);
            }
        }
    }

    // System DNS did not finish within 800ms: race public DNS/DoH fallback in parallel.
    let mut fallback_fut = Box::pin(run_fallback_phase(
        entry,
        allow_local,
        gateway_port,
        backend,
        cache,
        key,
        true,
    ));

    enum FirstDone {
        System(PhaseOutcome),
        Fallback(PhaseOutcome),
    }

    let first = tokio::select! {
        res = &mut system_fut => FirstDone::System(res),
        res = &mut fallback_fut => FirstDone::Fallback(res),
    };

    match first {
        FirstDone::System(sys_res) => match sys_res {
            PhaseOutcome::Clean(addrs) | PhaseOutcome::FakeIpFast(addrs) => MergedLookup {
                clean_or_fast: Some(addrs),
                fake_ip_candidate: None,
                saw_policy_rejection: false,
                last_err: None,
            },
            other_sys => merge_outcomes(other_sys, fallback_fut.await),
        },
        FirstDone::Fallback(fb_res) => match fb_res {
            PhaseOutcome::Clean(addrs) | PhaseOutcome::FakeIpFast(addrs) => MergedLookup {
                clean_or_fast: Some(addrs),
                fake_ip_candidate: None,
                saw_policy_rejection: false,
                last_err: None,
            },
            other_fb => merge_outcomes(system_fut.await, other_fb),
        },
    }
}
