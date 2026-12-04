//! Singleflight + short TTL coalescing for `audit_connection` (F3).

use crate::auditor;
use std::collections::HashMap;
use std::future::Future;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// Short TTL window (2s) that collapses burst duplicate `audit_connection` IPC calls.
pub(crate) const AUDIT_COALESCE_TTL: Duration = Duration::from_millis(2000);

type AuditOutcome = Result<auditor::RiskReport, String>;

struct FlightEntry {
    epoch: u64,
    rx: watch::Receiver<Option<AuditOutcome>>,
}

struct CoalesceState {
    cached: HashMap<auditor::ProviderId, (Instant, auditor::RiskReport)>,
    in_flight: HashMap<auditor::ProviderId, FlightEntry>,
    epoch: u64,
}

enum Claim {
    Hit(Box<auditor::RiskReport>),
    Follower(watch::Receiver<Option<AuditOutcome>>),
    Leader(u64, watch::Sender<Option<AuditOutcome>>),
}

struct LeaderGuard<'a> {
    coalescer: &'a AuditCoalescer,
    provider: auditor::ProviderId,
    epoch: u64,
    tx: watch::Sender<Option<AuditOutcome>>,
    completed: bool,
}

impl Drop for LeaderGuard<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.coalescer.abort_flight(self.provider, self.epoch);
            let _ = self
                .tx
                .send(Some(Err("audit_connection cancelled".to_string())));
        }
    }
}

/// Coalesces concurrent `audit_connection` calls per provider and caches `Ok` reports for `ttl`.
pub(crate) struct AuditCoalescer {
    ttl: Duration,
    state: Mutex<CoalesceState>,
}

impl AuditCoalescer {
    pub(crate) fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            state: Mutex::new(CoalesceState {
                cached: HashMap::new(),
                in_flight: HashMap::new(),
                epoch: 0,
            }),
        }
    }

    pub(crate) fn invalidate_all(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.cached.clear();
        st.in_flight.clear();
        st.epoch = st.epoch.wrapping_add(1);
    }

    fn abort_flight(&self, provider: auditor::ProviderId, epoch: u64) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st
            .in_flight
            .get(&provider)
            .is_some_and(|e| e.epoch == epoch)
        {
            st.in_flight.remove(&provider);
        }
    }

    pub(crate) async fn run<F, Fut>(
        &self,
        provider: auditor::ProviderId,
        force_refresh: bool,
        fetch: F,
    ) -> AuditOutcome
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = AuditOutcome>,
    {
        let claim = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            if force_refresh {
                st.cached.remove(&provider);
                st.epoch = st.epoch.wrapping_add(1);
                let my_epoch = st.epoch;
                let (tx, rx) = watch::channel(None);
                st.in_flight.insert(
                    provider,
                    FlightEntry {
                        epoch: my_epoch,
                        rx,
                    },
                );
                Claim::Leader(my_epoch, tx)
            } else if let Some((fetched_at, report)) = st.cached.get(&provider) {
                if now.saturating_duration_since(*fetched_at) < self.ttl {
                    Claim::Hit(Box::new(report.clone()))
                } else {
                    st.cached.remove(&provider);
                    Self::claim_or_join(&mut st, provider)
                }
            } else {
                Self::claim_or_join(&mut st, provider)
            }
        };

        let (my_epoch, tx) = match claim {
            Claim::Hit(report) => return Ok(*report),
            Claim::Follower(mut rx) => loop {
                if let Some(res) = rx.borrow().clone() {
                    return res;
                }
                if rx.changed().await.is_err() {
                    return Err("audit_connection flight closed".to_string());
                }
            },
            Claim::Leader(ep, tx) => (ep, tx),
        };

        let mut guard = LeaderGuard {
            coalescer: self,
            provider,
            epoch: my_epoch,
            tx: tx.clone(),
            completed: false,
        };
        let res = fetch().await;

        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st
                .in_flight
                .get(&provider)
                .is_some_and(|e| e.epoch == my_epoch)
            {
                st.in_flight.remove(&provider);
            }
            if st.epoch == my_epoch
                && let Ok(ref report) = res
            {
                st.cached.insert(provider, (Instant::now(), report.clone()));
            }
        }
        guard.completed = true;
        let _ = tx.send(Some(res.clone()));
        res
    }

    fn claim_or_join(st: &mut CoalesceState, provider: auditor::ProviderId) -> Claim {
        if let Some(entry) = st.in_flight.get(&provider) {
            return Claim::Follower(entry.rx.clone());
        }
        st.epoch = st.epoch.wrapping_add(1);
        let my_epoch = st.epoch;
        let (tx, rx) = watch::channel(None);
        st.in_flight.insert(
            provider,
            FlightEntry {
                epoch: my_epoch,
                rx,
            },
        );
        Claim::Leader(my_epoch, tx)
    }
}

static GLOBAL_COALESCER: OnceLock<AuditCoalescer> = OnceLock::new();

pub(crate) fn global_audit_coalescer() -> &'static AuditCoalescer {
    GLOBAL_COALESCER.get_or_init(|| AuditCoalescer::new(AUDIT_COALESCE_TTL))
}

#[cfg(test)]
#[path = "coalesce_tests.rs"]
mod tests;
