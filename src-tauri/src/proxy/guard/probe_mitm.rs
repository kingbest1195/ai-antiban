//! TLS-MITM resilience state, throttled `guard://tls-mitm-detected` diagnostics, and
//! non-offline regular-probe handling for `NetworkGuard`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::sync::MutexGuard;

use super::types::{Env, Inner, NetworkGuard};

const TLS_MITM_EVENT_THROTTLE: Duration = Duration::from_secs(60);
const MAX_GUARD_TRACKED: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProbeOutcome {
    pub ip: Option<String>,
    pub tls_mitm_hosts: Vec<String>,
    pub network_error: bool,
}

impl ProbeOutcome {
    /// True when the probe got no IP strictly due to `TlsUntrustedIssuer` (including active
    /// per-host TLS-MITM cooldowns) without any network/timeout/HTTP failure.
    pub fn is_tls_mitm_only(&self) -> bool {
        self.ip.is_none() && !self.tls_mitm_hosts.is_empty() && !self.network_error
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct TlsMitmDetectedPayload {
    pub(crate) hosts: Vec<String>,
    pub(crate) message: String,
    pub(crate) recommendation: String,
}

static LAST_PROBE_OUTCOMES: OnceLock<Mutex<HashMap<usize, ProbeOutcome>>> = OnceLock::new();
static LAST_MITM_EMIT: OnceLock<Mutex<HashMap<usize, Instant>>> = OnceLock::new();
#[cfg(any(test, feature = "test-support"))]
static TEST_PROBE_URLS: OnceLock<Mutex<HashMap<usize, (String, String)>>> = OnceLock::new();

fn guard_key(guard: &NetworkGuard) -> usize {
    guard as *const NetworkGuard as usize
}

pub(super) fn record_last_probe_outcome(guard: &NetworkGuard, outcome: ProbeOutcome) {
    let map_lock = LAST_PROBE_OUTCOMES.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = map_lock.lock().unwrap_or_else(|p| p.into_inner());
    if map.len() >= MAX_GUARD_TRACKED {
        map.clear();
    }
    map.insert(guard_key(guard), outcome);
}

pub(super) fn clear_last_probe_outcome(guard: &NetworkGuard) {
    if let Some(map_lock) = LAST_PROBE_OUTCOMES.get() {
        let mut map = map_lock.lock().unwrap_or_else(|p| p.into_inner());
        map.remove(&guard_key(guard));
    }
}

pub(super) fn take_last_probe_outcome(guard: &NetworkGuard) -> Option<ProbeOutcome> {
    let map_lock = LAST_PROBE_OUTCOMES.get()?;
    let mut map = map_lock.lock().unwrap_or_else(|p| p.into_inner());
    map.remove(&guard_key(guard))
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn get_test_probe_urls(guard: &NetworkGuard) -> Option<(String, String)> {
    let map_lock = TEST_PROBE_URLS.get()?;
    let map = map_lock.lock().unwrap_or_else(|p| p.into_inner());
    map.get(&guard_key(guard)).cloned()
}

#[cfg(not(any(test, feature = "test-support")))]
pub(super) fn get_test_probe_urls(_guard: &NetworkGuard) -> Option<(String, String)> {
    None
}

#[cfg(any(test, feature = "test-support"))]
impl NetworkGuard {
    /// Test-only override pointing `probe_ip()` at local TLS/HTTP stubs (`(trace_url, ipify_url)`).
    pub fn set_probe_urls_for_test(&self, trace_url: String, ipify_url: String) {
        let map_lock = TEST_PROBE_URLS.get_or_init(|| Mutex::new(HashMap::new()));
        let mut map = map_lock.lock().unwrap_or_else(|p| p.into_inner());
        if map.len() >= MAX_GUARD_TRACKED {
            map.clear();
        }
        map.insert(guard_key(self), (trace_url, ipify_url));
    }

    pub fn clear_probe_urls_for_test(&self) {
        if let Some(map_lock) = TEST_PROBE_URLS.get() {
            let mut map = map_lock.lock().unwrap_or_else(|p| p.into_inner());
            map.remove(&guard_key(self));
        }
    }

    pub fn reset_tls_mitm_throttle_for_test(&self) {
        if let Some(map_lock) = LAST_MITM_EMIT.get() {
            let mut map = map_lock.lock().unwrap_or_else(|p| p.into_inner());
            map.remove(&guard_key(self));
        }
    }
}

impl Drop for NetworkGuard {
    fn drop(&mut self) {
        let key = guard_key(self);
        if let Some(map_lock) = LAST_PROBE_OUTCOMES.get() {
            map_lock
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&key);
        }
        if let Some(map_lock) = LAST_MITM_EMIT.get() {
            map_lock
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&key);
        }
        #[cfg(any(test, feature = "test-support"))]
        if let Some(map_lock) = TEST_PROBE_URLS.get() {
            map_lock
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&key);
        }
        super::probe_http::clear_guard_probe_mitm_cooldowns(self);
        self.clear_manual_tunnel_handover();
    }
}

fn should_emit_mitm_warning(guard: &NetworkGuard, now: Instant) -> bool {
    let map_lock = LAST_MITM_EMIT.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = map_lock.lock().unwrap_or_else(|p| p.into_inner());
    let key = guard_key(guard);
    if let Some(prev) = map.get(&key)
        && now.saturating_duration_since(*prev) < TLS_MITM_EVENT_THROTTLE
    {
        return false;
    }
    if map.len() >= MAX_GUARD_TRACKED {
        map.retain(|_, ts| now.saturating_duration_since(*ts) < TLS_MITM_EVENT_THROTTLE);
        if map.len() >= MAX_GUARD_TRACKED {
            map.clear();
        }
    }
    map.insert(key, now);
    true
}

impl NetworkGuard {
    pub(super) fn emit_tls_mitm_detected_throttled(&self, env: &Env, hosts: &[String]) {
        if hosts.is_empty() || !should_emit_mitm_warning(self, Instant::now()) {
            return;
        }
        let hosts_csv = hosts.join(", ");
        crate::diagnostics::record(
            "guard",
            &format!(
                "tls_mitm_detected hosts={} action=add_zastava_and_probe_domains_to_av_encrypted_connections_exclusions",
                hosts.join(",")
            ),
        );
        let payload = TlsMitmDetectedPayload {
            hosts: hosts.to_vec(),
            message: format!(
                "Обнаружен перехват HTTPS-соединений ({hosts_csv}): TLS-сертификат выдан недоверенным центром (вероятно, проверка защищённых соединений антивируса / Kaspersky)."
            ),
            recommendation: "Добавьте Zastava и домены проверки (api.ipify.org, 1.1.1.1, ipwho.is, ipinfo.io, freeipapi.com) в исключения «Проверки защищённых соединений» (Encrypted Connections) антивируса.".to_string(),
        };
        env.emit("guard://tls-mitm-detected", &payload);
    }

    pub(super) fn note_probe_outcome_on_success(&self, env: &Env, outcome: Option<&ProbeOutcome>) {
        if let Some(o) = outcome
            && !o.tls_mitm_hosts.is_empty()
        {
            self.emit_tls_mitm_detected_throttled(env, &o.tls_mitm_hosts);
        }
    }

    /// Handles a `probe_ip() == None` tick when the UDP default route is alive (`!route_dropped`)
    /// and every probe failure was strictly `TlsUntrustedIssuer`: skips `handle_regular_probe_offline_locked`,
    /// preserves `session_allowed_providers`, and never aborts active tunnels. Keeps `Gate::Pending`
    /// fail-closed only when no trusted baseline exists or on a prior `default_route_moved`.
    pub(super) async fn handle_regular_probe_tls_mitm_locked(
        self: &Arc<Self>,
        env: &Env,
        inner: &mut MutexGuard<'_, Inner>,
        outcome: Option<ProbeOutcome>,
    ) -> bool {
        let Some(outcome) = outcome.filter(ProbeOutcome::is_tls_mitm_only) else {
            return false;
        };
        inner.consecutive_probe_failures = 0;
        self.emit_tls_mitm_detected_throttled(env, &outcome.tls_mitm_hosts);
        let no_trusted_baseline = inner.baseline.as_ref().is_none_or(|b| !b.trusted);
        if (no_trusted_baseline || inner.default_route_moved) && !self.is_manual_killswitch() {
            let st = env.state.get_data().await;
            if !st.split_tunnel_mode {
                self.freeze_open_gates_pending();
            }
        }
        true
    }
}
