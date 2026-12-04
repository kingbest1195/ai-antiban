//! Journaled application, revert, and active-policy checks for browser policy specs.

#[cfg(any(target_os = "macos", test, feature = "test-support"))]
use super::chromium::MACOS_CHROMIUM_DOMAIN_NAMES;
#[cfg(all(test, target_os = "windows"))]
use super::chromium::WINDOWS_CHROMIUM_DOMAIN_NAMES;
#[cfg(test)]
use super::process::inspect_running_browsers;
#[cfg(any(target_os = "macos", test, feature = "test-support"))]
use super::win_cleanup::is_zastava_loopback_pac_url;
use super::{
    KEY_DOH_MODE, KEY_PROXY_MODE, KEY_PROXY_PAC_URL, PROXY_MODE_PAC_SCRIPT, PolicyApplyReport,
    PolicySpec, PolicyStore, PolicyValue,
    chromium::{clean_pac_url, policy_specs_for_os, same_pac_url},
    reconcile::{apply_browser_prefs_with_pac, detect_browser_pac_status_with_running},
    win_cleanup::cleanup_stale_windows_proxy_policies_with_journal,
};
use crate::sysproxy::FileCtx;
#[cfg(any(target_os = "macos", test, feature = "test-support"))]
use crate::sysproxy::journal::Outcome;
use crate::sysproxy::journal::{ApplyOutcome, Journal, JournalError, Resource, Value};
#[cfg(test)]
use crate::sysproxy::journal::{RecoveryReport, ReportItem};
#[cfg(test)]
use crate::sysproxy::os_effects_enabled;
use crate::sysproxy::platform::{Platform, PlatformError};
use crate::sysproxy::{Os, RealProbe, SystemProbe};
#[cfg(test)]
use std::collections::BTreeMap;
#[cfg(any(target_os = "macos", test, feature = "test-support"))]
use std::sync::{Arc, Mutex, Weak};

#[cfg(any(target_os = "macos", test, feature = "test-support"))]
#[derive(Default)]
struct SweepState {
    done: bool,
    last_pac_url: Option<String>,
    saw_active: bool,
}

#[cfg(any(target_os = "macos", test, feature = "test-support"))]
impl SweepState {
    const fn new() -> Self {
        Self {
            done: false,
            last_pac_url: None,
            saw_active: false,
        }
    }

    fn should_sweep(&mut self, norm_pac: Option<&str>, sys_proxy_active: bool) -> bool {
        let norm = norm_pac.map(str::to_string);
        if !self.done {
            self.done = true;
            self.last_pac_url = norm;
            self.saw_active = sys_proxy_active;
            return true;
        }
        if self.last_pac_url != norm {
            self.last_pac_url = norm;
            self.saw_active = sys_proxy_active;
            return true;
        }
        if self.saw_active && !sys_proxy_active {
            self.saw_active = false;
            return true;
        }
        if sys_proxy_active {
            self.saw_active = true;
        }
        false
    }

    fn reset(&mut self) {
        *self = Self::new();
    }
}

#[cfg(any(target_os = "macos", test, feature = "test-support"))]
struct SweepTracker {
    real: Mutex<SweepState>,
    fakes: Mutex<Vec<(Weak<dyn PolicyStore>, SweepState)>>,
}

#[cfg(any(target_os = "macos", test, feature = "test-support"))]
impl SweepTracker {
    const fn new() -> Self {
        Self {
            real: Mutex::new(SweepState::new()),
            fakes: Mutex::new(Vec::new()),
        }
    }

    fn should_sweep(
        &self,
        store: &Arc<dyn PolicyStore>,
        norm_pac: Option<&str>,
        sys_proxy_active: bool,
    ) -> bool {
        if std::mem::size_of_val(&**store) == 0 {
            return self
                .real
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .should_sweep(norm_pac, sys_proxy_active);
        }
        let weak = Arc::downgrade(store);
        let mut fakes = self.fakes.lock().unwrap_or_else(|e| e.into_inner());
        fakes.retain(|(w, _)| w.strong_count() > 0);
        if let Some((_, st)) = fakes.iter_mut().find(|(w, _)| Weak::ptr_eq(w, &weak)) {
            st.should_sweep(norm_pac, sys_proxy_active)
        } else {
            let mut st = SweepState::new();
            let res = st.should_sweep(norm_pac, sys_proxy_active);
            fakes.push((weak, st));
            res
        }
    }

    #[cfg(test)]
    fn reset_for(&self, store: &Arc<dyn PolicyStore>) {
        if std::mem::size_of_val(&**store) == 0 {
            self.real.lock().unwrap_or_else(|e| e.into_inner()).reset();
            return;
        }
        let weak = Arc::downgrade(store);
        let mut fakes = self.fakes.lock().unwrap_or_else(|e| e.into_inner());
        fakes.retain(|(w, _)| w.strong_count() > 0 && !Weak::ptr_eq(w, &weak));
    }

    #[allow(dead_code)]
    fn reset_real(&self) {
        self.real.lock().unwrap_or_else(|e| e.into_inner()).reset();
    }
}

#[cfg(any(target_os = "macos", test, feature = "test-support"))]
static MACOS_POLICY_SWEEP: SweepTracker = SweepTracker::new();

/// Resets the one-shot macOS stale proxy policy sweep guard so the next `apply_browser_policies`
/// lifecycle performs a fresh scan.
#[cfg(any(target_os = "macos", test, feature = "test-support"))]
#[allow(dead_code)]
pub(crate) fn reset_macos_proxy_policy_sweep() {
    MACOS_POLICY_SWEEP.reset_real();
}

/// Applies browser QUIC/DoH policies (`QuicAllowed`, `DnsOverHttpsMode`) across Chromium-family
/// browsers, cleans up any legacy/stale Zastava-owned `ProxyMode`/`ProxyPacUrl` entries (HKCU on
/// Windows, `~/Library/Preferences/<bundle_id>.plist` on macOS), and when `pac_url` is `Some` on
/// macOS/Linux also injects `"proxy"` into non-running Chromium profile `Preferences` files.
pub fn apply_browser_policies_with_pac(
    j: &mut Journal,
    p: &dyn Platform,
    pac_url: Option<&str>,
) -> PolicyApplyReport {
    let ctx = if crate::sysproxy::os_effects_enabled() {
        FileCtx::real_with_fs(j.fs())
    } else {
        None
    };
    apply_browser_policies_with_pac_in(j, p, pac_url, ctx.as_ref(), Os::current(), &RealProbe)
}

/// Applies browser QUIC/DoH policies and (when `ctx` is `Some` and `pac_url` is `Some` on
/// macOS/Linux) injects `"proxy"` into `Preferences` files of non-running Chromium-family browsers.
/// Cleans up any legacy Zastava-owned `ProxyMode`/`ProxyPacUrl` overrides on Windows and macOS.
pub fn apply_browser_policies_with_pac_in(
    j: &mut Journal,
    p: &dyn Platform,
    pac_url: Option<&str>,
    ctx: Option<&FileCtx>,
    os: Os,
    probe: &dyn SystemProbe,
) -> PolicyApplyReport {
    if os == Os::Windows {
        let _ = cleanup_stale_windows_proxy_policies_with_journal(j, p);
    }
    #[cfg(any(target_os = "macos", test, feature = "test-support"))]
    if os == Os::Macos {
        let store = j.policy_store_arc();
        let active = crate::sysproxy::state().sys_proxy_active();
        if MACOS_POLICY_SWEEP.should_sweep(&store, clean_pac_url(pac_url), active) {
            let _ = cleanup_stale_macos_proxy_policies_with_journal(j, p);
        }
    }
    let specs = policy_specs_for_os(os, pac_url);
    let mut report = apply_policy_specs(j, p, &specs);
    if let Some(url) = clean_pac_url(pac_url) {
        let scanned = ctx.and_then(|file_ctx| {
            apply_browser_prefs_with_pac(j, p, url, file_ctx, os, probe, &mut report)
        });
        let store = j.policy_store_arc();
        let status = detect_browser_pac_status_with_running(
            ctx,
            os,
            probe,
            Some(url),
            &*store,
            p,
            false,
            scanned.as_ref().map(|opt| opt.as_ref()),
        );
        report.pac_policy_active = !status.browsers_pac_active.is_empty();
    }
    report
}

/// Restores every journaled [`Resource::BrowserPolicy`] and non-running
/// [`Resource::BrowserPacPref`] entry to its pre-Zastava baseline.
#[cfg(test)]
pub fn revert_browser_policies(j: &mut Journal, p: &dyn Platform) -> RecoveryReport {
    if os_effects_enabled() {
        revert_browser_policies_with(j, p, Os::current(), &RealProbe)
    } else {
        j.restore_where(p, |r| {
            matches!(
                r,
                Resource::BrowserPolicy { .. } | Resource::BrowserPacPref { .. }
            )
        })
    }
}

/// Restores every journaled [`Resource::BrowserPolicy`] and every [`Resource::BrowserPacPref`]
/// whose browser is not currently running; running browsers are skipped with
/// [`Outcome::Skipped`] (`"browser_running"`) so they don't overwrite `Preferences` on exit.
#[cfg(test)]
pub fn revert_browser_policies_with(
    j: &mut Journal,
    p: &dyn Platform,
    os: Os,
    probe: &dyn SystemProbe,
) -> RecoveryReport {
    let has_prefs = j
        .entries()
        .iter()
        .any(|e| matches!(e.resource, Resource::BrowserPacPref { .. }));
    let running_map = if has_prefs {
        inspect_running_browsers(probe, os, None)
    } else {
        Some(BTreeMap::new())
    };
    let skipped_prefs: Vec<String> = j
        .entries()
        .iter()
        .filter_map(|e| match &e.resource {
            Resource::BrowserPacPref { domain, .. } => {
                let is_running = match &running_map {
                    Some(map) => map.get(domain.as_str()).is_some_and(|i| i.running),
                    None => true,
                };
                is_running.then(|| e.resource.id())
            }
            _ => None,
        })
        .collect();

    let mut report = j.restore_where(p, |r| match r {
        Resource::BrowserPolicy { .. } => true,
        Resource::BrowserPacPref { domain, .. } => match &running_map {
            Some(map) => !map.get(domain.as_str()).is_some_and(|i| i.running),
            None => false,
        },
        _ => false,
    });
    for id in skipped_prefs {
        report.items.push(ReportItem {
            resource: id,
            outcome: Outcome::Skipped("browser_running"),
        });
    }
    if os == Os::Windows {
        let _ = cleanup_stale_windows_proxy_policies_with_journal(j, p);
    } else {
        #[cfg(any(target_os = "macos", test, feature = "test-support"))]
        if os == Os::Macos {
            let _ = cleanup_stale_macos_proxy_policies_with_journal(j, p);
            MACOS_POLICY_SWEEP.reset_for(&j.policy_store_arc());
        }
    }
    report
}

/// Removes stale Zastava-owned `ProxyMode` (`"pac_script"`) and `ProxyPacUrl` (loopback
/// `/proxy.pac`) keys from macOS Chromium preference domains without touching corporate policies.
#[cfg(any(target_os = "macos", test, feature = "test-support"))]
pub(super) fn cleanup_stale_macos_proxy_policies(store: &dyn PolicyStore) -> usize {
    let mut cleaned = 0usize;
    for domain in MACOS_CHROMIUM_DOMAIN_NAMES {
        let Ok(Some(PolicyValue::Sz(url))) = store.read(domain, KEY_PROXY_PAC_URL) else {
            continue;
        };
        if !is_zastava_loopback_pac_url(&url) {
            continue;
        }
        let mut domain_cleaned = false;
        if store.delete(domain, KEY_PROXY_PAC_URL).is_ok() {
            domain_cleaned = true;
        }
        if let Ok(Some(PolicyValue::Sz(mode))) = store.read(domain, KEY_PROXY_MODE)
            && mode.trim().eq_ignore_ascii_case(PROXY_MODE_PAC_SCRIPT)
            && store.delete(domain, KEY_PROXY_MODE).is_ok()
        {
            domain_cleaned = true;
        }
        if domain_cleaned {
            cleaned += 1;
        }
    }
    cleaned
}

/// Restores any journaled macOS `ProxyMode`/`ProxyPacUrl` entries first (preserving pre-existing
/// baselines), then sweeps any remaining unjournaled Zastava loopback PAC plist keys.
#[cfg(any(target_os = "macos", test, feature = "test-support"))]
pub(super) fn cleanup_stale_macos_proxy_policies_with_journal(
    j: &mut Journal,
    p: &dyn Platform,
) -> usize {
    let is_macos_proxy_policy = |r: &Resource| {
        matches!(
            r,
            Resource::BrowserPolicy { domain, key }
                if MACOS_CHROMIUM_DOMAIN_NAMES.contains(&domain.as_str())
                    && (key == KEY_PROXY_MODE || key == KEY_PROXY_PAC_URL)
        )
    };
    let mut cleaned = 0usize;
    if j.entries()
        .iter()
        .any(|e| is_macos_proxy_policy(&e.resource))
    {
        let rec = j.restore_where(p, is_macos_proxy_policy);
        cleaned += rec
            .items
            .iter()
            .filter(|i| matches!(i.outcome, Outcome::Restored))
            .count();
    }
    let store = j.policy_store_arc();
    cleaned + cleanup_stale_macos_proxy_policies(&*store)
}

/// Returns `true` when at least one installed/applicable browser domain in `domains` currently has
/// `ProxyMode = "pac_script"` and `ProxyPacUrl` pointing at `pac_url`.
pub fn is_pac_policy_active_in(store: &dyn PolicyStore, domains: &[&str], pac_url: &str) -> bool {
    let Some(expected) = clean_pac_url(Some(pac_url)) else {
        return false;
    };
    for domain in domains {
        if !store.is_domain_applicable(domain) {
            continue;
        }
        let Ok(Some(PolicyValue::Sz(actual_url))) = store.read(domain, KEY_PROXY_PAC_URL) else {
            continue;
        };
        if !same_pac_url(&actual_url, expected) {
            continue;
        }
        let Ok(Some(PolicyValue::Sz(mode))) = store.read(domain, KEY_PROXY_MODE) else {
            continue;
        };
        if mode.trim().eq_ignore_ascii_case(PROXY_MODE_PAC_SCRIPT) {
            return true;
        }
    }
    false
}

/// Checks [`is_pac_policy_active_in`] for the current platform's Chromium-family policy domains.
#[cfg(test)]
pub fn is_pac_policy_active(store: &dyn PolicyStore, pac_url: &str) -> bool {
    #[cfg(target_os = "windows")]
    {
        is_pac_policy_active_in(store, &WINDOWS_CHROMIUM_DOMAIN_NAMES, pac_url)
    }
    #[cfg(target_os = "macos")]
    {
        is_pac_policy_active_in(store, &MACOS_CHROMIUM_DOMAIN_NAMES, pac_url)
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let _ = (store, pac_url);
        false
    }
}

/// Applies explicit `specs` through `j` using `j.policy_store()`, recording baselines first.
pub fn apply_policy_specs(
    j: &mut Journal,
    p: &dyn Platform,
    specs: &[PolicySpec],
) -> PolicyApplyReport {
    let mut report = PolicyApplyReport::default();
    let store = j.policy_store_arc();
    for spec in specs {
        if !store.is_domain_applicable(&spec.domain) {
            report.skipped += 1;
            continue;
        }
        let res = Resource::BrowserPolicy {
            domain: spec.domain.clone(),
            key: spec.key.clone(),
        };
        if spec.key == KEY_DOH_MODE && store.has_machine_policy(&spec.domain, &spec.key) {
            if j.entry(&res).is_some() {
                let _ = j.restore_where(p, |r| r == &res);
            }
            report.skipped += 1;
            continue;
        }
        let val = Value::Policy(Some(spec.value.clone()));
        match j.apply(p, &res, val) {
            Ok(ApplyOutcome::Applied | ApplyOutcome::Rebased) => report.applied += 1,
            Ok(ApplyOutcome::Unchanged) => report.unchanged += 1,
            Err(JournalError::Platform(PlatformError::DryRun | PlatformError::Unsupported(_))) => {
                report.skipped += 1;
            }
            Err(err) => {
                report.failed += 1;
                eprintln!("Застава: не удалось применить политику {}: {err}", res.id());
            }
        }
    }
    report
}

#[cfg(test)]
#[path = "f3_policy_tests.rs"]
mod f3_policy_tests;
