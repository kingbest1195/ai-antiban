use super::*;
use crate::sysproxy::browser_policies::chromium::MACOS_CHROMIUM_DOMAIN_NAMES;
use crate::sysproxy::browser_policies::fakes::FakePolicyStore;
use crate::sysproxy::browser_policies::prefs::read_browser_proxy_pref;
use crate::sysproxy::browser_policies::reconcile::reconcile_browser_pac_prefs_in;
use crate::sysproxy::fs::FakeFs;
use crate::sysproxy::journal::Journal;
use crate::sysproxy::platform::{FakePlatform, PResult};
use crate::sysproxy::{FileCtx, Os, SystemProbe};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

struct CountingPolicyStore {
    inner: Arc<FakePolicyStore>,
    proxy_policy_reads: AtomicUsize,
}

impl CountingPolicyStore {
    fn new(inner: Arc<FakePolicyStore>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            proxy_policy_reads: AtomicUsize::new(0),
        })
    }

    fn take_proxy_policy_reads(&self) -> usize {
        self.proxy_policy_reads.swap(0, Ordering::SeqCst)
    }
}

impl PolicyStore for CountingPolicyStore {
    fn is_domain_applicable(&self, domain: &str) -> bool {
        self.inner.is_domain_applicable(domain)
    }

    fn has_machine_policy(&self, domain: &str, key: &str) -> bool {
        self.inner.has_machine_policy(domain, key)
    }

    fn read(&self, domain: &str, key: &str) -> PResult<Option<PolicyValue>> {
        if key == KEY_PROXY_PAC_URL || key == KEY_PROXY_MODE {
            self.proxy_policy_reads.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.read(domain, key)
    }

    fn write(&self, domain: &str, key: &str, value: &PolicyValue) -> PResult<()> {
        self.inner.write(domain, key, value)
    }

    fn delete(&self, domain: &str, key: &str) -> PResult<()> {
        self.inner.delete(domain, key)
    }
}

struct CountingProbe {
    ps_calls: AtomicUsize,
    output: Option<String>,
}

impl CountingProbe {
    fn new(output: Option<&str>) -> Self {
        Self {
            ps_calls: AtomicUsize::new(0),
            output: output.map(str::to_string),
        }
    }

    fn take_ps_calls(&self) -> usize {
        self.ps_calls.swap(0, Ordering::SeqCst)
    }
}

impl SystemProbe for CountingProbe {
    fn run(&self, program: &str, args: &[&str]) -> Option<String> {
        if program == "ps" && args == ["-axo", "args="] {
            self.ps_calls.fetch_add(1, Ordering::SeqCst);
        }
        self.output.clone()
    }
}

fn setup_chrome_ctx(fs: &Arc<FakeFs>) -> (FileCtx, PathBuf) {
    let home = PathBuf::from("/Users/f3tester");
    let chrome_prefs = home.join("Library/Application Support/Google/Chrome/Default/Preferences");
    fs.put(&chrome_prefs, br#"{"profile":{"name":"Main"}}"#, 0o600);
    let ctx = FileCtx::new(
        fs.clone(),
        home.clone(),
        vec![home.join("Library/Application Support")],
    );
    (ctx, chrome_prefs)
}

#[test]
fn f3_macos_proxy_policy_sweep_is_one_shot_per_lifecycle_and_resets_on_transitions() {
    let pac = "http://127.0.0.1:8899/proxy.pac";
    let pac_alt = "http://127.0.0.1:9900/proxy.pac";
    let fs = Arc::new(FakeFs::new());
    let plat = FakePlatform::new();
    let raw_store = FakePolicyStore::new();
    for d in MACOS_CHROMIUM_DOMAIN_NAMES {
        raw_store.set_domain_applicable(d, d == "com.google.Chrome");
    }
    raw_store.preset(
        "com.google.Chrome",
        KEY_PROXY_PAC_URL,
        PolicyValue::Sz(pac.to_string()),
    );
    raw_store.preset(
        "com.google.Chrome",
        KEY_PROXY_MODE,
        PolicyValue::Sz(PROXY_MODE_PAC_SCRIPT.to_string()),
    );
    let store = CountingPolicyStore::new(raw_store.clone());
    let probe = CountingProbe::new(Some(""));

    let mut j = Journal::open(fs, Path::new("/data"))
        .unwrap()
        .with_policy_store(store.clone());

    // 1. Initial apply sweeps once and removes legacy Zastava proxy policies.
    let rep1 =
        apply_browser_policies_with_pac_in(&mut j, &plat, Some(pac), None, Os::Macos, &probe);
    assert_eq!(rep1.failed, 0);
    assert!(store.take_proxy_policy_reads() > 0);
    assert_eq!(raw_store.get("com.google.Chrome", KEY_PROXY_PAC_URL), None);

    // 2. Repeated ticks under the same lifecycle perform ZERO ProxyMode/ProxyPacUrl scans.
    for _ in 0..10 {
        let rep =
            apply_browser_policies_with_pac_in(&mut j, &plat, Some(pac), None, Os::Macos, &probe);
        assert_eq!(rep.failed, 0);
        assert_eq!(
            store.take_proxy_policy_reads(),
            0,
            "repeated ticks must not re-sweep macOS proxy policies"
        );
    }

    // 3. Re-seeding a fresh leak + changing PAC URL (mode transition) triggers a new sweep.
    raw_store.preset(
        "com.google.Chrome",
        KEY_PROXY_PAC_URL,
        PolicyValue::Sz(pac.to_string()),
    );
    let _ =
        apply_browser_policies_with_pac_in(&mut j, &plat, Some(pac_alt), None, Os::Macos, &probe);
    assert!(store.take_proxy_policy_reads() > 0);
    assert_eq!(raw_store.get("com.google.Chrome", KEY_PROXY_PAC_URL), None);

    // 4. Revert resets the one-shot sweep guard for the store.
    raw_store.preset(
        "com.google.Chrome",
        KEY_PROXY_PAC_URL,
        PolicyValue::Sz(pac.to_string()),
    );
    let rec = revert_browser_policies_with(&mut j, &plat, Os::Macos, &probe);
    assert!(!rec.has_failures());
    assert!(store.take_proxy_policy_reads() > 0);
    assert_eq!(raw_store.get("com.google.Chrome", KEY_PROXY_PAC_URL), None);

    // Next apply after revert sweeps once again, then quiets down.
    let _ =
        apply_browser_policies_with_pac_in(&mut j, &plat, Some(pac_alt), None, Os::Macos, &probe);
    assert!(store.take_proxy_policy_reads() > 0);
    let _ =
        apply_browser_policies_with_pac_in(&mut j, &plat, Some(pac_alt), None, Os::Macos, &probe);
    assert_eq!(store.take_proxy_policy_reads(), 0);
}

#[test]
fn f3_sweep_state_resets_on_active_to_inactive_transition() {
    let mut st = SweepState::new();
    let pac = Some("http://127.0.0.1:8899/proxy.pac");

    // Enable pass (sys_proxy_active = false initially) -> sweeps.
    assert!(st.should_sweep(pac, false));
    // Periodic ticks while active -> skipped.
    assert!(!st.should_sweep(pac, true));
    assert!(!st.should_sweep(pac, true));
    assert!(!st.should_sweep(pac, true));
    // Restore sets sys_proxy_active = false; next apply sees active->inactive transition -> sweeps.
    assert!(st.should_sweep(pac, false));
    // Subsequent ticks while active -> skipped again.
    assert!(!st.should_sweep(pac, true));
}

#[test]
fn f3_apply_browser_policies_and_reconcile_execute_single_ps_per_pass() {
    let pac = "http://127.0.0.1:8899/proxy.pac";
    let fs = Arc::new(FakeFs::new());
    let plat = FakePlatform::new();
    let store = FakePolicyStore::new();
    for d in MACOS_CHROMIUM_DOMAIN_NAMES {
        store.set_domain_applicable(d, d == "com.google.Chrome");
    }
    let (ctx, chrome_prefs) = setup_chrome_ctx(&fs);
    let mut j = Journal::open(fs.clone(), Path::new("/data"))
        .unwrap()
        .with_policy_store(store);

    // Non-running Chrome: apply_browser_prefs_with_pac + detect_browser_pac_status_with share 1 ps call.
    let probe = CountingProbe::new(Some(""));
    let rep =
        apply_browser_policies_with_pac_in(&mut j, &plat, Some(pac), Some(&ctx), Os::Macos, &probe);
    assert_eq!(rep.failed, 0);
    assert!(rep.pac_policy_active);
    assert_eq!(
        probe.take_ps_calls(),
        1,
        "apply_browser_policies_with_pac_in must invoke `ps -axo args=` only once"
    );

    // Even when `ps` fails (returns None), detect_browser_pac_status must not spawn a second `ps`.
    let failing_probe = CountingProbe::new(None);
    let _ = apply_browser_policies_with_pac_in(
        &mut j,
        &plat,
        Some(pac),
        Some(&ctx),
        Os::Macos,
        &failing_probe,
    );
    assert_eq!(
        failing_probe.take_ps_calls(),
        1,
        "failed `ps` must not trigger a duplicate `ps` in the same pass"
    );

    // Reconcile off (pac_url = None) with journaled BrowserPacPref + stale check also runs 1 ps.
    let probe_off = CountingProbe::new(Some(""));
    let changed = reconcile_browser_pac_prefs_in(&mut j, &plat, None, &ctx, Os::Macos, &probe_off);
    assert!(changed);
    assert_eq!(
        probe_off.take_ps_calls(),
        1,
        "reconcile_browser_pac_prefs_in(None) must invoke `ps -axo args=` only once"
    );
    assert!(
        read_browser_proxy_pref(&*fs, &chrome_prefs)
            .unwrap()
            .is_none()
    );
}
