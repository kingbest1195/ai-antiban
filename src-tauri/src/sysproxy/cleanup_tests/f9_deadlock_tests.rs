use super::*;
use crate::sysproxy::browser_policies::{
    FakePolicyStore, KEY_PROXY_MODE, KEY_PROXY_PAC_URL, PROXY_MODE_PAC_SCRIPT, PolicyValue,
};
use crate::sysproxy::cleanup::clear_stale_browser_prefs_with;
use crate::sysproxy::fs::FakeFs;
use crate::sysproxy::platform::FakePlatform;
use crate::sysproxy::{FileCtx, Os, RealProbe};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

#[test]
fn windows_cleanup_inside_held_journal_lock_invokes_policy_cleanup_without_deadlock() {
    let fs = Arc::new(FakeFs::new());
    let plat = FakePlatform::new();
    let store = FakePolicyStore::new();
    let chrome = r"Software\Policies\Google\Chrome";
    let edge = r"Software\Policies\Microsoft\Edge";
    store.set_domain_applicable(chrome, true);
    store.preset(
        chrome,
        KEY_PROXY_PAC_URL,
        PolicyValue::Sz("https://corp/p.pac".into()),
    );
    store.preset(
        edge,
        KEY_PROXY_MODE,
        PolicyValue::Sz(PROXY_MODE_PAC_SCRIPT.into()),
    );
    store.preset(
        edge,
        KEY_PROXY_PAC_URL,
        PolicyValue::Sz("http://127.0.0.1:8899/proxy.pac".into()),
    );

    let mut j = Journal::open(fs.clone(), Path::new("/data"))
        .unwrap()
        .with_policy_store(store.clone());
    let policy_res = Resource::BrowserPolicy {
        domain: chrome.into(),
        key: KEY_PROXY_PAC_URL.into(),
    };
    j.apply(
        &plat,
        &policy_res,
        Value::Policy(Some(PolicyValue::Sz(
            "http://127.0.0.1:8899/proxy.pac".into(),
        ))),
    )
    .unwrap();
    let ctx = FileCtx::new(fs, PathBuf::from("/home"), Vec::new());

    let os_ops_sim = Mutex::new(());
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _held = os_ops_sim.lock().unwrap();
        let cleaned = clear_stale_browser_prefs_with(&mut j, &plat, &ctx, Os::Windows, &RealProbe);
        let _ = tx.send((cleaned, j.is_empty()));
    });
    let (cleaned, empty) = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("must not deadlock");
    assert!(cleaned >= 2 && empty);
    assert_eq!(
        store.get(chrome, KEY_PROXY_PAC_URL),
        Some(PolicyValue::Sz("https://corp/p.pac".into()))
    );
    assert_eq!(store.get(edge, KEY_PROXY_PAC_URL), None);
    assert_eq!(store.get(edge, KEY_PROXY_MODE), None);
}
