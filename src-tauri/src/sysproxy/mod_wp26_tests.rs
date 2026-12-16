use std::path::Path;

use crate::sysproxy::fs::{FakeFs, FsOp};
use crate::sysproxy::journal::Journal;
use crate::sysproxy::platform::{FakePlatform, PacState, PlatOp, ServiceId};
use crate::sysproxy::*;

const PAC: &str = "http://127.0.0.1:8899/proxy.pac";

fn wifi() -> ServiceId {
    ServiceId::new("en0", "Wi-Fi", "Wi-Fi")
}

/// A service that had no PAC before Zastava: URL absent, switched off.
fn restored_pac() -> PacState {
    PacState {
        url: None,
        enabled: Some(false),
    }
}

fn fixture() -> (SysState, FakeFs, FakePlatform) {
    let p = FakePlatform::new();
    p.add_service(wifi());
    (SysState::new(), FakeFs::new(), p)
}

fn journal(fs: &FakeFs) -> Journal {
    Journal::open(Arc::new(fs.clone()), Path::new("/d")).unwrap()
}

#[test]
fn the_pac_flag_is_down_before_the_restore_starts() {
    let (st, fs, p) = fixture();
    let mut j = journal(&fs);
    enable_with(&st, &mut j, &p, PAC).unwrap();
    assert!(st.sys_proxy_active());
    let mut seen_active_during_restore = None;
    restore_pass(&st, &mut j, &p, |j, p| {
        seen_active_during_restore = Some(st.sys_proxy_active());
        cleanup::restore_with(j, p, cleanup::Scope::All)
    });
    assert_eq!(
        seen_active_during_restore,
        Some(false),
        "a refresh waiting for the lock must already see `off`"
    );
}

#[test]
fn a_refresh_that_runs_after_the_switch_off_leaves_the_pac_off() {
    let (st, fs, p) = fixture();
    let mut j = journal(&fs);
    enable_with(&st, &mut j, &p, PAC).unwrap();
    restore_pass(&st, &mut j, &p, |j, p| {
        cleanup::restore_with(j, p, cleanup::Scope::All)
    });
    let writes = p.os_writes();
    // The refresh tick that was queued behind the switch-off now gets the lock.
    let r = refresh_with(&st, &mut j, &p).unwrap();
    assert!(!r.changed && r.configured.is_empty());
    assert_eq!(p.os_writes(), writes, "nothing is written back");
    // The per-service PAC exists only on macOS; Windows keeps it in a WinINet value.
    if cfg!(target_os = "macos") {
        assert_eq!(p.pac_of(&wifi()), restored_pac());
    }
}

#[test]
fn control_a_refresh_that_still_sees_the_flag_up_does_put_the_pac_back() {
    // The race itself, forced: restore WITHOUT lowering the flag first (the old order).
    // Only where the PAC is actually written (macOS service, WinINet value).
    if !cfg!(any(target_os = "macos", target_os = "windows")) {
        return;
    }
    let (st, fs, p) = fixture();
    let mut j = journal(&fs);
    enable_with(&st, &mut j, &p, PAC).unwrap();
    cleanup::restore_with(&mut j, &p, cleanup::Scope::All);
    assert!(
        st.sys_proxy_active(),
        "old order: still up after the restore"
    );
    let writes = p.os_writes();
    let r = refresh_with(&st, &mut j, &p).unwrap();
    assert!(
        r.changed && p.os_writes() > writes,
        "the PAC is back: the bug"
    );
}

#[test]
fn refresh_without_a_remembered_pac_url_does_nothing() {
    let (st, fs, p) = fixture();
    st.set_sys_proxy_active(true);
    let mut j = journal(&fs);
    let r = refresh_with(&st, &mut j, &p).unwrap();
    assert!(!r.changed);
    assert_eq!(p.os_writes(), 0);
}

#[test]
fn enable_with_temporary_vpn_dns_defers_os_pac_applies_browser_policies_and_recovers_later() {
    if !cfg!(target_os = "macos") {
        return; // the temporary-DNS deferral is a macOS rule
    }
    use browser_policies::{
        FakePolicyStore, KEY_DOH_MODE, KEY_PROXY_MODE, KEY_PROXY_PAC_URL, KEY_QUIC_ALLOWED,
        PolicyValue,
    };
    let (st, fs, p) = fixture();
    let happ = p.add_vpn_service("Happ Plus", true);
    p.set_temp_dns(true);
    let store = FakePolicyStore::new();
    let mut j = journal(&fs).with_policy_store(store.clone());

    // Enable succeeds cleanly: OS networksetup writes are deferred, browser policies & flag are on.
    let rep = enable_with(&st, &mut j, &p, PAC).unwrap();
    assert!(rep.os_pac_deferred);
    assert!(!rep.changed);
    assert_eq!(rep.skipped_vpn, vec!["Happ Plus".to_string()]);
    assert_eq!(
        p.os_writes(),
        0,
        "no networksetup writes while temp_dns is set"
    );
    assert!(st.sys_proxy_active());
    assert_eq!(st.last_pac_url().as_deref(), Some(PAC));
    // F4: macOS intentionally omits ProxyMode/ProxyPacUrl plist policies while keeping QUIC/DoH.
    assert_eq!(store.get("com.google.Chrome", KEY_PROXY_MODE), None);
    assert_eq!(store.get("com.google.Chrome", KEY_PROXY_PAC_URL), None);
    assert_eq!(
        store.get("com.google.Chrome", KEY_QUIC_ALLOWED),
        Some(PolicyValue::Bool(false))
    );
    assert_eq!(
        store.get("com.google.Chrome", KEY_DOH_MODE),
        Some(PolicyValue::Sz("off".to_string()))
    );

    // While VPN still holds temporary DNS, self-heal stays a clean no-op.
    let still_vpn = refresh_with(&st, &mut j, &p).unwrap();
    assert!(still_vpn.os_pac_deferred);
    assert!(!still_vpn.changed);
    assert_eq!(p.os_writes(), 0);

    // Once the VPN disconnects and releases temporary DNS, refresh_with applies OS PAC.
    p.set_vpn_connection(&happ.name, false);
    p.set_temp_dns(false);
    let healed = refresh_with(&st, &mut j, &p).unwrap();
    assert!(!healed.os_pac_deferred);
    assert!(healed.changed);
    assert_eq!(p.pac_of(&wifi()).url.as_deref(), Some(PAC));
    assert_eq!(p.pac_of(&wifi()).enabled, Some(true));
}

#[test]
fn disabling_after_temp_dns_deferred_enable_restores_browser_policies_without_deferral_error() {
    if !cfg!(target_os = "macos") {
        return;
    }
    use browser_policies::{
        FakePolicyStore, KEY_DOH_MODE, KEY_PROXY_PAC_URL, KEY_QUIC_ALLOWED, PolicyValue,
    };
    let (st, fs, p) = fixture();
    p.set_temp_dns(true);
    let store = FakePolicyStore::new();
    let mut j = journal(&fs).with_policy_store(store.clone());

    let rep = enable_with(&st, &mut j, &p, PAC).unwrap();
    assert!(rep.os_pac_deferred);
    assert_eq!(
        store.get("com.google.Chrome", KEY_QUIC_ALLOWED),
        Some(PolicyValue::Bool(false))
    );
    assert_eq!(
        store.get("com.google.Chrome", KEY_DOH_MODE),
        Some(PolicyValue::Sz("off".to_string()))
    );

    // Disabling even while temp_dns is still true has no OS PAC entries to defer: clean restore.
    let restore_rep = restore_pass(&st, &mut j, &p, |j, p| {
        cleanup::restore_with(j, p, cleanup::Scope::All)
    });
    assert!(!restore_rep.has_failures());
    assert!(!restore_rep.restore_deferred_by_vpn_dns());
    assert_eq!(store.get("com.google.Chrome", KEY_PROXY_PAC_URL), None);
    assert_eq!(store.get("com.google.Chrome", KEY_QUIC_ALLOWED), None);
    assert_eq!(store.get("com.google.Chrome", KEY_DOH_MODE), None);
}

#[test]
fn the_restore_is_reported_as_deferred_only_while_a_vpn_holds_temporary_dns() {
    if !cfg!(target_os = "macos") {
        return; // PAC / chain journal records exist on macOS
    }
    let (st, fs, p) = fixture();
    let mut j = journal(&fs);
    enable_with(&st, &mut j, &p, PAC).unwrap();
    p.set_temp_dns(true);
    let report = cleanup::restore_with(&mut j, &p, cleanup::Scope::All);
    assert!(report.restore_deferred_by_vpn_dns());
    assert_ne!(
        p.pac_of(&wifi()),
        PacState::default(),
        "PAC stays, as designed"
    );
    p.set_temp_dns(false);
    let report = cleanup::restore_with(&mut j, &p, cleanup::Scope::All);
    assert!(!report.restore_deferred_by_vpn_dns());
    assert_eq!(p.pac_of(&wifi()), restored_pac());
}

#[test]
fn the_deferred_restore_text_is_plain_russian_and_carries_no_values() {
    let t = RESTORE_DEFERRED_TEXT;
    assert!(t.starts_with("Застава закрыта"));
    assert!(t.contains("при следующем запуске") && t.contains("VPN"));
    assert!(
        !t.contains(['"', '\\', '\n']) && !t.chars().any(|c| c.is_ascii_digit()),
        "it goes into an AppleScript string and must not hold an address"
    );
}

#[test]
fn telling_the_user_goes_through_the_dry_run_gate() {
    let before = dry_run_blocked_calls();
    notify_restore_deferred();
    if cfg!(target_os = "macos") {
        assert!(
            dry_run_blocked_calls() > before,
            "osascript was not started"
        );
        assert!(dry_run_blocked_programs().iter().any(|p| p == "osascript"));
    }
}

#[test]
fn a_running_app_makes_cleanup_stand_down_and_a_stopped_one_does_not() {
    let fs = FakeFs::new();
    let dir = Path::new("/d");
    let app = take_app_lock(&fs, dir).expect("the app takes its lock");
    assert!(
        cleanup_cli_gate(&fs, dir).unwrap().is_none(),
        "app alive -> --cleanup writes nothing"
    );
    drop(app);
    let gate = cleanup_cli_gate(&fs, dir).unwrap();
    assert!(gate.is_some(), "app gone -> --cleanup may go on");
    // While --cleanup holds the lock, a second one (or an app start) is told.
    assert!(cleanup_cli_gate(&fs, dir).unwrap().is_none());
    assert_eq!(
        take_app_lock(&fs, dir).err(),
        Some(journal::JournalError::Locked)
    );
}

#[test]
fn an_unusable_lock_file_is_an_error_not_a_green_light() {
    let fs = FakeFs::new();
    fs.fail_next(FsOp::Lock);
    assert!(matches!(
        cleanup_cli_gate(&fs, Path::new("/d")),
        Err(journal::JournalError::Io("app_lock", _))
    ));
    fs.fail_next(FsOp::CreateDir);
    assert!(matches!(
        cleanup_cli_gate(&fs, Path::new("/d")),
        Err(journal::JournalError::Io("create_dir", _))
    ));
}

#[test]
fn the_app_lock_is_not_the_journal_lock() {
    let fs = FakeFs::new();
    let dir = Path::new("/d");
    let _app = take_app_lock(&fs, dir).unwrap();
    // The app lock does not stop journal operations of the same or another process.
    assert!(Journal::open(Arc::new(fs.clone()), dir).is_ok());
    assert_ne!(
        journal::app_lock_path(dir),
        dir.join("ownership").join("journal.lock")
    );
}

#[test]
fn windows_keeps_the_journal_in_the_local_profile_and_falls_back_to_app_data() {
    let roaming = Path::new("/roaming/io.zastava.desktop");
    assert_eq!(
        local_journal_base(Some(PathBuf::from("/local")), roaming),
        PathBuf::from("/local").join(APP_IDENTIFIER)
    );
    assert_eq!(local_journal_base(None, roaming), roaming);
    assert_eq!(local_journal_base(Some(PathBuf::new()), roaming), roaming);
    #[cfg(not(target_os = "windows"))]
    assert_eq!(journal_base_dir(roaming), roaming);
}

#[test]
fn enable_with_applies_browser_pac_policies_and_restore_cleans_them() {
    use browser_policies::{
        FakePolicyStore, KEY_DOH_MODE, KEY_PROXY_MODE, KEY_PROXY_PAC_URL, KEY_QUIC_ALLOWED,
        PolicyValue,
    };
    let (st, fs, p) = fixture();
    let store = FakePolicyStore::new();
    let mac_domains = ["com.google.Chrome", "company.thebrowser.Browser"];
    if cfg!(target_os = "macos") {
        // Seed legacy v3.4.0 Zastava loopback plist keys so F4 cleanup is exercised too.
        store.preset(
            "com.google.Chrome",
            KEY_PROXY_MODE,
            PolicyValue::Sz("pac_script".into()),
        );
        for dom in mac_domains {
            store.preset(dom, KEY_PROXY_PAC_URL, PolicyValue::Sz(PAC.into()));
        }
    }
    let mut j = journal(&fs).with_policy_store(store.clone());

    enable_with(&st, &mut j, &p, PAC).unwrap();
    if cfg!(target_os = "macos") {
        for dom in mac_domains {
            assert_eq!(store.get(dom, KEY_PROXY_MODE), None);
            assert_eq!(store.get(dom, KEY_PROXY_PAC_URL), None);
            assert_eq!(
                store.get(dom, KEY_QUIC_ALLOWED),
                Some(PolicyValue::Bool(false))
            );
            assert_eq!(
                store.get(dom, KEY_DOH_MODE),
                Some(PolicyValue::Sz("off".into()))
            );
        }
    } else if cfg!(target_os = "windows") {
        let chrome = r"Software\Policies\Google\Chrome";
        assert_eq!(store.get(chrome, KEY_PROXY_MODE), None);
        assert_eq!(store.get(chrome, KEY_PROXY_PAC_URL), None);
        assert_eq!(
            store.get(chrome, KEY_QUIC_ALLOWED),
            Some(PolicyValue::Dword(0))
        );
        assert_eq!(
            store.get(chrome, KEY_DOH_MODE),
            Some(PolicyValue::Sz("off".into()))
        );
    }

    let rep = restore_pass(&st, &mut j, &p, |j, p| {
        cleanup::restore_with(j, p, cleanup::Scope::All)
    });
    assert!(!rep.has_failures());
    for key in [
        KEY_PROXY_MODE,
        KEY_PROXY_PAC_URL,
        KEY_QUIC_ALLOWED,
        KEY_DOH_MODE,
    ] {
        assert_eq!(store.get("com.google.Chrome", key), None);
    }
    assert_eq!(
        store.get(r"Software\Policies\Google\Chrome", KEY_PROXY_PAC_URL),
        None
    );
}

#[test]
fn enable_with_error_leaves_sys_proxy_inactive_and_journal_empty() {
    if !cfg!(any(target_os = "macos", target_os = "windows")) {
        return;
    }
    let (st, fs, p) = fixture();
    let mut j = journal(&fs);

    #[cfg(target_os = "macos")]
    {
        let usb_svc = ServiceId::new("en5", "USB 10/100 LAN", "USB LAN");
        p.add_service(usb_svc.clone());
        p.seed_pac(
            &usb_svc,
            PacState {
                url: Some(PAC.to_string()),
                enabled: Some(true),
            },
        );
        p.seed_pac(&wifi(), restored_pac());
        p.fail_next_auth(PlatOp::SetPac);
        let err = enable_with(&st, &mut j, &p, PAC).unwrap_err();
        assert!(
            err.starts_with("ADMIN_AUTH_REQUIRED:"),
            "expected ADMIN_AUTH_REQUIRED: prefix, got {err}"
        );
    }

    #[cfg(target_os = "windows")]
    {
        p.fail_next(PlatOp::SetInet);
        assert!(enable_with(&st, &mut j, &p, PAC).is_err());
    }

    assert!(
        !st.sys_proxy_active(),
        "sys_proxy_active must remain false when enable_with fails"
    );
    assert!(
        j.is_empty(),
        "journal entries must be rolled back on enable_with failure: {:?}",
        j.entries()
    );
}

#[test]
fn startup_with_v2box_defer_or_browser_pac_policy_suppresses_false_vpn_conflict() {
    if !cfg!(target_os = "macos") {
        return;
    }
    use browser_policies::FakePolicyStore;
    let (st, fs, p) = fixture();
    let _v2box = p.add_vpn_service("v2box", true);
    p.set_temp_dns(true);
    p.set_effective_pac(Some("http://127.0.0.1:2080/v2box.pac"), false);
    let mut j = journal(&fs).with_policy_store(FakePolicyStore::new());

    let rep = enable_with(&st, &mut j, &p, PAC).unwrap();
    assert!(rep.os_pac_deferred);
    assert!(
        rep.vpn_conflict.is_none(),
        "startup with v2box temp_dns defer must never emit false vpn_conflict: {:?}",
        rep.vpn_conflict
    );
    assert!(st.third_party_vpn_conflict().is_none());

    // Even when temp_dns is false and v2box owns effective_proxy, os_pac_deferred=false still
    // avoids conflict whenever browser PAC policy is active or in hybrid mode.
    let mut j2 = journal(&FakeFs::new()).with_policy_store(FakePolicyStore::new());
    let st2 = SysState::new();
    p.set_temp_dns(false);
    let rep2 = enable_with(&st2, &mut j2, &p, PAC).unwrap();
    assert!(!rep2.os_pac_deferred);
    // FakePolicyStore without real Chromium profile files has pac_policy_active=false unless
    // preferences/policies are present; verify direct apply_pac_with_options suppresses when active.
    let diag = std::sync::Mutex::new(None);
    let noted = std::sync::atomic::AtomicBool::new(false);
    let rep_policy = super::macos::apply_pac_with_options(
        &mut j2,
        &p,
        PAC,
        None,
        &diag,
        &noted,
        true,
        &mut |_, _| {},
    )
    .unwrap();
    assert!(rep_policy.vpn_conflict.is_none());
}
