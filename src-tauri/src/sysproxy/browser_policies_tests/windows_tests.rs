use super::*;

#[test]
fn windows_skips_user_data_local_state_and_preferences_scanning() {
    use crate::sysproxy::fs::Fs;

    let pac = "http://127.0.0.1:8899/proxy.pac";
    let fs = Arc::new(FakeFs::new());
    let plat = FakePlatform::new();
    let store = FakePolicyStore::new();
    let ctx = test_ctx(&fs);
    let probe = StubProbe::fixed(Some(""));

    let chrome_ud = ctx.local_appdata.join("Google/Chrome/User Data");
    let default_prefs = chrome_ud.join("Default/Preferences");
    let profile1_prefs = chrome_ud.join("Profile 1/Preferences");
    let custom_prefs = chrome_ud.join("CustomProfile/Preferences");
    let local_state = chrome_ud.join("Local State");
    let opera_prefs = ctx
        .home
        .join("AppData/Roaming/Opera Software/Opera Stable/Preferences");

    put_prefs(&fs, &default_prefs, r#"{"homepage":"about:blank"}"#);
    put_prefs(
        &fs,
        &profile1_prefs,
        r#"{"proxy":{"mode":"pac_script","pac_url":"http://127.0.0.1:8899/proxy.pac"}}"#,
    );
    put_prefs(&fs, &custom_prefs, "{}");
    put_prefs(&fs, &opera_prefs, "{}");
    fs.put(
        &local_state,
        br#"{"profile":{"info_cache":{"CustomProfile":{}}}}"#,
        0o600,
    );

    for browser in &CHROMIUM_BROWSERS {
        assert!(
            browser_user_data_dirs(browser, &ctx, Os::Windows).is_empty(),
            "{}",
            browser.id
        );
        assert!(
            browser_prefs_files_in(browser, &ctx, Os::Windows).is_empty(),
            "{}",
            browser.id
        );
    }

    store.set_domain_applicable(r"Software\Policies\Google\Chrome", true);
    let mut j = Journal::open(fs.clone(), Path::new(DIR))
        .unwrap()
        .with_policy_store(store.clone());

    // apply_browser_policies_with_pac_in must not touch Windows Preferences even on Os::Windows,
    // and must NOT write Chromium ProxyMode or ProxyPacUrl HKCU policies.
    let rep = apply_browser_policies_with_pac_in(
        &mut j,
        &plat,
        Some(pac),
        Some(&ctx),
        Os::Windows,
        &probe,
    );
    assert_eq!(rep.failed, 0);
    let win_rep = apply_policy_specs(&mut j, &plat, &policy_specs_for_windows(Some(pac)));
    assert_eq!(win_rep.failed, 0);
    assert!(
        !j.entries()
            .iter()
            .any(|e| matches!(e.resource, Resource::BrowserPacPref { .. }))
    );
    assert_eq!(
        store.get(r"Software\Policies\Google\Chrome", KEY_QUIC_ALLOWED),
        Some(PolicyValue::Dword(0))
    );
    assert_eq!(
        store.get(r"Software\Policies\Google\Chrome", KEY_DOH_MODE),
        Some(PolicyValue::Sz("off".to_string()))
    );
    assert_eq!(
        store.get(r"Software\Policies\Google\Chrome", KEY_PROXY_MODE),
        None
    );
    assert_eq!(
        store.get(r"Software\Policies\Google\Chrome", KEY_PROXY_PAC_URL),
        None
    );
    assert_eq!(
        fs.read(&default_prefs).unwrap().as_deref(),
        Some(br#"{"homepage":"about:blank"}"#.as_slice())
    );

    assert!(!any_non_running_browser_needs_pac_sync_in(
        &ctx,
        Os::Windows,
        &probe,
        pac
    ));
    assert!(!reconcile_browser_pac_prefs_in(
        &mut j,
        &plat,
        Some(pac),
        &ctx,
        Os::Windows,
        &probe
    ));
    assert_eq!(
        clear_stale_browser_pac_prefs_in(&ctx, Os::Windows, &probe),
        0
    );
    // Existing Windows Profile 1 Preferences was not touched by cleanup either.
    assert!(
        fs.read(&profile1_prefs)
            .unwrap()
            .is_some_and(|b| !b.is_empty())
    );
}

#[test]
fn windows_detect_browser_pac_status_uses_hkcu_policies_and_wininet() {
    use crate::sysproxy::platform::RegValue;

    let pac = "http://127.0.0.1:8899/proxy.pac";
    let fs = Arc::new(FakeFs::new());
    let plat = FakePlatform::new();
    let store = FakePolicyStore::new();
    let ctx = test_ctx(&fs);
    let probe = StubProbe::fixed(Some(""));

    // Even if a Preferences file with Zastava PAC exists in Edge User Data,
    // Windows status ignores User Data / Preferences.
    let edge_prefs = ctx
        .local_appdata
        .join("Microsoft/Edge/User Data/Default/Preferences");
    put_prefs(
        &fs,
        &edge_prefs,
        r#"{"proxy":{"mode":"pac_script","pac_url":"http://127.0.0.1:8899/proxy.pac"}}"#,
    );
    let s0 =
        detect_browser_pac_status_with(Some(&ctx), Os::Windows, &probe, Some(pac), &*store, &plat);
    assert!(s0.browsers_pac_active.is_empty());
    assert!(s0.browsers_needing_restart.is_empty());

    // When only WinINet AutoConfigURL matches, WinINet is reported.
    plat.seed_inet("AutoConfigURL", RegValue::sz(pac));
    let s1 = detect_browser_pac_status_with(None, Os::Windows, &probe, Some(pac), &*store, &plat);
    assert_eq!(
        s1.browsers_pac_active,
        vec!["Windows Internet Settings (WinINet)".to_string()]
    );

    // Applying current Windows policy specs writes only QuicAllowed & DnsOverHttpsMode;
    // with WinINet AutoConfigURL active, Windows reports WinINet as enforcing PAC.
    for domain in WINDOWS_CHROMIUM_DOMAIN_NAMES {
        store.set_domain_applicable(domain, false);
    }
    store.set_domain_applicable(r"Software\Policies\Microsoft\Edge", true);
    let mut j = Journal::open(fs.clone(), Path::new(DIR))
        .unwrap()
        .with_policy_store(store.clone());
    let rep = apply_policy_specs(&mut j, &plat, &policy_specs_for_windows(Some(pac)));
    assert_eq!(rep.failed, 0);
    assert_eq!(
        store.get(r"Software\Policies\Microsoft\Edge", KEY_PROXY_MODE),
        None
    );
    assert_eq!(
        store.get(r"Software\Policies\Microsoft\Edge", KEY_PROXY_PAC_URL),
        None
    );
    let s2 =
        detect_browser_pac_status_with(Some(&ctx), Os::Windows, &probe, Some(pac), &*store, &plat);
    assert_eq!(
        s2.browsers_pac_active,
        vec!["Windows Internet Settings (WinINet)".to_string()]
    );
    assert!(s2.browsers_needing_restart.is_empty());

    // If external/legacy HKCU policy keys are present across both Yandex keys, browsers are
    // reported and deduped even if WinINet is empty.
    store.set_domain_applicable(r"Software\Policies\YandexBrowser", true);
    store.set_domain_applicable(r"Software\Policies\Yandex\YandexBrowser", true);
    store.preset(
        r"Software\Policies\Microsoft\Edge",
        KEY_PROXY_MODE,
        PolicyValue::Sz("pac_script".into()),
    );
    store.preset(
        r"Software\Policies\Microsoft\Edge",
        KEY_PROXY_PAC_URL,
        PolicyValue::Sz(pac.into()),
    );
    store.preset(
        r"Software\Policies\YandexBrowser",
        KEY_PROXY_MODE,
        PolicyValue::Sz("pac_script".into()),
    );
    store.preset(
        r"Software\Policies\YandexBrowser",
        KEY_PROXY_PAC_URL,
        PolicyValue::Sz(pac.into()),
    );
    store.preset(
        r"Software\Policies\Yandex\YandexBrowser",
        KEY_PROXY_MODE,
        PolicyValue::Sz("pac_script".into()),
    );
    store.preset(
        r"Software\Policies\Yandex\YandexBrowser",
        KEY_PROXY_PAC_URL,
        PolicyValue::Sz(pac.into()),
    );
    plat.seed_inet("AutoConfigURL", RegValue::sz(""));
    let s3 =
        detect_browser_pac_status_with(Some(&ctx), Os::Windows, &probe, Some(pac), &*store, &plat);
    assert_eq!(
        s3.browsers_pac_active,
        vec!["Microsoft Edge".to_string(), "Yandex Browser".to_string()]
    );
    assert!(s3.browsers_needing_restart.is_empty());
}

#[test]
fn windows_install_detection_skips_absent_browsers_and_disambiguates_variants() {
    use super::store::windows_domain_installed_with;
    use std::collections::BTreeSet;

    let mut files = BTreeSet::new();
    files.insert(PathBuf::from(
        r"/win/ProgramFiles(x86)/Microsoft/Edge/Application/msedge.exe",
    ));
    files.insert(PathBuf::from(
        r"/win/ProgramFiles/Google/Chrome/Application/chrome.exe",
    ));
    files.insert(PathBuf::from(r"/win/LocalAppData/Programs/Opera/opera.exe"));

    let env = |k: &str| match k {
        "ProgramFiles" => Some("/win/ProgramFiles".to_string()),
        "ProgramFiles(x86)" => Some("/win/ProgramFiles(x86)".to_string()),
        "LOCALAPPDATA" => Some("/win/LocalAppData".to_string()),
        _ => None,
    };
    let app_path = |exe: &str| match exe {
        "chrome.exe" => {
            Some(r#""/win/ProgramFiles/Google/Chrome/Application/chrome.exe""#.to_string())
        }
        "opera.exe" => Some("/win/LocalAppData/Programs/Opera/opera.exe".to_string()),
        _ => None,
    };
    let exists = |p: &Path| files.contains(p);

    // Installed browsers return true; Chromium and Opera GX must NOT falsely match Chrome/Opera.
    assert!(windows_domain_installed_with(
        r"Software\Policies\Google\Chrome",
        &env,
        &app_path,
        &exists
    ));
    assert!(windows_domain_installed_with(
        r"Software\Policies\Microsoft\Edge",
        &env,
        &app_path,
        &exists
    ));
    assert!(windows_domain_installed_with(
        r"Software\Policies\Opera Software\Opera Stable",
        &env,
        &app_path,
        &exists
    ));

    for absent in [
        r"Software\Policies\Chromium",
        r"Software\Policies\Opera Software\Opera GX Stable",
        r"Software\Policies\BraveSoftware\Brave",
        r"Software\Policies\Vivaldi",
        r"Software\Policies\YandexBrowser",
        r"Software\Policies\Yandex\YandexBrowser",
        r"Software\Policies\Perplexity\Comet",
        r"Software\Policies\TheBrowserCompany\Arc",
        r"Software\Policies\TheBrowserCompany\Dia",
        r"Software\Policies\Mozilla\Firefox\DNSOverHTTPS",
        r"Software\Policies\Unknown\Browser",
    ] {
        assert!(
            !windows_domain_installed_with(absent, &env, &app_path, &exists),
            "absent browser {absent} must not be marked applicable"
        );
    }

    // Dry-run RealPolicyStore always reports false and never touches host registry.
    assert!(!RealPolicyStore.is_domain_applicable(r"Software\Policies\Google\Chrome"));

    // Native Win32 process list detects running Chromium browsers without spawning tasklist.
    let mut running_map = std::collections::BTreeMap::new();
    super::super::process::record_windows_running_browsers(
        &[
            crate::win_native::process::ProcessEntry {
                pid: 100,
                parent_pid: 1,
                exe_name: "msedge.exe".into(),
            },
            crate::win_native::process::ProcessEntry {
                pid: 101,
                parent_pid: 1,
                exe_name: "notepad.exe".into(),
            },
        ],
        &mut running_map,
    );
    assert!(
        running_map
            .get("com.microsoft.edgemac")
            .is_some_and(|i| i.running)
    );
    assert!(!running_map.contains_key("com.google.Chrome"));
}

#[test]
fn windows_upgrade_cleanup_removes_legacy_zastava_proxy_policies_and_preserves_corporate() {
    use crate::sysproxy::platform::RegValue;

    let pac = "http://127.0.0.1:8899/proxy.pac";
    let fs = Arc::new(FakeFs::new());
    let plat = FakePlatform::new();
    plat.seed_inet("AutoConfigURL", RegValue::sz(pac));
    let store = FakePolicyStore::new();
    let ctx = test_ctx(&fs);
    let probe = StubProbe::fixed(Some(""));

    let chrome = r"Software\Policies\Google\Chrome";
    let edge = r"Software\Policies\Microsoft\Edge";
    let brave = r"Software\Policies\BraveSoftware\Brave";
    let vivaldi = r"Software\Policies\Vivaldi";
    let opera = r"Software\Policies\Opera Software\Opera Stable";

    // Legacy v3.3.1 Zastava leftovers (127.0.0.1 & localhost).
    store.preset(chrome, KEY_PROXY_MODE, PolicyValue::Sz("pac_script".into()));
    store.preset(
        chrome,
        KEY_PROXY_PAC_URL,
        PolicyValue::Sz("http://127.0.0.1:8899/proxy.pac".into()),
    );
    store.preset(edge, KEY_PROXY_MODE, PolicyValue::Sz("pac_script".into()));
    store.preset(
        edge,
        KEY_PROXY_PAC_URL,
        PolicyValue::Sz("http://localhost:54321/proxy.pac".into()),
    );

    // Non-Zastava corporate PAC policy -> MUST NOT be touched!
    store.preset(brave, KEY_PROXY_MODE, PolicyValue::Sz("pac_script".into()));
    store.preset(
        brave,
        KEY_PROXY_PAC_URL,
        PolicyValue::Sz("https://corp.example.com/proxy.pac".into()),
    );

    // Edge case: non-Zastava ProxyMode ("fixed_servers") next to stale Zastava URL -> only URL deleted.
    store.preset(
        vivaldi,
        KEY_PROXY_MODE,
        PolicyValue::Sz("fixed_servers".into()),
    );
    store.preset(
        vivaldi,
        KEY_PROXY_PAC_URL,
        PolicyValue::Sz("http://127.0.0.1:8900/proxy.pac".into()),
    );

    // Edge case: ProxyMode without Zastava ProxyPacUrl -> MUST NOT be deleted.
    store.preset(opera, KEY_PROXY_MODE, PolicyValue::Sz("pac_script".into()));

    let mut j = Journal::open(fs.clone(), Path::new(DIR))
        .unwrap()
        .with_policy_store(store.clone());

    let rep = apply_browser_policies_with_pac_in(
        &mut j,
        &plat,
        Some(pac),
        Some(&ctx),
        Os::Windows,
        &probe,
    );
    assert_eq!(rep.failed, 0);
    assert!(rep.pac_policy_active);

    // Stale Zastava proxy policies removed, QuicAllowed + DoH remain active.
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
    assert_eq!(store.get(edge, KEY_PROXY_MODE), None);
    assert_eq!(store.get(edge, KEY_PROXY_PAC_URL), None);

    // Corporate policies strictly preserved.
    assert_eq!(
        store.get(brave, KEY_PROXY_MODE),
        Some(PolicyValue::Sz("pac_script".into()))
    );
    assert_eq!(
        store.get(brave, KEY_PROXY_PAC_URL),
        Some(PolicyValue::Sz("https://corp.example.com/proxy.pac".into()))
    );
    assert_eq!(
        store.get(vivaldi, KEY_PROXY_MODE),
        Some(PolicyValue::Sz("fixed_servers".into()))
    );
    assert_eq!(store.get(vivaldi, KEY_PROXY_PAC_URL), None);
    assert_eq!(
        store.get(opera, KEY_PROXY_MODE),
        Some(PolicyValue::Sz("pac_script".into()))
    );
}

#[test]
fn windows_reconcile_and_loopback_signature_checks() {
    assert!(is_zastava_loopback_pac_url(
        "http://127.0.0.1:8899/proxy.pac"
    ));
    assert!(is_zastava_loopback_pac_url(
        "HTTP://LOCALHOST:8900/proxy.pac/"
    ));
    assert!(is_zastava_loopback_pac_url(
        "http://127.0.0.1:54321/proxy.pac?t=1"
    ));
    assert!(!is_zastava_loopback_pac_url(
        "https://corp.example/proxy.pac"
    ));
    assert!(!is_zastava_loopback_pac_url("http://127.0.0.1:0/proxy.pac"));
    assert!(!is_zastava_loopback_pac_url(
        "http://127.0.0.1:8899/wpad.dat"
    ));
    assert!(!is_zastava_loopback_pac_url(
        "http://127.0.0.1.evil.com:8899/proxy.pac"
    ));

    let fs = Arc::new(FakeFs::new());
    let plat = FakePlatform::new();
    let store = FakePolicyStore::new();
    let ctx = test_ctx(&fs);
    let probe = StubProbe::fixed(Some(""));

    let chrome = r"Software\Policies\Google\Chrome";
    let mut j = Journal::open(fs.clone(), Path::new(DIR))
        .unwrap()
        .with_policy_store(store.clone());

    // Simulate a journaled v3.3.1 entry plus an unjournaled Edge leftover.
    let legacy_specs = vec![
        PolicySpec::new(chrome, KEY_PROXY_MODE, PolicyValue::Sz("pac_script".into())),
        PolicySpec::new(
            chrome,
            KEY_PROXY_PAC_URL,
            PolicyValue::Sz("http://127.0.0.1:8899/proxy.pac".into()),
        ),
    ];
    apply_policy_specs(&mut j, &plat, &legacy_specs);
    let edge = r"Software\Policies\Microsoft\Edge";
    store.preset(edge, KEY_PROXY_MODE, PolicyValue::Sz("pac_script".into()));
    store.preset(
        edge,
        KEY_PROXY_PAC_URL,
        PolicyValue::Sz("http://localhost:8899/proxy.pac".into()),
    );

    assert!(reconcile_browser_pac_prefs_in(
        &mut j,
        &plat,
        None,
        &ctx,
        Os::Windows,
        &probe,
    ));
    assert_eq!(store.get(chrome, KEY_PROXY_MODE), None);
    assert_eq!(store.get(chrome, KEY_PROXY_PAC_URL), None);
    assert_eq!(store.get(edge, KEY_PROXY_MODE), None);
    assert_eq!(store.get(edge, KEY_PROXY_PAC_URL), None);
    // Second call is a clean no-op.
    assert!(!reconcile_browser_pac_prefs_in(
        &mut j,
        &plat,
        None,
        &ctx,
        Os::Windows,
        &probe,
    ));
}

#[test]
fn journal_aware_windows_policy_cleanup_restores_corporate_pac_and_sweeps_zastava() {
    let fs = Arc::new(FakeFs::new());
    let plat = FakePlatform::new();
    let store = FakePolicyStore::new();
    let chrome = r"Software\Policies\Google\Chrome";
    let edge = r"Software\Policies\Microsoft\Edge";
    store.set_domain_applicable(chrome, true);
    store.set_domain_applicable(edge, true);

    store.preset(chrome, KEY_PROXY_MODE, PolicyValue::Sz("pac_script".into()));
    store.preset(
        chrome,
        KEY_PROXY_PAC_URL,
        PolicyValue::Sz("http://corp.example/proxy.pac".into()),
    );
    store.preset(edge, KEY_PROXY_MODE, PolicyValue::Sz("pac_script".into()));
    store.preset(
        edge,
        KEY_PROXY_PAC_URL,
        PolicyValue::Sz("http://127.0.0.1:8899/proxy.pac/".into()),
    );

    let mut j = Journal::open(fs, Path::new(DIR))
        .unwrap()
        .with_policy_store(store.clone());
    let legacy_specs = [
        PolicySpec::new(chrome, KEY_PROXY_MODE, PolicyValue::Sz("pac_script".into())),
        PolicySpec::new(
            chrome,
            KEY_PROXY_PAC_URL,
            PolicyValue::Sz("http://127.0.0.1:8899/proxy.pac".into()),
        ),
    ];
    apply_policy_specs(&mut j, &plat, &legacy_specs);

    let cleaned = cleanup_stale_windows_proxy_policies_with_journal(&mut j, &plat);
    assert!(
        cleaned >= 2,
        "expected Chrome restore + Edge sweep, got {cleaned}"
    );
    assert_eq!(
        store.get(chrome, KEY_PROXY_PAC_URL),
        Some(PolicyValue::Sz("http://corp.example/proxy.pac".into())),
        "journal-aware cleanup must restore corporate PAC"
    );
    assert_eq!(store.get(edge, KEY_PROXY_PAC_URL), None);
    assert_eq!(store.get(edge, KEY_PROXY_MODE), None);
}
