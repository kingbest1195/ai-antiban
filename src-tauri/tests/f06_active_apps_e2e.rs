//! F0.6.2 E2E tests: Active Apps & Consoles + unified cached native process scan.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use zastava_lib::proxy::coverage::{
    AppCoverageItem, BROWSER_RESTART_HINT, CoverageSnapshot, CoverageStatus, CoverageTracker, Os,
    PacSource, ProcessScanner, RunningProcessSample, SystemProbe, TERMINAL_REOPEN_HINT,
    classify_running_process,
};
use zastava_lib::proxy::server::vpn_conflict::classify_windows_vpn_advisory;
use zastava_lib::state::CliMode;
use zastava_lib::sysproxy::fs::{FakeFs, Fs};
use zastava_lib::sysproxy::platform::{FakePlatform, PacState, ServiceId};
use zastava_lib::win_native::network::AdapterInfo;

struct CannedProbe(Option<String>);

impl SystemProbe for CannedProbe {
    fn run(&self, _program: &str, _args: &[&str]) -> Option<String> {
        self.0.clone()
    }
}

struct MockScanner {
    calls: AtomicUsize,
    samples: Mutex<Vec<RunningProcessSample>>,
}

impl MockScanner {
    fn new(samples: Vec<RunningProcessSample>) -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicUsize::new(0),
            samples: Mutex::new(samples),
        })
    }

    fn set_samples(&self, samples: Vec<RunningProcessSample>) {
        *self.samples.lock().unwrap() = samples;
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl ProcessScanner for MockScanner {
    fn scan(&self, _os: Os) -> Vec<RunningProcessSample> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.samples.lock().unwrap().clone()
    }
}

fn clock_at(ms: u64) -> (Arc<AtomicU64>, Arc<dyn Fn() -> u64 + Send + Sync>) {
    let t = Arc::new(AtomicU64::new(ms));
    let t2 = Arc::clone(&t);
    (t, Arc::new(move || t2.load(Ordering::SeqCst)))
}

fn app<'a>(snap: &'a CoverageSnapshot, id: &str) -> &'a AppCoverageItem {
    snap.apps
        .iter()
        .find(|a| a.id == id)
        .unwrap_or_else(|| panic!("missing app {id} in snapshot"))
}

fn seed_wifi_pac(platform: &FakePlatform, url: &str, enabled: bool) {
    let svc = ServiceId::new("en0", "Wi-Fi", "Wi-Fi");
    platform.add_service(svc.clone());
    platform.seed_pac(
        &svc,
        PacState {
            url: Some(url.to_string()),
            enabled: Some(enabled),
        },
    );
}

#[test]
fn f06_running_desktop_apps_protected_vs_bypass_suspected() {
    zastava_lib::sysproxy::force_os_dry_run();
    let fs = Arc::new(FakeFs::new());
    let home = PathBuf::from("/fake-home");
    let ide_root = home.join("Library").join("Application Support");
    fs.create_private_dir_all(Path::new("/Applications/Claude.app"))
        .unwrap();
    fs.create_private_dir_all(Path::new("/Applications/Codex.app"))
        .unwrap();
    fs.create_private_dir_all(&ide_root.join("Cursor").join("User"))
        .unwrap();

    let platform = FakePlatform::new();
    seed_wifi_pac(&platform, "http://127.0.0.1:8899/proxy.pac", true);

    let scanner = MockScanner::new(vec![
        RunningProcessSample {
            pid: 101,
            exe_path: "/Applications/Claude.app/Contents/MacOS/Claude".into(),
            started_at_ms: Some(900_000),
        },
        RunningProcessSample {
            pid: 102,
            exe_path:
                "/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper"
                    .into(),
            started_at_ms: Some(900_100),
        },
        RunningProcessSample {
            pid: 103,
            exe_path: "/Applications/Codex.app/Contents/MacOS/Codex".into(),
            started_at_ms: Some(905_000),
        },
        RunningProcessSample {
            pid: 104,
            exe_path: "/Applications/Cursor.app/Contents/MacOS/Cursor".into(),
            started_at_ms: Some(910_000),
        },
    ]);

    let (_, clock) = clock_at(1_000_000);
    let tracker = CoverageTracker::with_process_scanner(
        clock,
        Arc::new(CannedProbe(None)),
        Os::Macos,
        scanner.clone(),
    );
    tracker.set_gateway_addr("127.0.0.1:8899".parse().unwrap());

    // Protection OFF -> claude-desktop is running, but bypass_suspected stays false.
    let snap_off = tracker.snapshot_for_test(
        fs.clone(),
        home.clone(),
        vec![ide_root.clone()],
        &platform,
        PacSource::Services,
        false,
        false,
        true,
    );
    assert!(app(&snap_off, "claude-desktop").running);
    assert!(!app(&snap_off, "claude-desktop").bypass_suspected);

    // Protection ON, 0 AI requests -> running AI desktop apps flag bypass_suspected = true.
    let snap_on = tracker.snapshot_for_test(
        fs.clone(),
        home.clone(),
        vec![ide_root.clone()],
        &platform,
        PacSource::Services,
        true,
        false,
        true,
    );
    let claude = app(&snap_on, "claude-desktop");
    assert!(claude.running);
    assert!(claude.bypass_suspected);
    assert_eq!(claude.status, CoverageStatus::Configured);

    let codex = app(&snap_on, "codex-desktop");
    assert!(codex.running);
    assert!(codex.bypass_suspected);
    assert_eq!(codex.status, CoverageStatus::Off);

    let cursor = app(&snap_on, "cursor");
    assert!(cursor.running);
    assert!(!cursor.bypass_suspected);

    // Live gateway hits -> both transition to Confirmed with bypass_suspected = false.
    tracker.record_hit("Claude", None);
    tracker.record_hit("Codex", None);
    let snap_confirmed = tracker.snapshot_for_test(
        fs,
        home,
        vec![ide_root],
        &platform,
        PacSource::Services,
        true,
        false,
        true,
    );
    let claude_ok = app(&snap_confirmed, "claude-desktop");
    assert!(claude_ok.running);
    assert_eq!(claude_ok.status, CoverageStatus::Confirmed);
    assert_eq!(claude_ok.ai_requests, 1);
    assert!(!claude_ok.bypass_suspected);

    let codex_ok = app(&snap_confirmed, "codex-desktop");
    assert!(codex_ok.running);
    assert_eq!(codex_ok.status, CoverageStatus::Confirmed);
    assert_eq!(codex_ok.ai_requests, 1);
    assert!(!codex_ok.bypass_suspected);

    // Pure classification sanity checks across macOS + Windows + nested helper exclusion.
    assert_eq!(
        classify_running_process(
            "/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper"
        ),
        None
    );
    assert_eq!(
        classify_running_process("WindowsTerminal.exe"),
        Some("windows-terminal")
    );
    assert_eq!(classify_running_process("wezterm-gui.exe"), Some("wezterm"));
    assert_eq!(classify_running_process("alacritty.exe"), Some("alacritty"));
    assert_eq!(
        classify_running_process("/Applications/iTerm2.app/Contents/MacOS/iTerm2"),
        Some("iterm2")
    );
    assert_eq!(
        classify_running_process("/Applications/Warp.app/Contents/MacOS/stable"),
        Some("warp")
    );
    assert_eq!(zastava_lib::proxy::coverage::KNOWN_IDS.len(), 24);
}

#[test]
fn f06_terminal_opened_before_vs_after_cli_protection_enabled() {
    zastava_lib::sysproxy::force_os_dry_run();
    let fs = Arc::new(FakeFs::new());
    let home = PathBuf::from("/fake-term-home");
    fs.create_private_dir_all(Path::new("/System/Applications/Utilities/Terminal.app"))
        .unwrap();
    fs.create_private_dir_all(Path::new("/Applications/iTerm.app"))
        .unwrap();
    fs.create_private_dir_all(Path::new("/Applications/Ghostty.app"))
        .unwrap();
    fs.create_private_dir_all(Path::new("/Applications/Warp.app"))
        .unwrap();

    let platform = FakePlatform::new();
    let scanner = MockScanner::new(vec![
        RunningProcessSample {
            pid: 201,
            exe_path: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal".into(),
            started_at_ms: Some(900_000),
        },
        RunningProcessSample {
            pid: 202,
            exe_path: "/Applications/iTerm.app/Contents/MacOS/iTerm2".into(),
            started_at_ms: Some(950_000),
        },
        RunningProcessSample {
            pid: 203,
            exe_path: "/Applications/Ghostty.app/Contents/MacOS/ghostty".into(),
            started_at_ms: Some(1_500_000),
        },
    ]);

    let (clock, clock_fn) = clock_at(1_000_000);
    let tracker = CoverageTracker::with_process_scanner(
        clock_fn,
        Arc::new(CannedProbe(None)),
        Os::Macos,
        scanner.clone(),
    );
    tracker.set_gateway_addr("127.0.0.1:8899".parse().unwrap());
    tracker.set_cli_mode(CliMode::AiOnly);

    // 1. CLI protection OFF: running terminals report Off with no reopen hint.
    let snap_off = tracker.snapshot_for_test(
        fs.clone(),
        home.clone(),
        Vec::new(),
        &platform,
        PacSource::Services,
        true,
        false,
        true,
    );
    let term_off = app(&snap_off, "terminal");
    assert_eq!(term_off.category, "terminal");
    assert!(term_off.running);
    assert_eq!(term_off.status, CoverageStatus::Off);
    assert_eq!(term_off.needs_reopen_hint, None);

    let warp_off = app(&snap_off, "warp");
    assert!(warp_off.installed);
    assert!(!warp_off.running);
    assert_eq!(warp_off.status, CoverageStatus::Off);

    // 2. CLI protection transitions false -> true at t = 1_200_000 in default CliMode::AiOnly:
    //    Zastava does not touch shell profiles in AiOnly, so NO false-positive reopen hint.
    clock.store(1_200_000, Ordering::SeqCst);
    assert_eq!(tracker.sync_cli_protection_enabled(true), Some(1_200_000));
    let snap_ai_only = tracker.snapshot_for_test(
        fs.clone(),
        home.clone(),
        Vec::new(),
        &platform,
        PacSource::Services,
        true,
        true,
        true,
    );
    let term_ai_only = app(&snap_ai_only, "terminal");
    assert!(term_ai_only.running);
    assert_eq!(term_ai_only.status, CoverageStatus::Configured);
    assert_eq!(term_ai_only.needs_reopen_hint, None);
    assert!(
        !term_ai_only
            .manual_steps
            .contains(&"reopen_terminal".to_string())
    );

    // 3. Switch to CliMode::GlobalTerminal (facts re-read cleanly without advancing cli_enabled_at):
    //    pre-existing terminals started before 1_200_000 get the reopen hint; newer ones do not.
    tracker.set_cli_mode(CliMode::GlobalTerminal);
    clock.store(1_250_000, Ordering::SeqCst);
    let snap_enabled = tracker.snapshot_for_test(
        fs.clone(),
        home.clone(),
        Vec::new(),
        &platform,
        PacSource::Services,
        true,
        true,
        true,
    );

    let term_old = app(&snap_enabled, "terminal");
    assert!(term_old.running);
    assert_eq!(term_old.status, CoverageStatus::Configured);
    assert_eq!(
        term_old.needs_reopen_hint.as_deref(),
        Some(TERMINAL_REOPEN_HINT)
    );

    let iterm_old = app(&snap_enabled, "iterm2");
    assert!(iterm_old.running);
    assert_eq!(
        iterm_old.needs_reopen_hint.as_deref(),
        Some(TERMINAL_REOPEN_HINT)
    );

    // Ghostty started at 1_500_000 >= 1_200_000 -> no reopen hint!
    let ghostty_new = app(&snap_enabled, "ghostty");
    assert!(ghostty_new.running);
    assert_eq!(ghostty_new.status, CoverageStatus::Configured);
    assert_eq!(ghostty_new.needs_reopen_hint, None);

    // 4. User reopens Terminal.app at t = 1_600_000 -> hint clears.
    clock.store(1_600_000, Ordering::SeqCst);
    scanner.set_samples(vec![RunningProcessSample {
        pid: 301,
        exe_path: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal".into(),
        started_at_ms: Some(1_600_000),
    }]);
    tracker.invalidate_running_cache();
    let snap_reopened = tracker.snapshot_for_test(
        fs,
        home,
        Vec::new(),
        &platform,
        PacSource::Services,
        true,
        true,
        true,
    );
    let term_reopened = app(&snap_reopened, "terminal");
    assert!(term_reopened.running);
    assert_eq!(term_reopened.status, CoverageStatus::Configured);
    assert_eq!(term_reopened.needs_reopen_hint, None);
}

#[test]
fn f06_running_browser_in_needing_restart_sets_needs_reopen_hint() {
    zastava_lib::sysproxy::force_os_dry_run();
    let fs = Arc::new(FakeFs::new());
    let home = PathBuf::from("/fake-browser-home");
    let chrome_prefs = home
        .join("Library")
        .join("Application Support")
        .join("Google/Chrome/Default/Preferences");
    fs.put(&chrome_prefs, b"{}", 0o600);

    let platform = FakePlatform::new();
    seed_wifi_pac(&platform, "http://127.0.0.1:8899/proxy.pac", true);
    platform.set_effective_pac(None, false);

    let ps = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome\n";
    let (_, clock) = clock_at(2_000_000);
    let scanner = MockScanner::new(vec![RunningProcessSample {
        pid: 401,
        exe_path: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome".into(),
        started_at_ms: Some(1_900_000),
    }]);
    let tracker = CoverageTracker::with_process_scanner(
        clock,
        Arc::new(CannedProbe(Some(ps.to_string()))),
        Os::Macos,
        scanner,
    );
    tracker.set_gateway_addr("127.0.0.1:8899".parse().unwrap());

    let snap = tracker.snapshot_for_test(
        fs.clone(),
        home.clone(),
        Vec::new(),
        &platform,
        PacSource::Services,
        true,
        false,
        true,
    );
    assert_eq!(
        snap.browsers_needing_restart,
        vec!["Google Chrome".to_string()]
    );
    let browsers = app(&snap, "browsers");
    assert!(browsers.running);
    assert_eq!(
        browsers.needs_reopen_hint.as_deref(),
        Some(BROWSER_RESTART_HINT)
    );

    // Once Chrome Preferences has our PAC and facts refresh, hint clears.
    fs.put(
        &chrome_prefs,
        br#"{"proxy":{"mode":"pac_script","pac_url":"http://127.0.0.1:8899/proxy.pac"}}"#,
        0o600,
    );
    let snap_ok = tracker.snapshot_for_test(
        fs,
        home,
        Vec::new(),
        &platform,
        PacSource::Services,
        true,
        false,
        true,
    );
    assert!(snap_ok.browsers_needing_restart.is_empty());
    assert!(app(&snap_ok, "browsers").running);
    assert_eq!(app(&snap_ok, "browsers").needs_reopen_hint, None);
}

#[test]
fn f06_process_scan_cache_ttl_and_invalidation() {
    zastava_lib::sysproxy::force_os_dry_run();
    let fs = Arc::new(FakeFs::new());
    let home = PathBuf::from("/fake-cache-home");
    let platform = FakePlatform::new();

    let scanner = MockScanner::new(vec![RunningProcessSample {
        pid: 501,
        exe_path: "/Applications/kitty.app/Contents/MacOS/kitty".into(),
        started_at_ms: Some(1_000_000),
    }]);
    let (clock, clock_fn) = clock_at(10_000_000);
    let tracker = CoverageTracker::with_process_scanner(
        clock_fn,
        Arc::new(CannedProbe(None)),
        Os::Macos,
        scanner.clone(),
    );
    tracker.set_gateway_addr("127.0.0.1:8899".parse().unwrap());

    let snap1 = tracker.snapshot_for_test(
        fs.clone(),
        home.clone(),
        Vec::new(),
        &platform,
        PacSource::Services,
        true,
        true,
        false,
    );
    assert_eq!(scanner.call_count(), 1);
    assert!(app(&snap1, "kitty").running);

    // Within 15s TTL (even with force=true for facts), process scan stays cached.
    clock.fetch_add(14_999, Ordering::SeqCst);
    scanner.set_samples(vec![]);
    let snap2 = tracker.snapshot_for_test(
        fs.clone(),
        home.clone(),
        Vec::new(),
        &platform,
        PacSource::Services,
        true,
        true,
        true,
    );
    assert_eq!(scanner.call_count(), 1);
    assert!(app(&snap2, "kitty").running);

    // Past 15s TTL -> refreshes automatically.
    clock.fetch_add(2, Ordering::SeqCst);
    let snap3 = tracker.snapshot_for_test(
        fs.clone(),
        home.clone(),
        Vec::new(),
        &platform,
        PacSource::Services,
        true,
        true,
        false,
    );
    assert_eq!(scanner.call_count(), 2);
    assert!(!app(&snap3, "kitty").running);

    // Explicit invalidation refreshes immediately within TTL.
    scanner.set_samples(vec![RunningProcessSample {
        pid: 502,
        exe_path: "/Applications/Alacritty.app/Contents/MacOS/alacritty".into(),
        started_at_ms: Some(10_015_001),
    }]);
    tracker.invalidate_running_cache();
    let snap4 = tracker.snapshot_for_test(
        fs,
        home,
        Vec::new(),
        &platform,
        PacSource::Services,
        true,
        true,
        false,
    );
    assert_eq!(scanner.call_count(), 3);
    assert!(app(&snap4, "alacritty").running);

    // JSON contract & backward compatibility.
    let json = serde_json::to_value(app(&snap4, "alacritty")).unwrap();
    assert_eq!(json["category"], "terminal");
    assert_eq!(json["running"], true);
    let mut legacy = json.clone();
    legacy.as_object_mut().unwrap().remove("running");
    legacy.as_object_mut().unwrap().remove("needs_reopen_hint");
    let parsed: AppCoverageItem = serde_json::from_value(legacy).unwrap();
    assert!(!parsed.running);
    assert_eq!(parsed.needs_reopen_hint, None);
}

#[test]
fn f06_zero_regression_windows_vpn_advisory_and_direct_vpn_compat_hint() {
    zastava_lib::sysproxy::force_os_dry_run();
    let fs = Arc::new(FakeFs::new());
    let home = PathBuf::from("/fake-compat-home");
    let platform = FakePlatform::new();

    let (_, clock) = clock_at(5_000_000);
    let tracker = CoverageTracker::with_process_scanner(
        clock,
        Arc::new(CannedProbe(None)),
        Os::Windows,
        MockScanner::new(Vec::new()),
    );
    tracker.set_gateway_addr("127.0.0.1:8899".parse().unwrap());

    let snap_compat = tracker.snapshot_for_test_with_compat(
        fs.clone(),
        home.clone(),
        Vec::new(),
        &platform,
        PacSource::Inet,
        true,
        false,
        true,
        false,
        true,
        true,
    );
    assert!(snap_compat.direct_vpn_compat_hint);
    assert_eq!(snap_compat.windows_vpn_advisory, None);

    let snap_split = tracker.snapshot_for_test_with_compat(
        fs,
        home,
        Vec::new(),
        &platform,
        PacSource::Inet,
        true,
        false,
        true,
        true,
        true,
        true,
    );
    assert!(!snap_split.direct_vpn_compat_hint);

    // Windows VPN advisory classifier remains intact.
    let adv = classify_windows_vpn_advisory(
        &[AdapterInfo {
            friendly_name: "AmneziaVPN".into(),
            description: "AmneziaWintun".into(),
            adapter_name: "{amnezia}".into(),
            if_type: 131,
            is_up: true,
            ipv4_addrs: Vec::new(),
            ipv6_addrs: Vec::new(),
            dns_servers: Vec::new(),
        }],
        false,
        true,
    )
    .expect("expected windows vpn advisory");
    assert_eq!(adv.adapters, vec!["AmneziaVPN".to_string()]);
    assert!(adv.wininet_heal_suspended);
    assert!(adv.summary.is_some());
}
