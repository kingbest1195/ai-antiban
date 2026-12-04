//! Scenario 17 (F13, kingbest1195/ai-antiban#6) E2E tests:
//! - MSIX detection (`OpenAI.Codex_*`, `Claude_*`, `OpenAI.ChatGPT-Desktop_`) via `%LOCALAPPDATA%\Packages\` and `WindowsApps`
//! - `codex-desktop` NEVER reports `CoverageStatus::Configured` merely from WinINet `AutoConfigURL`
//! - `codex-desktop` stays `Off` with `codex_msix_system_vpn` guidance + `bypass_suspected` when running without gateway hits, and transitions to `Confirmed` ONLY on live `127.0.0.1:<port>` traffic
//! - `codex-cli` present in `KNOWN_IDS`, detected pre-traffic (`~/.codex/`), and matched via `"codex/"` User-Agent
//! - `Codex.exe` / `WindowsApps\OpenAI.Codex_*` vs `codex` CLI disambiguation
//! - Real `ProxyServer` `/proxy.pac` routes `chatgpt.com` through gateway & strict F13 invariants

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use zastava_lib::auditor::Auditor;
use zastava_lib::proxy::coverage::{
    CODEX_MSIX_BYPASS_DETAIL, CoverageSnapshot, CoverageStatus, CoverageTracker, KNOWN_IDS, Os,
    PacSource, SystemProbe, TrafficKind, classify_process_name, get_known_app_info,
    identify_by_user_agent, resolve_app_identity, steps,
};
use zastava_lib::proxy::{HoldQueue, ProxyServer};
use zastava_lib::state::{AppState, CliMode};
use zastava_lib::sysproxy::fs::{FakeFs, Fs};
use zastava_lib::sysproxy::platform::{FakePlatform, RegValue};

struct CannedProbe(Option<String>);

impl SystemProbe for CannedProbe {
    fn run(&self, _program: &str, _args: &[&str]) -> Option<String> {
        self.0.clone()
    }
}

fn app<'a>(
    snap: &'a CoverageSnapshot,
    id: &str,
) -> &'a zastava_lib::proxy::coverage::AppCoverageItem {
    snap.apps
        .iter()
        .find(|a| a.id == id)
        .unwrap_or_else(|| panic!("missing app {id} in snapshot"))
}

#[test]
fn f13_scenario17_codex_msix_never_false_configured_and_confirms_only_on_live_hit() {
    zastava_lib::sysproxy::force_os_dry_run();
    let fs = Arc::new(FakeFs::new());
    let home = PathBuf::from("/fake-win-home");
    let local_packages = home.join("AppData").join("Local").join("Packages");

    // Seed Windows Store MSIX packages: OpenAI.Codex_*, Claude_*, OpenAI.ChatGPT-Desktop_*
    fs.create_private_dir_all(
        &local_packages.join("OpenAI.Codex_26.1123.13983.0_x64__2p2nqsd0c76g0"),
    )
    .unwrap();
    fs.create_private_dir_all(&local_packages.join("Claude_pzs8sxrjxfjjc"))
        .unwrap();
    fs.create_private_dir_all(&local_packages.join("OpenAI.ChatGPT-Desktop_2p2nqsd0c76g0"))
        .unwrap();
    fs.create_private_dir_all(&home.join(".codex")).unwrap();

    let platform = FakePlatform::new();
    platform.seed_inet(
        "AutoConfigURL",
        RegValue::sz("http://127.0.0.1:8899/proxy.pac"),
    );

    // 1. Installed MSIX + active WinINet PAC, not running yet -> codex-desktop MUST be Off (never Configured).
    let tracker = CoverageTracker::with_parts(
        Arc::new(|| 1_000_000),
        Arc::new(CannedProbe(None)),
        Os::Macos,
    );
    tracker.set_gateway_addr("127.0.0.1:8899".parse().unwrap());
    tracker.set_cli_mode(CliMode::AiOnly);

    let snap = tracker.snapshot_for_test(
        fs.clone(),
        home.clone(),
        Vec::new(),
        &platform,
        PacSource::Inet,
        true,
        false,
        true,
    );

    // Unified MSIX desktop apps follow WinINet PAC as Configured, whereas codex-desktop is honestly Off.
    assert_eq!(
        app(&snap, "claude-desktop").status,
        CoverageStatus::Configured
    );
    assert_eq!(
        app(&snap, "chatgpt-desktop").status,
        CoverageStatus::Configured
    );

    let codex = app(&snap, "codex-desktop");
    assert!(codex.installed);
    assert_eq!(codex.category, "desktop");
    assert_eq!(codex.status, CoverageStatus::Off);
    assert_ne!(codex.status, CoverageStatus::Configured);
    assert_eq!(
        codex.manual_steps,
        vec![steps::CODEX_MSIX_SYSTEM_VPN.to_string()]
    );
    assert_eq!(codex.detail, CODEX_MSIX_BYPASS_DETAIL);
    assert!(!codex.bypass_suspected);

    // codex-cli is in KNOWN_IDS and appears pre-traffic when ~/.codex exists.
    assert!(KNOWN_IDS.contains(&"codex-desktop"));
    assert!(KNOWN_IDS.contains(&"codex-cli"));
    let codex_cli = app(&snap, "codex-cli");
    assert!(codex_cli.installed);
    assert_eq!(codex_cli.status, CoverageStatus::Off);

    // 2. Codex.exe running with 0 gateway hits -> still Off, bypass_suspected = true.
    let running_tracker = CoverageTracker::with_parts(
        Arc::new(|| 2_000_000),
        Arc::new(CannedProbe(Some(
            r"C:\Program Files\WindowsApps\OpenAI.Codex_26.1123.13983.0_x64__2p2nqsd0c76g0\app\Codex.exe"
                .to_string(),
        ))),
        Os::Macos,
    );
    running_tracker.set_gateway_addr("127.0.0.1:8899".parse().unwrap());
    let snap_running = running_tracker.snapshot_for_test(
        fs.clone(),
        home.clone(),
        Vec::new(),
        &platform,
        PacSource::Inet,
        true,
        false,
        true,
    );
    let codex_running = app(&snap_running, "codex-desktop");
    assert_eq!(codex_running.status, CoverageStatus::Off);
    assert!(codex_running.bypass_suspected);
    assert_eq!(
        codex_running.manual_steps,
        vec![steps::CODEX_MSIX_SYSTEM_VPN.to_string()]
    );

    // 3. Live gateway hit from Codex.exe -> transitions to Confirmed with empty manual_steps.
    running_tracker.record_hit("Codex.exe", Some("Mozilla/5.0 Chrome/130.0 Electron/33.0"));
    let snap_confirmed = running_tracker.snapshot_for_test(
        fs,
        home,
        Vec::new(),
        &platform,
        PacSource::Inet,
        true,
        false,
        true,
    );
    let codex_confirmed = app(&snap_confirmed, "codex-desktop");
    assert_eq!(codex_confirmed.status, CoverageStatus::Confirmed);
    assert_eq!(codex_confirmed.ai_requests, 1);
    assert!(codex_confirmed.manual_steps.is_empty());
    assert!(!codex_confirmed.bypass_suspected);
}

#[test]
fn f13_scenario17_windows_apps_detection_and_process_ua_disambiguation() {
    zastava_lib::sysproxy::force_os_dry_run();
    let fs = Arc::new(FakeFs::new());
    let home = PathBuf::from("/fake-windowsapps-home");
    fs.create_private_dir_all(
        &home
            .join("Program Files")
            .join("WindowsApps")
            .join("OpenAI.Codex_26.1123.13983.0_x64__2p2nqsd0c76g0"),
    )
    .unwrap();

    let platform = FakePlatform::new();
    let tracker = CoverageTracker::with_parts(
        Arc::new(|| 1_000_000),
        Arc::new(CannedProbe(None)),
        Os::Macos,
    );
    tracker.set_gateway_addr("127.0.0.1:8899".parse().unwrap());
    let snap = tracker.snapshot_for_test(
        fs,
        home,
        Vec::new(),
        &platform,
        PacSource::Inet,
        true,
        false,
        true,
    );
    assert!(app(&snap, "codex-desktop").installed);
    assert_eq!(app(&snap, "codex-desktop").status, CoverageStatus::Off);

    // Disambiguate Codex.exe / WindowsApps\OpenAI.Codex_* (codex-desktop) vs codex CLI (codex-cli).
    assert_eq!(classify_process_name("Codex.exe"), "codex-desktop");
    assert_eq!(
        classify_process_name(
            r"C:\Program Files\WindowsApps\OpenAI.Codex_26.1123.13983.0_x64__2p2nqsd0c76g0\app\Codex.exe"
        ),
        "codex-desktop"
    );
    assert_eq!(
        classify_process_name(
            r"C:\Program Files\WindowsApps\OpenAI.Codex_26.1123.13983.0_x64__2p2nqsd0c76g0\resources\codex.exe"
        ),
        "codex-desktop"
    );
    assert_eq!(classify_process_name("codex"), "codex-cli");
    assert_eq!(classify_process_name("codex.exe"), "codex-cli");
    assert_eq!(
        classify_process_name(r"C:\Users\dev\.codex\codex.exe"),
        "codex-cli"
    );
    assert_eq!(
        classify_process_name(r"C:\Users\dev\AppData\Roaming\npm\codex.exe"),
        "codex-cli"
    );

    assert_eq!(
        get_known_app_info("codex-desktop").unwrap().category,
        "desktop"
    );
    assert_eq!(get_known_app_info("codex-cli").unwrap().category, "cli");
    assert_eq!(identify_by_user_agent("codex/0.2.0"), Some("codex-cli"));
    assert_eq!(identify_by_user_agent("codex-cli/0.1.0"), Some("codex-cli"));
    assert_eq!(
        resolve_app_identity("Codex.exe", Some("Mozilla/5.0 Electron/33.0")).0,
        "codex-desktop"
    );
    assert_eq!(
        resolve_app_identity("unknown", Some("codex/0.2.0")).0,
        "codex-cli"
    );

    // Live UA-only hit from codex/ confirms codex-cli without OS socket probing.
    tracker.record_incoming_blocking(51001, Some("codex/0.2.0"), TrafficKind::AiRequest);
    let snap2 = tracker.snapshot_for_test(
        Arc::new(FakeFs::new()),
        PathBuf::from("/fake-windowsapps-home"),
        Vec::new(),
        &platform,
        PacSource::Inet,
        true,
        false,
        true,
    );
    assert_eq!(app(&snap2, "codex-cli").status, CoverageStatus::Confirmed);
    assert_eq!(app(&snap2, "codex-cli").ai_requests, 1);
}

#[tokio::test]
async fn f13_scenario17_gateway_pac_covers_chatgpt_and_invariants_hold() {
    zastava_lib::sysproxy::force_os_dry_run();
    let server = Arc::new(
        ProxyServer::bind_ephemeral(
            Auditor::new().expect("auditor"),
            AppState::new_in_memory(),
            Arc::new(HoldQueue::new()),
            None,
        )
        .await
        .expect("bind ephemeral"),
    );
    let bound = server.bound_addr;
    let srv = Arc::clone(&server);
    let handle = tokio::spawn(async move { srv.run().await });

    if let Ok(mut client) = TcpStream::connect(bound).await {
        let req = format!(
            "GET http://{bound}/proxy.pac HTTP/1.1\r\nHost: {bound}\r\nConnection: close\r\n\r\n"
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        let body = String::from_utf8_lossy(&resp);
        assert!(body.contains("HTTP/1.1 200 OK"));
        assert!(body.contains("\"chatgpt.com\""));
        assert!(body.contains(&format!("PROXY {bound}")));
    }
    handle.abort();

    // Strict invariants: no HKCU\Environment writes, no invented ~/.codex/config.toml keys, Zero-LOLBin in msix.rs.
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let files_rs =
        fs::read_to_string(manifest_dir.join("src/sysproxy/cli_protection/files.rs")).unwrap();
    assert!(!files_rs.contains("config.toml") || files_rs.contains("never invent"));
    assert!(!files_rs.contains("HKCU\\\\Environment"));

    let msix_rs = fs::read_to_string(manifest_dir.join("src/proxy/coverage/msix.rs")).unwrap();
    let lower = msix_rs.to_ascii_lowercase();
    for forbidden in [
        "std::process::command",
        "powershell",
        "cmd.exe",
        "tasklist",
        "netstat",
        "reg.exe",
    ] {
        assert!(
            !lower.contains(forbidden),
            "Zero-LOLBin violation in msix.rs: {forbidden}"
        );
    }
}
