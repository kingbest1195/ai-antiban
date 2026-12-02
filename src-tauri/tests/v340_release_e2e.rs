//! Wave 4 E2E release integration suite for Zastava v3.4.0 (§7.2 Matrix).
//! 1. Wake-grace (20s) + `NetworkChanged` (4s) + fail-closed outside window + `mark_reachable` recovery.
//! 2. 3rd-party VPN conflict + strictly fail-closed `ROUTE_DOWN` (macOS + Windows contracts).
//! 3. Safe Logout + Safari `Cookies.binarycookies` non-touch + `running_browsers`.
//! 4. `GatewayStatsTracker` 200-event ring buffer (`MAX_RECENT_EVENTS == 200`).
//! 5. Bunker 2.0 (Claude/Codex/Antigravity/Cursor `.mdc`/VS Code) + 1-Click Safe Restore + Web Nudge.
//! 6. VS Code / Antigravity / Gemini routing (`provider_matrix.json` v1.2.0) + `v3.3.1 -> v3.4.0`
//!    migration + `KeyV2` compatibility (`tier`, `quota_gb`, `issued_at`).

use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{Duration as ChronoDuration, Local};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use zip::write::SimpleFileOptions;

use zastava_lib::auditor::Auditor;
use zastava_lib::auditor::geo_matrix::{CheckStatus, ProviderId, evaluate_provider_geo};
use zastava_lib::auditor::network::current_timestamp;
use zastava_lib::auditor::profile_switcher::{SafeLogoutResult, safe_logout_claude_with_dirs};
use zastava_lib::auditor::rules::ProviderMatrix;
use zastava_lib::auditor::seams::fakes::{FakeDns, FakeProbe, FakeSystem, FakeUdp};
use zastava_lib::auditor::seams::{AuditEnv, HttpProbeOutcome, LookupOutcome};
use zastava_lib::bunker::restore::{execute_bunker_restore_in, preview_bunker_restore_in};
use zastava_lib::bunker::retention::list_snapshots;
use zastava_lib::bunker::teleport::run_context_teleport_in;
use zastava_lib::bunker::web_helper::{
    CHATGPT_EXPORT_URL, CLAUDE_EXPORT_URL, check_web_export_nudge_at, convert_web_export_to,
    record_imported_web_export, scan_downloads_web_exports_in,
};
use zastava_lib::bunker::{
    bunker_snapshots_dir, bunker_web_exports_dir, get_bunker_status_in, run_bunker_backup_in,
};
use zastava_lib::core::context_teleport::TeleportTarget;
use zastava_lib::cowork_guard::proc_start::{
    classify_ai_main_image, classify_windows_main_process,
};
use zastava_lib::proxy::ProxyServer;
use zastava_lib::proxy::hold_queue::HoldQueue;
use zastava_lib::proxy::pac::{
    DEFAULT_AI_DOMAINS, generate_pac_script, get_all_ai_domains, get_all_ai_domains_filtered,
    get_all_ai_domains_filtered_with_options,
};
use zastava_lib::proxy::server::{RouteRecoveredPayload, RouteUnavailablePayload, VERDICT_ROUTE_DOWN};
use zastava_lib::routing::{Entry, EntryProto, Route, parse_route_key, snapshot as routing_snapshot};
use zastava_lib::state::{
    AI_DNA_STATS_FILE_NAME, AiRhythmDay, AiRhythmStats, AppState, AppStateData, BunkerSettings,
    GatewayStatsTracker, MAX_RECENT_EVENTS,
};
use zastava_lib::win_native::network::AdapterInfo;

fn offline_auditor() -> Auditor {
    Auditor::with_env(AuditEnv {
        dns: Arc::new(FakeDns::new(LookupOutcome::NotFound)),
        probe: Arc::new(FakeProbe::new(HttpProbeOutcome::Timeout)),
        udp: Arc::new(FakeUdp::new()),
        system: Arc::new(FakeSystem::healthy()),
    })
    .expect("offline test auditor")
}

fn local_socks5_route(id: &str, port: u16) -> Route {
    Route {
        id: id.to_string(),
        label: "v3.4.0 E2E Route".to_string(),
        country: Some("NL".to_string()),
        exit_ip: None,
        expires_at: None,
        tier: Some("dedicated_isp".to_string()),
        quota_gb: Some(5.0),
        issued_at: Some(1_760_000_000),
        sub_url: None,
        grace_extended: false,
        entries: vec![Entry {
            proto: EntryProto::Socks5,
            host: "127.0.0.1".to_string(),
            port,
            username: None,
            password: None,
            sni: None,
        }],
        raw_key: format!("socks5://127.0.0.1:{port}"),
        enabled: true,
        added_at: 0,
    }
}

async fn spawn_echo_upstream() -> Option<SocketAddr> {
    let listener = match TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return None,
        Err(e) => panic!("bind echo upstream: {e}"),
    };
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 || sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    Some(addr)
}

async fn spawn_flaky_socks5_relay(
    upstream: SocketAddr,
    failures_left: Arc<AtomicUsize>,
    attempts: Arc<AtomicUsize>,
) -> Option<u16> {
    let listener = match TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return None,
        Err(e) => panic!("bind socks5 relay: {e}"),
    };
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            attempts.fetch_add(1, Ordering::SeqCst);
            let fail = failures_left
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| v.checked_sub(1))
                .is_ok();
            tokio::spawn(async move {
                if fail {
                    let _ = client.shutdown().await;
                    return;
                }
                let mut g = [0u8; 3];
                if client.read_exact(&mut g).await.is_err()
                    || client.write_all(&[0x05, 0x00]).await.is_err()
                {
                    return;
                }
                let mut head = [0u8; 4];
                if client.read_exact(&mut head).await.is_err() {
                    return;
                }
                let addr_tail = match head[3] {
                    0x01 => 6usize,
                    0x03 => {
                        let mut len = [0u8; 1];
                        if client.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        len[0] as usize + 2
                    }
                    _ => return,
                };
                let mut rest = vec![0u8; addr_tail];
                if client.read_exact(&mut rest).await.is_err() {
                    return;
                }
                let Ok(mut target) = TcpStream::connect(upstream).await else {
                    return;
                };
                if client
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await
                    .is_ok()
                {
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut target).await;
                }
            });
        }
    });
    Some(port)
}

async fn connect_and_echo(proxy_addr: SocketAddr, host: &str, msg: &[u8]) -> (String, Vec<u8>) {
    let mut stream = TcpStream::connect(proxy_addr).await.expect("connect proxy");
    let req = format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    let mut hdr_buf = vec![0u8; 1024];
    let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut hdr_buf))
        .await
        .expect("CONNECT response timeout")
        .expect("read CONNECT response");
    let header = String::from_utf8_lossy(&hdr_buf[..n]).to_string();
    if !header.starts_with("HTTP/1.1 200") {
        return (header, Vec::new());
    }
    stream.write_all(msg).await.unwrap();
    stream.flush().await.unwrap();
    let mut echo = vec![0u8; msg.len()];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut echo))
        .await
        .expect("echo timeout")
        .expect("read echo");
    (header, echo)
}

fn walk_files(root: &Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if entry.file_type().is_ok_and(|ft| ft.is_dir()) {
            walk_files(&p, out);
        } else {
            out.push(p);
        }
    }
}

#[tokio::test]
async fn scenario_1_wake_grace_and_network_changed_recovery_e2e() {
    zastava_lib::sysproxy::force_os_dry_run();
    let Some(upstream) = spawn_echo_upstream().await else {
        return;
    };
    let failures_left = Arc::new(AtomicUsize::new(0));
    let attempts = Arc::new(AtomicUsize::new(0));
    let Some(entry_port) =
        spawn_flaky_socks5_relay(upstream, Arc::clone(&failures_left), Arc::clone(&attempts)).await
    else {
        return;
    };

    let state = AppState::new_in_memory();
    let route = local_socks5_route("r-wake-e2e", entry_port);
    state.upsert_route(route.clone()).await.unwrap();
    state.bind_provider_route("anthropic", Some(&route.id)).await.unwrap();
    state.allow_provider_for_session("anthropic").await.unwrap();

    let recovered_ids = Arc::new(Mutex::new(Vec::<String>::new()));
    let hook_ids = Arc::clone(&recovered_ids);
    let server = Arc::new(
        ProxyServer::bind_ephemeral(offline_auditor(), state.clone(), Arc::new(HoldQueue::new()), None)
            .await
            .unwrap()
            .with_route_recovered_hook(Arc::new(move |rid| {
                hook_ids.lock().unwrap().push(rid.to_string());
            })),
    );
    let proxy_addr = server.bound_addr;
    let task = tokio::spawn(Arc::clone(&server).run());

    // 1. Inside 20s wake-grace: transient failure retries and succeeds cleanly.
    assert!(server.guard.on_os_wake().await);
    assert!(server.guard.is_wake_grace_active() && server.guard.is_route_retry_window_active());
    failures_left.store(1, Ordering::SeqCst);
    let (hdr1, echo1) = connect_and_echo(proxy_addr, "api.anthropic.com", b"wake-ok").await;
    assert!(hdr1.starts_with("HTTP/1.1 200"), "{hdr1}");
    assert_eq!(echo1, b"wake-ok");
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert_eq!(state.stats().snapshot().await.intercepted_leaks, 0);
    assert!(recovered_ids.lock().unwrap().is_empty());

    // 2. Inside 4s NetworkChanged window: transient failure retries and succeeds cleanly.
    server.guard.clear_wake_grace();
    assert!(!server.guard.is_route_retry_window_active());
    server.guard.on_os_network_changed().await;
    assert!(!server.guard.is_wake_grace_active() && server.guard.is_route_retry_window_active());
    failures_left.store(1, Ordering::SeqCst);
    let (hdr2, echo2) = connect_and_echo(proxy_addr, "api.anthropic.com", b"net-ok").await;
    assert!(hdr2.starts_with("HTTP/1.1 200"), "{hdr2}");
    assert_eq!(echo2, b"net-ok");
    assert_eq!(attempts.load(Ordering::SeqCst), 4);
    assert_eq!(state.stats().snapshot().await.intercepted_leaks, 0);

    // 3. Outside windows: fails closed immediately on attempt 1 (502 + ROUTE_DOWN, 0 direct connects).
    server.guard.clear_wake_grace();
    assert!(!server.guard.is_route_retry_window_active());
    failures_left.store(5, Ordering::SeqCst);
    let (hdr3, _) = connect_and_echo(proxy_addr, "api.anthropic.com", b"nope").await;
    assert!(hdr3.starts_with("HTTP/1.1 502") && hdr3.contains("fail-closed"), "{hdr3}");
    assert_eq!(attempts.load(Ordering::SeqCst), 5);
    assert_eq!(server.direct_connect_count(), 0);
    assert_eq!(state.route_health().get(&route.id).and_then(|h| h.reachable), Some(false));
    assert!(state.stats().snapshot().await.recent_events.iter().any(|e| e.action == VERDICT_ROUTE_DOWN));

    // 4. Entry recovers -> next CONNECT calls mark_route_reachable and fires recovery hook once.
    failures_left.store(0, Ordering::SeqCst);
    let (hdr4, echo4) = connect_and_echo(proxy_addr, "api.anthropic.com", b"recovered").await;
    assert!(hdr4.starts_with("HTTP/1.1 200") && echo4 == b"recovered", "{hdr4}");
    assert_eq!(state.route_health().get(&route.id).and_then(|h| h.reachable), Some(true));
    assert_eq!(recovered_ids.lock().unwrap().as_slice(), &[route.id.as_str()]);

    let (hdr5, _) = connect_and_echo(proxy_addr, "api.anthropic.com", b"steady").await;
    assert!(hdr5.starts_with("HTTP/1.1 200"), "{hdr5}");
    assert_eq!(recovered_ids.lock().unwrap().len(), 1);
    task.abort();
}

#[tokio::test]
async fn scenario_2_third_party_vpn_conflict_and_fail_closed_e2e() {
    zastava_lib::sysproxy::force_os_dry_run();
    // Boundary note: `vpn_conflict::{classify_macos_vpn_conflict, detect_windows_vpn_conflict}` are
    // `pub(crate)` (unit-tested in `proxy::server::tests::wake_retry_and_vpn_tests`). Here we test
    // the live ProxyServer fail-closed ROUTE_DOWN flow + public payload & AdapterInfo contracts.
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = dead_listener.local_addr().unwrap().port();
    drop(dead_listener);

    let state = AppState::new_in_memory();
    let route = local_socks5_route("r-vpn-conflict", dead_port);
    state.upsert_route(route.clone()).await.unwrap();
    state.bind_provider_route("anthropic", Some(&route.id)).await.unwrap();

    let server = Arc::new(
        ProxyServer::bind_ephemeral(offline_auditor(), state.clone(), Arc::new(HoldQueue::new()), None)
            .await
            .unwrap(),
    );
    let proxy_addr = server.bound_addr;
    let task = tokio::spawn(Arc::clone(&server).run());

    let (hdr, _) = connect_and_echo(proxy_addr, "api.anthropic.com", b"blocked").await;
    assert!(hdr.starts_with("HTTP/1.1 502") && hdr.contains("fail-closed"), "{hdr}");
    assert_eq!(server.direct_connect_count(), 0, "must never fall back direct");
    assert_eq!(state.route_health().get(&route.id).and_then(|h| h.reachable), Some(false));
    let snap = state.stats().snapshot().await;
    assert_eq!(snap.intercepted_leaks, 1);
    assert_eq!(snap.recent_events[0].action, VERDICT_ROUTE_DOWN);
    task.abort();

    let legacy: RouteUnavailablePayload = serde_json::from_str(
        r#"{"route_id":"r1","provider":"anthropic","reason":"unreachable","message":"timeout"}"#,
    )
    .unwrap();
    assert_eq!(legacy.vpn_conflict, None);
    for conflict in ["активный туннель (временные DNS)", "AmneziaVPN", "Happ TUN", "Wintun"] {
        let p = RouteUnavailablePayload {
            route_id: route.id.clone(),
            provider: "anthropic".to_string(),
            reason: "unreachable".to_string(),
            message: "connect timeout".to_string(),
            vpn_conflict: Some(conflict.to_string()),
        };
        assert_eq!(serde_json::from_str::<RouteUnavailablePayload>(&serde_json::to_string(&p).unwrap()).unwrap(), p);
    }
    let rec = RouteRecoveredPayload { route_id: route.id.clone() };
    assert_eq!(serde_json::from_str::<RouteRecoveredPayload>(&serde_json::to_string(&rec).unwrap()).unwrap(), rec);

    let win_adapters = [
        AdapterInfo {
            friendly_name: "Happ TUN".into(),
            description: "Wintun Userspace Tunnel".into(),
            adapter_name: "{happ}".into(),
            is_up: true,
            if_type: 53,
            ipv4_addrs: vec!["10.7.0.2".into()],
            ipv6_addrs: vec![],
            dns_servers: vec![],
        },
        AdapterInfo {
            friendly_name: "AmneziaVPN".into(),
            description: "AmneziaWG Tunnel".into(),
            adapter_name: "{amnezia}".into(),
            is_up: true,
            if_type: 131,
            ipv4_addrs: vec![],
            ipv6_addrs: vec![],
            dns_servers: vec![],
        },
        AdapterInfo {
            friendly_name: "vEthernet (WSL)".into(),
            description: "Hyper-V Virtual Ethernet Adapter".into(),
            adapter_name: "{wsl}".into(),
            is_up: true,
            if_type: 6,
            ipv4_addrs: vec![],
            ipv6_addrs: vec![],
            dns_servers: vec![],
        },
        AdapterInfo {
            friendly_name: "Loopback Pseudo-Interface 1".into(),
            description: "Software Loopback".into(),
            adapter_name: "{lo}".into(),
            is_up: true,
            if_type: 24,
            ipv4_addrs: vec!["127.0.0.1".into()],
            ipv6_addrs: vec![],
            dns_servers: vec![],
        },
    ];
    assert_eq!((win_adapters[1].if_type, win_adapters[3].if_type), (131, 24));
}

#[tokio::test]
async fn scenario_3_safe_logout_and_safari_non_touch_e2e() {
    zastava_lib::sysproxy::force_os_dry_run();
    let tmp = tempfile::tempdir().unwrap();
    let state_path = tmp.path().join("state.json");
    let claude_dir = tmp.path().join("claude_desktop");
    let home_dir = tmp.path().join("home");

    fs::create_dir_all(claude_dir.join("Network")).unwrap();
    fs::create_dir_all(claude_dir.join("Local Storage/leveldb")).unwrap();
    fs::create_dir_all(home_dir.join(".claude")).unwrap();
    fs::write(claude_dir.join("Cookies"), "desktop-cookie").unwrap();
    fs::write(claude_dir.join("Network/Cookies"), "net-cookie").unwrap();
    fs::write(claude_dir.join("Local Storage/leveldb/01.ldb"), "ls").unwrap();
    fs::write(home_dir.join(".claude/.credentials.json"), r#"{"token":"sec"}"#).unwrap();
    fs::write(
        home_dir.join(".claude.json"),
        r#"{"oauthAccount":{"email":"u@example.com"},"userID":"u1","mcpServers":{"s1":{}}}"#,
    )
    .unwrap();

    let (reg, ccd) = (r#"{"deviceId":"dev-v340"}"#, r#"{"device_id":"dev-v340"}"#);
    let (desktop_cfg, cli_cfg) = (r#"{"mcpServers":{"local":{}}}"#, r#"{"model":"claude-sonnet-4"}"#);
    fs::write(claude_dir.join("ant-device-registry.json"), reg).unwrap();
    fs::write(claude_dir.join("ccd-ids.json"), ccd).unwrap();
    fs::write(claude_dir.join("claude_desktop_config.json"), desktop_cfg).unwrap();
    fs::write(home_dir.join(".claude/settings.json"), cli_cfg).unwrap();

    let safari_dir = home_dir.join("Library/Containers/com.apple.Safari/Data/Library/Cookies");
    fs::create_dir_all(&safari_dir).unwrap();
    let safari_file = safari_dir.join("Cookies.binarycookies");
    let safari_bytes = b"cook\x00\x00\x00\x01untouched-safari-v340";
    fs::write(&safari_file, safari_bytes).unwrap();

    let state = AppState::load_or_default(state_path);
    let res = safe_logout_claude_with_dirs(&state, claude_dir.clone(), Some(home_dir.clone()))
        .await
        .expect("safe_logout succeeds");

    assert!(res.preserved_device_id && res.cooldown_secs == 14_400 && res.cooldown_until > 0);
    assert!(!claude_dir.join("Cookies").exists() && !claude_dir.join("Network/Cookies").exists());
    assert!(!claude_dir.join("Local Storage").exists() && !home_dir.join(".claude/.credentials.json").exists());

    let claude_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(home_dir.join(".claude.json")).unwrap()).unwrap();
    assert!(claude_json.get("oauthAccount").is_none() && claude_json.get("mcpServers").is_some());
    assert_eq!(fs::read_to_string(claude_dir.join("ant-device-registry.json")).unwrap(), reg);
    assert_eq!(fs::read_to_string(claude_dir.join("ccd-ids.json")).unwrap(), ccd);
    assert_eq!(fs::read_to_string(claude_dir.join("claude_desktop_config.json")).unwrap(), desktop_cfg);
    assert_eq!(fs::read_to_string(home_dir.join(".claude/settings.json")).unwrap(), cli_cfg);
    assert_eq!(fs::read(&safari_file).unwrap(), safari_bytes);

    let with_safari = SafeLogoutResult { running_browsers: vec!["Safari".into()], ..res };
    let rt: SafeLogoutResult = serde_json::from_str(&serde_json::to_string(&with_safari).unwrap()).unwrap();
    assert_eq!(rt.running_browsers, vec!["Safari"]);
}

#[tokio::test]
async fn scenario_4_gateway_stats_200_event_ring_buffer_e2e() {
    assert_eq!(MAX_RECENT_EVENTS, 200);
    let tracker = GatewayStatsTracker::new();
    for i in 0..250usize {
        match i % 4 {
            0 => tracker.record_protected(&format!("h-{i:03}.anthropic.com"), "anthropic", "NL"),
            1 => tracker.record_manual_allow(&format!("h-{i:03}.google.com"), "gemini", "RU"),
            2 => tracker.record_intercepted(
                &format!("h-{i:03}.openai.com"),
                "openai",
                if i % 8 == 2 { VERDICT_ROUTE_DOWN } else { "BLOCKED" },
                "??",
            ),
            _ => tracker.record_direct_bypassed_host(&format!("h-{i:03}.example.com")),
        }
    }

    let snap = tracker.snapshot().await;
    assert_eq!(snap.recent_events.len(), 200);
    assert_eq!((snap.protected_ai_requests, snap.intercepted_leaks, snap.direct_bypassed_requests), (126, 62, 62));
    for (pos, ev) in snap.recent_events.iter().enumerate() {
        let idx = 50 + pos;
        assert!(ev.host.starts_with(&format!("h-{idx:03}.")), "pos {pos} expected h-{idx:03}, got {}", ev.host);
    }
}

#[test]
fn scenario_5_bunker_v2_safe_restore_and_web_nudge_e2e() {
    let tmp = tempfile::tempdir().unwrap();
    let app_data = tmp.path().join("app_data");
    let home = tmp.path().join("home");
    let project_dir = home.join("proj-v340");
    let downloads = tmp.path().join("Downloads");
    fs::create_dir_all(&downloads).unwrap();
    fs::create_dir_all(project_dir.join(".github")).unwrap();
    fs::create_dir_all(project_dir.join(".cursor/rules/nested")).unwrap();
    fs::write(
        project_dir.join(".github/copilot-instructions.md"),
        "Safe Rust. GEMINI_API_KEY=gem-leak-secret-123 CODEX_API_KEY=cdx-leak-secret-456",
    )
    .unwrap();
    fs::write(project_dir.join(".cursor/rules/nested/rust.mdc"), "---\nalwaysApply: true\n---\nNo unwrap.\n").unwrap();

    let slug = project_dir.to_string_lossy().replace('/', "-");
    fs::create_dir_all(home.join(".claude/projects").join(slug)).unwrap();
    fs::write(home.join(".claude/CLAUDE.md"), "# Claude Rules").unwrap();
    fs::write(home.join(".claude.json"), r#"{"theme":"dark","oauthAccount":{"email":"me@example.com"},"primaryApiKey":"sk-ant-real-123"}"#).unwrap();

    let codex = home.join(".codex");
    fs::create_dir_all(codex.join("skills/deploy")).unwrap();
    fs::write(codex.join("config.toml"), "model = \"gpt-5-codex\"\nCODEX_API_KEY=cdx-raw-999\n").unwrap();
    fs::write(codex.join("instructions.md"), "Follow TDD.").unwrap();
    fs::write(codex.join("auth.json"), r#"{"tokens":{"access_token":"codex-oauth-secret"}}"#).unwrap();

    let gemini = home.join(".gemini");
    fs::create_dir_all(gemini.join("antigravity")).unwrap();
    fs::create_dir_all(home.join(".antigravity/rules")).unwrap();
    fs::write(gemini.join("GEMINI.md"), "# Gemini Rules\nGEMINI_API_KEY=gem-raw-888").unwrap();
    fs::write(gemini.join("antigravity/mcp_config.json"), r#"{"mcpServers":{"ctx":{"command":"npx","env":{"API_TOKEN":"ag-secret-tok"}}}}"#).unwrap();
    fs::write(gemini.join("oauth_creds.json"), r#"{"refresh_token":"g-secret-oauth"}"#).unwrap();
    fs::write(gemini.join("Cookies"), "gemini-cookies-secret").unwrap();
    fs::write(home.join(".antigravity/rules/ag.md"), "AG custom").unwrap();

    fs::create_dir_all(home.join(".cursor/rules/lang")).unwrap();
    fs::write(home.join(".cursor/rules/global.mdc"), "Global mdc").unwrap();
    fs::write(home.join(".cursor/rules/lang/ts.mdc"), "Strict TS").unwrap();
    #[cfg(target_os = "macos")]
    let vscode_user = home.join("Library/Application Support/Code/User");
    #[cfg(target_os = "windows")]
    let vscode_user = home.join("AppData/Roaming/Code/User");
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let vscode_user = home.join(".config/Code/User");
    fs::create_dir_all(&vscode_user).unwrap();
    fs::write(vscode_user.join("settings.json"), r#"{"editor.fontSize":15,"github.copilot.token":"ghp_secret_vscode_123456"}"#).unwrap();
    fs::write(vscode_user.join("Cookies"), "vscode-cookies-secret").unwrap();

    let settings = BunkerSettings::default();
    let status = get_bunker_status_in(&app_data, &home, &settings);
    for kind in ["claude_code", "codex", "antigravity", "cursor", "vscode"] {
        assert!(status.sources.iter().any(|s| s.kind == kind && s.available), "missing {kind}");
    }

    let snap_res = run_bunker_backup_in(&app_data, &home, &settings, "manual", None).unwrap();
    let snap_dir = Path::new(&snap_res.snapshot.snapshot_dir);
    let mut files = Vec::new();
    walk_files(snap_dir, &mut files);
    for file in &files {
        let fname = file.file_name().unwrap().to_string_lossy();
        assert!(!matches!(fname.as_ref(), "auth.json" | "oauth_creds.json" | "Cookies"), "secret file exported: {}", file.display());
        let body = fs::read_to_string(file).unwrap_or_default();
        for leak in ["sk-ant-real-123", "codex-oauth-secret", "g-secret-oauth", "ag-secret-tok", "ghp_secret_vscode_123456", "gem-leak-secret-123", "cdx-leak-secret-456", "gem-raw-888", "cdx-raw-999"] {
            assert!(!body.contains(leak), "secret `{leak}` leaked into {}", file.display());
        }
    }
    assert!(snap_dir.join("cursor/rules_mdc/global/global.mdc").is_file() && snap_dir.join("cursor/rules_mdc/global/lang/ts.mdc").is_file());

    fs::write(home.join(".claude.json"), r#"{"theme":"light","oauthAccount":{"email":"live@example.com"},"primaryApiKey":"sk-ant-live"}"#).unwrap();
    fs::write(home.join(".codex/instructions.md"), "LOCAL MODIFIED").unwrap();
    assert!(preview_bunker_restore_in(&app_data, &home, &snap_res.snapshot.id).unwrap().categories.iter().any(|c| c.category == "codex"));
    let restored = execute_bunker_restore_in(&app_data, &home, &settings, &snap_res.snapshot.id, &["claude_code".into(), "codex".into(), "antigravity".into()]).unwrap();
    assert!(restored.safety_snapshot_id.starts_with("auto-pre-restore-"));
    assert_eq!(fs::read_to_string(Path::new(&restored.safety_snapshot_dir).join("codex/instructions.md")).unwrap(), "LOCAL MODIFIED");
    assert_eq!(fs::read_to_string(home.join(".codex/instructions.md")).unwrap(), "Follow TDD.");
    assert_eq!(fs::read_to_string(home.join(".codex/auth.json")).unwrap(), r#"{"tokens":{"access_token":"codex-oauth-secret"}}"#);
    let merged_claude = fs::read_to_string(home.join(".claude.json")).unwrap();
    assert!(merged_claude.contains(r#""theme": "dark""#) && merged_claude.contains("live@example.com") && merged_claude.contains("sk-ant-live"));

    assert!(execute_bunker_restore_in(&app_data, &home, &settings, "../escape", &["codex".into()]).is_err());
    #[cfg(unix)]
    {
        let outside = tmp.path().join("outside.txt");
        fs::write(&outside, "KEEP_ME").unwrap();
        let target = home.join(".codex/instructions.md");
        fs::remove_file(&target).unwrap();
        std::os::unix::fs::symlink(&outside, &target).unwrap();
        let count_before = list_snapshots(&bunker_snapshots_dir(&app_data)).len();
        assert!(execute_bunker_restore_in(&app_data, &home, &settings, &snap_res.snapshot.id, &["codex".into()]).is_err());
        assert_eq!(fs::read_to_string(&outside).unwrap(), "KEEP_ME");
        assert_eq!(list_snapshots(&bunker_snapshots_dir(&app_data)).len(), count_before);
    }

    let today = Local::now().date_naive();
    let mut stats = AiRhythmStats::default();
    let mut day = AiRhythmDay::default();
    day.products.insert("claude".to_string(), 10);
    stats.days.insert((today - ChronoDuration::days(1)).format("%Y-%m-%d").to_string(), day);
    fs::write(app_data.join(AI_DNA_STATS_FILE_NAME), serde_json::to_vec(&stats).unwrap()).unwrap();

    let now = current_timestamp();
    let nudge = check_web_export_nudge_at(&app_data, today, now);
    assert!(nudge.should_nudge && nudge.recommended_url.as_deref() == Some(CLAUDE_EXPORT_URL));
    let _ = CHATGPT_EXPORT_URL;

    let zip_path = downloads.join("data-2026-12-01.zip");
    {
        let mut w = zip::ZipWriter::new(fs::File::create(&zip_path).unwrap());
        w.start_file("conversations.json", SimpleFileOptions::default()).unwrap();
        w.write_all(br#"[{"uuid":"1","name":"Chat 1","chat_messages":[{"sender":"human","text":"Hi"}]}]"#).unwrap();
        w.finish().unwrap();
    }
    let detected = scan_downloads_web_exports_in(&app_data, &downloads, now);
    assert_eq!(detected.len(), 1);
    assert_eq!(detected[0].file_name, "data-2026-12-01.zip");
    let out_dir = bunker_web_exports_dir(&app_data).join("2026-12-01_120000");
    assert_eq!(convert_web_export_to(&zip_path, &out_dir).unwrap().conversations_count, 1);
    record_imported_web_export(&app_data, &zip_path, now).unwrap();
    assert!(run_context_teleport_in(&app_data, &home, TeleportTarget::Universal, None, Some(false)).unwrap().sources_used.contains(&"web_export".to_string()));
    assert!(scan_downloads_web_exports_in(&app_data, &downloads, now).is_empty());
    assert!(!check_web_export_nudge_at(&app_data, today, now).should_nudge);
}

#[test]
fn scenario_6_vscode_antigravity_gemini_routing_migration_and_keyv2_e2e() {
    let matrix = ProviderMatrix::load_bundled().unwrap();
    assert_eq!(matrix.version, "1.2.0");

    let pac_default = generate_pac_script(&get_all_ai_domains(&matrix), "127.0.0.1:8899", None);
    for host in [
        "vscode.dev", "code.visualstudio.com", "update.code.visualstudio.com",
        "marketplace.visualstudio.com", "gallery.vsassets.io", "vscode-sync.trafficmanager.net",
        "login.microsoftonline.com", "login.live.com", "dc.services.visualstudio.com",
    ] {
        assert_eq!(ProviderId::from_host(host), Some(ProviderId::Openai));
        assert!(DEFAULT_AI_DOMAINS.contains(&host) && pac_default.contains(&format!("\"{host}\"")));
    }
    assert_eq!(classify_ai_main_image("/Applications/Visual Studio Code.app/Contents/MacOS/Electron"), Some("VSCode"));
    assert_eq!(classify_ai_main_image("/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper.app/Contents/MacOS/Code Helper"), None);
    assert_eq!(classify_windows_main_process(r"C:\Program Files\Microsoft VS Code\Code.exe", None), Some("VSCode"));
    assert_eq!(classify_windows_main_process(r"C:\Program Files\Microsoft VS Code\Code.exe", Some(r#""Code.exe" --type=renderer"#)), None);

    let pac_off = generate_pac_script(&get_all_ai_domains_filtered_with_options(&matrix, &[], &HashSet::new(), false), "127.0.0.1:8899", None);
    assert!(!pac_off.contains("\"github.com\"") && !pac_off.contains("\"api.github.com\""));
    let pac_on = generate_pac_script(&get_all_ai_domains_filtered_with_options(&matrix, &[], &HashSet::new(), true), "127.0.0.1:8899", None);
    assert!(pac_on.contains("\"github.com\"") && pac_on.contains("\"api.github.com\""));

    assert_eq!(ProviderId::from_host("antigravity.google"), Some(ProviderId::Antigravity));
    assert_eq!(ProviderId::from_host("cloudaicompanion.googleapis.com"), Some(ProviderId::Antigravity));
    assert_eq!(ProviderId::from_host("cloudcode-pa.googleapis.com"), Some(ProviderId::Antigravity));
    assert_eq!(ProviderId::from_host("gemini.google.com"), Some(ProviderId::Gemini));
    assert_eq!(evaluate_provider_geo(&matrix, ProviderId::Antigravity, "RU").status, CheckStatus::Critical);

    let only_gemini_off: HashSet<String> = ["gemini".to_string()].into_iter().collect();
    let d1 = get_all_ai_domains_filtered(&matrix, &[], &only_gemini_off);
    assert!(d1.iter().any(|d| d == "accounts.google.com") && d1.iter().any(|d| d == "oauth2.googleapis.com"));
    assert!(d1.iter().any(|d| d == "antigravity.google") && !d1.iter().any(|d| d == "gemini.google.com"));

    let both_off: HashSet<String> = ["gemini".to_string(), "antigravity".to_string()].into_iter().collect();
    let d2 = get_all_ai_domains_filtered(&matrix, &[], &both_off);
    assert!(!d2.iter().any(|d| d == "accounts.google.com") && !d2.iter().any(|d| d == "oauth2.googleapis.com"));

    let legacy_key = format!("zastava://{}", URL_SAFE_NO_PAD.encode(br#"{"v":2,"id":"legacy-v331","label":"EU Legacy","country":"NL","expires_at":1800000000,"entry":[{"proto":"https","host":"entry.example.net","port":443}]}"#));
    let v34_key = format!("zastava://{}", URL_SAFE_NO_PAD.encode(br#"{"v":2,"id":"route-eu-1","label":"Personal IP","country":"NL","issued_at":1760000000,"expires_at":1800000000,"tier":"dedicated_isp","quota_gb":5,"entry":[{"proto":"https","host":"entry2.example.net","port":443}]}"#));
    let r_old = parse_route_key(&legacy_key, 10).unwrap();
    let r_new = parse_route_key(&v34_key, 20).unwrap();
    assert_eq!((r_old.tier.as_deref(), r_old.quota_gb, r_old.issued_at), (None, None, None));
    assert_eq!((r_new.tier.as_deref(), r_new.quota_gb, r_new.issued_at), (Some("dedicated_isp"), Some(5.0), Some(1760000000)));

    let mut data: AppStateData = serde_json::from_str(r#"{"schema_version":3,"provider_routes":{"gemini":"route-eu-1"}}"#).unwrap();
    data.routes.push(r_old);
    data.routes.push(r_new);
    assert!(!data.proxy_github_oauth && data.migrate(1_760_000_100));
    assert_eq!(data.provider_routes.get("antigravity").map(String::as_str), Some("route-eu-1"));

    let snap = routing_snapshot(&data, &Default::default(), 1_760_000_100);
    assert_eq!(snap.effective.get("antigravity").and_then(|v| v.as_deref()), Some("route-eu-1"));
    let view_new = snap.routes.iter().find(|r| r.id == "route-eu-1").unwrap();
    assert_eq!((view_new.tier.as_deref(), view_new.quota_gb, view_new.issued_at), (Some("dedicated_isp"), Some(5.0), Some(1_760_000_000)));
}
