//! End-to-end integration tests for `GuardBridge` contract (`zastava-bot` Wave F1/F2 Pydantic parity):
//! zero network activity when disabled, 6-char pairing + fingerprint, strict `extra="forbid"` checks,
//! honest `system_vpn` vs `zastava_route` status, all 9 remote commands, `POST /guard/quarantine`,
//! VPN-drop triggers, `.no_proxy()`, retry queue, clean disconnect, and Zero-LOLBin static audit.

mod f2_remote_commands;
mod mock_server;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use tokio::net::TcpListener;

use zastava_lib::guard_bridge::{GuardBridgeRuntime, disconnect, pair_with_code, send_heartbeat};
use zastava_lib::proxy::{Gate, NetworkGuard};
use zastava_lib::routing::{Entry, EntryProto, Route};
use zastava_lib::state::{AppState, AppStateData, STATE_FILE_NAME};

use mock_server::{RecordedReq, spawn_mock_guard_server};

fn make_route(id: &str, label: &str, host: &str, enabled: bool) -> Route {
    Route {
        id: id.to_string(),
        label: label.to_string(),
        country: Some("NL".to_string()),
        exit_ip: Some(host.to_string()),
        expires_at: None,
        tier: None,
        quota_gb: None,
        issued_at: None,
        sub_url: None,
        grace_extended: false,
        entries: vec![Entry {
            proto: EntryProto::Socks5,
            host: host.to_string(),
            port: 1080,
            username: Some("secret-user".to_string()),
            password: Some("secret-pass".to_string()),
            sni: None,
        }],
        raw_key: format!("socks5://secret-user:secret-pass@{host}:1080#{label}"),
        enabled,
        added_at: 1_765_000_000,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn disabled_guard_bridge_makes_zero_http_requests_and_spawns_no_worker() {
    let srv = spawn_mock_guard_server().await;
    let tmp = tempfile::tempdir().unwrap();
    let mut initial = AppStateData::default();
    assert!(!initial.v42.guard_bridge.enabled);
    initial.v42.guard_bridge.endpoint_url = srv.base_url.clone();
    initial
        .routes
        .push(make_route("r-nl-1", "Нидерланды 1", "93.184.216.34", true));
    let state = AppState::load_or_default(tmp.path().join(STATE_FILE_NAME));
    state.replace_data_and_save(initial).await.unwrap();

    let guard = Arc::new(NetworkGuard::new());
    let rt = GuardBridgeRuntime::new(state.clone(), Arc::clone(&guard));
    rt.sync_from_state().await;
    assert!(
        !rt.is_worker_running(),
        "disabled GuardBridge must NOT spawn background worker"
    );

    guard.set_manual_killswitch(true, &state).await;
    state.route_health().mark_unreachable("r-nl-1", "timeout");
    assert!(!send_heartbeat(&state, &guard, 0).await.unwrap());
    assert!(
        !rt.notify_event("killswitch_tripped", serde_json::json!({}))
            .await
            .unwrap()
    );
    assert!(!rt.poll_and_handle_once().await.unwrap());

    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        srv.total_hits.load(Ordering::SeqCst),
        0,
        "must perform strictly 0 HTTP requests while disabled"
    );
    assert!(srv.requests.lock().await.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn full_guard_bridge_strict_pydantic_contract_events_commands_and_disconnect() {
    let srv = spawn_mock_guard_server().await;
    let tmp = tempfile::tempdir().unwrap();
    let mut initial = AppStateData::default();
    initial
        .routes
        .push(make_route("r-main", "Основной NL", "93.184.216.34", true));
    initial.routes.push(make_route(
        "r-backup",
        "Резервный DE",
        "198.51.100.77",
        true,
    ));
    initial.routes.push(make_route(
        "r-disabled",
        "Отключённый FR",
        "203.0.113.5",
        false,
    ));
    initial.default_route_id = Some("r-main".to_string());
    initial.v42.survival.last_xray_score = Some(96);
    initial.v42.survival.zero_leak_streak_days = 14;
    initial.v42.survival.blocked_leaks_count = 3;

    let state = AppState::load_or_default(tmp.path().join(STATE_FILE_NAME));
    state.replace_data_and_save(initial).await.unwrap();
    let guard = Arc::new(NetworkGuard::new());
    let rt = GuardBridgeRuntime::new(state.clone(), Arc::clone(&guard));

    let paired = pair_with_code(&state, "ab-12c9", Some("Work Mac"), Some(&srv.base_url), 0)
        .await
        .unwrap();
    assert!(paired.enabled && paired.connected);
    assert_eq!(paired.device_label, "MacBook Pro");
    assert!(send_heartbeat(&state, &guard, 0).await.unwrap());

    rt.sync_from_state().await;
    assert!(rt.is_worker_running());

    state
        .route_health()
        .mark_unreachable("r-main", "connect timeout");
    guard.set_manual_killswitch(true, &state).await;

    for _ in 0..150 {
        let reqs = srv.requests.lock().await;
        if reqs
            .iter()
            .filter(|r| r.method_path == "POST /guard/event")
            .count()
            >= 2
        {
            break;
        }
        drop(reqs);
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    guard.set_manual_killswitch(false, &state).await;

    {
        let mut q = srv.poll_queue.lock().await;
        q.push(serde_json::json!({"id": 101, "command": "switch_route", "args": {"route_id": "r-backup"}, "created_at": "2026-12-12T10:00:00Z"}));
        q.push(serde_json::json!({"id": 102, "command": "switch_route", "args": {"route_id": "r-evil"}, "created_at": "2026-12-12T10:00:01Z"}));
        q.push(serde_json::json!({"id": 103, "command": "switch_route", "args": {"route_id": "r-disabled"}, "created_at": "2026-12-12T10:00:02Z"}));
        q.push(serde_json::json!({"id": 104, "command": "switch_route", "args": {}, "created_at": "2026-12-12T10:00:03Z"}));
        q.push(serde_json::json!({"id": 105, "command": "status_snapshot", "args": {}, "created_at": "2026-12-12T10:00:04Z"}));
        q.push(serde_json::json!({"id": 106, "command": "enable_killswitch", "args": {}, "created_at": "2026-12-12T10:00:05Z"}));
    }

    for _ in 0..200 {
        let reqs = srv.requests.lock().await;
        if reqs
            .iter()
            .filter(|r| r.method_path == "POST /guard/ack")
            .count()
            >= 6
        {
            break;
        }
        drop(reqs);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let final_data = state.get_data().await;
    assert_eq!(final_data.default_route_id.as_deref(), Some("r-main"));
    assert!(final_data.manual_killswitch);
    assert!(guard.is_manual_killswitch());

    let reqs = srv.requests.lock().await.clone();
    for r in &reqs {
        assert_eq!(
            r.status_code, 200,
            "unexpected HTTP {} for {} body={}",
            r.status_code, r.method_path, r.body
        );
    }

    let events: Vec<&RecordedReq> = reqs
        .iter()
        .filter(|r| r.method_path == "POST /guard/event")
        .collect();
    assert!(
        events
            .iter()
            .any(|e| e.body["event_type"] == "route_degraded"
                && e.body["payload"]["route_id"] == "r-main"
                && e.body["payload"]["route_label"] == "Основной NL")
    );
    assert!(
        events
            .iter()
            .any(|e| e.body["event_type"] == "killswitch_tripped")
    );

    let acks: Vec<&RecordedReq> = reqs
        .iter()
        .filter(|r| r.method_path == "POST /guard/ack")
        .collect();
    assert_eq!(acks.len(), 6);
    let find_ack = |id: u64| {
        acks.iter()
            .find(|a| a.body["command_id"].as_u64() == Some(id))
            .unwrap()
    };
    assert_eq!(find_ack(101).body["ok"], true);
    assert_eq!(find_ack(101).body["result"]["route_id"], "r-backup");
    assert_eq!(find_ack(102).body["ok"], false);
    assert_eq!(find_ack(103).body["ok"], false);
    assert_eq!(find_ack(104).body["ok"], true);
    assert_eq!(find_ack(104).body["result"]["route_id"], "r-main");
    assert_eq!(find_ack(105).body["ok"], true);
    assert_eq!(find_ack(105).body["result"]["score"], 96);
    assert_eq!(find_ack(105).body["result"]["zero_leak_streak_days"], 14);
    assert_eq!(find_ack(106).body["ok"], true);
    assert_eq!(find_ack(106).body["result"]["killswitch_active"], true);

    for r in &reqs {
        if r.method_path == "POST /guard/pair" {
            continue;
        }
        assert_eq!(r.auth.as_deref(), Some("Bearer tok-e2e-999"));
        let dumped = serde_json::to_string(&r.body).unwrap();
        for forbidden in [
            "93.184.216.34",
            "198.51.100.77",
            "203.0.113.5",
            "secret-user",
            "secret-pass",
            "socks5://",
        ] {
            assert!(
                !dumped.contains(forbidden),
                "Zero-Leak violated: {forbidden} in {dumped}"
            );
        }
    }

    let disc = disconnect(&state).await.unwrap();
    rt.sync_from_state().await;
    assert!(!disc.enabled && !disc.connected && !rt.is_worker_running());
    assert_eq!(
        AppState::load_from_file(&tmp.path().join(STATE_FILE_NAME))
            .unwrap()
            .v42
            .guard_bridge
            .device_token_enc,
        None
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn partial_routing_auto_gate_block_still_fires_killswitch_tripped() {
    let srv = spawn_mock_guard_server().await;
    let tmp = tempfile::tempdir().unwrap();
    let mut initial = AppStateData::default();
    initial.v42.guard_bridge.enabled = true;
    initial.v42.guard_bridge.device_token_enc = Some("tok-partial-vpn".to_string());
    initial.v42.guard_bridge.endpoint_url = srv.base_url.clone();
    initial.disabled_providers.insert("antigravity".to_string());
    let state = AppState::load_or_default(tmp.path().join(STATE_FILE_NAME));
    state.replace_data_and_save(initial).await.unwrap();

    let guard = Arc::new(NetworkGuard::new());
    let rt = GuardBridgeRuntime::new(state.clone(), Arc::clone(&guard));
    rt.sync_from_state().await;
    assert!(rt.is_worker_running());

    state.block_provider("anthropic").await.unwrap();
    guard.sync_gates_with_state(&state).await;
    assert_eq!(guard.gate(), Gate::Open);
    assert!(guard.any_provider_gate_blocked());

    let mut delivered = false;
    for _ in 0..150 {
        let reqs = srv.requests.lock().await;
        if reqs.iter().any(|r| {
            r.method_path == "POST /guard/event"
                && r.status_code == 200
                && r.body["event_type"] == "killswitch_tripped"
                && r.body["payload"]["reason"] == "auto_guard_blocked"
        }) {
            delivered = true;
            break;
        }
        drop(reqs);
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    rt.stop().await;
    assert!(
        delivered,
        "killswitch_tripped must fire even when only unrouted providers are Blocked"
    );
}

#[test]
fn wave4_and_f2_modules_contain_zero_lolbin_patterns() {
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let files = [
        "src/guard_bridge/commands.rs",
        "src/guard_bridge/contract.rs",
        "src/guard_bridge/mod.rs",
        "src/guard_bridge/sanitize.rs",
        "src/guard_bridge/status.rs",
        "src/guard_bridge/transport.rs",
        "src/guard_bridge/worker.rs",
        "src/app/guard_bridge_host.rs",
        "src/commands/guard_bridge.rs",
        "src/commands/restart_ai_app/mod.rs",
        "src/commands/restart_ai_app/platform.rs",
        "src/commands/restart_ai_app/targets.rs",
        "src/commands/setup_bundle.rs",
        "src/commands/setup_bundle_merge.rs",
        "src/core/setup_bundle.rs",
        "src/core/setup_bundle_validate.rs",
        "src/diagnostics/survival.rs",
    ];
    for rel in files {
        let content = std::fs::read_to_string(manifest_dir.join(rel))
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        let lower = content.to_ascii_lowercase();
        for forbidden in [
            "command::new",
            "powershell",
            "cmd.exe",
            "\"cmd\"",
            "schtasks",
            "\"sc\"",
            "sc.exe",
            "netstat",
            "tasklist",
            "tzutil",
        ] {
            assert!(
                !lower.contains(forbidden),
                "{rel} contains forbidden LOLBin pattern {forbidden}"
            );
        }
    }
}

struct ProxyEnvGuard(Vec<(&'static str, Option<String>)>);

impl ProxyEnvGuard {
    fn set_dead_proxy(dead_url: &str) -> Self {
        let keys = [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "http_proxy",
            "https_proxy",
            "NO_PROXY",
            "no_proxy",
        ];
        let saved = keys.iter().map(|&k| (k, std::env::var(k).ok())).collect();
        unsafe {
            std::env::set_var("HTTP_PROXY", dead_url);
            std::env::set_var("HTTPS_PROXY", dead_url);
            std::env::set_var("http_proxy", dead_url);
            std::env::set_var("https_proxy", dead_url);
            std::env::remove_var("NO_PROXY");
            std::env::remove_var("no_proxy");
        }
        Self(saved)
    }
}

impl Drop for ProxyEnvGuard {
    fn drop(&mut self) {
        for (k, v) in &self.0 {
            unsafe {
                match v {
                    Some(val) => std::env::set_var(k, val),
                    None => std::env::remove_var(k),
                }
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn dead_system_proxy_does_not_block_killswitch_event_or_heartbeat_via_no_proxy() {
    let srv = spawn_mock_guard_server().await;
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = dead_listener.local_addr().unwrap().port();
    drop(dead_listener);
    let _proxy_guard = ProxyEnvGuard::set_dead_proxy(&format!("http://127.0.0.1:{dead_port}"));

    let tmp = tempfile::tempdir().unwrap();
    let mut initial = AppStateData::default();
    initial.v42.guard_bridge.enabled = true;
    initial.v42.guard_bridge.device_token_enc = Some("tok-dead-proxy".to_string());
    initial.v42.guard_bridge.endpoint_url = srv.base_url.clone();
    let state = AppState::load_or_default(tmp.path().join(STATE_FILE_NAME));
    state.replace_data_and_save(initial).await.unwrap();

    let guard = Arc::new(NetworkGuard::new());
    let rt = GuardBridgeRuntime::new(state.clone(), Arc::clone(&guard));
    rt.sync_from_state().await;
    guard.set_manual_killswitch(true, &state).await;

    let mut delivered_event = false;
    let mut delivered_hb = false;
    for _ in 0..150 {
        let reqs = srv.requests.lock().await;
        delivered_event = reqs.iter().any(|r| {
            r.method_path == "POST /guard/event"
                && r.status_code == 200
                && r.body["event_type"] == "killswitch_tripped"
        });
        delivered_hb = reqs.iter().any(|r| {
            r.method_path == "POST /guard/heartbeat"
                && r.status_code == 200
                && r.body["killswitch_active"] == true
        });
        if delivered_event && delivered_hb {
            break;
        }
        drop(reqs);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    rt.stop().await;
    assert!(
        delivered_event,
        "killswitch_tripped must reach mock server via .no_proxy() despite dead HTTP_PROXY/HTTPS_PROXY"
    );
    assert!(
        delivered_hb,
        "immediate heartbeat on VPN/killswitch trip must reach mock server via .no_proxy()"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn transient_outage_queues_critical_event_and_retries_until_delivered() {
    let srv = spawn_mock_guard_server().await;
    srv.fail_event_attempts.store(2, Ordering::SeqCst);

    let tmp = tempfile::tempdir().unwrap();
    let mut initial = AppStateData::default();
    initial.v42.guard_bridge.enabled = true;
    initial.v42.guard_bridge.device_token_enc = Some("tok-retry-q".to_string());
    initial.v42.guard_bridge.endpoint_url = srv.base_url.clone();
    let state = AppState::load_or_default(tmp.path().join(STATE_FILE_NAME));
    state.replace_data_and_save(initial).await.unwrap();

    let guard = Arc::new(NetworkGuard::new());
    let rt = GuardBridgeRuntime::new(state.clone(), Arc::clone(&guard));
    rt.sync_from_state().await;
    guard.set_manual_killswitch(true, &state).await;

    let mut attempts = 0usize;
    for _ in 0..100 {
        let reqs = srv.requests.lock().await;
        attempts = reqs
            .iter()
            .filter(|r| {
                r.method_path == "POST /guard/event" && r.body["event_type"] == "killswitch_tripped"
            })
            .count();
        drop(reqs);
        if attempts >= 3 && srv.fail_event_attempts.load(Ordering::SeqCst) == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    rt.stop().await;
    assert_eq!(
        srv.fail_event_attempts.load(Ordering::SeqCst),
        0,
        "all transient failures must be retried"
    );
    assert!(
        attempts >= 3,
        "expected >= 3 delivery attempts (2 failed + 1 succeeded), got {attempts}"
    );
}
