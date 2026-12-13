use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Mutex;

use zastava_lib::auditor::Auditor;
use zastava_lib::guard_bridge::{
    GuardBoxFuture, GuardBridgeHostOps, GuardBridgeRuntime, SYSTEM_VPN_LABEL, pair_with_code,
    send_heartbeat, send_quarantine_sync,
};
use zastava_lib::proxy::NetworkGuard;
use zastava_lib::routing::{DIRECT_ROUTE_ID, Entry, EntryProto, Route};
use zastava_lib::state::{AppState, AppStateData, STATE_FILE_NAME};

use crate::mock_server::{has_forbidden_markers, spawn_mock_guard_server};

struct MockHostOps {
    data_dir: PathBuf,
    home_dir: PathBuf,
    auditor: Auditor,
    restarted: Mutex<Vec<String>>,
}

impl GuardBridgeHostOps for MockHostOps {
    fn app_data_dir(&self) -> Option<PathBuf> {
        Some(self.data_dir.clone())
    }
    fn home_dir(&self) -> Option<PathBuf> {
        Some(self.home_dir.clone())
    }
    fn auditor(&self) -> Option<Auditor> {
        Some(self.auditor.clone())
    }
    fn restart_ai_app(
        &self,
        app_id: &str,
        _gateway: Option<SocketAddr>,
    ) -> GuardBoxFuture<'_, Result<String, String>> {
        let owned = app_id.to_string();
        Box::pin(async move {
            self.restarted.lock().await.push(owned.clone());
            let display = match owned.trim().to_ascii_lowercase().as_str() {
                "claude" => "Claude",
                "cursor" => "Cursor",
                "codex" => "Codex",
                "antigravity" => "Antigravity",
                _ => return Err("Unsupported".to_string()),
            };
            Ok(display.to_string())
        })
    }
}

fn make_route(id: &str, label: &str, host: &str, enabled: bool) -> Route {
    Route {
        id: id.to_string(),
        label: label.to_string(),
        country: Some("SE".to_string()),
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
async fn system_vpn_honest_status_and_all_9_remote_commands_pass_strict_contract() {
    let srv = spawn_mock_guard_server().await;
    let tmp = tempfile::tempdir().unwrap();
    let app_data_dir = tmp.path().join("appdata");
    let fake_home = tmp.path().join("fake_home");
    std::fs::create_dir_all(&app_data_dir).unwrap();
    std::fs::create_dir_all(fake_home.join(".claude")).unwrap();
    std::fs::write(
        fake_home.join(".claude").join("CLAUDE.md"),
        "Project at /Users/alice/secret https://evil.test/api user@example.com prompt rule\n",
    )
    .unwrap();

    // Imported Zastava route exists, but user is on System VPN (`default_route_id = None`).
    let mut initial = AppStateData::default();
    initial.routes.push(make_route(
        "r-se",
        "Zastava · Швеция",
        "93.184.216.34",
        true,
    ));
    initial
        .routes
        .push(make_route("r-de", "Резервный DE", "198.51.100.77", true));
    initial.default_route_id = None;
    initial.v42.survival.last_xray_score = Some(91);
    initial.v42.survival.zero_leak_streak_days = 7;

    let state = AppState::load_or_default(tmp.path().join(STATE_FILE_NAME));
    state.replace_data_and_save(initial).await.unwrap();
    state
        .stats()
        .record_protected("api.anthropic.com", "anthropic", "SE");
    state
        .stats()
        .record_intercepted("chatgpt.com", "openai", "BLOCKED", "RU");

    let guard = Arc::new(NetworkGuard::new());
    let auditor = Auditor::new().unwrap();
    let host_ops = Arc::new(MockHostOps {
        data_dir: app_data_dir.clone(),
        home_dir: fake_home,
        auditor: auditor.clone(),
        restarted: Mutex::new(Vec::new()),
    });
    let rt = GuardBridgeRuntime::new(state.clone(), Arc::clone(&guard));
    rt.attach_services(
        Some(app_data_dir),
        Some(auditor),
        Some(Arc::clone(&host_ops) as Arc<dyn GuardBridgeHostOps>),
    )
    .await;

    // 0) Quarantine sync is strictly no-op while GuardBridge is disabled.
    assert!(
        !send_quarantine_sync(&state, "start", "Профиль А", Some(1_796_860_800), 0)
            .await
            .unwrap()
    );
    assert_eq!(srv.requests.lock().await.len(), 0);

    // 1) Pair sends device_fingerprint_hash; heartbeat honestly reports system_vpn (NOT Zastava · Швеция!).
    let paired = pair_with_code(&state, "xy-1290", Some("Work Mac"), Some(&srv.base_url), 0)
        .await
        .unwrap();
    assert!(paired.connected);
    assert!(send_heartbeat(&state, &guard, 0).await.unwrap());
    assert!(
        send_quarantine_sync(&state, "start", "Профиль А", Some(1_796_860_800), 0)
            .await
            .unwrap()
    );
    assert!(
        send_quarantine_sync(&state, "stop", "Профиль А", None, 0)
            .await
            .unwrap()
    );

    {
        let reqs = srv.requests.lock().await;
        let pair_req = reqs
            .iter()
            .find(|r| r.method_path == "POST /guard/pair")
            .unwrap();
        assert_eq!(pair_req.status_code, 200);
        if let Some(fp) = pair_req
            .body
            .get("device_fingerprint_hash")
            .and_then(|v| v.as_str())
        {
            assert!(fp.len() <= 64);
        }
        let hb_req = reqs
            .iter()
            .find(|r| r.method_path == "POST /guard/heartbeat")
            .unwrap();
        assert_eq!(hb_req.status_code, 200);
        assert_eq!(hb_req.body["route_kind"], "system_vpn");
        assert_eq!(hb_req.body["active_route_label"], SYSTEM_VPN_LABEL);
        assert!(hb_req.body.get("active_route_id").is_none());
        let summary = hb_req.body["provider_routes_summary"].as_str().unwrap();
        assert!(summary.contains("Claude: системный VPN"), "{summary}");
        assert!(!summary.contains("Zastava · Швеция"), "{summary}");
    }

    // 2) Execute all 9 commands via worker poll loop.
    rt.sync_from_state().await;
    {
        let mut q = srv.poll_queue.lock().await;
        q.push(serde_json::json!({"id": 201, "command": "status_snapshot", "args": {}}));
        q.push(serde_json::json!({"id": 202, "command": "switch_provider_route", "args": {"provider": "claude", "route": "zastava_route"}}));
        q.push(serde_json::json!({"id": 203, "command": "switch_provider_route", "args": {"provider": "codex", "route": "system_vpn"}}));
        q.push(serde_json::json!({"id": 204, "command": "switch_route", "args": {}}));
        q.push(
            serde_json::json!({"id": 205, "command": "restart_ai_app", "args": {"app": "cursor"}}),
        );
        q.push(serde_json::json!({"id": 206, "command": "create_bunker_backup", "args": {}}));
        q.push(serde_json::json!({"id": 207, "command": "export_teleport_prompt", "args": {}}));
        q.push(serde_json::json!({"id": 208, "command": "gateway_feed", "args": {}}));
        q.push(serde_json::json!({"id": 209, "command": "preflight_check", "args": {}}));
        q.push(serde_json::json!({"id": 210, "command": "enable_killswitch", "args": {}}));
    }

    for _ in 0..300 {
        let reqs = srv.requests.lock().await;
        if reqs
            .iter()
            .filter(|r| r.method_path == "POST /guard/ack")
            .count()
            >= 10
        {
            break;
        }
        drop(reqs);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    rt.stop().await;

    let reqs = srv.requests.lock().await.clone();
    for r in &reqs {
        assert_eq!(
            r.status_code, 200,
            "unexpected HTTP {} for {} body={}",
            r.status_code, r.method_path, r.body
        );
    }

    let acks: Vec<_> = reqs
        .iter()
        .filter(|r| r.method_path == "POST /guard/ack")
        .collect();
    assert_eq!(acks.len(), 10);
    let find_ack = |id: u64| {
        acks.iter()
            .find(|a| a.body["command_id"].as_u64() == Some(id))
            .unwrap()
    };

    assert_eq!(find_ack(201).body["result"]["route_kind"], "system_vpn");
    assert_eq!(
        find_ack(201).body["result"]["route_label"],
        SYSTEM_VPN_LABEL
    );

    assert_eq!(find_ack(202).body["ok"], true);
    assert!(
        find_ack(202).body["result"]["provider_routes_summary"]
            .as_str()
            .unwrap()
            .contains("Claude: Zastava · Швеция")
    );

    assert_eq!(find_ack(203).body["ok"], true);
    let data_after = state.get_data().await;
    assert_eq!(
        data_after.provider_routes.get("openai").map(String::as_str),
        Some(DIRECT_ROUTE_ID)
    );

    assert_eq!(find_ack(204).body["ok"], true);
    assert_eq!(find_ack(204).body["result"]["route_kind"], "zastava_route");

    assert_eq!(find_ack(205).body["ok"], true);
    assert_eq!(find_ack(205).body["result"]["restarted_app"], "Cursor");
    assert_eq!(*host_ops.restarted.lock().await, vec!["cursor"]);

    let backup_lbl = find_ack(206).body["result"]["backup_path_label"]
        .as_str()
        .unwrap();
    assert!(!backup_lbl.is_empty());
    assert!(
        !has_forbidden_markers(backup_lbl),
        "backup label leaked path: {backup_lbl}"
    );

    let teleport = find_ack(207).body["result"]["teleport_summary"]
        .as_str()
        .unwrap();
    assert!(!teleport.is_empty() && teleport.chars().count() <= 1024);
    assert!(
        !has_forbidden_markers(teleport),
        "teleport leaked forbidden marker: {teleport}"
    );

    let feed = find_ack(208).body["result"]["gateway_feed_lines"]
        .as_str()
        .unwrap();
    assert!(feed.contains("api.anthropic.com"));
    assert!(
        !has_forbidden_markers(feed),
        "feed leaked forbidden marker: {feed}"
    );

    let verdict = find_ack(209).body["result"]["preflight_verdict"]
        .as_str()
        .unwrap();
    assert!(!verdict.is_empty());

    assert_eq!(find_ack(210).body["ok"], true);
    assert_eq!(find_ack(210).body["result"]["killswitch_active"], true);
}
