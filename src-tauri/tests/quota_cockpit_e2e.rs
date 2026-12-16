//! End-to-End tests for AI Quota & Account Cockpit (`F2`).

#[path = "quota_cockpit_e2e_support/mod.rs"]
mod support;

use std::fs;
use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use support::{
    MockForwardProxy, MockHttpServer, acquire_sys_lock, activate_pro_in_state,
    bind_local_mock_route, make_clean_room, make_cockpit_env, write_codex_rollout,
};
use tempfile::TempDir;
use zastava_lib::auditor::quota_cockpit::antigravity::scan_antigravity_quota_in;
use zastava_lib::auditor::quota_cockpit::claude::scan_claude_quota_in;
use zastava_lib::auditor::quota_cockpit::codex::scan_codex_quota_in;
use zastava_lib::auditor::quota_cockpit::{QuotaApiProvider, build_tray_summary};
use zastava_lib::commands::quota_cockpit::{
    get_quota_cockpit_snapshot_with_env, has_stored_quota_secret, remove_quota_api_key_in,
    save_quota_api_key_in, trigger_quota_reserve_runway_in,
};
use zastava_lib::guard_bridge::evaluate_quota_alerts_with;
use zastava_lib::proxy::NetworkGuard;
use zastava_lib::state::AppState;
use zastava_lib::sysproxy::set_chained_proxy;

#[test]
fn codex_missing_returns_not_seen_and_tail_reads_huge_rollout() {
    let tmp = TempDir::new().unwrap();
    let now = 1_797_350_000u64;

    // 1. Missing sessions dir -> installed_or_seen == false
    let empty = scan_codex_quota_in(tmp.path(), now);
    assert!(!empty.installed_or_seen);
    assert_eq!(empty.primary_remaining_pct, None);

    // 2. Huge (>300KB) rollout file -> tail reader extracts latest rate_limits accurately
    write_codex_rollout(tmp.path(), 320, 16.0, now + 3600);
    let parsed = scan_codex_quota_in(tmp.path(), now);
    assert!(parsed.installed_or_seen);
    assert_eq!(parsed.primary_remaining_pct, Some(84.0));
    assert_eq!(parsed.secondary_remaining_pct, Some(56.0));
    assert_eq!(parsed.primary_reset_in_secs, Some(3600));
    assert_eq!(parsed.plan_type.as_deref(), Some("plus"));
    assert_eq!(parsed.credits_balance, Some(12.5));
    assert!(!parsed.window_expired);

    // 3. Flat fixture format in a newer file
    let flat_dir = tmp.path().join("sessions/2026/12/16");
    fs::create_dir_all(&flat_dir).unwrap();
    let flat_file = flat_dir.join("rollout-2026-12-16T01-00-00-flat.jsonl");
    fs::write(
        &flat_file,
        format!(
            "{{\"rate_limits\":{{\"primary\":{{\"used_percent\":90.0,\"resets_at\":{}}}}}}}\n",
            now + 900
        ),
    )
    .unwrap();
    let flat = scan_codex_quota_in(tmp.path(), now);
    assert_eq!(flat.primary_remaining_pct, Some(10.0));
}

#[tokio::test]
async fn claude_windows_dedup_pricing_and_mtime_size_cache_on_append() {
    let tmp = TempDir::new().unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let proj_dir = tmp.path().join(".claude/projects/-Users-demo-app");
    fs::create_dir_all(&proj_dir).unwrap();
    let jsonl = proj_dir.join("sess-1.jsonl");

    let ts_old_8d = now - 8 * 86_400;
    let ts_3d = now - 3 * 86_400;
    let ts_2h = now - 2 * 3600;
    let ts_1h = now - 3600;

    let lines = [
        // Older than 7d -> excluded from 7d and 5h
        serde_json::json!({"timestamp": ts_old_8d, "message": {"id": "m0", "model": "claude-sonnet-4-5", "usage": {"input_tokens": 999_999, "output_tokens": 1000}}}),
        // Within 7d, outside 5h
        serde_json::json!({"timestamp": ts_3d, "message": {"id": "m1", "model": "claude-sonnet-4-5", "usage": {"input_tokens": 1000, "output_tokens": 500, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0}}}),
        // Active 5h block start (ts_2h) + duplicate streaming chunk (same message.id + requestId -> deduplicated!)
        serde_json::json!({"timestamp": ts_2h, "requestId": "r2", "message": {"id": "m2", "model": "claude-sonnet-4-5", "usage": {"input_tokens": 2000, "output_tokens": 1000, "cache_creation_input_tokens": 500, "cache_read_input_tokens": 4000}}}),
        serde_json::json!({"timestamp": ts_2h + 5, "requestId": "r2", "message": {"id": "m2", "model": "claude-sonnet-4-5", "usage": {"input_tokens": 2000, "output_tokens": 1000, "cache_creation_input_tokens": 500, "cache_read_input_tokens": 4000}}}),
        // Synthetic line must be ignored
        serde_json::json!({"timestamp": ts_1h, "message": {"id": "ms", "model": "<synthetic>", "usage": {"input_tokens": 500, "output_tokens": 500}}}),
    ];
    let mut body = lines
        .iter()
        .map(|v| v.to_string())
        .collect::<Vec<_>>()
        .join("\n");
    body.push('\n');
    fs::write(&jsonl, &body).unwrap();

    let state = AppState::load_or_default(tmp.path().join("state.json"));
    let mut data = state.get_data().await;

    // 1. First scan parses the file
    let (s1, changed1) = scan_claude_quota_in(
        tmp.path(),
        &mut data.v43.quota_cockpit_cache,
        &mut data.v43.claude_usage_buckets,
        now,
    );
    assert!(changed1);
    assert!(s1.installed_or_seen);
    assert_eq!(s1.files_parsed, 1);
    assert_eq!(s1.files_cached, 0);
    assert!(s1.window_5h_active);
    assert_eq!(s1.tokens_5h.input_tokens, 2000);
    assert_eq!(s1.tokens_5h.output_tokens, 1000);
    assert_eq!(s1.tokens_5h.cache_creation_input_tokens, 500);
    assert_eq!(s1.tokens_5h.cache_read_input_tokens, 4000);
    assert_eq!(s1.active_tokens_5h, 3000);
    assert_eq!(s1.tokens_7d.input_tokens, 3000);
    assert_eq!(s1.tokens_7d.output_tokens, 1500);
    assert_eq!(s1.active_tokens_7d, 4500);
    assert!(s1.usd_5h > 0.0 && s1.usd_7d >= s1.usd_5h);

    // 2. Repeat scan with unchanged mtime/size -> 0 parsed, 1 cached
    let (s2, changed2) = scan_claude_quota_in(
        tmp.path(),
        &mut data.v43.quota_cockpit_cache,
        &mut data.v43.claude_usage_buckets,
        now,
    );
    assert!(!changed2);
    assert_eq!(s2.files_parsed, 0);
    assert_eq!(s2.files_cached, 1);
    assert_eq!(s2.tokens_5h, s1.tokens_5h);

    // 3. Append a new line -> size changes -> re-parses and updates totals
    let extra = serde_json::json!({"timestamp": ts_1h, "requestId": "r3", "message": {"id": "m3", "model": "claude-sonnet-4-5", "usage": {"input_tokens": 1000, "output_tokens": 200, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0}}});
    let mut f = fs::OpenOptions::new().append(true).open(&jsonl).unwrap();
    writeln!(f, "{extra}").unwrap();

    let (s3, changed3) = scan_claude_quota_in(
        tmp.path(),
        &mut data.v43.quota_cockpit_cache,
        &mut data.v43.claude_usage_buckets,
        now,
    );
    assert!(changed3);
    assert_eq!(s3.files_parsed, 1);
    assert_eq!(s3.tokens_5h.input_tokens, 3000);
    assert_eq!(s3.tokens_5h.output_tokens, 1200);
}

#[test]
fn antigravity_never_reads_oauth_token_secret_and_parses_429_timer() {
    let tmp = TempDir::new().unwrap();
    let gem = tmp.path().join(".gemini");
    let cli_dir = gem.join("antigravity-cli");
    fs::create_dir_all(&cli_dir).unwrap();

    let token_path = gem.join("antigravity-oauth-token");
    let secret = "SECRET_OAUTH_TOKEN_DO_NOT_READ_999";
    fs::write(&token_path, secret).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&token_path, fs::Permissions::from_mode(0o000)).unwrap();
    }

    let log_content = [
        "2026-12-15T12:00:00Z Print mode: starting (model=\"gemini-4-hydrogen-medium\")",
        "2026-12-15T12:00:01Z applyAuthResult: email=private-user@example.com, authMethod=consumer, quotaProject=",
        "2026-12-15T12:10:00Z http error status=429 Resource Exhausted",
        "2026-12-15T12:11:00Z grpc status FAILED_PRECONDITION",
    ]
    .join("\n");
    fs::write(cli_dir.join("cli.log"), log_content).unwrap();

    let now_1h_after = chrono::DateTime::parse_from_rfc3339("2026-12-15T13:10:00Z")
        .unwrap()
        .timestamp() as u64;

    let ag = scan_antigravity_quota_in(tmp.path(), now_1h_after);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600));
    }

    assert!(ag.installed_or_seen);
    assert!(ag.oauth_token_present);
    assert!(ag.oauth_token_mtime.is_some());
    assert_eq!(ag.active_model.as_deref(), Some("gemini-4-hydrogen-medium"));
    assert_eq!(ag.auth_method.as_deref(), Some("consumer"));
    assert!(ag.rate_limited);
    assert!(ag.failed_precondition);
    assert_eq!(ag.recovery_remaining_secs, Some(4 * 3600));
    assert_eq!(ag.source_label, "По логам / 429-таймер");

    let json = serde_json::to_string(&ag).unwrap();
    assert!(!json.contains(secret));
    assert!(!json.contains("private-user@example.com"));
}

#[tokio::test]
async fn api_balance_respects_pro_gate_zero_requests_and_offline_cache_fallback() {
    let _sys_lock = acquire_sys_lock().await;
    let tmp = TempDir::new().unwrap();
    let state_path = tmp.path().join("state.json");
    let state = AppState::load_or_default(state_path.clone());
    let now = 1_797_350_000u64;

    let api_srv = MockHttpServer::start(|path, _| match path {
        "/user/balance" => (
            200,
            r#"{"is_available":true,"balance_infos":[{"currency":"USD","total_balance":"18.75"}]}"#
                .to_string(),
        ),
        "/api/v1/key" => (
            200,
            r#"{"data":{"limit_remaining":42.5,"usage_daily":1.25,"usage_weekly":6.5}}"#
                .to_string(),
        ),
        _ => (404, "{}".to_string()),
    });
    let proxy = MockForwardProxy::spawn(api_srv.addr).await;
    bind_local_mock_route(&state, "r-cockpit-mock", proxy.addr).await;

    let env = make_cockpit_env(tmp.path(), &api_srv.base_url, vec![], now);

    // 1. Free user with saved key -> 0 network requests!
    save_quota_api_key_in(&state, tmp.path(), "deepseek", "sk-ds-secret-123456", now)
        .await
        .unwrap();
    assert!(has_stored_quota_secret(
        tmp.path(),
        QuotaApiProvider::Deepseek
    ));
    assert!(
        !fs::read_to_string(&state_path)
            .unwrap()
            .contains("sk-ds-secret-123456")
    );

    let free_snap = get_quota_cockpit_snapshot_with_env(&state, None, true, &env)
        .await
        .unwrap();
    assert!(!free_snap.pro_allowed && free_snap.deepseek.pro_required);
    assert_eq!(api_srv.hit_count(), 0);

    // 2. Pro user, include_network=false -> 0 network requests!
    {
        let mut w = state.write().await;
        activate_pro_in_state(&mut w, now);
    }
    let cached_only = get_quota_cockpit_snapshot_with_env(&state, None, false, &env)
        .await
        .unwrap();
    assert!(cached_only.pro_allowed);
    assert_eq!(api_srv.hit_count(), 0);

    // 3. Pro user + OpenRouter key + include_network=true -> fetches both
    save_quota_api_key_in(
        &state,
        tmp.path(),
        "openrouter",
        "sk-or-v1-secret-999999",
        now,
    )
    .await
    .unwrap();
    let live = get_quota_cockpit_snapshot_with_env(&state, None, true, &env)
        .await
        .unwrap();
    assert_eq!(api_srv.hit_count(), 2);
    assert_eq!(live.deepseek.balance_usd, Some(18.75));
    assert_eq!(live.deepseek.currency.as_deref(), Some("USD"));
    assert_eq!(live.openrouter.limit_remaining_usd, Some(42.5));
    assert_eq!(live.openrouter.usage_daily_usd, Some(1.25));
    assert_eq!(live.openrouter.usage_weekly_usd, Some(6.5));

    // 4. Shutdown mock server -> offline fallback returns stale cached balances without leaking key
    api_srv.shutdown();
    let offline = get_quota_cockpit_snapshot_with_env(&state, None, true, &env)
        .await
        .unwrap();
    assert!(offline.deepseek.stale && offline.deepseek.offline);
    assert_eq!(offline.deepseek.balance_usd, Some(18.75));
    assert_eq!(offline.deepseek.status, "stale_offline");
    assert!(offline.openrouter.stale && offline.openrouter.offline);
    assert_eq!(offline.openrouter.limit_remaining_usd, Some(42.5));
    let snap_json = serde_json::to_string(&offline).unwrap();
    assert!(
        !snap_json.contains("sk-ds-secret-123456") && !snap_json.contains("sk-or-v1-secret-999999")
    );

    // 5. Removing key clears secret store and cache
    remove_quota_api_key_in(&state, tmp.path(), "deepseek")
        .await
        .unwrap();
    assert!(!has_stored_quota_secret(
        tmp.path(),
        QuotaApiProvider::Deepseek
    ));
}

#[tokio::test]
async fn guard_bridge_quota_alerts_debounce_and_reserve_runway_e2e() {
    let tmp = TempDir::new().unwrap();
    let state = AppState::load_or_default(tmp.path().join("state.json"));
    let guard = NetworkGuard::new();
    let now = 1_797_350_000u64;

    let gb_srv = MockHttpServer::start(|path, _body| {
        if path == "/guard/event" {
            (200, r#"{"ok":true}"#.to_string())
        } else {
            (404, "{}".to_string())
        }
    });

    // 1. Free user even with GuardBridge paired -> 0 alerts
    {
        let mut w = state.write().await;
        w.v42.guard_bridge.enabled = true;
        w.v42.guard_bridge.endpoint_url = gb_srv.base_url.clone();
        w.v42.guard_bridge.device_token_enc = Some("dev-tok-123".to_string());
    }
    write_codex_rollout(tmp.path(), 4, 90.0, now + 3600); // 10% remaining
    let codex_low = scan_codex_quota_in(tmp.path(), now);
    let mut ag_429 = scan_antigravity_quota_in(tmp.path(), now);
    ag_429.installed_or_seen = true;
    ag_429.rate_limited = true;

    let free_sent =
        evaluate_quota_alerts_with(&state, &guard, &codex_low, &ag_429, None, 0, now).await;
    assert!(free_sent.is_empty());
    assert_eq!(gb_srv.hit_count(), 0);

    // 2. Pro active -> sends codex_low + ag_429, then debounces repeat calls
    {
        let mut w = state.write().await;
        activate_pro_in_state(&mut w, now);
    }
    let sent1 = evaluate_quota_alerts_with(&state, &guard, &codex_low, &ag_429, None, 0, now).await;
    assert_eq!(sent1, vec!["codex_low", "ag_429"]);
    assert_eq!(gb_srv.hit_count(), 2);

    let sent_debounced =
        evaluate_quota_alerts_with(&state, &guard, &codex_low, &ag_429, Some(10.0), 0, now + 60)
            .await;
    assert!(sent_debounced.is_empty());
    assert_eq!(gb_srv.hit_count(), 2);

    // 3. Codex resets to 100% after prior dip -> sends codex_reset
    write_codex_rollout(tmp.path(), 4, 0.0, now + 18_000);
    let codex_reset = scan_codex_quota_in(tmp.path(), now + 120);
    let sent_reset = evaluate_quota_alerts_with(
        &state,
        &guard,
        &codex_reset,
        &ag_429,
        Some(10.0),
        0,
        now + 120,
    )
    .await;
    assert_eq!(sent_reset, vec!["codex_reset"]);
    assert_eq!(gb_srv.hit_count(), 3);

    // 3b. Manual killswitch or pause blocks quota alerts before send_event (0 HTTP calls)
    guard.set_manual_killswitch(true, &state).await;
    let blocked_ks =
        evaluate_quota_alerts_with(&state, &guard, &codex_low, &ag_429, None, 0, now + 20_000)
            .await;
    assert!(blocked_ks.is_empty());
    assert_eq!(gb_srv.hit_count(), 3);
    guard.set_manual_killswitch(false, &state).await;
    guard.pause_until_network_change(&state, None).await;
    let blocked_pause =
        evaluate_quota_alerts_with(&state, &guard, &codex_low, &ag_429, None, 0, now + 20_001)
            .await;
    assert!(blocked_pause.is_empty());
    assert_eq!(gb_srv.hit_count(), 3);

    // 4. Reserve Runway switches clean room + runs teleport
    let proj_dir = tmp.path().join("projects/demo-app");
    fs::create_dir_all(&proj_dir).unwrap();
    fs::write(
        proj_dir.join("CLAUDE.md"),
        "# Project Rules\nKeep tests green.\n",
    )
    .unwrap();
    {
        let mut w = state.write().await;
        w.clean_room
            .profiles
            .push(make_clean_room("room-main", "Main", now));
        w.clean_room
            .profiles
            .push(make_clean_room("room-backup", "Reserve", now));
        w.clean_room.active_profile_id = Some("room-main".to_string());
    }

    let runway = trigger_quota_reserve_runway_in(&state, tmp.path(), None, true, now)
        .await
        .unwrap();
    assert_eq!(runway.switched_room_id, "room-backup");
    assert!(proj_dir.join("AGENTS.md").is_file());
    assert!(proj_dir.join(".gemini/GEMINI.md").is_file());
    assert_eq!(
        state
            .get_data()
            .await
            .clean_room
            .active_profile_id
            .as_deref(),
        Some("room-backup")
    );

    // 5. Tray summary formatting
    let claude_active = zastava_lib::auditor::quota_cockpit::ClaudeQuotaStatus {
        installed_or_seen: true,
        window_5h_active: true,
        ..Default::default()
    };
    let mut ag_ok = scan_antigravity_quota_in(tmp.path(), now);
    ag_ok.installed_or_seen = true;
    ag_ok.rate_limited = false;
    let mut codex_84 = codex_low.clone();
    codex_84.primary_remaining_pct = Some(84.0);
    assert_eq!(
        build_tray_summary(&codex_84, &claude_active, &ag_ok).as_deref(),
        Some("Codex: ост. 84% · Claude: активен · AG: готов")
    );
    ag_ok.rate_limited = true;
    assert_eq!(
        build_tray_summary(&codex_84, &claude_active, &ag_ok).as_deref(),
        Some("Codex: ост. 84% · Claude: активен · AG: пауза 429")
    );
}

#[tokio::test]
async fn killswitch_blocks_ag_probe_and_api_balances_even_with_include_network_true() {
    let _sys_lock = acquire_sys_lock().await;
    let tmp = TempDir::new().unwrap();
    let state = AppState::load_or_default(tmp.path().join("state.json"));
    let guard = NetworkGuard::new();
    let now = 1_797_350_000u64;

    let net_srv = MockHttpServer::start(|path, _| match path {
        "/user/balance" => (
            200,
            r#"{"is_available":true,"balance_infos":[{"currency":"USD","total_balance":"18.75"}]}"#
                .to_string(),
        ),
        "/api/v1/key" => (
            200,
            r#"{"data":{"limit_remaining":42.5,"usage_daily":1.25,"usage_weekly":6.5}}"#
                .to_string(),
        ),
        "/guard/event" => (200, r#"{"ok":true}"#.to_string()),
        _ => (200, r#"{"ok":true}"#.to_string()),
    });
    let proxy = MockForwardProxy::spawn(net_srv.addr).await;
    bind_local_mock_route(&state, "r-ks-mock", proxy.addr).await;

    {
        let mut w = state.write().await;
        activate_pro_in_state(&mut w, now);
    }
    save_quota_api_key_in(&state, tmp.path(), "deepseek", "sk-ds-ks-1", now)
        .await
        .unwrap();
    save_quota_api_key_in(&state, tmp.path(), "openrouter", "sk-or-ks-1", now)
        .await
        .unwrap();
    write_codex_rollout(&tmp.path().join(".codex"), 4, 20.0, now + 3600);

    let env = make_cockpit_env(
        tmp.path(),
        &net_srv.base_url,
        vec![net_srv.base_url.clone()],
        now,
    );

    // Warm up cache while killswitch is OFF.
    let online = get_quota_cockpit_snapshot_with_env(&state, Some(&guard), true, &env)
        .await
        .unwrap();
    assert!(online.include_network && online.antigravity.health_probes.len() == 1);
    assert_eq!(online.deepseek.balance_usd, Some(18.75));
    assert_eq!(online.openrouter.limit_remaining_usd, Some(42.5));
    let hits_before_ks = net_srv.hit_count();
    assert!(hits_before_ks >= 3);

    // Engage manual killswitch ("СТОП СЕТИ"): include_network=true MUST make 0 HTTP calls!
    guard.set_manual_killswitch(true, &state).await;
    let blocked = get_quota_cockpit_snapshot_with_env(&state, Some(&guard), true, &env)
        .await
        .unwrap();
    assert_eq!(net_srv.hit_count(), hits_before_ks);
    assert!(!blocked.include_network && blocked.antigravity.health_probes.is_empty());
    assert!(blocked.codex.installed_or_seen && blocked.codex.primary_remaining_pct == Some(80.0));
    assert!(
        blocked.deepseek.stale
            && blocked.deepseek.offline
            && blocked.deepseek.status == "stale_offline"
    );
    assert_eq!(blocked.deepseek.balance_usd, Some(18.75));
    assert!(
        blocked.openrouter.stale
            && blocked.openrouter.offline
            && blocked.openrouter.status == "stale_offline"
    );
    assert_eq!(blocked.openrouter.limit_remaining_usd, Some(42.5));
    assert!(blocked.network_paused);
}

#[tokio::test]
async fn fail_closed_on_paused_gate_blocked_and_missing_route_makes_zero_http_requests() {
    let _sys_lock = acquire_sys_lock().await;
    let tmp = TempDir::new().unwrap();
    let state = AppState::load_or_default(tmp.path().join("state.json"));
    let guard = NetworkGuard::new();
    let now = 1_797_350_000u64;
    let srv = MockHttpServer::start(|path, _| match path {
        "/user/balance" => (
            200,
            r#"{"balance_infos":[{"currency":"USD","total_balance":"9.5"}]}"#.to_string(),
        ),
        "/api/v1/key" => (200, r#"{"data":{"limit_remaining":15.0}}"#.to_string()),
        _ => (200, r#"{"ok":true}"#.to_string()),
    });
    let proxy = MockForwardProxy::spawn(srv.addr).await;
    bind_local_mock_route(&state, "r-fc-mock", proxy.addr).await;
    {
        let mut w = state.write().await;
        activate_pro_in_state(&mut w, now);
    }
    save_quota_api_key_in(&state, tmp.path(), "deepseek", "sk-ds-fc-1", now)
        .await
        .unwrap();
    save_quota_api_key_in(&state, tmp.path(), "openrouter", "sk-or-fc-1", now)
        .await
        .unwrap();
    let env = make_cockpit_env(tmp.path(), &srv.base_url, vec![srv.base_url.clone()], now);
    // Warm cache when open
    let _ = get_quota_cockpit_snapshot_with_env(&state, Some(&guard), true, &env)
        .await
        .unwrap();
    let baseline_hits = srv.hit_count();
    assert!(baseline_hits >= 3);

    // 1. Gate::Blocked on antigravity -> 0 HTTP requests, network_paused=true, stale_offline
    let _ = state.block_provider("antigravity").await;
    guard.sync_gates_with_state(&state).await;
    let s_blocked = get_quota_cockpit_snapshot_with_env(&state, Some(&guard), true, &env)
        .await
        .unwrap();
    assert_eq!(srv.hit_count(), baseline_hits);
    assert!(s_blocked.network_paused);
    assert!(s_blocked.antigravity.health_probes.is_empty());
    assert_eq!(s_blocked.deepseek.status, "stale_offline");
    assert_eq!(s_blocked.openrouter.status, "stale_offline");

    // 2. is_paused() -> 0 HTTP requests
    guard.pause_until_network_change(&state, None).await;
    let s_paused = get_quota_cockpit_snapshot_with_env(&state, Some(&guard), true, &env)
        .await
        .unwrap();
    assert_eq!(srv.hit_count(), baseline_hits);
    assert!(s_paused.network_paused);

    // 3. RouteSelection::Missing -> 0 HTTP requests even when guard is Open and not paused
    let open_guard = NetworkGuard::new();
    {
        let mut w = state.write().await;
        w.blocked_providers.clear();
        w.default_route_id = Some("missing-route-id".to_string());
    }
    let s_missing = get_quota_cockpit_snapshot_with_env(&state, Some(&open_guard), true, &env)
        .await
        .unwrap();
    assert_eq!(srv.hit_count(), baseline_hits);
    assert!(s_missing.antigravity.health_probes.is_empty());
    assert_eq!(s_missing.deepseek.status, "stale_offline");
    assert_eq!(s_missing.openrouter.status, "stale_offline");
}

#[test]
fn orca_usage_readings_parses_claude_ag_windows_windows_path_and_expiry_without_email_leak() {
    use zastava_lib::auditor::quota_cockpit::orca_cache::{
        read_orca_usage_from_path, resolve_orca_readings_paths_for,
    };
    let tmp = TempDir::new().unwrap();
    let now = 1_797_428_000u64;

    // Cross-platform paths: macOS & Windows %APPDATA%
    let mac_paths = resolve_orca_readings_paths_for(Some(tmp.path()), None, "macos");
    assert!(mac_paths[0].ends_with("Library/Application Support/orca/orca-usage-readings.json"));
    let win_paths = resolve_orca_readings_paths_for(
        Some(tmp.path()),
        Some(std::ffi::OsStr::new("C:\\Users\\Alice\\AppData\\Roaming")),
        "windows",
    );
    assert!(win_paths[0].to_string_lossy().contains("Alice"));
    assert!(
        win_paths[0]
            .to_string_lossy()
            .ends_with("orca-usage-readings.json")
    );

    // Real Orca structure (fresh + expired + multi-profile with email key that must NOT leak)
    let mac_file = &mac_paths[0];
    fs::create_dir_all(mac_file.parent().unwrap()).unwrap();
    let payload = serde_json::json!({
        "version": 1,
        "series": {
            "local|claude|default|session": { "windowMinutes": 300, "points": [[now - 120, 38, now + 10_000]] },
            "local|claude|default|weekly": { "windowMinutes": 10080, "points": [[now - 600, 58, now + 300_000]] },
            "local|antigravity|old-uuid|gemini-5h": { "windowMinutes": 300, "points": [[now - 86_400, 99, now - 100]] },
            "local|antigravity|secret.person@example.com|gemini-5h": { "windowMinutes": 300, "points": [[now - 60, 32, now + 7_200]] },
            "local|antigravity|secret.person@example.com|gemini-weekly": { "windowMinutes": 10080, "points": [[now - 60, 70, now + 400_000]] },
            "local|antigravity|secret.person@example.com|3p-5h": { "windowMinutes": 300, "points": [[now - 3600, 0, null]] },
            "local|antigravity|secret.person@example.com|3p-weekly": { "windowMinutes": 10080, "points": [[now - 3600, 5, now + 500_000]] }
        }
    });
    fs::write(mac_file, payload.to_string()).unwrap();

    let mut c_cache = Default::default();
    let mut b_cache = Default::default();
    let (claude, _) = scan_claude_quota_in(tmp.path(), &mut c_cache, &mut b_cache, now);
    let ag = scan_antigravity_quota_in(tmp.path(), now);
    assert!(claude.installed_or_seen);
    assert_eq!(claude.orca_5h_used_pct, Some(38.0));
    assert_eq!(claude.orca_7d_used_pct, Some(58.0));
    assert!(ag.installed_or_seen);
    assert_eq!(ag.orca_gemini_5h.as_ref().map(|w| w.used_pct), Some(32.0));
    assert_eq!(ag.orca_gemini_7d.as_ref().map(|w| w.used_pct), Some(70.0));
    assert_eq!(
        ag.orca_third_party_5h.as_ref().map(|w| w.used_pct),
        Some(0.0)
    );
    assert_eq!(
        ag.orca_third_party_7d.as_ref().map(|w| w.used_pct),
        Some(5.0)
    );

    let serialized = format!(
        "{}{}",
        serde_json::to_string(&claude).unwrap(),
        serde_json::to_string(&ag).unwrap()
    );
    assert!(!serialized.contains("secret.person@example.com"));

    // Expired resetAt -> returns reset window (0% used, resets_at: None) so Gemini 5h never vanishes from UI
    let expired = serde_json::json!({
        "version": 1,
        "series": {
            "local|claude|default|session": { "windowMinutes": 300, "points": [[now - 20_000, 88, now - 10]] },
            "local|antigravity|p1|gemini-5h": { "windowMinutes": 300, "points": [[now - 20_000, 91, now - 10]] }
        }
    });
    fs::write(mac_file, expired.to_string()).unwrap();
    let parsed_expired = read_orca_usage_from_path(mac_file, now).expect("reset window preserved");
    assert_eq!(
        parsed_expired.claude.as_ref().and_then(|c| c.pct_5h),
        Some(0.0)
    );
    assert_eq!(
        parsed_expired.claude.as_ref().and_then(|c| c.resets_5h),
        None
    );
    let ag_fallback = scan_antigravity_quota_in(tmp.path(), now);
    let g5_reset = ag_fallback
        .orca_gemini_5h
        .expect("Gemini 5h stays visible as 0% reset window");
    assert_eq!(g5_reset.used_pct, 0.0);
    assert_eq!(g5_reset.resets_at, None);
    assert_eq!(g5_reset.updated_at, Some(now - 20_000));
}

#[tokio::test]
async fn direct_with_chained_proxy_routes_api_balance_and_ag_probe_through_chained_proxy() {
    let _sys_lock = acquire_sys_lock().await;
    let tmp = TempDir::new().unwrap();
    let state = AppState::load_or_default(tmp.path().join("state.json"));
    let guard = NetworkGuard::new();
    let now = 1_797_350_000u64;

    let srv = MockHttpServer::start(|path, _| match path {
        "/user/balance" => (
            200,
            r#"{"balance_infos":[{"currency":"USD","total_balance":"33.25"}]}"#.to_string(),
        ),
        "/api/v1/key" => (200, r#"{"data":{"limit_remaining":21.5}}"#.to_string()),
        _ => (200, r#"{"ok":true}"#.to_string()),
    });
    let proxy = MockForwardProxy::spawn(srv.addr).await;
    set_chained_proxy(Some(proxy.http_url()));

    {
        let mut w = state.write().await;
        activate_pro_in_state(&mut w, now);
    }
    save_quota_api_key_in(&state, tmp.path(), "deepseek", "sk-ds-cp-1", now)
        .await
        .unwrap();
    save_quota_api_key_in(&state, tmp.path(), "openrouter", "sk-or-cp-1", now)
        .await
        .unwrap();
    let env = make_cockpit_env(tmp.path(), &srv.base_url, vec![srv.base_url.clone()], now);

    let snap = get_quota_cockpit_snapshot_with_env(&state, Some(&guard), true, &env)
        .await
        .unwrap();
    assert!(!snap.network_paused);
    assert_eq!(snap.antigravity.health_probes.len(), 1);
    assert!(snap.antigravity.health_probes[0].reachable);
    assert_eq!(snap.deepseek.balance_usd, Some(33.25));
    assert_eq!(snap.openrouter.limit_remaining_usd, Some(21.5));
    assert_eq!(
        proxy.hit_count(),
        3,
        "all 3 Direct requests must pass through chained_proxy"
    );
    assert_eq!(srv.hit_count(), 3);
}

#[tokio::test]
async fn direct_cold_start_without_chained_proxy_or_vpn_and_blocked_providers_makes_zero_http_requests()
 {
    let _sys_lock = acquire_sys_lock().await;
    let tmp = TempDir::new().unwrap();
    let state = AppState::load_or_default(tmp.path().join("state.json"));
    let guard = NetworkGuard::new();
    let now = 1_797_350_000u64;

    let srv = MockHttpServer::start(|_, _| (200, r#"{"ok":true}"#.to_string()));
    {
        let mut w = state.write().await;
        activate_pro_in_state(&mut w, now);
    }
    save_quota_api_key_in(&state, tmp.path(), "deepseek", "sk-ds-cold-1", now)
        .await
        .unwrap();
    save_quota_api_key_in(&state, tmp.path(), "openrouter", "sk-or-cold-1", now)
        .await
        .unwrap();
    let env = make_cockpit_env(tmp.path(), &srv.base_url, vec![srv.base_url.clone()], now);

    // 1. Direct cold start without chained_proxy and without VPN -> 0 HTTP calls
    let cold = get_quota_cockpit_snapshot_with_env(&state, Some(&guard), true, &env)
        .await
        .unwrap();
    assert_eq!(srv.hit_count(), 0);
    assert!(cold.antigravity.health_probes.is_empty());
    assert_eq!(cold.deepseek.status, "stale_offline");
    assert_eq!(cold.openrouter.status, "stale_offline");

    // 2. Direct cold start with !blocked_providers.is_empty() -> 0 HTTP calls and network_paused=true
    let _ = state.block_provider("openai").await;
    let blocked = get_quota_cockpit_snapshot_with_env(&state, Some(&guard), true, &env)
        .await
        .unwrap();
    assert_eq!(srv.hit_count(), 0);
    assert!(blocked.network_paused);
    assert!(!blocked.include_network);
    assert!(blocked.antigravity.health_probes.is_empty());
    assert_eq!(blocked.deepseek.status, "stale_offline");
    assert_eq!(blocked.openrouter.status, "stale_offline");
}
