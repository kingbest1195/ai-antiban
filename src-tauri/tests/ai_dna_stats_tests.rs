//! Integration tests for AI Rhythm (`ai_dna_stats.json`), v3.3 state compatibility, and proxy counter hooks.

use chrono::NaiveDate;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use zastava_lib::auditor::Auditor;
use zastava_lib::auditor::geo_matrix::{CheckStatus, ProviderId};
use zastava_lib::auditor::payment_readiness::{
    AxisScore, PaymentChannel, PaymentReadinessAxes, PaymentReadinessReport, ReadinessTier,
};
use zastava_lib::clean_room::quarantine::QuarantineActivationInput;
use zastava_lib::commands::payment::activate_post_payment_quarantine_with;
use zastava_lib::proxy::ProxyServer;
use zastava_lib::proxy::hold_queue::HoldQueue;
use zastava_lib::routing::{DIRECT_ROUTE_ID, Entry, EntryProto, Route};
use zastava_lib::state::ai_dna::AI_DNA_SCHEMA_VERSION;
use zastava_lib::state::{
    AI_DNA_STATS_FILE_NAME, AiDnaStore, AiRhythmStats, AppState, SupporterState, V33State,
    classify_ai_product,
};

async fn send_proxy_raw(addr: std::net::SocketAddr, req: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(req).await.unwrap();
    let _ = stream.shutdown().await;
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut buf)).await;
    String::from_utf8_lossy(&buf).into_owned()
}

#[test]
fn canary_and_synthetic_probes_excluded_from_hits_and_leaks() {
    let store = AiDnaStore::new_in_memory();
    let day = NaiveDate::from_ymd_opt(2026, 11, 20).unwrap();

    // Canary variations (lowercase, uppercase, with port, embedded) + synthetic probes
    for host in [
        "canary-test.anthropic.zastava.local",
        "CANARY-TEST.anthropic.zastava.local:443",
        "probe.canary-test.claude.ai:443",
        "health.zastava.local:443",
        "localhost:8899",
        "127.0.0.1:443",
        "1.1.1.1:443",
    ] {
        assert_eq!(classify_ai_product(host), None, "must ignore {host}");
        store.record_domain_hit_at(host, day, 14);
        store.record_intercepted_leak_at(host, day);
    }

    let snap = store.snapshot();
    assert!(snap.days.is_empty());
    assert_eq!(snap.total_intercepted_leaks, 0);
    assert_eq!(snap.leak_free_streak_days, 0);

    // Real domains with mixed case and :port normalize and classify into the 6 buckets
    assert_eq!(classify_ai_product("CLAUDE.AI:443"), Some("claude"));
    assert_eq!(classify_ai_product("api.anthropic.com:443"), Some("claude"));
    assert_eq!(
        classify_ai_product("antigravity.google:443"),
        Some("antigravity")
    );
    assert_eq!(
        classify_ai_product("daily-cloudcode-pa.googleapis.com:443"),
        Some("antigravity")
    );
    assert_eq!(classify_ai_product("chatgpt.com:443"), Some("chatgpt"));
    assert_eq!(classify_ai_product("gemini.google.com:443"), Some("gemini"));
    assert_eq!(classify_ai_product("api2.cursor.sh:443"), Some("cursor"));
    assert_eq!(classify_ai_product("codex.openai.com:443"), Some("codex"));
}

#[test]
fn atomic_save_and_reload_round_trip() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join(AI_DNA_STATS_FILE_NAME);
    let day = NaiveDate::from_ymd_opt(2026, 11, 20).unwrap();

    let store = AiDnaStore::load_or_default(path.clone());
    store.record_domain_hit_at("claude.ai:443", day, 9);
    store.record_domain_hit_at("api.anthropic.com:443", day, 9);
    store.record_domain_hit_at("antigravity.google:443", day, 15);
    store.record_intercepted_leak_at("chatgpt.com:443", day);
    store.record_payment_without_kyc();
    assert!(store.is_dirty());

    store.flush_now().unwrap();
    assert!(!store.is_dirty());
    assert!(path.exists());

    // Ensure no leftover temporary atomic write files remain
    let leftover_tmps: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
        .collect();
    assert!(
        leftover_tmps.is_empty(),
        "leftover tmp files: {leftover_tmps:?}"
    );

    let reloaded = AiDnaStore::load_or_default(path);
    let snap = reloaded.snapshot();
    assert_eq!(snap.schema_version, AI_DNA_SCHEMA_VERSION);
    assert_eq!(snap.total_intercepted_leaks, 1);
    assert_eq!(snap.leak_free_streak_days, 1);
    assert_eq!(snap.payments_without_kyc, 1);

    let d = snap.days.get("2026-11-20").unwrap();
    assert_eq!(d.products.get("claude"), Some(&2));
    assert_eq!(d.products.get("antigravity"), Some(&1));
    assert_eq!(d.hours_local[9], 2);
    assert_eq!(d.hours_local[15], 1);
    assert_eq!(d.intercepted_leaks, 1);
}

#[test]
fn debounced_maybe_flush_respects_interval() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join(AI_DNA_STATS_FILE_NAME);
    let day = NaiveDate::from_ymd_opt(2026, 11, 20).unwrap();

    let store_long =
        AiDnaStore::new(Some(path.clone())).with_flush_interval(Duration::from_secs(60));
    store_long.record_domain_hit_at("claude.ai", day, 10);
    assert!(!store_long.maybe_flush().unwrap());
    assert!(!path.exists());

    let store_zero = AiDnaStore::new(Some(path.clone())).with_flush_interval(Duration::ZERO);
    store_zero.record_domain_hit_at("claude.ai", day, 10);
    assert!(store_zero.maybe_flush().unwrap());
    assert!(path.exists());
    assert!(!store_zero.is_dirty());
}

#[test]
fn real_interception_increments_leaks_without_resetting_streak() {
    let day1 = NaiveDate::from_ymd_opt(2026, 11, 17).unwrap();
    let day2 = NaiveDate::from_ymd_opt(2026, 11, 18).unwrap();
    let day3 = NaiveDate::from_ymd_opt(2026, 11, 19).unwrap();
    let day4 = NaiveDate::from_ymd_opt(2026, 11, 20).unwrap();

    let store = AiDnaStore::new_in_memory();
    store.record_domain_hit_at("claude.ai", day1, 10);
    store.record_domain_hit_at("claude.ai", day2, 11);
    store.record_domain_hit_at("claude.ai", day3, 12);
    store.record_domain_hit_at("claude.ai", day4, 13);
    assert_eq!(store.snapshot().leak_free_streak_days, 4);

    // Real interception on day4 (AI domain & checkout domain) must NOT reset streak
    store.record_intercepted_leak_at("api.anthropic.com:443", day4);
    store.record_intercepted_leak_at("checkout.stripe.com:443", day4);

    let snap = store.snapshot();
    assert_eq!(snap.total_intercepted_leaks, 2);
    assert_eq!(snap.leak_free_streak_days, 4);

    // Pre-seeded higher streak is also never reset by an interception
    let seeded = AiDnaStore::from_stats(
        AiRhythmStats {
            leak_free_streak_days: 12,
            ..Default::default()
        },
        None,
    );
    seeded.record_intercepted_leak_at("claude.ai", day4);
    let seeded_snap = seeded.snapshot();
    assert_eq!(seeded_snap.total_intercepted_leaks, 1);
    assert_eq!(seeded_snap.leak_free_streak_days, 12);
}

#[test]
fn window_7d_and_30d_aggregation_and_first_session_threshold() {
    let today = NaiveDate::from_ymd_opt(2026, 11, 28).unwrap();
    let store = AiDnaStore::new_in_memory();

    // 3 active days within trailing 7d window (offsets 0, 2, 5)
    for offset in [0i64, 2, 5] {
        let d = today - chrono::Duration::days(offset);
        store.record_domain_hit_at("claude.ai", d, 22);
        store.record_domain_hit_at("claude.ai", d, 22);
        store.record_domain_hit_at("antigravity.google", d, 14);
    }
    // 5 older active days inside 30d window (offsets 10, 12, 15, 20, 25) -> total 8 active days in 30d
    for offset in [10i64, 12, 15, 20, 25] {
        let d = today - chrono::Duration::days(offset);
        store.record_domain_hit_at("cursor.com", d, 16);
        store.record_domain_hit_at("codex.openai.com", d, 16);
    }
    // 1 day outside 30d window (offset 35) -> excluded from both 7d and 30d
    store.record_domain_hit_at("chatgpt.com", today - chrono::Duration::days(35), 11);

    let sum7 = store.build_summary_at(7, today);
    assert_eq!(sum7.window_days, 7);
    assert_eq!(sum7.active_days, 3);
    assert!(sum7.is_first_session);
    assert_eq!(sum7.total_ai_hits, 9);
    assert_eq!(sum7.top_product.as_deref(), Some("claude"));
    assert_eq!(sum7.top_stack, vec!["claude", "antigravity"]);
    assert_eq!(sum7.peak_local_hour, Some(22));
    assert!(sum7.estimated_ai_hours >= 6.0);
    assert_eq!(sum7.product_totals[0].product, "claude");
    assert_eq!(sum7.product_totals[0].hits, 6);

    let sum30 = store.build_summary_at(30, today);
    assert_eq!(sum30.window_days, 30);
    assert_eq!(sum30.active_days, 8);
    assert!(!sum30.is_first_session);
    assert_eq!(sum30.total_ai_hits, 19);
    assert_eq!(sum30.top_product.as_deref(), Some("claude"));
    assert_eq!(sum30.top_stack.len(), 3);
    assert!(sum30.product_totals.iter().all(|p| p.product != "chatgpt"));
}

#[test]
fn backward_compat_deserializes_v322_state_json_without_v33_key() {
    let dir = TempDir::new().unwrap();
    let state_path = dir.path().join("state.json");
    let v322_json = r#"{
        "schema_version": 3,
        "pinned_ip": "1.2.3.4",
        "strict_pinning_enabled": true,
        "onboarding_v2_2_done": true,
        "onboarding_v3_done": true,
        "whats_new_v3_seen": true,
        "bin_radar_opt_in": false
    }"#;
    std::fs::write(&state_path, v322_json).unwrap();

    let loaded = AppState::load_or_default(state_path.clone());
    let data = tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(loaded.get_data());
    assert_eq!(data.schema_version, 3);
    assert_eq!(data.pinned_ip.as_deref(), Some("1.2.3.4"));
    assert!(data.strict_pinning_enabled);
    assert_eq!(data.v33, V33State::default());
    assert!(!data.v33.star_prompt_dismissed);
    assert!(!data.v33.ai_dna_hide_vpn);
    assert!(data.v33.supporter.is_none());

    // Round-trip populated SupporterState
    let populated = V33State {
        star_prompt_dismissed: true,
        ai_dna_hide_vpn: true,
        supporter: Some(SupporterState {
            v: 1,
            kid: "k2026".to_string(),
            tier: "supporter".to_string(),
            goal_id: "goal-v33".to_string(),
            issued_at: 1_700_000_000,
            activated_at: 1_700_000_100,
            nonce: "abc123".to_string(),
            tg_hash: "deadbeef".to_string(),
        }),
        active_preset: None,
    };
    let json = serde_json::to_string(&populated).unwrap();
    let back: V33State = serde_json::from_str(&json).unwrap();
    assert_eq!(back, populated);
}

#[tokio::test]
async fn proxy_hooks_record_hits_and_leaks_and_ignore_canary() {
    let sink = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sink_addr = sink.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = sink.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                let _ = s.read(&mut buf).await;
            });
        }
    });

    let ai_dna = AiDnaStore::new_in_memory();
    let app_state = AppState::new_in_memory();
    app_state
        .allow_provider_for_session("anthropic")
        .await
        .unwrap();
    let auditor = Auditor::new().unwrap();
    let hold_queue = Arc::new(HoldQueue::new());
    let server = Arc::new(
        ProxyServer::bind_ephemeral(auditor, app_state.clone(), hold_queue, Some(sink_addr))
            .await
            .unwrap()
            .with_ai_dna(ai_dna.clone()),
    );
    let addr = server.bound_addr;
    let srv_task = tokio::spawn(Arc::clone(&server).run());

    // 1. Allowed CONNECT to claude.ai:443 -> records claude hit
    let resp_ok = send_proxy_raw(
        addr,
        b"CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n",
    )
    .await;
    assert!(resp_ok.contains("200 Connection Established"), "{resp_ok}");

    // 2. Plain HTTP to AI host -> blocked + records intercepted leak
    let resp_http = send_proxy_raw(
        addr,
        b"GET http://api.anthropic.com/v1/messages HTTP/1.1\r\nHost: api.anthropic.com\r\n\r\n",
    )
    .await;
    assert!(resp_http.contains("403"), "{resp_http}");

    // 3. Canary CONNECT when blocked -> ignored by both hit and leak counters
    app_state.block_provider("anthropic").await.unwrap();
    let resp_canary = send_proxy_raw(
        addr,
        b"CONNECT canary-test.anthropic.zastava.local:443 HTTP/1.1\r\nHost: canary-test.anthropic.zastava.local:443\r\n\r\n",
    )
    .await;
    assert!(
        resp_canary.contains("INTERCEPTED_BY_KILLSWITCH"),
        "{resp_canary}"
    );

    let snap = ai_dna.snapshot();
    assert_eq!(snap.total_intercepted_leaks, 1);
    let today_key = chrono::Local::now()
        .date_naive()
        .format("%Y-%m-%d")
        .to_string();
    let today_entry = snap.days.get(&today_key).unwrap();
    assert_eq!(today_entry.products.get("claude"), Some(&1));
    assert_eq!(today_entry.intercepted_leaks, 1);

    srv_task.abort();
}

#[tokio::test]
async fn alias_proxy_records_ai_dna_hits_on_route_and_direct_and_ignores_canary() {
    // Sink that acts as a direct upstream target AND as an HTTP CONNECT proxy route entry.
    let route_proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let route_port = route_proxy.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = route_proxy.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await;
            });
        }
    });

    let direct_sink = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let direct_addr = direct_sink.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = direct_sink.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                let _ = s.read(&mut buf).await;
            });
        }
    });

    let ai_dna = AiDnaStore::new_in_memory();
    let app_state = AppState::new_in_memory();
    app_state
        .upsert_route(Route {
            id: "alias-ai-dna-route".to_string(),
            label: "NL Alias".to_string(),
            country: Some("NL".to_string()),
            exit_ip: None,
            expires_at: None,
            tier: None,
            quota_gb: None,
            issued_at: None,
            sub_url: None,
            grace_extended: false,
            entries: vec![Entry {
                proto: EntryProto::Http,
                host: "127.0.0.1".to_string(),
                port: route_port,
                username: None,
                password: None,
                sni: None,
            }],
            raw_key: format!("http://127.0.0.1:{route_port}"),
            enabled: true,
            added_at: 0,
        })
        .await
        .unwrap();

    let server = Arc::new(
        ProxyServer::bind_ephemeral(
            Auditor::new().unwrap(),
            app_state.clone(),
            Arc::new(HoldQueue::new()),
            Some(direct_addr),
        )
        .await
        .unwrap()
        .with_ai_dna(ai_dna.clone()),
    );

    // 1. Routed alias records chatgpt.com hit and ignores canary.
    let routed_alias = Arc::new(
        server
            .bind_alias_on(
                Some("alias-ai-dna-route".to_string()),
                Some(ProviderId::Openai),
                None,
                None,
            )
            .await
            .unwrap(),
    );
    let routed_addr = routed_alias.bound_addr;
    let routed_task = tokio::spawn(Arc::clone(&routed_alias).run());

    let resp_routed = send_proxy_raw(
        routed_addr,
        b"CONNECT chatgpt.com:443 HTTP/1.1\r\nHost: chatgpt.com:443\r\n\r\n",
    )
    .await;
    assert!(
        resp_routed.contains("200 Connection Established"),
        "{resp_routed}"
    );

    let resp_routed_canary = send_proxy_raw(
        routed_addr,
        b"CONNECT canary-test.anthropic.zastava.local:443 HTTP/1.1\r\nHost: canary-test.anthropic.zastava.local:443\r\n\r\n",
    )
    .await;
    assert!(
        resp_routed_canary.contains("200 Connection Established"),
        "{resp_routed_canary}"
    );

    // 2. Direct alias records claude.ai hit and ignores canary.
    let direct_alias = Arc::new(
        server
            .bind_alias_on(
                Some(DIRECT_ROUTE_ID.to_string()),
                Some(ProviderId::Anthropic),
                None,
                None,
            )
            .await
            .unwrap(),
    );
    let direct_alias_addr = direct_alias.bound_addr;
    let direct_task = tokio::spawn(Arc::clone(&direct_alias).run());

    let resp_direct = send_proxy_raw(
        direct_alias_addr,
        b"CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n",
    )
    .await;
    assert!(
        resp_direct.contains("200 Connection Established"),
        "{resp_direct}"
    );

    let today_key = chrono::Local::now()
        .date_naive()
        .format("%Y-%m-%d")
        .to_string();
    let snap = ai_dna.snapshot();
    let today_entry = snap.days.get(&today_key).unwrap();
    assert_eq!(today_entry.products.get("chatgpt"), Some(&1));
    assert_eq!(today_entry.products.get("claude"), Some(&1));

    routed_task.abort();
    direct_task.abort();
}

#[tokio::test]
async fn clean_checkout_and_payshield_confirmation_record_payment_without_kyc() {
    let sink = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sink_addr = sink.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = sink.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                let _ = s.read(&mut buf).await;
            });
        }
    });

    let ai_dna = AiDnaStore::new_in_memory();
    let app_state = AppState::new_in_memory();
    let auditor = Auditor::new().unwrap();
    let server = Arc::new(
        ProxyServer::bind_ephemeral(
            auditor.clone(),
            app_state.clone(),
            Arc::new(HoldQueue::new()),
            Some(sink_addr),
        )
        .await
        .unwrap()
        .with_ai_dna(ai_dna.clone()),
    );
    let axis = |id: &str| AxisScore {
        id: id.to_string(),
        label: id.to_string(),
        score: 25,
        max_score: 25,
        status: CheckStatus::Ok,
        notes: vec![],
    };
    server
        .checkout_guard
        .set_cached_report(PaymentReadinessReport {
            score: 95,
            tier: ReadinessTier::Green,
            axes: PaymentReadinessAxes {
                network_base: axis("network_base"),
                card_bin: axis("card_bin"),
                geo_billing_parity: axis("geo_billing_parity"),
                channel_env_warmup: axis("channel_env_warmup"),
            },
            warnings: vec![],
            blockers: vec![],
            recommended_action: None,
            requires_matching_billing: false,
            fail_closed_bin: false,
            channel: PaymentChannel::DirectCard,
            evaluated_at: 0,
        })
        .await;

    let addr = server.bound_addr;
    let srv_task = tokio::spawn(Arc::clone(&server).run());

    // 1. Clean checkout pass to checkout.stripe.com increments payments_without_kyc once.
    let resp1 = send_proxy_raw(
        addr,
        b"CONNECT checkout.stripe.com:443 HTTP/1.1\r\nHost: checkout.stripe.com:443\r\n\r\n",
    )
    .await;
    assert!(resp1.contains("200 Connection Established"), "{resp1}");
    assert_eq!(ai_dna.snapshot().payments_without_kyc, 1);

    // 2. Parallel/repeat checkout.stripe.com socket in same 15m window does not double-count.
    let resp2 = send_proxy_raw(
        addr,
        b"CONNECT checkout.stripe.com:443 HTTP/1.1\r\nHost: checkout.stripe.com:443\r\n\r\n",
    )
    .await;
    assert!(resp2.contains("200 Connection Established"), "{resp2}");
    assert_eq!(ai_dna.snapshot().payments_without_kyc, 1);

    // 3. KYC host (withpersona.com) NEVER increments payments_without_kyc.
    let resp_kyc = send_proxy_raw(
        addr,
        b"CONNECT inquiry.withpersona.com:443 HTTP/1.1\r\nHost: inquiry.withpersona.com:443\r\n\r\n",
    )
    .await;
    assert!(
        resp_kyc.contains("200 Connection Established"),
        "{resp_kyc}"
    );
    assert_eq!(ai_dna.snapshot().payments_without_kyc, 1);

    // 4. PayShield post-payment confirmation command increments payments_without_kyc.
    let status = activate_post_payment_quarantine_with(
        QuarantineActivationInput {
            profile_id: None,
            route_id: None,
            exit_ip: Some("185.10.20.30".to_string()),
            exit_asn: Some(24940),
            exit_country: Some("NL".to_string()),
        },
        &app_state,
        &auditor,
        Some(&ai_dna),
    )
    .await
    .unwrap();
    assert!(status.active);
    assert_eq!(ai_dna.snapshot().payments_without_kyc, 2);

    srv_task.abort();
}

#[test]
fn honest_longest_session_night_hours_legacy_compat_and_codex_bucket_separation() {
    use zastava_lib::state::classify_ai_product_with_hint;

    let store = AiDnaStore::new_in_memory();
    let d1 = NaiveDate::from_ymd_opt(2026, 12, 10).unwrap();
    let d2 = NaiveDate::from_ymd_opt(2026, 12, 11).unwrap();
    let base_ts: u64 = 1_796_860_800; // monotonic unix seconds

    // Continuous 45-min session with gaps <= 15 min (0m, +12m, +26m, +40m, +45m), then 16m break (+61m).
    for (idx, offset_mins) in [0u64, 12, 26, 40, 45, 61].iter().enumerate() {
        let inst = std::time::Instant::now() + Duration::from_secs((idx as u64 + 1) * 40);
        store.record_domain_hit_with_ts(
            "api.anthropic.com:443",
            Some("claude-code/1.0"),
            None,
            inst,
            d1,
            if *offset_mins < 60 { 1 } else { 2 },
            base_ts + offset_mins * 60,
        );
    }
    // Night hours on d1: hours 0, 1, 2 (00:00..03:00 -> 3 slots). Add hour 0 & 4 on d2, plus 05:00 & 14:00.
    store.record_domain_hit_at("claude.ai", d1, 0);
    store.record_domain_hit_at("api.openai.com", d2, 0);
    store.record_domain_hit_at("api.openai.com", d2, 4);
    store.record_domain_hit_at("api.openai.com", d2, 5);
    store.record_domain_hit_at("api.openai.com", d2, 14);

    let summary = store.build_summary_at(7, d2);
    assert_eq!(summary.active_days, 2);
    assert_eq!(
        summary.longest_session_mins, 45,
        "must measure <=15m continuous gap, not slot hours"
    );
    assert_eq!(
        summary.night_hours_count, 5,
        "slots 0,1,2 on d1 + slots 0,4 on d2"
    );

    // Legacy ai_dna_stats.json without longest_session_mins deserializes cleanly.
    let legacy_json = r#"{
        "schema_version": 1,
        "days": {
            "2026-12-10": {
                "products": { "claude": 3 },
                "hours_local": [0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                "intercepted_leaks": 0
            }
        }
    }"#;
    let legacy: AiRhythmStats = serde_json::from_str(legacy_json).unwrap();
    let leg_sum = legacy.build_summary_at(7, d1);
    assert_eq!(leg_sum.longest_session_mins, 0);
    assert_eq!(leg_sum.night_hours_count, 1);
    assert_eq!(leg_sum.active_days, 1);

    // Zero-MITM codex / chatgpt / cursor / claude disambiguation.
    assert_eq!(
        classify_ai_product_with_hint("api.openai.com:443", Some("codex-cli/0.2.0"), None),
        Some("codex")
    );
    assert_eq!(
        classify_ai_product_with_hint("chatgpt.com:443", None, Some("codex-desktop")),
        Some("codex")
    );
    assert_eq!(
        classify_ai_product_with_hint("chatgpt.com:443", Some("Mozilla/5.0"), None),
        Some("chatgpt")
    );
    assert_eq!(
        classify_ai_product_with_hint("api.anthropic.com:443", Some("Cursor/0.46"), None),
        Some("cursor")
    );
    assert_eq!(
        classify_ai_product_with_hint("api.anthropic.com:443", Some("claude-code/1.0"), None),
        Some("claude")
    );
}
