//! End-to-end integration tests for Wave 3B `SetupBundleV1` (`ZSTV-XXXX-XXXX`):
//! Ed25519 signature verification, active-Route fallback, network drop before `/confirm`,
//! Zero-Regression merge invariants, 1-click rollback, and Zero-LOLBin static audit.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use zastava_lib::commands::setup_bundle::{
    apply_setup_bundle_with_env, preview_setup_bundle_with_env,
};
use zastava_lib::commands::setup_bundle_merge::rollback_last_setup_bundle_in;
use zastava_lib::core::setup_bundle::{SETUP_BUNDLE_DOMAIN_PREFIX, SignedSetupBundleEnvelope};
use zastava_lib::routing::{Entry, EntryProto, Route};
use zastava_lib::state::{
    AppState, AppStateData, CleanProfileStatus, CleanRoomProfile, PostPaymentQuarantine,
    STATE_FILE_NAME,
};

fn make_keypair() -> (Ed25519KeyPair, [u8; 32]) {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let pubkey: [u8; 32] = pair.public_key().as_ref().try_into().unwrap();
    (pair, pubkey)
}

fn sign_envelope(
    pair: &Ed25519KeyPair,
    payload_json: &str,
    key_id: &str,
) -> SignedSetupBundleEnvelope {
    let mut msg = Vec::with_capacity(SETUP_BUNDLE_DOMAIN_PREFIX.len() + payload_json.len());
    msg.extend_from_slice(SETUP_BUNDLE_DOMAIN_PREFIX);
    msg.extend_from_slice(payload_json.as_bytes());
    let sig = pair.sign(&msg);
    SignedSetupBundleEnvelope {
        payload_json: payload_json.to_string(),
        signature_b64: STANDARD.encode(sig.as_ref()),
        key_id: key_id.to_string(),
    }
}

fn build_valid_payload_json() -> String {
    serde_json::json!({
        "version": 1,
        "bundle_id": "550e8400-e29b-41d4-a716-446655440011",
        "issued_at": "2026-12-11T00:00:00Z",
        "expires_at": "2030-12-12T00:00:00Z",
        "routes": [{
            "name": "Личный IP Нидерланды",
            "raw_key": "socks5://user1:pass1@93.184.216.34:1080",
            "sub_url": "https://zastava.site/sub/tok1",
            "is_default": true
        }],
        "provider_routes": {
            "anthropic": "Личный IP Нидерланды",
            "google_ai": "Личный IP Нидерланды"
        },
        "network": {
            "hide_ip_mode": true,
            "split_tunnel_mode": true,
            "proxy_github_oauth": true,
            "proxy_x_oauth": false,
            "proxy_perplexity": true,
            "sync_ai_tz_enabled": true
        },
        "shields": {
            "claude_telemetry_mode": "strict",
            "cowork_guard_enabled": true,
            "antigravity_shield_enabled": true
        },
        "clean_room": {
            "create_profile_name": "Новый чистый контур",
            "bind_to_default_route": true
        },
        "guard_pairing_code": "G7K9P2"
    })
    .to_string()
}

async fn spawn_mock_bundle_server(
    envelope: SignedSetupBundleEnvelope,
    fail_confirm: bool,
    pair_ok: bool,
) -> (String, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let get_hits = Arc::new(AtomicUsize::new(0));
    let confirm_hits = Arc::new(AtomicUsize::new(0));
    let get_hits_bg = Arc::clone(&get_hits);
    let confirm_hits_bg = Arc::clone(&confirm_hits);
    let env_json = serde_json::to_string(&envelope).unwrap();

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let env_json = env_json.clone();
            let get_hits = Arc::clone(&get_hits_bg);
            let confirm_hits = Arc::clone(&confirm_hits_bg);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");

                let (status, body) = if first_line.starts_with("GET /setup-bundle/") {
                    get_hits.fetch_add(1, Ordering::SeqCst);
                    ("200 OK", env_json)
                } else if first_line.starts_with("POST /setup-bundle/")
                    && first_line.contains("/confirm")
                {
                    confirm_hits.fetch_add(1, Ordering::SeqCst);
                    if fail_confirm {
                        let _ = sock.shutdown().await;
                        return;
                    }
                    ("200 OK", r#"{"ok":true,"status":"applied"}"#.to_string())
                } else if first_line.starts_with("POST /guard/pair") {
                    if pair_ok {
                        ("200 OK", r#"{"device_token":"tok-guard-123","binding_id":7,"device_label":"Desktop"}"#.to_string())
                    } else {
                        (
                            "503 Service Unavailable",
                            r#"{"detail":"unavailable"}"#.to_string(),
                        )
                    }
                } else {
                    ("404 Not Found", r#"{"detail":"not found"}"#.to_string())
                };

                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    (
        format!("http://127.0.0.1:{}", addr.port()),
        get_hits,
        confirm_hits,
    )
}

fn existing_route() -> Route {
    Route {
        id: "r-existing-user".to_string(),
        label: "Мой старый сервер".to_string(),
        country: Some("DE".to_string()),
        exit_ip: None,
        expires_at: None,
        tier: None,
        quota_gb: None,
        issued_at: None,
        sub_url: None,
        grace_extended: false,
        entries: vec![Entry {
            proto: EntryProto::Socks5,
            host: "1.1.1.1".to_string(),
            port: 1080,
            username: None,
            password: None,
            sni: None,
        }],
        raw_key: "socks5://1.1.1.1:1080".to_string(),
        enabled: true,
        added_at: 1_700_000_000,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn tampered_payload_or_unknown_key_id_fails_before_state_mutation() {
    let (pair, pubkey) = make_keypair();
    let mut env = sign_envelope(&pair, &build_valid_payload_json(), "b1");
    env.payload_json = env.payload_json.replacen("93.184.216.34", "8.8.8.8", 1);

    let tmp = tempfile::tempdir().unwrap();
    let state = AppState::load_or_default(tmp.path().join(STATE_FILE_NAME));
    let before = state.get_data().await;

    let (base_url, _, _) = spawn_mock_bundle_server(env, false, true).await;
    let err = apply_setup_bundle_with_env(
        "ZSTV-AB29-XY7Z",
        true,
        Some(&tmp.path().to_path_buf()),
        &state,
        Some(&base_url),
        0,
        |kid| (kid == "b1").then_some(pubkey),
    )
    .await
    .unwrap_err();
    assert!(err.contains("Ed25519") || err.contains("подпись"), "{err}");
    assert_eq!(state.get_data().await, before);
    assert!(!tmp.path().join("setup_bundle_rollback.json").exists());

    // Unknown key_id must also fail cleanly
    let unknown_env = sign_envelope(&pair, &build_valid_payload_json(), "b99");
    let (base2, _, _) = spawn_mock_bundle_server(unknown_env, false, true).await;
    let err2 = preview_setup_bundle_with_env(
        "zastava://setup/ZSTV-AB29-XY7Z",
        &state,
        Some(&base2),
        0,
        |kid| (kid == "b1").then_some(pubkey),
    )
    .await
    .unwrap_err();
    assert!(err2.contains("b99"), "{err2}");
}

#[tokio::test(flavor = "multi_thread")]
async fn confirm_network_drop_preserves_local_apply_and_allows_retry_and_zero_regression_rollback()
{
    let (pair, pubkey) = make_keypair();
    let env = sign_envelope(&pair, &build_valid_payload_json(), "b1");
    let lookup = |kid: &str| (kid == "b1").then_some(pubkey);

    let tmp = tempfile::tempdir().unwrap();
    let profiles_file = tmp.path().join("profiles.json");
    let profiles_before = serde_json::json!({
        "profiles": [{ "id": "default", "isolated_device_id": "keep-dev-id-999" }]
    })
    .to_string();
    std::fs::write(&profiles_file, &profiles_before).unwrap();

    let mut initial = AppStateData::default();
    initial.routes.push(existing_route());
    initial.manual_killswitch = true;
    initial.clean_room.tainted_ips = HashMap::from([("185.10.20.30".to_string(), 1_700_000_000)]);
    initial.clean_room.global_post_payment_quarantine = Some(PostPaymentQuarantine {
        started_at: 1_700_000_000,
        expires_at: 1_800_000_000,
        pinned_route_id: Some("r-existing-user".into()),
        pinned_exit_ip: Some("1.1.1.1".into()),
        pinned_asn: Some(13335),
        pinned_country: Some("DE".into()),
        overridden_at: None,
    });
    initial.clean_room.profiles.push(CleanRoomProfile {
        id: "cr-existing".into(),
        label: "Старый профиль".into(),
        provider: "anthropic".into(),
        browser_engine: "chrome".into(),
        bound_route_id: Some("r-existing-user".into()),
        last_exit_ip: None,
        last_exit_country: None,
        status: CleanProfileStatus::Ready,
        created_at: 1_700_000_000,
        last_opened_at: None,
        warmup_started_at: None,
        launchpad_step: 4,
        completed_checklist: vec!["done".into()],
        post_payment_quarantine: None,
    });

    let state = AppState::load_or_default(tmp.path().join(STATE_FILE_NAME));
    state.replace_data_and_save(initial.clone()).await.unwrap();

    // 1) Network drop on /confirm (fail_confirm = true): local apply still succeeds!
    let (base_drop, get_hits, confirm_hits) =
        spawn_mock_bundle_server(env.clone(), true, true).await;
    let preview =
        preview_setup_bundle_with_env("ZSTV-AB29-XY7Z", &state, Some(&base_drop), 0, lookup)
            .await
            .unwrap()
            .0;
    assert_eq!(preview.routes_to_add.len(), 1);
    assert!(preview.has_guard_pairing_code);
    assert!(preview.clean_room_to_create.is_some());

    let res = apply_setup_bundle_with_env(
        "ZSTV-AB29-XY7Z",
        true,
        Some(&tmp.path().to_path_buf()),
        &state,
        Some(&base_drop),
        0,
        lookup,
    )
    .await
    .unwrap();
    assert!(!res.confirm_sent);
    assert!(res.can_rollback);
    assert_eq!(res.added_routes, 1);
    assert!(res.guard_paired);
    assert_eq!(get_hits.load(Ordering::SeqCst), 2);
    assert_eq!(confirm_hits.load(Ordering::SeqCst), 1);

    // Zero-Regression assertions: old route, quarantine, tainted_ips, manual_killswitch, old CR profile & isolated_device_id untouched!
    let after = state.get_data().await;
    assert_eq!(after.routes.len(), 2);
    assert!(after.routes.iter().any(|r| r.id == "r-existing-user"));
    assert!(after.manual_killswitch);
    assert_eq!(after.clean_room.tainted_ips, initial.clean_room.tainted_ips);
    assert_eq!(
        after.clean_room.global_post_payment_quarantine,
        initial.clean_room.global_post_payment_quarantine
    );
    assert_eq!(after.clean_room.profiles.len(), 2);
    assert_eq!(after.clean_room.profiles[0].id, "cr-existing");
    assert_eq!(
        after.provider_routes.get("gemini").map(String::as_str),
        after.default_route_id.as_deref()
    );
    assert!(after.v42.guard_bridge.enabled);
    assert_eq!(
        std::fs::read_to_string(&profiles_file).unwrap(),
        profiles_before
    );

    // 2) Re-applying does not duplicate routes or Clean Room profile, and succeeds when confirm recovers
    let (base_ok, _, confirm_hits_ok) = spawn_mock_bundle_server(env, false, false).await;
    let retry_res = apply_setup_bundle_with_env(
        "zastava://setup/ZSTV-AB29-XY7Z",
        false,
        Some(&tmp.path().to_path_buf()),
        &state,
        Some(&base_ok),
        0,
        lookup,
    )
    .await
    .unwrap();
    assert!(retry_res.confirm_sent);
    assert_eq!(retry_res.added_routes, 0);
    assert_eq!(retry_res.created_clean_room, None);
    assert_eq!(confirm_hits_ok.load(Ordering::SeqCst), 1);

    // 3) Rollback restores pre-bundle snapshot accurately (note: rollback restores snapshot from most recent apply; let's test fresh apply -> rollback!)
    state.replace_data_and_save(initial.clone()).await.unwrap();
    let _ = apply_setup_bundle_with_env(
        "ZSTV-AB29-XY7Z",
        false,
        Some(&tmp.path().to_path_buf()),
        &state,
        Some(&base_ok),
        0,
        lookup,
    )
    .await
    .unwrap();
    assert_eq!(state.get_data().await.routes.len(), 2);
    assert!(!state.get_data().await.v42.guard_bridge.enabled);

    let rb = rollback_last_setup_bundle_in(tmp.path(), &state)
        .await
        .unwrap();
    assert!(rb.ok);
    assert_eq!(state.get_data().await, initial);
    // Persisted state.json also reflects exact rollback
    let reloaded = AppState::load_from_file(&tmp.path().join(STATE_FILE_NAME)).unwrap();
    assert_eq!(reloaded.routes.len(), 1);
    assert_eq!(reloaded.clean_room.profiles.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn preview_falls_back_through_active_route_when_direct_endpoint_unreachable() {
    let (pair, pubkey) = make_keypair();
    let env = sign_envelope(&pair, &build_valid_payload_json(), "b1");
    let env_json = serde_json::to_string(&env).unwrap();

    // Closed direct port
    let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = dead.local_addr().unwrap().port();
    drop(dead);

    // Mock HTTP proxy route listener
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = proxy_listener.accept().await {
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{env_json}",
                env_json.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.shutdown().await;
        }
    });

    let mut data = AppStateData {
        default_route_id: Some("r-proxy".into()),
        ..Default::default()
    };
    data.routes.push(Route {
        id: "r-proxy".into(),
        label: "Proxy".into(),
        country: Some("NL".into()),
        exit_ip: None,
        expires_at: None,
        tier: None,
        quota_gb: None,
        issued_at: None,
        sub_url: None,
        grace_extended: false,
        entries: vec![Entry {
            proto: EntryProto::Http,
            host: "127.0.0.1".into(),
            port: proxy_port,
            username: None,
            password: None,
            sni: None,
        }],
        raw_key: format!("http://127.0.0.1:{proxy_port}"),
        enabled: true,
        added_at: 1,
    });
    let state = AppState::new(data, None);

    let dead_base = format!("http://127.0.0.1:{dead_port}");
    let (preview, _) =
        preview_setup_bundle_with_env("ZSTV-AB29-XY7Z", &state, Some(&dead_base), 0, |kid| {
            (kid == "b1").then_some(pubkey)
        })
        .await
        .unwrap();
    assert_eq!(preview.code, "ZSTV-AB29-XY7Z");
    assert_eq!(preview.routes_to_add.len(), 1);
}

#[test]
fn setup_bundle_modules_contain_zero_lolbin_patterns() {
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    for rel in [
        "src/core/setup_bundle.rs",
        "src/core/setup_bundle_validate.rs",
        "src/commands/setup_bundle.rs",
        "src/commands/setup_bundle_merge.rs",
    ] {
        let content = std::fs::read_to_string(manifest_dir.join(rel)).unwrap();
        let lower = content.to_ascii_lowercase();
        for forbidden in [
            "command::new",
            "powershell",
            "cmd.exe",
            "schtasks",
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
