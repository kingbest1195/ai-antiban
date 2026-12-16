//! Integration tests for Pro token activation, GuardBridge 403 downgrade,
//! passive ingest precedence, and Ed25519 signature length validation.

use std::sync::{Arc, Mutex};

use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use zastava_lib::commands::pro::activate_pro_token_with_env;
use zastava_lib::core::pro_token::{
    DEFAULT_PRO_GRACE_HOURS, PRO_DOMAIN_PREFIX, ProPlan, ProTokenParseError, ProTokenPayload,
    parse_pro_token,
};
use zastava_lib::guard_bridge::{poll_once, send_heartbeat};
use zastava_lib::licensing::{
    apply_guard_403_downgrade_to_data, apply_pro_token_to_data_with_lookup,
    apply_verified_pro_payload, handle_guard_403_pro_downgrade, resolve_pro_access_from_state,
};
use zastava_lib::proxy::NetworkGuard;
use zastava_lib::state::{AppState, AppStateData, ProEntitlementStatus};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

fn generate_test_keypair() -> (Ed25519KeyPair, [u8; 32]) {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("generate pkcs8");
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("parse pkcs8");
    let pubkey: [u8; 32] = pair
        .public_key()
        .as_ref()
        .try_into()
        .expect("32-byte pubkey");
    (pair, pubkey)
}

fn sign_pro_token(payload: &ProTokenPayload, pair: &Ed25519KeyPair) -> String {
    let raw_payload_bytes = serde_json::to_vec(payload).expect("serialize payload");
    let mut msg = Vec::with_capacity(PRO_DOMAIN_PREFIX.len() + raw_payload_bytes.len());
    msg.extend_from_slice(PRO_DOMAIN_PREFIX);
    msg.extend_from_slice(&raw_payload_bytes);
    let sig = pair.sign(&msg);
    format!(
        "zastava://pro/{}.{}",
        URL_SAFE_NO_PAD.encode(&raw_payload_bytes),
        URL_SAFE_NO_PAD.encode(sig.as_ref())
    )
}

fn sample_payload(plan: ProPlan, issued_at: u64, expires_at: u64) -> ProTokenPayload {
    ProTokenPayload {
        v: 1,
        kid: "p1".to_string(),
        plan,
        issued_at,
        expires_at,
        grace_hours: DEFAULT_PRO_GRACE_HOURS,
        nonce: "0123456789abcdef".to_string(),
    }
}

#[tokio::test]
async fn guard_bridge_403_downgrades_pro_gracefully_without_stopping_protection() {
    let (pair, _pubkey) = generate_test_keypair();
    let now = zastava_lib::licensing::now_unix_secs();
    let payload = sample_payload(ProPlan::Pro, now - 1000, now + 86_400);
    let tok = sign_pro_token(&payload, &pair);

    let dir = TempDir::new().unwrap();
    let state = AppState::load_or_default(dir.path().join("state.json"));
    let guard = NetworkGuard::new();

    // Seed verified active Pro + enabled GuardBridge pointing to a local 403 server.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        for _ in 0..2 {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let body = r#"{"detail":"Подписка Zastava Pro не активна"}"#;
                let resp = format!(
                    "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        }
    });

    {
        let mut w = state.write().await;
        apply_verified_pro_payload(
            &mut w.v43.pro_entitlement,
            &tok,
            &payload,
            "guard_pair",
            now,
        );
        assert_eq!(w.v43.pro_entitlement.status, ProEntitlementStatus::Active);
        w.v42.guard_bridge.enabled = true;
        w.v42.guard_bridge.endpoint_url = format!("http://{addr}");
        w.v42.guard_bridge.device_token_enc = Some("dev-tok-1".to_string());
    }

    // Both heartbeat and poll return HTTP 403 -> non-fatal downgrade to Grace, NetworkGuard stays intact.
    let hb_err = send_heartbeat(&state, &guard, 0).await.unwrap_err();
    assert_eq!(hb_err, "HTTP 403");
    let poll_err = poll_once(&state, 0).await.unwrap_err();
    assert_eq!(poll_err, "HTTP 403");
    let _ = srv.await;

    let after = state.get_data().await;
    assert_eq!(
        after.v43.pro_entitlement.status,
        ProEntitlementStatus::Grace
    );
    assert!(after.v43.pro_entitlement.offline_grace_started_at.is_some());
    assert!(!guard.is_manual_killswitch());

    // After > 72h, transitions to Free.
    let mut ent_after = after.v43.pro_entitlement.clone();
    let exp = ent_after.expires_at.unwrap();
    apply_guard_403_downgrade_to_data(&mut ent_after, exp + 72 * 3600 + 1);
    assert_eq!(ent_after.status, ProEntitlementStatus::Free);
    assert!(!resolve_pro_access_from_state(&ent_after, exp + 72 * 3600 + 1).is_pro_allowed());

    // Calling handle_guard_403_pro_downgrade directly on Free is a safe no-op.
    handle_guard_403_pro_downgrade(&state).await;
}

#[tokio::test]
async fn activate_pro_token_supports_deep_link_and_pro_code_http_exchange() {
    let (pair, pubkey) = generate_test_keypair();
    let now = zastava_lib::licensing::now_unix_secs();
    let payload = sample_payload(ProPlan::Team, now.saturating_sub(60), now + 30 * 86_400);
    let tok = sign_pro_token(&payload, &pair);

    let dir = TempDir::new().unwrap();
    let state = AppState::load_or_default(dir.path().join("state.json"));

    // 1. Direct deep-link activation.
    let res_dl =
        activate_pro_token_with_env(&state, &tok, None, 0, |kid| (kid == "p1").then_some(pubkey))
            .await
            .expect("deep link activation succeeds");
    assert!(res_dl.is_pro_allowed);
    assert_eq!(res_dl.plan, "team");
    assert_eq!(res_dl.activated_via, "deep_link");

    // 2. ZSTV-PRO-XXXX-XXXX HTTP exchange against mock server.
    let captured_req = Arc::new(Mutex::new(String::new()));
    let captured_clone = Arc::clone(&captured_req);
    let tok_for_srv = tok.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            *captured_clone.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).to_string();
            let body = serde_json::json!({
                "ok": true,
                "pro_token": tok_for_srv,
                "plan": "team",
                "expires_at": payload.expires_at,
                "grace_hours": 72,
                "devices_used": 1,
                "max_devices": 3
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });

    let base_url = format!("http://{addr}");
    let res_code =
        activate_pro_token_with_env(&state, "zstv-pro-ab23-cd89", Some(&base_url), 0, |kid| {
            (kid == "p1").then_some(pubkey)
        })
        .await
        .expect("ZSTV-PRO code activation succeeds");
    let _ = srv.await;

    let req_line = captured_req.lock().unwrap().clone();
    assert!(req_line.starts_with("GET /pro-token/ZSTV-PRO-AB23-CD89"));
    assert!(res_code.is_pro_allowed);
    assert_eq!(res_code.activated_via, "pro_code");
    assert_eq!(res_code.devices_used, Some(1));
    assert_eq!(res_code.max_devices, Some(3));

    assert_ne!(pubkey, [0u8; 32]);
}

#[test]
fn passive_ingest_never_clobbers_active_pro_with_expired_or_weaker_token() {
    let (pair, pubkey) = generate_test_keypair();
    let now = 1_770_000_000u64;
    let strong_exp = now + 30 * 86_400;
    let weaker_exp = now + 5 * 86_400;
    let stronger_exp = now + 60 * 86_400;
    let expired_exp = now - 3600;

    let strong_tok = sign_pro_token(&sample_payload(ProPlan::Pro, now - 60, strong_exp), &pair);
    let weaker_tok = sign_pro_token(
        &sample_payload(ProPlan::ZastavaVpn, now - 60, weaker_exp),
        &pair,
    );
    let expired_tok = sign_pro_token(
        &sample_payload(ProPlan::ZastavaVpn, now - 86_400, expired_exp),
        &pair,
    );
    let stronger_tok = sign_pro_token(
        &sample_payload(ProPlan::Team, now - 60, stronger_exp),
        &pair,
    );

    let mut data = AppStateData::default();
    let lookup = |k: &str| (k == "p1").then_some(pubkey);
    assert!(apply_pro_token_to_data_with_lookup(
        &mut data,
        &strong_tok,
        "pro_code",
        now,
        lookup,
    ));
    assert_eq!(data.v43.pro_entitlement.expires_at, Some(strong_exp));
    assert_eq!(data.v43.pro_entitlement.plan.as_deref(), Some("pro"));

    // Passive ingest with expired or shorter token must NOT overwrite active Pro.
    for passive_src in ["key_v2", "key_meta", "guard_poll", "guard_heartbeat"] {
        assert!(!apply_pro_token_to_data_with_lookup(
            &mut data,
            &expired_tok,
            passive_src,
            now,
            lookup,
        ));
        assert!(!apply_pro_token_to_data_with_lookup(
            &mut data,
            &weaker_tok,
            passive_src,
            now,
            lookup,
        ));
        assert_eq!(data.v43.pro_entitlement.expires_at, Some(strong_exp));
        assert_eq!(data.v43.pro_entitlement.plan.as_deref(), Some("pro"));
        assert_eq!(
            data.v43.pro_entitlement.activated_via.as_deref(),
            Some("pro_code")
        );
    }

    // Passive ingest with a LONGER valid token upgrades normally.
    assert!(apply_pro_token_to_data_with_lookup(
        &mut data,
        &stronger_tok,
        "key_meta",
        now,
        lookup,
    ));
    assert_eq!(data.v43.pro_entitlement.expires_at, Some(stronger_exp));
    assert_eq!(data.v43.pro_entitlement.plan.as_deref(), Some("team"));

    // Explicit deep_link activation can switch to a fresh active token even if shorter.
    assert!(apply_pro_token_to_data_with_lookup(
        &mut data,
        &weaker_tok,
        "deep_link",
        now,
        lookup,
    ));
    assert_eq!(data.v43.pro_entitlement.expires_at, Some(weaker_exp));
    assert_eq!(
        data.v43.pro_entitlement.activated_via.as_deref(),
        Some("deep_link")
    );
}

#[test]
fn guard_403_only_downgrades_guard_activated_entitlements() {
    let (pair, pubkey) = generate_test_keypair();
    let now = 1_770_000_000u64;
    let payload = sample_payload(ProPlan::Pro, now - 100, now + 86_400);
    let tok = sign_pro_token(&payload, &pair);
    let lookup = |k: &str| (k == "p1").then_some(pubkey);

    for standalone_src in ["pro_code", "key_v2", "deep_link"] {
        let mut data = AppStateData::default();
        assert!(apply_pro_token_to_data_with_lookup(
            &mut data,
            &tok,
            standalone_src,
            now,
            lookup,
        ));
        assert!(!apply_guard_403_downgrade_to_data(
            &mut data.v43.pro_entitlement,
            now
        ));
        assert_eq!(
            data.v43.pro_entitlement.status,
            ProEntitlementStatus::Active
        );
    }

    for guard_src in ["guard_pair", "guard_poll", "guard_heartbeat"] {
        let mut data = AppStateData::default();
        assert!(apply_pro_token_to_data_with_lookup(
            &mut data, &tok, guard_src, now, lookup,
        ));
        assert!(apply_guard_403_downgrade_to_data(
            &mut data.v43.pro_entitlement,
            now
        ));
        assert_eq!(data.v43.pro_entitlement.status, ProEntitlementStatus::Grace);
    }
}

#[test]
fn parse_pro_token_rejects_non_86_char_signature_length() {
    let (pair, _) = generate_test_keypair();
    let tok = sign_pro_token(&sample_payload(ProPlan::Pro, 100, 200), &pair);
    let (head, sig) = tok.rsplit_once('.').unwrap();
    assert_eq!(sig.len(), 86);

    assert_eq!(
        parse_pro_token(&format!("{head}.{}", &sig[..85])).unwrap_err(),
        ProTokenParseError::InvalidSignatureLength
    );
    assert_eq!(
        parse_pro_token(&format!("{head}.{sig}A")).unwrap_err(),
        ProTokenParseError::InvalidSignatureLength
    );
    assert_eq!(
        parse_pro_token(&format!("{head}.{}", "A".repeat(200))).unwrap_err(),
        ProTokenParseError::InvalidSignatureLength
    );
    assert_eq!(
        parse_pro_token(&format!("{head}.{sig}==")).unwrap_err(),
        ProTokenParseError::InvalidSignatureBase64
    );
}
