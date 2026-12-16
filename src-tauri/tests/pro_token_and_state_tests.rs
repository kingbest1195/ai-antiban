//! Integration & cryptographic tests for Wave 2A (`F5` Core):
//! `schema_v43.rs`, `core/pro_token.rs`, `licensing/pro_token.rs`, `KeyV2`/`routes_sub`/`GuardBridge`,
//! and `activate_pro_token` (`zastava://pro/...` & `ZSTV-PRO-XXXX-XXXX`).

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use tempfile::TempDir;

use zastava_lib::commands::pro::pro_status_view_from;
use zastava_lib::commands::routes_sub::parse_subscription_response;
use zastava_lib::core::pro_token::{
    DEFAULT_PRO_GRACE_HOURS, PRO_DOMAIN_PREFIX, ProAccessStatus, ProPlan, ProTokenParseError,
    ProTokenPayload, normalize_pro_code, parse_pro_token, resolve_pro_access_status,
};
use zastava_lib::licensing::{
    ProTokenVerifyError, apply_pro_token_to_data_with_lookup, is_pro_pubkey_configured,
    resolve_pro_access_from_state, verify_pro_token, verify_pro_token_with_lookup,
    verify_pro_token_with_pubkey,
};
use zastava_lib::routing::key::extract_pro_token_from_route_key;
use zastava_lib::state::{
    AgentConfigPin, AppState, AppStateData, ClaudeJsonlCacheEntry, ClaudeJsonlUsageSummary,
    LastQuotaAlertsState, OptInProviderKeyRef, ProEntitlementStatus, ProviderQuotaSnapshot,
    QuotaApiKeysState, QuotaCockpitCacheState, V43State,
};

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

#[test]
fn ed25519_sign_and_verify_all_plans_with_domain_prefix() {
    let (pair, pubkey) = generate_test_keypair();
    let plans = [
        ProPlan::ZastavaVpn,
        ProPlan::DedicatedIsp,
        ProPlan::Pro,
        ProPlan::Concierge,
        ProPlan::Team,
        ProPlan::Trial,
        ProPlan::Supporter,
    ];
    for plan in plans {
        let payload = sample_payload(plan, 1_765_000_000, 1_767_592_000);
        let token = sign_pro_token(&payload, &pair);
        let parsed = parse_pro_token(&token).expect("valid token parses");
        assert!(parsed.signing_message().starts_with(PRO_DOMAIN_PREFIX));
        let verified = verify_pro_token_with_pubkey(&token, &pubkey).expect("valid sig verifies");
        assert_eq!(verified, payload);

        let mixed_case = format!("  ZASTAVA://Pro/{}  ", &token["zastava://pro/".len()..]);
        let verified_case =
            verify_pro_token_with_pubkey(&mixed_case, &pubkey).expect("case-insensitive scheme");
        assert_eq!(verified_case.plan, plan);
    }
}

#[test]
fn tampered_payload_or_signature_fails_with_invalid_signature() {
    let (pair, pubkey) = generate_test_keypair();
    let payload = sample_payload(ProPlan::Pro, 1_765_000_000, 1_767_592_000);
    let raw_payload_bytes = serde_json::to_vec(&payload).unwrap();
    let mut msg = Vec::from(PRO_DOMAIN_PREFIX);
    msg.extend_from_slice(&raw_payload_bytes);
    let sig_bytes: [u8; 64] = pair.sign(&msg).as_ref().try_into().unwrap();

    // Flip 1 byte in JSON payload (`nonce` digit) while keeping valid JSON & schema.
    let mut tampered_payload = raw_payload_bytes.clone();
    let pos = tampered_payload
        .windows(4)
        .position(|w| w == b"abcd")
        .expect("nonce substring");
    tampered_payload[pos] = b'e';
    let tampered_payload_token = format!(
        "zastava://pro/{}.{}",
        URL_SAFE_NO_PAD.encode(&tampered_payload),
        URL_SAFE_NO_PAD.encode(sig_bytes)
    );
    assert_eq!(
        verify_pro_token_with_pubkey(&tampered_payload_token, &pubkey).unwrap_err(),
        ProTokenVerifyError::InvalidSignature
    );

    // Flip 1 byte in signature.
    let mut tampered_sig = sig_bytes;
    tampered_sig[0] ^= 0x01;
    let tampered_sig_token = format!(
        "zastava://pro/{}.{}",
        URL_SAFE_NO_PAD.encode(&raw_payload_bytes),
        URL_SAFE_NO_PAD.encode(tampered_sig)
    );
    assert_eq!(
        verify_pro_token_with_pubkey(&tampered_sig_token, &pubkey).unwrap_err(),
        ProTokenVerifyError::InvalidSignature
    );
}

#[test]
fn unknown_field_and_malformed_tokens_are_rejected_and_zero_pubkey_fails_closed() {
    let (pair, pubkey) = generate_test_keypair();
    let raw_json = br#"{"v":1,"kid":"p1","plan":"pro","issued_at":1765000000,"expires_at":1767592000,"grace_hours":72,"nonce":"abcd1234","extra_admin":true}"#;
    let mut msg = Vec::from(PRO_DOMAIN_PREFIX);
    msg.extend_from_slice(raw_json);
    let sig = pair.sign(&msg);
    let token_unknown = format!(
        "zastava://pro/{}.{}",
        URL_SAFE_NO_PAD.encode(raw_json),
        URL_SAFE_NO_PAD.encode(sig.as_ref())
    );
    let err = verify_pro_token_with_pubkey(&token_unknown, &pubkey).unwrap_err();
    assert!(matches!(
        err,
        ProTokenVerifyError::Parse(ProTokenParseError::InvalidJson(_))
    ));

    // Embedded production pubkey is configured; zero pubkey / empty lookup fails closed.
    assert!(is_pro_pubkey_configured());
    let valid_token = sign_pro_token(&sample_payload(ProPlan::Pro, 100, 200), &pair);
    assert_eq!(
        verify_pro_token_with_pubkey(&valid_token, &[0u8; 32]),
        Err(ProTokenVerifyError::PubkeyNotConfigured)
    );
    assert_eq!(
        verify_pro_token_with_lookup(&valid_token, |_| None),
        Err(ProTokenVerifyError::PubkeyNotConfigured)
    );
    assert_eq!(
        verify_pro_token(&valid_token),
        Err(ProTokenVerifyError::InvalidSignature)
    );

    // Unknown kid fails with UnsupportedKeyId.
    let mut unknown_kid_payload = sample_payload(ProPlan::Pro, 100, 200);
    unknown_kid_payload.kid = "p99".to_string();
    let unknown_kid_tok = sign_pro_token(&unknown_kid_payload, &pair);
    assert_eq!(
        verify_pro_token_with_lookup(&unknown_kid_tok, |k| (k == "p1").then_some(pubkey))
            .unwrap_err(),
        ProTokenVerifyError::UnsupportedKeyId("p99".to_string())
    );

    // Pro code normalization.
    assert_eq!(
        normalize_pro_code("  zstv-pro-ab23-cd89 "),
        Some("ZSTV-PRO-AB23-CD89".to_string())
    );
    assert_eq!(normalize_pro_code("ZSTV-PRO-1010-ABCD"), None);
    assert_eq!(normalize_pro_code("ZSTV-AB23-CD89"), None);
}

#[test]
fn offline_access_transitions_active_grace_free_and_pending_never_grants_pro() {
    let issued = 1_765_000_000u64;
    let exp = issued + 30 * 86_400;
    let grace_end = exp + 72 * 3600;

    assert_eq!(
        resolve_pro_access_status(ProPlan::DedicatedIsp, exp, 72, exp),
        ProAccessStatus::ProActive {
            plan: ProPlan::DedicatedIsp,
            expires_at: exp
        }
    );
    assert!(resolve_pro_access_status(ProPlan::DedicatedIsp, exp, 72, exp).is_pro_allowed());

    let in_grace = resolve_pro_access_status(ProPlan::DedicatedIsp, exp, 72, exp + 1);
    assert_eq!(
        in_grace,
        ProAccessStatus::ProGrace {
            plan: ProPlan::DedicatedIsp,
            expires_at: exp,
            grace_until: grace_end
        }
    );
    assert!(in_grace.is_pro_allowed());
    assert!(resolve_pro_access_status(ProPlan::DedicatedIsp, exp, 72, grace_end).is_pro_allowed());

    let after_grace = resolve_pro_access_status(ProPlan::DedicatedIsp, exp, 72, grace_end + 1);
    assert_eq!(after_grace, ProAccessStatus::Free);
    assert!(!after_grace.is_pro_allowed());

    // PendingVerification (when pubkey=[0;32]) MUST strictly resolve to Free.
    let (pair, _) = generate_test_keypair();
    let tok = sign_pro_token(&sample_payload(ProPlan::Pro, issued, exp), &pair);
    let mut data = AppStateData::default();
    let changed = apply_pro_token_to_data_with_lookup(&mut data, &tok, "key_v2", issued, |_| None);
    assert!(changed);
    assert_eq!(
        data.v43.pro_entitlement.status,
        ProEntitlementStatus::PendingVerification
    );
    assert_eq!(
        resolve_pro_access_from_state(&data.v43.pro_entitlement, issued),
        ProAccessStatus::Free
    );
    assert!(
        !pro_status_view_from(&data.v43.pro_entitlement, issued).is_pro_allowed,
        "unverified token must never grant Pro"
    );
}

#[test]
fn legacy_v420_state_json_deserializes_cleanly_and_redacts_pro_token() {
    let legacy_v42_json = r#"{
      "schema_version": 3,
      "hide_ip_mode": true,
      "split_tunnel_mode": true,
      "v42": {
        "survival": {
          "zero_leak_streak_days": 14,
          "blocked_leaks_count": 5
        },
        "guard_bridge": {
          "enabled": false,
          "endpoint_url": "https://zastava.site",
          "device_label": "macOS Desktop"
        }
      }
    }"#;
    let mut parsed: AppStateData =
        serde_json::from_str(legacy_v42_json).expect("v4.2.0 state.json must deserialize");
    assert!(parsed.hide_ip_mode);
    assert_eq!(parsed.v42.survival.zero_leak_streak_days, 14);
    assert_eq!(parsed.v42.survival.blocked_leaks_count, 5);
    assert_eq!(parsed.v43, V43State::default());

    let (pair, pubkey) = generate_test_keypair();
    let payload = sample_payload(ProPlan::Concierge, 1_765_000_000, 1_768_000_000);
    let tok = sign_pro_token(&payload, &pair);
    apply_pro_token_to_data_with_lookup(&mut parsed, &tok, "deep_link", 1_765_000_010, |k| {
        (k == "p1").then_some(pubkey)
    });

    let dbg = format!("{parsed:?}");
    assert!(!dbg.contains(&tok));
    assert!(dbg.contains("***"));

    let redacted = parsed.redacted_for_ui();
    assert_eq!(redacted.v43.pro_entitlement.pro_token, None);
    assert_eq!(
        redacted.v43.pro_entitlement.plan.as_deref(),
        Some("concierge")
    );
    assert_eq!(
        redacted.v43.pro_entitlement.status,
        ProEntitlementStatus::Active
    );
}

#[tokio::test]
async fn v43_state_roundtrip_persists_all_fields_to_disk() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("state.json");
    let state = AppState::load_or_default(path.clone());
    let mut claude_map = BTreeMap::new();
    claude_map.insert(
        "/Users/demo/.claude/projects/p1/s1.jsonl".to_string(),
        ClaudeJsonlCacheEntry {
            mtime_secs: 1_765_000_123,
            size: 4096,
            usage_summary: ClaudeJsonlUsageSummary {
                input_tokens: 1200,
                output_tokens: 450,
                cache_creation_tokens: 100,
                cache_read_tokens: 800,
                sessions_count: 1,
                last_event_at: Some(1_765_000_120),
                model: Some("claude-sonnet-4-5".to_string()),
            },
        },
    );
    {
        let mut w = state.write().await;
        w.v43 = V43State {
            creator_preset_enabled: true,
            tmutil_excluded: true,
            quota_cockpit_cache: QuotaCockpitCacheState {
                claude_jsonl: claude_map,
                codex: Some(ProviderQuotaSnapshot {
                    provider: "codex".to_string(),
                    fetched_at: 1_765_000_200,
                    remaining_pct: Some(74.5),
                    status: "ok".to_string(),
                    ..Default::default()
                }),
                deepseek: None,
                openrouter: Some(ProviderQuotaSnapshot {
                    provider: "openrouter".to_string(),
                    fetched_at: 1_765_000_200,
                    balance_usd: Some(12.34),
                    currency: Some("USD".to_string()),
                    status: "ok".to_string(),
                    ..Default::default()
                }),
                updated_at: Some(1_765_000_200),
            },
            agent_hygiene_pins: vec![AgentConfigPin {
                path: "~/.claude/CLAUDE.md".to_string(),
                sha256: "a".repeat(64),
                pinned_at: 1_765_000_300,
            }],
            last_quota_alerts: LastQuotaAlertsState {
                codex_low: Some(1_765_000_400),
                codex_reset: None,
                ag_429: Some(1_765_000_500),
                hygiene_tamper: None,
            },
            quota_api_keys: QuotaApiKeysState {
                deepseek: OptInProviderKeyRef {
                    enabled: false,
                    secret_id: None,
                    key_hint: None,
                    updated_at: None,
                },
                openrouter: OptInProviderKeyRef {
                    enabled: true,
                    secret_id: Some("openrouter_api_key".to_string()),
                    key_hint: Some("sk-or-...9f2a".to_string()),
                    updated_at: Some(1_765_000_600),
                },
            },
            ..Default::default()
        };
    }
    state.save_async().await.unwrap();
    let reloaded = AppState::load_or_default(path);
    let data = reloaded.get_data().await;
    assert!(data.v43.creator_preset_enabled);
    assert!(data.v43.tmutil_excluded);
    assert_eq!(data.v43.quota_cockpit_cache.claude_jsonl.len(), 1);
    assert_eq!(
        data.v43
            .quota_cockpit_cache
            .codex
            .as_ref()
            .and_then(|c| c.remaining_pct),
        Some(74.5)
    );
    assert_eq!(data.v43.agent_hygiene_pins.len(), 1);
    assert_eq!(data.v43.last_quota_alerts.ag_429, Some(1_765_000_500));
    assert_eq!(
        data.v43.quota_api_keys.openrouter.secret_id.as_deref(),
        Some("openrouter_api_key")
    );
}

#[test]
fn key_v2_and_routes_sub_extract_pro_token() {
    let (pair, _) = generate_test_keypair();
    let pro_tok = sign_pro_token(
        &sample_payload(ProPlan::ZastavaVpn, 1_765_000_000, 1_767_592_000),
        &pair,
    );
    let key_json = serde_json::json!({
        "v": 2,
        "id": "zstv-1",
        "label": "NL",
        "expires_at": 1767592000u64,
        "pro_token": pro_tok,
        "entry": [{"proto": "https", "host": "nl.example.net", "port": 443}]
    })
    .to_string();
    let zkey = format!("zastava://{}", URL_SAFE_NO_PAD.encode(key_json.as_bytes()));

    assert_eq!(
        extract_pro_token_from_route_key(&zkey).as_deref(),
        Some(pro_tok.as_str())
    );
    let sub_meta_key = parse_subscription_response(None, &zkey, 1_765_000_000).unwrap();
    assert_eq!(sub_meta_key.pro_token.as_deref(), Some(pro_tok.as_str()));

    let json_meta = serde_json::json!({
        "zastava_key": zkey,
        "expires_at": 1767592000u64,
        "pro_token": pro_tok
    })
    .to_string();
    let sub_meta_json = parse_subscription_response(None, &json_meta, 1_765_000_000).unwrap();
    assert_eq!(sub_meta_json.pro_token.as_deref(), Some(pro_tok.as_str()));
    assert!(sub_meta_json.updated_route.is_some());
}
