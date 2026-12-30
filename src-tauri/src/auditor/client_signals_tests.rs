use super::*;
use crate::core::client_signals::{IosAppSignal, ResetWaveNotice};
use chrono::{DateTime, Utc};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use tempfile::TempDir;

fn test_keypair() -> (Ed25519KeyPair, [u8; 32]) {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("generate pkcs8");
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("parse pkcs8");
    let pubkey: [u8; 32] = kp.public_key().as_ref().try_into().expect("32-byte pubkey");
    (kp, pubkey)
}

fn sign_raw_envelope(kp: &Ed25519KeyPair, payload_json: &str) -> String {
    let msg = signing_payload_bytes(payload_json);
    let sig = kp.sign(&msg);
    let env = serde_json::json!({
        "payload_json": payload_json,
        "signature_ed25519_b64": B64_STD.encode(sig.as_ref()),
    });
    serde_json::to_string(&env).expect("serialize envelope")
}

fn valid_payload_json() -> String {
    serde_json::json!({
        "schema_version": 1,
        "generated_at_utc": "2026-12-10T12:00:00Z",
        "ttl_seconds": 21600,
        "ios_app": {
            "enabled": true,
            "app_store_url": "https://apps.apple.com/app/id6740123456",
            "bundle_id": "io.zastava.ios",
            "app_store_id": "6740123456",
            "min_ios_version": "17.0",
            "badge_ru": "App Store"
        },
        "reset_waves": [
            {
                "id": "wave-2026-12-10-claude",
                "provider": "anthropic",
                "window": "weekly",
                "detected_at_utc": "2026-12-10T10:00:00Z",
                "expires_at_utc": "2026-12-12T10:00:00Z",
                "title_ru": "Сброс лимитов Claude",
                "note_ru": "Наблюдается массовая волна сброса."
            }
        ]
    })
    .to_string()
}

#[test]
fn valid_signature_passes_verification() {
    let (kp, pubkey) = test_keypair();
    let raw = sign_raw_envelope(&kp, &valid_payload_json());

    let parsed = verify_client_signals_envelope_with_key(&raw, &pubkey).expect("valid envelope");
    assert_eq!(parsed.schema_version, 1);
    assert!(parsed.ios_app.enabled);
    assert_eq!(parsed.ios_app.app_store_id, "6740123456");
    assert_eq!(parsed.reset_waves.len(), 1);
    assert_eq!(parsed.reset_waves[0].window, "weekly");
}

#[test]
fn tampered_payload_byte_is_rejected() {
    let (kp, pubkey) = test_keypair();
    let payload = valid_payload_json();
    let raw = sign_raw_envelope(&kp, &payload);
    let mut env: serde_json::Value = serde_json::from_str(&raw).unwrap();
    env["payload_json"] = serde_json::Value::String(payload.replace("6740123456", "6740123457"));
    let tampered = serde_json::to_string(&env).unwrap();

    let err = verify_client_signals_envelope_with_key(&tampered, &pubkey).unwrap_err();
    assert!(err.contains("Подпись"), "unexpected error: {err}");
}

#[test]
fn zero_pubkey_fails_closed() {
    let (kp, _) = test_keypair();
    let raw = sign_raw_envelope(&kp, &valid_payload_json());
    let err = verify_client_signals_envelope_with_key(&raw, &[0u8; 32]).unwrap_err();
    assert!(err.contains("не настроен"), "unexpected error: {err}");
}

#[test]
fn unknown_future_fields_and_unknown_window_succeed() {
    let (kp, pubkey) = test_keypair();
    let payload = serde_json::json!({
        "schema_version": 1,
        "generated_at_utc": "2026-12-15T00:00:00Z",
        "ttl_seconds": 21600,
        "future_root_flag": { "nested": [1, 2, 3] },
        "ios_app": {
            "enabled": false,
            "future_ios_field": "ok"
        },
        "reset_waves": [
            {
                "id": "wave-beta",
                "provider": "openai",
                "window": "weekly_beta",
                "detected_at_utc": "2026-12-15T00:00:00Z",
                "expires_at_utc": "2026-12-20T00:00:00Z",
                "title_ru": "Бета-сброс",
                "future_wave_meta": true
            }
        ]
    })
    .to_string();
    let raw = sign_raw_envelope(&kp, &payload);
    let mut env: serde_json::Value = serde_json::from_str(&raw).unwrap();
    env["future_envelope_hint"] = serde_json::Value::String("v2".to_string());
    let envelope_with_extra = serde_json::to_string(&env).unwrap();

    let parsed = verify_client_signals_envelope_with_key(&envelope_with_extra, &pubkey)
        .expect("forward compat");
    assert_eq!(parsed.reset_waves.len(), 1);
    assert_eq!(parsed.reset_waves[0].window, "weekly_beta");
}

#[test]
fn anti_downgrade_rejects_older_version_and_timestamp() {
    let current = ClientSignalsV1 {
        schema_version: 2,
        generated_at_utc: "2026-12-15T12:00:00Z".to_string(),
        ttl_seconds: 21_600,
        ios_app: IosAppSignal::default(),
        reset_waves: vec![],
    };

    let older_version = ClientSignalsV1 {
        schema_version: 1,
        generated_at_utc: "2026-12-20T00:00:00Z".to_string(),
        ..current.clone()
    };
    assert!(validate_signals_not_downgrade(&older_version, &current).is_err());

    let older_ts = ClientSignalsV1 {
        schema_version: 2,
        generated_at_utc: "2026-12-14T23:59:59Z".to_string(),
        ..current.clone()
    };
    assert!(validate_signals_not_downgrade(&older_ts, &current).is_err());

    let newer_ts = ClientSignalsV1 {
        schema_version: 2,
        generated_at_utc: "2026-12-15T12:00:01Z".to_string(),
        ..current.clone()
    };
    assert!(validate_signals_not_downgrade(&newer_ts, &current).is_ok());

    let same_ts = current.clone();
    assert!(validate_signals_not_downgrade(&same_ts, &current).is_ok());
}

#[test]
fn active_reset_waves_filters_expired_and_invalid_dates() {
    let now = DateTime::parse_from_rfc3339("2026-12-10T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let signals = ClientSignalsV1 {
        schema_version: 1,
        generated_at_utc: "2026-12-10T00:00:00Z".to_string(),
        ttl_seconds: 21_600,
        ios_app: IosAppSignal::default(),
        reset_waves: vec![
            ResetWaveNotice {
                id: "expired".into(),
                provider: "anthropic".into(),
                window: "5h".into(),
                detected_at_utc: "2026-12-09T00:00:00Z".into(),
                expires_at_utc: "2026-12-10T12:00:00Z".into(),
                title_ru: "Истекла".into(),
                note_ru: String::new(),
            },
            ResetWaveNotice {
                id: "bad-date".into(),
                provider: "openai".into(),
                window: "weekly".into(),
                detected_at_utc: "2026-12-09T00:00:00Z".into(),
                expires_at_utc: "not-a-date".into(),
                title_ru: "Битая дата".into(),
                note_ru: String::new(),
            },
            ResetWaveNotice {
                id: "active".into(),
                provider: "gemini".into(),
                window: "weekly_beta".into(),
                detected_at_utc: "2026-12-10T10:00:00Z".into(),
                expires_at_utc: "2026-12-10T12:00:01Z".into(),
                title_ru: "Активна".into(),
                note_ru: String::new(),
            },
        ],
    };
    let active = signals.active_reset_waves(now);
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].id, "active");
}

#[test]
fn ios_app_validation_rules() {
    let base = embedded_client_signals_v1();
    assert!(base.validate_structure().is_ok());

    let mut bad_url = base.clone();
    bad_url.ios_app = IosAppSignal {
        enabled: true,
        app_store_url: "https://example.com/app/id123".into(),
        bundle_id: "io.zastava.ios".into(),
        app_store_id: "123456".into(),
        min_ios_version: "17.0".into(),
        badge_ru: "App Store".into(),
    };
    assert!(bad_url.validate_structure().is_err());

    let mut bad_id = bad_url.clone();
    bad_id.ios_app.app_store_url = "https://apps.apple.com/app/id123".into();
    bad_id.ios_app.app_store_id = "123abc".into();
    assert!(bad_id.validate_structure().is_err());

    let mut bad_bundle = bad_id.clone();
    bad_bundle.ios_app.app_store_id = "123456".into();
    bad_bundle.ios_app.bundle_id = "   ".into();
    assert!(bad_bundle.validate_structure().is_err());

    let mut valid = bad_bundle;
    valid.ios_app.bundle_id = "io.zastava.ios".into();
    assert!(valid.validate_structure().is_ok());
}

#[test]
fn offline_fallback_and_verified_disk_cache_roundtrip() {
    let (kp, pubkey) = test_keypair();
    let dir = TempDir::new().expect("tempdir");

    let fallback = load_client_signals_with_key(Some(dir.path()), &pubkey);
    assert_eq!(fallback, embedded_client_signals_v1());
    assert!(!fallback.ios_app.enabled);

    let raw = sign_raw_envelope(&kp, &valid_payload_json());
    let saved = save_verified_client_signals_with_key(dir.path(), &raw, &pubkey).expect("save");
    assert!(saved.ios_app.enabled);

    let loaded = load_client_signals_with_key(Some(dir.path()), &pubkey);
    assert_eq!(loaded, saved);

    // Corrupting cached file falls back cleanly to embedded defaults.
    fs::write(dir.path().join(CLIENT_SIGNALS_FILE_NAME), "{broken").unwrap();
    assert_eq!(
        load_client_signals_with_key(Some(dir.path()), &pubkey),
        embedded_client_signals_v1()
    );
}

#[test]
fn force_ios_pair_override_helpers_work_without_env_mutation() {
    assert!(parse_force_ios_pair_value(Some("1")));
    assert!(parse_force_ios_pair_value(Some("true")));
    assert!(parse_force_ios_pair_value(Some(" TRUE ")));
    assert!(!parse_force_ios_pair_value(Some("0")));
    assert!(!parse_force_ios_pair_value(Some("false")));
    assert!(!parse_force_ios_pair_value(None));

    let mut signals = embedded_client_signals_v1();
    apply_dev_overrides_with_flag(&mut signals, false);
    assert!(!signals.ios_app.enabled);

    apply_dev_overrides_with_flag(&mut signals, true);
    assert!(signals.ios_app.enabled);
    assert_eq!(signals.ios_app.bundle_id, "io.zastava.ios");
    assert_eq!(signals.ios_app.min_ios_version, "17.0");
    assert_eq!(signals.ios_app.badge_ru, "App Store");
}

#[test]
fn ai_signals_v1_parser_and_merger_match_bot_schema() {
    let raw = serde_json::json!({
        "schema_version": 1,
        "future_bot_field": "ok",
        "reset_waves": [
            {
                "id": "bot-wave-1",
                "provider": "anthropic",
                "window": "5h",
                "detected_at_utc": "2026-12-30T10:00:00Z",
                "expires_at_utc": "2026-12-31T10:00:00Z",
                "title_ru": "Волна сброса Claude",
                "note_ru": "Официальный сброс 5ч-лимитов."
            },
            {
                "id": "   ",
                "provider": "openai",
                "window": "5h",
                "detected_at_utc": "2026-12-30T10:00:00Z",
                "expires_at_utc": "2026-12-31T10:00:00Z",
                "title_ru": "Должно отфильтроваться"
            }
        ]
    })
    .to_string();

    let parsed = parse_ai_signals_reset_waves(&raw).expect("valid ai-signals JSON");
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].id, "bot-wave-1");
    assert_eq!(parsed[0].provider, "anthropic");
    assert_eq!(parsed[0].window, "5h");
    assert_eq!(parsed[0].title_ru, "Волна сброса Claude");

    let primary = vec![ResetWaveNotice {
        id: "bot-wave-1".into(),
        provider: "claude".into(),
        window: "5h".into(),
        detected_at_utc: "2026-12-30T09:00:00Z".into(),
        expires_at_utc: "2026-12-31T12:00:00Z".into(),
        title_ru: "Подписанная волна".into(),
        note_ru: String::new(),
    }];
    let secondary = vec![
        parsed[0].clone(),
        ResetWaveNotice {
            id: "bot-wave-2".into(),
            provider: "openai".into(),
            window: "weekly".into(),
            detected_at_utc: "2026-12-30T11:00:00Z".into(),
            expires_at_utc: "2026-12-31T11:00:00Z".into(),
            title_ru: "Волна сброса ChatGPT".into(),
            note_ru: String::new(),
        },
    ];
    let merged = merge_reset_waves(&primary, &secondary);
    assert_eq!(merged.len(), 2);
    assert_eq!(merged[0].title_ru, "Подписанная волна");
    assert_eq!(merged[1].id, "bot-wave-2");

    assert!(parse_ai_signals_reset_waves("{not-json").is_err());
    let oversized = "x".repeat(AI_SIGNALS_MAX_BODY_BYTES + 1);
    assert!(parse_ai_signals_reset_waves(&oversized).is_err());
}
