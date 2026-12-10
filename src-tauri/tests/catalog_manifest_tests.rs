//! Integration tests for `catalog_manifest.json` v2, anti-downgrade, offline fallback,
//! supporter command persistence, and zero-regression on v3.2.x `providers_manifest.rs`.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD};
use ring::signature::{Ed25519KeyPair, KeyPair};

use zastava_lib::auditor::bin_radar_verify::{
    PAYSHIELD_ED25519_PUBLIC_KEY, load_providers_manifest,
};
use zastava_lib::auditor::catalog_manifest::{
    CATALOG_ED25519_PUBLIC_KEY, CATALOG_MANIFEST_FILE_NAME, is_catalog_pubkey_configured,
    load_catalog_manifest, load_catalog_manifest_with_key, save_verified_catalog_manifest_with_key,
    verify_catalog_manifest_json, verify_catalog_manifest_json_with_key,
};
use zastava_lib::commands::supporter::{
    activate_supporter_key_with_pubkey, clear_supporter_key_in, preview_preset_deep_link,
};
use zastava_lib::core::catalog_manifest::{
    CatalogItemKind, CatalogManifestError, CatalogManifestV2, embedded_catalog_manifest_v2,
    validate_catalog_not_downgrade,
};
use zastava_lib::core::supporter::{SUPPORTER_DOMAIN_PREFIX, SupporterPayload};
use zastava_lib::licensing::SUPPORTER_ED25519_PUBLIC_KEY;
use zastava_lib::state::AppState;

fn deterministic_keypair(seed_byte: u8) -> (Ed25519KeyPair, [u8; 32]) {
    let mut pkcs8 = Vec::with_capacity(48);
    pkcs8.extend_from_slice(&[
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ]);
    pkcs8.extend_from_slice(&[seed_byte; 32]);
    let pair = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&pkcs8)
        .expect("valid deterministic Ed25519 PKCS#8");
    let pubkey: [u8; 32] = pair
        .public_key()
        .as_ref()
        .try_into()
        .expect("Ed25519 pubkey must be 32 bytes");
    (pair, pubkey)
}

fn sign_catalog(
    mut manifest: CatalogManifestV2,
    pair: &Ed25519KeyPair,
) -> (CatalogManifestV2, String) {
    manifest.signature_ed25519_b64.clear();
    let payload = manifest.canonical_payload_bytes().expect("canonical bytes");
    let sig = pair.sign(&payload);
    manifest.signature_ed25519_b64 = B64_STD.encode(sig.as_ref());
    let json = serde_json::to_string_pretty(&manifest).expect("serialize manifest");
    (manifest, json)
}

fn sign_supporter_url(payload: &SupporterPayload, pair: &Ed25519KeyPair) -> String {
    let json = serde_json::to_vec(payload).expect("serialize supporter");
    let payload_b64 = URL_SAFE_NO_PAD.encode(&json);
    let mut msg = Vec::from(SUPPORTER_DOMAIN_PREFIX);
    msg.extend_from_slice(payload_b64.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(pair.sign(&msg).as_ref());
    format!("zastava://supporter/{payload_b64}.{sig_b64}")
}

#[test]
fn embedded_offline_catalog_has_all_v33_items_and_validates() {
    let manifest = embedded_catalog_manifest_v2();
    assert_eq!(manifest.schema_version, 2);
    assert!(manifest.validate_structure().is_ok());

    let kinds: Vec<CatalogItemKind> = manifest.items.iter().map(|i| i.kind).collect();
    assert!(kinds.contains(&CatalogItemKind::Trial72h));
    assert!(kinds.contains(&CatalogItemKind::ProxyIproyal));
    assert!(kinds.contains(&CatalogItemKind::AntigravityUnlock));
    assert!(kinds.contains(&CatalogItemKind::ConciergeSetup));
    assert!(kinds.contains(&CatalogItemKind::Kupikod));

    let trial = manifest
        .items
        .iter()
        .find(|i| i.kind == CatalogItemKind::Trial72h)
        .expect("trial_72h item");
    assert_eq!(trial.id, "trial_72h");
    assert_eq!(trial.title_ru, "Прокси для ИИ — 5 дней бесплатно");
    assert_eq!(trial.price_hint_ru.as_deref(), Some("0 ₽ на 5 дней"));
    assert_eq!(trial.cta_label_ru, "Получить 5 дней Прокси для ИИ");
    assert!(!trial.title_ru.contains("3 дня"));
    assert!(!trial.title_ru.contains("VPN для ИИ"));
}

#[test]
fn catalog_signing_verification_and_fail_closed_with_zero_key() {
    assert!(is_catalog_pubkey_configured());
    assert_ne!(CATALOG_ED25519_PUBLIC_KEY, [0u8; 32]);
    assert_ne!(CATALOG_ED25519_PUBLIC_KEY, SUPPORTER_ED25519_PUBLIC_KEY);
    assert_ne!(CATALOG_ED25519_PUBLIC_KEY, PAYSHIELD_ED25519_PUBLIC_KEY);

    let (pair, pubkey) = deterministic_keypair(0x31);
    let (_other_pair, other_pubkey) = deterministic_keypair(0x32);

    let mut manifest = embedded_catalog_manifest_v2();
    manifest.generated_at_utc = "2026-11-29T10:00:00Z".to_string();
    let (signed, signed_json) = sign_catalog(manifest, &pair);

    // Explicit all-zero pubkey must fail closed
    assert!(verify_catalog_manifest_json_with_key(&signed_json, &[0u8; 32]).is_err());

    // Embedded production pubkey rejects manifests signed with non-production keys
    assert!(verify_catalog_manifest_json(&signed_json).is_err());

    // Explicit test key verifies
    let verified = verify_catalog_manifest_json_with_key(&signed_json, &pubkey)
        .expect("signed catalog must verify");
    assert_eq!(verified.generated_at_utc, signed.generated_at_utc);

    // Wrong key rejected
    assert!(verify_catalog_manifest_json_with_key(&signed_json, &other_pubkey).is_err());

    // Tampered payload rejected
    let tampered = signed_json.replace("Прокси для ИИ — 5 дней бесплатно", "Подмена ссылки");
    assert!(verify_catalog_manifest_json_with_key(&tampered, &pubkey).is_err());
}

#[test]
fn catalog_anti_downgrade_rejects_older_schema_or_timestamp_and_protects_disk_cache() {
    let (pair, pubkey) = deterministic_keypair(0x41);
    let dir = tempfile::tempdir().expect("tempdir");

    // Fallback when unconfigured or no cache on disk
    assert_eq!(load_catalog_manifest(Some(dir.path())).schema_version, 2);
    assert_eq!(
        load_catalog_manifest_with_key(Some(dir.path()), &pubkey).generated_at_utc,
        "2026-11-28T00:00:00Z"
    );

    // Save v2 newer timestamp
    let mut newer = embedded_catalog_manifest_v2();
    newer.generated_at_utc = "2026-11-29T12:00:00Z".to_string();
    newer.items[0].title_ru = "Тест-драйв 72 часа (обновлённый)".to_string();
    let (newer_m, newer_json) = sign_catalog(newer, &pair);
    save_verified_catalog_manifest_with_key(dir.path(), &newer_json, &pubkey)
        .expect("newer signed catalog should save");

    let loaded = load_catalog_manifest_with_key(Some(dir.path()), &pubkey);
    assert_eq!(loaded.generated_at_utc, "2026-11-29T12:00:00Z");

    // Older timestamp at same schema_version must be rejected
    let mut older_ts = embedded_catalog_manifest_v2();
    older_ts.generated_at_utc = "2026-11-29T06:00:00Z".to_string();
    let (older_m, older_json) = sign_catalog(older_ts, &pair);
    assert!(matches!(
        validate_catalog_not_downgrade(&older_m, &newer_m),
        Err(CatalogManifestError::DowngradeTimestamp { .. })
    ));
    assert!(save_verified_catalog_manifest_with_key(dir.path(), &older_json, &pubkey).is_err());

    // Lower schema_version must be rejected
    let mut older_schema = embedded_catalog_manifest_v2();
    older_schema.schema_version = 1;
    older_schema.generated_at_utc = "2026-12-01T00:00:00Z".to_string();
    assert!(matches!(
        validate_catalog_not_downgrade(&older_schema, &newer_m),
        Err(CatalogManifestError::UnsupportedSchemaVersion(1))
    ));

    // Tampered disk cache falls back safely to embedded offline catalog
    std::fs::write(dir.path().join(CATALOG_MANIFEST_FILE_NAME), "{corrupt json").unwrap();
    let fallback = load_catalog_manifest_with_key(Some(dir.path()), &pubkey);
    assert_eq!(fallback.generated_at_utc, "2026-11-28T00:00:00Z");
}

#[tokio::test]
async fn supporter_commands_persist_and_clear_state_and_preview_presets() {
    let (pair, pubkey) = deterministic_keypair(0x55);
    let dir = tempfile::tempdir().expect("tempdir");
    let state_path = dir.path().join("state.json");
    let state = AppState::load_or_default(state_path.clone());

    let payload = SupporterPayload {
        v: 1,
        kid: "g1".to_string(),
        tier: "guardian".to_string(),
        goal_id: "goal1_apple_dev".to_string(),
        issued_at: 1_795_790_000,
        nonce: "f9a1c3d802e4".to_string(),
        tg_hash: "9b4e11a7c03d8f22".to_string(),
    };
    let url = sign_supporter_url(&payload, &pair);

    // Unconfigured zero pubkey returns clear PUBKEY_NOT_CONFIGURED error
    let uncfg_err = activate_supporter_key_with_pubkey(&state, &url, &[0u8; 32])
        .await
        .unwrap_err();
    assert!(uncfg_err.contains("PUBKEY_NOT_CONFIGURED"));

    // Valid pubkey activates and persists to state.json
    let saved = activate_supporter_key_with_pubkey(&state, &url, &pubkey)
        .await
        .expect("supporter activation should succeed");
    assert_eq!(saved.tier, "guardian");
    assert_eq!(saved.goal_id, "goal1_apple_dev");
    assert!(saved.activated_at > 0);

    let reloaded = AppState::load_or_default(state_path.clone());
    assert_eq!(reloaded.get_data().await.v33.supporter, Some(saved));

    // Clear removes from memory and disk
    clear_supporter_key_in(&state)
        .await
        .expect("clear supporter");
    let reloaded_after_clear = AppState::load_or_default(state_path);
    assert_eq!(reloaded_after_clear.get_data().await.v33.supporter, None);

    // Preset deep link command preview: accepts safe preset and rejects unsafe fields
    let safe_b64 = URL_SAFE_NO_PAD
        .encode(br#"{"v":1,"name":"NL Clean","preferred_country":"NL","ai_domains_only":true}"#);
    let preview = preview_preset_deep_link(format!("zastava://preset/{safe_b64}"))
        .await
        .expect("safe preset preview");
    assert_eq!(preview.name, "NL Clean");
    assert_eq!(preview.preferred_country.as_deref(), Some("NL"));

    let unsafe_b64 = URL_SAFE_NO_PAD.encode(br#"{"v":1,"name":"Bad","disable_payshield":true}"#);
    assert!(
        preview_preset_deep_link(format!("zastava://preset/{unsafe_b64}"))
            .await
            .is_err()
    );
}

#[test]
fn v32_providers_manifest_remains_intact_zero_regression() {
    let manifest = load_providers_manifest(None);
    assert!(manifest.schema_version >= 1);
    assert!(!manifest.providers.is_empty());
    assert!(manifest.canonical_payload_bytes().is_ok());
}
