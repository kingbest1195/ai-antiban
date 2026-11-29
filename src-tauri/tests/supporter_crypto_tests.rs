//! E2E cryptographic and preset-whitelist tests for Supporter deep links (Wave 1B).

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::signature::{Ed25519KeyPair, KeyPair};
use tempfile::TempDir;

use zastava_lib::auditor::bin_radar_verify::PAYSHIELD_ED25519_PUBLIC_KEY;
use zastava_lib::auditor::catalog_manifest::CATALOG_ED25519_PUBLIC_KEY;
use zastava_lib::commands::supporter::{AppliedPresetSummary, apply_preset_deep_link_in};
use zastava_lib::core::preset::{PresetParseError, SafePresetV1, parse_preset_deep_link};
use zastava_lib::core::supporter::{
    SUPPORTER_DOMAIN_PREFIX, SupporterParseError, SupporterPayload, parse_supporter_deep_link,
};
use zastava_lib::licensing::{
    SUPPORTER_ED25519_PUBLIC_KEY, SupporterVerifyError, is_supporter_pubkey_configured,
    verify_supporter_deep_link, verify_supporter_deep_link_with_pubkey,
};
use zastava_lib::state::{AppState, CliMode};

fn deterministic_keypair(seed_byte: u8) -> (Ed25519KeyPair, [u8; 32]) {
    // PKCS#8 v1 Ed25519 DER prefix (16 bytes) + 32-byte deterministic private seed.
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

fn sample_payload() -> SupporterPayload {
    SupporterPayload {
        v: 1,
        kid: "bot_k1".to_string(),
        tier: "guardian".to_string(),
        goal_id: "zastava_v33_goal".to_string(),
        issued_at: 1_760_000_123,
        nonce: "0123456789abcdef".to_string(),
        tg_hash: "abcdef0123456789abcdef0123456789".to_string(),
    }
}

fn sign_supporter_url(
    payload: &SupporterPayload,
    pair: &Ed25519KeyPair,
    with_domain_prefix: bool,
) -> String {
    let json = serde_json::to_vec(payload).expect("serialize payload");
    let payload_b64 = URL_SAFE_NO_PAD.encode(&json);
    let mut msg = Vec::new();
    if with_domain_prefix {
        msg.extend_from_slice(SUPPORTER_DOMAIN_PREFIX);
    }
    msg.extend_from_slice(payload_b64.as_bytes());
    let sig = pair.sign(&msg);
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());
    format!("zastava://supporter/{payload_b64}.{sig_b64}")
}

fn encode_preset_raw(json_str: &str) -> String {
    format!(
        "zastava://preset/{}",
        URL_SAFE_NO_PAD.encode(json_str.as_bytes())
    )
}

#[test]
fn valid_offline_supporter_token_verifies_and_parses() {
    let (pair, pubkey) = deterministic_keypair(0x11);
    let payload = sample_payload();
    let url = sign_supporter_url(&payload, &pair, true);

    let parsed = parse_supporter_deep_link(&url).expect("parse supporter url");
    assert_eq!(parsed.payload, payload);
    assert!(
        parsed
            .signing_message()
            .starts_with(SUPPORTER_DOMAIN_PREFIX)
    );

    let verified = verify_supporter_deep_link_with_pubkey(
        &format!(
            "  ZASTAVA://Supporter/{}  ",
            &url["zastava://supporter/".len()..]
        ),
        &pubkey,
    )
    .expect("valid signature must verify");
    assert_eq!(verified, payload);
}

#[test]
fn payload_bit_flip_fails_verification() {
    let (pair, pubkey) = deterministic_keypair(0x11);
    let payload = sample_payload();
    let json = serde_json::to_vec(&payload).unwrap();
    let payload_b64 = URL_SAFE_NO_PAD.encode(&json);
    let mut msg = Vec::from(SUPPORTER_DOMAIN_PREFIX);
    msg.extend_from_slice(payload_b64.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(pair.sign(&msg).as_ref());

    // Flip a character inside the base64url payload (preserving valid base64/JSON or failing parse/sig).
    let mut flipped = payload_b64.into_bytes();
    let idx = flipped.len() / 2;
    flipped[idx] = if flipped[idx] == b'A' { b'B' } else { b'A' };
    let tampered_url = format!(
        "zastava://supporter/{}.{}",
        String::from_utf8(flipped).unwrap(),
        sig_b64
    );

    let err = verify_supporter_deep_link_with_pubkey(&tampered_url, &pubkey).unwrap_err();
    assert!(
        matches!(
            err,
            SupporterVerifyError::InvalidSignature | SupporterVerifyError::Parse(_)
        ),
        "unexpected error: {err:?}"
    );
}

#[test]
fn payload_valid_json_mutation_fails_signature_verification() {
    let (pair, pubkey) = deterministic_keypair(0x11);
    let payload = sample_payload();
    let url = sign_supporter_url(&payload, &pair, true);
    let (_, sig_b64) = url["zastava://supporter/".len()..].split_once('.').unwrap();

    // Mutate 1 byte in JSON while keeping payload valid so Ed25519 specifically rejects it.
    let mut mutated = payload;
    mutated.issued_at += 1;
    let mutated_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&mutated).unwrap());
    let tampered_url = format!("zastava://supporter/{mutated_b64}.{sig_b64}");

    let err = verify_supporter_deep_link_with_pubkey(&tampered_url, &pubkey).unwrap_err();
    assert_eq!(err, SupporterVerifyError::InvalidSignature);
}

#[test]
fn signature_byte_flip_fails_verification() {
    let (pair, pubkey) = deterministic_keypair(0x11);
    let payload = sample_payload();
    let json = serde_json::to_vec(&payload).unwrap();
    let payload_b64 = URL_SAFE_NO_PAD.encode(&json);
    let mut msg = Vec::from(SUPPORTER_DOMAIN_PREFIX);
    msg.extend_from_slice(payload_b64.as_bytes());

    let mut sig_bytes = pair.sign(&msg).as_ref().to_vec();
    sig_bytes[0] ^= 0x01;
    let tampered_sig_b64 = URL_SAFE_NO_PAD.encode(&sig_bytes);
    let tampered_url = format!("zastava://supporter/{payload_b64}.{tampered_sig_b64}");

    let err = verify_supporter_deep_link_with_pubkey(&tampered_url, &pubkey).unwrap_err();
    assert_eq!(err, SupporterVerifyError::InvalidSignature);
}

#[test]
fn signature_without_domain_prefix_fails_verification() {
    let (pair, pubkey) = deterministic_keypair(0x11);
    let url_without_domain = sign_supporter_url(&sample_payload(), &pair, false);

    let err = verify_supporter_deep_link_with_pubkey(&url_without_domain, &pubkey).unwrap_err();
    assert_eq!(err, SupporterVerifyError::InvalidSignature);
}

#[test]
fn signature_from_different_ed25519_key_fails_cross_key_reuse() {
    let (payshield_other_pair, _) = deterministic_keypair(0x22);
    let (_, supporter_pubkey) = deterministic_keypair(0x11);
    let url = sign_supporter_url(&sample_payload(), &payshield_other_pair, true);

    let err = verify_supporter_deep_link_with_pubkey(&url, &supporter_pubkey).unwrap_err();
    assert_eq!(err, SupporterVerifyError::InvalidSignature);
}

#[test]
fn production_pubkey_is_configured_isolated_and_zero_pubkey_fails_closed() {
    assert!(is_supporter_pubkey_configured());
    assert_ne!(SUPPORTER_ED25519_PUBLIC_KEY, [0u8; 32]);
    assert_ne!(SUPPORTER_ED25519_PUBLIC_KEY, CATALOG_ED25519_PUBLIC_KEY);
    assert_ne!(SUPPORTER_ED25519_PUBLIC_KEY, PAYSHIELD_ED25519_PUBLIC_KEY);
    assert_ne!(CATALOG_ED25519_PUBLIC_KEY, PAYSHIELD_ED25519_PUBLIC_KEY);

    let (pair, _) = deterministic_keypair(0x11);
    let url = sign_supporter_url(&sample_payload(), &pair, true);

    assert_eq!(
        verify_supporter_deep_link(&url),
        Err(SupporterVerifyError::InvalidSignature)
    );
    assert_eq!(
        verify_supporter_deep_link_with_pubkey(&url, &[0u8; 32]),
        Err(SupporterVerifyError::PubkeyNotConfigured)
    );
}

#[test]
fn supporter_parser_rejects_malformed_inputs() {
    assert!(matches!(
        parse_supporter_deep_link("https://example.com"),
        Err(SupporterParseError::InvalidPrefix)
    ));
    assert!(matches!(
        parse_supporter_deep_link("zastava://supporter/onlyone"),
        Err(SupporterParseError::InvalidFormat)
    ));
    assert!(matches!(
        parse_supporter_deep_link("zastava://supporter/a.b?x=1"),
        Err(SupporterParseError::UnexpectedUrlJunk)
    ));
}

#[test]
fn preset_accepts_valid_safe_preset_v1() {
    let json = r#"{
        "v": 1,
        "name": "  Claude Clean NL  ",
        "label": "NL AI Guard",
        "preferred_country": "NL",
        "ai_domains_only": true,
        "sandbox_profile_hint": "claude_work-1"
    }"#;
    let url = encode_preset_raw(json);
    let parsed = parse_preset_deep_link(&url).expect("valid preset should parse");
    assert_eq!(
        parsed,
        SafePresetV1 {
            v: 1,
            name: "Claude Clean NL".to_string(),
            label: Some("NL AI Guard".to_string()),
            preferred_country: Some("NL".to_string()),
            ai_domains_only: Some(true),
            sandbox_profile_hint: Some("claude_work-1".to_string()),
        }
    );
}

#[test]
fn preset_rejects_unknown_security_critical_fields() {
    for field in [
        r#""disable_payshield": true"#,
        r#""disable_tls_verify": true"#,
        r#""password": "secret""#,
        r#""api_key": "sk-test-123456""#,
        r#""proxy_url": "socks5://1.2.3.4:1080""#,
    ] {
        let json = format!(r#"{{"v": 1, "name": "Test", {field}}}"#);
        let url = encode_preset_raw(&json);
        let err = parse_preset_deep_link(&url).unwrap_err();
        assert!(
            matches!(err, PresetParseError::InvalidJson(_)),
            "expected InvalidJson for {field}, got {err:?}"
        );
    }
}

#[test]
fn preset_rejects_filesystem_paths_and_credentials_in_values() {
    for bad_name in [
        "../etc/passwd",
        r"C:\Windows\System32",
        "foo/bar",
        "http://example.com",
        "socks5://node",
        "my secret key",
    ] {
        let json = serde_json::json!({ "v": 1, "name": bad_name }).to_string();
        let url = encode_preset_raw(&json);
        let err = parse_preset_deep_link(&url).unwrap_err();
        assert!(
            matches!(err, PresetParseError::SecurityViolation(_)),
            "expected SecurityViolation for {bad_name}, got {err:?}"
        );
    }
}

#[test]
fn preset_rejects_private_loopback_and_link_local_ips() {
    for bad_ip in [
        "127.0.0.1",
        "0.0.0.0",
        "192.168.1.10",
        "10.0.0.1",
        "172.16.0.5",
        "172.31.255.1",
        "169.254.169.254",
        "::",
        "::1",
        "fc00::1",
        "fd12:3456::1",
        "fdab::1",
        "fe80::1",
        "localhost",
    ] {
        let json = serde_json::json!({ "v": 1, "name": format!("Node {bad_ip}") }).to_string();
        let url = encode_preset_raw(&json);
        let err = parse_preset_deep_link(&url).unwrap_err();
        assert!(
            matches!(err, PresetParseError::SecurityViolation(_)),
            "expected SecurityViolation for {bad_ip}, got {err:?}"
        );
    }
}

#[test]
fn preset_allows_benign_words_containing_pass_and_rejects_secret_patterns() {
    for safe_name in ["Passport NL Guard", "Bypass Safe Profile", "Compass Work"] {
        let json = serde_json::json!({ "v": 1, "name": safe_name }).to_string();
        let url = encode_preset_raw(&json);
        let parsed = parse_preset_deep_link(&url)
            .unwrap_or_else(|e| panic!("expected safe name '{safe_name}' to parse: {e:?}"));
        assert_eq!(parsed.name, safe_name);
    }

    for bad_name in ["pass=1234", "my password", "passwd file"] {
        let json = serde_json::json!({ "v": 1, "name": bad_name }).to_string();
        let url = encode_preset_raw(&json);
        let err = parse_preset_deep_link(&url).unwrap_err();
        assert!(
            matches!(err, PresetParseError::SecurityViolation(_)),
            "expected SecurityViolation for '{bad_name}', got {err:?}"
        );
    }
}

#[tokio::test]
async fn apply_preset_deep_link_rejects_unsafe_and_persists_safe_state() {
    let dir = TempDir::new().unwrap();
    let state_path = dir.path().join("state.json");
    let state = AppState::load_or_default(state_path.clone());

    // Unsafe preset must fail before mutating or writing state.json
    let unsafe_url = encode_preset_raw(r#"{"v":1,"name":"Evil","disable_payshield":true}"#);
    assert!(
        apply_preset_deep_link_in(&state, &unsafe_url)
            .await
            .is_err()
    );
    assert!(!state_path.exists());

    // Safe preset applies cli_mode + v33.active_preset and persists to state.json
    let safe_url = encode_preset_raw(
        r#"{
            "v": 1,
            "name": "  NL Passport Clean  ",
            "label": "NL AI Only",
            "preferred_country": "NL",
            "ai_domains_only": true,
            "sandbox_profile_hint": "nl_work-1"
        }"#,
    );
    let summary = apply_preset_deep_link_in(&state, &safe_url).await.unwrap();
    assert_eq!(
        summary,
        AppliedPresetSummary {
            name: "NL Passport Clean".to_string(),
            preferred_country: Some("NL".to_string()),
            ai_domains_only: Some(true),
            applied_fields: vec![
                "name".to_string(),
                "label".to_string(),
                "preferred_country".to_string(),
                "ai_domains_only".to_string(),
                "sandbox_profile_hint".to_string(),
            ],
        }
    );

    let reloaded = AppState::load_or_default(state_path);
    let data = reloaded.get_data().await;
    assert_eq!(data.cli_mode, CliMode::AiOnly);
    let active = data.v33.active_preset.expect("active_preset persisted");
    assert_eq!(active.name, "NL Passport Clean");
    assert_eq!(active.label.as_deref(), Some("NL AI Only"));
    assert_eq!(active.preferred_country.as_deref(), Some("NL"));
    assert_eq!(active.ai_domains_only, Some(true));
    assert_eq!(active.sandbox_profile_hint.as_deref(), Some("nl_work-1"));
}
