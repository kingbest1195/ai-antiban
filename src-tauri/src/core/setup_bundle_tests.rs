use super::*;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};

fn test_keypair() -> (Ed25519KeyPair, [u8; 32]) {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let pubkey: [u8; 32] = pair.public_key().as_ref().try_into().unwrap();
    (pair, pubkey)
}

fn sign_payload(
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

fn sample_bundle_json(raw_key: &str, sub_url: Option<&str>, expires_at: &str) -> String {
    serde_json::json!({
        "version": 1,
        "bundle_id": "550e8400-e29b-41d4-a716-446655440000",
        "issued_at": "2026-12-11T20:00:00Z",
        "expires_at": expires_at,
        "routes": [{
            "name": "Личный IP США",
            "raw_key": raw_key,
            "sub_url": sub_url,
            "is_default": true
        }],
        "provider_routes": { "anthropic": "Личный IP США" },
        "network": {
            "hide_ip_mode": true,
            "split_tunnel_mode": true,
            "proxy_github_oauth": true,
            "proxy_x_oauth": false,
            "proxy_perplexity": false,
            "sync_ai_tz_enabled": true
        },
        "shields": {
            "claude_telemetry_mode": "safe",
            "cowork_guard_enabled": true,
            "antigravity_shield_enabled": true
        },
        "clean_room": {
            "create_profile_name": "Чистый профиль",
            "bind_to_default_route": true
        },
        "guard_pairing_code": "AB12CD"
    })
    .to_string()
}

#[test]
fn parses_and_normalizes_codes_and_setup_deep_links() {
    assert_eq!(
        parse_setup_code_or_link(" zstv-ab29-xy7z ").unwrap(),
        SetupBundleSource {
            code: "ZSTV-AB29-XY7Z".into(),
            explicit_fetch_url: None
        }
    );
    assert_eq!(
        parse_setup_code_or_link("ZASTAVA://setup/zstv-ab29-xy7z/").unwrap(),
        SetupBundleSource {
            code: "ZSTV-AB29-XY7Z".into(),
            explicit_fetch_url: None
        }
    );
    assert_eq!(
        parse_setup_code_or_link(
            "zastava://setup/https://zastava.site/setup-bundle/ZSTV-AB29-XY7Z"
        )
        .unwrap(),
        SetupBundleSource {
            code: "ZSTV-AB29-XY7Z".into(),
            explicit_fetch_url: Some("https://zastava.site/setup-bundle/ZSTV-AB29-XY7Z".into()),
        }
    );
    // Rejects ambiguous 0/1/O/I/L? Wait: prompt regex is [A-Z2-9], so 0 and 1 are rejected!
    assert!(parse_setup_code_or_link("ZSTV-0000-1111").is_err());
    assert!(
        parse_setup_code_or_link("zastava://setup/http://127.0.0.1/setup-bundle/ZSTV-AB29-XY7Z")
            .is_err()
    );
    assert!(
        parse_setup_code_or_link("zastava://setup/https://localhost/setup-bundle/ZSTV-AB29-XY7Z")
            .is_err()
    );
}

#[test]
fn verifies_ed25519_before_json_parse_and_rejects_tampering_or_unknown_key_id() {
    let (pair, pubkey) = test_keypair();
    let payload = sample_bundle_json(
        "socks5://user:pass@93.184.216.34:1080",
        Some("https://zastava.site/sub/1"),
        "2026-12-12T20:00:00Z",
    );
    let env = sign_payload(&pair, &payload, "b1");
    let now = 1_797_020_000u64; // ~2026-12-11T20:13:20Z? Let's use chrono timestamp!
    let now_dt = chrono::DateTime::parse_from_rfc3339("2026-12-11T21:00:00Z")
        .unwrap()
        .timestamp() as u64;
    let _ = now;

    let parsed = verify_and_parse_setup_bundle_with_lookup(&env, now_dt, |kid| {
        (kid == "b1").then_some(pubkey)
    })
    .unwrap();
    assert_eq!(parsed.version, 1);
    assert_eq!(parsed.routes.len(), 1);

    // 1) Unknown key_id rejected immediately
    let mut bad_kid = env.clone();
    bad_kid.key_id = "b99".into();
    assert!(matches!(
        verify_and_parse_setup_bundle_with_lookup(&bad_kid, now_dt, |kid| (kid == "b1")
            .then_some(pubkey)),
        Err(SetupBundleError::UnknownKeyId(_))
    ));

    // 2) Tampering 1 byte in payload_json fails signature BEFORE JSON parsing (even if payload_json is invalid JSON)
    let mut tampered = env.clone();
    tampered.payload_json = "{not-even-valid-json".into();
    assert_eq!(
        verify_and_parse_setup_bundle_with_lookup(&tampered, now_dt, |kid| (kid == "b1")
            .then_some(pubkey)),
        Err(SetupBundleError::InvalidSignature)
    );

    // 3) Subtle 1-char tamper in valid JSON
    let mut one_byte = env.clone();
    one_byte.payload_json = one_byte.payload_json.replacen("\"safe\"", "\"strict\"", 1);
    assert_eq!(
        verify_and_parse_setup_bundle_with_lookup(&one_byte, now_dt, |kid| (kid == "b1")
            .then_some(pubkey)),
        Err(SetupBundleError::InvalidSignature)
    );

    // 4) Embedded b1 pubkey lookup works for "b1" and rejects unknown
    assert_eq!(
        resolve_setup_bundle_pubkey("b1"),
        Some(SETUP_BUNDLE_PUBKEY_B1)
    );
    assert_eq!(resolve_setup_bundle_pubkey("b2"), None);
}

#[test]
fn rejects_expired_unknown_fields_and_ssrf_private_loopback_urls() {
    let (pair, pubkey) = test_keypair();
    let now_dt = chrono::DateTime::parse_from_rfc3339("2026-12-11T21:00:00Z")
        .unwrap()
        .timestamp() as u64;
    let lookup = |kid: &str| (kid == "b1").then_some(pubkey);

    // Expired bundle
    let expired = sign_payload(
        &pair,
        &sample_bundle_json(
            "socks5://u:p@93.184.216.34:1080",
            None,
            "2026-12-11T20:30:00Z",
        ),
        "b1",
    );
    assert_eq!(
        verify_and_parse_setup_bundle_with_lookup(&expired, now_dt, lookup),
        Err(SetupBundleError::Expired)
    );

    // Unknown field denied by #[serde(deny_unknown_fields)]
    let unknown = sign_payload(
        &pair,
        &sample_bundle_json(
            "socks5://u:p@93.184.216.34:1080",
            None,
            "2026-12-12T20:00:00Z",
        )
        .replacen("\"version\":1", "\"version\":1,\"evil_exec\":\"calc\"", 1),
        "b1",
    );
    assert!(matches!(
        verify_and_parse_setup_bundle_with_lookup(&unknown, now_dt, lookup),
        Err(SetupBundleError::InvalidJson(_))
    ));

    // Loopback / RFC1918 / link-local / localhost in raw_key and sub_url
    let bad_zastava_loopback = format!(
        "zastava://{}",
        URL_SAFE_NO_PAD
            .encode(r#"{"v":2,"entry":[{"proto":"https","host":"127.0.0.1","port":443}]}"#)
    );
    for (raw_key, sub_url) in [
        ("socks5://127.0.0.1:1080", None),
        ("socks5://localhost:1080", None),
        ("socks5://[::1]:1080", None),
        ("socks5://10.0.0.5:1080", None),
        ("socks5://172.16.1.2:1080", None),
        ("socks5://192.168.1.1:1080", None),
        ("socks5://169.254.169.254:80", None),
        (bad_zastava_loopback.as_str(), None),
        (
            "socks5://93.184.216.34:1080",
            Some("http://zastava.site/sub/1"),
        ),
        (
            "socks5://93.184.216.34:1080",
            Some("https://192.168.0.1/sub/1"),
        ),
    ] {
        let env = sign_payload(
            &pair,
            &sample_bundle_json(raw_key, sub_url, "2026-12-12T20:00:00Z"),
            "b1",
        );
        assert!(
            matches!(
                verify_and_parse_setup_bundle_with_lookup(&env, now_dt, lookup),
                Err(SetupBundleError::SecurityViolation(_))
            ),
            "must reject {raw_key} / {sub_url:?}"
        );
    }
}
