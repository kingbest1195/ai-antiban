use std::collections::BTreeMap;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use flate2::Compression;
use flate2::write::ZlibEncoder;

use super::*;
use crate::core::pair_crypto::{
    ZSTV_HEADER_LEN, ZSTV_MAGIC, ZSTV_MIN_KDF_ITERS, ZSTV_VERSION, build_pair_exchange_request,
    decrypt_zstvbackup, encrypt_zstvbackup, generate_ephemeral_x25519, generate_pair_nonce,
    generate_pair_pin, open_pair_exchange_response, seal_pair_exchange_response,
};
use crate::core::setup_bundle_validate::{normalize_route_scheme, validate_route_key_security};

fn vmess_key(add: &str) -> String {
    let json = serde_json::json!({
        "v": "2",
        "ps": "test",
        "add": add,
        "port": "443",
        "id": "550e8400-e29b-41d4-a716-446655440000",
        "aid": "0",
        "net": "ws",
        "tls": "tls"
    })
    .to_string();
    format!("vmess://{}", STANDARD.encode(json.as_bytes()))
}

fn sample_bundle() -> PairBundleV2 {
    let mut provider_routes = BTreeMap::new();
    provider_routes.insert("anthropic".into(), "EU-HY2".into());
    PairBundleV2 {
        schema_version: PAIR_BUNDLE_VERSION,
        created_at_utc: "2026-12-27T19:00:00Z".into(),
        routes: vec![PairBundleRoute {
            name: "EU-HY2".into(),
            raw_key: "hysteria2://secret@93.184.216.34:443?sni=example.com#eu".into(),
            sub_url: Some("https://zastava.site/sub/demo".into()),
            is_default: true,
            scheme: "hy2".into(),
        }],
        provider_routes,
        network: PairBundleNetwork {
            proxy_github_oauth: true,
            custom_ai_domains: vec!["claude.ai".into()],
            ..PairBundleNetwork::default()
        },
        shields: PairBundleShields {
            strict_pinning_enabled: true,
            fail_closed: true,
            pinned_ips: vec!["93.184.216.34".into()],
        },
        clean_room: vec![PairBundleCleanRoomProfile {
            id: "work-us".into(),
            label: "Work US".into(),
            provider: "anthropic".into(),
            country: "US".into(),
            timezone: "America/New_York".into(),
            lang: "en-US".into(),
        }],
        api_keys: None,
        guard_pairing_code: None,
    }
}

#[test]
fn normalizes_all_12_canonical_schemes_and_aliases() {
    let cases = [
        ("zastava", "zastava"),
        ("SOCKS5", "socks5"),
        ("socks5h", "socks5h"),
        ("https", "https"),
        ("vless", "vless"),
        ("trojan", "trojan"),
        ("ss", "ss"),
        ("hy2", "hy2"),
        ("hysteria2", "hy2"),
        ("HYSTERIA2", "hy2"),
        ("tuic", "tuic"),
        ("wg", "wg"),
        ("wireguard", "wg"),
        ("WireGuard", "wg"),
        ("awg", "awg"),
        ("vmess", "vmess"),
    ];
    for (raw, expected) in cases {
        assert_eq!(normalize_route_scheme(raw), Some(expected), "scheme={raw}");
    }
    for bad in ["http", "ftp", "file", "javascript", "happ", ""] {
        assert_eq!(normalize_route_scheme(bad), None, "must reject {bad}");
    }
}

#[test]
fn validates_all_supported_route_schemes_and_blocks_private_hosts() {
    let valid_zastava = format!(
        "zastava://{}",
        URL_SAFE_NO_PAD
            .encode(r#"{"v":2,"entry":[{"proto":"https","host":"93.184.216.34","port":443}]}"#)
    );
    let valid_keys = [
        valid_zastava.as_str(),
        "socks5://user:pass@93.184.216.34:1080",
        "socks5h://93.184.216.34:1080",
        "https://93.184.216.34:443",
        "vless://550e8400-e29b-41d4-a716-446655440000@93.184.216.34:443?security=reality#n1",
        "trojan://pass@93.184.216.34:443#n2",
        "ss://YWVzLTI1Ni1nY206cGFzcw==@93.184.216.34:8388#n3",
        "hy2://pass@93.184.216.34:443?sni=example.com#n4",
        "hysteria2://pass@example.com:443#n5",
        "tuic://550e8400-e29b-41d4-a716-446655440000:pass@93.184.216.34:8443#n6",
        "wg://privkey@93.184.216.34:51820?publickey=abc",
        "wireguard://privkey@example.com:51820",
        "awg://privkey@93.184.216.34:51820?jc=4",
    ];
    for key in valid_keys {
        assert!(
            validate_route_key_security(key).is_ok(),
            "expected ok: {key}"
        );
    }
    let ok_vmess = vmess_key("93.184.216.34");
    assert!(validate_route_key_security(&ok_vmess).is_ok());

    let invalid_keys = [
        vmess_key("127.0.0.1"),
        vmess_key("192.168.1.10"),
        vmess_key("10.0.0.5"),
        vmess_key("localhost"),
        vmess_key("169.254.169.254"),
        "vmess://not-valid-base64!!!".into(),
        format!("vmess://{}", STANDARD.encode(r#"{"v":"2","port":"443"}"#)),
        "hy2://pass@127.0.0.1:443".into(),
        "hysteria2://pass@192.168.0.1:443".into(),
        "hy2://pass@localhost:443".into(),
        "hy2://pass@[::1]:443".into(),
        "tuic://u:p@10.0.0.1:8443".into(),
        "wg://k@172.16.0.1:51820".into(),
        "wireguard://k@169.254.169.254:51820".into(),
        "awg://k@198.18.0.1:51820".into(),
    ];
    for key in &invalid_keys {
        assert!(
            validate_route_key_security(key).is_err(),
            "must reject: {key}"
        );
    }
}

#[test]
fn zlib_rfc1950_roundtrip_and_zip_bomb_protection() {
    let bundle = sample_bundle();
    let compressed = encode_pair_bundle_zlib(&bundle).unwrap();
    assert_eq!(compressed[0], 0x78, "RFC 1950 zlib header magic");
    let decoded = decode_pair_bundle_zlib(&compressed).unwrap();
    assert_eq!(decoded, bundle);

    // Reject oversized decompressed stream (> PAIR_MAX_DECOMPRESSED_BYTES)
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
    let chunk = vec![b' '; 64 * 1024];
    for _ in 0..((PAIR_MAX_DECOMPRESSED_BYTES / chunk.len()) + 2) {
        enc.write_all(&chunk).unwrap();
    }
    let bomb = enc.finish().unwrap();
    assert!(
        bomb.len() < 16 * 1024,
        "test fixture should compress tightly"
    );
    assert_eq!(
        decode_pair_bundle_zlib(&bomb),
        Err(PairBundleError::PayloadTooLarge)
    );
}

#[test]
fn pair_bundle_rejects_cookies_in_clean_room_and_non_canonical_scheme() {
    let raw = serde_json::json!({
        "schema_version": 2,
        "created_at_utc": "2026-12-27T19:00:00Z",
        "clean_room": [{
            "id": "p1",
            "label": "P1",
            "provider": "anthropic",
            "country": "US",
            "timezone": "America/New_York",
            "lang": "en-US",
            "cookies": "secret=1"
        }]
    });
    assert!(serde_json::from_value::<PairBundleV2>(raw).is_err());

    let mut bad_scheme = sample_bundle();
    bad_scheme.routes[0].scheme = "hysteria2".into();
    assert!(matches!(
        bad_scheme.validate(),
        Err(PairBundleError::InvalidField(_))
    ));
}

#[test]
fn pair_uri_format_parse_roundtrip_and_rejects_pin() {
    let params = PairUriParams {
        version: PAIR_BUNDLE_VERSION,
        ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)),
        port: 54321,
        pk: [0xfb; 32],
        nonce: [0xfe; 16],
        exp_unix: 1_798_400_000,
    };
    let uri = format_pair_uri(&params);
    assert!(uri.starts_with("zastava://pair?v=2&"));
    assert!(!uri.contains("pin="));
    let query = uri.split_once('?').unwrap().1;
    let pk_val = query
        .split('&')
        .find_map(|kv| kv.strip_prefix("pk="))
        .unwrap();
    let nonce_val = query
        .split('&')
        .find_map(|kv| kv.strip_prefix("nonce="))
        .unwrap();
    for b64u in [pk_val, nonce_val] {
        assert!(!b64u.contains('='));
        assert!(!b64u.contains('+'));
        assert!(!b64u.contains('/'));
    }
    assert_eq!(parse_pair_uri(&uri).unwrap(), params);

    // Explicitly reject any URI containing pin=
    let with_pin = format!("{uri}&pin=123456");
    assert_eq!(
        parse_pair_uri(&with_pin),
        Err(PairBundleError::PinNotAllowedInUri)
    );
    let with_upper_pin = format!("{uri}&PIN=123456");
    assert_eq!(
        parse_pair_uri(&with_upper_pin),
        Err(PairBundleError::PinNotAllowedInUri)
    );

    // Reject wrong version and padding in pk
    let v1 = uri.replacen("v=2", "v=1", 1);
    assert_eq!(parse_pair_uri(&v1), Err(PairBundleError::InvalidVersion(1)));
    let padded_pk = format!(
        "zastava://pair?v=2&ip=192.168.1.42&port=8080&pk={}&nonce={}&exp=100",
        base64::engine::general_purpose::URL_SAFE.encode([1u8; 32]),
        URL_SAFE_NO_PAD.encode([2u8; 16])
    );
    assert!(matches!(
        parse_pair_uri(&padded_pk),
        Err(PairBundleError::InvalidBase64("pk"))
    ));
}

#[test]
fn lan_pair_v2_e2e_crypto_roundtrip_and_tamper_checks() {
    let bundle = sample_bundle();
    let pin = generate_pair_pin().unwrap();
    assert_eq!(pin.len(), 6);
    assert!(pin.bytes().all(|b| b.is_ascii_digit()));

    let nonce = generate_pair_nonce().unwrap();
    let client_nonce = generate_pair_nonce().unwrap();
    let exp_unix = 1_798_400_120u64;

    // 1. Happy path roundtrip
    let server = generate_ephemeral_x25519().unwrap();
    let client = generate_ephemeral_x25519().unwrap();
    let server_pk = server.public_key;
    let req =
        build_pair_exchange_request(&client.public_key, &server_pk, &pin, &nonce, &client_nonce)
            .unwrap();
    let resp = seal_pair_exchange_response(
        server.private_key,
        &server_pk,
        &pin,
        &nonce,
        exp_unix,
        &req,
        &bundle,
    )
    .unwrap();
    let opened = open_pair_exchange_response(
        client.private_key,
        &server_pk,
        &pin,
        &nonce,
        &client_nonce,
        exp_unix,
        &resp,
    )
    .unwrap();
    assert_eq!(opened, bundle);

    // 2. Wrong PIN rejected by constant-time HMAC check
    let wrong_pin = if &*pin == "000000" {
        "111111"
    } else {
        "000000"
    };
    let server2 = generate_ephemeral_x25519().unwrap();
    let client2 = generate_ephemeral_x25519().unwrap();
    let req_bad_pin = build_pair_exchange_request(
        &client2.public_key,
        &server2.public_key,
        wrong_pin,
        &nonce,
        &client_nonce,
    )
    .unwrap();
    let server2_pk = server2.public_key;
    assert_eq!(
        seal_pair_exchange_response(
            server2.private_key,
            &server2_pk,
            &pin,
            &nonce,
            exp_unix,
            &req_bad_pin,
            &bundle,
        ),
        Err(PairBundleError::PinVerificationFailed)
    );

    // 3. Tampered exp_unix fails AAD authentication
    let server3 = generate_ephemeral_x25519().unwrap();
    let client3 = generate_ephemeral_x25519().unwrap();
    let server3_pk = server3.public_key;
    let req3 = build_pair_exchange_request(
        &client3.public_key,
        &server3_pk,
        &pin,
        &nonce,
        &client_nonce,
    )
    .unwrap();
    let resp3 = seal_pair_exchange_response(
        server3.private_key,
        &server3_pk,
        &pin,
        &nonce,
        exp_unix,
        &req3,
        &bundle,
    )
    .unwrap();
    assert!(matches!(
        open_pair_exchange_response(
            client3.private_key,
            &server3_pk,
            &pin,
            &nonce,
            &client_nonce,
            exp_unix + 1,
            &resp3,
        ),
        Err(PairBundleError::CryptoError(_))
    ));

    // 4. Tampered client_nonce fails AAD authentication
    let server4 = generate_ephemeral_x25519().unwrap();
    let client4 = generate_ephemeral_x25519().unwrap();
    let server4_pk = server4.public_key;
    let req4 = build_pair_exchange_request(
        &client4.public_key,
        &server4_pk,
        &pin,
        &nonce,
        &client_nonce,
    )
    .unwrap();
    let resp4 = seal_pair_exchange_response(
        server4.private_key,
        &server4_pk,
        &pin,
        &nonce,
        exp_unix,
        &req4,
        &bundle,
    )
    .unwrap();
    let mut bad_client_nonce = client_nonce;
    bad_client_nonce[0] ^= 0x01;
    assert!(matches!(
        open_pair_exchange_response(
            client4.private_key,
            &server4_pk,
            &pin,
            &nonce,
            &bad_client_nonce,
            exp_unix,
            &resp4,
        ),
        Err(PairBundleError::CryptoError(_))
    ));
}

#[test]
fn zstvbackup_v2_roundtrip_and_security_guards() {
    let bundle = sample_bundle();
    let pass = "correct-horse-battery";
    let blob = encrypt_zstvbackup(&bundle, pass, None).unwrap();

    // Verify 37-byte ZSTV v2 header layout
    assert!(blob.len() > ZSTV_HEADER_LEN + 16);
    assert_eq!(&blob[0..4], ZSTV_MAGIC);
    assert_eq!(blob[4], ZSTV_VERSION);
    assert_eq!(
        u32::from_be_bytes(blob[5..9].try_into().unwrap()),
        ZSTV_MIN_KDF_ITERS
    );

    let decrypted = decrypt_zstvbackup(&blob, pass).unwrap();
    assert_eq!(decrypted, bundle);

    // Wrong passphrase rejected
    assert!(matches!(
        decrypt_zstvbackup(&blob, "wrong-passphrase-123"),
        Err(PairBundleError::CryptoError(_))
    ));

    // Short passphrase rejected on encrypt
    assert_eq!(
        encrypt_zstvbackup(&bundle, "short", None),
        Err(PairBundleError::InvalidPassphrase)
    );

    // Weak kdf_iters rejected on encrypt and decrypt
    assert_eq!(
        encrypt_zstvbackup(&bundle, pass, Some(ZSTV_MIN_KDF_ITERS - 1)),
        Err(PairBundleError::InvalidKdfIters(ZSTV_MIN_KDF_ITERS - 1))
    );
    let mut weak_header = blob.clone();
    weak_header[5..9].copy_from_slice(&100_000u32.to_be_bytes());
    assert_eq!(
        decrypt_zstvbackup(&weak_header, pass),
        Err(PairBundleError::InvalidKdfIters(100_000))
    );

    // Corrupted tag rejected
    let mut bad_tag = blob.clone();
    let last = bad_tag.len() - 1;
    bad_tag[last] ^= 0xff;
    assert!(matches!(
        decrypt_zstvbackup(&bad_tag, pass),
        Err(PairBundleError::CryptoError(_))
    ));

    // Tampered header (AAD) rejected
    let mut bad_aad = blob;
    bad_aad[9] ^= 0x01;
    assert!(matches!(
        decrypt_zstvbackup(&bad_aad, pass),
        Err(PairBundleError::CryptoError(_))
    ));
}
