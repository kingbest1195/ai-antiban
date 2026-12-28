use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::*;
use crate::core::pair_bundle::{
    PAIR_BUNDLE_VERSION, PairBundleCleanRoomProfile, PairBundleNetwork, PairBundleRoute,
    PairBundleShields, PairBundleV2, parse_pair_uri,
};
use crate::core::pair_crypto::{
    PairExchangeResponse, build_pair_exchange_request, generate_ephemeral_x25519,
    generate_pair_nonce, open_pair_exchange_response,
};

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

async fn send_raw_http(
    port: u16,
    method: &str,
    path: &str,
    body: &str,
) -> Result<(u16, String), String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|e| format!("connect failed: {e}"))?;
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("write failed: {e}"))?;
    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .await
        .map_err(|e| format!("read failed: {e}"))?;
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, resp_body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| format!("malformed HTTP response: {text}"))?;
    let code = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("missing status code: {head}"))?;
    Ok((code, resp_body.to_string()))
}

#[test]
fn subnet_check_allows_same_lan_and_blocks_foreign_ip() {
    let srv = Ipv4Addr::new(192, 168, 1, 10);
    let mask = Ipv4Addr::new(255, 255, 255, 0);
    assert!(is_peer_in_same_lan_subnet(
        srv,
        mask,
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42))
    ));
    assert!(!is_peer_in_same_lan_subnet(
        srv,
        mask,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))
    ));
    assert!(!is_peer_in_same_lan_subnet(
        srv,
        mask,
        IpAddr::V4(Ipv4Addr::new(192, 168, 2, 10))
    ));
    let mapped = Ipv4Addr::new(192, 168, 1, 99).to_ipv6_mapped();
    assert!(is_peer_in_same_lan_subnet(srv, mask, IpAddr::V6(mapped)));
    assert!(!is_peer_in_same_lan_subnet(
        srv,
        mask,
        IpAddr::V6("fe80::1".parse::<Ipv6Addr>().unwrap())
    ));
    assert!(!is_peer_in_same_lan_subnet(
        srv,
        Ipv4Addr::UNSPECIFIED,
        IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))
    ));
}

#[tokio::test]
async fn lan_e2e_exchange_succeeds_and_replay_fails() {
    let mgr = PairLanManager::default();
    let expected = sample_bundle();
    let info = mgr
        .start_session_on_addr(
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(255, 0, 0, 0),
            expected.clone(),
            PAIR_LAN_TTL_SECS,
        )
        .await
        .expect("start LAN session");
    let params = parse_pair_uri(&info.uri).expect("parse pairing URI");
    assert_eq!(params.port, info.port);
    assert!(
        !info.uri.contains(&info.pin),
        "PIN must never appear in URI"
    );

    let client_kp = generate_ephemeral_x25519().unwrap();
    let client_nonce = generate_pair_nonce().unwrap();
    let req = build_pair_exchange_request(
        &client_kp.public_key,
        &params.pk,
        &info.pin,
        &params.nonce,
        &client_nonce,
    )
    .unwrap();
    let body = serde_json::to_string(&req).unwrap();
    let (status, resp_body) = send_raw_http(info.port, "POST", "/pair/v2", &body)
        .await
        .expect("POST /pair/v2");
    assert_eq!(status, 200, "body={resp_body}");

    let resp: PairExchangeResponse = serde_json::from_str(&resp_body).unwrap();
    let recovered = open_pair_exchange_response(
        client_kp.private_key,
        &params.pk,
        &info.pin,
        &params.nonce,
        &client_nonce,
        params.exp_unix,
        &resp,
    )
    .expect("decrypt bundle");
    assert_eq!(recovered, expected);

    let dto = mgr.status();
    assert!(!dto.active);
    assert_eq!(dto.status, PairLanSessionStatus::Completed);
    assert_eq!(dto.attempts_left, 0);

    tokio::time::sleep(Duration::from_millis(50)).await;
    if let Ok((replay_status, _)) = send_raw_http(info.port, "POST", "/pair/v2", &body).await {
        assert_eq!(replay_status, 410);
    }
}

#[tokio::test]
async fn three_wrong_pins_exhaust_and_close_session() {
    let mgr = PairLanManager::default();
    let info = mgr
        .start_session_on_addr(
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(255, 0, 0, 0),
            sample_bundle(),
            PAIR_LAN_TTL_SECS,
        )
        .await
        .unwrap();
    let params = parse_pair_uri(&info.uri).unwrap();
    let wrong_pin = if info.pin == "000000" {
        "111111"
    } else {
        "000000"
    };
    let client_kp = generate_ephemeral_x25519().unwrap();
    let client_nonce = generate_pair_nonce().unwrap();
    let req = build_pair_exchange_request(
        &client_kp.public_key,
        &params.pk,
        wrong_pin,
        &params.nonce,
        &client_nonce,
    )
    .unwrap();
    let body = serde_json::to_string(&req).unwrap();

    let (s1, _) = send_raw_http(info.port, "POST", "/pair/v2", &body)
        .await
        .unwrap();
    assert_eq!(s1, 403);
    assert_eq!(mgr.status().attempts_left, 2);

    let (s2, _) = send_raw_http(info.port, "POST", "/pair/v2", &body)
        .await
        .unwrap();
    assert_eq!(s2, 403);
    assert_eq!(mgr.status().attempts_left, 1);

    let (s3, _) = send_raw_http(info.port, "POST", "/pair/v2", &body)
        .await
        .unwrap();
    assert_eq!(s3, 410);

    let dto = mgr.status();
    assert!(!dto.active);
    assert_eq!(dto.status, PairLanSessionStatus::Exhausted);
    assert_eq!(dto.attempts_left, 0);

    tokio::time::sleep(Duration::from_millis(50)).await;
    if let Ok((s4, _)) = send_raw_http(info.port, "POST", "/pair/v2", &body).await {
        assert_eq!(s4, 410);
    }
}

#[tokio::test]
async fn expired_ttl_transitions_to_expired_and_closes_listener() {
    let mgr = PairLanManager::default();
    let info = mgr
        .start_session_on_addr(
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(255, 0, 0, 0),
            sample_bundle(),
            1,
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(1250)).await;
    let dto = mgr.status();
    assert!(!dto.active);
    assert_eq!(dto.status, PairLanSessionStatus::Expired);
    assert_eq!(dto.attempts_left, 0);
    if let Ok((code, _)) = send_raw_http(info.port, "POST", "/pair/v2", "{}").await {
        assert_eq!(code, 410);
    }
}

#[tokio::test]
async fn stop_cancels_session_and_closes_listener() {
    let mgr = PairLanManager::default();
    let info = mgr
        .start_session_on_addr(
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(255, 0, 0, 0),
            sample_bundle(),
            PAIR_LAN_TTL_SECS,
        )
        .await
        .unwrap();
    assert!(mgr.status().active);
    let stopped = mgr.stop();
    assert!(!stopped.active);
    assert_eq!(stopped.status, PairLanSessionStatus::Cancelled);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        send_raw_http(info.port, "POST", "/pair/v2", "{}")
            .await
            .is_err()
    );
}

#[tokio::test]
async fn rejects_wrong_method_path_and_oversized_payload() {
    let mgr = PairLanManager::default();
    let info = mgr
        .start_session_on_addr(
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(255, 0, 0, 0),
            sample_bundle(),
            PAIR_LAN_TTL_SECS,
        )
        .await
        .unwrap();
    assert_eq!(
        send_raw_http(info.port, "GET", "/pair/v2", "")
            .await
            .unwrap()
            .0,
        405
    );
    assert_eq!(
        send_raw_http(info.port, "POST", "/other", "{}")
            .await
            .unwrap()
            .0,
        404
    );
    let huge = "a".repeat(PAIR_LAN_MAX_REQ_BYTES + 16);
    assert_eq!(
        send_raw_http(info.port, "POST", "/pair/v2", &huge)
            .await
            .unwrap()
            .0,
        413
    );
    assert!(mgr.status().active);
    mgr.stop();
}
