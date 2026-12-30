use super::*;

#[tokio::test]
async fn sysext_activation_and_code_signature_errors_localize_to_russian() {
    let expected = "Системное расширение macOS не прошло проверку подписи — используется локальный шлюз для ИИ. Переустановите приложение из официального релиза или перезагрузите Mac.";
    assert_eq!(
        sanitize_ne_fallback_message("The operation couldn't be completed. code signature invalid"),
        expected
    );
    let probe: Arc<dyn Fn() -> Option<String> + Send + Sync> = Arc::new(|| None);
    assert_eq!(
        format_ne_error_fallback(
            "sysext_activation_failed",
            "Unknown activation error",
            &probe
        )
        .await,
        expected
    );
    assert_eq!(
        format_ne_error_fallback("other_code", "Signature invalid in bundle", &probe).await,
        expected
    );
    let approval = format_ne_error_fallback(
        "sysext_activation_failed",
        "User approval required in Privacy & Security",
        &probe,
    )
    .await;
    assert!(approval.contains("Privacy & Security"), "got: {approval}");
}

#[tokio::test]
async fn format_ne_error_fallback_never_masks_code_signature_approval_or_503() {
    let vpn_probe: Arc<dyn Fn() -> Option<String> + Send + Sync> =
        Arc::new(|| Some("V2BOX Pro".to_string()));
    for msg in [
        "The operation couldn't be completed. code signature invalid",
        "User approval required in System Settings -> Privacy & Security",
        "Upstream returned HTTP 503 Service Unavailable",
    ] {
        let out = format_ne_error_fallback("tunnel_start_failed", msg, &vpn_probe).await;
        assert!(
            !out.starts_with("THIRD_PARTY_VPN_BLOCKING:"),
            "must not mask real error {msg:?} with competing VPN banner, got {out:?}"
        );
    }
}

#[test]
fn unstopped_vpn_ondemand_notice_and_error_masking_guard() {
    assert_eq!(format_unstopped_vpn_ondemand_notice(&[]), None);
    assert_eq!(
        format_unstopped_vpn_ondemand_notice(&["V2BOX Pro".to_string()]).as_deref(),
        Some(
            "Активен V2BOX Pro с автозапуском (On-Demand) — отключите «Подключаться по требованию» в Настройках macOS → VPN."
        )
    );
    assert!(is_code_signature_or_approval_ne_error(
        "sysext_activation_failed",
        "Activation failed"
    ));
    assert!(is_code_signature_or_approval_ne_error(
        "tunnel_start_failed",
        "code signature invalid"
    ));
    assert!(is_code_signature_or_approval_ne_error(
        "tunnel_start_failed",
        "User approval required"
    ));
    assert!(!is_code_signature_or_approval_ne_error(
        "tunnel_start_failed",
        "NEPacketTunnelProvider timed out"
    ));
}

#[test]
fn is_fake_ip_v4_and_ne_excluded_cidrs_filter_loopback_and_fake_ip() {
    use std::net::Ipv4Addr;

    assert!(is_fake_ip_v4(Ipv4Addr::new(198, 18, 0, 1)));
    assert!(is_fake_ip_v4(Ipv4Addr::new(198, 19, 255, 254)));
    assert!(!is_fake_ip_v4(Ipv4Addr::new(198, 17, 255, 254)));
    assert!(!is_fake_ip_v4(Ipv4Addr::new(198, 20, 0, 1)));
    assert!(is_excluded_ne_ip("127.0.0.1".parse().unwrap()));
    assert!(is_excluded_ne_ip("::1".parse().unwrap()));
    assert!(is_excluded_ne_ip("198.18.1.2".parse().unwrap()));
    assert!(is_excluded_ne_ip("198.19.0.1".parse().unwrap()));
    assert!(is_excluded_ne_ip("::ffff:198.18.0.9".parse().unwrap()));
    assert!(
        is_excluded_ne_ip("::ffff:127.0.0.1".parse().unwrap())
            && is_excluded_ne_ip("::ffff:0.0.0.0".parse().unwrap())
    );
    assert!(!is_excluded_ne_ip("185.10.10.1".parse().unwrap()));

    let cfg = TunnelConfig {
        bypass_ips: vec![
            "127.0.0.9".to_string(),
            "198.18.0.42".to_string(),
            "203.0.113.5".to_string(),
        ],
        ..Default::default()
    };
    let cidrs = build_ne_excluded_cidrs_with_resolved(
        &cfg,
        &[
            "198.19.0.2".parse().unwrap(),
            "127.0.0.1".parse().unwrap(),
            "::1".parse().unwrap(),
            "198.51.100.7".parse().unwrap(),
        ],
    );
    assert!(cidrs.contains(&"10.0.0.0/8".to_string()));
    assert!(cidrs.contains(&"203.0.113.5/32".to_string()));
    assert!(cidrs.contains(&"198.51.100.7/32".to_string()));
    for bad in [
        "127.0.0.0/8",
        "::1/128",
        "127.0.0.9/32",
        "127.0.0.1/32",
        "198.18.0.42/32",
        "198.19.0.2/32",
    ] {
        assert!(
            !cidrs.contains(&bad.to_string()),
            "unexpected {bad} in {cidrs:?}"
        );
    }
}

#[test]
fn set_ne_fallback_invalidates_third_party_vpn_conflict_cache_epoch() {
    let ne_state = Mutex::new(NeActiveState {
        active: true,
        utun_interface: Some("utun4".to_string()),
        ..Default::default()
    });
    let before = third_party_vpn_conflict_cache_epoch();
    set_ne_fallback(&ne_state, "dropped");
    let after = third_party_vpn_conflict_cache_epoch();
    assert!(after > before);
    assert!(!ne_state.lock().unwrap().active);
}
