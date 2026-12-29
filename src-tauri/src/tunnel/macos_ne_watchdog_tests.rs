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
