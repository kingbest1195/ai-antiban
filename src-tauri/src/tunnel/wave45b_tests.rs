//! Wave 4.5B tests: 19 official AI domains parity, zero bypass overlap,
//! `SmartAiTunnel` optional toggles, disabled-provider DNS policy, and shared-domain fallbacks.

use std::collections::HashSet;
use std::sync::Arc;

use super::backend::TunnelConfig;
use super::compile_mihomo::{CompiledMihomoConfig, MihomoCompileOptions, compile_mihomo};
use super::compile_mihomo_presets::RU_DIRECT_DOMAIN_SUFFIXES;
use super::os_bypass_presets::{
    APPLE_BYPASS_DOMAINS, CAPTIVE_AND_NTP_DOMAINS, MICROSOFT_BYPASS_DOMAINS,
};
use super::sidecar_setup::prepare_sidecar_setup_with_tun;
use crate::auditor::geo_matrix::ProviderId;
use crate::auditor::rules::{
    ProviderMatrix, RUNTIME_MATRIX_TEST_LOCK, clear_runtime_provider_matrix_for_test,
    publish_runtime_provider_matrix,
};
use crate::proxy::pac::{DEFAULT_AI_DOMAINS, generate_pac_script, get_all_ai_domains};
use crate::state::CoreTunnelMode;

fn rules_of(compiled: &CompiledMihomoConfig) -> Vec<&str> {
    compiled.value["rules"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect()
}

fn rules_from_yaml(yaml: &str) -> Vec<String> {
    let v: serde_json::Value = serde_json::from_str(yaml).unwrap();
    v["rules"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|x| x.as_str().map(str::to_string))
        .collect()
}

#[test]
fn wave45b_19_official_domains_routed_in_pac_and_mihomo_without_bypass_overlap() {
    const NEW_19: &[(&str, &str)] = &[
        ("oaistatsig.com", "ZASTAVA_OPENAI"),
        ("codex.com", "ZASTAVA_OPENAI"),
        ("oai.chat", "ZASTAVA_OPENAI"),
        ("openaiapi-site.azureedge.net", "ZASTAVA_OPENAI"),
        ("openaicom.imgix.net", "ZASTAVA_OPENAI"),
        (
            "openaicom-api-bdcpf8c6d2e9atf6.z01.azurefd.net",
            "ZASTAVA_OPENAI",
        ),
        (
            "openaicomproductionae4b.blob.core.windows.net",
            "ZASTAVA_OPENAI",
        ),
        (
            "production-openaicom-storage.azureedge.net",
            "ZASTAVA_OPENAI",
        ),
        ("collector.github.com", "ZASTAVA_OPENAI"),
        ("claudemcpclient.com", "ZASTAVA_ANTHROPIC"),
        ("claudemcpcontent.com", "ZASTAVA_ANTHROPIC"),
        ("browser-intake-us5-datadoghq.com", "ZASTAVA_ANTHROPIC"),
        ("cursorvm.com", "ZASTAVA_ANTHROPIC"),
        (
            "anysphere-binaries.s3.us-east-1.amazonaws.com",
            "ZASTAVA_ANTHROPIC",
        ),
        ("businessaicode.googleapis.com", "ZASTAVA_ANTIGRAVITY"),
        ("sts.googleapis.com", "ZASTAVA_GEMINI"),
        ("auth.cloud.google", "ZASTAVA_GEMINI"),
        ("proactivebackend-pa.googleapis.com", "ZASTAVA_GEMINI"),
        ("flow.google", "ZASTAVA_GEMINI"),
    ];

    let matrix = ProviderMatrix::load_bundled().unwrap();
    let pac = generate_pac_script(&get_all_ai_domains(&matrix), "127.0.0.1:8899", None);
    let on = compile_mihomo(
        &[],
        &MihomoCompileOptions {
            mode: CoreTunnelMode::SmartAiTunnel,
            claude_silence_enabled: true,
            ..Default::default()
        },
    );
    let off = compile_mihomo(
        &[],
        &MihomoCompileOptions {
            mode: CoreTunnelMode::SmartAiTunnel,
            claude_silence_enabled: false,
            ..Default::default()
        },
    );
    let (rules_on, rules_off) = (rules_of(&on), rules_of(&off));
    let policy_off = off.value["dns"]["nameserver-policy"].as_object().unwrap();
    let overlaps =
        |h: &str, b: &str| h == b || h.ends_with(&format!(".{b}")) || b.ends_with(&format!(".{h}"));
    for &(domain, group) in NEW_19 {
        assert!(
            DEFAULT_AI_DOMAINS.contains(&domain),
            "PAC default: {domain}"
        );
        assert!(
            ProviderId::from_host(domain).is_some(),
            "geo_matrix: {domain}"
        );
        assert!(
            pac.contains(&format!("\"{domain}\"")),
            "PAC script: {domain}"
        );
        assert!(
            rules_off.contains(&format!("DOMAIN-SUFFIX,{domain},{group}").as_str()),
            "mihomo off: {domain} -> {group}"
        );
        assert!(
            policy_off.contains_key(&format!("+.{domain}")),
            "dns policy: {domain}"
        );
        let expected_on = if domain == "browser-intake-us5-datadoghq.com" {
            "DOMAIN-SUFFIX,browser-intake-us5-datadoghq.com,REJECT".to_string()
        } else {
            format!("DOMAIN-SUFFIX,{domain},{group}")
        };
        assert!(
            rules_on.contains(&expected_on.as_str()),
            "mihomo on: {expected_on}"
        );
        for bypass in APPLE_BYPASS_DOMAINS
            .iter()
            .chain(MICROSOFT_BYPASS_DOMAINS.iter())
            .chain(CAPTIVE_AND_NTP_DOMAINS.iter())
            .chain(RU_DIRECT_DOMAIN_SUFFIXES.iter())
        {
            assert!(!overlaps(domain, bypass), "{domain} overlaps {bypass}");
        }
    }
}

#[tokio::test]
async fn wave45b_smart_ai_tunnel_optional_toggles_and_disabled_dns_policy() {
    let on_rules = rules_from_yaml(
        &prepare_sidecar_setup_with_tun(
            &TunnelConfig {
                mode: CoreTunnelMode::SmartAiTunnel,
                creator_preset_enabled: true,
                proxy_github_oauth: true,
                proxy_x_oauth: true,
                proxy_perplexity: true,
                ..TunnelConfig::default()
            },
            false,
        )
        .await
        .unwrap()
        .yaml,
    );
    let off_rules = rules_from_yaml(
        &prepare_sidecar_setup_with_tun(&TunnelConfig::default(), false)
            .await
            .unwrap()
            .yaml,
    );
    for rule in [
        "DOMAIN-SUFFIX,midjourney.com,ZASTAVA_PROXY",
        "DOMAIN-SUFFIX,github.com,ZASTAVA_PROXY",
        "DOMAIN-SUFFIX,x.com,ZASTAVA_PROXY",
        "DOMAIN-SUFFIX,perplexity.ai,ZASTAVA_PROXY",
    ] {
        assert!(on_rules.iter().any(|r| r == rule), "missing {rule}");
        assert!(!off_rules.iter().any(|r| r == rule), "unexpected {rule}");
    }

    let no_gemini = compile_mihomo(
        &[],
        &MihomoCompileOptions {
            mode: CoreTunnelMode::SmartAiTunnel,
            disabled_providers: HashSet::from(["gemini".to_string()]),
            ..Default::default()
        },
    );
    let ng_pol = no_gemini.value["dns"]["nameserver-policy"]
        .as_object()
        .unwrap();
    assert!(!ng_pol.contains_key("+.gemini.google.com"));
    assert!(ng_pol.contains_key("+.accounts.google.com"));
    assert!(ng_pol.contains_key("+.oauth2.googleapis.com"));

    let all_off = compile_mihomo(
        &[],
        &MihomoCompileOptions {
            mode: CoreTunnelMode::SmartAiTunnel,
            disabled_providers: ["anthropic", "openai", "gemini", "antigravity"]
                .into_iter()
                .map(String::from)
                .collect(),
            ..Default::default()
        },
    );
    let ao_pol = all_off.value["dns"]["nameserver-policy"]
        .as_object()
        .unwrap();
    for gone in [
        "+.claude.ai",
        "+.chatgpt.com",
        "+.gemini.google.com",
        "+.accounts.google.com",
        "+.statsigapi.net",
        "+.stripe.com",
    ] {
        assert!(!ao_pol.contains_key(gone), "unexpected DNS policy {gone}");
    }

    struct RestoreGuard;
    impl Drop for RestoreGuard {
        fn drop(&mut self) {
            if let Ok(b) = ProviderMatrix::load_bundled() {
                publish_runtime_provider_matrix(Arc::new(b));
            } else {
                clear_runtime_provider_matrix_for_test();
            }
        }
    }
    let _lock = RUNTIME_MATRIX_TEST_LOCK.lock().await;
    let _restore = RestoreGuard;
    let minimal: ProviderMatrix = serde_json::from_str(
        r#"{"version":"1.2.0","updated_at":"2026-12-30","global_blocked_countries":["RU"],"providers":{"openai":{"id":"openai","display_name":"OpenAI","domains":["chatgpt.com"],"blocked_countries":["RU"]}}}"#,
    )
    .unwrap();
    publish_runtime_provider_matrix(Arc::new(minimal));
    let fb_rules = rules_from_yaml(
        &compile_mihomo(
            &[],
            &MihomoCompileOptions {
                mode: CoreTunnelMode::SmartAiTunnel,
                claude_silence_enabled: true,
                ..Default::default()
            },
        )
        .yaml,
    );
    assert!(
        fb_rules
            .iter()
            .any(|r| r == "DOMAIN-SUFFIX,accounts.google.com,ZASTAVA_GEMINI")
    );
    assert!(
        fb_rules
            .iter()
            .any(|r| r == "DOMAIN-SUFFIX,statsigapi.net,ZASTAVA_PROXY")
    );
}
