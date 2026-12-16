use super::*;

#[test]
fn test_pac_file_generation() {
    let domains = vec![
        "claude.ai".to_string(),
        "chatgpt.com".to_string(),
        "gemini.google.com".to_string(),
    ];
    let pac = generate_pac_script(&domains, "127.0.0.1:8899", None);

    assert!(pac.contains("function FindProxyForURL(url, host)"));
    assert!(pac.contains("\"claude.ai\""));
    assert!(pac.contains("\"chatgpt.com\""));
    assert!(pac.contains("\"gemini.google.com\""));
    assert!(pac.contains("return \"PROXY 127.0.0.1:8899\";"));
    assert!(pac.contains("return \"DIRECT\";"));
    assert!(pac.contains("host = (host || \"\").toLowerCase();"));
}

#[test]
fn test_pac_file_generation_with_chained_proxy() {
    let domains = vec!["claude.ai".to_string(), "chatgpt.com".to_string()];
    let pac = generate_pac_script(&domains, "127.0.0.1:8899", Some("127.0.0.1:10808"));

    assert!(pac.contains("function FindProxyForURL(url, host)"));
    assert!(pac.contains("return \"PROXY 127.0.0.1:8899\";"));
    assert!(pac.contains("return \"PROXY 127.0.0.1:10808; DIRECT\";"));
}

#[test]
fn test_pac_with_custom_domains() {
    let matrix = ProviderMatrix::load_bundled().unwrap();
    let custom = vec!["custom-ai.company.org".to_string(), "claude.ai".to_string()];
    let merged = get_all_ai_domains_with_custom(&matrix, &custom);
    assert!(merged.contains(&"custom-ai.company.org".to_string()));
    assert!(merged.contains(&"claude.ai".to_string()));
}

fn pac_for(chained: Option<&str>) -> String {
    generate_pac_script(&["claude.ai".to_string()], "127.0.0.1:8899", chained)
}

#[test]
fn local_direct_rule_comes_before_the_ai_matrix_and_the_chained_proxy() {
    let pac = pac_for(Some("127.0.0.1:10808"));
    let rule = pac.find("isPlainHostName(host)").expect("local rule");
    let first_direct = pac.find("return \"DIRECT\";").expect("DIRECT");
    let matrix = pac.find("var aiDomains").expect("matrix");
    let loop_at = pac.find("for (var i").expect("matrix loop");
    let chained = pac.find("PROXY 127.0.0.1:10808; DIRECT").expect("chained");
    assert!(rule < loop_at && rule < chained, "{pac}");
    assert!(first_direct < loop_at && first_direct < chained);
    assert!(matrix < rule, "the list is only declared before the rule");
    // Nothing but the host normalisation sits between the function head and the rule.
    let head = &pac[pac.find("FindProxyForURL").unwrap()..rule];
    assert!(!head.contains("return"), "{head}");
}

#[test]
fn local_direct_rule_covers_every_private_range_and_local_names() {
    let pac = pac_for(None);
    for needle in [
        "isPlainHostName(host)",
        "shExpMatch(host, \"*.local\")",
        "/^fe[89ab][0-9a-f]:/.test(host)",
        "/^f[cd][0-9a-f]{2}:/.test(host)",
        "isInNet(host, \"0.0.0.0\", \"255.0.0.0\")",
        "isInNet(host, \"10.0.0.0\", \"255.0.0.0\")",
        "isInNet(host, \"100.64.0.0\", \"255.192.0.0\")",
        "isInNet(host, \"172.16.0.0\", \"255.240.0.0\")",
        "isInNet(host, \"192.168.0.0\", \"255.255.0.0\")",
        "isInNet(host, \"169.254.0.0\", \"255.255.0.0\")",
        "isInNet(host, \"127.0.0.0\", \"255.0.0.0\")",
    ] {
        assert!(pac.contains(needle), "{needle}");
    }
}

#[test]
fn is_in_net_is_only_reached_for_ipv4_literals_so_ai_names_are_never_resolved() {
    let pac = pac_for(None);
    let guard = pac.find(r"/^\d{1,3}").expect("IPv4 literal guard");
    let first_is_in_net = pac.find("isInNet(").expect("isInNet");
    assert!(guard < first_is_in_net, "{pac}");
    assert!(!pac.contains("dnsResolve"), "{pac}");
    // Every isInNet call sits behind the literal guard (one condition), none stands alone.
    assert_eq!(pac.matches("isInNet(").count(), 7);
}

#[test]
fn local_direct_rule_is_the_same_with_and_without_a_chained_proxy() {
    let with = pac_for(Some("127.0.0.1:10808"));
    let without = pac_for(None);
    let cut = |s: &str| {
        let a = s.find("// Local network first").unwrap();
        let b = s.find("for (var i").unwrap();
        s[a..b].to_string()
    };
    assert_eq!(cut(&with), cut(&without));
    assert!(without.contains("return \"PROXY 127.0.0.1:8899\";"));
}

#[test]
fn pac_fallback_preserves_socks5_and_strips_http_scheme() {
    let socks = pac_for(Some("socks5://127.0.0.1:10808"));
    assert!(
        socks.contains("return \"SOCKS5 127.0.0.1:10808; DIRECT\";"),
        "{socks}"
    );

    let socks_h = pac_for(Some("socks5h://127.0.0.1:10808"));
    assert!(
        socks_h.contains("return \"SOCKS5 127.0.0.1:10808; DIRECT\";"),
        "{socks_h}"
    );

    let http = pac_for(Some("http://127.0.0.1:10809"));
    assert!(
        http.contains("return \"PROXY 127.0.0.1:10809; DIRECT\";"),
        "{http}"
    );
}

#[test]
fn gemini_domains_match_across_matrix_and_pac_defaults() {
    let matrix = ProviderMatrix::load_bundled().unwrap();
    let matrix_gemini = &matrix.providers["gemini"].domains;
    let all_domains = get_all_ai_domains(&matrix);
    let pac = generate_pac_script(&all_domains, "127.0.0.1:8899", None);

    let expected = [
        "gemini.google.com",
        "gemini.google",
        "clients6.google.com",
        "alkalimakersuite-pa.clients6.google.com",
        "generativelanguage.googleapis.com",
        "aisandbox-pa.googleapis.com",
        "aistudio.google.com",
        "makersuite.google.com",
        "ai.google.dev",
        "bard.google.com",
        "deepmind.google",
        "jules.google.com",
        "accounts.google.com",
        "oauth2.googleapis.com",
        "iamcredentials.googleapis.com",
        "jnn-pa.googleapis.com",
        "signaler-pa.googleapis.com",
        "apis.google.com",
        "geller-pa.googleapis.com",
        "cloudresourcemanager.googleapis.com",
        "serviceusage.googleapis.com",
        "stitch.withgoogle.com",
        "firebase.studio",
        "waa-pa.googleapis.com",
        "consent.google.com",
        "myaccount.google.com",
        "identitytoolkit.googleapis.com",
        "securetoken.googleapis.com",
    ];

    for domain in expected {
        assert!(
            matrix_gemini.iter().any(|d| d == domain),
            "provider_matrix.json missing Gemini domain {domain}"
        );
        assert!(
            DEFAULT_AI_DOMAINS.contains(&domain),
            "DEFAULT_AI_DOMAINS missing Gemini domain {domain}"
        );
        assert!(
            all_domains.iter().any(|d| d == domain),
            "get_all_ai_domains missing {domain}"
        );
        assert!(
            pac.contains(&format!("\"{domain}\"")),
            "PAC missing {domain}"
        );
    }
    for noisy in [
        "www.google.com",
        "play.google.com",
        "ogs.google.com",
        "footprints-pa.googleapis.com",
        "people-pa.googleapis.com",
        "myactivity.google.com",
    ] {
        assert!(
            !matrix_gemini.iter().any(|d| d == noisy),
            "noisy non-AI domain must not be in provider_matrix.json: {noisy}"
        );
        assert!(
            !DEFAULT_AI_DOMAINS.contains(&noisy),
            "noisy non-AI domain must not be in DEFAULT_AI_DOMAINS: {noisy}"
        );
        assert!(
            !pac.contains(&format!("\"{noisy}\"")),
            "noisy non-AI domain must not be in PAC: {noisy}"
        );
    }
    // Subdomains like waa-pa.clients6.google.com are matched via wildcard shExpMatch("*." + d).
    assert!(pac.contains(r#"if (host === d || shExpMatch(host, "*." + d))"#));
}

#[test]
fn browser_extension_ai_api_hosts_and_matrix_stay_in_sync() {
    use crate::auditor::geo_matrix::ProviderId;

    let matrix = ProviderMatrix::load_bundled().unwrap();
    let all_domains = get_all_ai_domains(&matrix);
    let pac = generate_pac_script(&all_domains, "127.0.0.1:8899", None);

    let pac_matches = |host: &str| -> bool {
        all_domains
            .iter()
            .any(|d| host == d || host.ends_with(&format!(".{d}")))
    };

    for host in [
        "api.anthropic.com",
        "claude.ai",
        "api.openai.com",
        "chatgpt.com",
        "gemini.google.com",
        "generativelanguage.googleapis.com",
        "clients6.google.com",
        "aistudio.google.com",
        "oauth2.googleapis.com",
        "iamcredentials.googleapis.com",
    ] {
        assert!(pac_matches(host), "PAC missing extension/AI host {host}");
        assert!(
            ProviderId::from_host(host).is_some(),
            "ProviderId::from_host missing {host}"
        );
    }

    // Every domain in bundled provider_matrix.json must be in DEFAULT_AI_DOMAINS and ProviderId::from_host.
    for (provider_id, rules) in &matrix.providers {
        for domain in &rules.domains {
            assert!(
                DEFAULT_AI_DOMAINS.contains(&domain.as_str()),
                "DEFAULT_AI_DOMAINS missing {provider_id} domain {domain}"
            );
            assert!(
                ProviderId::from_host(domain).is_some(),
                "ProviderId::from_host missing {provider_id} domain {domain}"
            );
            assert!(
                pac.contains(&format!("\"{domain}\"")),
                "PAC missing {provider_id} domain {domain}"
            );
        }
    }
}

#[test]
fn disabling_gemini_excludes_gemini_and_google_domains_from_pac() {
    let matrix = ProviderMatrix::load_bundled().unwrap();
    let mut disabled = HashSet::new();
    disabled.insert("gemini".to_string());

    let domains = get_all_ai_domains_filtered(&matrix, &["custom-ai.org".to_string()], &disabled);
    let pac = generate_pac_script(&domains, "127.0.0.1:8899", None);

    for excluded in [
        "gemini.google.com",
        "aistudio.google.com",
        "www.google.com",
        "generativelanguage.googleapis.com",
        "play.google.com",
    ] {
        assert!(
            !domains.iter().any(|d| d == excluded),
            "disabled gemini domain still in PAC: {excluded}"
        );
        assert!(
            !pac.contains(&format!("\"{excluded}\"")),
            "PAC script still contains disabled gemini domain: {excluded}"
        );
    }
    // Shared Google Auth stays routed while antigravity is active.
    for kept in [
        "accounts.google.com",
        "oauth2.googleapis.com",
        "antigravity.google",
        "claude.ai",
        "anthropic.com",
        "chatgpt.com",
        "openai.com",
        "custom-ai.org",
    ] {
        assert!(
            domains.iter().any(|d| d == kept),
            "enabled domain missing from PAC: {kept}"
        );
    }
}

#[test]
fn disabling_all_providers_produces_empty_ai_domains_in_pac() {
    let matrix = ProviderMatrix::load_bundled().unwrap();
    let disabled: HashSet<String> = ["anthropic", "openai", "gemini", "antigravity"]
        .into_iter()
        .map(String::from)
        .collect();
    let domains = get_all_ai_domains_filtered(&matrix, &[], &disabled);
    assert!(domains.is_empty(), "expected empty domains: {domains:?}");
    let pac = generate_pac_script(&domains, "127.0.0.1:8899", None);
    assert!(pac.contains("var aiDomains = [];"));
    assert!(pac.contains("return \"DIRECT\";"));
    assert!(!pac.contains("checkout.stripe.com"));
    assert!(!pac.contains("*cloudcode-pa*.googleapis.com"));
    assert!(!pac.contains("*-aiplatform.googleapis.com"));
}

fn eval_pac_find_proxy(pac: &str, host: &str) -> String {
    let start = pac.find("var aiDomains = ").expect("aiDomains") + "var aiDomains = ".len();
    let end = start + pac[start..].find(";\n").expect("end of aiDomains");
    let domains: Vec<String> =
        serde_json::from_str(&pac[start..end]).expect("valid aiDomains JSON");
    let lower = host.to_ascii_lowercase();
    for d in &domains {
        if lower == *d || lower.ends_with(&format!(".{d}")) {
            return "PROXY 127.0.0.1:8899".to_string();
        }
    }
    let fallback_line = pac
        .lines()
        .rev()
        .find(|l| l.trim_start().starts_with("return \""))
        .expect("fallback return");
    fallback_line
        .trim()
        .trim_start_matches("return \"")
        .trim_end_matches("\";")
        .to_string()
}

#[test]
fn payment_and_kyc_domains_share_ai_proxy_route_in_direct_and_chained_modes() {
    let matrix = ProviderMatrix::load_bundled().unwrap();
    let domains = get_all_ai_domains_filtered(&matrix, &[], &HashSet::new());

    for chained in [
        None,
        Some("127.0.0.1:10808"),
        Some("socks5://127.0.0.1:10808"),
    ] {
        let pac = generate_pac_script(&domains, "127.0.0.1:8899", chained);
        let expected_ai_proxy = eval_pac_find_proxy(&pac, "claude.ai");
        assert_eq!(expected_ai_proxy, "PROXY 127.0.0.1:8899");

        for host in [
            "claude.ai",
            "m.stripe.network",
            "checkout.stripe.com",
            "inquiry.withpersona.com",
            "challenges.cloudflare.com",
            "pay.google.com",
            "payments.google.com",
            "link.com",
            "b.stripecdn.com",
            "js.hcaptcha.com",
            "newassets.hcaptcha.com",
            // Suffix matches (*.stripe.com, *.withpersona.com, *.hcaptcha.com, *.arkoselabs.com)
            "custom-sub.stripe.com",
            "verify.withpersona.com",
            "imgs.hcaptcha.com",
            "client-api.arkoselabs.com",
        ] {
            assert_eq!(
                eval_pac_find_proxy(&pac, host),
                expected_ai_proxy,
                "host {host} must match claude.ai route when chained={chained:?}"
            );
        }

        let non_ai = eval_pac_find_proxy(&pac, "example.com");
        assert_ne!(non_ai, "PROXY 127.0.0.1:8899");
        if chained.is_none() {
            assert_eq!(non_ai, "DIRECT");
        } else {
            assert!(non_ai.ends_with("; DIRECT"), "got {non_ai}");
        }
    }
}

#[test]
fn provider_matrix_payment_kyc_domains_matches_constant() {
    let raw: serde_json::Value =
        serde_json::from_str(crate::auditor::rules::DEFAULT_PROVIDER_MATRIX_JSON)
            .expect("valid provider_matrix.json");
    let json_domains: Vec<String> = raw["payment_kyc_domains"]
        .as_array()
        .expect("payment_kyc_domains array in provider_matrix.json")
        .iter()
        .map(|v| v.as_str().expect("string domain").to_string())
        .collect();
    let expected: Vec<String> = crate::auditor::geo_matrix::PAYMENT_AND_KYC_DOMAINS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    assert_eq!(json_domains, expected);
}

#[test]
fn v3_2_1_restored_and_expanded_domains_route_through_pac_and_matrix_deserializes_legacy() {
    let matrix = ProviderMatrix::load_bundled().unwrap();
    let domains = get_all_ai_domains(&matrix);
    let pac = generate_pac_script(&domains, "127.0.0.1:8899", None);

    for host in [
        "clau.de",
        "cursorapi.com",
        "statsigapi.net",
        "featuregates.org",
        "ingest.sentry.io",
        "api.segment.io",
        "api-iam.intercom.io",
        "workos.com",
        "authkit.com",
        "sora.com",
        "featureassets.org",
        "prodregistryv2.org",
        "livekit.cloud",
        "exafunction.com",
        "jnn-pa.googleapis.com",
        "signaler-pa.googleapis.com",
        "apis.google.com",
        "antigravity-unleash.goog",
        "stitch.withgoogle.com",
        "firebase.studio",
        "paddle.com",
        "stripe.network",
        "stripecdn.com",
        "funcaptcha.com",
        "recaptcha.net",
        "lemonsqueezy.com",
        "veriff.com",
        "veriff.me",
        "sumsub.com",
        "onfido.com",
    ] {
        assert_eq!(
            eval_pac_find_proxy(&pac, host),
            "PROXY 127.0.0.1:8899",
            "PAC must proxy {host}"
        );
    }

    // Backward-compatibility: legacy ProviderMatrix JSON without `payment_kyc_domains` deserializes.
    let legacy_json = r#"{
        "version": "1.1.0",
        "updated_at": "2026-01-01",
        "global_blocked_countries": ["RU"],
        "providers": {}
    }"#;
    let legacy: ProviderMatrix = serde_json::from_str(legacy_json).unwrap();
    assert!(legacy.payment_kyc_domains.is_empty());
}

#[tokio::test]
async fn build_pac_script_reflects_live_runtime_provider_matrix_snapshot() {
    use crate::auditor::Auditor;
    use crate::auditor::rules::{
        RUNTIME_MATRIX_TEST_LOCK, clear_runtime_provider_matrix_for_test,
        publish_runtime_provider_matrix,
    };
    use crate::proxy::hold_queue::HoldQueue;
    use crate::proxy::server::ProxyServer;
    use crate::state::AppState;
    use std::sync::Arc;

    struct RestoreGuard;
    impl Drop for RestoreGuard {
        fn drop(&mut self) {
            if let Ok(bundled) = ProviderMatrix::load_bundled() {
                publish_runtime_provider_matrix(Arc::new(bundled));
            } else {
                clear_runtime_provider_matrix_for_test();
            }
        }
    }

    let _lock = RUNTIME_MATRIX_TEST_LOCK.lock().await;
    let _restore = RestoreGuard;

    let auditor = Auditor::new().unwrap();
    let state = AppState::new_in_memory();
    let hold_queue = Arc::new(HoldQueue::new());
    let server = ProxyServer::bind_ephemeral(auditor, state, hold_queue, None)
        .await
        .unwrap();

    let pac_before = server.build_pac_script().await;
    assert!(!pac_before.contains("\"hot-pac-ai.example\""));
    assert!(!pac_before.contains("\"hot-pac-pay.example\""));

    let mut next = ProviderMatrix::load_bundled().unwrap();
    next.providers
        .get_mut("gemini")
        .unwrap()
        .domains
        .push("hot-pac-ai.example".to_string());
    next.payment_kyc_domains
        .push("hot-pac-pay.example".to_string());
    publish_runtime_provider_matrix(Arc::new(next));

    let pac_after = server.build_pac_script().await;
    assert!(pac_after.contains("\"hot-pac-ai.example\""));
    assert!(pac_after.contains("\"hot-pac-pay.example\""));
    assert_eq!(
        eval_pac_find_proxy(&pac_after, "api.hot-pac-ai.example"),
        "PROXY 127.0.0.1:8899"
    );
    assert_eq!(
        eval_pac_find_proxy(&pac_after, "pay.hot-pac-pay.example"),
        "PROXY 127.0.0.1:8899"
    );
}

#[test]
fn f8_pac_hardening_normalizes_domains_preserves_custom_and_emits_wildcards() {
    let mut matrix = ProviderMatrix::load_bundled().unwrap();
    matrix
        .providers
        .get_mut("openai")
        .unwrap()
        .domains
        .push("  *.Edge-Chat.Example.  ".to_string());
    matrix
        .payment_kyc_domains
        .push(" .Pay-Gateway.Example. ".to_string());

    let mut disabled = HashSet::new();
    disabled.insert("anthropic".to_string());

    // Disabling anthropic must NOT drop custom domains or shared telemetry/companion helpers.
    let domains = get_all_ai_domains_filtered_with_oauth_options(
        &matrix,
        &["  *.Custom-AI.Org. ".to_string()],
        &disabled,
        false,
        true,
    );
    assert!(domains.iter().any(|d| d == "custom-ai.org"));
    assert!(domains.iter().any(|d| d == "edge-chat.example"));
    assert!(domains.iter().any(|d| d == "pay-gateway.example"));
    assert!(domains.iter().any(|d| d == "statsigapi.net"));
    assert!(domains.iter().any(|d| d == "ingest.sentry.io"));
    assert!(domains.iter().any(|d| d == "browser-intake-datadoghq.com"));
    assert!(domains.iter().any(|d| d == "api.honeycomb.io"));
    assert!(domains.iter().any(|d| d == "x.com"));
    assert!(!domains.iter().any(|d| d == "claude.ai"));
    assert!(!domains.iter().any(|d| d == "statsig.anthropic.com"));

    let pac = generate_pac_script(&domains, "127.0.0.1:8899", None);
    // PAC JS strips port and trailing dots before LOCAL_DIRECT_RULE and AI checks.
    assert!(pac.contains(r#"host.replace(/:\d+$/, "")"#));
    assert!(pac.contains(r#"replace(/\.+$/, "")"#));
    assert!(pac.contains(r#"shExpMatch(host, "*cloudcode-pa*.googleapis.com")"#));
    assert!(pac.contains(r#"shExpMatch(host, "*-aiplatform.googleapis.com")"#));

    // Disabling gemini removes *-aiplatform.googleapis.com wildcard; disabling antigravity removes *cloudcode-pa*.
    disabled.insert("gemini".to_string());
    let no_gemini = get_all_ai_domains_filtered(&matrix, &[], &disabled);
    let pac_no_gemini = generate_pac_script(&no_gemini, "127.0.0.1:8899", None);
    assert!(!pac_no_gemini.contains("*-aiplatform.googleapis.com"));
    assert!(pac_no_gemini.contains("*cloudcode-pa*.googleapis.com"));

    disabled.insert("antigravity".to_string());
    let no_google = get_all_ai_domains_filtered(&matrix, &[], &disabled);
    let pac_no_google = generate_pac_script(&no_google, "127.0.0.1:8899", None);
    assert!(!pac_no_google.contains("*-aiplatform.googleapis.com"));
    assert!(!pac_no_google.contains("*cloudcode-pa*.googleapis.com"));
}

#[test]
fn creator_preset_pac_routes_all_creator_domains_and_subdomains_without_touching_perplexity_or_custom()
 {
    use crate::auditor::geo_matrix::{CREATOR_PRESET_DOMAINS, is_creator_preset_host};
    use crate::proxy::pac_options::PacFilterOptions;

    let matrix = ProviderMatrix::load_bundled().unwrap();
    let custom = vec!["my-studio.internal.example".to_string()];

    // Off by default: creator domains go DIRECT, custom domain stays proxied, Perplexity stays off.
    let domains_off = get_all_ai_domains_filtered_with_pac_options(
        &matrix,
        &custom,
        &HashSet::new(),
        PacFilterOptions::default(),
    );
    let pac_off = generate_pac_script(&domains_off, "127.0.0.1:8899", None);
    for host in CREATOR_PRESET_DOMAINS {
        assert!(is_creator_preset_host(host), "{host}");
        assert!(!DEFAULT_AI_DOMAINS.contains(host), "{host}");
        assert_eq!(eval_pac_find_proxy(&pac_off, host), "DIRECT", "{host}");
    }
    assert_eq!(
        eval_pac_find_proxy(&pac_off, "my-studio.internal.example"),
        "PROXY 127.0.0.1:8899"
    );
    assert_eq!(eval_pac_find_proxy(&pac_off, "perplexity.ai"), "DIRECT");

    // On: all creator domains and their subdomains route via proxy; Perplexity stays independent.
    let domains_on = get_all_ai_domains_filtered_with_pac_options(
        &matrix,
        &custom,
        &HashSet::new(),
        PacFilterOptions {
            creator_preset_enabled: true,
            ..Default::default()
        },
    );
    let pac_on = generate_pac_script(&domains_on, "127.0.0.1:8899", None);
    for host in [
        "midjourney.com",
        "cdn.midjourney.com",
        "higgsfield.ai",
        "api.higgsfield.ai",
        "suno.com",
        "studio-api.suno.ai",
        "suno.ai",
        "runwayml.com",
        "app.runwayml.com",
        "api.runwayml.com",
        "klingai.com",
        "app.klingai.com",
        "my-studio.internal.example",
    ] {
        assert_eq!(
            eval_pac_find_proxy(&pac_on, host),
            "PROXY 127.0.0.1:8899",
            "expected proxy for {host}"
        );
    }
    assert_eq!(eval_pac_find_proxy(&pac_on, "perplexity.ai"), "DIRECT");
    assert_eq!(eval_pac_find_proxy(&pac_on, "pplx.ai"), "DIRECT");
}
