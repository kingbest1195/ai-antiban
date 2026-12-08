//! Wave 2 (v3.4.0) tests for VS Code domains, optional GitHub OAuth PAC routing,
//! `ProviderId::Antigravity` split from `ProviderId::Gemini`, shared Google Auth PAC rule,
//! and `v3.3.1 -> v3.4.0` state migration.

use super::*;
use crate::auditor::geo_matrix::{
    PERPLEXITY_DOMAINS, ProviderId, X_OAUTH_DOMAINS, is_custom_ai_host, is_perplexity_host,
    is_shared_companion_host, is_x_oauth_host,
};
use crate::auditor::rules::ProviderMatrix;
use crate::proxy::pac::{
    DEFAULT_AI_DOMAINS, generate_pac_script, get_all_ai_domains, get_all_ai_domains_filtered,
    get_all_ai_domains_filtered_with_oauth_options, get_all_ai_domains_filtered_with_options,
    get_all_ai_domains_filtered_with_pac_options,
};
use crate::proxy::pac_options::PacFilterOptions;
use crate::state::AppStateData;
use std::collections::HashSet;

const VSCODE_DOMAINS: &[&str] = &[
    "vscode.dev",
    "code.visualstudio.com",
    "update.code.visualstudio.com",
    "marketplace.visualstudio.com",
    "gallery.vsassets.io",
    "vscode-sync.trafficmanager.net",
    "login.microsoftonline.com",
    "login.live.com",
    "dc.services.visualstudio.com",
];

#[test]
fn vscode_domains_route_through_openai_matrix_defaults_and_pac() {
    let matrix = ProviderMatrix::load_bundled().unwrap();
    let openai_domains = &matrix.providers["openai"].domains;
    let all_domains = get_all_ai_domains(&matrix);
    let pac = generate_pac_script(&all_domains, "127.0.0.1:8899", None);

    for domain in VSCODE_DOMAINS {
        assert_eq!(
            ProviderId::from_host(domain),
            Some(ProviderId::Openai),
            "ProviderId::from_host missing VS Code domain {domain}"
        );
        assert!(
            openai_domains.iter().any(|d| d == domain),
            "provider_matrix.json openai missing {domain}"
        );
        assert!(
            DEFAULT_AI_DOMAINS.contains(domain),
            "DEFAULT_AI_DOMAINS missing {domain}"
        );
        assert!(
            pac.contains(&format!("\"{domain}\"")),
            "PAC missing VS Code domain {domain}"
        );
    }

    // Disabling openai removes VS Code domains from PAC cleanly.
    let mut disabled = HashSet::new();
    disabled.insert("openai".to_string());
    let filtered = get_all_ai_domains_filtered(&matrix, &[], &disabled);
    for domain in VSCODE_DOMAINS {
        assert!(
            !filtered.iter().any(|d| d == domain),
            "disabled openai should exclude {domain}"
        );
    }
}

#[test]
fn github_oauth_domains_only_route_when_proxy_github_oauth_enabled() {
    let matrix = ProviderMatrix::load_bundled().unwrap();

    // Default state must keep proxy_github_oauth = false and leave github.com direct.
    let default_state = AppStateData::default();
    assert!(!default_state.proxy_github_oauth);
    assert_eq!(ProviderId::from_host("github.com"), None);
    assert_eq!(ProviderId::from_host("api.github.com"), None);

    let pac_off_domains =
        get_all_ai_domains_filtered_with_options(&matrix, &[], &HashSet::new(), false);
    let pac_off = generate_pac_script(&pac_off_domains, "127.0.0.1:8899", None);
    assert!(!pac_off.contains("\"github.com\""));
    assert!(!pac_off.contains("\"api.github.com\""));

    let pac_on_domains =
        get_all_ai_domains_filtered_with_options(&matrix, &[], &HashSet::new(), true);
    let pac_on = generate_pac_script(&pac_on_domains, "127.0.0.1:8899", None);
    assert!(pac_on.contains("\"github.com\""));
    assert!(pac_on.contains("\"api.github.com\""));

    // Legacy v3.3.1 state.json without proxy_github_oauth deserializes to false.
    let legacy: AppStateData = serde_json::from_str(r#"{"schema_version":3}"#).unwrap();
    assert!(!legacy.proxy_github_oauth);
}

#[test]
fn antigravity_split_owns_antigravity_and_cloudcode_separately_from_gemini() {
    assert_eq!(
        ProviderId::from_id("antigravity"),
        Some(ProviderId::Antigravity)
    );
    assert_eq!(ProviderId::Antigravity.as_str(), "antigravity");

    for host in [
        "antigravity.google",
        "antigravity.google.com",
        "daily-antigravity.sandbox.googleapis.com",
        "antigravity-unleash.goog",
        "cloudaicompanion.googleapis.com",
        "cloudcode-pa.googleapis.com",
        "daily-cloudcode-pa.googleapis.com",
        "autopush-cloudcode-pa.googleapis.com",
        "staging-cloudcode-pa.sandbox.googleapis.com",
        "aicode.googleapis.com",
    ] {
        assert_eq!(
            ProviderId::from_host(host),
            Some(ProviderId::Antigravity),
            "expected Antigravity for {host}"
        );
    }

    for host in [
        "gemini.google.com",
        "aistudio.google.com",
        "generativelanguage.googleapis.com",
        "aiplatform.googleapis.com",
    ] {
        assert_eq!(
            ProviderId::from_host(host),
            Some(ProviderId::Gemini),
            "expected Gemini for {host}"
        );
    }

    let matrix = ProviderMatrix::load_bundled().unwrap();
    assert_eq!(
        evaluate_provider_geo(&matrix, ProviderId::Antigravity, "NL").status,
        CheckStatus::Ok
    );
    assert_eq!(
        evaluate_provider_geo(&matrix, ProviderId::Antigravity, "RU").status,
        CheckStatus::Critical
    );
    assert_eq!(
        evaluate_provider_geo(&matrix, ProviderId::Antigravity, "KZ").status,
        CheckStatus::Warning
    );
}

#[test]
fn shared_google_auth_stays_routed_until_both_gemini_and_antigravity_disabled() {
    let matrix = ProviderMatrix::load_bundled().unwrap();

    // Only Gemini disabled -> Antigravity is still active, so Google Auth stays routed.
    let only_gemini_off: HashSet<String> = ["gemini".to_string()].into_iter().collect();
    let d1 = get_all_ai_domains_filtered(&matrix, &[], &only_gemini_off);
    assert!(d1.iter().any(|d| d == "accounts.google.com"));
    assert!(d1.iter().any(|d| d == "oauth2.googleapis.com"));
    assert!(d1.iter().any(|d| d == "antigravity.google"));
    assert!(!d1.iter().any(|d| d == "gemini.google.com"));

    // Only Antigravity disabled -> Gemini is still active, so Google Auth stays routed.
    let only_ag_off: HashSet<String> = ["antigravity".to_string()].into_iter().collect();
    let d2 = get_all_ai_domains_filtered(&matrix, &[], &only_ag_off);
    assert!(d2.iter().any(|d| d == "accounts.google.com"));
    assert!(d2.iter().any(|d| d == "oauth2.googleapis.com"));
    assert!(d2.iter().any(|d| d == "gemini.google.com"));
    assert!(!d2.iter().any(|d| d == "antigravity.google"));

    // Both disabled -> Google Auth is excluded cleanly.
    let both_off: HashSet<String> = ["gemini".to_string(), "antigravity".to_string()]
        .into_iter()
        .collect();
    let d3 = get_all_ai_domains_filtered(&matrix, &[], &both_off);
    assert!(!d3.iter().any(|d| d == "accounts.google.com"));
    assert!(!d3.iter().any(|d| d == "oauth2.googleapis.com"));
    assert!(!d3.iter().any(|d| d == "gemini.google.com"));
    assert!(!d3.iter().any(|d| d == "antigravity.google"));
    assert!(d3.iter().any(|d| d == "claude.ai"));
}

#[test]
fn v331_state_migration_inherits_gemini_binding_and_disabled_for_antigravity_once() {
    let v331_json = r#"{
        "schema_version": 3,
        "provider_routes": { "gemini": "route-eu-1" },
        "disabled_providers": ["gemini"]
    }"#;
    let mut data: AppStateData = serde_json::from_str(v331_json).unwrap();
    assert!(!data.antigravity_migrated);
    assert!(data.migrate(1_700_000_000));
    assert!(data.antigravity_migrated);
    assert_eq!(
        data.provider_routes.get("antigravity").map(String::as_str),
        Some("route-eu-1")
    );
    assert!(data.is_provider_disabled("antigravity"));

    // Idempotent second migrate call.
    assert!(!data.migrate(1_700_000_010));

    // User later unbinds and re-enables antigravity -> migration must NOT re-overwrite it.
    data.provider_routes.remove("antigravity");
    data.disabled_providers.remove("antigravity");
    assert!(!data.migrate(1_700_000_020));
    assert!(!data.provider_routes.contains_key("antigravity"));
    assert!(!data.is_provider_disabled("antigravity"));
}

#[test]
fn v331_state_migration_preserves_explicit_antigravity_entry_if_present() {
    let json = r#"{
        "schema_version": 3,
        "provider_routes": { "gemini": "route-eu-1", "antigravity": "__direct__" },
        "disabled_providers": ["gemini"]
    }"#;
    let mut data: AppStateData = serde_json::from_str(json).unwrap();
    assert!(data.migrate(1_700_000_000));
    assert_eq!(
        data.provider_routes.get("antigravity").map(String::as_str),
        Some("__direct__")
    );
}

#[test]
fn f8_syncs_new_domains_regional_aiplatform_x_oauth_and_custom_decoupling() {
    let matrix = ProviderMatrix::load_bundled().unwrap();
    let all_domains = get_all_ai_domains(&matrix);
    let pac = generate_pac_script(&all_domains, "127.0.0.1:8899", None);

    for (host, expected) in [
        ("waa-pa.googleapis.com", ProviderId::Gemini),
        ("consent.google.com", ProviderId::Gemini),
        ("myaccount.google.com", ProviderId::Gemini),
        ("identitytoolkit.googleapis.com", ProviderId::Gemini),
        ("securetoken.googleapis.com", ProviderId::Gemini),
        (
            "autopush-daily-cloudcode-pa.sandbox.googleapis.com",
            ProviderId::Antigravity,
        ),
        ("antigravity.googleapis.com", ProviderId::Antigravity),
        ("chat.com", ProviderId::Openai),
        (
            "copilot-telemetry.githubusercontent.com",
            ProviderId::Openai,
        ),
        ("origin-tracker.githubusercontent.com", ProviderId::Openai),
        ("browser-intake-datadoghq.com", ProviderId::Anthropic),
        ("datadoghq.com", ProviderId::Anthropic),
        ("clientstream.launchdarkly.com", ProviderId::Anthropic),
        ("launchdarkly.com", ProviderId::Anthropic),
        ("api.statsig.com", ProviderId::Anthropic),
        ("statsig.com", ProviderId::Anthropic),
        ("api.honeycomb.io", ProviderId::Anthropic),
        ("widget.intercom.io", ProviderId::Anthropic),
        ("intercom.io", ProviderId::Anthropic),
        ("intercomcdn.com", ProviderId::Anthropic),
    ] {
        assert_eq!(ProviderId::from_host(host), Some(expected), "{host}");
        assert!(
            DEFAULT_AI_DOMAINS.contains(&host),
            "DEFAULT_AI_DOMAINS: {host}"
        );
        assert!(all_domains.iter().any(|d| d == host), "matrix: {host}");
        assert!(pac.contains(&format!("\"{host}\"")), "PAC: {host}");
    }

    assert!(is_regional_aiplatform_googleapis(
        "us-central1-aiplatform.googleapis.com"
    ));
    assert!(is_regional_aiplatform_googleapis(
        "EUROPE-WEST4-AIPLATFORM.GOOGLEAPIS.COM:443."
    ));
    assert!(!is_regional_aiplatform_googleapis(
        "-aiplatform.googleapis.com"
    ));
    assert!(!is_regional_aiplatform_googleapis(
        "aiplatform.googleapis.com"
    ));
    assert_eq!(
        ProviderId::from_host("us-central1-aiplatform.googleapis.com"),
        Some(ProviderId::Gemini)
    );

    // X OAuth defaults to false, never matches built-in ProviderId::from_host, and routes only when enabled.
    let default_state = AppStateData::default();
    assert!(!default_state.proxy_x_oauth);
    let legacy: AppStateData = serde_json::from_str(r#"{"schema_version":3}"#).unwrap();
    assert!(!legacy.proxy_x_oauth);
    for host in ["x.com", "twitter.com", "api.x.com", "api.twitter.com"] {
        assert!(is_x_oauth_host(host), "{host}");
        assert_eq!(ProviderId::from_host(host), None, "{host}");
    }
    let x_off =
        get_all_ai_domains_filtered_with_oauth_options(&matrix, &[], &HashSet::new(), false, false);
    assert!(!x_off.iter().any(|d| d == "x.com" || d == "twitter.com"));
    let x_on =
        get_all_ai_domains_filtered_with_oauth_options(&matrix, &[], &HashSet::new(), false, true);
    for host in X_OAUTH_DOMAINS {
        assert!(x_on.iter().any(|d| d == host), "missing X OAuth {host}");
    }

    // Custom AI helper distinguishes custom domains from Anthropic.
    let custom = vec!["my-llm.corp".to_string()];
    assert!(is_custom_ai_host("api.my-llm.corp:8443", &custom));
    assert_eq!(ProviderId::from_host("api.my-llm.corp:8443"), None);
    assert!(is_shared_companion_host("browser-intake-datadoghq.com"));
    assert!(is_shared_companion_host("api.honeycomb.io"));
}

#[tokio::test]
async fn proxy_x_oauth_state_setting_defaults_false_and_toggles() {
    let state = crate::state::AppState::new_in_memory();
    assert!(!state.is_proxy_x_oauth().await);
    state.set_proxy_x_oauth(true).await.unwrap();
    assert!(state.is_proxy_x_oauth().await);
    state.set_proxy_x_oauth(false).await.unwrap();
    assert!(!state.is_proxy_x_oauth().await);
}

#[tokio::test]
async fn proxy_perplexity_decoupled_from_anthropic_and_opt_in_pac_toggles() {
    let matrix = ProviderMatrix::load_bundled().unwrap();
    let default_state = AppStateData::default();
    assert!(!default_state.proxy_perplexity());
    let legacy: AppStateData = serde_json::from_str(r#"{"schema_version":3}"#).unwrap();
    assert!(!legacy.proxy_perplexity());
    let explicit_true: AppStateData =
        serde_json::from_str(r#"{"schema_version":3,"proxy_perplexity":true}"#).unwrap();
    assert!(explicit_true.proxy_perplexity());

    for host in PERPLEXITY_DOMAINS {
        assert!(is_perplexity_host(host), "{host}");
        assert_eq!(ProviderId::from_host(host), None, "{host}");
        assert!(!DEFAULT_AI_DOMAINS.contains(host), "{host}");
    }

    let off = get_all_ai_domains_filtered_with_pac_options(
        &matrix,
        &[],
        &HashSet::new(),
        PacFilterOptions::default(),
    );
    assert!(!off.iter().any(|d| d == "perplexity.ai" || d == "pplx.ai"));

    let on = get_all_ai_domains_filtered_with_pac_options(
        &matrix,
        &[],
        &HashSet::new(),
        PacFilterOptions {
            proxy_perplexity: true,
            ..Default::default()
        },
    );
    for host in PERPLEXITY_DOMAINS {
        assert!(on.iter().any(|d| d == host), "missing Perplexity {host}");
    }

    let state = crate::state::AppState::new_in_memory();
    assert!(!state.is_proxy_perplexity().await);
    state.set_proxy_perplexity(true).await.unwrap();
    assert!(state.is_proxy_perplexity().await);
    state.set_proxy_perplexity(false).await.unwrap();
    assert!(!state.is_proxy_perplexity().await);
}
