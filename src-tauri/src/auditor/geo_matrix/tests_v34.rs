//! Wave 2 (v3.4.0) tests for VS Code domains, optional GitHub OAuth PAC routing,
//! `ProviderId::Antigravity` split from `ProviderId::Gemini`, shared Google Auth PAC rule,
//! and `v3.3.1 -> v3.4.0` state migration.

use super::*;
use crate::auditor::rules::ProviderMatrix;
use crate::proxy::pac::{
    DEFAULT_AI_DOMAINS, generate_pac_script, get_all_ai_domains, get_all_ai_domains_filtered,
    get_all_ai_domains_filtered_with_options,
};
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
