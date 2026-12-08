use crate::state::{AiDnaStore, classify_ai_product};
use chrono::NaiveDate;
use std::time::{Duration, Instant};

#[test]
fn classify_antigravity_domains_and_ignore_telemetry_hosts() {
    for host in [
        "aicode.googleapis.com",
        "autopush-aicode.sandbox.googleapis.com",
        "preprod-aicode.sandbox.googleapis.com",
        "antigravity.googleapis.com",
    ] {
        assert_eq!(
            classify_ai_product(host),
            Some("antigravity"),
            "{host} must map to antigravity, not gemini"
        );
    }

    for noisy in [
        "ab.chatgpt.com",
        "oaistatic.com",
        "oaiusercontent.com",
        "statsig.anthropic.com",
    ] {
        assert_eq!(
            classify_ai_product(noisy),
            None,
            "{noisy} must be ignored as telemetry/CDN"
        );
    }
}

#[test]
fn record_domain_hit_debounced_30s_per_product_vs_deterministic_at() {
    let store = AiDnaStore::new_in_memory();
    let d = NaiveDate::from_ymd_opt(2026, 12, 8).unwrap();
    let t0 = Instant::now();

    // 9-second chatgpt.com keep-alive polls within 30s collapse to 1 hit.
    store.record_domain_hit_debounced("chatgpt.com", t0, d, 14);
    store.record_domain_hit_debounced("chatgpt.com", t0 + Duration::from_secs(9), d, 14);
    store.record_domain_hit_debounced("openai.com", t0 + Duration::from_secs(18), d, 14);
    // Different product within 30s still records independently.
    store.record_domain_hit_debounced("aicode.googleapis.com", t0 + Duration::from_secs(10), d, 14);
    // After 30s elapsed, chatgpt records again.
    store.record_domain_hit_debounced("chatgpt.com", t0 + Duration::from_secs(31), d, 14);

    let summary = store.build_summary_at(7, d);
    let chatgpt = summary
        .product_totals
        .iter()
        .find(|p| p.product == "chatgpt")
        .unwrap();
    let antigravity = summary
        .product_totals
        .iter()
        .find(|p| p.product == "antigravity")
        .unwrap();
    assert_eq!(chatgpt.hits, 2);
    assert_eq!(antigravity.hits, 1);

    // Deterministic record_domain_hit_at remains non-debounced for unit tests.
    store.record_domain_hit_at("claude.ai", d, 14);
    store.record_domain_hit_at("claude.ai", d, 14);
    let s2 = store.build_summary_at(7, d);
    let claude = s2
        .product_totals
        .iter()
        .find(|p| p.product == "claude")
        .unwrap();
    assert_eq!(claude.hits, 2);
}
