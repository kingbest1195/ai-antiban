use super::*;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

fn sample_report(provider: auditor::ProviderId, ip: &str) -> auditor::RiskReport {
    let ok = auditor::CheckResult::ok("T", "ok");
    auditor::RiskReport {
        provider,
        overall_status: auditor::OverallStatus::Green,
        trust_score: 95,
        telemetry: auditor::NetworkTelemetry {
            ip: ip.to_string(),
            country_code: "NL".to_string(),
            hostname: None,
            asn: Some(12345),
            org: None,
            isp: None,
            timezone: None,
            resolved_at: 100,
        },
        geo_result: ok.clone(),
        pinning_result: ok.clone(),
        travel_result: ok.clone(),
        dnsbl_result: ok.clone(),
        dnsbl_clean_count: "0/0".to_string(),
        asn_result: ok.clone(),
        ipv6_result: ok.clone(),
        timezone_result: ok.clone(),
        ipv6_exit: false,
        checks: vec![ok],
        unknown_count: 0,
        applicable_count: 14,
        incomplete: false,
        gateway_latency_ms: None,
        effective_passed_count: 0,
        effective_total_count: 0,
        dns_probe_exempt_count: 0,
        dns_probe_exempt: false,
    }
}

#[tokio::test]
async fn coalesces_four_concurrent_calls_and_serves_within_ttl() {
    let coalescer = Arc::new(AuditCoalescer::new(Duration::from_secs(2)));
    let calls = Arc::new(AtomicUsize::new(0));
    let gate = Arc::new(tokio::sync::Notify::new());

    let mut handles = Vec::new();
    for _ in 0..4 {
        let c = Arc::clone(&coalescer);
        let calls_c = Arc::clone(&calls);
        let gate_c = Arc::clone(&gate);
        handles.push(tokio::spawn(async move {
            c.run(auditor::ProviderId::Anthropic, false, || async move {
                calls_c.fetch_add(1, Ordering::SeqCst);
                gate_c.notified().await;
                Ok(sample_report(auditor::ProviderId::Anthropic, "1.2.3.4"))
            })
            .await
        }));
    }

    tokio::task::yield_now().await;
    gate.notify_waiters();

    for h in handles {
        let r = h.await.unwrap().unwrap();
        assert_eq!(r.telemetry.ip, "1.2.3.4");
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Subsequent call within TTL hits cache without calling fetch.
    let cached = coalescer
        .run(auditor::ProviderId::Anthropic, false, || async {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(sample_report(auditor::ProviderId::Anthropic, "9.9.9.9"))
        })
        .await
        .unwrap();
    assert_eq!(cached.telemetry.ip, "1.2.3.4");
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // force_refresh=true bypasses TTL cache.
    let forced = coalescer
        .run(auditor::ProviderId::Anthropic, true, || async {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(sample_report(auditor::ProviderId::Anthropic, "5.6.7.8"))
        })
        .await
        .unwrap();
    assert_eq!(forced.telemetry.ip, "5.6.7.8");
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    // invalidate_all clears TTL cache.
    coalescer.invalidate_all();
    let after_inv = coalescer
        .run(auditor::ProviderId::Anthropic, false, || async {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(sample_report(auditor::ProviderId::Anthropic, "7.7.7.7"))
        })
        .await
        .unwrap();
    assert_eq!(after_inv.telemetry.ip, "7.7.7.7");
    assert_eq!(calls.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn errors_are_not_cached_in_ttl() {
    let coalescer = AuditCoalescer::new(Duration::from_secs(2));
    let calls = AtomicUsize::new(0);

    let err = coalescer
        .run(auditor::ProviderId::Openai, false, || async {
            calls.fetch_add(1, Ordering::SeqCst);
            Err("network timeout".to_string())
        })
        .await;
    assert!(err.is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let ok = coalescer
        .run(auditor::ProviderId::Openai, false, || async {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(sample_report(auditor::ProviderId::Openai, "2.2.2.2"))
        })
        .await
        .unwrap();
    assert_eq!(ok.telemetry.ip, "2.2.2.2");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}
