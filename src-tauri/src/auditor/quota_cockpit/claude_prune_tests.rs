use super::*;

fn mk_entry(mtime_secs: u64, bucket_ts: u64) -> ClaudeFileBuckets {
    ClaudeFileBuckets {
        mtime_secs,
        size: 128,
        buckets: vec![ClaudeUsageBucket {
            bucket_ts,
            input_tokens: 10,
            ..Default::default()
        }],
    }
}

#[test]
fn prunes_missing_and_stale_paths_and_caps_at_64_most_recent() {
    let now = 2_000_000_000u64;
    let fresh_ts = now - 3600;
    let stale_ts = now - CLAUDE_BUCKETS_MAX_AGE_SECS - 1;

    let mut buckets = BTreeMap::new();
    buckets.insert("missing.jsonl".to_string(), mk_entry(fresh_ts, fresh_ts));
    buckets.insert("stale.jsonl".to_string(), mk_entry(stale_ts, stale_ts));
    for i in 0..70u64 {
        buckets.insert(
            format!("active-{i:02}.jsonl"),
            mk_entry(now - 700 + i * 10, now - 700 + i * 10),
        );
    }

    let changed = prune_claude_usage_buckets(&mut buckets, now, |p| {
        p.to_string_lossy() != "missing.jsonl"
    });
    assert!(changed);
    assert!(!buckets.contains_key("missing.jsonl"));
    assert!(!buckets.contains_key("stale.jsonl"));
    assert_eq!(buckets.len(), CLAUDE_BUCKETS_MAX_ENTRIES);
    // Oldest 6 active entries (00..=05) dropped; newest 64 (06..=69) kept.
    assert!(!buckets.contains_key("active-00.jsonl"));
    assert!(!buckets.contains_key("active-05.jsonl"));
    assert!(buckets.contains_key("active-06.jsonl"));
    assert!(buckets.contains_key("active-69.jsonl"));

    // Running again on already-pruned map reports unchanged.
    assert!(!prune_claude_usage_buckets(&mut buckets, now, |p| {
        p.to_string_lossy() != "missing.jsonl"
    }));
}

#[test]
fn serde_roundtrip_keeps_backwards_compatibility_for_v43_buckets() {
    let json = r#"{"creator_preset_enabled":true}"#;
    let state: crate::state::schema_v43::V43State = serde_json::from_str(json).unwrap();
    assert!(state.claude_usage_buckets.is_empty());
    assert!(state.creator_preset_enabled);
}
