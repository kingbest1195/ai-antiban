//! Local Claude Code token aggregator (`~/.claude/projects/**/*.jsonl`) with
//! `(mtime_secs, size)` caching in `state.v43.quota_cockpit_cache` and honest 5h/7d windows.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use crate::core::sanitize_rules::is_excluded_secret_name;
use crate::state::schema_v43::{ClaudeFileBuckets, ClaudeUsageBucket};
use crate::state::{ClaudeJsonlCacheEntry, ClaudeJsonlUsageSummary, QuotaCockpitCacheState};

use super::claude_agg::aggregate_buckets;
pub use super::claude_agg::{ClaudeQuotaStatus, ClaudeTokenTotals, summarize_claude_from_cache};
use super::{SEVEN_DAYS_SECS, file_mtime_secs, parse_timestamp_value};

const BUCKET_GRANULARITY_SECS: u64 = 60;
pub const CLAUDE_BUCKETS_MAX_AGE_SECS: u64 = 14 * 24 * 60 * 60;
pub const CLAUDE_BUCKETS_MAX_ENTRIES: usize = 64;

/// Prunes `claude_usage_buckets` by removing missing JSONL paths, entries older than 14 days
/// (by latest bucket timestamp or `mtime_secs`), and anything beyond the 64 most recent entries.
/// Returns `true` when at least one entry was removed.
pub fn prune_claude_usage_buckets(
    buckets: &mut BTreeMap<String, ClaudeFileBuckets>,
    now_secs: u64,
    exists_fn: impl Fn(&Path) -> bool,
) -> bool {
    let cutoff = now_secs.saturating_sub(CLAUDE_BUCKETS_MAX_AGE_SECS);
    let prev_len = buckets.len();
    buckets.retain(|path, entry| {
        if !exists_fn(Path::new(path)) {
            return false;
        }
        let latest_ts = entry
            .buckets
            .iter()
            .map(|b| b.bucket_ts)
            .max()
            .unwrap_or(0)
            .max(entry.mtime_secs);
        latest_ts >= cutoff
    });
    if buckets.len() > CLAUDE_BUCKETS_MAX_ENTRIES {
        let mut ranked: Vec<(u64, String)> = buckets
            .iter()
            .map(|(k, entry)| {
                let latest_ts = entry
                    .buckets
                    .iter()
                    .map(|b| b.bucket_ts)
                    .max()
                    .unwrap_or(0)
                    .max(entry.mtime_secs);
                (latest_ts, k.clone())
            })
            .collect();
        ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        let keep: std::collections::HashSet<String> = ranked
            .into_iter()
            .take(CLAUDE_BUCKETS_MAX_ENTRIES)
            .map(|(_, k)| k)
            .collect();
        buckets.retain(|k, _| keep.contains(k));
    }
    buckets.len() != prev_len
}

#[derive(Debug, Clone)]
struct ParsedUsageEvent {
    ts: u64,
    model: Option<String>,
    input_tokens: u64,
    output_tokens: u64,
    cache_creation_tokens: u64,
    cache_read_tokens: u64,
    cache_creation_1h_tokens: u64,
}

fn collect_claude_jsonl_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if is_excluded_secret_name(&name) {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            collect_claude_jsonl_files(&path, out);
        } else if ft.is_file() && name.to_ascii_lowercase().ends_with(".jsonl") {
            out.push(path);
        }
    }
}

fn parse_usage_line(line: &[u8]) -> Option<(Option<(String, String)>, ParsedUsageEvent)> {
    if !line.windows(5).any(|w| w == b"usage") {
        return None;
    }
    let val: serde_json::Value = serde_json::from_slice(line).ok()?;
    let ts = val.get("timestamp").and_then(parse_timestamp_value)?;
    let msg = val.get("message").and_then(|v| v.as_object());
    let usage = msg
        .and_then(|m| m.get("usage"))
        .or_else(|| val.get("usage"))
        .and_then(|v| v.as_object())?;
    let raw_model = msg
        .and_then(|m| m.get("model"))
        .or_else(|| val.get("model"))
        .and_then(|v| v.as_str())
        .map(str::trim);
    if raw_model == Some("<synthetic>") {
        return None;
    }
    let model = raw_model.filter(|s| !s.is_empty()).map(str::to_string);
    let input_tokens = usage
        .get("input_tokens")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let output_tokens = usage
        .get("output_tokens")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let cache_creation_tokens = usage
        .get("cache_creation_input_tokens")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let cache_read_tokens = usage
        .get("cache_read_input_tokens")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    if input_tokens == 0
        && output_tokens == 0
        && cache_creation_tokens == 0
        && cache_read_tokens == 0
    {
        return None;
    }
    let cache_creation_1h_tokens = usage
        .get("cache_creation")
        .and_then(|c| c.get("ephemeral_1h_input_tokens"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let dedup_key = msg
        .and_then(|m| m.get("id"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|mid| {
            let rid = val
                .get("requestId")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            (mid.to_string(), rid)
        });
    Some((
        dedup_key,
        ParsedUsageEvent {
            ts,
            model,
            input_tokens,
            output_tokens,
            cache_creation_tokens,
            cache_read_tokens,
            cache_creation_1h_tokens,
        },
    ))
}

fn parse_claude_file_streaming(
    path: &Path,
    mtime_secs: u64,
    size: u64,
) -> Option<(ClaudeJsonlCacheEntry, ClaudeFileBuckets)> {
    let file = File::open(path).ok()?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut buf = Vec::with_capacity(4096);
    let mut deduped: HashMap<(String, String), ParsedUsageEvent> = HashMap::new();
    let mut unkeyed: Vec<ParsedUsageEvent> = Vec::new();

    loop {
        buf.clear();
        let n = reader.read_until(b'\n', &mut buf).ok()?;
        if n == 0 {
            break;
        }
        if let Some((key, ev)) = parse_usage_line(&buf) {
            match key {
                Some(k) => {
                    deduped.insert(k, ev);
                }
                None => unkeyed.push(ev),
            }
        }
    }

    let mut summary = ClaudeJsonlUsageSummary::default();
    let mut bucket_map: BTreeMap<(u64, Option<String>), ClaudeUsageBucket> = BTreeMap::new();
    let mut last_ts: Option<u64> = None;

    for ev in deduped.into_values().chain(unkeyed) {
        summary.input_tokens = summary.input_tokens.saturating_add(ev.input_tokens);
        summary.output_tokens = summary.output_tokens.saturating_add(ev.output_tokens);
        summary.cache_creation_tokens = summary
            .cache_creation_tokens
            .saturating_add(ev.cache_creation_tokens);
        summary.cache_read_tokens = summary
            .cache_read_tokens
            .saturating_add(ev.cache_read_tokens);
        if last_ts.is_none_or(|prev| ev.ts >= prev) {
            last_ts = Some(ev.ts);
            if ev.model.is_some() {
                summary.model = ev.model.clone();
            }
        }
        let b_ts = (ev.ts / BUCKET_GRANULARITY_SECS) * BUCKET_GRANULARITY_SECS;
        let entry = bucket_map
            .entry((b_ts, ev.model.clone()))
            .or_insert_with(|| ClaudeUsageBucket {
                bucket_ts: b_ts,
                model: ev.model.clone(),
                ..Default::default()
            });
        entry.input_tokens = entry.input_tokens.saturating_add(ev.input_tokens);
        entry.output_tokens = entry.output_tokens.saturating_add(ev.output_tokens);
        entry.cache_creation_tokens = entry
            .cache_creation_tokens
            .saturating_add(ev.cache_creation_tokens);
        entry.cache_read_tokens = entry.cache_read_tokens.saturating_add(ev.cache_read_tokens);
        entry.cache_creation_1h_tokens = entry
            .cache_creation_1h_tokens
            .saturating_add(ev.cache_creation_1h_tokens);
    }
    summary.sessions_count = 1;
    summary.last_event_at = last_ts;

    Some((
        ClaudeJsonlCacheEntry {
            mtime_secs,
            size,
            usage_summary: summary,
        },
        ClaudeFileBuckets {
            mtime_secs,
            size,
            buckets: bucket_map.into_values().collect(),
        },
    ))
}

/// Scans `home_dir/.claude/projects/**/*.jsonl`, reusing unchanged `(mtime_secs, size)` entries,
/// and merges passive local Orca cache if present. Returns `(status, cache_changed)`.
pub fn scan_claude_quota_in(
    home_dir: &Path,
    cache: &mut QuotaCockpitCacheState,
    buckets_cache: &mut BTreeMap<String, ClaudeFileBuckets>,
    now_secs: u64,
) -> (ClaudeQuotaStatus, bool) {
    let projects_dir = home_dir.join(".claude").join("projects");
    let mut files = Vec::new();
    if projects_dir.is_dir() {
        collect_claude_jsonl_files(&projects_dir, &mut files);
    }
    if files.is_empty() {
        let pruned = prune_claude_usage_buckets(buckets_cache, now_secs, |p| p.exists());
        let mut status = ClaudeQuotaStatus::default();
        if let Some(orca) =
            super::orca_cache::read_orca_usage_in_home(home_dir, now_secs).and_then(|r| r.claude)
        {
            super::orca_cache::apply_orca_claude(&mut status, &orca, now_secs);
        }
        return (status, pruned);
    }

    let mut changed = false;
    let mut files_cached = 0usize;
    let mut files_parsed = 0usize;
    let cutoff_7d = now_secs.saturating_sub(SEVEN_DAYS_SECS);
    let mut active_keys = Vec::with_capacity(files.len());
    let mut latest_model: Option<(u64, String)> = None;

    for path in &files {
        let Ok(meta) = fs::metadata(path) else {
            continue;
        };
        let mtime = file_mtime_secs(&meta);
        let size = meta.len();
        let key = path.to_string_lossy().into_owned();
        active_keys.push(key.clone());

        let summary_hit = cache
            .claude_jsonl
            .get(&key)
            .filter(|e| e.mtime_secs == mtime && e.size == size);
        let bucket_hit = buckets_cache
            .get(&key)
            .filter(|b| b.mtime_secs == mtime && b.size == size);

        let is_old_cached = summary_hit.is_some_and(|e| {
            e.usage_summary
                .last_event_at
                .is_none_or(|ts| ts < cutoff_7d)
        });

        if summary_hit.is_some() && (bucket_hit.is_some() || is_old_cached) {
            files_cached += 1;
        } else if let Some((c_entry, b_entry)) = parse_claude_file_streaming(path, mtime, size) {
            cache.claude_jsonl.insert(key.clone(), c_entry);
            buckets_cache.insert(key.clone(), b_entry);
            files_parsed += 1;
            changed = true;
        }

        if let Some(entry) = cache.claude_jsonl.get(&key)
            && let Some(ts) = entry.usage_summary.last_event_at
            && let Some(model) = entry.usage_summary.model.as_ref()
            && latest_model
                .as_ref()
                .is_none_or(|(prev_ts, _)| ts >= *prev_ts)
        {
            latest_model = Some((ts, model.clone()));
        }
    }

    let proj_prefix = projects_dir.to_string_lossy().into_owned();
    let prev_len = cache.claude_jsonl.len();
    let prev_buckets_len = buckets_cache.len();
    cache
        .claude_jsonl
        .retain(|k, _| !k.starts_with(&proj_prefix) || active_keys.contains(k));
    buckets_cache.retain(|k, _| !k.starts_with(&proj_prefix) || active_keys.contains(k));
    let pruned_buckets = prune_claude_usage_buckets(buckets_cache, now_secs, |p| p.exists());
    if cache.claude_jsonl.len() != prev_len
        || buckets_cache.len() != prev_buckets_len
        || pruned_buckets
    {
        changed = true;
    }

    let mut all_buckets = Vec::new();
    for k in &active_keys {
        if let Some(b_entry) = buckets_cache.get(k) {
            for b in &b_entry.buckets {
                all_buckets.push(b);
            }
        }
    }
    let sessions_count = active_keys
        .iter()
        .filter(|k| {
            cache.claude_jsonl.get(*k).is_some_and(|e| {
                e.usage_summary
                    .last_event_at
                    .is_some_and(|t| t >= cutoff_7d)
            })
        })
        .count();

    let mut status = aggregate_buckets(
        &all_buckets,
        latest_model.map(|(_, m)| m),
        sessions_count,
        active_keys.len(),
        files_cached,
        files_parsed,
        now_secs,
    );
    if let Some(orca) =
        super::orca_cache::read_orca_usage_in_home(home_dir, now_secs).and_then(|r| r.claude)
    {
        super::orca_cache::apply_orca_claude(&mut status, &orca, now_secs);
    }
    (status, changed)
}

#[cfg(test)]
#[path = "claude_prune_tests.rs"]
mod prune_tests;
