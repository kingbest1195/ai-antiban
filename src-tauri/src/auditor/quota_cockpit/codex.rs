//! Local Codex CLI quota parser: scans `~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl`
//! using tail reads (last 256 KB) and extracts `rate_limits`, `plan_type`, and `credits.balance`.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::{TAIL_READ_BYTES, file_mtime_secs, parse_timestamp_value, read_tail_utf8_lines};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CodexQuotaStatus {
    pub installed_or_seen: bool,
    pub session_file: Option<String>,
    pub updated_at: Option<u64>,
    pub plan_type: Option<String>,
    pub primary_used_percent: Option<f64>,
    pub primary_remaining_pct: Option<f64>,
    pub primary_resets_at: Option<u64>,
    pub primary_reset_in_secs: Option<u64>,
    pub primary_window_minutes: Option<u64>,
    pub secondary_used_percent: Option<f64>,
    pub secondary_remaining_pct: Option<f64>,
    pub secondary_resets_at: Option<u64>,
    pub secondary_reset_in_secs: Option<u64>,
    pub secondary_window_minutes: Option<u64>,
    pub window_expired: bool,
    #[serde(default)]
    pub primary_window_expired: bool,
    #[serde(default)]
    pub secondary_window_expired: bool,
    pub credits_balance: Option<f64>,
    pub credits_has_credits: Option<bool>,
    pub credits_unlimited: Option<bool>,
}

fn collect_rollout_files(dir: &Path, out: &mut Vec<(u64, PathBuf)>) {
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
        let path = entry.path();
        if ft.is_dir() {
            collect_rollout_files(&path, out);
        } else if ft.is_file() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with("rollout-") && name.ends_with(".jsonl") {
                let mtime = fs::metadata(&path)
                    .map(|m| file_mtime_secs(&m))
                    .unwrap_or(0);
                out.push((mtime, path));
            }
        }
    }
}

fn parse_f64_or_str(val: Option<&serde_json::Value>) -> Option<f64> {
    match val? {
        serde_json::Value::Number(n) => n.as_f64(),
        serde_json::Value::String(s) => s.trim().parse::<f64>().ok(),
        _ => None,
    }
}

#[derive(Debug, Default)]
struct ParsedWindow {
    used_percent: Option<f64>,
    remaining_pct: Option<f64>,
    resets_at: Option<u64>,
    reset_in_secs: Option<u64>,
    window_minutes: Option<u64>,
}

fn parse_window(obj: Option<&serde_json::Value>, now_secs: u64) -> (ParsedWindow, bool) {
    let Some(map) = obj.and_then(|v| v.as_object()) else {
        return (ParsedWindow::default(), false);
    };
    let used_raw = parse_f64_or_str(map.get("used_percent"));
    let used = used_raw.map(|u| u.clamp(0.0, 100.0));
    let resets_at_raw = map.get("resets_at").and_then(parse_timestamp_value);
    let window_minutes = map.get("window_minutes").and_then(|v| v.as_u64());
    let expired = resets_at_raw.is_some_and(|r| r <= now_secs);
    if expired && used.is_some() {
        return (
            ParsedWindow {
                used_percent: Some(0.0),
                remaining_pct: Some(100.0),
                resets_at: None,
                reset_in_secs: None,
                window_minutes,
            },
            true,
        );
    }
    let remaining = used.map(|u| (100.0 - u).clamp(0.0, 100.0));
    let reset_in_secs = resets_at_raw.map(|r| r.saturating_sub(now_secs));
    (
        ParsedWindow {
            used_percent: used,
            remaining_pct: remaining,
            resets_at: resets_at_raw,
            reset_in_secs,
            window_minutes,
        },
        expired,
    )
}

fn extract_rate_limits_obj(root: &serde_json::Value) -> Option<&serde_json::Value> {
    if let Some(rl) = root
        .get("payload")
        .and_then(|p| p.get("rate_limits"))
        .filter(|v| v.is_object())
    {
        return Some(rl);
    }
    if let Some(rl) = root.get("rate_limits").filter(|v| v.is_object()) {
        return Some(rl);
    }
    if root.get("primary").is_some_and(|v| v.is_object())
        || root.get("secondary").is_some_and(|v| v.is_object())
    {
        return Some(root);
    }
    None
}

fn parse_rate_limits_line(line: &str, now_secs: u64, file_path: &Path) -> Option<CodexQuotaStatus> {
    let trimmed = line.trim();
    if trimmed.is_empty() || !trimmed.contains("rate_limits") && !trimmed.contains("primary") {
        return None;
    }
    let val: serde_json::Value = serde_json::from_str(trimmed).ok()?;
    let rl = extract_rate_limits_obj(&val)?;
    let (primary, primary_expired) = parse_window(rl.get("primary"), now_secs);
    let (secondary, secondary_expired) = parse_window(rl.get("secondary"), now_secs);
    if primary.used_percent.is_none() && secondary.used_percent.is_none() {
        return None;
    }
    let updated_at = val.get("timestamp").and_then(parse_timestamp_value);
    let plan_type = rl
        .get("plan_type")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let credits = rl.get("credits").and_then(|v| v.as_object());
    let credits_balance = credits.and_then(|c| parse_f64_or_str(c.get("balance")));
    let credits_has_credits = credits
        .and_then(|c| c.get("has_credits"))
        .and_then(|v| v.as_bool());
    let credits_unlimited = credits
        .and_then(|c| c.get("unlimited"))
        .and_then(|v| v.as_bool());
    let window_expired = primary_expired;

    Some(CodexQuotaStatus {
        installed_or_seen: true,
        session_file: Some(file_path.to_string_lossy().into_owned()),
        updated_at,
        plan_type,
        primary_used_percent: primary.used_percent,
        primary_remaining_pct: primary.remaining_pct,
        primary_resets_at: primary.resets_at,
        primary_reset_in_secs: primary.reset_in_secs,
        primary_window_minutes: primary.window_minutes,
        secondary_used_percent: secondary.used_percent,
        secondary_remaining_pct: secondary.remaining_pct,
        secondary_resets_at: secondary.resets_at,
        secondary_reset_in_secs: secondary.reset_in_secs,
        secondary_window_minutes: secondary.window_minutes,
        window_expired,
        primary_window_expired: primary_expired,
        secondary_window_expired: secondary_expired,
        credits_balance,
        credits_has_credits,
        credits_unlimited,
    })
}

/// Scans `codex_home/sessions/**/rollout-*.jsonl` for the latest `rate_limits` entry.
pub fn scan_codex_quota_in(codex_home: &Path, now_secs: u64) -> CodexQuotaStatus {
    let sessions_dir = codex_home.join("sessions");
    if !sessions_dir.is_dir() {
        return CodexQuotaStatus::default();
    }
    let mut files = Vec::new();
    collect_rollout_files(&sessions_dir, &mut files);
    if files.is_empty() {
        return CodexQuotaStatus::default();
    }
    files.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

    for (_, path) in files.iter().take(6) {
        let Some(lines) = read_tail_utf8_lines(path, TAIL_READ_BYTES) else {
            continue;
        };
        for line in lines.iter().rev() {
            if let Some(status) = parse_rate_limits_line(line, now_secs, path) {
                return status;
            }
        }
    }

    CodexQuotaStatus {
        installed_or_seen: true,
        session_file: files.first().map(|(_, p)| p.to_string_lossy().into_owned()),
        ..Default::default()
    }
}
