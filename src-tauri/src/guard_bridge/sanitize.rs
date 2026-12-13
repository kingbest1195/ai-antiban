//! Strict Zero-PII / No-URL sanitizers, scrubbing helpers, and anonymous device fingerprint.

use ring::digest::{SHA256, digest};

pub const ALLOWED_EVENT_TYPES: &[&str] = &[
    "killswitch_tripped",
    "route_degraded",
    "failover_applied",
    "night_shift_summary",
    "quota_low",
];

pub const ALLOWED_EVENT_PAYLOAD_KEYS: &[&str] = &[
    "route_id",
    "route_label",
    "new_route_label",
    "reason",
    "uptime_minutes",
    "uptime_seconds",
    "blocked_leaks",
    "failovers",
    "score",
    "quota_remaining_gb",
    "country",
];

pub const FORBIDDEN_TEXT_MARKERS: &[&str] = &[
    "://",
    "http:",
    "https:",
    "prompt",
    "system_prompt",
    "/users/",
    "/home/",
    "c:\\",
    "\\",
];

pub fn is_supported_event_type(event_type: &str) -> bool {
    ALLOWED_EVENT_TYPES.contains(&event_type.trim())
}

pub fn sanitize_route_id(raw: &str) -> Option<String> {
    let clean: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(64)
        .collect();
    if clean.is_empty() { None } else { Some(clean) }
}

pub fn contains_email_like(text: &str) -> bool {
    text.split_whitespace().any(|raw_tok| {
        let tok = raw_tok.trim_matches(|c: char| {
            !c.is_ascii_alphanumeric() && c != '@' && c != '.' && c != '_' && c != '-' && c != '+'
        });
        if let Some((local, domain)) = tok.split_once('@') {
            !local.is_empty()
                && domain.contains('.')
                && domain.len() >= 3
                && !domain.starts_with('.')
                && !domain.ends_with('.')
        } else {
            false
        }
    })
}

fn sanitize_text_inner(raw: &str, max_chars: usize, allow_newlines: bool) -> Option<String> {
    let normalized = if allow_newlines {
        raw.replace("\r\n", "\n").replace('\r', "\n")
    } else {
        raw.to_string()
    };
    let filtered: String = normalized
        .chars()
        .filter(|&ch| ch != '\x7f' && (ch >= ' ' || (allow_newlines && ch == '\n')))
        .collect();
    let trimmed = filtered.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lowered = trimmed.to_ascii_lowercase();
    if FORBIDDEN_TEXT_MARKERS.iter().any(|m| lowered.contains(m)) || contains_email_like(trimmed) {
        return None;
    }
    let truncated: String = trimmed.chars().take(max_chars).collect();
    let final_clean = truncated.trim().to_string();
    if final_clean.is_empty() {
        None
    } else {
        Some(final_clean)
    }
}

pub fn sanitize_safe_short_text(raw: &str, max_chars: usize) -> Option<String> {
    sanitize_text_inner(raw, max_chars, false)
}

pub fn sanitize_safe_multiline_text(raw: &str, max_chars: usize) -> Option<String> {
    sanitize_text_inner(raw, max_chars, true)
}

/// Replaces case-insensitive `needle` occurrences in `haystack` with `replacement`.
fn replace_ascii_case_insensitive(haystack: &str, needle: &str, replacement: &str) -> String {
    let lower = haystack.to_ascii_lowercase();
    let needle_lower = needle.to_ascii_lowercase();
    if !lower.contains(&needle_lower) {
        return haystack.to_string();
    }
    let mut out = String::with_capacity(haystack.len());
    let mut i = 0usize;
    while i < haystack.len() {
        if lower[i..].starts_with(&needle_lower) && haystack.is_char_boundary(i + needle.len()) {
            out.push_str(replacement);
            i += needle.len();
        } else if let Some(ch) = haystack[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn scrub_token(tok: &str) -> String {
    let low = tok.to_ascii_lowercase();
    if low.contains("://") || low.starts_with("http:") || low.starts_with("https:") {
        return "[ссылка]".to_string();
    }
    if low.contains("/users/")
        || low.contains("/home/")
        || low.contains("c:\\")
        || tok.contains('\\')
    {
        return "[путь]".to_string();
    }
    if contains_email_like(tok) {
        return "[контакт]".to_string();
    }
    tok.to_string()
}

/// Actively scrubs URLs, home/Windows paths, emails, and forbidden words (`prompt`) so
/// multiline summaries (`teleport_summary`, `gateway_feed_lines`) satisfy `zastava-bot` filters.
pub fn scrub_to_safe_multiline_text(raw: &str, max_chars: usize) -> Option<String> {
    let normalized = raw.replace("\r\n", "\n").replace('\r', "\n");
    let mut scrubbed_lines = Vec::new();
    for line in normalized.lines() {
        let parts: Vec<String> = line.split(' ').map(scrub_token).collect();
        let joined = parts.join(" ");
        let joined = replace_ascii_case_insensitive(&joined, "system_prompt", "инструкции");
        let joined = replace_ascii_case_insensitive(&joined, "prompt", "контекст");
        let joined = replace_ascii_case_insensitive(&joined, "://", ":");
        let joined = replace_ascii_case_insensitive(&joined, "http:", "");
        let joined = replace_ascii_case_insensitive(&joined, "https:", "");
        let joined = replace_ascii_case_insensitive(&joined, "/users/", "/");
        let joined = replace_ascii_case_insensitive(&joined, "/home/", "/");
        let joined = replace_ascii_case_insensitive(&joined, "c:\\", "");
        let joined = joined.replace('\\', "/");
        scrubbed_lines.push(joined);
    }
    let combined = scrubbed_lines.join("\n");
    sanitize_safe_multiline_text(&combined, max_chars)
}

pub fn sanitize_event_payload(
    detail: serde_json::Value,
) -> serde_json::Map<String, serde_json::Value> {
    let mut out = serde_json::Map::new();
    let Some(map) = detail.as_object() else {
        return out;
    };
    for (k, v) in map {
        if out.len() >= 12 {
            break;
        }
        if !ALLOWED_EVENT_PAYLOAD_KEYS.contains(&k.as_str()) {
            continue;
        }
        match v {
            serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {
                out.insert(k.clone(), v.clone());
            }
            serde_json::Value::String(s) => {
                if k == "route_id" {
                    if let Some(clean_id) = sanitize_route_id(s) {
                        out.insert(k.clone(), serde_json::Value::String(clean_id));
                    }
                } else if let Some(clean) = sanitize_safe_short_text(s, 128) {
                    out.insert(k.clone(), serde_json::Value::String(clean));
                }
            }
            serde_json::Value::Array(_) | serde_json::Value::Object(_) => {}
        }
    }
    out
}

fn read_local_machine_id() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        unsafe extern "C" {
            fn gethostuuid(id: *mut u8, wait: *const libc::timespec) -> libc::c_int;
        }
        let mut uuid = [0u8; 16];
        let wait = libc::timespec {
            tv_sec: 0,
            tv_nsec: 100_000_000,
        };
        // SAFETY: `uuid` is a 16-byte buffer and `wait` is a valid `timespec`.
        let rc = unsafe { gethostuuid(uuid.as_mut_ptr(), &wait) };
        if rc == 0 && uuid.iter().any(|&b| b != 0) {
            return Some(uuid.iter().map(|b| format!("{b:02x}")).collect());
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Ok(Some(guid)) = crate::win_reg::get_string(
            crate::win_reg::RootKey::HkeyLocalMachine,
            r"SOFTWARE\Microsoft\Cryptography",
            "MachineGuid",
        ) {
            let trimmed = guid.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        for p in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
            if let Ok(raw) = std::fs::read_to_string(p) {
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
    }
    let host = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .filter(|s| !s.trim().is_empty());
    let user = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .ok()
        .filter(|s| !s.trim().is_empty());
    match (host, user) {
        (Some(h), Some(u)) => Some(format!("{h}:{u}")),
        (Some(h), None) => Some(h),
        (None, Some(u)) => Some(u),
        (None, None) => None,
    }
}

/// Computes an anonymous 64-char SHA-256 hex fingerprint from the local machine ID for
/// 3-day trial anti-abuse (`POST /guard/pair`, Zero-LOLBin, Zero-PII).
pub fn compute_device_fingerprint_hash() -> Option<String> {
    let raw = read_local_machine_id()?;
    let d = digest(&SHA256, format!("zastava-guard-fp-v1:{raw}").as_bytes());
    let hex: String = d.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    Some(hex)
}
