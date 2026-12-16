//! Pure and local-OS helpers for 4-vector Antigravity Reanimator diagnostics (F3).

use crate::auditor::history::IMPOSSIBLE_TRAVEL_WINDOW_SECS;
use crate::auditor::seams::HttpProbeOutcome;
use crate::state::AppStateData;

pub(crate) fn is_failed_precondition(out: &HttpProbeOutcome) -> bool {
    let HttpProbeOutcome::Response { status, body } = out else {
        return false;
    };
    let low = body.to_ascii_lowercase();
    *status == 400
        || low.contains("failed_precondition")
        || low.contains("user location is not supported")
}

pub(crate) fn is_route_refused_or_geo_403(out: &HttpProbeOutcome) -> bool {
    match out {
        HttpProbeOutcome::ConnectFailed | HttpProbeOutcome::Timeout => true,
        HttpProbeOutcome::Response { status, body } if *status == 403 => {
            let l = body.to_ascii_lowercase();
            l.contains("location")
                || l.contains("region")
                || l.contains("country")
                || l.contains("unsupported")
        }
        _ => false,
    }
}

pub(crate) fn detect_country_jump_in_room_and_history(
    data: &AppStateData,
    exit_cc: &str,
    now: u64,
) -> (bool, bool, Option<String>) {
    let cur = exit_cc.trim().to_ascii_uppercase();
    let mut room_jump = false;
    let mut detail = None;
    for p in &data.clean_room.profiles {
        let relevant = data.clean_room.active_profile_id.as_deref() == Some(p.id.as_str())
            || matches!(p.provider.as_str(), "antigravity" | "gemini");
        if relevant
            && !cur.is_empty()
            && let Some(prev) = p
                .last_exit_country
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            && !prev.eq_ignore_ascii_case(&cur)
        {
            room_jump = true;
            detail = Some(format!(
                "В Чистой комнате «{}» сменилась страна выхода ({} → {cur}).",
                p.label,
                prev.to_ascii_uppercase()
            ));
            break;
        }
        if let Some(q) = &p.post_payment_quarantine
            && q.overridden_at.is_none()
            && now < q.expires_at
            && !cur.is_empty()
            && let Some(pin_cc) = q
                .pinned_country
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            && !pin_cc.eq_ignore_ascii_case(&cur)
        {
            room_jump = true;
            detail = Some(format!(
                "Карантинная комната «{}» закреплена за {}, а выход сейчас из {cur}.",
                p.label,
                pin_cc.to_ascii_uppercase()
            ));
            break;
        }
    }
    let mut hist_jump = false;
    for key in ["antigravity", "gemini"] {
        if let Some(entries) = data.ip_history.get(key) {
            hist_jump |= entries.windows(2).any(|w| {
                w[1].timestamp.saturating_sub(w[0].timestamp) < IMPOSSIBLE_TRAVEL_WINDOW_SECS
                    && !w[0].country_code.eq_ignore_ascii_case(&w[1].country_code)
            });
            if !cur.is_empty()
                && let Some(last) = entries.last()
                && now.saturating_sub(last.timestamp) < IMPOSSIBLE_TRAVEL_WINDOW_SECS
                && !last.country_code.eq_ignore_ascii_case(&cur)
            {
                hist_jump = true;
                detail.get_or_insert_with(|| {
                    format!(
                        "Резкая смена страны выхода ({} → {cur}) менее чем за 4 часа.",
                        last.country_code.to_ascii_uppercase()
                    )
                });
            }
        }
    }
    (room_jump, hist_jump, detail)
}

const CONFLICTING_OAUTH_TOOLS: &[(&str, &str)] = &[
    ("cliproxyapi", "CLIProxyAPI"),
    ("cli-proxy-api", "CLIProxyAPI"),
    ("cliproxy", "CLIProxyAPI"),
    ("antigravity-proxy", "antigravity-proxy"),
    ("ag-proxy", "ag-proxy"),
    ("gemini-proxy", "gemini-proxy"),
    ("code-assist-proxy", "code-assist-proxy"),
    ("mitmproxy", "mitmproxy"),
    ("mitmdump", "mitmproxy"),
    ("mitmweb", "mitmproxy"),
    ("charles", "Charles Proxy"),
    ("proxyman", "Proxyman"),
    ("fiddler", "Fiddler"),
    ("whistle", "Whistle"),
];

/// Pure classifier of conflicting OAuth/MITM tools from process names and proxy env values (no secrets read).
pub fn classify_conflicting_oauth_tools(
    process_names: &[&str],
    proxy_env_values: &[&str],
) -> Vec<String> {
    let mut found = Vec::new();
    let mut push = |lbl: &str| {
        if !found.iter().any(|x| x == lbl) {
            found.push(lbl.to_string());
        }
    };
    for raw in process_names {
        let base = raw
            .trim()
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        let stem = base.strip_suffix(".exe").unwrap_or(&base);
        for &(needle, label) in CONFLICTING_OAUTH_TOOLS {
            if stem == needle || stem.starts_with(&format!("{needle}-")) || stem.contains(needle) {
                push(label);
            }
        }
    }
    for raw in proxy_env_values {
        let l = raw.trim().to_ascii_lowercase();
        if l.is_empty() || l.contains(":8899") || l.contains(":8900") {
            continue;
        }
        if l.contains(":8317") || l.contains("cliproxy") {
            push("CLIProxyAPI (localhost:8317)");
        } else if l.contains(":8888") {
            push("Локальный прокси-перехватчик (:8888)");
        } else if l.contains(":8080") && l.contains("mitm") {
            push("mitmproxy (:8080)");
        }
    }
    found
}

pub(crate) fn detect_running_conflicting_oauth_tools(proxy_env_values: &[&str]) -> Vec<String> {
    if !crate::sysproxy::os_effects_enabled() {
        return classify_conflicting_oauth_tools(&[], proxy_env_values);
    }
    let mut names = Vec::new();
    #[cfg(target_os = "windows")]
    if let Ok(entries) = crate::win_native::process::list_processes() {
        names = entries.into_iter().map(|p| p.exe_name).collect();
    }
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    if let Ok(out) = crate::sysproxy::silent_command("ps")
        .args(["-axo", "comm="])
        .output()
        && out.status.success()
    {
        names = String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect();
    }
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    classify_conflicting_oauth_tools(&refs, proxy_env_values)
}
