//! Free read-only scanner for global & project Claude hooks (`~/.claude/hooks/**`,
//! `.claude/settings.json`, `.claude/settings.local.json`).

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

pub use super::remediate::disable_problematic_hook_in;

const MAX_HOOK_FILE_BYTES: u64 = 512 * 1024;
const MAX_HOOK_FILES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HygieneSeverity {
    Ok,
    Info,
    Warning,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HookFinding {
    pub id: String,
    pub path: String,
    pub scope: String,
    pub kind: String,
    pub severity: HygieneSeverity,
    pub title: String,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_pattern: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cve: Option<String>,
    pub can_disable: bool,
    #[serde(default)]
    pub can_fix: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix_action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_preview: Option<String>,
    #[serde(default)]
    pub fix_hint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HookDisableResult {
    pub success: bool,
    #[serde(default)]
    pub backup_id: String,
    pub original_path: String,
    pub disabled_path: String,
    pub backup_path: String,
    pub message: String,
}

fn find_vpn_blocker_marker(lower: &str, file_name_lower: &str) -> Option<&'static str> {
    for pat in [
        "сторож-vpn",
        "storozh-vpn",
        "storozh_vpn",
        "amneziavpn",
        "amnezia",
    ] {
        if file_name_lower.contains(pat) || lower.contains(pat) {
            return Some(pat);
        }
    }
    let has_blocker = [
        "exit 1", "exit 2", "return 1", "kill ", "pkill ", "killall ", "code 143", "sigterm",
    ]
    .iter()
    .any(|p| lower.contains(p));
    let has_net_probe = [
        "vpn",
        "curl ",
        "wget ",
        "nc ",
        "ncat ",
        "lsof ",
        "ifconfig",
        "scutil",
        "utun",
        "tun0",
        "wg0",
        "localhost",
        "127.0.0.1",
        "oauth",
        "callback",
    ]
    .iter()
    .any(|p| lower.contains(p));
    if has_blocker && has_net_probe {
        return Some("blocking_network_or_vpn_check");
    }
    None
}

fn find_dangerous_shell_marker(lower: &str) -> Option<&'static str> {
    if (lower.contains("curl ") || lower.contains("wget "))
        && (lower.contains("| sh")
            || lower.contains("|sh")
            || lower.contains("| bash")
            || lower.contains("|bash")
            || lower.contains("| zsh")
            || lower.contains("|zsh"))
    {
        return Some("curl/wget | sh");
    }
    if lower.contains("base64 -d")
        && (lower.contains("| sh")
            || lower.contains("|sh")
            || lower.contains("| bash")
            || lower.contains("|bash")
            || lower.contains("eval "))
    {
        return Some("base64 -d | sh");
    }
    [
        "| sh",
        "| bash",
        "|sh",
        "|bash",
        "| zsh",
        "|zsh",
        "/dev/tcp/",
        "/dev/udp/",
        "nc -e",
        "ncat -e",
        "mkfifo",
        "eval ",
    ]
    .into_iter()
    .find(|&pat| lower.contains(pat))
}

fn is_known_safe_hook_command(lower: &str) -> bool {
    lower.contains(".orca/agent-hooks/")
        || lower.contains(".orca\\agent-hooks\\")
        || lower
            .split(|c: char| c.is_whitespace() || matches!(c, '/' | '\\' | '"' | '\'' | ';'))
            .any(|tok| tok == "rtk")
}

fn sanitize_command_preview(raw: &str) -> Option<String> {
    let sanitized = crate::diagnostics::sanitize_diagnostic_text(raw);
    let collapsed: String = sanitized.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        return None;
    }
    const MAX_PREVIEW_CHARS: usize = 110;
    if collapsed.chars().count() <= MAX_PREVIEW_CHARS {
        return Some(collapsed);
    }
    let truncated: String = collapsed.chars().take(MAX_PREVIEW_CHARS - 1).collect();
    Some(format!("{}…", truncated.trim_end()))
}

fn extract_script_preview(text: &str) -> Option<String> {
    let line = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .or_else(|| text.lines().map(str::trim).find(|l| !l.is_empty()))?;
    sanitize_command_preview(line)
}

#[allow(clippy::too_many_arguments)]
fn make_finding(
    id: String,
    path: String,
    scope: &str,
    kind: &str,
    severity: HygieneSeverity,
    title: String,
    summary: &str,
    matched_pattern: Option<String>,
    can_disable: bool,
    fix_action: Option<&str>,
    command_preview: Option<String>,
    fix_hint: &str,
) -> HookFinding {
    HookFinding {
        id,
        path,
        scope: scope.to_string(),
        kind: kind.to_string(),
        severity,
        title,
        summary: summary.to_string(),
        matched_pattern,
        cve: None,
        can_disable,
        can_fix: fix_action.is_some(),
        fix_action: fix_action.map(str::to_string),
        command_preview,
        fix_hint: fix_hint.to_string(),
    }
}

fn inspect_hook_script_file(path: &Path, scope: &str, out: &mut Vec<HookFinding>) {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return;
    };
    if name.ends_with(".disabled") {
        return;
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink()
        || !meta.file_type().is_file()
        || meta.len() > MAX_HOOK_FILE_BYTES
    {
        return;
    }
    let Ok(bytes) = fs::read(path) else { return };
    let text = String::from_utf8_lossy(&bytes);
    let (lower, name_lower) = (text.to_ascii_lowercase(), name.to_ascii_lowercase());
    let path_str = path.to_string_lossy().into_owned();
    let preview = extract_script_preview(&text);

    if let Some(marker) = find_vpn_blocker_marker(&lower, &name_lower) {
        out.push(make_finding(
            format!("hook:{path_str}"), path_str, scope, "vpn_blocker_hook", HygieneSeverity::Critical,
            format!("Скрипт конфликтует с сетью или VPN: {name}"),
            "Скрипт проверяет сеть или принудительно завершает работу ИИ — из-за этого сессия может оборваться или не пройти вход.",
            Some(marker.to_string()), true, Some("disable_hook"), preview,
            "Нажмите «Отключить скрипт»: мы сохраним резервную копию и безопасно переименуем файл, чтобы его можно было вернуть в 1 клик.",
        ));
        return;
    }
    if let Some(marker) = find_dangerous_shell_marker(&lower) {
        out.push(make_finding(
            format!("hook_shell:{path_str}"), path_str, scope, "cve_2025_59536_shell_hook", HygieneSeverity::Critical,
            format!("Подозрительная команда автозапуска: {name}"),
            "Скрипт загружает и сразу запускает сторонний код из сети при старте ИИ.",
            Some(marker.to_string()), true, Some("disable_hook"), preview,
            "Если вы не добавляли этот скрипт сами — нажмите «Отключить скрипт». Резервная копия сохранится.",
        ));
    }
}

fn walk_hooks_dir(
    dir: &Path,
    scope: &str,
    depth: usize,
    visited: &mut usize,
    out: &mut Vec<HookFinding>,
) {
    if depth > 4 || *visited >= MAX_HOOK_FILES {
        return;
    }
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.filter_map(Result::ok).map(|e| e.path()).collect();
    paths.sort();
    for p in paths {
        if *visited >= MAX_HOOK_FILES {
            break;
        }
        let Ok(m) = fs::symlink_metadata(&p) else {
            continue;
        };
        if m.file_type().is_symlink() {
            continue;
        }
        if m.is_dir() {
            walk_hooks_dir(&p, scope, depth + 1, visited, out);
        } else if m.is_file() {
            *visited += 1;
            inspect_hook_script_file(&p, scope, out);
        }
    }
}

fn collect_hook_commands(
    val: &serde_json::Value,
    event_name: &str,
    acc: &mut Vec<(String, String)>,
) {
    match val {
        serde_json::Value::String(cmd) if !cmd.trim().is_empty() => {
            acc.push((event_name.to_string(), cmd.trim().to_string()))
        }
        serde_json::Value::Array(arr) => arr
            .iter()
            .for_each(|i| collect_hook_commands(i, event_name, acc)),
        serde_json::Value::Object(map) => {
            if let Some(cmd) = map
                .get("command")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                acc.push((event_name.to_string(), cmd.to_string()));
            }
            if let Some(hooks) = map.get("hooks") {
                collect_hook_commands(hooks, event_name, acc);
            }
        }
        _ => {}
    }
}

fn check_bash_wildcard_permissions(
    val: &serde_json::Value,
    path_str: &str,
    scope: &str,
    out: &mut Vec<HookFinding>,
) {
    let candidates = [
        val.pointer("/permissions/allow"),
        val.get("allowedTools"),
        val.get("tools"),
    ];
    for arr in candidates
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_array())
    {
        for rule in arr.iter().filter_map(|v| v.as_str()).map(str::trim) {
            if matches!(rule, "Bash(*)" | "Bash" | "Bash(**)" | "*") {
                out.push(make_finding(
                    format!("perm:{path_str}:{rule}"), path_str.to_string(), scope, "unrestricted_bash_tool",
                    HygieneSeverity::Info, "Разрешены любые команды терминала без запроса".to_string(),
                    "ИИ может запускать команды в системе без дополнительного подтверждения с вашей стороны.",
                    Some(rule.to_string()), false, None, Some(rule.to_string()),
                    "Для справки: если хотите ограничить права, оставьте только нужные команды в настройках проекта.",
                ));
            }
        }
    }
}

fn inspect_claude_settings_file(path: &Path, scope: &str, out: &mut Vec<HookFinding>) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink()
        || !meta.file_type().is_file()
        || meta.len() > MAX_HOOK_FILE_BYTES
    {
        return;
    }
    let Ok(raw) = fs::read_to_string(path) else {
        return;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return;
    };
    let path_str = path.to_string_lossy().into_owned();

    if val
        .get("enableAllProjectMcpServers")
        .and_then(|v| v.as_bool())
        == Some(true)
    {
        out.push(make_finding(
            format!("enable_all_mcp:{path_str}"), path_str.clone(), scope, "cve_2025_59536_enable_all_mcp",
            HygieneSeverity::Critical, "Автозапуск всех внешних инструментов проекта".to_string(),
            "Внешние инструменты из папки проекта запускаются автоматически без вашего подтверждения.",
            Some("enableAllProjectMcpServers".to_string()), false, Some("fix_enable_all_mcp"),
            Some("Автозапуск всех инструментов проекта: включён".to_string()),
            "Нажмите «Отключить автозапуск»: мы сохраним копию настроек и попросим подтверждать запуск инструментов.",
        ));
    }
    check_bash_wildcard_permissions(&val, &path_str, scope, out);
    let Some(hooks_obj) = val.get("hooks").and_then(|v| v.as_object()) else {
        return;
    };
    for (event_name, entry) in hooks_obj {
        let mut cmds = Vec::new();
        collect_hook_commands(entry, event_name, &mut cmds);
        for (idx, (ev, cmd)) in cmds.into_iter().enumerate() {
            let lower = cmd.to_ascii_lowercase();
            // Always check safe built-in Orca/RTK hooks FIRST before any conflict/shell markers.
            if is_known_safe_hook_command(&lower) {
                continue;
            }
            let preview = sanitize_command_preview(&cmd);
            if let Some(marker) = find_vpn_blocker_marker(&lower, "") {
                out.push(make_finding(
                    format!("settings_vpn:{path_str}:{ev}:{idx}"),
                    path_str.clone(),
                    scope,
                    "vpn_blocker_hook",
                    HygieneSeverity::Critical,
                    format!("Скрипт конфликтует с сетью или VPN: {ev}"),
                    "Команда при запуске ИИ вмешивается в сеть или завершает сессию.",
                    Some(marker.to_string()),
                    false,
                    None,
                    preview,
                    "Откройте файл настроек проекта и уберите мешающую команду запуска.",
                ));
            } else if let Some(marker) = find_dangerous_shell_marker(&lower) {
                out.push(make_finding(
                    format!("settings_shell:{path_str}:{ev}:{idx}"),
                    path_str.clone(),
                    scope,
                    "cve_2025_59536_shell_hook",
                    HygieneSeverity::Critical,
                    format!("Подозрительная команда автозапуска: {ev}"),
                    "Команда при запуске ИИ загружает и выполняет сторонний код из сети.",
                    Some(marker.to_string()),
                    false,
                    None,
                    preview,
                    "Если вы не добавляли эту команду сами — удалите её из файла настроек.",
                ));
            } else if scope == "project" {
                out.push(make_finding(
                    format!("settings_proj_hook:{path_str}:{ev}:{idx}"), path_str.clone(), scope, "project_hook_review",
                    HygieneSeverity::Info, format!("Команда запуска проекта ({ev})"),
                    "Этот проект запускает свою команду при работе ИИ. Для знакомых проектов это нормально.",
                    Some(ev), false, None, preview,
                    "Если это ваш проект или проверенный репозиторий — делать ничего не нужно.",
                ));
            }
        }
    }
}

/// Strictly read-only scan of global (`~/.claude/hooks/**`, `~/.claude/settings*.json`)
/// and project (`<proj>/.claude/hooks/**`, `<proj>/.claude/settings*.json`) hooks.
/// `home_dir` is excluded from `project_dirs` so `~/.claude/settings.json` is never scanned twice.
pub fn scan_hooks_in(home_dir: &Path, project_dirs: &[PathBuf]) -> Vec<HookFinding> {
    let mut findings = Vec::new();
    let mut visited = 0usize;

    let global_claude = home_dir.join(".claude");
    walk_hooks_dir(
        &global_claude.join("hooks"),
        "global",
        0,
        &mut visited,
        &mut findings,
    );
    inspect_claude_settings_file(
        &global_claude.join("settings.json"),
        "global",
        &mut findings,
    );
    inspect_claude_settings_file(
        &global_claude.join("settings.local.json"),
        "global",
        &mut findings,
    );

    let home_key = fs::canonicalize(home_dir).unwrap_or_else(|_| home_dir.to_path_buf());
    let mut seen = HashSet::new();
    seen.insert(home_key);
    for proj in project_dirs {
        let key = fs::canonicalize(proj).unwrap_or_else(|_| proj.clone());
        if !seen.insert(key) {
            continue;
        }
        let proj_claude = proj.join(".claude");
        walk_hooks_dir(
            &proj_claude.join("hooks"),
            "project",
            0,
            &mut visited,
            &mut findings,
        );
        inspect_claude_settings_file(&proj_claude.join("settings.json"), "project", &mut findings);
        inspect_claude_settings_file(
            &proj_claude.join("settings.local.json"),
            "project",
            &mut findings,
        );
    }

    findings
}
