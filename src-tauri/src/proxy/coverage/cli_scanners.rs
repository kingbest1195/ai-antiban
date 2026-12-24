use super::ide_scanners::antigravity_kind;
use super::msix::has_msix_package;
use super::types::{Verdict, steps, steps_of};
use super::{CoverageEnv, CoverageStatus, proxy_value_targets_gateway};
use crate::state::CliMode;
use crate::sysproxy::FileCtx;
use crate::sysproxy::fs::Fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

fn non_empty_env_dir(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

pub(super) fn claude_settings_path(ctx: &FileCtx, claude_config_dir: Option<&Path>) -> PathBuf {
    claude_config_dir
        .filter(|p| !p.as_os_str().is_empty())
        .map(|d| d.join("settings.json"))
        .unwrap_or_else(|| ctx.claude_settings())
}

pub(super) fn codex_config_path(ctx: &FileCtx, codex_home: Option<&Path>) -> PathBuf {
    codex_home
        .filter(|p| !p.as_os_str().is_empty())
        .map(|d| d.join("config.toml"))
        .unwrap_or_else(|| ctx.home.join(".codex").join("config.toml"))
}

/// Settings file of the JSON-configured AI command-line clients (`ai_only`).
fn agent_settings_path(
    ctx: &FileCtx,
    id: &str,
    claude_config_dir: Option<&Path>,
) -> Option<PathBuf> {
    match id {
        "claude-code" => Some(claude_settings_path(ctx, claude_config_dir)),
        "gemini-cli" => Some(ctx.gemini_settings()),
        _ => None,
    }
}

fn strip_toml_comments_and_flatten_tables(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut in_comment = false;

    for ch in text.chars() {
        if in_comment {
            if ch == '\n' {
                in_comment = false;
                out.push('\n');
            }
            continue;
        }
        if let Some(q) = quote {
            out.push(ch);
            if q == '"' && !escaped && ch == '\\' {
                escaped = true;
            } else {
                if !escaped && ch == q {
                    quote = None;
                }
                escaped = false;
            }
            continue;
        }
        match ch {
            '#' => in_comment = true,
            '"' | '\'' => {
                quote = Some(ch);
                out.push(ch);
            }
            '{' | '}' | ',' => out.push('\n'),
            _ => out.push(ch),
        }
    }
    out
}

fn unquote_toml_string(raw: &str) -> Option<&str> {
    let s = raw.trim();
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        Some(&s[1..s.len() - 1])
    } else {
        None
    }
}

fn codex_toml_targets_gateway(text: &str, gateway_port: u16) -> bool {
    let cleaned = strip_toml_comments_and_flatten_tables(text.trim_start_matches('\u{feff}'));
    for line in cleaned.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('[') {
            continue;
        }
        let Some((lhs, rhs)) = trimmed.split_once('=') else {
            continue;
        };
        let Some(key) = lhs.split(['.', ' ', '\t']).rfind(|s| !s.is_empty()) else {
            continue;
        };
        if !matches!(
            key.to_ascii_lowercase().as_str(),
            "https_proxy" | "http_proxy" | "all_proxy" | "proxy"
        ) {
            continue;
        }
        if unquote_toml_string(rhs)
            .is_some_and(|val| proxy_value_targets_gateway(val, gateway_port))
        {
            return true;
        }
    }
    false
}

fn codex_verdict(
    ctx: &FileCtx,
    config_path: &Path,
    gateway_port: u16,
    proxy_env: &[String],
) -> Verdict {
    if proxy_env
        .iter()
        .any(|val| proxy_value_targets_gateway(val, gateway_port))
    {
        return Verdict::Configured;
    }
    let text = match ctx.fs.read(config_path) {
        Ok(Some(bytes)) => String::from_utf8_lossy(&bytes).into_owned(),
        Ok(None) => return Verdict::Off,
        Err(_) => return Verdict::Unknown,
    };
    if codex_toml_targets_gateway(&text, gateway_port) {
        Verdict::Configured
    } else {
        Verdict::Off
    }
}

/// `env.HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY` of a Claude Code / Gemini CLI `settings.json`
/// against the gateway port. A missing file is `Off`; an unreadable one is `Unknown`.
fn agent_verdict(ctx: &FileCtx, path: &Path, gateway_port: u16) -> Verdict {
    let text = match ctx.fs.read(path) {
        Ok(Some(bytes)) => String::from_utf8_lossy(&bytes).into_owned(),
        Ok(None) => return Verdict::Off,
        Err(_) => return Verdict::Unknown,
    };
    let text = text.trim_start_matches('\u{feff}');
    if text.trim().is_empty() {
        return Verdict::Off;
    }
    let cleaned = crate::sysproxy::sanitize_jsonc(text);
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&cleaned) else {
        return Verdict::Unknown;
    };
    let env = v.get("env");
    let targets = ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"].iter().any(|k| {
        env.and_then(|e| e.get(*k))
            .and_then(|p| p.as_str())
            .is_some_and(|p| proxy_value_targets_gateway(p, gateway_port))
    });
    if targets {
        Verdict::Configured
    } else {
        Verdict::Off
    }
}

/// Status of a command-line application (`category == "cli"`) in the given CLI mode.
///
/// * `ai_only`: Claude Code and Gemini CLI are `Configured` only when their own `settings.json`
///   carries the Zastava proxy; the general tools (`node`, `python`, `curl`) are not covered at all
///   (`Off`, no "enable protection" step: it would not change anything).
/// * `global_terminal`: the shell profiles carry the proxy, so every CLI follows the protection
///   flag; a terminal opened before needs reopening.
pub(super) fn cli_fact(
    id: &str,
    env: &CoverageEnv<'_>,
    gateway: Option<SocketAddr>,
    mode: CliMode,
) -> (CoverageStatus, Vec<String>, String) {
    let is_real = env.files.is_some_and(|ctx| ctx.is_real_home);
    let claude_cfg = is_real
        .then(|| non_empty_env_dir("CLAUDE_CONFIG_DIR"))
        .flatten();
    let codex_home = is_real.then(|| non_empty_env_dir("CODEX_HOME")).flatten();
    cli_fact_with_env(
        id,
        env,
        gateway,
        mode,
        claude_cfg.as_deref(),
        codex_home.as_deref(),
        &[],
    )
}

pub(super) fn cli_fact_with_env(
    id: &str,
    env: &CoverageEnv<'_>,
    gateway: Option<SocketAddr>,
    mode: CliMode,
    claude_config_dir: Option<&Path>,
    codex_home: Option<&Path>,
    proxy_env: &[String],
) -> (CoverageStatus, Vec<String>, String) {
    if mode == CliMode::GlobalTerminal {
        return if env.cli_protection_enabled {
            (
                CoverageStatus::Configured,
                steps_of(&[steps::REOPEN_TERMINAL]),
                "Защита терминала включена (действует в новых терминалах)".to_string(),
            )
        } else {
            (
                CoverageStatus::Off,
                steps_of(&[steps::ENABLE_PROTECTION, steps::SET_ENV_PROXY]),
                "Защита терминала не включена".to_string(),
            )
        };
    }
    let verdict = match (env.files, gateway) {
        (Some(ctx), Some(g)) if id == "codex-cli" => {
            let cfg = codex_config_path(ctx, codex_home);
            Some(codex_verdict(ctx, &cfg, g.port(), proxy_env))
        }
        (Some(ctx), Some(g)) => agent_settings_path(ctx, id, claude_config_dir)
            .map(|p| agent_verdict(ctx, &p, g.port())),
        _ if agent_settings_path_known(id) => Some(Verdict::Unknown),
        _ => None,
    };
    let is_codex = id == "codex-cli";
    match verdict {
        Some(Verdict::Configured) => (
            CoverageStatus::Configured,
            Vec::new(),
            if is_codex {
                "В config.toml или переменных окружения прописан прокси Заставы (действует для новых сессий)".to_string()
            } else {
                "В settings.json прописан прокси Заставы (действует для новых сессий)".to_string()
            },
        ),
        Some(Verdict::Off) => (
            CoverageStatus::Off,
            steps_of(&[steps::ENABLE_PROTECTION, steps::SET_ENV_PROXY]),
            if is_codex {
                "В config.toml и окружении нет прокси Заставы".to_string()
            } else {
                "В settings.json нет прокси Заставы".to_string()
            },
        ),
        Some(Verdict::Unknown) => (
            CoverageStatus::Unknown,
            steps_of(&[steps::SET_ENV_PROXY]),
            if is_codex {
                "Не удалось прочитать config.toml".to_string()
            } else {
                "Не удалось прочитать settings.json".to_string()
            },
        ),
        None if id == "opencode" => (
            CoverageStatus::Off,
            steps_of(&[steps::SET_ENV_PROXY]),
            "Терминальная утилита без глобального прокси: включите «Весь терминал» в Настройках или запустите с переменными прокси".to_string(),
        ),
        None => (
            CoverageStatus::Off,
            steps_of(&[steps::SET_ENV_PROXY]),
            "Не покрывается в режиме «Только ИИ-клиенты и IDE»".to_string(),
        ),
    }
}

fn agent_settings_path_known(id: &str) -> bool {
    matches!(id, "claude-code" | "gemini-cli" | "codex-cli")
}

/// Checks whether an application is installed on this machine (real home).
pub fn check_app_installed(id: &str) -> bool {
    FileCtx::real()
        .map(|ctx| check_app_installed_in(id, &ctx))
        .unwrap_or(matches!(id, "browsers" | "curl"))
}

fn env_dir(name: &str) -> Option<PathBuf> {
    std::env::var_os(name).map(PathBuf::from)
}

/// Whether the application is installed or its config / settings directory exists, looking
/// only through `ctx` (its file system, home and editor roots).
pub(crate) fn check_app_installed_in(id: &str, ctx: &FileCtx) -> bool {
    let fs: &dyn Fs = &*ctx.fs;
    let ex = |p: &Path| fs.exists(p);
    let in_roots = |folder: &str| ctx.ide_roots.iter().any(|r| ex(&r.join(folder)));
    let windows_local = |sub: &[&str]| {
        cfg!(target_os = "windows")
            && env_dir("LOCALAPPDATA").is_some_and(|l| {
                let mut p = l;
                for s in sub {
                    p = p.join(s);
                }
                ex(&p)
            })
    };
    let has_ide_folder = |folder: &str| {
        ctx.ide_roots
            .iter()
            .any(|r| ex(&r.join(folder).join("User")))
    };
    let program_files = |sub: &[&str]| {
        cfg!(target_os = "windows")
            && ["ProgramFiles", "ProgramW6432"]
                .iter()
                .filter_map(|v| env_dir(v))
                .any(|base| {
                    let mut p = base;
                    for s in sub {
                        p = p.join(s);
                    }
                    ex(&p)
                })
    };
    let has_mac_app = |bundle: &str| {
        ex(&Path::new("/Applications").join(bundle))
            || ex(&ctx.home.join("Applications").join(bundle))
    };

    match id {
        "browsers" | "curl" => true,
        "claude-desktop" => {
            ex(Path::new("/Applications/Claude.app"))
                || ex(&ctx.home.join("Applications").join("Claude.app"))
                || in_roots("Claude")
                || windows_local(&["Programs", "Claude"])
                || has_msix_package(ctx, "Claude_")
        }
        "chatgpt-desktop" => {
            ex(Path::new("/Applications/ChatGPT.app"))
                || ex(&ctx.home.join("Applications").join("ChatGPT.app"))
                || in_roots("ChatGPT")
                || windows_local(&["Programs", "ChatGPT"])
                || has_msix_package(ctx, "OpenAI.ChatGPT-Desktop_")
        }
        "codex-desktop" => {
            ex(Path::new("/Applications/Codex.app"))
                || ex(&ctx.home.join("Applications").join("Codex.app"))
                || has_msix_package(ctx, "OpenAI.Codex_")
        }
        "antigravity" => antigravity_kind(ctx).is_some(),
        "cursor" => has_ide_folder("Cursor") || ex(Path::new("/Applications/Cursor.app")),
        "vscode" => {
            has_ide_folder("Code")
                || has_ide_folder("VSCodium")
                || ex(Path::new("/Applications/Visual Studio Code.app"))
        }
        "windsurf" => has_ide_folder("Windsurf") || ex(Path::new("/Applications/Windsurf.app")),
        "jetbrains" => {
            in_roots("JetBrains")
                || windows_local(&["JetBrains"])
                || ex(Path::new("/Applications/IntelliJ IDEA.app"))
                || ex(Path::new("/Applications/PyCharm.app"))
                || ex(Path::new("/Applications/WebStorm.app"))
        }
        "claude-code" => {
            ex(&ctx.home.join(".claude"))
                || (ctx.is_real_home
                    && non_empty_env_dir("CLAUDE_CONFIG_DIR").is_some_and(|d| ex(&d)))
        }
        "gemini-cli" => ex(&ctx.home.join(".gemini")),
        "codex-cli" => {
            ex(&ctx.home.join(".codex"))
                || (ctx.is_real_home && non_empty_env_dir("CODEX_HOME").is_some_and(|d| ex(&d)))
        }
        "opencode" => {
            ex(&ctx.home.join(".config").join("opencode"))
                || ex(&ctx.home.join(".opencode").join("bin").join("opencode"))
                || ex(Path::new("/opt/homebrew/bin/opencode"))
                || ex(Path::new("/usr/local/bin/opencode"))
        }
        "node-cli" => {
            ex(&ctx.home.join(".nvm"))
                || ex(&ctx.home.join(".fnm"))
                || ex(Path::new("/usr/local/bin/node"))
                || ex(Path::new("/opt/homebrew/bin/node"))
                || env_dir("ProgramFiles").is_some_and(|p| ex(&p.join("nodejs")))
        }
        "python-cli" => {
            ex(Path::new("/usr/bin/python3"))
                || ex(Path::new("/usr/local/bin/python3"))
                || ex(Path::new("/opt/homebrew/bin/python3"))
                || windows_local(&["Programs", "Python"])
        }
        "terminal" => {
            ex(Path::new("/System/Applications/Utilities/Terminal.app"))
                || ex(Path::new("/Applications/Utilities/Terminal.app"))
                || has_mac_app("Terminal.app")
        }
        "iterm2" => has_mac_app("iTerm.app") || has_mac_app("iTerm2.app"),
        "warp" => has_mac_app("Warp.app"),
        "ghostty" => has_mac_app("Ghostty.app") || ex(Path::new("/opt/homebrew/bin/ghostty")),
        "alacritty" => {
            has_mac_app("Alacritty.app")
                || windows_local(&["Programs", "Alacritty"])
                || program_files(&["Alacritty"])
                || ex(&ctx.home.join("scoop").join("apps").join("alacritty"))
        }
        "kitty" => {
            has_mac_app("kitty.app")
                || ex(Path::new("/opt/homebrew/bin/kitty"))
                || ex(Path::new("/usr/local/bin/kitty"))
        }
        "wezterm" => {
            has_mac_app("WezTerm.app")
                || windows_local(&["Programs", "WezTerm"])
                || program_files(&["WezTerm"])
                || ex(&ctx.home.join("scoop").join("apps").join("wezterm"))
        }
        "windows-terminal" => {
            has_msix_package(ctx, "Microsoft.WindowsTerminal_")
                || windows_local(&["Microsoft", "WindowsApps", "wt.exe"])
        }
        _ => false,
    }
}
