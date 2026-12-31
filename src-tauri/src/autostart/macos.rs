//! macOS autostart: `SMAppService.mainApp` (macOS 13+) with hardened `LaunchAgent` fallback.

use std::path::{Path, PathBuf};

use super::MINIMIZED_ARG;
use super::macos_sm::{
    SmAppServiceStatus, current_bundle_path, current_uid, enclosing_app_bundle_from_exe,
    open_system_settings_login_items, run_launchctl, sm_register, sm_status, sm_unregister,
};

pub const LAUNCH_AGENT_LABEL: &str = "io.zastava.desktop";
pub const LAUNCH_AGENT_PLIST_NAME: &str = "io.zastava.desktop.plist";
pub const APPLICATIONS_APP_EXE: &str = "/Applications/Zastava.app/Contents/MacOS/zastava";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacOsMechanism {
    SmAppService,
    LaunchAgent,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacOsAutostartProbe {
    pub active_in_os: bool,
    pub requires_approval: bool,
    pub mechanism: MacOsMechanism,
    pub target: Option<String>,
    pub detail: String,
    pub technical_detail: String,
}

fn xml_escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn xml_unescape(raw: &str) -> String {
    raw.replace("&apos;", "'")
        .replace("&quot;", "\"")
        .replace("&gt;", ">")
        .replace("&lt;", "<")
        .replace("&amp;", "&")
}

/// Returns `true` if `path` resides on a mounted DMG (`/Volumes/...`) or App Translocation.
pub fn is_dmg_path(path: &Path) -> bool {
    let s = path.to_string_lossy();
    s.starts_with("/Volumes/") || s.contains("/.vol/")
}

pub fn is_app_translocation_path(path: &Path) -> bool {
    path.to_string_lossy().contains("/AppTranslocation/")
}

pub fn is_dmg_or_translocated_path(path: &Path) -> bool {
    is_dmg_path(path) || is_app_translocation_path(path)
}

/// Validates that the running binary/bundle is in a persistent location (not DMG / AppTranslocation).
pub fn validate_install_location(
    exe_path: &Path,
    bundle_path: Option<&Path>,
    applications_copy_exists: bool,
) -> Result<(), String> {
    let dmg = is_dmg_path(exe_path) || bundle_path.is_some_and(is_dmg_path);
    let translocated =
        is_app_translocation_path(exe_path) || bundle_path.is_some_and(is_app_translocation_path);
    if !dmg && !translocated {
        return Ok(());
    }
    let msg = if applications_copy_exists {
        "Застава запущена из образа диска или временной папки (DMG / App Translocation). Закройте её и откройте установленную копию из «Программы» (/Applications/Zastava.app), чтобы включить автозапуск."
    } else if translocated {
        "macOS запустила Заставу в режиме изоляции (App Translocation). Переместите Zastava.app в папку «Программы» (/Applications) и откройте оттуда, иначе macOS заблокирует автозапуск."
    } else {
        "Приложение запущено из образа диска (DMG /Volumes). Переместите Zastava.app в папку «Программы» (/Applications), иначе macOS заблокирует автозапуск."
    };
    Err(msg.to_string())
}

pub fn macos_autostart_log_path_in(home_dir: &Path) -> PathBuf {
    home_dir
        .join("Library")
        .join("Logs")
        .join("Zastava")
        .join("autostart.log")
}

/// Builds the hardened macOS LaunchAgent `.plist` XML launching `exe_path` with `--minimized`.
pub fn build_launch_agent_plist_in(home_dir: Option<&Path>, exe_path: &Path) -> String {
    let exe_escaped = xml_escape(&exe_path.to_string_lossy());
    let log_path = home_dir
        .map(macos_autostart_log_path_in)
        .unwrap_or_else(|| PathBuf::from("/tmp/zastava-autostart.log"));
    let log_escaped = xml_escape(&log_path.to_string_lossy());
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LAUNCH_AGENT_LABEL}</string>
    <key>LimitLoadToSessionType</key>
    <string>Aqua</string>
    <key>AssociatedBundleIdentifiers</key>
    <array>
        <string>{LAUNCH_AGENT_LABEL}</string>
    </array>
    <key>ProgramArguments</key>
    <array>
        <string>{exe_escaped}</string>
        <string>{MINIMIZED_ARG}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <false/>
    <key>ProcessType</key>
    <string>Interactive</string>
    <key>StandardOutPath</key>
    <string>{log_escaped}</string>
    <key>StandardErrorPath</key>
    <string>{log_escaped}</string>
</dict>
</plist>
"#
    )
}

pub fn build_launch_agent_plist(exe_path: &Path) -> String {
    build_launch_agent_plist_in(None, exe_path)
}

pub fn launch_agent_plist_path_in(home_dir: &Path) -> PathBuf {
    home_dir
        .join("Library")
        .join("LaunchAgents")
        .join(LAUNCH_AGENT_PLIST_NAME)
}

pub fn is_launch_agent_installed_in(home_dir: &Path) -> bool {
    launch_agent_plist_path_in(home_dir).is_file()
}

/// Extracts `ProgramArguments[0]` from a LaunchAgent plist XML.
pub fn extract_plist_program_arg(plist: &str) -> Option<String> {
    let after_key = plist.split("<key>ProgramArguments</key>").nth(1)?;
    let array_start = after_key.find("<array>")?;
    let rest = &after_key[array_start + "<array>".len()..];
    let array_end = rest.find("</array>")?;
    let inside = &rest[..array_end];
    let str_start = inside.find("<string>")? + "<string>".len();
    let tail = &inside[str_start..];
    let str_end = tail.find("</string>")?;
    let val = xml_unescape(tail[..str_end].trim());
    (!val.is_empty()).then_some(val)
}

/// Parses `launchctl print-disabled gui/<uid>` output to detect if `label` is disabled.
pub fn is_launchd_service_disabled_in_output(output: &str, label: &str) -> bool {
    let quoted = format!("\"{label}\"");
    output.lines().any(|line| {
        let trimmed = line.trim();
        let Some((lhs, rhs)) = trimmed.split_once("=>") else {
            return false;
        };
        let lhs = lhs.trim();
        let rhs = rhs.trim().trim_end_matches(';').trim();
        (lhs == quoted || lhs == label) && (rhs == "disabled" || rhs == "true")
    })
}

pub fn is_valid_program_path_with(path: &Path, exists: impl Fn(&Path) -> bool) -> bool {
    !path.as_os_str().is_empty() && !is_dmg_or_translocated_path(path) && exists(path)
}

pub fn set_launch_agent_in(
    home_dir: &Path,
    exe_path: &Path,
    enabled: bool,
) -> Result<bool, String> {
    let plist_path = launch_agent_plist_path_in(home_dir);
    if enabled {
        let Some(parent) = plist_path.parent() else {
            return Err("Не удалось определить папку LaunchAgents".to_string());
        };
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Не удалось создать папку LaunchAgents: {e}"))?;
        let log_dir = macos_autostart_log_path_in(home_dir);
        if let Some(ld) = log_dir.parent() {
            let _ = std::fs::create_dir_all(ld);
        }
        let content = build_launch_agent_plist_in(Some(home_dir), exe_path);
        std::fs::write(&plist_path, content)
            .map_err(|e| format!("Не удалось записать LaunchAgent {plist_path:?}: {e}"))?;
        Ok(true)
    } else {
        if plist_path.exists() {
            std::fs::remove_file(&plist_path)
                .map_err(|e| format!("Не удалось удалить LaunchAgent {plist_path:?}: {e}"))?;
        }
        Ok(false)
    }
}

pub(super) fn launchctl_bootout_and_remove_plist(home_dir: &Path) -> Result<(), String> {
    let svc_target = format!("gui/{}/{}", current_uid(), LAUNCH_AGENT_LABEL);
    let _ = run_launchctl(&["bootout", &svc_target]);
    let plist_path = launch_agent_plist_path_in(home_dir);
    if plist_path.exists() {
        std::fs::remove_file(&plist_path)
            .map_err(|e| format!("Не удалось удалить LaunchAgent {plist_path:?}: {e}"))?;
    }
    Ok(())
}

fn launchctl_bootstrap_agent(plist_path: &Path) {
    let uid = current_uid();
    let domain = format!("gui/{uid}");
    let svc_target = format!("{domain}/{LAUNCH_AGENT_LABEL}");
    let plist_str = plist_path.to_string_lossy();
    let _ = run_launchctl(&["bootout", &svc_target]);
    let _ = run_launchctl(&["enable", &svc_target]);
    if let Some((ok, _)) = run_launchctl(&["bootstrap", &domain, &plist_str])
        && !ok
    {
        crate::diagnostics::record(
            "autostart:launchctl",
            "launchctl bootstrap returned non-zero status (plist saved on disk)",
        );
    }
}

fn launchctl_is_disabled() -> bool {
    let domain = format!("gui/{}", current_uid());
    run_launchctl(&["print-disabled", &domain]).is_some_and(|(ok, out)| {
        ok && is_launchd_service_disabled_in_output(&out, LAUNCH_AGENT_LABEL)
    })
}

fn make_probe(
    active_in_os: bool,
    requires_approval: bool,
    mechanism: MacOsMechanism,
    detail: impl Into<String>,
    technical_detail: impl Into<String>,
) -> MacOsAutostartProbe {
    MacOsAutostartProbe {
        active_in_os,
        requires_approval,
        mechanism,
        target: None,
        detail: detail.into(),
        technical_detail: technical_detail.into(),
    }
}

fn runtime_location_warning() -> Option<&'static str> {
    let exe = std::env::current_exe().ok();
    let bundle =
        current_bundle_path().or_else(|| exe.as_deref().and_then(enclosing_app_bundle_from_exe));
    let dmg = exe.as_deref().is_some_and(is_dmg_path) || bundle.as_deref().is_some_and(is_dmg_path);
    if dmg {
        return Some(
            "Застава запущена из образа диска (/Volumes/). Переместите Zastava.app в папку «Программы» (/Applications), чтобы автозапуск работал.",
        );
    }
    let transloc = exe.as_deref().is_some_and(is_app_translocation_path)
        || bundle.as_deref().is_some_and(is_app_translocation_path);
    if transloc {
        return Some(
            "macOS запустила Заставу во временной папке (AppTranslocation). Переместите Zastava.app в папку «Программы» (/Applications), чтобы автозапуск работал.",
        );
    }
    None
}

/// Evaluates `LaunchAgent` health using injected filesystem/launchctl checks (unit-testable).
pub fn probe_launch_agent_with(
    home_dir: &Path,
    read_file: impl Fn(&Path) -> Option<String>,
    path_exists: impl Fn(&Path) -> bool,
    is_disabled_in_launchd: impl Fn() -> bool,
) -> Option<MacOsAutostartProbe> {
    let plist_path = launch_agent_plist_path_in(home_dir);
    let body = read_file(&plist_path)?;
    let Some(prog) = extract_plist_program_arg(&body) else {
        return Some(make_probe(
            false,
            false,
            MacOsMechanism::LaunchAgent,
            "Запись автозапуска повреждена. Выключите и включите автозапуск заново.",
            format!("LaunchAgent ({LAUNCH_AGENT_PLIST_NAME}) missing ProgramArguments"),
        ));
    };
    if !is_valid_program_path_with(Path::new(&prog), &path_exists) {
        let prog_path = Path::new(&prog);
        let detail = if is_dmg_path(prog_path) {
            "Автозапуск указывает на образ диска (/Volumes/). Переместите Zastava.app в «Программы» и включите автозапуск заново."
        } else if is_app_translocation_path(prog_path) {
            "Автозапуск указывает на временную папку (AppTranslocation). Переместите Zastava.app в «Программы» и включите автозапуск заново."
        } else {
            "Приложение было перемещено или удалено. Включите автозапуск заново."
        };
        return Some(make_probe(
            false,
            false,
            MacOsMechanism::LaunchAgent,
            detail,
            format!("LaunchAgent invalid path ({prog})"),
        ));
    }
    if is_disabled_in_launchd() {
        return Some(make_probe(
            false,
            false,
            MacOsMechanism::LaunchAgent,
            "Автозапуск отключён в настройках macOS. Включите его заново или проверьте «Объекты входа».",
            format!("LaunchAgent ({prog}) disabled in launchctl"),
        ));
    }
    Some(make_probe(
        true,
        false,
        MacOsMechanism::LaunchAgent,
        "",
        format!("LaunchAgent: {prog}"),
    ))
}

pub use super::macos_sm::{
    cleanup_legacy_launch_agent_if_present_with, cleanup_legacy_macos_launch_agent_once,
};

/// Read-only probe of macOS autostart state (`SMAppService.mainApp` + `LaunchAgent`).
pub fn probe_macos_autostart(home_dir: Option<&Path>) -> MacOsAutostartProbe {
    let bundle_display = current_bundle_path()
        .or_else(|| {
            std::env::current_exe()
                .ok()
                .and_then(|e| enclosing_app_bundle_from_exe(&e))
        })
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| "/Applications/Zastava.app".to_string());
    let location_warn = runtime_location_warning();

    match sm_status() {
        SmAppServiceStatus::Enabled => {
            return make_probe(
                true,
                false,
                MacOsMechanism::SmAppService,
                location_warn.unwrap_or(""),
                format!("SMAppService.mainApp ({bundle_display})"),
            );
        }
        SmAppServiceStatus::RequiresApproval => {
            return make_probe(
                false,
                true,
                MacOsMechanism::SmAppService,
                "Застава добавлена в «Объекты входа», но требуется разрешение в «Системных настройках → Основные → Объекты входа».",
                format!("SMAppService.mainApp requires approval ({bundle_display})"),
            );
        }
        _ => {}
    }

    if let Some(home) = home_dir
        && let Some(mut la) = probe_launch_agent_with(
            home,
            |p| std::fs::read_to_string(p).ok(),
            |p| p.exists(),
            launchctl_is_disabled,
        )
    {
        if la.detail.is_empty()
            && let Some(warn) = location_warn
        {
            la.detail = warn.to_string();
        }
        return la;
    }

    make_probe(
        false,
        false,
        MacOsMechanism::None,
        location_warn.unwrap_or(""),
        format!("macos autostart disabled (bundle={bundle_display})"),
    )
}

/// Applies or removes macOS autostart (`SMAppService` with `LaunchAgent` fallback & cleanup).
pub fn apply_macos_autostart(
    home_dir: &Path,
    exe_path: &Path,
    enabled: bool,
) -> Result<bool, String> {
    if !enabled {
        let sm_res = sm_unregister();
        let la_res = launchctl_bootout_and_remove_plist(home_dir);
        sm_res?;
        la_res?;
        return Ok(false);
    }

    let bundle_path = current_bundle_path().or_else(|| enclosing_app_bundle_from_exe(exe_path));
    let apps_exists = Path::new(APPLICATIONS_APP_EXE).exists();
    validate_install_location(exe_path, bundle_path.as_deref(), apps_exists)?;

    if bundle_path.is_some() && sm_status().is_available() {
        match sm_register() {
            Ok(SmAppServiceStatus::Enabled) => {
                let _ = launchctl_bootout_and_remove_plist(home_dir);
                return Ok(true);
            }
            Ok(SmAppServiceStatus::RequiresApproval) => {
                open_system_settings_login_items();
                return Err(
                    "Разрешите автозапуск Zastava в «Системных настройках → Основные → Объекты входа» (открыто)."
                        .to_string(),
                );
            }
            Ok(other) => {
                crate::diagnostics::record(
                    "autostart:sm",
                    &format!(
                        "SMAppService register returned {other:?}, falling back to LaunchAgent"
                    ),
                );
            }
            Err(err) => {
                crate::diagnostics::record(
                    "autostart:sm",
                    &format!("{err}; falling back to LaunchAgent"),
                );
            }
        }
    }

    set_launch_agent_in(home_dir, exe_path, true)?;
    let plist_path = launch_agent_plist_path_in(home_dir);
    launchctl_bootstrap_agent(&plist_path);
    Ok(true)
}
