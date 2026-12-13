//! Native Windows `SetDynamicTimeZoneInformation` lifecycle guard for Clean Room sandboxes.
//!
//! Avoids `--remote-debugging-port=0` by default on Windows: records the pre-sandbox Windows
//! timezone atomically in `clean_room_tz_guard.json`, switches via Win32 `SeTimeZonePrivilege`
//! (no UAC / zero LOLBins), watches the sandbox process, and restores on close or crash recovery.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::CleanProfileId;
use super::browser_sandbox::clean_profile_dir;
use super::sandbox_proc::{find_sandbox_pids_for_profile, is_sandbox_pid_alive};
use crate::auditor::network::current_timestamp;
use crate::os_tz::{allowlisted_windows_tz_id, iana_to_windows_tz, os_tz_effects_enabled};

pub const CLEAN_ROOM_TZ_GUARD_FILE: &str = "clean_room_tz_guard.json";
const WATCH_POLL_INTERVAL: Duration = Duration::from_millis(500);

static APP_DATA_DIR: OnceLock<PathBuf> = OnceLock::new();
static GUARD_LOCK: Mutex<()> = Mutex::new(());

pub fn set_app_data_dir(dir: PathBuf) {
    let _ = APP_DATA_DIR.set(dir);
}

pub(crate) fn resolve_app_data_dir(explicit: Option<&Path>) -> Option<PathBuf> {
    explicit
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .or_else(|| APP_DATA_DIR.get().cloned())
        .or_else(|| crate::os_tz::resolve_app_data_dir(None))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanRoomTzGuardState {
    pub original_windows_tz_id: String,
    pub target_windows_tz_id: String,
    pub target_iana: String,
    #[serde(default)]
    pub active_profiles: BTreeMap<String, u32>,
    pub started_at: u64,
}

pub trait WinTzPlatform: Send + Sync {
    fn current_windows_tz_id(&self) -> Result<Option<String>, String>;
    fn set_windows_tz_id(&self, win_tz_id: &str) -> Result<(), String>;
}

pub struct RealWinTzPlatform;

impl WinTzPlatform for RealWinTzPlatform {
    fn current_windows_tz_id(&self) -> Result<Option<String>, String> {
        if !os_tz_effects_enabled() {
            return Ok(None);
        }
        crate::win_native::timezone::current_windows_tz_id()
    }

    fn set_windows_tz_id(&self, win_tz_id: &str) -> Result<(), String> {
        if !os_tz_effects_enabled() {
            return Ok(());
        }
        crate::win_native::timezone::set_windows_tz_id(win_tz_id)
    }
}

pub fn guard_file_path(app_data_dir: &Path) -> PathBuf {
    app_data_dir.join(CLEAN_ROOM_TZ_GUARD_FILE)
}

pub fn read_tz_guard_state(app_data_dir: &Path) -> Result<Option<CleanRoomTzGuardState>, String> {
    let path = guard_file_path(app_data_dir);
    if !path.is_file() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&path)
        .map_err(|e| format!("Не удалось прочитать {CLEAN_ROOM_TZ_GUARD_FILE}: {e}"))?;
    let parsed = serde_json::from_str(&raw)
        .map_err(|e| format!("Повреждённый {CLEAN_ROOM_TZ_GUARD_FILE}: {e}"))?;
    Ok(Some(parsed))
}

fn write_tz_guard_atomic(app_data_dir: &Path, state: &CleanRoomTzGuardState) -> Result<(), String> {
    fs::create_dir_all(app_data_dir).map_err(|e| {
        format!(
            "Не удалось создать папку данных {}: {e}",
            app_data_dir.display()
        )
    })?;
    let path = guard_file_path(app_data_dir);
    let tmp = app_data_dir.join(format!("{CLEAN_ROOM_TZ_GUARD_FILE}.tmp"));
    let json = serde_json::to_string_pretty(state)
        .map_err(|e| format!("Ошибка сериализации {CLEAN_ROOM_TZ_GUARD_FILE}: {e}"))?;
    fs::write(&tmp, json.as_bytes())
        .map_err(|e| format!("Не удалось записать {CLEAN_ROOM_TZ_GUARD_FILE}: {e}"))?;
    if let Err(e) = fs::rename(&tmp, &path) {
        let _ = fs::remove_file(&tmp);
        fs::write(&path, json.as_bytes())
            .map_err(|_| format!("Не удалось сохранить {CLEAN_ROOM_TZ_GUARD_FILE}: {e}"))?;
    }
    Ok(())
}

fn remove_tz_guard_file(app_data_dir: &Path) {
    let _ = fs::remove_file(guard_file_path(app_data_dir));
}

pub fn resolve_allowlisted_windows_tz(target_iana: &str) -> Result<&'static str, String> {
    let win_tz = iana_to_windows_tz(target_iana).ok_or_else(|| {
        format!("Часовой пояс «{target_iana}» не имеет сопоставления в таблице Windows.")
    })?;
    allowlisted_windows_tz_id(win_tz).ok_or_else(|| {
        format!("Windows TZ «{win_tz}» отсутствует в списке допустимых идентификаторов.")
    })
}

/// Applies the target Windows timezone for `profile_id` via native Win32 API and persists
/// the pre-sandbox timezone atomically before mutating the OS. Returns `Ok(true)` if applied.
pub fn apply_sandbox_windows_tz(
    app_data_dir: &Path,
    profile_id: &str,
    target_iana: &str,
) -> Result<bool, String> {
    apply_sandbox_windows_tz_with(&RealWinTzPlatform, app_data_dir, profile_id, target_iana)
}

pub fn apply_sandbox_windows_tz_with(
    platform: &dyn WinTzPlatform,
    app_data_dir: &Path,
    profile_id: &str,
    target_iana: &str,
) -> Result<bool, String> {
    let target_win_tz = resolve_allowlisted_windows_tz(target_iana)?;
    let _lock = GUARD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let prev = read_tz_guard_state(app_data_dir)?;

    let mut next = match prev.clone() {
        Some(mut existing) => {
            existing.target_windows_tz_id = target_win_tz.to_string();
            existing.target_iana = target_iana.to_string();
            existing.active_profiles.insert(profile_id.to_string(), 0);
            existing
        }
        None => {
            let Some(orig_win_tz) = platform.current_windows_tz_id()? else {
                return Ok(false);
            };
            if orig_win_tz.eq_ignore_ascii_case(target_win_tz) {
                return Ok(false);
            }
            let mut active = BTreeMap::new();
            active.insert(profile_id.to_string(), 0);
            CleanRoomTzGuardState {
                original_windows_tz_id: orig_win_tz,
                target_windows_tz_id: target_win_tz.to_string(),
                target_iana: target_iana.to_string(),
                active_profiles: active,
                started_at: current_timestamp(),
            }
        }
    };

    write_tz_guard_atomic(app_data_dir, &next)?;
    if let Err(err) = platform.set_windows_tz_id(target_win_tz) {
        match prev {
            Some(old) => {
                let _ = write_tz_guard_atomic(app_data_dir, &old);
            }
            None => remove_tz_guard_file(app_data_dir),
        }
        return Err(format!(
            "Не удалось переключить системный часовой пояс Windows без UAC ({err}). Включите резервный CDP-режим или синхронизируйте время в настройках."
        ));
    }
    next.started_at = current_timestamp();
    let _ = write_tz_guard_atomic(app_data_dir, &next);
    Ok(true)
}

pub fn register_sandbox_pid_for_tz_guard(app_data_dir: &Path, profile_id: &str, pid: u32) {
    if pid == 0 {
        return;
    }
    let _lock = GUARD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if let Ok(Some(mut state)) = read_tz_guard_state(app_data_dir) {
        state.active_profiles.insert(profile_id.to_string(), pid);
        let _ = write_tz_guard_atomic(app_data_dir, &state);
    }
}

pub fn release_sandbox_windows_tz(app_data_dir: &Path, profile_id: &str) -> Result<bool, String> {
    release_sandbox_windows_tz_with(&RealWinTzPlatform, app_data_dir, profile_id)
}

pub fn release_sandbox_windows_tz_with(
    platform: &dyn WinTzPlatform,
    app_data_dir: &Path,
    profile_id: &str,
) -> Result<bool, String> {
    let _lock = GUARD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let Some(mut state) = read_tz_guard_state(app_data_dir)? else {
        return Ok(false);
    };
    if state.active_profiles.remove(profile_id).is_none() {
        return Ok(false);
    }
    if !state.active_profiles.is_empty() {
        write_tz_guard_atomic(app_data_dir, &state)?;
        return Ok(false);
    }
    restore_original_tz_and_clear(platform, app_data_dir, &state)
}

pub fn release_all_sandbox_windows_tz(app_data_dir: &Path) -> Result<bool, String> {
    release_all_sandbox_windows_tz_with(&RealWinTzPlatform, app_data_dir)
}

pub fn release_all_sandbox_windows_tz_with(
    platform: &dyn WinTzPlatform,
    app_data_dir: &Path,
) -> Result<bool, String> {
    let _lock = GUARD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let Some(state) = read_tz_guard_state(app_data_dir)? else {
        return Ok(false);
    };
    restore_original_tz_and_clear(platform, app_data_dir, &state)
}

fn restore_original_tz_and_clear(
    platform: &dyn WinTzPlatform,
    app_data_dir: &Path,
    state: &CleanRoomTzGuardState,
) -> Result<bool, String> {
    let cur = platform.current_windows_tz_id().ok().flatten();
    let already_restored = cur
        .as_deref()
        .is_some_and(|c| c.eq_ignore_ascii_case(&state.original_windows_tz_id));
    if !already_restored {
        platform.set_windows_tz_id(&state.original_windows_tz_id)?;
    }
    remove_tz_guard_file(app_data_dir);
    Ok(true)
}

/// Restores the pre-sandbox Windows timezone on app startup if a crash or forced kill left
/// `clean_room_tz_guard.json` without live sandbox processes.
pub fn recover_sandbox_tz_on_start(app_data_dir: &Path) {
    if let Err(err) =
        recover_sandbox_tz_on_start_with(&RealWinTzPlatform, app_data_dir, is_sandbox_pid_alive)
    {
        crate::diagnostics::record("startup:clean_room_tz_recover", &err);
    }
}

pub fn recover_sandbox_tz_on_start_with(
    platform: &dyn WinTzPlatform,
    app_data_dir: &Path,
    is_alive: impl Fn(u32) -> bool,
) -> Result<bool, String> {
    let alive_profiles: Vec<(String, u32)> = {
        let _lock = GUARD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let Some(mut state) = read_tz_guard_state(app_data_dir)? else {
            return Ok(false);
        };
        state
            .active_profiles
            .retain(|_, &mut pid| pid > 0 && is_alive(pid));
        if state.active_profiles.is_empty() {
            return restore_original_tz_and_clear(platform, app_data_dir, &state);
        }
        write_tz_guard_atomic(app_data_dir, &state)?;
        state.active_profiles.into_iter().collect()
    };

    if os_tz_effects_enabled() {
        for (profile_id, pid) in alive_profiles {
            spawn_sandbox_tz_exit_watcher(app_data_dir.to_path_buf(), profile_id, pid);
        }
    }
    Ok(false)
}

fn is_profile_process_still_alive(app_data_dir: &Path, profile_id: &str, root_pid: u32) -> bool {
    if is_sandbox_pid_alive(root_pid) {
        return true;
    }
    if let Ok(parsed) = CleanProfileId::parse(profile_id) {
        let profile_dir = clean_profile_dir(app_data_dir, &parsed);
        if !find_sandbox_pids_for_profile(&profile_dir).is_empty() {
            return true;
        }
    }
    false
}

/// Spawns a lightweight background watcher that automatically restores the Windows timezone
/// as soon as the sandbox browser exits on its own.
pub fn spawn_sandbox_tz_exit_watcher(app_data_dir: PathBuf, profile_id: String, pid: u32) {
    if pid == 0 || !os_tz_effects_enabled() {
        return;
    }
    if let Ok(rt) = tokio::runtime::Handle::try_current() {
        rt.spawn(async move {
            loop {
                tokio::time::sleep(WATCH_POLL_INTERVAL).await;
                let dir_c = app_data_dir.clone();
                let pid_c = profile_id.clone();
                let alive = tokio::task::spawn_blocking(move || {
                    is_profile_process_still_alive(&dir_c, &pid_c, pid)
                })
                .await
                .unwrap_or(false);
                if !alive {
                    let _ = release_sandbox_windows_tz(&app_data_dir, &profile_id);
                    break;
                }
            }
        });
    } else {
        let _ = std::thread::Builder::new()
            .name(format!("cr-tz-watch-{profile_id}"))
            .spawn(move || {
                while is_profile_process_still_alive(&app_data_dir, &profile_id, pid) {
                    std::thread::sleep(WATCH_POLL_INTERVAL);
                }
                let _ = release_sandbox_windows_tz(&app_data_dir, &profile_id);
            });
    }
}
