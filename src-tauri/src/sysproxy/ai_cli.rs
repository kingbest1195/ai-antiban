//! Claude Code (`~/.claude/settings.json`), Gemini CLI (`~/.gemini/settings.json`), and legacy
//! Codex CLI (`~/.codex/settings.json` when pre-existing) settings.
//!
//! Each file keeps the child-process environment in an `env` object (`HTTP_PROXY`, `HTTPS_PROXY`,
//! `ALL_PROXY`, `NO_PROXY`, lowercase `http_proxy`, `https_proxy`, `all_proxy`, `no_proxy`, and
//! `NODE_USE_ENV_PROXY`). Zastava owns only the individual variables it writes there (through the
//! ownership journal, see `ide::apply_settings_keys`); the rest of the file is never rewritten.
//! The proxy variables and the time zone / locale variables are independent: each group is written,
//! or given back, on its own.

use super::FileCtx;
use super::fs::{Fs, FsLock, LockError};
use super::ide::{KeySpec, PROXY_VARS, apply_settings_keys, proxy_env_keys, tz_key_specs};
use super::journal::{Journal, ReportItem};
use super::platform::Platform;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};

/// The object that holds the variables.
const ENV_KEY: &str = "env";
const CLAUDE_SETTINGS_LOCK_FILE: &str = "claude_settings.lock";

static CLAUDE_SETTINGS_MUTEX: Mutex<()> = Mutex::new(());

/// Shared lock guard serializing `settings.json` reads/writes between `sysproxy::cli_protection`
/// and `claude_telemetry` (both in-process via `Mutex` and inter-process via `Fs::try_lock`).
pub(crate) struct ClaudeSettingsLockGuard {
    _file_lock: Option<FsLock>,
    _inproc: MutexGuard<'static, ()>,
}

/// Acquires the shared lock on Claude `settings.json` edits. When `lock_dir` is provided and
/// writable, also holds an OS file lock at `<lock_dir>/claude_settings.lock`.
pub(crate) fn acquire_claude_settings_lock(
    fs: &dyn Fs,
    lock_dir: Option<&Path>,
) -> Result<ClaudeSettingsLockGuard, String> {
    let inproc = CLAUDE_SETTINGS_MUTEX
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let Some(dir) = lock_dir else {
        return Ok(ClaudeSettingsLockGuard {
            _file_lock: None,
            _inproc: inproc,
        });
    };
    let _ = fs.create_private_dir_all(dir);
    let lock_path = dir.join(CLAUDE_SETTINGS_LOCK_FILE);
    for attempt in 0..20 {
        match fs.try_lock(&lock_path) {
            Ok(guard) => {
                return Ok(ClaudeSettingsLockGuard {
                    _file_lock: Some(guard),
                    _inproc: inproc,
                });
            }
            Err(LockError::Held) if attempt < 19 => {
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(LockError::Held) => {
                return Err("claude settings lock is held by another process".to_string());
            }
            Err(LockError::Io(_)) => {
                return Ok(ClaudeSettingsLockGuard {
                    _file_lock: None,
                    _inproc: inproc,
                });
            }
        }
    }
    unreachable!()
}

fn agent_keys(proxy_url: Option<&str>, tz: Option<&str>) -> (Vec<KeySpec>, Vec<Vec<String>>) {
    let mut keys = Vec::new();
    let mut retire = Vec::new();
    match proxy_url {
        Some(url) => keys.extend(proxy_env_keys(ENV_KEY, url)),
        None => retire.extend(
            PROXY_VARS
                .iter()
                .map(|v| vec![ENV_KEY.to_string(), v.to_string()]),
        ),
    }
    let (tz_keys, tz_retire) = tz_key_specs(ENV_KEY, tz);
    keys.extend(tz_keys);
    retire.extend(tz_retire);
    (keys, retire)
}

/// Routes Claude Code / Gemini CLI through Zastava (`proxy_url`) and / or syncs the timezone /
/// locale variables (`tz`) in the `env` block of `settings_path`.
pub(super) fn apply_agent_settings(
    j: &mut Journal,
    p: &dyn Platform,
    ctx: &FileCtx,
    settings_path: &Path,
    proxy_url: Option<&str>,
    tz: Option<&str>,
) -> Result<Vec<ReportItem>, String> {
    let lock_dir = super::orchestrator::data_dir().map(|d| super::journal_base_dir(&d));
    let _settings_guard = acquire_claude_settings_lock(&*ctx.fs, lock_dir.as_deref())?;
    let (keys, retire) = agent_keys(proxy_url, tz);
    apply_settings_keys(j, p, &*ctx.fs, settings_path, &keys, &retire)
}

/// The object of the settings files that holds the variables Zastava writes.
pub(super) const AGENT_ENV_KEY: &str = ENV_KEY;
