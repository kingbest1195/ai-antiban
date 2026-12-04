//! Background auto-backup scheduler for Data Bunker.

use std::path::Path;

use crate::state::BunkerSettings;

pub const FIRST_STARTUP_DELAY_SECS: u64 = 900;
pub const NORMAL_STARTUP_DELAY_SECS: u64 = 60;

/// Returns the initial startup delay before the first scheduled auto-backup check.
/// Defers to 900s (15 min) on first-ever startup (`last_backup_at == None`) so the
/// post-install window stays quiet; keeps the 60s cadence once a prior backup exists.
pub fn initial_scheduler_delay_secs(settings: &BunkerSettings) -> u64 {
    if settings.last_backup_at.is_none() {
        FIRST_STARTUP_DELAY_SECS
    } else {
        NORMAL_STARTUP_DELAY_SECS
    }
}

/// Pure scheduling predicate: returns `true` when automatic backup is enabled, local data exists,
/// and `interval_hours` (default 24h) has elapsed since `last_backup_at`.
pub fn should_run_scheduled_backup(
    settings: &BunkerSettings,
    now_secs: u64,
    has_local_data: bool,
) -> bool {
    if !settings.auto_backup_enabled || !has_local_data {
        return false;
    }
    let interval_secs = u64::from(settings.interval_hours.max(1)) * 3600;
    match settings.last_backup_at {
        None => true,
        Some(last) => now_secs.saturating_sub(last) >= interval_secs,
    }
}

/// Runs a single scheduled backup pass if due, respecting `os_effects_enabled()`.
pub fn run_scheduled_backup_if_due(
    app_data_dir: &Path,
    home_dir: &Path,
    settings: &BunkerSettings,
    now_secs: u64,
) -> Result<Option<super::BunkerBackupResult>, String> {
    if !crate::sysproxy::os_effects_enabled() {
        return Ok(None);
    }
    let max_bytes = settings.max_total_mb.saturating_mul(1024 * 1024);
    let _ = super::retention::prune_old_teleports(
        &super::teleport::bunker_teleports_dir(app_data_dir),
        settings.retention_count,
        max_bytes,
    );
    let status = super::get_bunker_status_in(app_data_dir, home_dir, settings);
    if !should_run_scheduled_backup(settings, now_secs, status.has_any_local_data) {
        return Ok(None);
    }
    let res = super::run_bunker_backup_in(app_data_dir, home_dir, settings, "auto", None)?;
    Ok(Some(res))
}
