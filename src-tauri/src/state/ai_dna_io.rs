use super::super::AppState;
use super::super::schema::StateError;
use super::AiRhythmStats;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub(super) fn write_stats_atomic(stats: &AiRhythmStats, path: &Path) -> Result<(), StateError> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(stats)?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = path.with_extension(format!("json.tmp.{}.{seq}", std::process::id()));
    {
        let mut f = AppState::create_private_file(&tmp_path)?;
        f.write_all(json.as_bytes())?;
        f.sync_all()?;
    }
    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        let mut f = AppState::create_private_file(path).map_err(|_| StateError::Io(e))?;
        f.write_all(json.as_bytes())?;
        f.sync_all()?;
    }
    #[cfg(unix)]
    if let Some(parent) = path.parent()
        && let Ok(dir) = std::fs::File::open(parent)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}
