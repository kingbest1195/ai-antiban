//! Tauri commands for AI Rhythm (`ai_dna_stats.json`) and v3.3 state preferences.

use super::AppContext;
use crate::state::{AiDnaStore, AiRhythmSummary, V33State};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use tauri::Manager;

const DEFAULT_SHARE_CARD_NAME: &str = "zastava-ai-rhythm.png";
const MAX_PNG_FILENAME_LEN: usize = 96;
const MAX_SHARE_CARD_PNG_BYTES: usize = 8 * 1024 * 1024;
const PNG_MAGIC_HEADER: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
static PNG_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[tauri::command]
pub async fn get_ai_rhythm_stats(
    window_days: Option<u32>,
    ai_dna: tauri::State<'_, AiDnaStore>,
) -> Result<AiRhythmSummary, String> {
    let days = window_days.unwrap_or(7).max(1);
    Ok(ai_dna.build_summary(days))
}

#[tauri::command]
pub async fn get_v33_state(state: tauri::State<'_, AppContext>) -> Result<V33State, String> {
    Ok(state.get_data().await.v33)
}

#[tauri::command]
pub async fn set_ai_dna_hide_vpn(
    hide: bool,
    state: tauri::State<'_, AppContext>,
) -> Result<V33State, String> {
    let updated = {
        let mut w = state.write().await;
        w.v33.ai_dna_hide_vpn = hide;
        w.v33.clone()
    };
    state.save_async().await.map_err(|e| e.to_string())?;
    Ok(updated)
}

#[tauri::command]
pub async fn dismiss_star_prompt(state: tauri::State<'_, AppContext>) -> Result<V33State, String> {
    let updated = {
        let mut w = state.write().await;
        w.v33.star_prompt_dismissed = true;
        w.v33.clone()
    };
    state.save_async().await.map_err(|e| e.to_string())?;
    Ok(updated)
}

/// Sanitizes a user-provided share card filename to a safe `.png` basename (`<= 96` chars).
pub fn sanitize_png_filename(raw: &str) -> String {
    let base = raw
        .trim()
        .rsplit(['/', '\\'])
        .find(|s| !s.trim().is_empty())
        .unwrap_or("");
    let cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ' ') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let without_dotdot = cleaned.replace("..", ".");
    let trimmed = without_dotdot.trim_matches(|c: char| c == '.' || c.is_whitespace());
    let stem_raw =
        if trimmed.len() >= 4 && trimmed[trimmed.len() - 4..].eq_ignore_ascii_case(".png") {
            &trimmed[..trimmed.len() - 4]
        } else {
            trimmed
        };
    let stem_clean = stem_raw.trim_matches(|c: char| c == '.' || c.is_whitespace());
    let fallback_stem = DEFAULT_SHARE_CARD_NAME.strip_suffix(".png").unwrap();
    let stem = if stem_clean.is_empty() {
        fallback_stem
    } else {
        stem_clean
    };
    let max_stem = MAX_PNG_FILENAME_LEN - 4;
    let truncated: String = stem.chars().take(max_stem).collect();
    let final_stem = truncated.trim_end_matches(['.', ' ']);
    if final_stem.is_empty() {
        DEFAULT_SHARE_CARD_NAME.to_string()
    } else {
        format!("{final_stem}.png")
    }
}

/// Decodes `png_base64` (standard base64, optional data-URL prefix), checks size cap & PNG magic.
pub fn decode_and_validate_png(png_base64: &str) -> Result<Vec<u8>, String> {
    let trimmed = png_base64.trim();
    let clean_b64 = trimmed
        .strip_prefix("data:image/png;base64,")
        .unwrap_or(trimmed);
    if clean_b64.is_empty() {
        return Err("Пустые данные PNG-карточки.".to_string());
    }
    let max_b64_len = (MAX_SHARE_CARD_PNG_BYTES / 3 + 2) * 4;
    if clean_b64.len() > max_b64_len {
        return Err("Размер PNG-карточки превышает допустимый лимит 8 МБ.".to_string());
    }
    let bytes = STANDARD
        .decode(clean_b64)
        .map_err(|e| format!("Некорректный base64 PNG: {e}"))?;
    if bytes.is_empty() || bytes.len() > MAX_SHARE_CARD_PNG_BYTES {
        return Err("Размер PNG-карточки превышает допустимый лимит 8 МБ.".to_string());
    }
    if !bytes.starts_with(PNG_MAGIC_HEADER) {
        return Err("Данные не являются корректным PNG-файлом.".to_string());
    }
    Ok(bytes)
}

/// Writes validated PNG bytes atomically into `dir`, appending `-1`..`-99` to avoid overwriting.
pub fn save_png_bytes_to_dir(dir: &Path, filename: &str, bytes: &[u8]) -> Result<PathBuf, String> {
    std::fs::create_dir_all(dir)
        .map_err(|e| format!("Не удалось подготовить папку для сохранения: {e}"))?;
    let clean_name = sanitize_png_filename(filename);
    let stem = clean_name
        .strip_suffix(".png")
        .unwrap_or("zastava-ai-rhythm");

    let seq = PNG_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = dir.join(format!(".{clean_name}.tmp.{}.{seq}", std::process::id()));
    {
        let mut tmp_file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| format!("Не удалось создать временный PNG-файл: {e}"))?;
        if let Err(e) = tmp_file.write_all(bytes).and_then(|_| tmp_file.sync_all()) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!("Ошибка записи PNG-файла: {e}"));
        }
    }

    for suffix in 0u8..=99 {
        let candidate_name = if suffix == 0 {
            clean_name.clone()
        } else {
            let max_stem = MAX_PNG_FILENAME_LEN - 4 - format!("-{suffix}").len();
            let short_stem: String = stem.chars().take(max_stem).collect();
            format!("{short_stem}-{suffix}.png")
        };
        let candidate = dir.join(candidate_name);
        if candidate.exists() {
            continue;
        }
        match std::fs::hard_link(&tmp_path, &candidate) {
            Ok(()) => {
                let _ = std::fs::remove_file(&tmp_path);
                return Ok(candidate);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => {
                if !candidate.exists() && std::fs::rename(&tmp_path, &candidate).is_ok() {
                    return Ok(candidate);
                }
            }
        }
    }

    let _ = std::fs::remove_file(&tmp_path);
    Err("Не удалось подобрать уникальное имя файла для PNG-карточки.".to_string())
}

#[tauri::command]
pub async fn save_share_card_png(
    app: tauri::AppHandle,
    filename: String,
    png_base64: String,
) -> Result<String, String> {
    let bytes = decode_and_validate_png(&png_base64)?;
    let target_dir = app
        .path()
        .download_dir()
        .or_else(|_| app.path().desktop_dir())
        .or_else(|_| app.path().app_data_dir())
        .map_err(|e| format!("Не удалось определить папку для сохранения PNG: {e}"))?;

    let saved =
        tokio::task::spawn_blocking(move || save_png_bytes_to_dir(&target_dir, &filename, &bytes))
            .await
            .map_err(|e| format!("Ошибка задачи сохранения PNG: {e}"))??;

    Ok(saved.to_string_lossy().into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sample_png_bytes() -> Vec<u8> {
        let mut data = PNG_MAGIC_HEADER.to_vec();
        data.extend_from_slice(&[0x00, 0x00, 0x00, 0x0d, b'I', b'H', b'D', b'R']);
        data
    }

    #[test]
    fn sanitize_png_filename_strips_traversal_and_enforces_limits() {
        assert_eq!(
            sanitize_png_filename("../../evil/my:card?.png"),
            "my-card-.png"
        );
        assert_eq!(sanitize_png_filename(r"C:\tmp\..\rhythm"), "rhythm.png");
        assert_eq!(sanitize_png_filename(".."), DEFAULT_SHARE_CARD_NAME);
        assert_eq!(sanitize_png_filename("   "), DEFAULT_SHARE_CARD_NAME);
        let long_name = format!("{}.png", "a".repeat(140));
        let sanitized = sanitize_png_filename(&long_name);
        assert!(sanitized.len() <= MAX_PNG_FILENAME_LEN);
        assert!(sanitized.ends_with(".png"));
    }

    #[test]
    fn decode_and_validate_png_checks_magic_and_size() {
        let valid_b64 = STANDARD.encode(sample_png_bytes());
        assert_eq!(
            decode_and_validate_png(&valid_b64).unwrap(),
            sample_png_bytes()
        );

        let invalid_magic = STANDARD.encode(b"NOT_A_PNG_FILE");
        assert!(decode_and_validate_png(&invalid_magic).is_err());

        assert!(decode_and_validate_png("").is_err());
        assert!(decode_and_validate_png("!!!not_base64!!!").is_err());
    }

    #[test]
    fn save_png_bytes_to_dir_writes_uniquely_without_overwriting() {
        let dir = TempDir::new().unwrap();
        let bytes = sample_png_bytes();

        let p0 = save_png_bytes_to_dir(dir.path(), "../ai-rhythm", &bytes).unwrap();
        let p1 = save_png_bytes_to_dir(dir.path(), "ai-rhythm.png", &bytes).unwrap();
        let p2 = save_png_bytes_to_dir(dir.path(), "ai-rhythm.png", &bytes).unwrap();

        assert_eq!(p0.file_name().unwrap().to_str().unwrap(), "ai-rhythm.png");
        assert_eq!(p1.file_name().unwrap().to_str().unwrap(), "ai-rhythm-1.png");
        assert_eq!(p2.file_name().unwrap().to_str().unwrap(), "ai-rhythm-2.png");
        assert_eq!(std::fs::read(&p0).unwrap(), bytes);
        assert_eq!(std::fs::read(&p1).unwrap(), bytes);
        assert_eq!(std::fs::read(&p2).unwrap(), bytes);
    }
}
