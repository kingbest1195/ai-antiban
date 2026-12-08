//! Deterministic ZIP archive export for Bunker snapshots using the existing `zip` crate
//! (`0` new Cargo dependencies, symlink-free, secret-filtered, owner-only `0600` output).

use std::fs;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use zip::write::SimpleFileOptions;

use super::bunker_snapshots_dir;
use super::retention::list_snapshots;
use super::sanitize::{ensure_private_dir, is_excluded_secret_name, restrict_file_to_owner};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BunkerZipExportResult {
    pub zip_path: String,
    pub snapshot_id: String,
    pub files_count: usize,
    pub total_bytes: u64,
}

fn validate_snapshot_id(id: &str) -> Result<&str, String> {
    let trimmed = id.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
    {
        return Err("Некорректный идентификатор снапшота Бункера.".to_string());
    }
    Ok(trimmed)
}

fn validate_output_zip_path(raw: &Path) -> Result<PathBuf, String> {
    if raw.as_os_str().is_empty() {
        return Err("Путь для сохранения ZIP-архива пуст.".to_string());
    }
    if raw.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("Путь ZIP-архива не может содержать `..`.".to_string());
    }
    if let Ok(meta) = fs::symlink_metadata(raw)
        && meta.file_type().is_symlink()
    {
        return Err("Запрещена перезапись символической ссылки ZIP-архивом.".to_string());
    }
    Ok(raw.to_path_buf())
}

/// Exports the requested (or latest) Bunker snapshot into a sanitized ZIP file.
pub fn export_bunker_zip_in(
    app_data_dir: &Path,
    default_out_dir: &Path,
    snapshot_id: Option<&str>,
    output_path: Option<&Path>,
) -> Result<BunkerZipExportResult, String> {
    let snapshots_dir = bunker_snapshots_dir(app_data_dir);
    let snap_meta = match snapshot_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(id) => {
            let clean = validate_snapshot_id(id)?;
            list_snapshots(&snapshots_dir)
                .into_iter()
                .find(|s| s.id == clean)
                .ok_or_else(|| format!("Снапшот Бункера «{clean}» не найден."))?
        }
        None => list_snapshots(&snapshots_dir)
            .into_iter()
            .next()
            .ok_or_else(|| {
                "В Бункере ещё нет ни одной резервной копии для экспорта.".to_string()
            })?,
    };

    let snap_dir = PathBuf::from(&snap_meta.snapshot_dir);
    if !snap_dir.is_dir() {
        return Err(format!(
            "Каталог снапшота Бункера не найден: {}",
            snap_dir.display()
        ));
    }

    let zip_path = match output_path {
        Some(p) => validate_output_zip_path(p)?,
        None => {
            ensure_private_dir(default_out_dir)?;
            default_out_dir.join(format!("Zastava_Bunker_{}.zip", snap_meta.id))
        }
    };
    if let Some(parent) = zip_path.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_private_dir(parent)?;
    }

    let file = fs::File::create(&zip_path)
        .map_err(|e| format!("Не удалось создать ZIP-архив {}: {e}", zip_path.display()))?;
    let mut writer = zip::ZipWriter::new(file);
    let options = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);

    let root_prefix = format!("Zastava_Bunker_{}", snap_meta.id);
    let mut files_count = 0usize;
    let res = write_dir_to_zip(
        &mut writer,
        &snap_dir,
        &root_prefix,
        options,
        &mut files_count,
    );
    if let Err(err) = res {
        drop(writer);
        let _ = fs::remove_file(&zip_path);
        return Err(err);
    }

    writer
        .finish()
        .map_err(|e| format!("Не удалось финализировать ZIP-архив: {e}"))?;
    restrict_file_to_owner(&zip_path);

    let total_bytes = fs::metadata(&zip_path).map_or(0, |m| m.len());
    Ok(BunkerZipExportResult {
        zip_path: zip_path.to_string_lossy().into_owned(),
        snapshot_id: snap_meta.id,
        files_count,
        total_bytes,
    })
}

fn write_dir_to_zip(
    writer: &mut zip::ZipWriter<fs::File>,
    dir: &Path,
    rel_prefix: &str,
    options: SimpleFileOptions,
    files_count: &mut usize,
) -> Result<(), String> {
    writer
        .add_directory(format!("{rel_prefix}/"), options)
        .map_err(|e| format!("Ошибка записи каталога в ZIP ({rel_prefix}): {e}"))?;

    let mut entries: Vec<_> = fs::read_dir(dir)
        .map_err(|e| format!("Ошибка чтения каталога {}: {e}", dir.display()))?
        .filter_map(Result::ok)
        .collect();
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.is_empty() || is_excluded_secret_name(&name) {
            continue;
        }
        let entry_zip_path = format!("{rel_prefix}/{name}");
        let path = entry.path();
        if ft.is_dir() {
            write_dir_to_zip(writer, &path, &entry_zip_path, options, files_count)?;
        } else if ft.is_file() {
            writer
                .start_file(&entry_zip_path, options)
                .map_err(|e| format!("Ошибка записи файла в ZIP ({entry_zip_path}): {e}"))?;
            let mut src = fs::File::open(&path)
                .map_err(|e| format!("Не удалось открыть файл {}: {e}", path.display()))?;
            std::io::copy(&mut src, writer)
                .map_err(|e| format!("Ошибка сжатия файла {entry_zip_path}: {e}"))?;
            *files_count += 1;
        }
    }
    Ok(())
}
