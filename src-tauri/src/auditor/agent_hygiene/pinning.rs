//! Pro SHA-256 hash pinning and integrity verification (`MCPoison` defense)
//! for `mcp.json`, `.mcp.json`, and `.claude/settings.json`.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};

use crate::licensing::resolve_pro_access_from_state;
use crate::state::{AgentConfigPin, AppState};

const MAX_PINNED_FILE_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PinVerifyStatus {
    Ok,
    Modified,
    Missing,
    Unreadable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PinVerificationEntry {
    pub path: String,
    pub expected_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual_sha256: Option<String>,
    pub pinned_at: u64,
    pub status: PinVerifyStatus,
    pub tamper_detected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_label: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PinEnvironmentResult {
    pub pins_count: usize,
    pub pinned_files: Vec<String>,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PinVerificationSummary {
    pub entries: Vec<PinVerificationEntry>,
    pub tamper_detected: bool,
    pub tampered_count: usize,
}

/// Computes lowercase hex SHA-256 of `path` using `ring::digest::SHA256`.
pub fn compute_file_sha256(path: &Path) -> Result<String, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("Файл недоступен ({}): {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "Цель не является обычным файлом: {}",
            path.display()
        ));
    }
    if meta.len() > MAX_PINNED_FILE_BYTES {
        return Err(format!("Файл превышает лимит 16 МиБ: {}", path.display()));
    }
    let bytes = fs::read(path).map_err(|e| format!("Ошибка чтения {}: {e}", path.display()))?;
    let d = digest(&SHA256, &bytes);
    Ok(d.as_ref().iter().map(|b| format!("{b:02x}")).collect())
}

/// Discovers existing global & project agent config files eligible for SHA-256 pinning.
pub fn discover_pin_targets(home_dir: &Path, project_dirs: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    let mut push_if_file = |p: PathBuf| {
        let Ok(meta) = fs::symlink_metadata(&p) else {
            return;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return;
        }
        let key = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
        if seen.insert(key.clone()) {
            out.push(key);
        }
    };

    for rel in [
        ".claude/settings.json",
        ".claude/settings.local.json",
        ".claude/mcp.json",
        ".cursor/mcp.json",
        ".gemini/mcp.json",
        ".gemini/antigravity/mcp_config.json",
        "mcp.json",
        ".mcp.json",
    ] {
        push_if_file(home_dir.join(rel));
    }

    let mut seen_proj = HashSet::new();
    for proj in project_dirs {
        let pkey = fs::canonicalize(proj).unwrap_or_else(|_| proj.clone());
        if !seen_proj.insert(pkey) {
            continue;
        }
        for rel in [
            "mcp.json",
            ".mcp.json",
            ".claude/settings.json",
            ".claude/settings.local.json",
            ".cursor/mcp.json",
        ] {
            push_if_file(proj.join(rel));
        }
    }

    out.sort();
    out
}

/// Verifies every pinned file against its expected SHA-256 digest (strictly read-only).
pub fn verify_agent_pins(pins: &[AgentConfigPin]) -> PinVerificationSummary {
    let mut entries = Vec::with_capacity(pins.len());
    let mut tampered_count = 0usize;

    for pin in pins {
        let path = Path::new(&pin.path);
        let entry = if !path.exists() {
            tampered_count += 1;
            PinVerificationEntry {
                path: pin.path.clone(),
                expected_sha256: pin.sha256.clone(),
                actual_sha256: None,
                pinned_at: pin.pinned_at,
                status: PinVerifyStatus::Missing,
                tamper_detected: true,
                risk_label: Some("Файл удалён".to_string()),
                message: "Защищённый файл настроек был удалён или перемещён без подтверждения."
                    .to_string(),
            }
        } else {
            match compute_file_sha256(path) {
                Ok(actual) if actual == pin.sha256 => PinVerificationEntry {
                    path: pin.path.clone(),
                    expected_sha256: pin.sha256.clone(),
                    actual_sha256: Some(actual),
                    pinned_at: pin.pinned_at,
                    status: PinVerifyStatus::Ok,
                    tamper_detected: false,
                    risk_label: None,
                    message: "Файл не менялся с момента сохранения защиты.".to_string(),
                },
                Ok(actual) => {
                    tampered_count += 1;
                    PinVerificationEntry {
                        path: pin.path.clone(),
                        expected_sha256: pin.sha256.clone(),
                        actual_sha256: Some(actual),
                        pinned_at: pin.pinned_at,
                        status: PinVerifyStatus::Modified,
                        tamper_detected: true,
                        risk_label: Some("Изменён без подтверждения".to_string()),
                        message: "Файл настроек изменился с момента последней фиксации защиты."
                            .to_string(),
                    }
                }
                Err(err) => {
                    tampered_count += 1;
                    PinVerificationEntry {
                        path: pin.path.clone(),
                        expected_sha256: pin.sha256.clone(),
                        actual_sha256: None,
                        pinned_at: pin.pinned_at,
                        status: PinVerifyStatus::Unreadable,
                        tamper_detected: true,
                        risk_label: Some("Ошибка проверки".to_string()),
                        message: format!("Не удалось проверить файл настроек: {err}"),
                    }
                }
            }
        };
        entries.push(entry);
    }

    PinVerificationSummary {
        entries,
        tamper_detected: tampered_count > 0,
        tampered_count,
    }
}

/// Pins SHA-256 hashes of discovered `mcp.json`, `.mcp.json`, and `.claude/settings.json`
/// into `state.v43.agent_hygiene_pins` (Pro-only).
pub async fn pin_agent_configs_in(
    state: &AppState,
    home_dir: &Path,
    project_dirs: &[PathBuf],
    now_secs: u64,
) -> Result<PinEnvironmentResult, String> {
    let data = state.get_data().await;
    if !resolve_pro_access_from_state(&data.v43.pro_entitlement, now_secs).is_pro_allowed() {
        return Err(
            "ZASTAVA_PRO_REQUIRED: Защита файлов настроек от подмены доступна только в Zastava Pro."
                .to_string(),
        );
    }

    let home = home_dir.to_path_buf();
    let projs = project_dirs.to_vec();
    let computed: Vec<AgentConfigPin> = tokio::task::spawn_blocking(move || {
        let targets = discover_pin_targets(&home, &projs);
        let mut pins = Vec::with_capacity(targets.len());
        for target in targets {
            let hash = compute_file_sha256(&target)?;
            pins.push(AgentConfigPin {
                path: target.to_string_lossy().into_owned(),
                sha256: hash,
                pinned_at: now_secs,
            });
        }
        Ok::<Vec<AgentConfigPin>, String>(pins)
    })
    .await
    .map_err(|e| format!("Agent pinning task failed: {e}"))??;

    let pinned_files: Vec<String> = computed.iter().map(|p| p.path.clone()).collect();
    let pins_count = {
        let mut w = state.write().await;
        let mut by_path: BTreeMap<String, AgentConfigPin> = w
            .v43
            .agent_hygiene_pins
            .drain(..)
            .map(|p| (p.path.clone(), p))
            .collect();
        for pin in computed {
            by_path.insert(pin.path.clone(), pin);
        }
        w.v43.agent_hygiene_pins = by_path.into_values().collect();
        w.v43.agent_hygiene_pins.len()
    };
    state.save_async().await.map_err(|e| e.to_string())?;

    Ok(PinEnvironmentResult {
        pins_count,
        pinned_files,
        updated_at: now_secs,
    })
}
