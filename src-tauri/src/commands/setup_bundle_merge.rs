//! Pure preview-diff builder, state merge (Zero-Regression), and rollback snapshot persistence
//! for `SetupBundleV1` (`ZSTV-XXXX-XXXX`).

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::core::sanitize::write_private_file;
use crate::core::setup_bundle::{SetupBundleClaudeMode, SetupBundleV1};
use crate::routing::{self, Entry, Route};
use crate::state::{
    AppState, AppStateData, ClaudeTelemetryProfile, CleanProfileStatus, CleanRoomProfile,
    KNOWN_PROVIDERS,
};

pub const SETUP_BUNDLE_ROLLBACK_FILE: &str = "setup_bundle_rollback.json";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SetupBundleRoutePreview {
    pub name: String,
    pub is_default: bool,
    pub already_exists: bool,
    pub summary_ru: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SetupBundlePreview {
    pub code: String,
    pub bundle_id: String,
    pub routes_to_add: Vec<SetupBundleRoutePreview>,
    pub settings_to_change: Vec<String>,
    pub shields_to_enable: Vec<String>,
    pub clean_room_to_create: Option<String>,
    pub has_guard_pairing_code: bool,
    pub expires_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SetupBundleApplyResult {
    pub code: String,
    pub bundle_id: String,
    pub added_routes: usize,
    pub created_clean_room: Option<String>,
    pub guard_paired: bool,
    pub confirm_sent: bool,
    pub can_rollback: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SetupBundleRollbackResult {
    pub ok: bool,
    pub code: String,
    pub bundle_id: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SetupBundleRollbackSnapshot {
    created_at: u64,
    code: String,
    bundle_id: String,
    previous_state: AppStateData,
}

fn entry_signature(entries: &[Entry]) -> Vec<(u8, String, u16, Option<String>)> {
    let mut sig: Vec<_> = entries
        .iter()
        .map(|e| {
            let p = match e.proto {
                crate::routing::EntryProto::Https => 0,
                crate::routing::EntryProto::Socks5 => 1,
                crate::routing::EntryProto::Http => 2,
            };
            (
                p,
                e.host.trim().to_ascii_lowercase(),
                e.port,
                e.username.clone(),
            )
        })
        .collect();
    sig.sort();
    sig
}

fn find_matching_route_idx(routes: &[Route], parsed: &Route) -> Option<usize> {
    let incoming_sig = entry_signature(&parsed.entries);
    routes.iter().position(|r| {
        r.id == parsed.id
            || r.raw_key == parsed.raw_key
            || (!incoming_sig.is_empty() && entry_signature(&r.entries) == incoming_sig)
    })
}

fn map_provider_key(key: &str) -> Option<&'static str> {
    match key.trim().to_ascii_lowercase().as_str() {
        "anthropic" => Some("anthropic"),
        "openai" => Some("openai"),
        "gemini" | "google_ai" => Some("gemini"),
        "antigravity" => Some("antigravity"),
        _ => None,
    }
}

/// Builds a human-readable, jargon-free Russian preview diff against `current`.
pub fn build_setup_bundle_preview(
    code: &str,
    bundle: &SetupBundleV1,
    current: &AppStateData,
    now_unix: u64,
) -> SetupBundlePreview {
    let routes_to_add = bundle
        .routes
        .iter()
        .map(|br| {
            let already_exists = routing::parse_route_key(&br.raw_key, now_unix)
                .ok()
                .is_some_and(|parsed| find_matching_route_idx(&current.routes, &parsed).is_some());
            let summary_ru = match (already_exists, br.is_default) {
                (true, true) => format!("Маршрут «{}» уже добавлен (будет основным)", br.name),
                (true, false) => format!("Маршрут «{}» уже есть в списке", br.name),
                (false, true) => format!("Новый основной маршрут: «{}»", br.name),
                (false, false) => format!("Новый маршрут: «{}»", br.name),
            };
            SetupBundleRoutePreview {
                name: br.name.clone(),
                is_default: br.is_default,
                already_exists,
                summary_ru,
            }
        })
        .collect();

    let mut settings_to_change = Vec::new();
    if bundle.network.split_tunnel_mode {
        settings_to_change.push("Российские сайты и банки напрямую (без VPN)".into());
    }
    if bundle.network.hide_ip_mode {
        settings_to_change.push("Скрывать ваш адрес в окне программы".into());
    }
    if bundle.network.sync_ai_tz_enabled {
        settings_to_change.push("Подбирать часовой пояс для ИИ-инструментов".into());
    }
    if bundle.network.proxy_github_oauth {
        settings_to_change.push("Вход через GitHub в редакторах — через защищённый маршрут".into());
    }
    if bundle.network.proxy_x_oauth {
        settings_to_change.push("Вход через X/Twitter — через защищённый маршрут".into());
    }
    if bundle.network.proxy_perplexity || bundle.provider_routes.contains_key("perplexity") {
        settings_to_change.push("Открывать Perplexity через защищённый маршрут".into());
    }
    if !bundle.provider_routes.is_empty() {
        settings_to_change.push("Назначить маршруты для сервисов ИИ".into());
    }
    let mut shields_to_enable = vec![match bundle.shields.claude_telemetry_mode {
        SetupBundleClaudeMode::Safe => "Тишина Claude (безопасный режим)".into(),
        SetupBundleClaudeMode::Strict => "Тишина Claude (строгий режим)".into(),
    }];
    if bundle.shields.cowork_guard_enabled {
        shields_to_enable.push("Страховка фонового запуска Claude".into());
    }
    if bundle.shields.antigravity_shield_enabled {
        shields_to_enable.push("Щит Antigravity: подготовка входа без ограничений региона".into());
    }
    let clean_room_to_create = bundle
        .clean_room
        .as_ref()
        .map(|cr| format!("Чистый профиль браузера «{}»", cr.create_profile_name));
    SetupBundlePreview {
        code: code.to_string(),
        bundle_id: bundle.bundle_id.clone(),
        routes_to_add,
        settings_to_change,
        shields_to_enable,
        clean_room_to_create,
        has_guard_pairing_code: bundle.guard_pairing_code.is_some(),
        expires_at: bundle.expires_at.clone(),
    }
}

/// Atomically merges `bundle` into a cloned `AppStateData`, strictly preserving existing routes,
/// `tainted_ips`, `global_post_payment_quarantine`, `manual_killswitch`, and Clean Room profiles.
pub fn merge_setup_bundle_into_state(
    current: &AppStateData,
    bundle: &SetupBundleV1,
    api_base: &str,
    pair_guard: bool,
    guard_device_token: Option<String>,
    now_unix: u64,
) -> Result<(AppStateData, usize, Option<String>, bool), String> {
    let mut next = current.clone();
    let mut name_to_id: HashMap<String, String> = HashMap::new();
    let mut added_routes = 0usize;
    let mut bundle_default_route_id: Option<String> = None;

    for br in &bundle.routes {
        let mut parsed = routing::parse_route_key(&br.raw_key, now_unix)?;
        parsed.label = br.name.clone();
        if parsed.sub_url.is_none()
            && let Some(sub) = &br.sub_url
        {
            parsed.sub_url = routing::key::validate_sub_url(Some(sub.clone()))?;
        }
        let route_id = if let Some(idx) = find_matching_route_idx(&next.routes, &parsed) {
            let existing = &mut next.routes[idx];
            if existing.sub_url.is_none() && parsed.sub_url.is_some() {
                existing.sub_url = parsed.sub_url;
            }
            existing.id.clone()
        } else {
            let id = parsed.id.clone();
            next.routes.push(parsed);
            added_routes += 1;
            id
        };
        name_to_id.insert(br.name.to_ascii_lowercase(), route_id.clone());
        if br.is_default {
            next.default_route_id = Some(route_id.clone());
            bundle_default_route_id = Some(route_id);
        }
    }
    for (raw_provider, target) in &bundle.provider_routes {
        if raw_provider.eq_ignore_ascii_case("perplexity") {
            next.v4.proxy_perplexity = true;
            continue;
        }
        let Some(provider) = map_provider_key(raw_provider).filter(|p| KNOWN_PROVIDERS.contains(p))
        else {
            continue;
        };
        let resolved_id = name_to_id
            .get(&target.to_ascii_lowercase())
            .cloned()
            .or_else(|| {
                next.routes
                    .iter()
                    .find(|r| r.id == *target)
                    .map(|r| r.id.clone())
            })
            .or_else(|| {
                target
                    .eq_ignore_ascii_case("default")
                    .then(|| {
                        bundle_default_route_id
                            .clone()
                            .or_else(|| next.default_route_id.clone())
                    })
                    .flatten()
            });
        if let Some(rid) = resolved_id
            && next.routes.iter().any(|r| r.id == rid)
        {
            next.provider_routes.insert(provider.to_string(), rid);
        }
    }

    next.hide_ip_mode = bundle.network.hide_ip_mode;
    next.split_tunnel_mode = bundle.network.split_tunnel_mode;
    next.proxy_github_oauth = bundle.network.proxy_github_oauth;
    next.proxy_x_oauth = bundle.network.proxy_x_oauth;
    next.v4.proxy_perplexity =
        bundle.network.proxy_perplexity || bundle.provider_routes.contains_key("perplexity");
    next.sync_ai_tz_enabled = bundle.network.sync_ai_tz_enabled;

    next.v4.claude_telemetry.profile = match bundle.shields.claude_telemetry_mode {
        SetupBundleClaudeMode::Safe => ClaudeTelemetryProfile::Safe,
        SetupBundleClaudeMode::Strict => ClaudeTelemetryProfile::Strict,
    };
    next.v4.claude_telemetry.strict_mode = matches!(
        bundle.shields.claude_telemetry_mode,
        SetupBundleClaudeMode::Strict
    );
    next.v4.claude_telemetry.applied_at_unix = Some(now_unix);
    next.cowork_guard_enabled = bundle.shields.cowork_guard_enabled;
    if bundle.shields.antigravity_shield_enabled {
        next.disabled_providers.remove("antigravity");
        next.disabled_providers.remove("gemini");
    }

    let mut created_clean_room = None;
    if let Some(cr) = &bundle.clean_room
        && !next
            .clean_room
            .profiles
            .iter()
            .any(|p| p.label.eq_ignore_ascii_case(&cr.create_profile_name))
    {
        let profile_id = format!("cr-{}", &uuid::Uuid::new_v4().simple().to_string()[..10]);
        let bound_route = cr
            .bind_to_default_route
            .then(|| {
                bundle_default_route_id
                    .clone()
                    .or_else(|| next.default_route_id.clone())
            })
            .flatten();
        next.clean_room.profiles.push(CleanRoomProfile {
            id: profile_id.clone(),
            label: cr.create_profile_name.clone(),
            provider: "anthropic".into(),
            browser_engine: "chrome".into(),
            bound_route_id: bound_route,
            last_exit_ip: None,
            last_exit_country: None,
            status: CleanProfileStatus::Active,
            created_at: now_unix,
            last_opened_at: None,
            warmup_started_at: None,
            launchpad_step: 1,
            completed_checklist: Vec::new(),
            post_payment_quarantine: None,
        });
        if next.clean_room.active_profile_id.is_none() {
            next.clean_room.active_profile_id = Some(profile_id);
        }
        created_clean_room = Some(cr.create_profile_name.clone());
    }

    let mut guard_paired = false;
    if pair_guard && bundle.guard_pairing_code.is_some() {
        if next.v42.guard_bridge.endpoint_url.trim().is_empty() {
            next.v42.guard_bridge.endpoint_url = api_base.to_string();
        }
        if next.v42.guard_bridge.device_label.trim().is_empty() {
            next.v42.guard_bridge.device_label = default_device_label();
        }
        if let Some(token) = guard_device_token.filter(|t| !t.trim().is_empty()) {
            next.v42.guard_bridge.device_token_enc = Some(token);
            next.v42.guard_bridge.enabled = true;
            guard_paired = true;
        }
    }

    next.sync_legacy_mirror();
    Ok((next, added_routes, created_clean_room, guard_paired))
}

pub fn default_device_label() -> String {
    if cfg!(target_os = "macos") {
        "macOS Desktop"
    } else if cfg!(target_os = "windows") {
        "Windows Desktop"
    } else {
        "Linux Desktop"
    }
    .to_string()
}
fn rollback_path(data_dir: &Path) -> PathBuf {
    data_dir.join(SETUP_BUNDLE_ROLLBACK_FILE)
}
pub fn save_setup_bundle_rollback(
    data_dir: &Path,
    code: &str,
    bundle_id: &str,
    previous_state: &AppStateData,
    now_unix: u64,
) -> Result<(), String> {
    let snap = SetupBundleRollbackSnapshot {
        created_at: now_unix,
        code: code.to_string(),
        bundle_id: bundle_id.to_string(),
        previous_state: previous_state.clone(),
    };
    let json = serde_json::to_string_pretty(&snap).map_err(|e| e.to_string())?;
    write_private_file(&rollback_path(data_dir), json.as_bytes())
}
pub async fn rollback_last_setup_bundle_in(
    data_dir: &Path,
    state: &AppState,
) -> Result<SetupBundleRollbackResult, String> {
    let path = rollback_path(data_dir);
    let raw = fs::read_to_string(&path)
        .map_err(|_| "Точка отката кода настройки не найдена.".to_string())?;
    let snap: SetupBundleRollbackSnapshot = serde_json::from_str(&raw)
        .map_err(|_| "Файл отката кода настройки повреждён.".to_string())?;
    state
        .replace_data_and_save(snap.previous_state)
        .await
        .map_err(|e| e.to_string())?;
    let _ = fs::remove_file(&path);
    Ok(SetupBundleRollbackResult {
        ok: true,
        code: snap.code,
        bundle_id: snap.bundle_id,
        message: "Настройки, действовавшие до применения кода, восстановлены.".to_string(),
    })
}
