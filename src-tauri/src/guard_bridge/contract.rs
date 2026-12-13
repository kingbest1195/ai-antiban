//! Strict Zero-Leak JSON contract types matching `zastava-bot` (`/guard/*`, Wave F1/F2).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GuardBridgeStatus {
    pub enabled: bool,
    pub connected: bool,
    pub device_label: String,
    pub endpoint_url: String,
    pub last_ack_at: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GuardRouteSummary {
    pub id: String,
    pub label: String,
    pub country: Option<String>,
    pub is_default: bool,
}

/// Internal Zero-Leak summary used for local unit checks and computing telemetry fields.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GuardStatusSnapshot {
    pub connected: bool,
    pub device_label: String,
    pub manual_killswitch: bool,
    pub paused: bool,
    pub active_route_id: Option<String>,
    pub active_route_label: Option<String>,
    pub protection_score: u8,
    pub zero_leak_streak_days: u32,
    pub blocked_leaks_count: u32,
    pub routes: Vec<GuardRouteSummary>,
}

/// Exact Pydantic-compatible body for `POST /guard/heartbeat` (`extra="forbid"` on server).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GuardHeartbeatPayload {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_route_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_route_label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route_kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_routes_summary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quarantine_profiles_count: Option<u32>,
    pub killswitch_active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protection_score: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zero_leak_streak_days: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uptime_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tunnel_healthy: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
}

/// All 9 remote commands supported by Wave F1/F2 `GET /guard/poll`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardCommandKind {
    SwitchRoute { route_id: Option<String> },
    SwitchProviderRoute { provider: String, route: String },
    EnableKillswitch,
    StatusSnapshot,
    RestartAiApp { app: String },
    CreateBunkerBackup,
    ExportTeleportPrompt,
    GatewayFeed,
    PreflightCheck,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardPolledCommand {
    pub id: u64,
    pub kind: GuardCommandKind,
}

/// Allowed flat keys for `GuardAckRequest.result` (`_ALLOWED_ACK_RESULT_KEYS` on server).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct GuardAckResult {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route_label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route_kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub killswitch_active: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zero_leak_streak_days: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uptime_minutes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_routes_summary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gateway_feed_lines: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup_path_label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub teleport_summary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preflight_verdict: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub restarted_app: Option<String>,
}

/// Exact Pydantic-compatible body for `POST /guard/ack` (`extra="forbid"` on server).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GuardAckPayload {
    pub command_id: u64,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<GuardAckResult>,
}

/// Exact Pydantic-compatible body for `POST /guard/quarantine` (`extra="forbid"` on server).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GuardQuarantinePayload {
    pub action: String,
    pub profile_label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
}

fn extract_str_arg(
    args_obj: Option<&serde_json::Map<String, serde_json::Value>>,
    cmd_obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Option<String> {
    args_obj
        .and_then(|m| m.get(key))
        .or_else(|| cmd_obj.get(key))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
}

/// Parses `GET /guard/poll` JSON (`{"command": null}` or `{"command": {"id": 123, ...}}`,
/// and also tolerates flat `{"id": 123, "command": "..."}`).
pub fn parse_polled_command(bytes: &[u8]) -> Result<Option<GuardPolledCommand>, String> {
    if bytes.is_empty() {
        return Ok(None);
    }
    let val: serde_json::Value = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    let Some(top_obj) = val.as_object() else {
        return Ok(None);
    };
    let cmd_obj = match top_obj.get("command") {
        Some(serde_json::Value::Null) => return Ok(None),
        Some(serde_json::Value::Object(inner)) => inner,
        Some(serde_json::Value::String(_)) => top_obj,
        _ => return Ok(None),
    };
    let Some(cmd_name) = cmd_obj
        .get("command")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };
    let id = match cmd_obj.get("id").or_else(|| cmd_obj.get("command_id")) {
        Some(serde_json::Value::Number(n)) => n
            .as_u64()
            .filter(|&v| v >= 1)
            .ok_or_else(|| "Некорректный числовой идентификатор команды".to_string())?,
        Some(serde_json::Value::String(s)) => s
            .trim()
            .parse::<u64>()
            .ok()
            .filter(|&v| v >= 1)
            .ok_or_else(|| "Некорректный идентификатор команды".to_string())?,
        _ => return Err("Команда без числового идентификатора".to_string()),
    };
    let args_obj = match cmd_obj.get("args").or_else(|| cmd_obj.get("args_json")) {
        Some(serde_json::Value::Object(map)) => Some(map.clone()),
        Some(serde_json::Value::String(s)) => {
            serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(s).ok()
        }
        _ => None,
    };
    let kind = match cmd_name {
        "switch_route" => GuardCommandKind::SwitchRoute {
            route_id: extract_str_arg(args_obj.as_ref(), cmd_obj, "route_id"),
        },
        "switch_provider_route" => GuardCommandKind::SwitchProviderRoute {
            provider: extract_str_arg(args_obj.as_ref(), cmd_obj, "provider").unwrap_or_default(),
            route: extract_str_arg(args_obj.as_ref(), cmd_obj, "route").unwrap_or_default(),
        },
        "enable_killswitch" => GuardCommandKind::EnableKillswitch,
        "status_snapshot" => GuardCommandKind::StatusSnapshot,
        "restart_ai_app" => GuardCommandKind::RestartAiApp {
            app: extract_str_arg(args_obj.as_ref(), cmd_obj, "app").unwrap_or_default(),
        },
        "create_bunker_backup" => GuardCommandKind::CreateBunkerBackup,
        "export_teleport_prompt" => GuardCommandKind::ExportTeleportPrompt,
        "gateway_feed" => GuardCommandKind::GatewayFeed,
        "preflight_check" => GuardCommandKind::PreflightCheck,
        other => return Err(format!("Неизвестная команда: {other}")),
    };
    Ok(Some(GuardPolledCommand { id, kind }))
}
