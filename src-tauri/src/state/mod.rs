//! Application state facade, re-exporting schema, persistence, stats, pinning, routes,
//! exceptions, and settings.

pub mod ai_dna;
mod antigravity_migration;
mod cooldown;
mod exceptions;
mod migration;
mod persistence;
mod pinning;
mod routes;
mod schema;
mod schema_defaults;
mod schema_v3;
pub mod schema_v33;
pub mod schema_v4;
pub mod schema_v42;
pub mod schema_v43;
pub mod schema_v50;
pub mod schema_v51;
mod settings;
mod stats;
mod v51;

#[cfg(all(test, unix))]
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::{RwLock, watch};

use crate::routing::RouteHealthRegistry;
#[cfg(test)]
use crate::routing::{DIRECT_ROUTE_ID, RouteSelection, select_route, select_route_id};

pub use ai_dna::{
    AI_DNA_STATS_FILE_NAME, AiDnaStore, AiRhythmDay, AiRhythmStats, AiRhythmSummary,
    ProductUsageItem, classify_ai_product, classify_ai_product_with_hint,
};
pub use cooldown::{COOLDOWN_OVERRIDE_REQUIRED_PREFIX, format_cooldown_override_error};
pub(crate) use exceptions::normalize_ip_str;
pub use persistence::init_app_state;
pub use pinning::{ip_history_key_for_selection, ip_history_scope_key};
pub use schema::{
    AppStateData, BunkerSettings, CURRENT_SCHEMA_VERSION, CleanProfileStatus, CleanRoomProfile,
    CleanRoomState, CliMode, DEFAULT_BUNKER_INTERVAL_HOURS, DEFAULT_BUNKER_RETENTION_COUNT,
    DEFAULT_IP_CHANGE_COOLDOWN_SECS, InterceptionBehavior, IpHistoryEntry, KNOWN_PROVIDERS,
    MAX_HISTORY_ENTRIES_PER_PROVIDER, PROVIDER_ANTHROPIC, PROVIDER_ANTIGRAVITY, PROVIDER_GEMINI,
    PROVIDER_OPENAI, PersonaSelfCheck, PopupPosition, PostPaymentQuarantine, STATE_FILE_NAME,
    STATE_V1_BACKUP_NAME, STATE_V2_BACKUP_NAME, StateError, UpstreamProxyConfig,
};
pub use schema_v4::{ClaudeTelemetryProfile, ClaudeTelemetryState, V4State};
pub use schema_v33::{ActivePresetState, SupporterState, V33State};
pub use schema_v42::{CleanRoomV42Settings, GuardBridgeState, SurvivalStats, V42State};
pub use schema_v43::{
    AgentConfigPin, ClaudeJsonlCacheEntry, ClaudeJsonlUsageSummary, LastQuotaAlertsState,
    OptInProviderKeyRef, ProEntitlementState, ProEntitlementStatus, ProviderQuotaSnapshot,
    QuotaApiKeysState, QuotaCockpitCacheState, V43State,
};
pub use schema_v50::{
    CoreTunnelMode, CoreTunnelTransportMode, CustomRoutingRule, FailoverPolicy, GeoSourceConfig,
    GeoSourcePreset, RoutingPresets, RoutingRuleAction, RoutingRuleType, TunnelRoutingConfig,
    V50State, parse_network_port_pattern, sanitize_rule_remark, validate_custom_rule,
    validate_geo_source_config,
};
pub use schema_v51::{ResetRadarPendingEntry, V51State};
pub use stats::{
    GatewayStatsSnapshot, GatewayStatsTracker, MAX_RECENT_EVENTS, RecentGatewayEvent, TunnelGuard,
};

/// Thread-safe wrapper for persistent application state.
pub type AppContext = AppState;

#[derive(Debug, Clone)]
pub struct AppState {
    inner: Arc<RwLock<AppStateData>>,
    storage_path: Option<PathBuf>,
    save_lock: Arc<tokio::sync::Mutex<()>>,
    stats: Arc<GatewayStatsTracker>,
    route_health: Arc<RouteHealthRegistry>,
    /// Routing generation: bumped by every change that can alter which route a provider uses (or
    /// the route itself). Established tunnels watch it and re-check their provider's selection.
    routing_gen: Arc<watch::Sender<u64>>,
}

#[cfg(test)]
#[path = "tests/mod.rs"]
mod tests;
