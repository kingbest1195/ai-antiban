//! Tauri command handlers, grouped by domain. Registered in `app::run()` via `generate_handler!`.

pub mod agent_hygiene;
pub mod ai_dna;
pub mod antigravity_shield;
pub mod audit;
pub mod autostart;
pub mod bunker;
pub mod claude;
pub mod claude_telemetry;
pub mod clean_room;
pub mod client_signals;
pub mod coverage;
pub mod crash_test;
pub mod deeplink;
pub mod domains;
pub mod error_fmt;
pub mod guard_bridge;
pub mod interception;
pub mod pair;
mod pair_builder;
pub mod payment;
pub mod preflight;
pub mod pro;
pub mod quota_cockpit;
pub mod restart_ai_app;
pub mod restart_app;
pub mod routes;
pub mod routes_sub;
pub mod setup_bundle;
pub mod setup_bundle_merge;
pub mod sos;
pub mod startup_proof;
pub mod state_v3;
pub mod support;
pub mod supporter;
pub mod sysproxy;
pub mod tray_window;
pub mod tunnel;
pub mod tunnel_import;
pub mod tunnel_lifecycle;
pub mod tunnel_routing;
pub mod updates;
pub mod upstream;

use crate::state;

pub type AppContext = state::AppState;
