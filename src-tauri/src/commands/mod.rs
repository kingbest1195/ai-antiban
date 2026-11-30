//! Tauri command handlers, grouped by domain. Registered in `app::run()` via `generate_handler!`.

pub mod ai_dna;
pub mod audit;
pub mod autostart;
pub mod bunker;
pub mod claude;
pub mod clean_room;
pub mod coverage;
pub mod crash_test;
pub mod deeplink;
pub mod domains;
pub mod interception;
pub mod payment;
pub mod restart_ai_app;
pub mod restart_app;
pub mod routes;
pub mod routes_sub;
pub mod sos;
pub mod startup_proof;
pub mod state_v3;
pub mod supporter;
pub mod sysproxy;
pub mod updates;
pub mod upstream;

use crate::state;

pub type AppContext = state::AppState;
