//! Layer 0 foundational primitives with zero dependencies on `tauri`, `commands`, `tray`,
//! `app`, `proxy`, `sysproxy`, `auditor`, or `state`.

pub mod bin_radar;
pub mod catalog_manifest;
pub mod claude_hidden_radar;
pub mod client_signals;
pub mod context_teleport;
pub mod context_teleport_agents;
mod context_teleport_redact;
pub mod country;
pub mod deep_link;
pub mod net_safety;
pub mod payment_advisor;
mod payment_advisor_scenarios;
pub mod pair_bundle;
pub mod pair_crypto;
pub mod preflight;
pub mod preset;
pub mod pro_token;
pub mod providers_manifest;
pub mod redact;
pub mod plan_roi;
pub mod reset_radar;
pub mod sanctions;
pub mod sanitize;
pub mod sanitize_rules;
pub mod setup_bundle;
mod setup_bundle_validate;
pub mod shutdown;
pub mod supporter;
pub mod timing;
