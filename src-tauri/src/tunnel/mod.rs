//! Zastava v5.0 Core Tunnel Engine (`Layer 2`).
//!
//! Houses the universal key/subscription parser, Outline `ss://?prefix=` loopback TCP forwarder,
//! YAML-injection-proof `mihomo` configuration compiler, SHA-256 sidecar integrity verifier,
//! loopback Clash REST API client, `TunnelBackend` / `MihomoSidecarManager`, and `F3` auto-failover.

pub mod backend;
pub mod clash_api;
mod clash_api_sync;
pub mod compile_mihomo;
mod compile_mihomo_ai_rules;
mod compile_mihomo_presets;
mod compile_mihomo_proxies;
mod compile_mihomo_rules;
pub mod failover;
pub mod geo_assets;
pub mod integrity;
pub mod macos_ne_backend;
pub mod macos_ne_ipc;
mod macos_ne_ipc_wire;
mod macos_ne_routes;
mod macos_ne_watchdog;
#[cfg(target_os = "macos")]
mod macos_signing_ffi;
pub mod macos_signing_gate;
pub mod network_refresh;
pub mod os_bypass_presets;
pub mod outline_prefix;
pub mod parser;
pub mod profile_library;
pub mod profile_store;
pub mod routing_import;
mod routing_import_lint;
pub mod sidecar;
mod sidecar_core;
mod sidecar_core_helpers;
mod sidecar_ops;
mod sidecar_setup;
mod unix_orphan;
mod unix_proc_path;
pub mod win_dns_journal;
pub mod win_dns_recovery;
pub mod wintun_backend;
mod wintun_elevation;
mod wintun_helper_cli;
mod wintun_helper_ops;

pub use backend::{
    DEFAULT_AI_RESET_HOSTS, FailClosedSnapshot, NoopDnsJournal, TunnelActiveBackend, TunnelBackend,
    TunnelCapabilities, TunnelChannelStatus, TunnelConfig, TunnelDnsJournalPort, TunnelError,
    TunnelFuture, TunnelLifecycleState, TunnelStatus, default_ai_reset_hosts,
};
pub use clash_api::{ClashApiClient, ClashGroupStatus, patch_tun_enabled_sync};
pub use compile_mihomo::{
    CompileInputs, CompiledMihomoConfig, MihomoCompileOptions, compile_mihomo,
};
pub(crate) use compile_mihomo_rules::collect_route_bypass_ips;
pub use failover::{
    DEFAULT_HEALTHCHECK_URL, FALLBACK_HEALTHCHECK_URL, FailoverChainPlan, FailoverTier,
    HEALTHCHECK_URLS, PRO_FAILOVER_INTERVAL_SECS, build_failover_chain,
    build_failover_chain_for_config, build_failover_chain_with_exits,
    build_failover_proxy_group_json, classify_node_tier, resolve_channel_status,
};
pub use geo_assets::{
    GEOIP_DOWNLOAD_URL, GEOIP_FILE_NAME, GEOSITE_DOWNLOAD_URL, GEOSITE_FILE_NAME,
    GeoAssetsAvailability, GeoAssetsStatusDto, IRAN_GEOIP_DOWNLOAD_URL, IRAN_GEOSITE_DOWNLOAD_URL,
    LOYALSOLDIER_GEOIP_DOWNLOAD_URL, LOYALSOLDIER_GEOSITE_DOWNLOAD_URL, MAX_GEO_DB_BYTES,
    MIN_GEO_DB_BYTES, RUNETFREEDOM_GEOIP_DOWNLOAD_URL, RUNETFREEDOM_GEOSITE_DOWNLOAD_URL,
    V2FLY_GEOIP_DOWNLOAD_URL, V2FLY_GEOSITE_DOWNLOAD_URL, download_geo_assets,
    download_geo_assets_for_source, download_geo_assets_from_urls, geo_assets_status,
    geo_assets_status_with_source, import_local_geo_asset, inspect_geo_dir, is_valid_geo_dat,
    resolve_geo_source_urls, sync_geo_assets_into_runtime_dir,
};
pub use integrity::{
    EMBEDDED_MIHOMO_SHA256, EMBEDDED_WINTUN_SHA256, SidecarIntegrityReport, SidecarManifestEntry,
    normalize_sha256_hex, sha256_file_hex, verify_file_sha256, verify_sidecar_integrity,
};
pub use macos_ne_backend::{
    AppleNeTunnelBackend, build_ne_excluded_cidrs, build_ne_excluded_cidrs_with_resolved,
};
pub use macos_ne_ipc::{
    DEFAULT_NE_IPC_TIMEOUT, MacOsNeController, NE_CONTROL_SECRET_FILE, NE_CONTROL_SOCK_FILE,
    NeControlRequest, NeControlResponse, NeStartParams, UnixSocketNeController,
    default_ne_control_dir, default_ne_socket_path, ensure_ne_session_token,
    ne_secret_path_for_socket,
};
pub use outline_prefix::OutlinePrefixForwarder;
pub use parser::sub_fetch::{
    fetch_subscription_profile, fetch_subscription_profile_with_client,
    validate_public_subscription_url,
};
pub use parser::{
    AmneziaWgOptions, ParsedProfile, ParsedProxyNode, ParsedUpstreamProfile, ProxyProtocol,
    RealityOptions, SecurityKind, SubscriptionUserInfo, TransportKind, TunnelParseError,
    XhttpOptions, parse_profile,
};
pub use profile_library::{
    MergedLibraryNode, PROFILES_LIBRARY_FILE_NAME, PROFILES_LIBRARY_VERSION, TunnelProfile,
    TunnelProfilesLibrary, infer_profile_kind, load_profiles_library, merge_library_nodes,
    now_unix_secs_u64, profiles_library_path, save_profiles_library,
};
pub use profile_store::{
    PersistedTunnelProfile, active_mixed_port_addr, active_profile_path, active_tunnel_node,
    cleanup_tunnel_on_uninstall, is_tunnel_fail_closed, load_active_profile,
    notify_tunnel_fail_closed_resume, notify_tunnel_fail_closed_suspend, record_sidecar_sha256,
    register_tunnel_runtime_hooks, save_active_profile, set_active_mixed_port,
    set_active_tunnel_node, shutdown_tunnel_on_exit, sync_active_mixed_port_from_status,
    verify_and_read_sidecar_sha256,
};
pub use routing_import::{
    ImportRoutingResultDto, ParsedExternalRouting, merge_imported_routing_rules,
    normalize_geoip_tag, normalize_rule_dedup_pattern, parse_external_routing_rules,
};
pub use sidecar::{
    MihomoSidecarManager, fail_closed_snapshot_from, platform_tun_capabilities,
    platform_tun_capabilities_in_dir, windows_tun_capabilities_in_dir_with_hashes,
};
pub use sidecar_ops::{recover_stale_dns_journal_on_start, recover_stale_dns_journal_with};
pub use win_dns_journal::{
    DNS_JOURNAL_FILE_NAME, DnsAdapterOps, DnsJournalSnapshot, InterfaceDnsSnapshot,
    Win32DnsAdapterOps, WindowsDnsJournal, dns_journal_path,
};
pub use wintun_backend::{
    DefaultSidecarLauncher, ElevationAdapter, ElevationOutcome, TunnelProcessLauncher,
    Win32ElevationAdapter, WinTunBackend, WinTunStartOutcome,
};
pub use wintun_helper_ops::{
    mihomo_wintun_log_path, read_mihomo_wintun_log_head_and_tail,
    read_mihomo_wintun_log_head_and_tail_in, read_mihomo_wintun_log_tail,
    read_mihomo_wintun_log_tail_in,
};

#[cfg(test)]
mod geo_assets_tests;
#[cfg(test)]
mod profile_library_tests;
#[cfg(test)]
mod routing_import_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_bypass;
#[cfg(test)]
mod tests_bypass_v513;
#[cfg(test)]
mod tests_v514;
#[cfg(test)]
mod wave45b_tests;

#[cfg(any(test, feature = "test-support"))]
pub mod fakes;
