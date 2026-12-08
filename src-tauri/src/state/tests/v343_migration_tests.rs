use crate::state::schema::{AppStateData, PopupPosition};
use crate::state::schema_v4::ClaudeTelemetryProfile;

/// Representative `state.json` written by Zastava v3.4.3 (no v4.0.0 fields).
const V343_STATE_JSON: &str = r#"{
  "schema_version": 3,
  "pinned_ips": {
    "anthropic": "185.10.10.1",
    "openai": "45.88.12.34"
  },
  "strict_pinning_enabled": true,
  "ip_history": {
    "anthropic": [
      {"ip": "185.10.10.1", "country_code": "NL", "asn": 20473, "timestamp": 1764000000}
    ]
  },
  "session_allowed_providers": ["anthropic"],
  "blocked_providers": [],
  "routes": [
    {
      "id": "nl-key-1",
      "label": "NL Key",
      "entries": [
        {
          "proto": "socks5",
          "host": "185.10.10.2",
          "port": 1080,
          "username": "alice",
          "password": "s3cret"
        }
      ],
      "raw_key": "socks5://alice:s3cret@185.10.10.2:1080#NL Key"
    }
  ],
  "provider_routes": {
    "anthropic": "nl-key-1"
  },
  "profile_route_id": "nl-key-1",
  "synced_ai_timezone": "Europe/Amsterdam",
  "sync_ai_tz_enabled": true,
  "keep_system_tz_on_exit": true,
  "auto_update_enabled": true,
  "autostart_enabled": true,
  "interception_behavior": "ask_popup",
  "popup_position": "top_center",
  "clean_room": {
    "profiles": [
      {
        "id": "room-1",
        "label": "Work Claude",
        "provider": "anthropic",
        "browser_engine": "chrome",
        "bound_route_id": "nl-key-1",
        "created_at": 1764000000
      }
    ],
    "active_profile_id": "room-1"
  },
  "v33": {
    "ai_dna_hide_vpn": true,
    "star_prompt_dismissed": false
  }
}"#;

#[test]
fn v343_config_deserializes_to_v4_without_losing_settings() {
    let data: AppStateData =
        serde_json::from_str(V343_STATE_JSON).expect("v3.4.3 state must parse");

    // Existing v3.4.3 fields preserved
    assert_eq!(
        data.pinned_ips.get("anthropic").map(String::as_str),
        Some("185.10.10.1")
    );
    assert_eq!(
        data.pinned_ips.get("openai").map(String::as_str),
        Some("45.88.12.34")
    );
    assert!(data.strict_pinning_enabled);
    assert_eq!(data.routes.len(), 1);
    assert_eq!(data.routes[0].id, "nl-key-1");
    assert_eq!(
        data.provider_routes.get("anthropic").map(String::as_str),
        Some("nl-key-1")
    );
    assert_eq!(data.profile_route_id.as_deref(), Some("nl-key-1"));
    assert_eq!(data.synced_ai_timezone.as_deref(), Some("Europe/Amsterdam"));
    assert!(data.sync_ai_tz_enabled);
    assert!(data.keep_system_tz_on_exit);
    assert!(data.autostart_enabled);
    assert_eq!(data.popup_position, PopupPosition::TopCenter);
    assert_eq!(data.clean_room.profiles.len(), 1);
    assert_eq!(data.clean_room.profiles[0].label, "Work Claude");
    assert_eq!(data.clean_room.active_profile_id.as_deref(), Some("room-1"));
    assert!(data.v33.ai_dna_hide_vpn);

    // New v4.0.0 fields receive safe defaults
    assert!(!data.proxy_perplexity());
    assert_eq!(data.claude_telemetry().profile, ClaudeTelemetryProfile::Off);
    assert!(data.claude_telemetry().include_shell_env);
    assert_eq!(data.home_tz(), None);
    assert_eq!(data.bunker_disk_limit_mb(), None);
    assert!(!data.editor_tz());
    assert!(!data.v4.split_vpn);
}
