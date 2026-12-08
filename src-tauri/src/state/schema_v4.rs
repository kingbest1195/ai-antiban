//! Schema v4.0 state structs: opt-in Perplexity routing, Claude telemetry privacy, and v4 flags.

use serde::{Deserialize, Serialize};

/// Protection profile for Claude Code / Claude Desktop telemetry suppression.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ClaudeTelemetryProfile {
    #[default]
    Off,
    Safe,
    Strict,
}

impl ClaudeTelemetryProfile {
    pub fn is_active(self) -> bool {
        self != Self::Off
    }
}

fn default_true() -> bool {
    true
}

/// Persistent state for the 1-click Claude Telemetry Privacy feature (§9).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClaudeTelemetryState {
    #[serde(default)]
    pub profile: ClaudeTelemetryProfile,
    #[serde(default)]
    pub applied_at_unix: Option<u64>,
    /// When enabled, use `Strict` ("Максимальная тишина") instead of `Safe` ("Безопасная тишина").
    #[serde(default)]
    pub strict_mode: bool,
    /// Write `# >>> Zastava Claude Privacy >>>` block to macOS shell profiles (`~/.zshrc`, `~/.bash_profile`).
    #[serde(default = "default_true")]
    pub include_shell_env: bool,
}

impl Default for ClaudeTelemetryState {
    fn default() -> Self {
        Self {
            profile: ClaudeTelemetryProfile::Off,
            applied_at_unix: None,
            strict_mode: false,
            include_shell_env: true,
        }
    }
}

/// Persistent v4.0 preferences embedded in `AppStateData`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct V4State {
    /// Route Perplexity / Comet hosts (`perplexity.ai`, `pplx.ai`) through PAC/proxy (opt-in).
    #[serde(default)]
    pub proxy_perplexity: bool,
    /// Persistent Claude telemetry privacy profile & timestamp (§9).
    #[serde(default)]
    pub claude_telemetry: ClaudeTelemetryState,
    /// User's original ("home") IANA timezone preserved across OS timezone sync (tray clock & restore).
    #[serde(default)]
    pub home_tz: Option<String>,
    /// Optional v4 override for Data Bunker disk limit (MB).
    #[serde(default)]
    pub bunker_disk_limit_mb: Option<u64>,
    /// Sync timezone & locale into code editors (v4 Settings).
    #[serde(default)]
    pub editor_tz: bool,
    /// Split VPN routing mode (v4 Settings).
    #[serde(default)]
    pub split_vpn: bool,
}

impl super::schema::PopupPosition {
    /// Maps a 0..=3 corner index (`0` = TopRight, `1` = TopLeft, `2` = BottomRight, `3` = BottomLeft).
    pub fn from_corner_index(idx: u8) -> Self {
        match idx {
            1 => Self::TopLeft,
            2 => Self::BottomRight,
            3 => Self::BottomLeft,
            _ => Self::TopRight,
        }
    }

    pub fn corner_index(self) -> u8 {
        match self {
            Self::TopRight | Self::TopCenter => 0,
            Self::TopLeft => 1,
            Self::BottomRight => 2,
            Self::BottomLeft => 3,
        }
    }
}

impl super::schema::AppStateData {
    /// Whether `perplexity.ai` / `pplx.ai` opt-in proxying is enabled.
    pub fn proxy_perplexity(&self) -> bool {
        self.v4.proxy_perplexity
    }

    /// Current Claude telemetry privacy state.
    pub fn claude_telemetry(&self) -> &ClaudeTelemetryState {
        &self.v4.claude_telemetry
    }

    /// Saved original ("home") IANA timezone, if captured.
    pub fn home_tz(&self) -> Option<&str> {
        self.v4.home_tz.as_deref()
    }

    /// Optional Data Bunker disk limit override in MB.
    pub fn bunker_disk_limit_mb(&self) -> Option<u64> {
        self.v4.bunker_disk_limit_mb
    }

    /// Whether editor timezone sync preference is enabled in v4 settings.
    pub fn editor_tz(&self) -> bool {
        self.v4.editor_tz
    }

    /// Whether split VPN preference is enabled in v4 settings.
    pub fn split_vpn(&self) -> bool {
        self.v4.split_vpn
    }
}
