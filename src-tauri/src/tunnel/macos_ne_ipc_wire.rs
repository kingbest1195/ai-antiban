//! Wire protocol types, path helpers, and session token management for macOS NE IPC.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

use super::backend::{TunnelError, TunnelFuture};

pub const DEFAULT_NE_IPC_TIMEOUT: Duration = Duration::from_secs(3);
pub const DEFAULT_NE_HOST_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(unix)]
pub(super) const MAX_IPC_LINE_BYTES: usize = 64 * 1024;
pub const NE_CONTROL_SOCK_FILE: &str = "ne-control.sock";
pub const NE_CONTROL_SECRET_FILE: &str = "ne-control.secret";
pub const NE_HOST_BINARY_NAME: &str = "zastava-ne-host";

/// Default directory for macOS NE IPC artifacts: `~/Library/Application Support/Zastava/tunnel`.
pub fn default_ne_control_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home).join("Library/Application Support/Zastava/tunnel");
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home).join(".zastava/tunnel");
    }
    std::env::temp_dir().join("zastava-ne-tunnel")
}

pub fn default_ne_socket_path() -> PathBuf {
    default_ne_control_dir().join(NE_CONTROL_SOCK_FILE)
}

pub fn ne_secret_path_for_socket(socket_path: &Path) -> PathBuf {
    socket_path.with_file_name(NE_CONTROL_SECRET_FILE)
}

/// Parameters passed to [`MacOsNeController::start_ne`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeStartParams {
    pub mixed_port: u16,
    pub dns_port: Option<u16>,
    pub tunnel_mode: String,
    pub excluded_cidrs: Vec<String>,
    pub dns_servers: Vec<String>,
    pub mtu: u16,
}

/// IPC requests sent from Rust to the Swift `NEPacketTunnelProvider` controller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NeControlRequest {
    Start {
        session_token: String,
        mixed_port: u16,
        #[serde(default)]
        dns_port: Option<u16>,
        tunnel_mode: String,
        excluded_cidrs: Vec<String>,
        dns_servers: Vec<String>,
        mtu: u16,
    },
    Stop {
        session_token: String,
    },
    Status {
        session_token: String,
    },
}

/// IPC responses returned by the Swift `NEPacketTunnelProvider` controller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NeControlResponse {
    Started {
        utun_interface: String,
    },
    Stopped,
    Status {
        running: bool,
        utun_interface: Option<String>,
        approval_required: bool,
    },
    ApprovalRequired {
        message: String,
    },
    Error {
        code: String,
        message: String,
    },
}

impl NeControlResponse {
    pub fn is_unavailable(&self) -> bool {
        matches!(self, Self::Error { code, .. } if code == "unavailable")
    }
}

/// Async control port for the macOS `NEPacketTunnelProvider` System Extension.
pub trait MacOsNeController: Send + Sync {
    fn start_ne<'a>(
        &'a self,
        params: NeStartParams,
    ) -> TunnelFuture<'a, Result<NeControlResponse, TunnelError>>;
    fn stop_ne<'a>(&'a self) -> TunnelFuture<'a, Result<NeControlResponse, TunnelError>>;
    fn status_ne<'a>(&'a self) -> TunnelFuture<'a, Result<NeControlResponse, TunnelError>>;
}

pub(super) fn unavailable_response(message: &str) -> NeControlResponse {
    NeControlResponse::Error {
        code: "unavailable".to_string(),
        message: message.to_string(),
    }
}

/// Resolves `zastava-ne-host` in `sidecar_dir` (`Contents/MacOS`) or sibling `../MacOS/`.
pub fn resolve_ne_host_path(sidecar_dir: &Path) -> PathBuf {
    let direct = sidecar_dir.join(NE_HOST_BINARY_NAME);
    if direct.is_file() {
        return direct;
    }
    sidecar_dir
        .parent()
        .map(|p| p.join("MacOS").join(NE_HOST_BINARY_NAME))
        .filter(|p| p.is_file())
        .unwrap_or(direct)
}

pub(super) fn generate_ne_session_token() -> Result<String, TunnelError> {
    let mut random_bytes = [0u8; 32];
    SystemRandom::new().fill(&mut random_bytes).map_err(|_| {
        TunnelError::Io(std::io::Error::other("CSPRNG failure generating NE token"))
    })?;
    let mut token = String::with_capacity(64);
    for b in random_bytes {
        token.push_str(&format!("{b:02x}"));
    }
    Ok(token)
}

/// Loads `secret_path` if present and non-empty, or creates a `0600` 32-byte (64-hex-char) secret.
pub fn ensure_ne_session_token(secret_path: &Path) -> Result<String, TunnelError> {
    if let Ok(existing) = fs::read_to_string(secret_path)
        && !existing.trim().is_empty()
    {
        return Ok(existing.trim().to_string());
    }
    if let Some(parent) = secret_path.parent() {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    let token = generate_ne_session_token()?;
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(secret_path)?;
    f.write_all(token.as_bytes())?;
    f.sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(secret_path, fs::Permissions::from_mode(0o600));
    }
    Ok(token)
}
