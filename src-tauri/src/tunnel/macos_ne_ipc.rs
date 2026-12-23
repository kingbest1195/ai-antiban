//! JSON-over-Unix-Socket IPC contract between Rust [`AppleNeTunnelBackend`] and the
//! Swift `NEPacketTunnelProvider` System Extension (`Stage 3` macOS).
//!
//! Wire framing: newline-delimited UTF-8 JSON (`\n` terminated), authenticated via a
//! `session_token` stored in a `0600` file `ne-control.secret` next to `ne-control.sock`.
//! All requests/responses use `#[serde(tag = "type", rename_all = "snake_case")]`.

#[cfg(unix)]
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::backend::{TunnelError, TunnelFuture};
#[cfg(unix)]
use super::macos_ne_ipc_wire::MAX_IPC_LINE_BYTES;
pub use super::macos_ne_ipc_wire::{
    DEFAULT_NE_HOST_TIMEOUT, DEFAULT_NE_IPC_TIMEOUT, MacOsNeController, NE_CONTROL_SECRET_FILE,
    NE_CONTROL_SOCK_FILE, NE_HOST_BINARY_NAME, NeControlRequest, NeControlResponse, NeStartParams,
    default_ne_control_dir, default_ne_socket_path, ensure_ne_session_token,
    ne_secret_path_for_socket, resolve_ne_host_path,
};
use super::macos_ne_ipc_wire::{generate_ne_session_token, unavailable_response};

/// Production [`MacOsNeController`] over a local Unix domain socket (`0600`) with a 3s timeout.
#[derive(Debug, Clone)]
pub struct UnixSocketNeController {
    socket_path: PathBuf,
    secret_path: PathBuf,
    timeout: Duration,
}

impl Default for UnixSocketNeController {
    fn default() -> Self {
        Self::new_default()
    }
}

impl UnixSocketNeController {
    pub fn new_default() -> Self {
        Self::new_with_socket_path(default_ne_socket_path())
    }

    pub fn new_with_socket_path(socket_path: PathBuf) -> Self {
        let secret_path = ne_secret_path_for_socket(&socket_path);
        Self {
            socket_path,
            secret_path,
            timeout: DEFAULT_NE_IPC_TIMEOUT,
        }
    }

    pub fn with_secret_path(mut self, secret_path: PathBuf) -> Self {
        self.secret_path = secret_path;
        self
    }
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout.max(Duration::from_millis(50));
        self
    }
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }
    pub fn secret_path(&self) -> &Path {
        &self.secret_path
    }
    pub fn ensure_session_token(&self) -> Result<String, TunnelError> {
        ensure_ne_session_token(&self.secret_path)
    }

    async fn send_request(&self, req: NeControlRequest) -> Result<NeControlResponse, TunnelError> {
        #[cfg(unix)]
        {
            self.send_request_unix(req).await
        }
        #[cfg(not(unix))]
        {
            let _ = req;
            Ok(unavailable_response(
                "macOS NetworkExtension Unix socket IPC is unavailable on this platform",
            ))
        }
    }

    #[cfg(unix)]
    async fn send_request_unix(
        &self,
        req: NeControlRequest,
    ) -> Result<NeControlResponse, TunnelError> {
        use std::io::ErrorKind;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixStream;

        match fs::symlink_metadata(&self.socket_path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(TunnelError::InvalidConfig(format!(
                    "refusing symlinked NE control socket: {}",
                    self.socket_path.display()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Ok(unavailable_response(&format!(
                    "NE control socket not ready at {}",
                    self.socket_path.display()
                )));
            }
            Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                return Ok(NeControlResponse::ApprovalRequired {
                    message: format!(
                        "System Extension requires approval or permission ({})",
                        self.socket_path.display()
                    ),
                });
            }
            Err(e) => return Err(TunnelError::Io(e)),
        }

        let mut payload = serde_json::to_vec(&req).map_err(|e| {
            TunnelError::InvalidConfig(format!("failed to encode NE IPC request: {e}"))
        })?;
        payload.push(b'\n');

        let socket_path = self.socket_path.clone();
        let io_fut = async move {
            let stream = UnixStream::connect(&socket_path).await?;
            let (reader, mut writer) = stream.into_split();
            writer.write_all(&payload).await?;
            writer.flush().await?;
            let mut buf_reader = BufReader::new(reader);
            let mut line = Vec::with_capacity(256);
            loop {
                let available = buf_reader.fill_buf().await?;
                if available.is_empty() {
                    break;
                }
                let (take, done) = match available.iter().position(|&b| b == b'\n') {
                    Some(pos) => (pos + 1, true),
                    None => (available.len(), false),
                };
                if line.len() + take > MAX_IPC_LINE_BYTES {
                    return Err(std::io::Error::new(
                        ErrorKind::InvalidData,
                        "NE IPC response exceeded 64 KiB limit",
                    ));
                }
                line.extend_from_slice(&available[..take]);
                buf_reader.consume(take);
                if done {
                    break;
                }
            }
            Ok::<Vec<u8>, std::io::Error>(line)
        };

        let raw = match tokio::time::timeout(self.timeout, io_fut).await {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(e))
                if matches!(
                    e.kind(),
                    ErrorKind::NotFound | ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset
                ) =>
            {
                return Ok(unavailable_response(&format!(
                    "NE System Extension unavailable: {e}"
                )));
            }
            Ok(Err(e)) if e.kind() == ErrorKind::PermissionDenied => {
                return Ok(NeControlResponse::ApprovalRequired {
                    message: format!("NE System Extension permission required: {e}"),
                });
            }
            Ok(Err(e)) => return Err(TunnelError::Io(e)),
            Err(_) => {
                return Ok(unavailable_response(&format!(
                    "NE IPC request timed out after {}ms",
                    self.timeout.as_millis()
                )));
            }
        };
        if raw.is_empty() {
            return Ok(unavailable_response(
                "NE control socket closed without a response",
            ));
        }
        serde_json::from_slice::<NeControlResponse>(&raw)
            .map_err(|e| TunnelError::InvalidConfig(format!("invalid NE IPC response JSON: {e}")))
    }
}

impl MacOsNeController for UnixSocketNeController {
    fn start_ne<'a>(
        &'a self,
        params: NeStartParams,
    ) -> TunnelFuture<'a, Result<NeControlResponse, TunnelError>> {
        Box::pin(async move {
            let token = self.ensure_session_token()?;
            self.send_request(NeControlRequest::Start {
                session_token: token,
                mixed_port: params.mixed_port,
                tunnel_mode: params.tunnel_mode,
                excluded_cidrs: params.excluded_cidrs,
                dns_servers: params.dns_servers,
                mtu: params.mtu,
            })
            .await
        })
    }

    fn stop_ne<'a>(&'a self) -> TunnelFuture<'a, Result<NeControlResponse, TunnelError>> {
        Box::pin(async move {
            let token = self.ensure_session_token()?;
            self.send_request(NeControlRequest::Stop {
                session_token: token,
            })
            .await
        })
    }

    fn status_ne<'a>(&'a self) -> TunnelFuture<'a, Result<NeControlResponse, TunnelError>> {
        Box::pin(async move {
            let token = self.ensure_session_token()?;
            self.send_request(NeControlRequest::Status {
                session_token: token,
            })
            .await
        })
    }
}

/// Production [`MacOsNeController`] spawning `Contents/MacOS/zastava-ne-host` (stdin/stdout JSON,
/// 10s timeout) using Apple `OSSystemExtensionManager` + `NETunnelProviderManager` XPC.
#[derive(Debug, Clone)]
pub struct ZastavaNeHostController {
    host_path: PathBuf,
    timeout: Duration,
}

impl ZastavaNeHostController {
    pub fn new(host_path: PathBuf) -> Self {
        Self {
            host_path,
            timeout: DEFAULT_NE_HOST_TIMEOUT,
        }
    }
    pub fn for_exe_dir(sidecar_dir: &Path) -> Self {
        Self::new(resolve_ne_host_path(sidecar_dir))
    }
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout.max(Duration::from_millis(50));
        self
    }
    pub fn host_path(&self) -> &Path {
        &self.host_path
    }

    async fn send_request(&self, req: NeControlRequest) -> Result<NeControlResponse, TunnelError> {
        #[cfg(unix)]
        {
            self.send_request_unix(req).await
        }
        #[cfg(not(unix))]
        {
            let _ = req;
            Ok(unavailable_response(
                "zastava-ne-host is only available on macOS",
            ))
        }
    }

    #[cfg(unix)]
    async fn send_request_unix(
        &self,
        req: NeControlRequest,
    ) -> Result<NeControlResponse, TunnelError> {
        use std::io::ErrorKind;
        use std::process::Stdio;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::process::Command;

        match fs::symlink_metadata(&self.host_path) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(TunnelError::InvalidConfig(format!(
                    "refusing symlinked NE host helper: {}",
                    self.host_path.display()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Ok(unavailable_response(&format!(
                    "NE host helper not found at {}",
                    self.host_path.display()
                )));
            }
            Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                return Ok(NeControlResponse::ApprovalRequired {
                    message: format!(
                        "NE host helper permission required ({})",
                        self.host_path.display()
                    ),
                });
            }
            Err(e) => return Err(TunnelError::Io(e)),
        }
        let mut payload = serde_json::to_vec(&req).map_err(|e| {
            TunnelError::InvalidConfig(format!("failed to encode NE host request: {e}"))
        })?;
        payload.push(b'\n');
        let mut child = match Command::new(&self.host_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
        {
            Ok(c) => c,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Ok(unavailable_response(&format!(
                    "NE host helper not found at {}",
                    self.host_path.display()
                )));
            }
            Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                return Ok(NeControlResponse::ApprovalRequired {
                    message: format!(
                        "NE host helper permission required ({})",
                        self.host_path.display()
                    ),
                });
            }
            Err(e) => return Err(TunnelError::Io(e)),
        };
        let io_fut = async {
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(&payload).await?;
                stdin.flush().await?;
            }
            let stdout = child
                .stdout
                .take()
                .ok_or_else(|| std::io::Error::other("missing NE host stdout"))?;
            let stderr = child
                .stderr
                .take()
                .ok_or_else(|| std::io::Error::other("missing NE host stderr"))?;
            let (mut out_buf, mut err_buf) = (Vec::with_capacity(256), Vec::new());
            let (mut out_r, mut err_r) = (
                stdout.take((MAX_IPC_LINE_BYTES + 1) as u64),
                stderr.take(4096),
            );
            let (r_out, _) = tokio::join!(
                out_r.read_to_end(&mut out_buf),
                err_r.read_to_end(&mut err_buf)
            );
            r_out?;
            if out_buf.len() > MAX_IPC_LINE_BYTES {
                return Err(std::io::Error::new(
                    ErrorKind::InvalidData,
                    "NE host response exceeded 64 KiB limit",
                ));
            }
            Ok::<_, std::io::Error>((out_buf, err_buf, child.wait().await?))
        };
        let (out_buf, err_buf, status) = match tokio::time::timeout(self.timeout, io_fut).await {
            Ok(Ok(res)) => res,
            Ok(Err(e)) => return Err(TunnelError::Io(e)),
            Err(_) => {
                let _ = child.kill().await;
                return Ok(unavailable_response(&format!(
                    "zastava-ne-host timed out after {}ms",
                    self.timeout.as_millis()
                )));
            }
        };
        let Some(line) = out_buf
            .split(|&b| b == b'\n')
            .find(|l| !l.iter().all(|b| b.is_ascii_whitespace()))
        else {
            let err_msg = String::from_utf8_lossy(&err_buf).trim().to_string();
            let detail = if err_msg.is_empty() {
                format!("exit {status}")
            } else {
                format!("exit {status}: {err_msg}")
            };
            return Ok(unavailable_response(&format!(
                "zastava-ne-host returned no response ({detail})"
            )));
        };
        serde_json::from_slice::<NeControlResponse>(line)
            .map_err(|e| TunnelError::InvalidConfig(format!("invalid NE host response JSON: {e}")))
    }
}

impl MacOsNeController for ZastavaNeHostController {
    fn start_ne<'a>(
        &'a self,
        params: NeStartParams,
    ) -> TunnelFuture<'a, Result<NeControlResponse, TunnelError>> {
        Box::pin(async move {
            self.send_request(NeControlRequest::Start {
                session_token: generate_ne_session_token()?,
                mixed_port: params.mixed_port,
                tunnel_mode: params.tunnel_mode,
                excluded_cidrs: params.excluded_cidrs,
                dns_servers: params.dns_servers,
                mtu: params.mtu,
            })
            .await
        })
    }
    fn stop_ne<'a>(&'a self) -> TunnelFuture<'a, Result<NeControlResponse, TunnelError>> {
        Box::pin(async move {
            self.send_request(NeControlRequest::Stop {
                session_token: generate_ne_session_token()?,
            })
            .await
        })
    }
    fn status_ne<'a>(&'a self) -> TunnelFuture<'a, Result<NeControlResponse, TunnelError>> {
        Box::pin(async move {
            self.send_request(NeControlRequest::Status {
                session_token: generate_ne_session_token()?,
            })
            .await
        })
    }
}

#[cfg(any(test, feature = "test-support"))]
pub use super::fakes::FakeMacOsNeController;
