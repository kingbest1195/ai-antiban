//! IPC contracts between Rust [`AppleNeTunnelBackend`] and macOS `NEPacketTunnelProvider`:
//! `UnixSocketNeController`, `ZastavaNeHostController`, and `InProcessNeHostController`.

#[cfg(unix)]
use std::ffi::{CStr, CString};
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

pub const NE_HOST_DYLIB_NAME: &str = "libzastava_ne_host.dylib";
pub const NE_HOST_DYLIB_EXEC_PATH: &str = "@executable_path/../Frameworks/libzastava_ne_host.dylib";

/// Resolves `libzastava_ne_host.dylib` in `sidecar_dir`, sibling `../Frameworks/`, or `@executable_path`.
pub fn resolve_ne_host_dylib_path(sidecar_dir: &Path) -> PathBuf {
    let direct = sidecar_dir.join(NE_HOST_DYLIB_NAME);
    if path_exists(&direct) {
        return direct;
    }
    sidecar_dir
        .parent()
        .map(|p| p.join("Frameworks").join(NE_HOST_DYLIB_NAME))
        .filter(|p| path_exists(p))
        .unwrap_or_else(|| PathBuf::from(NE_HOST_DYLIB_EXEC_PATH))
}

fn path_exists(path: &Path) -> bool {
    #[cfg(unix)]
    {
        fs::symlink_metadata(path).is_ok()
    }
    #[cfg(not(unix))]
    {
        path.exists()
    }
}

#[cfg(unix)]
fn check_non_symlink(path: &Path, label: &str) -> Result<Option<NeControlResponse>, TunnelError> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => Err(TunnelError::InvalidConfig(format!(
            "refusing symlinked {label}: {}",
            path.display()
        ))),
        Ok(_) => Ok(None),
        Err(e) => map_io_access_err(e, path, label).map(Some),
    }
}

#[cfg(unix)]
fn map_io_access_err(
    e: std::io::Error,
    path: &Path,
    label: &str,
) -> Result<NeControlResponse, TunnelError> {
    use std::io::ErrorKind;
    match e.kind() {
        ErrorKind::NotFound => Ok(unavailable_response(&format!(
            "{label} not found at {}",
            path.display()
        ))),
        ErrorKind::PermissionDenied => Ok(NeControlResponse::ApprovalRequired {
            message: format!("{label} permission required ({})", path.display()),
        }),
        _ => Err(TunnelError::Io(e)),
    }
}

#[cfg(unix)]
fn decode_bounded_response(bytes: &[u8], label: &str) -> Result<NeControlResponse, TunnelError> {
    if bytes.len() > MAX_IPC_LINE_BYTES {
        return Err(TunnelError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{label} exceeded 64 KiB limit"),
        )));
    }
    serde_json::from_slice(bytes)
        .map_err(|e| TunnelError::InvalidConfig(format!("invalid {label} JSON: {e}")))
}

macro_rules! impl_ne_controller {
    ($ty:ty, $tok:ident) => {
        impl MacOsNeController for $ty {
            fn start_ne<'a>(
                &'a self,
                p: NeStartParams,
            ) -> TunnelFuture<'a, Result<NeControlResponse, TunnelError>> {
                Box::pin(async move {
                    self.send_request(NeControlRequest::Start {
                        session_token: self.$tok()?,
                        mixed_port: p.mixed_port,
                        dns_port: p.dns_port,
                        tunnel_mode: p.tunnel_mode,
                        excluded_cidrs: p.excluded_cidrs,
                        dns_servers: p.dns_servers,
                        mtu: p.mtu,
                    })
                    .await
                })
            }
            fn stop_ne<'a>(&'a self) -> TunnelFuture<'a, Result<NeControlResponse, TunnelError>> {
                Box::pin(async move {
                    self.send_request(NeControlRequest::Stop {
                        session_token: self.$tok()?,
                    })
                    .await
                })
            }
            fn status_ne<'a>(&'a self) -> TunnelFuture<'a, Result<NeControlResponse, TunnelError>> {
                Box::pin(async move {
                    self.send_request(NeControlRequest::Status {
                        session_token: self.$tok()?,
                    })
                    .await
                })
            }
        }
    };
}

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
        Self {
            secret_path: ne_secret_path_for_socket(&socket_path),
            socket_path,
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
        #[cfg(not(unix))]
        {
            let _ = req;
            return Ok(unavailable_response("macOS NE Unix socket IPC unavailable"));
        }
        #[cfg(unix)]
        {
            use std::io::ErrorKind;
            use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
            use tokio::net::UnixStream;

            if let Some(early) = check_non_symlink(&self.socket_path, "NE control socket")? {
                return Ok(early);
            }
            let mut payload = serde_json::to_vec(&req)
                .map_err(|e| TunnelError::InvalidConfig(format!("encode NE IPC: {e}")))?;
            payload.push(b'\n');
            let socket_path = self.socket_path.clone();
            let io_fut = async move {
                let (reader, mut writer) = UnixStream::connect(&socket_path).await?.into_split();
                writer.write_all(&payload).await?;
                writer.flush().await?;
                let (mut br, mut line) = (BufReader::new(reader), Vec::with_capacity(256));
                loop {
                    let avail = br.fill_buf().await?;
                    if avail.is_empty() {
                        break;
                    }
                    let take = avail
                        .iter()
                        .position(|&b| b == b'\n')
                        .map_or(avail.len(), |p| p + 1);
                    if line.len() + take > MAX_IPC_LINE_BYTES {
                        return Err(std::io::Error::new(
                            ErrorKind::InvalidData,
                            "NE IPC response exceeded 64 KiB limit",
                        ));
                    }
                    line.extend_from_slice(&avail[..take]);
                    br.consume(take);
                    if line.ends_with(b"\n") {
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
                        ErrorKind::NotFound
                            | ErrorKind::ConnectionRefused
                            | ErrorKind::ConnectionReset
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
            decode_bounded_response(&raw, "NE IPC response")
        }
    }
}

impl_ne_controller!(UnixSocketNeController, ensure_session_token);

/// Legacy [`MacOsNeController`] spawning `Contents/MacOS/zastava-ne-host` (stdin/stdout JSON).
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
    fn gen_token(&self) -> Result<String, TunnelError> {
        generate_ne_session_token()
    }

    async fn send_request(&self, req: NeControlRequest) -> Result<NeControlResponse, TunnelError> {
        #[cfg(not(unix))]
        {
            let _ = req;
            return Ok(unavailable_response("zastava-ne-host is macOS-only"));
        }
        #[cfg(unix)]
        {
            use std::process::Stdio;
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            use tokio::process::Command;

            if let Some(early) = check_non_symlink(&self.host_path, "NE host helper")? {
                return Ok(early);
            }
            let mut payload = serde_json::to_vec(&req)
                .map_err(|e| TunnelError::InvalidConfig(format!("encode NE host: {e}")))?;
            payload.push(b'\n');
            let mut child = match Command::new(&self.host_path)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()
            {
                Ok(c) => c,
                Err(e) => return map_io_access_err(e, &self.host_path, "NE host helper"),
            };
            let io_fut = async {
                if let Some(mut stdin) = child.stdin.take() {
                    stdin.write_all(&payload).await?;
                    stdin.flush().await?;
                }
                let out_pipe = child
                    .stdout
                    .take()
                    .ok_or_else(|| std::io::Error::other("missing NE host stdout"))?;
                let err_pipe = child
                    .stderr
                    .take()
                    .ok_or_else(|| std::io::Error::other("missing NE host stderr"))?;
                let (mut out_buf, mut err_buf) = (Vec::with_capacity(256), Vec::new());
                let (mut out_r, mut err_r) = (
                    out_pipe.take((MAX_IPC_LINE_BYTES + 1) as u64),
                    err_pipe.take(4096),
                );
                let (r_out, _) = tokio::join!(
                    out_r.read_to_end(&mut out_buf),
                    err_r.read_to_end(&mut err_buf)
                );
                r_out?;
                Ok::<_, std::io::Error>((out_buf, err_buf, child.wait().await?))
            };
            let (out_buf, err_buf, status) = match tokio::time::timeout(self.timeout, io_fut).await
            {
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
            decode_bounded_response(line, "NE host response")
        }
    }
}

impl_ne_controller!(ZastavaNeHostController, gen_token);

/// Production [`MacOsNeController`] loading `libzastava_ne_host.dylib` in-process via
/// `dlopen` + `dlsym` inside `tokio::task::spawn_blocking` (never on the main thread).
#[derive(Debug, Clone)]
pub struct InProcessNeHostController {
    dylib_path: PathBuf,
    timeout: Duration,
}

impl Default for InProcessNeHostController {
    fn default() -> Self {
        Self::new(PathBuf::from(NE_HOST_DYLIB_EXEC_PATH))
    }
}

impl InProcessNeHostController {
    pub fn new(dylib_path: PathBuf) -> Self {
        Self {
            dylib_path,
            timeout: DEFAULT_NE_HOST_TIMEOUT,
        }
    }
    pub fn for_exe_dir(sidecar_dir: &Path) -> Self {
        Self::new(resolve_ne_host_dylib_path(sidecar_dir))
    }
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout.max(Duration::from_millis(50));
        self
    }
    pub fn dylib_path(&self) -> &Path {
        &self.dylib_path
    }
    fn gen_token(&self) -> Result<String, TunnelError> {
        generate_ne_session_token()
    }

    async fn send_request(&self, req: NeControlRequest) -> Result<NeControlResponse, TunnelError> {
        #[cfg(not(unix))]
        {
            let _ = req;
            return Ok(unavailable_response(
                "libzastava_ne_host.dylib is macOS-only",
            ));
        }
        #[cfg(unix)]
        {
            if !self.dylib_path.to_string_lossy().starts_with('@')
                && let Some(early) = check_non_symlink(&self.dylib_path, "NE host dylib")?
            {
                return Ok(early);
            }
            let payload = serde_json::to_string(&req)
                .map_err(|e| TunnelError::InvalidConfig(format!("encode NE host: {e}")))?;
            let c_req = CString::new(payload)
                .map_err(|e| TunnelError::InvalidConfig(format!("NE request NUL: {e}")))?;
            let (dylib_path, timeout_ms) = (
                self.dylib_path.clone(),
                self.timeout.as_millis().clamp(50, u32::MAX as u128) as u32,
            );
            tokio::task::spawn_blocking(move || {
                invoke_dylib_request(&dylib_path, &c_req, timeout_ms)
            })
            .await
            .map_err(|e| TunnelError::Io(std::io::Error::other(format!("NE task: {e}"))))?
        }
    }
}

#[cfg(unix)]
fn invoke_dylib_request(
    dylib_path: &Path,
    c_req: &CStr,
    timeout_ms: u32,
) -> Result<NeControlResponse, TunnelError> {
    use std::os::unix::ffi::OsStrExt;
    type ReqFn = unsafe extern "C" fn(*const libc::c_char, u32) -> *mut libc::c_char;
    type FreeFn = unsafe extern "C" fn(*mut libc::c_char);

    let c_path = CString::new(dylib_path.as_os_str().as_bytes())
        .map_err(|e| TunnelError::InvalidConfig(format!("NE dylib path NUL: {e}")))?;
    let handle = unsafe { libc::dlopen(c_path.as_ptr(), libc::RTLD_LAZY | libc::RTLD_LOCAL) };
    if handle.is_null() {
        let p = unsafe { libc::dlerror() };
        let err = if p.is_null() {
            "unknown dlopen error".into()
        } else {
            unsafe { CStr::from_ptr(p) }.to_string_lossy()
        };
        return Ok(unavailable_response(&format!(
            "failed to load NE host dylib {}: {err}",
            dylib_path.display()
        )));
    }
    let req_sym = unsafe { libc::dlsym(handle, c"zastava_ne_request_json".as_ptr()) };
    let free_sym = unsafe { libc::dlsym(handle, c"zastava_ne_free_string".as_ptr()) };
    if req_sym.is_null() || free_sym.is_null() {
        unsafe { libc::dlclose(handle) };
        return Ok(unavailable_response(&format!(
            "NE host dylib {} missing C-ABI symbols",
            dylib_path.display()
        )));
    }
    let (req_fn, free_fn) = unsafe {
        (
            std::mem::transmute::<*mut libc::c_void, ReqFn>(req_sym),
            std::mem::transmute::<*mut libc::c_void, FreeFn>(free_sym),
        )
    };
    let out_ptr = unsafe { req_fn(c_req.as_ptr(), timeout_ms) };
    if out_ptr.is_null() {
        unsafe { libc::dlclose(handle) };
        return Ok(unavailable_response(
            "zastava_ne_request_json returned null",
        ));
    }
    let bytes = unsafe { CStr::from_ptr(out_ptr).to_bytes().to_vec() };
    unsafe {
        free_fn(out_ptr);
        libc::dlclose(handle);
    }
    decode_bounded_response(&bytes, "NE host response")
}

impl_ne_controller!(InProcessNeHostController, gen_token);

#[cfg(any(test, feature = "test-support"))]
pub use super::fakes::FakeMacOsNeController;
