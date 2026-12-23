//! Layer 2 SHA-256 sidecar integrity verifier using `ring::digest::SHA256`.
//!
//! Guards against binary tampering and silent antivirus quarantine (e.g. Windows Defender
//! removing `mihomo` or `wintun.dll` from the application directory).

use std::fs::File;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use ring::digest::{Context, SHA256};

use super::backend::TunnelError;

const READ_BUF_SIZE: usize = 64 * 1024;

/// Optional build-time pinned SHA-256 hex digest for the bundled `mihomo` sidecar binary.
pub const EMBEDDED_MIHOMO_SHA256: Option<&str> = option_env!("ZASTAVA_MIHOMO_SHA256");

/// Optional build-time pinned SHA-256 hex digest for bundled `wintun.dll`.
pub const EMBEDDED_WINTUN_SHA256: Option<&str> = option_env!("ZASTAVA_WINTUN_SHA256");

/// Manifest describing the sidecar binary (and optional `wintun.dll`) to verify before spawn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SidecarManifestEntry {
    pub binary_path: PathBuf,
    pub expected_sha256: String,
    pub optional_wintun: Option<(PathBuf, String)>,
}

/// Verified SHA-256 digests returned by [`verify_sidecar_integrity`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SidecarIntegrityReport {
    pub binary_sha256: String,
    pub wintun_sha256: Option<String>,
}

/// Validates and lowercases a 64-character hex SHA-256 digest string.
pub fn normalize_sha256_hex(raw: &str) -> Result<String, TunnelError> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(TunnelError::InvalidConfig(
            "expected a 64-character hexadecimal SHA-256 digest".to_string(),
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Computes the lowercase hex SHA-256 digest of `path` using `ring::digest::SHA256`.
/// Returns [`TunnelError::SidecarQuarantined`] when the file is missing.
pub fn sha256_file_hex(path: &Path) -> Result<String, TunnelError> {
    let mut file = File::open(path).map_err(|err| match err.kind() {
        ErrorKind::NotFound => TunnelError::SidecarQuarantined(format!(
            "sidecar artifact missing or quarantined: {}",
            path.display()
        )),
        ErrorKind::PermissionDenied => TunnelError::SidecarQuarantined(format!(
            "sidecar artifact blocked by OS permissions/AV: {}",
            path.display()
        )),
        _ => TunnelError::Io(err),
    })?;

    let metadata = file.metadata().map_err(TunnelError::Io)?;
    if !metadata.is_file() {
        return Err(TunnelError::SidecarQuarantined(format!(
            "sidecar path is not a regular file: {}",
            path.display()
        )));
    }

    let mut ctx = Context::new(&SHA256);
    let mut buf = vec![0u8; READ_BUF_SIZE];
    loop {
        let read = file.read(&mut buf).map_err(TunnelError::Io)?;
        if read == 0 {
            break;
        }
        ctx.update(&buf[..read]);
    }
    let digest = ctx.finish();
    Ok(hex_encode_lower(digest.as_ref()))
}

/// Verifies that `path` exists and matches `expected_hex` (SHA-256).
pub fn verify_file_sha256(path: &Path, expected_hex: &str) -> Result<String, TunnelError> {
    let expected = normalize_sha256_hex(expected_hex)?;
    let actual = sha256_file_hex(path)?;
    if !constant_time_eq(actual.as_bytes(), expected.as_bytes()) {
        return Err(TunnelError::IntegrityFailed(format!(
            "SHA-256 mismatch for {}: expected {}..., got {}...",
            path.display(),
            &expected[..12],
            &actual[..12]
        )));
    }
    Ok(actual)
}

/// Verifies the sidecar binary (and optional `wintun.dll`) against pinned manifest hashes.
pub fn verify_sidecar_integrity(
    manifest: &SidecarManifestEntry,
) -> Result<SidecarIntegrityReport, TunnelError> {
    let binary_sha256 = verify_file_sha256(&manifest.binary_path, &manifest.expected_sha256)?;
    let wintun_sha256 = match &manifest.optional_wintun {
        Some((wintun_path, expected_wintun)) => {
            Some(verify_file_sha256(wintun_path, expected_wintun)?)
        }
        None => None,
    };
    Ok(SidecarIntegrityReport {
        binary_sha256,
        wintun_sha256,
    })
}

fn hex_encode_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
