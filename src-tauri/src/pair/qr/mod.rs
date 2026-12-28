//! Pure-Rust ISO/IEC 18004 QR encoder (Byte mode, versions 1..=40, EC levels Low/Medium)
//! plus `ZSTV2:` animated multi-frame QR framing for pairing payloads > 1.5 KiB.

pub mod frames;
mod matrix;
mod rs_ec;
mod svg;

#[cfg(test)]
#[path = "qr_tests.rs"]
mod tests;

pub use frames::{
    DEFAULT_ZSTV2_CHUNK_CHARS, MAX_ZSTV2_CHUNK_CHARS, MIN_ZSTV2_CHUNK_CHARS, ZSTV2_PREFIX,
    decode_zstv2_frames, encode_zstv2_frames,
};
pub use matrix::QrMatrix;
pub use rs_ec::QrErrorLevel;
pub use svg::{DEFAULT_QUIET_ZONE, render_qr_svg};

/// Encodes raw `data` bytes into the smallest QR matrix that fits at error correction level `ec`.
pub fn encode_qr_matrix(data: &[u8], ec: QrErrorLevel) -> Result<QrMatrix, String> {
    let version = rs_ec::select_version(data.len(), ec)?;
    let codewords = rs_ec::encode_codewords(data, version, ec)?;
    Ok(matrix::build_qr_matrix(version, ec, &codewords))
}

/// Encodes raw `data` bytes into a self-contained SVG QR code with the default 4-module quiet zone.
pub fn encode_qr_svg(data: &[u8], ec: QrErrorLevel) -> Result<String, String> {
    let qr = encode_qr_matrix(data, ec)?;
    Ok(render_qr_svg(&qr, DEFAULT_QUIET_ZONE))
}
