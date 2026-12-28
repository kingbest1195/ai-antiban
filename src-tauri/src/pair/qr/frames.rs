//! Deterministic animated QR framing (`ZSTV2:<index>/<total>:<crc32_hex>:<b64u_chunk>`).

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use flate2::Crc;

use crate::core::pair_bundle::PairBundleError;

/// Protocol prefix for animated multi-frame QR payloads.
pub const ZSTV2_PREFIX: &str = "ZSTV2:";
/// Default base64url chunk length per frame (spec range: `400..=600`).
pub const DEFAULT_ZSTV2_CHUNK_CHARS: usize = 500;
/// Minimum allowed base64url chunk length per frame.
pub const MIN_ZSTV2_CHUNK_CHARS: usize = 400;
/// Maximum allowed base64url chunk length per frame.
pub const MAX_ZSTV2_CHUNK_CHARS: usize = 600;

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = Crc::new();
    crc.update(bytes);
    crc.sum()
}

fn is_lower_hex8(s: &str) -> bool {
    s.len() == 8
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Splits `zlib_bytes` into ordered `ZSTV2:<index>/<total>:<crc32_hex>:<b64u_chunk>` frames.
///
/// `index` is 1-based (`1..=total`). `crc32_hex` is the IEEE CRC-32 of the full `zlib_bytes`
/// formatted as exactly 8 lowercase hex characters. `chunk_chars` must be in `400..=600`.
pub fn encode_zstv2_frames(
    zlib_bytes: &[u8],
    chunk_chars: usize,
) -> Result<Vec<String>, PairBundleError> {
    if zlib_bytes.is_empty() {
        return Err(PairBundleError::InvalidField("zstv2 payload is empty"));
    }
    if !(MIN_ZSTV2_CHUNK_CHARS..=MAX_ZSTV2_CHUNK_CHARS).contains(&chunk_chars) {
        return Err(PairBundleError::InvalidField(
            "zstv2 chunk_chars must be in 400..=600",
        ));
    }

    let b64 = URL_SAFE_NO_PAD.encode(zlib_bytes);
    let crc_hex = format!("{:08x}", crc32_ieee(zlib_bytes));
    let chunks: Vec<&str> = b64
        .as_bytes()
        .chunks(chunk_chars)
        .map(|slice| std::str::from_utf8(slice).expect("base64url is pure ASCII"))
        .collect();
    let total = chunks.len();

    Ok(chunks
        .into_iter()
        .enumerate()
        .map(|(i, chunk)| format!("{ZSTV2_PREFIX}{}/{total}:{crc_hex}:{chunk}", i + 1))
        .collect())
}

/// Reassembles `ZSTV2:` frames received in any order and verifies completeness and CRC-32.
pub fn decode_zstv2_frames(frames: &[String]) -> Result<Vec<u8>, PairBundleError> {
    if frames.is_empty() {
        return Err(PairBundleError::InvalidField("zstv2 frames list is empty"));
    }

    let mut expected_total: Option<usize> = None;
    let mut expected_crc: Option<&str> = None;
    let mut chunks: BTreeMap<usize, &str> = BTreeMap::new();

    for frame in frames {
        let rest = frame
            .strip_prefix(ZSTV2_PREFIX)
            .ok_or(PairBundleError::InvalidField("zstv2 missing prefix"))?;
        let mut parts = rest.splitn(3, ':');
        let idx_part = parts
            .next()
            .ok_or(PairBundleError::InvalidField("zstv2 missing index/total"))?;
        let crc_part = parts
            .next()
            .ok_or(PairBundleError::InvalidField("zstv2 missing crc32"))?;
        let chunk_part = parts
            .next()
            .ok_or(PairBundleError::InvalidField("zstv2 missing chunk"))?;

        if chunk_part.is_empty() || chunk_part.contains(':') {
            return Err(PairBundleError::InvalidField("zstv2 invalid chunk"));
        }
        if !is_lower_hex8(crc_part) {
            return Err(PairBundleError::InvalidField("zstv2 invalid crc32 hex"));
        }

        let (idx_s, total_s) = idx_part
            .split_once('/')
            .ok_or(PairBundleError::InvalidField("zstv2 invalid index/total"))?;
        let index: usize = idx_s
            .parse()
            .map_err(|_| PairBundleError::InvalidField("zstv2 invalid index"))?;
        let total: usize = total_s
            .parse()
            .map_err(|_| PairBundleError::InvalidField("zstv2 invalid total"))?;

        if total == 0 || index == 0 || index > total {
            return Err(PairBundleError::InvalidField(
                "zstv2 index out of 1..=total range",
            ));
        }

        match expected_total {
            None => expected_total = Some(total),
            Some(prev) if prev != total => {
                return Err(PairBundleError::InvalidField("zstv2 mismatched total"));
            }
            Some(_) => {}
        }
        match expected_crc {
            None => expected_crc = Some(crc_part),
            Some(prev) if prev != crc_part => {
                return Err(PairBundleError::InvalidField("zstv2 mismatched crc32"));
            }
            Some(_) => {}
        }

        if let Some(existing) = chunks.insert(index, chunk_part)
            && existing != chunk_part
        {
            return Err(PairBundleError::InvalidField(
                "zstv2 conflicting duplicate frame",
            ));
        }
    }

    let total = expected_total.ok_or(PairBundleError::InvalidField("zstv2 missing total"))?;
    let crc_hex = expected_crc.ok_or(PairBundleError::InvalidField("zstv2 missing crc32"))?;
    if chunks.len() != total {
        return Err(PairBundleError::InvalidField("zstv2 incomplete frame set"));
    }

    let mut combined = String::new();
    for idx in 1..=total {
        let part = chunks
            .get(&idx)
            .ok_or(PairBundleError::InvalidField("zstv2 missing frame index"))?;
        combined.push_str(part);
    }

    let decoded = URL_SAFE_NO_PAD
        .decode(combined.as_bytes())
        .map_err(|_| PairBundleError::InvalidBase64("zstv2_payload"))?;

    let actual_crc = format!("{:08x}", crc32_ieee(&decoded));
    if actual_crc != crc_hex {
        return Err(PairBundleError::InvalidField("zstv2 crc32 mismatch"));
    }

    Ok(decoded)
}
