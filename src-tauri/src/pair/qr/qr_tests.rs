use super::frames::{
    DEFAULT_ZSTV2_CHUNK_CHARS, ZSTV2_PREFIX, decode_zstv2_frames, encode_zstv2_frames,
};
use super::matrix::{
    alignment_positions, apply_mask, build_template, format_info_bits, version_info_bits,
};
use super::rs_ec::{block_spec, byte_count_bits, rs_generator, rs_remainder};
use super::{
    DEFAULT_QUIET_ZONE, QrErrorLevel, QrMatrix, encode_qr_matrix, encode_qr_svg, render_qr_svg,
};

fn assert_finder_at(qr: &QrMatrix, ox: usize, oy: usize) {
    for dy in 0..7 {
        for dx in 0..7 {
            let on_border = dx == 0 || dx == 6 || dy == 0 || dy == 6;
            let in_center = (2..=4).contains(&dx) && (2..=4).contains(&dy);
            let expected = on_border || in_center;
            assert_eq!(
                qr.get(ox + dx, oy + dy),
                expected,
                "finder mismatch at ({}, {}) for origin ({ox}, {oy})",
                ox + dx,
                oy + dy
            );
        }
    }
}

fn read_format_bits_copy1(qr: &QrMatrix) -> u32 {
    let mut bits = 0u32;
    for i in 0..=5 {
        bits |= u32::from(qr.get(8, i)) << i;
    }
    bits |= u32::from(qr.get(8, 7)) << 6;
    bits |= u32::from(qr.get(8, 8)) << 7;
    bits |= u32::from(qr.get(7, 8)) << 8;
    for i in 9..15 {
        bits |= u32::from(qr.get(14 - i, 8)) << i;
    }
    bits
}

fn read_format_bits_copy2(qr: &QrMatrix) -> u32 {
    let mut bits = 0u32;
    for i in 0..8 {
        bits |= u32::from(qr.get(qr.size - 1 - i, 8)) << i;
    }
    for i in 8..15 {
        bits |= u32::from(qr.get(8, qr.size - 15 + i)) << i;
    }
    bits
}

/// Independent decoder verification: checks both format copies, recovers mask & EC,
/// extracts zigzag codewords, de-interleaves RS blocks, verifies RS syndromes == 0,
/// and decodes the original Byte-mode payload byte-for-byte.
fn decode_and_verify(qr: &QrMatrix, expected_ec: QrErrorLevel) -> Vec<u8> {
    let fmt1 = read_format_bits_copy1(qr);
    let fmt2 = read_format_bits_copy2(qr);
    assert_eq!(fmt1, fmt2, "format info copies must match");

    let mut matched = None;
    for mask in 0u8..8 {
        if format_info_bits(expected_ec, mask) == fmt1 {
            matched = Some(mask);
            break;
        }
    }
    let mask = matched.expect("format info must match expected EC level and mask 0..=7");

    let (size, _tpl, is_func) = build_template(qr.version);
    assert_eq!(size, qr.size);

    let mut unmasked = qr.modules.clone();
    apply_mask(size, &mut unmasked, &is_func, mask);

    let spec = block_spec(qr.version, expected_ec);
    let mut cw = vec![0u8; spec.total_codewords];
    let total_bits = spec.total_codewords * 8;
    let mut bit_idx = 0usize;
    let mut right = size as isize - 1;
    while right >= 1 {
        if right == 6 {
            right = 5;
        }
        let upward = (((right + 1) as usize) & 2) == 0;
        for vert in 0..size {
            let y = if upward { size - 1 - vert } else { vert };
            for j in 0..2 {
                let x = (right - j) as usize;
                let idx = y * size + x;
                if !is_func[idx] && bit_idx < total_bits {
                    if unmasked[idx] {
                        cw[bit_idx >> 3] |= 1 << (7 - (bit_idx & 7));
                    }
                    bit_idx += 1;
                }
            }
        }
        right -= 2;
    }
    assert_eq!(bit_idx, total_bits);

    // De-interleave data and EC blocks.
    let mut data_blocks: Vec<Vec<u8>> = (0..spec.num_blocks)
        .map(|b| {
            let cap = if b < spec.g1_blocks {
                spec.g1_data
            } else {
                spec.g2_data
            };
            Vec::with_capacity(cap)
        })
        .collect();

    let mut pos = 0usize;
    let max_data_len = if spec.g2_blocks > 0 {
        spec.g2_data
    } else {
        spec.g1_data
    };
    for i in 0..max_data_len {
        for (b, blk) in data_blocks.iter_mut().enumerate() {
            let target_len = if b < spec.g1_blocks {
                spec.g1_data
            } else {
                spec.g2_data
            };
            if i < target_len {
                blk.push(cw[pos]);
                pos += 1;
            }
        }
    }

    let mut ec_blocks: Vec<Vec<u8>> = (0..spec.num_blocks)
        .map(|_| Vec::with_capacity(spec.ec_per_block))
        .collect();
    for _ in 0..spec.ec_per_block {
        for blk in &mut ec_blocks {
            blk.push(cw[pos]);
            pos += 1;
        }
    }
    assert_eq!(pos, spec.total_codewords);

    // Verify Reed–Solomon syndrome == 0 for every block.
    let generator = rs_generator(spec.ec_per_block);
    let mut stream = Vec::with_capacity(spec.data_codewords);
    for (data_blk, ec_blk) in data_blocks.iter().zip(ec_blocks.iter()) {
        let rem = rs_remainder(data_blk, &generator);
        assert_eq!(&rem, ec_blk, "RS EC mismatch in v{}", qr.version);
        // Verify full codeword polynomial (data || ec) evaluated at alpha^0..alpha^(deg-1) is 0.
        let mut root = 1u8;
        for j in 0..spec.ec_per_block {
            let mut val = 0u8;
            for &byte in data_blk.iter().chain(ec_blk.iter()) {
                val = super::rs_ec::gf_mul(val, root) ^ byte;
            }
            assert_eq!(
                val, 0,
                "RS syndrome non-zero at root {j} in v{}",
                qr.version
            );
            root = super::rs_ec::gf_mul(root, 0x02);
        }
        stream.extend_from_slice(data_blk);
    }

    // Parse Byte-mode bitstream.
    let bit_at = |idx: usize| ((stream[idx >> 3] >> (7 - (idx & 7))) & 1) as u32;
    let read_bits = |start: usize, count: usize| -> u32 {
        let mut val = 0u32;
        for i in 0..count {
            val = (val << 1) | bit_at(start + i);
        }
        val
    };

    assert_eq!(read_bits(0, 4), 0b0100, "mode must be Byte (0100)");
    let count_w = byte_count_bits(qr.version);
    let len = read_bits(4, count_w) as usize;
    let mut out = Vec::with_capacity(len);
    let mut cursor = 4 + count_w;
    for _ in 0..len {
        out.push(read_bits(cursor, 8) as u8);
        cursor += 8;
    }
    // Check terminator zeros and alternating 0xEC / 0x11 pad bytes.
    let remaining_bits = spec.data_codewords * 8 - cursor;
    let term_bits = remaining_bits.min(4);
    for _ in 0..term_bits {
        assert_eq!(bit_at(cursor), 0, "terminator bit must be 0");
        cursor += 1;
    }
    while !cursor.is_multiple_of(8) {
        assert_eq!(bit_at(cursor), 0, "byte-align bit must be 0");
        cursor += 1;
    }
    let mut pad_idx = 0usize;
    while cursor < spec.data_codewords * 8 {
        let expected_pad = if pad_idx & 1 == 0 { 0xEC } else { 0x11 };
        assert_eq!(stream[cursor >> 3], expected_pad, "pad byte mismatch");
        cursor += 8;
        pad_idx += 1;
    }
    out
}

#[test]
fn all_40_versions_geometry_matches_table() {
    for v in 1u8..=40 {
        let (size, _mods, is_func) = build_template(v);
        assert_eq!(size, usize::from(v) * 4 + 17);
        let data_modules = is_func.iter().filter(|&&f| !f).count();
        let expected_total = block_spec(v, QrErrorLevel::Low).total_codewords;
        assert_eq!(
            data_modules / 8,
            expected_total,
            "v{v} geometry codeword capacity mismatch"
        );
        for ec in [QrErrorLevel::Low, QrErrorLevel::Medium] {
            let s = block_spec(v, ec);
            assert_eq!(
                s.total_codewords,
                s.ec_per_block * (s.g1_blocks + s.g2_blocks)
                    + s.g1_data * s.g1_blocks
                    + s.g2_data * s.g2_blocks
            );
            assert!(s.g2_blocks == 0 || s.g2_data == s.g1_data + 1);
            assert!(s.g1_data + s.ec_per_block <= 255);
            assert!(s.g2_blocks == 0 || s.g2_data + s.ec_per_block <= 255);
        }
    }
    assert_eq!(alignment_positions(1), Vec::<usize>::new());
    assert_eq!(alignment_positions(7), vec![6, 22, 38]);
    assert_eq!(alignment_positions(32), vec![6, 34, 60, 86, 112, 138]);
    assert_eq!(alignment_positions(40), vec![6, 30, 58, 86, 114, 142, 170]);
}

#[test]
fn version1_and_version7_structure_and_roundtrip() {
    // Version 1 (21x21)
    let payload_v1 = b"zastava://v1";
    let qr1 = encode_qr_matrix(payload_v1, QrErrorLevel::Low).expect("encode v1");
    assert_eq!(qr1.version, 1);
    assert_eq!(qr1.size, 21);
    assert_finder_at(&qr1, 0, 0);
    assert_finder_at(&qr1, qr1.size - 7, 0);
    assert_finder_at(&qr1, 0, qr1.size - 7);
    assert!(qr1.get(8, 13)); // dark module at (8, 4 * version + 9)
    for i in 8..(qr1.size - 8) {
        assert_eq!(qr1.get(i, 6), i % 2 == 0);
        assert_eq!(qr1.get(6, i), i % 2 == 0);
    }
    assert_eq!(decode_and_verify(&qr1, QrErrorLevel::Low), payload_v1);

    // Version 7 (45x45 with 18-bit BCH version info)
    let payload_v7 = b"zastava://pair?v=2&ip=192.168.1.42&port=51234&pk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&nonce=BBBBBBBBBBBBBBBBBBBBBB&exp=1800000000";
    let qr7 = encode_qr_matrix(payload_v7, QrErrorLevel::Low).expect("encode v7");
    assert_eq!(qr7.version, 7);
    assert_eq!(qr7.size, 45);
    assert_finder_at(&qr7, 0, 0);
    assert_finder_at(&qr7, qr7.size - 7, 0);
    assert_finder_at(&qr7, 0, qr7.size - 7);
    assert!(qr7.get(8, 4 * 7 + 9));
    assert_eq!(version_info_bits(7), 0x07C94);
    for i in 0..18usize {
        let expected = ((0x07C94u32 >> i) & 1) != 0;
        let a = qr7.size - 11 + (i % 3);
        let b = i / 3;
        assert_eq!(qr7.get(a, b), expected, "top-right version bit {i}");
        assert_eq!(qr7.get(b, a), expected, "bottom-left version bit {i}");
    }
    assert_eq!(decode_and_verify(&qr7, QrErrorLevel::Low), payload_v7);

    // Version 7 Medium roundtrip
    let payload_v7m = vec![0xA5u8; 122];
    let qr7m = encode_qr_matrix(&payload_v7m, QrErrorLevel::Medium).expect("encode v7-M");
    assert_eq!(qr7m.version, 7);
    assert_eq!(decode_and_verify(&qr7m, QrErrorLevel::Medium), payload_v7m);
}

#[test]
fn static_1536_byte_payload_roundtrip_and_v40_bounds() {
    let payload: Vec<u8> = (0..1536usize)
        .map(|i| ((i * 37 + 13) & 0xFF) as u8)
        .collect();
    let qr = encode_qr_matrix(&payload, QrErrorLevel::Low).expect("1536B fits in Low");
    assert_eq!(qr.version, 29);
    assert_eq!(qr.size, 133);
    assert_finder_at(&qr, 0, 0);
    assert_finder_at(&qr, qr.size - 7, 0);
    assert_finder_at(&qr, 0, qr.size - 7);
    assert!(qr.get(8, 4 * 29 + 9));
    assert_eq!(decode_and_verify(&qr, QrErrorLevel::Low), payload);

    // Version 40 max capacity boundaries
    let max_l = vec![0x5Au8; 2953];
    let qr40l = encode_qr_matrix(&max_l, QrErrorLevel::Low).expect("2953B fits v40-L");
    assert_eq!(qr40l.version, 40);
    assert_eq!(decode_and_verify(&qr40l, QrErrorLevel::Low), max_l);
    assert!(encode_qr_matrix(&vec![0u8; 2954], QrErrorLevel::Low).is_err());

    let max_m = vec![0x3Cu8; 2331];
    let qr40m = encode_qr_matrix(&max_m, QrErrorLevel::Medium).expect("2331B fits v40-M");
    assert_eq!(qr40m.version, 40);
    assert_eq!(decode_and_verify(&qr40m, QrErrorLevel::Medium), max_m);
    assert!(encode_qr_matrix(&vec![0u8; 2332], QrErrorLevel::Medium).is_err());
}

#[test]
fn svg_renderer_produces_valid_compact_markup() {
    let svg = encode_qr_svg(b"zastava://pair?v=2", QrErrorLevel::Medium).expect("svg");
    assert!(svg.starts_with("<svg xmlns=\"http://www.w3.org/2000/svg\""));
    assert!(svg.contains("viewBox=\""));
    assert!(svg.contains("shape-rendering=\"crispEdges\""));
    assert!(svg.contains("<rect "));
    assert!(svg.contains("fill=\"#ffffff\""));
    assert!(svg.contains("<path fill=\"#000000\" d=\"M"));
    assert!(svg.ends_with("</svg>"));

    let qr = encode_qr_matrix(b"hi", QrErrorLevel::Low).expect("hi");
    let expected_dim = qr.size + DEFAULT_QUIET_ZONE * 2;
    let rendered = render_qr_svg(&qr, DEFAULT_QUIET_ZONE);
    assert!(rendered.contains(&format!("viewBox=\"0 0 {expected_dim} {expected_dim}\"")));
}

#[test]
fn zstv2_frames_roundtrip_shuffle_and_error_checks() {
    // 1500 bytes -> 2000 base64url chars -> 4 frames at default 500 chars.
    let payload: Vec<u8> = (0..1500usize)
        .map(|i| ((i * 53 + 7) & 0xFF) as u8)
        .collect();
    let frames = encode_zstv2_frames(&payload, DEFAULT_ZSTV2_CHUNK_CHARS).expect("encode frames");
    assert_eq!(frames.len(), 4);
    assert!(frames[0].starts_with(&format!("{ZSTV2_PREFIX}1/4:")));
    assert!(frames[3].starts_with(&format!("{ZSTV2_PREFIX}4/4:")));

    // Verify CRC-32 header is 8 lowercase hex characters and consistent across frames.
    let crc_hex = frames[0].split(':').nth(2).expect("crc field");
    assert_eq!(crc_hex.len(), 8);
    assert!(
        crc_hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    for f in &frames {
        assert_eq!(f.split(':').nth(2), Some(crc_hex));
        // Each ZSTV2 frame must itself encode cleanly in a Medium QR code.
        let qr = encode_qr_matrix(f.as_bytes(), QrErrorLevel::Medium).expect("frame qr");
        assert_eq!(decode_and_verify(&qr, QrErrorLevel::Medium), f.as_bytes());
    }

    // Out-of-order (shuffled) + duplicate frame must reassemble identically.
    let shuffled = vec![
        frames[2].clone(),
        frames[0].clone(),
        frames[3].clone(),
        frames[0].clone(),
        frames[1].clone(),
    ];
    assert_eq!(
        decode_zstv2_frames(&shuffled).expect("shuffled decode"),
        payload
    );

    // Incomplete set -> error.
    let incomplete = vec![frames[0].clone(), frames[1].clone(), frames[3].clone()];
    assert!(decode_zstv2_frames(&incomplete).is_err());

    // Corrupted CRC-32 -> error.
    let mut bad_crc = frames.clone();
    let flipped = if crc_hex.starts_with('0') { 'f' } else { '0' };
    let bad_hex = format!("{flipped}{}", &crc_hex[1..]);
    for f in &mut bad_crc {
        *f = f.replacen(crc_hex, &bad_hex, 1);
    }
    assert!(decode_zstv2_frames(&bad_crc).is_err());

    // Corrupted payload chunk (same CRC) -> error.
    let mut bad_body = frames.clone();
    let last = bad_body[0].pop().expect("non-empty chunk");
    bad_body[0].push(if last == 'A' { 'B' } else { 'A' });
    assert!(decode_zstv2_frames(&bad_body).is_err());

    // Invalid chunk_chars bounds / empty payload.
    assert!(encode_zstv2_frames(&[], 500).is_err());
    assert!(encode_zstv2_frames(&payload, 399).is_err());
    assert!(encode_zstv2_frames(&payload, 601).is_err());
    assert!(decode_zstv2_frames(&[]).is_err());
}

#[test]
fn zstv2_crc32_matches_ieee_vector() {
    let frames = encode_zstv2_frames(b"123456789", 500).expect("vector frame");
    assert_eq!(frames.len(), 1);
    assert!(
        frames[0].starts_with("ZSTV2:1/1:cbf43926:"),
        "unexpected CRC frame: {}",
        frames[0]
    );
    assert_eq!(
        decode_zstv2_frames(&frames).expect("decode vector"),
        b"123456789"
    );
}
