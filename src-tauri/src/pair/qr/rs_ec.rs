//! GF(256) Reed–Solomon error correction and ISO/IEC 18004 Tables 9 & 7
//! for QR versions 1..=40 at error correction levels Low (L) and Medium (M).

/// Supported QR error correction levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QrErrorLevel {
    /// ~7% recovery; fits up to 2,953 raw bytes (including 1,536 B static pairing QR).
    Low,
    /// ~15% recovery; recommended for short `zastava://pair?...` URIs and `ZSTV2:` frames.
    Medium,
}

impl QrErrorLevel {
    /// ISO/IEC 18004 format-info indicator bits (`L = 01`, `M = 00`).
    #[must_use]
    pub const fn format_bits(self) -> u8 {
        match self {
            Self::Low => 0b01,
            Self::Medium => 0b00,
        }
    }

    const fn table_index(self) -> usize {
        match self {
            Self::Low => 0,
            Self::Medium => 1,
        }
    }
}

/// Codeword layout for a given QR version and error correction level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockSpec {
    pub version: u8,
    pub total_codewords: usize,
    pub ec_per_block: usize,
    pub num_blocks: usize,
    pub data_codewords: usize,
    pub g1_blocks: usize,
    pub g1_data: usize,
    pub g2_blocks: usize,
    pub g2_data: usize,
}

/// Total data + EC codewords for QR versions 1..=40 (ISO/IEC 18004 Table 1).
const TOTAL_CODEWORDS: [u16; 40] = [
    26, 44, 70, 100, 134, 172, 196, 242, 292, 346, 404, 466, 532, 581, 655, 733, 815, 901, 991,
    1085, 1156, 1258, 1364, 1474, 1588, 1706, 1828, 1921, 2051, 2185, 2323, 2465, 2611, 2761, 2876,
    3034, 3196, 3362, 3532, 3706,
];

/// EC codewords per block for versions 1..=40 (ISO/IEC 18004 Table 9: [Low, Medium]).
const ECC_PER_BLOCK: [[u8; 40]; 2] = [
    // Low (L)
    [
        7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30,
        30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30,
    ],
    // Medium (M)
    [
        10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28,
        28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28,
    ],
];

/// Number of Reed–Solomon blocks for versions 1..=40 (ISO/IEC 18004 Table 9: [Low, Medium]).
const NUM_BLOCKS: [[u8; 40]; 2] = [
    // Low (L)
    [
        1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13,
        14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25,
    ],
    // Medium (M)
    [
        1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23,
        25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49,
    ],
];

/// Returns the Byte-mode character count bit width for `version` (8 for v1..=9, 16 for v10..=40).
#[must_use]
pub const fn byte_count_bits(version: u8) -> usize {
    if version <= 9 { 8 } else { 16 }
}

/// Computes the exact ISO/IEC 18004 block specification for `version` (`1..=40`) and `ec`.
#[must_use]
pub const fn block_spec(version: u8, ec: QrErrorLevel) -> BlockSpec {
    let v_idx = (version - 1) as usize;
    let e_idx = ec.table_index();
    let total_codewords = TOTAL_CODEWORDS[v_idx] as usize;
    let ec_per_block = ECC_PER_BLOCK[e_idx][v_idx] as usize;
    let num_blocks = NUM_BLOCKS[e_idx][v_idx] as usize;
    let data_codewords = total_codewords - ec_per_block * num_blocks;
    let g1_data = data_codewords / num_blocks;
    let g2_blocks = data_codewords % num_blocks;
    let g1_blocks = num_blocks - g2_blocks;
    let g2_data = if g2_blocks == 0 { 0 } else { g1_data + 1 };
    BlockSpec {
        version,
        total_codewords,
        ec_per_block,
        num_blocks,
        data_codewords,
        g1_blocks,
        g1_data,
        g2_blocks,
        g2_data,
    }
}

/// Selects the smallest QR version (`1..=40`) that fits `data_len` bytes in Byte mode at `ec`.
pub fn select_version(data_len: usize, ec: QrErrorLevel) -> Result<u8, String> {
    for v in 1u8..=40 {
        let spec = block_spec(v, ec);
        let needed_bits = 4usize
            .saturating_add(byte_count_bits(v))
            .saturating_add(data_len.saturating_mul(8));
        if needed_bits <= spec.data_codewords * 8 {
            return Ok(v);
        }
    }
    Err(format!(
        "QR payload too large for Byte mode at {ec:?}: {data_len} bytes"
    ))
}

/// Multiplies two elements in GF(256) modulo the QR primitive polynomial `0x11D`.
#[must_use]
pub const fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut prod: u8 = 0;
    let mut i = 0;
    while i < 8 {
        if (b & 1) != 0 {
            prod ^= a;
        }
        let carry = a & 0x80;
        a <<= 1;
        if carry != 0 {
            a ^= 0x1D;
        }
        b >>= 1;
        i += 1;
    }
    prod
}

/// Computes the monic Reed–Solomon generator polynomial of the given `degree`,
/// omitting the leading `x^degree` coefficient (so `out[0]` is the coefficient of `x^(degree-1)`).
#[must_use]
pub fn rs_generator(degree: usize) -> Vec<u8> {
    let mut poly = vec![0u8; degree];
    if degree == 0 {
        return poly;
    }
    poly[degree - 1] = 1;
    let mut root = 1u8;
    for _ in 0..degree {
        for j in 0..degree {
            poly[j] = gf_mul(poly[j], root);
            if j + 1 < degree {
                poly[j] ^= poly[j + 1];
            }
        }
        root = gf_mul(root, 0x02);
    }
    poly
}

/// Computes the Reed–Solomon remainder of `data * x^generator.len()` modulo the monic `generator`.
#[must_use]
pub fn rs_remainder(data: &[u8], generator: &[u8]) -> Vec<u8> {
    let degree = generator.len();
    let mut rem = vec![0u8; degree];
    if degree == 0 {
        return rem;
    }
    for &byte in data {
        let factor = byte ^ rem[0];
        rem.rotate_left(1);
        rem[degree - 1] = 0;
        if factor != 0 {
            for (r, &g) in rem.iter_mut().zip(generator.iter()) {
                *r ^= gf_mul(g, factor);
            }
        }
    }
    rem
}

/// Encodes `data` in Byte mode (`0100`), pads to `data_codewords` (`0xEC`/`0x11`),
/// computes per-block Reed–Solomon EC codewords, and interleaves all codewords.
pub fn encode_codewords(data: &[u8], version: u8, ec: QrErrorLevel) -> Result<Vec<u8>, String> {
    let spec = block_spec(version, ec);
    let data_bytes = build_padded_data_codewords(data, spec)?;
    let generator = rs_generator(spec.ec_per_block);

    let mut data_blocks: Vec<&[u8]> = Vec::with_capacity(spec.num_blocks);
    let mut ec_blocks: Vec<Vec<u8>> = Vec::with_capacity(spec.num_blocks);
    let mut offset = 0usize;

    for b in 0..spec.num_blocks {
        let block_len = if b < spec.g1_blocks {
            spec.g1_data
        } else {
            spec.g2_data
        };
        let slice = data_blocks_slice(&data_bytes, offset, block_len);
        offset += block_len;
        data_blocks.push(slice);
        ec_blocks.push(rs_remainder(slice, &generator));
    }
    debug_assert_eq!(offset, spec.data_codewords);

    let mut out = Vec::with_capacity(spec.total_codewords);
    let max_data_len = if spec.g2_blocks > 0 {
        spec.g2_data
    } else {
        spec.g1_data
    };
    for i in 0..max_data_len {
        for block in &data_blocks {
            if i < block.len() {
                out.push(block[i]);
            }
        }
    }
    for i in 0..spec.ec_per_block {
        for ec_block in &ec_blocks {
            out.push(ec_block[i]);
        }
    }
    debug_assert_eq!(out.len(), spec.total_codewords);
    Ok(out)
}

fn data_blocks_slice(buf: &[u8], offset: usize, len: usize) -> &[u8] {
    &buf[offset..offset + len]
}

fn build_padded_data_codewords(data: &[u8], spec: BlockSpec) -> Result<Vec<u8>, String> {
    let capacity_bits = spec.data_codewords * 8;
    let count_bits = byte_count_bits(spec.version);
    let needed_bits = 4usize
        .saturating_add(count_bits)
        .saturating_add(data.len().saturating_mul(8));
    if needed_bits > capacity_bits {
        return Err(format!(
            "QR v{} cannot hold {} bytes (needs {needed_bits} bits, max {capacity_bits})",
            spec.version,
            data.len()
        ));
    }

    let mut bits = Vec::with_capacity(capacity_bits);
    push_bits(&mut bits, 0b0100, 4);
    push_bits(&mut bits, data.len() as u32, count_bits);
    for &byte in data {
        push_bits(&mut bits, u32::from(byte), 8);
    }

    // Terminator: up to 4 zero bits, capped at remaining symbol capacity.
    let terminator = (capacity_bits - bits.len()).min(4);
    bits.resize(bits.len() + terminator, 0);

    // Pad with zero bits to next byte boundary.
    while !bits.len().is_multiple_of(8) {
        bits.push(0);
    }

    let mut codewords = Vec::with_capacity(spec.data_codewords);
    for chunk in bits.as_chunks::<8>().0 {
        let mut byte = 0u8;
        for &bit in chunk {
            byte = (byte << 1) | bit;
        }
        codewords.push(byte);
    }

    // Alternating ISO/IEC 18004 pad bytes 0xEC, 0x11.
    const PAD: [u8; 2] = [0xEC, 0x11];
    let mut pad_idx = 0usize;
    while codewords.len() < spec.data_codewords {
        codewords.push(PAD[pad_idx & 1]);
        pad_idx += 1;
    }
    Ok(codewords)
}

fn push_bits(dst: &mut Vec<u8>, val: u32, count: usize) {
    for shift in (0..count).rev() {
        dst.push(((val >> shift) & 1) as u8);
    }
}
