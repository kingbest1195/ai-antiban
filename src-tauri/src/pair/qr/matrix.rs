//! ISO/IEC 18004 QR matrix builder: function patterns, BCH format/version info,
//! zigzag codeword placement, and automatic mask selection via penalty rules 1–4.

use super::rs_ec::QrErrorLevel;

/// Encoded QR code matrix (row-major, `true` = dark module, `false` = light module).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QrMatrix {
    pub version: u8,
    pub size: usize,
    pub modules: Vec<bool>,
}

impl QrMatrix {
    /// Returns the module color at column `x`, row `y` (`true` = dark).
    #[must_use]
    pub fn get(&self, x: usize, y: usize) -> bool {
        self.modules[y * self.size + x]
    }
}

/// Builds a masked QR matrix for the given `version` (`1..=40`), `ec`, and interleaved `codewords`.
pub fn build_qr_matrix(version: u8, ec: QrErrorLevel, codewords: &[u8]) -> QrMatrix {
    let (size, mut base_modules, is_func) = build_template(version);
    place_data_bits(size, &mut base_modules, &is_func, codewords);

    let mut best_penalty = u32::MAX;
    let mut best_modules = Vec::new();
    for mask in 0u8..8 {
        let mut candidate = base_modules.clone();
        apply_mask(size, &mut candidate, &is_func, mask);
        draw_format_bits(size, &mut candidate, ec, mask);
        let penalty = penalty_score(size, &candidate);
        if penalty < best_penalty {
            best_penalty = penalty;
            best_modules = candidate;
        }
    }

    QrMatrix {
        version,
        size,
        modules: best_modules,
    }
}

/// Computes ISO/IEC 18004 Annex E alignment pattern center coordinates for `version` (`1..=40`).
#[must_use]
pub fn alignment_positions(version: u8) -> Vec<usize> {
    if version == 1 {
        return Vec::new();
    }
    let num = usize::from(version / 7) + 2;
    let v = usize::from(version);
    let step = if version == 32 {
        26
    } else {
        (v * 4 + num * 2 + 1) / (num * 2 - 2) * 2
    };
    let mut result = vec![6];
    let mut pos = v * 4 + 10;
    for k in 0..(num - 1) {
        result.insert(1, pos);
        if k + 2 < num {
            pos -= step;
        }
    }
    result
}

/// Builds the function-pattern template `(size, modules, is_func)` for `version`.
pub(crate) fn build_template(version: u8) -> (usize, Vec<bool>, Vec<bool>) {
    let size = usize::from(version) * 4 + 17;
    let mut modules = vec![false; size * size];
    let mut is_func = vec![false; size * size];

    // Timing patterns (row 6 and col 6).
    for i in 0..size {
        let dark = (i % 2) == 0;
        set_func(&mut modules, &mut is_func, size, 6, i, dark);
        set_func(&mut modules, &mut is_func, size, i, 6, dark);
    }

    // Three 7x7 finder patterns with 1-module light separators.
    draw_finder(&mut modules, &mut is_func, size, 3, 3);
    draw_finder(&mut modules, &mut is_func, size, size - 4, 3);
    draw_finder(&mut modules, &mut is_func, size, 3, size - 4);

    // Alignment patterns (skip the three finder corners).
    let align = alignment_positions(version);
    let last = align.len().saturating_sub(1);
    for (i, &ay) in align.iter().enumerate() {
        for (j, &ax) in align.iter().enumerate() {
            if (i == 0 && j == 0) || (i == 0 && j == last) || (i == last && j == 0) {
                continue;
            }
            draw_alignment(&mut modules, &mut is_func, size, ax, ay);
        }
    }

    // Reserve format information strips around finders.
    for i in 0..=8 {
        is_func[8 * size + i] = true;
        is_func[i * size + 8] = true;
    }
    for i in 0..8 {
        is_func[8 * size + (size - 1 - i)] = true;
        is_func[(size - 1 - i) * size + 8] = true;
    }

    // Mandatory dark module at row (4*version + 9), col 8.
    let dark_row = usize::from(version) * 4 + 9;
    set_func(&mut modules, &mut is_func, size, 8, dark_row, true);

    // 18-bit BCH(18,6) version info for versions 7..=40.
    if version >= 7 {
        draw_version_bits(&mut modules, &mut is_func, size, version);
    }

    (size, modules, is_func)
}

fn set_func(
    modules: &mut [bool],
    is_func: &mut [bool],
    size: usize,
    x: usize,
    y: usize,
    dark: bool,
) {
    let idx = y * size + x;
    modules[idx] = dark;
    is_func[idx] = true;
}

fn draw_finder(modules: &mut [bool], is_func: &mut [bool], size: usize, cx: usize, cy: usize) {
    for dy in -4isize..=4 {
        for dx in -4isize..=4 {
            let x = cx as isize + dx;
            let y = cy as isize + dy;
            if x >= 0 && y >= 0 && (x as usize) < size && (y as usize) < size {
                let dist = dx.abs().max(dy.abs());
                let dark = dist != 2 && dist != 4;
                set_func(modules, is_func, size, x as usize, y as usize, dark);
            }
        }
    }
}

fn draw_alignment(modules: &mut [bool], is_func: &mut [bool], size: usize, cx: usize, cy: usize) {
    for dy in -2isize..=2 {
        for dx in -2isize..=2 {
            let dist = dx.abs().max(dy.abs());
            let x = (cx as isize + dx) as usize;
            let y = (cy as isize + dy) as usize;
            set_func(modules, is_func, size, x, y, dist != 1);
        }
    }
}

/// Computes the 18-bit BCH(18,6) version information codeword for `version` (`7..=40`).
#[must_use]
pub(crate) fn version_info_bits(version: u8) -> u32 {
    let mut rem = u32::from(version);
    for _ in 0..12 {
        rem = (rem << 1) ^ ((rem >> 11) * 0x1F25);
    }
    (u32::from(version) << 12) | rem
}

fn draw_version_bits(modules: &mut [bool], is_func: &mut [bool], size: usize, version: u8) {
    let bits = version_info_bits(version);
    for i in 0..18usize {
        let dark = ((bits >> i) & 1) != 0;
        let a = size - 11 + (i % 3);
        let b = i / 3;
        set_func(modules, is_func, size, a, b, dark);
        set_func(modules, is_func, size, b, a, dark);
    }
}

/// Computes the 15-bit BCH(15,5) format information codeword XORed with `0x5412`.
#[must_use]
pub(crate) fn format_info_bits(ec: QrErrorLevel, mask: u8) -> u32 {
    let data = (u32::from(ec.format_bits()) << 3) | u32::from(mask & 0x07);
    let mut rem = data;
    for _ in 0..10 {
        rem = (rem << 1) ^ ((rem >> 9) * 0x537);
    }
    ((data << 10) | rem) ^ 0x5412
}

pub(crate) fn draw_format_bits(size: usize, modules: &mut [bool], ec: QrErrorLevel, mask: u8) {
    let bits = format_info_bits(ec, mask);
    let bit = |i: usize| ((bits >> i) & 1) != 0;

    // First copy around top-left finder pattern.
    for i in 0..=5 {
        modules[i * size + 8] = bit(i);
    }
    modules[7 * size + 8] = bit(6);
    modules[8 * size + 8] = bit(7);
    modules[8 * size + 7] = bit(8);
    for i in 9..15 {
        modules[8 * size + (14 - i)] = bit(i);
    }

    // Second copy split across top-right and bottom-left.
    for i in 0..8 {
        modules[8 * size + (size - 1 - i)] = bit(i);
    }
    for i in 8..15 {
        modules[(size - 15 + i) * size + 8] = bit(i);
    }

    // Keep dark module set.
    modules[(size - 8) * size + 8] = true;
}

/// Places codeword bits in the standard ISO/IEC 18004 upward/downward 2-column zigzag.
fn place_data_bits(size: usize, modules: &mut [bool], is_func: &[bool], codewords: &[u8]) {
    let total_bits = codewords.len() * 8;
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
                    let dark = ((codewords[bit_idx >> 3] >> (7 - (bit_idx & 7))) & 1) != 0;
                    modules[idx] = dark;
                    bit_idx += 1;
                }
            }
        }
        right -= 2;
    }
}

/// Applies ISO/IEC 18004 mask pattern (`0..=7`) to all non-function modules.
pub(crate) fn apply_mask(size: usize, modules: &mut [bool], is_func: &[bool], mask: u8) {
    for y in 0..size {
        for x in 0..size {
            let idx = y * size + x;
            if is_func[idx] {
                continue;
            }
            let invert = match mask {
                0 => (x + y).is_multiple_of(2),
                1 => y.is_multiple_of(2),
                2 => x.is_multiple_of(3),
                3 => (x + y).is_multiple_of(3),
                4 => (x / 3 + y / 2).is_multiple_of(2),
                5 => ((x * y) % 2 + (x * y) % 3) == 0,
                6 => ((x * y) % 2 + (x * y) % 3).is_multiple_of(2),
                7 => ((x + y) % 2 + (x * y) % 3).is_multiple_of(2),
                _ => false,
            };
            if invert {
                modules[idx] = !modules[idx];
            }
        }
    }
}

/// Evaluates ISO/IEC 18004 penalty score (rules 1–4) for mask selection.
fn penalty_score(size: usize, modules: &[bool]) -> u32 {
    let mut score = 0u32;

    // Rules 1 & 3: scan rows and columns.
    for dir in 0..2 {
        for a in 0..size {
            let mut run_color = false;
            let mut run_len = 0u32;
            let mut finder_hist = [0u32; 7];
            for b in 0..size {
                let dark = if dir == 0 {
                    modules[a * size + b]
                } else {
                    modules[b * size + a]
                };
                if b == 0 || dark != run_color {
                    if b > 0 {
                        if run_len >= 5 {
                            score += 3 + (run_len - 5);
                        }
                        finder_hist.rotate_left(1);
                        finder_hist[6] = run_len;
                        score += finder_penalty(&finder_hist, run_color);
                    }
                    run_color = dark;
                    run_len = 1;
                } else {
                    run_len += 1;
                }
            }
            if run_len >= 5 {
                score += 3 + (run_len - 5);
            }
            finder_hist.rotate_left(1);
            finder_hist[6] = run_len;
            score += finder_penalty(&finder_hist, run_color);
            // Treat boundary past the matrix edge as a trailing light run of 4+ modules.
            if run_color {
                finder_hist.rotate_left(1);
                finder_hist[6] = 4;
                score += finder_penalty(&finder_hist, false);
            }
        }
    }

    // Rule 2: 2x2 blocks of identical color.
    for y in 0..size.saturating_sub(1) {
        for x in 0..size.saturating_sub(1) {
            let c = modules[y * size + x];
            if c == modules[y * size + x + 1]
                && c == modules[(y + 1) * size + x]
                && c == modules[(y + 1) * size + x + 1]
            {
                score += 3;
            }
        }
    }

    // Rule 4: balance of dark vs light modules.
    let total = (size * size) as u64;
    let dark = modules.iter().filter(|&&m| m).count() as u64;
    let k = (dark * 20).abs_diff(total * 10) / total;
    score + (k as u32) * 10
}

/// Checks whether the last 7 runs end a `1:1:3:1:1` finder-like sequence adjacent to 4 light modules.
fn finder_penalty(h: &[u32; 7], last_was_dark: bool) -> u32 {
    if !last_was_dark {
        // [_, D(n), L(n), D(3n), L(n), D(n), L(>=4n)]
        let n = h[1];
        if n > 0 && h[2] == n && h[3] == 3 * n && h[4] == n && h[5] == n && h[6] >= 4 * n {
            return 40;
        }
    } else {
        // [_, L(>=4n), D(n), L(n), D(3n), L(n), D(n)]
        let n = h[2];
        if n > 0 && h[1] >= 4 * n && h[3] == n && h[4] == 3 * n && h[5] == n && h[6] == n {
            return 40;
        }
    }
    0
}
