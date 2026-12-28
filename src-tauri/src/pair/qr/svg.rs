//! Compact SVG renderer for encoded `QrMatrix` values.

use std::fmt::Write as _;

use super::matrix::QrMatrix;

/// Default ISO/IEC 18004 quiet-zone width in modules.
pub const DEFAULT_QUIET_ZONE: usize = 4;

/// Renders `matrix` as a crisp, self-contained SVG string with a single dark `<path>`.
///
/// Adjacent dark modules on each row are merged into horizontal runs (`M x y h w v1 h-w z`)
/// so even Version 29–40 pairing QR codes stay small in memory and DOM size.
#[must_use]
pub fn render_qr_svg(matrix: &QrMatrix, quiet_zone: usize) -> String {
    let dim = matrix.size + quiet_zone * 2;
    let mut path = String::with_capacity(matrix.size * matrix.size / 2);

    for y in 0..matrix.size {
        let row_offset = y * matrix.size;
        let svg_y = y + quiet_zone;
        let mut x = 0usize;
        while x < matrix.size {
            if !matrix.modules[row_offset + x] {
                x += 1;
                continue;
            }
            let start = x;
            while x < matrix.size && matrix.modules[row_offset + x] {
                x += 1;
            }
            let run = x - start;
            let _ = write!(
                path,
                "M{} {}h{}v1h-{}z",
                start + quiet_zone,
                svg_y,
                run,
                run
            );
        }
    }

    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {dim} {dim}\" \
         shape-rendering=\"crispEdges\" role=\"img\" aria-label=\"QR code\">\
         <rect width=\"{dim}\" height=\"{dim}\" fill=\"#ffffff\"/>\
         <path fill=\"#000000\" d=\"{path}\"/></svg>"
    )
}
