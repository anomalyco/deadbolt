//! The Add device sheet's QR code (`qrcode`): round dots in the sheet's own
//! ink straight on its surface, finder rings, and the keyhole in an empty
//! centre the error correction makes up for. The caller leaves the 4-module
//! quiet zone around it. The module bitmap is wiped on drop (`Zeroizing`) so
//! the pairing secret never lingers in UI state after the sheet closes.

use std::fmt;

use qrcode::{Color as Module, EcLevel, QrCode};
use rune::{Color, El, LineCap, Path, Shape, canvas};
use zeroize::Zeroizing;

/// Mandatory ISO/IEC 18004 4-module light border on all four sides.
pub const QUIET_MODULES: usize = 4;

/// Encoded QR module matrix, zeroized on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct QrMatrix {
    width: usize,
    modules: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for QrMatrix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("QrMatrix(<redacted>)")
    }
}

impl QrMatrix {
    /// High error correction when the payload still fits version 5, else
    /// quartile: either makes up for the emptied centre.
    pub fn encode(payload: &str) -> Result<Self, String> {
        let code = QrCode::with_error_correction_level(payload.as_bytes(), EcLevel::H)
            .ok()
            .filter(|code| code.width() <= 37)
            .map_or_else(
                || QrCode::with_error_correction_level(payload.as_bytes(), EcLevel::Q),
                Ok,
            )
            .map_err(|e| format!("encoding QR code: {e}"))?;
        let width = code.width();
        let colors = code.into_colors();
        let mut modules = Zeroizing::new(vec![0u8; colors.len()]);
        for (dst, src) in modules.iter_mut().zip(colors) {
            *dst = u8::from(src == Module::Dark);
        }
        Ok(Self { width, modules })
    }

    /// Module count along one side, excluding the quiet zone.
    pub fn width(&self) -> usize {
        self.width
    }

    /// Total module count along one side, including the 4-module quiet zone on each side.
    pub fn total_modules(&self) -> usize {
        self.width + QUIET_MODULES * 2
    }

    /// Whether module `(col, row)` in `[0..total_modules, 0..total_modules]` is dark.
    pub fn is_dark_in_padded(&self, col: usize, row: usize) -> bool {
        if col < QUIET_MODULES || row < QUIET_MODULES {
            return false;
        }
        let x = col - QUIET_MODULES;
        let y = row - QUIET_MODULES;
        if x >= self.width || y >= self.width {
            return false;
        }
        self.modules
            .get(y * self.width + x)
            .is_some_and(|&v| v != 0)
    }
}

/// The cell size that fits `qr` in `max_side` points, never above `max_cell`.
pub fn cell(qr: &QrMatrix, max_side: f32, max_cell: f32) -> f32 {
    (max_side / qr.width.max(1) as f32).min(max_cell)
}

/// Draws `qr` at `cell` points a module in `ink`, on whatever is behind it:
/// dots 0.82 of a cell, the finders as rounded rings around rounded centres,
/// and the centre 7 × 7 left for the keyhole.
pub fn view(qr: &QrMatrix, cell: f32, ink: Color) -> El {
    let w = qr.width;
    let side = w as f32 * cell;
    let corner = |x: usize, y: usize| x < 7 && y < 7 || x + 7 >= w && y < 7 || x < 7 && y + 7 >= w;
    let mid = w / 2;
    let centre = |x: usize, y: usize| x.abs_diff(mid) <= 3 && y.abs_diff(mid) <= 3;
    let d = cell * 0.82;
    let mut shape = Shape::new();
    for y in 0..w {
        for x in 0..w {
            if qr.modules[y * w + x] == 0 || corner(x, y) || centre(x, y) {
                continue;
            }
            let px = x as f32 * cell + (cell - d) / 2.0;
            let py = y as f32 * cell + (cell - d) / 2.0;
            shape = shape.rounded_rect([px, py, d, d], d / 2.0, ink);
        }
    }
    for (fx, fy) in [(0, 0), (w - 7, 0), (0, w - 7)] {
        let (x, y) = (fx as f32 * cell, fy as f32 * cell);
        let ring = rounded(x + cell / 2.0, y + cell / 2.0, cell * 6.0, cell * 1.4);
        shape = shape
            .stroke_path(&ring, cell, LineCap::Round, ink)
            .rounded_rect(
                [x + cell * 2.0, y + cell * 2.0, cell * 3.0, cell * 3.0],
                cell * 0.95,
                ink,
            );
    }
    // The keyhole, 4.7 cells high: a round head over a tapering foot.
    let (cx, cy) = ((mid as f32 + 0.5) * cell, (mid as f32 + 0.5) * cell);
    let top = cy - 2.35 * cell;
    let r = 1.15 * cell;
    shape = shape
        .rounded_rect([cx - r, top, r * 2.0, r * 2.0], r, ink)
        .fill(
            vec![
                [cx - 0.45 * cell, top + 1.6 * cell],
                [cx + 0.45 * cell, top + 1.6 * cell],
                [cx + 0.85 * cell, top + 4.7 * cell],
                [cx - 0.85 * cell, top + 4.7 * cell],
            ],
            ink,
        );
    canvas(shape)
        .key("qr-canvas")
        .label("Pairing QR code")
        .size(side, side)
}

/// A rounded square's outline from (`x`, `y`), `side` across, corner `r`.
fn rounded(x: f32, y: f32, side: f32, r: f32) -> Path {
    let (x2, y2) = (x + side, y + side);
    Path::from_svg(&format!(
        "M{} {y} H{} A{r} {r} 0 0 1 {x2} {} V{} A{r} {r} 0 0 1 {} {y2} H{} A{r} {r} 0 0 1 {x} {} V{} A{r} {r} 0 0 1 {} {y} Z",
        x + r,
        x2 - r,
        y + r,
        y2 - r,
        x2 - r,
        x + r,
        y2 - r,
        y + r,
        x + r,
    ))
}

#[cfg(test)]
mod tests {
    use super::{QUIET_MODULES, QrMatrix};

    #[test]
    fn qr_matrix_redacts_debug_and_enforces_four_module_quiet_zone() {
        let qr = QrMatrix::encode("dbjoin1:synthetic-test-payload").unwrap();
        assert_eq!(format!("{qr:?}"), "QrMatrix(<redacted>)");
        assert!(qr.width() >= 21);
        let total = qr.total_modules();
        assert_eq!(total, qr.width() + QUIET_MODULES * 2);

        for i in 0..total {
            for q in 0..QUIET_MODULES {
                assert!(!qr.is_dark_in_padded(i, q), "top quiet zone must be light");
                assert!(
                    !qr.is_dark_in_padded(i, total - 1 - q),
                    "bottom quiet zone must be light"
                );
                assert!(!qr.is_dark_in_padded(q, i), "left quiet zone must be light");
                assert!(
                    !qr.is_dark_in_padded(total - 1 - q, i),
                    "right quiet zone must be light"
                );
            }
        }
        // Top-left QR finder pattern corner at `(0, 0)` inside the quiet zone is always dark.
        assert!(qr.is_dark_in_padded(QUIET_MODULES, QUIET_MODULES));
    }

    #[test]
    fn a_long_remote_invite_still_fits_the_sheet() {
        let payload = format!("dbjoin1:{}", "A".repeat(1592));
        let qr = QrMatrix::encode(&payload).unwrap();
        let cell = super::cell(&qr, 185.0, 5.0);
        assert!(qr.width() as f32 * cell <= 185.0 + 1e-3);
        let short = QrMatrix::encode("dbjoin1:short").unwrap();
        assert_eq!(
            super::cell(&short, 185.0, 5.0),
            5.0,
            "a small code keeps its 5 pt cells"
        );
    }
}
