//! Sharp module-aligned QR code rendering (`qrcode`) for `Pair iPhone`.
//!
//! Draws a mandatory 4-module white quiet zone on all four sides over a pure
//! white surface so iOS Camera / AVFoundation reads the code reliably in both
//! dark and light themes. The module bitmap is wiped on drop (`Zeroizing`) so
//! the pairing secret never lingers in UI state after the sheet closes.

use std::fmt;

use qrcode::{Color as Module, EcLevel, QrCode};
use rune::{Color, El, Shape, canvas, el};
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
    pub fn encode(payload: &str) -> Result<Self, String> {
        let code = QrCode::with_error_correction_level(payload.as_bytes(), EcLevel::M)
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

/// Computes `(cell_pt, side_pt, corner_radius_pt)` so modules snap to crisp
/// Retina half-point boundaries (`0.5 pt` = 1 px at `2x`), never overflow
/// `max_side_pt` even for 1,600-char remote S3 URIs, and never clip the
/// 4-module quiet zone at rounded corners.
pub fn metrics(total_modules: usize, max_side_pt: f32) -> (f32, f32, f32) {
    let total = total_modules.max(1) as f32;
    let budget = max_side_pt.max(1.0);
    let raw = budget / total;
    let cell = if raw >= 2.0 {
        raw.floor()
    } else if raw >= 0.5 {
        (raw * 2.0).floor() * 0.5
    } else {
        raw
    };
    let side = cell * total;
    let radius = (cell * 2.0).min(10.0);
    (cell, side, radius)
}

/// Renders `qr` within `max_side_pt` with horizontally contiguous dark modules
/// coalesced into crisp axis-aligned `Shape::rect`s.
pub fn view(qr: &QrMatrix, max_side_pt: f32) -> El {
    let (cell, side, radius) = metrics(qr.total_modules(), max_side_pt);

    let mut shape = Shape::new().rect([0.0, 0.0, side, side], Color::WHITE);
    for y in 0..qr.width {
        let py = (y + QUIET_MODULES) as f32 * cell;
        let row_start = y * qr.width;
        let mut x = 0;
        while x < qr.width {
            if qr.modules[row_start + x] == 0 {
                x += 1;
                continue;
            }
            let start = x;
            while x < qr.width && qr.modules[row_start + x] != 0 {
                x += 1;
            }
            let px = (start + QUIET_MODULES) as f32 * cell;
            let pw = (x - start) as f32 * cell;
            shape = shape.rect([px, py, pw, cell], Color::BLACK);
        }
    }

    el().key("qr-frame")
        .size(side, side)
        .radius(radius)
        .continuous_corners()
        .clip_rounded(radius)
        .fill(Color::WHITE)
        .child(
            canvas(shape)
                .key("qr-canvas")
                .label("Pairing QR code")
                .size(side, side),
        )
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
    fn long_1600_char_remote_uri_fits_sheet_width_without_clipping_quiet_zone() {
        let payload = format!("dbjoin1:{}", "A".repeat(1592));
        assert_eq!(payload.len(), 1600);
        let qr = QrMatrix::encode(&payload).unwrap();
        let (cell, side, radius) = super::metrics(qr.total_modules(), 240.0);
        assert!(
            (150.0..=240.0).contains(&side),
            "1600-char QR side {side} pt must fit inside 240 pt target and 380 pt sheet inner width"
        );
        assert!(
            radius <= cell * (QUIET_MODULES as f32),
            "corner radius {radius} must never clip the {QUIET_MODULES}-module quiet zone ({} pt)",
            cell * (QUIET_MODULES as f32)
        );
    }
}
