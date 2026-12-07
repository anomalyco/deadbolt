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

/// Renders `qr` at an integer point-per-module multiple near `target_pt`, with
/// horizontally contiguous dark modules coalesced into crisp axis-aligned `Shape::rect`s.
pub fn view(qr: &QrMatrix, target_pt: f32) -> El {
    let total = qr.total_modules();
    let cell = (target_pt / total as f32).floor().max(3.0);
    let side = cell * total as f32;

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
        .radius(10.0)
        .continuous_corners()
        .clip_rounded(10.0)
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
}
