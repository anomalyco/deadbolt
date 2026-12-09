//! Proof of what macOS itself draws for the quick panel's window, for debug
//! builds on macOS only. `--snap` renders Rune's frame offscreen and never
//! makes a window, so it can't show what WindowServer adds around one: a
//! window that keeps its native shadow gets a rectangular shadow and rim
//! drawn around its whole transparent frame, the card's margin included.
//!
//! `DEADBOLT_PANEL_PROBE=<png> deadbolt-ui --window panel --scene <scene>`
//! opens the panel as a real window (no daemon, as any scene run), asks
//! WindowServer for its composited image, writes it to `<png>`, prints a
//! `Report` as one line of JSON and exits. A process may capture its own
//! window without the Screen Recording permission, and a capture reads the
//! window's backing store, so it works with the displays asleep.
//! `tests/app/window_server.rs` runs it.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use objc2::MainThreadMarker;
use objc2_app_kit::{NSApplication, NSPanel};
use objc2_core_foundation::{CGPoint, CGRect, CGSize};
use objc2_core_graphics::{
    CGDataProvider, CGImage, CGImageAlphaInfo, CGImageByteOrderInfo, CGWindowImageOption,
    CGWindowListOption,
};
use rune::Tx;

use crate::model::App;

/// Names the PNG to write. Only debug builds read it.
pub const ENV: &str = "DEADBOLT_PANEL_PROBE";

/// How long the panel has been up before the first capture, the wait between
/// tries while its first frame hasn't reached WindowServer, and how many
/// tries before reporting what there is.
const SETTLE: f64 = 0.5;
const RETRY: Duration = Duration::from_millis(100);
const TRIES: u32 = 40;

/// What WindowServer shows for the panel's window.
#[derive(Debug, PartialEq)]
pub struct Report {
    /// `NSWindow.hasShadow`: whether macOS draws its own shadow and rim.
    pub has_shadow: bool,
    /// `NSWindow.level`: expected `MACOS_FLOATING_LEVEL` (3).
    pub level: isize,
    /// `NSPanel.isFloatingPanel`.
    pub floating_panel: bool,
    /// `NSWindow.hidesOnDeactivate`: must be false so approvals stay visible on blur.
    pub hides_on_deactivate: bool,
    /// The window's own pixels (`kCGWindowImageBoundsIgnoreFraming`).
    pub unframed: (usize, usize),
    /// The window with whatever WindowServer frames it in. The same size as
    /// `unframed` exactly when it adds nothing.
    pub framed: (usize, usize),
    /// The most opaque pixel on `framed`'s outermost ring. 0: nothing, from
    /// macOS or from the card's own shadow, reaches the window's edge.
    pub perimeter_alpha: u8,
    /// The centre pixel's alpha: 255 once the card has been presented.
    pub centre_alpha: u8,
    /// The box around every pixel that isn't fully transparent (left, top,
    /// right, bottom, in `framed`'s pixels): the card and its shadow.
    pub ink: Option<(usize, usize, usize, usize)>,
}

impl Report {
    fn json(&self) -> String {
        serde_json::json!({
            "has_shadow": self.has_shadow,
            "level": self.level,
            "floating_panel": self.floating_panel,
            "hides_on_deactivate": self.hides_on_deactivate,
            "unframed": [self.unframed.0, self.unframed.1],
            "framed": [self.framed.0, self.framed.1],
            "perimeter_alpha": self.perimeter_alpha,
            "centre_alpha": self.centre_alpha,
            "ink": self.ink.map(|(l, t, r, b)| [l, t, r, b]),
        })
        .to_string()
    }
}

/// The PNG to write, when this run is a probe.
pub fn requested() -> Option<PathBuf> {
    std::env::var_os(ENV)
        .filter(|path| !path.is_empty())
        .map(PathBuf::from)
}

/// Runs the panel alone: the window `crate::run` gives it (the same options,
/// spec and view), opened where a summon puts it, with the probe as its poll.
pub fn run(argv: Vec<String>) {
    rune::run_windows_with_args(rune::RunOptions { accessory: true }, argv, |_| {
        let mut spec = super::spec();
        spec.poll = Some(poll);
        let panel = rune::App::new(spec).windowless();
        let handle = panel.handle();
        let (display, placement) = super::window::PLACE;
        handle.place(display, placement);
        handle.open();
        vec![super::window::spec(panel)]
    });
}

fn poll(s: &mut App, now: f64, tx: &mut Tx) -> bool {
    static TRIED: AtomicU32 = AtomicU32::new(0);
    let changed = s.poll(now, tx);
    if now < SETTLE {
        tx.wake_after(Duration::from_secs_f64(SETTLE - now));
        return changed;
    }
    let Some(out) = requested() else {
        return changed;
    };
    let tries = TRIED.fetch_add(1, Ordering::Relaxed) + 1;
    match capture(&out) {
        // Not presented yet: its first frame is still on its way.
        Ok(report) if report.centre_alpha == 0 && tries < TRIES => tx.wake_after(RETRY),
        Ok(report) => {
            println!("{}", report.json());
            tx.quit();
        }
        Err(_) if tries < TRIES => tx.wake_after(RETRY),
        Err(e) => {
            eprintln!("{ENV}: {e}");
            tx.quit();
        }
    }
    changed
}

/// Captures the panel's window twice, with and without WindowServer's
/// framing, writes the framed image to `out` and measures it.
fn capture(out: &Path) -> Result<Report, String> {
    let mtm = MainThreadMarker::new().ok_or("not on the main thread")?;
    let windows = NSApplication::sharedApplication(mtm).windows().to_vec();
    let (window, ns_panel) = windows
        .iter()
        .find_map(|w| {
            w.isVisible()
                .then(|| Some((w, w.downcast_ref::<NSPanel>()?)))
                .flatten()
        })
        .ok_or("the panel has no window yet")?;
    let number =
        u32::try_from(window.windowNumber()).map_err(|_| "the panel has no window number")?;
    let framed = Pixels::of_window(number, CGWindowImageOption::BestResolution)?;
    let unframed = Pixels::of_window(
        number,
        CGWindowImageOption::BestResolution | CGWindowImageOption::BoundsIgnoreFraming,
    )?;
    let report = Report {
        has_shadow: window.hasShadow(),
        level: window.level(),
        floating_panel: ns_panel.isFloatingPanel(),
        hides_on_deactivate: window.hidesOnDeactivate(),
        unframed: (unframed.width, unframed.height),
        framed: (framed.width, framed.height),
        perimeter_alpha: framed.perimeter_alpha(),
        centre_alpha: framed.alpha(framed.width / 2, framed.height / 2),
        ink: framed.ink(),
    };
    let (width, height) = (framed.width as u32, framed.height as u32);
    rune::render::write_png(out, width, height, &framed.straight_rgba())
        .map_err(|e| format!("{}: {e}", out.display()))?;
    Ok(report)
}

/// A captured image: 8-bit premultiplied pixels, four bytes each.
struct Pixels {
    width: usize,
    height: usize,
    row: usize,
    bytes: Vec<u8>,
    /// Where red, green, blue and alpha sit in a pixel's four bytes.
    rgba: [usize; 4],
}

impl Pixels {
    /// WindowServer's image of one of this process's own windows.
    fn of_window(number: u32, option: CGWindowImageOption) -> Result<Pixels, String> {
        // `CGRectNull`: the smallest rectangle that holds the window.
        let null = CGRect::new(
            CGPoint::new(f64::INFINITY, f64::INFINITY),
            CGSize::new(0.0, 0.0),
        );
        // ScreenCaptureKit, its replacement, needs the Screen Recording
        // permission even for a process's own window; this doesn't.
        #[expect(deprecated, reason = "the only capture that needs no permission")]
        let image = objc2_core_graphics::CGWindowListCreateImage(
            null,
            CGWindowListOption::OptionIncludingWindow,
            number,
            option,
        )
        .ok_or("WindowServer gave no image of the window")?;
        let image = Some(&*image);
        if CGImage::bits_per_pixel(image) != 32 {
            return Err("the capture isn't 32 bits a pixel".into());
        }
        let alpha_first = match CGImage::alpha_info(image) {
            CGImageAlphaInfo::PremultipliedFirst | CGImageAlphaInfo::First => true,
            CGImageAlphaInfo::PremultipliedLast | CGImageAlphaInfo::Last => false,
            _ => return Err("the capture has no alpha channel".into()),
        };
        let little = CGImage::byte_order_info(image) == CGImageByteOrderInfo::Order32Little;
        let rgba = match (alpha_first, little) {
            (true, true) => [2, 1, 0, 3],   // BGRA
            (true, false) => [1, 2, 3, 0],  // ARGB
            (false, true) => [3, 2, 1, 0],  // ABGR
            (false, false) => [0, 1, 2, 3], // RGBA
        };
        let bytes = CGDataProvider::data(CGImage::data_provider(image).as_deref())
            .ok_or("the capture has no pixels")?
            .to_vec();
        let pixels = Pixels {
            width: CGImage::width(image),
            height: CGImage::height(image),
            row: CGImage::bytes_per_row(image),
            bytes,
            rgba,
        };
        let needed = pixels.row * pixels.height;
        if pixels.width == 0 || pixels.row < pixels.width * 4 || pixels.bytes.len() < needed {
            return Err("the capture is empty".into());
        }
        Ok(pixels)
    }

    fn pixel(&self, x: usize, y: usize) -> &[u8] {
        let at = y * self.row + x * 4;
        &self.bytes[at..at + 4]
    }

    fn alpha(&self, x: usize, y: usize) -> u8 {
        self.pixel(x, y)[self.rgba[3]]
    }

    fn perimeter_alpha(&self) -> u8 {
        let (right, bottom) = (self.width - 1, self.height - 1);
        let rows = (0..self.width).flat_map(|x| [(x, 0), (x, bottom)]);
        let columns = (0..self.height).flat_map(|y| [(0, y), (right, y)]);
        rows.chain(columns)
            .map(|(x, y)| self.alpha(x, y))
            .max()
            .unwrap_or(0)
    }

    fn ink(&self) -> Option<(usize, usize, usize, usize)> {
        let mut ink: Option<(usize, usize, usize, usize)> = None;
        for y in 0..self.height {
            for x in 0..self.width {
                if self.alpha(x, y) == 0 {
                    continue;
                }
                let (l, t, r, b) = ink.unwrap_or((x, y, x, y));
                ink = Some((l.min(x), t.min(y), r.max(x), b.max(y)));
            }
        }
        ink
    }

    /// PNG's pixels: red, green, blue, alpha, the colour not premultiplied.
    fn straight_rgba(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.width * self.height * 4);
        for y in 0..self.height {
            for x in 0..self.width {
                let pixel = self.pixel(x, y);
                let alpha = pixel[self.rgba[3]];
                for channel in &self.rgba[..3] {
                    let value = u32::from(pixel[*channel]);
                    let straight = (value * 255).checked_div(u32::from(alpha)).unwrap_or(0);
                    out.push(straight.min(255) as u8);
                }
                out.push(alpha);
            }
        }
        out
    }
}
