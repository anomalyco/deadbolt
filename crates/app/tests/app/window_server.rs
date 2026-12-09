//! What macOS itself draws for the quick panel's real window, which no
//! headless run can show: `--snap` renders Rune's frame offscreen and never
//! makes a window. A window that keeps macOS's own shadow gets a rectangular
//! shadow and rim drawn around its whole frame, and the panel's frame is a
//! transparent margin around the card.
//!
//! `deadbolt-ui` captures its own window (`panel/probe.rs`), which needs no
//! Screen Recording permission. It opens a real window that takes the
//! keyboard for a moment, and the card is only drawn while a display is
//! awake, so the test is ignored by default:
//!
//! ```sh
//! DEADBOLT_PANEL_PROOF=/tmp/panel.png cargo test -p deadbolt-app --test app window_server -- --ignored
//! ```
//!
//! `DEADBOLT_PANEL_PROOF` keeps the captured image; without it the image is
//! measured and thrown away.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use deadbolt_app::panel::probe;

/// What the probe printed (`probe::Report`).
struct Report {
    has_shadow: bool,
    level: i64,
    floating_panel: bool,
    hides_on_deactivate: bool,
    unframed: (u64, u64),
    framed: (u64, u64),
    perimeter_alpha: u64,
    centre_alpha: u64,
    /// Left, top, right, bottom.
    ink: Option<[u64; 4]>,
}

fn pair(value: &serde_json::Value) -> (u64, u64) {
    (
        value[0].as_u64().expect("a width"),
        value[1].as_u64().expect("a height"),
    )
}

/// Opens the panel on `scene` as a real window and has it report what
/// WindowServer shows, writing the image to `png`.
fn capture(scene: &str, png: &Path) -> Report {
    let mut child = Command::new(env!("CARGO_BIN_EXE_deadbolt-ui"))
        .args(["--window", "panel", "--scene", scene, "--theme", "dark"])
        .env(probe::ENV, png)
        .env("RUNE_PERF_WARN", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .expect("deadbolt-ui starts");
    let deadline = Instant::now() + Duration::from_secs(120);
    while child.try_wait().expect("deadbolt-ui is ours").is_none() {
        if Instant::now() > deadline {
            child.kill().expect("deadbolt-ui stops");
            panic!("deadbolt-ui never reported on its window");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let output = child.wait_with_output().expect("its output");
    let stdout = String::from_utf8(output.stdout).expect("text");
    let line = stdout.lines().last().expect("a report");
    let json: serde_json::Value = serde_json::from_str(line).expect("the report is JSON");
    Report {
        has_shadow: json["has_shadow"].as_bool().expect("has_shadow"),
        level: json["level"].as_i64().expect("level"),
        floating_panel: json["floating_panel"].as_bool().expect("floating_panel"),
        hides_on_deactivate: json["hides_on_deactivate"]
            .as_bool()
            .expect("hides_on_deactivate"),
        unframed: pair(&json["unframed"]),
        framed: pair(&json["framed"]),
        perimeter_alpha: json["perimeter_alpha"].as_u64().expect("perimeter_alpha"),
        centre_alpha: json["centre_alpha"].as_u64().expect("centre_alpha"),
        ink: json["ink"].as_array().map(|ink| {
            let edge = |i: usize| ink[i].as_u64().expect("an edge");
            [edge(0), edge(1), edge(2), edge(3)]
        }),
    }
}

#[test]
#[ignore = "opens a real window that takes the keyboard for a moment, and needs a display awake"]
fn macos_draws_nothing_around_the_card() {
    let kept = std::env::var_os("DEADBOLT_PANEL_PROOF").map(PathBuf::from);
    let scratch = tempfile::tempdir().expect("a directory");
    let png = kept.unwrap_or_else(|| scratch.path().join("panel.png"));
    let report = capture("empty", &png);

    assert!(
        !report.has_shadow,
        "the panel's window keeps macOS's shadow"
    );
    assert_eq!(
        report.level,
        deadbolt_app::panel::window::MACOS_FLOATING_LEVEL as i64,
        "the panel floats above normal windows"
    );
    assert!(report.floating_panel, "the panel is a floating NSPanel");
    assert!(
        !report.hides_on_deactivate,
        "the panel stays visible when Deadbolt is inactive"
    );
    assert_eq!(
        report.framed, report.unframed,
        "WindowServer frames the panel's window in something of its own"
    );
    assert_eq!(
        report.centre_alpha, 255,
        "the card was never drawn: is every display asleep?"
    );
    assert_eq!(
        report.perimeter_alpha, 0,
        "something is drawn on the window's outermost pixels"
    );
    // The card's shadow ends inside the window on every side, and reaches
    // furthest below the card, where it's cast.
    let (width, height) = report.framed;
    let [left, top, right, bottom] = report.ink.expect("the card is drawn");
    assert!(left > 0 && top > 0 && right < width - 1 && bottom < height - 1);
    assert!(height - 1 - bottom < top, "the shadow is cast upwards");
}
