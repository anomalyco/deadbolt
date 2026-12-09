//! Small windows, headless: the vault's nudges float in the window's corner
//! (rune-kit's `ToastRegion`), one at a time, without taking the page's
//! height, and wait while a form is open; the form keeps room for its fields
//! to scroll between its head and its Cancel and Save at every window size
//! the app allows, under any of the page's own notices.

use deadbolt_app::model::App;
use rune::{Env, Runtime};

const FRAME: f64 = 1.0 / 60.0;
/// The app's minimum window, short ones, and its default.
const SIZES: [(f32, f32); 4] = [
    (640.0, 420.0),
    (700.0, 450.0),
    (850.0, 480.0),
    (820.0, 540.0),
];

fn runtime(scene: &str, size: (f32, f32)) -> Runtime<App> {
    let app = rune::tooling::initial_state(&deadbolt_app::spec(), Some(scene));
    let mut rt = Runtime::new(
        app,
        deadbolt_app::view::app,
        size,
        Env {
            system_dark: true,
            scale: 1.0,
        },
    );
    rt.poll = Some(|s, now, tx| s.poll(now, tx));
    rt.on_key = Some(|s, ev, tx| s.on_key(ev, tx));
    settle(&mut rt, 1.0);
    rt
}

fn settle(rt: &mut Runtime<App>, seconds: f64) {
    for _ in 0..(seconds / FRAME).round() as usize {
        rt.frame(FRAME);
    }
}

fn press(rt: &mut Runtime<App>, key: &str) {
    let (x, y) = rt.find(key).unwrap_or_else(|| panic!("{key} is on screen"));
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    settle(rt, 1.0);
}

/// The innermost element keyed `key`: x, y, width, height.
fn rect(rt: &Runtime<App>, key: &str) -> [f32; 4] {
    rt.elements()
        .into_iter()
        .rfind(|e| e.key.as_deref() == Some(key))
        .map(|e| e.rect)
        .unwrap_or_else(|| panic!("no {key}"))
}

fn inside(r: [f32; 4], (w, h): (f32, f32)) -> bool {
    r[0] >= 0.0 && r[1] >= 0.0 && r[0] + r[2] <= w + 0.5 && r[1] + r[3] <= h + 0.5
}

/// Where a nudge sits: `ToastRegion`'s corner, 32 pt from the right and 48
/// from the bottom.
fn in_the_corner(card: [f32; 4], (w, h): (f32, f32)) -> bool {
    (card[0] + card[2] - (w - 32.0)).abs() < 0.5 && (card[1] + card[3] - (h - 48.0)).abs() < 0.5
}

#[test]
fn nudges_float_in_the_corner_without_taking_the_pages_height() {
    for size in SIZES {
        let plain = runtime("vault", size);
        let mut rt = runtime("nudges", size);
        assert_eq!(
            rect(&rt, "page-scroll")[3],
            rect(&plain, "page-scroll")[3],
            "{size:?}: the page keeps its height"
        );
        assert!(
            rt.find("command-offer").is_none(),
            "{size:?}: one at a time"
        );
        let card = rect(&rt, "shortcut-notice");
        assert!(in_the_corner(card, size), "{size:?}: {card:?}");

        press(&mut rt, "dismiss");
        assert!(rt.find("shortcut-notice").is_none());
        let card = rect(&rt, "command-offer");
        assert!(
            in_the_corner(card, size),
            "{size:?}: the next one: {card:?}"
        );
        press(&mut rt, "dismiss");
        assert!(rt.find("toast-region").is_none(), "{size:?}: none left");
    }
}

#[test]
fn a_form_keeps_its_fields_and_buttons_in_any_window() {
    for size in SIZES {
        let mut rt = runtime("new-login-nudges", size);
        assert!(
            rt.find("toast-region").is_none(),
            "{size:?}: the nudges wait for the form"
        );
        let fields = rect(&rt, "form-scroll");
        assert!(
            fields[3] >= 120.0,
            "{size:?}: the fields have room to scroll: {fields:?}"
        );
        for key in ["name-row", "cancel", "save"] {
            assert!(inside(rect(&rt, key), size), "{size:?}: {key} is in view");
        }
        for key in ["cancel", "save"] {
            assert!(
                rect(&rt, key)[1] >= fields[1] + fields[3],
                "{size:?}: {key} sits under the fields"
            );
        }

        press(&mut rt, "cancel");
        assert!(!rt.state.editing());
        let card = rect(&rt, "shortcut-notice");
        assert!(in_the_corner(card, size), "{size:?}: back after the form");
    }
}
/// The page's own notices (a copy's countdown, an import's result, the
/// daemon's trouble) stack under the form, never over it: however many there
/// are, the fields keep room to scroll and Cancel and Save stay clear.
#[test]
fn the_pages_notices_never_shut_a_forms_fields() {
    for size in SIZES {
        let mut rt = runtime("copied", size);
        rt.update(|s, _| {
            s.new_item();
            s.close_types();
            s.import.imported = Some(("Imported 3 items".into(), s.clock));
            s.notice = Some("The daemon stopped answering.".into());
        });
        settle(&mut rt, 1.0);
        let fields = rect(&rt, "form-scroll");
        assert!(fields[3] >= 96.0, "{size:?}: {fields:?}");
        for notice in ["copy-notice", "imported", "daemon-notice"] {
            let n = rect(&rt, notice);
            for key in ["form-scroll", "cancel", "save"] {
                let r = rect(&rt, key);
                assert!(
                    n[1] >= r[1] + r[3],
                    "{size:?}: {notice} {n:?} is under {key} {r:?}"
                );
            }
        }
    }
}
