//! The quick panel, headless and offline: each state renders inside the card,
//! it opens fresh and at rest, Escape and a copy both close it, its motion
//! (rows filtering, the footer's copy line, the close fading) never pops, it
//! shares one clipboard with the main window, and its global shortcut brings
//! it up from anywhere.

use deadbolt_app::daemon::{Daemon, Done, Job, Values};
use deadbolt_app::model::{App, Screen, VaultPane};

use deadbolt_app::panel::window::Windows;
use deadbolt_app::panel::{self, Phase};
use deadbolt_proto::daemon::{Change, ItemInfo};
use rune::clipboard::MemoryClipboard;
use rune::{Env, Key, KeyEvent, Mods, Runtime, Shell};

const FRAME: f64 = 1.0 / 60.0;
/// The footer once github.com's password is copied, as the vault's notice says it.
const COPIED: &str = "Copied, clears in 0:30";
/// Every login's password in the scenes.
const PASSWORD: &str = "correct-horse-battery-staple";

fn runtime(scene: &str, dark: bool) -> Runtime<App> {
    let app = rune::tooling::initial_state(&panel::spec(), Some(scene));
    let mut rt = Runtime::new(
        app,
        panel::view::panel,
        panel::SIZE,
        Env {
            system_dark: dark,
            scale: 1.0,
        },
    );
    rt.poll = Some(|s, now, tx| s.poll(now, tx));
    rt.on_key = Some(|s, ev, tx| s.panel_key(ev, tx));
    rt.frame(0.0);
    rt
}

fn main_scene(scene: &str) -> Runtime<App> {
    let app = rune::tooling::initial_state(&deadbolt_app::spec(), Some(scene));
    let mut rt = Runtime::new(
        app,
        deadbolt_app::view::app,
        (820.0, 540.0),
        Env {
            system_dark: true,
            scale: 1.0,
        },
    );
    rt.poll = Some(|s, now, tx| s.poll(now, tx));
    rt.on_key = Some(|s, ev, tx| s.on_key(ev, tx));
    rt.frame(0.0);
    rt
}

/// The main window, on the vault scene with an item's values showing.
fn main_window() -> Runtime<App> {
    main_scene("vault")
}

/// One clipboard for both windows, as Rune gives every window in a process.
fn share_clipboard(windows: [&mut Runtime<App>; 2]) -> MemoryClipboard {
    let clipboard = rune::clipboard::memory();
    for rt in windows {
        rt.use_clipboard(&clipboard);
    }
    clipboard
}

fn board(clipboard: &MemoryClipboard) -> Option<String> {
    clipboard.text().map(|t| t.as_str().to_owned())
}

/// Both windows on the same clock, `seconds` on.
fn both(a: &mut Runtime<App>, b: &mut Runtime<App>, seconds: f64) {
    a.frame(seconds);
    b.frame(seconds);
}

/// The panel as `--panel` starts it: opened, and the main window never was.
fn alone(rt: &mut Runtime<App>) {
    let main = rune::App::new(deadbolt_app::spec());
    let quick = rune::App::new(panel::spec());
    rt.state.windows = Some(Windows::new(main.handle(), quick.handle()));
    rt.state.panel.as_mut().unwrap().opens = 1;
}

/// The daemon's answer to the list a summon asks for (the tests' daemon is offline).
fn answer_list(rt: &mut Runtime<App>, items: &[ItemInfo]) {
    let items = items.to_vec();
    rt.update(move |s, tx| {
        let generation = s.generation();
        s.apply(
            Done::Items {
                generation,
                result: Ok(items),
            },
            tx,
        );
    });
}

/// The default shortcut's chord on this platform.
fn shortcut() -> KeyEvent {
    KeyEvent {
        key: Key::Text(" ".into()),
        mods: Mods {
            cmd: cfg!(target_os = "macos"),
            ctrl: !cfg!(target_os = "macos"),
            shift: true,
            ..Mods::default()
        },
    }
}

fn frames(rt: &mut Runtime<App>, n: usize) {
    for _ in 0..n {
        rt.frame(FRAME);
    }
}

fn key(key: Key) -> KeyEvent {
    KeyEvent {
        key,
        mods: Mods::default(),
    }
}

/// (rect, opacity, visible rect) of the innermost element keyed `key`.
fn find(rt: &Runtime<App>, key: &str) -> Option<([f32; 4], f32)> {
    rt.elements()
        .into_iter()
        .rfind(|e| e.key.as_deref() == Some(key))
        .map(|e| (e.rect, e.opacity))
}

fn shows(rt: &Runtime<App>, s: &str) -> bool {
    rt.elements()
        .iter()
        .any(|e| e.text.as_deref() == Some(s) && e.opacity > 0.0)
}

/// The footer's line once it's fully in: what ⏎ does or the copy, a failed
/// copy, or a notice.
fn footer(rt: &Runtime<App>) -> String {
    let elements = rt.elements();
    let Some(line) = elements.iter().rposition(|e| {
        e.key
            .as_deref()
            .is_some_and(|k| matches!(k, "footer-line" | "failed") || k.starts_with("notice:"))
            && e.opacity >= 0.99
    }) else {
        return String::new();
    };
    elements
        .iter()
        .filter(|e| e.parent == Some(line))
        .find_map(|e| e.text.clone())
        .unwrap_or_default()
}

/// A rolling label's glyphs: (text, rect, opacity).
fn glyphs(rt: &Runtime<App>, label: &str) -> Vec<(String, [f32; 4], f32)> {
    let prefix = format!("{label}.");
    rt.elements()
        .into_iter()
        .filter(|e| e.key.as_deref().is_some_and(|k| k.starts_with(&prefix)))
        .filter_map(|e| Some((e.text?, e.rect, e.opacity)))
        .collect()
}

/// The glyphs of a rolling label that are at rest, in order: opaque, and
/// centred on its line (the label's rect also holds the roll's fade).
fn steady(rt: &Runtime<App>, label: &str) -> String {
    let rect = find(rt, label).expect("the label").0;
    let middle = rect[1] + rect[3] / 2.0;
    glyphs(rt, label)
        .iter()
        .filter(|g| g.2 >= 0.99 && (g.1[1] + g.1[3] / 2.0 - middle).abs() < 0.01)
        .map(|g| g.0.as_str())
        .collect()
}

fn phase(rt: &Runtime<App>) -> Phase {
    rt.state.panel_phase().unwrap()
}

#[test]
fn every_state_renders_inside_the_card() {
    let states: &[(&str, &[&str])] = &[
        ("connecting", &["Starting Deadbolt…"]),
        ("empty", &["Cloudflare", "github.com"]),
        ("filtering", &["github.com", "gitlab.com"]),
        ("no-match", &["No matches"]),
        ("empty-vault", &["No items yet"]),
        ("locked", &["Unlock Deadbolt"]),
        (
            "locked-error",
            &["That passphrase didn't unlock this device."],
        ),
        ("not-set-up", &["Set up Deadbolt", "Open Deadbolt"]),
        ("failed", &["Can't reach Deadbolt", "Try again"]),
    ];
    for dark in [true, false] {
        for (scene, texts) in states {
            let mut rt = runtime(scene, dark);
            frames(&mut rt, 30);
            for text in *texts {
                assert!(shows(&rt, text), "{scene}: no {text:?}");
            }
            let enter = match *scene {
                "empty" | "filtering" => "Copy password",
                "locked" | "locked-error" => "Unlock",
                "not-set-up" => "Open Deadbolt",
                "failed" => "Try again",
                _ => "",
            };
            assert_eq!(footer(&rt), enter, "{scene}: what ⏎ does");
            let elements = rt.elements();
            let rect = find(&rt, "card").expect("the card").0;
            let rule = find(&rt, "rule-bottom").expect("the footer rule").0;
            assert!(
                (rect[1] + rect[3] - (panel::SIZE.1 - panel::MARGIN)).abs() < 0.5,
                "{scene}: the card fills the window less its margin ({rect:?})"
            );
            for e in &elements {
                let bottom = e.visible[1] + e.visible[3];
                if e.text.is_some() && e.visible[3] > 0.0 && e.rect[1] < rule[1] {
                    assert!(
                        bottom <= rule[1] + 0.5,
                        "{scene}: {:?} spills past the body ({bottom} > {})",
                        e.text,
                        rule[1]
                    );
                }
            }
        }
    }
    let rt = runtime("filtering", true);
    assert!(!shows(&rt, "fly.io"), "filtering hides what doesn't match");
}

#[test]
fn the_copied_state_shows_the_countdown() {
    let mut rt = runtime("copied", true);
    frames(&mut rt, 36);
    assert_eq!(footer(&rt), COPIED);
    assert!(matches!(phase(&rt), Phase::Copied { .. }));
}

#[test]
fn it_opens_fresh_and_at_rest() {
    let mut rt = runtime("filtering", true);
    rt.key(key(Key::Down));
    frames(&mut rt, 2);
    let items = rt.state.items.clone();
    rt.update(|s, tx| s.dismiss(tx));
    frames(&mut rt, 30);
    assert_eq!(phase(&rt), Phase::Hidden);
    assert_eq!(rt.state.selected, None, "hiding forgets the selection");
    assert!(rt.state.items.is_empty(), "and the list");

    rt.update(|s, tx| s.summon(tx));
    rt.frame(FRAME);
    answer_list(&mut rt, &items);
    rt.frame(FRAME);
    assert_eq!(phase(&rt), Phase::Open);
    assert_eq!(rt.state.search.text, "");
    assert!(rt.state.search.focused);
    let first = rt.state.visible().first().map(|i| i.id.clone());
    assert_eq!(rt.state.selected, first, "the first item is selected");
    let elements = rt.elements();
    assert_eq!(find(&rt, "card").unwrap().1, 1.0, "no fade in");
    let moving: Vec<_> = elements
        .iter()
        .filter(|e| e.moving || (e.opacity > 0.0 && e.opacity < 1.0 && e.text.is_some()))
        .map(|e| e.key.clone())
        .collect();
    assert!(moving.is_empty(), "nothing animates on open: {moving:?}");
}

#[test]
fn it_has_no_settings_or_install_offer_and_keeps_its_keys() {
    let mut rt = runtime("empty", true);
    rt.update(|s, _| {
        s.installer = Some(deadbolt_app::install::Installer::fixture());
        s.pane = VaultPane::Settings;
    });
    frames(&mut rt, 10);
    for text in ["Settings", "Install the deadbolt command", "Install…"] {
        assert!(!shows(&rt, text), "the panel shows {text:?}");
    }

    let first = rt.state.selected.clone();
    rt.key(key(Key::Down));
    rt.frame(FRAME);
    assert_ne!(rt.state.selected, first, "↓ moves the selection");
    rt.key(key(Key::Escape));
    rt.frame(FRAME);
    assert!(matches!(phase(&rt), Phase::Closing { .. }), "Escape closes");
    assert!(rt.state.settings_open(), "no popover took the keys");
}

#[test]
fn escape_fades_the_card_then_hides() {
    let mut rt = runtime("empty", true);
    frames(&mut rt, 10);
    rt.key(key(Key::Escape));
    rt.frame(FRAME);
    fades_then_hides(&mut rt, "Escape");
}

/// A window draws no frames while nothing moves, so the app's clock stands
/// still until an event's frame; the time passes with no poll.
fn idle(rt: &mut Runtime<App>) {
    let poll = rt.poll.take();
    rt.frame(5.0);
    rt.poll = poll;
}

fn fades_then_hides(rt: &mut Runtime<App>, how: &str) {
    assert!(matches!(phase(rt), Phase::Closing { .. }), "{how} closes");
    frames(rt, 5);
    let fade = find(rt, "card").expect("still fading").1;
    assert!(fade > 0.0 && fade < 1.0, "{how}: the card fades ({fade})");
    frames(rt, 20);
    assert_eq!(phase(rt), Phase::Hidden, "{how}");
    let gone = find(rt, "card").map_or(0.0, |c| c.1);
    assert!(
        gone < 0.01,
        "{how}: faded out by the time it hides ({gone})"
    );
}

#[test]
fn after_a_pause_escape_and_clicking_away_still_fade() {
    let mut rt = runtime("empty", true);
    frames(&mut rt, 10);
    idle(&mut rt);
    rt.key(key(Key::Escape));
    rt.frame(FRAME);
    fades_then_hides(&mut rt, "Escape");

    let mut rt = runtime("empty", true);
    frames(&mut rt, 10);
    idle(&mut rt);
    rt.update(|s, tx| s.panel_focus(false, tx));
    rt.frame(FRAME);
    fades_then_hides(&mut rt, "clicking away");
}

#[test]
fn after_a_pause_a_copy_still_confirms() {
    let mut rt = runtime("empty", true);
    frames(&mut rt, 10);
    idle(&mut rt);
    rt.key(key(Key::Enter));
    rt.frame(FRAME);
    assert!(matches!(phase(&rt), Phase::Copied { .. }));
    frames(&mut rt, 50);
    assert!(
        matches!(phase(&rt), Phase::Copied { .. }),
        "the confirmation shows its full time"
    );
    frames(&mut rt, 30);
    assert!(matches!(phase(&rt), Phase::Closing { .. } | Phase::Hidden));
}

/// Summoned again while the close still fades: the card comes back at rest,
/// not fading back in from where its close had got to.
#[test]
fn a_summon_during_the_close_lands_at_rest() {
    let mut rt = runtime("empty", true);
    let items = rt.state.items.clone();
    frames(&mut rt, 10);
    rt.key(key(Key::Escape));
    frames(&mut rt, 6);
    let fade = find(&rt, "card").expect("still fading").1;
    assert!(fade > 0.0 && fade < 1.0, "mid-close ({fade})");

    rt.update(|s, tx| s.summon(tx));
    rt.frame(FRAME);
    answer_list(&mut rt, &items);
    rt.frame(FRAME);
    assert_eq!(phase(&rt), Phase::Open);
    assert_eq!(find(&rt, "card").unwrap().1, 1.0, "no fade back in");
}

#[test]
fn the_shortcut_closes_it() {
    let mut rt = runtime("empty", true);
    frames(&mut rt, 10);
    rt.key(shortcut());
    rt.frame(FRAME);
    assert!(matches!(phase(&rt), Phase::Closing { .. }));
    assert_eq!(rt.state.search.text, "", "the space isn't typed");
}

#[test]
fn escape_on_the_locked_panel_closes_it_and_forgets_the_passphrase() {
    let mut rt = runtime("locked", true);
    frames(&mut rt, 2);
    for c in "hunt".chars() {
        rt.key(key(Key::Text(c.into())));
    }
    rt.frame(FRAME);
    assert_eq!(rt.state.passphrase.text, "hunt");
    rt.key(key(Key::Escape));
    rt.frame(FRAME);
    assert!(
        matches!(phase(&rt), Phase::Closing { .. }),
        "Escape closes, not just blurs the field"
    );
    assert!(
        rt.state.passphrase.text.is_empty(),
        "forgotten as the card starts leaving"
    );
    assert!(rt.state.passphrase.is_secure());
    frames(&mut rt, 30);
    assert_eq!(phase(&rt), Phase::Hidden);
}

/// The locked panel's passphrase field hands ⇧⌘Space to the panel, which
/// closes and forgets what was typed.
#[test]
fn the_shortcut_closes_the_locked_panel_from_its_field() {
    let mut rt = runtime("locked", true);
    frames(&mut rt, 2);
    assert!(rt.has_secure_focus());
    for c in "hunt".chars() {
        rt.key(key(Key::Text(c.into())));
    }
    rt.key(shortcut());
    rt.frame(FRAME);
    assert!(matches!(phase(&rt), Phase::Closing { .. }));
    assert!(rt.state.passphrase.text.is_empty());
    assert!(rt.state.passphrase.is_secure());
}

/// Both unlock fields: a paste (what ⌘V does) lands on one line, but nothing
/// copies, cuts or undoes the passphrase out, ⌃ and ⇧⌘ chords type nothing,
/// and closing leaves an empty secure field.
#[test]
fn the_passphrase_stays_in_its_field() {
    let with = |key, mods| KeyEvent { key, mods };
    let cmd = Mods {
        cmd: true,
        ..Mods::default()
    };
    let ctrl = Mods {
        ctrl: true,
        ..Mods::default()
    };
    for mut rt in [runtime("locked", true), main_scene("locked")] {
        frames(&mut rt, 2);
        assert!(rt.has_secure_focus());
        for c in "hunter".chars() {
            rt.key(key(Key::Text(c.into())));
        }
        rt.paste("2\t2\r\n");
        rt.frame(FRAME);
        assert_eq!(rt.state.passphrase.text, "hunter22");
        for c in ['a', 'c', 'x', 'z'] {
            rt.key(with(Key::Command(c), cmd));
        }
        rt.key(with(Key::Text("j".into()), ctrl));
        rt.frame(FRAME);
        assert_eq!(rt.state.passphrase.text, "hunter22");
        if rt.state.panel.is_none() {
            rt.key(shortcut());
            rt.frame(FRAME);
        }
        assert_eq!(rt.state.passphrase.text, "hunter22");
        assert!(rt.copy_request.is_none(), "nothing reaches the clipboard");
        assert!(
            !rt.elements()
                .iter()
                .any(|e| e.text.as_deref().is_some_and(|t| t.contains("hunter"))),
            "the passphrase never shows"
        );
        rt.update(|s, tx| s.close(tx));
        assert!(rt.state.passphrase.text.is_empty());
        assert!(rt.state.passphrase.is_secure());
    }
}

#[test]
fn the_username_hint_shows_only_for_logins_with_one() {
    let mut rt = runtime("empty", true);
    frames(&mut rt, 10);
    assert!(shows(&rt, "Username"));
    let card = rt
        .state
        .visible()
        .iter()
        .position(|i| i.kind == "card")
        .unwrap();
    for _ in 0..card {
        rt.key(key(Key::Down));
        rt.frame(FRAME);
    }
    frames(&mut rt, 30);
    assert_eq!(footer(&rt), "Copy number");
    assert!(
        find(&rt, "h-user").is_none_or(|(_, o)| o < 0.01),
        "a card has no username: the hint fades out"
    );
    // ⇧⏎ anyway says so, in the footer.
    rt.update(|s, tx| {
        s.detail = s.selected_item().cloned();
        s.copy_field("username", tx);
    });
    frames(&mut rt, 30);
    assert_eq!(footer(&rt), "Visa •••• 4242 has no username");
}

/// Clicking away goes as Escape does: the card fades, the window hides, and
/// what was read and typed is forgotten.
#[test]
fn clicking_away_closes_it_and_forgets() {
    for scene in ["filtering", "locked"] {
        let mut rt = runtime(scene, true);
        rt.key(key(Key::Down));
        rt.key(key(Key::Text("h".into())));
        frames(&mut rt, 2);
        rt.update(|s, tx| s.panel_focus(true, tx));
        rt.frame(FRAME);
        assert_eq!(
            phase(&rt),
            Phase::Open,
            "{scene}: gaining focus does nothing"
        );

        rt.update(|s, tx| s.panel_focus(false, tx));
        rt.frame(FRAME);
        assert!(matches!(phase(&rt), Phase::Closing { .. }), "{scene}");
        assert!(rt.state.passphrase.text.is_empty(), "{scene}");
        frames(&mut rt, 30);
        assert_eq!(phase(&rt), Phase::Hidden, "{scene}");
        assert!(
            rt.state.items.is_empty() && rt.state.selected.is_none(),
            "{scene}"
        );
        assert!(rt.state.detail.is_none(), "{scene}");
        let gone = find(&rt, "card").map_or(0.0, |c| c.1);
        assert!(gone < 0.01, "{scene}: faded out ({gone})");
    }
}

/// Losing focus to its own copy's close, or once hidden, changes nothing.
#[test]
fn focus_loss_while_closing_keeps_the_copy() {
    let mut rt = runtime("empty", true);
    frames(&mut rt, 2);
    rt.key(key(Key::Enter));
    rt.frame(FRAME);
    rt.update(|s, tx| s.panel_focus(false, tx));
    rt.frame(FRAME);
    assert!(matches!(phase(&rt), Phase::Closing { .. }));
    assert!(rt.state.copy_pending(), "the copy still counts down");
    frames(&mut rt, 30);
    rt.update(|s, tx| s.panel_focus(false, tx));
    rt.frame(FRAME);
    assert_eq!(phase(&rt), Phase::Hidden);
}

/// The placement request itself; place.rs checks where it lands.
/// macOS draws a window's own shadow and rim around its whole frame: for the
/// panel, a rectangle around the transparent margin the card sits in. The
/// card casts its own, so the window asks for none (`window_server` checks
/// what WindowServer then draws).
#[test]
fn its_window_asks_macos_for_no_shadow() {
    let options = format!("{:?}", panel::window::options());
    assert!(options.contains("shadow: Some(false)"), "{options}");
    assert!(
        options.contains(&format!(
            "level: Some({})",
            panel::window::MACOS_FLOATING_LEVEL
        )),
        "{options}"
    );
    let spec = panel::window::spec(rune::App::new(panel::spec()));
    assert!(spec.options.always_on_top);
}

#[test]
fn it_opens_under_the_pointer_near_the_top() {
    use rune::{Align, DisplayTarget, OverlayPlacement, ScreenEdge};
    let (display, placement) = panel::window::PLACE;
    assert_eq!(display, DisplayTarget::UnderPointer);
    let OverlayPlacement::Edge {
        edge,
        align,
        margin,
        inset,
    } = placement
    else {
        panic!("placed against an edge: {placement:?}");
    };
    assert_eq!((edge, align), (ScreenEdge::Top, Align::Center));
    assert!(margin > 0.0 && margin < 300.0);
    assert_eq!(inset, 0.0, "centred, not nudged");
    // The shortest screen it should fit whole: a 13-inch laptop's default, 900 pt tall.
    assert!(margin + panel::SIZE.1 <= 900.0);
}

/// With every hint showing (a login with a username and a code), each one,
/// `esc Close` last, sits whole inside the footer, at the panel's size and
/// in a card too narrow for everything: what ⏎ does gives up its room, and
/// no key is cut at the card's edge.
#[test]
fn the_footer_hints_fit_inside_the_card() {
    for (width, dark) in [(panel::SIZE.0, true), (panel::SIZE.0, false), (520.0, true)] {
        let app = rune::tooling::initial_state(&panel::spec(), Some("empty"));
        let mut rt = Runtime::new(
            app,
            panel::view::panel,
            (width, panel::SIZE.1),
            Env {
                system_dark: dark,
                scale: 1.0,
            },
        );
        rt.frame(0.0);
        frames(&mut rt, 10);
        let card = find(&rt, "card").expect("the card").0;
        let right = card[0] + card[2] - 16.0;
        let lead = find(&rt, "footer-lead").expect("what ⏎ does").0;
        let mut left = lead[0] + lead[2];
        for key in ["h-user", "h-code", "h-actions", "h-close"] {
            let rect = find(&rt, key).unwrap_or_else(|| panic!("{key} shows")).0;
            assert!(
                rect[0] >= left,
                "{key} at {rect:?} overlaps what's before it ({left})"
            );
            assert!(
                rect[0] + rect[2] <= right + 0.5,
                "{key} at {rect:?} runs past the footer's edge ({right})"
            );
            left = rect[0] + rect[2];
        }
        let close = rt
            .elements()
            .into_iter()
            .rfind(|e| e.text.as_deref() == Some("Close"))
            .expect("Close")
            .rect;
        assert!(close[0] + close[2] <= right + 0.5, "Close at {close:?}");
    }
}

#[test]
fn a_copy_confirms_then_closes_and_reopens_clean() {
    let mut rt = runtime("empty", true);
    let items = rt.state.items.clone();
    frames(&mut rt, 10);
    assert_eq!(footer(&rt), "Copy password");
    let hints =
        |rt: &Runtime<App>| ["h-user", "h-close"].map(|key| find(rt, key).map(|(rect, _)| rect));
    let resting = hints(&rt);
    assert!(resting[1].is_some(), "esc Close shows");
    rt.key(key(Key::Enter));
    rt.frame(FRAME);
    assert!(matches!(phase(&rt), Phase::Copied { .. }));
    assert_eq!(hints(&rt), resting, "the hints hold still");
    assert!(rt.state.copy.as_ref().is_some_and(|c| c.error.is_none()));
    let line = find(&rt, "footer-line").expect("the same line");
    assert!(line.1 >= 0.99, "the line stays; its label rolls");
    assert_eq!(
        steady(&rt, "footer-line-label"),
        "Cop",
        "only \"Cop\" stays put"
    );
    for _ in 0..36 {
        rt.frame(FRAME);
        assert_eq!(hints(&rt), resting, "the hints hold still");
    }
    assert_eq!(footer(&rt), COPIED);
    frames(&mut rt, 40);
    assert!(
        matches!(phase(&rt), Phase::Closing { .. } | Phase::Hidden),
        "it closes after the confirmation"
    );
    frames(&mut rt, 30);
    assert_eq!(phase(&rt), Phase::Hidden);
    assert!(rt.state.copy.is_some(), "the copy keeps counting down");
    assert!(rt.state.items.is_empty() && rt.state.detail.is_none());

    rt.update(|s, tx| s.summon(tx));
    rt.frame(FRAME);
    answer_list(&mut rt, &items);
    rt.frame(FRAME);
    assert_eq!(footer(&rt), "Copy password");
}

/// While the copy's confirmation shows, a click on another row picks
/// nothing: the selection, its values and the copy stay, and it still closes.
#[test]
fn a_row_click_during_the_confirmation_does_nothing() {
    let mut rt = runtime("empty", true);
    frames(&mut rt, 10);
    let selected = rt.state.selected.clone();
    rt.key(key(Key::Enter));
    rt.frame(FRAME);
    assert!(matches!(phase(&rt), Phase::Copied { .. }));
    let other = rt
        .state
        .visible()
        .iter()
        .map(|i| i.id.clone())
        .find(|i| Some(i) != selected.as_ref())
        .unwrap();
    let (x, y) = rt.find(&format!("item-{other}")).unwrap();
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    frames(&mut rt, 2);
    assert_eq!(rt.state.selected, selected, "the click selected a row");
    assert!(rt.state.detail.is_some(), "the values stay");
    assert!(rt.state.copy_pending(), "the copy stays");
    frames(&mut rt, 34);
    assert_eq!(footer(&rt), COPIED);
    frames(&mut rt, 40);
    assert!(matches!(phase(&rt), Phase::Closing { .. } | Phase::Hidden));
}

/// While the copy's confirmation shows, the search takes nothing: a paste
/// (the just-copied password, say), even after a click on the field, leaves
/// it empty and the selection where it was, and Escape still closes.
#[test]
fn a_paste_during_the_confirmation_does_nothing() {
    let mut rt = runtime("empty", true);
    frames(&mut rt, 10);
    let selected = rt.state.selected.clone();
    rt.key(key(Key::Enter));
    rt.frame(FRAME);
    assert!(matches!(phase(&rt), Phase::Copied { .. }));
    assert!(!rt.state.search.focused, "the search let go");
    rt.paste(PASSWORD);
    frames(&mut rt, 2);
    let (x, y) = rt.find("search-field").unwrap();
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    rt.paste(PASSWORD);
    frames(&mut rt, 2);
    assert_eq!(rt.state.search.text, "");
    assert!(!rt.state.search.focused);
    assert_eq!(rt.state.selected, selected);
    rt.key(key(Key::Escape));
    frames(&mut rt, 2);
    assert!(matches!(phase(&rt), Phase::Closing { .. } | Phase::Hidden));
}

/// While the copy's confirmation shows, the list holds still: changes and
/// replies are dropped and nothing is fetched, and the next summon fetches
/// the list again with the search focused.
#[test]
fn the_list_holds_still_during_the_confirmation() {
    let mut rt = runtime("empty", true);
    let (daemon, jobs, replies) = Daemon::scripted();
    rt.state.daemon = daemon;
    frames(&mut rt, 10);
    let items = rt.state.items.clone();
    let selected = rt.state.selected.clone();
    let vault = rt.state.status.clone().unwrap().vaults[0].id.clone();
    rt.key(key(Key::Enter));
    rt.frame(FRAME);
    assert!(matches!(phase(&rt), Phase::Copied { .. }));
    jobs.try_iter().count();

    let mut moved = items.clone();
    moved.retain(|i| Some(&i.id) != selected.as_ref());
    for done in [
        Done::Changed(Change::Items { vault }),
        Done::Changed(Change::Resync),
        Done::Items {
            generation: rt.state.generation(),
            result: Ok(moved),
        },
    ] {
        replies.send(done).unwrap();
    }
    frames(&mut rt, 2);
    assert!(
        !jobs.try_iter().any(|j| matches!(j, Job::List { .. })),
        "nothing fetched"
    );
    let ids = |items: &[ItemInfo]| items.iter().map(|i| i.id.clone()).collect::<Vec<_>>();
    assert_eq!(ids(&rt.state.items), ids(&items));
    assert_eq!(rt.state.selected, selected);

    frames(&mut rt, 120);
    assert_eq!(phase(&rt), Phase::Hidden);
    rt.update(|s, tx| s.summon(tx));
    frames(&mut rt, 2);
    assert!(jobs.try_iter().any(|j| matches!(j, Job::List { .. })));
    assert!(rt.state.search.focused);
}

/// A copy whose write fails says why in the footer, and the panel stays
/// open rather than closing on a confirmation.
#[test]
fn a_failed_copy_stays_open_and_says_why() {
    let mut rt = runtime("empty", true);
    let clip = share_clipboard([&mut rt, &mut runtime("empty", true)]);
    clip.fail_writes(Some("no pasteboard"));
    frames(&mut rt, 10);
    rt.key(key(Key::Enter));
    frames(&mut rt, 30);
    assert!(shows(&rt, "Couldn't copy: no pasteboard"));
    assert!(!rt.state.copy_pending());
    assert!(rt.state.search.focused, "the search is back");
    assert_eq!(board(&clip), None);
    frames(&mut rt, 90);
    assert_eq!(phase(&rt), Phase::Open, "no confirmation to close on");
}

/// Typing replaces the list in the frame it happens, as in the vault.
#[test]
fn a_search_replaces_the_list_at_once() {
    let mut rt = runtime("empty", true);
    frames(&mut rt, 10);
    let github = rt
        .state
        .items
        .iter()
        .find(|i| i.label == "github.com")
        .unwrap()
        .id
        .clone();
    let row = format!("item-{github}");
    let from = find(&rt, &row).unwrap().0[1];
    for c in "git".chars() {
        rt.key(key(Key::Text(c.into())));
    }
    rt.frame(FRAME);
    let y = find(&rt, &row).unwrap().0[1];
    assert!(!shows(&rt, "fly.io"), "gone at once");
    frames(&mut rt, 60);
    let to = find(&rt, &row).unwrap().0[1];
    assert!(to < from - 40.0, "github.com moves up ({from} -> {to})");
    assert_eq!(y, to, "it's there at once ({from} -> {y} -> {to})");
}

/// From `--reduced-motion` or the system's setting.
#[test]
fn reduced_motion_fades_the_label_in_place() {
    for system in [false, true] {
        let mut rt = runtime("empty", true);
        if system {
            rt.set_system_reduced_motion(true);
        } else {
            rt.update(|s, _| s.reduced_motion = true);
        }
        label_fades_in_place(&mut rt);
    }
}

fn label_fades_in_place(rt: &mut Runtime<App>) {
    frames(rt, 10);
    let line = find(rt, "footer-line").unwrap().0;
    let middle = line[1] + line[3] / 2.0;
    rt.key(key(Key::Enter));
    rt.frame(FRAME);
    let rolling = glyphs(rt, "footer-line-label");
    assert!(
        rolling.iter().any(|g| g.2 > 0.0 && g.2 < 1.0),
        "the label crossfades"
    );
    for (glyph, rect, ..) in &rolling {
        assert!(
            (rect[1] + rect[3] / 2.0 - middle).abs() < 0.5,
            "{glyph:?} stays on the line ({rect:?} vs {line:?})"
        );
    }
    frames(rt, 30);
    assert_eq!(footer(rt), COPIED);
}

/// The vault's countdown: the bar empties on the render clock, and the app
/// wakes once a second for the label, which rolls only the digits that change.
#[test]
fn the_countdown_wakes_once_a_second_and_rolls_its_digits() {
    let mut rt = main_window();
    rt.update(|s, tx| s.copy_field("password", tx));
    rt.frame(FRAME);
    let bar = |rt: &Runtime<App>| find(rt, "bar").expect("the bar").0[2];
    let full = bar(&rt);
    let next = rt.wake_deadline().unwrap() - rt.state.clock;
    assert!(
        next > 0.9 && next < 1.01,
        "the next look is at 0:29 ({next} s)"
    );
    rt.frame(0.5);
    assert!(bar(&rt) < full - 2.0, "the bar empties between wakes");
    assert!(shows(&rt, COPIED));

    while !shows(&rt, "Copied, clears in 0:29") {
        assert!(rt.state.clock < 1.1, "0:29 by a second in");
        rt.frame(FRAME);
    }
    assert_eq!(
        steady(&rt, "notice-line-label"),
        "Copied, clears in 0:",
        "only the digits roll"
    );
}

/// Once hidden, the panel's countdown wakes only at its end, not each second
/// (past the one look that was already due when it hid).
#[test]
fn a_hidden_panel_wakes_once_for_its_countdown() {
    let mut rt = runtime("empty", true);
    frames(&mut rt, 2);
    rt.key(key(Key::Enter));
    frames(&mut rt, 120);
    assert_eq!(phase(&rt), Phase::Hidden);
    assert!(rt.state.copy_pending());
    rt.frame(1.0);
    let next = rt.wake_deadline().unwrap() - rt.state.clock;
    assert!(
        next > 25.0,
        "nothing wakes it until about the clear ({next} s)"
    );
}

/// Hidden, the panel still clears its copy on time.
#[test]
fn a_hidden_panel_clears_its_copy_on_time() {
    let mut rt = runtime("empty", true);
    let clip = share_clipboard([&mut rt, &mut runtime("empty", true)]);
    frames(&mut rt, 2);
    rt.key(key(Key::Enter));
    frames(&mut rt, 120);
    assert_eq!(phase(&rt), Phase::Hidden);
    assert_eq!(board(&clip).as_deref(), Some(PASSWORD));
    let clears = rt.state.copy.as_ref().unwrap().remaining(rt.state.clock);
    rt.frame(clears - 0.1);
    assert_eq!(board(&clip).as_deref(), Some(PASSWORD), "not early");
    rt.frame(0.2);
    assert_eq!(board(&clip), None, "cleared on time");
}

/// A lock that reaches the hidden panel clears its copy and leaves nothing
/// to show when it next opens.
#[test]
fn a_lock_while_hidden_leaves_nothing_behind() {
    let mut rt = runtime("empty", true);
    let clip = share_clipboard([&mut rt, &mut runtime("empty", true)]);
    frames(&mut rt, 2);
    rt.key(key(Key::Enter));
    frames(&mut rt, 120);
    assert_eq!(phase(&rt), Phase::Hidden);

    rt.update(|s, tx| s.apply(Done::Locked(Ok(())), tx));
    rt.frame(FRAME);
    assert_eq!(board(&clip), None, "the lock clears the copy");
    assert!(rt.state.copy.is_none());
    assert!(rt.state.items.is_empty() && rt.state.detail.is_none());
    rt.update(|s, tx| s.summon(tx));
    frames(&mut rt, 2);
    assert!(shows(&rt, "Unlock Deadbolt"), "it opens locked");
    assert!(!shows(&rt, "github.com"));
}

/// Scenario A: the panel copies, hides with its countdown running, and the
/// main window copies the same value later. The panel's countdown mustn't
/// clear the main window's copy early.
#[test]
fn a_replaced_copy_never_clears_the_newer_one() {
    let mut quick = runtime("empty", true);
    let mut main = main_window();
    let clip = share_clipboard([&mut quick, &mut main]);
    quick.key(key(Key::Enter));
    both(&mut quick, &mut main, FRAME);
    assert_eq!(board(&clip).as_deref(), Some(PASSWORD));

    both(&mut quick, &mut main, FRAME);
    both(&mut quick, &mut main, 15.0);
    assert_eq!(phase(&quick), Phase::Hidden);
    main.update(|s, tx| s.copy_field("password", tx));
    both(&mut quick, &mut main, FRAME);

    both(&mut quick, &mut main, 16.0);
    assert_eq!(
        board(&clip).as_deref(),
        Some(PASSWORD),
        "the panel's 30 s were up, but the copy is main's now"
    );
    assert!(quick.state.copy.is_none(), "its countdown ended quietly");
    let left = main
        .state
        .copy
        .as_ref()
        .unwrap()
        .remaining(main.state.clock);
    assert!((left - 14.0).abs() < 0.1, "main still counts ({left})");

    both(&mut quick, &mut main, 14.5);
    assert_eq!(board(&clip), None, "main's copy clears on its own time");
    assert!(main.state.copy.as_ref().unwrap().cleared_at.is_some());
}

/// Scenario B: main copies A, then the panel copies B. Main's notice leaves
/// quietly, never saying "Clipboard cleared" while B is on the clipboard.
#[test]
fn a_superseded_copy_leaves_quietly() {
    let mut quick = runtime("empty", true);
    let mut main = main_window();
    let clip = share_clipboard([&mut quick, &mut main]);
    main.update(|s, tx| s.copy_field("password", tx));
    both(&mut quick, &mut main, FRAME);
    assert!(main.state.copy.is_some());

    quick.key(KeyEvent {
        key: Key::Enter,
        mods: Mods {
            shift: true,
            ..Mods::default()
        },
    });
    both(&mut quick, &mut main, FRAME);
    let username = board(&clip).unwrap();
    assert_ne!(username, PASSWORD);
    both(&mut quick, &mut main, 0.2);
    assert!(main.state.copy.is_none(), "main's countdown ends at once");

    for _ in 0..35 {
        both(&mut quick, &mut main, 1.0);
        assert!(!shows(&main, "Clipboard cleared"));
        assert!(main.state.copy.is_none());
    }
    assert_eq!(board(&clip), None, "the panel cleared its copy on time");
}

/// Scenario C: the panel copies and hides, then the main window locks. The
/// lock clears the panel's copy, and the panel's countdown ends quietly.
#[test]
fn a_lock_in_the_other_window_clears_the_copy() {
    let mut quick = runtime("empty", true);
    let mut main = main_window();
    let clip = share_clipboard([&mut quick, &mut main]);
    quick.key(key(Key::Enter));
    both(&mut quick, &mut main, FRAME);
    assert_eq!(board(&clip).as_deref(), Some(PASSWORD));
    both(&mut quick, &mut main, 5.0);

    main.update(|s, tx| s.apply(Done::Locked(Ok(())), tx));
    assert_eq!(board(&clip), None, "the lock clears it at once");
    for _ in 0..30 {
        both(&mut quick, &mut main, 1.0);
        assert!(!shows(&quick, "Clipboard cleared"));
    }
    assert!(quick.state.copy.is_none(), "its countdown ended quietly");
}

/// Rune's own timer runs on the wall clock and can clear a moment before the
/// countdown ends: that's still the clear on time, and the notice says so.
#[test]
fn runes_clear_just_before_the_end_still_says_cleared() {
    let mut main = main_window();
    let clip = share_clipboard([&mut runtime("empty", true), &mut main]);
    main.update(|s, tx| s.copy_field("password", tx));
    main.frame(FRAME);
    assert_eq!(board(&clip).as_deref(), Some(PASSWORD));
    main.frame(29.8);
    main.state
        .copy
        .as_ref()
        .unwrap()
        .copied
        .as_ref()
        .unwrap()
        .clear_now();
    main.frame(FRAME);
    let copy = main.state.copy.as_ref().expect("the notice stays");
    assert!(
        copy.cleared_at.is_some(),
        "it says the clipboard was cleared"
    );
    frames(&mut main, 30);
    assert!(shows(&main, "Clipboard cleared"));
}

/// Started with `--panel` and the main window never opened, the hidden panel
/// waits for its global shortcut: it clears its copy on time and keeps running.
#[test]
fn alone_it_waits_for_the_shortcut() {
    let mut rt = runtime("empty", true);
    let clip = share_clipboard([&mut rt, &mut runtime("empty", true)]);
    alone(&mut rt);
    frames(&mut rt, 2);
    rt.key(key(Key::Enter));
    frames(&mut rt, 120);
    assert_eq!(phase(&rt), Phase::Hidden);
    assert_eq!(board(&clip).as_deref(), Some(PASSWORD));
    rt.frame(28.5);
    assert_eq!(board(&clip), None, "cleared on time");
    rt.frame(60.0);
    assert_eq!(rt.shell_request, None, "it stays for the shortcut");

    rt.update(|s, tx| s.toggle_panel(tx));
    rt.frame(FRAME);
    assert_eq!(phase(&rt), Phase::Open, "the shortcut brings it back");
    rt.update(|s, tx| s.toggle_panel(tx));
    rt.frame(FRAME);
    assert!(
        matches!(phase(&rt), Phase::Closing { .. }),
        "and sends it away"
    );
}

/// ⌘Q is the app menu's (on macOS; off it, closing the window quits), so
/// neither window takes it as a key. Closing the main window quits and
/// clears the copy.
#[test]
fn closing_the_main_window_quits_and_clears_the_copy() {
    let cmd_q = KeyEvent {
        key: Key::Command('q'),
        mods: Mods {
            cmd: true,
            ..Mods::default()
        },
    };
    let mut main = main_window();
    let clip = share_clipboard([&mut main, &mut runtime("empty", true)]);
    main.update(|s, tx| s.copy_field("password", tx));
    main.frame(FRAME);
    main.key(cmd_q.clone());
    main.frame(FRAME);
    assert_eq!(main.shell_request, None, "⌘Q is the menu's");
    assert_eq!(board(&clip).as_deref(), Some(PASSWORD));
    main.update(|s, tx| s.quit(tx));
    main.frame(FRAME);
    assert_eq!(main.shell_request, Some(Shell::Quit));
    assert_eq!(board(&clip), None, "quitting clears the copy");

    let mut quick = runtime("empty", true);
    quick.key(cmd_q);
    quick.frame(FRAME);
    assert_eq!(quick.shell_request, None);
    assert_eq!(phase(&quick), Phase::Open);
}

/// The menu's Quit, ⌘Q, the Dock and logout run each shown window's
/// `on_close` once and then exit, without draining queued updates (headless
/// runs have no OS quit, so this runs the hooks in Rune's order). The main
/// window's clears the copy; the panel's quit, queued behind it, never runs,
/// and the panel's own hook finds nothing of ours left to clear.
#[test]
fn quitting_from_the_menu_clears_the_copy_once() {
    let mut main = main_window();
    let mut quick = runtime("empty", true);
    let clip = share_clipboard([&mut main, &mut quick]);
    main.update(|s, tx| s.copy_field("password", tx));
    main.frame(FRAME);
    assert_eq!(board(&clip).as_deref(), Some(PASSWORD));
    main.update(|s, tx| s.quit(tx));
    assert_eq!(board(&clip), None, "the main window's hook clears it");
    clip.set_text("copied elsewhere");
    quick.update(|s, tx| s.panel_closed(tx));
    assert_eq!(
        board(&clip).as_deref(),
        Some("copied elsewhere"),
        "the panel's doesn't clear again"
    );
    assert_eq!(quick.shell_request, None, "nor quit again");
}

#[test]
fn closing_its_window_cleans_up_like_the_main_one() {
    let mut rt = runtime("locked", true);
    let clip = share_clipboard([&mut rt, &mut runtime("empty", true)]);
    rt.update(|s, _| s.passphrase.insert("x"));
    rt.update(|_, tx| {
        tx.copy_secret(PASSWORD, std::time::Duration::from_secs(30));
    });
    assert_eq!(board(&clip).as_deref(), Some(PASSWORD));
    rt.update(|s, tx| s.panel_closed(tx));
    assert!(rt.state.passphrase.text.is_empty());
    assert_eq!(board(&clip), None, "the clipboard is cleared");
    assert_eq!(rt.shell_request, None, "the main window is still around");

    let mut rt = runtime("copied", true);
    let clip = share_clipboard([&mut rt, &mut runtime("empty", true)]);
    rt.update(|s, tx| s.copy_field("password", tx));
    alone(&mut rt);
    rt.update(|s, tx| s.panel_closed(tx));
    assert!(rt.state.detail.is_none() && rt.state.items.is_empty());
    assert_eq!(board(&clip), None);
    assert_eq!(rt.shell_request, None, "alone, the shortcut brings it back");
}

/// Hidden, the panel follows a lock but reads nothing: changes that would
/// refetch the list, and replies that arrive anyway, leave it holding nothing.
#[test]
fn a_hidden_panel_fetches_and_holds_nothing() {
    let mut rt = runtime("empty", true);
    let (daemon, jobs, replies) = Daemon::scripted();
    rt.state.daemon = daemon;
    let items = rt.state.items.clone();
    let item = rt.state.detail.clone().expect("an item's values show");
    let status = rt.state.status.clone().expect("a status");
    frames(&mut rt, 2);
    rt.key(key(Key::Escape));
    frames(&mut rt, 30);
    assert_eq!(phase(&rt), Phase::Hidden);
    assert_eq!(jobs.try_iter().count(), 0);

    let vault = status.vaults[0].id.clone();
    let (generation, seq) = (rt.state.generation(), rt.state.seq());
    for done in [
        Done::Changed(Change::Watching),
        Done::Changed(Change::Resync),
        Done::Changed(Change::Unlocked),
        Done::Changed(Change::Items { vault }),
        Done::Changed(Change::Vaults),
        Done::Status(Some(status.clone())),
        Done::Items {
            generation,
            result: Ok(items),
        },
        Done::Item {
            seq,
            result: Ok(Values::new(item)),
        },
    ] {
        replies.send(done).unwrap();
    }
    frames(&mut rt, 2);
    let sent: Vec<_> = jobs.try_iter().collect();
    assert!(
        !sent
            .iter()
            .any(|job| matches!(job, Job::List { .. } | Job::Get { .. })),
        "nothing fetched"
    );
    assert!(
        rt.state.items.is_empty() && rt.state.detail.is_none(),
        "nothing held"
    );

    replies.send(Done::Changed(Change::Locked)).unwrap();
    frames(&mut rt, 2);
    assert_eq!(rt.state.screen, Screen::Locked, "a lock still reaches it");
}

/// ⌘L locks from the open panel (when no field took it), but not once it's
/// confirming a copy or closing.
#[test]
fn command_l_locks_only_while_open() {
    let command_l = KeyEvent {
        key: Key::Command('l'),
        mods: Mods {
            cmd: true,
            ..Mods::default()
        },
    };
    let mut rt = runtime("empty", true);
    let (daemon, jobs, _replies) = Daemon::scripted();
    rt.state.daemon = daemon;
    frames(&mut rt, 2);
    for phase in [
        Phase::Copied { until: None },
        Phase::Closing { until: None },
        Phase::Open,
    ] {
        let ev = command_l.clone();
        rt.update(move |s, tx| {
            s.panel.as_mut().unwrap().phase = phase;
            s.panel_key(&ev, tx);
        });
        let locked = jobs.try_iter().any(|job| matches!(job, Job::Lock));
        assert_eq!(locked, phase == Phase::Open, "{phase:?}");
    }
}

/// Forty logins: more than either window's list shows.
fn many_items() -> Vec<ItemInfo> {
    (0..40)
        .map(|i| ItemInfo {
            id: format!("{i:064x}"),
            short: format!("{i:04x}"),
            kind: "login".into(),
            label: format!("site-{i:02}.com"),
            detail: Some("sam".into()),
            fields: Vec::new(),
            favorite: false,
            tags: Vec::new(),
            deleted_at: None,
        })
        .collect()
}

/// Scrolling the list under a held press on a row cancels the press, in
/// both windows: the release selects nothing and the search keeps focus.
#[test]
fn scrolling_under_a_pressed_row_cancels_it() {
    let items = many_items();
    for (name, mut rt) in [("panel", runtime("empty", true)), ("main", main_window())] {
        answer_list(&mut rt, &items);
        rt.update(|s, _| {
            // The main window lists every item for a search, not with
            // nothing typed.
            if s.panel.is_none() {
                s.search = rune::TextEdit::new("site");
                s.search.focused = true;
            }
            s.selected = s.visible().first().map(|i| i.id.clone());
        });
        frames(&mut rt, 10);
        let selected = rt.state.selected.clone();
        let (x, y) = rt.find(&format!("item-{}", items[2].id)).unwrap();
        rt.pointer_move(x, y);
        rt.pointer_down(x, y);
        frames(&mut rt, 2);
        rt.wheel(x, y, -120.0);
        frames(&mut rt, 2);
        rt.pointer_up(x, y);
        frames(&mut rt, 2);
        assert_eq!(rt.state.selected, selected, "{name}: the release selected");
        assert!(rt.state.search.focused, "{name}: the search keeps focus");
    }
}

/// Rows that ↑ and ↓ bring into view stop clear of the list's faded edges, in
/// both windows, while the list's own ends still sit flush.
#[test]
fn a_selected_row_stops_clear_of_the_lists_fade() {
    const EDGE: f32 = 24.0;
    let items = many_items();
    for (name, mut rt) in [("panel", runtime("empty", true)), ("main", main_window())] {
        answer_list(&mut rt, &items);
        rt.update(|s, _| {
            // The main window lists every item for a search, not with
            // nothing typed.
            if s.panel.is_none() {
                s.search = rune::TextEdit::new("site");
                s.search.focused = true;
            }
            s.selected = s.visible().first().map(|i| i.id.clone());
        });
        frames(&mut rt, 10);
        let list = find(&rt, "list").expect("the list").0;
        let row = |rt: &Runtime<App>| {
            let id = rt.state.selected.clone().unwrap();
            find(rt, &format!("item-{id}")).expect("the selected row").0
        };
        let first = row(&rt);
        assert!(
            first[1] - list[1] < EDGE,
            "{name}: the top row sits flush, not pushed down"
        );

        for _ in 0..25 {
            rt.key(key(Key::Down));
            rt.frame(FRAME);
        }
        frames(&mut rt, 60);
        let r = row(&rt);
        let gap = list[1] + list[3] - (r[1] + r[3]);
        assert!(
            (gap - EDGE).abs() < 0.5,
            "{name}: ↓ stops {gap} above the bottom"
        );

        for _ in 0..10 {
            rt.key(key(Key::Up));
            rt.frame(FRAME);
        }
        frames(&mut rt, 60);
        let r = row(&rt);
        let gap = r[1] - list[1];
        assert!(
            (gap - EDGE).abs() < 0.5,
            "{name}: ↑ stops {gap} below the top"
        );
    }
}

/// At rest the footer's rolling label sets like the same words as one text:
/// its glyphs span the plain text's width to within half a device pixel.
#[test]
fn the_rolled_label_is_as_wide_as_plain_text() {
    fn plain(_: &(), _: &mut rune::Cx<()>) -> rune::El {
        rune::row().child(rune::text("Copy password").font(rune_theme_opencode::kit(true).ty.small))
    }
    let env = Env {
        system_dark: true,
        scale: 2.0,
    };
    let mut words = Runtime::new((), plain, (400.0, 100.0), env);
    words.frame(0.0);
    let width = words
        .elements()
        .iter()
        .find_map(|e| e.text.as_ref().map(|_| e.rect[2]));
    let width = width.expect("the plain text");

    let app = rune::tooling::initial_state(&panel::spec(), Some("empty"));
    let mut rt = Runtime::new(app, panel::view::panel, panel::SIZE, env);
    rt.poll = Some(|s, now, tx| s.poll(now, tx));
    rt.frame(0.0);
    frames(&mut rt, 30);
    assert_eq!(steady(&rt, "footer-line-label"), "Copy password");
    let glyphs = glyphs(&rt, "footer-line-label");
    let left = glyphs.iter().map(|g| g.1[0]).fold(f32::MAX, f32::min);
    let right = glyphs
        .iter()
        .map(|g| g.1[0] + g.1[2])
        .fold(f32::MIN, f32::max);
    assert!(
        (right - left - width).abs() <= 0.25,
        "rolled {} vs plain {width}",
        right - left
    );
}

/// A press on the search icon focuses the field, and on a focused field
/// never blurs it, even when the pointer leaves before the release.
#[test]
fn a_press_on_the_search_icon_lands_in_the_field() {
    let mut rt = runtime("empty", true);
    frames(&mut rt, 2);
    let r = find(&rt, "leading").unwrap().0;
    let (x, y) = (r[0] + r[2] / 2.0, r[1] + r[3] / 2.0);
    rt.update(|_, tx| tx.blur());
    frames(&mut rt, 2);
    assert!(!rt.state.search.focused);
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    frames(&mut rt, 2);
    assert!(rt.state.search.focused, "the press focuses the field");

    rt.pointer_down(x, y);
    rt.frame(FRAME);
    assert!(rt.state.search.focused, "kept on the way down");
    rt.pointer_move(x + 200.0, y + 120.0);
    rt.frame(FRAME);
    rt.pointer_up(x + 200.0, y + 120.0);
    frames(&mut rt, 2);
    assert!(rt.state.search.focused, "kept after a release outside");
}

/// The row that has focus, if any.
fn focused_row(rt: &Runtime<App>) -> Option<String> {
    rt.elements()
        .into_iter()
        .find(|e| e.focused && e.key.as_deref().is_some_and(|k| k.starts_with("item-")))
        .and_then(|e| e.key)
}

/// Rows never take the search's focus: Tab passes them by, and after a
/// press released off an unselected row, typing (Space too) still goes to
/// the search and ↑↓ still move the selection.
#[test]
fn rows_never_take_the_search_focus() {
    let mut rt = runtime("empty", true);
    frames(&mut rt, 2);
    assert!(rt.state.search.focused);
    let selected = rt.state.selected.clone();
    for _ in 0..6 {
        rt.key(key(Key::Tab));
        rt.frame(FRAME);
        assert_eq!(focused_row(&rt), None, "Tab");
    }
    assert!(rt.state.search.focused, "Tab leaves the search focused");

    let row = rt
        .state
        .visible()
        .iter()
        .map(|i| i.id.clone())
        .find(|i| Some(i) != selected.as_ref())
        .unwrap();
    let (r, _) = find(&rt, &format!("item-{row}")).unwrap();
    let (x, y) = (r[0] + r[2] / 2.0, r[1] + r[3] / 2.0);
    let (fr, _) = find(&rt, "footer").unwrap();
    let (ux, uy) = (fr[0] + fr[2] / 2.0, fr[1] + fr[3] / 2.0);
    rt.pointer_move(x, y);
    rt.pointer_down(x, y);
    rt.frame(FRAME);
    rt.pointer_move(ux, uy);
    rt.frame(FRAME);
    rt.pointer_up(ux, uy);
    frames(&mut rt, 6);
    assert_eq!(focused_row(&rt), None, "a press released off a row");
    assert!(rt.state.search.focused, "the search keeps focus");
    assert_eq!(rt.state.selected, selected, "nothing was selected");

    rt.key(key(Key::Text(" ".into())));
    rt.key(key(Key::Text("g".into())));
    rt.frame(FRAME);
    assert_eq!(
        rt.state.search.text, " g",
        "Space and g typed into the search"
    );
}

/// A pasted or typed newline never lands in either window's search: it's
/// one line.
#[test]
fn the_search_is_one_line() {
    for mut rt in [runtime("empty", true), main_window()] {
        frames(&mut rt, 2);
        assert!(rt.state.search.focused);
        rt.paste("git\nhub\r\n");
        rt.frame(FRAME);
        rt.key(key(Key::Text("\n".into())));
        rt.frame(FRAME);
        let text = rt.state.search.text.clone();
        assert!(!text.contains(['\n', '\r']), "{text:?}");
    }
}

/// The search's clear button shows once something's typed, and empties it
/// without losing focus or the list.
#[test]
fn the_clear_button_empties_the_search() {
    let mut rt = runtime("empty", true);
    frames(&mut rt, 2);
    let clear = |rt: &Runtime<App>| {
        rt.elements()
            .into_iter()
            .find(|e| !e.exiting && e.role == "button" && e.label.as_deref() == Some("Clear"))
    };
    assert!(clear(&rt).is_none(), "nothing to clear");
    for c in "git".chars() {
        rt.key(key(Key::Text(c.into())));
    }
    frames(&mut rt, 2);
    assert_eq!(rt.state.search.text, "git");
    let r = clear(&rt).expect("a clear button").rect;
    let (x, y) = (r[0] + r[2] / 2.0, r[1] + r[3] / 2.0);
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    frames(&mut rt, 2);
    assert_eq!(rt.state.search.text, "");
    assert!(rt.state.search.focused);
    assert!(clear(&rt).is_none());
}

#[test]
fn panel_keys_work_when_the_search_loses_focus_and_palette_opens_at_once() {
    let mut rt = runtime("empty", true);
    frames(&mut rt, 4);
    let first = rt.state.selected.clone();

    // Clicking non-focusable chrome inside the panel blurs the search field.
    rt.update(|_, tx| tx.blur());
    frames(&mut rt, 2);
    assert!(!rt.state.search.focused);

    // ⌘K opens the actions menu at once, and Esc closes the menu before the panel.
    rt.key(KeyEvent {
        key: Key::Command('k'),
        mods: Mods {
            cmd: true,
            ..Mods::default()
        },
    });
    rt.frame(FRAME);
    assert_eq!(find(&rt, "actions").map(|(_, o)| o), Some(1.0));
    rt.key(key(Key::Down));
    rt.frame(FRAME);
    assert_eq!(rt.state.nav.palette, Some(1));
    rt.key(key(Key::Escape));
    rt.frame(FRAME);
    assert_eq!(find(&rt, "actions"), None);
    assert_eq!(
        phase(&rt),
        Phase::Open,
        "Esc closed the menu, not the panel"
    );

    // ↓ still moves the selection, and typing returns focus to the search.
    rt.key(key(Key::Down));
    rt.frame(FRAME);
    assert_ne!(rt.state.selected, first);
    rt.key(key(Key::Text("g".into())));
    rt.frame(FRAME);
    assert!(rt.state.search.focused);
    assert_eq!(rt.state.search.text, "g");
}

#[test]
fn panel_item_masks_empty_secrets_shows_code_errors_and_uses_cached_pages() {
    use deadbolt_proto::daemon::FieldInfo;

    let mut rt = runtime("empty", true);
    frames(&mut rt, 2);
    let first_id = rt.state.selected.clone().unwrap();
    let item = rt.state.detail.clone().unwrap();

    // Cache the first item, add a backup otp with an empty value, and surface a code error.
    rt.update(move |s, tx| {
        s.cache.insert(&item, None, s.clock);
        if let Some(d) = &mut s.detail {
            d.fields.push(FieldInfo {
                name: "backup-otp".into(),
                kind: "otp".into(),
                value: String::new(),
            });
        }
        let seq = s.seq();
        s.apply(
            Done::Code {
                seq,
                result: Err(deadbolt_app::daemon::Failure {
                    code: None,
                    message: "invalid secret".into(),
                }),
            },
            tx,
        );
    });
    rt.frame(FRAME);
    assert!(shows(&rt, "No code: invalid secret"));
    let backup = rt
        .elements()
        .into_iter()
        .find(|e| e.path.ends_with("field-backup-otp/value"))
        .expect("backup otp value");
    assert!(rt.element_is_secure(&backup.path));
    assert!(
        backup.rect[2] > 20.0,
        "empty secret still draws the 12-dot mask"
    );

    // Stepping away and back shows the cached page immediately while detail is still in flight.
    rt.key(key(Key::Down));
    rt.frame(FRAME);
    rt.key(key(Key::Up));
    rt.frame(FRAME);
    assert_eq!(rt.state.selected.as_deref(), Some(first_id.as_str()));
    assert!(rt.state.detail.is_none());
    assert!(
        find(&rt, "field-username").is_some(),
        "cached page renders at once"
    );
}

/// Presses `k` and runs the frame that handles it.
fn press(rt: &mut Runtime<App>, k: Key) {
    rt.key(key(k));
    rt.frame(FRAME);
}

#[test]
fn an_ask_takes_the_card_and_its_keys() {
    let mut rt = runtime("ask-broker", true);
    assert!(shows(&rt, "Use OpenAI API"));
    assert!(!shows(&rt, "Local broker"), "no redundant local badge");
    assert!(shows(&rt, "api.openai.com/v1"));
    assert!(shows(&rt, "Bearer header"));
    assert!(shows(&rt, "credential"));
    assert!(shows(&rt, "python eval.py"));
    assert!(shows(&rt, "“Run changelog eval”"), "the purpose, quoted");
    assert!(shows(&rt, "Allow 15 min"));
    assert_eq!(footer(&rt), "Allow once");
    // A key that isn't the Ask's never reaches the vault behind the card.
    press(&mut rt, Key::Text("g".into()));
    assert_eq!(rt.state.search.text, "");
    press(&mut rt, Key::Enter);
    assert!(matches!(phase(&rt), Phase::Closing { .. }));
    frames(&mut rt, 30);
    assert_eq!(phase(&rt), Phase::Hidden);
    assert!(rt.state.ask.is_none(), "the Ask goes with the card");
}

#[test]
fn an_ask_counts_down_and_lapses_quietly() {
    let mut rt = runtime("ask-broker", true);
    assert!(shows(&rt, "58s"));
    rt.frame(1.5);
    assert!(shows(&rt, "57s"), "a second at a time");
    rt.frame(57.0);
    frames(&mut rt, 30);
    assert_eq!(phase(&rt), Phase::Hidden, "unanswered, it closes");
    assert!(rt.state.ask.is_none());
}

#[test]
fn a_locked_ask_waits_without_auto_unlocking() {
    let mut rt = runtime("ask-locked", true);
    assert!(shows(&rt, "Unlock to use OpenAI API"));
    assert!(shows(&rt, "OpenCode"), "who asked shows before the unlock");
    assert!(
        !shows(&rt, "Unlock with this Mac"),
        "no duplicate unlock button in the body when the footer Unlock button handles it"
    );
    assert!(
        !rt.state.should_auto_prompt_touch_id(),
        "an incoming Ask never auto-unlocks a locked vault"
    );
    assert_eq!(footer(&rt), "Unlock");
    press(&mut rt, Key::Escape);
    assert!(matches!(phase(&rt), Phase::Closing { .. }), "Esc denies it");
}

fn live_ask_prompt(id: &str) -> deadbolt_proto::daemon::AskPrompt {
    deadbolt_proto::daemon::AskPrompt {
        origin_device: None,
        remote: false,
        locked: false,
        candidates: vec![],
        id: id.into(),
        caller: "OpenCode".into(),
        purpose: "Run changelog eval".into(),
        service: "OpenAI API".into(),
        items: vec![deadbolt_proto::daemon::AskPromptItem {
            title: "OpenAI API".into(),
            field: "credential".into(),
        }],
        vault: "AI".into(),
        destination: "api.openai.com/v1".into(),
        carried: "Bearer header".into(),
        command: "python eval.py".into(),
        expires_secs: 58,
        confirm: None,
    }
}

#[test]
fn live_ask_after_idle_counts_from_arrival_and_expires_once() {
    use deadbolt_proto::daemon::AskDecision;

    let mut rt = runtime("empty", true);
    press(&mut rt, Key::Escape);
    frames(&mut rt, 24);
    assert_eq!(phase(&rt), Phase::Hidden);
    // No panel poll while idle. The queued update precedes the poll on wake.
    let poll = rt.poll.take();
    rt.frame(85.0);
    rt.poll = poll;
    let (daemon, jobs, _replies) = Daemon::scripted();
    rt.state.daemon = daemon;
    let decisions = || {
        jobs.try_iter()
            .filter_map(|j| match j {
                Job::AskDecide { id, decision, .. } => Some((id, decision)),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    rt.update(|s, tx| s.summon_ask(live_ask_prompt("after-idle"), tx));
    rt.frame(FRAME);
    assert_eq!(decisions(), vec![], "no decision on the first frame");
    assert_eq!(phase(&rt), Phase::Open);
    assert!(shows(&rt, "58s"));
    press(&mut rt, Key::Enter);
    assert!(decisions().is_empty(), "the new card still needs to settle");

    // An ordinary repeat of the same prompt must not extend its deadline.
    rt.frame(3.0);
    rt.update(|s, tx| s.summon_ask(live_ask_prompt("after-idle"), tx));
    rt.frame(54.5);
    assert!(shows(&rt, "1s"));
    assert!(decisions().is_empty());
    rt.frame(1.0);
    frames(&mut rt, 24);
    assert_eq!(phase(&rt), Phase::Hidden);
    assert_eq!(
        decisions(),
        vec![("after-idle".to_owned(), AskDecision::Cancel)]
    );
}

/// Pressing ⇧⌘Space (`toggle_panel`, `show_panel`, or `panel_shortcut`) while an
/// `Ask` is open — or fading out after an answer — cancels any unanswered `Ask`
/// once and opens the normal search panel fresh and at rest.
#[test]
fn shortcut_and_show_panel_cancel_and_clear_pending_ask_in_every_phase() {
    use deadbolt_proto::daemon::AskDecision;

    // 1. Live Ask open -> `toggle_panel` cancels it and opens normal search.
    let mut rt = runtime("ask-broker", true);
    let items = rt.state.items.clone();
    let (daemon, jobs, _replies) = Daemon::scripted();
    rt.state.daemon = daemon;
    rt.update(|s, _| s.ask.as_mut().unwrap().id = Some("ask-open".into()));
    rt.frame(FRAME);

    rt.update(|s, tx| s.toggle_panel(tx));
    rt.frame(FRAME);
    answer_list(&mut rt, &items);
    rt.frame(FRAME);

    let decisions: Vec<_> = jobs
        .try_iter()
        .filter_map(|j| match j {
            Job::AskDecide { id, decision, .. } => Some((id, decision)),
            _ => None,
        })
        .collect();
    assert_eq!(
        decisions,
        vec![("ask-open".to_owned(), AskDecision::Cancel)],
        "⇧⌘Space cancels the open Ask without a deny cooldown"
    );
    assert!(rt.state.ask.is_none());
    assert_eq!(phase(&rt), Phase::Open);
    assert!(rt.state.search.focused);
    assert!(!shows(&rt, "Use OpenAI API"));
    assert!(shows(&rt, "Cloudflare"));

    // 2. Answered Ask fading out in `Phase::Closing` -> `toggle_panel` clears
    //    the residual `self.ask` without sending a second decision and opens search.
    let mut rt = runtime("ask-broker", true);
    let (daemon, jobs, _replies) = Daemon::scripted();
    rt.state.daemon = daemon;
    rt.update(|s, _| s.ask.as_mut().unwrap().id = Some("ask-closing".into()));
    rt.frame(FRAME);

    press(&mut rt, Key::Enter);
    assert!(matches!(phase(&rt), Phase::Closing { .. }));
    let first: Vec<_> = jobs
        .try_iter()
        .filter_map(|j| match j {
            Job::AskDecide { id, decision, .. } => Some((id, decision)),
            _ => None,
        })
        .collect();
    assert_eq!(
        first,
        vec![("ask-closing".to_owned(), AskDecision::AllowOnce)]
    );

    rt.update(|s, tx| s.toggle_panel(tx));
    rt.frame(FRAME);
    answer_list(&mut rt, &items);
    rt.frame(FRAME);

    let extra: Vec<_> = jobs
        .try_iter()
        .filter(|j| matches!(j, Job::AskDecide { .. }))
        .collect();
    assert!(extra.is_empty(), "no duplicate decision on reopen");
    assert!(rt.state.ask.is_none());
    assert_eq!(phase(&rt), Phase::Open);
    assert_eq!(find(&rt, "card").unwrap().1, 1.0, "reopened at rest");
    assert!(rt.state.search.focused);
    assert!(!shows(&rt, "Use OpenAI API"));
}

/// While `ask-locked` has keyboard focus inside the passphrase field, pressing
/// `Esc` must dispatch `AskDecision::Deny` (not `Cancel`) and wipe the field.
#[test]
fn locked_ask_escape_from_focused_passphrase_sends_deny_not_cancel() {
    use deadbolt_proto::daemon::AskDecision;

    let mut rt = runtime("ask-locked", true);
    let (daemon, jobs, _replies) = Daemon::scripted();
    rt.state.daemon = daemon;
    rt.update(|s, _| {
        if let Some(st) = &mut s.status {
            st.quick_unlock_ready = false;
            st.touch_id_ready = false;
        }
        s.ask.as_mut().unwrap().id = Some("ask-locked-1".into());
        s.passphrase.focused = true;
    });
    frames(&mut rt, 2);
    assert!(rt.has_secure_focus());

    for c in "hunt".chars() {
        rt.key(key(Key::Text(c.into())));
    }
    rt.frame(FRAME);
    assert_eq!(rt.state.passphrase.text, "hunt");

    press(&mut rt, Key::Escape);
    assert!(matches!(phase(&rt), Phase::Closing { .. }));
    assert!(rt.state.passphrase.text.is_empty());

    let decisions: Vec<_> = jobs
        .try_iter()
        .filter_map(|j| match j {
            Job::AskDecide { id, decision, .. } => Some((id, decision)),
            _ => None,
        })
        .collect();
    assert_eq!(
        decisions,
        vec![("ask-locked-1".to_owned(), AskDecision::Deny)],
        "Esc from the focused passphrase field denies the Ask"
    );

    frames(&mut rt, 30);
    assert_eq!(phase(&rt), Phase::Hidden);
    assert!(
        !jobs.try_iter().any(|j| matches!(j, Job::AskDecide { .. })),
        "hiding does not send a trailing Cancel after Deny"
    );
}

/// While any approval card (`browser-fill`, `browser-enroll`, local/remote `ask`,
/// or `ask-locked`) is pending, losing window focus or clicking outside the card
/// in the panel's transparent margin MUST NOT hide, cancel, or deny it — whereas
/// the normal Quick Panel search still hides on blur, and explicit close (`⌘W`,
/// `dismiss_ask`) still cancels immediately and resists stale updates.
#[test]
fn pending_approval_stays_floating_on_blur_and_outside_click_until_answered() {
    use deadbolt_app::daemon::Failure;
    use deadbolt_proto::daemon::{AskDecision, ErrorCode};

    // 1. Every approval variant stays open and undecided across window blur and
    //    clicks in the transparent margin around/below the intrinsic-height card.
    for (scene, expected_primary) in [
        ("ask-browser-fill", "Sign in"),
        ("ask-browser-fill-picker", "Sign in"),
        ("ask-browser-enroll", "Connect"),
        ("ask-broker", "Allow once"),
        ("ask-remote-exact", "Allow once"),
        ("ask-remote-fuzzy", "Allow once"),
        ("ask-locked", "Unlock"),
    ] {
        let mut rt = runtime(scene, true);
        let (daemon, jobs, _replies) = Daemon::scripted();
        rt.state.daemon = daemon;
        rt.update(|s, _| s.ask.as_mut().unwrap().id = Some(format!("id-{scene}")));
        frames(&mut rt, 2);
        assert_eq!(footer(&rt), expected_primary, "{scene}");

        // Blur the panel window (user clicked another app/window).
        rt.update(|s, tx| s.panel_focus(false, tx));
        rt.frame(FRAME);
        assert_eq!(phase(&rt), Phase::Open, "{scene}: blur keeps card open");
        assert!(!rt.state.window_focused);

        // Click in the transparent margin outside and below the card.
        let card_rect = find(&rt, "card").expect("card").0;
        let below_y = (card_rect[1] + card_rect[3] + 10.0).min(panel::SIZE.1 - 2.0);
        for (px, py) in [(2.0, 2.0), (panel::SIZE.0 - 2.0, below_y)] {
            rt.pointer_down(px, py);
            rt.pointer_up(px, py);
            rt.frame(FRAME);
            assert_eq!(
                phase(&rt),
                Phase::Open,
                "{scene}: outside click at ({px}, {py}) keeps card open"
            );
        }

        assert_eq!(
            jobs.try_iter()
                .filter(|j| matches!(j, Job::AskDecide { .. }))
                .count(),
            0,
            "{scene}: blur/outside-click sends neither Cancel nor Deny"
        );
    }

    // 2. First Allow click on an unfocused floating card focuses and arms it without
    //    approving; only a deliberate click after ARM_DELAY approves, whereas Deny works at once.
    let mut rt = runtime("ask-browser-fill", true);
    let (daemon, jobs, _replies) = Daemon::scripted();
    rt.state.daemon = daemon;
    rt.update(|s, tx| {
        s.ask.as_mut().unwrap().id = Some("ask-unfocused-click".into());
        s.panel_focus(false, tx);
    });
    frames(&mut rt, 2);
    assert_eq!(phase(&rt), Phase::Open);
    assert!(!rt.state.window_focused);
    let (btn, _) = find(&rt, "footer-line").expect("Sign in button");
    rt.pointer_down(btn[0] + btn[2] / 2.0, btn[1] + btn[3] / 2.0);
    rt.pointer_up(btn[0] + btn[2] / 2.0, btn[1] + btn[3] / 2.0);
    rt.frame(FRAME);
    assert!(
        rt.state.window_focused,
        "first click focuses the floating card"
    );
    assert_eq!(phase(&rt), Phase::Open, "first click must not approve");
    // Immediate second click inside ARM_DELAY (< 0.4s) is also rejected.
    rt.pointer_down(btn[0] + btn[2] / 2.0, btn[1] + btn[3] / 2.0);
    rt.pointer_up(btn[0] + btn[2] / 2.0, btn[1] + btn[3] / 2.0);
    rt.frame(FRAME);
    assert_eq!(
        jobs.try_iter()
            .filter(|j| matches!(j, Job::AskDecide { .. }))
            .count(),
        0,
        "clicks within ARM_DELAY must not approve"
    );
    // Once ARM_DELAY elapses, clicking Sign in approves cleanly.
    rt.frame(0.5);
    rt.pointer_down(btn[0] + btn[2] / 2.0, btn[1] + btn[3] / 2.0);
    rt.pointer_up(btn[0] + btn[2] / 2.0, btn[1] + btn[3] / 2.0);
    rt.frame(FRAME);
    let decisions: Vec<_> = jobs
        .try_iter()
        .filter_map(|j| match j {
            Job::AskDecide { id, decision, .. } => Some((id, decision)),
            _ => None,
        })
        .collect();
    assert_eq!(
        decisions,
        vec![("ask-unfocused-click".to_owned(), AskDecision::AllowOnce)]
    );
    assert!(matches!(phase(&rt), Phase::Closing { .. }));

    // Unfocused Deny works immediately on the first click.
    let mut deny_rt = runtime("ask-browser-fill", true);
    let (daemon, deny_jobs, _replies) = Daemon::scripted();
    deny_rt.state.daemon = daemon;
    deny_rt.update(|s, tx| {
        s.ask.as_mut().unwrap().id = Some("ask-unfocused-deny".into());
        s.panel_focus(false, tx);
    });
    frames(&mut deny_rt, 2);
    let (deny_btn, _) = find(&deny_rt, "h-deny").expect("Deny button");
    deny_rt.pointer_down(
        deny_btn[0] + deny_btn[2] / 2.0,
        deny_btn[1] + deny_btn[3] / 2.0,
    );
    deny_rt.pointer_up(
        deny_btn[0] + deny_btn[2] / 2.0,
        deny_btn[1] + deny_btn[3] / 2.0,
    );
    deny_rt.frame(FRAME);
    let deny_decisions: Vec<_> = deny_jobs
        .try_iter()
        .filter_map(|j| match j {
            Job::AskDecide { id, decision, .. } => Some((id, decision)),
            _ => None,
        })
        .collect();
    assert_eq!(
        deny_decisions,
        vec![("ask-unfocused-deny".to_owned(), AskDecision::Deny)]
    );

    // 3. On `ask-locked`, blurring hides the active passphrase caret and a cancelled Touch ID
    //    prompt while unfocused keeps the pending Ask open without drawing a phantom active caret.
    let mut locked_rt = runtime("ask-locked", true);
    let locked_status = locked_rt.state.status.clone().unwrap();
    locked_rt.update(|s, tx| {
        if let Some(st) = &mut s.status {
            st.quick_unlock_ready = false;
            st.touch_id_ready = false;
        }
        s.ask.as_mut().unwrap().id = Some("ask-locked-bio".into());
        s.panel_focus(false, tx);
        s.apply(
            Done::UnlockedBiometric(Err((
                Failure {
                    code: Some(ErrorCode::Cancelled),
                    message: "Touch ID cancelled".into(),
                },
                Some(Box::new(locked_status)),
            ))),
            tx,
        );
    });
    locked_rt.frame(FRAME);
    assert_eq!(
        phase(&locked_rt),
        Phase::Open,
        "failed biometric unlock while unfocused preserves pending Ask card"
    );
    assert!(
        !locked_rt.state.passphrase.focused,
        "unfocused locked card must not show an active passphrase caret"
    );

    // 4. Normal non-approval Quick Panel screens still dismiss on blur as before.
    for normal_scene in ["empty", "filtering", "locked"] {
        let mut normal = runtime(normal_scene, true);
        frames(&mut normal, 2);
        normal.update(|s, tx| s.panel_focus(false, tx));
        normal.frame(FRAME);
        assert!(
            matches!(phase(&normal), Phase::Closing { .. }),
            "{normal_scene}: non-approval panel dismisses on blur"
        );
    }

    // 5. Explicit `⌘W` cancels immediately and resists late updates for the closed id;
    //    `dismiss_ask` (`Change::AskGone`) keeps the Ask mounted during its fade-out.
    let mut rt = runtime("ask-broker", true);
    let (daemon, jobs, _replies) = Daemon::scripted();
    rt.state.daemon = daemon;
    rt.update(|s, _| s.ask.as_mut().unwrap().id = Some("ask-cmd-w".into()));
    frames(&mut rt, 2);
    rt.key(KeyEvent {
        key: Key::Command('w'),
        mods: Mods {
            cmd: true,
            ..Mods::default()
        },
    });
    rt.frame(FRAME);
    assert!(matches!(phase(&rt), Phase::Closing { .. }));
    assert!(
        shows(&rt, "Use OpenAI API"),
        "Ask stays mounted while fading out"
    );
    let closed: Vec<_> = jobs
        .try_iter()
        .filter_map(|j| match j {
            Job::AskDecide { id, decision, .. } => Some((id, decision)),
            _ => None,
        })
        .collect();
    assert_eq!(closed, vec![("ask-cmd-w".to_owned(), AskDecision::Cancel)]);

    let prompt = live_ask_prompt("ask-cmd-w");
    rt.update(move |s, tx| s.summon_ask(prompt, tx));
    rt.frame(FRAME);
    assert!(
        matches!(phase(&rt), Phase::Closing { .. }),
        "stale unlock update for a dismissed Ask id does not reopen the card"
    );
    frames(&mut rt, 30);
    assert_eq!(phase(&rt), Phase::Hidden);
    assert!(rt.state.ask.is_none());

    let mut rt = runtime("ask-broker", true);
    rt.update(|s, _| s.ask.as_mut().unwrap().id = Some("ask-gone".into()));
    frames(&mut rt, 2);
    rt.update(|s, tx| s.dismiss_ask("ask-gone", tx));
    rt.frame(FRAME);
    assert!(matches!(phase(&rt), Phase::Closing { .. }));
    assert!(shows(&rt, "Use OpenAI API"));
    frames(&mut rt, 30);
    assert_eq!(phase(&rt), Phase::Hidden);
    assert!(rt.state.ask.is_none());
}

/// Browser sign-in (`browser-fill`) and profile enrollment (`browser-enroll`)
/// cards deduplicate repeated origins, tag caller purpose as `unverified`, omit
/// 15-minute leases and broker localhost notes, and fit cleanly in both themes.
#[test]
fn browser_confirm_cards_render_clean_facts_and_enforce_confirm_invariants() {
    for dark in [true, false] {
        // 1. browser-fill
        let mut fill = runtime("ask-browser-fill", dark);
        frames(&mut fill, 2);
        assert!(shows(&fill, "Sign in to example.com"));
        assert!(shows(&fill, "OpenCode"));
        assert!(shows(&fill, "Acme Work"));
        assert!(shows(&fill, "“Verify staging deployment”"));
        assert!(shows(&fill, "unverified"));
        assert_eq!(footer(&fill), "Sign in");
        assert!(!shows(&fill, "Approval"), "no redundant Approval badge");
        assert!(
            !shows(&fill, "https://example.com"),
            "standard HTTPS origin already in headline is not repeated"
        );
        assert!(
            !shows(&fill, "Allow 15 min"),
            "no 15-min lease on confirm cards"
        );
        assert!(
            !shows(&fill, "Brokered locally · caller never sees the secret."),
            "confirm card shows daemon note, never broker placeholder copy"
        );
        let fill_rect = find(&fill, "card").expect("browser-fill card").0;
        assert!(fill_rect[3] <= panel::SIZE.1 - panel::MARGIN * 2.0);

        // 2. browser-enroll
        let mut enroll = runtime("ask-browser-enroll", dark);
        frames(&mut enroll, 2);
        assert!(shows(&enroll, "Connect Brave Browser · profile 1a2b3c"));
        assert!(shows(&enroll, "Requested by"));
        assert!(shows(&enroll, "Brave Browser"));
        assert!(!shows(&enroll, "Browser extension on this Mac"));
        assert_eq!(footer(&enroll), "Connect");
        assert!(!shows(&enroll, "Approval"));
        assert!(!shows(&enroll, "this computer"));
        assert!(!shows(&enroll, "Allow 15 min"));
        let enroll_rect = find(&enroll, "card").expect("browser-enroll card").0;
        assert!(enroll_rect[3] <= panel::SIZE.1 - panel::MARGIN * 2.0);
    }

    // Pressing ⌘⏎ / ⌃⏎ (the 15-min lease chord) on a confirm card is a no-op.
    let mut rt = runtime("ask-browser-fill", true);
    let (daemon, jobs, _replies) = Daemon::scripted();
    rt.state.daemon = daemon;
    rt.update(|s, _| s.ask.as_mut().unwrap().id = Some("confirm-no-lease".into()));
    frames(&mut rt, 2);
    rt.key(KeyEvent {
        key: Key::Enter,
        mods: Mods {
            cmd: cfg!(target_os = "macos"),
            ctrl: !cfg!(target_os = "macos"),
            ..Mods::default()
        },
    });
    rt.frame(FRAME);
    let decisions: Vec<_> = jobs
        .try_iter()
        .filter_map(|j| match j {
            Job::AskDecide { decision, .. } => Some(decision),
            _ => None,
        })
        .collect();
    assert!(
        decisions.is_empty(),
        "lease chord must not approve a confirm card"
    );
    assert_eq!(phase(&rt), Phase::Open);
}

/// (label rect, value rect) of the Ask fact row keyed `row`.
fn fact(rt: &Runtime<App>, row: &str) -> ([f32; 4], [f32; 4]) {
    let elements = rt.elements();
    let at = elements
        .iter()
        .rposition(|e| e.key.as_deref() == Some(row))
        .unwrap_or_else(|| panic!("missing {row}"));
    let child = |key: &str| {
        elements
            .iter()
            .find(|e| e.parent == Some(at) && e.key.as_deref() == Some(key))
            .unwrap_or_else(|| panic!("{row} has no {key}"))
            .rect
    };
    (child("name"), child("value"))
}

/// An Ask card's label column fits the labels it shows: a lone `Login` sits
/// beside its value instead of a fixed column away, no label is cut (the
/// unverified ones are set in by their well's padding), and verified and
/// unverified values share one spine.
#[test]
fn ask_facts_fit_their_labels_and_share_one_value_spine() {
    let k = rune_theme_opencode::kit(true);
    let width = |label: &str| rune::text::measure(label, &[], k.ty.text_xsmall, None).0;
    for dark in [true, false] {
        let mut fill = runtime("ask-browser-fill", dark);
        frames(&mut fill, 40);
        let (name, value) = fact(&fill, "fact-Login");
        assert!(name[2] + 0.5 >= width("Login"), "Login is never cut");
        assert!(
            value[0] - name[0] <= width("Login") + 16.0,
            "the value sits beside a lone short label ({name:?} {value:?})"
        );

        let mut broker = runtime("ask-broker", dark);
        frames(&mut broker, 40);
        let (_, spine) = fact(&broker, "fact-Destination");
        for row in ["fact-Vault", "fact-Carried", "fact-Command", "fact-Purpose"] {
            let (name, value) = fact(&broker, row);
            assert!(
                (value[0] - spine[0]).abs() < 0.5,
                "{row} shares the value spine ({value:?} vs {spine:?})"
            );
            let label = row.trim_start_matches("fact-");
            assert!(
                name[2] + 0.5 >= width(label),
                "{label} is never cut ({name:?})"
            );
        }
        let (command, _) = fact(&broker, "fact-Command");
        let (destination, _) = fact(&broker, "fact-Destination");
        assert!(
            command[0] > destination[0],
            "unverified labels sit inside their well"
        );
    }
}

/// Every Ask card at its standard size (a three-candidate cross-device pick
/// is the tallest) fits the body's scroll height, so none scrolls or fades its
/// last line under the footer.
#[test]
fn ask_cards_never_scroll_at_their_standard_size() {
    for scene in [
        "ask-browser-fill",
        "ask-browser-fill-brand",
        "ask-browser-fill-subdomain",
        "ask-browser-fill-picker",
        "ask-browser-enroll",
        "ask-broker",
        "ask-remote-exact",
        "ask-remote-fuzzy",
        "ask-locked",
    ] {
        let mut rt = runtime(scene, true);
        frames(&mut rt, 40);
        let viewport = find(&rt, "ask-body-scroll").expect("the body's scroll").0;
        let body = find(&rt, "ask-body")
            .or_else(|| find(&rt, "ask-locked-body"))
            .expect("the body")
            .0;
        assert!(
            body[3] <= viewport[3] + 0.5,
            "{scene}: body {} pt overflows its {} pt scroll",
            body[3],
            viewport[3]
        );
    }
}

/// Covers unverified non-browser callers on `browser-enroll`, 65+ character
/// phishing hostnames preserving the registrable `eTLD+1`, plain HTTP warning
/// badges, timed pop-up / card-swap / post-unlock `ARM_DELAY` guards, and max
/// content + Touch ID footer bounds inside the 448pt window budget.
#[test]
fn ask_arming_origin_overflow_and_enroll_caller_security_guards() {
    use deadbolt_proto::daemon::{
        AskCandidate, AskConfirm, AskDecision, AskPrompt, AskPromptItem, ChosenTarget,
    };

    // 1. Unverified non-browser process requesting browser-enroll shows its real caller + unverified chip.
    let mut enroll = runtime("empty", true);
    let enroll_prompt = AskPrompt {
        id: "enroll-script".into(),
        origin_device: None,
        remote: false,
        locked: false,
        candidates: vec![],
        caller: "python3 · unverified".into(),
        purpose: String::new(),
        service: "python3 · unverified · profile 9f8e7d".into(),
        items: vec![AskPromptItem {
            title: "python3 · unverified · profile 9f8e7d".into(),
            field: "browser profile".into(),
        }],
        vault: String::new(),
        destination: "this computer".into(),
        carried: String::new(),
        command: String::new(),
        expires_secs: 60,
        confirm: Some(AskConfirm {
            title: "Connect python3 · unverified · profile 9f8e7d".into(),
            note: "This browser profile can list and fill your logins until you run deadbolt browser forget.".into(),
            allow: "Connect".into(),
            username: None,
            saved_host: None,
            open_tab: None,
        }),
    };
    enroll.update(move |s, tx| s.summon_ask(enroll_prompt, tx));
    frames(&mut enroll, 2);
    assert!(shows(&enroll, "Requested by"));
    assert!(shows(&enroll, "python3"));
    assert!(shows(&enroll, "unverified"));
    assert!(!shows(&enroll, "Browser extension on this Mac"));

    // 2. 65+ character hostname keeps the registrable domain visible in both headline and Origin row,
    //    and plain HTTP origins show an explicit encryption warning.
    let mut phish = runtime("empty", true);
    let phish_prompt = AskPrompt {
        id: "phish-fill".into(),
        origin_device: None,
        remote: false,
        locked: false,
        candidates: vec![],
        caller: "OpenCode".into(),
        purpose: String::new(),
        service: "Portal · attacker.example".into(),
        items: vec![AskPromptItem {
            title: "Portal · attacker.example".into(),
            field: "sign-in".into(),
        }],
        vault: String::new(),
        destination: "http://accounts.google.com.login-verify-session-portal.attacker.example:8080"
            .into(),
        carried: String::new(),
        command: String::new(),
        expires_secs: 60,
        confirm: Some(AskConfirm {
            title: "Sign in to …login-verify-session-portal.attacker.example".into(),
            note: "Deadbolt fills your saved login in your browser.".into(),
            allow: "Sign in".into(),
            username: None,
            saved_host: None,
            open_tab: None,
        }),
    };
    phish.update(move |s, tx| s.summon_ask(phish_prompt, tx));
    frames(&mut phish, 2);
    let origin_text = phish
        .elements()
        .into_iter()
        .filter_map(|e| e.text)
        .find(|t| t.starts_with("http://"))
        .expect("rendered Origin value");
    assert!(
        origin_text.ends_with("attacker.example:8080"),
        "Origin preserves registrable domain and port: {origin_text}"
    );
    assert!(shows(&phish, "HTTP · not encrypted"));

    // 3. Timed pop-up, swap-under-cursor, and Locked -> Vault unlock transitions enforce ARM_DELAY.
    let mut arm_rt = runtime("empty", true);
    let (daemon, jobs, _replies) = Daemon::scripted();
    arm_rt.state.daemon = daemon;
    let prompt_a = live_ask_prompt("ask-a");
    arm_rt.update(move |s, tx| s.summon_ask(prompt_a, tx));
    frames(&mut arm_rt, 2);
    press(&mut arm_rt, Key::Enter);
    assert_eq!(
        jobs.try_iter()
            .filter(|j| matches!(j, Job::AskDecide { .. }))
            .count(),
        0,
        "timed pop-up ignores Enter within ARM_DELAY"
    );
    arm_rt.frame(0.5);
    // Swap card A for card B right under the cursor: immediate click must not approve card B.
    let prompt_b = live_ask_prompt("ask-b");
    arm_rt.update(move |s, tx| s.summon_ask(prompt_b, tx));
    frames(&mut arm_rt, 2);
    let (allow_btn, _) = find(&arm_rt, "footer-line").expect("Allow once");
    arm_rt.pointer_down(
        allow_btn[0] + allow_btn[2] / 2.0,
        allow_btn[1] + allow_btn[3] / 2.0,
    );
    arm_rt.pointer_up(
        allow_btn[0] + allow_btn[2] / 2.0,
        allow_btn[1] + allow_btn[3] / 2.0,
    );
    arm_rt.frame(FRAME);
    let swap_decisions: Vec<_> = jobs
        .try_iter()
        .filter_map(|j| match j {
            Job::AskDecide { id, decision, .. } => Some((id, decision)),
            _ => None,
        })
        .collect();
    assert_eq!(
        swap_decisions,
        vec![("ask-a".to_owned(), AskDecision::Cancel)],
        "card A cancelled on swap, card B not yet approved"
    );
    arm_rt.frame(0.5);
    press(&mut arm_rt, Key::Enter);
    let settled: Vec<_> = jobs
        .try_iter()
        .filter_map(|j| match j {
            Job::AskDecide { id, decision, .. } => Some((id, decision)),
            _ => None,
        })
        .collect();
    assert_eq!(settled, vec![("ask-b".to_owned(), AskDecision::AllowOnce)]);

    // Locked -> Vault transition also arms ARM_DELAY so post-Touch-ID clicks cannot blindly approve.
    let mut unlock_rt = runtime("ask-locked", true);
    let (daemon, unlock_jobs, _replies) = Daemon::scripted();
    unlock_rt.state.daemon = daemon;
    let mut unlocked_status = unlock_rt.state.status.clone().unwrap();
    unlocked_status.unlocked = true;
    unlock_rt.update(move |s, tx| {
        s.ask.as_mut().unwrap().id = Some("ask-post-unlock".into());
        s.apply(Done::Status(Some(unlocked_status)), tx);
    });
    frames(&mut unlock_rt, 2);
    assert_eq!(unlock_rt.state.screen, Screen::Vault);
    press(&mut unlock_rt, Key::Enter);
    assert_eq!(
        unlock_jobs
            .try_iter()
            .filter(|j| matches!(j, Job::AskDecide { .. }))
            .count(),
        0,
        "immediate Enter right after Locked -> Vault unlock is blocked by ARM_DELAY"
    );
    unlock_rt.frame(0.5);
    press(&mut unlock_rt, Key::Enter);
    let post_unlock: Vec<_> = unlock_jobs
        .try_iter()
        .filter_map(|j| match j {
            Job::AskDecide { id, decision, .. } => Some((id, decision)),
            _ => None,
        })
        .collect();
    assert_eq!(
        post_unlock,
        vec![("ask-post-unlock".to_owned(), AskDecision::AllowOnce)]
    );

    // 4. Max-height remote fuzzy card (5 candidates + 140-char purpose + 140-char error + Touch ID…)
    //    scrolls its body so the card stays <= 400pt and every footer button fits inside the card width.
    let mut tall = runtime("empty", true);
    let cands: Vec<AskCandidate> = (0..5)
        .map(|i| AskCandidate {
            target: ChosenTarget {
                vault: "v-ops".into(),
                item_id: format!("item-{i}"),
                field: "credential".into(),
            },
            title: format!("Production API Credential {i}"),
            vault_name: "Infrastructure".into(),
            detail: String::new(),
        })
        .collect();
    let tall_prompt = AskPrompt {
        id: "tall-fuzzy".into(),
        origin_device: Some("workstation".into()),
        remote: true,
        locked: false,
        candidates: cands,
        caller: "OpenCode".into(),
        purpose: "Deploy production edge worker across us-east, eu-west, and ap-northeast regions and verify canary health checks before promoting traffic".into(),
        service: "Choose credential".into(),
        items: vec![],
        vault: "Infrastructure".into(),
        destination: "https://api.cloudflare.com/client/v4/accounts/deployments".into(),
        carried: "Bearer header".into(),
        command: "wrangler deploy --env production --compatibility-date 2026-12-09".into(),
        expires_secs: 90,
        confirm: None,
    };
    tall.update(move |s, tx| {
        s.summon_ask(tall_prompt, tx);
        if let Some(ask) = &mut s.ask {
            ask.deciding = Some(AskDecision::AllowOnce);
            ask.error = Some(
                "Touch ID verification timed out while waiting for the Secure Enclave helper; press Allow once to retry or Esc to deny.".into(),
            );
        }
    });
    frames(&mut tall, 2);
    let card_r = find(&tall, "card").expect("tall card").0;
    assert!(
        card_r[3] <= panel::SIZE.1 - panel::MARGIN * 2.0,
        "tall card height {} exceeds 400pt budget",
        card_r[3]
    );
    let (lead_r, _) = find(&tall, "timer-lead").expect("timer-lead");
    let (deny_r, _) = find(&tall, "h-deny").expect("h-deny");
    let (sess_r, _) = find(&tall, "h-session").expect("h-session");
    let (prim_r, _) = find(&tall, "footer-line").expect("footer-line");
    assert!(lead_r[0] >= card_r[0]);
    assert!(
        lead_r[0] + lead_r[2] <= deny_r[0] + 0.5,
        "timer overlaps Deny"
    );
    assert!(
        deny_r[0] + deny_r[2] <= sess_r[0] + 0.5,
        "Deny overlaps Allow 15 min"
    );
    assert!(
        sess_r[0] + sess_r[2] <= prim_r[0] + 0.5,
        "Allow 15 min overlaps Touch ID…"
    );
    assert!(
        prim_r[0] + prim_r[2] <= card_r[0] + card_r[2] + 0.5,
        "primary button overflows card right edge"
    );
}

/// Clicking `Allow once`, `Allow 15m`, and `Deny` in the Ask footer dispatches
/// each corresponding `AskDecision`, and the Ask card shrink-wraps without dead
/// bottom void.
#[test]
fn ask_footer_buttons_click_and_card_shrink_wraps_content() {
    use deadbolt_proto::daemon::AskDecision;

    let rt = runtime("ask-broker", true);
    let card_rect = find(&rt, "card").expect("ask card").0;
    assert!(
        card_rect[3] < panel::SIZE.1 - panel::MARGIN * 2.0 - 40.0,
        "Ask card uses compact intrinsic height instead of 400pt full height ({card_rect:?})"
    );

    for (target, expected) in [
        ("footer-line", AskDecision::AllowOnce),
        ("h-session", AskDecision::AllowSession),
        ("h-deny", AskDecision::Deny),
    ] {
        let mut rt = runtime("ask-broker", true);
        let (daemon, jobs, _replies) = Daemon::scripted();
        rt.state.daemon = daemon;
        rt.update(|s, _| s.ask.as_mut().unwrap().id = Some(format!("ask-{target}")));
        frames(&mut rt, 2);

        let (r, _) = find(&rt, target).unwrap_or_else(|| panic!("missing {target}"));
        let (x, y) = (r[0] + r[2] / 2.0, r[1] + r[3] / 2.0);
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(FRAME);

        let decisions: Vec<_> = jobs
            .try_iter()
            .filter_map(|j| match j {
                Job::AskDecide { id, decision, .. } => Some((id, decision)),
                _ => None,
            })
            .collect();
        assert_eq!(decisions, vec![(format!("ask-{target}"), expected)]);
        assert!(matches!(phase(&rt), Phase::Closing { .. }));
    }
}

/// While hidden from launch (e.g. `--ask-host` or before first summon), the
/// panel tracks daemon status changes without fetching items, so its first
/// summon opens directly on `Screen::Vault` with search focused and no
/// `Starting Deadbolt…` flash.
#[test]
fn hidden_panel_tracks_status_without_fetching_items_or_flashing_connecting() {
    let status = runtime("empty", true).state.status.clone().unwrap();
    let (daemon, jobs, replies) = Daemon::scripted();
    let mut app = App::panel(daemon);
    app.panel.as_mut().unwrap().phase = Phase::Hidden;
    assert_eq!(app.screen, Screen::Connecting);

    let mut rt = Runtime::new(
        app,
        panel::view::panel,
        panel::SIZE,
        Env {
            system_dark: true,
            scale: 1.0,
        },
    );
    rt.poll = Some(|s, now, tx| s.poll(now, tx));
    rt.on_key = Some(|s, ev, tx| s.panel_key(ev, tx));
    rt.frame(0.0);

    replies.send(Done::Changed(Change::Watching)).unwrap();
    frames(&mut rt, 2);
    let sent: Vec<_> = jobs.try_iter().collect();
    assert!(sent.iter().any(|j| matches!(j, Job::Status)));
    assert!(
        !sent
            .iter()
            .any(|j| matches!(j, Job::List { .. } | Job::Get { .. }))
    );

    replies.send(Done::Status(Some(status))).unwrap();
    frames(&mut rt, 2);
    assert_eq!(rt.state.screen, Screen::Vault);
    assert!(
        rt.state.items.is_empty(),
        "still holds no items while hidden"
    );
    assert!(!rt.state.search.focused, "unfocused while hidden");

    rt.update(|s, tx| s.summon(tx));
    rt.frame(FRAME);
    assert_eq!(phase(&rt), Phase::Open);
    assert!(rt.state.search.focused, "search focused on frame 0");
    assert!(!shows(&rt, "Starting Deadbolt…"));
    assert!(
        jobs.try_iter().any(|j| matches!(j, Job::List { .. })),
        "summon immediately requests the list without an extra round-trip"
    );
}

/// Clicking a field row in the quick panel's item inspector copies that field
/// and confirms without stealing focus from the search box.
#[test]
fn clicking_a_field_row_in_panel_copies_that_field_and_confirms() {
    let mut rt = runtime("empty", true);
    let clip = share_clipboard([&mut rt, &mut runtime("empty", true)]);
    frames(&mut rt, 4);

    let (r, _) = find(&rt, "field-username").expect("username row");
    let (x, y) = (r[0] + r[2] / 2.0, r[1] + r[3] / 2.0);
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    rt.frame(FRAME);

    assert_eq!(board(&clip).as_deref(), Some("sam@example.com"));
    assert!(matches!(phase(&rt), Phase::Copied { .. }));
}

/// Remote exact & fuzzy Ask cards construct headlines from verified device metadata,
/// render exact item titles & fields, strip format controls, parse canonical hosts,
/// keep the card open and retryable across Touch ID failures, and close on `Ok`.
#[test]
fn remote_exact_and_fuzzy_asks_render_trusted_fields_and_survive_touch_id_retry() {
    use deadbolt_app::daemon::{Done, Failure};
    use deadbolt_proto::daemon::{
        AskCandidate, AskDecision, AskPrompt, AskPromptItem, ChosenTarget,
    };

    // 1. Remote exact scene renders device headline + resolved item title + field badge.
    let mut exact = runtime("ask-remote-exact", true);
    frames(&mut exact, 2);
    assert!(shows(&exact, "Approve from workstation"));
    assert!(shows(&exact, "OpenAI Production"));
    assert!(shows(&exact, "credential"));
    let exact_rect = find(&exact, "card").expect("exact ask card").0;
    assert!(
        exact_rect[3] <= panel::SIZE.1 - panel::MARGIN * 2.0 + 1.0,
        "remote exact card fits inside panel bounds ({exact_rect:?})"
    );

    // 2. Remote fuzzy scene + Touch ID busy -> error -> retry -> Ok dismissal.
    let mut rt = runtime("ask-remote-fuzzy", true);
    let (daemon, jobs, _replies) = Daemon::scripted();
    rt.state.daemon = daemon;
    rt.update(|s, _| s.ask.as_mut().unwrap().id = Some("ask-remote-1".into()));
    frames(&mut rt, 2);

    assert!(shows(&rt, "Approve from devbox"));
    assert!(shows(&rt, "Cross-device"));
    assert!(shows(&rt, "Allow once"));
    assert!(shows(&rt, "OpenAI Production"));
    assert!(shows(&rt, "OpenAI Staging"));
    let card_rect = find(&rt, "card").expect("ask card").0;
    assert!(
        card_rect[3] <= panel::SIZE.1 - panel::MARGIN * 2.0 + 1.0,
        "remote fuzzy card fits inside panel bounds ({card_rect:?})"
    );

    press(&mut rt, Key::Down);
    assert_eq!(rt.state.ask.as_ref().unwrap().selected, 1);
    press(&mut rt, Key::Enter);

    // Card stays open in verifying state until Touch ID completes!
    assert_eq!(phase(&rt), Phase::Open);
    assert!(shows(&rt, "Touch ID…"));
    assert_eq!(
        rt.state.ask.as_ref().unwrap().id.as_deref(),
        Some("ask-remote-1")
    );

    let decisions: Vec<_> = jobs
        .try_iter()
        .filter_map(|j| match j {
            Job::AskDecide {
                id,
                decision,
                chosen,
            } => Some((id, decision, chosen)),
            _ => None,
        })
        .collect();
    assert_eq!(decisions.len(), 1);
    assert_eq!(decisions[0].0, "ask-remote-1");
    assert_eq!(decisions[0].1, AskDecision::AllowOnce);
    assert_eq!(decisions[0].2[0].item_id, "item-1");

    // While Touch ID is verifying, Escape, Deny button click, backdrop click,
    // and macOS sheet focus loss MUST NOT dismiss the card or drop ask.id!
    press(&mut rt, Key::Escape);
    let (deny_r, _) = find(&rt, "h-deny").expect("deny button");
    rt.pointer_down(deny_r[0] + 4.0, deny_r[1] + 4.0);
    rt.pointer_up(deny_r[0] + 4.0, deny_r[1] + 4.0);
    rt.pointer_down(2.0, 2.0);
    rt.pointer_up(2.0, 2.0);
    rt.update(|s, tx| s.panel_focus(false, tx));
    frames(&mut rt, 1);
    assert_eq!(phase(&rt), Phase::Open, "card stays open while verifying");
    assert_eq!(
        rt.state.ask.as_ref().unwrap().id.as_deref(),
        Some("ask-remote-1"),
        "ask id preserved while Touch ID is in flight"
    );
    assert_eq!(
        jobs.try_iter()
            .filter(|j| matches!(j, Job::AskDecide { .. }))
            .count(),
        0,
        "no premature Cancel/Deny emitted during Touch ID verification"
    );

    // Touch ID cancelled -> card stays open, surfaces error, allows retry!
    rt.update(|s, tx| {
        s.apply(
            Done::AskDecided {
                id: "ask-remote-1".into(),
                decision: AskDecision::AllowOnce,
                result: Err(Failure::new("Touch ID was cancelled.")),
            },
            tx,
        );
    });
    frames(&mut rt, 1);
    assert_eq!(phase(&rt), Phase::Open);
    assert!(shows(&rt, "Touch ID was cancelled."));
    assert!(shows(&rt, "Allow once"));

    // Retry Enter -> sends second AskDecide -> Ok dismisses cleanly!
    press(&mut rt, Key::Enter);
    assert_eq!(
        jobs.try_iter()
            .filter(|j| matches!(j, Job::AskDecide { .. }))
            .count(),
        1
    );
    rt.update(|s, tx| {
        s.apply(
            Done::AskDecided {
                id: "ask-remote-1".into(),
                decision: AskDecision::AllowOnce,
                result: Ok(()),
            },
            tx,
        );
    });
    assert!(matches!(phase(&rt), Phase::Closing { .. }));

    // 3. Mouse click on cand-1 + full URL canonical host + Cf stripping on live prompt.
    let mut rt = runtime("empty", true);
    let (daemon, jobs, _replies) = Daemon::scripted();
    rt.state.daemon = daemon;
    let prompt = AskPrompt {
        id: "ask-remote-2".into(),
        origin_device: Some("iphone".into()),
        remote: true,
        locked: false,
        candidates: vec![
            AskCandidate {
                target: ChosenTarget {
                    vault: "v1".into(),
                    item_id: "i-first".into(),
                    field: "credential".into(),
                },
                title: "First Key".into(),
                vault_name: "Personal".into(),
                detail: String::new(),
            },
            AskCandidate {
                target: ChosenTarget {
                    vault: "v1".into(),
                    item_id: "i-second".into(),
                    field: "credential".into(),
                },
                title: "Second Key".into(),
                vault_name: "Personal".into(),
                detail: String::new(),
            },
        ],
        caller: "agent\u{202e}spoof".into(),
        purpose: "ship\u{2066}now".into(),
        service: "Choose credential".into(),
        items: vec![],
        vault: "Personal".into(),
        destination: "https://api.example.com:8443/v1".into(),
        carried: "Bearer header".into(),
        command: "curl\u{200f} https://api.example.com".into(),
        expires_secs: 60,
        confirm: None,
    };
    rt.update(move |s, tx| s.summon_ask(prompt, tx));
    frames(&mut rt, 2);

    assert!(shows(&rt, "Approve from iphone"));
    assert!(shows(&rt, "Personal · api.example.com:8443"));
    assert!(!shows(&rt, "https:"));
    assert_eq!(rt.state.ask.as_ref().unwrap().caller, "agentspoof");
    assert_eq!(rt.state.ask.as_ref().unwrap().purpose, "shipnow");

    let (r, _) = find(&rt, "cand-1").expect("cand-1 row");
    let (x, y) = (r[0] + r[2] / 2.0, r[1] + r[3] / 2.0);
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    rt.frame(0.5);
    assert_eq!(rt.state.ask.as_ref().unwrap().selected, 1);

    let (btn, _) = find(&rt, "h-session").expect("Allow 15 min button");
    let (bx, by) = (btn[0] + btn[2] / 2.0, btn[1] + btn[3] / 2.0);
    rt.pointer_down(bx, by);
    rt.pointer_up(bx, by);
    rt.frame(FRAME);

    let decisions: Vec<_> = jobs
        .try_iter()
        .filter_map(|j| match j {
            Job::AskDecide {
                id,
                decision,
                chosen,
            } => Some((id, decision, chosen)),
            _ => None,
        })
        .collect();
    assert_eq!(decisions.len(), 1);
    assert_eq!(decisions[0].0, "ask-remote-2");
    assert_eq!(decisions[0].1, AskDecision::AllowSession);
    assert_eq!(decisions[0].2[0].item_id, "i-second");

    // 4. Multi-item exact prompt (> 8 items) preserves all (title, field) entries without truncation.
    let mut multi_rt = runtime("empty", true);
    let multi_items: Vec<AskPromptItem> = (0..10)
        .map(|i| AskPromptItem {
            title: format!("Service Key {i}"),
            field: format!("field_{i}"),
        })
        .collect();
    let multi_prompt = AskPrompt {
        id: "ask-multi-10".into(),
        origin_device: Some("workstation".into()),
        remote: true,
        locked: false,
        candidates: vec![],
        caller: "OpenCode".into(),
        purpose: String::new(),
        service: "Service Key 0 (10 items)".into(),
        items: multi_items.clone(),
        vault: "Ops".into(),
        destination: "api.openai.com/v1".into(),
        carried: "Bearer header".into(),
        command: "python deploy.py".into(),
        expires_secs: 60,
        confirm: None,
    };
    multi_rt.update(move |s, tx| s.summon_ask(multi_prompt, tx));
    frames(&mut multi_rt, 2);
    assert_eq!(multi_rt.state.ask.as_ref().unwrap().items, multi_items);
    assert!(shows(&multi_rt, "Credentials"));
    assert!(find(&multi_rt, "ask-cred-list").is_some());
    assert!(find(&multi_rt, "cred-0").is_some());
    assert!(find(&multi_rt, "cred-9").is_some());
}

/// A remote card keeps the caller's own claims apart from the verified
/// headline, and closes when the daemon reports the ask was withdrawn.
#[test]
fn a_remote_card_splits_caller_claims_and_closes_when_withdrawn() {
    use deadbolt_app::daemon::{Done, Failure};
    use deadbolt_proto::daemon::{AskDecision, ErrorCode};

    let mut rt = runtime("ask-remote-exact", true);
    let (daemon, _jobs, _replies) = Daemon::scripted();
    rt.state.daemon = daemon;
    rt.update(|s, _| s.ask.as_mut().unwrap().id = Some("ask-gone".into()));
    frames(&mut rt, 2);
    assert!(shows(&rt, "Approve from workstation"));
    assert!(shows(&rt, "AI · api.openai.com"));
    assert!(shows(&rt, "Caller-supplied · not verified"));
    assert!(shows(&rt, "OpenCode"));
    assert!(shows(&rt, "Allow 15 min"));
    assert_eq!(footer(&rt), "Allow once");

    press(&mut rt, Key::Enter);
    assert!(shows(&rt, "Touch ID…"));
    rt.update(|s, tx| {
        s.apply(
            Done::AskDecided {
                id: "ask-gone".into(),
                decision: AskDecision::AllowOnce,
                result: Err(Failure {
                    code: Some(ErrorCode::Withdrawn),
                    message: "approval is no longer pending".into(),
                }),
            },
            tx,
        );
    });
    assert!(matches!(phase(&rt), Phase::Closing { .. }));
}

/// Locking while a remote Touch ID approval is in flight clears `ask.deciding`
/// so Escape still denies and dismisses the card; disconnecting clears `ask`
/// so the panel is never trapped.
#[test]
fn ask_deciding_does_not_trap_panel_on_lock_or_disconnect() {
    use deadbolt_app::daemon::{Done, Job};
    use deadbolt_proto::daemon::AskDecision;

    let mut rt = runtime("ask-remote-exact", true);
    let (daemon, jobs, _replies) = Daemon::scripted();
    rt.state.daemon = daemon;
    rt.update(|s, _| s.ask.as_mut().unwrap().id = Some("ask-lock-esc".into()));
    frames(&mut rt, 2);

    press(&mut rt, Key::Enter);
    assert!(shows(&rt, "Touch ID…"));
    let _ = jobs.try_iter().count();

    // Daemon locks mid-UV: deciding clears and Esc denies + dismisses cleanly.
    rt.update(|s, tx| s.apply(Done::Locked(Ok(())), tx));
    frames(&mut rt, 2);
    assert_eq!(rt.state.screen, Screen::Locked);
    assert_eq!(rt.state.ask.as_ref().and_then(|a| a.deciding), None);
    press(&mut rt, Key::Escape);
    assert!(matches!(phase(&rt), Phase::Closing { .. }));
    assert!(jobs.try_iter().any(|j| matches!(
        j,
        Job::AskDecide {
            id,
            decision: AskDecision::Deny,
            ..
        } if id == "ask-lock-esc"
    )));

    // Daemon stops mid-UV: `fail` clears `ask` so Esc closes the panel.
    let mut rt = runtime("ask-remote-exact", true);
    let (daemon, _jobs, _replies) = Daemon::scripted();
    rt.state.daemon = daemon;
    rt.update(|s, _| s.ask.as_mut().unwrap().id = Some("ask-stop-esc".into()));
    frames(&mut rt, 2);
    press(&mut rt, Key::Enter);
    rt.update(|s, tx| s.apply(Done::Status(None), tx));
    frames(&mut rt, 2);
    assert!(matches!(rt.state.screen, Screen::Failed(_)));
    assert!(rt.state.ask.is_none());
    press(&mut rt, Key::Escape);
    assert!(matches!(phase(&rt), Phase::Closing { .. }));
}

/// Fuzzy candidate display fields are sanitized against control/bidi injection
/// while the raw `ChosenTarget` stays intact when sent in `AskDecide`.
#[test]
fn ask_candidates_sanitize_display_but_keep_raw_chosen_target() {
    use deadbolt_app::daemon::Job;
    use deadbolt_proto::daemon::{AskCandidate, AskDecision, AskPrompt, ChosenTarget};

    let mut rt = runtime("empty", true);
    let (daemon, jobs, _replies) = Daemon::scripted();
    rt.state.daemon = daemon;
    let raw_field = "api\u{202e}_key\nspoof";
    let prompt = AskPrompt {
        id: "ask-sanitize".into(),
        origin_device: Some("devbox".into()),
        remote: false,
        locked: false,
        candidates: vec![AskCandidate {
            target: ChosenTarget {
                vault: "v-raw\n1".into(),
                item_id: "i-raw\t1".into(),
                field: raw_field.into(),
            },
            title: "Prod\u{202e}Key\nEvil".into(),
            vault_name: "Ops\x1b[31mVault".into(),
            detail: "ops\u{202e}@evil.test".into(),
        }],
        caller: "OpenCode".into(),
        purpose: String::new(),
        service: "Choose credential".into(),
        items: Vec::new(),
        vault: String::new(),
        destination: "api.example.com".into(),
        carried: "Bearer header".into(),
        command: String::new(),
        expires_secs: 60,
        confirm: None,
    };
    rt.update(move |s, tx| s.summon_ask(prompt, tx));
    frames(&mut rt, 2);

    let cand = &rt.state.ask.as_ref().unwrap().candidates[0];
    assert!(!cand.title.contains('\u{202e}') && !cand.title.contains('\n'));
    assert!(!cand.vault_name.contains('\x1b'));
    assert_eq!(cand.target.field, raw_field);
    // Rendered element text contains no bidi/control chars from target.field.
    assert!(rt.elements().iter().all(|e| {
        e.text
            .as_deref()
            .is_none_or(|t| !t.contains('\u{202e}') && !t.contains('\x1b'))
    }));

    rt.frame(0.5);
    press(&mut rt, Key::Enter);
    let chosen = jobs
        .try_iter()
        .find_map(|j| match j {
            Job::AskDecide {
                decision: AskDecision::AllowOnce,
                chosen,
                ..
            } => Some(chosen),
            _ => None,
        })
        .expect("AskDecide sent");
    assert_eq!(chosen.len(), 1);
    assert_eq!(chosen[0].vault, "v-raw\n1");
    assert_eq!(chosen[0].item_id, "i-raw\t1");
    assert_eq!(chosen[0].field, raw_field);
}

/// Covers site brand marks vs monogram/globe fallbacks (strictly from the
/// verified destination host, never spoofed by login title), account title +
/// username + `Saved for <host>` callout, caller-attributed purpose caption,
/// and the non-approving `Open tab` button in both dark and light themes.
#[test]
fn browser_fill_card_brand_monogram_saved_host_and_non_approving_open_tab() {
    use deadbolt_proto::daemon::{AskConfirm, AskPrompt, AskPromptItem};

    for dark in [true, false] {
        // 1. Branded site (`stripe.com`) renders Simple Icons brand mark, username, and `Open tab`.
        let mut brand_rt = runtime("ask-browser-fill-brand", dark);
        frames(&mut brand_rt, 2);
        assert!(find(&brand_rt, "ask-brand").is_some(), "branded mark shown");
        assert!(find(&brand_rt, "ask-monogram").is_none());
        assert!(shows(&brand_rt, "Sign in to stripe.com"));
        assert!(shows(&brand_rt, "Stripe Production"));
        assert!(shows(&brand_rt, "alex@acme.test"));
        assert!(shows(&brand_rt, "From OpenCode"));
        assert!(shows(&brand_rt, "unverified"));
        assert!(shows(&brand_rt, "Open tab"));
        assert!(!shows(&brand_rt, "https://www.stripe.com"));

        // 2. Sibling-subdomain monogram site (`secure.acme-bank.test`) renders `'A'` monogram
        //    and `Saved for portal.acme-bank.test` callout, with footer buttons inside bounds.
        let mut sub_rt = runtime("ask-browser-fill-subdomain", dark);
        frames(&mut sub_rt, 2);
        assert!(find(&sub_rt, "ask-brand").is_none());
        assert!(find(&sub_rt, "ask-monogram").is_some());
        assert!(shows(&sub_rt, "A"));
        assert!(shows(&sub_rt, "Sign in to secure.acme-bank.test"));
        assert!(shows(&sub_rt, "Acme Personal"));
        assert!(shows(&sub_rt, "alex@acme.test"));
        assert!(shows(&sub_rt, "Saved for portal.acme-bank.test"));

        let card_r = find(&sub_rt, "card").expect("card").0;
        let (lead_r, _) = find(&sub_rt, "timer-lead").expect("timer-lead");
        let (deny_r, _) = find(&sub_rt, "h-deny").expect("h-deny");
        let (open_r, _) = find(&sub_rt, "h-open-tab").expect("h-open-tab");
        let (prim_r, _) = find(&sub_rt, "footer-line").expect("footer-line");
        assert!(lead_r[0] + lead_r[2] <= deny_r[0] + 0.5);
        assert!(deny_r[0] + deny_r[2] <= open_r[0] + 0.5);
        assert!(open_r[0] + open_r[2] <= prim_r[0] + 0.5);
        assert!(prim_r[0] + prim_r[2] <= card_r[0] + card_r[2] + 0.5);
    }

    // 3. Anti-phishing: a login titled "GitHub" on an unbranded host MUST NOT render GitHub's mark,
    //    and IP literals fall back to `ask-globe`.
    let mut spoof_rt = runtime("empty", true);
    let spoof_prompt = AskPrompt {
        id: "spoof-title".into(),
        origin_device: None,
        remote: false,
        locked: false,
        candidates: vec![],
        caller: "OpenCode · unverified".into(),
        purpose: "Sign in".into(),
        service: "GitHub".into(),
        items: vec![AskPromptItem {
            title: "GitHub".into(),
            field: "sign-in".into(),
        }],
        vault: String::new(),
        destination: "https://portal.acme.test".into(),
        carried: String::new(),
        command: String::new(),
        expires_secs: 60,
        confirm: Some(AskConfirm {
            title: "Sign in to portal.acme.test".into(),
            note: "Fills in your browser · caller gets the signed-in tab, never the password."
                .into(),
            allow: "Sign in".into(),
            username: Some("alex@acme.test".into()),
            saved_host: None,
            open_tab: Some("req-spoof-open".into()),
        }),
    };
    spoof_rt.update(move |s, tx| s.summon_ask(spoof_prompt, tx));
    frames(&mut spoof_rt, 2);
    assert!(
        find(&spoof_rt, "ask-brand").is_none(),
        "login title must never spoof brand mark on another domain"
    );
    assert!(find(&spoof_rt, "ask-monogram").is_some());

    // 4. Clicking `Open tab` sends `Job::BrowserFillFocus` without approving or closing the card,
    //    even immediately inside `ARM_DELAY` or while unfocused.
    let (daemon, jobs, _replies) = Daemon::scripted();
    spoof_rt.state.daemon = daemon;
    spoof_rt.update(|s, tx| s.panel_focus(false, tx));
    frames(&mut spoof_rt, 1);
    let (open_btn, _) = find(&spoof_rt, "h-open-tab").expect("Open tab button");
    spoof_rt.pointer_down(
        open_btn[0] + open_btn[2] / 2.0,
        open_btn[1] + open_btn[3] / 2.0,
    );
    spoof_rt.pointer_up(
        open_btn[0] + open_btn[2] / 2.0,
        open_btn[1] + open_btn[3] / 2.0,
    );
    spoof_rt.frame(FRAME);
    assert_eq!(
        phase(&spoof_rt),
        Phase::Open,
        "card stays open after Open tab"
    );
    let sent: Vec<_> = jobs.try_iter().collect();
    assert!(
        sent.iter()
            .any(|j| matches!(j, Job::BrowserFillFocus { request } if request == "req-spoof-open")),
        "expected Job::BrowserFillFocus"
    );
    assert!(
        !sent.iter().any(|j| matches!(j, Job::AskDecide { .. })),
        "Open tab must never send AskDecide"
    );
}
/// Multi-login `browser-fill` picker cards render titles with `username · Vault`
/// subtitles (keeping `· Vault` visible even on long usernames, suppressing
/// redundant `sign-in` and duplicate `detail == title`), scroll `> 3` candidates
/// into view on `↑`/`↓`, omit the single-login `Login` row and 15-minute lease,
/// and dispatch the picked `ChosenTarget` on `AllowOnce`.
#[test]
fn browser_fill_login_picker_selects_candidate_and_preserves_confirm_invariants() {
    use deadbolt_proto::daemon::{AskCandidate, AskConfirm, AskDecision, AskPrompt, ChosenTarget};

    for dark in [true, false] {
        let mut rt = runtime("ask-browser-fill-picker", dark);
        frames(&mut rt, 2);
        assert!(shows(&rt, "Sign in to example.com"));
        assert!(shows(&rt, "Acme Personal"));
        assert!(shows(&rt, "sam@personal.example"));
        assert!(shows(&rt, "· Personal"));
        assert!(shows(&rt, "Acme Work"));
        assert!(shows(&rt, "sam@acme.example"));
        assert!(shows(&rt, "· Work"));
        assert!(shows(&rt, "“Verify staging deployment”"));
        assert_eq!(footer(&rt), "Sign in");
        assert!(
            find(&rt, "fact-Login").is_none(),
            "picker replaces single-login Login row"
        );
        assert!(
            !shows(&rt, "Allow 15 min"),
            "confirm picker never offers a 15-min lease"
        );
        assert!(
            !rt.elements()
                .iter()
                .any(|e| e.text.as_deref().is_some_and(|t| t.contains("sign-in"))),
            "picker rows show username · Vault, not redundant sign-in field name"
        );
    }

    // Keyboard ↓ + Enter, >3 candidate scrolling, long username keeping `· Vault` visible,
    // ⌘⏎ no-op, ARM_DELAY, and duplicate `detail == title` deduplication.
    let mut rt = runtime("empty", true);
    let (daemon, jobs, _replies) = Daemon::scripted();
    rt.state.daemon = daemon;
    let long_user = "extremely.long.service.account.identity@corporate.department.example";
    let prompt = AskPrompt {
        id: "fill-picker-1".into(),
        origin_device: None,
        remote: false,
        locked: false,
        candidates: vec![
            AskCandidate {
                target: ChosenTarget {
                    vault: "v-personal".into(),
                    item_id: "i-personal".into(),
                    field: "sign-in".into(),
                },
                title: "sam@personal.example".into(),
                vault_name: "Personal".into(),
                detail: "sam@personal.example".into(),
            },
            AskCandidate {
                target: ChosenTarget {
                    vault: "v-work".into(),
                    item_id: "i-work".into(),
                    field: "sign-in".into(),
                },
                title: "Apple Developer".into(),
                vault_name: "Work".into(),
                detail: "dev\u{202e}@acme.example".into(),
            },
            AskCandidate {
                target: ChosenTarget {
                    vault: "v-staging".into(),
                    item_id: "i-staging".into(),
                    field: "sign-in".into(),
                },
                title: "Apple Staging".into(),
                vault_name: "Staging".into(),
                detail: long_user.into(),
            },
            AskCandidate {
                target: ChosenTarget {
                    vault: "v-qa".into(),
                    item_id: "i-qa".into(),
                    field: "sign-in".into(),
                },
                title: "Apple QA".into(),
                vault_name: "QA".into(),
                detail: "qa@acme.example".into(),
            },
            AskCandidate {
                target: ChosenTarget {
                    vault: "v-release".into(),
                    item_id: "i-release".into(),
                    field: "sign-in".into(),
                },
                title: "Apple Release".into(),
                vault_name: "Release".into(),
                detail: long_user.into(),
            },
        ],
        caller: "OpenCode".into(),
        purpose: "Upload archive".into(),
        service: "appstoreconnect.apple.com".into(),
        items: Vec::new(),
        vault: String::new(),
        destination: "https://appstoreconnect.apple.com".into(),
        carried: String::new(),
        command: String::new(),
        expires_secs: 60,
        confirm: Some(AskConfirm {
            title: "Sign in to appstoreconnect.apple.com".into(),
            note: "Fills in your browser · caller gets the signed-in tab, never the password."
                .into(),
            allow: "Sign in".into(),
            username: None,
            saved_host: None,
            open_tab: Some("fill-picker-1".into()),
        }),
    };
    rt.update(move |s, tx| s.summon_ask(prompt, tx));
    frames(&mut rt, 2);

    // Row 0 has `detail == title`, so right-hand metadata shows only `Personal` (no `· Personal`).
    assert!(shows(&rt, "sam@personal.example"));
    assert!(shows(&rt, "Personal"));
    assert!(!shows(&rt, "· Personal"));
    // Row 1 sanitizes bidi control characters in `detail` and shows `dev@acme.example` + `· Work`.
    assert!(shows(&rt, "dev@acme.example"));
    assert!(shows(&rt, "· Work"));
    // Row 2 has a 68-char username, yet `· Staging` still renders inside the row with non-zero width.
    let staging_tail = rt
        .elements()
        .into_iter()
        .find(|e| e.text.as_deref() == Some("· Staging"))
        .expect("vault tail stays visible beside long username");
    assert!(staging_tail.rect[2] > 20.0);

    // Immediate Enter inside 400ms ARM_DELAY does not approve.
    press(&mut rt, Key::Enter);
    assert_eq!(
        jobs.try_iter()
            .filter(|j| matches!(j, Job::AskDecide { .. }))
            .count(),
        0,
        "ARM_DELAY guards multi-login confirm picker"
    );

    // Pressing ↓ down to candidate 4 (5th row) scrolls `ask-cand-scroll` so `cand-4` is visible.
    let scroll_vp = find(&rt, "ask-cand-scroll").expect("cand scroll").0;
    for _ in 0..4 {
        press(&mut rt, Key::Down);
    }
    frames(&mut rt, 30);
    assert_eq!(rt.state.ask.as_ref().unwrap().selected, 4);
    let cand4_vis = rt
        .elements()
        .into_iter()
        .rfind(|e| e.key.as_deref() == Some("cand-4"))
        .expect("cand-4")
        .visible;
    assert!(
        cand4_vis[3] >= 20.0 && cand4_vis[1] + cand4_vis[3] <= scroll_vp[1] + scroll_vp[3] + 1.0,
        "cand-4 scrolled into view ({cand4_vis:?} inside {scroll_vp:?})"
    );

    // Move back up to row 1 and approve after ARM_DELAY.
    for _ in 0..3 {
        press(&mut rt, Key::Up);
    }
    frames(&mut rt, 10);
    assert_eq!(rt.state.ask.as_ref().unwrap().selected, 1);

    // ⌘⏎ / ⌃⏎ is still a no-op on confirm cards, while Enter sends AllowOnce with candidate 1.
    rt.key(KeyEvent {
        key: Key::Enter,
        mods: Mods {
            cmd: cfg!(target_os = "macos"),
            ctrl: !cfg!(target_os = "macos"),
            ..Mods::default()
        },
    });
    rt.frame(FRAME);
    assert_eq!(phase(&rt), Phase::Open);

    press(&mut rt, Key::Enter);
    let decisions: Vec<_> = jobs
        .try_iter()
        .filter_map(|j| match j {
            Job::AskDecide {
                id,
                decision,
                chosen,
            } => Some((id, decision, chosen)),
            _ => None,
        })
        .collect();
    assert_eq!(decisions.len(), 1);
    assert_eq!(decisions[0].0, "fill-picker-1");
    assert_eq!(decisions[0].1, AskDecision::AllowOnce);
    assert_eq!(decisions[0].2.len(), 1);
    assert_eq!(decisions[0].2[0].vault, "v-work");
    assert_eq!(decisions[0].2[0].item_id, "i-work");
}
/// A `browser-fill` prompt arriving while Deadbolt is locked renders the
/// zero-leak `Unlock to sign in to <host>` card without auto-prompting Touch ID,
/// sends `Deny` on `Esc`, holds `Allow` disabled (`Checking…`) across unlock
/// until preflight delivers the resolved `Sign in` card, resets the 60s timer
/// and 400ms `ARM_DELAY` on that swap, and then dispatches `AllowOnce`.
#[test]
fn locked_browser_fill_card_waits_for_human_unlock_then_transitions_to_sign_in() {
    use deadbolt_proto::daemon::{AskConfirm, AskDecision, AskPrompt, AskPromptItem};

    let locked_prompt = |id: &str, dest: &str, host: &str| AskPrompt {
        id: id.into(),
        origin_device: None,
        remote: false,
        locked: true,
        candidates: Vec::new(),
        caller: "OpenCode".into(),
        purpose: "Verify staging deployment".into(),
        service: host.into(),
        items: Vec::new(),
        vault: String::new(),
        destination: dest.into(),
        carried: String::new(),
        command: String::new(),
        expires_secs: 60,
        confirm: Some(AskConfirm {
            title: format!("Unlock to sign in to {host}"),
            note: "Unlock Deadbolt to check your browser tab and review this sign-in.".into(),
            allow: "Sign in".into(),
            username: None,
            saved_host: None,
            open_tab: None,
        }),
    };

    // 1. `Esc` on a locked `browser-fill` card dispatches `AskDecision::Deny`.
    let mut deny_rt = runtime("locked", true);
    let (daemon, deny_jobs, _replies) = Daemon::scripted();
    deny_rt.state.daemon = daemon;
    let p_deny = locked_prompt(
        "fill-locked-deny",
        "http://staging.example:8080",
        "staging.example",
    );
    deny_rt.update(move |s, tx| s.summon_ask(p_deny, tx));
    frames(&mut deny_rt, 2);
    assert!(shows(&deny_rt, "Unlock to sign in to staging.example"));
    assert!(shows(&deny_rt, "http://staging.example:8080"));
    assert!(shows(&deny_rt, "HTTP · not encrypted"));
    assert!(
        !deny_rt.state.should_auto_prompt_touch_id(),
        "locked browser-fill card never auto-prompts Touch ID without human action"
    );
    press(&mut deny_rt, Key::Escape);
    let denied: Vec<_> = deny_jobs
        .try_iter()
        .filter_map(|j| match j {
            Job::AskDecide { id, decision, .. } => Some((id, decision)),
            _ => None,
        })
        .collect();
    assert_eq!(
        denied,
        vec![("fill-locked-deny".to_owned(), AskDecision::Deny)]
    );

    // 2. Locked -> human unlock -> `Checking…` preflight guard -> resolved `Sign in` card.
    let mut rt = runtime("locked", true);
    let (daemon, jobs, _replies) = Daemon::scripted();
    rt.state.daemon = daemon;
    let p_locked = locked_prompt("fill-locked-1", "https://example.com", "example.com");
    rt.update(move |s, tx| s.summon_ask(p_locked, tx));
    frames(&mut rt, 2);
    assert!(shows(&rt, "Unlock to sign in to example.com"));
    assert!(shows(&rt, "Requested by"));
    assert!(shows(&rt, "OpenCode"));
    assert!(shows(&rt, "“Verify staging deployment”"));
    assert!(
        find(&rt, "fact-Origin").is_none(),
        "normal https://example.com omits redundant Origin row while locked"
    );
    assert!(
        find(&rt, "fact-Login").is_none(),
        "zero saved login titles shown while locked"
    );
    assert_eq!(footer(&rt), "Unlock");

    // Quick unlock (`With this Mac`) on `ask-locked` enforces focus-first when unfocused
    // and ARM_DELAY when newly focused so a card popping under the cursor cannot auto-unseal.
    rt.update(|s, tx| {
        if let Some(st) = &mut s.status {
            st.quick_unlock_ready = true;
        }
        s.panel_focus(false, tx);
    });
    rt.frame(FRAME);
    let (unlock_btn, _) = find(&rt, "footer-line").expect("Unlock button");
    let (ux, uy) = (
        unlock_btn[0] + unlock_btn[2] / 2.0,
        unlock_btn[1] + unlock_btn[3] / 2.0,
    );
    rt.pointer_down(ux, uy);
    rt.pointer_up(ux, uy);
    rt.frame(FRAME);
    assert!(
        rt.state.window_focused,
        "first click on unfocused ask-locked focuses the card"
    );
    assert_eq!(
        jobs.try_iter()
            .filter(|j| matches!(j, Job::UnlockBiometric))
            .count(),
        0,
        "unfocused click must not unseal quick unlock"
    );
    press(&mut rt, Key::Enter);
    assert_eq!(
        jobs.try_iter()
            .filter(|j| matches!(j, Job::UnlockBiometric))
            .count(),
        0,
        "Enter inside ARM_DELAY after focus must not unseal quick unlock"
    );

    // Late unlock at 58s resets the countdown immediately on `Locked -> Vault`,
    // so a multi-second browser preflight during `Checking…` never self-cancels.
    rt.frame(58.0);
    assert!(rt.state.ask.as_ref().unwrap().left <= 3);

    let mut unlocked_status = rt.state.status.clone().unwrap();
    unlocked_status.unlocked = true;
    rt.update(move |s, tx| s.apply(Done::Status(Some(unlocked_status)), tx));
    frames(&mut rt, 2);
    assert_eq!(rt.state.screen, Screen::Vault);
    assert!(shows(&rt, "Sign in to example.com"));
    assert_eq!(footer(&rt), "Checking…");
    assert!(
        rt.state.ask.as_ref().unwrap().left >= 59,
        "timer resets on Locked -> Vault before multi-second preflight"
    );

    // Even after 1.0s of browser preflight (past the initial 400ms), Enter cannot
    // approve before the resolved `Sign in` card naming the saved login arrives.
    rt.frame(1.0);
    press(&mut rt, Key::Enter);
    assert_eq!(
        jobs.try_iter()
            .filter(|j| matches!(j, Job::AskDecide { .. }))
            .count(),
        0,
        "cannot approve before preflight delivers the resolved login card"
    );

    // Daemon delivers the post-preflight resolved `Sign in` card on the same id.
    let p_unlocked = AskPrompt {
        id: "fill-locked-1".into(),
        origin_device: None,
        remote: false,
        locked: false,
        candidates: Vec::new(),
        caller: "OpenCode".into(),
        purpose: "Verify staging deployment".into(),
        service: "Acme Work".into(),
        items: vec![AskPromptItem {
            title: "Acme Work".into(),
            field: "sign-in".into(),
        }],
        vault: String::new(),
        destination: "https://example.com".into(),
        carried: String::new(),
        command: String::new(),
        expires_secs: 60,
        confirm: Some(AskConfirm {
            title: "Sign in to example.com".into(),
            note: "Fills in your browser · caller gets the signed-in tab, never the password."
                .into(),
            allow: "Sign in".into(),
            username: Some("alex@acme.test".into()),
            saved_host: None,
            open_tab: Some("fill-locked-1".into()),
        }),
    };
    rt.update(move |s, tx| s.summon_ask(p_unlocked, tx));
    frames(&mut rt, 2);
    assert_eq!(footer(&rt), "Sign in");
    assert!(shows(&rt, "Acme Work"));
    assert!(
        rt.state.ask.as_ref().unwrap().left >= 59,
        "post-unlock approval card gets a fresh 60s review timer"
    );

    // Immediate Enter right after the resolved card swaps in is blocked by ARM_DELAY.
    press(&mut rt, Key::Enter);
    assert_eq!(
        jobs.try_iter()
            .filter(|j| matches!(j, Job::AskDecide { .. }))
            .count(),
        0,
        "fresh ARM_DELAY protects the newly swapped post-unlock card"
    );

    rt.frame(0.5);
    press(&mut rt, Key::Enter);
    let approved: Vec<_> = jobs
        .try_iter()
        .filter_map(|j| match j {
            Job::AskDecide { id, decision, .. } => Some((id, decision)),
            _ => None,
        })
        .collect();
    assert_eq!(
        approved,
        vec![("fill-locked-1".to_owned(), AskDecision::AllowOnce)]
    );
}
