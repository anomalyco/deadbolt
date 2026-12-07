//! ⌘W. In the main window it is the Window menu's Close, which Rune runs
//! once no key handler takes the key: so whatever page, sheet, list or field
//! has the keys, none of them may, or the window stays open. A changed form
//! keeps it and asks first, and so do a new vault's unsaved recovery words.
//! The quick panel has no title bar to close, so it takes the key and goes
//! away as a click outside sends it.

use std::cell::Cell;

use deadbolt_app::daemon::{Daemon, Job};
use deadbolt_app::model::App;
use deadbolt_app::onboarding::Step;
use deadbolt_app::panel::{self, Phase};
use deadbolt_proto::daemon::AskDecision;
use rune::{Env, Key, KeyEvent, Mods, Runtime};

const FRAME: f64 = 1.0 / 60.0;

thread_local! {
    /// Keys the app's handler left alone, which is where Rune's menu takes over.
    static LEFT_ALONE: Cell<u32> = const { Cell::new(0) };
}

fn main_window(scene: &str) -> Runtime<App> {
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
    rt.on_key = Some(|s, ev, tx| {
        let handled = s.on_key(ev, tx);
        if !handled {
            LEFT_ALONE.with(|n| n.set(n.get() + 1));
        }
        handled
    });
    settle(&mut rt, 0.6);
    rt
}

fn quick_panel(scene: &str) -> Runtime<App> {
    let app = rune::tooling::initial_state(&panel::spec(), Some(scene));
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
    settle(&mut rt, 0.3);
    rt
}

fn settle(rt: &mut Runtime<App>, seconds: f64) {
    for _ in 0..(seconds / FRAME).round() as usize {
        rt.frame(FRAME);
    }
}

fn command(c: char) -> KeyEvent {
    KeyEvent {
        key: Key::Command(c),
        mods: Mods {
            cmd: true,
            ..Mods::default()
        },
    }
}

/// Presses ⌘W; true when every handler left it for the Window menu's Close.
fn closes(rt: &mut Runtime<App>) -> bool {
    LEFT_ALONE.with(|n| n.set(0));
    rt.key(command('w'));
    rt.frame(FRAME);
    LEFT_ALONE.with(Cell::get) == 1
}

fn shows(rt: &Runtime<App>, s: &str) -> bool {
    rt.elements()
        .iter()
        .any(|e| e.text.as_deref() == Some(s) && e.opacity > 0.99)
}

fn closing(rt: &Runtime<App>) -> bool {
    matches!(
        rt.state.panel.as_ref().map(|p| &p.phase),
        Some(Phase::Closing { .. } | Phase::Hidden)
    )
}

#[test]
fn command_w_closes_the_main_window_from_every_page() {
    for scene in [
        // The vault, the search focused; an item's fields; nothing to show.
        "vault",
        "field",
        "empty",
        // Pages in the item's place, which keep every other key from the vault.
        "settings",
        "settings-touch-id",
        "trash",
        "security",
        "import",
        "install-command",
        // Sheets and menus over it.
        "sheet",
        "actions",
        "delete-confirm",
        "pair-iphone-choose",
        "pair-iphone-qr",
        "pair-iphone-confirm",
        "pair-iphone-done",
        // Before the vault.
        "locked",
        "welcome",
        "create-typing",
        "failed",
    ] {
        let mut rt = main_window(scene);
        assert!(closes(&mut rt), "⌘W closes the window from {scene}");
    }

    // A form nothing was typed into closes without a word, its fields and
    // the new item's type list alike.
    for open in [App::edit_selected, App::new_item] {
        let mut rt = main_window("vault");
        rt.update(move |s, _| open(s));
        settle(&mut rt, 0.3);
        assert!(rt.state.editing());
        assert!(
            closes(&mut rt),
            "⌘W closes the window over an untouched form"
        );
    }

    // With focus nowhere, as after a click on empty space.
    let mut rt = main_window("vault");
    rt.update(|_, tx| tx.blur());
    settle(&mut rt, 0.1);
    assert!(closes(&mut rt), "and with nothing focused");

    // The Settings row the keys are on doesn't matter either.
    let mut rt = main_window("settings");
    let last = deadbolt_app::settings::rows(&rt.state).len() - 1;
    rt.update(move |s, _| s.nav.row = last);
    assert!(closes(&mut rt), "from Settings' last row");
    assert!(rt.state.settings_open(), "Settings itself changed nothing");
    assert!(!rt.state.activity.open, "nor did the row");
}

/// Closing the window quits, and a quit throws the form away: a changed one
/// keeps ⌘W and asks, as Esc there does.
#[test]
fn command_w_asks_before_it_drops_a_changed_form() {
    let mut rt = main_window("edit");
    rt.update(|s, _| s.name_mut().replace_text("Renamed"));
    settle(&mut rt, 0.2);
    assert!(!closes(&mut rt), "the form keeps the key");
    assert!(rt.state.editing(), "and stays");
    assert!(rt.state.edit.form.as_ref().unwrap().nudge, "asking first");
}

/// A shortcut being recorded may be ⌘W: the recorder has the key.
#[test]
fn command_w_is_the_recorders_while_it_records() {
    let mut rt = main_window("settings");
    rt.update(|s, _| s.hotkey.recorder.begin());
    settle(&mut rt, 0.1);
    assert!(!closes(&mut rt), "the window stays");
    assert!(rt.state.settings_open());
}

#[test]
fn command_w_closes_the_quick_panel() {
    for scene in ["empty", "filtering", "no-match", "locked", "not-set-up"] {
        let mut rt = quick_panel(scene);
        assert!(!closing(&rt), "{scene} starts open");
        rt.key(command('w'));
        rt.frame(FRAME);
        assert!(closing(&rt), "⌘W closes the panel from {scene}");
    }

    // ⌘K's actions take Esc before the panel does; ⌘W closes the panel all the same.
    let mut rt = quick_panel("filtering");
    rt.key(command('k'));
    rt.frame(FRAME);
    assert!(rt.state.nav.palette.is_some(), "the actions are open");
    rt.key(command('w'));
    rt.frame(FRAME);
    assert!(closing(&rt), "⌘W closes the panel over its actions");
}

/// A new vault's 24 words exist only in this window, and closing it quits:
/// ⌘W keeps the window on the words and says why, from the words themselves
/// and from the moment before them, which still holds them.
#[test]
fn command_w_keeps_recovery_words_that_were_not_saved() {
    let mut rt = main_window("recovery");
    assert!(matches!(rt.state.onboarding.step, Step::Recovery(_)));
    assert!(!closes(&mut rt), "the window stays on the words");
    assert!(matches!(rt.state.onboarding.step, Step::Recovery(_)));
    let notice = rt.state.onboarding.notice.as_ref().expect("and says why");
    assert_eq!(notice.title, "Save your recovery kit first");
    settle(&mut rt, 0.6);
    assert!(shows(&rt, "Save your recovery kit first"));

    // Created at 1.2 s: the moment shows, the words not yet.
    let mut rt = main_window("creating");
    settle(&mut rt, 1.0);
    assert!(
        matches!(rt.state.onboarding.step, Step::Done { kit: Some(_), .. }),
        "the moment holds the words"
    );
    assert!(!closes(&mut rt), "the window stays");
    assert!(
        matches!(rt.state.onboarding.step, Step::Recovery(_)),
        "and goes to the words"
    );
    assert!(rt.state.onboarding.notice.is_some());
    assert!(!closes(&mut rt), "however often it's asked");
}

/// ⌘W closes the panel as a click outside it does: an Ask it shows is
/// cancelled, which the asker may retry, never denied, which holds it off.
#[test]
fn command_w_cancels_an_ask_instead_of_denying_it() {
    for scene in ["ask-broker", "ask-locked"] {
        let mut rt = quick_panel(scene);
        let (daemon, jobs, _replies) = Daemon::scripted();
        rt.state.daemon = daemon;
        rt.update(|s, _| s.ask.as_mut().unwrap().id = Some("ask-1".into()));
        rt.frame(FRAME);
        rt.key(command('w'));
        rt.frame(FRAME);
        assert!(closing(&rt), "⌘W closes the panel from {scene}");
        let decisions: Vec<_> = jobs
            .try_iter()
            .filter_map(|j| match j {
                Job::AskDecide { id, decision, .. } => Some((id, decision)),
                _ => None,
            })
            .collect();
        assert_eq!(
            decisions,
            vec![("ask-1".to_owned(), AskDecision::Cancel)],
            "{scene}: cancelled, not denied"
        );
    }
}
