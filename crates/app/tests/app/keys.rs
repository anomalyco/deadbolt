//! The vault's keys, headless and offline: ↑↓, ⏎ and ⇧⏎ work wherever focus
//! is, a clicked row hands focus back to the search, ⌘F goes to the search,
//! and esc clears it. `keymap.rs` has the rest of the keyboard.

use deadbolt_app::daemon::Done;
use deadbolt_app::import::Phase;
use deadbolt_app::model::{App, Screen};
use rune::{Env, Key, KeyEvent, Mods, Runtime};

const FRAME: f64 = 1.0 / 60.0;

fn scene(name: &str) -> Runtime<App> {
    let app = rune::tooling::initial_state(&deadbolt_app::spec(), Some(name));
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
    settle(&mut rt, 1.0);
    rt
}

fn settle(rt: &mut Runtime<App>, seconds: f64) {
    for _ in 0..(seconds / FRAME).round() as usize {
        rt.frame(FRAME);
    }
}

fn press(rt: &mut Runtime<App>, key: Key, mods: Mods) {
    rt.key(KeyEvent { key, mods });
    rt.frame(FRAME);
}

fn tap(rt: &mut Runtime<App>, key: Key) {
    press(rt, key, Mods::default());
}

fn command(rt: &mut Runtime<App>, c: char) {
    let mods = Mods {
        cmd: true,
        ..Mods::default()
    };
    press(rt, Key::Command(c), mods);
}

/// Nothing focused, as after a click on empty space.
fn blur(rt: &mut Runtime<App>) {
    rt.update(|_, tx| tx.blur());
    settle(rt, 0.1);
    assert!(!rt.state.search.focused);
}

fn click(rt: &mut Runtime<App>, key: &str) {
    let (x, y) = rt.find(key).unwrap_or_else(|| panic!("{key} is on screen"));
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    settle(rt, 0.1);
}

fn ids(rt: &Runtime<App>) -> Vec<String> {
    rt.state.visible().iter().map(|i| i.id.clone()).collect()
}

fn copied(rt: &Runtime<App>) -> Option<&str> {
    rt.state.copy.as_ref().map(|c| c.field.as_str())
}

fn field_rect(rt: &Runtime<App>, path: &str) -> [f32; 4] {
    rt.elements()
        .into_iter()
        .find(|e| e.path.ends_with(path))
        .unwrap_or_else(|| panic!("{path}"))
        .rect
}

#[test]
fn field_copy_targets_write_once_without_revealing() {
    for (path, dx) in [
        ("field-password/name", 6.0),
        ("field-password/value", 6.0),
        ("field-password", 180.0),
        ("field-password/actions/copy-group/copy", 12.0),
        ("field-username/value", 6.0),
        ("field-otp/value", 6.0),
    ] {
        let mut rt = scene("vault");
        let board = rune::clipboard::memory();
        rt.use_clipboard(&board);
        let [left, top, _, h] = field_rect(&rt, path);
        let (x, y) = (left + dx, top + h / 2.0);
        rt.pointer_move(x, y);
        rt.frame(0.0);
        assert_eq!(rt.cursor(), rune::Cursor::Pointer, "{path}");
        settle(&mut rt, 0.55);
        assert!(rt.help_tooltip().is_none(), "{path} at 550 ms");
        rt.frame(0.049);
        assert!(rt.help_tooltip().is_none(), "{path} at 599 ms");
        rt.frame(0.002);
        assert_eq!(
            rt.help_tooltip().map(|(t, _)| t),
            Some("Click to copy"),
            "{path} at 601 ms"
        );
        assert!(board.text().is_none());
        let before = board.revision();
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        settle(&mut rt, 0.1);
        let field = path.trim_start_matches("field-").split('/').next().unwrap();
        assert_eq!(copied(&rt), Some(field), "{path}");
        assert_eq!(board.revision(), before + 1, "{path}");
        assert!(rt.state.revealed.is_empty());
        assert!(rt.find("copied").is_some());
        if !path.ends_with("/copy") {
            assert!(rt.state.search.focused);
        }
    }
}

#[test]
fn field_reveal_and_read_only_metadata_do_not_copy() {
    let mut rt = scene("vault");
    let [x, y, w, h] = field_rect(&rt, "field-password/actions/reveal");
    let (x, y) = (x + w / 2.0, y + h / 2.0);
    rt.pointer_move(x, y);
    settle(&mut rt, 1.0);
    assert_ne!(rt.help_tooltip().map(|(t, _)| t), Some("Click to copy"));
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    settle(&mut rt, 0.1);
    assert_eq!(rt.state.revealed, ["password"]);
    assert_eq!(copied(&rt), None);

    let mut rt = scene("passkey");
    click(&mut rt, "field-created");
    assert_eq!(copied(&rt), None);
    assert!(
        !rt.elements()
            .iter()
            .any(|e| e.path.ends_with("field-created/copy-target"))
    );
}

#[test]
fn a_clicked_row_keeps_the_keys_in_the_search() {
    let mut rt = scene("vault");
    let ids = ids(&rt);
    assert!(rt.state.search.focused);

    click(&mut rt, &format!("item-{}", ids[1]));
    assert_eq!(rt.state.selected.as_deref(), Some(ids[1].as_str()));
    assert!(rt.state.search.focused, "focus went back to the search");

    tap(&mut rt, Key::Down);
    assert_eq!(rt.state.selected.as_deref(), Some(ids[2].as_str()));
    tap(&mut rt, Key::Up);
    tap(&mut rt, Key::Up);
    assert_eq!(rt.state.selected.as_deref(), Some(ids[0].as_str()));

    // Typing still searches.
    tap(&mut rt, Key::Text("g".into()));
    assert_eq!(rt.state.search.text, "g");
}

#[test]
fn vault_keys_work_with_nothing_focused() {
    let mut rt = scene("vault");
    let ids = ids(&rt);
    let at = |rt: &Runtime<App>| {
        let id = rt.state.selected.clone().unwrap();
        ids.iter().position(|i| *i == id).unwrap()
    };
    blur(&mut rt);
    // The scene holds the selected item's values; moving would wait on the daemon.
    press(
        &mut rt,
        Key::Enter,
        Mods {
            shift: true,
            ..Mods::default()
        },
    );
    assert_eq!(copied(&rt), Some("username"));
    tap(&mut rt, Key::Enter);
    assert_eq!(copied(&rt), Some("password"));

    let from = at(&rt);
    tap(&mut rt, Key::Down);
    assert_eq!(at(&rt), from + 1);
    tap(&mut rt, Key::Up);
    assert_eq!(at(&rt), from);
    assert!(!rt.state.search.focused, "nothing took focus");

    // Modified chords (⌃L, ⇧⌘L) don't fire ⌘L, and ⌘↑ in the search doesn't move the list.
    // ⌃L is macOS's alone: elsewhere Ctrl is the command key, and Ctrl+L locks.
    let (daemon, jobs, _) = deadbolt_app::daemon::Daemon::scripted();
    rt.state.daemon = daemon;
    if cfg!(target_os = "macos") {
        press(
            &mut rt,
            Key::Command('l'),
            Mods {
                ctrl: true,
                ..Mods::default()
            },
        );
    }
    press(
        &mut rt,
        Key::Command('l'),
        Mods {
            cmd: true,
            shift: true,
            ..Mods::default()
        },
    );
    assert!(
        !jobs
            .try_iter()
            .any(|j| matches!(j, deadbolt_app::daemon::Job::Lock))
    );
    command(&mut rt, 'f');
    tap(&mut rt, Key::Down);
    let moved = at(&rt);
    press(
        &mut rt,
        Key::Up,
        Mods {
            cmd: true,
            ..Mods::default()
        },
    );
    assert_eq!(at(&rt), moved, "⌘↑ stays in the search field");
}

/// ⏎ copies the field each kind is for, and a secure note lists and shows
/// nothing of its body until it's revealed.
#[test]
fn enter_copies_what_each_kind_is_for() {
    for (kind, field) in [
        ("note", "notes"),
        ("ssh", "public-key"),
        ("identity", "email"),
        ("passkey", "username"),
    ] {
        let mut rt = scene(kind);
        tap(&mut rt, Key::Enter);
        assert_eq!(copied(&rt), Some(field), "{kind}");
    }
    let shows = |rt: &Runtime<App>, value: &str| {
        rt.elements()
            .iter()
            .any(|e| e.text.as_deref().is_some_and(|t| t.contains(value)))
    };
    let label = |rt: &Runtime<App>, field: &str| {
        let e = rt
            .elements()
            .into_iter()
            .find(|e| e.path.ends_with(&format!("field-{field}/value")))
            .unwrap();
        (e.role, e.text, rt.element_is_secure(&e.path))
    };
    // Each kind's secrets are a secure label, masked until Show and never
    // in the element tree as text.
    for (kind, field, value) in [
        ("note", "notes", "4417"),
        ("ssh", "private-key", "MC4CAQAw"),
        ("identity", "passport", "X1234567"),
    ] {
        let mut rt = scene(kind);
        assert!(!shows(&rt, value), "{kind} {field} is masked");
        assert_eq!(label(&rt, field), ("text", None, true), "{kind} {field}");
        rt.update(|s, _| s.toggle_reveal(field));
        settle(&mut rt, 0.1);
        assert_eq!(
            label(&rt, field),
            ("text", None, true),
            "Show reveals {kind} {field}"
        );
        assert!(!shows(&rt, value), "{kind} {field}");
    }
    let mut rt = scene("note");
    // Search finds the kinds by name and by what they're called.
    tap(&mut rt, Key::Text("ssh key".into()));
    assert_eq!(rt.state.visible().len(), 1);
    assert_eq!(rt.state.visible()[0].kind, "ssh");
}

/// Long values wrap in the item's page instead of being cut off: a public
/// key inside its unbroken run, a shown private key's base64 line too
/// (without the empty line its final newline would draw). A short value
/// keeps its one-line field, its name over it.
#[test]
fn long_values_wrap_in_the_detail() {
    let mut rt = scene("ssh");
    let find = |rt: &Runtime<App>, path: &str| {
        rt.elements()
            .into_iter()
            .find(|e| e.path.ends_with(path))
            .unwrap_or_else(|| panic!("{path}"))
    };
    for field in ["public-key", "fingerprint"] {
        let row = find(&rt, &format!("field-{field}")).rect;
        let value = find(&rt, &format!("field-{field}/value")).rect;
        assert!(value[0] + value[2] <= row[0] + row[2], "{field} in its row");
    }
    let key = find(&rt, "field-public-key/value").rect;
    assert!(key[3] >= 40.0, "the public key wraps: {key:?}");
    assert_eq!(find(&rt, "field-comment").rect[3], 56.0);

    // Show moves neither the name nor the buttons.
    let still = |rt: &Runtime<App>| {
        let at = |path: &str| find(rt, path).rect[1];
        (
            at("field-private-key/name"),
            at("field-private-key/actions/reveal"),
        )
    };
    let hidden = still(&rt);
    rt.update(|s, _| s.toggle_reveal("private-key"));
    settle(&mut rt, 0.5);
    assert_eq!(still(&rt), hidden);
    // Three lines of 20 pt, its base64 one wrapping.
    let shown = find(&rt, "field-private-key/value");
    assert!(rt.element_is_secure(&shown.path), "a secure label");
    assert_eq!((shown.role, shown.text), ("text", None));
    let value = shown.rect;
    assert!(value[3] >= 4.0 * 20.0, "its base64 line wraps: {value:?}");
    // The key file's final line break draws no empty line: without it, the
    // same height.
    rt.update(|s, _| {
        let detail = s.detail.as_mut().unwrap();
        let key = detail
            .fields
            .iter_mut()
            .find(|f| f.name == "private-key")
            .unwrap();
        assert_eq!(key.value.pop(), Some('\n'));
    });
    settle(&mut rt, 0.5);
    let height = find(&rt, "field-private-key/value").rect[3];
    assert!((height - value[3]).abs() < 0.5, "{height} for {}", value[3]);
}

/// A secret shown in the item's pane is drawn through Rune's secure path,
/// never as text: not while shown, nor while the pane fades out on a lock.
#[test]
fn a_shown_secret_never_lingers_in_plain_text() {
    let plaintext = |rt: &Runtime<App>, secret: &str| {
        rt.elements()
            .iter()
            .any(|e| e.text.as_deref().is_some_and(|t| t.contains(secret)))
    };
    for (kind, field, secret) in [
        ("ssh", "private-key", "MC4CAQAw"),
        ("note", "notes", "4417"),
        ("vault", "password", "battery"),
    ] {
        let mut rt = scene(kind);
        let value = rt
            .state
            .detail
            .as_ref()
            .and_then(|d| d.fields.iter().find(|f| f.name == field))
            .map(|f| f.value.clone())
            .unwrap_or_else(|| panic!("{kind} has a {field}"));
        assert!(value.contains(secret), "{kind}: {value:?}");
        rt.update(move |s, _| s.toggle_reveal(field));
        settle(&mut rt, 0.3);
        assert!(!plaintext(&rt, secret), "{kind}: shown");
        rt.update(|s, tx| s.apply(Done::Locked(Ok(())), tx));
        for _ in 0..30 {
            rt.frame(FRAME);
            assert!(!plaintext(&rt, secret), "{kind}: fading out");
        }
        assert_eq!(rt.state.screen, Screen::Locked);
    }
}

/// ⏎ and ⇧⏎ do only what they can for the item selected.
#[test]
fn enter_follows_the_item() {
    let mut rt = scene("identity");
    assert!(rt.state.enter_hint().is_some());
    assert!(!rt.state.has_username(), "an identity has no username");
    // Its values are in and it has no email: ⏎ has nothing to copy.
    rt.update(|s, _| {
        if let Some(d) = &mut s.detail {
            d.fields.retain(|f| f.name != "email");
        }
    });
    settle(&mut rt, 0.1);
    assert!(rt.state.enter_hint().is_none());

    let mut rt = scene("vault");
    assert!(rt.state.has_username());
    // A login whose row has no username.
    rt.update(|s, _| {
        let id = s.selected.clone();
        for item in &mut s.items {
            if Some(&item.id) == id.as_ref() {
                item.detail = None;
            }
        }
    });
    settle(&mut rt, 0.1);
    assert!(rt.state.enter_hint().is_some());
    assert!(!rt.state.has_username(), "no username to copy");
}

#[test]
fn command_f_focuses_the_search_with_its_text_selected() {
    let mut rt = scene("vault-search");
    let query = rt.state.search.text.clone();
    assert!(!query.is_empty(), "the scene has a query");
    blur(&mut rt);

    command(&mut rt, 'f');
    settle(&mut rt, 0.1);
    let search = &rt.state.search;
    assert!(search.focused, "⌘F focused the search");
    assert_eq!(search.selected(), query, "⌘F selected the query");

    // Typing replaces it.
    tap(&mut rt, Key::Text("h".into()));
    assert_eq!(rt.state.search.text, "h");
}

#[test]
fn escape_clears_a_search_wherever_focus_is() {
    for focused in [true, false] {
        let mut rt = scene("vault-search");
        let all = rt.state.items.len();
        assert!(rt.state.visible().len() < all, "the scene filters");
        if !focused {
            blur(&mut rt);
        }
        tap(&mut rt, Key::Escape);
        assert_eq!(rt.state.search.text, "", "focused {focused}");
        assert_eq!(rt.state.visible().len(), all, "back to every item");
    }
}

/// With nothing focused too, the import view keeps ⏎ and ⇧⏎ from the item
/// hidden under it.
#[test]
fn the_import_view_keeps_keys_from_the_item_with_nothing_focused() {
    let mut rt = scene("import");
    assert!(rt.state.import_showing());
    blur(&mut rt);
    for shift in [false, true] {
        press(
            &mut rt,
            Key::Enter,
            Mods {
                shift,
                ..Mods::default()
            },
        );
        assert_eq!(copied(&rt), None, "copied with shift {shift}");
        assert!(rt.state.import_showing());
    }
    command(&mut rt, 'f');
    assert!(rt.state.search.focused);
    tap(&mut rt, Key::Enter);
    assert_eq!(copied(&rt), None, "nor once the search has focus");
}

/// The whole search control takes a press, not just its text line: the
/// icon and the padding inside its border focus it and never drag the window.
#[test]
fn a_press_anywhere_on_the_search_focuses_it() {
    let mut rt = scene("vault");
    let r = rt
        .elements()
        .into_iter()
        .find(|e| e.key.as_deref() == Some("search"))
        .unwrap()
        .rect;
    let (mid, right) = (r[1] + r[3] / 2.0, r[0] + r[2]);
    let points = [
        ("the icon", r[0] + 16.0, mid),
        ("the top padding", r[0] + r[2] / 2.0, r[1] + 2.0),
        ("the trailing padding", right - 3.0, mid),
    ];
    for (what, x, y) in points {
        blur(&mut rt);
        rt.pointer_move(x, y);
        rt.pointer_down(x, y);
        assert_eq!(rt.take_titlebar_action(), None, "{what} drags the window");
        rt.pointer_up(x, y);
        settle(&mut rt, 0.1);
        assert!(rt.state.search.focused, "{what} focuses the search");
    }
}

/// Typing in the search with the import view showing closes it, so the list
/// it filters and the item it picks show.
#[test]
fn a_search_edit_closes_the_import_view() {
    let mut rt = scene("import");
    assert!(rt.state.import_showing());
    tap(&mut rt, Key::Text("f".into()));
    assert!(!rt.state.import_showing(), "the import view closed");
    let selected = rt.state.selected.clone().unwrap();
    assert!(
        rt.state.visible().iter().any(|i| i.id == selected),
        "the selection is a match"
    );
    settle(&mut rt, 0.6);
    assert!(rt.find("title").is_some(), "the item shows");
}

/// The search box's rect.
fn search_box(rt: &Runtime<App>) -> [f32; 4] {
    rt.elements()
        .into_iter()
        .find(|e| e.key.as_deref() == Some("search"))
        .unwrap()
        .rect
}

/// A press on the icon of a focused search keeps the focus all the way,
/// with frames between down and up, and when the pointer leaves before
/// it's released.
#[test]
fn a_press_on_the_focused_search_never_blurs_it() {
    let mut rt = scene("vault");
    let r = search_box(&rt);
    let (x, y) = (r[0] + 16.0, r[1] + r[3] / 2.0);
    let held = |rt: &Runtime<App>, what: &str| {
        assert!(rt.state.search.focused, "focused {what}");
    };
    for leave in [false, true] {
        assert!(rt.state.search.focused);
        rt.pointer_move(x, y);
        rt.pointer_down(x, y);
        assert_eq!(rt.take_titlebar_action(), None, "no window drag");
        rt.frame(FRAME);
        held(&rt, "after the press");
        let (ux, uy) = if leave {
            (r[0] + r[2] + 120.0, y + 60.0)
        } else {
            (x, y)
        };
        rt.pointer_move(ux, uy);
        rt.frame(FRAME);
        held(&rt, "while held");
        rt.pointer_up(ux, uy);
        settle(&mut rt, 0.1);
        held(&rt, &format!("after the release (left {leave})"));
    }
}

/// A search that matches nothing says so; Esc empties it, keeps the keys
/// there and brings the favorites and recent items back.
#[test]
fn escape_empties_a_search_with_no_matches() {
    let mut rt = scene("vault");
    let listed = ids(&rt);
    for c in "zzz".chars() {
        tap(&mut rt, Key::Text(c.into()));
    }
    assert!(ids(&rt).is_empty());
    let shows =
        |rt: &Runtime<App>, s: &str| rt.elements().iter().any(|e| e.text.as_deref() == Some(s));
    assert!(shows(&rt, "No matches"));

    tap(&mut rt, Key::Escape);
    assert_eq!(rt.state.search.text, "");
    assert!(rt.state.search.focused, "the keys stay in the search");
    assert_eq!(ids(&rt), listed);
    settle(&mut rt, 0.5);
    assert!(!shows(&rt, "No matches"));
}

/// A search typed while an import runs leaves the item it hides alone, and
/// picks a match once the view it ends on (here "nothing new") goes.
#[test]
fn a_search_during_an_import_is_honoured_once_it_goes() {
    let mut rt = scene("import-nothing-new");
    let preview = rt.state.import.preview().unwrap().0.clone();
    rt.update(|s, _| s.import.phase = Phase::Importing(preview.clone()));
    let github = rt.state.selected.clone();
    command(&mut rt, 'f');
    for c in "fly".chars() {
        tap(&mut rt, Key::Text(c.into()));
    }
    assert_eq!(rt.state.search.text, "fly");
    assert_eq!(rt.state.selected, github, "the hidden item stays");

    rt.update(|s, _| s.import.phase = Phase::Preview(preview));
    tap(&mut rt, Key::Escape);
    assert!(!rt.state.import_showing());
    assert_eq!(rt.state.selected_item().unwrap().label, "fly.io");
}

/// The row that has focus, if any.
fn focused_row(rt: &Runtime<App>) -> Option<String> {
    rt.elements()
        .into_iter()
        .find(|e| e.focused && e.key.as_deref().is_some_and(|k| k.starts_with("item-")))
        .and_then(|e| e.key)
}

/// Rows never take focus, so the keys stay with the search and the
/// selection: Tab passes them by, a press released off an unselected row
/// leaves the search focused, Space with nothing focused selects nothing,
/// nor closes the import view, and a click on a row with nothing focused
/// focuses the search.
#[test]
fn rows_never_take_focus() {
    for name in ["vault", "import"] {
        let mut rt = scene(name);
        let selected = rt.state.selected.clone();
        let importing = rt.state.import_showing();
        for _ in 0..12 {
            tap(&mut rt, Key::Tab);
            assert_eq!(focused_row(&rt), None, "Tab ({name})");
        }

        command(&mut rt, 'f');
        assert!(rt.state.search.focused);
        let row = ids(&rt)
            .into_iter()
            .find(|i| Some(i) != selected.as_ref())
            .unwrap();
        let (x, y) = rt.find(&format!("item-{row}")).unwrap();
        rt.pointer_move(x, y);
        rt.pointer_down(x, y);
        rt.frame(FRAME);
        rt.pointer_move(x + 400.0, y);
        rt.frame(FRAME);
        rt.pointer_up(x + 400.0, y);
        settle(&mut rt, 0.1);
        assert_eq!(
            focused_row(&rt),
            None,
            "a press released off a row ({name})"
        );
        assert!(rt.state.search.focused, "the search kept focus ({name})");
        assert_eq!(rt.state.selected, selected, "the press selected ({name})");
        assert_eq!(
            rt.state.import_showing(),
            importing,
            "the press closed the import view"
        );

        blur(&mut rt);
        tap(&mut rt, Key::Text(" ".into()));
        settle(&mut rt, 0.1);
        assert_eq!(rt.state.selected, selected, "Space selected a row ({name})");
        assert_eq!(
            rt.state.import_showing(),
            importing,
            "Space closed the import view"
        );

        click(&mut rt, &format!("item-{row}"));
        assert_eq!(rt.state.selected.as_deref(), Some(row.as_str()));
        assert!(
            rt.state.search.focused,
            "the click focused the search ({name})"
        );
        assert_eq!(focused_row(&rt), None, "a click ({name})");
    }
}

/// With nothing typed, Items lists the favorites and then the recent items.
/// Nothing typed lists every item, favorites first, and clearing a search
/// keeps the item it found selected.
#[test]
fn nothing_typed_lists_every_item() {
    let mut rt = scene("vault");
    let labels = |rt: &Runtime<App>| {
        rt.state
            .visible()
            .iter()
            .map(|i| i.label.clone())
            .collect::<Vec<_>>()
    };
    let all = [
        "Cloudflare",
        "github.com",
        "fly.io",
        "gitlab.com",
        "Hetzner",
        "Linear",
        "Visa •••• 4242",
    ];
    assert_eq!(labels(&rt), all);
    for c in "gitl".chars() {
        tap(&mut rt, Key::Text(c.into()));
    }
    assert_eq!(rt.state.selected_item().unwrap().label, "gitlab.com");
    tap(&mut rt, Key::Escape);
    assert_eq!(labels(&rt), all);
    assert_eq!(rt.state.selected_item().unwrap().label, "gitlab.com");
}
