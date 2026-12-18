//! The vault's keyboard past the search: J K and ⌘1–9 on the list, ⇥ into
//! the fields and back, O, ⌘K's actions, the ? sheet, ⌘, Settings and the
//! new item's type, ⌃1–⌃4 the rail's sections, all without a mouse.

use deadbolt_app::daemon::{Daemon, Done, Job};
use deadbolt_app::model::{App, Section};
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

fn text(rt: &mut Runtime<App>, t: &str) {
    tap(rt, Key::Text(t.into()));
}

fn command(rt: &mut Runtime<App>, c: char) {
    press(rt, Key::Command(c), super::edit::cmd());
}

/// Where the element keyed `key` is drawn: x, y, width, height.
fn rect(rt: &Runtime<App>, key: &str) -> [f32; 4] {
    rt.elements()
        .into_iter()
        .rfind(|e| e.key.as_deref() == Some(key))
        .map(|e| e.rect)
        .unwrap_or_else(|| panic!("{key} is on screen"))
}

/// Nothing focused, as after a click on empty space.
fn blur(rt: &mut Runtime<App>) {
    rt.update(|_, tx| tx.blur());
    settle(rt, 0.1);
    assert!(!rt.state.search.focused);
}

fn at(rt: &Runtime<App>) -> usize {
    let visible = rt.state.visible();
    let id = rt.state.selected.as_deref().unwrap();
    visible.iter().position(|i| i.id == id).unwrap()
}

fn copied(rt: &Runtime<App>) -> Option<&str> {
    rt.state.copy.as_ref().map(|c| c.field.as_str())
}

#[test]
fn j_k_and_command_digits_move_through_the_list() {
    let mut rt = scene("vault");
    blur(&mut rt);
    let start = at(&rt);
    text(&mut rt, "j");
    assert_eq!(at(&rt), start + 1, "J moves down");
    text(&mut rt, "k");
    assert_eq!(at(&rt), start, "K moves up");
    assert_eq!(rt.state.search.text, "", "neither typed");

    // In the search they type, and ↑↓ move.
    command(&mut rt, 'f');
    text(&mut rt, "j");
    assert_eq!(rt.state.search.text, "j");
    tap(&mut rt, Key::Escape);

    // ⌘1–9 jump on macOS; elsewhere Ctrl+1–4 are the sections.
    if !cfg!(target_os = "macos") {
        return;
    }
    command(&mut rt, '1');
    assert_eq!(at(&rt), 0, "⌘1");
    command(&mut rt, '4');
    assert_eq!(at(&rt), 3, "⌘4");
    let count = rt.state.visible().len();
    command(&mut rt, '9');
    assert_eq!(at(&rt), 3, "⌘9 past the end does nothing ({count} items)");
}

#[test]
fn tab_moves_into_the_fields_and_back() {
    let mut rt = scene("vault");
    assert!(rt.state.search.focused);
    let fields: Vec<String> = rt
        .state
        .shown_fields()
        .iter()
        .map(|f| f.name.clone())
        .collect();
    assert_eq!(fields[0], "password");

    tap(&mut rt, Key::Tab);
    assert_eq!(
        rt.state.nav.field.as_deref(),
        Some(fields[0].as_str()),
        "⇥ into the first field"
    );
    assert!(!rt.state.search.focused);

    // Space shows and hides the secret the keys are on.
    text(&mut rt, " ");
    assert!(rt.state.revealed.iter().any(|f| f == "password"));
    text(&mut rt, " ");
    assert!(rt.state.revealed.is_empty());

    // ↓ and J move between fields, stopping at the last; ⏎ copies the one it's on.
    tap(&mut rt, Key::Down);
    assert_eq!(rt.state.nav.field.as_deref(), Some(fields[1].as_str()));
    tap(&mut rt, Key::Enter);
    assert_eq!(copied(&rt), Some(fields[1].as_str()));
    for _ in 0..fields.len() + 2 {
        text(&mut rt, "j");
    }
    assert_eq!(
        rt.state.nav.field.as_deref(),
        Some(fields[fields.len() - 1].as_str())
    );
    text(&mut rt, "k");
    assert_eq!(
        rt.state.nav.field.as_deref(),
        Some(fields[fields.len() - 2].as_str())
    );

    // ⇥ (or Esc) goes back to the search, and the list keys work again.
    tap(&mut rt, Key::Tab);
    assert_eq!(rt.state.nav.field, None);
    assert!(rt.state.search.focused);
    tap(&mut rt, Key::Tab);
    tap(&mut rt, Key::Escape);
    assert_eq!(rt.state.nav.field, None, "Esc leaves the fields too");
    assert!(rt.state.search.focused);

    // Typing from a field goes straight into the search without dropping the first letter.
    tap(&mut rt, Key::Tab);
    assert_eq!(rt.state.nav.field.as_deref(), Some(fields[0].as_str()));
    text(&mut rt, "g");
    assert_eq!(rt.state.nav.field, None);
    assert!(rt.state.search.focused);
    assert_eq!(rt.state.search.text, "g");
    tap(&mut rt, Key::Escape);

    // Vault shortcuts (⇧⌘B, ⌘E) still reach the vault from a field.
    tap(&mut rt, Key::Tab);
    press(
        &mut rt,
        Key::Command('b'),
        Mods {
            cmd: true,
            shift: true,
            ..Mods::default()
        },
    );
    assert!(!rt.state.sidebar.is_open());
    command(&mut rt, 'e');
    assert_eq!(rt.state.nav.field, None);
    assert!(rt.state.editing());
    tap(&mut rt, Key::Escape);

    // A new selection leaves the fields (⌘1, macOS only: elsewhere Ctrl+1
    // is a section).
    if cfg!(target_os = "macos") {
        tap(&mut rt, Key::Tab);
        command(&mut rt, '1');
        assert_eq!(rt.state.nav.field, None);
    }
}

/// ⇥ remembers the field by name. A sync or an edit that inserts a field
/// before it (or removes it) must never make ⏎ copy a different secret.
#[test]
fn a_field_the_keys_are_on_is_remembered_by_name_not_position() {
    let mut rt = scene("vault");
    tap(&mut rt, Key::Tab);
    assert_eq!(rt.state.nav.field.as_deref(), Some("password"));

    // A field lands above it: the keys stay on the password.
    rt.update(|s, _| {
        let detail = s.detail.as_mut().expect("the item's values");
        detail.fields.insert(
            0,
            deadbolt_proto::daemon::FieldInfo {
                name: "custom".into(),
                kind: "text".into(),
                value: "not the secret".into(),
            },
        );
    });
    rt.frame(FRAME);
    tap(&mut rt, Key::Enter);
    assert_eq!(copied(&rt), Some("password"));

    // The field goes: ⏎ does nothing rather than copying whatever took its place.
    rt.update(|s, _| {
        s.copy = None;
        s.detail
            .as_mut()
            .expect("the item's values")
            .fields
            .retain(|f| f.name != "password");
    });
    rt.frame(FRAME);
    tap(&mut rt, Key::Enter);
    assert_eq!(copied(&rt), None, "no other field is copied");
    assert_eq!(rt.state.nav.field, None);
}

/// A field that went away must not swallow the vault's shortcuts: ⌘L still
/// locks, and ⌘F, ⌘N, ⌘E and typing still reach the vault.
#[test]
fn cmd_l_still_locks_from_a_field_that_went_away() {
    let mut rt = scene("vault");
    let (daemon, jobs, _replies) = Daemon::scripted();
    rt.state.daemon = daemon;
    rt.frame(FRAME);
    while jobs.try_recv().is_ok() {}

    tap(&mut rt, Key::Tab);
    assert_eq!(rt.state.nav.field.as_deref(), Some("password"));
    rt.update(|s, _| {
        s.detail
            .as_mut()
            .expect("the item's values")
            .fields
            .retain(|f| f.name != "password");
    });
    rt.frame(FRAME);
    while jobs.try_recv().is_ok() {}

    command(&mut rt, 'l');
    assert_eq!(rt.state.nav.field, None, "the vanished field is forgotten");
    assert!(
        matches!(jobs.try_recv(), Ok(Job::Lock)),
        "⌘L locks from a field that went away"
    );
}

#[test]
fn enter_shift_enter_and_option_enter_copy_from_the_list() {
    let mut rt = scene("vault");
    tap(&mut rt, Key::Enter);
    assert_eq!(copied(&rt), Some("password"));
    let shift = Mods {
        shift: true,
        ..Mods::default()
    };
    press(&mut rt, Key::Enter, shift);
    assert_eq!(copied(&rt), Some("username"));
    let alt = Mods {
        alt: true,
        ..Mods::default()
    };
    press(&mut rt, Key::Enter, alt);
    assert_eq!(copied(&rt), Some("otp"));
}

#[test]
fn o_opens_the_website() {
    let mut rt = scene("vault");
    // In the search, O types.
    text(&mut rt, "o");
    assert_eq!(rt.state.search.text, "o");
    assert!(rt.take_url_requests().is_empty());
    tap(&mut rt, Key::Escape);

    blur(&mut rt);
    text(&mut rt, "o");
    assert_eq!(
        rt.take_url_requests(),
        vec!["https://github.com".to_owned()]
    );
    command(&mut rt, 'f');
    command(&mut rt, 'o');
    assert_eq!(
        rt.take_url_requests(),
        vec!["https://github.com".to_owned()],
        "⌘O from the search"
    );
}

#[test]
fn o_opens_only_a_web_address_from_a_url_field() {
    let mut rt = scene("vault");
    blur(&mut rt);
    for (kind, value) in [
        ("url", "file:///Applications/Calculator.app"),
        ("url", "javascript:alert(1)"),
        ("url", "x-apple.systempreferences://"),
        ("text", "https://github.com"),
    ] {
        let detail = rt.state.detail.as_mut().unwrap();
        let url = detail.fields.iter_mut().find(|f| f.name == "url").unwrap();
        url.kind = kind.into();
        url.value = value.into();
        assert_eq!(rt.state.site(), None, "{kind} {value}");
        text(&mut rt, "o");
        assert!(rt.take_url_requests().is_empty(), "{kind} {value}");
    }
}

#[test]
fn command_k_lists_the_actions_and_runs_one() {
    let mut rt = scene("vault");
    command(&mut rt, 'k');
    assert_eq!(rt.state.nav.palette, Some(0));
    assert!(rt.find("actions").is_some());
    assert!(rt.find("action-copy").is_some());
    assert!(rt.find("action-edit").is_some());

    // Keys stay in the card: ↓ moves, and typing filters its actions
    // rather than searching the vault (J types too).
    tap(&mut rt, Key::Down);
    tap(&mut rt, Key::Down);
    assert_eq!(rt.state.nav.palette, Some(2));
    text(&mut rt, "x");
    assert_eq!(rt.state.search.text, "");
    assert_eq!(rt.state.palette_query.text, "x");
    tap(&mut rt, Key::Escape);
    assert_eq!(rt.state.nav.palette, Some(0), "Esc clears what's typed");
    assert_eq!(rt.state.palette_query.text, "");
    tap(&mut rt, Key::Escape);
    assert_eq!(rt.state.nav.palette, None, "then closes it");
    assert_eq!(rt.state.search.text, "");
    assert!(rt.state.search.focused, "with the keys back in the search");

    // ↵ runs the row and closes it: the first copies the password.
    command(&mut rt, 'k');
    tap(&mut rt, Key::Enter);
    assert_eq!(rt.state.nav.palette, None);
    assert_eq!(copied(&rt), Some("password"));

    // ⌘K again closes it.
    command(&mut rt, 'k');
    command(&mut rt, 'k');
    assert_eq!(rt.state.nav.palette, None);

    // Its Edit opens the form, whether chosen with ↓+↵ or by its own ⌘E.
    command(&mut rt, 'k');
    let edit = deadbolt_app::palette::actions(&rt.state)
        .iter()
        .position(|a| *a == deadbolt_app::palette::Action::Edit)
        .unwrap();
    for _ in 0..edit {
        tap(&mut rt, Key::Down);
    }
    tap(&mut rt, Key::Enter);
    assert!(rt.state.editing());
    tap(&mut rt, Key::Escape);

    command(&mut rt, 'k');
    press(
        &mut rt,
        Key::Enter,
        Mods {
            shift: true,
            ..Mods::default()
        },
    );
    assert_eq!(rt.state.nav.palette, None);
    assert_eq!(copied(&rt), Some("username"));

    // A cached page (before its values land) still offers Show in ⌘K.
    rt.update(|s, _| {
        let item = s.detail.take().unwrap();
        s.cache.insert(&item, None, 0.0);
    });
    assert!(
        deadbolt_app::palette::actions(&rt.state).contains(&deadbolt_app::palette::Action::Show)
    );
}

#[test]
fn question_mark_shows_every_shortcut() {
    let mut rt = scene("vault");
    // An empty search takes ? as the sheet; one being typed takes it as text.
    text(&mut rt, "?");
    assert!(rt.state.nav.sheet);
    assert!(rt.find("sheet").is_some());
    text(&mut rt, "j");
    assert!(rt.state.nav.sheet, "other keys wait");
    tap(&mut rt, Key::Escape);
    assert!(!rt.state.nav.sheet);

    text(&mut rt, "g");
    text(&mut rt, "?");
    assert!(!rt.state.nav.sheet);
    assert_eq!(rt.state.search.text, "g?");
}

#[test]
fn command_comma_opens_settings_and_its_rows_take_the_keys() {
    let mut rt = scene("vault");
    let selected = rt.state.selected.clone();
    command(&mut rt, ',');
    assert!(rt.state.settings_open());
    assert!(rt.find("settings").is_some());
    let rows = deadbolt_app::settings::rows(&rt.state);
    assert_eq!(rt.state.nav.row, 0);

    // ↓ and J move between rows, never the list.
    tap(&mut rt, Key::Down);
    assert_eq!(rt.state.nav.row, 1);
    text(&mut rt, "j");
    assert_eq!(rt.state.nav.row, 2.min(rows.len() - 1));
    text(&mut rt, "k");
    text(&mut rt, "k");
    text(&mut rt, "k");
    assert_eq!(rt.state.nav.row, 0);
    assert_eq!(rt.state.selected, selected);

    // ←→ step the clear-after time on its row; Space opens its menu, where
    // ↓ and ↵ choose the next.
    let clear = rows
        .iter()
        .position(|r| *r == deadbolt_app::settings::Row::Clear)
        .unwrap();
    rt.update(move |s, _| s.nav.row = clear);
    let before = rt.state.clear_after;
    tap(&mut rt, Key::Right);
    let after = rt.state.clear_after;
    assert!(after > before, "→ steps up: {before} → {after}");
    tap(&mut rt, Key::Left);
    assert_eq!(rt.state.clear_after, before);
    text(&mut rt, " ");
    assert_eq!(
        rt.state.nav.menu,
        Some(deadbolt_app::settings::Row::Clear),
        "Space opens the menu"
    );
    assert_eq!(rt.state.clear_after, before, "and changes nothing yet");
    settle(&mut rt, 0.3);
    assert!(rt.find("clear-content").is_some(), "its options show");
    tap(&mut rt, Key::Down);
    tap(&mut rt, Key::Enter);
    settle(&mut rt, 0.3);
    assert_eq!(rt.state.nav.menu, None, "a choice closes it");
    assert_eq!(rt.state.clear_after, after, "↓ ↵ chose the next time");
    assert_eq!(rt.state.nav.row, clear, "and the keys are still on its row");

    // Esc closes an open menu, not Settings.
    tap(&mut rt, Key::Enter);
    assert!(rt.state.nav.menu.is_some(), "↵ opens it too");
    settle(&mut rt, 0.3);
    tap(&mut rt, Key::Escape);
    settle(&mut rt, 0.3);
    assert_eq!(rt.state.nav.menu, None);
    assert!(rt.state.settings_open(), "Esc closed only the menu");
    assert_eq!(rt.state.clear_after, after);

    // ↵ on the shortcut's row starts recording.
    let shortcut = rows
        .iter()
        .position(|r| *r == deadbolt_app::settings::Row::Shortcut)
        .unwrap();
    rt.update(move |s, _| s.nav.row = shortcut);
    tap(&mut rt, Key::Enter);
    assert!(rt.state.hotkey.recorder.is_recording());
    tap(&mut rt, Key::Escape);
    settle(&mut rt, 0.1);
    assert!(!rt.state.hotkey.recorder.is_recording());
    assert!(rt.state.settings_open(), "Esc stopped the recording first");

    // ? opens the sheet, and Esc leaves the sheet, not Settings.
    text(&mut rt, "?");
    assert!(rt.state.nav.sheet);
    tap(&mut rt, Key::Escape);
    assert!(!rt.state.nav.sheet);
    assert!(rt.state.settings_open());

    // Esc leaves, back to the search; ⌘, toggles too.
    tap(&mut rt, Key::Escape);
    assert!(!rt.state.settings_open());
    assert!(rt.state.search.focused);
    command(&mut rt, ',');
    command(&mut rt, ',');
    assert!(!rt.state.settings_open());
}

/// Only the keys draw the row they're on: ⌘, opens Settings with the first
/// row lit, a press on a row puts the keys there and puts the light out, and
/// the next key shows where they are before any key changes a thing.
#[test]
fn a_press_hides_the_keyed_row_and_the_next_key_shows_it_without_acting() {
    use deadbolt_app::settings::Row;
    let mut rt = scene("vault");
    command(&mut rt, ',');
    assert!(
        rt.state.nav.keyed,
        "opened by the keys, the first row shows"
    );

    rt.update(|_, tx| tx.scroll_into_view("set-lock-on-sleep"));
    settle(&mut rt, 0.2);
    let (x, y) = rt.find("set-lock-on-sleep").unwrap();
    // The row's words, clear of its switch.
    rt.pointer_down(x - 120.0, y);
    rt.pointer_up(x - 120.0, y);
    settle(&mut rt, 0.1);
    let rows = deadbolt_app::settings::rows(&rt.state);
    assert_eq!(rows[rt.state.nav.row], Row::LockOnSleep);
    assert!(!rt.state.nav.keyed, "a press lights no row");

    let before = rt.state.lock_on_sleep();
    tap(&mut rt, Key::Enter);
    assert!(rt.state.nav.keyed, "the first key shows the row");
    assert_eq!(rt.state.lock_on_sleep(), before, "and changes nothing");
    tap(&mut rt, Key::Enter);
    assert_eq!(rt.state.lock_on_sleep(), !before, "the next one acts");

    // Opened with a press on the sidebar's button, no row is lit either.
    let mut rt = scene("vault");
    let (x, y) = rt.find("settings-trigger").unwrap();
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    settle(&mut rt, 0.3);
    assert!(rt.state.settings_open() && !rt.state.nav.keyed);
    tap(&mut rt, Key::Down);
    assert!(rt.state.nav.keyed);
    assert_eq!(rt.state.nav.row, 0, "↓ shows the first row before it moves");
}

/// Auto-lock and Lock on sleep read the daemon's status, step through
/// sensible values without wrapping, and change through the daemon.
#[test]
fn auto_lock_and_lock_on_sleep_follow_the_status() {
    let mut rt = scene("vault");
    command(&mut rt, ',');
    let rows = deadbolt_app::settings::rows(&rt.state);
    let auto = rows
        .iter()
        .position(|r| *r == deadbolt_app::settings::Row::AutoLock)
        .unwrap();
    rt.update(move |s, _| s.nav.row = auto);
    let eight_hours = rt.state.unlock_timeout_secs();
    assert_eq!(eight_hours, Some(8 * 3600));
    tap(&mut rt, Key::Right);
    assert_eq!(rt.state.unlock_timeout_secs(), Some(24 * 3600));
    tap(&mut rt, Key::Left);
    assert_eq!(rt.state.unlock_timeout_secs(), eight_hours);

    // Past the last step it stays at Never, rather than wrapping round.
    for _ in 0..4 {
        tap(&mut rt, Key::Right);
    }
    assert_eq!(rt.state.unlock_timeout_secs(), None);
    tap(&mut rt, Key::Left);
    assert_eq!(rt.state.unlock_timeout_secs(), Some(24 * 3600));

    let sleep = rows
        .iter()
        .position(|r| *r == deadbolt_app::settings::Row::LockOnSleep)
        .unwrap();
    rt.update(move |s, _| s.nav.row = sleep);
    let before = rt.state.lock_on_sleep();
    tap(&mut rt, Key::Enter);
    assert_eq!(rt.state.lock_on_sleep(), !before);

    let screen_lock = rows
        .iter()
        .position(|r| *r == deadbolt_app::settings::Row::LockOnScreenLock)
        .unwrap();
    rt.update(move |s, _| s.nav.row = screen_lock);
    let before_screen = rt.state.lock_on_screen_lock();
    tap(&mut rt, Key::Enter);
    assert_eq!(rt.state.lock_on_screen_lock(), !before_screen);
}

#[test]
fn quick_unlock_rows_disclose_passphrase_cadence_and_lock_sleep_for_device_session() {
    let mut rt = scene("vault");
    // Mac Studio: Secure Enclave present, no Touch ID sensor.
    rt.update(|s, _| {
        if let Some(st) = &mut s.status {
            st.touch_id_available = false;
            st.touch_id_enabled = false;
            st.enclave_available = true;
            st.unlock_method = deadbolt_proto::daemon::UnlockMethod::Passphrase;
            st.lock_on_sleep = false;
            st.lock_on_screen_lock = false;
        }
    });
    command(&mut rt, ',');
    let rows = deadbolt_app::settings::rows(&rt.state);
    assert_eq!(rows[0], deadbolt_app::settings::Row::VaultName);
    assert_eq!(rows[1], deadbolt_app::settings::Row::Leave);
    assert_eq!(rows[2], deadbolt_app::settings::Row::QuickUnlock);
    assert!(
        !rows.contains(&deadbolt_app::settings::Row::PassphraseAfter),
        "Ask for passphrase stays hidden when Quick unlock is Off"
    );

    // Stepping right turns on With this Mac, reveals Ask for passphrase (8h default),
    // and enforces Lock on sleep = On.
    rt.update(|s, _| s.nav.row = 2);
    tap(&mut rt, Key::Right);
    assert_eq!(
        rt.state.unlock_method(),
        deadbolt_proto::daemon::UnlockMethod::DeviceSession
    );
    assert_eq!(rt.state.passphrase_after_secs(), Some(8 * 3600));
    assert!(rt.state.lock_on_sleep());
    assert!(rt.state.lock_on_screen_lock());
    let rows = deadbolt_app::settings::rows(&rt.state);
    assert_eq!(rows[3], deadbolt_app::settings::Row::PassphraseAfter);

    // Step Ask for passphrase: 8h -> 24h -> After a restart (None).
    rt.update(|s, _| s.nav.row = 3);
    tap(&mut rt, Key::Right);
    assert_eq!(rt.state.passphrase_after_secs(), Some(24 * 3600));
    tap(&mut rt, Key::Right);
    assert_eq!(rt.state.passphrase_after_secs(), None);

    // Lock on sleep cannot be toggled off while With this Mac is active.
    let sleep_idx = rows
        .iter()
        .position(|r| *r == deadbolt_app::settings::Row::LockOnSleep)
        .unwrap();
    rt.update(move |s, _| s.nav.row = sleep_idx);
    tap(&mut rt, Key::Enter);
    assert!(rt.state.lock_on_sleep());

    let screen_idx = rows
        .iter()
        .position(|r| *r == deadbolt_app::settings::Row::LockOnScreenLock)
        .unwrap();
    rt.update(move |s, _| s.nav.row = screen_idx);
    tap(&mut rt, Key::Enter);
    assert!(rt.state.lock_on_screen_lock());
}

/// Only Items shows the search. Beside Settings there's none to type into:
/// the rail's Items brings it back, caret and all, and until then Settings
/// keeps the keys, so a Space meant for typing can't flip a setting.
#[test]
fn the_search_is_items_and_settings_keeps_the_keys() {
    let mut rt = scene("vault");
    command(&mut rt, ',');
    assert!(rt.state.settings_open());
    assert!(!rt.state.search.focused);
    assert!(rt.find("search-box").is_none(), "no search beside Settings");
    let sleep = rt.state.lock_on_sleep();
    let touch_id = rt.state.touch_id_enabled();

    let (x, y) = rt.find("items-trigger").expect("the rail's Items");
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    rt.frame(FRAME);
    assert!(!rt.state.settings_open(), "Items replaces Settings");
    assert!(rt.state.search.focused);

    // So the Space that follows types, and flips nothing.
    text(&mut rt, " ");
    assert_eq!(rt.state.search.text, " ");
    assert_eq!(rt.state.lock_on_sleep(), sleep);
    assert_eq!(rt.state.touch_id_enabled(), touch_id);

    // Settings keeps the keys, and its toggles stay where they were.
    command(&mut rt, ',');
    assert!(rt.state.settings_open());
    // Tab can't hand the keys to the search either.
    tap(&mut rt, Key::Tab);
    assert!(rt.state.settings_open());
    assert!(!rt.state.search.focused);
    text(&mut rt, "x");
    assert!(rt.state.settings_open());
    assert_eq!(rt.state.search.text, " ");
    assert_eq!(rt.state.lock_on_sleep(), sleep);
    assert_eq!(rt.state.touch_id_enabled(), touch_id);
}

/// Clicking the shortcut recorder moves row selection to Shortcut, keeps it
/// there after Escape cancels recording, and clears focus on the next step so
/// Space acts on the highlighted row instead of re-opening or toggling row 0.
#[test]
fn clicking_the_shortcut_recorder_syncs_row_selection_and_clears_focus() {
    let mut rt = scene("vault");
    command(&mut rt, ',');
    assert!(rt.state.settings_open());
    assert_eq!(rt.state.nav.row, 0);

    rt.update(|_, tx| tx.scroll_into_view("recorder"));
    rt.frame(FRAME);
    let (x, y) = rt.find("recorder").expect("the shortcut recorder");
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    rt.frame(FRAME);
    assert!(rt.state.hotkey.recorder.is_recording());

    tap(&mut rt, Key::Escape);
    assert!(!rt.state.hotkey.recorder.is_recording());
    assert!(
        rt.state.settings_open(),
        "Escape cancels recording without closing Settings"
    );

    // The next Down shows Row::Shortcut (not row 0) and blurs "recorder";
    // the next key steps from it.
    let before = rt.state.nav.row;
    assert!(
        before > 0,
        "nav.row synced to Row::Shortcut after recorder cancel"
    );
    tap(&mut rt, Key::Down);
    assert_eq!(rt.state.nav.row, before);
    assert!(rt.state.nav.keyed);
    tap(&mut rt, Key::Up);
    assert_eq!(rt.state.nav.row, before - 1);
}

/// The rows change with the daemon (Touch ID, the installer). When one goes
/// under the keys, the highlight moves to the last row that still shows
/// rather than drawing on nothing.
#[test]
fn a_shorter_settings_page_keeps_its_highlight() {
    let mut rt = scene("settings-touch-id");
    assert!(rt.state.settings_open(), "the scene opens Settings");
    let rows = deadbolt_app::settings::rows(&rt.state);
    let last = rows.len() - 1;
    rt.update(move |s, _| s.nav.row = last);
    settle(&mut rt, 0.1);
    let lit = |rt: &Runtime<App>, key: &str| {
        rt.elements()
            .into_iter()
            .rfind(|e| e.key.as_deref() == Some(key))
            .map(|e| e.fill.a)
            .unwrap_or(0.0)
    };
    let last_key = format!("set-{}", rows[last].key());
    assert!(lit(&rt, &last_key) > 0.0, "the last row is lit");

    // Quick unlock leaves the list (both Quick unlock and Ask for passphrase):
    // the keys' row is past the end and stays clamped on the last row.
    rt.update(|s, _| {
        if let Some(status) = &mut s.status {
            status.touch_id_available = false;
            status.enclave_available = false;
        }
    });
    settle(&mut rt, 0.2);
    let shorter = deadbolt_app::settings::rows(&rt.state);
    assert!(shorter.len() < rows.len());
    assert!(rt.state.nav.row >= shorter.len(), "the keys' row went");
    assert!(
        lit(&rt, &last_key) > 0.0,
        "the highlight stays on a row that shows"
    );
}

#[test]
fn control_tab_picks_the_new_items_type() {
    let mut rt = scene("vault");
    command(&mut rt, 'n');
    settle(&mut rt, 0.1);
    let kind = |rt: &Runtime<App>| rt.state.edit.form.as_ref().unwrap().kind.clone();
    assert_eq!(kind(&rt), "login");
    let ctrl = Mods {
        ctrl: true,
        ..Mods::default()
    };
    press(&mut rt, Key::Tab, ctrl);
    assert_eq!(kind(&rt), "note");
    let back = Mods {
        ctrl: true,
        shift: true,
        ..Mods::default()
    };
    press(&mut rt, Key::Tab, back);
    press(&mut rt, Key::Tab, back);
    assert_eq!(kind(&rt), "membership", "round from the start");
}

/// The wheel over the page closes an open menu as the page moves, so it
/// never floats away from its field.
#[test]
fn the_wheel_closes_a_settings_menu() {
    let mut rt = scene("settings-menu");
    settle(&mut rt, 0.4);
    let field = rect(&rt, "auto-lock-trigger");
    let (x, y) = rt.find("group-locking").expect("the Locking card");
    rt.wheel(x, y, -120.0);
    settle(&mut rt, 0.4);
    assert_eq!(rt.state.nav.menu, None, "the wheel closed the menu");
    assert!(!rt.state.nav.keyed, "as a press would");
    assert!(
        rect(&rt, "auto-lock-trigger")[1] < field[1],
        "and scrolled the page under it"
    );
}

/// A menu's row is lit after a choice only when a key made it, and a row the
/// daemon takes away takes its open menu with it.
#[test]
fn a_menu_lights_its_row_only_after_the_keys_chose() {
    let auto_lock = deadbolt_app::settings::Row::AutoLock;
    let mut rt = scene("settings-menu");
    settle(&mut rt, 0.4);
    assert!(rt.state.nav.keyed, "the scene's keys are on the row");
    tap(&mut rt, Key::Up);
    tap(&mut rt, Key::Enter);
    settle(&mut rt, 0.3);
    assert_eq!(rt.state.nav.menu, None);
    assert!(rt.state.nav.keyed, "the keys chose");

    // A press opens it and a press on an option chooses: no row is lit.
    let (x, y) = rt.find("auto-lock-trigger").expect("the field");
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    settle(&mut rt, 0.4);
    assert_eq!(rt.state.nav.menu, Some(auto_lock));
    let option = rt
        .elements()
        .into_iter()
        .rfind(|e| e.text.as_deref() == Some("1 minute") && e.opacity > 0.99)
        .expect("the menu's first option");
    let (x, y) = (
        option.rect[0] + option.rect[2] / 2.0,
        option.rect[1] + option.rect[3] / 2.0,
    );
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    settle(&mut rt, 0.4);
    assert_eq!(rt.state.nav.menu, None);
    assert_eq!(rt.state.unlock_timeout_secs(), Some(60));
    assert!(!rt.state.nav.keyed, "a press chose");

    // Quick unlock turned off from the CLI: "Ask for passphrase" goes, and
    // the menu that was open on it.
    let mut rt = scene("settings-touch-id");
    rt.update(|s, _| s.nav.menu = Some(deadbolt_app::settings::Row::PassphraseAfter));
    settle(&mut rt, 0.4);
    assert!(rt.find("passphrase-after-content").is_some(), "its menu");
    let mut status = rt.state.status.clone().expect("a status");
    status.unlock_method = deadbolt_proto::daemon::UnlockMethod::Passphrase;
    status.touch_id_enabled = false;
    status.passphrase_after_secs = None;
    rt.update(move |s, tx| s.apply(Done::Status(Some(status)), tx));
    settle(&mut rt, 0.4);
    assert_eq!(rt.state.nav.menu, None, "went with the row");
    assert!(rt.find("passphrase-after-content").is_none());
}

/// ↵ on the shortcut's row hands the recorder the keys' focus, as a press on
/// it does, so the chord is read from the physical keyboard; the capture's
/// end gives the keys back to the row.
#[test]
fn enter_on_the_shortcut_row_focuses_the_recorder_until_it_ends() {
    let mut rt = scene("settings");
    let shortcut = deadbolt_app::settings::rows(&rt.state)
        .iter()
        .position(|r| *r == deadbolt_app::settings::Row::Shortcut)
        .unwrap();
    rt.update(move |s, _| s.nav.row = shortcut);
    assert!(!rt.has_focus());
    tap(&mut rt, Key::Enter);
    settle(&mut rt, 0.2);
    assert!(rt.state.hotkey.recorder.is_recording());
    assert!(rt.has_focus(), "the recorder has the keys");

    for pressed in [true, false] {
        rt.physical_input(rune::PhysicalInput::Key {
            key: rune::PhysicalKeyCode::Escape,
            mods: Mods::default(),
            pressed,
            repeat: false,
            text: None,
            consumed_mods: Mods::default(),
        });
        rt.frame(FRAME);
    }
    settle(&mut rt, 0.2);
    assert!(!rt.state.hotkey.recorder.is_recording());
    assert!(!rt.has_focus(), "Esc gave them back to the row");
    assert!(rt.state.settings_open());
    assert_eq!(rt.state.nav.row, shortcut);
}

/// Settings' update row reads its command as code: the words show without
/// their backticks.
/// An update shows as its version alone: no command to type.
#[test]
fn an_update_names_its_version_and_no_command() {
    let mut rt = scene("settings");
    rt.update(|s, _| {
        let status = s.status.as_mut().unwrap();
        status.update = Some(deadbolt_proto::daemon::UpdateInfo {
            version: "9.9.9".into(),
            method: "curl".into(),
        });
    });
    settle(&mut rt, 0.2);
    let texts: Vec<String> = rt.elements().into_iter().filter_map(|e| e.text).collect();
    assert!(
        texts.iter().any(|t| t == "Deadbolt 9.9.9 is available"),
        "{texts:?}"
    );
    assert!(
        !texts
            .iter()
            .any(|t| t.contains("deadbolt update") || t.contains("Terminal")),
        "{texts:?}"
    );
}

/// ⌃1–⌃4 go to the rail's sections in its order, as macOS sends ⌃ (a digit
/// typed with Control) and as Linux and Windows do (Control is ⌘ there too).
/// From Activity, Esc goes back to Items, and typing searches there.
/// Recently Deleted is in Items, the rail's Items lit while it shows.
#[test]
fn control_digits_go_to_the_rails_sections() {
    let mut rt = scene("vault");
    let mac = Mods {
        ctrl: true,
        ..Mods::default()
    };
    let other = Mods {
        cmd: true,
        ctrl: true,
        ..Mods::default()
    };
    for (digit, section) in ['2', '3', '4', '1'].into_iter().zip([
        Section::Devices,
        Section::Activity,
        Section::Settings,
        Section::Items,
    ]) {
        press(&mut rt, Key::Text(digit.into()), mac);
        assert_eq!(rt.state.pane.section(), section, "⌃{digit}");
        command(&mut rt, ',');
        command(&mut rt, ',');
        press(&mut rt, Key::Command(digit), other);
        assert_eq!(rt.state.pane.section(), section, "Ctrl+{digit}");
    }
    assert!(rt.state.search.focused, "Items has the keys again");

    press(&mut rt, Key::Text("3".into()), mac);
    assert!(rt.state.activity_open());
    tap(&mut rt, Key::Escape);
    assert_eq!(rt.state.pane.section(), Section::Items);
    press(&mut rt, Key::Text("3".into()), mac);
    text(&mut rt, "g");
    assert_eq!(rt.state.pane.section(), Section::Items);
    assert_eq!(rt.state.search.text, "g");

    tap(&mut rt, Key::Escape);
    press(
        &mut rt,
        Key::Backspace,
        Mods {
            cmd: true,
            shift: true,
            ..Mods::default()
        },
    );
    assert!(rt.state.trash_open());
    assert_eq!(rt.state.pane.section(), Section::Items);
    assert!(rt.find("search-box").is_some(), "beside the list");
    tap(&mut rt, Key::Escape);
    assert!(!rt.state.trash_open());
}

/// Leaving a vault: ↵ asks the daemon, which found no one to hand the
/// removal to; ↵ again deletes here anyway, and the window moves to the
/// vault that's left.
#[test]
fn leaving_a_vault_by_keys() {
    use deadbolt_app::daemon::Failure;
    use deadbolt_app::leave::Ask;
    use deadbolt_proto::daemon::ErrorCode;
    let mut rt = scene("settings-leave");
    let (daemon, jobs, replies) = Daemon::scripted();
    rt.state.daemon = daemon;
    assert_eq!(rt.state.leave.ask, Some(Ask::Leave));
    let mut status = rt.state.status.clone().unwrap();
    while jobs.try_recv().is_ok() {}
    tap(&mut rt, Key::Enter);
    assert!(rt.state.leave.busy);
    let job =
        std::iter::from_fn(|| jobs.try_recv().ok()).find(|j| matches!(j, Job::VaultLeave { .. }));
    assert!(matches!(
        job,
        Some(Job::VaultLeave {
            force: false,
            delete: false,
            ..
        })
    ));
    replies
        .send(Done::VaultLeft {
            result: Err(Failure {
                code: Some(ErrorCode::Unreachable),
                message: "no other device in Personal is reachable".into(),
            }),
        })
        .unwrap();
    settle(&mut rt, 0.2);
    assert!(rt.state.leave.unreachable && !rt.state.leave.busy);
    let texts: Vec<String> = rt.elements().into_iter().filter_map(|e| e.text).collect();
    assert!(texts.iter().any(|t| t == "Delete here anyway"), "{texts:?}");
    tap(&mut rt, Key::Enter);
    let job =
        std::iter::from_fn(|| jobs.try_recv().ok()).find(|j| matches!(j, Job::VaultLeave { .. }));
    assert!(matches!(job, Some(Job::VaultLeave { force: true, .. })));
    status.vaults.remove(0);
    status.vaults[0].default = true;
    replies
        .send(Done::VaultLeft { result: Ok(status) })
        .unwrap();
    settle(&mut rt, 0.2);
    assert_eq!(rt.state.leave.ask, None);
    assert_eq!(
        rt.state.current_vault().map(|v| v.name.as_str()),
        Some("Work")
    );
}

/// Deleting a vault this device alone is in takes its name typed first;
/// with none left the window goes to the welcome screen.
#[test]
fn deleting_a_vault_needs_its_name() {
    use deadbolt_app::model::Screen;
    let mut rt = scene("settings-delete-vault");
    let (daemon, jobs, replies) = Daemon::scripted();
    rt.state.daemon = daemon;
    let mut status = rt.state.status.clone().unwrap();
    while jobs.try_recv().is_ok() {}
    tap(&mut rt, Key::Enter);
    assert!(!rt.state.leave.busy, "Pers isn't the name");
    rt.update(|s, _| s.leave.field.replace_text("Personal"));
    rt.frame(FRAME);
    tap(&mut rt, Key::Enter);
    let job =
        std::iter::from_fn(|| jobs.try_recv().ok()).find(|j| matches!(j, Job::VaultLeave { .. }));
    assert!(matches!(job, Some(Job::VaultLeave { delete: true, .. })));
    status.vaults.clear();
    replies
        .send(Done::VaultLeft { result: Ok(status) })
        .unwrap();
    settle(&mut rt, 0.2);
    assert_eq!(rt.state.screen, Screen::Onboarding);
}

/// Removing a device by keys: ↓ to it and ⌫ asks, ↵ removes it, and the
/// list is asked for again. This device has no Remove.
#[test]
fn devices_remove_by_keys() {
    use deadbolt_app::devices::Mode;
    let mut rt = scene("devices");
    let (daemon, jobs, replies) = Daemon::scripted();
    rt.state.daemon = daemon;
    tap(&mut rt, Key::Down);
    assert_eq!(rt.state.devices.row, Some(0));
    assert!(rt.state.devices.list[0].this);
    tap(&mut rt, Key::Backspace);
    assert_eq!(
        rt.state.devices.mode,
        Mode::List,
        "this device isn't removable"
    );
    tap(&mut rt, Key::Enter);
    assert_eq!(rt.state.devices.mode, Mode::List);
    let this = rt.state.devices.list[0].id.clone();
    assert!(rt.find(&format!("remove-{this}")).is_none());

    tap(&mut rt, Key::Down);
    tap(&mut rt, Key::Down);
    let serenity = rt.state.devices.list[2].clone();
    tap(&mut rt, Key::Backspace);
    assert_eq!(rt.state.devices.mode, Mode::Remove);
    settle(&mut rt, 0.2);
    let texts: Vec<String> = rt.elements().into_iter().filter_map(|e| e.text).collect();
    assert!(texts.iter().any(|t| t == "Remove serenity?"), "{texts:?}");
    assert!(texts.iter().any(|t| t == "Change passwords it could see."));

    while jobs.try_recv().is_ok() {}
    tap(&mut rt, Key::Enter);
    assert!(rt.state.devices.busy);
    let job =
        std::iter::from_fn(|| jobs.try_recv().ok()).find(|j| matches!(j, Job::RemoveDevice { .. }));
    assert!(
        matches!(&job, Some(Job::RemoveDevice { device }) if *device == serenity.id),
        "Remove asks the daemon to remove serenity"
    );
    // A failure stays in the sheet.
    replies
        .send(Done::DeviceRemoved {
            result: Err(deadbolt_app::daemon::Failure::new("not a member")),
        })
        .unwrap();
    settle(&mut rt, 0.2);
    assert_eq!(rt.state.devices.mode, Mode::Remove);
    assert!(!rt.state.devices.busy);
    assert_eq!(rt.state.devices.problem.as_deref(), Some("Not a member."));
    // Then it goes: the sheet closes and the list is asked for again.
    tap(&mut rt, Key::Enter);
    while jobs.try_recv().is_ok() {}
    replies
        .send(Done::DeviceRemoved { result: Ok(()) })
        .unwrap();
    settle(&mut rt, 0.2);
    assert_eq!(rt.state.devices.mode, Mode::List);
    assert!(
        std::iter::from_fn(|| jobs.try_recv().ok()).any(|j| matches!(j, Job::Devices { .. })),
        "the list is asked for again"
    );
}

/// Removing by the pointer: the row's Remove… asks, Cancel keeps it.
#[test]
fn devices_remove_by_click() {
    use deadbolt_app::devices::Mode;
    let mut rt = scene("devices");
    let chrome = rt.state.devices.list[1].id.clone();
    let click = |rt: &mut Runtime<App>, key: &str| {
        let (x, y) = rt.find(key).unwrap_or_else(|| panic!("{key} is on screen"));
        rt.pointer_move(x, y);
        rt.frame(FRAME);
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        settle(rt, 0.2);
    };
    click(&mut rt, &format!("remove-{chrome}"));
    assert_eq!(rt.state.devices.mode, Mode::Remove);
    assert_eq!(
        rt.state.devices.removing.as_ref().map(|d| d.id.as_str()),
        Some(chrome.as_str())
    );
    click(&mut rt, "cancel");
    assert_eq!(rt.state.devices.mode, Mode::List);
    click(&mut rt, &format!("remove-{chrome}"));
    click(&mut rt, "remove-now");
    assert!(rt.state.devices.busy, "Remove sends it");
}

/// Devices without a mouse: ↵ opens Add device and Esc closes it, ending
/// the code; Join a vault's field takes typing; Esc then goes back to Items.
#[test]
fn devices_flows_by_keys() {
    use deadbolt_app::devices::Mode;
    let mut rt = scene("devices");
    assert!(rt.state.devices_open());
    tap(&mut rt, Key::Enter);
    assert_eq!(rt.state.devices.mode, Mode::Add);
    tap(&mut rt, Key::Escape);
    assert_eq!(rt.state.devices.mode, Mode::List);

    rt.update(|s, tx| {
        s.devices_mode(Mode::Join, tx);
        s.devices.field.focused = false;
        tx.blur();
    });
    rt.frame(FRAME);
    text(&mut rt, "v");
    assert_eq!(rt.state.devices.field.text, "v", "typing goes to the code");
    tap(&mut rt, Key::Escape);
    assert_eq!(rt.state.devices.mode, Mode::List);
    tap(&mut rt, Key::Escape);
    assert!(!rt.state.devices_open(), "back to Items");
}

/// The rail's vault switcher: choosing Work shows Work, forgetting what
/// Personal listed, and Settings' first group follows it.
#[test]
fn the_switcher_changes_the_vault_shown() {
    let mut rt = scene("vault-switcher");
    assert_eq!(
        rt.state.current_vault().map(|v| v.name.as_str()),
        Some("Personal")
    );
    rt.update(|s, _| s.toggle_vault_menu());
    rt.frame(FRAME);
    assert!(
        rt.find("join-vault").is_some(),
        "the menu offers Join a vault…"
    );
    rt.update(|s, _| s.choose_vault("v2"));
    rt.frame(FRAME);
    assert!(!rt.state.switcher.open);
    assert_eq!(
        rt.state.current_vault().map(|v| v.name.as_str()),
        Some("Work")
    );
    assert!(
        !rt.state.loaded && rt.state.items.is_empty(),
        "Personal's items went"
    );
    assert_eq!(rt.state.switcher.name.text, "Work");
}
