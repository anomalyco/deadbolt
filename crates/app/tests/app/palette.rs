//! ⌘K as a command palette: centred over the whole window with a scrim a
//! press on closes, high in it and folding its rows across a row (never a
//! group's label) whatever the window's height, a search that filters and
//! ranks its actions (prefix, word, alias, letters), ↑↓ and ↵ on what's
//! filtered, letters that type rather than act, every action's chord while
//! typing, `Filter by tag…` in the same card, and the quick panel's compact
//! one.

use deadbolt_app::daemon::{Daemon, Job};
use deadbolt_app::model::App;
use deadbolt_app::palette::{self, Action};
use rune::{Env, Key, KeyEvent, Mods, Runtime};

const FRAME: f64 = 1.0 / 60.0;
const SIZE: (f32, f32) = (820.0, 540.0);

fn scene(name: &str) -> Runtime<App> {
    scene_sized(name, SIZE)
}

fn scene_sized(name: &str, size: (f32, f32)) -> Runtime<App> {
    let app = rune::tooling::initial_state(&deadbolt_app::spec(), Some(name));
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

fn quick_panel(name: &str) -> Runtime<App> {
    let app = rune::tooling::initial_state(&deadbolt_app::panel::spec(), Some(name));
    let mut rt = Runtime::new(
        app,
        deadbolt_app::panel::view::panel,
        deadbolt_app::panel::SIZE,
        Env {
            system_dark: true,
            scale: 1.0,
        },
    );
    rt.poll = Some(|s, now, tx| s.poll(now, tx));
    rt.on_key = Some(|s, ev, tx| s.panel_key(ev, tx));
    rt.frame(0.0);
    settle(&mut rt, 0.5);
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

fn type_text(rt: &mut Runtime<App>, t: &str) {
    for c in t.chars() {
        tap(rt, Key::Text(c.to_string()));
    }
}

fn command(rt: &mut Runtime<App>, c: char) {
    let mods = Mods {
        cmd: true,
        ..Mods::default()
    };
    press(rt, Key::Command(c), mods);
}

fn rect(rt: &Runtime<App>, key: &str) -> Option<[f32; 4]> {
    rt.elements()
        .into_iter()
        .rfind(|e| e.key.as_deref() == Some(key))
        .map(|e| e.rect)
}

/// Where the rows' scroll shows them: its top and its fold.
fn viewport(rt: &Runtime<App>) -> (f32, f32) {
    let [_, y, _, h] = rect(rt, "actions-scroll").expect("the rows' scroll");
    (y, y + h)
}

/// Whether `key` shows whole between the rows' top and their fold, or not
/// at all: never cut by either.
fn whole_or_hidden(rt: &Runtime<App>, key: &str) -> bool {
    let Some([_, y, _, h]) = rect(rt, key) else {
        return true;
    };
    let (top, fold) = viewport(rt);
    (y >= top - 0.5 && y + h <= fold + 0.5) || y + h <= top + 0.5 || y >= fold - 0.5
}

/// Whether `key` shows whole between the rows' top and their fold.
fn whole(rt: &Runtime<App>, key: &str) -> bool {
    let (top, fold) = viewport(rt);
    rect(rt, key).is_some_and(|[_, y, _, h]| y >= top - 0.5 && y + h <= fold + 0.5)
}

const LABELS: [&str; 2] = ["actions-group-item", "actions-group-deadbolt"];

fn shown(rt: &Runtime<App>) -> Vec<Action> {
    palette::shown(&rt.state)
}

fn first(rt: &Runtime<App>) -> Option<Action> {
    shown(rt).first().copied()
}

/// ⌘K, then `query` typed into its search.
fn filter(rt: &mut Runtime<App>, query: &str) {
    command(rt, 'k');
    settle(rt, 0.05);
    type_text(rt, query);
}

fn close(rt: &mut Runtime<App>) {
    command(rt, 'k');
    assert_eq!(rt.state.nav.palette, None);
}

#[test]
fn command_k_centres_over_the_whole_window_and_a_press_beside_closes_it() {
    let mut rt = scene("vault");
    command(&mut rt, 'k');
    settle(&mut rt, 0.05);
    assert!(rt.state.palette_query.focused, "its search has the keys");
    assert!(!rt.state.search.focused);

    let [x, y, w, h] = rect(&rt, "actions").expect("the card");
    let centre = x + w / 2.0;
    assert!(
        (centre - SIZE.0 / 2.0).abs() < 1.0,
        "centred across the window, sidebar and page alike: {centre}"
    );
    assert!(
        (56.0..=80.0).contains(&y),
        "high in the window, clear of its toolbar: {y}"
    );
    assert!((420.0..=460.0).contains(&w), "palette-wide: {w}");
    assert!(
        y + h <= SIZE.1 - 23.0,
        "clear of the window's foot: {}",
        y + h
    );
    assert!(
        LABELS.iter().all(|l| whole(&rt, l)),
        "the default window shows where Deadbolt's own actions start"
    );
    let [sx, sy, sw, sh] = rect(&rt, "palette-over").expect("the scrim");
    assert_eq!(
        [sx, sy, sw, sh],
        [0.0, 0.0, SIZE.0, SIZE.1],
        "over everything"
    );

    // Every action is reachable: the rows scroll inside the card.
    let last = *palette::actions(&rt.state).last().unwrap();
    for _ in 0..palette::actions(&rt.state).len() {
        tap(&mut rt, Key::Down);
    }
    settle(&mut rt, 0.3);
    let row = rect(&rt, &format!("action-{}", last.key())).expect("the last row");
    let list = rect(&rt, "actions-scroll").expect("the rows' scroll");
    assert!(
        row[1] >= list[1] - 0.5 && row[1] + row[3] <= list[1] + list[3] + 0.5,
        "scrolled into view inside the rows, clear of the keys' bar: {row:?} in {list:?}"
    );

    // Typing goes back to the best match, scrolled back into view.
    type_text(&mut rt, "c");
    settle(&mut rt, 0.3);
    let best = rect(&rt, &format!("action-{}", first(&rt).unwrap().key())).unwrap();
    let list = rect(&rt, "actions-scroll").unwrap();
    assert!(
        best[1] >= list[1] - 0.5,
        "the best match shows: {best:?} in {list:?}"
    );
    tap(&mut rt, Key::Escape);

    // A press on the scrim beside the card closes it, keys back in the search.
    let (px, py) = (20.0, SIZE.1 - 20.0);
    rt.pointer_down(px, py);
    rt.pointer_up(px, py);
    settle(&mut rt, 0.05);
    assert_eq!(rt.state.nav.palette, None);
    assert!(rect(&rt, "palette-over").is_none());
    assert!(rt.state.search.focused);
}

/// At any height the rows open folded `PEEK` (24) into a row, or whole. As
/// ↓ walks them a group's label shows whole or not at all (stuck at the
/// top, or brought in whole at the fold); walking back up, the top holds a
/// stuck label whole, while the fold only scrolls things past under its
/// fade. The lit row always shows whole, clear of a label stuck over it.
#[test]
fn the_rows_fold_across_a_row_never_a_groups_label() {
    for height in [420.0, 540.0, 700.0, 1000.0] {
        let mut rt = scene_sized("vault", (SIZE.0, height));
        command(&mut rt, 'k');
        settle(&mut rt, 0.05);
        let [_, y, _, h] = rect(&rt, "actions").expect("the card");
        assert!(y >= 48.0, "{height}: clear of the toolbar: {y}");
        assert!(
            y + h <= height - 23.0,
            "{height}: clear of the foot: {}",
            y + h
        );

        let list = palette::actions(&rt.state);
        let rows: Vec<[f32; 4]> = list
            .iter()
            .filter_map(|a| rect(&rt, &format!("action-{}", a.key())))
            .collect();
        let (_, fold) = viewport(&rt);
        match rows
            .iter()
            .find(|r| r[1] < fold - 0.5 && r[1] + r[3] > fold + 0.5)
        {
            Some(cut) => assert!(
                (fold - cut[1] - 24.0).abs() < 1.0,
                "{height}: the fold peeks into a row: {}",
                fold - cut[1]
            ),
            None => assert!(
                rows.iter().all(|r| r[1] + r[3] <= fold + 0.5),
                "{height}: no fold, every row shows"
            ),
        }
        assert!(
            LABELS.iter().all(|l| whole_or_hidden(&rt, l)),
            "{height}: a label cut on opening"
        );

        let n = list.len();
        for down in std::iter::repeat_n(true, n).chain(std::iter::repeat_n(false, n)) {
            tap(&mut rt, if down { Key::Down } else { Key::Up });
            settle(&mut rt, 0.4);
            let at = rt.state.nav.palette.expect("still open");
            let (top, _) = viewport(&rt);
            for label in LABELS {
                let ok = if down {
                    whole_or_hidden(&rt, label)
                } else {
                    rect(&rt, label).is_none_or(|[_, y, _, h]| y >= top - 0.5 || y + h <= top + 0.5)
                };
                assert!(ok, "{height}: {label} cut with row {at} lit");
            }
            let lit = format!("action-{}", list[at].key());
            assert!(whole(&rt, &lit), "{height}: row {at} lit but not whole");
            let [_, lit_y, _, _] = rect(&rt, &lit).unwrap();
            for label in LABELS {
                if let Some([_, ly, _, lh]) = rect(&rt, label)
                    && (ly - top).abs() < 0.5
                    && ly + lh > top + 0.5
                {
                    assert!(
                        lit_y >= ly + lh - 0.5,
                        "{height}: row {at} lit under {label}, stuck at the top"
                    );
                }
            }
        }
        assert_eq!(rt.state.nav.palette, Some(0));
    }
}

#[test]
fn unfiltered_actions_group_the_items_and_the_window() {
    let mut rt = scene("vault");
    command(&mut rt, 'k');
    settle(&mut rt, 0.05);
    assert!(rect(&rt, "actions-group-item").is_some());
    assert!(rect(&rt, "actions-group-deadbolt").is_some());
    assert!(rect(&rt, "actions-context").is_some(), "the item, named");
    type_text(&mut rt, "co");
    assert!(
        rect(&rt, "actions-group-item").is_none(),
        "ranked, not grouped"
    );
    assert!(rect(&rt, "actions-context").is_some(), "still named");
    for _ in 0..2 {
        tap(&mut rt, Key::Backspace);
    }
    type_text(&mut rt, "lock");
    assert_eq!(shown(&rt), [Action::Lock]);
    assert!(
        rect(&rt, "actions-context").is_some(),
        "named while only Deadbolt's match, so the search never jumps"
    );
}

#[test]
fn typing_ranks_by_prefix_word_and_alias() {
    let mut rt = scene("vault");
    filter(&mut rt, "lo");
    assert_eq!(first(&rt), Some(Action::Lock), "prefix");
    close(&mut rt);

    filter(&mut rt, "USER");
    assert_eq!(first(&rt), Some(Action::Username), "a word, any case");
    close(&mut rt);

    filter(&mut rt, "eted");
    assert_eq!(first(&rt), Some(Action::Trash), "inside a word");
    close(&mut rt);

    for (alias, action) in [
        ("pw", Action::Copy),
        ("passwd", Action::Copy),
        ("totp", Action::Code),
        ("2fa", Action::Code),
        ("otp", Action::Code),
        ("trash", Action::Trash),
        ("bin", Action::Trash),
        ("tag", Action::FilterTag),
        ("prefs", Action::Settings),
        ("preferences", Action::Settings),
        ("star", Action::Favorite),
        ("remove", Action::Delete),
    ] {
        filter(&mut rt, alias);
        assert_eq!(first(&rt), Some(action), "{alias}");
        close(&mut rt);
    }
}

#[test]
fn enter_runs_the_filtered_row_and_typing_starts_over_at_the_top() {
    let mut rt = scene("vault");
    filter(&mut rt, "user");
    tap(&mut rt, Key::Enter);
    assert_eq!(rt.state.nav.palette, None);
    assert_eq!(
        rt.state.copy.as_ref().map(|c| c.field.as_str()),
        Some("username")
    );
    assert_eq!(rt.state.search.text, "", "the vault's search never saw it");

    // ↓ moves within what's filtered, not the full list.
    filter(&mut rt, "o");
    assert_eq!(shown(&rt)[..2], [Action::Open, Action::Code]);
    assert_ne!(palette::actions(&rt.state)[1], Action::Code);
    tap(&mut rt, Key::Down);
    tap(&mut rt, Key::Enter);
    assert_eq!(
        rt.state.copy.as_ref().map(|c| c.field.as_str()),
        Some("otp"),
        "the second filtered row, not the second action"
    );

    // Another letter goes back to the best.
    filter(&mut rt, "copy");
    assert_eq!(
        shown(&rt),
        [Action::Copy, Action::Username, Action::Code],
        "every Copy, shortest first"
    );
    tap(&mut rt, Key::Down);
    tap(&mut rt, Key::Down);
    assert_eq!(rt.state.nav.palette, Some(2));
    tap(&mut rt, Key::Down);
    assert_eq!(rt.state.nav.palette, Some(2), "clamped at the last");
    type_text(&mut rt, " ");
    assert_eq!(rt.state.nav.palette, Some(0));
    tap(&mut rt, Key::Down);
    tap(&mut rt, Key::Enter);
    assert_eq!(
        rt.state.copy.as_ref().map(|c| c.field.as_str()),
        Some("username")
    );

    // The keys are back in the vault's search: typing searches.
    type_text(&mut rt, "gi");
    assert_eq!(rt.state.search.text, "gi");
}

#[test]
fn nothing_matching_says_so_and_esc_clears_then_closes() {
    let mut rt = scene("vault");
    filter(&mut rt, "zzqx");
    assert!(shown(&rt).is_empty());
    assert!(whole(&rt, "actions-none"), "says so, unclipped");
    assert!(
        rect(&rt, "actions-context").is_some(),
        "the item stays named"
    );
    assert!(
        rect(&rt, "h-move").is_none() && rect(&rt, "h-run").is_none(),
        "no row to move to or run"
    );
    assert!(rect(&rt, "h-esc").is_some(), "Esc still clears");
    tap(&mut rt, Key::Enter);
    tap(&mut rt, Key::Up);
    assert!(rt.state.nav.palette.is_some(), "nothing to run, still open");
    assert!(rt.state.copy.is_none());

    tap(&mut rt, Key::Escape);
    assert!(rt.state.nav.palette.is_some());
    assert_eq!(rt.state.palette_query.text, "");
    assert!(rect(&rt, "actions-none").is_none());
    assert_eq!(shown(&rt), palette::actions(&rt.state));
    tap(&mut rt, Key::Escape);
    assert_eq!(rt.state.nav.palette, None);
    type_text(&mut rt, "gi");
    assert_eq!(
        rt.state.search.text, "gi",
        "the keys are back in the search"
    );
}

/// Opened from a field ⇥ moved into, closing goes back to that field, not
/// to the search as well.
#[test]
fn closing_from_a_field_returns_to_it() {
    let mut rt = scene("vault");
    tap(&mut rt, Key::Tab);
    assert!(rt.state.nav.field.is_some());
    command(&mut rt, 'k');
    tap(&mut rt, Key::Escape);
    assert_eq!(rt.state.nav.palette, None);
    assert!(rt.state.nav.field.is_some(), "still on the field");
    assert!(!rt.state.search.focused, "and not on the search too");

    // The card's search went with it, and no button behind took the keys:
    // ↵ copies the field.
    settle(&mut rt, 0.1);
    let focused = rt
        .elements()
        .into_iter()
        .find(|e| e.focused)
        .and_then(|e| e.key);
    assert_eq!(focused, None, "nothing behind the card took the keys");
    let field = rt.state.nav.field.clone().unwrap();
    tap(&mut rt, Key::Enter);
    assert_eq!(
        rt.state.copy.as_ref().map(|c| c.field.as_str()),
        Some(field.as_str()),
        "↵ copies the field"
    );
}

/// A menu's command (Edit Item, Settings…) taking the window closes the
/// card first rather than opening behind it.
#[test]
fn a_menus_command_closes_the_palette() {
    let mut rt = scene("vault");
    filter(&mut rt, "se");
    rt.update(|s, tx| s.from_menu(App::edit_selected, tx));
    settle(&mut rt, 0.05);
    assert_eq!(rt.state.nav.palette, None, "Edit Item closed it");
    assert!(rt.state.editing());
    assert_eq!(rt.state.palette_query.text, "");
    tap(&mut rt, Key::Escape);
    settle(&mut rt, 0.3);
    assert!(!rt.state.editing());

    filter(&mut rt, "se");
    rt.update(|s, _| s.open_settings());
    settle(&mut rt, 0.05);
    assert!(rt.state.settings_open());
    assert_eq!(rt.state.nav.palette, None, "Settings… closed it");
    assert!(!rt.state.palette_query.focused);
}

/// ↓ onto a group's last row shows that row whole even when a wheel had
/// scrolled it under the next group's label.
#[test]
fn down_onto_a_groups_last_row_shows_it_after_a_wheel() {
    let mut rt = scene_sized("vault", (SIZE.0, 420.0));
    command(&mut rt, 'k');
    settle(&mut rt, 0.05);
    let list = palette::actions(&rt.state);
    let delete = list.iter().position(|a| *a == Action::Delete).unwrap();
    for _ in 0..delete - 1 {
        tap(&mut rt, Key::Down);
    }
    rt.update(|_, tx| tx.scroll_to_instant("actions-scroll", 0.0, 10_000.0));
    settle(&mut rt, 0.1);
    assert!(!whole(&rt, "action-delete"), "the wheel scrolled it away");
    tap(&mut rt, Key::Down);
    settle(&mut rt, 0.4);
    assert_eq!(rt.state.nav.palette, Some(delete));
    assert!(whole(&rt, "action-delete"), "Delete… shows whole");
    let [_, y, _, _] = rect(&rt, "action-delete").unwrap();
    let (top, _) = viewport(&rt);
    for label in LABELS {
        if let Some([_, ly, _, lh]) = rect(&rt, label)
            && (ly - top).abs() < 0.5
        {
            assert!(y >= ly + lh - 0.5, "not under {label}");
        }
    }
}

/// Clearing what's typed after scrolling its matches goes back to the top:
/// the first group's label, then its first row, whole.
#[test]
fn clearing_a_scrolled_filter_goes_back_to_the_top() {
    let mut rt = scene_sized("vault", (SIZE.0, 420.0));
    filter(&mut rt, "e");
    for _ in 0..shown(&rt).len() {
        tap(&mut rt, Key::Down);
    }
    settle(&mut rt, 0.4);
    tap(&mut rt, Key::Escape);
    settle(&mut rt, 0.4);
    assert_eq!(rt.state.palette_query.text, "");
    let (top, _) = viewport(&rt);
    let [_, ly, _, lh] = rect(&rt, LABELS[0]).expect("Item's label");
    assert!((ly - top).abs() < 0.5, "Item's label at the top");
    let [_, y, _, _] = rect(&rt, "action-copy").unwrap();
    assert!(y >= ly + lh - 0.5, "Copy password whole under it: {y}");
}

/// Back from `Filter by tag…`, the row it was opened from shows whole.
#[test]
fn back_from_the_tags_shows_the_row_it_left() {
    let mut rt = scene_sized("vault", (SIZE.0, 420.0));
    command(&mut rt, 'k');
    settle(&mut rt, 0.05);
    let list = palette::actions(&rt.state);
    let tag = list.iter().position(|a| *a == Action::FilterTag).unwrap();
    for _ in 0..tag {
        tap(&mut rt, Key::Down);
    }
    settle(&mut rt, 0.4);
    tap(&mut rt, Key::Enter);
    settle(&mut rt, 0.1);
    assert!(rt.state.nav.palette_tags);
    tap(&mut rt, Key::Escape);
    settle(&mut rt, 0.4);
    assert!(!rt.state.nav.palette_tags);
    assert_eq!(rt.state.nav.palette, Some(tag));
    assert!(whole(&rt, "action-filter-tag"), "the lit row shows");
}

/// Security, Recently deleted and Settings take the item's place with no
/// field to focus: the keys go to them, not to a button behind the card.
#[test]
fn panes_opened_from_the_palette_keep_their_keys() {
    let mut rt = scene("vault");
    filter(&mut rt, "deleted");
    tap(&mut rt, Key::Enter);
    settle(&mut rt, 0.1);
    assert!(rt.state.trash_open());
    tap(&mut rt, Key::Enter);
    tap(&mut rt, Key::Text(" ".into()));
    settle(&mut rt, 0.1);
    assert!(rt.state.trash_open(), "still on Recently deleted");
    assert_eq!(
        rt.state.screen,
        deadbolt_app::model::Screen::Vault,
        "not locked"
    );
    let focused = rt
        .elements()
        .into_iter()
        .find(|e| e.focused)
        .and_then(|e| e.key);
    assert_eq!(focused, None, "nothing behind the card took the keys");
}

#[test]
fn letters_type_rather_than_open_the_site() {
    let mut rt = scene("vault");
    filter(&mut rt, "o");
    assert!(rt.take_url_requests().is_empty(), "O typed, didn't open");
    assert_eq!(rt.state.palette_query.text, "o");
    assert_eq!(first(&rt), Some(Action::Open));
    type_text(&mut rt, "pen");
    tap(&mut rt, Key::Enter);
    assert_eq!(
        rt.take_url_requests(),
        vec!["https://github.com".to_owned()]
    );

    // J and K type too.
    filter(&mut rt, "jk");
    assert_eq!(rt.state.palette_query.text, "jk");
    assert_eq!(rt.state.nav.palette, Some(0));
}

#[test]
fn chords_still_act_while_typing() {
    let mut rt = scene("vault");
    filter(&mut rt, "xyz");
    command(&mut rt, 'e');
    assert!(rt.state.editing(), "⌘E edits");
    assert_eq!(rt.state.nav.palette, None);
    tap(&mut rt, Key::Escape);
    settle(&mut rt, 0.3);

    filter(&mut rt, "xyz");
    press(
        &mut rt,
        Key::Enter,
        Mods {
            shift: true,
            ..Mods::default()
        },
    );
    assert_eq!(
        rt.state.copy.as_ref().map(|c| c.field.as_str()),
        Some("username"),
        "⇧↵"
    );

    // ⌘⌫ edits what's typed while there is some, and deletes once it's empty.
    let cmd = Mods {
        cmd: true,
        ..Mods::default()
    };
    filter(&mut rt, "xyz");
    press(&mut rt, Key::Backspace, cmd);
    assert!(rt.state.nav.palette.is_some(), "still open");
    assert_eq!(rt.state.palette_query.text, "", "what's typed is gone");
    assert!(rt.state.edit.delete.is_none(), "nothing deleted");
    press(&mut rt, Key::Backspace, cmd);
    assert!(rt.state.edit.delete.is_some(), "Delete… asks");
    assert_eq!(rt.state.nav.palette, None);
    tap(&mut rt, Key::Escape);
    settle(&mut rt, 0.3);

    // ⌘O opens the site while typing, as its row's keycap says.
    filter(&mut rt, "xyz");
    command(&mut rt, 'o');
    assert_eq!(
        rt.take_url_requests(),
        vec!["https://github.com".to_owned()]
    );
    assert_eq!(rt.state.nav.palette, None);

    // ⌘K toggles it shut mid-word; ⌘L locks from it.
    filter(&mut rt, "se");
    command(&mut rt, 'k');
    assert_eq!(rt.state.nav.palette, None);
    assert_eq!(rt.state.palette_query.text, "", "nothing left typed");
    let (daemon, jobs, _replies) = Daemon::scripted();
    rt.state.daemon = daemon;
    filter(&mut rt, "se");
    while jobs.try_recv().is_ok() {}
    command(&mut rt, 'l');
    assert_eq!(rt.state.nav.palette, None);
    assert!(
        std::iter::from_fn(|| jobs.try_recv().ok()).any(|j| matches!(j, Job::Lock)),
        "⌘L locks from it"
    );
}

#[test]
fn filter_by_tag_shares_the_card_and_steps_back_with_backspace() {
    let mut rt = scene("vault");
    filter(&mut rt, "tag");
    assert_eq!(first(&rt), Some(Action::FilterTag));
    tap(&mut rt, Key::Enter);
    settle(&mut rt, 0.05);
    assert!(rt.state.nav.palette_tags);
    assert!(rt.state.tag_filter.focused);
    let card = rect(&rt, "actions").expect("the same card");
    assert!((420.0..=460.0).contains(&card[2]), "as wide: {}", card[2]);

    // ⌫ with nothing typed steps back, the actions' search as it was.
    tap(&mut rt, Key::Backspace);
    assert!(!rt.state.nav.palette_tags);
    assert!(rt.state.nav.palette.is_some());
    assert_eq!(rt.state.palette_query.text, "tag");

    tap(&mut rt, Key::Enter);
    // ⇧⇥ stays in the card.
    press(
        &mut rt,
        Key::Tab,
        Mods {
            shift: true,
            ..Mods::default()
        },
    );
    settle(&mut rt, 0.05);
    assert!(rt.state.tag_filter.focused);
    type_text(&mut rt, "zzz");
    assert_eq!(rt.state.tag_filter.text, "zzz");
    assert_eq!(
        rt.state.search.text, "",
        "nothing reached the vault's search"
    );
    let [_, ny, _, nh] = rect(&rt, "palette-tag-none").expect("says so");
    let [_, sy, _, sh] = rect(&rt, "palette-tag-scroll").expect("the rows' scroll");
    assert!(ny >= sy - 0.5 && ny + nh <= sy + sh + 0.5, "unclipped");
    assert!(
        rect(&rt, "h-move").is_none() && rect(&rt, "h-esc").is_some(),
        "only Esc, which steps back"
    );
    for _ in 0..3 {
        tap(&mut rt, Key::Backspace);
    }
    type_text(&mut rt, "infra");
    tap(&mut rt, Key::Enter);
    assert_eq!(rt.state.nav.palette, None);
    assert_eq!(rt.state.search.text, "#work/infra ");
}

#[test]
fn the_quick_panels_palette_is_compact_and_filters_too() {
    let mut rt = quick_panel("empty");
    command(&mut rt, 'k');
    settle(&mut rt, 0.05);
    let [_, _, w, _] = rect(&rt, "actions").expect("the card");
    assert!(w <= 320.0, "compact: {w}");
    assert!(
        rect(&rt, "actions-hints").is_none(),
        "its footer has the keys"
    );
    let [ox, oy, ow, oh] = rect(&rt, "over").expect("a scrim over the panel");
    let [cx, cy, cw, ch] = rect(&rt, "card").expect("the panel's card");
    assert_eq!([ox, oy, ow, oh], [cx, cy, cw, ch], "the card's own");
    assert!(rt.state.palette_query.focused);

    type_text(&mut rt, "deadbolt");
    assert_eq!(shown(&rt), [Action::Window]);
    tap(&mut rt, Key::Escape);
    assert!(rt.state.nav.palette.is_some(), "Esc clears first");
    tap(&mut rt, Key::Escape);
    assert_eq!(rt.state.nav.palette, None);
    assert_eq!(
        rt.state.panel_phase(),
        Some(deadbolt_app::panel::Phase::Open),
        "the panel stays"
    );
}
