//! ⌘K's card, and the shell `Filter by tag…` shares: a search on top, the
//! rows under a hairline (grouped by what they act on until something is
//! typed, then best match first), and a quiet bar of keys at the foot. The
//! window's is wide and centred over it (`vault::over`); the quick panel's
//! is narrow, without the groups or the bar its own footer already gives.

use rune::{Color, El, TextStyle, col, el, row, text};
use rune_kit::{Kit, TextInput};

use super::{Action, shown};
use crate::model::App;
use crate::view::{hint, scroll_col};

/// The card's width in the window, and in the quick panel.
const WIDE: f32 = 448.0;
const COMPACT: f32 = 300.0;
const RADIUS: f32 = 14.0;
/// The rows' inset from the card's edge: with `ROW_RADIUS` their corners
/// are concentric with the card's.
const PAD: f32 = 6.0;
const ROW_RADIUS: f32 = RADIUS - PAD;
pub(super) const ROW_H: f32 = 34.0;
/// The padding a plain field keeps at its end (rune-kit's field metrics).
const FIELD_END: f32 = 8.0;
/// A group's quiet label: small capitals, tracked out.
const SECTION: TextStyle = TextStyle::new(10.5, 600.0).lh(14.0).tracking(0.04);

/// What the shell of a ⌘K card needs.
pub(super) struct Shell {
    pub label: &'static str,
    /// The rows' scroll's key: each card keeps its own place.
    pub scroll: &'static str,
    /// The search, built (`search`).
    pub search: El,
    pub rows: El,
    /// The keys at the foot; the quick panel draws none.
    pub hints: Vec<El>,
    pub compact: bool,
}

/// The card: the search, a hairline, the rows (scrolling past a bound, so
/// a short window never clips them) and the keys.
pub(super) fn card(k: &Kit, shell: Shell) -> El {
    let rows_max = if shell.compact { 216.0 } else { 360.0 };
    let card = col()
        .key("actions")
        .role("dialog")
        .label(shell.label)
        .w(if shell.compact { COMPACT } else { WIDE })
        .shrink()
        .min_h(0.0)
        .radius(RADIUS)
        .continuous_corners()
        .fill(k.c.surface_raised)
        .border(0.5, k.c.border_weak)
        // A press on the card's chrome leaves its search with the keys.
        .preserve_focus_on_press(true)
        .child(
            // The chip at the search's end lines up with the rows' keycaps,
            // 16 in (`PAD` and a row's 10), past the 8 the field keeps.
            row()
                .key("actions-head")
                .w_full()
                .pl(PAD)
                .pr(PAD + 10.0 - FIELD_END)
                .center_y()
                .child(shell.search.grow(1.0)),
        )
        .child(rule(k, "actions-rule"))
        .child(
            scroll_col(shell.scroll)
                .w_full()
                .max_h(rows_max)
                .shrink()
                .min_h(0.0)
                .preserve_focus_on_press(true)
                .child(shell.rows.w_full().padding(PAD)),
        )
        .children((!shell.compact && !shell.hints.is_empty()).then(|| {
            col()
                .key("actions-foot")
                .w_full()
                .child(rule(k, "actions-foot-rule"))
                .child(
                    row()
                        .key("actions-hints")
                        .w_full()
                        .h(32.0)
                        .px(16.0)
                        .gap(16.0)
                        .center_y()
                        .corners([0.0, 0.0, RADIUS, RADIUS])
                        .continuous_corners()
                        .fill(k.c.text_base.alpha(if k.dark { 0.02 } else { 0.025 }))
                        .children(shell.hints),
                )
        }));
    k.elevate(card, &k.elevation.overlay)
}

/// The card's search: plain, a magnifier, the text a size up from the rows.
pub(super) fn search(input: TextInput, compact: bool, k: &Kit) -> El {
    input
        .plain()
        .leading_icon(k.glyph.search)
        .leading_icon_size(15.0)
        .text_style(k.ty.body)
        .height(if compact { 40.0 } else { 46.0 })
        .width(None)
        .build(k)
}

/// A quiet tag at the search's end naming what the card acts on.
pub(super) fn context(k: &Kit, key: &str, words: String) -> El {
    row()
        .key(key)
        .max_w(160.0)
        .h(20.0)
        .px(7.0)
        .radius(5.0)
        .continuous_corners()
        .center_y()
        .fill(crate::view::keycap::fill(k))
        .border(0.5, k.c.border_weak)
        .child(
            text(words)
                .font(k.ty.small_medium)
                .color(k.c.text_muted)
                .shrink()
                .min_w(0.0)
                .truncate(),
        )
}

/// The lit row's fill, or none: the text colour at a low alpha, one
/// neutral step up from the card in either appearance.
pub(super) fn lit(k: &Kit, on: bool) -> Color {
    if on {
        k.c.text_base.alpha(if k.dark { 0.09 } else { 0.06 })
    } else {
        Color::TRANSPARENT
    }
}

/// A row's shape: full width, `ROW_H` tall, its corners concentric.
pub(super) fn row_shell(key: String, on: bool, k: &Kit) -> El {
    row()
        .key(key)
        .role("option")
        .w_full()
        .h(ROW_H)
        .px(10.0)
        .gap(10.0)
        .radius(ROW_RADIUS)
        .continuous_corners()
        .center_y()
        .focus_selected(on)
        .fill(lit(k, on))
}

/// Nothing matches: says what was typed, and, where no bar of keys shows
/// (the quick panel), what Esc does about it.
pub(super) fn none(k: &Kit, key: &str, words: String, compact: bool, esc: &str) -> El {
    let width = if compact { COMPACT } else { WIDE };
    col()
        .key(key)
        .w_full()
        .py(20.0)
        .gap(8.0)
        .items_center()
        .child(
            text(words)
                .font(k.ty.ui)
                .color(k.c.text_muted)
                .max_w(width - 48.0)
                .truncate(),
        )
        .children(compact.then(|| hint(k, "none-esc", &["esc"], esc)))
}

fn rule(k: &Kit, key: &str) -> El {
    el().key(key).w_full().h(0.5).fill(k.c.border_weak)
}

/// ⌘K's actions, over whatever has the window, or its tag picker.
pub fn view(s: &App, k: &Kit) -> Option<El> {
    s.nav.palette?;
    if s.nav.palette_tags {
        return Some(super::tags::view(s, k));
    }
    Some(actions(s, k))
}

fn actions(s: &App, k: &Kit) -> El {
    let compact = s.panel.is_some();
    let list = shown(s);
    let at = s.nav.palette.unwrap_or(0).min(list.len().saturating_sub(1));
    let query = s.palette_query.text.trim();

    let mut input = TextInput::new(&s.palette_query)
        .placeholder("Search actions…")
        .on_edit(|s: &mut App| &mut s.palette_query)
        .on_change(|s: &mut App, tx| s.palette_filtered(tx))
        .on_key(|s: &mut App, ev, tx| s.palette_key(ev, tx))
        .active_descendant(list.get(at).map(|a| format!("action-{}", a.key())));
    // The item the item's actions act on, named at the search's end.
    let item = s
        .selected_item()
        .filter(|_| !compact && list.iter().any(|a| a.on_item()));
    if let Some(item) = item {
        input = input.trailing(context(k, "actions-context", item.label.clone()));
    }
    let search = search(input.label("Search actions"), compact, k).key("palette-query");

    // Grouped while nothing's typed and both groups show; ranked otherwise.
    let grouped = !compact
        && query.is_empty()
        && list.iter().any(|a| a.on_item())
        && list.iter().any(|a| !a.on_item());
    let mut rows = col()
        .key("actions-rows")
        .role("listbox")
        .label("Actions")
        .gap(1.0);
    let item_name = s.selected_item().map_or("Item", |i| i.label.as_str());
    let mut group = None;
    for (i, &a) in list.iter().enumerate() {
        if grouped && group != Some(a.on_item()) {
            group = Some(a.on_item());
            rows = rows.child(if a.on_item() {
                heading(k, "actions-group-item", i > 0, item_name)
            } else {
                heading(k, "actions-group-deadbolt", i > 0, "Deadbolt")
            });
        }
        rows = rows.child(action_row(s, k, a, i == at));
    }
    if list.is_empty() {
        rows = rows.child(none(
            k,
            "actions-none",
            format!("No actions match “{query}”"),
            compact,
            "Clear search",
        ));
    }

    let hints = vec![
        hint(k, "h-move", &["↑", "↓"], "Navigate"),
        hint(k, "h-run", &["↵"], "Run"),
        hint(
            k,
            "h-esc",
            &["esc"],
            if s.palette_query.text.is_empty() {
                "Close"
            } else {
                "Clear"
            },
        ),
    ];
    card(
        k,
        Shell {
            label: "Actions",
            scroll: "actions-scroll",
            search,
            rows,
            hints,
            compact,
        },
    )
}

/// A group's quiet label: the item's name over its actions, then Deadbolt.
fn heading(k: &Kit, key: &str, later: bool, words: &str) -> El {
    row()
        .key(key)
        .w_full()
        .h(24.0)
        .px(10.0)
        .pt(4.0)
        .mt(if later { 4.0 } else { 0.0 })
        .center_y()
        .child(
            text(words.to_uppercase())
                .font(SECTION)
                .color(k.c.text_faint)
                .truncate(),
        )
}

fn action_row(s: &App, k: &Kit, a: Action, on: bool) -> El {
    let words = super::label(s, a);
    let danger = a == Action::Delete;
    let ink = if danger { k.c.danger.fg } else { k.c.text_base };
    row_shell(format!("action-{}", a.key()), on, k)
        .label(words.clone())
        .on_press_tx(move |s: &mut App, tx| s.run(a, tx))
        .child(
            text(words)
                .font(k.ty.ui)
                .color(ink)
                .grow(1.0)
                .shrink()
                .min_w(0.0)
                .truncate(),
        )
        .children((!a.keys().is_empty()).then(|| crate::view::keycap::keys(k, a.keys())))
}
