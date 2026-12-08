//! ⌘K's card, and the shell `Filter by tag…` shares: a search on top, the
//! rows under a hairline (grouped by what they act on until something is
//! typed, then best match first), and a quiet bar of keys at the foot. The
//! window's is wide and centred over it (`vault::over`), as far down as the
//! window's height allows (`top`), its rows running to a fold that crosses
//! a row, never a group's label (`fold`); the quick panel's is narrow,
//! without the groups or the bar its own footer already gives.

use rune::{Color, El, ScrollFade, TextStyle, col, el, row, text};
use rune_kit::{Kit, TextInput};

use super::{Action, actions as all_actions, grouped, heading_key, shown, two_groups};
use crate::model::App;
use crate::view::{LIST_EDGE, hint, scroll_col};

/// The actions' and the tags' scrolls' keys: each card keeps its own place.
pub(super) const ACTIONS_SCROLL: &str = "actions-scroll";
pub(super) const TAGS_SCROLL: &str = "palette-tag-scroll";
/// The card's width in the window, and in the quick panel.
const WIDE: f32 = 448.0;
const COMPACT: f32 = 300.0;
const RADIUS: f32 = 14.0;
/// The rows' inset from the card's edge: with `ROW_RADIUS` their corners
/// are concentric with the card's.
const PAD: f32 = 6.0;
const ROW_RADIUS: f32 = RADIUS - PAD;
pub(super) const ROW_H: f32 = 34.0;
/// Between rows.
const GAP: f32 = 1.0;
/// A group's label, its words in its lower 20: the rows' top padding and
/// more above them, so a label stuck to the top shows where the first rests.
const HEADING_H: f32 = 30.0;
const HEADING_PAD: f32 = HEADING_H - 20.0;
/// The window's search and its bar of keys, each with its hairline.
const HEAD_H: f32 = 46.0 + 0.5;
const FOOT_H: f32 = 32.0 + 0.5;
/// The rows' bound in the quick panel, whose five never reach it.
const COMPACT_ROWS: f32 = 216.0;
/// What the window's card leaves under it (`vault::over`'s foot).
const BOTTOM: f32 = 24.0;
/// How much of the next row shows at the rows' fold: as deep as the fade
/// over it, so its words fade out there. A row the keys move to keeps as
/// much from either edge, clear of the fade.
const PEEK: f32 = LIST_EDGE;
/// The padding a plain field keeps at its end (rune-kit's field metrics).
const FIELD_END: f32 = 8.0;
/// A group's quiet label: small capitals, tracked out.
const SECTION: TextStyle = TextStyle::new(10.5, 600.0).lh(14.0).tracking(0.04);

/// One line of a card's rows, top to bottom, for drawing and measuring alike.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Line {
    /// A group's label: the item's actions', or Deadbolt's.
    Heading { on_item: bool },
    /// The `n`th row.
    Row(usize),
}

/// `list`'s lines: a label before each group while `grouped`, then its rows.
pub(super) fn lines(list: &[Action], grouped: bool) -> Vec<Line> {
    let mut out = Vec::with_capacity(list.len() + 2);
    let mut group = None;
    for (i, a) in list.iter().enumerate() {
        if grouped && group != Some(a.on_item()) {
            group = Some(a.on_item());
            out.push(Line::Heading {
                on_item: a.on_item(),
            });
        }
        out.push(Line::Row(i));
    }
    out
}

/// The rows' top padding: none over a label, which has its own.
pub(super) fn lead(lines: &[Line]) -> f32 {
    match lines.first() {
        Some(Line::Heading { .. }) => 0.0,
        _ => PAD,
    }
}

/// Where each row starts down the rows' scroll, and how tall they are in
/// all: `lead` and `PAD` above and below them, `GAP` between.
pub(super) fn measure(lines: &[Line]) -> (Vec<f32>, f32) {
    let mut y = lead(lines);
    let mut tops = Vec::with_capacity(lines.len());
    for (i, line) in lines.iter().enumerate() {
        if i > 0 {
            y += GAP;
        }
        match *line {
            Line::Heading { .. } => y += HEADING_H,
            Line::Row(_) => {
                tops.push(y);
                y += ROW_H;
            }
        }
    }
    (tops, y + PAD)
}

/// How far rows `height` tall run before they scroll, given `room`: all
/// of them when they fit, else `PEEK` into the last row that starts in
/// the room, so the fold always crosses a row's top (never a group's label,
/// half cut) and the fade there says there's more.
pub(super) fn fold(tops: &[f32], height: f32, room: f32) -> f32 {
    if height <= room {
        return height;
    }
    tops.iter()
        .rev()
        .map(|top| top + PEEK)
        .find(|&f| f <= room)
        .unwrap_or(room)
        .max(0.0)
}

/// How far down a window `height` tall ⌘K's card starts: two fifths of
/// the room its every action would leave, but at least 12% of the way down
/// (clear of the toolbar; the smallest window keeps its sixth row whole) and
/// never past 160. It counts every action,
/// not what's typed, so its top stays put as typing shortens it and when
/// `Filter by tag…` takes the card.
pub fn top(s: &App, height: f32) -> f32 {
    let list = all_actions(s);
    let (_, rows) = measure(&lines(&list, two_groups(&list)));
    let card = HEAD_H + rows + FOOT_H;
    ((height - card) * 0.4)
        .max(height * 0.12)
        .clamp(48.0, 160.0)
        .round()
}

/// How far the window's rows run before they scroll, the card `top` down
/// a window `height` tall: all the room there is when there are none (what
/// says nothing matches takes it); the quick panel's (`None`) have a fixed
/// bound.
pub(super) fn rows_bound(s: &App, window: Option<f32>, lines: &[Line]) -> f32 {
    let Some(height) = window else {
        return COMPACT_ROWS;
    };
    let room = height - top(s, height) - BOTTOM - HEAD_H - FOOT_H;
    if lines.is_empty() {
        return room.max(0.0);
    }
    let (tops, rows) = measure(lines);
    fold(&tops, rows, room)
}

/// What the shell of a ⌘K card needs.
pub(super) struct Shell {
    pub label: &'static str,
    /// The rows' scroll's key: each card keeps its own place.
    pub scroll: &'static str,
    /// The search, built (`search`).
    pub search: El,
    pub rows: El,
    /// The rows' top padding (`lead`), and how far they run before they
    /// scroll (`rows_bound`).
    pub lead: f32,
    pub bound: f32,
    /// The keys at the foot; the quick panel draws none.
    pub hints: Vec<El>,
    pub compact: bool,
}

/// The card: the search, a hairline, the rows (scrolling past their bound,
/// so a short window never clips them) and the keys.
pub(super) fn card(k: &Kit, shell: Shell) -> El {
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
                // Rows fade under the group's label stuck at the top too.
                .scroll_fade(ScrollFade::strength(LIST_EDGE).below_sticky())
                .scroll_margin(PEEK)
                .w_full()
                .max_h(shell.bound)
                .shrink()
                .min_h(0.0)
                .preserve_focus_on_press(true)
                .child(shell.rows.w_full().px(PAD).pb(PAD).pt(shell.lead)),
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

/// The card's search: plain, a magnifier, the text a size up from the rows,
/// filtering the list its arrows move through.
pub(super) fn search(input: TextInput, compact: bool, k: &Kit) -> El {
    input
        .auto_complete(rune::AutoComplete::List)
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
        .role("status")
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

/// ⌘K's actions, over whatever has the window, or its tag picker. In the
/// window (`window` its height) the rows fold to fit under `top`.
pub fn view(s: &App, k: &Kit, window: Option<f32>) -> Option<El> {
    s.nav.palette?;
    if s.nav.palette_tags {
        return Some(super::tags::view(s, k, window));
    }
    Some(actions(s, k, window))
}

fn actions(s: &App, k: &Kit, window: Option<f32>) -> El {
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
    // The item the item's actions act on, named at the search's end: there
    // whatever's typed, even when none of them match, so the search never
    // jumps as it narrows.
    let item = s
        .selected_item()
        .filter(|_| !compact && all_actions(s).iter().any(|a| a.on_item()));
    if let Some(item) = item {
        input = input.trailing(context(k, "actions-context", item.label.clone()));
    }
    let search = search(input.label("Search actions"), compact, k).key("palette-query");

    // Grouped while nothing's typed and both groups show; ranked otherwise.
    // The chip names the item, so its group's label just says what kind.
    let lines = lines(&list, grouped(s, &list));
    let mut rows = col()
        .key("actions-rows")
        .role("listbox")
        .label("Actions")
        .gap(GAP);
    for line in &lines {
        rows = rows.child(match *line {
            Line::Heading { on_item } => heading(
                k,
                heading_key(on_item),
                if on_item { "Item" } else { "Deadbolt" },
            ),
            Line::Row(i) => action_row(s, k, list[i], i == at),
        });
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

    let esc = hint(
        k,
        "h-esc",
        &["esc"],
        if s.palette_query.text.is_empty() {
            "Close"
        } else {
            "Clear"
        },
    );
    card(
        k,
        Shell {
            label: "Actions",
            scroll: ACTIONS_SCROLL,
            search,
            rows,
            lead: lead(&lines),
            bound: rows_bound(s, window, &lines),
            hints: keys(k, !list.is_empty(), "Run", esc),
            compact,
        },
    )
}

/// The bar's keys: ↑↓ and ↵ (doing `run`) while there's a row for them,
/// and Esc always.
pub(super) fn keys(k: &Kit, rows: bool, run: &str, esc: El) -> Vec<El> {
    let mut keys = Vec::with_capacity(3);
    if rows {
        keys.push(hint(k, "h-move", &["↑", "↓"], "Navigate"));
        keys.push(hint(k, "h-run", &["↵"], run));
    }
    keys.push(esc);
    keys
}

/// A group's quiet label: Item over the item's actions, then Deadbolt.
/// Scrolled to the top it stays there over its rows, until the next
/// group's rises over it, its words fading out on the way.
fn heading(k: &Kit, key: &str, words: &str) -> El {
    row()
        .key(key)
        .w_full()
        .h(HEADING_H)
        .px(10.0)
        .pt(HEADING_PAD)
        .fill(k.c.surface_raised)
        .sticky_top(0.0)
        .stuck_fade(HEADING_H, 16.0)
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
