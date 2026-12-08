//! `Filter by tag…` inside `⌘K`: narrows the vault's tags and parent prefixes
//! with item counts (one starting with what's typed first, then one with a
//! part that does, then the rest), then writes `#<tag> ` into the search.
//! It's the actions' card with tags for rows; Esc, or ⌫ and ← with nothing
//! typed, step back to the actions.

use deadbolt_core::tag::{fold_tag, tag_counts};
use rune::{El, Key, KeyEvent, Tx, col, text};
use rune_kit::{Kit, TextInput};

use super::view::{
    Line, Shell, TAGS_SCROLL, card, context, keys, lead, none, row_shell, rows_bound, search,
};
use crate::keys::{chord, plain};
use crate::model::App;
use crate::view::{hint, tnum};

/// Tags and parent prefixes in the vault matching `s.tag_filter`, with
/// counts, best first.
pub fn matching_tags(s: &App) -> Vec<(String, usize)> {
    let needle = fold_tag(s.tag_filter.text.trim().trim_start_matches('#'));
    ranked(
        &needle,
        tag_counts(s.items.iter().map(|i| i.tags.iter().map(String::as_str))),
    )
}

/// The `tags` (in their order) that hold `needle`, already folded: one
/// starting with it first (`wo` → work), then one with a part that does
/// (`aws` → work/aws), then one holding it anywhere, each tier in order.
fn ranked(needle: &str, tags: Vec<(String, usize)>) -> Vec<(String, usize)> {
    if needle.is_empty() {
        return tags;
    }
    let mut found: Vec<(u8, (String, usize))> = tags
        .into_iter()
        .filter_map(|(tag, n)| {
            let folded = fold_tag(&tag);
            let tier = if folded.starts_with(needle) {
                0
            } else if folded.split('/').any(|part| part.starts_with(needle)) {
                1
            } else if folded.contains(needle) {
                2
            } else {
                return None;
            };
            Some((tier, (tag, n)))
        })
        .collect();
    found.sort_by_key(|(tier, _)| *tier);
    found.into_iter().map(|(_, tag)| tag).collect()
}

impl App {
    pub fn open_tag_palette(&mut self) {
        self.nav.palette.get_or_insert(0);
        self.nav.palette_tags = true;
        self.nav.tag_row = 0;
        self.nav.sheet = false;
        self.tag_filter.clear();
        self.tag_filter.focused = true;
        self.palette_query.focused = false;
        self.search.focused = false;
    }

    /// What's typed changed: back to the best tag, at the top.
    pub fn palette_tags_filtered(&mut self, tx: &mut Tx) {
        self.nav.tag_row = 0;
        tx.scroll_to_instant(TAGS_SCROLL, 0.0, 0.0);
    }

    /// Back from the tags to the actions, their search as it was, with the
    /// row it was opened from in view.
    fn palette_tags_back(&mut self, tx: &mut Tx) {
        self.nav.palette_tags = false;
        self.tag_filter.clear();
        self.tag_filter.focused = false;
        self.palette_query.focused = true;
        let list = super::shown(self);
        if let Some(a) = list.get(self.nav.palette.unwrap_or(0)) {
            tx.scroll_into_view(format!("action-{}", a.key()));
        }
    }

    /// Keys in `⌘K`'s tag picker (`true` when handled, `false` to let the
    /// filter input edit text).
    pub(crate) fn palette_tags_key(&mut self, ev: &KeyEvent, tx: &mut Tx) -> bool {
        // A key queued behind the one that stepped back, before focus moved
        // to the actions' search, is theirs.
        if !self.nav.palette_tags {
            return self.palette_window_key(ev, tx);
        }
        if chord(ev, 'k') {
            self.dismiss_palette(tx);
            return true;
        }
        if chord(ev, 'l') {
            tx.blur();
            self.close_palette();
            self.lock();
            return true;
        }
        let empty = self.tag_filter.text.is_empty();
        if ev.key == Key::Escape
            || (empty && plain(ev) && matches!(ev.key, Key::Backspace | Key::Left))
        {
            self.palette_tags_back(tx);
            return true;
        }
        let found = matching_tags(self);
        let last = found.len().saturating_sub(1);
        let at = self.nav.tag_row.min(last);
        match ev.key {
            Key::Up | Key::Down if plain(ev) && !found.is_empty() => {
                let by = if ev.key == Key::Down { 1 } else { -1 };
                let next = (at as isize + by).clamp(0, last as isize) as usize;
                self.nav.tag_row = next;
                tx.scroll_into_view(format!("palette-tag-{}", found[next].0));
                true
            }
            Key::Up | Key::Down if plain(ev) => true,
            // The card keeps the keys: ⇥ and ⇧⇥ go nowhere behind it.
            Key::Tab => true,
            Key::Enter if plain(ev) => {
                if let Some((tag, _)) = found.get(at) {
                    let tag = tag.clone();
                    self.close_palette();
                    self.filter_by_tag(&tag, tx);
                }
                true
            }
            _ => false,
        }
    }

    /// The tag picker's keys when they reach the window rather than its
    /// search: it takes every key, and one that would type types there.
    pub(crate) fn palette_tags_window_key(&mut self, ev: &KeyEvent, tx: &mut Tx) -> bool {
        if self.palette_tags_key(ev, tx) || !self.nav.palette_tags {
            return true;
        }
        if super::type_into(&mut self.tag_filter, ev) {
            self.palette_tags_filtered(tx);
        }
        self.tag_filter.focused = true;
        true
    }
}

pub fn view(s: &App, k: &Kit, window: Option<f32>) -> El {
    let compact = s.panel.is_some();
    let found = matching_tags(s);
    let active = s.nav.tag_row.min(found.len().saturating_sub(1));
    let input = TextInput::new(&s.tag_filter)
        .placeholder("Search tags…")
        .on_edit(|s: &mut App| &mut s.tag_filter)
        .on_change(|s: &mut App, tx| s.palette_tags_filtered(tx))
        .on_key(|s: &mut App, ev, tx| s.palette_tags_key(ev, tx))
        .active_descendant(found.get(active).map(|(t, _)| format!("palette-tag-{t}")))
        .trailing(context(k, "palette-tag-context", "Filter by tag".into()))
        .label("Filter tags");
    let search = search(input, compact, k).key("palette-tag-filter");

    let mut rows = col()
        .key("palette-tag-rows")
        .role("listbox")
        .label("Tags")
        .gap(1.0);
    for (i, (tag, count)) in found.iter().enumerate() {
        let chosen = tag.clone();
        rows = rows.child(
            row_shell(format!("palette-tag-{tag}"), i == active, k)
                .label(format!("#{tag}, {count}"))
                .on_hover(move |s: &mut App| s.nav.tag_row = i)
                .on_press_tx(move |s: &mut App, tx| {
                    s.close_palette();
                    s.filter_by_tag(&chosen, tx);
                })
                .child(
                    text(format!("#{tag}"))
                        .font(k.ty.ui)
                        .color(k.c.text_base)
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0)
                        .truncate(),
                )
                .child(
                    text(count.to_string())
                        .font(tnum(k.ty.small))
                        .color(k.c.text_faint),
                ),
        );
    }
    if found.is_empty() {
        let typed = s.tag_filter.text.trim();
        rows = rows.child(none(
            k,
            "palette-tag-none",
            format!("No tags match “{typed}”"),
            compact,
            "Back",
        ));
    }

    let lines: Vec<Line> = (0..found.len()).map(Line::Row).collect();
    card(
        k,
        Shell {
            label: "Filter by tag",
            scroll: TAGS_SCROLL,
            search,
            rows,
            lead: lead(&lines),
            bound: rows_bound(s, window, &lines),
            hints: keys(
                k,
                !found.is_empty(),
                "Filter",
                hint(k, "h-esc", &["esc"], "Back"),
            ),
            compact,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::ranked;

    fn tags(names: &[&str]) -> Vec<(String, usize)> {
        names.iter().map(|n| ((*n).to_owned(), 1)).collect()
    }

    fn names(found: Vec<(String, usize)>) -> Vec<String> {
        found.into_iter().map(|(t, _)| t).collect()
    }

    #[test]
    fn a_start_beats_a_parts_start_beats_anywhere() {
        let all = tags(&["banking", "dev", "work", "work/aws", "zaws"]);
        assert_eq!(
            names(ranked("a", all.clone())),
            ["work/aws", "banking", "zaws"]
        );
        assert_eq!(names(ranked("aws", all.clone())), ["work/aws", "zaws"]);
        assert_eq!(
            names(ranked("w", all.clone())),
            ["work", "work/aws", "zaws"]
        );
        assert_eq!(
            names(ranked("", all.clone())).len(),
            5,
            "nothing typed: all"
        );
        assert!(ranked("qq", all).is_empty());
    }
}
