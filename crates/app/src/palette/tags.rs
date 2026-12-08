//! `Filter by tag…` inside `⌘K`: narrows the vault's tags and parent prefixes
//! with item counts, then writes `#<tag> ` into the search. It's the actions'
//! card with tags for rows; Esc, or ⌫ and ← with nothing typed, step back
//! to the actions.

use deadbolt_core::tag::{fold_tag, tag_counts};
use rune::{El, Key, KeyEvent, Tx, col, text};
use rune_kit::{Kit, TextInput};

use super::view::{Shell, card, context, none, row_shell, search};
use crate::keys::{chord, plain};
use crate::model::App;
use crate::view::{hint, tnum};

/// Tags and parent prefixes in the vault matching `s.tag_filter`, with counts.
pub fn matching_tags(s: &App) -> Vec<(String, usize)> {
    let needle = fold_tag(s.tag_filter.text.trim().trim_start_matches('#'));
    tag_counts(s.items.iter().map(|i| i.tags.iter().map(String::as_str)))
        .into_iter()
        .filter(|(tag, _)| needle.is_empty() || fold_tag(tag).contains(&needle))
        .collect()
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

    /// What's typed changed: back to the first tag, scrolled to.
    pub fn palette_tags_filtered(&mut self, tx: &mut Tx) {
        self.nav.tag_row = 0;
        if let Some((tag, _)) = matching_tags(self).first() {
            tx.scroll_into_view(format!("palette-tag-{tag}"));
        }
    }

    /// Back from the tags to the actions, their search as it was.
    fn palette_tags_back(&mut self) {
        self.nav.palette_tags = false;
        self.tag_filter.clear();
        self.tag_filter.focused = false;
        self.palette_query.focused = true;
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
            self.dismiss_palette();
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
            self.palette_tags_back();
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

pub fn view(s: &App, k: &Kit) -> El {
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

    let hints = vec![
        hint(k, "h-move", &["↑", "↓"], "Navigate"),
        hint(k, "h-run", &["↵"], "Filter"),
        hint(k, "h-esc", &["esc"], "Back"),
    ];
    card(
        k,
        Shell {
            label: "Filter by tag",
            scroll: "palette-tag-scroll",
            search,
            rows,
            hints,
            compact,
        },
    )
}
