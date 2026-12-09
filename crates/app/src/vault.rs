//! The open vault, Hex's shape: a rail of sections down the left (Items,
//! Recently Deleted, Activity, and Settings at its foot over Lock), and the
//! section beside it in the inset card. Items is search first: the search in
//! the toolbar, the favorites and recent items under it until something is
//! typed, and the item's page beside them (`page`). The other sections fill
//! the card.
//!
//! Motion: none for a selection. A search replaces the list at once, and any
//! new selection (search, arrows, a click) moves the highlight to its row
//! and replaces the item's page on the same frame, so holding an arrow keeps
//! up with the key repeat.

pub mod page;

use std::borrow::Cow;
use std::hash::{Hash, Hasher};
use std::rc::Rc;

use deadbolt_proto::daemon::{ItemInfo, noun};
use rune::{Color, El, GrowthSpec, Icon, Transition, col, el, icon, row, text};
use rune_kit::shell::{SplitView, Toolbar};
use rune_kit::{Kit, TextInput};

use crate::model::{App, Section, VaultPane};
use crate::view::theme::{ACTIVITY, DEVICES, LOGIN, SLIDERS, STAR_FILL, TRASH, kind_icon};
use crate::view::{LIST_EDGE, instant, scroll_col};

pub(crate) use crate::view::theme::{FACT, glyph_tile, kind_name};

/// The rail's width: its longest label, and no wider.
pub(crate) const RAIL_W: f32 = 184.0;
/// Items' list, beside the item's page.
const LIST_W: f32 = 264.0;
/// A list row: the item's label over its detail.
const ROW_H: f32 = 46.0;
const ROW_GAP: f32 = 2.0;
const ROWS_PAD: f32 = 6.0;
/// A section's row in the rail.
const SECTION_H: f32 = 32.0;
/// The sidebar's title bar row, over the rail: the card's inset and the
/// toolbar band.
const TITLEBAR: f32 = 8.0 + rune_kit::shell::TOOLBAR_HEIGHT;

/// What a row says under its label: the item's detail, else its kind.
pub(crate) fn fact(item: &ItemInfo) -> String {
    item.detail
        .clone()
        .unwrap_or_else(|| kind_name(&item.kind).to_owned())
}

/// The vault: the rail and the section, with ⌘K's actions and the ? sheet
/// over it in `layer`. `palette` is the window's height while ⌘K is open,
/// which places its card (`palette::top`).
pub fn view(
    s: &App,
    k: &Kit,
    inset: f32,
    reduced_motion: bool,
    palette: Option<f32>,
    layer: &mut Vec<El>,
) -> El {
    let section = s.pane.section();
    let main = match s.pane {
        VaultPane::Settings => crate::settings::page(s, k, layer),
        VaultPane::Devices => crate::devices::page(s, k),
        VaultPane::Activity => crate::activity::page(s, k),
        VaultPane::Item | VaultPane::Import | VaultPane::Install | VaultPane::Trash => {
            items(s, k, layer)
        }
    }
    .transition(instant());
    // The other sections have no toolbar of their own: their pages rise
    // into its band, the rail saying where they are.
    let toolbar = if section == Section::Items {
        let toolbar = Toolbar::new();
        let toolbar = if lists(s) {
            toolbar.leading(search(s, k))
        } else {
            toolbar
        };
        if s.trash_open() {
            toolbar
        } else {
            toolbar.trailing(page::toolbar(s, k).transition(instant()))
        }
    } else {
        Toolbar::new()
    };
    let main = if section == Section::Items {
        main
    } else {
        main.mt(-rune_kit::shell::TOOLBAR_HEIGHT)
    };
    // Under ⌘K's and the sheet's scrims, as the page is.
    layer.extend(page::nudges(s, k));
    if let Some(height) = palette
        && let Some(card) = crate::palette::view(s, k, Some(height))
    {
        let top = crate::palette::top(s, height);
        layer.push(over(k, "palette-over", card, top));
    }
    layer.extend(crate::sheet::view(s, k).map(|card| over(k, "sheet-over", card, 96.0)));
    layer.extend(crate::devices::sheet(s, k));
    let view = SplitView::new(main)
        .sidebar(
            &s.sidebar,
            |s: &mut App| &mut s.sidebar,
            rail(s, k, inset, layer),
        )
        .toolbar(toolbar)
        .toolbar_in_panel()
        .hide_sidebar_toggle()
        .titlebar_inset(inset)
        .reduced_motion(reduced_motion)
        .build(k);
    if s.settings_open() {
        view.on_key(|s: &mut App, ev, tx| {
            if s.hotkey.recorder.is_recording() && tx.focused() == Some("recorder") {
                false
            } else {
                s.on_key(ev, tx)
            }
        })
    } else {
        view
    }
}

/// Whether Items shows its list: not in an empty vault, whose page is the
/// way to add the first item.
fn lists(s: &App) -> bool {
    !s.loaded || !s.items.is_empty()
}

/// Items: the list, and the item's page beside it, or Recently Deleted in
/// its place.
fn items(s: &App, k: &Kit, layer: &mut Vec<El>) -> El {
    let page = if s.trash_open() {
        crate::trash::page(s, k)
    } else {
        page::pane(s, k, layer)
    };
    if !lists(s) {
        return page;
    }
    let visible = s.visible_at();
    row()
        .key("items")
        .w_full()
        .h_full()
        .min_h(0.0)
        .child(
            col()
                .key("list-col")
                .w(LIST_W)
                .h_full()
                .min_h(0.0)
                .child(item_list(s, k, &visible).w_full().grow(1.0).min_h(0.0)),
        )
        .child(page.grow(1.0).min_w(0.0).h_full())
}

/// A card centred across the whole window (sidebar and page alike), `top`
/// from its top, over a scrim that sets it apart from what's behind (dark
/// windows need more of one: a shadow barely shows there); appears and
/// leaves at once, and a press beside it closes it, as Esc does. A window
/// too short for it scrolls the card's rows rather than clipping the card.
fn over(k: &Kit, key: &str, card: El, top: f32) -> El {
    col()
        .key(key)
        .pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0))
        .items_center()
        .pt(top)
        .pb(24.0)
        .fill(scrim(k))
        .transition(instant())
        .instant_changes()
        .on_press_tx(|s: &mut App, tx| {
            tx.instant();
            if s.nav.palette.is_some() {
                s.dismiss_palette(tx);
            }
            s.nav.sheet = false;
        })
        .child(card.on_press(|_: &mut App| {}))
}

/// The dimming under a card over the window, or over the quick panel.
pub(crate) fn scrim(k: &Kit) -> rune::Color {
    k.dark_a(if k.dark { 0.5 } else { 0.16 })
}

/// The rail: the sections, as far under the traffic lights as Hex's
/// (`inset`), or level with the toolbar's search without them.
fn rail(s: &App, k: &Kit, inset: f32, layer: &mut Vec<El>) -> El {
    let on = s.pane.section();
    // The pane's own title bar row is `TITLEBAR` tall; the rail rises into it.
    let top = if inset > 0.0 { 52.0 } else { 17.0 };
    col()
        .key("rail")
        .w_full()
        .px(12.0)
        .mt(top - TITLEBAR)
        .child(crate::switcher::view(s, k, layer).mb(6.0))
        .children(Section::ALL.map(|section| section_row(k, section, on == section)))
}

fn section_icon(section: Section) -> &'static Icon {
    match section {
        Section::Items => &LOGIN,
        Section::Devices => &DEVICES,
        Section::Activity => &ACTIVITY,
        Section::Settings => &SLIDERS,
    }
}

/// A section's row: its icon and name, filled while it shows. A press goes
/// there and leaves the keys on nothing until a key moves.
fn section_row(k: &Kit, section: Section, on: bool) -> El {
    let key = match section {
        Section::Items => "items-trigger",
        Section::Devices => "devices-trigger",
        Section::Activity => "activity-trigger",
        Section::Settings => "settings-trigger",
    };
    let r = row()
        .key(key)
        .role("tab")
        .label(section.label())
        .focusable(false)
        .focus_selected(on)
        .w_full()
        .h(SECTION_H)
        .px(12.0)
        .gap(8.0)
        .center_y()
        .radius(6.0)
        .continuous_corners()
        .fill(if on { k.c.pressed } else { Color::TRANSPARENT })
        .child(icon(section_icon(section), 14.0).key("icon").color(if on {
            k.c.icon_base
        } else {
            k.c.icon_muted
        }))
        .child(
            text(section.label())
                .key("label")
                .font(k.ty.ui)
                .color(if on { k.c.text_strong } else { k.c.text_base })
                .truncate(),
        )
        .on_press_tx(move |s: &mut App, tx| {
            tx.instant();
            if section != Section::Items {
                tx.blur();
            }
            s.open_section(section);
            s.nav.keyed = false;
        });
    if on { r } else { r.hover(k.c.hover) }
}

/// Scrollable virtualized item list shared by the vault sidebar and the quick panel.
pub(crate) fn item_list(s: &App, k: &Kit, visible: &[usize]) -> El {
    scroll_col("list")
        .scroll_margin(LIST_EDGE)
        .child(rows_of(s, k, visible))
}

/// The search, quiet until typed in: no ring. It keeps the keys
/// (`search_key`): typing filters the list live, and ↑↓, ⏎ and Esc act on it.
fn search(s: &App, k: &Kit) -> El {
    let input = TextInput::new(&s.search)
        .placeholder("Search")
        .width(None)
        .height(30.0)
        .plain()
        .leading_icon(k.glyph.search)
        .leading_icon_size(14.0)
        .on_edit(|s: &mut App| &mut s.search)
        .on_key(|s: &mut App, ev, tx| s.search_key(ev, tx))
        .on_change(|s: &mut App, _| s.search_changed());
    // The toolbar pads its leading end by 12; the box lines up with the
    // rows under it instead.
    let box_el = el()
        .key("search-box")
        .w(LIST_W - 2.0 * ROWS_PAD)
        .ml(ROWS_PAD - 12.0)
        .radius(8.0)
        .continuous_corners()
        .fill(if k.dark { k.c.layer_01 } else { k.c.layer_02 })
        .child(input.build(k).key("search").label("Search items"));
    if !s.pane.blocks_search() {
        return box_el;
    }
    // Recently Deleted owns the keys. A press on the search asks for it: the
    // page makes way, so a Space meant for typing never acts on a row there.
    box_el.child(
        el().key("search-guard")
            .role("button")
            .label("Search items")
            .pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0))
            .radius(8.0)
            .hit()
            .on_press_tx(|s: &mut App, tx| {
                tx.instant();
                s.open_section(Section::Items);
                tx.focus("search", false);
            }),
    )
}

/// The visible items (positions in `s.items`) as virtual rows, or why there
/// are none. Only the rows in the scroll window are built.
fn rows_of(s: &App, k: &Kit, visible: &[usize]) -> El {
    let rows = col()
        .key("rows")
        .role("listbox")
        .label("Items")
        .w_full()
        .gap(ROW_GAP)
        .px(ROWS_PAD)
        .py(ROWS_PAD)
        .growth(GrowthSpec {
            spring: rune::tok::motion::REFLOW,
            edge: rune::edge::NO_MASK,
        });
    if !s.loaded {
        return rows.virtualize(ROW_H);
    }
    if s.items.is_empty() {
        return rows
            .virtualize(ROW_H)
            .child(empty(k, "empty", "No items yet"));
    }
    if s.browsing() {
        return shortlist(s, k, visible);
    }
    if visible.is_empty() {
        return rows
            .virtualize(ROW_H)
            .child(empty(k, "no-match", "No matches"));
    }
    // The keys change only when the visible ids do (a search, a sync, a sort).
    // Each row's look is memoised on what it draws (`rune::memo` below), so
    // a lit row, a new item's form or a page landing in the cache redraws
    // only the rows it touches.
    let version = Ids(visible.iter().map(|&at| s.items[at].id.as_str()));
    let keys: Rc<[usize]> = visible.into();
    let items = keys.clone();
    let k = Rc::new(k.clone());
    rows.virtual_rows(
        keys.len(),
        ROW_H,
        move |s: &App, i| {
            let id = keys
                .get(i)
                .and_then(|&at| s.items.get(at))
                .map(|item| &item.id);
            id.map_or(Cow::Borrowed(""), |id| format!("item-{id}").into())
        },
        move |s: &App, i| {
            let Some(item) = items.get(i).and_then(|&at| s.items.get(at)) else {
                return el();
            };
            let on = lit(s, item);
            let url = row_url(s, item);
            rune::memo(
                format!("item-{}", item.id),
                (
                    &item.label,
                    &item.detail,
                    &item.kind,
                    item.favorite,
                    on,
                    url,
                ),
                || list_row(&k, item, on, url, true),
            )
        },
    )
    .virtual_rows_version(version)
}

/// Whether `item`'s row is lit: it's the selection, and no new item's form
/// is open in its place (Cancel lights it again).
fn lit(s: &App, item: &ItemInfo) -> bool {
    let creating = s.edit.form.as_ref().is_some_and(crate::edit::Form::is_new);
    !s.pane.replaces_item() && !creating && s.selected.as_deref() == Some(item.id.as_str())
}

/// Items with nothing typed: the favorites, then the recent items, each
/// under its heading. Few enough to build whole.
fn shortlist(s: &App, k: &Kit, visible: &[usize]) -> El {
    let split = s.favorites_listed().min(visible.len());
    let (favorites, recent) = visible.split_at(split);
    let group = |key: &str, title: &str, at: &[usize]| {
        (!at.is_empty()).then(|| {
            col()
                .key(key.to_owned())
                .w_full()
                .gap(ROW_GAP)
                .child(
                    text(title.to_owned())
                        .key("heading")
                        .font(k.ty.small_medium)
                        .color(k.c.text_faint)
                        .px(10.0)
                        .pt(6.0)
                        .pb(4.0)
                        .a11y_hidden(),
                )
                .children(at.iter().map(|&at| {
                    let item = &s.items[at];
                    list_row(k, item, lit(s, item), row_url(s, item), false)
                }))
        })
    };
    col()
        .key("rows")
        .role("listbox")
        .label("Items")
        .w_full()
        .gap(10.0)
        .px(ROWS_PAD)
        .py(ROWS_PAD)
        .children(group("favorites", "Favorites", favorites))
        .children(group("recent", "Recent", recent))
        .child(trash_row(s, k))
}

/// Recently Deleted, quietly under the list: filled while it shows in the
/// item page's place.
fn trash_row(s: &App, k: &Kit) -> El {
    let on = s.trash_open();
    let ink = if on { k.c.icon_base } else { k.c.icon_faint };
    let r = row()
        .key("trash-trigger")
        .role("button")
        .label("Recently Deleted")
        .focusable(false)
        .preserve_focus_on_press(true)
        .w_full()
        .h(SECTION_H)
        .px(10.0)
        .gap(10.0)
        .center_y()
        .radius(8.0)
        .continuous_corners()
        .fill(if on { k.c.pressed } else { Color::TRANSPARENT })
        .child(icon(&TRASH, 16.0).key("icon").color(ink))
        .child(
            text("Recently Deleted")
                .key("label")
                .font(k.ty.text_small)
                .color(if on { k.c.text_base } else { k.c.text_faint }),
        )
        .on_press_tx(|s: &mut App, tx| {
            tx.instant();
            s.open_trash();
        });
    if on { r } else { r.hover(k.c.hover) }
}

/// Hashes the visible ids in order, for `virtual_rows_version`.
struct Ids<'a, I: Iterator<Item = &'a str> + Clone>(I);

impl<'a, I: Iterator<Item = &'a str> + Clone> Hash for Ids<'a, I> {
    fn hash<H: Hasher>(&self, h: &mut H) {
        for id in self.0.clone() {
            id.hash(h);
        }
    }
}

fn empty(k: &Kit, key: &str, title: &str) -> El {
    col()
        .key(key)
        .w_full()
        .px(10.0)
        .py(24.0)
        .arrives_whole()
        .transition(Transition::opacity())
        .child(text(title).font(k.ty.text_small).color(k.c.text_faint))
}

/// The item's URL, once its values are here: the selected item's own, else
/// its page in the cache (as `App::page` picks them). Listed rows carry no
/// fields, so until then only the name can name its site.
fn row_url<'a>(s: &'a App, item: &ItemInfo) -> Option<&'a str> {
    s.detail
        .as_ref()
        .filter(|d| d.id == item.id)
        .or_else(|| s.cache.get(&item.id))
        .and_then(|page| crate::view::brand::url(&page.fields))
}

/// A row's 16 pt icon: the mark of its site, by its URL when known (an
/// item named "Work" at github.com) or else its name (`github.com`,
/// `GitHub`), and otherwise its kind's glyph.
fn row_icon(k: &Kit, item: &ItemInfo, on: bool, url: Option<&str>) -> El {
    let ink = if on { k.c.icon_base } else { k.c.icon_muted };
    match crate::view::brand::for_item(&item.label, url) {
        Some(brand) => icon(brand.icon, 16.0)
            .key("icon")
            .test_id(brand.icon.name)
            .color(crate::view::brand::ink(brand, k.c.bg_base, ink)),
        None => icon(kind_icon(&item.kind), 16.0).key("icon").color(ink),
    }
}

/// A row: the kind's glyph (or its site's mark), and the label over the
/// detail, with a favorite's star where no heading says so (`star`). Rows
/// take no focus: the keys stay with the search, and a press selects while
/// the search keeps focus.
fn list_row(k: &Kit, item: &ItemInfo, on: bool, url: Option<&str>, star: bool) -> El {
    let id = item.id.clone();
    let label = text(item.label.clone())
        .key("label")
        .font(k.ty.ui)
        .color(if on { k.c.text_strong } else { k.c.text_base })
        .truncate();
    let top = if star && item.favorite {
        row()
            .key("title-row")
            .w_full()
            .gap(5.0)
            .center_y()
            .child(label.shrink().min_w(0.0))
            .child(icon(&STAR_FILL, 11.0).key("star").color(if on {
                k.c.icon_base
            } else {
                k.c.icon_muted
            }))
    } else {
        label
    };
    let lines = col()
        .key("lines")
        .gap(1.0)
        .grow(1.0)
        .shrink()
        .min_w(0.0)
        .child(top)
        .child(
            text(fact(item))
                .key("subtitle")
                .font(FACT)
                .color(k.c.text_faint)
                .truncate(),
        );
    row()
        .key(format!("item-{}", item.id))
        .label(match &item.detail {
            Some(d) => format!("{}, {d} · {}", item.label, noun(&item.kind, 1)),
            None => format!("{}, {}", item.label, noun(&item.kind, 1)),
        })
        .w_full()
        .h(ROW_H)
        .px(10.0)
        .gap(10.0)
        .center_y()
        .focusable(false)
        .focus_selected(on)
        .preserve_focus_on_press(true)
        .arrives_whole()
        .children(on.then(|| {
            el().key("highlight")
                .pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0))
                .radius(8.0)
                .continuous_corners()
                .fill(k.c.pressed)
                .transition(instant())
        }))
        .child(row_icon(k, item, on, url))
        .child(lines)
        .on_press_tx(move |s: &mut App, tx| s.press_row(&id, tx))
        .role("option")
        // A search replaces the list at once (an edit is instant: no
        // `animate_edit_layout`). Rows a daemon change adds or removes fade
        // in place while the rest slide to their new places.
        .motion(rune::tok::motion::REFLOW)
        .transition(
            Transition::blur(3.0)
                .combined(Transition::scale(0.96))
                .springs(rune::SpringPair::new(
                    rune::tok::motion::SETTLE,
                    rune::tok::motion::SNAP,
                )),
        )
}

impl App {
    /// A row pressed: the item replaces at once, unless the import view
    /// swaps back to it or a form gives way with its exit.
    fn press_row(&mut self, id: &str, tx: &mut rune::Tx) {
        if self.panel_inert() {
            return;
        }
        // The item being edited stays as it is, focus and all.
        if self.edit.form.as_ref().and_then(|f| f.id.as_deref()) == Some(id) {
            return;
        }
        let was_editing = self.editing();
        if !self.leave_edit() {
            return;
        }
        let importing = self.import_showing();
        if self.pane.replaces_item() {
            self.set_pane(VaultPane::Item);
        }
        // Focus somewhere else (nothing, Lock) comes back to the search.
        self.search.focused = true;
        if !importing && !was_editing {
            tx.instant();
        }
        self.cancel_import();
        self.select_by_hand(id.to_owned(), 0);
    }
}
