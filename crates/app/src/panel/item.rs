//! The quick panel's item inspector, beside its list: a header of the item's
//! tile (its site's mark, else its kind's glyph), title and kind, the same
//! height for every item, then an inset grouped credential card where
//! clicking any field copies it immediately, and the item's tags under it,
//! wrapping as they need.

use rune::{Anim, Cursor, Edge, El, Shadow, Transition, col, el, icon, row, text};
use rune_kit::Kit;

use crate::model::{App, CODE_BAR, group_code, is_secret, title_case};
use crate::vault::kind_name;
use crate::view::brand::item_tile;
use crate::view::theme::PANEL_ITEM_TITLE;
use crate::view::{display_field_value, item_fields, masked_secret, scroll_col, tnum};

/// The width of a field's name column.
const NAME_W: f32 = 90.0;

/// The item's tags as `#tag` pills, wrapping onto as many lines as they need.
fn tag_pills(k: &Kit, tags: &[String]) -> El {
    row()
        .key("tags")
        .w_full()
        .gap(6.0)
        .flex_wrap()
        .children(tags.iter().map(|tag| {
            row()
                .key(format!("tag-{tag}"))
                .h(20.0)
                .px(7.0)
                .center_y()
                .radius(5.0)
                .continuous_corners()
                .fill(if k.dark { k.c.layer_02 } else { k.dark_a(0.05) })
                .child(
                    text(format!("#{tag}"))
                        .font(k.ty.small)
                        .color(k.c.text_muted),
                )
        }))
}

/// One name-and-value row inside the item pane's inset group card.
fn field_row(k: &Kit, key: impl Into<String>, name: impl Into<String>, value: El) -> El {
    row()
        .key(key.into())
        .w_full()
        .min_h(34.0)
        .px(12.0)
        .gap(10.0)
        .center_y()
        .child(
            text(name.into())
                .key("name")
                .font(k.ty.small_medium)
                .color(k.c.text_muted)
                .w(NAME_W)
                .truncate(),
        )
        .child(value.key("value").grow(1.0).shrink().min_w(0.0))
}

/// An inset rounded group box with a 1px hairline border and row dividers.
fn group_card(k: &Kit, key: &str, rows: Vec<El>) -> El {
    let border = crate::view::theme::card_rule(k);
    let mut group = crate::view::theme::card(k, key);
    for (idx, r) in rows.into_iter().enumerate() {
        if idx > 0 {
            group = group.child(el().h(1.0).w_full().fill(border));
        }
        group = group.child(r);
    }
    group
}

fn is_copied(s: &App, item: &str, field: &str) -> bool {
    s.copy
        .as_ref()
        .is_some_and(|c| c.item == item && c.field == field && c.cleared_at.is_none())
}

fn interactive_copy(
    k: &Kit,
    row_el: El,
    item_id: &str,
    field_name: &str,
    copied: bool,
    inert: bool,
    (idx, total): (usize, usize),
) -> El {
    let r_top = if idx == 0 { 9.0 } else { 0.0 };
    let r_bot = if idx + 1 == total { 9.0 } else { 0.0 };
    let glyph = if copied {
        k.glyph.check_small
    } else {
        k.glyph.copy
    };
    let ink = if copied {
        k.c.success.icon
    } else {
        k.c.icon_faint
    };
    let mut row_el = row_el
        .corners([r_top, r_top, r_bot, r_bot])
        .continuous_corners()
        .focusable(false)
        .preserve_focus_on_press(true)
        .child(icon(glyph, 13.0).key("copy-icon").color(ink));
    if !inert {
        let (id, fname) = (item_id.to_owned(), field_name.to_owned());
        row_el = row_el
            .cursor(Cursor::Pointer)
            .hover(k.c.hover)
            .press(k.c.pressed)
            .hover_motion(Anim::INSTANT, Anim::INSTANT)
            .on_press_tx(move |s: &mut App, tx| {
                if !s.panel_inert() && s.selected.as_deref() == Some(id.as_str()) {
                    s.copy_field(&fname, tx);
                }
            });
    }
    row_el
}

pub fn view(s: &App, k: &Kit) -> El {
    let outer = col().key("item").grow(1.0).shrink().min_w(0.0).h_full();
    let Some(item) = s.selected_item() else {
        return outer;
    };
    let full = s.page();
    let tags = full.map_or(item.tags.as_slice(), |f| f.tags.as_slice());

    // One line each, so the header is as tall for an item with ten tags as
    // for one with none: the tags wrap under the card instead.
    let head = row()
        .key("head")
        .w_full()
        .gap(12.0)
        .items_center()
        .child(item_tile(k, full.unwrap_or(item), 34.0, 9.0))
        .child(
            col()
                .key("titles")
                .gap(2.0)
                .grow(1.0)
                .shrink()
                .min_w(0.0)
                .child(
                    text(item.label.clone())
                        .key("title")
                        .font(PANEL_ITEM_TITLE)
                        .color(k.c.text_strong)
                        .truncate_fade(),
                )
                .child(
                    text(kind_name(&item.kind).to_owned())
                        .key("kind")
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .truncate(),
                ),
        );

    let mut content = col()
        .key("item-inner")
        .w_full()
        .px(18.0)
        .pt(14.0)
        .pb(16.0)
        .gap(12.0)
        .child(head);

    if let Some(full) = full {
        let mut primary_specs = Vec::new();
        let mut note_field = None;
        for (field, is_code) in item_fields(full) {
            if field.name == "notes" && !is_code {
                note_field = Some(field);
            } else {
                primary_specs.push((field, is_code));
            }
        }

        if !primary_specs.is_empty() {
            let total = primary_specs.len();
            let inert = s.panel_inert();
            let mut rows = Vec::with_capacity(total);
            for (idx, (field, is_code)) in primary_specs.into_iter().enumerate() {
                let name = if is_code {
                    "One-time code".to_owned()
                } else {
                    title_case(&field.name)
                };
                let mut jump_to: Option<String> = None;
                let (value, copyable) = if is_code {
                    let now = s.otp.as_ref().filter(|o| o.item == full.id);
                    match (
                        now.and_then(|o| o.code.as_ref()),
                        now.and_then(|o| o.error.as_ref()),
                        now,
                    ) {
                        (Some(code), _, Some(otp)) => {
                            let [w, h] = CODE_BAR;
                            let bar = el()
                                .key(format!("code-bar-{}", otp.turns))
                                .w(w)
                                .h(h)
                                .radius(h / 2.0)
                                .fill(k.c.text_accent)
                                .live_rect(&otp.bar)
                                .transition(Transition::reveal(Edge::Leading));
                            (
                                row()
                                    .gap(10.0)
                                    .center_y()
                                    .child(
                                        text(group_code(code))
                                            .font(tnum(k.ty.mono))
                                            .color(k.c.text_strong),
                                    )
                                    .child(
                                        el().key("code-track")
                                            .w(w)
                                            .h(h)
                                            .radius(h / 2.0)
                                            .fill(k.c.layer_03)
                                            .child(bar),
                                    ),
                                true,
                            )
                        }
                        (None, Some(err), _) => (
                            text(format!("No code: {err}"))
                                .font(k.ty.text_small)
                                .color(k.c.danger.fg)
                                .truncate_fade(),
                            false,
                        ),
                        _ => (
                            text("••• •••").font(tnum(k.ty.mono)).color(k.c.text_faint),
                            false,
                        ),
                    }
                } else if is_secret(&field.kind) {
                    (
                        masked_secret()
                            .font(k.ty.mono)
                            .color(k.c.text_base)
                            .truncate_fade(),
                        field.kind != "otp",
                    )
                } else {
                    let mono = matches!(field.name.as_str(), "public-key" | "fingerprint");
                    let (shown, linked) = display_field_value(&s.items, &full.kind, field);
                    jump_to = linked;
                    let line = shown.lines().next().unwrap_or_default().to_owned();
                    let is_sign_in_meta = full.kind == "login"
                        && matches!(field.name.as_str(), "sign-in-with" | "sign-in-account");
                    let can_copy = field.kind != "file"
                        && !is_sign_in_meta
                        && !(full.kind == "passkey" && field.name == "created");
                    (
                        text(line)
                            .font(if mono { k.ty.mono } else { k.ty.text_small })
                            .color(k.c.text_strong)
                            .truncate_fade(),
                        can_copy,
                    )
                };

                let base = field_row(k, format!("field-{}", field.name), name, value);
                let built = if let Some(target_id) = jump_to {
                    let r_top = if idx == 0 { 9.0 } else { 0.0 };
                    let r_bot = if idx + 1 == total { 9.0 } else { 0.0 };
                    let mut nav_row = base
                        .corners([r_top, r_top, r_bot, r_bot])
                        .continuous_corners()
                        .focusable(false)
                        .preserve_focus_on_press(true)
                        .child(
                            icon(k.glyph.caret_right, 13.0)
                                .key("open-linked")
                                .color(k.c.icon_faint),
                        );
                    if !inert {
                        nav_row = nav_row
                            .cursor(Cursor::Pointer)
                            .hover(k.c.hover)
                            .press(k.c.pressed)
                            .hover_motion(Anim::INSTANT, Anim::INSTANT)
                            .on_press(move |s: &mut App| {
                                if !s.panel_inert() {
                                    s.select(Some(target_id.clone()));
                                }
                            });
                    }
                    nav_row
                } else if copyable {
                    let copy_target = if is_code { "otp" } else { field.name.as_str() };
                    interactive_copy(
                        k,
                        base,
                        &full.id,
                        copy_target,
                        is_copied(s, &full.id, &field.name),
                        inert,
                        (idx, total),
                    )
                } else {
                    base
                };
                rows.push(built);
            }
            content = content.child(group_card(k, "fields", rows));
        }

        if let Some(note) = note_field {
            let trimmed = note.value.trim();
            if !trimmed.is_empty() {
                let copied = is_copied(s, &full.id, "notes");
                let mut note_box = col()
                    .key("field-notes")
                    .w_full()
                    .px(12.0)
                    .py(9.0)
                    .gap(4.0)
                    .radius(9.0)
                    .continuous_corners()
                    .focusable(false)
                    .preserve_focus_on_press(true)
                    .fill(if k.dark {
                        k.c.layer_01
                    } else {
                        k.dark_a(0.024)
                    })
                    .box_shadow(Shadow {
                        spread: 1.0,
                        color: if k.dark {
                            k.c.border_weak
                        } else {
                            k.dark_a(0.07)
                        },
                        inset: true,
                        ..Shadow::default()
                    })
                    .child(
                        row()
                            .w_full()
                            .center_y()
                            .child(
                                text("Notes")
                                    .key("name")
                                    .font(k.ty.small_medium)
                                    .color(k.c.text_muted)
                                    .grow(1.0),
                            )
                            .child(
                                icon(
                                    if copied {
                                        k.glyph.check_small
                                    } else {
                                        k.glyph.copy
                                    },
                                    13.0,
                                )
                                .color(if copied {
                                    k.c.success.icon
                                } else {
                                    k.c.icon_faint
                                }),
                            ),
                    )
                    .child(
                        text(trimmed.to_owned())
                            .key("value")
                            .font(k.ty.text_small)
                            .color(k.c.text_base)
                            .wrap()
                            .w_full(),
                    );
                if !s.panel_inert() {
                    let id = full.id.clone();
                    note_box = note_box
                        .cursor(Cursor::Pointer)
                        .hover(k.c.hover)
                        .press(k.c.pressed)
                        .hover_motion(Anim::INSTANT, Anim::INSTANT)
                        .on_press_tx(move |s: &mut App, tx| {
                            if !s.panel_inert() && s.selected.as_deref() == Some(id.as_str()) {
                                s.copy_field("notes", tx);
                            }
                        });
                }
                content = content.child(note_box);
            }
        }
    }
    if !tags.is_empty() {
        content = content.child(tag_pills(k, tags));
    }

    outer.child(scroll_col("item-scroll").w_full().h_full().child(content))
}
