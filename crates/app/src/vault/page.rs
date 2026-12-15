//! The item's page, in the inset card: its kind's tile and a big title, then
//! its fields stacked label over value. ⇥ moves the keys into the fields
//! (`keys`), and the one they're on fills.
//! The import view, the form and the notices take the same place.

use deadbolt_proto::daemon::{FieldInfo, ItemInfo};
use rune::{Anim, Color, Cursor, Edge, El, TextStyle, Transition, col, el, row, text};
use rune_kit::{IconButton, IconButtonVariant, Kit, RollingText, ToastRegion};

use crate::model::{
    App, BAR_W, CODE_BAR, Otp, VaultPane, field_words, group_code, is_secret, title_case,
};
use crate::view::theme::{PAGE_W, TITLE};
use crate::view::{
    copy_line, display_field_value, item_fields, masked_secret, replace, reveal_button, scroll_col,
    status_pill, tnum,
};

/// A field: its label over one line of value.
const FIELD_H: f32 = 56.0;
const VALUE_LINE: f32 = 20.0;
/// How far a field's fill reaches past the column, so its words line up with the title.
const BLEED: f32 = 12.0;
/// Room at a field's end for each of its buttons.
const BUTTON_W: f32 = 30.0;

/// The page.
pub fn pane(s: &App, k: &Kit, layer: &mut Vec<El>) -> El {
    col()
        .key("vault")
        .w_full()
        .min_h(0.0)
        .child(detail(s, k, layer))
}

/// The toolbar over the page: Delete and Edit for the item, and New.
pub fn toolbar(s: &App, k: &Kit) -> El {
    let item = s.selected_item().is_some()
        && s.edit.form.is_none()
        && !s.import_showing()
        && !s.drop_hovering()
        && !s.items.is_empty();
    row()
        .key("tools")
        .gap(4.0)
        .center_y()
        .pr(4.0)
        .children(item.then(|| crate::edit::view::item_actions(s, k)))
        .child(crate::edit::view::toolbar_new(s, k))
}

/// The vault's nudges, one at a time in the window's bottom-right corner
/// (rune-kit's `ToastRegion`), over the page rather than in its flow, so
/// they never take its height: ⇧⌘Space not registering, then the
/// `deadbolt` command's offer. They wait while a form is open, so they never
/// cover its fields or its buttons.
pub fn nudges(s: &App, k: &Kit) -> Option<El> {
    if !matches!(s.pane, VaultPane::Item | VaultPane::Import) || s.editing() {
        return None;
    }
    let nudge = crate::shortcut::notice(s, k)
        .or_else(|| s.loaded.then(|| crate::install::offer(s, k)).flatten())?;
    Some(ToastRegion::new().toast(nudge).build(k))
}

fn detail(s: &App, k: &Kit, layer: &mut Vec<El>) -> El {
    let notices = [
        crate::import::view::imported(s, k),
        notice(s, k),
        daemon_notice(s, k),
    ]
    .into_iter()
    .flatten();
    let importing =
        s.loaded && !s.editing() && (s.import_showing() || s.drop_hovering() || s.items.is_empty());
    let body = if importing {
        // An empty vault keeps its guide, with the drop zone, until there's a preview.
        if s.items.is_empty() && s.import.preview().is_none() {
            crate::onboarding::view::empty_vault(s, k)
        } else {
            crate::import::view::pane(s, k)
        }
    } else if let Some(form) = &s.edit.form {
        crate::edit::view::form(s, k, form, layer)
    } else {
        // One element, item or not, so leaving for the import view and coming
        // back swap whole, while a new selection (or none) replaces what's in
        // it at once.
        let item = col().key("item").w_full().transition(replace());
        match s.page_view() {
            Some((head, full)) => item.children(page(s, k, head, full)),
            None => item,
        }
    };
    // The form scrolls its own fields; the rest scroll here. The viewport
    // clips, so it pads for the fills and rings drawn past the column.
    let content = col()
        .key("page-col")
        .w_full()
        .max_w(PAGE_W + 2.0 * BLEED)
        .grow(1.0)
        .shrink();
    let content = if s.edit.form.is_some() && !importing {
        content
            .min_h(crate::edit::view::MIN_H)
            .px(BLEED)
            .child(body)
    } else {
        let content = content.min_h(0.0);
        let scroll = scroll_col(if importing {
            "import-scroll"
        } else {
            "page-scroll"
        });
        // Room to scroll the page's end out from under a nudge: the page's
        // foot and padding clear the rest of the corner.
        let nudge = rune::memo::layout_size("toast-region").map_or(0.0, |[_, h]| h);
        content.child(
            scroll
                .w_full()
                .grow(1.0)
                .shrink()
                .min_h(0.0)
                .px(BLEED)
                .pt(2.0)
                .pb(nudge)
                .child(body),
        )
    };
    col()
        .key("detail")
        .w_full()
        .grow(1.0)
        .shrink()
        .min_h(0.0)
        .items_center()
        .px(40.0 - BLEED)
        .pt(4.0)
        .pb(20.0)
        .gap(20.0)
        .child(content)
        .children(notices)
}

/// The head, a delete waiting for its answer, and the fields, if they're here.
fn page(s: &App, k: &Kit, item: &ItemInfo, full: Option<&ItemInfo>) -> Vec<El> {
    let sub = crate::vault::kind_name(&item.kind).to_owned();
    let tags_source = full.map_or(&item.tags, |f| &f.tags);
    let mut titles = col()
        .key("titles")
        .gap(2.0)
        .grow(1.0)
        .shrink()
        .min_w(0.0)
        .child(
            text(item.label.clone())
                .key("title")
                .font(TITLE)
                .color(k.c.text_strong)
                .truncate_fade(),
        )
        .child(
            text(sub)
                .key("kind")
                .font(k.ty.text_small)
                .color(k.c.text_muted),
        );
    if !tags_source.is_empty() {
        let mut chips = row().key("tags").w_full().flex_wrap().gap(6.0).mt(6.0);
        for tag in tags_source {
            let chosen = tag.clone();
            chips = chips.child(
                row()
                    .key(format!("tag-{tag}"))
                    .role("button")
                    .label(format!("Filter by #{tag}"))
                    .h(22.0)
                    .px(8.0)
                    .center_y()
                    .radius(6.0)
                    .continuous_corners()
                    .fill(k.c.layer_02)
                    .hover(k.c.hover)
                    .hover_motion(Anim::INSTANT, Anim::INSTANT)
                    .on_press_tx(move |s: &mut App, tx| s.filter_by_tag(&chosen, tx))
                    .child(
                        text(format!("#{tag}"))
                            .font(k.ty.small)
                            .color(k.c.text_muted),
                    ),
            );
        }
        titles = titles.child(chips);
    }
    let head = row()
        .key("head")
        .w_full()
        .gap(14.0)
        .items_start()
        .pb(24.0)
        .child(crate::view::brand::item_tile(k, full.unwrap_or(item), 44.0, 11.0).mt(2.0))
        .child(titles);
    let mut out = vec![head];
    if let Some(delete) = s.edit.delete.as_ref().filter(|d| d.id == item.id) {
        out.push(crate::edit::view::confirm(k, delete).mb(20.0));
    }
    let mut fields = col().key("fields").w_full().gap(2.0);
    if let Some(full) = full {
        for (at, (field, is_code)) in item_fields(full).enumerate() {
            let on = s.nav.field.as_deref() == Some(field.name.as_str());
            let el = if is_code {
                code_row(s, &full.id, field, k, on)
            } else {
                field_row(s, &full.id, &full.kind, field, k, on)
            };
            // Notes stand apart from what you copy.
            fields = fields.child(if field.name == "notes" && at > 0 {
                el.mt(16.0)
            } else {
                el
            });
        }
    }
    out.push(fields);
    out
}

/// Whether this field of this item is on the clipboard, counting down.
fn is_copied(s: &App, item: &str, field: &str) -> bool {
    s.copy
        .as_ref()
        .is_some_and(|c| c.item == item && c.field == field && c.cleared_at.is_none())
}

struct CopyControls {
    target: El,
    button: El,
}

/// The field surface and its button share one action. Keep them siblings so
/// the eye and other controls never dispatch a second press to the field.
fn copy_controls(
    k: &Kit,
    item: &str,
    name: &str,
    title: &str,
    noun: &str,
    copied: bool,
) -> CopyControls {
    const COPY_HELP_DELAY: f64 = 0.6;

    let (id, n) = (item.to_owned(), name.to_owned());
    let copy = move |s: &mut App, tx: &mut rune::Tx| {
        // A page held over a new selection (`App::page_view`) acts on nothing.
        if s.selected.as_deref() == Some(id.as_str()) {
            s.copy_field(&n, tx);
        }
    };
    let group = format!("copy-{item}-{name}");
    let target = el()
        .key("copy-target")
        .pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0))
        .hover_group_shared(group.clone())
        .hover_group_pointer()
        .focusable(false)
        .preserve_focus_on_press(true)
        .a11y_hidden()
        .cursor(Cursor::Pointer)
        .help("Click to copy")
        .help_delay(COPY_HELP_DELAY)
        .on_press_tx(copy.clone());
    let glyph = if copied {
        k.glyph.check_small
    } else {
        k.glyph.copy
    };
    let button = IconButton::new(glyph)
        .variant(IconButtonVariant::Ghost)
        .label(if copied {
            format!("{title} copied")
        } else {
            format!("Copy {noun}")
        })
        .help("Click to copy")
        .on_press_tx(copy)
        .build(k)
        .help_delay(COPY_HELP_DELAY)
        .cursor(Cursor::Pointer)
        .key(if copied { "copied" } else { "copy" })
        .group_opacity(0.5, 1.0)
        .transition(replace());
    CopyControls {
        target,
        button: row()
            .key("copy-group")
            .hover_group_shared(group)
            .hover_group_pointer()
            .child(button),
    }
}

/// A field: its label over its value, with its buttons at the end, level
/// with the first line, so a value shown or hidden over more lines moves
/// neither. The one the keys are on fills.
fn field_frame(
    k: &Kit,
    name: &str,
    label: String,
    value: El,
    actions: (El, usize),
    copy: Option<CopyControls>,
    on: bool,
) -> El {
    let (mut actions, mut buttons) = actions;
    let target = if let Some(copy) = copy {
        actions = actions.child(copy.button);
        buttons += 1;
        Some(copy.target)
    } else {
        None
    };
    col()
        .key(format!("field-{name}"))
        // A field a background refresh adds or removes fades; a new selection
        // replaces them at once (`Tx::instant`).
        .transition(Transition::opacity())
        .w_full()
        .min_h(FIELD_H)
        .ml(-BLEED)
        .mr(-BLEED)
        .px(BLEED)
        .py(8.0)
        .gap(3.0)
        .radius(10.0)
        .continuous_corners()
        .fill(if on { k.c.layer_02 } else { Color::TRANSPARENT })
        .hover(k.c.hover)
        .hover_motion(Anim::INSTANT, Anim::INSTANT)
        .child(
            text(label)
                .key("name")
                .font(k.ty.small_medium)
                .color(k.c.text_faint),
        )
        .child(value.w_full().pr(buttons as f32 * BUTTON_W))
        .children(target)
        .child(
            actions
                .pin(None, Some(0.0), Some(BLEED - 6.0), None)
                .h(FIELD_H),
        )
}

/// The one-time code: the daemon's current code in 3+3 groups, rolling to
/// the next as its period ends, beside a bar that empties over the period.
/// Each period's bar wipes in from the left. Copy copies the current code.
fn code_row(s: &App, item: &str, field: &FieldInfo, k: &Kit, on: bool) -> El {
    let otp = s.otp.as_ref().filter(|o| o.item == item);
    let style = tnum(k.ty.mono.lh(VALUE_LINE));
    let value = match (otp.and_then(|o| o.code.as_ref()), otp) {
        (Some(code), Some(otp)) => {
            let [w, h] = CODE_BAR;
            let bar = el()
                .key(format!("code-bar-{}", otp.turns))
                .w(w)
                .h(h)
                .radius(h / 2.0)
                .fill(k.c.text_accent)
                .live_rect(&otp.bar)
                .transition(Transition::reveal(Edge::Leading));
            row()
                .key("value")
                .gap(12.0)
                .center_y()
                .child(
                    RollingText::new(format!("code-{item}"), group_code(code))
                        .font(TextStyle {
                            size: 15.0,
                            ..style
                        })
                        .color(k.c.text_strong)
                        .from(Edge::Bottom)
                        .build(k),
                )
                .child(
                    el().key("code-track")
                        .w(w)
                        .h(h)
                        .radius(h / 2.0)
                        .fill(k.c.layer_03)
                        .child(bar),
                )
        }
        (
            None,
            Some(Otp {
                error: Some(error), ..
            }),
        ) => row().key("value").child(
            text(format!("No code: {error}"))
                .key("code-error")
                .font(k.ty.text_small.lh(VALUE_LINE))
                .color(k.c.danger.fg)
                .truncate_fade(),
        ),
        _ => row().key("value").child(
            text("••• •••")
                .key("code-waiting")
                .font(style)
                .color(k.c.text_faint),
        ),
    };
    let copyable = otp.is_some_and(|o| o.error.is_none());
    let actions = row().key("actions").gap(2.0).center_y();
    let copy = copyable.then(|| {
        copy_controls(
            k,
            item,
            &field.name,
            "One-time code",
            "one-time code",
            is_copied(s, item, &field.name),
        )
    });
    field_frame(
        k,
        &field.name,
        "One-time code".into(),
        value,
        (actions, 0),
        copy,
        on,
    )
}

/// A file: its name, and Save… (a dialog, then the daemon sends its
/// contents to write there).
fn file_row(item: &str, field: &FieldInfo, k: &Kit, on: bool) -> El {
    let name = &field.name;
    let (id, n) = (item.to_owned(), name.clone());
    let save = IconButton::new(&crate::view::theme::DOWNLOAD)
        .variant(IconButtonVariant::GhostMuted)
        .label(format!("Save {}…", field_words(name)))
        .help("Save…")
        .on_press_tx(move |s: &mut App, tx| {
            if s.selected.as_deref() == Some(id.as_str()) {
                s.save_file(&n, tx);
            }
        })
        .build(k)
        .key("save");
    let value = text(deadbolt_client::file::name(&field.value).to_owned())
        .wrap_anywhere()
        .min_w(0.0)
        .key("value")
        .font(k.ty.ui.lh(VALUE_LINE))
        .color(k.c.text_base);
    let actions = row().key("actions").gap(2.0).center_y().child(save);
    field_frame(k, name, title_case(name), value, (actions, 1), None, on)
}

fn field_row(s: &App, item: &str, kind: &str, field: &FieldInfo, k: &Kit, on: bool) -> El {
    if field.kind == "file" {
        return file_row(item, field, k, on);
    }
    let secret = is_secret(&field.kind);
    // The daemon leaves one-time password secrets out (only the code field
    // gives a code), so there's nothing here to show or copy.
    let held = field.kind != "otp";
    let revealed = held && s.revealed.iter().any(|f| f == &field.name);
    // A key file's final line break would draw an empty last line; Copy
    // still copies it. Sign-in provider and account links format cleanly.
    let (shown, linked_id) = if secret {
        (field.value.trim_end_matches(['\r', '\n']).to_owned(), None)
    } else {
        display_field_value(&s.items, kind, field)
    };
    let raw = shown.as_str();
    // Secrets and key material read in mono, where 0/O and l/1 differ.
    let style = if secret || matches!(field.name.as_str(), "public-key" | "fingerprint") {
        k.ty.mono.lh(VALUE_LINE)
    } else {
        k.ty.ui.lh(VALUE_LINE)
    };
    let name = &field.name;
    let named = title_case(name);
    let noun = field_words(name);
    let mut actions = row().key("actions").gap(2.0).center_y();
    let mut buttons = 0;
    if secret && held {
        buttons += 1;
        let (id, n) = (item.to_owned(), name.clone());
        actions = actions.child(
            reveal_button(k, &noun, revealed)
                .on_press(move |s: &mut App| {
                    if s.selected.as_deref() == Some(id.as_str()) {
                        s.toggle_reveal(&n);
                    }
                })
                .build(k)
                .key("reveal"),
        );
    }
    let is_sign_in_meta =
        kind == "login" && matches!(name.as_str(), "sign-in-with" | "sign-in-account");
    let copy = if let Some(target_id) = linked_id {
        buttons += 1;
        actions = actions.child(
            IconButton::new(k.glyph.caret_right)
                .variant(IconButtonVariant::GhostMuted)
                .label("Open linked login")
                .help("Open linked login")
                .on_press(move |s: &mut App| s.select(Some(target_id.clone())))
                .build(k)
                .key("open-linked"),
        );
        None
    } else if held && !is_sign_in_meta && !(kind == "passkey" && name == "created") {
        // A passkey's date and sign-in metadata are for reading; nothing pastes them.
        Some(copy_controls(
            k,
            item,
            name,
            &named,
            &noun,
            is_copied(s, item, name),
        ))
    } else {
        None
    };
    // Shown values wrap: notes, an address, a secure note's body or a
    // private key over their lines, and a long public key, URL or base64
    // run inside itself rather than being cut off. A masked value is one
    // fixed 12-dot secure label, never copying the secret while hidden.
    let value = if secret && !(revealed && !raw.is_empty()) {
        masked_secret().min_w(0.0)
    } else if secret {
        text(raw.to_owned())
            .secure()
            .revealed(true)
            .wrap_anywhere()
            .min_w(0.0)
    } else {
        text(raw.to_owned()).wrap_anywhere().min_w(0.0)
    };
    let value = value.key("value").font(style).color(k.c.text_base);
    field_frame(k, name, named, value, (actions, buttons), copy, on)
}

/// "Copied, clears in 0:28", with a bar that empties; then "Clipboard
/// cleared" for a moment before it leaves.
fn notice(s: &App, k: &Kit) -> Option<El> {
    let copy = s.copy.as_ref()?;
    let pill = col()
        .gap(10.0)
        .child(copy_line(k, "notice-line", Some(copy), "", true))
        // The bar empties on a linear `Tween`, so the countdown never rebuilds the view for it.
        .child(
            el().key("track")
                .w(BAR_W)
                .h(2.0)
                .radius(1.0)
                .fill(k.c.layer_03)
                .child(
                    el().key("bar")
                        .w(BAR_W)
                        .h(2.0)
                        .radius(1.0)
                        .fill(k.c.text_accent)
                        .live_rect(&copy.bar),
                ),
        );
    Some(status_pill(k, "copy-notice", pill))
}

fn daemon_notice(s: &App, k: &Kit) -> Option<El> {
    // With no list (it failed to load) there's nothing else on the page to
    // say why, so the notice shows then too.
    let n = s
        .notice
        .as_ref()
        .filter(|_| s.selected_item().is_some() || !s.loaded)?;
    Some(
        text(n.clone())
            .key("daemon-notice")
            .font(k.ty.text_small)
            .color(k.c.danger.fg)
            .wrap()
            .w_full()
            .max_w(PAGE_W)
            .transition(Transition::opacity()),
    )
}
