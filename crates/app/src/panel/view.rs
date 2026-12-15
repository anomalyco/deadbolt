//! The quick panel's card: a search field over the vault's rows beside the
//! selected item, and a grounded footer tray that says what ⏎ and ⌘K do, then
//! shows the copy as the vault does. ⌘K's actions open over its corner.
//!
//! Motion: it opens at rest on the next frame, like a menu, and only its
//! close fades (`.25/0`). Rows filter as in the vault (rows that stay slide,
//! rows that arrive or leave fade in place). The footer's label rolls what
//! changes, like the vault's copy notice. Screens inside the card (locked,
//! vault, …) swap with the whole-state replacement. Reduced motion keeps only
//! fades (Rune).

use rune::{Cx, El, Icon, Shadow, Spring, SpringPair, Transition, col, el, icon, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Kit, TextInput};

use super::{CLOSE, MARGIN, Phase};
use crate::model::{App, Screen};
use crate::view::theme::PANEL_HEADER;
use crate::view::{
    copy_line, device_name, extra_copy_hints, hint, instant, passphrase_field, replace,
    search_placeholder, touch_id_button, unlock_error, vault_name,
};

pub(super) const CARD_RADIUS: f32 = 12.0;
pub(super) const ASK_RADIUS: f32 = 14.0;
const HEADER_H: f32 = 52.0;
pub(super) const FOOTER_H: f32 = 42.0;
/// The list beside the item.
const LIST_W: f32 = 248.0;
/// Intrinsic width of an agent `Ask` confirmation card inside the launcher window.
pub(super) const ASK_W: f32 = 468.0;
/// Maximum scrollable body height on an `Ask` card so header + body + footer
/// always fit inside `SIZE.1 - 2 * MARGIN` (`400pt`).
const ASK_BODY_MAX_H: f32 = super::SIZE.1 - MARGIN * 2.0 - 114.0;

pub fn panel(s: &App, cx: &mut Cx<App>) -> El {
    if s.reduced_motion {
        cx.reduced_motion(true);
    }
    let k = crate::view::theme::kit(cx.system_dark());
    cx.focus_ring(0.0, 0.0, rune::Color::TRANSPARENT);
    let is_ask = s.shown_ask().is_some();
    let mut window = col().key("panel").w_full().padding(MARGIN);
    window = if is_ask {
        window.items_center()
    } else {
        window.h(super::SIZE.1)
    };
    let showing = matches!(
        s.panel_phase(),
        Some(Phase::Open | Phase::Copied { .. }) | None
    );
    if showing {
        window = window.child(card(s, k));
    }
    window
}

/// The header and body of the screen the card shows.
fn screen(s: &App, k: &Kit) -> (El, El) {
    match &s.screen {
        Screen::Vault => (search(s, k), vault(s, k)),
        // DELETABLE(v1-migrate): the kits an upgrade makes show only in
        // Deadbolt's window, so the first unlock happens there.
        Screen::Locked if s.upgrade_waits() => (
            title(k, "upgrade", k.glyph.lock, "Open Deadbolt to upgrade to v2"),
            message(
                k,
                "upgrade",
                "Unlock in Deadbolt's window once to move your vaults to v2. It shows each one's new recovery kit.",
                Some(
                    Button::new("Open Deadbolt")
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Large)
                        .on_press_tx(|s: &mut App, tx| s.open_main(tx))
                        .build(k),
                ),
            ),
        ),
        Screen::Locked => (
            title(k, "locked", k.glyph.lock, "Unlock Deadbolt"),
            locked_screen(s, k),
        ),
        Screen::Onboarding => (
            title(k, "setup", k.glyph.lock, "Set up Deadbolt"),
            message(
                k,
                "setup",
                "This device has no vault yet. Create one, or join one from your other device, in Deadbolt's window.",
                Some(
                    Button::new("Open Deadbolt")
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Large)
                        .on_press_tx(|s: &mut App, tx| s.open_main(tx))
                        .build(k),
                ),
            ),
        ),
        #[cfg(target_os = "macos")]
        Screen::Installation(reason) => (
            title(k, "installation", k.glyph.lock, reason.title()),
            message(
                k,
                "installation",
                reason.message(),
                Some(crate::view::recovery_button(k, reason)),
            ),
        ),
        Screen::Failed(error) => (
            title(k, "failed", k.glyph.lock, "Can't reach Deadbolt"),
            message(
                k,
                "failed",
                error,
                Some(
                    Button::new("Try again")
                        .variant(ButtonVariant::Neutral)
                        .control_size(ControlSize::Large)
                        .on_press(|s: &mut App| s.retry())
                        .build(k),
                ),
            ),
        ),
        Screen::Connecting => (
            title(k, "connecting", k.glyph.lock, "Deadbolt"),
            message(k, "connecting", "Starting Deadbolt…", None),
        ),
    }
}

/// The card's soft shadow: how far down it's cast, its blur and its spread.
const AMBIENT: (f32, f32, f32) = (6.0, 12.0, -2.0);
/// How far below the card that shadow still paints: its offset less what the
/// spread pulls in, plus the blur's reach (Rune draws a Gaussian of sigma
/// blur / 2 out to 3 sigma + 1).
const SHADOW_REACH: f32 = AMBIENT.0 + AMBIENT.2 + (AMBIENT.1 * 0.5 * 3.0 + 1.0);
// The window's margin holds all of it, so the shadow fades out rather than
// ending on the window's edge.
const _: () = assert!(super::MARGIN >= SHADOW_REACH);

fn elevate_card(k: &Kit, card: El) -> El {
    let ambient = Shadow {
        y: AMBIENT.0,
        blur: AMBIENT.1,
        spread: AMBIENT.2,
        color: k.dark_a(if k.dark { 0.52 } else { 0.11 }),
        ..Shadow::default()
    };
    let contact = Shadow {
        y: 2.0,
        blur: 5.0,
        spread: -1.0,
        color: k.dark_a(if k.dark { 0.32 } else { 0.06 }),
        ..Shadow::default()
    };
    let ring = Shadow {
        spread: 1.0,
        color: if k.dark {
            k.light(0.11)
        } else {
            k.dark_a(0.10)
        },
        ..Shadow::default()
    };
    let sheen = Shadow {
        y: 0.5,
        color: if k.dark { k.light(0.06) } else { k.light(0.8) },
        inset: true,
        ..Shadow::default()
    };
    card.box_shadow(ambient)
        .box_shadow(contact)
        .box_shadow(ring)
        .box_shadow(sheen)
}

fn card(s: &App, k: &Kit) -> El {
    // An agent's Ask takes the card over the vault at intrinsic height, and
    // waits above the unlock prompt while locked.
    let ask_mode = s.shown_ask().is_some();
    let (header, body) = super::ask::card(s, k).unwrap_or_else(|| screen(s, k));
    let close = Spring::new(CLOSE as f32, 0.0);
    let mut shell = col()
        .key("card")
        .w_full()
        .radius(if ask_mode { ASK_RADIUS } else { CARD_RADIUS })
        .continuous_corners()
        .fill(k.c.bg_base)
        // Only the close fades (`summon` settles what's inside).
        .transition(Transition::asymmetric(
            Transition::identity(),
            Transition::opacity().springs(SpringPair::new(close, close)),
        ));
    shell = if ask_mode {
        shell.max_w(ASK_W)
    } else {
        shell.h_full()
    };
    let body_el = if ask_mode {
        crate::view::scroll_col("ask-body-scroll")
            .w_full()
            .max_h(ASK_BODY_MAX_H)
            .child(body)
            .transition(replace())
    } else {
        body.transition(replace())
    };
    let mut body_wrap = col().key("body").w_full().child(body_el);
    if !ask_mode {
        body_wrap = body_wrap.grow(1.0).min_h(0.0);
    }
    let (top_rule, bottom_rule) = if ask_mode {
        (
            el().key("rule-top").h(0.5).w_full().fill(k.c.border_weak),
            el().key("rule-bottom")
                .h(0.5)
                .w_full()
                .fill(k.c.border_weak),
        )
    } else {
        (rule("rule-top", k), rule("rule-bottom", k))
    };
    let card = elevate_card(k, shell)
        .child(header.transition(replace()))
        .child(top_rule)
        .child(body_wrap)
        .child(bottom_rule)
        .child(footer(s, k));
    match crate::palette::view(s, k, None) {
        // Over a scrim the card's own corners clip, as the window's is.
        Some(actions) => card.child(
            col()
                .key("over")
                .pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0))
                .radius(CARD_RADIUS)
                .continuous_corners()
                .fill(crate::vault::scrim(k))
                .items_end()
                .justify_end()
                .pr(16.0)
                .pb(FOOTER_H + 8.0)
                .transition(instant())
                .instant_changes()
                .on_press_tx(|s: &mut App, tx| {
                    tx.instant();
                    s.dismiss_palette(tx);
                })
                .child(actions.on_press(|_: &mut App| {})),
        ),
        None => card,
    }
}

pub(super) fn rule(key: &str, k: &Kit) -> El {
    el().key(key).h(1.0).w_full().fill(k.c.border_weak)
}

pub(super) fn header(key: &str) -> El {
    row()
        .key(key)
        .w_full()
        .h(HEADER_H)
        .px(18.0)
        .gap(10.0)
        .center_y()
}

/// A flat field filling the header: a press anywhere on it, the icon too,
/// lands in the field. While the copy's confirmation shows it takes nothing.
fn search(s: &App, k: &Kit) -> El {
    let mut field = TextInput::new(&s.search)
        .plain()
        .placeholder(search_placeholder(s))
        .leading_icon(k.glyph.search)
        .leading_icon_size(17.0)
        .text_style(PANEL_HEADER)
        .height(HEADER_H)
        .width(None)
        .on_key(|s: &mut App, ev, tx| s.panel_search_key(ev, tx))
        .on_change(|s: &mut App, _| s.search_changed());
    if !s.panel_inert() {
        field = field.on_edit(|s: &mut App| &mut s.search);
        if !s.search.text.is_empty() {
            field = field
                .clear_button()
                .on_action(|s: &mut App, _| s.clear_search());
        }
    }
    if s.search.text.is_empty() && !s.items.is_empty() {
        let vname = vault_name(s, "");
        if !vname.is_empty() {
            field = field.trailing(
                row()
                    .key("vault-pill")
                    .h(20.0)
                    .px(7.0)
                    .center_y()
                    .radius(5.0)
                    .continuous_corners()
                    .fill(if k.dark {
                        k.c.layer_01
                    } else {
                        k.dark_a(0.045)
                    })
                    .child(
                        text(vname.to_owned())
                            .font(k.ty.small)
                            .color(k.c.text_muted),
                    ),
            );
        }
    }
    header("search")
        .px(10.0)
        .child(field.build(k).key("search-field").label("Search items"))
}

/// Icon and text where the search field puts its own.
fn title(k: &Kit, key: &str, glyph: &'static Icon, label: &str) -> El {
    header(key)
        .gap(8.0)
        .child(icon(glyph, 17.0).color(k.c.icon_muted))
        .child(
            text(label.to_owned())
                .font(PANEL_HEADER)
                .color(k.c.text_strong),
        )
}

/// The list beside the selected item, or a centred empty state when nothing matches.
fn vault(s: &App, k: &Kit) -> El {
    let visible = s.visible_at();
    if s.loaded && s.items.is_empty() {
        return empty_state(
            k,
            "empty",
            "No items yet",
            "Add or import items in Deadbolt's window.",
            Some(
                Button::new("Open Deadbolt")
                    .variant(ButtonVariant::Neutral)
                    .control_size(ControlSize::Regular)
                    .on_press_tx(|s: &mut App, tx| s.open_main(tx))
                    .build(k)
                    .key("open-main"),
            ),
        );
    }
    if s.loaded && visible.is_empty() {
        return empty_state(
            k,
            "no-match",
            "No matches",
            &format!("Nothing matches “{}”.", s.search.text.trim()),
            Some(
                Button::new("Clear search")
                    .variant(ButtonVariant::Neutral)
                    .control_size(ControlSize::Regular)
                    .on_press(|s: &mut App| s.clear_search())
                    .build(k)
                    .key("clear-search"),
            ),
        );
    }
    let sidebar_tint = if k.dark {
        k.dark_a(0.18)
    } else {
        k.dark_a(0.016)
    };
    row()
        .key("split")
        .w_full()
        .h_full()
        .items_stretch()
        .child(
            col()
                .key("list-col")
                .w(LIST_W)
                .h_full()
                .fill(sidebar_tint)
                .child(crate::vault::item_list(s, k, &visible).w_full().h_full()),
        )
        .child(el().key("rule-side").w(1.0).h_full().fill(k.c.border_weak))
        .child(super::item::view(s, k))
}

fn empty_state(k: &Kit, key: &str, heading: &str, detail: &str, action: Option<El>) -> El {
    col()
        .key(key)
        .w_full()
        .h_full()
        .center()
        .pb(12.0)
        .transition(instant())
        .child(
            col()
                .w(320.0)
                .items_start()
                .gap(6.0)
                .child(
                    text(heading.to_owned())
                        .font(k.ty.body_medium)
                        .color(k.c.text_strong),
                )
                .child(
                    text(detail.to_owned())
                        .font(k.ty.text_small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                )
                .children(action.map(|a| a.mt(6.0))),
        )
}

fn lock_about(s: &App) -> String {
    match device_name(s) {
        Some(name) => format!("Enter your passphrase for {name}."),
        None => "Enter your passphrase to unlock.".into(),
    }
}

/// Standalone lock body inside the full-height Quick Panel card, optically centred.
fn locked_screen(s: &App, k: &Kit) -> El {
    let mut inner = col().key("unlock").w(360.0).gap(12.0).items_start();
    if s.quick_unlock_ready() && s.passphrase.text.is_empty() {
        inner = inner
            .children(touch_id_button(s, k))
            .children(unlock_error(s, k));
    } else {
        inner = inner
            .child(
                text(lock_about(s))
                    .key("about")
                    .font(k.ty.text_small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full(),
            )
            .child(passphrase_field(s, k))
            .children(unlock_error(s, k));
    }
    col()
        .key("unlock-wrap")
        .w_full()
        .h_full()
        .center()
        .pb(12.0)
        .child(inner)
}

fn message(k: &Kit, key: &str, body: &str, action: Option<El>) -> El {
    col()
        .key(format!("{key}-wrap"))
        .w_full()
        .h_full()
        .center()
        .pb(12.0)
        .child(
            col()
                .key(format!("{key}-body"))
                .w(380.0)
                .gap(14.0)
                .items_start()
                .child(
                    text(body.to_owned())
                        .key("message")
                        .font(k.ty.text_small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                )
                .children(action.map(|a| a.key("action"))),
        )
}

/// The grounded footer tray at the bottom of the card.
pub(super) fn bar(k: &Kit) -> El {
    row()
        .key("footer")
        .w_full()
        .h(FOOTER_H)
        .px(16.0)
        .gap(10.0)
        .center_y()
        .corners([0.0, 0.0, CARD_RADIUS, CARD_RADIUS])
        .continuous_corners()
        .fill(if k.dark { k.c.bg_deep } else { k.dark_a(0.028) })
}

/// What ⏎ does, rolling into the copy's line (as in the vault's copy notice)
/// once it lands or if it failed; a notice replaces it. The other keys sit on
/// the right.
fn footer(s: &App, k: &Kit) -> El {
    if let Some(ask) = s.shown_ask() {
        return super::ask::footer(s, k, ask);
    }
    let copied = matches!(s.panel_phase(), Some(Phase::Copied { .. }));
    let copy = s
        .copy
        .as_ref()
        .filter(|copy| copied || copy.error.is_some());
    let enter = enter_does(s);
    let line = if let (None, Some(notice)) = (copy, &s.notice) {
        Some(
            row()
                .key(format!("notice:{notice}"))
                .shrink()
                .center_y()
                .transition(replace())
                .child(
                    text(notice.clone())
                        .font(k.ty.text_small)
                        .color(k.c.text_muted)
                        .truncate(),
                ),
        )
    } else if copy.is_some() || !enter.is_empty() {
        Some(copy_line(k, "footer-line", copy, enter, false))
    } else {
        None
    };
    // The line takes the room the keys leave, and gives it up to them when
    // it's short (a narrow card, a long notice): it fades out at its end
    // rather than pushing `esc Close` off the card.
    let lead = row()
        .key("footer-lead")
        .grow(1.0)
        .shrink()
        .min_w(0.0)
        .h_full()
        .center_y()
        .clip_fade(0.0, 0.0, 16.0, 0.0)
        .children(line);
    let mut bar = bar(k).child(lead).children(extra_copy_hints(s, k));
    if s.screen == Screen::Vault && s.selected_item().is_some() {
        bar = bar.child(hint(k, "h-actions", &["⌘", "K"], "Actions"));
    }
    bar.child(hint(k, "h-close", &["esc"], "Close"))
}

pub(super) fn enter_does(s: &App) -> &'static str {
    match &s.screen {
        Screen::Vault => s.enter_hint().unwrap_or_default(),
        Screen::Locked if s.quick_unlock_ready() && s.passphrase.text.is_empty() => {
            if s.unlock_method() == deadbolt_proto::daemon::UnlockMethod::DeviceSession {
                "Unlock"
            } else {
                "Touch ID"
            }
        }
        Screen::Locked => "Unlock",
        Screen::Onboarding => "Open Deadbolt",
        #[cfg(target_os = "macos")]
        Screen::Installation(reason) => reason.label(),
        Screen::Failed(_) => "Try again",
        Screen::Connecting => "",
    }
}
