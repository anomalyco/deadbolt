//! Single-surface floating approval card (`browser-fill`, `browser-enroll`, and
//! `deadbolt ask` secret brokering): semantic glyph per request family, flat
//! hairline sections, deduplicated verified facts on a label column sized to
//! the labels the card shows, unverified caller claims in one tinted well that
//! shares the facts' value spine, a thin countdown meter, and a footer whose
//! default action is as crisp in dark mode as in light.

use deadbolt_proto::daemon::{AskDecision, UnlockMethod, sanitize_untrusted_text};
use rune::{Anim, Color, Cursor, El, Shadow, TextStyle, col, el, icon, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Kit};

use super::super::view::ASK_RADIUS;
use super::{Ask, AskKind};
use crate::model::{App, Screen};
use crate::onboarding::view::DEVICES;
use crate::view::brand;
use crate::view::theme::{BROWSER, GLOBE, KEYHOLE, LOGIN, crisp_contrast};
use crate::view::{keycap, passphrase_field, scroll_col, tnum, unlock_error};

const INSET: f32 = 18.0;
/// The body's top and bottom padding (the header's too), and the gap between
/// its sections (candidates, facts, the unverified well, the note). A
/// three-candidate cross-device card must still fit the body's scroll height
/// without scrolling (`ask_cards_never_scroll_at_their_standard_size`).
const BODY_PY: f32 = 12.0;
const SECTION_GAP: f32 = 12.0;
/// A fact row's height and the gap between rows: one 24 pt pitch in every block.
const ROW_H: f32 = 20.0;
const ROW_GAP: f32 = 4.0;
/// Between a fact's label column and its value.
const LABEL_GAP: f32 = 14.0;
/// The unverified well's side padding (its labels sit this far in, so the
/// column grows by it and values keep one spine) and its corners, which the
/// candidate list shares.
const WELL_PAD: f32 = 10.0;
const WELL_RADIUS: f32 = 9.0;
/// A candidate row, and the list's padding around its rows.
const CAND_H: f32 = 26.0;
const CAND_PAD: f32 = 3.0;

fn headline_style(dark: bool) -> TextStyle {
    TextStyle::new(15.0, if dark { 560.0 } else { 600.0 })
        .lh(20.0)
        .tracking(-0.15)
}

fn monogram_style(dark: bool) -> TextStyle {
    TextStyle::new(15.0, if dark { 580.0 } else { 620.0 })
        .lh(16.0)
        .tracking(-0.2)
}

const SECTION_EYEBROW: TextStyle = TextStyle::new(11.0, 500.0).lh(14.0).tracking(0.02);

/// The card's header and body for the Ask, if one shows.
pub(in crate::panel) fn card(s: &App, k: &Kit) -> Option<(El, El)> {
    let ask = s.shown_ask()?;
    let waiting = s.screen == Screen::Locked;
    let kind = ask.kind();

    let tile_mark = if waiting {
        icon(k.glyph.lock, 17.0).color(k.c.icon_base)
    } else if ask.remote {
        icon(&DEVICES, 17.0).color(k.c.icon_base)
    } else {
        match kind {
            AskKind::BrowserSignIn | AskKind::BrowserPassword => {
                if let Some(mark) = brand::for_host(&ask.destination) {
                    icon(mark.icon, 17.0).key("ask-brand").color(brand::ink(
                        mark,
                        k.c.layer_02,
                        k.c.icon_base,
                    ))
                } else if let Some(letter) = ask.site_monogram() {
                    text(letter.to_string())
                        .key("ask-monogram")
                        .font(monogram_style(k.dark))
                        .color(k.c.text_strong)
                } else {
                    icon(&GLOBE, 17.0).key("ask-globe").color(k.c.icon_base)
                }
            }
            AskKind::BrowserConnect => icon(&BROWSER, 17.0).color(k.c.icon_base),
            AskKind::Confirm => icon(&KEYHOLE, 17.0).color(k.c.icon_base),
            AskKind::Broker => icon(&LOGIN, 17.0).color(k.c.icon_base),
        }
    };

    let tile = row()
        .key("ask-tile")
        .size(34.0, 34.0)
        .center()
        .radius(9.0)
        .continuous_corners()
        .fill(if k.dark {
            k.c.layer_02
        } else {
            k.dark_a(0.045)
        })
        .box_shadow(Shadow {
            spread: 0.5,
            color: k.c.border_weak,
            inset: true,
            ..Shadow::default()
        })
        .child(tile_mark);

    let title_str = ask.title(waiting);
    // Remote headlines show verified scope metadata (`Vault · host`); local
    // cards name the kernel-observed caller once without repeating the title.
    let subtitle = if ask.remote {
        let host = ask.destination_host();
        let active_vault = ask.active_vault();
        let scope_meta = if !waiting && !active_vault.is_empty() {
            format!("{active_vault} · {host}")
        } else {
            host
        };
        row().key("caller-line").child(
            text(scope_meta)
                .key("remote-meta")
                .font(k.ty.text_xsmall_medium)
                .color(k.c.text_muted)
                .truncate_fade(),
        )
    } else {
        let (caller_base, caller_unverified) = ask.caller_parts();
        let mut line = row()
            .key("caller-line")
            .gap(5.0)
            .center_y()
            .child(
                text("Requested by")
                    .font(k.ty.text_xsmall)
                    .color(k.c.text_muted),
            )
            .child(
                text(caller_base.to_owned())
                    .key("caller")
                    .font(k.ty.text_xsmall_medium)
                    .color(k.c.text_base)
                    .shrink()
                    .min_w(0.0)
                    .truncate_fade(),
            );
        if caller_unverified {
            line = line.child(quiet_chip(k, "unverified".into()));
        }
        line
    };

    let mut head = row()
        .key(if waiting { "ask-locked" } else { "ask" })
        .w_full()
        .px(INSET)
        .py(BODY_PY)
        .gap(12.0)
        .center_y()
        .child(tile)
        .child(
            col()
                .key("ask-titles")
                .gap(2.0)
                .grow(1.0)
                .shrink()
                .min_w(0.0)
                .child(
                    text(title_str)
                        .key("title")
                        .font(headline_style(k.dark))
                        .color(k.c.text_strong)
                        .wrap(),
                )
                .child(subtitle),
        );

    // Only cross-device requests carry a tag, in the same chip as the card's
    // other tags; local cards avoid redundant "Approval" / "Local broker" labels.
    if ask.remote {
        head = head.child(quiet_chip(k, "Cross-device".into()));
    }

    let body = if waiting {
        locked_body(s, k, ask)
    } else if ask.confirm.is_some() {
        confirm_body(s, k, ask)
    } else {
        broker_body(s, k, ask)
    };
    Some((head, body))
}

fn hairline(k: &Kit, key: &str) -> El {
    el().key(key).w_full().h(0.5).fill(k.c.border_weak)
}

/// One label/value row before layout, so the card can size its label column
/// to the labels it shows.
struct Fact {
    label: &'static str,
    value: El,
    /// A value that can wrap (an origin, a credential list, a purpose) hangs
    /// from the label's line instead of centring on it.
    top: bool,
}

impl Fact {
    fn new(label: &'static str, value: El) -> Fact {
        Fact {
            label,
            value,
            top: false,
        }
    }

    fn hanging(label: &'static str, value: El) -> Fact {
        Fact {
            label,
            value,
            top: true,
        }
    }
}

/// The label column: as wide as the widest label shown, unverified ones plus
/// the well's padding, so a lone `Login` sits beside its value while a
/// `Destination` and a `Command` still share one value spine.
fn label_column(k: &Kit, verified: &[Fact], claims: &[Fact]) -> f32 {
    let w = |f: &Fact| rune::text::measure(f.label, &[], k.ty.text_xsmall, None).0;
    let verified = verified.iter().map(w).fold(0.0, f32::max);
    let claims = claims.iter().map(|f| w(f) + WELL_PAD).fold(0.0, f32::max);
    verified.max(claims).ceil()
}

/// A flat fact row: muted label on the column, value from the shared spine.
fn fact_row(k: &Kit, fact: Fact, label_w: f32) -> El {
    let name = text(fact.label)
        .key("name")
        .font(k.ty.text_xsmall)
        .color(k.c.text_muted)
        .w(label_w)
        .truncate()
        .min_w(label_w);
    let r = row()
        .key(format!("fact-{}", fact.label))
        .w_full()
        .min_h(ROW_H)
        .gap(LABEL_GAP);
    let r = if fact.top {
        r.items_start().child(name.pt(1.0))
    } else {
        r.center_y().child(name)
    };
    r.child(fact.value.key("value").grow(1.0).shrink().min_w(0.0))
}

/// The verified facts, one per row, or nothing when there are none.
fn facts_block(k: &Kit, facts: Vec<Fact>, label_w: f32) -> Option<El> {
    (!facts.is_empty()).then(|| {
        col()
            .key("what")
            .w_full()
            .gap(ROW_GAP)
            .children(facts.into_iter().map(|f| fact_row(k, f, label_w)))
    })
}

/// The one fill every unverified block sits on: no rail, no border, so it
/// reads as apart from the verified facts without a second outline.
fn well_fill(k: &Kit) -> Color {
    k.c.text_base.alpha(if k.dark { 0.045 } else { 0.03 })
}

fn confirm_facts(k: &Kit, ask: &Ask) -> Vec<Fact> {
    let mut facts = Vec::new();
    if ask.kind() == AskKind::BrowserPassword {
        let value = |s: &str| {
            text(s.to_owned())
                .font(k.ty.text_small_medium)
                .color(k.c.text_strong)
                .wrap()
        };
        facts.push(Fact::hanging("Login", value(&ask.service)));
        if let Some(user) = ask.confirm.as_ref().and_then(|c| c.username.as_deref()) {
            facts.push(Fact::hanging("Username", value(user)));
        }
        facts.push(Fact::hanging("Vault", value(&ask.vault)));
    }
    if ask.kind() == AskKind::BrowserSignIn && ask.candidates.is_empty() {
        let title_label = ask.browser_login_label();
        let username = ask
            .confirm
            .as_ref()
            .and_then(|c| c.username.as_deref())
            .map(str::trim)
            .filter(|u| !u.is_empty());
        let saved_host = ask
            .confirm
            .as_ref()
            .and_then(|c| c.saved_host.as_deref())
            .map(str::trim)
            .filter(|h| !h.is_empty());

        let mut lines: Vec<El> = Vec::new();
        match (title_label, username) {
            (Some(label), Some(user)) if !user.eq_ignore_ascii_case(&label) => {
                lines.push(
                    text(label)
                        .font(k.ty.text_small_medium)
                        .color(k.c.text_strong)
                        .truncate_fade(),
                );
                lines.push(
                    text(user.to_owned())
                        .key("login-username")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .truncate_fade(),
                );
            }
            (Some(label), _) => {
                lines.push(
                    text(label)
                        .font(k.ty.text_small_medium)
                        .color(k.c.text_strong)
                        .truncate_fade(),
                );
            }
            (None, Some(user)) => {
                lines.push(
                    text(user.to_owned())
                        .key("login-username")
                        .font(k.ty.text_small_medium)
                        .color(k.c.text_strong)
                        .truncate_fade(),
                );
            }
            (None, None) => {}
        }
        if let Some(sh) = saved_host {
            lines.push(
                text(format!("Saved for {sh}"))
                    .key("saved-host")
                    .font(k.ty.small)
                    .color(k.c.text_faint)
                    .truncate_fade(),
            );
        }
        match lines.len() {
            0 => {}
            1 => facts.push(Fact::new("Login", lines.remove(0))),
            _ => facts.push(Fact::hanging("Login", col().gap(2.0).children(lines))),
        }
    }
    if ask.needs_origin_row() {
        let insecure = ask.is_insecure_http();
        let origin_text = text(ask.display_origin())
            .font(k.ty.mono)
            .color(if insecure {
                k.c.warning.fg
            } else {
                k.c.text_strong
            })
            .wrap();
        let val = if insecure {
            col()
                .gap(4.0)
                .items_start()
                .child(origin_text)
                .child(warning_chip(k, "HTTP · not encrypted"))
        } else {
            origin_text
        };
        facts.push(Fact::hanging("Origin", val));
    }
    facts
}

/// Body for yes/no confirmation cards (`browser-fill`, `browser-enroll`).
fn confirm_body(s: &App, k: &Kit, ask: &Ask) -> El {
    let facts = confirm_facts(k, ask);
    let label_w = label_column(k, &facts, &[]);
    let mut sections: Vec<El> = Vec::new();
    if !ask.candidates.is_empty() {
        sections.push(candidate_picker(s, k, ask));
    }
    sections.extend(facts_block(k, facts, label_w));
    if !ask.purpose.is_empty() {
        sections.push(purpose_quote(k, ask.caller_parts().0, &ask.purpose));
    }
    if let Some(err) = &ask.error {
        sections.push(error_line(k, err));
    } else if let Some(confirm) = &ask.confirm
        && !confirm.note.is_empty()
    {
        sections.push(note_line(k, &confirm.note, true));
    }
    col()
        .key("ask-body")
        .w_full()
        .px(INSET)
        .py(BODY_PY)
        .gap(SECTION_GAP)
        .children(sections)
}

/// An unverified caller purpose on a `confirm` card: a calm caller-attributed
/// eyebrow (`From OpenCode · unverified`) over the curly-quoted words, sharing
/// the same soft surface well and eyebrow typography as `claims_well`.
fn purpose_quote(k: &Kit, caller_base: &str, purpose: &str) -> El {
    let from = if caller_base.trim().is_empty() {
        "Caller reason".to_owned()
    } else {
        format!("From {}", caller_base.trim())
    };
    col()
        .key("caller-supplied")
        .w_full()
        .px(WELL_PAD)
        .pt(7.0)
        .pb(8.0)
        .gap(3.0)
        .radius(WELL_RADIUS)
        .continuous_corners()
        .fill(well_fill(k))
        .child(
            row()
                .key("caller-supplied-label")
                .w_full()
                .gap(4.0)
                .center_y()
                .child(
                    text(from)
                        .font(SECTION_EYEBROW)
                        .color(k.c.text_faint)
                        .shrink()
                        .min_w(0.0)
                        .truncate_fade(),
                )
                .child(text("·").font(SECTION_EYEBROW).color(k.c.text_faint))
                .child(
                    text("unverified")
                        .font(SECTION_EYEBROW)
                        .color(k.c.text_faint),
                ),
        )
        .child(
            text(format!("“{purpose}”"))
                .key("purpose-quote")
                .font(k.ty.text_small)
                .color(k.c.text_base)
                .w_full()
                .wrap(),
        )
}

/// Body for `deadbolt ask` secret broker cards (local and cross-device).
fn broker_body(s: &App, k: &Kit, ask: &Ask) -> El {
    let scope = scope_facts(k, ask, false);
    let claims = claim_facts(k, ask);
    let label_w = label_column(k, &scope, &claims);

    let mut body = col()
        .key("ask-body")
        .w_full()
        .px(INSET)
        .py(BODY_PY)
        .gap(SECTION_GAP);
    if !ask.candidates.is_empty() {
        body = body.child(candidate_picker(s, k, ask));
    }
    body = body
        .children(facts_block(k, scope, label_w))
        .children(claims_well(k, claims, label_w));

    if let Some(err) = &ask.error {
        body.child(error_line(k, err))
    } else {
        let note_copy = if ask.remote {
            "Touch ID required · secret stays in Deadbolt on your other device."
        } else {
            "Brokered locally · caller never sees the secret."
        };
        body.child(note_line(k, note_copy, false))
    }
}

/// Body while Deadbolt is locked and an approval waits on unlock.
fn locked_body(s: &App, k: &Kit, ask: &Ask) -> El {
    let mut body = col()
        .key("ask-locked-body")
        .w_full()
        .px(INSET)
        .py(BODY_PY)
        .gap(SECTION_GAP);

    if ask.confirm.is_some() {
        let facts = confirm_facts(k, ask);
        let label_w = label_column(k, &facts, &[]);
        body = body.children(facts_block(k, facts, label_w));
        if !ask.purpose.is_empty() {
            body = body.child(purpose_quote(k, ask.caller_parts().0, &ask.purpose));
        }
    } else {
        let scope = scope_facts(k, ask, true);
        let claims = claim_facts(k, ask);
        let label_w = label_column(k, &scope, &claims);
        body = body
            .children(facts_block(k, scope, label_w))
            .children(claims_well(k, claims, label_w));
    }

    if !s.quick_unlock_ready() || !s.passphrase.text.is_empty() {
        body = body
            .child(hairline(k, "rule-unlock"))
            .child(passphrase_field(s, k));
        if !s.window_focused {
            body = body.child(
                text("Click card to enter passphrase")
                    .key("unfocused-unlock-hint")
                    .font(k.ty.small)
                    .color(k.c.text_faint),
            );
        }
    }
    body.children(unlock_error(s, k))
}

fn candidate_picker(s: &App, k: &Kit, ask: &Ask) -> El {
    let inert = s.panel_inert() || ask.deciding.is_some();
    let is_browser_sign_in = ask.kind() == AskKind::BrowserSignIn;
    let rows: Vec<El> = ask
        .candidates
        .iter()
        .enumerate()
        .map(|(idx, cand)| {
            let active = idx == ask.selected;
            let dot = if active {
                row()
                    .size(14.0, 14.0)
                    .center()
                    .radius(7.0)
                    .fill(k.c.text_accent)
                    .child(row().size(5.0, 5.0).radius(2.5).fill(k.c.bg_base))
            } else {
                row().size(14.0, 14.0).radius(7.0).box_shadow(Shadow {
                    spread: 1.0,
                    color: k.c.border_base,
                    inset: true,
                    ..Shadow::default()
                })
            };
            let distinct_detail = (!cand.detail.is_empty()
                && !cand.detail.eq_ignore_ascii_case(&cand.title))
            .then_some(cand.detail.as_str());
            let (meta_lead, meta_tail) = if is_browser_sign_in {
                match (distinct_detail, cand.vault_name.is_empty()) {
                    (Some(d), false) => (Some(d.to_owned()), Some(cand.vault_name.clone())),
                    (Some(d), true) => (Some(d.to_owned()), None),
                    (None, false) => (None, Some(cand.vault_name.clone())),
                    (None, true) => (None, None),
                }
            } else {
                let field = sanitize_untrusted_text(&cand.target.field, 64);
                if let Some(d) = distinct_detail {
                    (
                        Some(d.to_owned()),
                        (!cand.vault_name.is_empty()).then(|| cand.vault_name.clone()),
                    )
                } else if cand.vault_name.is_empty() {
                    (None, (!field.is_empty()).then_some(field))
                } else if field.is_empty() {
                    (None, Some(cand.vault_name.clone()))
                } else {
                    (Some(cand.vault_name.clone()), Some(field))
                }
            };
            let active_fill = k.c.text_base.alpha(if k.dark { 0.08 } else { 0.055 });
            let mut r = row()
                .key(format!("cand-{idx}"))
                .w_full()
                .h(CAND_H)
                .px(10.0)
                .gap(9.0)
                .center_y()
                .radius(WELL_RADIUS - CAND_PAD)
                .continuous_corners()
                .focusable(false)
                .preserve_focus_on_press(true)
                .fill(if active {
                    active_fill
                } else {
                    Color::TRANSPARENT
                })
                .child(dot)
                .child(
                    text(cand.title.clone())
                        .font(if active {
                            k.ty.text_small_medium
                        } else {
                            k.ty.text_small
                        })
                        .color(if active {
                            k.c.text_strong
                        } else {
                            k.c.text_base
                        })
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0)
                        .truncate_fade(),
                );
            match (meta_lead, meta_tail) {
                (Some(lead), Some(tail)) => {
                    r = r.child(
                        row()
                            .gap(4.0)
                            .center_y()
                            .max_w(230.0)
                            .child(
                                text(lead)
                                    .font(k.ty.small)
                                    .color(k.c.text_muted)
                                    .shrink()
                                    .min_w(0.0)
                                    .truncate(),
                            )
                            .child(
                                text(format!("· {tail}"))
                                    .font(k.ty.small)
                                    .color(k.c.text_muted)
                                    .max_w(96.0)
                                    .truncate(),
                            ),
                    );
                }
                (Some(only), None) | (None, Some(only)) => {
                    r = r.child(
                        text(only)
                            .font(k.ty.small)
                            .color(k.c.text_muted)
                            .max_w(220.0)
                            .truncate(),
                    );
                }
                (None, None) => {}
            }
            if !inert {
                r = r
                    .cursor(Cursor::Pointer)
                    .hover(k.c.hover)
                    .press(k.c.pressed)
                    .hover_motion(Anim::INSTANT, Anim::INSTANT)
                    .on_press_tx(move |s: &mut App, tx| s.select_ask_candidate(idx, tx));
            }
            r
        })
        .collect();

    let list = col().w_full().padding(CAND_PAD).gap(1.0).children(rows);
    let inner = if ask.candidates.len() > 3 {
        // Exactly three rows show; the rest scroll.
        scroll_col("ask-cand-scroll")
            .w_full()
            .max_h(CAND_H * 3.0 + 2.0 + CAND_PAD * 2.0)
            .child(list)
    } else {
        list
    };

    col()
        .key("candidates")
        .w_full()
        .radius(WELL_RADIUS)
        .continuous_corners()
        .fill(k.c.text_base.alpha(if k.dark { 0.025 } else { 0.02 }))
        .box_shadow(Shadow {
            spread: 0.5,
            color: k.c.border_weak,
            inset: true,
            ..Shadow::default()
        })
        .child(inner)
}

fn scope_facts(k: &Kit, ask: &Ask, waiting: bool) -> Vec<Fact> {
    let mut facts = Vec::new();
    // Render every resolved `(title, field)` entry when authorizing multiple
    // exact items, or the single credential row on remote exact asks (whose
    // headline shows `"Approve from <device>"`).
    if !waiting && ask.candidates.is_empty() {
        if ask.items.len() > 1 {
            let list = scroll_col("ask-cred-list")
                .w_full()
                .max_h(88.0)
                .gap(ROW_GAP)
                .children(ask.items.iter().enumerate().map(|(idx, item)| {
                    row()
                        .key(format!("cred-{idx}"))
                        .w_full()
                        .gap(8.0)
                        .center_y()
                        .child(
                            text(item.title.clone())
                                .font(k.ty.text_small_medium)
                                .color(k.c.text_strong)
                                .shrink()
                                .min_w(0.0)
                                .truncate_fade(),
                        )
                        .child(quiet_chip(k, item.field.clone()))
                }));
            facts.push(Fact::hanging("Credentials", col().child(list)));
        } else if ask.remote {
            let (title_text, field_text) = match ask.items.first() {
                Some(item) => (item.title.clone(), Some(item.field.clone())),
                None => (ask.service.clone(), None),
            };
            let mut cred_val = row().gap(8.0).center_y().child(
                text(title_text)
                    .font(k.ty.text_small_medium)
                    .color(k.c.text_strong)
                    .shrink()
                    .min_w(0.0)
                    .truncate_fade(),
            );
            if let Some(f) = field_text {
                cred_val = cred_val.child(quiet_chip(k, f));
            }
            facts.push(Fact::new("Credential", cred_val));
        }
    }

    if !ask.destination.is_empty() {
        facts.push(Fact::new(
            "Destination",
            text(ask.destination.clone())
                .font(k.ty.mono)
                .color(k.c.text_strong)
                .truncate_fade(),
        ));
    }

    let active_vault = ask.active_vault();
    if !waiting && ask.candidates.is_empty() && !active_vault.is_empty() {
        let mut vault_val = row().gap(8.0).center_y().child(
            text(active_vault.to_owned())
                .font(k.ty.text_small)
                .color(k.c.text_base)
                .shrink()
                .min_w(0.0)
                .truncate_fade(),
        );
        if !ask.remote
            && ask.items.len() == 1
            && let Some(item) = ask.items.first()
        {
            vault_val = vault_val.child(quiet_chip(k, item.field.clone()));
        }
        facts.push(Fact::new("Vault", vault_val));
    }
    facts
}

/// Unverified caller-supplied claims on a secret broker request (`Caller` on
/// remote envelopes, `Carried` on local asks, `Command`, and `Purpose`).
fn claim_facts(k: &Kit, ask: &Ask) -> Vec<Fact> {
    let mut facts = Vec::new();
    if ask.remote && (!ask.caller.is_empty() || !ask.carried.is_empty()) {
        let mut caller_val = row().gap(8.0).center_y();
        if !ask.caller.is_empty() {
            caller_val = caller_val.child(
                text(ask.caller.clone())
                    .key("caller")
                    .font(k.ty.text_small)
                    .color(k.c.text_base)
                    .shrink()
                    .min_w(0.0)
                    .truncate_fade(),
            );
        }
        if !ask.carried.is_empty() {
            caller_val = caller_val.child(quiet_chip(k, ask.carried.clone()));
        }
        facts.push(Fact::new("Caller", caller_val));
    } else if !ask.remote && !ask.carried.is_empty() {
        facts.push(Fact::new(
            "Carried",
            text(ask.carried.clone())
                .font(k.ty.text_small)
                .color(k.c.text_base)
                .truncate_fade(),
        ));
    }
    if !ask.command.is_empty() {
        facts.push(Fact::new(
            "Command",
            text(ask.command.clone())
                .font(k.ty.mono)
                .color(k.c.text_base)
                .truncate_fade(),
        ));
    }
    if !ask.purpose.is_empty() {
        facts.push(Fact::hanging(
            "Purpose",
            text(format!("“{}”", ask.purpose))
                .font(k.ty.text_small)
                .color(k.c.text_muted)
                .wrap(),
        ));
    }
    facts
}

/// The caller's claims under a "not verified" eyebrow, in one tinted well
/// whose labels sit `WELL_PAD` in and whose values keep the facts' spine.
fn claims_well(k: &Kit, claims: Vec<Fact>, label_w: f32) -> Option<El> {
    if claims.is_empty() {
        return None;
    }
    Some(
        col()
            .key("caller-supplied")
            .w_full()
            .px(WELL_PAD)
            .pt(8.0)
            .pb(6.0)
            .gap(ROW_GAP)
            .radius(WELL_RADIUS)
            .continuous_corners()
            .fill(well_fill(k))
            .child(
                text("Caller-supplied · not verified")
                    .key("caller-supplied-label")
                    .font(SECTION_EYEBROW)
                    .color(k.c.text_muted),
            )
            .children(
                claims
                    .into_iter()
                    .map(|f| fact_row(k, f, label_w - WELL_PAD)),
            ),
    )
}

fn warning_chip(k: &Kit, label: &str) -> El {
    row()
        .h(18.0)
        .px(6.0)
        .center_y()
        .radius(4.5)
        .continuous_corners()
        .fill(k.c.warning.bg)
        .child(
            text(label.to_owned())
                .font(k.ty.small)
                .color(k.c.warning.fg),
        )
}

/// A quiet tag (a field, a carrier, `unverified`, `Cross-device`): one chip
/// for every tag on the card.
fn quiet_chip(k: &Kit, label: String) -> El {
    row()
        .h(18.0)
        .px(6.0)
        .center_y()
        .radius(4.5)
        .continuous_corners()
        .fill(k.c.text_base.alpha(if k.dark { 0.065 } else { 0.05 }))
        .child(text(label).font(k.ty.small).color(k.c.text_muted))
}

fn note_line(k: &Kit, copy: &str, prominent: bool) -> El {
    row().key("note-row").w_full().child(
        text(copy.to_owned())
            .key("note")
            .font(k.ty.text_xsmall.lh(17.0))
            .color(if prominent {
                k.c.text_muted
            } else {
                k.c.text_faint
            })
            .shrink()
            .min_w(0.0)
            .wrap(),
    )
}

fn error_line(k: &Kit, err: &str) -> El {
    row().key("ask-error").w_full().child(
        text(err.to_owned())
            .font(k.ty.text_xsmall.lh(17.0))
            .color(k.c.danger.fg)
            .shrink()
            .min_w(0.0)
            .wrap(),
    )
}

/// Compact capsule countdown meter paired with tabular remaining seconds.
fn timer_meter(k: &Kit, ask: &Ask) -> El {
    const TRACK_W: f32 = 26.0;
    const TRACK_H: f32 = 3.5;
    let ratio = (ask.left as f32 / ask.total.max(1) as f32).clamp(0.0, 1.0);
    let fill_w = if ask.left == 0 {
        0.0
    } else {
        (TRACK_W * ratio).max(TRACK_H)
    };
    let track_bg = k.c.text_base.alpha(if k.dark { 0.11 } else { 0.09 });
    let fill_bg = if ask.left <= 10 {
        k.c.warning.icon
    } else {
        k.c.text_base.alpha(if k.dark { 0.42 } else { 0.36 })
    };
    row()
        .key("timer-track")
        .w(TRACK_W)
        .h(TRACK_H)
        .radius(TRACK_H * 0.5)
        .fill(track_bg)
        .child(
            el().key("timer-fill")
                .w(fill_w)
                .h(TRACK_H)
                .radius(TRACK_H * 0.5)
                .fill(fill_bg),
        )
}

/// Grounded footer with clean countdown timer and tactile dialog buttons.
pub(in crate::panel) fn footer(s: &App, k: &Kit, ask: &Ask) -> El {
    let waiting = s.screen == Screen::Locked;
    let refreshing = !waiting && ask.awaiting_unlock_refresh();
    let verifying = ask.deciding.is_some();
    let inert = s.panel_inert();
    let does = if waiting {
        if s.busy_unlocking() {
            "Unlocking…"
        } else if s.quick_unlock_ready() && s.unlock_method() == UnlockMethod::TouchId {
            "Unlock with Touch ID"
        } else {
            "Unlock"
        }
    } else if refreshing {
        "Checking…"
    } else if verifying {
        "Touch ID…"
    } else if let Some(confirm) = &ask.confirm {
        confirm.allow.as_str()
    } else {
        "Allow once"
    };

    let deny = Button::new("Deny")
        .variant(ButtonVariant::GhostMuted)
        .control_size(ControlSize::Large)
        .disabled(inert || verifying)
        .shortcut("esc")
        .on_press_tx(|s: &mut App, tx| s.decide_ask(AskDecision::Deny, tx))
        .build(k)
        .key("h-deny")
        .focusable(false);

    let primary_disabled = inert || (waiting && s.busy_unlocking()) || refreshing || verifying;
    let crisp = crisp_contrast(k);
    let primary = Button::new(does)
        .variant(ButtonVariant::Contrast)
        .control_size(ControlSize::Large)
        .disabled(primary_disabled)
        .shortcut("enter")
        .on_press_tx(move |s: &mut App, tx| {
            if s.panel_inert() {
                return;
            }
            if s.screen == Screen::Locked {
                s.unlock_for_ask(tx);
            } else {
                s.decide_ask(AskDecision::AllowOnce, tx);
            }
        })
        .build(&crisp)
        .key("footer-line")
        .focusable(false);

    let timer_ink = if ask.left <= 10 {
        k.c.warning.fg
    } else {
        k.c.text_muted
    };

    let mut lead = row()
        .key("timer-lead")
        .gap(7.0)
        .center_y()
        .child(timer_meter(k, ask))
        .child(
            text(format!("{}s", ask.left))
                .key("left")
                .font(tnum(k.ty.small_medium))
                .color(timer_ink),
        );

    if !waiting && !verifying && ask.candidates.len() > 1 {
        lead = lead.child(keycap::keys(k, &["↑", "↓"]));
    }

    let tray_fill = k.c.text_base.alpha(if k.dark { 0.02 } else { 0.022 });
    let mut foot = row()
        .key("footer")
        .w_full()
        .h(44.0)
        .px(INSET)
        .gap(8.0)
        .center_y()
        .corners([0.0, 0.0, ASK_RADIUS, ASK_RADIUS])
        .continuous_corners()
        .fill(tray_fill)
        .child(lead)
        .child(spacer())
        .child(deny);

    if !waiting && !refreshing && ask.has_open_tab() {
        let open_tab = Button::new("Open tab")
            .variant(ButtonVariant::Neutral)
            .control_size(ControlSize::Large)
            .disabled(inert || verifying)
            .on_press(|s: &mut App| s.open_ask_tab())
            .build(k)
            .key("h-open-tab")
            .focusable(false);
        foot = foot.child(open_tab);
    } else if !waiting && !refreshing && ask.confirm.is_none() {
        let session_shortcut = if cfg!(target_os = "macos") {
            "cmd+enter"
        } else {
            "ctrl+enter"
        };
        let allow_session = Button::new("Allow 15 min")
            .variant(ButtonVariant::Neutral)
            .control_size(ControlSize::Large)
            .disabled(inert || verifying)
            .shortcut(session_shortcut)
            .on_press_tx(|s: &mut App, tx| s.decide_ask(AskDecision::AllowSession, tx))
            .build(k)
            .key("h-session")
            .focusable(false);
        foot = foot.child(allow_session);
    }

    foot.child(primary)
}
