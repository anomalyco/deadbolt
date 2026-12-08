use deadbolt_proto::daemon::{AskDecision, UnlockMethod, sanitize_untrusted_text};
use rune::{Anim, Cursor, El, Shadow, col, icon, row, spacer, text};
use rune_kit::{Badge, Button, ButtonVariant, ControlSize, Kit};

use super::super::item::{field_row, group_card};
use super::super::view::bar;
use super::Ask;
use crate::model::{App, Screen};
use crate::view::theme::{API, PANEL_ITEM_TITLE};
use crate::view::tnum;
use crate::view::{passphrase_field, unlock_error};

const INSET: f32 = 18.0;

/// The card's header and body for the Ask, if one shows.
pub(in crate::panel) fn card(s: &App, k: &Kit) -> Option<(El, El)> {
    let ask = s.shown_ask()?;
    let waiting = s.screen == Screen::Locked;
    let glyph = if waiting { k.glyph.lock } else { &API };

    let tile = row()
        .key("ask-tile")
        .size(34.0, 34.0)
        .center()
        .radius(9.0)
        .continuous_corners()
        .fill(k.c.layer_02)
        .child(icon(glyph, 17.0).color(k.c.icon_base));

    // A remote headline is verified metadata only: device, vault and host.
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
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .truncate_fade(),
        )
    } else {
        row()
            .key("caller-line")
            .gap(4.0)
            .center_y()
            .child(text("Requested by").font(k.ty.small).color(k.c.text_muted))
            .child(
                text(ask.caller.clone())
                    .key("caller")
                    .font(k.ty.small_medium)
                    .color(k.c.text_base)
                    .truncate_fade(),
            )
    };

    let badge_label = if ask.remote {
        "Cross-device"
    } else if ask.confirm.is_some() {
        "Approval"
    } else {
        "Local broker"
    };

    let head = row()
        .key(if waiting { "ask-locked" } else { "ask" })
        .w_full()
        .px(INSET)
        .py(12.0)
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
                    text(ask.title(waiting))
                        .key("title")
                        .font(PANEL_ITEM_TITLE)
                        .color(k.c.text_strong)
                        .truncate_fade(),
                )
                .child(subtitle),
        )
        .child(Badge::new(badge_label).build(k).key("place"));

    let scope_rows = scope_lines(k, ask, waiting);
    let body = if waiting {
        let mut locked_body = col()
            .key("ask-locked-body")
            .w_full()
            .px(INSET)
            .py(12.0)
            .gap(10.0)
            .child(group_card(k, "what", scope_rows))
            .child(caller_supplied(k, ask));
        if !s.quick_unlock_ready() || !s.passphrase.text.is_empty() {
            locked_body = locked_body.child(passphrase_field(s, k));
        }
        locked_body.children(unlock_error(s, k))
    } else {
        let mut unlocked_body = col().key("ask-body").w_full().px(INSET).py(12.0).gap(9.0);
        if !ask.candidates.is_empty() {
            unlocked_body = unlocked_body.child(candidate_picker(s, k, ask));
        }
        unlocked_body = unlocked_body.child(group_card(k, "what", scope_rows));
        // A card that brokers nothing says only what the daemon wrote, and
        // a purpose when the caller gave one.
        if ask.confirm.is_none() || !ask.purpose.is_empty() {
            unlocked_body = unlocked_body.child(caller_supplied(k, ask));
        }
        if let Some(err) = &ask.error {
            unlocked_body = unlocked_body.child(
                row().key("ask-error").w_full().px(2.0).child(
                    text(err.clone())
                        .font(k.ty.small)
                        .color(k.c.danger.fg)
                        .shrink()
                        .min_w(0.0)
                        .wrap(),
                ),
            );
        } else {
            let note_copy = if ask.remote {
                "Touch ID confirms this approval — key stays in Deadbolt's broker on your other device."
            } else if let Some(confirm) = &ask.confirm {
                confirm.note.as_str()
            } else {
                "Key stays in Deadbolt — process only gets a localhost placeholder."
            };
            unlocked_body = unlocked_body.child(
                row()
                    .key("note-row")
                    .w_full()
                    .px(2.0)
                    .gap(6.0)
                    .center_y()
                    .child(icon(k.glyph.lock, 12.0).color(k.c.icon_faint))
                    .child(
                        text(note_copy)
                            .key("note")
                            .font(k.ty.small)
                            .color(k.c.text_muted)
                            .shrink()
                            .min_w(0.0)
                            .wrap(),
                    ),
            );
        }
        unlocked_body
    };
    Some((head, body))
}

fn candidate_picker(s: &App, k: &Kit, ask: &Ask) -> El {
    let inert = s.panel_inert() || ask.deciding.is_some();
    let total = ask.candidates.len();
    let rows: Vec<El> = ask
        .candidates
        .iter()
        .enumerate()
        .map(|(idx, cand)| {
            let active = idx == ask.selected;
            let r_top = if idx == 0 { 9.0 } else { 0.0 };
            let r_bot = if idx + 1 == total { 9.0 } else { 0.0 };
            let dot = row()
                .size(14.0, 14.0)
                .center()
                .radius(7.0)
                .fill(if active {
                    k.c.text_accent
                } else {
                    k.c.layer_03
                })
                .child(row().size(5.0, 5.0).radius(2.5).fill(if active {
                    k.c.bg_base
                } else {
                    k.c.layer_03
                }));
            let field = sanitize_untrusted_text(&cand.target.field, 64);
            let meta = if cand.vault_name.is_empty() {
                field
            } else if field.is_empty() {
                cand.vault_name.clone()
            } else {
                format!("{} · {field}", cand.vault_name)
            };
            let mut r = row()
                .key(format!("cand-{idx}"))
                .w_full()
                .min_h(30.0)
                .px(12.0)
                .gap(9.0)
                .center_y()
                .corners([r_top, r_top, r_bot, r_bot])
                .continuous_corners()
                .focusable(false)
                .preserve_focus_on_press(true)
                .fill(if active {
                    if k.dark {
                        k.c.layer_02
                    } else {
                        k.dark_a(0.045)
                    }
                } else {
                    k.c.bg_base.alpha(0.0)
                })
                .child(dot)
                .child(
                    text(cand.title.clone())
                        .font(if active {
                            k.ty.small_medium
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
                )
                .child(text(meta).font(k.ty.small).color(k.c.text_muted).truncate());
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
    group_card(k, "candidates", rows)
}

/// Visually isolated box for untrusted caller-supplied strings (`command`,
/// `purpose`) so they never blend into trusted metadata.
fn untrusted_box(k: &Kit, content: String, mono: bool) -> El {
    row()
        .px(7.0)
        .py(3.0)
        .radius(5.0)
        .continuous_corners()
        .fill(if k.dark {
            k.c.layer_01
        } else {
            k.dark_a(0.035)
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
            text(content)
                .font(if mono { k.ty.mono } else { k.ty.text_small })
                .color(if mono {
                    k.c.text_strong
                } else {
                    k.c.text_muted
                })
                .shrink()
                .min_w(0.0)
                .truncate_fade(),
        )
}

fn scope_lines(k: &Kit, ask: &Ask, waiting: bool) -> Vec<El> {
    let mut rows = Vec::new();
    // Render every resolved `(title, field)` entry when authorizing multiple
    // exact items, or the single credential row on remote exact asks (whose
    // headline shows `"Approve from <device>"`).
    if !waiting && ask.candidates.is_empty() {
        if ask.items.len() > 1 {
            let list = crate::view::scroll_col("ask-cred-list")
                .w_full()
                .max_h(132.0)
                .gap(4.0)
                .children(ask.items.iter().enumerate().map(|(idx, item)| {
                    row()
                        .key(format!("cred-{idx}"))
                        .w_full()
                        .gap(8.0)
                        .center_y()
                        .child(
                            text(item.title.clone())
                                .font(k.ty.small_medium)
                                .color(k.c.text_strong)
                                .shrink()
                                .min_w(0.0)
                                .truncate_fade(),
                        )
                        .child(pill_badge(k, item.field.clone()))
                }));
            rows.push(field_row(
                k,
                "fact-Credentials",
                "Credentials",
                col().py(6.0).w_full().child(list),
            ));
        } else if ask.remote {
            let (title_text, field_text) = match ask.items.first() {
                Some(item) => (item.title.clone(), Some(item.field.clone())),
                None => (ask.service.clone(), None),
            };
            let mut cred_val = row().gap(8.0).center_y().child(
                text(title_text)
                    .font(k.ty.small_medium)
                    .color(k.c.text_strong)
                    .shrink()
                    .min_w(0.0)
                    .truncate_fade(),
            );
            if let Some(f) = field_text {
                cred_val = cred_val.child(pill_badge(k, f));
            }
            rows.push(field_row(k, "fact-Credential", "Credential", cred_val));
        }
    }

    rows.push(field_row(
        k,
        "fact-Destination",
        "Destination",
        text(ask.destination.clone())
            .font(k.ty.mono)
            .color(k.c.text_strong)
            .truncate_fade(),
    ));

    let active_vault = ask.active_vault();
    if !waiting && ask.candidates.is_empty() && !active_vault.is_empty() {
        rows.push(field_row(
            k,
            "fact-Vault",
            "Vault",
            text(active_vault.to_owned())
                .font(k.ty.text_small)
                .color(k.c.text_base)
                .truncate_fade(),
        ));
    }
    rows
}

/// Everything the requester said about itself, apart from the verified facts:
/// a remote caller's name, how it carries the key, its command and purpose.
fn caller_supplied(k: &Kit, ask: &Ask) -> El {
    let mut rows = Vec::new();
    let carried = pill_badge(k, ask.carried.clone());
    let via = if ask.remote {
        row()
            .gap(8.0)
            .center_y()
            .child(
                text(ask.caller.clone())
                    .key("caller")
                    .font(k.ty.text_small)
                    .color(k.c.text_base)
                    .shrink()
                    .min_w(0.0)
                    .truncate_fade(),
            )
            .child(carried)
    } else {
        row().child(carried)
    };
    let via_name = if ask.remote { "Caller" } else { "Carried" };
    // Compact rows keep the split card inside the panel beside a candidate list.
    let compact = |key: &str, name: &str, value: El| field_row(k, key, name, value).min_h(28.0);
    if ask.confirm.is_none() {
        rows.push(compact("fact-Caller", via_name, via));
        rows.push(compact(
            "fact-Command",
            "Command",
            untrusted_box(k, ask.command.clone(), true),
        ));
    }
    if !ask.purpose.is_empty() {
        rows.push(compact(
            "fact-Purpose",
            "Purpose",
            untrusted_box(k, format!("“{}”", ask.purpose), false),
        ));
    }
    col()
        .key("caller-supplied")
        .w_full()
        .gap(4.0)
        .child(
            text("Caller-supplied · not verified")
                .key("caller-supplied-label")
                .font(k.ty.small)
                .color(k.c.text_faint)
                .px(2.0),
        )
        .child(group_card(k, "unverified", rows))
}

fn pill_badge(k: &Kit, label: String) -> El {
    row()
        .h(19.0)
        .px(6.0)
        .center_y()
        .radius(5.0)
        .continuous_corners()
        .fill(if k.dark {
            k.c.layer_02
        } else {
            k.dark_a(0.055)
        })
        .child(text(label).font(k.ty.small).color(k.c.text_muted))
}

/// Tactile button footer with native inline shortcuts and tabular countdown.
pub(in crate::panel) fn footer(s: &App, k: &Kit, ask: &Ask) -> El {
    let waiting = s.screen == Screen::Locked;
    let verifying = ask.deciding.is_some();
    let does = if waiting {
        if s.busy_unlocking() {
            "Unlocking…"
        } else if s.quick_unlock_ready() && s.unlock_method() == UnlockMethod::TouchId {
            "Unlock with Touch ID"
        } else {
            "Unlock"
        }
    } else if verifying {
        "Verifying Touch ID…"
    } else if let Some(confirm) = &ask.confirm {
        confirm.allow.as_str()
    } else {
        "Allow once"
    };

    let deny = Button::new("Deny")
        .variant(ButtonVariant::GhostMuted)
        .control_size(ControlSize::Large)
        .disabled(verifying)
        .shortcut("esc")
        .on_press_tx(|s: &mut App, tx| s.decide_ask(AskDecision::Deny, tx))
        .build(k)
        .key("h-deny")
        .focusable(false)
        .child(
            text("esc")
                .font(k.ty.small_medium)
                .color(k.c.text_faint)
                .a11y_hidden(),
        );

    let primary_disabled = (waiting && s.busy_unlocking()) || verifying;
    let primary = Button::new(does)
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Large)
        .disabled(primary_disabled)
        .shortcut("enter")
        .on_press_tx(move |s: &mut App, tx| {
            if s.screen == Screen::Locked {
                s.submit_unlock();
            } else {
                s.decide_ask(AskDecision::AllowOnce, tx);
            }
        })
        .build(k)
        .key("footer-line")
        .focusable(false)
        .child(
            text("⏎")
                .font(k.ty.small_medium)
                .color(k.c.submit_icon.alpha(0.65))
                .a11y_hidden(),
        );

    let mut foot = bar(k).h(48.0).gap(8.0).child(
        text(format!("{}s", ask.left))
            .key("left")
            .font(tnum(k.ty.small_medium))
            .color(k.c.text_faint),
    );

    if !waiting && ask.candidates.len() > 1 {
        foot = foot.child(
            text("↑↓ select")
                .key("h-pick")
                .font(k.ty.small)
                .color(k.c.text_faint),
        );
    }

    foot = foot.child(spacer()).child(deny);

    if !waiting && ask.confirm.is_none() {
        let (session_shortcut, session_glyph) = if cfg!(target_os = "macos") {
            ("cmd+enter", "⌘⏎")
        } else {
            ("ctrl+enter", "⌃⏎")
        };
        let allow_session = Button::new("Allow 15 min")
            .variant(ButtonVariant::Neutral)
            .control_size(ControlSize::Large)
            .disabled(verifying)
            .shortcut(session_shortcut)
            .on_press_tx(|s: &mut App, tx| s.decide_ask(AskDecision::AllowSession, tx))
            .build(k)
            .key("h-session")
            .focusable(false)
            .child(
                text(session_glyph)
                    .font(k.ty.small_medium)
                    .color(k.c.text_muted)
                    .a11y_hidden(),
            );
        foot = foot.child(allow_session);
    }

    foot.child(primary)
}
