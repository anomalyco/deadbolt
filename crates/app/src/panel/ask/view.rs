//! Single-surface floating approval card (`browser-fill`, `browser-enroll`, and
//! `deadbolt ask` secret brokering): semantic glyph per request family, flat
//! hairline sections without nested boxes, deduplicated verified facts,
//! clearly separated unverified caller claims, thin countdown progress bar, and
//! clean tactile action footer.

use deadbolt_proto::daemon::{AskDecision, UnlockMethod, sanitize_untrusted_text};
use rune::{Anim, Color, Cursor, El, Shadow, TextStyle, col, el, icon, row, spacer, text};
use rune_kit::{Badge, Button, ButtonVariant, ControlSize, Kit};

use super::super::view::ASK_RADIUS;
use super::{Ask, AskKind};
use crate::model::{App, Screen};
use crate::onboarding::view::DEVICES;
use crate::view::theme::{BROWSER, GLOBE, KEYHOLE, LOGIN};
use crate::view::{keycap, passphrase_field, scroll_col, tnum, unlock_error};

const INSET: f32 = 18.0;
const LABEL_W: f32 = 84.0;
const LABEL_GAP: f32 = 12.0;

fn headline_style(dark: bool) -> TextStyle {
    TextStyle::new(15.0, if dark { 560.0 } else { 600.0 })
        .lh(20.0)
        .tracking(-0.15)
}

const SECTION_EYEBROW: TextStyle = TextStyle::new(11.0, 500.0).lh(14.0).tracking(0.02);

/// The card's header and body for the Ask, if one shows.
pub(in crate::panel) fn card(s: &App, k: &Kit) -> Option<(El, El)> {
    let ask = s.shown_ask()?;
    let waiting = s.screen == Screen::Locked;
    let kind = ask.kind();

    let glyph = if waiting {
        k.glyph.lock
    } else if ask.remote {
        &DEVICES
    } else {
        match kind {
            AskKind::BrowserSignIn => &GLOBE,
            AskKind::BrowserConnect => &BROWSER,
            AskKind::Confirm => &KEYHOLE,
            AskKind::Broker => &LOGIN,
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
        .child(icon(glyph, 17.0).color(k.c.icon_base));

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
    } else if kind == AskKind::BrowserConnect
        && !ask.caller.is_empty()
        && title_str.contains(ask.caller.as_str())
    {
        row().key("caller-line").child(
            text("Browser extension on this Mac")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .truncate_fade(),
        )
    } else {
        row()
            .key("caller-line")
            .gap(4.0)
            .center_y()
            .child(
                text("Requested by")
                    .font(k.ty.text_xsmall)
                    .color(k.c.text_muted),
            )
            .child(
                text(ask.caller.clone())
                    .key("caller")
                    .font(k.ty.text_xsmall_medium)
                    .color(k.c.text_base)
                    .truncate_fade(),
            )
    };

    let mut head = row()
        .key(if waiting { "ask-locked" } else { "ask" })
        .w_full()
        .px(INSET)
        .pt(13.0)
        .pb(11.0)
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
                        .truncate_fade(),
                )
                .child(subtitle),
        );

    // Only cross-device requests carry a badge; local cards avoid redundant
    // "Approval" / "Local broker" labels.
    if ask.remote {
        head = head.child(Badge::new("Cross-device").build(k).key("place"));
    }

    let body = if waiting {
        locked_body(s, k, ask)
    } else if ask.confirm.is_some() {
        confirm_body(k, ask)
    } else {
        broker_body(s, k, ask)
    };
    Some((head, body))
}

fn hairline(k: &Kit, key: &str) -> El {
    el().key(key).w_full().h(0.5).fill(k.c.border_weak)
}

/// Clean flat fact row on the shared `LABEL_W` spine (no outer box border).
fn fact_row(k: &Kit, key: &str, label: &str, value: El) -> El {
    fact_row_aligned(k, key, label, value, false)
}

fn fact_row_aligned(k: &Kit, key: &str, label: &str, value: El, top: bool) -> El {
    let name = text(label.to_owned())
        .key("name")
        .font(k.ty.text_xsmall)
        .color(k.c.text_muted)
        .w(LABEL_W)
        .truncate();
    let r = row().key(key).w_full().min_h(20.0).gap(LABEL_GAP);
    let r = if top {
        r.items_start().child(name.pt(1.0))
    } else {
        r.center_y().child(name)
    };
    r.child(value.key("value").grow(1.0).shrink().min_w(0.0))
}

fn confirm_facts(k: &Kit, ask: &Ask) -> Vec<El> {
    let mut facts = Vec::new();
    if let Some(login) = ask.browser_login_label() {
        facts.push(fact_row(
            k,
            "fact-Login",
            "Login",
            text(login)
                .font(k.ty.text_small_medium)
                .color(k.c.text_strong)
                .truncate_fade(),
        ));
    }
    if ask.needs_origin_row() {
        facts.push(fact_row(
            k,
            "fact-Origin",
            "Origin",
            text(ask.destination.clone())
                .font(k.ty.mono)
                .color(k.c.text_strong)
                .truncate_fade(),
        ));
    }
    facts
}

/// Body for yes/no confirmation cards (`browser-fill`, `browser-enroll`).
fn confirm_body(k: &Kit, ask: &Ask) -> El {
    let mut sections: Vec<El> = Vec::new();
    let facts = confirm_facts(k, ask);
    if !facts.is_empty() {
        sections.push(col().key("what").w_full().gap(6.0).children(facts));
    }
    if !ask.purpose.is_empty() {
        sections.push(purpose_quote(k, &ask.purpose));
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
        .py(14.0)
        .gap(11.0)
        .children(sections)
}

/// Editorial single-layer quote block for an unverified caller purpose on a
/// `confirm` card: 2pt left bar, curly-quoted text, and a quiet `unverified` tag.
fn purpose_quote(k: &Kit, purpose: &str) -> El {
    let rail = if k.dark {
        k.light(0.22)
    } else {
        k.dark_a(0.18)
    };
    let tint = k.c.text_base.alpha(if k.dark { 0.038 } else { 0.028 });
    row()
        .key("caller-supplied")
        .w_full()
        .px(10.0)
        .py(7.0)
        .gap(10.0)
        .radius(8.0)
        .continuous_corners()
        .fill(tint)
        .items_stretch()
        .child(el().w(2.0).radius(1.0).fill(rail))
        .child(
            row()
                .grow(1.0)
                .shrink()
                .min_w(0.0)
                .gap(8.0)
                .items_start()
                .child(
                    text(format!("“{purpose}”"))
                        .key("purpose-quote")
                        .font(k.ty.text_small)
                        .color(k.c.text_base)
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0)
                        .wrap(),
                )
                .child(quiet_chip(k, "unverified".into(), true).mt(1.0)),
        )
}

/// Body for `deadbolt ask` secret broker cards (local and cross-device).
fn broker_body(s: &App, k: &Kit, ask: &Ask) -> El {
    let mut body = col().key("ask-body").w_full().px(INSET).py(10.0).gap(8.0);

    if !ask.candidates.is_empty() {
        body = body.child(candidate_picker(s, k, ask));
    }

    let scope = scope_lines(k, ask, false);
    if !scope.is_empty() {
        body = body.child(col().key("what").w_full().gap(5.0).children(scope));
    }

    if let Some(claims) = caller_claims(k, ask) {
        body = body.child(hairline(k, "rule-claims")).child(claims);
    }

    if let Some(err) = &ask.error {
        body.child(error_line(k, err))
    } else {
        let note_copy = if ask.remote {
            "Touch ID required · secret stays in Deadbolt on your other device."
        } else {
            "Brokered locally · caller never sees the secret."
        };
        body.child(note_line(k, note_copy, false).pt(1.0))
    }
}

/// Body while Deadbolt is locked and an approval waits on unlock.
fn locked_body(s: &App, k: &Kit, ask: &Ask) -> El {
    let mut body = col()
        .key("ask-locked-body")
        .w_full()
        .px(INSET)
        .py(13.0)
        .gap(10.0);

    if ask.confirm.is_some() {
        body = body.children(confirm_facts(k, ask));
        if !ask.purpose.is_empty() {
            body = body.child(purpose_quote(k, &ask.purpose));
        }
    } else {
        let scope = scope_lines(k, ask, true);
        if !scope.is_empty() {
            body = body.child(col().key("what").w_full().gap(6.0).children(scope));
        }
        if let Some(claims) = caller_claims(k, ask) {
            body = body.child(hairline(k, "rule-claims")).child(claims);
        }
    }

    if !s.quick_unlock_ready() || !s.passphrase.text.is_empty() {
        body = body
            .child(hairline(k, "rule-unlock"))
            .child(passphrase_field(s, k));
    }
    body.children(unlock_error(s, k))
}

fn candidate_picker(s: &App, k: &Kit, ask: &Ask) -> El {
    let inert = s.panel_inert() || ask.deciding.is_some();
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
            let field = sanitize_untrusted_text(&cand.target.field, 64);
            let meta = if cand.vault_name.is_empty() {
                field
            } else if field.is_empty() {
                cand.vault_name.clone()
            } else {
                format!("{} · {field}", cand.vault_name)
            };
            let active_fill = k.c.text_base.alpha(if k.dark { 0.08 } else { 0.055 });
            let mut r = row()
                .key(format!("cand-{idx}"))
                .w_full()
                .h(28.0)
                .px(10.0)
                .gap(9.0)
                .center_y()
                .radius(7.0)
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

    let list = col().w_full().padding(3.0).gap(1.0).children(rows);
    let inner = if ask.candidates.len() > 3 {
        scroll_col("ask-cand-scroll")
            .w_full()
            .max_h(92.0)
            .child(list)
    } else {
        list
    };

    col()
        .key("candidates")
        .w_full()
        .radius(10.0)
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

fn scope_lines(k: &Kit, ask: &Ask, waiting: bool) -> Vec<El> {
    let mut rows = Vec::new();
    // Render every resolved `(title, field)` entry when authorizing multiple
    // exact items, or the single credential row on remote exact asks (whose
    // headline shows `"Approve from <device>"`).
    if !waiting && ask.candidates.is_empty() {
        if ask.items.len() > 1 {
            let list = scroll_col("ask-cred-list")
                .w_full()
                .max_h(88.0)
                .gap(4.0)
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
                        .child(quiet_chip(k, item.field.clone(), false))
                }));
            rows.push(fact_row_aligned(
                k,
                "fact-Credentials",
                "Credentials",
                col().child(list),
                true,
            ));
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
                cred_val = cred_val.child(quiet_chip(k, f, false));
            }
            rows.push(fact_row(k, "fact-Credential", "Credential", cred_val));
        }
    }

    if !ask.destination.is_empty() {
        let mut dest_val = row().gap(8.0).center_y().child(
            text(ask.destination.clone())
                .font(k.ty.mono)
                .color(k.c.text_strong)
                .shrink()
                .min_w(0.0)
                .truncate_fade(),
        );
        if !ask.remote && !ask.carried.is_empty() {
            dest_val = dest_val.child(quiet_chip(k, ask.carried.clone(), false));
        }
        rows.push(fact_row(k, "fact-Destination", "Destination", dest_val));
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
            vault_val = vault_val.child(quiet_chip(k, item.field.clone(), false));
        }
        rows.push(fact_row(k, "fact-Vault", "Vault", vault_val));
    }
    rows
}

/// Unverified caller-supplied claims on a secret broker request (`Caller` on
/// remote envelopes, `Command`, and `Purpose`), rendered on the shared spine
/// without nested borders.
fn caller_claims(k: &Kit, ask: &Ask) -> Option<El> {
    let mut rows = Vec::new();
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
            caller_val = caller_val.child(quiet_chip(k, ask.carried.clone(), false));
        }
        rows.push(fact_row(k, "fact-Caller", "Caller", caller_val));
    }
    if !ask.command.is_empty() {
        rows.push(fact_row(
            k,
            "fact-Command",
            "Command",
            text(ask.command.clone())
                .font(k.ty.mono)
                .color(k.c.text_base)
                .truncate_fade(),
        ));
    }
    if !ask.purpose.is_empty() {
        rows.push(fact_row_aligned(
            k,
            "fact-Purpose",
            "Purpose",
            text(format!("“{}”", ask.purpose))
                .font(k.ty.text_small)
                .color(k.c.text_muted)
                .wrap(),
            true,
        ));
    }
    if rows.is_empty() {
        return None;
    }
    Some(
        col()
            .key("caller-supplied")
            .w_full()
            .gap(5.0)
            .child(
                text("Caller-supplied · not verified")
                    .key("caller-supplied-label")
                    .font(SECTION_EYEBROW)
                    .color(k.c.text_faint),
            )
            .children(rows),
    )
}

fn quiet_chip(k: &Kit, label: String, faint: bool) -> El {
    row()
        .h(18.0)
        .px(6.0)
        .center_y()
        .radius(4.5)
        .continuous_corners()
        .fill(k.c.text_base.alpha(if k.dark { 0.065 } else { 0.05 }))
        .child(text(label).font(k.ty.small).color(if faint {
            k.c.text_faint
        } else {
            k.c.text_muted
        }))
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
        .focusable(false);

    let primary_disabled = (waiting && s.busy_unlocking()) || verifying;
    let primary = Button::new(does)
        .variant(ButtonVariant::Contrast)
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

    if !waiting && ask.candidates.len() > 1 {
        lead = lead.child(keycap::keys(k, &["↑", "↓"])).child(
            text("select")
                .key("h-pick")
                .font(k.ty.small)
                .color(k.c.text_faint),
        );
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

    if !waiting && ask.confirm.is_none() {
        let session_shortcut = if cfg!(target_os = "macos") {
            "cmd+enter"
        } else {
            "ctrl+enter"
        };
        let allow_session = Button::new("Allow 15 min")
            .variant(ButtonVariant::Neutral)
            .control_size(ControlSize::Large)
            .disabled(verifying)
            .shortcut(session_shortcut)
            .on_press_tx(|s: &mut App, tx| s.decide_ask(AskDecision::AllowSession, tx))
            .build(k)
            .key("h-session")
            .focusable(false);
        foot = foot.child(allow_session);
    }

    foot.child(primary)
}
