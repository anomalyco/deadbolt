//! Drawing the 4-step **Pair iPhone** modal sheet (`Settings → Devices`).

use rune::{Color, El, TextStyle, col, el, row, spacer, text};
use rune_kit::{Button, ButtonVariant, Checkbox, ControlSize, Kit};

use super::{Step, VaultOption, format_safety_code};
use crate::model::App;
use crate::view::theme::{CARD_RADIUS, CARD_TITLE, card, card_rule, instant, tnum};
use crate::view::{qr, scroll_col};

const SHEET_W: f32 = 420.0;
const QR_TARGET_PT: f32 = 240.0;
fn mono_code(k: &Kit, size: f32, lh: f32) -> TextStyle {
    tnum(
        TextStyle {
            size,
            weight: 600.0,
            ..k.ty.mono
        }
        .lh(lh),
    )
}
const META_STYLE: TextStyle = TextStyle::new(12.0, 440.0).lh(16.0);

pub fn view(s: &App, k: &Kit) -> Option<El> {
    let step = s.pair_iphone.step.as_ref()?;
    let dismiss_on_scrim = !matches!(step, Step::Confirm { .. });

    let body = match step {
        Step::Choose {
            vaults,
            selected,
            cursor,
        } => choose_step(k, vaults, selected, *cursor),
        Step::Starting => starting_step(k),
        Step::Qr {
            qr,
            fingerprint,
            transport_label,
            listen_hint,
            vaults,
            left,
            ..
        } => qr_step(
            k,
            qr,
            fingerprint,
            transport_label,
            listen_hint,
            vaults,
            *left,
        ),
        Step::Confirm {
            device_id,
            device_name,
            fingerprint,
            vaults,
            approving,
            ..
        } => confirm_step(k, device_id, device_name, fingerprint, vaults, *approving),
        Step::Done {
            device_name,
            vaults,
        } => done_step(k, device_name, vaults),
        Step::Error { message } => error_step(k, message),
    };

    let dialog = col()
        .key("pair-iphone-sheet")
        .role("dialog")
        .label("Pair iPhone")
        .w(SHEET_W)
        .padding(20.0)
        .gap(16.0)
        .radius(12.0)
        .continuous_corners()
        .fill(k.c.surface_raised)
        .border(0.5, k.c.border_weak)
        .on_press(|_: &mut App| {})
        .child(body);

    let elevated = k.elevate(dialog, &k.elevation.overlay);
    let mut scrim = col()
        .key("pair-iphone-over")
        .pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0))
        .center()
        .fill(k.dark_a(0.45))
        .transition(instant())
        .instant_changes()
        .child(elevated);

    if dismiss_on_scrim {
        scrim = scrim.on_press_tx(|s: &mut App, tx| {
            tx.instant();
            s.close_pair_iphone();
        });
    } else {
        scrim = scrim.on_press(|_: &mut App| {});
    }
    Some(scrim)
}

fn head(k: &Kit, title_key: &str, heading: impl Into<String>) -> El {
    row()
        .key("pair-head")
        .w_full()
        .center_y()
        .child(
            text(heading.into())
                .key(title_key)
                .font(CARD_TITLE)
                .color(k.c.text_strong)
                .grow(1.0)
                .truncate(),
        )
        .child(crate::view::keycap::keys(k, &["esc"]))
}

fn choose_step(
    k: &Kit,
    vaults: &[VaultOption],
    selected: &std::collections::BTreeSet<String>,
    cursor: usize,
) -> El {
    let all_checked = selected.len() == vaults.len();
    let none_checked = selected.is_empty();

    let mut list_card = card(k, "pair-vaults").clip_rounded(CARD_RADIUS);
    for (idx, v) in vaults.iter().enumerate() {
        if idx > 0 {
            list_card = list_card.child(
                row()
                    .key(format!("pair-rule-{idx}"))
                    .w_full()
                    .px(12.0)
                    .child(el().h(1.0).grow(1.0).fill(card_rule(k))),
            );
        }
        let checked = selected.contains(&v.id);
        let vid_cb = v.id.clone();
        let vid_row = v.id.clone();
        let cb = Checkbox::new(checked)
            .label(&v.name)
            .hide_label()
            .on_toggle_tx(move |s: &mut App, tx| s.toggle_pair_vault(&vid_cb, tx))
            .build(k)
            .focusable(false);
        let detail = match (v.default, v.members) {
            (true, 1) => "Default · 1 device".to_owned(),
            (true, n) => format!("Default · {n} devices"),
            (false, 1) => "1 device".to_owned(),
            (false, n) => format!("{n} devices"),
        };
        let row_fill = if idx == cursor {
            if k.dark {
                k.light(0.04)
            } else {
                k.dark_a(0.03)
            }
        } else {
            Color::TRANSPARENT
        };
        list_card = list_card.child(
            row()
                .key(format!("pair-vault-{}", v.id))
                .role("checkbox")
                .label(v.name.clone())
                .w_full()
                .px(12.0)
                .py(9.0)
                .gap(10.0)
                .center_y()
                .fill(row_fill)
                .on_press_tx(move |s: &mut App, tx| s.toggle_pair_vault(&vid_row, tx))
                .child(cb)
                .child(
                    text(v.name.clone())
                        .font(k.ty.ui_medium)
                        .color(k.c.text_strong)
                        .grow(1.0)
                        .truncate(),
                )
                .child(text(detail).font(META_STYLE).color(k.c.text_faint)),
        );
    }

    let list_area = if vaults.len() > 5 {
        scroll_col("pair-vaults-scroll")
            .w_full()
            .max_h(210.0)
            .child(list_card)
    } else {
        list_card
    };

    col()
        .key("pair-choose")
        .w_full()
        .gap(14.0)
        .child(head(k, "pair-title", "Pair iPhone"))
        .child(
            text("Choose which vaults to add to Deadbolt on iPhone in a single scan.")
                .key("pair-about")
                .font(k.ty.text_small)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        )
        .child(
            row()
                .key("pair-select-bar")
                .w_full()
                .center_y()
                .gap(6.0)
                .child(
                    text(format!("{} of {} selected", selected.len(), vaults.len()))
                        .key("pair-selected-count")
                        .font(tnum(META_STYLE))
                        .color(k.c.text_muted)
                        .grow(1.0),
                )
                .child(
                    Button::new("Select all")
                        .variant(ButtonVariant::GhostMuted)
                        .control_size(ControlSize::Small)
                        .disabled(all_checked)
                        .on_press_tx(|s: &mut App, tx| s.select_all_pair_vaults(true, tx))
                        .build(k)
                        .key("pair-select-all"),
                )
                .child(
                    Button::new("None")
                        .variant(ButtonVariant::GhostMuted)
                        .control_size(ControlSize::Small)
                        .disabled(none_checked)
                        .on_press_tx(|s: &mut App, tx| s.select_all_pair_vaults(false, tx))
                        .build(k)
                        .key("pair-select-none"),
                ),
        )
        .child(list_area)
        .child(
            text("Uses your shared remote store when available, or local Wi-Fi when both devices are on the same network.")
                .key("pair-transport-note")
                .font(META_STYLE)
                .color(k.c.text_faint)
                .wrap()
                .w_full(),
        )
        .child(
            row()
                .key("pair-actions")
                .w_full()
                .gap(8.0)
                .child(spacer())
                .child(cancel_button(k, false))
                .child(
                    Button::new("Show QR Code")
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Regular)
                        .disabled(none_checked)
                        .on_press_tx(|s: &mut App, tx| s.begin_pair_iphone(tx))
                        .build(k)
                        .key("pair-continue"),
                ),
        )
}

fn starting_step(k: &Kit) -> El {
    col()
        .key("pair-starting")
        .w_full()
        .gap(16.0)
        .child(head(k, "pair-title", "Pair iPhone"))
        .child(
            text("Preparing pairing code…")
                .key("pair-loading")
                .font(k.ty.text_small)
                .color(k.c.text_muted),
        )
        .child(
            row()
                .key("pair-actions")
                .w_full()
                .child(spacer())
                .child(cancel_button(k, false)),
        )
}

fn qr_step(
    k: &Kit,
    matrix: &qr::QrMatrix,
    fingerprint: &str,
    transport_label: &str,
    listen_hint: &str,
    vaults: &[String],
    left_secs: u32,
) -> El {
    let safety = format_safety_code(fingerprint);
    let mins = left_secs / 60;
    let secs = left_secs % 60;
    let countdown = format!("Expires in {mins}:{secs:02}");
    let vault_line = if vaults.len() == 1 {
        format!("Vault · {}", vaults[0])
    } else {
        format!("{} vaults · {}", vaults.len(), vaults.join(", "))
    };
    let hint_line = if listen_hint.is_empty() {
        transport_label.to_owned()
    } else {
        listen_hint.to_owned()
    };

    col()
        .key("pair-qr")
        .w_full()
        .gap(14.0)
        .child(head(k, "pair-title", "Scan with iPhone"))
        .child(
            text("Open Deadbolt on iPhone and scan this QR code.")
                .key("pair-about")
                .font(k.ty.text_small)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        )
        .child(
            col()
                .key("pair-qr-box")
                .w_full()
                .items_center()
                .py(4.0)
                .gap(10.0)
                .child(qr::view(matrix, QR_TARGET_PT))
                .child(
                    row()
                        .key("pair-code-pill")
                        .px(10.0)
                        .py(4.0)
                        .gap(8.0)
                        .radius(k.radius.md)
                        .fill(if k.dark { k.c.layer_01 } else { k.c.layer_02 })
                        .center_y()
                        .child(text("Safety code").font(META_STYLE).color(k.c.text_muted))
                        .child(
                            text(safety)
                                .key("pair-safety-code")
                                .font(mono_code(k, 13.5, 18.0))
                                .color(k.c.text_strong),
                        ),
                ),
        )
        .child(
            col()
                .key("pair-meta")
                .w_full()
                .gap(3.0)
                .child(
                    row()
                        .w_full()
                        .center_y()
                        .child(
                            text(hint_line)
                                .key("pair-listen-hint")
                                .font(META_STYLE)
                                .color(k.c.text_muted)
                                .grow(1.0)
                                .truncate(),
                        )
                        .child(
                            text(countdown)
                                .key("pair-countdown")
                                .font(tnum(META_STYLE))
                                .color(k.c.text_faint),
                        ),
                )
                .child(
                    text(vault_line)
                        .key("pair-vault-summary")
                        .font(META_STYLE)
                        .color(k.c.text_faint)
                        .truncate()
                        .w_full(),
                ),
        )
        .child(
            row()
                .key("pair-actions")
                .w_full()
                .child(spacer())
                .child(cancel_button(k, false)),
        )
}

fn confirm_step(
    k: &Kit,
    device_id: &str,
    device_name: &str,
    fingerprint: &str,
    vaults: &[String],
    approving: bool,
) -> El {
    let safety = format_safety_code(fingerprint);
    let short_id: String = device_id.chars().take(8).collect();
    let vaults_joined = vaults.join(", ");

    let facts = card(k, "pair-confirm-card")
        .padding(12.0)
        .gap(8.0)
        .child(
            row()
                .w_full()
                .center_y()
                .child(
                    text("Safety code")
                        .font(META_STYLE)
                        .color(k.c.text_muted)
                        .grow(1.0),
                )
                .child(
                    text(safety)
                        .key("pair-confirm-code")
                        .font(mono_code(k, 15.0, 20.0))
                        .color(k.c.text_strong),
                ),
        )
        .child(el().h(1.0).w_full().fill(card_rule(k)))
        .child(
            row()
                .w_full()
                .center_y()
                .child(
                    text("Device")
                        .font(META_STYLE)
                        .color(k.c.text_muted)
                        .grow(1.0),
                )
                .child(
                    text(format!("{device_name} · {short_id}"))
                        .key("pair-confirm-device")
                        .font(k.ty.small_medium)
                        .color(k.c.text_base),
                ),
        )
        .child(el().h(1.0).w_full().fill(card_rule(k)))
        .child(
            row()
                .w_full()
                .items_start()
                .gap(12.0)
                .child(text("Vaults").font(META_STYLE).color(k.c.text_muted))
                .child(
                    text(vaults_joined)
                        .key("pair-confirm-vaults")
                        .font(k.ty.small_medium)
                        .color(k.c.text_strong)
                        .wrap()
                        .grow(1.0),
                ),
        );

    col()
        .key("pair-confirm")
        .w_full()
        .gap(14.0)
        .child(head(k, "pair-confirm-title", format!("Add {device_name}?")))
        .child(
            text("Check that the safety code, device name and ID, and vaults below match your iPhone before approving.")
                .key("pair-confirm-about")
                .font(k.ty.text_small)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        )
        .child(facts)
        .child(
            row()
                .key("pair-actions")
                .w_full()
                .gap(8.0)
                .child(spacer())
                .child(cancel_button(k, approving))
                .child(
                    Button::new(if approving { "Adding…" } else { "Approve" })
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Regular)
                        .disabled(approving)
                        .on_press_tx(|s: &mut App, tx| s.approve_pair_iphone(tx))
                        .build(k)
                        .key("pair-approve"),
                ),
        )
}

fn done_step(k: &Kit, device_name: &str, vaults: &[String]) -> El {
    let summary = if vaults.len() == 1 {
        format!("{device_name} now has access to {}.", vaults[0])
    } else {
        format!("{device_name} now has access to {}.", vaults.join(", "))
    };
    col()
        .key("pair-done-step")
        .w_full()
        .gap(14.0)
        .child(head(k, "pair-done-title", format!("Added {device_name}")))
        .child(
            text(summary)
                .key("pair-done-summary")
                .font(k.ty.text_small)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        )
        .child(
            row().key("pair-actions").w_full().child(spacer()).child(
                Button::new("Done")
                    .variant(ButtonVariant::Contrast)
                    .control_size(ControlSize::Regular)
                    .on_press_tx(|s: &mut App, tx| {
                        tx.instant();
                        s.close_pair_iphone();
                    })
                    .build(k)
                    .key("pair-done"),
            ),
        )
}

fn error_step(k: &Kit, message: &str) -> El {
    col()
        .key("pair-error-step")
        .w_full()
        .gap(14.0)
        .child(head(k, "pair-error-title", "Couldn’t pair iPhone"))
        .child(
            text(message.to_owned())
                .key("pair-error-message")
                .role("alert")
                .font(k.ty.text_small)
                .color(k.c.danger.fg)
                .wrap()
                .w_full(),
        )
        .child(
            row()
                .key("pair-actions")
                .w_full()
                .gap(8.0)
                .child(spacer())
                .child(cancel_button(k, false))
                .child(
                    Button::new("Try again")
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Regular)
                        .on_press_tx(|s: &mut App, tx| s.retry_pair_iphone(tx))
                        .build(k)
                        .key("pair-retry"),
                ),
        )
}

fn cancel_button(k: &Kit, disabled: bool) -> El {
    Button::new("Cancel")
        .variant(ButtonVariant::GhostMuted)
        .control_size(ControlSize::Regular)
        .disabled(disabled)
        .on_press_tx(|s: &mut App, tx| {
            tx.instant();
            s.close_pair_iphone();
        })
        .build(k)
        .key("pair-cancel")
}
