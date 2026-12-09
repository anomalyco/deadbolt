//! The generated password's row: its length and symbols, and what a
//! password change offers beside the value.

use rune::{El, Transition, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Kit, SegmentedControl, State, Switch};

use super::{Form, LENGTHS};
use crate::model::App;

/// The generator's length and symbols; changing either generates again.
/// Neither changes while the form saves. They fade in under the password
/// once Generate is pressed (`Form::generator`).
pub(super) fn generator(s: &App, k: &Kit, saving: bool) -> El {
    let labels: Vec<String> = LENGTHS.iter().map(usize::to_string).collect();
    let at = LENGTHS.iter().position(|l| *l == s.edit.length);
    row()
        .key("generator")
        .w_full()
        .gap(12.0)
        .center_y()
        .transition(Transition::opacity())
        .child(
            text("Length")
                .key("length-label")
                .font(k.ty.text_small)
                .color(k.c.text_muted),
        )
        .child(
            disable(
                SegmentedControl::new(&labels, at)
                    .fit()
                    .on_pick(|s: &mut App, i, _| {
                        if let Some(length) = LENGTHS.get(i) {
                            s.set_length(*length);
                        }
                    }),
                labels.len(),
                saving,
            )
            .build(k)
            .key("length")
            .label("Password length"),
        )
        .child(spacer())
        .child(
            Switch::new(s.edit.symbols)
                .label("Symbols")
                .disabled(saving)
                .on_toggle(|s: &mut App| s.toggle_symbols())
                .build(k)
                .key("symbols"),
        )
}

pub(super) fn rotate_actions(s: &App, k: &Kit, f: &Form) -> El {
    let mut bar = row()
        .key("rotate-actions")
        .w_full()
        .ml(-8.0)
        .gap(4.0)
        .center_y();
    bar = bar.child(
        Button::new("Copy current password")
            .variant(ButtonVariant::GhostMuted)
            .control_size(ControlSize::Small)
            .disabled(f.saving)
            .help("Copy current password")
            .shortcut(crate::view::keycap::shortcut("⇧⌘C"))
            .on_press_tx(|s: &mut App, tx| {
                s.copy_base_password(tx);
            })
            .build(k)
            .key("copy-current"),
    );
    if let Some(site_label) = s.form_site_label(f) {
        bar = bar.child(
            Button::new(site_label.clone())
                .variant(ButtonVariant::GhostMuted)
                .control_size(ControlSize::Small)
                .disabled(f.saving)
                .help(site_label)
                .shortcut(crate::view::keycap::shortcut("⌘O"))
                .on_press_tx(|s: &mut App, tx| s.open_form_site(tx))
                .build(k)
                .key("open-site"),
        );
    }
    bar
}

/// Every segment disabled, which also drops their presses (Rune's
/// `SegmentedControl` has no `disabled` of its own).
fn disable(mut control: SegmentedControl, segments: usize, disabled: bool) -> SegmentedControl {
    if disabled {
        for i in 0..segments {
            control = control.segment_state(i, State::Disabled);
        }
    }
    control
}
