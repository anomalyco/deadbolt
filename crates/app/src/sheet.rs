//! ?: every shortcut, in a card over the page. Esc, ↵ or ? again close it.
//! Settings shows it from its Keyboard row.

use rune::{El, col, row, text};
use rune_kit::Kit;

use crate::keys::SHORTCUTS;
use crate::model::App;

/// Two columns of what each key does and its keycaps. The Quick panel row
/// shows the shortcut as it's set now, not the default.
pub fn columns(s: &App, k: &Kit) -> El {
    let quick = s.hotkey.shortcut.as_ref().map(rune::Shortcut::keycaps);
    let entries: Vec<(&[&str], &str)> = SHORTCUTS
        .iter()
        .filter(|(_, label)| *label != "Quick panel" || quick.is_some())
        // Off macOS Ctrl+1–4 are the sections (`keys::section_shortcut`).
        .filter(|(_, label)| *label != "Jump to an item" || cfg!(target_os = "macos"))
        .map(|(caps, label)| (*caps, *label))
        .collect();
    let half = entries.len().div_ceil(2);
    let column = |keys: &[(&[&str], &str)]| {
        keys.iter()
            .fold(col().gap(10.0).grow(1.0).w(0.0), |c, (caps, label)| {
                let caps: Vec<&str> = match &quick {
                    Some(chords) if *label == "Quick panel" => {
                        chords.iter().map(String::as_str).collect()
                    }
                    _ => caps.to_vec(),
                };
                c.child(
                    row()
                        .w_full()
                        .gap(8.0)
                        .center_y()
                        .child(
                            text((*label).to_owned())
                                .font(k.ty.text_small)
                                .color(k.c.text_muted)
                                .grow(1.0),
                        )
                        .child(crate::view::keycap::keys(k, &caps)),
                )
            })
    };
    row()
        .key("shortcuts")
        .w_full()
        .gap(40.0)
        .items_start()
        .child(column(&entries[..half]))
        .child(column(&entries[half..]))
}

pub fn view(s: &App, k: &Kit) -> Option<El> {
    if !s.nav.sheet {
        return None;
    }
    let card = col()
        .key("sheet")
        .role("dialog")
        .label("Keyboard shortcuts")
        // Off macOS the keycaps are words (Ctrl, Shift), a little wider.
        .w(if cfg!(target_os = "macos") {
            500.0
        } else {
            520.0
        })
        .padding(20.0)
        .gap(16.0)
        .radius(12.0)
        .continuous_corners()
        .fill(k.c.surface_raised)
        .border(0.5, k.c.border_weak)
        .child(
            row()
                .key("sheet-head")
                .w_full()
                .center_y()
                .child(
                    text("Keyboard shortcuts")
                        .font(k.ty.ui_medium)
                        .color(k.c.text_strong)
                        .grow(1.0),
                )
                .child(crate::view::keycap::keys(k, &["esc"])),
        )
        .child(columns(s, k));
    Some(k.elevate(card, &k.elevation.overlay))
}
