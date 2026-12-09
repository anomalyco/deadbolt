//! Compact Square keycaps, the one keycap every hint, menu and sheet draws.
//!
//! A single-glyph key (`⌘`, `⇧`, `⏎`, `K`, `?`) is an exact 18×18 square, so
//! modifier columns line up down a list; a word (`esc`, `Space`) widens with
//! even padding. The glyph sits optically centred: symbols whose ink rides
//! high or low in the font's line (`⌃`, `,`, arrows) are nudged by a fixed
//! table. The fill is the text colour at a low alpha, so caps keep one
//! neutral temperature on any surface.

use rune::{Color, Direction, El, TextStyle, row, text};
use rune_kit::Kit;

/// A cap's side, and a wide cap's height.
const SIDE: f32 = 18.0;
const PAD_X: f32 = 5.0;
const RADIUS: f32 = 4.0;
const GAP: f32 = 3.0;

/// 11 pt at weight 530, one line tall, with tabular and lining figures.
const LABEL: TextStyle = TextStyle::new(11.0, 530.0)
    .lh(11.0)
    .tracking(0.05)
    .features("\"tnum\", \"lnum\"");

/// How far, in points, a single glyph moves down (positive) or up so its ink
/// sits in the middle of the square.
fn optical_dy(glyph: &str) -> f32 {
    match glyph {
        "`" => 3.5,
        "⌃" | "^" => 2.0,
        "'" | "\"" => 1.75,
        "⏎" | "↵" | "⇧" => 0.5,
        "←" | "→" | "[" | "]" | "/" | "\\" | "-" => -0.5,
        "+" | "=" => -0.75,
        "~" | ":" => -1.0,
        "," | "." | ";" => -1.25,
        _ => 0.0,
    }
}

/// What a cap shows: a single letter upper-cased ("k" draws K) when that
/// maps back to it, anything else as given (`esc`, `Space`).
fn face(key: &str) -> String {
    let upper = key.to_uppercase();
    if key.chars().count() == 1 && upper.to_lowercase() == key {
        upper
    } else {
        key.to_owned()
    }
}

/// The caps' fill: the text colour at a low alpha, one neutral temperature
/// on any surface. Settings' inline commands sit on it too.
pub(crate) fn fill(k: &Kit) -> Color {
    k.c.text_base.alpha(if k.dark { 0.082 } else { 0.062 })
}

/// One cap.
fn cap(k: &Kit, key: &str) -> El {
    let face = face(key);
    let single = face.chars().count() <= 1;
    let dy = if single { optical_dy(&face) } else { 0.0 };
    let glyph = text(face).font(LABEL).color(k.c.text_muted).offset(0.0, dy);
    let cap = if single {
        row().w(SIDE)
    } else {
        row().min_w(SIDE).px(PAD_X)
    };
    cap.h(SIDE)
        .center()
        .radius(RADIUS)
        .fill(fill(k))
        .child(glyph)
        .a11y_hidden()
}

/// A Mac modifier as Rune names it on Windows and Linux. Other keys (⌫, ⏎,
/// arrows) are on PC keyboards too, and read the same.
fn word(glyph: &str) -> Option<&'static str> {
    Some(match glyph {
        "⌘" | "⌃" => "Ctrl",
        "⌥" => "Alt",
        "⇧" => "Shift",
        _ => return None,
    })
}

/// A chord written with Mac glyphs (`["⇧", "⌘", "⌫"]`) as `mac` or another
/// platform reads it: elsewhere in words, modifiers in Rune's Ctrl, Alt,
/// Shift order, and ⌃ with ⌘ one Ctrl, since that's the key both are there.
fn caps_on<S: AsRef<str>>(keys: &[S], mac: bool) -> Vec<String> {
    let mut keys: Vec<&str> = keys.iter().map(AsRef::as_ref).collect();
    if !mac {
        let rank = |k: &&str| match *k {
            "⌘" | "⌃" => 0,
            "⌥" => 1,
            "⇧" => 2,
            _ => 3,
        };
        keys.sort_by_key(rank);
        keys.dedup_by(|a, b| word(a) == Some("Ctrl") && word(b) == Some("Ctrl"));
    }
    keys.into_iter()
        .map(|k| match word(k) {
            Some(w) if !mac => w.to_owned(),
            _ => k.to_owned(),
        })
        .collect()
}

/// A chord's caps as this platform writes them.
fn caps<S: AsRef<str>>(keys: &[S]) -> Vec<String> {
    caps_on(keys, cfg!(target_os = "macos"))
}

/// A shortcut written with Mac glyphs (`"⇧⌘⌫"`, `"⌘1"`), as a tooltip or a
/// list row shows it: run together on macOS, and joined with + elsewhere
/// (`"Ctrl+Shift+⌫"`), as Rune writes a shortcut there.
pub(crate) fn shortcut(glyphs: &str) -> String {
    shortcut_on(glyphs, cfg!(target_os = "macos"))
}

/// Built straight into one `String`: tooltips build theirs every frame.
fn shortcut_on(glyphs: &str, mac: bool) -> String {
    if mac {
        return glyphs.to_owned();
    }
    let key = glyphs.trim_start_matches(['⌘', '⌃', '⌥', '⇧']);
    let mods = &glyphs[..glyphs.len() - key.len()];
    let mut label = String::with_capacity(16 + key.len());
    for (glyphs, word) in [("⌘⌃", "Ctrl"), ("⌥", "Alt"), ("⇧", "Shift")] {
        if mods.contains(|c| glyphs.contains(c)) {
            label.push_str(word);
            label.push('+');
        }
    }
    label.push_str(key);
    label
}

/// A chord's caps, left to right (`["⌘", "K"]`), read out as one group.
/// Written with Mac glyphs; elsewhere they draw as that platform's words.
pub(crate) fn keys<S: AsRef<str>>(k: &Kit, keys: &[S]) -> El {
    let keys = caps(keys);
    let label = keys.join(" ");
    row()
        .role("group")
        .label(label)
        .dir(Direction::Ltr)
        .gap(GAP)
        .center_y()
        .children(
            keys.iter()
                .enumerate()
                .map(|(i, key)| cap(k, key).key(format!("key{i}"))),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_letters_draw_upper_case_and_words_as_given() {
        assert_eq!(face("k"), "K");
        assert_eq!(face("esc"), "esc");
        assert_eq!(face("⌘"), "⌘");
        // Turkish dotless ı would draw as I, another key.
        assert_eq!(face("ı"), "ı");
    }

    #[test]
    fn mac_glyphs_read_as_words_elsewhere() {
        assert_eq!(caps_on(&["⇧", "⌘", "⌫"], true), ["⇧", "⌘", "⌫"]);
        assert_eq!(caps_on(&["⇧", "⌘", "⌫"], false), ["Ctrl", "Shift", "⌫"]);
        assert_eq!(caps_on(&["⌥", "↵"], false), ["Alt", "↵"]);
        assert_eq!(caps_on(&["⌃", "⇥"], false), ["Ctrl", "⇥"]);
        assert_eq!(caps_on(&["⌃", "⌘", "K"], false), ["Ctrl", "K"]);
        assert_eq!(caps_on(&["esc"], false), ["esc"]);

        assert_eq!(shortcut_on("⇧⌘⌫", true), "⇧⌘⌫");
        assert_eq!(shortcut_on("⇧⌘⌫", false), "Ctrl+Shift+⌫");
        assert_eq!(shortcut_on("⌘1", false), "Ctrl+1");
        assert_eq!(shortcut_on("⌘,", false), "Ctrl+,");
    }

    #[test]
    fn only_glyphs_that_ride_off_centre_move() {
        assert_eq!(optical_dy("K"), 0.0);
        assert_eq!(optical_dy("⌘"), 0.0);
        assert!(optical_dy("⌃") > 0.0);
        assert!(optical_dy(",") < 0.0);
    }
}
