//! ⌘, Settings: a page in the item's place, as Seer's, while the sidebar
//! stays. Rows are a label over a faint line with the control at the end,
//! grouped with room between groups; ↑↓ or J K move between rows, ↵ or Space
//! change one (←→ step the clear-after time), Esc leaves. Under them, every
//! shortcut.

use rune::{Color, El, Key, KeyEvent, Transition, Tx, col, el, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Kit, Switch};

use crate::model::{App, CLEAR_AFTER};
use crate::view::theme::{FACT, PAGE_W, TITLE};
use crate::view::{LIST_EDGE, device_name, scroll_col, tnum};

/// How long a copied secret may stay on the clipboard, in seconds.
const CLEAR_STEPS: [f64; 6] = [10.0, 20.0, 30.0, 60.0, 90.0, 120.0];

/// A row the keys can be on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Row {
    TouchId,
    Clear,
    Breaches,
    Shortcut,
    Command,
    Activity,
}

impl Row {
    fn key(self) -> &'static str {
        match self {
            Row::TouchId => "touch-id",
            Row::Clear => "clear",
            Row::Breaches => "breaches",
            Row::Shortcut => "shortcut",
            Row::Command => "command",
            Row::Activity => "activity-row",
        }
    }
}

/// The rows the page shows, in order.
pub fn rows(s: &App) -> Vec<Row> {
    let mut rows = Vec::new();
    if s.touch_id_available() {
        rows.push(Row::TouchId);
    }
    rows.push(Row::Clear);
    rows.push(Row::Breaches);
    rows.push(Row::Shortcut);
    if s.installer.is_some() {
        rows.push(Row::Command);
    }
    rows.push(Row::Activity);
    rows
}

impl App {
    /// The keys while Settings shows (`overlay_key`): they never reach the
    /// vault behind it.
    pub(crate) fn settings_key(&mut self, ev: &KeyEvent, tx: &mut Tx) -> bool {
        // Recording: a focused recorder took the keys already; otherwise ↵
        // started it, and the keys record here.
        if self.hotkey.recorder.is_recording() {
            self.record_key(ev, tx);
            return true;
        }
        let rows = rows(self);
        let last = rows.len().saturating_sub(1);
        let at = self.nav.row.min(last);
        let plain = !ev.mods.cmd && !ev.mods.shift && !ev.mods.alt && !ev.mods.ctrl;
        let letter = |c: &str| plain && matches!(&ev.key, Key::Text(t) if t == c);
        let step_row = match &ev.key {
            Key::Up => Some(at.saturating_sub(1)),
            Key::Down => Some((at + 1).min(last)),
            _ if letter("k") => Some(at.saturating_sub(1)),
            _ if letter("j") => Some((at + 1).min(last)),
            _ => None,
        };
        if let Some(next) = step_row {
            self.nav.row = next;
            if let Some(r) = rows.get(next) {
                tx.scroll_into_view(format!("set-{}", r.key()));
            }
            return true;
        }
        match &ev.key {
            Key::Escape => {
                tx.instant();
                self.close_settings();
                self.search.focused = true;
            }
            Key::Left if rows.get(at) == Some(&Row::Clear) => self.step_clear_after(-1),
            Key::Right if rows.get(at) == Some(&Row::Clear) => self.step_clear_after(1),
            Key::Enter if plain => self.act(rows.get(at).copied(), tx),
            _ if letter(" ") => self.act(rows.get(at).copied(), tx),
            // Tab never leaves for the sidebar's search behind Settings: a
            // focused field there would make Space look like typing while it
            // toggles the row. The rows take ↑↓, and the controls take Space.
            Key::Tab => {}
            _ => {}
        }
        true
    }

    /// ↵ or Space on a row.
    fn act(&mut self, row: Option<Row>, _: &mut Tx) {
        match row {
            Some(Row::TouchId) if !self.touch_id_busy => self.toggle_touch_id(),
            Some(Row::Clear) => self.step_clear_after(1),
            Some(Row::Breaches) => self.toggle_breach_checks(),
            Some(Row::Shortcut) => {
                self.hotkey.refused = None;
                self.hotkey.recorder.begin();
            }
            Some(Row::Command) => {
                self.close_settings();
                self.show_installer();
            }
            Some(Row::Activity) => self.toggle_activity(),
            _ => {}
        }
    }

    /// The next or last clear-after time, round from the ends. Kept beside
    /// the quick panel's shortcut, and given to the panel's window so both
    /// copy for the same time.
    pub fn step_clear_after(&mut self, by: isize) {
        let n = CLEAR_STEPS.len() as isize;
        let at = CLEAR_STEPS
            .iter()
            .position(|s| *s >= self.clear_after)
            .unwrap_or(CLEAR_STEPS.len() - 1) as isize;
        self.clear_after = CLEAR_STEPS[(at + by).rem_euclid(n) as usize];
        if let Some(file) = &self.clear_after_file {
            save_clear_after(file, self.clear_after);
        }
        if let Some(windows) = &self.windows {
            windows.clear_after(self.clear_after);
        }
    }
}

/// Reads the saved clear-after time, or the default without a usable file.
pub fn load_clear_after(file: &std::path::Path) -> f64 {
    let Ok(saved) = std::fs::read_to_string(file) else {
        return CLEAR_AFTER;
    };
    match saved.trim().parse::<f64>() {
        Ok(secs) if secs.is_finite() && (1.0..=3600.0).contains(&secs) => secs,
        _ => CLEAR_AFTER,
    }
}

/// Saves it beside `app-shortcut`: written aside and renamed over, so a crash
/// never leaves half a number.
fn save_clear_after(file: &std::path::Path, secs: f64) {
    let fresh = file.with_file_name(format!(".clear-after-{}", std::process::id()));
    let result = file
        .parent()
        .map_or(Ok(()), std::fs::create_dir_all)
        .and_then(|()| std::fs::write(&fresh, format!("{secs}\n")))
        .and_then(|()| std::fs::rename(&fresh, file))
        .inspect_err(|_| {
            std::fs::remove_file(&fresh).ok();
        });
    if let Err(e) = result {
        eprintln!("Couldn't save the clipboard clear time: {e}");
    }
}

pub fn page(s: &App, k: &Kit) -> El {
    let rows = rows(s);
    let on = |r: Row| rows.get(s.nav.row) == Some(&r);
    let row_el = |r: Row, label: &str, desc: El, control: El| {
        setting(k, r.key(), on(r), label, desc, control)
    };
    let mut security = Vec::new();
    if s.touch_id_available() {
        let desc = match &s.touch_id_error {
            Some(error) => problem(k, "touch-id-error", error),
            None => about(
                k,
                "Use your fingerprint instead of the passphrase on this Mac",
            ),
        };
        let switch = Switch::new(s.touch_id_enabled())
            .label("Unlock with Touch ID")
            .hide_label()
            .disabled(s.touch_id_busy)
            .on_toggle(|s: &mut App| s.toggle_touch_id())
            .build(k)
            .key("touch-id-switch");
        security.push(row_el(Row::TouchId, "Unlock with Touch ID", desc, switch));
    }
    security.push(row_el(
        Row::Clear,
        "Clear copied secrets",
        about(k, "How long a copied password stays on the clipboard"),
        stepper(k, &clear_after(s.clear_after), on(Row::Clear)),
    ));
    let breach_desc = match &s.health.error {
        Some(error) => problem(k, "breach-error", error),
        None => about(
            k,
            "Send the first 5 characters of each password’s SHA-1 hash to Have I Been Pwned",
        ),
    };
    let breach_switch = Switch::new(s.health.breach_checks_enabled())
        .label("Check for breached passwords")
        .hide_label()
        .disabled(s.health.setting_busy)
        .on_toggle(|s: &mut App| s.toggle_breach_checks())
        .build(k)
        .key("breaches-switch");
    security.push(row_el(
        Row::Breaches,
        "Check for breached passwords",
        breach_desc,
        breach_switch,
    ));
    security.push(
        text(
            "Directory data from 2FA Directory, Passkeys Directory, Apple Password Manager Resources, and Have I Been Pwned.",
        )
        .key("health-attribution")
        .font(FACT.lh(16.0))
        .color(k.c.text_faint)
        .wrap()
        .w_full()
        .pt(10.0),
    );
    let (problems, recorder) = crate::shortcut::setting(s, k);
    let shortcut_about = if problems.is_empty() {
        about(k, "Search and copy from any app")
    } else {
        col().key("problems").w_full().gap(2.0).children(problems)
    };
    let mut getting = vec![row_el(
        Row::Shortcut,
        "Quick panel",
        shortcut_about,
        recorder,
    )];
    if let Some(button) = crate::install::setting(s, k) {
        let installed = s
            .installer
            .as_ref()
            .is_some_and(crate::install::Installer::installed);
        getting.push(row_el(
            Row::Command,
            "deadbolt command",
            about(
                k,
                if installed {
                    "Installed: use your vault from Terminal and scripts"
                } else {
                    "Use your vault from Terminal and scripts"
                },
            ),
            button,
        ));
    }
    let (show, entries) = crate::activity::setting(s, k);
    let mut activity = vec![row_el(
        Row::Activity,
        "Recent activity",
        about(k, "What apps and commands asked the daemon for"),
        show,
    )];
    activity.extend(entries);
    let body = col()
        .key("settings-col")
        .w_full()
        .max_w(PAGE_W)
        .child(
            text("Settings")
                .key("title")
                .font(TITLE)
                .color(k.c.text_strong)
                .pb(20.0),
        )
        .child(group(k, "Security", security))
        .child(group(k, "Getting to it", getting))
        .child(group(k, "Devices", vec![devices(s, k)]))
        .children(update(s, k).map(|row| group(k, "Updates", vec![row])))
        .child(group(k, "Activity", activity))
        .child(el().key("kb-rule").w_full().h(0.5).fill(k.c.border_weak))
        .child(
            col()
                .key("keyboard")
                .w_full()
                .pt(24.0)
                .gap(14.0)
                .child(
                    text("Keyboard")
                        .font(k.ty.small_medium)
                        .color(k.c.text_faint),
                )
                .child(crate::sheet::columns(k)),
        );
    scroll_col("settings")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .scroll_margin(LIST_EDGE)
        .child(
            col()
                .key("settings-page")
                .w_full()
                .items_center()
                .px(40.0)
                .pt(4.0)
                .pb(32.0)
                .child(body),
        )
}

fn group(k: &Kit, title: &str, rows: Vec<El>) -> El {
    col()
        .key(format!("group-{}", title.to_lowercase().replace(' ', "-")))
        .w_full()
        .pb(24.0)
        .child(
            text(title.to_owned())
                .font(k.ty.small_medium)
                .color(k.c.text_faint)
                .pb(4.0),
        )
        .children(rows)
}

fn about(k: &Kit, words: &str) -> El {
    text(words.to_owned())
        .key("about")
        .font(FACT.lh(16.0))
        .color(k.c.text_faint)
        .wrap()
        .w_full()
}

fn problem(k: &Kit, key: &str, words: &str) -> El {
    text(words.to_owned())
        .key(key)
        .font(k.ty.small_medium)
        .color(k.c.danger.fg)
        .wrap()
        .w_full()
        .transition(Transition::opacity())
}

/// A row: its label over what it does, the control at its end. The row the
/// keys are on fills.
fn setting(k: &Kit, key: &str, on: bool, label: &str, about: El, control: El) -> El {
    row()
        .key(format!("set-{key}"))
        .w_full()
        .min_h(56.0)
        .ml(-14.0)
        .mr(-14.0)
        .px(14.0)
        .py(10.0)
        .gap(16.0)
        .radius(10.0)
        .continuous_corners()
        .center_y()
        .fill(if on { k.c.layer_02 } else { Color::TRANSPARENT })
        .child(
            col()
                .key("words")
                .gap(2.0)
                .grow(1.0)
                .shrink()
                .min_w(0.0)
                .child(
                    text(label.to_owned())
                        .key("label")
                        .font(k.ty.ui_medium)
                        .color(k.c.text_strong),
                )
                .child(about),
        )
        .child(control)
}

/// This device and how many others share the vault.
fn devices(s: &App, k: &Kit) -> El {
    let device = device_name(s).unwrap_or("This device");
    let peers = s.status.as_ref().map_or(0, |st| st.peers);
    let online = s.status.as_ref().map_or(0, |st| st.peers_online);
    let shares = match peers {
        0 => "No other devices yet. Run deadbolt join on the new one, then deadbolt approve its code here.".to_owned(),
        1 => format!("Shares with 1 other device, {online} online"),
        n => format!("Shares with {n} other devices, {online} online"),
    };
    setting(k, "devices", false, device, about(k, &shares), el())
}

/// A newer Deadbolt the daemon's background check found, quietly: nothing
/// installs until `deadbolt update` runs.
fn update(s: &App, k: &Kit) -> Option<El> {
    let update = s.status.as_ref()?.update.as_ref()?;
    let label = format!("Deadbolt {} is out", update.version);
    let words = "Run deadbolt update in a terminal to install it";
    Some(setting(k, "update", false, &label, about(k, words), el()))
}

/// A value ←→ steps through, its arrows showing while the keys are on it.
fn stepper(k: &Kit, value: &str, on: bool) -> El {
    let arrow = |key: &str, glyph: &str, by: isize| {
        text(glyph.to_owned())
            .key(key)
            .font(k.ty.small)
            .color(if on {
                k.c.text_muted
            } else {
                Color::TRANSPARENT
            })
            .on_press(move |s: &mut App| s.step_clear_after(by))
    };
    row()
        .key("stepper")
        .gap(10.0)
        .center_y()
        .child(arrow("less", "←", -1))
        .child(
            text(value.to_owned())
                .key("clear-after")
                .font(tnum(k.ty.ui_medium))
                .color(k.c.text_base)
                .on_press(|s: &mut App| s.step_clear_after(1)),
        )
        .child(arrow("more", "→", 1))
}

fn clear_after(secs: f64) -> String {
    match secs as u64 {
        s if s < 60 => format!("{s} s"),
        s if s % 60 == 0 => format!("{} min", s / 60),
        s => format!("{}:{:02}", s / 60, s % 60),
    }
}

/// A button for a row.
pub(crate) fn button(label: &str) -> Button {
    Button::new(label)
        .variant(ButtonVariant::Neutral)
        .control_size(ControlSize::Regular)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_clear_after_time_round_trips_and_ignores_junk() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let file = dir.path().join("clear-after");
        assert_eq!(
            load_clear_after(&file),
            CLEAR_AFTER,
            "the default without a file"
        );
        save_clear_after(&file, 60.0);
        assert_eq!(load_clear_after(&file), 60.0);
        for junk in ["", "soon", "-5", "0", "3601", "NaN"] {
            std::fs::write(&file, junk).expect("write the junk");
            assert_eq!(load_clear_after(&file), CLEAR_AFTER, "{junk:?}");
        }
    }
}
