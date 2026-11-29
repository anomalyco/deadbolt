//! ⌘, Settings: a page in the item's place, as Seer's, while the sidebar
//! stays. Rows are a label over a faint line with the control at the end,
//! grouped with room between groups; ↑↓, J K or ⇥ move between rows, ↵, Space or
//! ←→ change one, Esc leaves. The daemon's config.toml is the one source of
//! truth for every setting here: each change is a settings-set request, and
//! the status it answers with is what these rows draw.

use deadbolt_proto::daemon::DEFAULT_CLIPBOARD_CLEAR_SECS;
use rune::{Color, El, Key, KeyEvent, Transition, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Keybind, Kit, Switch};

use crate::model::App;
use crate::view::theme::{FACT, PAGE_W, TITLE};
use crate::view::{LIST_EDGE, device_name, hint, scroll_col, tnum};

/// The app menu's ⌘, item.
pub const SETTINGS: &str = "Settings…";

/// How long a copied secret may stay on the clipboard, in seconds.
pub const CLEAR_STEPS: [u64; 5] = [10, 30, 60, 120, 300];

/// How long the vaults may sit idle before they lock, in seconds; None
/// never locks.
pub const UNLOCK_STEPS: [Option<u64>; 6] = [
    Some(5 * 60),
    Some(15 * 60),
    Some(60 * 60),
    Some(8 * 60 * 60),
    Some(24 * 60 * 60),
    None,
];

/// A row the keys can be on. Every one of them changes a setting or opens
/// something; the devices and update rows are information, and the keys skip
/// them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Row {
    TouchId,
    AutoLock,
    LockOnSleep,
    Clear,
    Breaches,
    Shortcut,
    Command,
    Activity,
    Keyboard,
}

impl Row {
    fn key(self) -> &'static str {
        match self {
            Row::TouchId => "touch-id",
            Row::AutoLock => "auto-lock",
            Row::LockOnSleep => "lock-on-sleep",
            Row::Clear => "clear",
            Row::Breaches => "breaches",
            Row::Shortcut => "shortcut",
            Row::Command => "command",
            Row::Activity => "activity-row",
            Row::Keyboard => "keyboard-row",
        }
    }
}

/// The rows the page shows, in order.
pub fn rows(s: &App) -> Vec<Row> {
    let mut rows = Vec::new();
    if s.touch_id_available() {
        rows.push(Row::TouchId);
    }
    rows.push(Row::AutoLock);
    rows.push(Row::LockOnSleep);
    rows.push(Row::Clear);
    rows.push(Row::Breaches);
    rows.push(Row::Shortcut);
    if s.installer.is_some() {
        rows.push(Row::Command);
    }
    rows.push(Row::Activity);
    rows.push(Row::Keyboard);
    rows
}

impl App {
    /// The keys while Settings shows (overlay_key): they never reach the
    /// vault behind it.
    pub(crate) fn settings_key(&mut self, ev: &KeyEvent, tx: &mut Tx) -> bool {
        // Recording: a focused recorder took the keys already; otherwise ↵
        // started it, and the keys record here.
        if self.hotkey.recorder.is_recording() {
            self.record_key(ev, tx);
            return true;
        }
        if tx.focused() == Some("recorder") {
            self.focus_row(Row::Shortcut);
            tx.blur();
        }
        let rows = rows(self);
        let last = rows.len().saturating_sub(1);
        let at = self.nav.row.min(last);
        let plain = !ev.mods.cmd && !ev.mods.shift && !ev.mods.alt && !ev.mods.ctrl;
        let letter = |c: &str| plain && matches!(&ev.key, Key::Text(t) if t == c);
        // ⇥ stays inside Settings, as ↑↓ do: no widget behind these rows can
        // take focus, so Space always changes the row and never a focused
        // switch as well.
        let step_row = match &ev.key {
            Key::Up => Some(at.saturating_sub(1)),
            Key::Down => Some((at + 1).min(last)),
            Key::Tab if !ev.mods.cmd && !ev.mods.alt && !ev.mods.ctrl => Some(if ev.mods.shift {
                at.saturating_sub(1)
            } else {
                (at + 1).min(last)
            }),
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
            Key::Left if plain => self.adjust(rows.get(at).copied(), -1),
            Key::Right if plain => self.adjust(rows.get(at).copied(), 1),
            Key::Enter if plain => self.act(rows.get(at).copied(), tx),
            _ if letter(" ") => self.act(rows.get(at).copied(), tx),
            _ if crate::keys::is_question(ev) => self.nav.sheet = true,
            _ => {}
        }
        true
    }

    /// Puts the keys on Settings row row, as a press anywhere on it does, so
    /// a control never takes Rune's focus and never disagrees with the
    /// highlighted row.
    pub(crate) fn focus_row(&mut self, row: Row) {
        self.nav.row = rows(self).iter().position(|r| *r == row).unwrap_or(0);
    }

    /// ← and → on a row that steps through values.
    fn adjust(&mut self, row: Option<Row>, by: isize) {
        match row {
            Some(Row::AutoLock) => self.step_unlock_timeout(by),
            Some(Row::Clear) => self.step_clear_after(by),
            _ => {}
        }
    }

    /// ↵ or Space on a row.
    fn act(&mut self, row: Option<Row>, _: &mut Tx) {
        match row {
            Some(Row::TouchId) if !self.touch_id_busy => self.toggle_touch_id(),
            Some(Row::TouchId) => {}
            Some(Row::AutoLock) => self.step_unlock_timeout(1),
            Some(Row::LockOnSleep) => self.toggle_lock_on_sleep(),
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
            Some(Row::Keyboard) => self.nav.sheet = true,
            None => {}
        }
    }

    /// The next or previous time a copy stays on the clipboard, clamped at
    /// either end. Saved through the daemon, so both windows and the CLI
    /// clear at the same time.
    pub fn step_clear_after(&mut self, by: isize) {
        let current = self.clipboard_clear_secs();
        let next = step_value(&CLEAR_STEPS, current, by);
        if next == current {
            return;
        }
        self.clear_after = next as f64;
        if let Some(status) = &mut self.status {
            status.clipboard_clear_secs = next;
        }
        self.settings_error = None;
        self.daemon.send(crate::daemon::Job::SettingsSet {
            key: Row::Clear.key(),
            unlock_timeout_secs: None,
            lock_on_sleep: None,
            clipboard_clear_secs: Some(next),
        });
    }

    /// The next or previous idle timeout, clamped at either end; the last is
    /// never locking. Applied by the daemon to the open vault at once.
    pub fn step_unlock_timeout(&mut self, by: isize) {
        let current = self.unlock_timeout_secs();
        let next = step_option(&UNLOCK_STEPS, current, by);
        if next == current {
            return;
        }
        if let Some(status) = &mut self.status {
            status.unlock_timeout_secs = next;
        }
        self.settings_error = None;
        self.daemon.send(crate::daemon::Job::SettingsSet {
            key: Row::AutoLock.key(),
            unlock_timeout_secs: Some(next.unwrap_or(0)),
            lock_on_sleep: None,
            clipboard_clear_secs: None,
        });
    }

    /// Whether the vaults lock when this Mac sleeps or its screen locks.
    pub fn toggle_lock_on_sleep(&mut self) {
        let next = !self.lock_on_sleep();
        if let Some(status) = &mut self.status {
            status.lock_on_sleep = next;
        }
        self.settings_error = None;
        self.daemon.send(crate::daemon::Job::SettingsSet {
            key: Row::LockOnSleep.key(),
            unlock_timeout_secs: None,
            lock_on_sleep: Some(next),
            clipboard_clear_secs: None,
        });
    }

    /// The idle timeout in force, from the daemon's status.
    pub fn unlock_timeout_secs(&self) -> Option<u64> {
        self.status.as_ref().and_then(|s| s.unlock_timeout_secs)
    }

    /// Whether the vaults lock on sleep; on unless the daemon says off.
    pub fn lock_on_sleep(&self) -> bool {
        self.status.as_ref().is_none_or(|s| s.lock_on_sleep)
    }

    /// How long a copied secret stays on the clipboard, from the daemon.
    pub fn clipboard_clear_secs(&self) -> u64 {
        self.status
            .as_ref()
            .map_or(DEFAULT_CLIPBOARD_CLEAR_SECS, |s| s.clipboard_clear_secs)
    }

    /// Whether opt-in breach checks are on, from the daemon's status.
    pub fn breach_checks_enabled(&self) -> bool {
        self.status
            .as_ref()
            .is_some_and(|s| s.breach_checks_enabled)
    }

    /// A settings change landed: its status is the truth now, so the row's
    /// optimistic value is replaced by what the daemon saved. A failure keeps
    /// the row's message and asks for the status that undoes the guess.
    pub(crate) fn on_settings_set(
        &mut self,
        key: &'static str,
        result: Result<deadbolt_proto::daemon::Status, crate::daemon::Failure>,
        tx: &mut Tx,
    ) {
        match result {
            Ok(status) => {
                if self
                    .settings_error
                    .as_ref()
                    .is_some_and(|(failed, _)| *failed == key)
                {
                    self.settings_error = None;
                }
                self.on_status(status, tx);
            }
            Err(failure) if failure.locked() => self.on_locked(tx),
            Err(failure) => {
                self.settings_error = Some((key, crate::onboarding::sentence(&failure.message)));
                self.daemon.send(crate::daemon::Job::Status);
            }
        }
    }
}

/// steps after/before current, clamped at either end. A current value
/// between steps (a hand-edited config.toml) steps from the next one up.
fn step_value(steps: &[u64], current: u64, by: isize) -> u64 {
    if let Some(at) = steps.iter().position(|s| *s == current) {
        return steps[(at as isize + by).clamp(0, steps.len() as isize - 1) as usize];
    }
    // Between steps: the next one up, or the one below, in that direction.
    let at = if by > 0 {
        steps.iter().position(|s| *s > current)
    } else {
        steps.iter().rposition(|s| *s < current)
    };
    at.map_or(current, |at| steps[at])
}

/// step_value with None (never) as the last step.
fn step_option(steps: &[Option<u64>], current: Option<u64>, by: isize) -> Option<u64> {
    if let Some(at) = steps.iter().position(|s| *s == current) {
        return steps[(at as isize + by).clamp(0, steps.len() as isize - 1) as usize];
    }
    let at = match current {
        Some(now) if by > 0 => steps
            .iter()
            .position(|s| s.is_none() || s.is_some_and(|step| step > now)),
        Some(now) => steps.iter().rposition(|s| s.is_some_and(|step| step < now)),
        None => None,
    };
    at.map_or(current, |at| steps[at])
}

/// "30 seconds", "1 minute", "5 minutes": one unit, so steps read alike.
fn words(secs: u64) -> String {
    match secs {
        s if s < 60 => format!("{s} seconds"),
        s if s % 60 == 0 && s < 3600 => {
            let minutes = s / 60;
            format!("{minutes} minute{}", if minutes == 1 { "" } else { "s" })
        }
        s if s % 3600 == 0 => {
            let hours = s / 3600;
            format!("{hours} hour{}", if hours == 1 { "" } else { "s" })
        }
        s => format!("{s} seconds"),
    }
}

/// An idle timeout as words; None never.
fn timeout_words(secs: Option<u64>) -> String {
    match secs {
        Some(s) if s < 60 => format!("{s} seconds"),
        Some(s) if s < 3600 => {
            let minutes = s / 60;
            format!("{minutes} minute{}", if minutes == 1 { "" } else { "s" })
        }
        Some(s) => {
            let hours = s / 3600;
            format!("{hours} hour{}", if hours == 1 { "" } else { "s" })
        }
        None => "Never".to_owned(),
    }
}

/// A countdown as the daemon reported it: "7h 58m", "58m", "30s".
pub fn countdown(secs: u64) -> String {
    let (hours, minutes, seconds) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    match (hours, minutes, seconds) {
        (0, 0, s) => format!("{s}s"),
        (0, m, 0) => format!("{m}m"),
        (0, m, s) => format!("{m}m {s}s"),
        (h, 0, _) => format!("{h}h"),
        (h, m, _) => format!("{h}h {m}m"),
    }
}

pub fn page(s: &App, k: &Kit) -> El {
    let rows = rows(s);
    let active = if s.hotkey.recorder.is_recording() {
        Some(Row::Shortcut)
    } else {
        rows.get(s.nav.row).copied()
    };
    let on = |r: Row| active == Some(r);
    let index = |r: Row| rows.iter().position(|row| *row == r).unwrap_or(0);
    let row_el = |r: Row, label: &str, desc: El, control: El| {
        setting(k, r, index(r), on(r), label, desc, control)
    };
    // A row's own failure sits under what the setting does, keeping the
    // description visible above it.
    let described = |r: Row, about: El| {
        let error = s
            .settings_error
            .as_ref()
            .filter(|(key, _)| *key == r.key())
            .map(|(_, message)| problem(k, "setting-error", message));
        col()
            .key("words")
            .gap(2.0)
            .grow(1.0)
            .shrink()
            .min_w(0.0)
            .child(about)
            .children(error)
    };
    let mut security = Vec::new();
    if s.touch_id_available() {
        let error = s
            .touch_id_error
            .as_ref()
            .map(|error| problem(k, "touch-id-error", error));
        let desc = col()
            .key("words")
            .gap(2.0)
            .grow(1.0)
            .shrink()
            .min_w(0.0)
            .child(about(
                k,
                "Use your fingerprint instead of your passphrase on this Mac. Turning it off removes the enrolled key.",
            ))
            .children(error);
        let switch = Switch::new(s.touch_id_enabled())
            .label("Unlock with Touch ID")
            .hide_label()
            .disabled(s.touch_id_busy)
            .on_toggle(|s: &mut App| {
                s.focus_row(Row::TouchId);
                s.toggle_touch_id();
            })
            .build(k)
            .key("touch-id-switch")
            .focusable(false);
        security.push(row_el(Row::TouchId, "Unlock with Touch ID", desc, switch));
    }
    let locks_in = s
        .status
        .as_ref()
        .and_then(|status| status.locks_in_secs)
        .map(|secs| format!("Locks in {}.", countdown(secs)));
    let auto_copy = match locks_in {
        Some(locks_in) => format!("Locks the vaults after this long without a command. {locks_in}"),
        None => "Locks the vaults after this long without a command.".to_owned(),
    };
    let timeout = s.unlock_timeout_secs();
    security.push(row_el(
        Row::AutoLock,
        "Auto-lock",
        described(Row::AutoLock, about(k, &auto_copy)),
        stepper(
            k,
            "auto-lock",
            &timeout_words(timeout),
            on(Row::AutoLock),
            can_step_option(&UNLOCK_STEPS, timeout, -1),
            can_step_option(&UNLOCK_STEPS, timeout, 1),
            step_unlock,
        ),
    ));
    let sleep_switch = Switch::new(s.lock_on_sleep())
        .label("Lock on sleep")
        .hide_label()
        .on_toggle(|s: &mut App| {
            s.focus_row(Row::LockOnSleep);
            s.toggle_lock_on_sleep();
        })
        .build(k)
        .key("lock-on-sleep-switch")
        .focusable(false);
    security.push(row_el(
        Row::LockOnSleep,
        "Lock on sleep",
        described(
            Row::LockOnSleep,
            about(k, "Lock when this Mac sleeps or its screen locks."),
        ),
        sleep_switch,
    ));
    let clear = s.clipboard_clear_secs();
    security.push(row_el(
        Row::Clear,
        "Clear copied secrets",
        described(
            Row::Clear,
            about(k, "How long a copied password stays on the clipboard."),
        ),
        stepper(
            k,
            "clear",
            &words(clear),
            on(Row::Clear),
            can_step(&CLEAR_STEPS, clear, -1),
            can_step(&CLEAR_STEPS, clear, 1),
            step_clear,
        ),
    ));
    let breach_error = s
        .health
        .setting_error
        .as_ref()
        .map(|error| problem(k, "breach-error", error));
    let breach_desc = col()
        .key("words")
        .gap(2.0)
        .grow(1.0)
        .shrink()
        .min_w(0.0)
        .child(about(
            k,
            "Send the first five characters of each password's SHA-1 hash to Have I Been Pwned.",
        ))
        .children(breach_error);
    let breach_switch = Switch::new(s.breach_checks_enabled())
        .label("Check for breached passwords")
        .hide_label()
        .disabled(s.health.setting_busy)
        .on_toggle(|s: &mut App| {
            s.focus_row(Row::Breaches);
            s.toggle_breach_checks();
        })
        .build(k)
        .key("breaches-switch")
        .focusable(false);
    security.push(row_el(
        Row::Breaches,
        "Check for breached passwords",
        breach_desc,
        breach_switch,
    ));
    let (problems, recorder) = crate::shortcut::setting(s, k);
    // What the setting does stays above why the last choice failed.
    let shortcut_about = col()
        .key("about")
        .w_full()
        .gap(2.0)
        .child(about(
            k,
            "Search and copy from any app. The panel stays inside Deadbolt without it.",
        ))
        .children(problems);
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
                    "Installed: use your vault from Terminal and scripts."
                } else {
                    "Use your vault from Terminal and scripts."
                },
            ),
            button,
        ));
    }
    let (show, entries) = crate::activity::setting(s, k);
    let mut activity = vec![row_el(
        Row::Activity,
        "Recent activity",
        about(k, "What apps and commands asked the daemon for."),
        show,
    )];
    activity.extend(entries);
    let keyboard = row_el(
        Row::Keyboard,
        "Keyboard",
        about(k, "Every shortcut, in the ? sheet."),
        row()
            .key("keyboard-control")
            .center_y()
            .on_press(|s: &mut App| {
                s.focus_row(Row::Keyboard);
                s.nav.sheet = true;
            })
            .focusable(false)
            .child(Keybind::new(&["?"]).build(k)),
    );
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
        .children(devices(s, k).map(|row| group(k, "Devices", vec![row])))
        .children(update(s, k).map(|row| group(k, "Updates", vec![row])))
        .child(group(k, "Activity", activity))
        .child(group(k, "Keyboard", vec![keyboard]));
    col()
        .key("settings")
        .w_full()
        .h_full()
        .min_h(0.0)
        .on_key(|s: &mut App, ev, tx| {
            if s.hotkey.recorder.is_recording() && tx.focused() == Some("recorder") {
                false
            } else {
                s.on_key(ev, tx)
            }
        })
        .child(
            scroll_col("settings-scroll")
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
                ),
        )
        .child(foot(k))
}

/// Whether a step from current lands somewhere new.
fn can_step(steps: &[u64], current: u64, by: isize) -> bool {
    step_value(steps, current, by) != current
}

fn can_step_option(steps: &[Option<u64>], current: Option<u64>, by: isize) -> bool {
    step_option(steps, current, by) != current
}

fn group(k: &Kit, title: &str, rows: Vec<El>) -> El {
    col()
        .key(format!("group-{}", title.to_lowercase().replace(' ', "-")))
        .role("group")
        .label(title.to_owned())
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
        .key(key.to_owned())
        .font(k.ty.small_medium)
        .color(k.c.danger.fg)
        .wrap()
        .w_full()
        .transition(Transition::opacity())
}

/// A row: its label over what it does, the control at its end. The row the
/// keys are on fills, and a press anywhere on it puts the keys there.
fn setting(k: &Kit, r: Row, index: usize, on: bool, label: &str, about: El, control: El) -> El {
    row()
        .key(format!("set-{}", r.key()))
        .role("group")
        .label(label.to_owned())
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
        .on_press_tx(move |s: &mut App, tx| {
            tx.instant();
            s.nav.row = index;
            if r == Row::Keyboard {
                s.nav.sheet = true;
            }
        })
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

/// This device and how many others share the vault: information, with no
/// control, so the keys skip it as they skip the update row.
fn devices(s: &App, k: &Kit) -> Option<El> {
    let device = device_name(s)?;
    let peers = s.status.as_ref().map_or(0, |st| st.peers);
    let online = s.status.as_ref().map_or(0, |st| st.peers_online);
    let shares = match peers {
        0 => {
            "No other devices yet. Run deadbolt join on the new device, then deadbolt approve in Terminal."
                .to_owned()
        }
        1 => format!("Shares with 1 other device, {online} online."),
        n => format!("Shares with {n} other devices, {online} online."),
    };
    Some(info(k, "devices", device, &shares))
}

/// A newer Deadbolt the daemon's background check found, quietly: nothing
/// installs until deadbolt update runs.
fn update(s: &App, k: &Kit) -> Option<El> {
    let update = s.status.as_ref()?.update.as_ref()?;
    let label = format!("Deadbolt {} is out", update.version);
    Some(info(
        k,
        "update",
        &label,
        "Run deadbolt update in Terminal to install it.",
    ))
}

/// A compact information row: a label over its line, and no control.
fn info(k: &Kit, key: &str, label: &str, detail: &str) -> El {
    row()
        .key(format!("info-{key}"))
        .role("group")
        .label(label.to_owned())
        .w_full()
        .min_h(48.0)
        .ml(-14.0)
        .mr(-14.0)
        .px(14.0)
        .py(8.0)
        .gap(16.0)
        .center_y()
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
                .child(about(k, detail)),
        )
}

/// ← and → on Auto-lock: the keys stay on its row while it steps.
fn step_unlock(s: &mut App, by: isize) {
    s.focus_row(Row::AutoLock);
    s.step_unlock_timeout(by);
}

/// ← and → on Clear copied secrets, as Auto-lock's.
fn step_clear(s: &mut App, by: isize) {
    s.focus_row(Row::Clear);
    s.step_clear_after(by);
}

/// A value ←→ steps through, with both arrows always visible: a dimmed one
/// at either end means there's nowhere further to go.
fn stepper(
    k: &Kit,
    key: &str,
    value: &str,
    on: bool,
    less: bool,
    more: bool,
    step: fn(&mut App, isize),
) -> El {
    let arrow = |key: &str, glyph: &str, enabled: bool, by: isize| {
        let ink = if enabled {
            if on { k.c.text_base } else { k.c.text_muted }
        } else {
            k.c.text_faint
        };
        let arrow = text(glyph.to_owned())
            .key(key.to_owned())
            .font(k.ty.ui_medium)
            .color(ink)
            .size(20.0, 20.0)
            .center();
        if enabled {
            arrow.on_press(move |s: &mut App| step(s, by))
        } else {
            arrow
        }
    };
    row()
        .key(format!("stepper-{key}"))
        .gap(2.0)
        .px(4.0)
        .py(2.0)
        .radius(8.0)
        .continuous_corners()
        .center_y()
        .fill(k.c.layer_02)
        .child(arrow("less", "←", less, -1))
        .child(
            text(value.to_owned())
                .key("value")
                .font(tnum(k.ty.small))
                .color(if on { k.c.text_strong } else { k.c.text_base })
                .min_w(74.0)
                .center()
                .px(6.0),
        )
        .child(arrow("more", "→", more, 1))
}

/// The page's keys along its foot, as the vault's pages say theirs.
fn foot(k: &Kit) -> El {
    row()
        .key("settings-hints")
        .w_full()
        .h(36.0)
        .px(20.0)
        .gap(16.0)
        .center_y()
        .child(
            row()
                .key("h-keys")
                .shrink()
                .min_w(0.0)
                .gap(16.0)
                .center_y()
                .child(hint(k, "h-move", &["↑", "↓"], "Move"))
                .child(hint(k, "h-change", &["⏎"], "Change"))
                .child(hint(k, "h-adjust", &["←", "→"], "Adjust"))
                .child(hint(k, "h-back", &["esc"], "Back")),
        )
        .child(spacer())
        .child(
            row()
                .key("h-help")
                .label("Shortcuts")
                .child(Keybind::new(&["?"]).build(k)),
        )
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
    fn stepping_stops_at_both_ends() {
        assert_eq!(step_value(&CLEAR_STEPS, 10, -1), 10);
        assert_eq!(step_value(&CLEAR_STEPS, 300, 1), 300);
        assert_eq!(step_value(&CLEAR_STEPS, 30, 1), 60);
        // A hand-edited value steps to the next one up, or down.
        assert_eq!(step_value(&CLEAR_STEPS, 45, 1), 60);
        assert_eq!(step_value(&CLEAR_STEPS, 45, -1), 30);

        assert_eq!(step_option(&UNLOCK_STEPS, None, 1), None);
        assert_eq!(step_option(&UNLOCK_STEPS, None, -1), Some(24 * 3600));
        assert_eq!(step_option(&UNLOCK_STEPS, Some(300), -1), Some(300));
        assert_eq!(step_option(&UNLOCK_STEPS, Some(3600), 1), Some(8 * 3600));
        assert_eq!(
            step_option(&UNLOCK_STEPS, Some(4 * 3600), 1),
            Some(8 * 3600)
        );
        assert_eq!(step_option(&UNLOCK_STEPS, Some(4 * 3600), -1), Some(3600));
    }

    #[test]
    fn durations_use_one_unit_and_read_alike() {
        assert_eq!(words(10), "10 seconds");
        assert_eq!(words(60), "1 minute");
        assert_eq!(words(120), "2 minutes");
        assert_eq!(words(300), "5 minutes");
        assert_eq!(timeout_words(None), "Never");
        assert_eq!(timeout_words(Some(3600)), "1 hour");
        assert_eq!(timeout_words(Some(8 * 3600)), "8 hours");
        assert_eq!(countdown(28_799), "7h 59m");
        assert_eq!(countdown(30), "30s");
        assert_eq!(countdown(60), "1m");
    }
}
