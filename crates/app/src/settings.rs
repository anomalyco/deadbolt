//! ⌘, Settings: a page in the item's place, while the sidebar stays. Its
//! rows sit in titled cards (`view`): a label over what the setting does now,
//! with its control at the end. ↑↓, J K or ⇥ move between rows, ↵ or Space
//! changes one (a switch flips, a choice opens its menu, a button presses),
//! ←→ step a choice without opening it, and Esc leaves. The daemon's
//! config.toml is the one source of truth for every setting here: each change
//! is a settings-set request, and the status it answers with is what these
//! rows draw.

pub mod view;

use deadbolt_proto::daemon::{
    DEFAULT_CLIPBOARD_CLEAR_SECS, DEFAULT_SESSION_PASSPHRASE_AFTER_SECS,
    DEFAULT_TOUCH_ID_PASSPHRASE_AFTER_SECS, UnlockMethod,
};
use rune::{Key, KeyEvent, Tx};
use rune_kit::{Button, ButtonVariant, ControlSize};

use crate::keys::ctrl;
use crate::model::App;

pub use view::page;

/// The app menu's ⌘, item.
pub const SETTINGS: &str = "Settings…";

/// How long a copied secret may stay on the clipboard, in seconds.
pub const CLEAR_STEPS: [u64; 5] = [10, 30, 60, 120, 300];

/// How long the vaults may sit idle before they lock, in seconds; None
/// never locks.
pub const UNLOCK_STEPS: [Option<u64>; 8] = [
    Some(60),
    Some(5 * 60),
    Some(10 * 60),
    Some(15 * 60),
    Some(60 * 60),
    Some(8 * 60 * 60),
    Some(24 * 60 * 60),
    None,
];

/// Passphrase check-in cadence options for Touch ID (None = Never).
pub const TOUCH_ID_CADENCE_STEPS: [Option<u64>; 4] =
    [Some(7 * 86_400), Some(14 * 86_400), Some(30 * 86_400), None];

/// Passphrase check-in cadence options for `With this Mac` (None = after a restart).
pub const SESSION_CADENCE_STEPS: [Option<u64>; 4] =
    [Some(4 * 3600), Some(8 * 3600), Some(24 * 3600), None];

/// Quick-unlock methods supported by this machine, in menu order.
pub fn available_methods(s: &App) -> Vec<UnlockMethod> {
    let mut methods = vec![UnlockMethod::Passphrase];
    if s.touch_id_available() {
        methods.push(UnlockMethod::TouchId);
    }
    if s.enclave_available() {
        methods.push(UnlockMethod::DeviceSession);
    }
    methods
}

/// A row the keys can be on. Every one of them changes a setting or opens
/// something; the devices and update rows are information, and the keys skip
/// them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Row {
    /// The current vault's name, typed over to rename it.
    VaultName,
    /// Leave vault…, or Delete vault… when this device alone is in it.
    Leave,
    QuickUnlock,
    PassphraseAfter,
    AutoLock,
    LockOnSleep,
    LockOnScreenLock,
    Clear,
    Shortcut,
    Command,
}

impl Row {
    pub fn key(self) -> &'static str {
        match self {
            Row::VaultName => "vault-name",
            Row::Leave => "leave",
            Row::QuickUnlock => "quick-unlock",
            Row::PassphraseAfter => "passphrase-after",
            Row::AutoLock => "auto-lock",
            Row::LockOnSleep => "lock-on-sleep",
            Row::LockOnScreenLock => "lock-on-screen-lock",
            Row::Clear => "clear",
            Row::Shortcut => "shortcut",
            Row::Command => "command",
        }
    }

    /// Whether the row picks one of several values from a menu.
    pub(crate) fn is_choice(self) -> bool {
        matches!(
            self,
            Row::QuickUnlock | Row::PassphraseAfter | Row::AutoLock | Row::Clear
        )
    }
}

/// The rows the page shows, in order.
pub fn rows(s: &App) -> Vec<Row> {
    let mut rows = Vec::new();
    if s.current_vault().is_some() {
        rows.push(Row::VaultName);
        rows.push(Row::Leave);
    }
    if available_methods(s).len() > 1 {
        rows.push(Row::QuickUnlock);
        if s.quick_unlock_enabled() {
            rows.push(Row::PassphraseAfter);
        }
    }
    rows.push(Row::AutoLock);
    rows.push(Row::LockOnSleep);
    rows.push(Row::LockOnScreenLock);
    rows.push(Row::Clear);
    rows.push(Row::Shortcut);
    if s.installer.is_some() {
        rows.push(Row::Command);
    }
    rows
}

/// One value a choice row's menu offers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Pick {
    Method(UnlockMethod),
    Cadence(Option<u64>),
    Timeout(Option<u64>),
    Clear(u64),
}

impl Pick {
    /// The value as the menu and the row's control say it.
    pub(crate) fn words(self, method: UnlockMethod) -> String {
        match self {
            Pick::Method(m) => method_words(m).to_owned(),
            Pick::Cadence(secs) => cadence_words(method, secs),
            Pick::Timeout(secs) => timeout_words(secs),
            Pick::Clear(secs) => words(secs),
        }
    }
}

/// What a choice row's menu offers, in order; empty for any other row.
pub(crate) fn picks(s: &App, row: Row) -> Vec<Pick> {
    match row {
        Row::QuickUnlock => available_methods(s).into_iter().map(Pick::Method).collect(),
        Row::PassphraseAfter => cadence_steps(s.unlock_method())
            .iter()
            .copied()
            .map(Pick::Cadence)
            .collect(),
        Row::AutoLock => UNLOCK_STEPS.into_iter().map(Pick::Timeout).collect(),
        Row::Clear => CLEAR_STEPS.into_iter().map(Pick::Clear).collect(),
        _ => Vec::new(),
    }
}

/// The value a choice row has now. A hand-edited config.toml can hold one
/// its menu doesn't offer; the row still says it.
pub(crate) fn picked(s: &App, row: Row) -> Option<Pick> {
    match row {
        Row::QuickUnlock => Some(Pick::Method(s.unlock_method())),
        Row::PassphraseAfter => Some(Pick::Cadence(s.passphrase_after_secs())),
        Row::AutoLock => Some(Pick::Timeout(s.unlock_timeout_secs())),
        Row::Clear => Some(Pick::Clear(s.clipboard_clear_secs())),
        _ => None,
    }
}

fn cadence_steps(method: UnlockMethod) -> &'static [Option<u64>] {
    match method {
        UnlockMethod::TouchId => &TOUCH_ID_CADENCE_STEPS,
        UnlockMethod::DeviceSession => &SESSION_CADENCE_STEPS,
        UnlockMethod::Passphrase => &[],
    }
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
        // An open menu has the keys: its options take ↑↓ and ↵, and Rune
        // closes it on Esc.
        if self.open_menu().is_some() {
            return false;
        }
        // The vault's name field takes typing; ↵ and Esc are its own.
        if self.switcher.name.focused {
            return self.vault_name_key(ev, tx);
        }
        if tx.focused() == Some("recorder") {
            self.focus_row(Row::Shortcut);
            tx.blur();
        }
        let rows = rows(self);
        let last = rows.len().saturating_sub(1);
        let at = self.nav.row.min(last);
        let plain = crate::keys::plain(ev);
        let letter = |c: &str| plain && matches!(&ev.key, Key::Text(t) if t == c);
        // ⇥ stays inside Settings, as ↑↓ do: no widget behind these rows can
        // take focus, so Space always changes the row and never a focused
        // switch as well.
        let step_row = match &ev.key {
            Key::Up => Some(at.saturating_sub(1)),
            Key::Down => Some((at + 1).min(last)),
            Key::Tab if !ev.mods.cmd && !ev.mods.alt && !ctrl(ev.mods) => Some(if ev.mods.shift {
                at.saturating_sub(1)
            } else {
                (at + 1).min(last)
            }),
            _ if letter("k") => Some(at.saturating_sub(1)),
            _ if letter("j") => Some((at + 1).min(last)),
            _ => None,
        };
        // The shortcut's two ways back sit under a press; T and R are the
        // same, so neither is mouse-only.
        let (try_again, reset) = if rows.get(at) == Some(&Row::Shortcut) {
            self.shortcut_actions()
        } else {
            (false, false)
        };
        let try_again = try_again && letter("t");
        let reset = reset && letter("r");
        let acts = matches!(ev.key, Key::Left | Key::Right | Key::Enter) && plain
            || letter(" ")
            || try_again
            || reset;
        // After a press, the row the keys are on isn't drawn. The first key
        // that would move or change one shows where they are instead.
        if !self.nav.keyed && (step_row.is_some() || acts) {
            tx.instant();
            self.nav.keyed = true;
            self.nav.row = at;
            if let Some(r) = rows.get(at) {
                tx.scroll_into_view(format!("set-{}", r.key()));
            }
            return true;
        }
        if let Some(next) = step_row {
            tx.instant();
            self.nav.row = next;
            if let Some(r) = rows.get(next) {
                tx.scroll_into_view(format!("set-{}", r.key()));
            }
            return true;
        }
        if try_again {
            self.retry_shortcut();
            return true;
        }
        if reset {
            self.reset_shortcut();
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

    /// Puts the keys on Settings row `row`, as a press anywhere on it does,
    /// so a control never takes Rune's focus and never disagrees with the
    /// row the keys act on.
    pub(crate) fn focus_row(&mut self, row: Row) {
        self.nav.row = rows(self).iter().position(|r| *r == row).unwrap_or(0);
    }

    /// A press on `row` or its control: the keys go there, and the row
    /// stops showing where they are until a key moves them again.
    pub(crate) fn press_setting(&mut self, row: Row) {
        self.focus_row(row);
        self.nav.keyed = false;
    }

    /// The row the keys are on, when the page should show it.
    pub(crate) fn keyed_row(&self) -> Option<Row> {
        if self.hotkey.recorder.is_recording() {
            return Some(Row::Shortcut);
        }
        if !self.nav.keyed {
            return None;
        }
        // The rows change with the daemon (Touch ID, the installer): clamp
        // the keys' row as key handling does, so a row that went can't leave
        // the highlight on nothing.
        let rows = rows(self);
        rows.get(self.nav.row.min(rows.len().saturating_sub(1)))
            .copied()
    }

    /// ← and → on a row that steps through values.
    fn adjust(&mut self, row: Option<Row>, by: isize) {
        match row {
            Some(Row::QuickUnlock) => self.step_unlock_method(by),
            Some(Row::PassphraseAfter) => self.step_passphrase_after(by),
            Some(Row::AutoLock) => self.step_unlock_timeout(by),
            Some(Row::Clear) => self.step_clear_after(by),
            _ => {}
        }
    }

    /// ↵ or Space on a row.
    fn act(&mut self, row: Option<Row>, tx: &mut Tx) {
        match row {
            Some(row) if row.is_choice() => {
                tx.instant();
                self.nav.menu = Some(row);
            }
            Some(Row::VaultName) => {
                tx.instant();
                self.switcher.name.focused = true;
                self.switcher.name.set_caret(self.switcher.name.text.len());
                tx.focus("vault-rename", false);
            }
            Some(Row::Leave) => self.ask_leave(tx),
            Some(Row::LockOnSleep) => self.toggle_lock_on_sleep(),
            Some(Row::LockOnScreenLock) => self.toggle_lock_on_screen_lock(),
            // The recorder takes the keys' focus, as a press on it does, so
            // the chord comes from the physical keyboard either way.
            Some(Row::Shortcut) => {
                self.hotkey.refused = None;
                self.hotkey.reset_error = None;
                self.hotkey.recorder.begin();
                tx.focus("recorder", false);
            }
            Some(Row::Command) => {
                self.close_settings();
                self.show_installer();
            }
            Some(_) | None => {}
        }
    }

    /// A choice row's control pressed: its menu opens, or closes again.
    pub(crate) fn toggle_menu(&mut self, row: Row) {
        self.press_setting(row);
        self.nav.menu = (self.nav.menu != Some(row)).then_some(row);
    }

    /// The menu that is open, if its row still shows: the rows change with
    /// the daemon, and a menu whose row went has nothing to hang from.
    pub(crate) fn open_menu(&self) -> Option<Row> {
        self.nav.menu.filter(|r| rows(self).contains(r))
    }

    /// An option chosen from a row's menu, by the words it shows. The row
    /// shows the keys are on it when a key chose, and not after a press.
    pub(crate) fn pick(&mut self, row: Row, chosen: &str, by_keys: bool) {
        self.nav.menu = None;
        self.focus_row(row);
        self.nav.keyed = by_keys;
        let method = self.unlock_method();
        let Some(pick) = picks(self, row)
            .into_iter()
            .find(|p| p.words(method) == chosen)
        else {
            return;
        };
        match pick {
            Pick::Method(next) => self.set_unlock_method(next),
            Pick::Cadence(next) => self.set_passphrase_after(next),
            Pick::Timeout(next) => self.set_unlock_timeout(next),
            Pick::Clear(next) => self.set_clear_after(next),
        }
    }

    /// The next or previous time a copy stays on the clipboard, clamped at
    /// either end.
    pub fn step_clear_after(&mut self, by: isize) {
        let next = step_value(&CLEAR_STEPS, self.clipboard_clear_secs(), by);
        self.set_clear_after(next);
    }

    /// How long a copy stays on the clipboard. Saved through the daemon, so
    /// both windows and the CLI clear at the same time.
    fn set_clear_after(&mut self, next: u64) {
        if next == self.clipboard_clear_secs() {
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
            lock_on_screen_lock: None,
            clipboard_clear_secs: Some(next),
            unlock_method: None,
            passphrase_after_secs: None,
        });
    }

    /// Steps through available quick-unlock methods on this Mac.
    pub fn step_unlock_method(&mut self, by: isize) {
        let methods = available_methods(self);
        if methods.len() <= 1 {
            return;
        }
        let current = self.unlock_method();
        let at = methods.iter().position(|m| *m == current).unwrap_or(0);
        let next = (at as isize + by).clamp(0, methods.len() as isize - 1) as usize;
        self.set_unlock_method(methods[next]);
    }

    /// Quick unlock by `next`, one of this Mac's methods.
    fn set_unlock_method(&mut self, next: UnlockMethod) {
        if next == self.unlock_method() || !available_methods(self).contains(&next) {
            return;
        }
        if let Some(status) = &mut self.status {
            status.unlock_method = next;
            status.touch_id_enabled = next == UnlockMethod::TouchId && status.touch_id_available;
            status.passphrase_after_secs = match next {
                UnlockMethod::Passphrase => None,
                UnlockMethod::TouchId => Some(DEFAULT_TOUCH_ID_PASSPHRASE_AFTER_SECS),
                UnlockMethod::DeviceSession => Some(DEFAULT_SESSION_PASSPHRASE_AFTER_SECS),
            };
            if next == UnlockMethod::DeviceSession {
                status.lock_on_sleep = true;
                status.lock_on_screen_lock = true;
            }
        }
        self.settings_error = None;
        self.daemon.send(crate::daemon::Job::SettingsSet {
            key: Row::QuickUnlock.key(),
            unlock_timeout_secs: None,
            lock_on_sleep: None,
            lock_on_screen_lock: None,
            clipboard_clear_secs: None,
            unlock_method: Some(next),
            passphrase_after_secs: None,
        });
    }

    /// Steps through passphrase confirmation cadences for the active method.
    pub fn step_passphrase_after(&mut self, by: isize) {
        let steps = cadence_steps(self.unlock_method());
        if steps.is_empty() {
            return;
        }
        let next = step_option(steps, self.passphrase_after_secs(), by);
        self.set_passphrase_after(next);
    }

    /// How often quick unlock asks for the passphrase anyway.
    fn set_passphrase_after(&mut self, next: Option<u64>) {
        if next == self.passphrase_after_secs() || !self.quick_unlock_enabled() {
            return;
        }
        if let Some(status) = &mut self.status {
            status.passphrase_after_secs = next;
        }
        self.settings_error = None;
        self.daemon.send(crate::daemon::Job::SettingsSet {
            key: Row::PassphraseAfter.key(),
            unlock_timeout_secs: None,
            lock_on_sleep: None,
            lock_on_screen_lock: None,
            clipboard_clear_secs: None,
            unlock_method: None,
            passphrase_after_secs: Some(next.unwrap_or(0)),
        });
    }

    /// The next or previous idle timeout, clamped at either end; the last is
    /// never locking.
    pub fn step_unlock_timeout(&mut self, by: isize) {
        let next = step_option(&UNLOCK_STEPS, self.unlock_timeout_secs(), by);
        self.set_unlock_timeout(next);
    }

    /// The idle timeout. Applied by the daemon to the open vault at once.
    fn set_unlock_timeout(&mut self, next: Option<u64>) {
        if next == self.unlock_timeout_secs() {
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
            lock_on_screen_lock: None,
            clipboard_clear_secs: None,
            unlock_method: None,
            passphrase_after_secs: None,
        });
    }

    /// Whether the vaults lock when this Mac sleeps.
    pub fn toggle_lock_on_sleep(&mut self) {
        if self.unlock_method() == UnlockMethod::DeviceSession {
            return;
        }
        let next = !self.lock_on_sleep();
        if let Some(status) = &mut self.status {
            status.lock_on_sleep = next;
        }
        self.settings_error = None;
        self.daemon.send(crate::daemon::Job::SettingsSet {
            key: Row::LockOnSleep.key(),
            unlock_timeout_secs: None,
            lock_on_sleep: Some(next),
            lock_on_screen_lock: None,
            clipboard_clear_secs: None,
            unlock_method: None,
            passphrase_after_secs: None,
        });
    }

    /// Whether the vaults lock when this Mac's screen locks.
    pub fn toggle_lock_on_screen_lock(&mut self) {
        if self.unlock_method() == UnlockMethod::DeviceSession {
            return;
        }
        let next = !self.lock_on_screen_lock();
        if let Some(status) = &mut self.status {
            status.lock_on_screen_lock = next;
        }
        self.settings_error = None;
        self.daemon.send(crate::daemon::Job::SettingsSet {
            key: Row::LockOnScreenLock.key(),
            unlock_timeout_secs: None,
            lock_on_sleep: None,
            lock_on_screen_lock: Some(next),
            clipboard_clear_secs: None,
            unlock_method: None,
            passphrase_after_secs: None,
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

    /// Whether the vaults lock on screen lock; on unless the daemon says off.
    pub fn lock_on_screen_lock(&self) -> bool {
        self.status.as_ref().is_none_or(|s| s.lock_on_screen_lock)
    }

    /// How long a copied secret stays on the clipboard, from the daemon.
    pub fn clipboard_clear_secs(&self) -> u64 {
        self.status
            .as_ref()
            .map_or(DEFAULT_CLIPBOARD_CLEAR_SECS, |s| s.clipboard_clear_secs)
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

/// "30 seconds", "1 minute", "8 hours": the largest unit that says it
/// exactly, so steps read alike and a hand-edited 90 is "90 seconds", never
/// a rounded "1 minute".
fn words(secs: u64) -> String {
    let (count, unit) = if secs >= 3600 && secs.is_multiple_of(3600) {
        (secs / 3600, "hour")
    } else if secs >= 60 && secs.is_multiple_of(60) {
        (secs / 60, "minute")
    } else {
        (secs, "second")
    };
    format!("{count} {unit}{}", if count == 1 { "" } else { "s" })
}

/// An idle timeout as words; None never.
fn timeout_words(secs: Option<u64>) -> String {
    secs.map_or_else(|| "Never".to_owned(), words)
}

fn method_words(method: UnlockMethod) -> &'static str {
    match method {
        UnlockMethod::Passphrase => "Off",
        UnlockMethod::TouchId => {
            if cfg!(windows) {
                "Windows Hello"
            } else {
                "Touch ID"
            }
        }
        UnlockMethod::DeviceSession => {
            if cfg!(target_os = "macos") {
                "With this Mac"
            } else {
                "With this PC"
            }
        }
    }
}

/// How often quick unlock asks for the passphrase, read after the row's
/// "Ask for passphrase": "Every 14 days", "Never", "After a restart".
fn cadence_words(method: UnlockMethod, secs: Option<u64>) -> String {
    match (method, secs) {
        (UnlockMethod::DeviceSession, None) => "After a restart".to_owned(),
        (_, None) => "Never".to_owned(),
        (_, Some(s)) if s >= 86_400 && s % 86_400 == 0 => match s / 86_400 {
            1 => "Every day".to_owned(),
            days => format!("Every {days} days"),
        },
        (_, Some(s)) => match timeout_words(Some(s)) {
            one if one.starts_with("1 ") => format!("Every {}", &one[2..]),
            many => format!("Every {many}"),
        },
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
    fn stepping_stops_at_both_ends() {
        assert_eq!(step_value(&CLEAR_STEPS, 10, -1), 10);
        assert_eq!(step_value(&CLEAR_STEPS, 300, 1), 300);
        assert_eq!(step_value(&CLEAR_STEPS, 30, 1), 60);
        // A hand-edited value steps to the next one up, or down.
        assert_eq!(step_value(&CLEAR_STEPS, 45, 1), 60);
        assert_eq!(step_value(&CLEAR_STEPS, 45, -1), 30);

        assert_eq!(step_option(&UNLOCK_STEPS, None, 1), None);
        assert_eq!(step_option(&UNLOCK_STEPS, None, -1), Some(24 * 3600));
        assert_eq!(step_option(&UNLOCK_STEPS, Some(60), -1), Some(60));
        assert_eq!(step_option(&UNLOCK_STEPS, Some(300), -1), Some(60));
        assert_eq!(step_option(&UNLOCK_STEPS, Some(300), 1), Some(600));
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
        assert_eq!(words(1), "1 second");
        // A hand-edited value keeps the unit that says it exactly.
        assert_eq!(words(90), "90 seconds");
        assert_eq!(words(5400), "90 minutes");
        assert_eq!(timeout_words(Some(90)), "90 seconds");
        assert_eq!(timeout_words(Some(5400)), "90 minutes");
        assert_eq!(timeout_words(None), "Never");
        assert_eq!(timeout_words(Some(3600)), "1 hour");
        assert_eq!(timeout_words(Some(8 * 3600)), "8 hours");
    }

    #[test]
    fn a_cadence_reads_after_its_label() {
        let touch = UnlockMethod::TouchId;
        let session = UnlockMethod::DeviceSession;
        assert_eq!(cadence_words(touch, Some(14 * 86_400)), "Every 14 days");
        assert_eq!(cadence_words(touch, Some(86_400)), "Every day");
        assert_eq!(cadence_words(touch, None), "Never");
        assert_eq!(cadence_words(session, Some(8 * 3600)), "Every 8 hours");
        assert_eq!(cadence_words(session, Some(3600)), "Every hour");
        assert_eq!(cadence_words(session, None), "After a restart");
    }

    /// Each menu's options are told apart by their words, which is how a
    /// chosen one finds its value again.
    #[test]
    fn a_menus_options_read_differently() {
        for method in [UnlockMethod::TouchId, UnlockMethod::DeviceSession] {
            let mut seen = std::collections::BTreeSet::new();
            for secs in cadence_steps(method) {
                assert!(seen.insert(cadence_words(method, *secs)), "{secs:?}");
            }
        }
        let mut seen = std::collections::BTreeSet::new();
        for secs in UNLOCK_STEPS {
            assert!(seen.insert(timeout_words(secs)), "{secs:?}");
        }
    }
}
