//! Unlocking (passphrase and Touch ID), locking, and reconnecting.

use deadbolt_proto::daemon::{ErrorCode, Status, UnlockMethod};
use rune::Tx;

use crate::daemon::{Failure, Job};

use super::{App, Screen, take_secret};

type BiometricResult = Result<Status, (Failure, Option<Box<Status>>)>;

impl App {
    pub(super) fn on_unlocked(&mut self, result: Result<Status, Failure>, tx: &mut Tx) {
        self.unlocking = false;
        match result {
            // The status says where to go: the vault, or onboarding if it has none.
            Ok(status) => {
                self.unlock_error = None;
                self.on_status(status, tx);
            }
            Err(failure) if self.screen == Screen::Locked => {
                self.unlock_error = Some(unlock_message(&failure));
                self.passphrase.focused = true;
            }
            Err(_) => {}
        }
    }

    pub(super) fn on_unlocked_biometric(&mut self, result: BiometricResult, tx: &mut Tx) {
        self.touch_id_unlocking = false;
        if self.screen != Screen::Locked {
            return;
        }
        match result {
            Ok(status) => {
                self.unlock_error = None;
                self.on_status(status, tx);
                if self.panel_phase() == Some(crate::panel::Phase::Open) {
                    self.window_focused = true;
                    if let Some(windows) = &self.windows {
                        windows.focus_panel();
                    }
                }
            }
            Err((failure, status)) => {
                // The fresh status says whether the biometric slot was reset;
                // a cancelled prompt says so by code. Neither needs the
                // daemon's English read back to it.
                if let Some(st) = status {
                    self.status = Some(*st);
                }
                self.unlock_error = biometric_unlock_message(
                    &failure,
                    self.quick_unlock_reset(),
                    self.unlock_method(),
                );
                self.passphrase.focused = true;
                if self.panel.is_some() && !self.window_focused {
                    self.dismiss(tx);
                }
            }
        }
    }

    pub(super) fn on_touch_id_set(&mut self, enabled: bool, result: BiometricResult, tx: &mut Tx) {
        self.touch_id_busy = false;
        match result {
            Ok(status) => {
                self.touch_id_error = None;
                self.on_status(status, tx);
            }
            Err((failure, status)) => {
                if let Some(st) = status {
                    self.on_status(*st, tx);
                } else if let Some(st) = &mut self.status {
                    st.touch_id_enabled = !enabled;
                }
                if failure.locked() {
                    if self.screen != Screen::Locked {
                        self.on_locked(tx);
                    }
                } else {
                    self.touch_id_error = Some(crate::onboarding::sentence(&failure.message));
                }
            }
        }
    }

    pub fn touch_id_available(&self) -> bool {
        self.status.as_ref().is_some_and(|s| s.touch_id_available)
    }

    pub fn enclave_available(&self) -> bool {
        self.status.as_ref().is_some_and(|s| s.enclave_available)
    }

    pub fn unlock_method(&self) -> UnlockMethod {
        self.status.as_ref().map_or(UnlockMethod::Passphrase, |s| {
            if s.unlock_method == UnlockMethod::Passphrase && s.touch_id_enabled {
                UnlockMethod::TouchId
            } else {
                s.unlock_method
            }
        })
    }

    pub fn passphrase_after_secs(&self) -> Option<u64> {
        self.status.as_ref().and_then(|s| s.passphrase_after_secs)
    }

    pub fn touch_id_enabled(&self) -> bool {
        self.status.as_ref().is_some_and(|s| s.touch_id_enabled)
    }

    pub fn touch_id_ready(&self) -> bool {
        self.status.as_ref().is_some_and(|s| s.touch_id_ready)
    }

    pub fn touch_id_reset(&self) -> bool {
        self.status.as_ref().is_some_and(|s| s.touch_id_reset)
    }

    pub fn quick_unlock_ready(&self) -> bool {
        self.status
            .as_ref()
            .is_some_and(|s| s.quick_unlock_ready || s.touch_id_ready)
    }

    pub fn quick_unlock_reset(&self) -> bool {
        self.status
            .as_ref()
            .is_some_and(|s| s.quick_unlock_reset || s.touch_id_reset)
    }

    pub fn quick_unlock_enabled(&self) -> bool {
        match self.unlock_method() {
            UnlockMethod::Passphrase => false,
            UnlockMethod::TouchId => self.touch_id_available(),
            UnlockMethod::DeviceSession => self.enclave_available(),
        }
    }

    pub fn busy_unlocking(&self) -> bool {
        self.unlocking || self.touch_id_unlocking
    }

    /// True when the lock screen is frontmost and should auto-prompt Touch ID
    /// or auto-unseal `With this Mac` once (launch while locked, main window
    /// regaining focus, screen unlock while frontmost, or panel summon).
    pub fn should_auto_prompt_touch_id(&self) -> bool {
        let active = match self.panel_phase() {
            Some(phase) => phase == crate::panel::Phase::Open,
            None => self.window_focused,
        };
        active
            && self.ask.is_none()
            && self.screen == Screen::Locked
            && self.quick_unlock_ready()
            && !self.touch_id_prompted
            && !self.busy_unlocking()
            && self.passphrase.text.is_empty()
    }

    /// Runs quick unlock (Touch ID or `With this Mac`).
    pub fn unlock_touch_id(&mut self) {
        if self.busy_unlocking() || !self.quick_unlock_ready() {
            return;
        }
        self.touch_id_prompted = true;
        self.unlock_error = None;
        if self.daemon.is_live() {
            self.touch_id_unlocking = true;
            self.daemon.send(Job::UnlockBiometric);
        }
    }

    /// The main window gained or lost focus. Focusing the locked window
    /// prompts Touch ID once if a biometric slot is ready; background lock
    /// events wait until the user brings the window forward.
    pub fn main_focus(&mut self, focused: bool, _tx: &mut Tx) {
        self.window_focused = focused;
        if !focused {
            // The macOS Touch ID sheet takes key-window status while it is up;
            // only a genuine focus loss outside a Touch ID prompt resets
            // `touch_id_prompted` for the next time the user returns.
            if !self.touch_id_unlocking {
                self.touch_id_prompted = false;
            }
            return;
        }
        if self.should_auto_prompt_touch_id() {
            self.unlock_touch_id();
        }
    }

    /// Toggles "Unlock with Touch ID" in the Settings popover.
    pub fn toggle_touch_id(&mut self) {
        if self.touch_id_busy || !self.touch_id_available() {
            return;
        }
        let next = !self.touch_id_enabled();
        self.touch_id_error = None;
        if let Some(status) = &mut self.status {
            status.touch_id_enabled = next;
        }
        if self.daemon.is_live() {
            self.touch_id_busy = true;
            self.daemon.send(Job::TouchIdSet(next));
        }
    }

    pub fn submit_unlock(&mut self) {
        // DELETABLE(v1-migrate): the panel can't show an upgrade's kits.
        if self.unlocking || (self.panel.is_some() && self.upgrade_waits()) {
            return;
        }
        if self.passphrase.text.is_empty() {
            if self.quick_unlock_ready() && !self.touch_id_unlocking {
                self.unlock_touch_id();
            }
            return;
        }
        self.unlocking = true;
        self.unlock_error = None;
        self.daemon
            .send(Job::Unlock(take_secret(&mut self.passphrase)));
    }

    /// The passphrase changed: clear the last unlock error.
    pub fn passphrase_changed(&mut self) {
        self.unlock_error = None;
    }

    pub fn lock(&mut self) {
        self.touch_id_prompted = true;
        self.daemon.send(Job::Lock);
    }

    pub fn retry(&mut self) {
        self.touch_id_prompted = false;
        self.show(Screen::Connecting);
        self.daemon.send(Job::Connect);
    }
}

pub(super) fn unlock_message(failure: &Failure) -> String {
    match failure.code {
        Some(ErrorCode::WrongPassphrase) => "That passphrase didn't unlock this device.".into(),
        // "Too many wrong passphrases. Try again in 30 s.", as the daemon says:
        // it knows the wait better than this could.
        Some(ErrorCode::RateLimited) => failure.message.clone(),
        Some(ErrorCode::NotInitialized) => "This device isn't set up yet.".into(),
        Some(ErrorCode::Locked) => "Deadbolt is locked. Enter your passphrase.".into(),
        Some(ErrorCode::Cancelled) => "Unlock cancelled.".into(),
        _ => failure.message.clone(),
    }
}

pub(super) fn biometric_unlock_message(
    failure: &Failure,
    reset: bool,
    method: UnlockMethod,
) -> Option<String> {
    // A cancelled prompt and a slot the status says was reset need
    // no error line: the lock screen shows what to do next.
    if reset || failure.code == Some(ErrorCode::Cancelled) {
        return None;
    }
    if failure.code == Some(ErrorCode::Locked) {
        return Some("Deadbolt is locked. Enter your passphrase.".into());
    }
    match method {
        UnlockMethod::DeviceSession => {
            Some("Couldn't unlock automatically. Enter your passphrase.".into())
        }
        _ => Some("Touch ID couldn't unlock this device. Enter your passphrase.".into()),
    }
}
