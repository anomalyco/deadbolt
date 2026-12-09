//! The quick panel's global shortcut: ⇧⌘Space unless it's changed in
//! Settings. It registers on the panel's `App`, so pressing it toggles the
//! panel directly (`App::toggle_panel`); the main window owns the choice, the
//! recorder in Settings and the notice when the shortcut couldn't be
//! registered. The choice is kept in `app-shortcut`, beside the daemon's config.

use std::fs;
use std::path::{Path, PathBuf};

pub mod recorder;

use rune::{AppHandle, El, Shortcut, ShortcutError, Transition, Tx, row, text};
use rune_kit::{Kit, shortcut_error_message};

pub use recorder::Recorder;

use crate::model::{App, Screen};
use crate::onboarding::view::offer_card;

/// macOS already uses ⌘Space (Spotlight) and ⌥⌘Space (the Finder search
/// window); ⇧⌘Space is free there, and it's 1Password's Quick Access
/// default, so people switching keep the habit. Elsewhere the Super key's
/// chords belong to the desktop, so it's Ctrl+Shift+Space.
pub const DEFAULT: &str = if cfg!(target_os = "macos") {
    "shift+super+space"
} else {
    "ctrl+shift+space"
};

#[expect(clippy::expect_used, reason = "a constant, checked by the tests")]
pub fn default() -> Shortcut {
    DEFAULT.parse().expect("the default shortcut parses")
}

/// A registered shortcut; dropping it unregisters.
pub struct Registration(Option<Box<dyn FnOnce() + Send>>);

impl Drop for Registration {
    fn drop(&mut self) {
        if let Some(release) = self.0.take() {
            release();
        }
    }
}

/// What the desktop's shortcut settings (and Wayland's consent dialog) call it.
const DESCRIPTION: &str = "Open the Quick Panel";

/// The name Hyprland knows the shortcut by. Hyprland binds a portal shortcut
/// by name in its own config (`anomaly.deadbolt:quick-panel`) and ignores
/// the keys asked for, so the name has to stay put when the shortcut changes,
/// or recording another one leaves that bind pointing at nothing. Elsewhere
/// Rune names it by its chord: GNOME and KDE keep the keys they first stored
/// for a name, so a changed shortcut needs a new one.
const NAME: &str = "quick-panel";

/// Whether a session whose `XDG_CURRENT_DESKTOP` is `desktops` binds portal
/// shortcuts by name (Hyprland).
pub fn binds_by_name(desktops: Option<&std::ffi::OsStr>) -> bool {
    desktops.and_then(|d| d.to_str()).is_some_and(|desktops| {
        desktops
            .split(':')
            .any(|d| d.eq_ignore_ascii_case("Hyprland"))
    })
}

/// Registers `shortcut` on the panel's `App`: pressing it anywhere toggles the panel.
pub fn register(
    panel: &AppHandle<App>,
    shortcut: &Shortcut,
    name: &str,
) -> Result<Registration, ShortcutError> {
    let id = panel.register_shortcut_named(shortcut.clone(), name, DESCRIPTION, |s, tx| {
        s.toggle_panel(tx)
    })?;
    let panel = panel.clone();
    Ok(Registration(Some(Box::new(move || {
        // At exit the panel's App has already stopped, taking its shortcuts with it.
        if let Err(e) = panel.unregister_shortcut(id)
            && e != ShortcutError::NotRunning
        {
            eprintln!("Couldn't release the quick panel shortcut: {e}");
        }
    }))))
}

/// Where a changed shortcut registers.
enum Target {
    /// The panel's `App`, when the app runs both windows, and the name the
    /// desktop knows the shortcut by (`NAME`, or blank for its chord).
    Panel(AppHandle<App>, &'static str),
    /// Tests and tooling runs: every chord Rune would take registers except
    /// `taken`, as if another app held them, named `owner` when the desktop
    /// would say.
    Virtual {
        taken: Vec<Shortcut>,
        owner: Option<String>,
    },
}

/// The main window's part: the chosen shortcut and whether it's registered.
pub struct Hotkey {
    /// None once cleared in Settings.
    pub shortcut: Option<Shortcut>,
    registration: Option<Registration>,
    /// Why `shortcut` isn't registered, for the vault's notice.
    pub error: Option<ShortcutError>,
    /// The notice was put off until the next launch.
    pub dismissed: bool,
    /// Holds the chosen shortcut; after a failed registration `start` marks
    /// it unregistered, so recording it again proposes it again.
    pub recorder: Recorder,
    /// Why "Reset" couldn't take the default back.
    pub reset_error: Option<ShortcutError>,
    /// Why a chord recorded from Settings' keys (`App::record_key`) was
    /// refused, and the chord, while it records on.
    pub refused: Option<(ShortcutError, Option<Shortcut>)>,
    /// Why the choice couldn't be saved beside the daemon's config, shown
    /// under the recorder: the shortcut still works this run, but the next
    /// launch won't remember it.
    pub save_error: Option<String>,
    /// Who holds the chords that were taken when they tried to register, when
    /// the desktop says (Spotlight, another Rune app, "macOS").
    holders: Vec<(Shortcut, String)>,
    target: Target,
    file: Option<PathBuf>,
}

impl Default for Hotkey {
    fn default() -> Self {
        Hotkey::new(Some(default()), Vec::new())
    }
}

impl Hotkey {
    /// For tests and tooling runs: `shortcut` chosen, not registered yet, and
    /// `taken` held by another app.
    pub fn new(shortcut: Option<Shortcut>, taken: Vec<Shortcut>) -> Hotkey {
        Hotkey {
            recorder: Recorder::new(shortcut.clone()),
            shortcut,
            registration: None,
            error: None,
            dismissed: false,
            reset_error: None,
            refused: None,
            save_error: None,
            holders: Vec::new(),
            target: Target::Virtual { taken, owner: None },
            file: None,
        }
    }

    /// The running app's: `shortcut` as `load` read it from `file`, changes
    /// saved back there, registering on `panel`.
    pub fn live(panel: AppHandle<App>, file: PathBuf, shortcut: Option<Shortcut>) -> Hotkey {
        Hotkey {
            target: Target::Panel(panel, {
                let desktops = std::env::var_os("XDG_CURRENT_DESKTOP");
                if binds_by_name(desktops.as_deref()) {
                    NAME
                } else {
                    ""
                }
            }),
            ..Hotkey::new(shortcut, Vec::new()).saving_to(file)
        }
    }

    /// Saves changes in `file` (`load` reads it back).
    pub fn saving_to(self, file: PathBuf) -> Hotkey {
        Hotkey {
            file: Some(file),
            ..self
        }
    }

    /// For tests and tooling runs: the taken chords are `owner`'s, as when
    /// macOS names a system shortcut.
    pub fn taken_by(mut self, name: &str) -> Hotkey {
        if let Target::Virtual { owner, .. } = &mut self.target {
            *owner = Some(name.to_owned());
        }
        self
    }

    /// Tests: what other apps hold now, as when one lets go.
    pub fn set_taken(&mut self, now: Vec<Shortcut>) {
        if let Target::Virtual { taken, .. } = &mut self.target {
            *taken = now;
        }
    }

    pub fn registered(&self) -> bool {
        self.registration.is_some()
    }

    /// Who holds `shortcut`, if it was taken when it last tried to register
    /// and the desktop said.
    pub fn holder(&self, shortcut: &Shortcut) -> Option<&str> {
        holder(&self.holders, Some(shortcut))
    }

    fn register(&mut self, shortcut: &Shortcut) -> Result<Registration, ShortcutError> {
        let result = match &self.target {
            Target::Panel(panel, name) => register(panel, shortcut, name),
            Target::Virtual { taken, .. } => shortcut.require_modifier().and_then(|()| match taken
                .contains(shortcut)
            {
                true => Err(ShortcutError::Conflict),
                false => Ok(Registration(None)),
            }),
        };
        self.holders.retain(|(held, _)| held != shortcut);
        if let Err(ShortcutError::Conflict) = result
            && let Some(owner) = self.owner(shortcut)
        {
            self.holders.push((shortcut.clone(), owner));
        }
        result
    }

    fn owner(&self, shortcut: &Shortcut) -> Option<String> {
        match &self.target {
            Target::Panel(panel, _) => panel.shortcut_owner(shortcut),
            Target::Virtual { owner, .. } => owner.clone(),
        }
    }

    /// Registers the chosen shortcut at launch; a failure is kept for the
    /// notice. Settings' "Try again" runs it again.
    pub fn start(&mut self) {
        let Some(shortcut) = self.shortcut.clone() else {
            return;
        };
        self.refused = None;
        match self.register(&shortcut) {
            Ok(registration) => {
                self.registration = Some(registration);
                self.error = None;
                self.recorder = Recorder::new(Some(shortcut));
            }
            Err(error) => {
                self.error = Some(error);
                // Recording the same chord again then tries again.
                self.recorder = Recorder::new(Some(shortcut));
                self.recorder.mark_unregistered();
            }
        }
    }

    /// The recorder's proposal (None clears it). The new shortcut registers
    /// before the old one lets go, so a failure keeps the old one working.
    /// Rune refuses a chord without ⌘, ⌃ or ⌥ (F-keys alone are fine): it
    /// would take that key from typing everywhere.
    pub fn change(&mut self, next: Option<&Shortcut>) -> Result<(), ShortcutError> {
        if self.registered() && self.shortcut.as_ref() == next {
            self.error = None;
            self.reset_error = None;
            self.refused = None;
            // The same chord again is a retry of a save that failed, not a
            // no-op: a writable config now keeps the choice.
            if self.save_error.is_some() {
                self.save();
            }
            return Ok(());
        }
        // Rune lets one shortcut at a time hold a name, so where the desktop
        // knows it by `NAME` the old one lets go first, and comes back if the
        // new one fails.
        let by_name = matches!(self.target, Target::Panel(_, NAME));
        let released = by_name && self.registration.take().is_some();
        let registration = match next.map(|next| self.register(next)).transpose() {
            Ok(registration) => registration,
            Err(error) => {
                if released && let Some(old) = self.shortcut.clone() {
                    self.registration = self.register(&old).ok();
                }
                return Err(error);
            }
        };
        self.registration = registration;
        self.shortcut = next.cloned();
        self.error = None;
        self.reset_error = None;
        self.refused = None;
        self.save_error = None;
        self.save();
        Ok(())
    }

    /// Settings' "Reset to ⇧⌘Space".
    pub fn reset(&mut self) {
        let default = default();
        match self.change(Some(&default)) {
            Ok(()) => self.recorder = Recorder::new(Some(default)),
            Err(error) => self.reset_error = Some(error),
        }
    }

    /// Saves the choice; the default saves as no file, so it follows the
    /// default. Written beside the file and renamed over it, so a crash never
    /// leaves half a line. A failure is kept for Settings, under the
    /// recorder, rather than printed where nobody at the window would see it.
    fn save(&mut self) {
        let Some(file) = self.file.clone() else {
            return;
        };
        let chosen = self.shortcut.clone();
        if matches!(self.target, Target::Panel(..)) {
            let bg_file = file.clone();
            let queued = crate::worker::enqueue_disk_op(move || {
                if let Err(error) = write_shortcut_file(&bg_file, chosen.as_ref()) {
                    eprintln!("Couldn't save the shortcut: {error}.");
                }
            });
            if queued {
                return;
            }
        }
        let result = write_shortcut_file(&file, self.shortcut.as_ref());
        self.save_error = result
            .err()
            .map(|error| format!("Couldn't save the shortcut: {error}."));
    }
}

fn write_shortcut_file(file: &Path, chosen: Option<&Shortcut>) -> std::io::Result<()> {
    match chosen {
        Some(s) if *s == default() => match fs::remove_file(file) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            result => result,
        },
        chosen => {
            let line = chosen.map(Shortcut::to_string).unwrap_or_default();
            let fresh = file.with_file_name(format!(".app-shortcut-{}", std::process::id()));
            file.parent()
                .map_or(Ok(()), fs::create_dir_all)
                .and_then(|()| fs::write(&fresh, format!("{line}\n")))
                .and_then(|()| {
                    #[cfg(windows)]
                    {
                        deadbolt_os::fs::replace_file_atomic(&fresh, file)
                    }
                    #[cfg(not(windows))]
                    {
                        fs::rename(&fresh, file)
                    }
                })
                .inspect_err(|_| {
                    fs::remove_file(&fresh).ok();
                })
        }
    }
}

/// The saved choice: the default without a file, None if it was cleared.
pub fn load(file: &Path) -> Option<Shortcut> {
    let Ok(saved) = fs::read_to_string(file) else {
        return Some(default());
    };
    let saved = saved.trim();
    if saved.is_empty() {
        return None;
    }
    match saved.parse::<Shortcut>() {
        // Rune would refuse to register it.
        Ok(shortcut) => match shortcut.require_modifier() {
            Ok(()) => Some(shortcut),
            Err(e) => {
                eprintln!("Ignoring the saved quick panel shortcut: {e}");
                Some(default())
            }
        },
        Err(e) => {
            eprintln!("Ignoring the saved quick panel shortcut: {e}");
            Some(default())
        }
    }
}

fn holder<'a>(holders: &'a [(Shortcut, String)], chord: Option<&Shortcut>) -> Option<&'a str> {
    holders
        .iter()
        .find(|(held, _)| Some(held) == chord)
        .map(|(_, owner)| owner.as_str())
}

/// Why a chord wasn't taken, under the recorder: `holders` name who has it.
fn refusal(
    error: &ShortcutError,
    chord: Option<&Shortcut>,
    holders: &[(Shortcut, String)],
) -> String {
    match (error, chord) {
        (ShortcutError::Conflict, Some(chord)) => match holder(holders, Some(chord)) {
            Some(owner) => format!("{} is in use by {owner}.", name(chord)),
            None => format!("{} is in use by another app.", name(chord)),
        },
        (ShortcutError::Conflict, None) => "That shortcut is in use by another app.".to_owned(),
        // "Add ⌘, ⌃ or ⌥." for a chord without one.
        (ShortcutError::InvalidAccelerator(_), _) => shortcut_error_message(error, chord),
        (ShortcutError::Unsupported, _) => {
            "This desktop doesn't support global shortcuts.".to_owned()
        }
        (ShortcutError::PermissionDenied, _) => "Permission to use it was declined.".to_owned(),
        (other, _) => format!("It couldn't be registered: {other}."),
    }
}

/// "⇧⌘Space".
pub fn name(shortcut: &Shortcut) -> String {
    shortcut.keycaps().concat()
}

impl App {
    /// Registers the shortcut once the app is running. Without one that
    /// works, a `--panel` start opens the main window too, since nothing else
    /// could bring the panel back once it hides.
    pub fn start_shortcut(&mut self, panel_first: bool) {
        self.hotkey.start();
        self.shortcut_changed();
        if let Some(windows) = &self.windows
            && panel_first
            && !self.hotkey.registered()
        {
            windows.open_main();
        }
    }

    /// A key while Settings records a shortcut from its ↵, when the
    /// recorder itself isn't focused (Rune can't move focus to it): Esc
    /// stops, ⌫ clears, and a chord with ⌘, ⌃ or ⌥ is proposed as the
    /// recorder's own keys are.
    pub(crate) fn record_key(&mut self, ev: &rune::KeyEvent, tx: &mut Tx) {
        if tx.key_repeat() {
            return;
        }
        if ev.key == rune::Key::Escape {
            self.focus_row(crate::settings::Row::Shortcut);
            self.hotkey.recorder.cancel();
            self.hotkey.refused = None;
            tx.blur();
            return;
        }
        let next = if ev.key == rune::Key::Backspace {
            None
        } else {
            let Some(code) = tx.physical_key() else {
                return;
            };
            match Shortcut::from_physical_key(code, ev.mods)
                .and_then(|s| s.require_modifier().map(|()| s))
            {
                Ok(s) => Some(s),
                Err(error) => {
                    let chord = Shortcut::from_physical_key(code, ev.mods).ok();
                    self.hotkey.refused = Some((error, chord));
                    return;
                }
            }
        };
        match self.change_shortcut(next.as_ref()) {
            Ok(()) => {
                self.hotkey.recorder = Recorder::new(next);
                self.hotkey.refused = None;
            }
            Err(error) => self.hotkey.refused = Some((error, next)),
        }
    }

    /// The physical keyboard while the recorder has focus: a chord it
    /// proposes registers before the old one lets go, so a refusal keeps the
    /// old shortcut working and the capture open.
    pub(crate) fn record_input(&mut self, event: &rune::PhysicalInput, tx: &mut Tx) -> bool {
        let was_recording = self.hotkey.recorder.is_recording();
        if was_recording {
            self.focus_row(crate::settings::Row::Shortcut);
            self.hotkey.reset_error = None;
        }
        let taken = match self.hotkey.recorder.input(event) {
            recorder::Step::Pass => false,
            recorder::Step::Consumed => true,
            recorder::Step::Propose(next) => {
                let result = self.change_shortcut(next.as_ref());
                self.hotkey.recorder.finish(next, result);
                true
            }
        };
        // However the capture ended (a chord taken, the same one again, Esc),
        // the keys go back to the row; focus that left already is gone.
        if was_recording
            && !self.hotkey.recorder.is_recording()
            && !matches!(event, rune::PhysicalInput::FocusLost)
        {
            tx.blur();
        }
        taken
    }
    pub fn change_shortcut(&mut self, next: Option<&Shortcut>) -> Result<(), ShortcutError> {
        self.hotkey.change(next)?;
        self.shortcut_changed();
        Ok(())
    }

    pub fn reset_shortcut(&mut self) {
        self.hotkey.reset();
        self.shortcut_changed();
    }

    /// Settings' two ways back: "Try again" while the chosen shortcut isn't
    /// registered, and "Reset to ⇧⌘Space" while another is chosen. Their
    /// buttons and the keys that reach them share this, so one can't offer
    /// what the other won't do.
    pub fn shortcut_actions(&self) -> (bool, bool) {
        let h = &self.hotkey;
        if h.recorder.is_recording() {
            return (false, false);
        }
        (
            h.shortcut.is_some() && !h.registered(),
            h.shortcut.as_ref() != Some(&default()),
        )
    }

    /// Settings' "Try again", while the chosen shortcut isn't registered.
    pub fn retry_shortcut(&mut self) {
        self.hotkey.start();
        self.shortcut_changed();
    }

    /// While the default shortcut couldn't be registered, it still works
    /// inside Deadbolt (`panel::window::is_shortcut`). The menus show the
    /// chosen one.
    fn shortcut_changed(&mut self) {
        let h = &self.hotkey;
        let fallback = !h.registered() && h.shortcut.as_ref() == Some(&default());
        self.shortcut_fallback = fallback;
        if let Some(windows) = &self.windows {
            windows.shortcut_fallback(fallback);
            // Only bind the menu's keyEquivalent when globally registered; otherwise
            // AppKit's menu bar intercepts ⇧⌘Space while the panel is open and runs
            // `show_panel` before `panel_shortcut` can dismiss it.
            windows.set_menu(h.shortcut.as_ref().filter(|_| h.registered()));
        }
    }

    /// The notice's "Choose another…": Settings, with the recorder, which
    /// sits below the fold.
    fn choose_shortcut(&mut self, tx: &mut Tx) {
        if !self.leave_edit() {
            return;
        }
        self.open_settings();
        if self.settings_open() {
            self.focus_row(crate::settings::Row::Shortcut);
            tx.scroll_into_view("set-shortcut");
        }
    }
}

/// The vault's notice while the chosen shortcut isn't registered.
pub fn notice(s: &App, k: &Kit) -> Option<El> {
    let h = &s.hotkey;
    let error = h
        .error
        .as_ref()
        .filter(|_| !h.dismissed && s.screen == Screen::Vault)?;
    let shortcut = h.shortcut.as_ref()?;
    let why = match error {
        ShortcutError::Conflict => format!(
            "{} is using it, so the quick panel can't open from anywhere.",
            h.holder(shortcut).unwrap_or("Another app")
        ),
        ShortcutError::Unsupported => "This desktop doesn't support global shortcuts.".to_owned(),
        ShortcutError::PermissionDenied => "Permission to use it was declined.".to_owned(),
        other => format!("It couldn't be registered: {other}."),
    };
    Some(offer_card(
        k,
        "shortcut-notice",
        format!("{} isn't available", name(shortcut)),
        ("why", why),
        ("choose", "Choose another…", App::choose_shortcut),
        |s| s.hotkey.dismissed = true,
    ))
}

/// Settings' shortcut: why a chosen or refused chord isn't in use (`refusal`,
/// under what the row says), and the control: a way to try an unregistered
/// one again, a way back to the default, and the recorder, which keeps the
/// old shortcut while it shows a refused chord.
pub fn setting(s: &App, k: &Kit) -> (Vec<El>, El) {
    let h = &s.hotkey;
    let default = default();
    let recording = h.recorder.is_recording();
    let line = |message: String, key: &str| {
        text(message)
            .key(key)
            .role("alert")
            .font(k.ty.small_medium)
            .color(k.c.danger.fg)
            .wrap()
            .w_full()
    };
    let mut problems = Vec::new();
    if let Some(error) = h.error.as_ref().filter(|_| !recording && !h.registered()) {
        let message = refusal(error, h.shortcut.as_ref(), &h.holders);
        problems.push(line(message, "shortcut-error"));
    }
    // A chord refused at the control, or one refused from the row's keys.
    let refused = h
        .recorder
        .error()
        .map(|error| (error, h.recorder.refused()))
        .or_else(|| {
            h.refused
                .as_ref()
                .map(|(error, chord)| (error, chord.as_ref()))
        })
        .filter(|_| recording);
    if let Some((error, chord)) = refused {
        problems.push(line(refusal(error, chord, &h.holders), "record-error"));
    }
    if let Some(error) = h.reset_error.as_ref().filter(|_| !recording) {
        let message = refusal(error, Some(&default), &h.holders);
        problems.push(line(message, "reset-error"));
    }
    if let Some(error) = h.save_error.as_ref() {
        problems.push(line(error.clone(), "save-error"));
    }
    // T and R do the same from the row (`settings_key`); the page's foot
    // says so while the keys are on it.
    let action = |label: &str, name: String, key: &str, press: fn(&mut App)| {
        crate::settings::button(label)
            .on_press(move |s: &mut App| {
                s.press_setting(crate::settings::Row::Shortcut);
                press(s);
            })
            .build(k)
            .key(key)
            .label(name)
            .focusable(false)
            .transition(Transition::opacity())
    };
    let (try_again, reset) = s.shortcut_actions();
    let mut control = row().key("shortcut").gap(8.0).center_y();
    if try_again {
        control = control.child(action(
            "Try again",
            "Try again".into(),
            "retry",
            App::retry_shortcut,
        ));
    }
    if reset {
        let name = format!("Reset to {}", name(&default));
        control = control.child(action("Reset", name, "reset", App::reset_shortcut));
    }
    (problems, control.child(recorder(s, k, refused.is_some())))
}

/// The recorder: the shortcut's keys in a field as wide as they are, the
/// height of the selects above it. A press (or ↵ on its row) records; Esc
/// cancels and ⌫ clears.
fn recorder(s: &App, k: &Kit, refused: bool) -> El {
    let h = &s.hotkey;
    let recording = h.recorder.is_recording();
    let caps = match h.refused.as_ref().filter(|_| recording) {
        Some((_, Some(chord))) if h.recorder.refused().is_none() => chord.keycaps(),
        _ => h.recorder.keycaps(),
    };
    let placeholder = if recording {
        "Type shortcut"
    } else {
        "Record shortcut"
    };
    let value = if caps.is_empty() {
        placeholder.to_owned()
    } else {
        caps.join(" ")
    };
    let content = if caps.is_empty() {
        text(placeholder)
            .font(k.ty.ui_compact)
            .color(k.c.text_faint)
    } else {
        crate::view::keycap::keys(k, &caps)
    };
    let mut field = row()
        .key("recorder")
        .role("button")
        .label("Quick panel shortcut")
        .a11y_value(value)
        .h(28.0)
        .min_w(28.0)
        .px(8.0)
        .center()
        .radius(k.radius.md)
        .fill(k.c.bg_base)
        .focusable(true)
        .no_focus_ring()
        .child(content.a11y_hidden());
    if recording {
        field = field
            .description("Type a shortcut. Escape cancels; Backspace clears.")
            // Room for a whole chord, so the field doesn't jump as its
            // modifiers go down one by one.
            .min_w(112.0)
            .outline(
                1.0,
                -1.0,
                if refused {
                    k.c.danger.fg
                } else {
                    rune_theme_opencode::kit(k.dark).c.border_focus
                },
            );
    } else {
        field = k.elevate(field, k.elevation.input()).hover(k.c.hover);
    }
    field
        .on_press(|s: &mut App| {
            s.press_setting(crate::settings::Row::Shortcut);
            s.hotkey.refused = None;
            s.hotkey.reset_error = None;
            s.hotkey.recorder.begin();
        })
        .on_physical_input(|s: &mut App, event, tx| s.record_input(event, tx))
}
