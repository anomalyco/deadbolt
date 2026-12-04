//! The shortcut recorder's value and capture, as one machine: idle, or
//! waiting for a chord. It is rune-kit's `ShortcutRecorderState` kept here so
//! Settings can draw the control itself (`setting`), as tight as the keys it
//! shows and the height of the selects beside it; the kit's is a fixed-width
//! field. Only a capture has a refusal, and only a refusal has the chord it
//! refused.

use rune::{Mods, PhysicalInput, PhysicalKeyCode, Shortcut, ShortcutError};

#[derive(Clone, Debug, Default)]
pub struct Recorder {
    shortcut: Option<Shortcut>,
    phase: Phase,
    /// The modifiers held now, which a capture shows as it waits for a key.
    held: Mods,
    unregistered: bool,
}

#[derive(Clone, Debug, Default)]
enum Phase {
    #[default]
    Idle,
    /// Waiting for a chord. `refusal` is the last one refused, until a new
    /// chord starts; `finishing` is the key that ended or refused it, whose
    /// repeats and release are swallowed.
    Capturing {
        refusal: Option<Refusal>,
        finishing: Option<PhysicalKeyCode>,
    },
    /// The capture is over, and the key that ended it still swallows its
    /// repeats and release, so a held ⌘K never reaches the vault as ⌘K.
    Swallowing { key: PhysicalKeyCode },
}

/// Why a chord was refused, and the chord (None for a key that can't be one).
#[derive(Clone, Debug)]
struct Refusal {
    error: ShortcutError,
    chord: Option<Shortcut>,
}

/// What the recorder made of one physical event.
pub(crate) enum Step {
    /// Not the recorder's: the event goes on to whatever else takes it.
    Pass,
    Consumed,
    /// A chord to register (None clears the shortcut); `finish` takes the
    /// answer.
    Propose(Option<Shortcut>),
}

impl Recorder {
    pub fn new(shortcut: Option<Shortcut>) -> Recorder {
        Recorder {
            shortcut,
            ..Recorder::default()
        }
    }

    pub fn shortcut(&self) -> Option<&Shortcut> {
        self.shortcut.as_ref()
    }

    pub fn is_recording(&self) -> bool {
        matches!(self.phase, Phase::Capturing { .. })
    }

    fn refusal(&self) -> Option<&Refusal> {
        match &self.phase {
            Phase::Capturing { refusal, .. } => refusal.as_ref(),
            Phase::Idle | Phase::Swallowing { .. } => None,
        }
    }

    fn refusal_mut(&mut self) -> Option<&mut Option<Refusal>> {
        match &mut self.phase {
            Phase::Capturing { refusal, .. } => Some(refusal),
            Phase::Idle | Phase::Swallowing { .. } => None,
        }
    }

    fn finishing(&self) -> Option<PhysicalKeyCode> {
        match &self.phase {
            Phase::Capturing { finishing, .. } => *finishing,
            Phase::Swallowing { key } => Some(*key),
            Phase::Idle => None,
        }
    }

    /// Why the last chord was refused, while the capture goes on.
    pub fn error(&self) -> Option<&ShortcutError> {
        self.refusal().map(|r| &r.error)
    }

    /// The chord just refused, until another starts.
    pub fn refused(&self) -> Option<&Shortcut> {
        self.refusal().and_then(|r| r.chord.as_ref())
    }

    /// The shortcut isn't registered (it failed at launch, say): recording
    /// the same chord proposes it again instead of being a no-op.
    pub fn mark_unregistered(&mut self) {
        self.unregistered = true;
    }

    pub fn begin(&mut self) {
        self.phase = Phase::Capturing {
            refusal: None,
            finishing: None,
        };
    }

    /// Ends the capture, keeping the side of a key that still swallows its
    /// repeats and release.
    pub fn cancel(&mut self) {
        self.phase = match self.finishing() {
            Some(key) => Phase::Swallowing { key },
            None => Phase::Idle,
        };
        self.held = Mods::default();
    }

    /// What the control shows: the refused chord, the modifiers held while
    /// it waits for a key, or the shortcut.
    pub fn keycaps(&self) -> Vec<String> {
        if let Some(refused) = self.refused() {
            refused.keycaps()
        } else if self.is_recording() {
            rune::modifier_keycaps(self.held)
        } else {
            self.shortcut
                .as_ref()
                .map(Shortcut::keycaps)
                .unwrap_or_default()
        }
    }

    /// One event from the physical keyboard while the control has focus.
    pub(crate) fn input(&mut self, event: &PhysicalInput) -> Step {
        match event {
            PhysicalInput::FocusLost => {
                let active = !matches!(self.phase, Phase::Idle);
                self.phase = Phase::Idle;
                self.held = Mods::default();
                if active { Step::Consumed } else { Step::Pass }
            }
            PhysicalInput::Modifiers(mods) => {
                self.hold(*mods);
                if self.is_recording() {
                    Step::Consumed
                } else {
                    Step::Pass
                }
            }
            PhysicalInput::Key {
                key,
                mods,
                pressed,
                repeat,
                ..
            } => self.key(*key, *mods, *pressed, *repeat),
        }
    }

    fn key(&mut self, key: PhysicalKeyCode, mods: Mods, pressed: bool, repeat: bool) -> Step {
        self.hold(mods);
        if self.finishing() == Some(key) {
            if !pressed {
                match &mut self.phase {
                    Phase::Capturing { finishing, .. } => *finishing = None,
                    Phase::Swallowing { .. } | Phase::Idle => self.phase = Phase::Idle,
                }
            }
            return Step::Consumed;
        }
        if !self.is_recording() {
            return Step::Pass;
        }
        if !pressed || repeat || is_modifier(key) {
            return Step::Consumed;
        }
        if let Phase::Capturing { finishing, .. } = &mut self.phase {
            *finishing = Some(key);
        }
        if key == PhysicalKeyCode::Escape {
            self.cancel();
            return Step::Consumed;
        }
        if key == PhysicalKeyCode::Backspace {
            return Step::Propose(None);
        }
        // Without ⌘, ⌃ or ⌥ it would take that key from typing everywhere
        // (F-keys alone are fine).
        let chord = match Shortcut::from_physical_key(key, mods) {
            Ok(chord) => chord,
            Err(error) => {
                self.refuse(error, None);
                return Step::Consumed;
            }
        };
        if let Err(error) = chord.require_modifier() {
            self.refuse(error, Some(chord));
            return Step::Consumed;
        }
        if self.shortcut.as_ref() == Some(&chord) && !self.unregistered {
            self.finish(Some(chord), Ok(()));
            return Step::Consumed;
        }
        Step::Propose(Some(chord))
    }

    /// Pressing another modifier starts a new chord: the refused one and its
    /// error go.
    fn hold(&mut self, mods: Mods) {
        let held = self.held;
        let more = (mods.ctrl && !held.ctrl)
            || (mods.alt && !held.alt)
            || (mods.shift && !held.shift)
            || (mods.cmd && !held.cmd)
            || (mods.logo && !held.logo);
        if more && let Some(refusal) = self.refusal_mut() {
            *refusal = None;
        }
        self.held = mods;
    }

    /// `chord` was refused with `error`: the capture goes on, showing both.
    pub(crate) fn refuse(&mut self, error: ShortcutError, chord: Option<Shortcut>) {
        if let Some(refusal) = self.refusal_mut() {
            *refusal = Some(Refusal { error, chord });
        }
    }

    /// The answer to a proposed chord: taken, it is the shortcut and the
    /// capture ends; refused, the capture goes on.
    pub(crate) fn finish(&mut self, next: Option<Shortcut>, result: Result<(), ShortcutError>) {
        match result {
            Ok(()) => {
                self.shortcut = next;
                self.unregistered = false;
                self.cancel();
            }
            Err(error) => self.refuse(error, next),
        }
    }
}

fn is_modifier(key: PhysicalKeyCode) -> bool {
    use PhysicalKeyCode::{
        AltLeft, AltRight, ControlLeft, ControlRight, Fn, FnLock, ShiftLeft, ShiftRight, SuperLeft,
        SuperRight,
    };
    matches!(
        key,
        ShiftLeft
            | ShiftRight
            | ControlLeft
            | ControlRight
            | AltLeft
            | AltRight
            | SuperLeft
            | SuperRight
            | Fn
            | FnLock
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(key: PhysicalKeyCode, mods: Mods, pressed: bool, repeat: bool) -> PhysicalInput {
        PhysicalInput::Key {
            key,
            mods,
            pressed,
            repeat,
            text: None,
            consumed_mods: Mods::default(),
        }
    }

    fn command() -> Mods {
        Mods {
            cmd: true,
            ..Mods::default()
        }
    }

    #[test]
    fn idle_it_passes_every_key() {
        let mut r = Recorder::new(None);
        let press = key(PhysicalKeyCode::KeyK, command(), true, false);
        assert!(matches!(r.input(&press), Step::Pass));
        assert!(!r.is_recording());
    }

    /// The key that ended a capture is the recorder's until it comes up, so
    /// holding ⌘K to record it never runs ⌘K in the vault behind.
    #[test]
    fn the_key_that_ends_a_capture_is_swallowed_until_it_is_released() {
        let mut r = Recorder::new(None);
        r.begin();
        let k = PhysicalKeyCode::KeyK;
        let Step::Propose(Some(chord)) = r.input(&key(k, command(), true, false)) else {
            panic!("⌘K is proposed");
        };
        r.finish(Some(chord.clone()), Ok(()));
        assert!(!r.is_recording());
        assert_eq!(r.shortcut(), Some(&chord));
        assert!(matches!(
            r.input(&key(k, command(), true, true)),
            Step::Consumed
        ));
        assert!(matches!(
            r.input(&key(k, command(), false, false)),
            Step::Consumed
        ));
        assert!(matches!(
            r.input(&key(k, command(), true, false)),
            Step::Pass
        ));
    }

    #[test]
    fn a_bare_key_is_refused_and_another_modifier_starts_again() {
        let mut r = Recorder::new(None);
        r.begin();
        let a = PhysicalKeyCode::KeyA;
        assert!(matches!(
            r.input(&key(a, Mods::default(), true, false)),
            Step::Consumed
        ));
        assert!(r.is_recording() && r.error().is_some());
        assert!(
            r.refused().is_some(),
            "the refused key stays on the keycaps"
        );
        r.input(&key(a, Mods::default(), false, false));
        r.input(&PhysicalInput::Modifiers(command()));
        assert!(r.error().is_none(), "holding ⌘ starts a new chord");
        assert_eq!(r.keycaps(), rune::modifier_keycaps(command()));
    }

    #[test]
    fn escape_cancels_and_losing_focus_ends_it() {
        let mut r = Recorder::new(None);
        r.begin();
        r.input(&key(PhysicalKeyCode::Escape, Mods::default(), true, false));
        assert!(!r.is_recording());
        r.begin();
        assert!(matches!(r.input(&PhysicalInput::FocusLost), Step::Consumed));
        assert!(!r.is_recording());
        assert!(matches!(r.input(&PhysicalInput::FocusLost), Step::Pass));
    }

    #[test]
    fn the_same_chord_is_a_no_op_unless_it_never_registered() {
        let chord: Shortcut = "ctrl+alt+k".parse().unwrap();
        let (k, mods) = (chord.physical_key(), chord.modifiers());
        let mut r = Recorder::new(Some(chord.clone()));
        r.begin();
        assert!(matches!(
            r.input(&key(k, mods, true, false)),
            Step::Consumed
        ));
        assert!(!r.is_recording());

        let mut r = Recorder::new(Some(chord));
        r.mark_unregistered();
        r.begin();
        assert!(matches!(
            r.input(&key(k, mods, true, false)),
            Step::Propose(Some(_))
        ));
    }
}
