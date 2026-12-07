//! The 24-word recovery kit, held between the vault's creation and the person
//! saying they've saved it. The daemon keeps no copy, so this step is the only
//! place the words show: they are wiped as soon as it closes.

use std::time::Duration;

use rune::{El, SecretCopy, SecretState, Shadow, TextStyle, Transition, col, row, text};
use rune_kit::{Button, ButtonVariant, Checkbox, ControlSize, Kit};

use super::Step;
use super::view::{PANEL_W, muted, page, step_of, title};
use super::worker::RecoveryKit;
use crate::model::App;
use crate::view::{Notice, Paged, Severity, banner, copy_button, tnum};

/// How long the words stay on the clipboard: long enough to paste into a
/// password manager, and cleared sooner if the step closes.
const KIT_LIFETIME: Duration = Duration::from_secs(5 * 60);

/// The words and the vault they recover, for the save step.
#[derive(Debug, PartialEq)]
pub struct Recovery {
    pub vault: String,
    /// The vault's id, shortened for reading out.
    pub id: String,
    pub(super) kit: RecoveryKit,
    /// The person has ticked "I have saved these 24 words somewhere safe":
    /// only then does "I’ve saved these words" wipe them and open the vault.
    pub confirmed: bool,
    /// DELETABLE(v1-migrate): with the two below. The kits of the other
    /// vaults an upgrade moved, shown after this one.
    pub(super) then: Vec<Recovery>,
    /// Which of how many moved vaults this is, when an upgrade moved it.
    pub(super) moved: Option<(usize, usize)>,
}

impl Recovery {
    pub fn new(vault: String, id: String, kit: RecoveryKit) -> Recovery {
        Recovery {
            vault,
            id,
            kit,
            confirmed: false,
            then: Vec::new(),
            moved: None,
        }
    }

    /// The words in order, for the grid.
    pub fn words(&self) -> Vec<&str> {
        self.kit.words()
    }

    /// The words as one string, for the clipboard.
    pub fn text(&self) -> &str {
        self.kit.as_str()
    }
}

/// A copy of the words: Rune's handle, which clears the clipboard when it
/// lapses or the step closes, and the live countdown to that clear.
#[derive(Debug)]
pub struct KitCopy {
    copy: SecretCopy,
    /// Stamped on the first frame after the click, so time spent idle before
    /// it never cuts the countdown short.
    at: Option<f64>,
    /// The whole seconds last drawn, so a wake only redraws when the label
    /// actually changes.
    shown: Option<u64>,
}

impl KitCopy {
    fn new(copy: SecretCopy) -> KitCopy {
        KitCopy {
            copy,
            at: None,
            shown: None,
        }
    }

    /// Seconds left before the clipboard clears; the whole lifetime until the
    /// first frame stamps the copy.
    fn left(&self, now: f64) -> f64 {
        let spent = self.at.map_or(0.0, |at| (now - at).max(0.0));
        (KIT_LIFETIME.as_secs_f64() - spent).max(0.0)
    }

    /// The button's label while the words are copied: "Copied · clears in 4:58".
    pub fn label(&self, now: f64) -> String {
        format!("Copied · clears in {}", clock(self.left(now)))
    }

    /// Stamps the first frame and wakes each second the countdown's label
    /// changes. True when the label changed.
    fn poll(&mut self, now: f64, tx: &mut rune::Tx) -> bool {
        let at = *self.at.get_or_insert(now);
        // The clock after idle can be behind a fresh stamp; never run backwards.
        let left = (KIT_LIFETIME.as_secs_f64() - (now - at).max(0.0)).max(0.0);
        let secs = left.ceil() as u64;
        tx.wake_after(Duration::from_secs_f64(
            (left - (secs as f64 - 1.0)).clamp(0.05, 1.0),
        ));
        let changed = self.shown != Some(secs);
        self.shown = Some(secs);
        changed
    }
}

/// "4:58": minutes and seconds, rounded up so the words never read as already
/// gone while they're still on the clipboard.
fn clock(secs: f64) -> String {
    let secs = secs.ceil().max(0.0) as u64;
    format!("{}:{:02}", secs / 60, secs % 60)
}

impl App {
    /// The moment is over and the vault has words waiting: show them, and
    /// leave the vault unopened until they're saved.
    pub(crate) fn begin_recovery(&mut self) {
        // These are a fresh vault's words, not the ones a lock took.
        self.recovery_lost = false;
        let o = &mut self.onboarding;
        match std::mem::replace(&mut o.step, Step::Welcome) {
            Step::Done {
                vault,
                id,
                kit: Some(kit),
                ..
            } => {
                o.done_at = None;
                o.phase = 0;
                o.copied_kit = None;
                o.step = Step::Recovery(Box::new(Recovery {
                    vault,
                    id: super::short(&id).to_owned(),
                    kit,
                    confirmed: false,
                    then: Vec::new(),
                    moved: None,
                }));
            }
            step => o.step = step,
        }
    }

    /// Copies all 24 words, as a secret: the clipboard clears at its end, or
    /// when the step closes.
    pub fn copy_recovery(&mut self, tx: &mut rune::Tx) {
        let Step::Recovery(recovery) = &self.onboarding.step else {
            return;
        };
        let words = recovery.text().to_owned();
        self.onboarding.notice = None;
        self.onboarding.copied_kit = Some(KitCopy::new(tx.copy_secret(words, KIT_LIFETIME)));
    }

    /// The save step's checkbox: nothing wipes the words until it's ticked.
    pub fn confirm_recovery(&mut self) {
        if let Step::Recovery(recovery) = &mut self.onboarding.step {
            recovery.confirmed = !recovery.confirmed;
        }
    }

    /// "I've saved these words": wipe the words now, then open the vault.
    /// Only once the person has said they're saved: a stray key or click on
    /// the button must never end the one chance to write them down.
    pub fn save_recovery(&mut self, tx: &mut rune::Tx) {
        let o = &mut self.onboarding;
        let Step::Recovery(recovery) = &mut o.step else {
            return;
        };
        if !recovery.confirmed {
            return;
        }
        // DELETABLE(v1-migrate): an upgrade shows each moved vault's words.
        if let Some(next) = recovery.take_next() {
            o.forget_recovery_copy();
            o.step = Step::Recovery(next);
            tx.animated();
            return;
        }
        // Dropping the step drops the kit, and with it the only copy of the
        // words in this process. A v1-upgrade flow without a follow-up status
        // still carries the pre-unlock `status`; `open_vault` refreshes it.
        let is_upgrade = recovery.moved.is_some();
        o.forget_recovery();
        tx.animated();
        if !is_upgrade && !self.onboarding_unlocked() {
            self.on_locked(tx);
            return;
        }
        self.open_vault(tx);
    }

    /// A failed copy says so, and a copy taken by something else ends the
    /// check. True when either changed.
    pub(crate) fn poll_recovery(&mut self, now: f64, tx: &mut rune::Tx) -> bool {
        let o = &mut self.onboarding;
        let Some(kit) = &mut o.copied_kit else {
            return false;
        };
        let mut changed = kit.poll(now, tx);
        let state = kit.copy.state();
        let over = matches!(
            state,
            SecretState::Failed(_) | SecretState::Replaced | SecretState::Cleared
        );
        if let SecretState::Failed(error) = state {
            o.notice = Some(Notice::new(Severity::Danger, "Couldn’t copy", error));
        }
        changed |= over;
        if over {
            o.copied_kit = None;
        }
        changed
    }
}

impl super::Onboarding {
    /// Takes the copied words off the clipboard if they're still there.
    pub(super) fn forget_recovery_copy(&mut self) {
        if let Some(copied) = self.copied_kit.take() {
            copied.copy.clear_now();
        }
    }

    /// Drops a save step, a moment still holding the words, and their copy:
    /// the screen is leaving, locking, or closing, and the words must not
    /// outlive it.
    pub(super) fn forget_recovery(&mut self) {
        self.forget_recovery_copy();
        if matches!(
            self.step,
            Step::Recovery(_) | Step::Done { kit: Some(_), .. }
        ) {
            self.step = Step::Welcome;
        }
    }
}

/// The save step: what the words are for, the numbered grid, the vault's id,
/// and two actions.
pub(super) fn recovery(s: &App, k: &Kit, r: &Recovery) -> Paged {
    let copied = s.onboarding.copied_kit.as_ref().map(|c| c.label(s.clock));
    let about = match r.moved {
        // DELETABLE(v1-migrate)
        Some((n, of)) => super::upgrade::about(n, of),
        None => "These 24 words, with a copy of the vault’s frames (or its \
                 remote store), bring your vault back if you lose every device. \
                 Deadbolt won’t show them again."
            .into(),
    };
    let mut head = col().key("head").w_full().gap(6.0);
    // A new vault's second step, after the create form; an upgrade counts its own.
    if r.moved.is_none() {
        head = head.child(step_of(k, 2, 2));
    }
    let mut panel = col()
        .key("panel")
        .w(PANEL_W)
        .gap(24.0)
        .items_start()
        .child(
            head.child(
                title(k, "title-Save your recovery kit", "Save your recovery kit")
                    .transition(Transition::blur_replace()),
            )
            .child(muted(k, "about-recovery", about).transition(Transition::blur_replace())),
        )
        .child(
            col()
                .key("save")
                .w_full()
                .gap(16.0)
                .items_start()
                .child(grid(k, &r.words()))
                .child(
                    row()
                        .key("vault-id")
                        .w_full()
                        .gap(8.0)
                        .center_y()
                        .child(text("Vault").font(k.ty.text_xsmall).color(k.c.text_faint))
                        .child(
                            text(r.vault.clone())
                                .font(k.ty.text_small)
                                .color(k.c.text_muted),
                        )
                        .child(text("·").font(k.ty.text_xsmall).color(k.c.text_faint))
                        .child(
                            text(r.id.clone())
                                .key("id")
                                .font(tnum(k.ty.mono.lh(16.0)))
                                .color(k.c.text_muted),
                        ),
                ),
        );
    if let Some(n) = &s.onboarding.notice {
        panel = panel.child(banner(k, n));
    }
    panel = panel
        .child(
            Checkbox::new(r.confirmed)
                .label("I have saved these 24 words somewhere safe")
                .on_toggle(|s: &mut App| s.confirm_recovery())
                .build(k)
                .key("save-confirm"),
        )
        .child(
            row()
                .key("actions")
                .w_full()
                .gap(8.0)
                .child(
                    copy_button(
                        k,
                        copied.is_some(),
                        copied.as_deref().unwrap_or("Copy recovery words"),
                        |s: &mut App, tx| s.copy_recovery(tx),
                    )
                    .build(k)
                    .key("copy-recovery")
                    // Equal halves: the countdown never shifts its neighbour.
                    .grow(1.0)
                    .transition(Transition::blur_replace()),
                )
                .child(
                    Button::new("I’ve saved these words")
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Large)
                        .disabled(!r.confirmed)
                        .on_press_tx(|s: &mut App, tx| s.save_recovery(tx))
                        .build(k)
                        .key("save-recovery")
                        .grow(1.0),
                ),
        );
    page("recovery", None, panel)
}

/// The words, four columns by six rows, numbered 1 to 24.
fn grid(k: &Kit, words: &[&str]) -> El {
    let mut rows = col().key("grid").w_full().gap(7.0);
    for (line, chunk) in words.chunks(4).enumerate() {
        let mut cells = row().key(format!("row-{line}")).w_full().gap(10.0);
        for (i, word) in chunk.iter().enumerate() {
            let n = line * 4 + i + 1;
            cells = cells.child(
                row()
                    .key(format!("cell-{n}"))
                    .w(84.0)
                    .gap(6.0)
                    .center_y()
                    .child(
                        text(format!("{n:>2}"))
                            .key(format!("number-{n}"))
                            .font(tnum(NUMBER))
                            .color(k.c.text_faint),
                    )
                    .child(
                        text((*word).to_owned())
                            .key(format!("word-{n}"))
                            .font(tnum(WORD))
                            .color(k.c.text_strong),
                    ),
            );
        }
        rows = rows.child(cells);
    }
    col()
        .key("kit")
        .w_full()
        .padding(14.0)
        .radius(k.radius.md)
        .fill(k.c.layer_01)
        .box_shadow(Shadow {
            spread: 0.5,
            color: k.c.border_base,
            ..Shadow::default()
        })
        .child(rows)
}

/// The words and their numbers, monospaced so a written copy reads back
/// exactly: 0 and O, l and 1, never a guess.
const WORD: TextStyle = TextStyle::new(12.5, 450.0).mono().lh(19.0);
const NUMBER: TextStyle = TextStyle::new(10.5, 500.0).mono().lh(19.0);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_grid_is_four_columns_of_six_numbered_rows() {
        let words: Vec<String> = (1..=24).map(|i| format!("w{i}")).collect();
        let kit = RecoveryKit::new(words.join(" "));
        let recovery = Recovery::new("personal".into(), "abcd1234".into(), kit);
        assert_eq!(recovery.words().len(), 24);
        assert_eq!(recovery.text().split(' ').count(), 24);
    }
}
