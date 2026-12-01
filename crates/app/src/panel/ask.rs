//! An agent or script's `deadbolt ask`, rendered as a compact, intrinsic-height
//! confirmation card: one scoped brokered credential use that the person allows
//! once (`⏎`), allows for 15 minutes in memory (`⌘⏎` / `⌃⏎`), or denies (`esc`).
//! Clicking away, closing the window, opening the normal search panel, or
//! letting the countdown lapse cancels without starting a deny cooldown.
//! Locked, the request waits above the unlock prompt until unlocked explicitly.

use std::time::Duration;

use deadbolt_proto::daemon::UnlockMethod;
use deadbolt_proto::daemon::{AskDecision, AskPrompt};
use rune::{El, Key, KeyEvent, Tx, col, icon, row, spacer, text};
use rune_kit::{Badge, Button, ButtonVariant, ControlSize, Kit};

use super::Phase;
use super::item::{field_row, group_card};
use super::view::bar;
use crate::daemon::Job;
use crate::model::{App, Screen};
use crate::view::theme::{API, PANEL_ITEM_TITLE};
use crate::view::tnum;
use crate::view::{passphrase_field, unlock_error};
const INSET: f32 = 18.0;

pub struct Ask {
    /// The daemon's pending ask id (`None` for synthetic scenes or once decided).
    pub id: Option<String>,
    /// The program that asked, as the daemon observed it.
    pub caller: String,
    /// Why, in the caller's words (empty if omitted; shown quoted when set).
    pub purpose: String,
    /// Item title (or cleaned item name from reference while locked).
    pub service: String,
    /// Vault name (empty while locked).
    pub vault: String,
    /// Canonical upstream destination (`api.openai.com/v1`).
    pub destination: String,
    /// How the credential is carried (`Bearer header`, `AWS SigV4`, …).
    pub carried: String,
    /// Command that will run with placeholders.
    pub command: String,
    /// The whole seconds left, as the footer shows them.
    pub left: u32,
    /// When it lapses on Rune's clock.
    until: Option<f64>,
}

impl Ask {
    pub fn from_prompt(prompt: AskPrompt, now: f64) -> Ask {
        let left = prompt.expires_secs.max(1);
        Ask {
            id: Some(prompt.id),
            caller: prompt.caller,
            purpose: prompt.purpose,
            service: prompt.service,
            vault: prompt.vault,
            destination: prompt.destination,
            carried: prompt.carried,
            command: prompt.command,
            left,
            until: Some(now + f64::from(left)),
        }
    }

    fn title(&self, locked: bool) -> String {
        if locked {
            format!("Unlock to use {}", self.service)
        } else {
            format!("Use {}", self.service)
        }
    }

    /// Fixture for the `ask-broker` and `ask-locked` headless scenes.
    pub(crate) fn fixture_broker() -> Ask {
        Ask {
            id: None,
            caller: "OpenCode".into(),
            purpose: "Run changelog eval".into(),
            service: "OpenAI API".into(),
            vault: "AI".into(),
            destination: "api.openai.com/v1".into(),
            carried: "Bearer header".into(),
            command: "python eval.py".into(),
            left: 58,
            until: None,
        }
    }
}

impl App {
    /// The Ask the card shows: over the vault, or waiting on an unlock.
    /// Every other screen (not set up, the daemon gone) shows itself.
    pub(crate) fn shown_ask(&self) -> Option<&Ask> {
        let shows = match self.screen {
            Screen::Vault => true,
            // DELETABLE(v1-migrate)
            Screen::Locked => !self.upgrade_waits(),
            _ => false,
        };
        self.ask.as_ref().filter(|_| shows)
    }

    /// Opens or updates the Quick Panel for an incoming live `Ask` prompt.
    pub fn summon_ask(&mut self, prompt: AskPrompt, tx: &mut Tx) {
        if self.closed_ask_id.as_deref() == Some(prompt.id.as_str()) {
            return;
        }
        if let Some(current) = &mut self.ask
            && current.id.as_deref() == Some(prompt.id.as_str())
        {
            let until = current.until;
            let left = current.left;
            *current = Ask::from_prompt(prompt, self.clock);
            current.until = until;
            current.left = left;
            if self.panel_phase() != Some(Phase::Open) {
                self.summon(tx);
                if let Some(windows) = &self.windows {
                    windows.present_panel();
                }
            } else {
                tx.instant();
            }
            return;
        }
        self.cancel_pending_ask();
        self.ask = Some(Ask::from_prompt(prompt, self.clock));
        self.summon(tx);
        if let Some(windows) = &self.windows {
            windows.present_panel();
        }
    }

    /// Dismisses the card when the daemon reports `id` ended on its own, keeping
    /// the Ask rendered while the card fades out.
    pub fn dismiss_ask(&mut self, id: &str, tx: &mut Tx) {
        if let Some(ask) = &mut self.ask
            && ask.id.as_deref() == Some(id)
        {
            self.closed_ask_id = Some(id.to_owned());
            ask.id = None;
            self.dismiss(tx);
        }
    }

    /// Cancels any unanswered daemon `Ask` id without unmounting `self.ask`, so
    /// a closing card keeps its layout while fading out.
    pub(super) fn cancel_ask_id(&mut self) {
        if let Some(id) = self.ask.as_mut().and_then(|a| a.id.take()) {
            self.closed_ask_id = Some(id.clone());
            self.daemon.send(Job::AskDecide {
                id,
                decision: AskDecision::Cancel,
            });
        }
    }

    /// Sends `Cancel` (no cooldown) to the daemon if a live Ask was closed
    /// without an explicit Allow or Deny (click-away, window close, quit,
    /// opening the normal search panel), and clears `self.ask`.
    pub(crate) fn cancel_pending_ask(&mut self) {
        self.cancel_ask_id();
        self.ask = None;
    }

    pub(super) fn decide_ask(&mut self, decision: AskDecision, tx: &mut Tx) {
        if let Some(id) = self.ask.as_mut().and_then(|a| a.id.take()) {
            self.closed_ask_id = Some(id.clone());
            self.daemon.send(Job::AskDecide { id, decision });
        }
        self.dismiss(tx);
    }

    /// The card's keys while an Ask shows. Over the vault: `⏎` allows once,
    /// `⌘⏎` / `⌃⏎` allows 15m, `esc` denies. Locked: the unlock prompt keeps
    /// its own keys and `esc` denies the Ask.
    pub(crate) fn ask_key(&mut self, ev: &KeyEvent, tx: &mut Tx) -> bool {
        if self.shown_ask().is_none() || self.panel_inert() {
            return false;
        }
        if self.screen == Screen::Locked {
            if ev.key == Key::Escape {
                self.decide_ask(AskDecision::Deny, tx);
                return true;
            }
            if ev.key == Key::Enter && self.quick_unlock_ready() && self.passphrase.text.is_empty()
            {
                self.submit_unlock();
                return true;
            }
            return false;
        }
        let session_mod = if cfg!(target_os = "macos") {
            ev.mods.cmd
        } else {
            ev.mods.ctrl
        };
        match ev.key {
            Key::Enter if session_mod => self.decide_ask(AskDecision::AllowSession, tx),
            Key::Enter => self.decide_ask(AskDecision::AllowOnce, tx),
            Key::Escape => self.decide_ask(AskDecision::Deny, tx),
            _ => {}
        }
        true
    }

    /// Counts the Ask down a second at a time; at its end it cancels without a
    /// deny cooldown. True when the footer's seconds change.
    pub(crate) fn tick_ask(&mut self, now: f64, tx: &mut Tx) -> bool {
        if self.panel_inert() {
            return false;
        }
        let Some(ask) = &mut self.ask else {
            return false;
        };
        let until = *ask.until.get_or_insert(now + f64::from(ask.left));
        let remaining = until - now;
        if remaining <= 0.0 {
            tx.animated();
            self.decide_ask(AskDecision::Cancel, tx);
            return true;
        }
        let left = remaining.ceil() as u32;
        let changed = left != ask.left;
        ask.left = left;
        tx.wake_after(Duration::from_secs_f64(
            remaining - (remaining.ceil() - 1.0) + 1e-3,
        ));
        changed
    }
}

/// The card's header and body for the Ask, if one shows.
pub(super) fn card(s: &App, k: &Kit) -> Option<(El, El)> {
    let ask = s.shown_ask()?;
    let waiting = s.screen == Screen::Locked;
    let glyph = if waiting { k.glyph.lock } else { &API };

    let tile = row()
        .key("ask-tile")
        .size(34.0, 34.0)
        .center()
        .radius(9.0)
        .continuous_corners()
        .fill(k.c.layer_02)
        .child(icon(glyph, 17.0).color(k.c.icon_base));

    let head = row()
        .key(if waiting { "ask-locked" } else { "ask" })
        .w_full()
        .px(INSET)
        .py(13.0)
        .gap(12.0)
        .center_y()
        .child(tile)
        .child(
            col()
                .key("ask-titles")
                .gap(2.0)
                .grow(1.0)
                .shrink()
                .min_w(0.0)
                .child(
                    text(ask.title(waiting))
                        .key("title")
                        .font(PANEL_ITEM_TITLE)
                        .color(k.c.text_strong)
                        .truncate_fade(),
                )
                .child(
                    row()
                        .key("caller-line")
                        .gap(4.0)
                        .center_y()
                        .child(text("Requested by").font(k.ty.small).color(k.c.text_muted))
                        .child(
                            text(ask.caller.clone())
                                .key("caller")
                                .font(k.ty.small_medium)
                                .color(k.c.text_base)
                                .truncate_fade(),
                        ),
                ),
        )
        .child(Badge::new("Local broker").build(k).key("place"));

    let scope_rows = scope_lines(k, ask, waiting);
    let body = if waiting {
        let mut locked_body = col()
            .key("ask-locked-body")
            .w_full()
            .px(INSET)
            .py(14.0)
            .gap(12.0)
            .child(group_card(k, "what", scope_rows));
        // Only show the passphrase input when quick unlock isn't ready;
        // otherwise the single footer Unlock button handles it in one gesture.
        if !s.quick_unlock_ready() || !s.passphrase.text.is_empty() {
            locked_body = locked_body.child(passphrase_field(s, k));
        }
        locked_body.children(unlock_error(s, k))
    } else {
        col()
            .key("ask-body")
            .w_full()
            .px(INSET)
            .py(14.0)
            .gap(10.0)
            .child(group_card(k, "what", scope_rows))
            .child(
                row()
                    .key("note-row")
                    .w_full()
                    .px(2.0)
                    .gap(6.0)
                    .center_y()
                    .child(icon(k.glyph.lock, 12.0).color(k.c.icon_faint))
                    .child(
                        text("Key stays in Deadbolt — process only gets a localhost placeholder.")
                            .key("note")
                            .font(k.ty.small)
                            .color(k.c.text_muted)
                            .shrink()
                            .min_w(0.0)
                            .wrap(),
                    ),
            )
    };
    Some((head, body))
}

fn scope_lines(k: &Kit, ask: &Ask, waiting: bool) -> Vec<El> {
    let mut rows = vec![
        field_row(
            k,
            "fact-Destination",
            "Destination",
            row()
                .gap(8.0)
                .center_y()
                .child(
                    text(ask.destination.clone())
                        .font(k.ty.mono)
                        .color(k.c.text_strong)
                        .shrink()
                        .min_w(0.0)
                        .truncate_fade(),
                )
                .child(
                    row()
                        .h(19.0)
                        .px(6.0)
                        .center_y()
                        .radius(5.0)
                        .continuous_corners()
                        .fill(if k.dark {
                            k.c.layer_02
                        } else {
                            k.dark_a(0.055)
                        })
                        .child(
                            text(ask.carried.clone())
                                .font(k.ty.small)
                                .color(k.c.text_muted),
                        ),
                ),
        ),
        field_row(
            k,
            "fact-Command",
            "Command",
            text(ask.command.clone())
                .font(k.ty.mono)
                .color(k.c.text_strong)
                .truncate_fade(),
        ),
    ];
    if !waiting && !ask.vault.is_empty() {
        rows.push(field_row(
            k,
            "fact-Vault",
            "Vault",
            text(ask.vault.clone())
                .font(k.ty.text_small)
                .color(k.c.text_base)
                .truncate_fade(),
        ));
    }
    if !ask.purpose.is_empty() {
        rows.push(field_row(
            k,
            "fact-Purpose",
            "Purpose",
            text(format!("“{}”", ask.purpose))
                .font(k.ty.text_small)
                .color(k.c.text_muted)
                .wrap()
                .py(4.0),
        ));
    }
    rows
}

/// Tactile button footer with native inline shortcuts and tabular countdown.
pub(super) fn footer(s: &App, k: &Kit, ask: &Ask) -> El {
    let waiting = s.screen == Screen::Locked;
    let does = if waiting {
        if s.busy_unlocking() {
            "Unlocking…"
        } else if s.quick_unlock_ready() && s.unlock_method() == UnlockMethod::TouchId {
            "Unlock with Touch ID"
        } else {
            "Unlock"
        }
    } else {
        "Allow once"
    };

    let deny = Button::new("Deny")
        .variant(ButtonVariant::GhostMuted)
        .control_size(ControlSize::Large)
        .shortcut("esc")
        .on_press_tx(|s: &mut App, tx| s.decide_ask(AskDecision::Deny, tx))
        .build(k)
        .key("h-deny")
        .focusable(false)
        .child(
            text("esc")
                .font(k.ty.small_medium)
                .color(k.c.text_faint)
                .a11y_hidden(),
        );

    let primary_disabled = waiting && s.busy_unlocking();
    let primary = Button::new(does)
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Large)
        .disabled(primary_disabled)
        .shortcut("enter")
        .on_press_tx(move |s: &mut App, tx| {
            if s.screen == Screen::Locked {
                s.submit_unlock();
            } else {
                s.decide_ask(AskDecision::AllowOnce, tx);
            }
        })
        .build(k)
        .key("footer-line")
        .focusable(false)
        .child(
            text("⏎")
                .font(k.ty.small_medium)
                .color(k.c.submit_icon.alpha(0.65))
                .a11y_hidden(),
        );

    let mut foot = bar(k)
        .h(48.0)
        .gap(8.0)
        .child(
            text(format!("{}s", ask.left))
                .key("left")
                .font(tnum(k.ty.small_medium))
                .color(k.c.text_faint),
        )
        .child(spacer())
        .child(deny);

    if !waiting {
        let (session_shortcut, session_glyph) = if cfg!(target_os = "macos") {
            ("cmd+enter", "⌘⏎")
        } else {
            ("ctrl+enter", "⌃⏎")
        };
        let allow_session = Button::new("Allow 15m")
            .variant(ButtonVariant::Neutral)
            .control_size(ControlSize::Large)
            .shortcut(session_shortcut)
            .on_press_tx(|s: &mut App, tx| s.decide_ask(AskDecision::AllowSession, tx))
            .build(k)
            .key("h-session")
            .focusable(false)
            .child(
                text(session_glyph)
                    .font(k.ty.small_medium)
                    .color(k.c.text_muted)
                    .a11y_hidden(),
            );
        foot = foot.child(allow_session);
    }

    foot.child(primary)
}
