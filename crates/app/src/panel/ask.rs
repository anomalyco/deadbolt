//! An agent or script's `deadbolt ask`, rendered inside the quick panel's card:
//! one scoped brokered credential use that the person allows once (`⏎`), allows
//! for 15 minutes in memory (`⌘⏎` / `⌃⏎`), or denies (`esc`). Clicking away,
//! closing the window, or letting the countdown lapse cancels without starting
//! a deny cooldown. Locked, the request waits above the unlock prompt until the
//! person unlocks explicitly.

use std::time::Duration;

use deadbolt_proto::daemon::{AskDecision, AskPrompt};
use rune::{Cursor, El, Key, KeyEvent, Tx, col, icon, row, spacer, text};
use rune_kit::{Badge, Kit};

use super::Phase;
use super::item::field_row;
use super::view::{bar, enter_does, header, locked, rule};
use crate::daemon::Job;
use crate::model::{App, Screen};
use crate::view::theme::{API, PANEL_HEADER};
use crate::view::{copy_line, hint, tnum};

/// The body's inset: its text starts where the header's icon does.
const INSET: f32 = 18.0;

pub struct Ask {
    /// The daemon's pending ask id (`None` for synthetic scenes).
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
    pub(crate) fn summon_ask(&mut self, prompt: AskPrompt, tx: &mut Tx) {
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

    /// Dismisses the card when the daemon reports `id` ended on its own.
    pub(crate) fn dismiss_ask(&mut self, id: &str, tx: &mut Tx) {
        if self.ask.as_ref().and_then(|a| a.id.as_deref()) == Some(id) {
            self.closed_ask_id = Some(id.to_owned());
            self.ask = None;
            self.dismiss(tx);
        }
    }

    /// Sends `Cancel` (no cooldown) to the daemon if a live Ask was closed
    /// without an explicit Allow or Deny (click-away, window close, quit,
    /// opening the normal search panel).
    pub(crate) fn cancel_pending_ask(&mut self) {
        if let Some(id) = self.ask.take().and_then(|a| a.id) {
            self.closed_ask_id = Some(id.clone());
            self.daemon.send(Job::AskDecide {
                id,
                decision: AskDecision::Cancel,
            });
        }
    }

    fn decide_ask(&mut self, decision: AskDecision, tx: &mut Tx) {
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
    let head = header(if waiting { "ask-locked" } else { "ask" })
        .gap(6.0)
        .child(icon(glyph, 18.0).color(k.c.icon_muted))
        .child(
            text(ask.title(waiting))
                .key("title")
                .font(PANEL_HEADER)
                .color(k.c.text_strong)
                .shrink()
                .min_w(0.0)
                .truncate_fade(),
        )
        .child(spacer())
        .child(Badge::new("Local broker").build(k).key("place"));
    let body = if waiting {
        col()
            .key("ask-locked-body")
            .w_full()
            .child(facts("who", who(k, ask)))
            .child(rule("rule-ask", k))
            .child(locked(s, k))
    } else {
        col()
            .key("ask-body")
            .w_full()
            .child(facts(
                "what",
                vec![
                    field_row(k, "fact-Vault", "Vault", plain(k, &ask.vault)),
                    field_row(
                        k,
                        "fact-Destination",
                        "Destination",
                        row()
                            .gap(8.0)
                            .center_y()
                            .child(plain(k, &ask.destination))
                            .child(
                                text(ask.carried.clone())
                                    .font(k.ty.text_small)
                                    .color(k.c.text_faint),
                            ),
                    ),
                    field_row(
                        k,
                        "fact-Command",
                        "Command",
                        text(ask.command.clone())
                            .font(k.ty.mono)
                            .color(k.c.text_base)
                            .truncate_fade(),
                    ),
                ],
            ))
            .child(rule("rule-ask", k))
            .child(facts("who", who(k, ask)))
            .child(
                text("Injects a placeholder on localhost. The process never receives your key.")
                    .key("note")
                    .font(k.ty.text_small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .px(INSET)
                    .pt(6.0),
            )
    };
    Some((head, body))
}

/// Clickable footer actions matching the panel's keycap hints, plus remaining seconds.
pub(super) fn footer(s: &App, k: &Kit, ask: &Ask) -> El {
    let waiting = s.screen == Screen::Locked;
    let does = if waiting { enter_does(s) } else { "Allow once" };
    let primary = copy_line(k, "footer-line", None, does, false)
        .cursor(Cursor::Pointer)
        .on_press_tx(move |s: &mut App, tx| {
            if s.screen == Screen::Locked {
                s.submit_unlock();
            } else {
                s.decide_ask(AskDecision::AllowOnce, tx);
            }
        });
    let mut foot = bar().child(primary).child(spacer());
    if !waiting {
        let keys: &[&str] = if cfg!(target_os = "macos") {
            &["⌘", "⏎"]
        } else {
            &["⌃", "⏎"]
        };
        foot = foot.child(
            hint(k, "h-session", keys, "Allow 15m")
                .cursor(Cursor::Pointer)
                .on_press_tx(|s: &mut App, tx| s.decide_ask(AskDecision::AllowSession, tx)),
        );
    }
    foot.child(
        hint(k, "h-deny", &["esc"], "Deny")
            .cursor(Cursor::Pointer)
            .on_press_tx(|s: &mut App, tx| s.decide_ask(AskDecision::Deny, tx)),
    )
    .child(
        text(format!("{}s", ask.left))
            .key("left")
            .font(tnum(k.ty.small))
            .color(k.c.text_faint)
            .ml(6.0),
    )
}

/// Who asked and, when supplied, why (wrapping long purpose text cleanly).
fn who(k: &Kit, ask: &Ask) -> Vec<El> {
    let mut lines = vec![field_row(
        k,
        "fact-Asked by",
        "Asked by",
        plain(k, &ask.caller).truncate_fade(),
    )];
    if !ask.purpose.is_empty() {
        lines.push(field_row(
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
    lines
}

fn plain(k: &Kit, value: &str) -> El {
    text(value.to_owned())
        .font(k.ty.text_small)
        .color(k.c.text_base)
}

/// A group of name-and-value lines, as the panel's item shows its fields.
fn facts(key: &str, lines: Vec<El>) -> El {
    col().key(key).w_full().px(INSET).py(8.0).children(lines)
}
