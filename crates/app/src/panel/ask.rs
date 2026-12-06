//! An agent or script's `deadbolt ask`, rendered as a compact, intrinsic-height
//! confirmation card: one scoped brokered credential use that the person allows
//! once (`⏎`), allows for 15 minutes in memory (`⌘⏎` / `⌃⏎`), or denies (`esc`).
//! Incoming cross-device requests build their headline strictly from verified
//! member/vault metadata, isolate untrusted strings in code/quote boxes, offer
//! keyboard/mouse candidate selection for fuzzy `--match` asks, and require
//! Touch ID confirmation before signing a response.

use std::time::Duration;

use deadbolt_proto::daemon::{
    AskCandidate, AskDecision, AskPrompt, ChosenTarget, sanitize_untrusted_text,
};
mod view;

use rune::{Key, KeyEvent, Tx};

use super::Phase;
use crate::daemon::Job;
use crate::model::{App, Screen};

pub(super) use view::{card, footer};
const MAX_SHOWN_CANDIDATES: usize = 5;

pub struct Ask {
    /// The daemon's pending ask id (`None` for synthetic scenes or once decided).
    pub id: Option<String>,
    /// Verified device name when incoming from another vault member (`None` for local).
    pub origin_device: Option<String>,
    /// True when answering signs a cross-device `ApprovalResponse`.
    pub remote: bool,
    /// True when `Allow` requires interactive Touch ID verification.
    pub requires_uv: bool,
    /// Ranked candidate items for fuzzy `--match` prompts (at most 5 shown).
    pub candidates: Vec<AskCandidate>,
    /// Selected index within `candidates`.
    pub selected: usize,
    /// The program that asked, sanitized for display.
    pub caller: String,
    /// Why, in the caller's words (sanitized; shown in an untrusted quote box when set).
    pub purpose: String,
    /// Item title (or cleaned item name from reference while locked).
    pub service: String,
    /// Vault name (empty while locked).
    pub vault: String,
    /// Canonical upstream destination (`api.openai.com/v1`).
    pub destination: String,
    /// How the credential is carried (`Bearer header`, `AWS SigV4`, …).
    pub carried: String,
    /// Command that will run with placeholders (sanitized; shown in an untrusted code box).
    pub command: String,
    /// The whole seconds left, as the footer shows them.
    pub left: u32,
    /// When it lapses on Rune's clock.
    until: Option<f64>,
}

impl Ask {
    pub fn from_prompt(prompt: AskPrompt, now: f64) -> Ask {
        let left = prompt.expires_secs.max(1);
        let candidates: Vec<AskCandidate> = prompt
            .candidates
            .into_iter()
            .take(MAX_SHOWN_CANDIDATES)
            .map(|mut c| {
                c.query = sanitize_untrusted_text(&c.query, 140);
                c
            })
            .collect();
        Ask {
            id: Some(prompt.id),
            origin_device: prompt
                .origin_device
                .map(|d| sanitize_untrusted_text(&d, 48)),
            remote: prompt.remote,
            requires_uv: prompt.requires_uv || prompt.remote,
            candidates,
            selected: 0,
            caller: sanitize_untrusted_text(&prompt.caller, 64),
            purpose: sanitize_untrusted_text(&prompt.purpose, 140),
            service: sanitize_untrusted_text(&prompt.service, 80),
            vault: sanitize_untrusted_text(&prompt.vault, 80),
            destination: sanitize_untrusted_text(&prompt.destination, 160),
            carried: sanitize_untrusted_text(&prompt.carried, 64),
            command: sanitize_untrusted_text(&prompt.command, 160),
            left,
            until: Some(now + f64::from(left)),
        }
    }

    fn active_candidate(&self) -> Option<&AskCandidate> {
        self.candidates.get(self.selected)
    }

    fn chosen_targets(&self) -> Vec<ChosenTarget> {
        self.active_candidate()
            .map(|c| vec![c.target.clone()])
            .unwrap_or_default()
    }

    fn destination_host(&self) -> &str {
        self.destination
            .split('/')
            .next()
            .filter(|h| !h.is_empty())
            .unwrap_or(&self.destination)
    }

    /// Trusted headline constructed strictly from verified device/vault metadata
    /// and local unlocked item titles (never untrusted caller strings).
    fn title(&self, locked: bool) -> String {
        if let Some(device) = self.origin_device.as_deref().filter(|_| self.remote) {
            return if locked {
                format!("Unlock to approve from {device}")
            } else {
                format!("Approve from {device}")
            };
        }
        let item_label = self
            .active_candidate()
            .map(|c| c.title.as_str())
            .unwrap_or(self.service.as_str());
        if locked {
            format!("Unlock to use {item_label}")
        } else {
            format!("Use {item_label}")
        }
    }

    fn active_vault(&self) -> &str {
        self.active_candidate()
            .map(|c| c.vault_name.as_str())
            .filter(|v| !v.is_empty())
            .unwrap_or(self.vault.as_str())
    }

    /// Fixture for the `ask-broker` and `ask-locked` headless scenes.
    pub(crate) fn fixture_broker() -> Ask {
        Ask {
            id: None,
            origin_device: None,
            remote: false,
            requires_uv: false,
            candidates: Vec::new(),
            selected: 0,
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

    /// Fixture for `ask-remote-fuzzy`: an incoming cross-device fuzzy `--match`
    /// request from another verified member device.
    pub(crate) fn fixture_remote_fuzzy() -> Ask {
        let cand = |idx: usize, title: &str, vault: &str, field: &str| AskCandidate {
            target: ChosenTarget {
                spec: 0,
                vault: format!("v-{vault}"),
                item_id: format!("item-{idx}"),
                field: field.into(),
            },
            title: title.into(),
            vault_name: vault.into(),
            query: "openai prod key".into(),
        };
        Ask {
            id: None,
            origin_device: Some("devbox".into()),
            remote: true,
            requires_uv: true,
            candidates: vec![
                cand(0, "OpenAI Production", "AI", "credential"),
                cand(1, "OpenAI Staging", "AI", "credential"),
                cand(2, "OpenAI Eval", "Work", "credential"),
            ],
            selected: 0,
            caller: "OpenCode".into(),
            purpose: "Deploy edge worker".into(),
            service: "Choose credential".into(),
            vault: "AI".into(),
            destination: "api.openai.com/v1".into(),
            carried: "Bearer header".into(),
            command: "curl https://api.openai.com/v1/models".into(),
            left: 84,
            until: None,
        }
    }
}

impl App {
    /// The Ask the card shows: over the vault, or waiting on an unlock.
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
            let prev_selected = current.selected;
            *current = Ask::from_prompt(prompt, self.clock);
            current.until = until;
            current.left = left;
            if !current.candidates.is_empty() {
                current.selected = prev_selected.min(current.candidates.len() - 1);
            }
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

    pub(super) fn select_ask_candidate(&mut self, idx: usize, tx: &mut Tx) {
        if let Some(ask) = &mut self.ask
            && idx < ask.candidates.len()
        {
            ask.selected = idx;
            tx.instant();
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
                chosen: Vec::new(),
            });
        }
    }

    pub(crate) fn cancel_pending_ask(&mut self) {
        self.cancel_ask_id();
        self.ask = None;
    }

    pub(super) fn decide_ask(&mut self, decision: AskDecision, tx: &mut Tx) {
        let chosen = match decision {
            AskDecision::AllowOnce | AskDecision::AllowSession => self
                .ask
                .as_ref()
                .map(Ask::chosen_targets)
                .unwrap_or_default(),
            AskDecision::Deny | AskDecision::Cancel => Vec::new(),
        };
        if let Some(id) = self.ask.as_mut().and_then(|a| a.id.take()) {
            self.closed_ask_id = Some(id.clone());
            self.daemon.send(Job::AskDecide {
                id,
                decision,
                chosen,
            });
        }
        self.dismiss(tx);
    }

    /// The card's keys while an Ask shows. Over the vault: `↑`/`↓` navigates
    /// fuzzy candidates, `⏎` allows once, `⌘⏎`/`⌃⏎` allows 15m, `esc` denies.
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
            Key::Up => {
                if let Some(ask) = &mut self.ask
                    && !ask.candidates.is_empty()
                {
                    ask.selected = ask.selected.saturating_sub(1);
                    tx.instant();
                }
            }
            Key::Down => {
                if let Some(ask) = &mut self.ask
                    && !ask.candidates.is_empty()
                {
                    ask.selected = (ask.selected + 1).min(ask.candidates.len() - 1);
                    tx.instant();
                }
            }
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
