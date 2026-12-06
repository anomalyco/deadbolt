//! An agent or script's `deadbolt ask`, rendered as a compact, intrinsic-height
//! confirmation card: one scoped brokered credential use that the person allows
//! once (`⏎`), allows for 15 minutes in memory (`⌘⏎` / `⌃⏎`), or denies (`esc`).
//! Incoming cross-device requests build their headline strictly from verified
//! member/vault metadata, show resolved exact item titles & fields, isolate
//! untrusted strings in code/quote boxes, offer candidate selection for fuzzy
//! `--match` asks, and keep the card actionable across Touch ID retries.

mod view;

use std::time::Duration;

use deadbolt_proto::daemon::{
    AskCandidate, AskDecision, AskPrompt, AskPromptItem, ChosenTarget, ErrorCode,
    display_destination_host, sanitize_untrusted_text,
};
use rune::{Key, KeyEvent, Tx};

use super::Phase;
use crate::daemon::{Failure, Job};
use crate::model::{App, Screen};

pub(super) use view::{card, footer};

const MAX_SHOWN_CANDIDATES: usize = 5;
const MAX_PROMPT_SPECS: usize = deadbolt_core::approve::MAX_SPECS;

pub struct Ask {
    /// The daemon's pending ask id (`None` for synthetic scenes or once decided).
    pub id: Option<String>,
    /// Verified device name when incoming from another vault member (`None` for local).
    pub origin_device: Option<String>,
    /// True when answering signs a cross-device `ApprovalResponse`.
    pub remote: bool,
    /// True when `Allow` requires interactive Touch ID verification.
    pub requires_uv: bool,
    /// In-flight interactive UV decision (`AllowOnce` / `AllowSession`) awaiting daemon reply.
    pub deciding: Option<AskDecision>,
    /// Error from the last Touch ID / decision attempt so the person can retry or deny.
    pub error: Option<String>,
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
    /// Requested field name(s) on exact prompts (`credential`, `access`, …).
    pub fields: Vec<String>,
    /// Exact `(item title, field)` entries (up to `MAX_SPECS = 32`).
    pub items: Vec<AskPromptItem>,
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
        let fields: Vec<String> = prompt
            .fields
            .into_iter()
            .take(MAX_PROMPT_SPECS)
            .map(|f| sanitize_untrusted_text(&f, 64))
            .filter(|f| !f.is_empty())
            .collect();
        let service = sanitize_untrusted_text(&prompt.service, 80);
        let mut items: Vec<AskPromptItem> = prompt
            .items
            .into_iter()
            .take(MAX_PROMPT_SPECS)
            .filter_map(|it| {
                let title = sanitize_untrusted_text(&it.title, 80);
                let field = sanitize_untrusted_text(&it.field, 64);
                (!title.is_empty() && !field.is_empty()).then_some(AskPromptItem { title, field })
            })
            .collect();
        if items.is_empty() && candidates.is_empty() && !service.is_empty() && !fields.is_empty() {
            items.push(AskPromptItem {
                title: service.clone(),
                field: fields.join(", "),
            });
        }
        Ask {
            id: Some(prompt.id),
            origin_device: prompt
                .origin_device
                .map(|d| sanitize_untrusted_text(&d, 48)),
            remote: prompt.remote,
            requires_uv: prompt.requires_uv || prompt.remote,
            deciding: None,
            error: None,
            candidates,
            selected: 0,
            caller: sanitize_untrusted_text(&prompt.caller, 64),
            purpose: sanitize_untrusted_text(&prompt.purpose, 140),
            service,
            fields,
            items,
            vault: sanitize_untrusted_text(&prompt.vault, 80),
            destination: sanitize_untrusted_text(&prompt.destination, 160),
            carried: sanitize_untrusted_text(&prompt.carried, 64),
            command: sanitize_untrusted_text(&prompt.command, 160),
            left,
            until: Some(now + f64::from(left)),
        }
    }

    pub(super) fn active_candidate(&self) -> Option<&AskCandidate> {
        self.candidates.get(self.selected)
    }

    fn chosen_targets(&self) -> Vec<ChosenTarget> {
        self.active_candidate()
            .map(|c| vec![c.target.clone()])
            .unwrap_or_default()
    }

    pub(super) fn destination_host(&self) -> String {
        display_destination_host(&self.destination).unwrap_or_else(|| self.destination.clone())
    }

    /// Trusted headline constructed strictly from verified device/vault metadata
    /// and local unlocked item titles (never untrusted caller strings).
    pub(super) fn title(&self, locked: bool) -> String {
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

    pub(super) fn active_vault(&self) -> &str {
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
            deciding: None,
            error: None,
            candidates: Vec::new(),
            selected: 0,
            caller: "OpenCode".into(),
            purpose: "Run changelog eval".into(),
            service: "OpenAI API".into(),
            fields: vec!["credential".into()],
            items: vec![AskPromptItem {
                title: "OpenAI API".into(),
                field: "credential".into(),
            }],
            vault: "AI".into(),
            destination: "api.openai.com/v1".into(),
            carried: "Bearer header".into(),
            command: "python eval.py".into(),
            left: 58,
            until: None,
        }
    }

    /// Fixture for `ask-remote-exact`: an incoming cross-device exact request
    /// naming a resolved vault item and field.
    pub(crate) fn fixture_remote_exact() -> Ask {
        Ask {
            id: None,
            origin_device: Some("workstation".into()),
            remote: true,
            requires_uv: true,
            deciding: None,
            error: None,
            candidates: Vec::new(),
            selected: 0,
            caller: "OpenCode".into(),
            purpose: "Run nightly benchmark".into(),
            service: "OpenAI Production".into(),
            fields: vec!["credential".into()],
            items: vec![AskPromptItem {
                title: "OpenAI Production".into(),
                field: "credential".into(),
            }],
            vault: "AI".into(),
            destination: "api.openai.com/v1".into(),
            carried: "Bearer header".into(),
            command: "python bench.py".into(),
            left: 72,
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
            deciding: None,
            error: None,
            candidates: vec![
                cand(0, "OpenAI Production", "AI", "credential"),
                cand(1, "OpenAI Staging", "AI", "credential"),
                cand(2, "OpenAI Eval", "Work", "credential"),
            ],
            selected: 0,
            caller: "OpenCode".into(),
            purpose: "Deploy edge worker".into(),
            service: "Choose credential".into(),
            fields: Vec::new(),
            items: Vec::new(),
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
    /// True while an interactive Touch ID / UV approval is mid-flight on the worker.
    pub(crate) fn ask_verifying(&self) -> bool {
        self.ask.as_ref().is_some_and(|a| a.deciding.is_some())
    }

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
            let prev_deciding = current.deciding;
            let prev_error = current.error.take();
            *current = Ask::from_prompt(prompt, self.clock);
            current.until = until;
            current.left = left;
            current.deciding = prev_deciding;
            current.error = prev_error;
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
            ask.deciding = None;
            ask.id = None;
            self.dismiss(tx);
        }
    }

    pub(super) fn select_ask_candidate(&mut self, idx: usize, tx: &mut Tx) {
        if let Some(ask) = &mut self.ask
            && ask.deciding.is_none()
            && idx < ask.candidates.len()
        {
            ask.selected = idx;
            ask.error = None;
            tx.instant();
        }
    }

    /// Cancels any unanswered daemon `Ask` id without unmounting `self.ask`, so
    /// a closing card keeps its layout while fading out.
    pub(super) fn cancel_ask_id(&mut self) {
        if let Some(id) = self.ask.as_mut().and_then(|a| a.id.take()) {
            if let Some(ask) = &mut self.ask {
                ask.deciding = None;
            }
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
        if self.ask_verifying() {
            return;
        }
        let is_allow = matches!(decision, AskDecision::AllowOnce | AskDecision::AllowSession);
        let chosen = if is_allow {
            self.ask
                .as_ref()
                .map(Ask::chosen_targets)
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let needs_uv_wait = is_allow
            && self
                .ask
                .as_ref()
                .is_some_and(|a| a.requires_uv && a.id.is_some());
        if needs_uv_wait {
            let Some(ask) = &mut self.ask else { return };
            if ask.deciding.is_some() {
                return;
            }
            let Some(id) = ask.id.clone() else { return };
            ask.deciding = Some(decision);
            ask.error = None;
            self.daemon.send(Job::AskDecide {
                id,
                decision,
                chosen,
            });
            tx.instant();
            return;
        }
        if let Some(id) = self.ask.as_mut().and_then(|a| {
            a.deciding = None;
            a.id.take()
        }) {
            self.closed_ask_id = Some(id.clone());
            self.daemon.send(Job::AskDecide {
                id,
                decision,
                chosen,
            });
        }
        self.dismiss(tx);
    }

    /// Handles the daemon's reply to an interactive `AskDecide` (e.g. Touch ID UV).
    pub(crate) fn on_ask_decided(
        &mut self,
        id: String,
        _decision: AskDecision,
        result: Result<(), Failure>,
        tx: &mut Tx,
    ) {
        let matches = self
            .ask
            .as_ref()
            .is_some_and(|a| a.id.as_deref() == Some(id.as_str()));
        if !matches {
            return;
        }
        match result {
            Ok(()) => {
                if let Some(ask) = &mut self.ask {
                    ask.deciding = None;
                    ask.error = None;
                    ask.id = None;
                }
                self.closed_ask_id = Some(id);
                self.dismiss(tx);
            }
            Err(failure) => {
                let gone = failure.code == Some(ErrorCode::Cancelled)
                    && (failure.message.contains("no longer pending")
                        || failure.message.contains("withdrawn"));
                if gone {
                    if let Some(ask) = &mut self.ask {
                        ask.deciding = None;
                        ask.id = None;
                    }
                    self.closed_ask_id = Some(id);
                    self.dismiss(tx);
                } else if let Some(ask) = &mut self.ask {
                    ask.deciding = None;
                    ask.error = Some(sanitize_untrusted_text(&failure.message, 140));
                    tx.instant();
                }
            }
        }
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
        if self.ask_verifying() {
            return true;
        }
        if ev.key == Key::Escape {
            self.decide_ask(AskDecision::Deny, tx);
            return true;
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
                    ask.error = None;
                    tx.instant();
                }
            }
            Key::Down => {
                if let Some(ask) = &mut self.ask
                    && !ask.candidates.is_empty()
                {
                    ask.selected = (ask.selected + 1).min(ask.candidates.len() - 1);
                    ask.error = None;
                    tx.instant();
                }
            }
            Key::Enter if session_mod => self.decide_ask(AskDecision::AllowSession, tx),
            Key::Enter => self.decide_ask(AskDecision::AllowOnce, tx),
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
            if ask.deciding.is_some() {
                ask.left = 0;
                return false;
            }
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
