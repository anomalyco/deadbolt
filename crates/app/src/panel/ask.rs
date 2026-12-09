//! An agent or script's `deadbolt ask` (or a yes-or-no browser confirmation),
//! rendered as a compact, intrinsic-height floating approval card: one scoped
//! action that the person allows once (`⏎`), allows for 15 minutes in memory on
//! brokered secrets (`⌘⏎` / `⌃⏎`), or denies (`esc`).
//! Incoming cross-device requests build their headline strictly from verified
//! member/vault metadata, show resolved exact item titles & fields, keep every
//! caller-supplied string in a separate "not verified" section, offer candidate
//! selection for fuzzy `--match` asks, and keep the card actionable across
//! Touch ID retries and window focus changes.

mod view;

use std::time::Duration;

use deadbolt_proto::daemon::{
    AskCandidate, AskConfirm, AskDecision, AskPrompt, AskPromptItem, ChosenTarget, ErrorCode,
    display_destination_host, sanitize_untrusted_text,
};
use rune::{Key, KeyEvent, Tx};

use super::Phase;
use crate::daemon::{Failure, Job};
use crate::model::{App, Screen};

pub(super) use view::{card, footer};

const MAX_SHOWN_CANDIDATES: usize = 5;
const MAX_PROMPT_SPECS: usize = deadbolt_core::approve::MAX_SPECS;

/// Which family of approval card is being shown, driving its glyph, verified
/// fact deduplication, and lease availability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AskKind {
    /// `browser-fill`: filling a saved login on a web origin without exposing the password.
    BrowserSignIn,
    /// `browser-enroll`: connecting a browser profile once on this computer.
    BrowserConnect,
    /// Generic yes/no confirmation card that brokers no secret.
    Confirm,
    /// `deadbolt ask`: scoped secret brokering (local or cross-device).
    Broker,
}

pub struct Ask {
    /// The daemon's pending ask id (`None` for synthetic scenes or once decided).
    pub id: Option<String>,
    /// Verified device name when incoming from another vault member (`None` for local).
    pub origin_device: Option<String>,
    /// True when answering signs a cross-device `ApprovalResponse`, whose
    /// `Allow` requires interactive Touch ID verification.
    pub remote: bool,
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
    /// Why, in the caller's words (sanitized; shown quoted as unverified when set).
    pub purpose: String,
    /// Item title (or cleaned item name from reference while locked).
    pub service: String,
    /// Exact `(item title, field)` entries (up to `MAX_SPECS = 32`).
    pub items: Vec<AskPromptItem>,
    /// Vault name (empty while locked).
    pub vault: String,
    /// Canonical upstream destination (`api.openai.com/v1`, `https://example.com`, …).
    pub destination: String,
    /// How the credential is carried (`Bearer header`, `AWS SigV4`, …).
    pub carried: String,
    /// Command that will run with placeholders (sanitized).
    pub command: String,
    /// A yes-or-no approval that brokers nothing: its own headline, note and
    /// allow button, and no 15-minute lease.
    pub confirm: Option<AskConfirm>,
    /// Initial duration in seconds, for the countdown progress bar.
    pub total: u32,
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
            .map(|mut cand| {
                cand.title = sanitize_untrusted_text(&cand.title, 80);
                cand.vault_name = sanitize_untrusted_text(&cand.vault_name, 80);
                cand
            })
            .collect();
        let service = sanitize_untrusted_text(&prompt.service, 80);
        let items: Vec<AskPromptItem> = prompt
            .items
            .into_iter()
            .take(MAX_PROMPT_SPECS)
            .filter_map(|it| {
                let title = sanitize_untrusted_text(&it.title, 80);
                let field = sanitize_untrusted_text(&it.field, 64);
                (!title.is_empty() && !field.is_empty()).then_some(AskPromptItem { title, field })
            })
            .collect();
        Ask {
            id: Some(prompt.id),
            origin_device: prompt
                .origin_device
                .map(|d| sanitize_untrusted_text(&d, 48)),
            remote: prompt.remote,
            deciding: None,
            error: None,
            candidates,
            selected: 0,
            caller: sanitize_untrusted_text(&prompt.caller, 64),
            purpose: sanitize_untrusted_text(&prompt.purpose, 140),
            service,
            items,
            vault: sanitize_untrusted_text(&prompt.vault, 80),
            destination: sanitize_untrusted_text(&prompt.destination, 160),
            carried: sanitize_untrusted_text(&prompt.carried, 64),
            command: sanitize_untrusted_text(&prompt.command, 160),
            confirm: prompt.confirm.map(|c| AskConfirm {
                title: sanitize_untrusted_text(&c.title, 80),
                note: sanitize_untrusted_text(&c.note, 160),
                allow: sanitize_untrusted_text(&c.allow, 24),
            }),
            total: left,
            left,
            until: Some(now + f64::from(left)),
        }
    }

    pub(super) fn kind(&self) -> AskKind {
        if self.confirm.is_none() {
            return AskKind::Broker;
        }
        let field = self.items.first().map(|i| i.field.as_str());
        if field == Some("sign-in") {
            AskKind::BrowserSignIn
        } else if field == Some("browser profile") || self.destination == "this computer" {
            AskKind::BrowserConnect
        } else if self.destination.starts_with("http://")
            || self.destination.starts_with("https://")
        {
            AskKind::BrowserSignIn
        } else {
            AskKind::Confirm
        }
    }

    /// Distinct saved login title on a `browser-fill` card when it adds
    /// information beyond the site host already named in `"Sign in to <host>"`.
    pub(super) fn browser_login_label(&self) -> Option<String> {
        if self.kind() != AskKind::BrowserSignIn {
            return None;
        }
        let title_host = self
            .confirm
            .as_ref()
            .and_then(|c| c.title.strip_prefix("Sign in to "))
            .map(str::trim)
            .unwrap_or_default();
        let parsed_host = url::Url::parse(&self.destination)
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned));
        let mut label = self.service.trim();
        if !title_host.is_empty()
            && let Some(stripped) = label.strip_suffix(&format!(" · {title_host}"))
        {
            label = stripped.trim();
        } else if let Some(ref host) = parsed_host
            && let Some(stripped) = label.strip_suffix(&format!(" · {host}"))
        {
            label = stripped.trim();
        }
        if label.is_empty()
            || (!title_host.is_empty() && label.eq_ignore_ascii_case(title_host))
            || parsed_host
                .as_deref()
                .is_some_and(|h| label.eq_ignore_ascii_case(h))
        {
            None
        } else {
            Some(label.to_owned())
        }
    }

    /// Whether `self.destination` carries extra origin security facts not
    /// already shown verbatim in the headline (e.g. plain `http://`, an
    /// explicit non-default `:port`, or a truncated long hostname).
    pub(super) fn needs_origin_row(&self) -> bool {
        match self.kind() {
            AskKind::BrowserConnect => {
                !self.destination.is_empty() && self.destination != "this computer"
            }
            AskKind::BrowserSignIn => {
                if self.destination.is_empty() {
                    return false;
                }
                let Ok(parsed) = url::Url::parse(&self.destination) else {
                    return true;
                };
                if parsed.scheme() != "https"
                    || parsed.port().is_some()
                    || !matches!(parsed.path(), "" | "/")
                    || parsed.query().is_some()
                {
                    return true;
                }
                let Some(host) = parsed.host_str() else {
                    return true;
                };
                !self
                    .confirm
                    .as_ref()
                    .is_some_and(|c| c.title == format!("Sign in to {host}"))
            }
            AskKind::Confirm => !self.destination.is_empty() && self.destination != "this computer",
            AskKind::Broker => !self.destination.is_empty(),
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
        // Incoming requests only reach an unlocked device.
        if let Some(device) = self.origin_device.as_deref().filter(|_| self.remote) {
            return format!("Approve from {device}");
        }
        if let Some(confirm) = &self.confirm {
            return confirm.title.clone();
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
            deciding: None,
            error: None,
            candidates: Vec::new(),
            selected: 0,
            caller: "OpenCode".into(),
            purpose: "Run changelog eval".into(),
            service: "OpenAI API".into(),
            items: vec![AskPromptItem {
                title: "OpenAI API".into(),
                field: "credential".into(),
            }],
            vault: "AI".into(),
            destination: "api.openai.com/v1".into(),
            carried: "Bearer header".into(),
            command: "python eval.py".into(),
            confirm: None,
            total: 60,
            left: 58,
            until: None,
        }
    }

    /// Fixture for `ask-browser-fill`: an agent asks Deadbolt to fill a saved
    /// login on `example.com` in the user's browser without exposing the password.
    pub(crate) fn fixture_browser_fill() -> Ask {
        Ask {
            id: None,
            origin_device: None,
            remote: false,
            deciding: None,
            error: None,
            candidates: Vec::new(),
            selected: 0,
            caller: "OpenCode".into(),
            purpose: "Verify staging deployment".into(),
            service: "Acme Work · example.com".into(),
            items: vec![AskPromptItem {
                title: "Acme Work · example.com".into(),
                field: "sign-in".into(),
            }],
            vault: String::new(),
            destination: "https://example.com".into(),
            carried: String::new(),
            command: String::new(),
            confirm: Some(AskConfirm {
                title: "Sign in to example.com".into(),
                note: "Deadbolt fills your saved login in your browser and hands the signed-in tab to the caller. It never gets the password.".into(),
                allow: "Sign in".into(),
            }),
            total: 60,
            left: 22,
            until: None,
        }
    }

    /// Fixture for `ask-browser-enroll`: connecting a local browser profile once.
    pub(crate) fn fixture_browser_enroll() -> Ask {
        let label = "Brave Browser · profile 1a2b3c";
        Ask {
            id: None,
            origin_device: None,
            remote: false,
            deciding: None,
            error: None,
            candidates: Vec::new(),
            selected: 0,
            caller: "Brave Browser".into(),
            purpose: String::new(),
            service: label.into(),
            items: vec![AskPromptItem {
                title: label.into(),
                field: "browser profile".into(),
            }],
            vault: String::new(),
            destination: "this computer".into(),
            carried: String::new(),
            command: String::new(),
            confirm: Some(AskConfirm {
                title: format!("Connect {label}"),
                note: "This browser profile can list and fill your logins until you run deadbolt browser forget.".into(),
                allow: "Connect".into(),
            }),
            total: 60,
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
            deciding: None,
            error: None,
            candidates: Vec::new(),
            selected: 0,
            caller: "OpenCode".into(),
            purpose: "Run nightly benchmark".into(),
            service: "OpenAI Production".into(),
            items: vec![AskPromptItem {
                title: "OpenAI Production".into(),
                field: "credential".into(),
            }],
            vault: "AI".into(),
            destination: "api.openai.com/v1".into(),
            carried: "Bearer header".into(),
            command: "python bench.py".into(),
            confirm: None,
            total: 90,
            left: 72,
            until: None,
        }
    }

    /// Fixture for `ask-remote-fuzzy`: an incoming cross-device fuzzy `--match`
    /// request from another verified member device.
    pub(crate) fn fixture_remote_fuzzy() -> Ask {
        let cand = |idx: usize, title: &str, vault: &str, field: &str| AskCandidate {
            target: ChosenTarget {
                vault: format!("v-{vault}"),
                item_id: format!("item-{idx}"),
                field: field.into(),
            },
            title: title.into(),
            vault_name: vault.into(),
        };
        Ask {
            id: None,
            origin_device: Some("devbox".into()),
            remote: true,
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
            items: Vec::new(),
            vault: "AI".into(),
            destination: "api.openai.com/v1".into(),
            carried: "Bearer header".into(),
            command: "curl https://api.openai.com/v1/models".into(),
            confirm: None,
            total: 90,
            left: 84,
            until: None,
        }
    }
}

impl App {
    /// True while an interactive Touch ID / UV approval is mid-flight on the worker.
    pub(crate) fn ask_verifying(&self) -> bool {
        self.shown_ask().is_some_and(|a| a.deciding.is_some())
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
            let total = current.total;
            let left = current.left;
            let prev_selected = current.selected;
            let prev_deciding = current.deciding;
            let prev_error = current.error.take();
            *current = Ask::from_prompt(prompt, self.clock);
            current.until = until;
            current.total = total;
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
                .is_some_and(|a| a.remote && a.id.is_some());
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
                if failure.code == Some(ErrorCode::Withdrawn) {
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
            // A card that brokers nothing has no lease to give.
            Key::Enter if session_mod && self.ask.as_ref().is_some_and(|a| a.confirm.is_none()) => {
                self.decide_ask(AskDecision::AllowSession, tx)
            }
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

#[cfg(test)]
mod tests {
    use super::{Ask, AskKind};

    #[test]
    fn browser_sign_in_deduplicates_standard_https_origin_and_surfaces_distinct_login_or_scheme() {
        let mut ask = Ask::fixture_browser_fill();
        assert_eq!(ask.kind(), AskKind::BrowserSignIn);
        assert_eq!(ask.browser_login_label().as_deref(), Some("Acme Work"));
        assert!(
            !ask.needs_origin_row(),
            "standard https://example.com matches headline"
        );

        // Login item named identically to the host needs no duplicate Login row.
        ask.service = "example.com · example.com".into();
        assert_eq!(ask.browser_login_label(), None);

        // Plain HTTP or a non-default port must surface an explicit Origin row.
        ask.destination = "http://example.com".into();
        assert!(ask.needs_origin_row());
        ask.destination = "https://example.com:8443".into();
        assert!(ask.needs_origin_row());

        // Truncated headline host must also surface the full Origin row.
        ask.destination = "https://sub.example.com".into();
        if let Some(c) = &mut ask.confirm {
            c.title = "Sign in to …example.com".into();
        }
        assert!(ask.needs_origin_row());
    }

    #[test]
    fn browser_connect_omits_this_computer_placeholder_destination() {
        let ask = Ask::fixture_browser_enroll();
        assert_eq!(ask.kind(), AskKind::BrowserConnect);
        assert!(!ask.needs_origin_row());
        assert_eq!(ask.browser_login_label(), None);
    }
}
