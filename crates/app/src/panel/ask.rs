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

const MAX_PROMPT_SPECS: usize = deadbolt_core::approve::MAX_SPECS;
const MAX_SHOWN_CANDIDATES: usize = 64;
/// Settle delay (seconds) before Allow actions arm after a new prompt arrives,
/// the vault unlocks under a pending prompt, or an unfocused floating card
/// regains focus — defeating timed pop-ups and card swaps under the cursor.
pub const ARM_DELAY: f64 = 0.4;

/// Which family of approval card is being shown, driving its glyph, verified
/// fact deduplication, and lease availability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AskKind {
    /// `browser-fill`: filling a saved login on a web origin without exposing the password.
    BrowserSignIn,
    BrowserPassword,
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
    /// True while this prompt is a locked-start placeholder awaiting vault
    /// unlock and post-unlock resolution before `Allow` may be decided.
    pub locked: bool,
    /// In-flight interactive UV decision (`AllowOnce` / `AllowSession`) awaiting daemon reply.
    pub deciding: Option<AskDecision>,
    /// Error from the last Touch ID / decision attempt so the person can retry or deny.
    pub error: Option<String>,
    /// Selectable candidate items for fuzzy `--match` asks or multi-login
    /// `browser-fill` prompts (three visible at once; additional rows scroll).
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
    /// Earliest `App::clock` timestamp at which Allow actions are accepted.
    armed_at: Option<f64>,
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
                cand.detail = sanitize_untrusted_text(&cand.detail, 80);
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
            locked: prompt.locked,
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
            confirm: prompt.confirm.map(|c| {
                let opt = |raw: Option<String>, max: usize| {
                    raw.map(|s| sanitize_untrusted_text(&s, max))
                        .filter(|s| !s.is_empty())
                };
                AskConfirm {
                    title: sanitize_untrusted_text(&c.title, 80),
                    note: sanitize_untrusted_text(&c.note, 180),
                    allow: sanitize_untrusted_text(&c.allow, 24),
                    username: opt(c.username, 96),
                    saved_host: opt(c.saved_host, 80),
                    open_tab: opt(c.open_tab, 64),
                }
            }),
            total: left,
            left,
            until: Some(now + f64::from(left)),
            armed_at: Some(now + ARM_DELAY),
        }
    }

    pub(super) fn allow_armed(&self, now: f64) -> bool {
        self.armed_at.is_none_or(|t| now >= t)
    }

    /// Splits a daemon-appended `" · unverified"` suffix off `self.caller` so
    /// the UI can pin an explicit non-truncating `unverified` chip beside it.
    pub(super) fn caller_parts(&self) -> (&str, bool) {
        match self.caller.strip_suffix(" · unverified") {
            Some(base) => (base.trim(), true),
            None => (self.caller.as_str(), false),
        }
    }

    /// True when `self.destination` is a plain `http://` URL rather than TLS.
    pub(super) fn is_insecure_http(&self) -> bool {
        url::Url::parse(&self.destination)
            .ok()
            .is_some_and(|u| u.scheme() == "http")
    }

    pub(super) fn kind(&self) -> AskKind {
        if self.confirm.is_none() {
            return AskKind::Broker;
        }
        let field = self
            .items
            .first()
            .map(|i| i.field.as_str())
            .or_else(|| self.candidates.first().map(|c| c.target.field.as_str()));
        if matches!(field, Some("create-login" | "update-password")) {
            AskKind::BrowserPassword
        } else if field == Some("sign-in") {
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
        if self.kind() != AskKind::BrowserSignIn || !self.candidates.is_empty() {
            return None;
        }
        let title_host = self
            .confirm
            .as_ref()
            .and_then(|c| {
                c.title
                    .strip_prefix("Sign in to ")
                    .or_else(|| c.title.strip_prefix("Unlock to sign in to "))
            })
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
    /// explicit non-default `:port`, userinfo/query/fragment, IDN punycode, or
    /// a truncated long hostname).
    pub(super) fn needs_origin_row(&self) -> bool {
        match self.kind() {
            AskKind::BrowserPassword => true,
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
                    || !parsed.username().is_empty()
                    || parsed.password().is_some()
                    || !matches!(parsed.path(), "" | "/")
                    || parsed.query().is_some()
                    || parsed.fragment().is_some()
                    || !self.destination.is_ascii()
                {
                    return true;
                }
                let Some(host) = parsed.host_str() else {
                    return true;
                };
                if host.contains("xn--") {
                    return true;
                }
                let clean = match host.strip_prefix("www.") {
                    Some(rest) if rest.contains('.') => rest,
                    _ => host,
                };
                !self.confirm.as_ref().is_some_and(|c| {
                    c.title == format!("Sign in to {host}")
                        || c.title == format!("Sign in to {clean}")
                        || c.title == format!("Unlock to sign in to {host}")
                        || c.title == format!("Unlock to sign in to {clean}")
                })
            }
            AskKind::Confirm => !self.destination.is_empty() && self.destination != "this computer",
            AskKind::Broker => !self.destination.is_empty(),
        }
    }

    /// Formats `self.destination` for the `Origin` row so `scheme://`, ASCII
    /// punycode host, registrable `eTLD+1` tail, and `:port` are always visible
    /// (head-eliding only excessive left subdomains rather than the right end).
    pub(super) fn display_origin(&self) -> String {
        const MAX_HOST_CHARS: usize = 42;
        let Ok(parsed) = url::Url::parse(&self.destination) else {
            return self.destination.clone();
        };
        let Some(host) = parsed.host_str() else {
            return self.destination.clone();
        };
        let host_part = if host.chars().count() > MAX_HOST_CHARS {
            let count = host.chars().count();
            let tail: String = host.chars().skip(count - MAX_HOST_CHARS).collect();
            format!("…{tail}")
        } else {
            host.to_owned()
        };
        let userinfo = if !parsed.username().is_empty() || parsed.password().is_some() {
            match parsed.password() {
                Some(_) => format!("{}:•••@", parsed.username()),
                None => format!("{}@", parsed.username()),
            }
        } else {
            String::new()
        };
        let port = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
        let path = match parsed.path() {
            "" | "/" if parsed.query().is_none() && parsed.fragment().is_none() => "",
            p => p,
        };
        let query = parsed.query().map(|q| format!("?{q}")).unwrap_or_default();
        let fragment = parsed
            .fragment()
            .map(|f| format!("#{f}"))
            .unwrap_or_default();
        format!(
            "{}://{userinfo}{host_part}{port}{path}{query}{fragment}",
            parsed.scheme()
        )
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

    /// Uppercase first ASCII letter of `self.destination`'s registrable site
    /// (`chase.com` on `https://secure.chase.com` -> `'C'`), or `None` for IP
    /// literals, punycode (`xn--`), or missing hosts (which fall back to `GLOBE`).
    pub(super) fn site_monogram(&self) -> Option<char> {
        let site = deadbolt_core::site::url_site(&self.destination)?;
        if site.starts_with("xn--") {
            return None;
        }
        let first = site.chars().next()?;
        first
            .is_ascii_alphabetic()
            .then(|| first.to_ascii_uppercase())
    }

    /// Whether the card has an `Open tab` target for a pending `browser-fill` prompt.
    pub(super) fn has_open_tab(&self) -> bool {
        matches!(
            self.kind(),
            AskKind::BrowserSignIn | AskKind::BrowserPassword
        ) && self
            .confirm
            .as_ref()
            .and_then(|c| c.open_tab.as_deref())
            .is_some_and(|r| !r.is_empty())
    }

    /// True while a live locked-start prompt is waiting for the daemon's
    /// post-unlock preflight or resolved card update.
    pub(crate) fn awaiting_unlock_refresh(&self) -> bool {
        self.locked
    }

    /// Resets the countdown to a fresh `self.total` window once the vault
    /// unlocks under a locked-start prompt, so preflight or cross-device waits
    /// cannot expire on the locked card's elapsed clock.
    pub(crate) fn reset_timer(&mut self, now: f64) {
        self.left = self.total.max(1);
        self.until = Some(now + f64::from(self.left));
    }

    /// Trusted headline constructed strictly from verified device/vault metadata
    /// and local unlocked item titles (never untrusted caller strings).
    pub(super) fn title(&self, locked: bool) -> String {
        // Incoming requests only reach an unlocked device.
        if let Some(device) = self.origin_device.as_deref().filter(|_| self.remote) {
            return format!("Approve from {device}");
        }
        if let Some(confirm) = &self.confirm {
            if locked {
                if confirm.title.starts_with("Unlock ") {
                    return confirm.title.clone();
                }
                if let Some(host) = confirm.title.strip_prefix("Sign in to ") {
                    return format!("Unlock to sign in to {host}");
                }
                if let Some(rest) = confirm.title.strip_prefix("Connect ") {
                    return format!("Unlock to connect {rest}");
                }
                return format!("Unlock to {}", confirm.title);
            }
            if let Some(host) = confirm.title.strip_prefix("Unlock to sign in to ") {
                return format!("Sign in to {host}");
            }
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
            locked: false,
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
            armed_at: None,
        }
    }

    /// Fixture for `ask-browser-fill`: an agent asks Deadbolt to fill a saved
    /// login on `example.com` in the user's browser without exposing the password.
    pub(crate) fn fixture_browser_fill() -> Ask {
        Ask {
            id: None,
            origin_device: None,
            remote: false,
            locked: false,
            deciding: None,
            error: None,
            candidates: Vec::new(),
            selected: 0,
            caller: "OpenCode".into(),
            purpose: "Verify staging deployment".into(),
            service: "Acme Work".into(),
            items: vec![AskPromptItem {
                title: "Acme Work".into(),
                field: "sign-in".into(),
            }],
            vault: String::new(),
            destination: "https://example.com".into(),
            carried: String::new(),
            command: String::new(),
            confirm: Some(AskConfirm {
                title: "Sign in to example.com".into(),
                note: "Fills in your browser · caller gets the signed-in tab, never the password."
                    .into(),
                allow: "Sign in".into(),
                username: Some("alex@acme.test".into()),
                saved_host: None,
                open_tab: Some("fixture-open-tab".into()),
            }),
            total: 60,
            left: 22,
            until: None,
            armed_at: None,
        }
    }

    /// Fixture for `ask-browser-fill-brand`: branded site (`stripe.com`) with
    /// Simple Icons mark, clean `www.`-stripped headline, account + username,
    /// and `Open tab` button.
    pub(crate) fn fixture_browser_fill_brand() -> Ask {
        Ask {
            caller: "OpenCode · unverified".into(),
            purpose: "Verify test-mode webhook delivery".into(),
            service: "Stripe Production".into(),
            items: vec![AskPromptItem {
                title: "Stripe Production".into(),
                field: "sign-in".into(),
            }],
            destination: "https://www.stripe.com".into(),
            confirm: Some(AskConfirm {
                title: "Sign in to stripe.com".into(),
                note: "Fills in your browser · caller gets the signed-in tab, never the password."
                    .into(),
                allow: "Sign in".into(),
                username: Some("alex@acme.test".into()),
                saved_host: None,
                open_tab: Some("fixture-stripe-tab".into()),
            }),
            left: 48,
            ..Self::fixture_browser_fill()
        }
    }

    /// Fixture for `ask-browser-fill-subdomain`: monogram fallback (`'A'`) plus
    /// sibling-subdomain `Saved for portal.acme-bank.test` callout.
    pub(crate) fn fixture_browser_fill_subdomain() -> Ask {
        Ask {
            caller: "OpenCode · unverified".into(),
            purpose: "Download monthly statement".into(),
            service: "Acme Personal".into(),
            items: vec![AskPromptItem {
                title: "Acme Personal".into(),
                field: "sign-in".into(),
            }],
            destination: "https://secure.acme-bank.test".into(),
            confirm: Some(AskConfirm {
                title: "Sign in to secure.acme-bank.test".into(),
                note: "Fills in your browser · caller gets the signed-in tab, never the password."
                    .into(),
                allow: "Sign in".into(),
                username: Some("alex@acme.test".into()),
                saved_host: Some("portal.acme-bank.test".into()),
                open_tab: Some("fixture-subdomain-tab".into()),
            }),
            left: 54,
            ..Self::fixture_browser_fill()
        }
    }

    /// Fixture for `ask-browser-fill-picker`: an agent asks to sign in to
    /// `example.com` when multiple saved password logins match, letting the
    /// person choose which login on the approval card without exposing
    /// candidate titles or usernames to the caller.
    pub(crate) fn fixture_browser_fill_picker() -> Ask {
        let cand = |idx: usize, title: &str, detail: &str, vault: &str| AskCandidate {
            target: ChosenTarget {
                vault: format!("v-{vault}"),
                item_id: format!("login-{idx}"),
                field: "sign-in".into(),
            },
            title: title.into(),
            vault_name: vault.into(),
            detail: detail.into(),
        };
        Ask {
            id: None,
            origin_device: None,
            remote: false,
            locked: false,
            deciding: None,
            error: None,
            candidates: vec![
                cand(0, "Acme Personal", "sam@personal.example", "Personal"),
                cand(1, "Acme Work", "sam@acme.example", "Work"),
            ],
            selected: 0,
            caller: "OpenCode".into(),
            purpose: "Verify staging deployment".into(),
            service: "example.com".into(),
            items: Vec::new(),
            vault: String::new(),
            destination: "https://example.com".into(),
            carried: String::new(),
            command: String::new(),
            confirm: Some(AskConfirm {
                title: "Sign in to example.com".into(),
                note: "Fills in your browser · caller gets the signed-in tab, never the password."
                    .into(),
                allow: "Sign in".into(),
                username: None,
                saved_host: None,
                open_tab: Some("fixture-picker-tab".into()),
            }),
            total: 60,
            left: 48,
            until: None,
            armed_at: None,
        }
    }

    /// Fixture for `ask-browser-enroll`: connecting a local browser profile once.
    pub(crate) fn fixture_browser_enroll() -> Ask {
        let label = "Brave Browser · profile 1a2b3c";
        Ask {
            id: None,
            origin_device: None,
            remote: false,
            locked: false,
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
                username: None,
                saved_host: None,
                open_tab: None,
            }),
            total: 60,
            left: 58,
            until: None,
            armed_at: None,
        }
    }

    /// Fixture for `ask-remote-exact`: an incoming cross-device exact request
    /// naming a resolved vault item and field.
    pub(crate) fn fixture_remote_exact() -> Ask {
        Ask {
            id: None,
            origin_device: Some("workstation".into()),
            remote: true,
            locked: false,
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
            armed_at: None,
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
            detail: String::new(),
        };
        Ask {
            id: None,
            origin_device: Some("devbox".into()),
            remote: true,
            locked: false,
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
            armed_at: None,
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

    /// Arms the `ARM_DELAY` clickjacking settle window on any active `Ask`.
    pub(crate) fn arm_ask(&mut self, tx: &mut Tx) {
        if let Some(ask) = &mut self.ask {
            ask.armed_at = Some(tx.clock() + ARM_DELAY);
            tx.wake_after(Duration::from_secs_f64(ARM_DELAY + 1e-3));
        }
    }

    fn focus_unfocused_ask(&mut self, tx: &mut Tx) {
        self.window_focused = true;
        if self.screen == Screen::Locked {
            self.passphrase.focused = true;
        }
        if let Some(windows) = &self.windows {
            windows.focus_panel();
        }
        self.arm_ask(tx);
        tx.instant();
    }

    /// Opens or updates the Quick Panel for an incoming live `Ask` prompt.
    pub fn summon_ask(&mut self, prompt: AskPrompt, tx: &mut Tx) {
        if self.closed_ask_id.as_deref() == Some(prompt.id.as_str()) {
            return;
        }
        // The panel update can run before the first poll after idle. Use the
        // arrival time, since self.clock still belongs to the previous poll.
        let now = tx.clock();
        if let Some(current) = &mut self.ask
            && current.id.as_deref() == Some(prompt.id.as_str())
        {
            let was_awaiting_unlock = current.awaiting_unlock_refresh();
            let until = current.until;
            let total = current.total;
            let left = current.left;
            let prev_selected = current.selected;
            let prev_deciding = current.deciding;
            let prev_error = current.error.take();
            let prev_armed = current.armed_at;
            let next = Ask::from_prompt(prompt, now);
            let target_changed = was_awaiting_unlock != next.awaiting_unlock_refresh()
                || current.service != next.service
                || current.vault != next.vault
                || current.items != next.items
                || current.candidates != next.candidates;
            *current = next;
            if !was_awaiting_unlock || current.awaiting_unlock_refresh() {
                current.until = until;
                current.total = total;
                current.left = left;
            }
            if !target_changed {
                current.armed_at = prev_armed;
            } else {
                tx.wake_after(Duration::from_secs_f64(ARM_DELAY + 1e-3));
            }
            current.deciding = prev_deciding;
            current.error = prev_error;
            if !current.candidates.is_empty() {
                current.selected = prev_selected.min(current.candidates.len() - 1);
            }
            if self.panel_phase() != Some(Phase::Open) {
                self.summon(tx);
                self.arm_ask(tx);
                if let Some(windows) = &self.windows {
                    windows.present_panel();
                }
            } else {
                tx.resize_window_instant((super::window::ASK_WINDOW_W, super::SIZE.1));
                tx.instant();
            }
            return;
        }
        self.cancel_pending_ask();
        self.ask = Some(Ask::from_prompt(prompt, now));
        tx.scroll_to_instant("ask-cand-scroll", 0.0, 0.0);
        tx.scroll_to_instant("ask-body-scroll", 0.0, 0.0);
        tx.wake_after(Duration::from_secs_f64(ARM_DELAY + 1e-3));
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

    /// Brings a pending `browser-fill` prompt's candidate browser tab forward
    /// without approving, deciding, or dismissing the card.
    pub(super) fn open_ask_tab(&mut self) {
        if self.panel_inert() || self.ask_verifying() {
            return;
        }
        let Some(request) = self
            .ask
            .as_ref()
            .and_then(|a| a.confirm.as_ref())
            .and_then(|c| c.open_tab.clone())
            .filter(|r| !r.is_empty())
        else {
            return;
        };
        self.daemon.send(Job::BrowserFillFocus { request });
    }

    /// Submits an unlock from a pending `ask-locked` card, enforcing focus-first
    /// on unfocused floating cards and `ARM_DELAY` on empty-passphrase quick unlock
    /// so a card popping up under the cursor cannot unseal `With this Mac`.
    pub(super) fn unlock_for_ask(&mut self, tx: &mut Tx) {
        if self.panel_inert() {
            return;
        }
        if !self.window_focused {
            self.focus_unfocused_ask(tx);
            return;
        }
        if self.passphrase.text.is_empty()
            && self
                .ask
                .as_ref()
                .is_some_and(|a| !a.allow_armed(self.clock))
        {
            return;
        }
        self.submit_unlock();
    }

    pub(super) fn decide_ask(&mut self, decision: AskDecision, tx: &mut Tx) {
        if self.panel_inert() || self.ask_verifying() {
            return;
        }
        let is_allow = matches!(decision, AskDecision::AllowOnce | AskDecision::AllowSession);
        if is_allow {
            if !self.window_focused {
                self.focus_unfocused_ask(tx);
                return;
            }
            if self
                .ask
                .as_ref()
                .is_some_and(|a| a.awaiting_unlock_refresh() || !a.allow_armed(self.clock))
            {
                return;
            }
        }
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
                    self.window_focused = true;
                    if let Some(windows) = &self.windows {
                        windows.focus_panel();
                    }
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
                self.unlock_for_ask(tx);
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
                    tx.scroll_into_view(format!("cand-{}", ask.selected));
                    tx.instant();
                }
            }
            Key::Down => {
                if let Some(ask) = &mut self.ask
                    && !ask.candidates.is_empty()
                {
                    ask.selected = (ask.selected + 1).min(ask.candidates.len() - 1);
                    ask.error = None;
                    tx.scroll_into_view(format!("cand-{}", ask.selected));
                    tx.instant();
                }
            }
            // A card that brokers nothing has no lease to give; ⌘⏎ / ⌃⏎ is a no-op there.
            Key::Enter if session_mod => {
                if self.ask.as_ref().is_some_and(|a| a.confirm.is_none()) {
                    self.decide_ask(AskDecision::AllowSession, tx);
                }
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
        let mut changed = false;
        if let Some(armed_at) = ask.armed_at {
            if now >= armed_at {
                ask.armed_at = None;
                changed = true;
            } else {
                tx.wake_after(Duration::from_secs_f64((armed_at - now) + 1e-3));
            }
        }
        let left = remaining.ceil() as u32;
        changed |= left != ask.left;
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
    fn password_cards_always_show_the_full_origin_and_offer_a_single_confirmation() {
        for action in ["create-login", "update-password"] {
            let mut ask = Ask::fixture_browser_fill();
            ask.items[0].field = action.into();
            assert_eq!(ask.kind(), AskKind::BrowserPassword);
            assert!(ask.needs_origin_row());
            assert!(ask.has_open_tab());
            assert!(ask.confirm.is_some() && ask.candidates.is_empty());
        }
    }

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

        // Standard `https://www.example.com` with `www.`-stripped headline needs no redundant Origin row,
        // whereas plain `http://www.example.com` or `https://www.example.com:8443` MUST surface Origin.
        ask.destination = "https://www.example.com".into();
        if let Some(c) = &mut ask.confirm {
            c.title = "Sign in to example.com".into();
        }
        assert!(!ask.needs_origin_row());
        assert_eq!(ask.site_monogram(), Some('E'));
        ask.destination = "http://www.example.com".into();
        assert!(ask.needs_origin_row());
        ask.destination = "https://www.example.com:8443".into();
        assert!(ask.needs_origin_row());

        // Monogram extracts the registrable site's first ASCII letter, falling back to None on IPs/punycode.
        ask.destination = "https://secure.chase.com".into();
        assert_eq!(ask.site_monogram(), Some('C'));
        ask.destination = "http://127.0.0.1:8080".into();
        assert_eq!(ask.site_monogram(), None);
        ask.destination = "https://xn--pple-43d.com".into();
        assert_eq!(ask.site_monogram(), None);

        // Truncated headline host must also surface the full Origin row.
        ask.destination = "https://sub.example.com".into();
        if let Some(c) = &mut ask.confirm {
            c.title = "Sign in to …example.com".into();
        }
        assert!(ask.needs_origin_row());
    }

    #[test]
    fn browser_connect_omits_this_computer_placeholder_destination() {
        let mut ask = Ask::fixture_browser_enroll();
        assert_eq!(ask.kind(), AskKind::BrowserConnect);
        assert!(!ask.needs_origin_row());
        assert_eq!(ask.browser_login_label(), None);
        assert_eq!(ask.caller_parts(), ("Brave Browser", false));

        ask.caller = "python3 · unverified".into();
        assert_eq!(ask.caller_parts(), ("python3", true));
    }

    #[test]
    fn origin_helpers_preserve_registrable_domain_punycode_and_flag_http_userinfo_fragment() {
        let mut ask = Ask::fixture_browser_fill();
        ask.destination = "http://example.com".into();
        assert!(ask.is_insecure_http());
        assert!(ask.needs_origin_row());

        // Userinfo and fragment always surface the Origin row.
        ask.destination = "https://admin@example.com".into();
        assert!(!ask.is_insecure_http());
        assert!(ask.needs_origin_row());
        ask.destination = "https://example.com#frag".into();
        assert!(ask.needs_origin_row());

        // IDN homographs normalize to ASCII punycode and force the Origin row.
        ask.destination = "https://аpple.com".into();
        if let Some(c) = &mut ask.confirm {
            c.title = "Sign in to xn--pple-43d.com".into();
        }
        assert!(ask.needs_origin_row());
        assert_eq!(ask.display_origin(), "https://xn--pple-43d.com");

        // Long attacker-controlled left subdomains head-elide so scheme, eTLD+1, and port stay visible.
        ask.destination =
            "https://accounts.google.com.login-verify-session-portal.attacker.example:8443".into();
        let shown = ask.display_origin();
        assert!(shown.starts_with("https://…"), "{shown}");
        assert!(shown.ends_with("attacker.example:8443"), "{shown}");
        assert!(!shown.contains("accounts.google.com"), "{shown}");
    }
}
