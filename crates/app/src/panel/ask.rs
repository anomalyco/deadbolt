//! An agent's Ask, in the quick panel's card: one scoped action (sign in to
//! one site in one tab, or use one credential for one command) that the
//! person allows or denies. The card says what would happen, who asked and
//! why; ⏎ allows it once, Esc denies it, and it lapses on its own.
//!
//! A prototype: the `ask-*` scenes draw it and its keys move it, but no
//! daemon request stands behind it yet, so an answer only closes the card.
//! Locked, the request waits above the unlock prompt.

use std::time::Duration;

use deadbolt_proto::daemon::{AskDecision, AskPrompt};
use rune::{El, Icon, Key, KeyEvent, Tx, col, el, icon, row, spacer, text};
use rune_kit::{Badge, Kit};

use super::item::NAME_W;
use super::view::{bar, enter_does, header, locked, rule};
use crate::daemon::Job;
use crate::model::{App, Screen};
use crate::vault::{FACT, ROW_GAP, ROW_H};
use crate::view::theme::{API, GLOBE, PANEL_HEADER, kind_icon};
use crate::view::{copy_line, hint, tnum};

/// How long an Ask waits for its answer.
pub const WAITS: u32 = 60;
/// The body's inset: its text starts where the header's icon does.
const INSET: f32 = 18.0;
/// A row's own inset, as the vault's rows have it.
const ROW_PX: f32 = 10.0;

pub struct Ask {
    /// The daemon's pending ask id (`None` for synthetic scenes).
    pub id: Option<String>,
    /// The program that asked, as the daemon checked it.
    pub caller: String,
    /// Why, in the agent's own words: shown quoted, as a claim.
    pub purpose: String,
    pub what: What,
    /// Whether the card also offers `⌘⏎ Allow 15m` for this broker route.
    pub allow_session: bool,
    /// The whole seconds left, as the footer shows them.
    pub left: u32,
    /// When it lapses, stamped from the first frame's clock after it arrives.
    until: Option<f64>,
}

pub enum What {
    /// Fill and submit one site's sign-in form in one browser tab.
    SignIn {
        site: String,
        browser: String,
        tab: u32,
        accounts: Vec<Account>,
        selected: usize,
    },
    /// Run one command with a placeholder for a credential, swapped for the
    /// real one only on requests to its destination.
    Broker {
        service: String,
        vault: String,
        destination: String,
        /// How the credential is sent ("Bearer header").
        carried: String,
        command: String,
    },
}

/// A login that fits the site.
pub struct Account {
    pub label: String,
    pub username: String,
    pub vault: String,
    /// What signing in with it fills ("Password + 2FA").
    pub fills: String,
}

impl Ask {
    pub fn new(caller: &str, purpose: &str, what: What) -> Ask {
        let allow_session = matches!(what, What::Broker { .. });
        Ask {
            id: None,
            caller: caller.into(),
            purpose: purpose.into(),
            what,
            allow_session,
            left: WAITS,
            until: None,
        }
    }

    pub fn from_prompt(prompt: AskPrompt) -> Ask {
        Ask {
            id: Some(prompt.id),
            caller: prompt.caller,
            purpose: prompt.purpose,
            what: What::Broker {
                service: prompt.service,
                vault: prompt.vault,
                destination: prompt.destination,
                carried: prompt.carried,
                command: prompt.command,
            },
            allow_session: prompt.allow_session,
            left: prompt.expires_secs.max(1),
            until: None,
        }
    }

    /// The request as a phrase: "sign in to github.com".
    fn phrase(&self) -> String {
        match &self.what {
            What::SignIn { site, .. } => format!("sign in to {site}"),
            What::Broker { service, .. } => format!("use {service}"),
        }
    }

    fn title(&self, locked: bool) -> String {
        let phrase = self.phrase();
        if locked {
            return format!("Unlock to {phrase}");
        }
        let mut letters = phrase.chars();
        match letters.next() {
            Some(first) => first.to_uppercase().chain(letters).collect(),
            None => phrase,
        }
    }

    /// Where it would act, for the header's badge.
    fn place(&self) -> String {
        match &self.what {
            What::SignIn { browser, tab, .. } => format!("{browser} · tab {tab}"),
            What::Broker { .. } => "Local broker".into(),
        }
    }

    fn glyph(&self) -> &'static Icon {
        match self.what {
            What::SignIn { .. } => &GLOBE,
            What::Broker { .. } => &API,
        }
    }

    /// What ⏎ does.
    fn allows(&self) -> &'static str {
        match self.what {
            What::SignIn { .. } => "Sign in",
            What::Broker { .. } => "Allow once",
        }
    }

    /// What allowing it gives the agent, plainly.
    fn note(&self) -> String {
        match &self.what {
            What::SignIn { browser, tab, .. } => format!(
                "Fills and submits in {browser} tab {tab}. The agent will hold the signed-in session."
            ),
            What::Broker { .. } => {
                "Injects a placeholder on localhost. The process never receives your key.".into()
            }
        }
    }

    /// The scenes' browser sign-in: two GitHub logins, the personal one selected.
    pub(crate) fn fixture_sign_in() -> Ask {
        let account = |username: &str, vault: &str| Account {
            label: "GitHub".into(),
            username: username.into(),
            vault: vault.into(),
            fills: "Password + 2FA".into(),
        };
        Ask {
            left: 58,
            ..Ask::new(
                "OpenCode",
                "Check CI logs on PR #3318",
                What::SignIn {
                    site: "github.com".into(),
                    browser: "Brave".into(),
                    tab: 14,
                    accounts: vec![
                        account("kit@personal.me", "personal"),
                        account("kit@anomaly.co", "work"),
                    ],
                    selected: 0,
                },
            )
        }
    }

    /// The scenes' brokered API key for one command.
    pub(crate) fn fixture_broker() -> Ask {
        Ask {
            left: 58,
            ..Ask::new(
                "OpenCode",
                "Run changelog eval",
                What::Broker {
                    service: "OpenAI API".into(),
                    vault: "AI".into(),
                    destination: "api.openai.com/v1".into(),
                    carried: "Bearer header".into(),
                    command: "python eval.py".into(),
                },
            )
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

    /// The card's keys while an Ask shows. Over the vault it takes them all:
    /// ↑↓ pick the account, ⏎ allows, Esc denies. Locked, the unlock prompt
    /// keeps its own keys and only Esc is the Ask's.
    /// Opens or updates the Quick Panel for an incoming live `Ask` prompt.
    pub(crate) fn summon_ask(&mut self, prompt: AskPrompt, tx: &mut Tx) {
        if let Some(current) = &mut self.ask
            && current.id.as_deref() == Some(prompt.id.as_str())
        {
            let until = current.until;
            let left = current.left;
            *current = Ask::from_prompt(prompt);
            current.until = until;
            current.left = left;
            tx.instant();
            return;
        }
        self.deny_pending_ask();
        self.ask = Some(Ask::from_prompt(prompt));
        self.summon(tx);
    }

    /// Dismisses the card when the daemon reports `id` ended on its own.
    pub(crate) fn dismiss_ask(&mut self, id: &str, tx: &mut Tx) {
        if self.ask.as_ref().and_then(|a| a.id.as_deref()) == Some(id) {
            self.ask = None;
            self.dismiss(tx);
        }
    }

    /// Clears any prototype/stale ask before opening the normal Quick Panel.
    pub(crate) fn clear_ask_without_reply(&mut self) {
        self.deny_pending_ask();
    }

    /// Sends `Deny` to the daemon if a live Ask was closed without a decision.
    pub(crate) fn deny_pending_ask(&mut self) {
        if let Some(id) = self.ask.take().and_then(|a| a.id) {
            self.daemon.send(Job::AskDecide {
                id,
                decision: AskDecision::Deny,
            });
        }
    }

    fn decide_ask(&mut self, decision: AskDecision, tx: &mut Tx) {
        if let Some(id) = self.ask.as_mut().and_then(|a| a.id.take()) {
            self.daemon.send(Job::AskDecide { id, decision });
        }
        self.dismiss(tx);
    }

    /// The card's keys while an Ask shows. Over the vault it takes them all:
    /// ↑↓ pick the account, ⏎ allows once, ⌘⏎ allows 15m (broker), Esc denies.
    /// Locked, the unlock prompt keeps its own keys and only Esc is the Ask's.
    pub(crate) fn ask_key(&mut self, ev: &KeyEvent, tx: &mut Tx) -> Option<bool> {
        let allow_session = {
            let ask = self.shown_ask()?;
            ask.allow_session && matches!(ask.what, What::Broker { .. })
        };
        if self.panel_inert() {
            return None;
        }
        if self.screen == Screen::Locked {
            return (ev.key == Key::Escape).then(|| {
                self.decide_ask(AskDecision::Deny, tx);
                true
            });
        }
        let session_mod = if cfg!(target_os = "macos") {
            ev.mods.cmd
        } else {
            ev.mods.ctrl
        };
        match ev.key {
            Key::Up => self.step_account(-1, tx),
            Key::Down => self.step_account(1, tx),
            Key::Enter if session_mod && allow_session => {
                self.decide_ask(AskDecision::AllowSession, tx);
            }
            Key::Enter => self.decide_ask(AskDecision::AllowOnce, tx),
            Key::Escape => self.decide_ask(AskDecision::Deny, tx),
            _ => {}
        }
        Some(true)
    }

    fn step_account(&mut self, by: isize, tx: &mut Tx) {
        if let Some(Ask {
            what: What::SignIn {
                accounts, selected, ..
            },
            ..
        }) = &mut self.ask
        {
            let last = accounts.len().saturating_sub(1);
            *selected = selected.saturating_add_signed(by).min(last);
            tx.instant();
        }
    }

    fn pick_account(&mut self, at: usize, tx: &mut Tx) {
        if let Some(Ask {
            what: What::SignIn {
                accounts, selected, ..
            },
            ..
        }) = &mut self.ask
            && at < accounts.len()
        {
            *selected = at;
            tx.instant();
        }
    }

    /// Counts the Ask down a second at a time; at its end it's denied, as
    /// Esc denies it. True when the footer's seconds change.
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
            self.decide_ask(AskDecision::Deny, tx);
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
    let glyph = if waiting { k.glyph.lock } else { ask.glyph() };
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
        .child(Badge::new(ask.place()).build(k).key("place"));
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
            .child(about(k, ask))
            .child(rule("rule-ask", k))
            .child(facts("who", who(k, ask)))
            .child(
                text(ask.note())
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

/// What allowing it would act on: the accounts to pick from, or the
/// credential, where it goes and the command that uses it.
fn about(k: &Kit, ask: &Ask) -> El {
    match &ask.what {
        What::SignIn {
            accounts, selected, ..
        } => col()
            .key("accounts")
            .role("listbox")
            .label("Accounts")
            .w_full()
            .gap(ROW_GAP)
            .padding(INSET - ROW_PX)
            .children(
                accounts
                    .iter()
                    .enumerate()
                    .map(|(i, account)| account_row(k, account, i, i == *selected)),
            ),
        What::Broker {
            vault,
            destination,
            carried,
            command,
            ..
        } => facts(
            "what",
            vec![
                fact(k, "Vault", plain(k, vault)),
                fact(
                    k,
                    "Destination",
                    row()
                        .gap(8.0)
                        .center_y()
                        .child(plain(k, destination))
                        .child(
                            text(carried.clone())
                                .font(k.ty.text_small)
                                .color(k.c.text_faint),
                        ),
                ),
                fact(
                    k,
                    "Command",
                    text(command.clone()).font(k.ty.mono).color(k.c.text_base),
                ),
            ],
        ),
    }
}

/// What ⏎ does, then the Ask's other keys and the seconds it has left.
pub(super) fn footer(s: &App, k: &Kit, ask: &Ask) -> El {
    let waiting = s.screen == Screen::Locked;
    let does = if waiting { enter_does(s) } else { ask.allows() };
    let mut foot = bar()
        .child(copy_line(k, "footer-line", None, does, false))
        .child(spacer());
    if !waiting {
        match &ask.what {
            What::SignIn { accounts, .. } if accounts.len() > 1 => {
                foot = foot.child(hint(k, "h-switch", &["↑", "↓"], "Switch account"));
            }
            What::Broker { .. } if ask.allow_session => {
                let keys: &[&str] = if cfg!(target_os = "macos") {
                    &["⌘", "↵"]
                } else {
                    &["ctrl", "↵"]
                };
                foot = foot.child(hint(k, "h-session", keys, "Allow 15m"));
            }
            _ => {}
        }
    }
    foot.child(hint(k, "h-deny", &["esc"], "Deny")).child(
        text(format!("{}s", ask.left))
            .key("left")
            .font(tnum(k.ty.small))
            .color(k.c.text_faint)
            .ml(6.0),
    )
}

/// Who asked and why.
fn who(k: &Kit, ask: &Ask) -> Vec<El> {
    vec![
        fact(k, "Asked by", plain(k, &ask.caller)),
        fact(
            k,
            "Purpose",
            text(format!("“{}”", ask.purpose))
                .font(k.ty.text_small)
                .color(k.c.text_muted),
        ),
    ]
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

fn fact(k: &Kit, name: &str, value: El) -> El {
    row()
        .key(format!("fact-{name}"))
        .w_full()
        .h(32.0)
        .gap(8.0)
        .center_y()
        .child(
            text(name.to_owned())
                .key("name")
                .font(k.ty.text_small)
                .color(k.c.text_faint)
                .w(NAME_W)
                .truncate(),
        )
        .child(value.key("value").grow(1.0).shrink().min_w(0.0))
}

/// An account as the vault lists an item: its kind's glyph, its label (with
/// the vault it's in) over its username, then what signing in fills.
fn account_row(k: &Kit, account: &Account, i: usize, on: bool) -> El {
    let lines = col()
        .key("lines")
        .gap(1.0)
        .grow(1.0)
        .shrink()
        .min_w(0.0)
        .child(
            row()
                .key("title-row")
                .w_full()
                .gap(7.0)
                .center_y()
                .child(
                    text(account.label.clone())
                        .key("label")
                        .font(k.ty.ui)
                        .color(if on { k.c.text_strong } else { k.c.text_base })
                        .shrink()
                        .min_w(0.0)
                        .truncate(),
                )
                .child(Badge::new(account.vault.clone()).build(k).key("vault")),
        )
        .child(
            text(account.username.clone())
                .key("subtitle")
                .font(FACT)
                .color(k.c.text_faint)
                .truncate(),
        );
    row()
        .key(format!("account-{i}"))
        .role("option")
        .label(format!(
            "{}, {} · {} · {}",
            account.label, account.username, account.vault, account.fills
        ))
        .w_full()
        .h(ROW_H)
        .px(ROW_PX)
        .gap(10.0)
        .center_y()
        .focusable(false)
        .focus_selected(on)
        .children(on.then(|| {
            el().key("highlight")
                .pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0))
                .radius(8.0)
                .continuous_corners()
                .fill(k.c.pressed)
        }))
        .child(icon(kind_icon("login"), 16.0).key("icon").color(if on {
            k.c.icon_base
        } else {
            k.c.icon_muted
        }))
        .child(lines)
        .child(
            text(account.fills.clone())
                .key("fills")
                .font(k.ty.small)
                .color(k.c.text_faint),
        )
        .on_press_tx(move |s: &mut App, tx| s.pick_account(i, tx))
}
