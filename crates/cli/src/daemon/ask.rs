//! Agent- and script-requested credential use (`deadbolt ask`):
//!
//! - One active prompt at a time (identical asks coalesce; distinct concurrent
//!   asks fail fast with `ErrorCode::Busy`).
//! - 60-second timeout; 60-second silent cooldown on explicit `Deny` (never on
//!   `Cancel` / click-away / timeout).
//! - Vault-as-profile (`auto_approve_vaults` in `config.toml`) brokers silently
//!   while unlocked, still never revealing values and still writing Activity.
//! - `⌘⏎ Allow 15m` caches an in-memory lease keyed by caller session, daemon
//!   session epoch, and daemon-computed canonical scope + resolved item ids,
//!   wiped immediately when Deadbolt locks.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use deadbolt_engine::secrets::{find, named, reference_of};
use tokio::sync::watch;
use tokio::time::Instant;

use super::connection::Conversation;
use super::{Daemon, ErrorCode, fail};
use crate::config::Config;
use crate::lock;
use crate::protocol::{
    AskBroker, AskDecision, AskPrompt, CallerClass, CallerInfo, Check, Reference, Reply,
    ResolvedSecret, Verify,
};

/// How long an `Ask` waits for the person to answer.
pub const ASK_TIMEOUT: Duration = Duration::from_secs(60);
/// Silent cooldown for the same canonical scope after an explicit `Deny`.
pub const DENY_COOLDOWN: Duration = Duration::from_secs(60);
/// Lifetime of an in-memory `⌘⏎ Allow 15m` broker session lease (wiped on lock).
pub const SESSION_LEASE: Duration = Duration::from_secs(15 * 60);
/// Maximum references one `ask` may name.
const MAX_REFS: usize = 32;
/// Maximum displayed length of an untrusted `purpose` string.
const MAX_PURPOSE_CHARS: usize = 140;
/// How long to wait for a newly spawned `deadbolt-ui --ask-host` to attach.
const APP_ATTACH_WAIT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct AskKey {
    caller: String,
    scope: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ResolvedTarget {
    vault: String,
    item_id: String,
    field: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LeaseEntry {
    until: Instant,
    epoch: u64,
    targets: Vec<ResolvedTarget>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Decided(AskDecision),
    AutoApproved,
    Cancelled,
}

/// How an ask ended, with the item targets its card named when it did. The
/// two travel together to every coalesced waiter: the entry they were kept
/// in is gone by the time a waiter wakes, and each one's answer is checked
/// against the card that was approved, whichever waiter resolved it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Settled {
    outcome: Outcome,
    targets: Option<Vec<ResolvedTarget>>,
}

impl Settled {
    /// An ask that ended with nobody deciding it: its waiter stopped waiting.
    const CANCELLED: Self = Self {
        outcome: Outcome::Cancelled,
        targets: None,
    };
}

struct ActiveAsk {
    id: String,
    key: AskKey,
    /// Set while the active ask is waiting on a locked vault; flipped to false
    /// once any waiter refreshes the card after unlock.
    locked_start: bool,
    /// Item targets resolved at prompt time (present when unlocked at prompt or
    /// after unlock refresh), verified again after approval to stop title
    /// retargeting TOCTOU.
    targets: Option<Vec<ResolvedTarget>>,
    tx: watch::Sender<Option<Settled>>,
    rx: watch::Receiver<Option<Settled>>,
    waiters: usize,
}

impl ActiveAsk {
    /// Ends the ask for every waiter, handing each the card's targets.
    fn settle(self, outcome: Outcome) {
        self.tx.send_replace(Some(Settled {
            outcome,
            targets: self.targets,
        }));
    }
}

#[derive(Default)]
struct AskState {
    active: Option<ActiveAsk>,
    denied_until: HashMap<String, Instant>,
    leases: HashMap<AskKey, LeaseEntry>,
}

/// Coordinates pending `Ask` prompts, deny cooldowns, and RAM-only 15m leases.
pub(super) struct AskHub {
    state: Mutex<AskState>,
    /// Monotonic unlock counter: never drops an unlock that lands while waiting
    /// for `deadbolt-ui --ask-host` to attach.
    unlocked: watch::Sender<u64>,
}

impl Default for AskHub {
    fn default() -> Self {
        Self {
            state: Mutex::default(),
            unlocked: watch::channel(0).0,
        }
    }
}

impl AskHub {
    /// Wipes all 15-minute session leases and cancels any active unlocked ask
    /// when the daemon locks, returning its id if a card should be cleared.
    pub fn on_locked(&self) -> Option<String> {
        let mut state = lock(&self.state);
        state.leases.clear();
        let active = state.active.take()?;
        let id = active.id.clone();
        active.settle(Outcome::Cancelled);
        Some(id)
    }

    /// Wakes any `Ask` waiting on a locked vault so it can re-evaluate with
    /// real vault/item metadata (or auto-approve if in an auto-approve vault).
    pub fn on_unlocked(&self) {
        self.unlocked.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// Cancels any active prompt during daemon shutdown.
    pub fn cancel_active(&self) -> Option<String> {
        let mut state = lock(&self.state);
        let active = state.active.take()?;
        let id = active.id.clone();
        active.settle(Outcome::Cancelled);
        Some(id)
    }

    fn is_cooling_down(&self, scope: &str, now: Instant) -> bool {
        let mut state = lock(&self.state);
        state.denied_until.retain(|_, until| *until > now);
        state.denied_until.contains_key(scope)
    }

    fn note_denied(&self, scope: &str, now: Instant) {
        let mut state = lock(&self.state);
        state
            .denied_until
            .insert(scope.to_string(), now + DENY_COOLDOWN);
    }

    fn has_live_lease(
        &self,
        key: &AskKey,
        epoch: u64,
        targets: &[ResolvedTarget],
        now: Instant,
    ) -> bool {
        let mut state = lock(&self.state);
        state.leases.retain(|_, entry| entry.until > now);
        state
            .leases
            .get(key)
            .is_some_and(|entry| entry.epoch == epoch && entry.targets == targets)
    }

    fn grant_lease(&self, key: AskKey, epoch: u64, targets: Vec<ResolvedTarget>, now: Instant) {
        let mut state = lock(&self.state);
        state.leases.insert(
            key,
            LeaseEntry {
                until: now + SESSION_LEASE,
                epoch,
                targets,
            },
        );
    }

    /// Claims the active ask slot, or coalesces onto an identical pending ask.
    /// Returns `Ok((id, rx, is_leader))` or `Err(Busy)`.
    fn enter(
        &self,
        key: AskKey,
        locked_start: bool,
        targets: Option<Vec<ResolvedTarget>>,
    ) -> Result<(String, watch::Receiver<Option<Settled>>, bool)> {
        let mut state = lock(&self.state);
        if let Some(active) = state.active.as_mut() {
            if active.key == key {
                active.waiters += 1;
                return Ok((active.id.clone(), active.rx.clone(), false));
            }
            return Err(fail(
                ErrorCode::Busy,
                "another approval prompt is already open; wait up to a minute and retry",
            ));
        }
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).map_err(|e| anyhow!("generating ask id: {e}"))?;
        let id = deadbolt_engine::hex(&bytes);
        let (tx, rx) = watch::channel(None);
        state.active = Some(ActiveAsk {
            id: id.clone(),
            key,
            locked_start,
            targets,
            tx,
            rx: rx.clone(),
            waiters: 1,
        });
        Ok((id, rx, true))
    }

    /// Claims the one-time locked->unlocked refresh for `id`, returning `true`
    /// only for the first waiter to transition it.
    fn take_unlock_refresh(&self, id: &str, targets: Vec<ResolvedTarget>) -> bool {
        let mut state = lock(&self.state);
        let Some(active) = state.active.as_mut() else {
            return false;
        };
        if active.id != id || !active.locked_start {
            return false;
        }
        active.locked_start = false;
        active.targets = Some(targets);
        true
    }

    fn is_locked_start(&self, id: &str) -> bool {
        lock(&self.state)
            .active
            .as_ref()
            .is_some_and(|a| a.id == id && a.locked_start)
    }

    fn decide(&self, id: &str, outcome: Outcome) -> bool {
        let mut state = lock(&self.state);
        if state.active.as_ref().is_some_and(|a| a.id == id) {
            if let Some(active) = state.active.take() {
                active.settle(outcome);
            }
            return true;
        }
        false
    }

    fn leave(&self, id: &str) -> bool {
        let mut state = lock(&self.state);
        let Some(active) = state.active.as_mut() else {
            return false;
        };
        if active.id != id {
            return false;
        }
        active.waiters = active.waiters.saturating_sub(1);
        if active.waiters == 0 {
            if let Some(done) = state.active.take() {
                done.settle(Outcome::Cancelled);
            }
            return true;
        }
        false
    }
}

struct AskGuard<'a> {
    daemon: &'a Daemon,
    id: String,
}

impl Drop for AskGuard<'_> {
    fn drop(&mut self) {
        if self.daemon.ask.leave(&self.id) {
            self.daemon.watchers.clear_ask(self.id.clone());
        }
    }
}

/// Whether `caller` may watch as the desktop app and decide pending `Ask`s.
/// - Browser hosts and AutoFill extensions never qualify.
/// - `CallerClass::App` (signed macOS bundle) always qualifies.
/// - Debug/test builds allow local dev/integration binaries.
/// - Release macOS (`Check::Signature` / `Check::None`) requires `CallerClass::App`.
/// - Release Linux (`Check::Unverified`) matches `deadbolt-ui` / `Deadbolt`.
pub(super) fn may_decide_ask(caller: &CallerInfo) -> bool {
    if matches!(
        caller.class,
        CallerClass::BrowserHost | CallerClass::AutoFill
    ) {
        return false;
    }
    if caller.class == CallerClass::App {
        return true;
    }
    if cfg!(any(test, debug_assertions)) {
        return true;
    }
    match caller.check {
        Check::Signature | Check::None => false,
        Check::Unverified => caller
            .program
            .as_deref()
            .and_then(|p| Path::new(p).file_name())
            .and_then(|n| n.to_str())
            .is_some_and(|name| name == "deadbolt-ui" || name == "Deadbolt"),
    }
}

fn is_wrapper_process(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "deadbolt" | "sh" | "zsh" | "bash" | "dash" | "fish" | "nu" | "env"
    )
}

fn is_system_root(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "launchd" | "systemd" | "init" | "login" | "sshd" | "sshd-session"
    )
}

/// Extracts the macOS `.app` bundle name from an executable path when present
/// (e.g. `/Applications/Ghostty.app/Contents/MacOS/ghostty` -> `Ghostty`).
fn app_bundle_name(path: &str) -> Option<&str> {
    path.split('/').find_map(|seg| seg.strip_suffix(".app"))
}

/// Human-readable caller label for the Quick Panel card: since the direct peer
/// is always the `deadbolt` CLI binary, walk kernel-reported ancestry past
/// `deadbolt` and transient wrapper shells to name the actual app or agent
/// (e.g. `OpenCode`, `Ghostty`, `Cursor`), preserving `· unverified` on Linux.
fn caller_display(caller: &CallerInfo) -> String {
    let primary = caller
        .ancestry
        .iter()
        .find(|a| !is_wrapper_process(&a.name) && !is_system_root(&a.name))
        .or_else(|| {
            caller
                .ancestry
                .iter()
                .find(|a| !a.name.eq_ignore_ascii_case("deadbolt") && !is_system_root(&a.name))
        });
    let raw = match primary {
        Some(a) => {
            if let Some(bundle) = a.path.as_deref().and_then(app_bundle_name) {
                bundle.to_string()
            } else {
                let lower = a.name.to_ascii_lowercase();
                if lower == "opencode-cli" || lower == "opencode" {
                    "OpenCode".to_string()
                } else {
                    a.name.clone()
                }
            }
        }
        None => caller.label.clone(),
    };
    let base = clean_text(&raw, 64, "Local process");
    if caller.check == Check::Unverified && !base.contains("unverified") {
        format!("{base} · unverified")
    } else {
        base
    }
}

/// Stable session key for coalescing and 15-minute in-memory leases: skips
/// transient wrapper shells (`deadbolt`, `sh`, `zsh`, `bash`) so consecutive
/// shell invocations from the same session share a lease, while separating
/// headless processes without a TTY by their non-shell ancestor PID.
fn caller_session_key(caller: &CallerInfo) -> String {
    let anchor = caller
        .ancestry
        .iter()
        .find(|a| !is_wrapper_process(&a.name) && !is_system_root(&a.name));
    match (anchor, &caller.tty) {
        (Some(a), Some(tty)) => format!("{}|{tty}", a.path.as_deref().unwrap_or(&a.name)),
        (Some(a), None) => format!("{}|pid:{}", a.path.as_deref().unwrap_or(&a.name), a.pid),
        (None, Some(tty)) => format!("{}|{tty}", caller.label),
        (None, None) => format!("{}|pid:{:?}", caller.label, caller.pid),
    }
}

/// Computes a daemon-owned canonical scope digest from validated references,
/// destination, and carried header so a caller cannot spoof leases, coalescing,
/// or cooldowns.
fn canonical_scope(parsed: &[Reference], destination: &str, carried: &str) -> String {
    let mut canonical_refs: Vec<String> = parsed.iter().map(ToString::to_string).collect();
    canonical_refs.sort();
    canonical_refs.dedup();
    let mut hasher = blake3::Hasher::new();
    hasher.update(destination.as_bytes());
    hasher.update(b"\0");
    hasher.update(carried.as_bytes());
    for r in &canonical_refs {
        hasher.update(b"\0");
        hasher.update(r.as_bytes());
    }
    hasher.finalize().to_hex().to_string()
}

/// True for Unicode control and invisible bidi/format characters that could
/// spoof or rearrange text on the confirmation card.
fn is_unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{FEFF}'
        )
}

fn clean_text(raw: &str, max_chars: usize, fallback: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if is_unsafe_char(c) { ' ' } else { c })
        .collect();
    let trimmed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if trimmed.is_empty() {
        return fallback.into();
    }
    trimmed.chars().take(max_chars).collect()
}

fn locked_service_label(parsed: &[Reference]) -> String {
    let mut names: Vec<String> = Vec::new();
    for r in parsed {
        let name = clean_text(&r.item, 80, "credential");
        if !names.contains(&name) {
            names.push(name);
        }
    }
    match names.as_slice() {
        [] => "credential".into(),
        [one] => one.clone(),
        [first, ..] => format!("{first} ({} items)", names.len()),
    }
}

struct ResolvedBroker {
    secrets: Vec<ResolvedSecret>,
    targets: Vec<ResolvedTarget>,
    service: String,
    vault: String,
    auto_approved: bool,
    session_epoch: u64,
}

impl Daemon {
    /// Resolves `refs` against an unlocked session, capturing `session.epoch`,
    /// resolved item UUIDs, and whether every vault is in `auto_approve_vaults`.
    fn inspect_broker_refs(&self, parsed: &[Reference]) -> Result<ResolvedBroker> {
        let config = Config::load(&self.paths.config).unwrap_or_default();
        self.with(|s| {
            let now = crate::config::wall_clock();
            let session_epoch = s.epoch;
            let mut secrets = Vec::with_capacity(parsed.len());
            let mut targets = Vec::with_capacity(parsed.len());
            let mut all_auto = true;
            let mut vault_names = Vec::new();
            let mut titles = Vec::new();
            for r in parsed {
                let found = find(s, r, now)?;
                if found.file {
                    return Err(fail(
                        ErrorCode::Failed,
                        format!(
                            "{} is a file and cannot be sent through a broker route ({})",
                            named(&found),
                            reference_of(&found)
                        ),
                    ));
                }
                let vault_id = s
                    .vaults
                    .values()
                    .find(|v| v.name() == found.vault)
                    .map(|v| v.id().to_string())
                    .unwrap_or_default();
                if !config.is_auto_approve_vault(&vault_id, &found.vault) {
                    all_auto = false;
                }
                if !vault_names.contains(&found.vault) {
                    vault_names.push(found.vault.clone());
                }
                if !titles.contains(&found.title) {
                    titles.push(found.title.clone());
                }
                targets.push(ResolvedTarget {
                    vault: found.vault.clone(),
                    item_id: found.item.clone(),
                    field: found.field.clone(),
                });
                secrets.push(found);
            }
            let raw_service = if titles.len() == 1 {
                titles[0].clone()
            } else {
                format!("{} ({} items)", titles[0], titles.len())
            };
            let service = clean_text(&raw_service, 80, "credential");
            let vault = clean_text(&vault_names.join(", "), 80, "");
            Ok(ResolvedBroker {
                secrets,
                targets,
                service,
                vault,
                auto_approved: all_auto,
                session_epoch,
            })
        })
    }

    /// Re-resolves `parsed` after approval and aborts if any item was renamed
    /// or swapped between prompt time and decision time. `expected` is what
    /// the approved card named; an approval of a card that named no items
    /// (it was never resolved) approves none, and fails the same way.
    fn resolve_verified(
        &self,
        parsed: &[Reference],
        expected: Option<&[ResolvedTarget]>,
    ) -> Result<ResolvedBroker> {
        let fresh = self.inspect_broker_refs(parsed)?;
        if expected != Some(fresh.targets.as_slice()) {
            return Err(fail(
                ErrorCode::Cancelled,
                "item changed while waiting for approval; ask again",
            ));
        }
        Ok(fresh)
    }

    pub(super) async fn ask(
        self: Arc<Self>,
        caller: &CallerInfo,
        conv: &Conversation,
        broker: AskBroker,
        purpose: String,
    ) -> Result<Reply> {
        if matches!(
            caller.class,
            CallerClass::BrowserHost | CallerClass::AutoFill
        ) {
            return Err(fail(
                ErrorCode::Forbidden,
                "this caller cannot request broker approvals",
            ));
        }
        if broker.refs.is_empty() {
            bail!("ask needs at least one reference");
        }
        if broker.refs.len() > MAX_REFS {
            bail!("at most {MAX_REFS} references per ask");
        }
        let parsed = broker
            .refs
            .iter()
            .map(|r| Reference::parse(r).map_err(|e| anyhow!(e)))
            .collect::<Result<Vec<Reference>>>()?;
        let destination = clean_text(&broker.destination, 160, "local broker");
        let carried = clean_text(&broker.carried, 64, "Bearer header");
        let command = clean_text(&broker.command, 160, "command");
        let purpose = clean_text(&purpose, MAX_PURPOSE_CHARS, "");
        let caller_name = caller_display(caller);
        let session_key = caller_session_key(caller);
        let scope = canonical_scope(&parsed, &destination, &carried);
        let key = AskKey {
            caller: session_key,
            scope: scope.clone(),
        };
        let now = Instant::now();

        if self.ask.is_cooling_down(&scope, now) {
            return Err(fail(
                ErrorCode::Denied,
                "denied recently; wait a minute before asking again",
            ));
        }

        // Subscribe to unlock counter BEFORE inspecting the vault so an unlock
        // landing during app launch can never be missed.
        let mut unlocked_rx = self.ask.unlocked.subscribe();
        let mut seen_unlock = *unlocked_rx.borrow_and_update();

        // Fast path while unlocked: check vault-as-profile or live 15m RAM lease.
        let initial = match self.inspect_broker_refs(&parsed) {
            Ok(info) => {
                if info.auto_approved {
                    return Ok(Reply::Asked {
                        secrets: info.secrets,
                        auto_approved: true,
                    });
                }
                if self
                    .ask
                    .has_live_lease(&key, info.session_epoch, &info.targets, now)
                {
                    return Ok(Reply::Asked {
                        secrets: info.secrets,
                        auto_approved: false,
                    });
                }
                Some(info)
            }
            Err(error) if crate::client::code(&error) == Some(ErrorCode::Locked) => None,
            Err(error) => return Err(error),
        };

        let (id, mut rx, is_leader) = self.ask.enter(
            key.clone(),
            initial.is_none(),
            initial.as_ref().map(|i| i.targets.clone()),
        )?;
        let _guard = AskGuard {
            daemon: &self,
            id: id.clone(),
        };

        let make_prompt = |service: String, vault: String| AskPrompt {
            id: id.clone(),
            caller: caller_name.clone(),
            purpose: purpose.clone(),
            service,
            vault,
            destination: destination.clone(),
            carried: carried.clone(),
            command: command.clone(),
            expires_secs: ASK_TIMEOUT.as_secs() as u32,
        };

        if is_leader {
            let prompt = match &initial {
                Some(info) => make_prompt(info.service.clone(), info.vault.clone()),
                None => make_prompt(locked_service_label(&parsed), String::new()),
            };
            let mut delivered = self.watchers.send_ask(prompt.clone());
            if !delivered && !cfg!(test) {
                let should_wait = if self.watchers.try_reserve_app_start() {
                    crate::app::spawn_ask_host()
                } else {
                    true
                };
                if should_wait && self.watchers.wait_for_app(APP_ATTACH_WAIT).await {
                    delivered = self.watchers.send_ask(prompt);
                }
            }
            if !delivered {
                // Headless fallback: if Touch ID can verify on macOS while unlocked,
                // prompt directly via LocalAuthentication; otherwise fail closed.
                let verified = match &initial {
                    Some(info) if self.biometric_status().is_available() => {
                        let reason = format!(
                            "allow {caller_name} to broker {} for {destination}",
                            info.service
                        );
                        match self
                            .verify_user(conv, Verify::Required, &reason, None)
                            .await
                        {
                            Ok(true) => Ok(()),
                            Ok(false) => {
                                Err(fail(ErrorCode::Cancelled, "verification did not complete"))
                            }
                            Err(error) => Err(error),
                        }
                    }
                    _ => Err(fail(
                        ErrorCode::InteractionRequired,
                        "Deadbolt's desktop app isn't running to approve this request; start Deadbolt or configure auto_approve_vaults in config.toml",
                    )),
                };
                // Touch ID stood in for the card, so its answer settles the
                // ask for every waiter before any of them reads the vault:
                // each, this one too, takes its answer from the wait below.
                let outcome = match &verified {
                    Ok(()) => Outcome::Decided(AskDecision::AllowOnce),
                    Err(_) => Outcome::Cancelled,
                };
                if self.ask.decide(&id, outcome) {
                    self.watchers.clear_ask(id.clone());
                }
                verified?;
            }
        }

        let deadline = Instant::now() + ASK_TIMEOUT;
        let mut stopping = self.stopping.subscribe();

        // How the ask ended, with the targets its card named: from whichever
        // waiter resolved it, and the only targets an answer is checked
        // against. A waiter that joined a locked ask has none of its own.
        let settled = loop {
            if let Some(settled) = rx.borrow_and_update().clone() {
                break settled;
            }
            // If an unlock already landed (including during wait_for_app),
            // refresh the locked card immediately.
            let current_unlock = *unlocked_rx.borrow_and_update();
            if self.ask.is_locked_start(&id) && current_unlock != seen_unlock {
                seen_unlock = current_unlock;
                match self.inspect_broker_refs(&parsed) {
                    Ok(info) => {
                        if self.ask.take_unlock_refresh(&id, info.targets.clone()) {
                            // Already allowed, without a card: settled here,
                            // and read back with every other waiter next turn.
                            let allowed = if info.auto_approved {
                                Some(Outcome::AutoApproved)
                            } else if self.ask.has_live_lease(
                                &key,
                                info.session_epoch,
                                &info.targets,
                                Instant::now(),
                            ) {
                                Some(Outcome::Decided(AskDecision::AllowOnce))
                            } else {
                                None
                            };
                            match allowed {
                                Some(outcome) => {
                                    if self.ask.decide(&id, outcome) {
                                        self.watchers.clear_ask(id.clone());
                                    }
                                }
                                None => {
                                    self.watchers
                                        .send_ask(make_prompt(info.service, info.vault));
                                }
                            }
                        }
                    }
                    Err(error) if crate::client::code(&error) == Some(ErrorCode::Locked) => {}
                    Err(error) => {
                        self.ask.decide(&id, Outcome::Cancelled);
                        self.watchers.clear_ask(id.clone());
                        return Err(error);
                    }
                }
                continue;
            }

            let check_unlock = self.ask.is_locked_start(&id);
            tokio::select! {
                changed = rx.changed() => {
                    if changed.is_err() {
                        break Settled::CANCELLED;
                    }
                }
                res = unlocked_rx.changed(), if check_unlock => {
                    if res.is_err() {
                        break Settled::CANCELLED;
                    }
                }
                () = conv.closed() => {
                    return Err(fail(ErrorCode::Cancelled, "caller disconnected"));
                }
                _ = stopping.wait_for(|s| *s) => {
                    break Settled::CANCELLED;
                }
                () = tokio::time::sleep_until(deadline) => {
                    break Settled::CANCELLED;
                }
            }
        };

        let expected = settled.targets.as_deref();
        match settled.outcome {
            Outcome::AutoApproved => {
                let fresh = self.resolve_verified(&parsed, expected)?;
                Ok(Reply::Asked {
                    secrets: fresh.secrets,
                    auto_approved: true,
                })
            }
            Outcome::Decided(AskDecision::AllowOnce) => {
                let fresh = self.resolve_verified(&parsed, expected)?;
                Ok(Reply::Asked {
                    secrets: fresh.secrets,
                    auto_approved: false,
                })
            }
            Outcome::Decided(AskDecision::AllowSession) => {
                let fresh = self.resolve_verified(&parsed, expected)?;
                self.ask
                    .grant_lease(key, fresh.session_epoch, fresh.targets, Instant::now());
                Ok(Reply::Asked {
                    secrets: fresh.secrets,
                    auto_approved: false,
                })
            }
            Outcome::Decided(AskDecision::Deny) => {
                self.ask.note_denied(&scope, Instant::now());
                Err(fail(
                    ErrorCode::Denied,
                    "request denied (won't re-prompt for this route for 60s)",
                ))
            }
            Outcome::Decided(AskDecision::Cancel) | Outcome::Cancelled => Err(fail(
                ErrorCode::Cancelled,
                "approval cancelled or timed out",
            )),
        }
    }

    pub(super) fn ask_decide(
        &self,
        caller: &CallerInfo,
        id: &str,
        decision: AskDecision,
    ) -> Result<Reply> {
        if !may_decide_ask(caller) {
            return Err(fail(
                ErrorCode::Forbidden,
                "only Deadbolt's desktop app may answer approval prompts",
            ));
        }
        let outcome = match decision {
            AskDecision::Cancel => Outcome::Cancelled,
            other => Outcome::Decided(other),
        };
        if self.ask.decide(id, outcome) {
            self.watchers.clear_ask(id.to_string());
        }
        Ok(Reply::Done)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{
        AskBroker, Change, Command, FieldInput, Message, PROTOCOL_VERSION, Request,
    };
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;
    use tokio::task::JoinSet;
    use zeroize::Zeroizing;

    const KDF: crate::disk::KdfParams = crate::disk::KdfParams {
        m_cost_kib: 64,
        t_cost: 1,
        p_cost: 1,
    };

    fn test_daemon(dir: &Path) -> Arc<Daemon> {
        Daemon::new(super::super::tests::test_paths(dir), true, KDF)
    }

    fn wire(command: Command) -> Vec<u8> {
        let mut line = serde_json::to_vec(&Request {
            v: PROTOCOL_VERSION,
            trace: None,
            command,
        })
        .unwrap();
        line.push(b'\n');
        line
    }

    async fn send_cmd(daemon: &Arc<Daemon>, command: Command) -> Message {
        let (server, client) = UnixStream::pair().unwrap();
        let task = tokio::spawn(daemon.clone().handle(server, super::super::MAX_LINE));
        let (read, mut write) = client.into_split();
        write.write_all(&wire(command)).await.unwrap();
        let mut line = String::new();
        BufReader::new(read).read_line(&mut line).await.unwrap();
        drop(write);
        task.await.unwrap().unwrap();
        serde_json::from_str(&line).unwrap()
    }

    async fn watch_app(
        daemon: &Arc<Daemon>,
        conns: &mut JoinSet<Result<()>>,
    ) -> (
        tokio::io::Lines<BufReader<tokio::net::unix::OwnedReadHalf>>,
        tokio::net::unix::OwnedWriteHalf,
    ) {
        let (server, client) = UnixStream::pair().unwrap();
        conns.spawn(daemon.clone().handle(server, super::super::MAX_LINE));
        let (read, mut write) = client.into_split();
        write
            .write_all(&wire(Command::Watch { app: true }))
            .await
            .unwrap();
        let mut lines = BufReader::new(read).lines();
        let first: Message =
            serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert!(matches!(
            first,
            Message::Change {
                change: Change::Watching
            }
        ));
        (lines, write)
    }

    async fn next_ask(
        lines: &mut tokio::io::Lines<BufReader<tokio::net::unix::OwnedReadHalf>>,
    ) -> AskPrompt {
        loop {
            let raw = tokio::time::timeout(Duration::from_secs(5), lines.next_line())
                .await
                .expect("timed out waiting for Change::Ask")
                .unwrap()
                .expect("watcher stream closed");
            let msg: Message = serde_json::from_str(&raw).unwrap();
            if let Message::Change {
                change: Change::Ask { prompt },
            } = msg
            {
                return *prompt;
            }
        }
    }

    async fn next_ask_gone(
        lines: &mut tokio::io::Lines<BufReader<tokio::net::unix::OwnedReadHalf>>,
    ) -> String {
        loop {
            let raw = tokio::time::timeout(Duration::from_secs(5), lines.next_line())
                .await
                .expect("timed out waiting for Change::AskGone")
                .unwrap()
                .expect("watcher stream closed");
            let msg: Message = serde_json::from_str(&raw).unwrap();
            if let Message::Change {
                change: Change::AskGone { id },
            } = msg
            {
                return id;
            }
        }
    }

    fn broker_ask(reference: &str, destination: &str) -> Command {
        Command::Ask {
            broker: AskBroker {
                refs: vec![reference.into()],
                destination: destination.into(),
                carried: "Bearer header".into(),
                command: "python eval.py".into(),
            },
            purpose: "run changelog eval".into(),
        }
    }

    async fn setup_vault_item(daemon: &Arc<Daemon>, vault_name: &str, title: &str, secret: &str) {
        if !crate::disk::is_initialized(&daemon.paths.data) {
            daemon
                .setup(Zeroizing::new("pass".into()), "studio".into())
                .await
                .unwrap();
        }
        let v = daemon.with(|s| s.create_vault(vault_name)).unwrap();
        daemon
            .with(|s| {
                super::super::items::create(
                    s,
                    Some(&v.to_string()),
                    "api",
                    Some(title.into()),
                    vec![FieldInput {
                        name: "credential".into(),
                        kind: None,
                        value: secret.into(),
                    }],
                )
            })
            .unwrap();
    }

    #[test]
    fn may_decide_ask_blocks_browser_host_and_autofill() {
        let mut caller = CallerInfo::unverified("test");
        caller.class = CallerClass::BrowserHost;
        assert!(!may_decide_ask(&caller));
        caller.class = CallerClass::AutoFill;
        assert!(!may_decide_ask(&caller));
        caller.class = CallerClass::App;
        assert!(may_decide_ask(&caller));
    }

    #[test]
    fn caller_display_walks_past_deadbolt_and_wrapper_shells() {
        use crate::protocol::Ancestor;
        let mut caller = CallerInfo::unverified("deadbolt");
        caller.check = Check::Signature;
        caller.ancestry = vec![
            Ancestor {
                pid: 10,
                name: "deadbolt".into(),
                path: Some("/usr/local/bin/deadbolt".into()),
            },
            Ancestor {
                pid: 9,
                name: "zsh".into(),
                path: Some("/bin/zsh".into()),
            },
            Ancestor {
                pid: 8,
                name: "opencode-cli".into(),
                path: Some("/Users/kit/opencode-cli".into()),
            },
        ];
        assert_eq!(caller_display(&caller), "OpenCode");

        caller.ancestry[2] = Ancestor {
            pid: 8,
            name: "ghostty".into(),
            path: Some("/Applications/Ghostty.app/Contents/MacOS/ghostty".into()),
        };
        assert_eq!(caller_display(&caller), "Ghostty");

        caller.check = Check::Unverified;
        assert_eq!(caller_display(&caller), "Ghostty · unverified");
    }

    #[test]
    fn clean_text_strips_bidi_and_control_characters() {
        assert_eq!(
            clean_text("hello\u{202E}dlrow\n\t!", 40, "fallback"),
            "hello dlrow !"
        );
    }

    #[tokio::test]
    async fn allow_once_and_allow_session_and_lock_clears_lease() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = test_daemon(dir.path());
        setup_vault_item(&daemon, "work", "OpenAI API", "sk-live-secret").await;
        daemon
            .with(|s| {
                let v = s
                    .vaults
                    .values()
                    .find(|v| v.name() == "work")
                    .unwrap()
                    .id()
                    .to_string();
                super::super::items::create(
                    s,
                    Some(&v),
                    "api",
                    Some("Other Key".into()),
                    vec![FieldInput {
                        name: "credential".into(),
                        kind: None,
                        value: "sk-other-secret".into(),
                    }],
                )
            })
            .unwrap();
        let mut conns = JoinSet::new();
        let (mut app_lines, _app_w) = watch_app(&daemon, &mut conns).await;

        // 1. AllowOnce prompts the app and returns the secret once.
        let d1 = daemon.clone();
        let ask1 = tokio::spawn(async move {
            send_cmd(
                &d1,
                broker_ask("deadbolt://work/OpenAI API/credential", "api.openai.com/v1"),
            )
            .await
        });
        let prompt = next_ask(&mut app_lines).await;
        assert_eq!(prompt.service, "OpenAI API");
        assert_eq!(prompt.vault, "work");

        let decided = send_cmd(
            &daemon,
            Command::AskDecide {
                id: prompt.id.clone(),
                decision: AskDecision::AllowOnce,
            },
        )
        .await;
        assert!(matches!(decided, Message::Ok { reply: Reply::Done }));

        let reply1 = ask1.await.unwrap();
        let Message::Ok {
            reply:
                Reply::Asked {
                    secrets,
                    auto_approved,
                },
        } = reply1
        else {
            panic!("expected Reply::Asked, got {reply1:?}");
        };
        assert!(!auto_approved);
        assert_eq!(secrets[0].value.expose(), "sk-live-secret");
        assert_eq!(next_ask_gone(&mut app_lines).await, prompt.id);

        // 2. AllowSession grants a 15-minute RAM lease for OpenAI API only.
        let d2 = daemon.clone();
        let ask2 = tokio::spawn(async move {
            send_cmd(
                &d2,
                broker_ask("deadbolt://work/OpenAI API/credential", "api.openai.com/v1"),
            )
            .await
        });
        let p2 = next_ask(&mut app_lines).await;
        send_cmd(
            &daemon,
            Command::AskDecide {
                id: p2.id,
                decision: AskDecision::AllowSession,
            },
        )
        .await;
        assert!(matches!(
            ask2.await.unwrap(),
            Message::Ok {
                reply: Reply::Asked { .. }
            }
        ));
        let _ = next_ask_gone(&mut app_lines).await;

        // Immediate repeat for the same ref hits the lease silently!
        let cached = send_cmd(
            &daemon,
            broker_ask("deadbolt://work/OpenAI API/credential", "api.openai.com/v1"),
        )
        .await;
        assert!(matches!(
            cached,
            Message::Ok {
                reply: Reply::Asked { .. }
            }
        ));

        // Asking for a DIFFERENT item to the same destination does NOT reuse the lease!
        let d3 = daemon.clone();
        let ask3 = tokio::spawn(async move {
            send_cmd(
                &d3,
                broker_ask("deadbolt://work/Other Key/credential", "api.openai.com/v1"),
            )
            .await
        });
        let p3 = next_ask(&mut app_lines).await;
        assert_eq!(p3.service, "Other Key");
        send_cmd(
            &daemon,
            Command::AskDecide {
                id: p3.id,
                decision: AskDecision::Cancel,
            },
        )
        .await;
        assert!(matches!(
            ask3.await.unwrap(),
            Message::Error {
                code: ErrorCode::Cancelled,
                ..
            }
        ));

        // Locking clears all 15-minute leases.
        daemon.lock().await;
        daemon
            .unlock(Zeroizing::new("pass".into()), None)
            .await
            .unwrap();
        assert!(lock(&daemon.ask.state).leases.is_empty());
    }

    #[tokio::test]
    async fn cancel_has_no_cooldown_while_deny_triggers_cooldown_and_concurrent_is_busy() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = test_daemon(dir.path());
        setup_vault_item(&daemon, "work", "OpenAI API", "sk-live").await;
        let mut conns = JoinSet::new();
        let (mut app_lines, _app_w) = watch_app(&daemon, &mut conns).await;

        // Cancel frees slot immediately with NO cooldown.
        let d0 = daemon.clone();
        let ask0 = tokio::spawn(async move {
            send_cmd(
                &d0,
                broker_ask("deadbolt://work/OpenAI API/credential", "api.openai.com/v1"),
            )
            .await
        });
        let p0 = next_ask(&mut app_lines).await;
        send_cmd(
            &daemon,
            Command::AskDecide {
                id: p0.id,
                decision: AskDecision::Cancel,
            },
        )
        .await;
        assert!(matches!(
            ask0.await.unwrap(),
            Message::Error {
                code: ErrorCode::Cancelled,
                ..
            }
        ));
        let _ = next_ask_gone(&mut app_lines).await;

        // Immediately re-asking after Cancel opens a fresh card!
        let d1 = daemon.clone();
        let ask1 = tokio::spawn(async move {
            send_cmd(
                &d1,
                broker_ask("deadbolt://work/OpenAI API/credential", "api.openai.com/v1"),
            )
            .await
        });
        let prompt = next_ask(&mut app_lines).await;

        // A distinct concurrent ask gets ErrorCode::Busy immediately.
        let busy = send_cmd(
            &daemon,
            broker_ask("deadbolt://work/OpenAI API/credential", "api.anthropic.com"),
        )
        .await;
        assert!(matches!(
            busy,
            Message::Error {
                code: ErrorCode::Busy,
                ..
            }
        ));

        // Explicit Deny records 60s cooldown.
        send_cmd(
            &daemon,
            Command::AskDecide {
                id: prompt.id,
                decision: AskDecision::Deny,
            },
        )
        .await;
        assert!(matches!(
            ask1.await.unwrap(),
            Message::Error {
                code: ErrorCode::Denied,
                ..
            }
        ));

        // Re-asking the same route within 60s fails silently without prompting.
        let cooled = send_cmd(
            &daemon,
            broker_ask("deadbolt://work/OpenAI API/credential", "api.openai.com/v1"),
        )
        .await;
        assert!(matches!(
            cooled,
            Message::Error {
                code: ErrorCode::Denied,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn auto_approve_vault_brokers_without_prompting() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = test_daemon(dir.path());
        setup_vault_item(&daemon, "agent", "Dev OpenAI", "sk-dev-123").await;
        std::fs::create_dir_all(daemon.paths.config.parent().unwrap()).unwrap();
        std::fs::write(&daemon.paths.config, "auto_approve_vaults = [\"agent\"]\n").unwrap();

        let reply = send_cmd(
            &daemon,
            broker_ask(
                "deadbolt://agent/Dev OpenAI/credential",
                "api.openai.com/v1",
            ),
        )
        .await;
        let Message::Ok {
            reply:
                Reply::Asked {
                    secrets,
                    auto_approved,
                },
        } = reply
        else {
            panic!("expected auto-approved Reply::Asked, got {reply:?}");
        };
        assert!(auto_approved);
        assert_eq!(secrets[0].value.expose(), "sk-dev-123");
    }

    #[tokio::test]
    async fn identical_concurrent_asks_coalesce_and_locked_ask_updates_on_unlock() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = test_daemon(dir.path());
        setup_vault_item(&daemon, "work", "OpenAI API", "sk-coalesce").await;
        daemon.lock().await;
        let mut conns = JoinSet::new();
        let (mut app_lines, _app_w) = watch_app(&daemon, &mut conns).await;

        // Ask while locked: app receives locked prompt using item name, empty vault.
        let d1 = daemon.clone();
        let ask1 = tokio::spawn(async move {
            send_cmd(
                &d1,
                broker_ask("deadbolt://work/OpenAI API/credential", "api.openai.com/v1"),
            )
            .await
        });
        let locked_prompt = next_ask(&mut app_lines).await;
        assert_eq!(locked_prompt.vault, "");
        assert_eq!(locked_prompt.service, "OpenAI API");

        // Identical concurrent ask coalesces onto the same open card.
        let d2 = daemon.clone();
        let ask2 = tokio::spawn(async move {
            send_cmd(
                &d2,
                broker_ask("deadbolt://work/OpenAI API/credential", "api.openai.com/v1"),
            )
            .await
        });

        // Unlocking updates the card with real vault/service metadata.
        daemon
            .unlock(Zeroizing::new("pass".into()), None)
            .await
            .unwrap();
        let updated = next_ask(&mut app_lines).await;
        assert_eq!(updated.id, locked_prompt.id);
        assert_eq!(updated.service, "OpenAI API");
        assert_eq!(updated.vault, "work");

        // One approval unblocks BOTH coalesced waiters.
        send_cmd(
            &daemon,
            Command::AskDecide {
                id: updated.id,
                decision: AskDecision::AllowOnce,
            },
        )
        .await;
        for reply in [ask1.await.unwrap(), ask2.await.unwrap()] {
            let Message::Ok {
                reply: Reply::Asked { secrets, .. },
            } = reply
            else {
                panic!("expected Reply::Asked, got {reply:?}");
            };
            assert_eq!(secrets[0].value.expose(), "sk-coalesce");
        }
    }

    /// The card's targets reach every coalesced waiter with the decision.
    /// Two identical asks join one locked card; the vault unlocks and one of
    /// them resolves the card; then the title comes to name another item.
    /// Approving the card answers neither: the waiter that didn't resolve
    /// it used to find the entry gone, check nothing, and return the new
    /// item's secret.
    #[tokio::test]
    async fn coalesced_waiters_all_refuse_an_item_swapped_under_the_card() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = test_daemon(dir.path());
        setup_vault_item(&daemon, "work", "OpenAI API", "sk-approved").await;
        daemon.lock().await;
        let mut conns = JoinSet::new();
        let (mut app_lines, _app_w) = watch_app(&daemon, &mut conns).await;

        let ask = |daemon: &Arc<Daemon>| {
            let daemon = daemon.clone();
            tokio::spawn(async move {
                send_cmd(
                    &daemon,
                    broker_ask("deadbolt://work/OpenAI API/credential", "api.openai.com/v1"),
                )
                .await
            })
        };
        let ask1 = ask(&daemon);
        let locked_prompt = next_ask(&mut app_lines).await;
        let ask2 = ask(&daemon);
        // Both wait on the one locked card before the vault opens.
        tokio::time::timeout(Duration::from_secs(5), async {
            while lock(&daemon.ask.state).active.as_ref().map(|a| a.waiters) != Some(2) {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("the second ask never joined the card");

        daemon
            .unlock(Zeroizing::new("pass".into()), None)
            .await
            .unwrap();
        let updated = next_ask(&mut app_lines).await;
        assert_eq!(updated.id, locked_prompt.id);
        assert_eq!(updated.vault, "work");

        // The title now names a different item than the card resolved.
        daemon
            .with(|s| {
                let query = ["OpenAI".to_string(), "API".to_string()];
                super::super::items::remove(s, Some("work"), &query)?;
                super::super::items::create(
                    s,
                    Some("work"),
                    "api",
                    Some("OpenAI API".into()),
                    vec![FieldInput {
                        name: "credential".into(),
                        kind: None,
                        value: "sk-swapped".into(),
                    }],
                )
            })
            .unwrap();

        send_cmd(
            &daemon,
            Command::AskDecide {
                id: updated.id,
                decision: AskDecision::AllowOnce,
            },
        )
        .await;
        for reply in [ask1.await.unwrap(), ask2.await.unwrap()] {
            let Message::Error { code, message } = reply else {
                panic!("a swapped item was answered: {reply:?}");
            };
            assert_eq!(code, ErrorCode::Cancelled, "{message}");
            assert!(message.contains("item changed"), "{message}");
        }
    }

    /// With no app to show a card, Touch ID answers for it, and that answer
    /// settles the ask for every waiter before any of them reads the vault.
    /// The asker whose prompt it was used to check its own answer first: when
    /// that failed (here the title names another item by then) it left
    /// without settling, and a second identical ask waited out the minute.
    #[tokio::test]
    async fn a_headless_touch_id_answer_settles_every_waiter() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let f = super::super::passkeys::tests::daemon::unlocked().await;
        let daemon = f.daemon.clone();
        let credential = |value: &str| {
            vec![FieldInput {
                name: "credential".into(),
                kind: None,
                value: value.into(),
            }]
        };
        let create = |value: &str| {
            let fields = credential(value);
            daemon
                .with(|s| {
                    super::super::items::create(s, None, "api", Some("OpenAI API".into()), fields)
                })
                .unwrap()
                .id
        };
        let approved = create("sk-approved");

        // The sheet stays up until the test lets go of it.
        let up = Arc::new(AtomicBool::new(false));
        let (release, held) = std::sync::mpsc::channel::<()>();
        let (shown, held, unseal) = (up.clone(), Mutex::new(held), f.key);
        *daemon.biometric_hook.lock().unwrap() = Some(Arc::new(move |_| {
            shown.store(true, Ordering::SeqCst);
            lock(&held).recv().unwrap();
            Ok(Zeroizing::new(unseal))
        }));

        let ask = || {
            let daemon = daemon.clone();
            tokio::spawn(async move {
                send_cmd(
                    &daemon,
                    broker_ask("deadbolt://OpenAI API/credential", "api.openai.com/v1"),
                )
                .await
            })
        };
        let (ask1, ask2) = (ask(), ask());
        tokio::time::timeout(Duration::from_secs(5), async {
            while !up.load(Ordering::SeqCst)
                || lock(&daemon.ask.state).active.as_ref().map(|a| a.waiters) != Some(2)
            {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("two asks never shared one Touch ID prompt");

        // The title now names a different item than the prompt was about.
        daemon
            .with(|s| super::super::items::remove(s, None, std::slice::from_ref(&approved)))
            .unwrap();
        create("sk-swapped");
        release.send(()).unwrap();

        for waiter in [ask1, ask2] {
            let reply = tokio::time::timeout(Duration::from_secs(5), waiter)
                .await
                .expect("a waiter was left waiting on an ask nobody settled")
                .unwrap();
            let Message::Error { code, message } = reply else {
                panic!("a swapped item was answered: {reply:?}");
            };
            assert_eq!(code, ErrorCode::Cancelled, "{message}");
            assert!(message.contains("item changed"), "{message}");
        }
    }
}
