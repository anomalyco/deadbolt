//! Agent- and script-requested credential use (`deadbolt ask`):
//!
//! - One active prompt at a time (identical asks coalesce; distinct concurrent
//!   asks fail fast with `ErrorCode::Busy`).
//! - 60-second timeout; 60-second silent deny cooldown per route scope.
//! - Vault-as-profile (`auto_approve_vaults` in `config.toml`) brokers silently
//!   while unlocked, still never revealing values and still writing Activity.
//! - `⌘⏎ Allow 15m` caches an in-memory lease keyed by caller session + route
//!   scope, wiped immediately when Deadbolt locks.
//! - Mints a real `CapTable` `UseScope::Inject` capability for every grant.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use deadbolt_engine::cap::{CapVerb, GestureKind, UseScope};
use deadbolt_engine::secrets::{find, named, reference_of};
use tokio::sync::{Notify, watch};
use tokio::time::Instant;

use super::connection::Conversation;
use super::{Daemon, ErrorCode, fail};
use crate::config::Config;
use crate::lock;
use crate::protocol::{
    AskDecision, AskNeed, AskPrompt, CallerClass, CallerInfo, Check, Reference, Reply,
    ResolvedSecret, Verify,
};

/// How long an `Ask` waits for the person to answer.
pub const ASK_TIMEOUT: Duration = Duration::from_secs(60);
/// Silent deny cooldown for the same route scope after a denial.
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Decided(AskDecision),
    AutoApproved,
    Cancelled,
}

struct ActiveAsk {
    id: String,
    key: AskKey,
    tx: watch::Sender<Option<Outcome>>,
    rx: watch::Receiver<Option<Outcome>>,
    waiters: usize,
}

#[derive(Default)]
struct AskState {
    active: Option<ActiveAsk>,
    denied_until: HashMap<String, Instant>,
    leases: HashMap<AskKey, Instant>,
}

/// Coordinates pending `Ask` prompts, deny cooldowns, and RAM-only 15m leases.
#[derive(Default)]
pub(super) struct AskHub {
    state: Mutex<AskState>,
    unlocked: Notify,
}

impl AskHub {
    /// Wipes all 15-minute session leases when the daemon locks.
    pub fn on_locked(&self) {
        let mut state = lock(&self.state);
        state.leases.clear();
    }

    /// Wakes any `Ask` waiting on a locked vault so it can re-evaluate with
    /// real vault/item metadata (or auto-approve if in an auto-approve vault).
    pub fn on_unlocked(&self) {
        self.unlocked.notify_waiters();
    }

    /// Cancels any active prompt during daemon shutdown.
    pub fn cancel_active(&self) -> Option<String> {
        let mut state = lock(&self.state);
        let active = state.active.take()?;
        active.tx.send_replace(Some(Outcome::Cancelled));
        Some(active.id)
    }

    fn is_cooling_down(&self, scope: &str, now: Instant) -> bool {
        let mut state = lock(&self.state);
        state.denied_until.retain(|_, until| *until > now);
        state
            .denied_until
            .get(scope)
            .is_some_and(|until| *until > now)
    }

    fn note_denied(&self, scope: &str, now: Instant) {
        let mut state = lock(&self.state);
        state
            .denied_until
            .insert(scope.to_string(), now + DENY_COOLDOWN);
    }

    fn has_live_lease(&self, key: &AskKey, now: Instant) -> bool {
        let mut state = lock(&self.state);
        state.leases.retain(|_, until| *until > now);
        state.leases.get(key).is_some_and(|until| *until > now)
    }

    fn grant_lease(&self, key: AskKey, now: Instant) {
        let mut state = lock(&self.state);
        state.leases.insert(key, now + SESSION_LEASE);
    }

    /// Claims the active ask slot, or coalesces onto an identical pending ask.
    /// Returns `Ok((id, rx, is_leader))` or `Err(Busy)`.
    fn enter(&self, key: AskKey) -> Result<(String, watch::Receiver<Option<Outcome>>, bool)> {
        let mut state = lock(&self.state);
        if let Some(active) = state.active.as_mut() {
            if active.key == key {
                active.waiters += 1;
                return Ok((active.id.clone(), active.rx.clone(), false));
            }
            return Err(fail(
                ErrorCode::Busy,
                "another approval prompt is already open",
            ));
        }
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).map_err(|e| anyhow!("generating ask id: {e}"))?;
        let id = deadbolt_engine::hex(&bytes);
        let (tx, rx) = watch::channel(None);
        state.active = Some(ActiveAsk {
            id: id.clone(),
            key,
            tx,
            rx: rx.clone(),
            waiters: 1,
        });
        Ok((id, rx, true))
    }

    fn decide(&self, id: &str, outcome: Outcome) -> bool {
        let mut state = lock(&self.state);
        let matches = state.active.as_ref().is_some_and(|a| a.id == id);
        if !matches {
            return false;
        }
        if let Some(active) = state.active.take() {
            active.tx.send_replace(Some(outcome));
        }
        true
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
                done.tx.send_replace(Some(Outcome::Cancelled));
            }
            return true;
        }
        false
    }
}

struct AskGuard<'a> {
    daemon: &'a Daemon,
    id: String,
    active: bool,
}

impl Drop for AskGuard<'_> {
    fn drop(&mut self) {
        if self.active && self.daemon.ask.leave(&self.id) {
            self.daemon.watchers.clear_ask(self.id.clone());
        }
    }
}

/// Whether `caller` may watch as the desktop app and decide pending `Ask`s.
/// On signed release macOS builds, only Deadbolt's signed desktop app
/// (`CallerClass::App`) qualifies. Browser hosts and AutoFill extensions never
/// qualify.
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
    if cfg!(test) {
        return true;
    }
    if caller.check == Check::Signature && !cfg!(debug_assertions) {
        return false;
    }
    caller
        .program
        .as_deref()
        .and_then(|p| Path::new(p).file_name())
        .and_then(|n| n.to_str())
        .is_some_and(|name| name == "deadbolt-ui" || name == "Deadbolt")
}

/// Stable session key for coalescing and 15-minute in-memory leases: skips
/// transient wrapper shells (`deadbolt`, `sh`, `zsh`, `bash`) so consecutive
/// shell invocations from the same OpenCode session or terminal share a lease.
fn caller_session_key(caller: &CallerInfo) -> String {
    let anchor = caller
        .ancestry
        .iter()
        .find(|a| {
            let name = a.name.to_ascii_lowercase();
            !matches!(
                name.as_str(),
                "deadbolt" | "sh" | "zsh" | "bash" | "dash" | "fish"
            )
        })
        .map(|a| a.path.as_deref().unwrap_or(&a.name).to_string())
        .unwrap_or_else(|| caller.label.clone());
    match &caller.tty {
        Some(tty) => format!("{anchor}|{tty}"),
        None => anchor,
    }
}

/// Friendly caller display name for the Quick Panel's "Asked by" row.
fn caller_display(caller: &CallerInfo) -> String {
    for a in &caller.ancestry {
        let lower = a.name.to_ascii_lowercase();
        if lower.contains("opencode") {
            return "OpenCode".into();
        }
        if lower.contains("claude") {
            return "Claude".into();
        }
        if lower.contains("codex") {
            return "Codex".into();
        }
    }
    if !caller.label.is_empty() {
        caller.label.clone()
    } else {
        "Local process".into()
    }
}

fn clean_text(raw: &str, max_chars: usize, fallback: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if trimmed.is_empty() {
        return fallback.into();
    }
    trimmed.chars().take(max_chars).collect()
}

struct ResolvedBroker {
    secrets: Vec<ResolvedSecret>,
    service: String,
    vault: String,
    auto_approved: bool,
}

impl Daemon {
    /// Resolves `refs` against an unlocked session, checking `auto_approve_vaults`.
    fn inspect_broker_refs(&self, parsed: &[Reference]) -> Result<ResolvedBroker> {
        let config = Config::load(&self.paths.config).unwrap_or_default();
        self.with(|s| {
            let now = crate::config::wall_clock();
            let mut secrets = Vec::with_capacity(parsed.len());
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
                secrets.push(found);
            }
            let service = if titles.len() == 1 {
                titles[0].clone()
            } else {
                format!("{} ({} items)", titles[0], titles.len())
            };
            let vault = vault_names.join(", ");
            Ok(ResolvedBroker {
                secrets,
                service,
                vault,
                auto_approved: all_auto,
            })
        })
    }

    fn mint_broker_caps(
        &self,
        refs: &[String],
        scope: &str,
        subject: &str,
        ttl: Duration,
        max_uses: Option<u32>,
        minted_by: GestureKind,
    ) -> Result<()> {
        let ttl_ms = u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX).max(1);
        self.with(|s| {
            for ref_uri in refs {
                s.mint_cap(
                    CapVerb::Use(UseScope::Inject {
                        ref_uri: ref_uri.clone(),
                        route: scope.to_string(),
                    }),
                    subject,
                    ttl_ms,
                    max_uses,
                    minted_by,
                )?;
            }
            Ok(())
        })
    }

    pub(super) async fn ask(
        self: Arc<Self>,
        caller: &CallerInfo,
        conv: &Conversation,
        need: AskNeed,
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
        let AskNeed::Broker(broker) = need;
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
        let scope = clean_text(&broker.scope, 512, "");
        if scope.is_empty() {
            bail!("ask scope cannot be empty");
        }
        let destination = clean_text(&broker.destination, 160, "local broker");
        let carried = clean_text(&broker.carried, 64, "Bearer header");
        let command = clean_text(&broker.command, 160, "command");
        let purpose = clean_text(&purpose, MAX_PURPOSE_CHARS, &format!("Run {command}"));
        let caller_name = caller_display(caller);
        let session_key = caller_session_key(caller);
        let key = AskKey {
            caller: session_key.clone(),
            scope: scope.clone(),
        };
        let now = Instant::now();

        if self.ask.is_cooling_down(&scope, now) {
            return Err(fail(
                ErrorCode::Denied,
                "denied recently; wait a minute before asking again",
            ));
        }

        // Fast path while unlocked: check vault-as-profile or live 15m RAM lease.
        let initial = match self.inspect_broker_refs(&parsed) {
            Ok(info) => {
                if info.auto_approved {
                    self.mint_broker_caps(
                        &broker.refs,
                        &scope,
                        &session_key,
                        Duration::from_secs(90),
                        Some(1),
                        GestureKind::AppApproval,
                    )?;
                    return Ok(Reply::Asked {
                        secrets: info.secrets,
                        auto_approved: true,
                    });
                }
                if self.ask.has_live_lease(&key, now) {
                    self.mint_broker_caps(
                        &broker.refs,
                        &scope,
                        &session_key,
                        Duration::from_secs(90),
                        Some(1),
                        GestureKind::AppApproval,
                    )?;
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

        let (id, mut rx, is_leader) = self.ask.enter(key.clone())?;
        let mut guard = AskGuard {
            daemon: &self,
            id: id.clone(),
            active: true,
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
            allow_session: true,
        };

        let mut locked_start = initial.is_none();
        if is_leader {
            let prompt = match &initial {
                Some(info) => make_prompt(info.service.clone(), info.vault.clone()),
                None => make_prompt(destination.clone(), String::new()),
            };
            let mut delivered = self.watchers.send_ask(prompt.clone());
            if !delivered
                && !cfg!(test)
                && crate::app::spawn_ask_host()
                && self.watchers.wait_for_app(APP_ATTACH_WAIT).await
            {
                delivered = self.watchers.send_ask(prompt);
            }
            if !delivered {
                // Headless fallback: if Touch ID can verify on macOS while unlocked,
                // prompt directly via LocalAuthentication; otherwise fail closed.
                drop(guard);
                if initial.is_some() && self.biometric_status().is_available() {
                    let reason = format!(
                        "allow {caller_name} to broker {} for {destination}",
                        initial
                            .as_ref()
                            .map(|i| i.service.as_str())
                            .unwrap_or(&destination)
                    );
                    self.verify_user(conv, Verify::Required, &reason, None)
                        .await?;
                    let fresh = self.inspect_broker_refs(&parsed)?;
                    self.mint_broker_caps(
                        &broker.refs,
                        &scope,
                        &session_key,
                        Duration::from_secs(90),
                        Some(1),
                        GestureKind::Biometric,
                    )?;
                    return Ok(Reply::Asked {
                        secrets: fresh.secrets,
                        auto_approved: false,
                    });
                }
                return Err(fail(
                    ErrorCode::InteractionRequired,
                    "Deadbolt's desktop app isn't running to approve this request; start Deadbolt or configure auto_approve_vaults",
                ));
            }
        }

        let deadline = Instant::now() + ASK_TIMEOUT;
        let mut stopping = self.stopping.subscribe();
        let outcome = loop {
            if let Some(outcome) = *rx.borrow_and_update() {
                break outcome;
            }
            let unlocked = self.ask.unlocked.notified();
            tokio::pin!(unlocked);
            unlocked.as_mut().enable();
            tokio::select! {
                changed = rx.changed() => {
                    if changed.is_err() {
                        break Outcome::Cancelled;
                    }
                }
                () = &mut unlocked, if locked_start && is_leader => {
                    match self.inspect_broker_refs(&parsed) {
                        Ok(info) => {
                            locked_start = false;
                            if info.auto_approved {
                                self.ask.decide(&id, Outcome::AutoApproved);
                                self.watchers.clear_ask(id.clone());
                                break Outcome::AutoApproved;
                            }
                            let updated = make_prompt(info.service, info.vault);
                            self.watchers.send_ask(updated);
                        }
                        Err(error) if crate::client::code(&error) == Some(ErrorCode::Locked) => {}
                        Err(error) => {
                            self.ask.decide(&id, Outcome::Cancelled);
                            self.watchers.clear_ask(id.clone());
                            guard.active = false;
                            return Err(error);
                        }
                    }
                }
                () = conv.closed() => {
                    return Err(fail(ErrorCode::Cancelled, "caller disconnected"));
                }
                _ = stopping.wait_for(|s| *s) => {
                    break Outcome::Cancelled;
                }
                () = tokio::time::sleep_until(deadline) => {
                    break Outcome::Cancelled;
                }
            }
        };

        // Leave active slot cleanly (the decider already cleared it for Decided/AutoApproved).
        guard.active = true;
        drop(guard);

        match outcome {
            Outcome::AutoApproved => {
                let fresh = self.inspect_broker_refs(&parsed)?;
                self.mint_broker_caps(
                    &broker.refs,
                    &scope,
                    &session_key,
                    Duration::from_secs(90),
                    Some(1),
                    GestureKind::AppApproval,
                )?;
                Ok(Reply::Asked {
                    secrets: fresh.secrets,
                    auto_approved: true,
                })
            }
            Outcome::Decided(AskDecision::AllowOnce) => {
                let fresh = self.inspect_broker_refs(&parsed)?;
                self.mint_broker_caps(
                    &broker.refs,
                    &scope,
                    &session_key,
                    Duration::from_secs(90),
                    Some(1),
                    GestureKind::AppApproval,
                )?;
                Ok(Reply::Asked {
                    secrets: fresh.secrets,
                    auto_approved: false,
                })
            }
            Outcome::Decided(AskDecision::AllowSession) => {
                let fresh = self.inspect_broker_refs(&parsed)?;
                self.ask.grant_lease(key, Instant::now());
                self.mint_broker_caps(
                    &broker.refs,
                    &scope,
                    &session_key,
                    SESSION_LEASE,
                    None,
                    GestureKind::AppApproval,
                )?;
                Ok(Reply::Asked {
                    secrets: fresh.secrets,
                    auto_approved: false,
                })
            }
            Outcome::Decided(AskDecision::Deny) => {
                self.ask.note_denied(&scope, Instant::now());
                Err(fail(ErrorCode::Denied, "request denied"))
            }
            Outcome::Cancelled => Err(fail(
                ErrorCode::Cancelled,
                "approval timed out or cancelled",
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
        if self.ask.decide(id, Outcome::Decided(decision)) {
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

    fn broker_ask(reference: &str, scope: &str) -> Command {
        Command::Ask {
            need: AskNeed::Broker(AskBroker {
                refs: vec![reference.into()],
                destination: "api.openai.com/v1".into(),
                carried: "Bearer header".into(),
                command: "python eval.py".into(),
                scope: scope.into(),
            }),
            purpose: "run changelog eval".into(),
        }
    }

    async fn setup_vault_item(daemon: &Arc<Daemon>, vault_name: &str, title: &str, secret: &str) {
        daemon
            .setup(Zeroizing::new("pass".into()), "studio".into())
            .await
            .unwrap();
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

    #[tokio::test]
    async fn allow_once_and_allow_session_and_lock_clears_lease() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = test_daemon(dir.path());
        setup_vault_item(&daemon, "work", "OpenAI API", "sk-live-secret").await;
        let mut conns = JoinSet::new();
        let (mut app_lines, _app_w) = watch_app(&daemon, &mut conns).await;

        // 1. AllowOnce prompts the app and returns the secret once.
        let d1 = daemon.clone();
        let ask1 = tokio::spawn(async move {
            send_cmd(
                &d1,
                broker_ask("deadbolt://work/OpenAI API/credential", "openai-1"),
            )
            .await
        });
        let prompt = next_ask(&mut app_lines).await;
        assert_eq!(prompt.service, "OpenAI API");
        assert_eq!(prompt.vault, "work");
        assert!(prompt.allow_session);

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

        // 2. AllowSession grants a 15-minute RAM lease: second ask succeeds without prompting!
        let d2 = daemon.clone();
        let ask2 = tokio::spawn(async move {
            send_cmd(
                &d2,
                broker_ask("deadbolt://work/OpenAI API/credential", "openai-2"),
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

        // Immediate repeat hits the lease silently!
        let cached = send_cmd(
            &daemon,
            broker_ask("deadbolt://work/OpenAI API/credential", "openai-2"),
        )
        .await;
        assert!(matches!(
            cached,
            Message::Ok {
                reply: Reply::Asked { .. }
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
    async fn deny_triggers_cooldown_and_distinct_concurrent_ask_is_busy() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = test_daemon(dir.path());
        setup_vault_item(&daemon, "work", "OpenAI API", "sk-live").await;
        let mut conns = JoinSet::new();
        let (mut app_lines, _app_w) = watch_app(&daemon, &mut conns).await;

        let d1 = daemon.clone();
        let ask1 = tokio::spawn(async move {
            send_cmd(
                &d1,
                broker_ask("deadbolt://work/OpenAI API/credential", "scope-a"),
            )
            .await
        });
        let prompt = next_ask(&mut app_lines).await;

        // A distinct concurrent ask gets ErrorCode::Busy immediately.
        let busy = send_cmd(
            &daemon,
            broker_ask("deadbolt://work/OpenAI API/credential", "scope-b"),
        )
        .await;
        assert!(matches!(
            busy,
            Message::Error {
                code: ErrorCode::Busy,
                ..
            }
        ));

        // Deny the active ask.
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

        // Re-asking the same scope within 60s fails silently without prompting.
        let cooled = send_cmd(
            &daemon,
            broker_ask("deadbolt://work/OpenAI API/credential", "scope-a"),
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
        std::fs::write(&daemon.paths.config, "auto_approve_vaults = [\"Agent\"]\n").unwrap();

        // No app watcher even needed when vault is in auto_approve_vaults!
        let reply = send_cmd(
            &daemon,
            broker_ask("deadbolt://agent/Dev OpenAI/credential", "dev-openai"),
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

        // Ask while locked: app receives initial locked prompt with empty vault.
        let d1 = daemon.clone();
        let ask1 = tokio::spawn(async move {
            send_cmd(
                &d1,
                broker_ask("deadbolt://work/OpenAI API/credential", "coalesce-1"),
            )
            .await
        });
        let locked_prompt = next_ask(&mut app_lines).await;
        assert_eq!(locked_prompt.vault, "");

        // Identical concurrent ask coalesces onto the same open card.
        let d2 = daemon.clone();
        let ask2 = tokio::spawn(async move {
            send_cmd(
                &d2,
                broker_ask("deadbolt://work/OpenAI API/credential", "coalesce-1"),
            )
            .await
        });

        // Unlocking updates the card with real vault/service metadata.
        daemon
            .unlock(Zeroizing::new("pass".into()), None)
            .await
            .unwrap();
        let updated = loop {
            let line = app_lines.next_line().await.unwrap().unwrap();
            let m: Message = serde_json::from_str(&line).unwrap();
            if let Message::Change {
                change: Change::Ask { prompt },
            } = m
            {
                break prompt;
            }
        };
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
}
