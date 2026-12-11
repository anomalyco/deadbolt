//! The background daemon: the only process that opens the store. Holds it
//! unlocked, runs the iroh node while unlocked, and serves the control socket.

mod activity;
mod ask;
pub mod biometric;
mod browser;
mod caller;
mod commands;
mod connection;
mod forms;
mod guesses;
mod health;
mod import;
mod leave;
#[cfg(unix)]
mod legacy;
mod lifecycle;
mod macos_autofill;
// DELETABLE(v1-migrate): remove once existing v1 users have migrated to v2.
#[cfg(feature = "v1-migrate")]
pub(crate) mod migrate_v1;
mod pairing;
mod passkeys;
mod recovery;
pub(crate) mod remote;
mod secrets;
mod send;
pub(crate) mod session;
#[cfg(test)]
mod sim;
mod ssh_cleanup;
mod ssh_keys;
mod status;
pub(crate) mod sync;
mod system;
pub(crate) mod taint;
#[cfg(test)]
#[cfg(unix)]
pub(crate) mod tests;
#[cfg(all(test, not(unix)))]
pub(crate) mod tests {
    use crate::paths::Paths;

    pub(crate) fn test_paths(dir: &std::path::Path) -> Paths {
        Paths {
            data: dir.into(),
            config: dir.join("config"),
            socket: dir.join("socket"),
            lock: dir.join("lock"),
            log: dir.join("log"),
        }
    }
}
mod updates;
mod upgrade;
#[cfg(test)]
#[cfg(unix)]
mod watch_tests;
mod watchers;

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use deadbolt_client::telemetry;
use deadbolt_core::{DeviceId, VaultId};
use deadbolt_engine::{autofill, fail, generate, items};
use deadbolt_net::{Membership, Node, NodeConfig, PeerId};
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tracing::{info, warn};

use crate::config::Config;
use crate::lock;
use crate::paths::Paths;
use crate::protocol::ErrorCode;
#[cfg(test)]
#[cfg(unix)]
use crate::protocol::{Command, Message, Reply};
use session::{Loaded, Session, clean_name};
use system::SystemEvent;
#[cfg(test)]
#[cfg(unix)]
use tokio::io::AsyncWriteExt;
pub(crate) use upgrade::v1_store;
use upgrade::{migrate_first, refuse_v1_setup, set_up};
use watchers::Watchers;

/// Tests read the control line limit from here; the daemon itself uses it in
/// [`lifecycle`].
#[cfg(test)]
#[cfg(unix)]
pub(super) use crate::protocol::MAX_LINE;
pub(crate) use caller::is_parent_window_arg;
pub(crate) use commands::error_code;
pub use connection::Conversation;
#[cfg(unix)]
pub(super) use lifecycle::remove_socket;
pub use lifecycle::serve;

const IO_TIMEOUT: Duration = Duration::from_secs(30);
const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
const BIOMETRIC_CANCEL_COOLDOWN: Duration = Duration::from_secs(2);
/// What the Touch ID sheet says it's for when a command just needs the vault
/// unlocked.
const UNLOCK_REASON: &str = "unlock your Deadbolt vaults";

struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Clone)]
struct BiometricFlight {
    cancel: Arc<biometric::CancelHandle>,
    /// How the prompt ended, and whether the leader's own unseal opened the
    /// key. Every caller waits on it, the one that started the leader
    /// included: no caller's request future owns the prompt.
    rx: watch::Receiver<Option<Result<bool, BiometricFailure>>>,
    /// How many callers are still waiting for the answer.
    waiters: Arc<AtomicUsize>,
    /// Set once the leader holds `transition` and may open the store. From
    /// then on the work finishes by itself, even with no caller left.
    opening: Arc<AtomicBool>,
}

impl BiometricFlight {
    fn new() -> (Self, watch::Sender<Option<Result<bool, BiometricFailure>>>) {
        let (tx, rx) = watch::channel(None);
        (
            Self {
                cancel: biometric::CancelHandle::new(),
                rx,
                waiters: Arc::new(AtomicUsize::new(0)),
                opening: Arc::new(AtomicBool::new(false)),
            },
            tx,
        )
    }

    /// Counts this caller as waiting on the answer until the guard drops.
    /// Registered under the daemon's flight lock, so a waiter is never
    /// counted after the leader cleared the flight it means to wait on.
    fn watch(&self, daemon: Arc<Daemon>) -> FlightWaiter {
        self.waiters.fetch_add(1, Ordering::SeqCst);
        FlightWaiter {
            daemon,
            cancel: self.cancel.clone(),
            waiters: self.waiters.clone(),
            opening: self.opening.clone(),
        }
    }
}

/// One caller's place in a flight. The last to leave before the leader may
/// open the store ends the prompt: nobody will use the answer, and a sheet
/// no one is looking at must not stay up. Once the store may be opened it
/// finishes, so a detached leader never leaves it held by nobody.
struct FlightWaiter {
    daemon: Arc<Daemon>,
    cancel: Arc<biometric::CancelHandle>,
    waiters: Arc<AtomicUsize>,
    opening: Arc<AtomicBool>,
}

impl Drop for FlightWaiter {
    fn drop(&mut self) {
        // Under the flight lock: the leader setting `opening` and the last
        // waiter leaving a prompt nobody wants can never interleave, so a
        // request that already hung up never leaves a sheet showing.
        let mut guard = lock(&self.daemon.biometric_flight);
        if self.waiters.fetch_sub(1, Ordering::SeqCst) == 1 && !self.opening.load(Ordering::SeqCst)
        {
            self.cancel.cancel();
            if guard
                .as_ref()
                .is_some_and(|f| Arc::ptr_eq(&f.cancel, &self.cancel))
            {
                *guard = None;
            }
        }
    }
}

/// The flight's own share, held by the task running the leader: when it ends
/// (or unwinds) it clears the daemon's entry and tells every waiter how the
/// prompt ended, so none waits on a sender that is gone.
struct FlightOwner {
    daemon: Arc<Daemon>,
    cancel: Arc<biometric::CancelHandle>,
    done_tx: Option<watch::Sender<Option<Result<bool, BiometricFailure>>>>,
}

impl FlightOwner {
    fn finish(&mut self, outcome: Result<bool, BiometricFailure>) {
        self.clear();
        if let Some(tx) = self.done_tx.take() {
            tx.send_replace(Some(outcome));
        }
    }

    fn clear(&self) {
        let mut guard = lock(&self.daemon.biometric_flight);
        if guard
            .as_ref()
            .is_some_and(|f| Arc::ptr_eq(&f.cancel, &self.cancel))
        {
            *guard = None;
        }
    }
}

impl Drop for FlightOwner {
    fn drop(&mut self) {
        if self.done_tx.is_some() {
            self.finish(Err(BiometricFailure::Cancelled));
        }
    }
}

/// How a Touch ID prompt ended, for the requests that joined the one
/// showing it: the kinds a caller acts on stay typed, not read back out of
/// an English message.
#[derive(Clone, Debug)]
enum BiometricFailure {
    Cancelled,
    TimedOut,
    /// Anything else, as its message.
    Other(String),
}

impl BiometricFailure {
    fn of(error: &anyhow::Error) -> Self {
        for cause in error.chain() {
            match cause.downcast_ref::<biometric::UnlockError>() {
                Some(biometric::UnlockError::Cancelled) => return Self::Cancelled,
                Some(biometric::UnlockError::TimedOut) => return Self::TimedOut,
                _ => {}
            }
        }
        Self::Other(format!("{error:#}"))
    }

    fn into_error(self) -> anyhow::Error {
        match self {
            Self::Cancelled => biometric::UnlockError::Cancelled.into(),
            Self::TimedOut => biometric::UnlockError::TimedOut.into(),
            Self::Other(message) => anyhow!("{message}"),
        }
    }
}

struct DaemonMembership {
    sync: Arc<RwLock<HashSet<PeerId>>>,
    approve: Arc<RwLock<HashSet<PeerId>>>,
    introductions: Arc<AtomicBool>,
}

impl Membership for DaemonMembership {
    fn is_member(&self, id: &[u8; 32]) -> bool {
        self.sync
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(id)
    }
    fn can_approve(&self, id: &[u8; 32]) -> bool {
        self.approve
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(id)
    }
    fn admits_introductions(&self) -> bool {
        self.introductions.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
type BiometricUnsealHook = Arc<
    dyn Fn(&biometric::CancelHandle) -> Result<zeroize::Zeroizing<[u8; 32]>, biometric::UnlockError>
        + Send
        + Sync,
>;

pub struct Daemon {
    paths: Paths,
    local_net: bool,
    kdf: crate::disk::KdfParams,
    pub(crate) session: Mutex<Option<Session>>,
    /// Hands each opened session its own epoch, never reused, so an event
    /// captured for one session can't act on a later one.
    session_epochs: AtomicU64,
    /// Set while the OS screen is locked; suppresses `auto_approve_vaults` and
    /// cached ask leases when `lock_on_screen_lock = false`.
    pub(crate) screen_locked: AtomicBool,
    /// Sync membership gate: active members plus removed sync-repair peers.
    members: Arc<RwLock<HashSet<PeerId>>>,
    /// Approval membership gate: strictly active co-members only.
    approve_members: Arc<RwLock<HashSet<PeerId>>>,
    /// Whether the gate lets an unknown key introduce itself: while this
    /// device is a member of some vault.
    introductions: Arc<AtomicBool>,
    /// What the sync scheduler should hear about next time it wakes
    /// (`sync_now`).
    pub(crate) sync_signals: Mutex<sync::Signals>,
    /// Cleared on unlock until membership was synced with reachable peers.
    pub(crate) ready: watch::Sender<bool>,
    pub(crate) sync_now: Notify,
    /// Serializes setup, unlock and lock.
    transition: tokio::sync::Mutex<()>,
    /// Held by the one join or pair running.
    pub(crate) pairing: tokio::sync::Mutex<()>,
    /// Serializes remote sync, set and remove per vault so `SyncAnchor`
    /// updates cannot regress or cross-contaminate across stores.
    remote_locks: Mutex<HashMap<VaultId, Arc<tokio::sync::Mutex<()>>>>,
    /// Bumped by a lock and at shutdown: background work running (a
    /// breach check) stops and writes nothing.
    pub(crate) interrupts: watch::Sender<u64>,
    /// In-memory metadata of `"biometric.token"`, loaded once at startup and
    /// updated on enrollment/clear/wipe so `status()` never opens the sealed store.
    biometric_slot: Mutex<Option<biometric::TokenMeta>>,
    /// True once Touch ID has been enrolled for this store (`initial_slot.is_some()`
    /// or enrolled during this daemon's lifetime) and not explicitly turned off,
    /// so `touch_id_reset` distinguishes a wiped/expired slot from a store
    /// where `touch_id = true` was set in `config.toml` before ever enrolling.
    biometric_was_enrolled: AtomicBool,
    /// Coalesces concurrent `UnlockBiometric` requests and lets `Unlock`,
    /// `Lock`, `TouchIdSet`, or `Stop` cancel an in-flight Touch ID prompt.
    biometric_flight: Mutex<Option<BiometricFlight>>,
    /// Short cooldown after a user-cancelled Touch ID prompt so rapid window
    /// focus or summon events do not immediately re-prompt.
    biometric_cooldown_until: Mutex<Option<Instant>>,
    /// The one Touch ID prompt verifying a passkey ceremony, cancelled with
    /// the unlock prompt.
    passkey_prompt: Mutex<Option<Arc<biometric::CancelHandle>>>,
    #[cfg(test)]
    touch_id_available_override: Mutex<Option<bool>>,
    #[cfg(test)]
    biometric_hook: Mutex<Option<BiometricUnsealHook>>,
    idle: Mutex<Idle>,
    /// Requests in progress; the idle timeout waits for them (e.g. pairing).
    busy: AtomicUsize,
    shutdown: Notify,
    watchers: Watchers,
    /// Coordinates pending `deadbolt ask` prompts, deny cooldowns, and 15m leases.
    ask: ask::AskHub,
    /// Agents' browser sign-ins (`browser-fill`) under way or just ended.
    logins: browser::Logins,
    /// Who connections come from.
    callers: caller::Callers,
    /// The `deadbolt run`s going on, whose processes get nothing.
    taints: Mutex<taint::TaintTable>,
    /// Activity not stored yet: entries recorded while locked, and each
    /// caller's count against its limit.
    activity: Mutex<activity::Ledger>,
    /// macOS AutoFill extension rate limits for fills and passkey ceremonies.
    autofill_fill_rate: Mutex<Option<crate::browser::host::Bucket>>,
    autofill_passkey_rate: Mutex<Option<crate::browser::host::Bucket>>,
    /// Every passphrase check: one at a time, wrong ones backed off.
    guesses: guesses::Guesses,
    /// Deadbolt Send's endpoint, started by the first send.
    send_server: tokio::sync::Mutex<Option<deadbolt_send::Server>>,
    /// Set as the daemon stops, ending sends and anyone waiting on one.
    stopping: watch::Sender<bool>,
    /// What the background update check last found (`updates`).
    update: Mutex<Option<crate::protocol::UpdateInfo>>,
}

impl Daemon {
    pub(crate) fn new(paths: Paths, local_net: bool, kdf: crate::disk::KdfParams) -> Arc<Daemon> {
        let initial_slot = biometric::read_token_meta(&paths.data);
        let reset = biometric::was_reset(&paths.touch_id_reset());
        if initial_slot.is_some() && reset {
            // A slot and a reset marker: enrollment won.
            biometric::note_reset(&paths.touch_id_reset(), false);
        }
        biometric::spawn_background_refresh();
        Arc::new(Daemon {
            paths,
            local_net,
            kdf,
            session: Mutex::default(),
            session_epochs: AtomicU64::new(0),
            screen_locked: AtomicBool::new(false),
            members: Arc::default(),
            approve_members: Arc::default(),
            introductions: Arc::default(),
            sync_signals: Mutex::default(),
            ready: watch::channel(false).0,
            sync_now: Notify::new(),
            transition: tokio::sync::Mutex::new(()),
            pairing: tokio::sync::Mutex::new(()),
            remote_locks: Mutex::default(),
            interrupts: watch::channel(0).0,
            biometric_was_enrolled: AtomicBool::new(initial_slot.is_some() || reset),
            biometric_slot: Mutex::new(initial_slot),
            biometric_flight: Mutex::default(),
            biometric_cooldown_until: Mutex::default(),
            passkey_prompt: Mutex::default(),
            #[cfg(test)]
            touch_id_available_override: Mutex::default(),
            #[cfg(test)]
            biometric_hook: Mutex::default(),
            idle: Mutex::default(),
            busy: AtomicUsize::new(0),
            shutdown: Notify::new(),
            watchers: Watchers::default(),
            ask: ask::AskHub::default(),
            logins: browser::Logins::default(),
            callers: caller::Callers::new(),
            taints: Mutex::default(),
            activity: Mutex::default(),
            autofill_fill_rate: Mutex::default(),
            autofill_passkey_rate: Mutex::default(),
            guesses: guesses::Guesses::default(),
            send_server: tokio::sync::Mutex::default(),
            stopping: watch::channel(false).0,
            update: Mutex::default(),
        })
    }

    /// Holds off the idle lock until dropped: for a request waiting on the
    /// user (a Touch ID prompt, a passphrase check).
    fn busy(&self) -> Busy<'_> {
        self.busy.fetch_add(1, Ordering::SeqCst);
        Busy(&self.busy)
    }

    fn interrupt_op(&self) {
        self.interrupts.send_modify(|n| *n += 1);
    }

    pub(super) fn remote_lock(&self, vault: VaultId) -> Arc<tokio::sync::Mutex<()>> {
        let mut map = lock(&self.remote_locks);
        map.retain(|_, entry| Arc::strong_count(entry) > 1);
        map.entry(vault)
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    /// A wiped or expired Touch ID slot was found: say so now and after a
    /// restart, until enrollment succeeds.
    fn mark_touch_id_reset(&self) {
        self.biometric_was_enrolled.store(true, Ordering::SeqCst);
        biometric::note_reset(&self.paths.touch_id_reset(), true);
    }

    /// Touch ID is enrolled (or the store is new): no "reset" to report.
    fn mark_touch_id_enrolled(&self) {
        biometric::note_reset(&self.paths.touch_id_reset(), false);
    }

    /// The store's Touch ID slot as it is now, kept in memory so `status`
    /// never opens the sealed store. A slot means enrolled; no slot leaves
    /// `biometric_was_enrolled` as it was, since a wipe must still be
    /// reported until enrollment succeeds.
    fn remember_slot(&self, meta: Option<biometric::TokenMeta>) {
        if meta.is_some() {
            self.biometric_was_enrolled.store(true, Ordering::SeqCst);
            self.mark_touch_id_enrolled();
        }
        *lock(&self.biometric_slot) = meta;
    }

    fn cancel_biometric_prompt(&self) {
        if let Some(flight) = lock(&self.biometric_flight).as_ref() {
            flight.cancel.cancel();
        }
        if let Some(prompt) = lock(&self.passkey_prompt).as_ref() {
            prompt.cancel();
        }
    }
}

/// See [`Daemon::busy`].
struct Busy<'a>(&'a AtomicUsize);

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.cancel_biometric_prompt();
    }
}

#[derive(Default)]
struct Idle {
    timeout: Option<Duration>,
    deadline: Option<Instant>,
}

/// The first 8 hex of an id: enough to tell things apart in a log line or a
/// message, and never the whole id or a name someone chose.
pub(crate) fn short_id(id: impl std::fmt::Display) -> String {
    let id = id.to_string();
    id[..id.len().min(8)].to_owned()
}

/// Whether `error` says the passphrase was wrong.
fn wrong_passphrase(error: &anyhow::Error) -> bool {
    error.chain().any(|e| {
        matches!(
            e.downcast_ref::<crate::disk::Error>(),
            Some(crate::disk::Error::WrongPassphrase)
        )
    })
}

impl Daemon {
    /// The live membership gate a test node should use: a paired phone is
    /// admitted as soon as `refresh` publishes the new member.
    #[cfg(test)]
    #[cfg(unix)]
    pub(crate) fn test_gate(&self) -> Arc<dyn Membership> {
        Arc::new(DaemonMembership {
            sync: self.members.clone(),
            approve: self.approve_members.clone(),
            introductions: self.introductions.clone(),
        })
    }

    /// Whether the OS screen is currently reported as locked.
    pub(crate) fn is_screen_locked(&self) -> bool {
        self.screen_locked.load(Ordering::Acquire)
    }

    /// Whether a locked store may open Deadbolt's `ask-locked` card and wait
    /// for the person to unlock (never while the OS screen is locked, when the
    /// caller or daemon opted out with `DEADBOLT_NO_UI`, or before a v2 store
    /// is initialized).
    pub(crate) fn can_prompt_unlock(&self, caller_no_ui: bool) -> bool {
        !caller_no_ui
            && crate::disk::is_initialized(&self.paths.data)
            && !self.is_screen_locked()
            && !crate::app::no_ui()
    }

    /// Locks on sleep (`lock_on_sleep`) and screen lock (`lock_on_screen_lock`).
    /// With `lock_on_sleep` off, time asleep still counts against the idle
    /// timeout: the monotonic clock stops while asleep, the wall clock doesn't.
    /// `WatcherLost` fails closed unless both settings are explicitly off.
    async fn follow_system(self: Arc<Self>, mut events: mpsc::Receiver<SystemEvent>) {
        while let Some(event) = events.recv().await {
            match event {
                SystemEvent::ScreenUnlocked => {
                    self.screen_locked.store(false, Ordering::Release);
                    self.watchers.screen_unlocked();
                    continue;
                }
                SystemEvent::ScreenState { locked } => {
                    self.screen_locked.store(locked, Ordering::Release);
                    continue;
                }
                SystemEvent::ScreenLocked => {
                    self.screen_locked.store(true, Ordering::Release);
                }
                SystemEvent::WatcherLost => {
                    // Fail closed while the screen-lock watcher is down; cleared
                    // on reconnect when the watcher reports `state=unlocked`.
                    self.screen_locked.store(true, Ordering::Release);
                }
                SystemEvent::HidIdle(idle) => {
                    // Active Mac keyboard/mouse input resets the idle timer only
                    // while the screen is unlocked.
                    if idle < Duration::from_secs(5)
                        && !self.is_screen_locked()
                        && lock(&self.session).is_some()
                    {
                        self.touch();
                    }
                    continue;
                }
                SystemEvent::Sleep | SystemEvent::Slept(_) => {}
            }
            // The session the event is about, read before anything waits:
            // `transition` can let a lock and a fresh unlock go by, and both
            // a lock and a sleep must never act on a session newer than the
            // event that asked.
            let Some(epoch) = lock(&self.session).as_ref().map(|s| s.epoch) else {
                // Store is already locked: if an `ask-locked` prompt is open and
                // the OS screen locks or the machine sleeps, dismiss it at once so
                // the waiting caller fails fast with `locked` instead of hanging 60s.
                self.retire_asks_for_shutdown().await;
                continue;
            };
            let enabled = match Config::load(&self.paths.config) {
                Ok(config) => match event {
                    SystemEvent::ScreenLocked => config.lock_on_screen_lock(),
                    SystemEvent::Sleep | SystemEvent::Slept(_) => config.lock_on_sleep(),
                    SystemEvent::WatcherLost => {
                        config.lock_on_sleep() || config.lock_on_screen_lock()
                    }
                    SystemEvent::ScreenUnlocked
                    | SystemEvent::ScreenState { .. }
                    | SystemEvent::HidIdle(_) => false,
                },
                Err(error) => {
                    warn!("{error:#}; locking anyway");
                    true
                }
            };
            if enabled {
                info!(?event, "locking");
                self.lock_if_epoch(epoch).await;
            } else if let SystemEvent::Slept(slept) = event {
                // A deadline the sleep carried past locks now, not at the
                // next periodic check.
                self.advance_idle(slept, epoch);
                self.check_idle().await;
                // The network likely changed: peers backing off are worth a
                // try now.
                self.signal_sync(|s| s.network = true);
            }
        }
    }

    async fn setup(
        self: &Arc<Self>,
        passphrase: zeroize::Zeroizing<String>,
        device_name: String,
    ) -> Result<()> {
        self.cancel_biometric_prompt();
        let _transition = self.transition.lock().await;
        self.settle_activity(true);
        *lock(&self.biometric_cooldown_until) = None;
        if crate::disk::is_initialized(&self.paths.data) {
            bail!("this device is already set up");
        }
        // DELETABLE(v1-migrate)
        refuse_v1_setup(&self.paths.data)?;
        let device_name = clean_name(&device_name);
        if device_name.is_empty() {
            bail!("the device name cannot be empty");
        }
        if passphrase.is_empty() {
            bail!("the passphrase cannot be empty");
        }
        let dir = self.paths.data.clone();
        let params = self.kdf;
        let loaded = tokio::task::spawn_blocking(move || {
            Loaded::setup(&dir, passphrase.as_bytes(), &device_name, params)
        })
        .await??;
        self.biometric_was_enrolled.store(false, Ordering::SeqCst);
        self.mark_touch_id_enrolled();
        self.remember_slot(None);
        self.start(loaded, None, &_transition).await
    }

    /// First run through a join: creates the store with the device key that
    /// joined and stores the vault it received, then unlocks.
    async fn setup_joined(
        self: &Arc<Self>,
        joined: pairing::Fresh,
        passphrase: crate::protocol::Secret,
    ) -> Result<crate::protocol::VaultInfo> {
        self.cancel_biometric_prompt();
        let _transition = self.transition.lock().await;
        self.settle_activity(true);
        *lock(&self.biometric_cooldown_until) = None;
        if crate::disk::is_initialized(&self.paths.data) {
            bail!("this device was set up meanwhile; nothing from the join was saved");
        }
        // DELETABLE(v1-migrate)
        refuse_v1_setup(&self.paths.data)?;
        if passphrase.expose().is_empty() {
            bail!("the passphrase cannot be empty");
        }
        let dir = self.paths.data.clone();
        let params = self.kdf;
        let (loaded, vault) =
            tokio::task::spawn_blocking(move || joined.persist(&dir, &passphrase, params))
                .await??;
        self.biometric_was_enrolled.store(false, Ordering::SeqCst);
        self.mark_touch_id_enrolled();
        self.remember_slot(None);
        self.start(loaded, None, &_transition).await?;
        Ok(vault)
    }

    /// Unlocks with `passphrase`. While unlocked, it changes the idle
    /// timeout: to a shorter one at once, to a longer one (or never) only if
    /// the passphrase is right. A Touch ID prompt in flight is cancelled only
    /// once the passphrase has opened the store.
    /// Returns the vaults it moved from a v1 store first, if any
    /// (DELETABLE(v1-migrate): back to `Result<()>` with it).
    #[cfg(test)]
    #[cfg(unix)]
    async fn unlock(
        self: &Arc<Self>,
        passphrase: zeroize::Zeroizing<String>,
        timeout_secs: Option<u64>,
    ) -> Result<Vec<crate::protocol::MigratedVault>> {
        self.unlock_for(passphrase, timeout_secs, true).await
    }

    async fn unlock_for(
        self: &Arc<Self>,
        passphrase: zeroize::Zeroizing<String>,
        timeout_secs: Option<u64>,
        can_show_kits: bool,
    ) -> Result<Vec<crate::protocol::MigratedVault>> {
        let _transition = self.transition.lock().await;
        self.close_quarantined(&_transition).await;
        self.settle_activity(true);
        *lock(&self.biometric_cooldown_until) = None;
        let open = lock(&self.session).as_ref().map(|s| {
            s.ensure_usable()?;
            Ok::<_, anyhow::Error>(s.store.passphrase_check()?)
        });
        if let Some(check) = open {
            let check = check?;
            if !can_show_kits {
                self.with(|s| upgrade::require_collected(s))?;
            }
            if self.with(|s| Ok(upgrade::pending(s)?.is_empty()))?
                && self.with(|_| self.tighten_timeout(timeout_secs))?
            {
                return Ok(Vec::new());
            }
            let turn = self.guesses.turn()?;
            let right =
                tokio::task::spawn_blocking(move || check.matches(passphrase.as_bytes())).await?;
            turn.settle(right);
            if !right {
                return Err(crate::disk::Error::WrongPassphrase.into());
            }
            return self.with(|s| {
                self.set_timeout(timeout_secs)?;
                upgrade::pending(s)
            });
        }
        if !set_up(&self.paths.data) {
            return Err(fail(
                ErrorCode::NotInitialized,
                "this device is not set up; run `deadbolt init` or `deadbolt join`",
            ));
        }
        let dir = self.paths.data.clone();
        let want_mode = Config::load(&self.paths.config)
            .ok()
            .and_then(|c| biometric::SlotMode::of(c.unlock_method()));
        let enroll_mode = match want_mode {
            Some(mode) => {
                let bio = self.refresh_biometric_status().await;
                let ok = match mode {
                    biometric::SlotMode::Biometry => bio.is_available(),
                    biometric::SlotMode::DeviceSession => bio.is_session_available(),
                };
                ok.then_some(mode)
            }
            None => None,
        };
        let now = session::now();
        let params = self.kdf;
        let turn = self.guesses.turn()?;
        // The two slow steps, timed apart: the passphrase's Argon2id and
        // opening the sealed store. A span made on the blocking thread is a
        // root of its own, so the request's place is taken here first.
        let parent = telemetry::current();
        let opened = tokio::task::spawn_blocking(move || {
            // DELETABLE(v1-migrate): a v1 store moves to v2 first.
            migrate_first(&dir, passphrase.as_bytes(), params)?;
            let mut kdf = parent.map_or_else(
                || telemetry::Span::root("daemon.unlock.kdf"),
                |parent| telemetry::Span::child_of(parent, "daemon.unlock.kdf"),
            );
            let store = match crate::disk::unlock(&dir, passphrase.as_bytes()) {
                Ok(store) => {
                    kdf.ok();
                    store
                }
                Err(error) => {
                    // A wrong passphrase is the expected failure, and the one
                    // callers act on; anything else is a store that can't be
                    // opened. Never the error's text.
                    let error = anyhow::Error::from(error);
                    kdf.fail(Some(if wrong_passphrase(&error) {
                        "wrong-passphrase"
                    } else {
                        "failed"
                    }));
                    kdf.end();
                    return Err(error);
                }
            };
            kdf.end();
            let mut open = parent.map_or_else(
                || telemetry::Span::root("daemon.unlock.open"),
                |parent| telemetry::Span::child_of(parent, "daemon.unlock.open"),
            );
            let loaded = match Loaded::from_unlocked(store) {
                Ok(loaded) => {
                    open.ok();
                    loaded
                }
                Err(error) => {
                    open.fail(Some("failed"));
                    open.end();
                    return Err(error);
                }
            };
            open.end();
            let migrated = upgrade::pending(&loaded)?;
            if !can_show_kits {
                upgrade::require_collected(&loaded)?;
            }
            if migrated.is_empty()
                && let Some(mode) = enroll_mode
                && let Err(error) = biometric::enroll_for(&loaded.store, mode, now)
            {
                warn!(?mode, "quick unlock enrollment on unlock failed: {error:#}");
            }
            let meta =
                biometric::token_meta(loaded.store.biometric_token().ok().flatten().as_deref());
            Ok::<_, anyhow::Error>((loaded, meta, migrated))
        })
        .await?;
        match &opened {
            Ok(_) => turn.settle(true),
            Err(error) if wrong_passphrase(error) => turn.settle(false),
            // Neither right nor wrong (a damaged store, a store in use).
            Err(_) => drop(turn),
        }
        let (loaded, slot_meta, migrated) = opened?;
        self.cancel_biometric_prompt();
        self.remember_slot(slot_meta);
        self.start(loaded, timeout_secs, &_transition).await?;
        Ok(migrated)
    }

    /// Unlocks with Touch ID. While unlocked, it changes the idle timeout:
    /// to a shorter one at once, to a longer one (or never) only after a
    /// Touch ID prompt succeeds. Requests use [`Daemon::unlock_biometric_for`];
    /// this is what a test calls.
    #[cfg(test)]
    #[cfg(unix)]
    async fn unlock_biometric(self: &Arc<Self>, timeout_secs: Option<u64>) -> Result<()> {
        self.unlock_biometric_with_reason(timeout_secs, UNLOCK_REASON)
            .await
            .map(drop)
    }

    /// A Touch ID unlock for a request that may hang up while the sheet is up:
    /// a closed connection ends the wait as a cancel, and a prompt the user
    /// cancelled or left unanswered reads as one too. `Ok(true)` when this
    /// call's own prompt unsealed the key.
    pub(super) async fn unlock_biometric_for(
        self: &Arc<Self>,
        conv: &Conversation,
        timeout_secs: Option<u64>,
        reason: &str,
    ) -> Result<bool> {
        let outcome = tokio::select! {
            res = self.unlock_biometric_with_reason(timeout_secs, reason) => res,
            () = conv.closed() => {
                return Err(fail(ErrorCode::Cancelled, "the request was cancelled"));
            }
        };
        match outcome {
            Ok(unsealed_here) => Ok(unsealed_here),
            Err(error) if commands::reply_code(&error) == ErrorCode::Cancelled => {
                Err(fail(ErrorCode::Cancelled, error.to_string()))
            }
            Err(error) => Err(error),
        }
    }

    /// Like [`Daemon::unlock_biometric`], with a custom `reason` on the Touch ID
    /// sheet. Returns `Ok(true)` only when this call's own Touch ID prompt
    /// unsealed the biometric key (as opposed to returning early while already
    /// unlocked or coalescing onto another caller's prompt).
    pub(super) async fn unlock_biometric_with_reason(
        self: &Arc<Self>,
        timeout_secs: Option<u64>,
        reason: &str,
    ) -> Result<bool> {
        let (unlocked, epoch) = {
            let transition = self.transition.lock().await;
            self.close_quarantined(&transition).await;
            // A lock or stop during the prompt bumps the epoch; the leader must
            // not start a session for a request the user ended meanwhile.
            let epoch = *self.interrupts.borrow();
            let unlocked = lock(&self.session)
                .as_ref()
                .map(|s| upgrade::require_collected(s))
                .transpose()?
                .is_some();
            (unlocked, epoch)
        };
        if unlocked && self.with(|_| self.tighten_timeout(timeout_secs))? {
            return Ok(false);
        }
        if !unlocked && !crate::disk::is_initialized(&self.paths.data) {
            // DELETABLE(v1-migrate): a v1 store has no Touch ID slot yet.
            if v1_store(&self.paths.data) {
                return Err(fail(
                    ErrorCode::Locked,
                    "unlock with your passphrase once to upgrade to v2",
                ));
            }
            return Err(fail(
                ErrorCode::NotInitialized,
                "this device is not set up; run `deadbolt init` or `deadbolt join`",
            ));
        }
        let config = Config::load(&self.paths.config)?;
        let Some(mode) = biometric::SlotMode::of(config.unlock_method()) else {
            bail!(
                "Quick unlock is not enabled; turn it on in Settings or run `deadbolt touchid on`"
            );
        };
        let max_age_secs = config.passphrase_after()?.map(|d| d.as_secs());
        if let Some(until) = *lock(&self.biometric_cooldown_until)
            && Instant::now() < until
        {
            return Err(biometric::UnlockError::Cancelled.into());
        }

        // One flight at a time: a caller that finds one joins it, and the
        // caller that starts one hands the leader to its own task, so a
        // request that hangs up never detaches the store opening from
        // `transition` or leaves a prompt nobody waits for.
        let (flight, leading, _waiter) = {
            let mut guard = lock(&self.biometric_flight);
            if let Some(existing) = guard.as_ref() {
                (existing.clone(), false, existing.watch(self.clone()))
            } else {
                let (flight, done_tx) = BiometricFlight::new();
                *guard = Some(flight.clone());
                let owner = FlightOwner {
                    daemon: self.clone(),
                    cancel: flight.cancel.clone(),
                    done_tx: Some(done_tx),
                };
                let leader = self.clone();
                let cancel = flight.cancel.clone();
                let opening = flight.opening.clone();
                let reason = reason.to_string();
                tokio::spawn(async move {
                    let mut owner = owner;
                    let res = leader
                        .run_biometric_leader(
                            mode,
                            max_age_secs,
                            timeout_secs,
                            &reason,
                            cancel,
                            epoch,
                            opening,
                        )
                        .await;
                    owner.finish(res.map_err(|error| BiometricFailure::of(&error)));
                });
                let waiter = flight.watch(self.clone());
                (flight, true, waiter)
            }
        };

        // `_waiter` holds this caller's place until it gets an answer or
        // hangs up: the last one to leave ends a prompt the store was not
        // about to open from.
        let mut rx = flight.rx.clone();
        let outcome = rx
            .wait_for(Option::is_some)
            .await
            .ok()
            .and_then(|value| value.clone())
            .unwrap_or(Err(BiometricFailure::Cancelled));
        match outcome {
            // The leader's own request already set the timeout its sheet
            // asked for. A caller that joined the prompt may only shorten
            // what that request set, and never claims `unsealed_here = true`
            // for passkey UV.
            Ok(unsealed_here) if leading => Ok(unsealed_here),
            Ok(_) => self
                .with(|_| self.tighten_timeout(timeout_secs))
                .map(|_| false),
            Err(BiometricFailure::Other(msg)) if msg == upgrade::COLLECT_KITS => {
                Err(fail(ErrorCode::Locked, msg))
            }
            Err(failure) => Err(failure.into_error()),
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "leader carries mode, cadence, timeout, reason, cancellation, epoch and opening latch"
    )]
    async fn run_biometric_leader(
        self: &Arc<Self>,
        mode: biometric::SlotMode,
        max_age_secs: Option<u64>,
        timeout_secs: Option<u64>,
        reason: &str,
        cancel: Arc<biometric::CancelHandle>,
        epoch: u64,
        opening: Arc<AtomicBool>,
    ) -> Result<bool> {
        let now = session::now();
        let boot_uuid = self.biometric_status().boot_uuid;
        // A lock or stop may have landed between the flight's own epoch
        // capture and this leader starting: never show a prompt for it.
        if *self.interrupts.borrow() != epoch {
            return Err(biometric::UnlockError::Cancelled.into());
        }
        let token = {
            let _transition = self.transition.lock().await;
            self.close_quarantined(&_transition).await;
            let open = lock(&self.session).as_ref().map(|s| {
                s.ensure_usable()?;
                upgrade::require_collected(s)?;
                Ok::<_, anyhow::Error>(s.store.biometric_token()?)
            });
            if let Some(token) = open {
                let token = token?;
                // Unlocked: the prompt only verifies a longer timeout.
                if self.with(|_| self.tighten_timeout(timeout_secs))? {
                    return Ok(false);
                }
                let Some(token) = token else {
                    return Err(biometric::UnlockError::NotEnrolled.into());
                };
                if let Err(err) = biometric::validate_token_for(
                    &token,
                    mode,
                    mode == biometric::SlotMode::Biometry,
                    max_age_secs,
                    boot_uuid,
                    now,
                ) {
                    return Err(err.into());
                }
                token
            } else {
                let dir = self.paths.data.clone();
                let raw =
                    tokio::task::spawn_blocking(move || crate::disk::biometric_token(&dir)).await?;
                let token = match raw {
                    Ok(Some(token)) => token,
                    Ok(None) => {
                        self.remember_slot(None);
                        return Err(biometric::UnlockError::NotEnrolled.into());
                    }
                    Err(ref err) if biometric::is_biometric_slot_error(err) => {
                        let msg = err.to_string();
                        let dir = self.paths.data.clone();
                        drop(
                            tokio::task::spawn_blocking(move || crate::disk::clear_biometric(&dir))
                                .await,
                        );
                        self.mark_touch_id_reset();
                        self.remember_slot(None);
                        return Err(biometric::UnlockError::Invalidated(msg).into());
                    }
                    Err(err) => return Err(err.into()),
                };
                if let Err(err) = biometric::validate_token_for(
                    &token,
                    mode,
                    mode == biometric::SlotMode::Biometry,
                    max_age_secs,
                    boot_uuid,
                    now,
                ) {
                    let dir = self.paths.data.clone();
                    let expected = token.clone();
                    drop(
                        tokio::task::spawn_blocking(move || {
                            biometric::clear_biometric_if_matches(&dir, &expected)
                        })
                        .await,
                    );
                    self.mark_touch_id_reset();
                    self.remember_slot(None);
                    return Err(err.into());
                }
                token
            }
        };

        // Run the interactive Touch ID unseal WITHOUT holding `self.transition`
        // or keeping the sealed store open, so a concurrent passphrase Unlock or
        // Lock can cancel the prompt immediately and never hits `Error::InUse`.
        // A lock or stop since the flight began ends it before the prompt.
        if *self.interrupts.borrow() != epoch {
            return Err(biometric::UnlockError::Cancelled.into());
        }
        let prompt_reason = reason.to_string();
        // The one interactive unseal, on a blocking thread so the prompt can
        // be cancelled from another one. Tests swap the Touch ID helper for a
        // hook.
        let unseal = |cancel: Arc<biometric::CancelHandle>, token: Vec<u8>| {
            let reason = prompt_reason.clone();
            // Spans are made here, in the task: a task-local parent doesn't
            // follow a blocking thread. The wait is the user's, so it gets
            // its own span whatever it ends with.
            let mut span = telemetry::child("daemon.biometric.unseal");
            tokio::task::spawn_blocking(move || {
                let unsealed = biometric::unseal_token_for(
                    &token,
                    mode,
                    max_age_secs,
                    boot_uuid,
                    now,
                    &reason,
                    &cancel,
                    biometric::PROMPT_TIMEOUT,
                );
                match &unsealed {
                    Ok(_) => span.ok(),
                    Err(error) => span.fail(Some(error.kind())),
                }
                span.end();
                unsealed
            })
        };
        #[cfg(test)]
        let hook = lock(&self.biometric_hook).clone();
        #[cfg(test)]
        let unsealed = match hook {
            Some(hook) => {
                let cancel = cancel.clone();
                tokio::task::spawn_blocking(move || hook(&cancel)).await?
            }
            None => unseal(cancel.clone(), token.clone()).await?,
        };
        #[cfg(not(test))]
        let unsealed = unseal(cancel.clone(), token.clone()).await?;

        let key = match unsealed {
            Ok(key) => key,
            Err(biometric::UnlockError::Cancelled) => {
                if !cancel.is_cancelled() {
                    *lock(&self.biometric_cooldown_until) =
                        Some(Instant::now() + BIOMETRIC_CANCEL_COOLDOWN);
                }
                return Err(biometric::UnlockError::Cancelled.into());
            }
            Err(
                err @ (biometric::UnlockError::Invalidated(_) | biometric::UnlockError::Expired(_)),
            ) => {
                if !cancel.is_cancelled() {
                    let _transition = self.transition.lock().await;
                    if !cancel.is_cancelled() && lock(&self.session).is_none() {
                        let dir = self.paths.data.clone();
                        let expected = token.clone();
                        let cleared = tokio::task::spawn_blocking(move || {
                            biometric::clear_biometric_if_matches(&dir, &expected)
                        })
                        .await
                        .unwrap_or(false);
                        if cleared {
                            self.mark_touch_id_reset();
                            self.remember_slot(None);
                        }
                    }
                }
                return Err(err.into());
            }
            Err(err) => return Err(err.into()),
        };

        let _transition = self.transition.lock().await;
        // A lock or stop since the flight began: the prompt was for a session
        // the user ended, so never start one.
        if *self.interrupts.borrow() != epoch {
            return Err(biometric::UnlockError::Cancelled.into());
        }
        {
            // The flight lock: a caller hanging up clears the flight only
            // under it, so a leader that sets `opening` here is never one
            // whose last waiter already cancelled the prompt.
            let _flight = lock(&self.biometric_flight);
            if cancel.is_cancelled() {
                return Err(biometric::UnlockError::Cancelled.into());
            }
            // The store may be opened from here on: the work finishes even
            // with every caller gone, so the pack's lock never outlives its
            // last waiter.
            opening.store(true, Ordering::SeqCst);
        }
        self.close_quarantined(&_transition).await;
        if lock(&self.session).is_some() {
            // Unlocked meanwhile: the key must still open this store's
            // biometric slot before the prompt counts as a passkey UV.
            let valid = self.with(|s| {
                upgrade::require_collected(s)?;
                let valid = s.store.check_biometric(&key)?;
                if valid {
                    self.set_timeout(timeout_secs)?;
                } else {
                    self.tighten_timeout(timeout_secs)?;
                }
                Ok(valid)
            })?;
            // Only a real Touch ID finger tap satisfies WebAuthn user verification;
            // `With this Mac` unlocks the vault without claiming UV.
            return Ok(valid && mode == biometric::SlotMode::Biometry);
        }
        if cancel.is_cancelled() {
            return Err(biometric::UnlockError::Cancelled.into());
        }

        let dir = self.paths.data.clone();
        let expected_token = token;
        let opened =
            tokio::task::spawn_blocking(move || match crate::disk::unlock_biometric(&dir, &key) {
                Ok(store) => {
                    let meta =
                        biometric::token_meta(store.biometric_token().ok().flatten().as_deref());
                    let loaded = Loaded::from_unlocked(store)
                        .map_err(|e| (biometric::UnlockError::from(e), false))?;
                    Ok((loaded, meta))
                }
                Err(ref err) if biometric::is_biometric_slot_error(err) => {
                    let cleared = biometric::clear_biometric_if_matches(&dir, &expected_token);
                    Err((
                        biometric::UnlockError::Invalidated(
                            "biometric key rejected by store header".into(),
                        ),
                        cleared,
                    ))
                }
                Err(err) => Err((biometric::UnlockError::Store(err), false)),
            })
            .await?;

        let (loaded, meta) = match opened {
            Ok(pair) => pair,
            Err((err, cleared)) => {
                if cleared {
                    self.biometric_was_enrolled.store(true, Ordering::SeqCst);
                    self.remember_slot(None);
                }
                // The typed error, not its text: a caller that reads a
                // cancellation (or a reset) as one still can.
                return Err(err.into());
            }
        };

        upgrade::require_collected(&loaded)?;
        self.remember_slot(meta);
        self.start(loaded, timeout_secs, &_transition).await?;
        // Only a real Touch ID finger tap satisfies WebAuthn user verification;
        // `With this Mac` unlocks the vault without claiming UV.
        Ok(mode == biometric::SlotMode::Biometry)
    }

    async fn clear_enrolled_slot(&self) -> Result<()> {
        self.biometric_was_enrolled.store(false, Ordering::SeqCst);
        self.remember_slot(None);
        let clear_open = {
            let guard = lock(&self.session);
            guard.as_ref().map(|s| s.store.clear_biometric())
        };
        match clear_open {
            Some(res) => {
                res.context("clearing quick unlock key slot")?;
            }
            None if crate::disk::is_initialized(&self.paths.data) => {
                let dir = self.paths.data.clone();
                tokio::task::spawn_blocking(move || crate::disk::clear_biometric(&dir))
                    .await?
                    .context("clearing quick unlock key slot")?;
            }
            None => {}
        }
        Ok(())
    }

    async fn enroll_method(&self, mode: biometric::SlotMode) -> Result<biometric::SealedBiometric> {
        let bio = self.refresh_biometric_status().await;
        match mode {
            biometric::SlotMode::Biometry if !bio.is_available() => {
                bail!("Touch ID is not available on this Mac");
            }
            biometric::SlotMode::DeviceSession if !bio.is_session_available() => {
                bail!("With this Mac unlock requires a Mac with a Secure Enclave");
            }
            _ => {}
        }
        if lock(&self.session).is_none() {
            return Err(if set_up(&self.paths.data) {
                fail(ErrorCode::Locked, "locked: run `deadbolt unlock`")
            } else {
                fail(
                    ErrorCode::NotInitialized,
                    "this device is not set up; run `deadbolt init` or `deadbolt join`",
                )
            });
        }
        let now = session::now();
        let sealed =
            tokio::task::spawn_blocking(move || biometric::seal_new_for(mode, now)).await??;
        Ok(sealed)
    }

    async fn set_touch_id(&self, enabled: bool) -> Result<()> {
        self.cancel_biometric_prompt();
        let _transition = self.transition.lock().await;
        self.settle_activity(true);
        *lock(&self.biometric_cooldown_until) = None;
        if enabled {
            let sealed = self.enroll_method(biometric::SlotMode::Biometry).await?;
            self.with(|s| {
                s.store
                    .set_biometric(&sealed.key, &sealed.token)
                    .context("saving Touch ID key slot")?;
                crate::config::set_touch_id(&self.paths.config, true)
                    .context("updating config.toml")
            })?;
            self.remember_slot(Some(sealed.meta));
            self.watchers.settings();
            Ok(())
        } else {
            // Wipe the enrolled slot first, in memory and on disk: an
            // unwritable or malformed `config.toml` must never leave a key
            // that unlocks the vault live behind a switch that says off.
            self.clear_enrolled_slot().await?;
            crate::config::set_touch_id(&self.paths.config, false)
                .context("updating config.toml")?;
            self.watchers.settings();
            Ok(())
        }
    }

    /// Changes what Settings holds, in `config.toml`, and applies a new idle
    /// timeout or quick-unlock method to the open vault at once.
    async fn set_settings(&self, patch: crate::config::SettingsPatch) -> Result<()> {
        if patch.is_empty() {
            bail!("no setting to change");
        }
        // One writer at a time, so two settings changes can't drop each other,
        // and only an unlocked, usable vault may weaken its own lock: a locked
        // or quarantined store can't have its idle timeout or lock-on-sleep
        // changed behind its back.
        self.cancel_biometric_prompt();
        let transition = self.transition.lock().await;
        self.with(|_| Ok(()))?;
        let timeout = patch
            .unlock_timeout_secs
            .map(|secs| self.requested_timeout(Some(secs)))
            .transpose()?;
        // Pre-validate config rules before touching hardware or disk slots.
        let current = Config::load(&self.paths.config)?;
        let target_method = patch
            .unlock_method
            .unwrap_or_else(|| current.unlock_method());
        if target_method == crate::protocol::UnlockMethod::DeviceSession
            && patch.lock_on_sleep == Some(false)
        {
            bail!("lock on sleep must stay on while With this Mac is enabled");
        }
        if target_method == crate::protocol::UnlockMethod::DeviceSession
            && patch.lock_on_screen_lock == Some(false)
        {
            bail!("lock on screen lock must stay on while With this Mac is enabled");
        }
        if let Some(secs) = patch.passphrase_after_secs {
            crate::config::validate_passphrase_after_secs(target_method, secs)?;
        }
        let sealed = match patch.unlock_method {
            Some(crate::protocol::UnlockMethod::Passphrase) => {
                self.clear_enrolled_slot().await?;
                None
            }
            Some(method) => match biometric::SlotMode::of(method) {
                Some(mode) => Some(self.enroll_method(mode).await?),
                None => None,
            },
            None => None,
        };
        if let Some(sealed) = sealed {
            self.with(|s| {
                s.store
                    .set_biometric(&sealed.key, &sealed.token)
                    .context("saving quick unlock key slot")?;
                crate::config::set_settings(&self.paths.config, patch)
                    .context("updating config.toml")
            })?;
            self.remember_slot(Some(sealed.meta));
        } else {
            crate::config::set_settings(&self.paths.config, patch)?;
        }
        if let Some(timeout) = timeout {
            self.apply_timeout(timeout);
        }
        self.watchers.settings();
        let enabled_screen_lock = patch.lock_on_screen_lock == Some(true)
            || patch.unlock_method == Some(crate::protocol::UnlockMethod::DeviceSession);
        if enabled_screen_lock && self.is_screen_locked() {
            info!("locking: lock_on_screen_lock enabled while screen is locked");
            self.interrupt_op();
            self.close_session(&transition).await;
            self.cancel_biometric_prompt();
        }
        Ok(())
    }

    /// How this daemon's nodes reach the network: loopback only under
    /// `DEADBOLT_NET=local`, else through the configured relays.
    fn node_config(&self, key: [u8; 32]) -> Result<NodeConfig> {
        if self.local_net {
            return Ok(NodeConfig::local_only(key));
        }
        let mut config = NodeConfig::new(key);
        config.relays = Config::load(&self.paths.config)?.relays()?;
        if let deadbolt_net::Relays::Custom(urls) = &config.relays {
            info!(count = urls.len(), "using custom relays");
        }
        Ok(config)
    }

    /// The next session's epoch, handed out once per opened session.
    pub(crate) fn next_epoch(&self) -> u64 {
        self.session_epochs.fetch_add(1, Ordering::SeqCst)
    }

    /// Installs an opened store as the session, under the caller's
    /// `transition` guard. The idle timeout is resolved before anything is
    /// installed, and any later error closes what was installed: a bad
    /// `unlock_timeout` can never leave the vault unlocked with no timer.
    async fn start(
        self: &Arc<Self>,
        loaded: Loaded,
        timeout_secs: Option<u64>,
        transition: &tokio::sync::MutexGuard<'_, ()>,
    ) -> Result<()> {
        loaded.ensure_usable()?;
        let timeout = self.requested_timeout(timeout_secs)?;
        let config = self.node_config(loaded.node_key())?;
        let gate: Arc<dyn Membership> = Arc::new(DaemonMembership {
            sync: self.members.clone(),
            approve: self.approve_members.clone(),
            introductions: self.introductions.clone(),
        });
        self.ready.send_replace(false);
        let node = Node::spawn(config, gate, sync::Handler(self.clone())).await?;
        let session = Session::new(loaded, node, self.next_epoch());
        self.refresh(&session);
        self.ready.send_replace(session.peer_set().is_empty());
        let id: DeviceId = session.id;
        *lock(&self.session) = Some(session);
        self.watchers.unlocked();
        self.settle_activity(false);
        self.apply_timeout(timeout);
        let started = self.with(|s| {
            s.sync_task = Some(AbortOnDrop(tokio::spawn(sync::run(self.clone()))));
            s.health_task = Some(AbortOnDrop(tokio::spawn(health::run_background(
                self.clone(),
            ))));
            Ok(())
        });
        if let Err(error) = started {
            warn!("unlock failed after the store opened: {error:#}; locking");
            self.interrupt_op();
            self.close_session(transition).await;
            self.cancel_biometric_prompt();
            return Err(error);
        }
        self.start_approvals();
        self.ask.on_unlocked();
        info!(device = %id, "unlocked");
        Ok(())
    }

    pub(crate) async fn lock(&self) {
        self.lock_at(None).await;
    }

    /// Locks unless the session `epoch` was captured for is gone: a lock and
    /// a fresh unlock after the event already ended it, and locking now
    /// would destroy the newer session.
    async fn lock_if_epoch(&self, epoch: u64) {
        self.lock_at(Some(epoch)).await;
    }

    async fn lock_at(&self, epoch: Option<u64>) {
        let transition = self.transition.lock().await;
        if epoch.is_some_and(|epoch| lock(&self.session).as_ref().map(|s| s.epoch) != Some(epoch)) {
            return;
        }
        self.interrupt_op();
        self.close_session(&transition).await;
        self.cancel_biometric_prompt();
    }

    /// Only an explicit unlock retires quarantine; all normal reads/retries
    /// continue to fail closed. The transition serializes close with open and
    /// lock, and avoids calling lock() while already holding its mutex.
    async fn close_quarantined(&self, transition: &tokio::sync::MutexGuard<'_, ()>) {
        let quarantined = lock(&self.session)
            .as_ref()
            .is_some_and(|s| s.append_uncertain);
        if quarantined {
            // Quarantine already cancelled prompts and background work. Do not
            // cancel a new biometric flight that is authenticating recovery.
            self.close_session(transition).await;
        }
    }

    async fn close_session(&self, _transition: &tokio::sync::MutexGuard<'_, ()>) {
        self.settle_activity(true);
        *lock(&self.biometric_cooldown_until) = None;
        let session = lock(&self.session).take();
        self.ready.send_replace(false);
        self.retire_asks_on_lock(session.as_ref()).await;
        self.logins.on_lock(&self.watchers);
        self.members
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.approve_members
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.introductions.store(false, Ordering::SeqCst);
        *lock(&self.sync_signals) = sync::Signals::default();
        *lock(&self.idle) = Idle::default();
        if let Some(mut session) = session {
            self.watchers.locked();
            session.health_task.take();
            session.sync_task.take();
            session.node.shutdown().await;
            session.engine.lock();
            drop(session);
            info!("locked");
        }
    }
}
