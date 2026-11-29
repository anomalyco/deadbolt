//! The background daemon: the only process that opens the store. Holds it
//! unlocked, runs the iroh node while unlocked, and serves the control socket.

mod activity;
pub mod biometric;
mod caller;
mod commands;
mod connection;
mod forms;
mod guesses;
mod health;
mod import;
mod legacy;
mod lifecycle;
mod macos_autofill;
// DELETABLE(v1-migrate): remove once existing v1 users have migrated to v2.
#[cfg(feature = "v1-migrate")]
pub(crate) mod migrate_v1;
mod pairing;
mod passkeys;
mod recovery;
mod remote;
mod secrets;
mod send;
mod session;
#[cfg(test)]
mod sim;
mod ssh_cleanup;
mod ssh_keys;
mod status;
mod sync;
mod system;
pub(crate) mod taint;
#[cfg(test)]
mod tests;
mod updates;
mod upgrade;
#[cfg(test)]
mod watch_tests;
mod watchers;

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use deadbolt_core::DeviceId;
use deadbolt_engine::{autofill, fail, generate, items};
use deadbolt_net::{Membership, Node, NodeConfig, PeerId};
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tracing::{info, warn};

use crate::config::Config;
use crate::paths::Paths;
use crate::protocol::ErrorCode;
#[cfg(test)]
use crate::protocol::{Command, Message, Reply};
use session::{Loaded, Session, clean_name};
use system::SystemEvent;
#[cfg(test)]
use tokio::io::AsyncWriteExt;
pub(crate) use upgrade::v1_store;
use upgrade::{migrate_first, refuse_v1_setup, set_up};
use watchers::Watchers;

/// Tests read the control line limit from here; the daemon itself uses it in
/// [`lifecycle`].
#[cfg(test)]
pub(super) use crate::protocol::MAX_LINE;
pub use connection::Conversation;
pub(super) use lifecycle::remove_socket;
pub use lifecycle::serve;

const IO_TIMEOUT: Duration = Duration::from_secs(30);
const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
const BIOMETRIC_CANCEL_COOLDOWN: Duration = Duration::from_secs(2);

struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Clone)]
struct BiometricFlight {
    cancel: Arc<biometric::CancelHandle>,
    rx: watch::Receiver<Option<Result<(), BiometricFailure>>>,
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
    session: Mutex<Option<Session>>,
    /// The membership gate: members of any vault this device holds.
    members: Arc<RwLock<HashSet<PeerId>>>,
    /// Cleared on unlock until membership was synced with reachable peers.
    ready: watch::Sender<bool>,
    sync_now: Notify,
    /// Serializes setup, unlock and lock.
    transition: tokio::sync::Mutex<()>,
    /// Held by the one join or pair running.
    pairing: tokio::sync::Mutex<()>,
    /// Bumped by a lock and at shutdown: background work running (a
    /// breach check) stops and writes nothing.
    interrupts: watch::Sender<u64>,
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
    fn new(paths: Paths, local_net: bool, kdf: crate::disk::KdfParams) -> Arc<Daemon> {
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
            members: Arc::default(),
            ready: watch::channel(false).0,
            sync_now: Notify::new(),
            transition: tokio::sync::Mutex::new(()),
            pairing: tokio::sync::Mutex::new(()),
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

    fn cancel_biometric_prompt(&self) {
        if let Some(flight) = self
            .biometric_flight
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            flight.cancel.cancel();
        }
        if let Some(prompt) = self
            .passkey_prompt
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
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
    /// Locks on each sleep or screen-lock event unless `lock_on_sleep` is
    /// off. With it off, time asleep still counts against the idle timeout:
    /// the monotonic clock the timeout runs on stops while the machine
    /// sleeps, the wall clock doesn't, and the difference is the sleep.
    async fn follow_system(self: Arc<Self>, mut events: mpsc::Receiver<SystemEvent>) {
        while let Some(event) = events.recv().await {
            let enabled = match Config::load(&self.paths.config) {
                Ok(config) => config.lock_on_sleep(),
                Err(error) => {
                    warn!("{error:#}; locking anyway");
                    true
                }
            };
            let unlocked = self
                .session
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_some();
            if !unlocked {
                continue;
            }
            if enabled {
                info!(?event, "locking");
                self.lock().await;
            } else if let SystemEvent::Slept(slept) = event {
                // A deadline the sleep carried past locks now, not at the
                // next periodic check.
                self.advance_idle(slept);
                self.check_idle().await;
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
        *self
            .biometric_cooldown_until
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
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
        *self
            .biometric_slot
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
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
        *self
            .biometric_cooldown_until
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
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
        *self
            .biometric_slot
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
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
        *self
            .biometric_cooldown_until
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        let open = self
            .session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|s| {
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
        let want_touch_id = Config::load(&self.paths.config)
            .map(|c| c.touch_id())
            .unwrap_or(false);
        let enroll_touch_id = want_touch_id && self.refresh_touch_id_available().await;
        let now = session::now();
        let params = self.kdf;
        let turn = self.guesses.turn()?;
        let opened = tokio::task::spawn_blocking(move || {
            // DELETABLE(v1-migrate): a v1 store moves to v2 first.
            migrate_first(&dir, passphrase.as_bytes(), params)?;
            let loaded = Loaded::open(&dir, passphrase.as_bytes())?;
            let migrated = upgrade::pending(&loaded)?;
            if !can_show_kits {
                upgrade::require_collected(&loaded)?;
            }
            if migrated.is_empty()
                && enroll_touch_id
                && let Err(error) = biometric::enroll(&loaded.store, now)
            {
                warn!("Touch ID enrollment on unlock failed: {error:#}");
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
        if slot_meta.is_some() {
            self.biometric_was_enrolled.store(true, Ordering::SeqCst);
            self.mark_touch_id_enrolled();
        }
        *self
            .biometric_slot
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = slot_meta;
        self.start(loaded, timeout_secs, &_transition).await?;
        Ok(migrated)
    }

    /// Unlocks with Touch ID. While unlocked, it changes the idle timeout:
    /// to a shorter one at once, to a longer one (or never) only after a
    /// Touch ID prompt succeeds.
    async fn unlock_biometric(self: &Arc<Self>, timeout_secs: Option<u64>) -> Result<()> {
        self.unlock_biometric_with_reason(timeout_secs, "unlock your Deadbolt vaults")
            .await
            .map(drop)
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
            let unlocked = self
                .session
                .lock()
                .unwrap_or_else(|e| e.into_inner())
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
        if !Config::load(&self.paths.config)?.touch_id() {
            bail!(
                "Touch ID unlock is not enabled; turn it on in Settings or run `deadbolt touchid on`"
            );
        }
        if let Some(until) = *self
            .biometric_cooldown_until
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            && Instant::now() < until
        {
            return Err(biometric::UnlockError::Cancelled.into());
        }

        let flight_or_wait = {
            let mut guard = self
                .biometric_flight
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = guard.as_ref() {
                Err(existing.rx.clone())
            } else {
                let cancel = biometric::CancelHandle::new();
                let (tx, rx) = watch::channel(None);
                *guard = Some(BiometricFlight {
                    cancel: cancel.clone(),
                    rx,
                });
                Ok((cancel, tx))
            }
        };

        let (cancel, done_tx) = match flight_or_wait {
            Err(mut rx) => {
                let outcome = rx
                    .wait_for(Option::is_some)
                    .await
                    .ok()
                    .and_then(|v| v.clone())
                    .unwrap_or(Err(BiometricFailure::Cancelled));
                // The finger was for the prompt's own request: this one may
                // only shorten the timeout that request set, and never claims
                // `unsealed_here = true` for passkey UV.
                return match outcome {
                    Ok(()) => self
                        .with(|_| self.tighten_timeout(timeout_secs))
                        .map(|_| false),
                    Err(BiometricFailure::Other(msg)) if msg == upgrade::COLLECT_KITS => {
                        Err(fail(ErrorCode::Locked, msg))
                    }
                    Err(failure) => Err(failure.into_error()),
                };
            }
            Ok(pair) => pair,
        };

        struct FlightCleanup<'a> {
            daemon: &'a Daemon,
            cancel: Arc<biometric::CancelHandle>,
            done_tx: Option<watch::Sender<Option<Result<(), BiometricFailure>>>>,
        }
        impl FlightCleanup<'_> {
            fn clear_flight(&self) {
                let mut guard = self
                    .daemon
                    .biometric_flight
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if guard
                    .as_ref()
                    .is_some_and(|f| Arc::ptr_eq(&f.cancel, &self.cancel))
                {
                    *guard = None;
                }
            }
        }
        impl Drop for FlightCleanup<'_> {
            fn drop(&mut self) {
                self.cancel.cancel();
                self.clear_flight();
                if let Some(tx) = self.done_tx.take() {
                    tx.send_replace(Some(Err(BiometricFailure::Cancelled)));
                }
            }
        }

        let mut cleanup = FlightCleanup {
            daemon: self,
            cancel: cancel.clone(),
            done_tx: Some(done_tx),
        };

        let res = self
            .run_biometric_leader(timeout_secs, reason, cancel.clone(), epoch)
            .await;
        cleanup.clear_flight();
        if let Some(tx) = cleanup.done_tx.take() {
            let broadcast = match &res {
                Ok(_) => Ok(()),
                Err(err) => Err(BiometricFailure::of(err)),
            };
            tx.send_replace(Some(broadcast));
        }
        res
    }

    async fn run_biometric_leader(
        self: &Arc<Self>,
        timeout_secs: Option<u64>,
        reason: &str,
        cancel: Arc<biometric::CancelHandle>,
        epoch: u64,
    ) -> Result<bool> {
        let now = session::now();
        // A lock or stop may have landed between the flight's own epoch
        // capture and this leader starting: never show a prompt for it.
        if *self.interrupts.borrow() != epoch {
            return Err(biometric::UnlockError::Cancelled.into());
        }
        let token = {
            let _transition = self.transition.lock().await;
            self.close_quarantined(&_transition).await;
            let open = self
                .session
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .map(|s| {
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
                if let Err(err) = biometric::validate_token(&token, true, now) {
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
                        *self
                            .biometric_slot
                            .lock()
                            .unwrap_or_else(|e| e.into_inner()) = None;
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
                        *self
                            .biometric_slot
                            .lock()
                            .unwrap_or_else(|e| e.into_inner()) = None;
                        return Err(biometric::UnlockError::Invalidated(msg).into());
                    }
                    Err(err) => return Err(err.into()),
                };
                if let Err(err) = biometric::validate_token(&token, true, now) {
                    let dir = self.paths.data.clone();
                    let expected = token.clone();
                    drop(
                        tokio::task::spawn_blocking(move || {
                            biometric::clear_biometric_if_matches(&dir, &expected)
                        })
                        .await,
                    );
                    self.mark_touch_id_reset();
                    *self
                        .biometric_slot
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()) = None;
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
        let unsealed = {
            #[cfg(test)]
            let hook = self
                .biometric_hook
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            #[cfg(test)]
            if let Some(hook) = hook {
                let cancel_for_hook = cancel.clone();
                tokio::task::spawn_blocking(move || hook(&cancel_for_hook)).await?
            } else {
                let cancel_for_unseal = cancel.clone();
                let token_for_unseal = token.clone();
                tokio::task::spawn_blocking(move || {
                    biometric::unseal_token(
                        &token_for_unseal,
                        now,
                        &prompt_reason,
                        &cancel_for_unseal,
                        biometric::PROMPT_TIMEOUT,
                    )
                })
                .await?
            }
            #[cfg(not(test))]
            {
                let cancel_for_unseal = cancel.clone();
                let token_for_unseal = token.clone();
                tokio::task::spawn_blocking(move || {
                    biometric::unseal_token(
                        &token_for_unseal,
                        now,
                        &prompt_reason,
                        &cancel_for_unseal,
                        biometric::PROMPT_TIMEOUT,
                    )
                })
                .await?
            }
        };

        let key = match unsealed {
            Ok(key) => key,
            Err(biometric::UnlockError::Cancelled) => {
                if !cancel.is_cancelled() {
                    *self
                        .biometric_cooldown_until
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()) =
                        Some(Instant::now() + BIOMETRIC_CANCEL_COOLDOWN);
                }
                return Err(biometric::UnlockError::Cancelled.into());
            }
            Err(
                err @ (biometric::UnlockError::Invalidated(_) | biometric::UnlockError::Expired(_)),
            ) => {
                if !cancel.is_cancelled() {
                    let _transition = self.transition.lock().await;
                    if !cancel.is_cancelled()
                        && self
                            .session
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .is_none()
                    {
                        let dir = self.paths.data.clone();
                        let expected = token.clone();
                        let cleared = tokio::task::spawn_blocking(move || {
                            biometric::clear_biometric_if_matches(&dir, &expected)
                        })
                        .await
                        .unwrap_or(false);
                        if cleared {
                            self.mark_touch_id_reset();
                            *self
                                .biometric_slot
                                .lock()
                                .unwrap_or_else(|e| e.into_inner()) = None;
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
        self.close_quarantined(&_transition).await;
        if self
            .session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
        {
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
            return Ok(valid);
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
                    *self
                        .biometric_slot
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()) = None;
                }
                bail!("{err}");
            }
        };

        upgrade::require_collected(&loaded)?;
        if meta.is_some() {
            self.biometric_was_enrolled.store(true, Ordering::SeqCst);
            self.mark_touch_id_enrolled();
        }
        *self
            .biometric_slot
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = meta;
        self.start(loaded, timeout_secs, &_transition).await?;
        Ok(true)
    }

    async fn set_touch_id(&self, enabled: bool) -> Result<()> {
        self.cancel_biometric_prompt();
        let _transition = self.transition.lock().await;
        self.settle_activity(true);
        *self
            .biometric_cooldown_until
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        if enabled {
            if !self.refresh_touch_id_available().await {
                bail!("Touch ID is not available on this Mac");
            }
            if self
                .session
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_none()
            {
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
            let sealed = tokio::task::spawn_blocking(move || biometric::seal_new(now)).await??;
            self.with(|s| {
                s.store
                    .set_biometric(&sealed.key, &sealed.token)
                    .context("saving Touch ID key slot")?;
                crate::config::set_touch_id(&self.paths.config, true)
                    .context("updating config.toml")
            })?;
            self.biometric_was_enrolled.store(true, Ordering::SeqCst);
            self.mark_touch_id_enrolled();
            *self
                .biometric_slot
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(sealed.meta);
            self.watchers.settings();
            Ok(())
        } else {
            // Wipe the enrolled slot first, in memory and on disk: an
            // unwritable or malformed `config.toml` must never leave a key
            // that unlocks the vault live behind a switch that says off.
            self.biometric_was_enrolled.store(false, Ordering::SeqCst);
            *self
                .biometric_slot
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = None;
            let clear_open = {
                let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
                guard.as_ref().map(|s| s.store.clear_biometric())
            };
            match clear_open {
                Some(res) => {
                    res.context("clearing Touch ID key slot")?;
                }
                None if crate::disk::is_initialized(&self.paths.data) => {
                    let dir = self.paths.data.clone();
                    tokio::task::spawn_blocking(move || crate::disk::clear_biometric(&dir))
                        .await?
                        .context("clearing Touch ID key slot")?;
                }
                None => {}
            }
            crate::config::set_touch_id(&self.paths.config, false)
                .context("updating config.toml")?;
            self.watchers.settings();
            Ok(())
        }
    }

    /// Changes what Settings holds, in `config.toml`, and applies a new idle
    /// timeout to the open vault at once (a locked one reads it on its next
    /// unlock).
    async fn set_settings(
        &self,
        unlock_timeout_secs: Option<u64>,
        lock_on_sleep: Option<bool>,
        clipboard_clear_secs: Option<u64>,
    ) -> Result<()> {
        if unlock_timeout_secs.is_none()
            && lock_on_sleep.is_none()
            && clipboard_clear_secs.is_none()
        {
            bail!("no setting to change");
        }
        // One writer at a time, so two settings changes can't drop each other,
        // and only an unlocked, usable vault may weaken its own lock: a locked
        // or quarantined store can't have its idle timeout or lock-on-sleep
        // changed behind its back.
        let _transition = self.transition.lock().await;
        self.with(|_| Ok(()))?;
        let timeout = unlock_timeout_secs
            .map(|secs| self.requested_timeout(Some(secs)))
            .transpose()?;
        crate::config::set_settings(
            &self.paths.config,
            unlock_timeout_secs,
            lock_on_sleep,
            clipboard_clear_secs,
        )?;
        if let Some(timeout) = timeout {
            self.apply_timeout(timeout);
        }
        self.watchers.settings();
        Ok(())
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
        let secret = loaded.node_key();
        let config = if self.local_net {
            NodeConfig::local_only(secret)
        } else {
            NodeConfig::new(secret)
        };
        let members = self.members.clone();
        let gate: Arc<dyn Membership> = Arc::new(move |id: &[u8; 32]| {
            members
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .contains(id)
        });
        self.ready.send_replace(false);
        let node = Node::spawn(config, gate, sync::Handler(self.clone())).await?;
        let session = Session::new(loaded, node);
        self.refresh(&session);
        self.ready.send_replace(session.peer_set().is_empty());
        let id: DeviceId = session.id;
        *self.session.lock().unwrap_or_else(|e| e.into_inner()) = Some(session);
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
        info!(device = %id, "unlocked");
        Ok(())
    }

    async fn lock(&self) {
        let transition = self.transition.lock().await;
        self.interrupt_op();
        self.close_session(&transition).await;
        self.cancel_biometric_prompt();
    }

    /// Only an explicit unlock retires quarantine; all normal reads/retries
    /// continue to fail closed. The transition serializes close with open and
    /// lock, and avoids calling lock() while already holding its mutex.
    async fn close_quarantined(&self, transition: &tokio::sync::MutexGuard<'_, ()>) {
        let quarantined = self
            .session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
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
        *self
            .biometric_cooldown_until
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        let session = self
            .session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        self.members
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.ready.send_replace(false);
        *self.idle.lock().unwrap_or_else(|e| e.into_inner()) = Idle::default();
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
