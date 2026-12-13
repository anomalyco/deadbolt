//! `MobileSession`: the foreground iOS app's unlocked session, wrapped inside
//! `Mutex<Option<SessionInner>>` with a lock-free cancellation watch + monotonic
//! generation counter so `lock()` deterministically cancels in-flight HTTP calls
//! and wipes all keys (`DeviceRoot`, `seed`, `Engine`, `EpochKeyring`, `CapTable`)
//! immediately without waiting on network timeouts.

pub(crate) mod drain;
mod items;
pub(crate) mod outbox;
pub(crate) mod vaults;

use std::collections::HashMap;
use std::future::{Future, poll_fn};
use std::ops::{Deref, DerefMut};
use std::path::Path;
use std::pin::pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::Poll;
use std::time::{Duration, Instant};

use deadbolt_core::health::{PassphraseStrength, passphrase_strength};
use deadbolt_core::{DeviceId, VaultId};
use deadbolt_engine::Engine;
use deadbolt_engine::clock::Clock;
use deadbolt_net::schedule::Signals;
use deadbolt_proto::peer::clean_name;
use tokio::sync::{Mutex as AsyncMutex, Notify, watch};
use zeroize::Zeroizing;

use crate::approve::ApprovalState;
use crate::net::MobileNet;
use crate::pair::{self, JoinCleanupState, QrInvite};
use crate::remote::run_async;
use crate::store::{KdfParams, MobileStore, random_key};
use crate::types::*;

/// AutoFill `ViewerKeyBundle` TTL: 30 days, refreshed on every foreground repack.
pub const VIEWER_BUNDLE_TTL_SECS: u64 = 30 * 86_400;

pub(crate) const POLL_PASS_BUDGET: Duration = Duration::from_secs(15);
pub(crate) const DECIDE_PASS_BUDGET: Duration = Duration::from_secs(20);
const DEFAULT_PAIR_PASS_BUDGET_MS: u64 = 95_000;

#[cfg(test)]
thread_local! {
    static PAIR_PASS_BUDGET_MS: std::cell::Cell<u64> =
        const { std::cell::Cell::new(DEFAULT_PAIR_PASS_BUDGET_MS) };
}

#[cfg(test)]
pub(crate) fn set_pair_pass_budget_ms_for_test(ms: u64) {
    PAIR_PASS_BUDGET_MS.with(|cell| cell.set(ms));
}

pub(crate) fn pair_pass_budget() -> Duration {
    #[cfg(test)]
    {
        Duration::from_millis(PAIR_PASS_BUDGET_MS.with(std::cell::Cell::get).max(1))
    }
    #[cfg(not(test))]
    {
        Duration::from_millis(DEFAULT_PAIR_PASS_BUDGET_MS)
    }
}

struct WallClock;

impl Clock for WallClock {
    #[expect(
        clippy::disallowed_methods,
        reason = "the mobile session's default clock; callers can pass explicit timestamps"
    )]
    fn now(&self) -> Duration {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "wall-clock fallback when now_unix == 0"
)]
pub(crate) fn resolve_now(now_unix: u64) -> u64 {
    if now_unix > 0 {
        now_unix
    } else {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }
}

#[derive(Clone)]
struct SharedMobileStore(Arc<MobileStore>);

impl deadbolt_engine::VaultStore for SharedMobileStore {
    fn device_seed(&self) -> &[u8; 32] {
        self.0.device_seed()
    }
    fn for_each_frame(
        &self,
        each: &mut dyn FnMut(VaultId, &[u8]) -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        self.0.for_each_frame(each)
    }
    fn append(
        &self,
        vault: VaultId,
        frames: &mut dyn Iterator<Item = &deadbolt_core::v2::Frame>,
    ) -> anyhow::Result<()> {
        self.0.append(vault, frames)
    }
    fn meta_get(&self, name: &str) -> anyhow::Result<Option<Zeroizing<Vec<u8>>>> {
        self.0.meta_get(name)
    }
    fn meta_set(&self, name: &str, value: &[u8]) -> anyhow::Result<()> {
        self.0.meta_set(name, value)
    }
    fn delete_vault(&self, vault: VaultId) -> anyhow::Result<()> {
        self.0.delete_vault(vault)
    }
    fn uncertain(&self, error: &anyhow::Error) -> Option<String> {
        self.0.uncertain(error)
    }
    fn packs(&self) -> Option<&dyn deadbolt_engine::PackStore> {
        Some(&*self.0)
    }
}

pub(crate) struct SessionInner {
    pub(crate) store: Arc<MobileStore>,
    pub(crate) engine: Engine,
    pub(crate) approvals: ApprovalState,
    remote_revs: HashMap<VaultId, u64>,
    remote_cancels: HashMap<VaultId, watch::Sender<u64>>,
}

impl SessionInner {
    pub(crate) fn is_self_rolled_back(&self, vault: VaultId) -> bool {
        self.store.is_self_rolled_back(vault)
    }

    pub(crate) fn mark_self_rolled_back(&mut self, vault: VaultId) -> Result<()> {
        self.store.mark_self_rolled_back(vault)
    }

    pub(crate) fn remote_rev(&self, vault: VaultId) -> u64 {
        self.remote_revs.get(&vault).copied().unwrap_or(0)
    }

    pub(crate) fn bump_remote_rev(&mut self, vault: VaultId) -> u64 {
        let next = self.remote_rev(vault) + 1;
        self.remote_revs.insert(vault, next);
        if let Some(tx) = self.remote_cancels.get(&vault) {
            tx.send_replace(next);
        }
        next
    }

    pub(crate) fn subscribe_remote_rev(&mut self, vault: VaultId) -> (u64, watch::Receiver<u64>) {
        let rev = self.remote_rev(vault);
        let tx = self
            .remote_cancels
            .entry(vault)
            .or_insert_with(|| watch::channel(rev).0);
        (rev, tx.subscribe())
    }
}

pub(crate) struct InnerGuard<'a>(MutexGuard<'a, Option<SessionInner>>);

impl Deref for InnerGuard<'_> {
    type Target = SessionInner;
    #[expect(
        clippy::expect_used,
        reason = "constructed only after guard.is_some() check"
    )]
    fn deref(&self) -> &Self::Target {
        self.0.as_ref().expect("verified unlocked")
    }
}

impl DerefMut for InnerGuard<'_> {
    #[expect(
        clippy::expect_used,
        reason = "constructed only after guard.is_some() check"
    )]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.0.as_mut().expect("verified unlocked")
    }
}

/// The `Arc`-held fields behind every `MobileSession` method and background
/// iroh task. Tasks hold a `Weak<SessionState>`, so `MobileSession` keeps
/// taking `&self` (no UniFFI `Arc<Self>` receiver), and `lock()`/`Drop`
/// cancels and wipes the session exactly once.
pub(crate) struct SessionState {
    pub(crate) inner: Mutex<Option<SessionInner>>,
    pub(crate) cancel: watch::Sender<bool>,
    pub(crate) generation: AtomicU64,
    /// Bumped whenever the direct network is stopped or the session locked,
    /// independently of `generation` (which in-flight vault operations also
    /// check): a node still waiting for its relay must not be installed.
    pub(crate) net_epoch: AtomicU64,
    pub(crate) vault_sync_locks: Mutex<HashMap<VaultId, Arc<AsyncMutex<()>>>>,
    /// The running iroh node, when the network is up.
    pub(crate) net: Mutex<Option<Arc<MobileNet>>>,
    /// Serialises concurrent network starts so a session never binds twice.
    pub(crate) net_start: AsyncMutex<()>,
    /// Approval responses received over `deadbolt/approve/1`, keyed by request hash.
    pub(crate) approval_responses: Mutex<HashMap<[u8; 32], deadbolt_core::approve::SignedResponse>>,
    /// What the per-peer sync scheduler should hear about: local commits,
    /// frames received from a peer, and peers that just reached us.
    pub(crate) sync_signals: Mutex<Signals>,
    /// Wakes the sync loop when [`Signals`] changes.
    pub(crate) sync_now: Notify,
    /// Frames the background loop or an inbound push committed since the
    /// caller last looked, so `sync_peers` still reports them to a UI that
    /// only reloads when `received > 0`.
    pub(crate) pending_received: Mutex<HashMap<DeviceId, u32>>,
    /// Monotonic count of inbound entries committed since unlock, reset on
    /// `lock()`. Unlike [`Self::pending_received`], which `sync_peers()`
    /// drains, this only ever advances, so a UI polling `network_status()`
    /// can tell a live push arrived even after a drain.
    pub(crate) received_seq: AtomicU64,
}

impl SessionState {
    pub(crate) fn guard(&self) -> MutexGuard<'_, Option<SessionInner>> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Tells the sync scheduler something and wakes it.
    pub(crate) fn signal_sync(&self, f: impl FnOnce(&mut Signals)) {
        f(&mut self
            .sync_signals
            .lock()
            .unwrap_or_else(PoisonError::into_inner));
        self.sync_now.notify_one();
    }

    /// A local commit: push it to every peer.
    pub(crate) fn push_changes(&self) {
        self.signal_sync(|s| s.changed = true);
    }

    /// The peer is there right now: its next session shouldn't wait out a
    /// backoff. No wake: the scheduler is already looking at the next due
    /// time and the next local write pushes to it at once.
    pub(crate) fn note_reachable(&self, device: deadbolt_core::DeviceId) {
        self.sync_signals
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .reachable
            .insert(device);
    }

    /// Records frames committed for `device` before a manual pass drains
    /// them: a background or inbound push the caller hasn't reported yet.
    pub(crate) fn note_received(&self, device: DeviceId, count: u32) {
        if count == 0 {
            return;
        }
        self.received_seq
            .fetch_add(u64::from(count), Ordering::AcqRel);
        let mut pending = self
            .pending_received
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let entry = pending.entry(device).or_default();
        *entry = entry.saturating_add(count);
    }

    /// The frames committed by inbound or background pushes that no
    /// `sync_peers()` pass has drained yet, across every peer.
    pub(crate) fn pending_received_total(&self) -> u64 {
        self.pending_received
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .fold(0_u64, |total, &count| {
                total.saturating_add(u64::from(count))
            })
    }

    /// Drains the frames committed for `device` since the last drain.
    pub(crate) fn take_pending_received(&self, device: &DeviceId) -> u32 {
        self.pending_received
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(device)
            .unwrap_or(0)
    }

    /// Aborts the approval inbox and sync loop, then shuts the endpoint
    /// down in the background. Safe to call more than once. Bumps
    /// the network epoch (leaving `generation`, which in-flight unlocked
    /// operations check, untouched) so a `spawn_node` still waiting for its
    /// relay refuses to install the node it was building.
    pub(crate) fn stop_network(&self) {
        let net = {
            let mut slot = self.net.lock().unwrap_or_else(PoisonError::into_inner);
            self.net_epoch.fetch_add(1, Ordering::SeqCst);
            slot.take()
        };
        if let Some(net) = net {
            net.shutdown();
        }
    }

    /// Re-reads the active and admitted member sets from the engine and
    /// applies them to the running node's membership gate.
    pub(crate) fn refresh_network_membership(&self) {
        if let Some(inner) = self.guard().as_ref() {
            crate::net::refresh_membership(self, &inner.engine);
        }
    }
}

impl Drop for SessionState {
    fn drop(&mut self) {
        self.cancel.send_replace(true);
        if let Some(net) = self
            .net
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            net.shutdown();
        }
        if let Some(mut inner) = self
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            inner.engine.lock();
            inner.approvals.clear();
        }
        self.approval_responses
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        *self
            .sync_signals
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Signals::default();
        self.pending_received
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        self.received_seq.store(0, Ordering::Release);
    }
}

/// Unlocked Deadbolt v2 session for `Deadbolt.app`.
#[cfg_attr(feature = "ffi", derive(uniffi::Object))]
pub struct MobileSession {
    pub(crate) state: Arc<SessionState>,
}

impl Drop for MobileSession {
    fn drop(&mut self) {
        self.lock();
    }
}

impl MobileSession {
    fn new_arc(store: Arc<MobileStore>, engine: Engine) -> Arc<Self> {
        let (cancel, _) = watch::channel(false);
        Arc::new(Self {
            state: Arc::new(SessionState {
                inner: Mutex::new(Some(SessionInner {
                    store,
                    engine,
                    approvals: ApprovalState::new(),
                    remote_revs: HashMap::new(),
                    remote_cancels: HashMap::new(),
                })),
                cancel,
                generation: AtomicU64::new(1),
                net_epoch: AtomicU64::new(0),
                vault_sync_locks: Mutex::new(HashMap::new()),
                net: Mutex::new(None),
                net_start: AsyncMutex::new(()),
                approval_responses: Mutex::new(HashMap::new()),
                sync_signals: Mutex::new(Signals::default()),
                sync_now: Notify::new(),
                pending_received: Mutex::new(HashMap::new()),
                received_seq: AtomicU64::new(0),
            }),
        })
    }

    fn from_store(store: Arc<MobileStore>) -> Result<Arc<Self>> {
        let engine = Engine::open(
            Box::new(SharedMobileStore(store.clone())),
            Box::new(WallClock),
        )
        .map_err(MobileError::from_anyhow)?;
        Ok(Self::new_arc(store, engine))
    }

    #[cfg(test)]
    pub(crate) fn set_approval_caps_for_test(&self, max_snapshots: usize, max_invalidated: usize) {
        if let Some(s) = self.guard().as_mut() {
            s.approvals.max_snapshots = max_snapshots;
            s.approvals.max_invalidated = max_invalidated;
        }
    }

    #[cfg(test)]
    pub(crate) fn set_fail_meta_substr_for_test(&self, substr: Option<&str>) {
        if let Some(s) = self.guard().as_ref() {
            s.store.set_fail_meta_substr_for_test(substr);
        }
    }

    #[cfg(test)]
    pub(crate) fn set_fail_meta_get_substr_for_test(&self, substr: Option<&str>) {
        if let Some(s) = self.guard().as_ref() {
            s.store.set_fail_meta_get_substr_for_test(substr);
        }
    }

    #[cfg(test)]
    pub(crate) fn set_fail_dir_sync_for_test(&self, fail: bool) {
        if let Some(s) = self.guard().as_ref() {
            s.store.set_fail_dir_sync_for_test(fail);
        }
    }

    pub(crate) fn guard(&self) -> MutexGuard<'_, Option<SessionInner>> {
        self.state.guard()
    }

    pub(crate) fn vault_sync_mutex(&self, vault: VaultId) -> Arc<AsyncMutex<()>> {
        self.state
            .vault_sync_locks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(vault)
            .or_insert_with(|| Arc::new(AsyncMutex::new(())))
            .clone()
    }

    pub(crate) fn lock_inner(&self) -> Result<InnerGuard<'_>> {
        let guard = self.guard();
        if *self.state.cancel.borrow() || guard.is_none() {
            return Err(MobileError::Locked);
        }
        Ok(InnerGuard(guard))
    }

    pub(crate) fn lock_gen(&self) -> Result<(InnerGuard<'_>, u64)> {
        let guard = self.guard();
        let g = self.state.generation.load(Ordering::SeqCst);
        if *self.state.cancel.borrow() || guard.is_none() {
            return Err(MobileError::Locked);
        }
        Ok((InnerGuard(guard), g))
    }

    pub(crate) fn commit_gen(&self, expected_gen: u64) -> Result<InnerGuard<'_>> {
        let guard = self.guard();
        if *self.state.cancel.borrow()
            || self.state.generation.load(Ordering::SeqCst) != expected_gen
            || guard.is_none()
        {
            return Err(MobileError::Locked);
        }
        Ok(InnerGuard(guard))
    }

    pub(crate) fn commit_vault_sync(
        &self,
        expected_gen: u64,
        vault: VaultId,
        expected_rev: u64,
    ) -> Result<InnerGuard<'_>> {
        let guard = self.commit_gen(expected_gen)?;
        if guard.remote_rev(vault) != expected_rev {
            return Err(MobileError::Conflict {
                message: "vault remote configuration changed during sync".into(),
            });
        }
        Ok(guard)
    }

    /// Runs `fut` without holding `self.inner`, aborting immediately with
    /// `Err(MobileError::Locked)` if `lock()` fires or `Err(MobileError::Network)`
    /// if `deadline` elapses.
    pub(crate) fn run_net_until<F, T>(
        &self,
        expected_gen: u64,
        deadline: Instant,
        fut: F,
    ) -> Result<T>
    where
        F: Future<Output = Result<T>> + Send,
        T: Send,
    {
        let state = self.state.clone();
        let mut rx = state.cancel.subscribe();
        run_async(async move {
            if *rx.borrow_and_update() || state.generation.load(Ordering::SeqCst) != expected_gen {
                return Err(MobileError::Locked);
            }
            let budget = deadline.saturating_duration_since(Instant::now());
            if budget.is_zero() {
                return Err(MobileError::Network {
                    message: "network request timed out".into(),
                });
            }
            let mut changed = pin!(rx.changed());
            let mut timed = pin!(tokio::time::timeout(budget, fut));
            poll_fn(|cx| {
                if changed.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(MobileError::Locked));
                }
                match timed.as_mut().poll(cx) {
                    Poll::Ready(Ok(res)) => Poll::Ready(res),
                    Poll::Ready(Err(_)) => Poll::Ready(Err(MobileError::Network {
                        message: "network request timed out".into(),
                    })),
                    Poll::Pending => Poll::Pending,
                }
            })
            .await
        })
    }

    /// Runs `fut` without holding `self.inner`, aborting immediately on either
    /// session `lock()` (`Locked`) or a concurrent `set_remote` / `remove_remote`
    /// revision bump on `vault` (`Conflict`).
    pub(crate) fn run_vault_net_until<F, T>(
        &self,
        expected_gen: u64,
        rev_rx: &mut watch::Receiver<u64>,
        expected_rev: u64,
        deadline: Instant,
        fut: F,
    ) -> Result<T>
    where
        F: Future<Output = Result<T>> + Send,
        T: Send,
    {
        let state = self.state.clone();
        let mut cancel_rx = state.cancel.subscribe();
        run_async(async move {
            if *cancel_rx.borrow_and_update()
                || state.generation.load(Ordering::SeqCst) != expected_gen
            {
                return Err(MobileError::Locked);
            }
            if *rev_rx.borrow_and_update() != expected_rev {
                return Err(MobileError::Conflict {
                    message: "vault remote configuration changed during sync".into(),
                });
            }
            let budget = deadline.saturating_duration_since(Instant::now());
            if budget.is_zero() {
                return Err(MobileError::Network {
                    message: "network request timed out".into(),
                });
            }
            let mut cancelled = pin!(cancel_rx.changed());
            let mut rev_changed = pin!(rev_rx.changed());
            let mut timed = pin!(tokio::time::timeout(budget, fut));
            poll_fn(|cx| {
                if cancelled.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(MobileError::Locked));
                }
                if rev_changed.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(MobileError::Conflict {
                        message: "vault remote configuration changed during sync".into(),
                    }));
                }
                match timed.as_mut().poll(cx) {
                    Poll::Ready(Ok(res)) => Poll::Ready(res),
                    Poll::Ready(Err(_)) => Poll::Ready(Err(MobileError::Network {
                        message: "network request timed out".into(),
                    })),
                    Poll::Pending => Poll::Pending,
                }
            })
            .await
        })
    }

    pub(crate) fn run_net<F, T>(&self, expected_gen: u64, budget: Duration, fut: F) -> Result<T>
    where
        F: Future<Output = Result<T>> + Send,
        T: Send,
    {
        self.run_net_until(expected_gen, Instant::now() + budget, fut)
    }

    /// Setup helper taking explicit `KdfParams` (used by fast Rust unit tests).
    pub fn setup_with_params(
        data_dir: &Path,
        passphrase: &str,
        device_name: &str,
        params: KdfParams,
    ) -> Result<Arc<Self>> {
        Self::setup_split_with_params(data_dir, None, passphrase, device_name, params)
    }

    /// Split-directory setup helper taking explicit `KdfParams`.
    pub fn setup_split_with_params(
        private_dir: &Path,
        shared_dir: Option<&Path>,
        passphrase: &str,
        device_name: &str,
        params: KdfParams,
    ) -> Result<Arc<Self>> {
        check_new_passphrase(passphrase)?;
        let seed = random_key()?;
        Self::create_with_seed(
            private_dir,
            shared_dir,
            passphrase,
            device_name,
            params,
            &seed,
        )
    }

    /// Creates the store on device key `seed` and an engine with no vault.
    /// The caller has checked the passphrase with [`check_new_passphrase`].
    pub(crate) fn create_with_seed(
        private_dir: &Path,
        shared_dir: Option<&Path>,
        passphrase: &str,
        device_name: &str,
        params: KdfParams,
        seed: &[u8; 32],
    ) -> Result<Arc<Self>> {
        let store = Arc::new(MobileStore::init_split(
            private_dir,
            shared_dir,
            passphrase.as_bytes(),
            seed,
            params,
        )?);
        let engine = Engine::create(
            Box::new(SharedMobileStore(store.clone())),
            Box::new(WallClock),
            &device_label(device_name),
        )
        .map_err(MobileError::from_anyhow)?;
        Ok(Self::new_arc(store, engine))
    }
}

/// Refuses a new device passphrase shorter than 8 characters or too easy to
/// guess, as `mobile_check_passphrase_strength` reports it.
pub(crate) fn check_new_passphrase(passphrase: &str) -> Result<()> {
    match passphrase_strength(passphrase) {
        PassphraseStrength::TooShort => Err(MobileError::InvalidInput {
            message: "passphrase must be at least 8 characters".into(),
        }),
        PassphraseStrength::Weak => Err(MobileError::InvalidInput {
            message: "passphrase is too easy to guess".into(),
        }),
        PassphraseStrength::Fair | PassphraseStrength::Strong => Ok(()),
    }
}

/// This device's name as stored: cleaned, `iPhone` when nothing is left.
pub(crate) fn device_label(device_name: &str) -> String {
    let clean = clean_name(device_name);
    if clean.is_empty() {
        "iPhone".into()
    } else {
        clean
    }
}

#[cfg_attr(feature = "ffi", uniffi::export)]
impl MobileSession {
    #[cfg_attr(feature = "ffi", uniffi::constructor)]
    pub fn setup(data_dir: String, passphrase: String, device_name: String) -> Result<Arc<Self>> {
        let passphrase = Zeroizing::new(passphrase);
        Self::setup_with_params(
            Path::new(&data_dir),
            &passphrase,
            &device_name,
            KdfParams::DEFAULT,
        )
    }

    #[cfg_attr(feature = "ffi", uniffi::constructor)]
    pub fn setup_split(
        private_dir: String,
        shared_dir: String,
        passphrase: String,
        device_name: String,
    ) -> Result<Arc<Self>> {
        let passphrase = Zeroizing::new(passphrase);
        Self::setup_split_with_params(
            Path::new(&private_dir),
            Some(Path::new(&shared_dir)),
            &passphrase,
            &device_name,
            KdfParams::DEFAULT,
        )
    }

    #[cfg_attr(feature = "ffi", uniffi::constructor)]
    pub fn unlock_passphrase(data_dir: String, passphrase: String) -> Result<Arc<Self>> {
        let passphrase = Zeroizing::new(passphrase);
        Self::from_store(Arc::new(MobileStore::unlock_passphrase(
            Path::new(&data_dir),
            passphrase.as_bytes(),
        )?))
    }

    #[cfg_attr(feature = "ffi", uniffi::constructor)]
    pub fn unlock_passphrase_split(
        private_dir: String,
        shared_dir: String,
        passphrase: String,
    ) -> Result<Arc<Self>> {
        let passphrase = Zeroizing::new(passphrase);
        Self::from_store(Arc::new(MobileStore::unlock_passphrase_split(
            Path::new(&private_dir),
            Some(Path::new(&shared_dir)),
            passphrase.as_bytes(),
        )?))
    }

    #[cfg_attr(feature = "ffi", uniffi::constructor)]
    pub fn unlock_biometric(data_dir: String, wrapping_key: Vec<u8>) -> Result<Arc<Self>> {
        let wrapping_key = Zeroizing::new(wrapping_key);
        Self::from_store(Arc::new(MobileStore::unlock_biometric(
            Path::new(&data_dir),
            &wrapping_key,
        )?))
    }

    #[cfg_attr(feature = "ffi", uniffi::constructor)]
    pub fn unlock_biometric_split(
        private_dir: String,
        shared_dir: String,
        wrapping_key: Vec<u8>,
    ) -> Result<Arc<Self>> {
        let wrapping_key = Zeroizing::new(wrapping_key);
        Self::from_store(Arc::new(MobileStore::unlock_biometric_split(
            Path::new(&private_dir),
            Some(Path::new(&shared_dir)),
            &wrapping_key,
        )?))
    }

    /// Fires session-wide network cancellation FIRST, then drops and zeroizes
    /// `Engine`, `MobileStore`, `DeviceRoot`, `seed`, `EpochKeyring`s, and
    /// `CapTable` in place without blocking on in-flight HTTP requests.
    pub fn lock(&self) {
        let state = &self.state;
        state.generation.fetch_add(1, Ordering::SeqCst);
        state.cancel.send_replace(true);
        state.stop_network();
        if let Some(mut inner) = state.guard().take() {
            inner.engine.lock();
            inner.approvals.clear();
            inner.remote_cancels.clear();
            inner.remote_revs.clear();
        }
        state
            .vault_sync_locks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        state
            .approval_responses
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        *state
            .sync_signals
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Signals::default();
        state
            .pending_received
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        state.received_seq.store(0, Ordering::Release);
    }

    pub fn is_locked(&self) -> bool {
        *self.state.cancel.borrow() || self.guard().is_none()
    }

    pub fn device_id(&self) -> Result<String> {
        Ok(self.lock_inner()?.engine.id.to_string())
    }

    pub fn device_name(&self) -> Result<String> {
        Ok(self.lock_inner()?.engine.meta.device_name.clone())
    }

    pub fn check_passphrase(&self, passphrase: String) -> Result<bool> {
        let passphrase = Zeroizing::new(passphrase);
        Ok(self
            .lock_inner()?
            .store
            .verify_passphrase(passphrase.as_bytes()))
    }

    pub fn enroll_biometric(&self, token: Vec<u8>) -> Result<MobileBiometricEnrollment> {
        let (slot_id, key) = self.lock_inner()?.store.enroll_biometric(&token)?;
        Ok(MobileBiometricEnrollment {
            slot_id,
            wrapping_key: key.to_vec(),
            token,
        })
    }

    pub fn commit_biometric(&self, slot_id: u64) -> Result<()> {
        self.lock_inner()?.store.commit_biometric(slot_id)
    }

    pub fn rollback_biometric(&self, slot_id: u64) -> Result<bool> {
        self.lock_inner()?.store.rollback_biometric(slot_id)
    }

    pub fn biometric_token(&self) -> Result<Option<Vec<u8>>> {
        self.lock_inner()?.store.biometric_token()
    }

    pub fn clear_biometric(&self) -> Result<bool> {
        self.lock_inner()?.store.clear_biometric()
    }

    pub fn inspect_qr_invite(
        &self,
        qr_payload: String,
        now_unix: u64,
    ) -> Result<MobilePairPreview> {
        let qr_payload = Zeroizing::new(qr_payload);
        let now = resolve_now(now_unix);
        let (held_vaults, g) = {
            let (s, g) = self.lock_gen()?;
            let held: std::collections::HashSet<VaultId> = s
                .engine
                .vault_infos()
                .iter()
                .filter_map(|v| VaultId::from_hex(&v.id))
                .collect();
            (held, g)
        };
        let mut preview = self.run_net(
            g,
            DECIDE_PASS_BUDGET,
            pair::inspect_invite(&qr_payload, &held_vaults, now),
        )?;
        let s = self.commit_gen(g)?;
        for vp in &mut preview.vaults {
            if let Some(vid) = VaultId::from_hex(&vp.vault_id) {
                vp.already_joined = s.engine.contains_vault(&vid);
            }
        }
        Ok(preview)
    }

    pub fn accept_qr_invite(
        &self,
        qr_payload: String,
        selected_vault_ids: Vec<String>,
        now_unix: u64,
    ) -> Result<Vec<MobileVaultInfo>> {
        let qr_payload = Zeroizing::new(qr_payload);
        let now = resolve_now(now_unix);
        let selected_vaults = pair::parse_selected_vaults(&selected_vault_ids)?;

        let invite = QrInvite::decode(&qr_payload)?;
        let (g, keys, dev_name) = {
            let (s, g) = self.lock_gen()?;
            for &vid in &selected_vaults {
                s.engine.available(vid).map_err(MobileError::from_anyhow)?;
                if s.engine.contains_vault(&vid) {
                    return Err(MobileError::Conflict {
                        message: format!("this device already holds vault {vid}"),
                    });
                }
            }
            (g, s.engine.keys(), s.engine.meta.device_name.clone())
        };
        let cleanup = Arc::new(JoinCleanupState::from_invite(&invite));
        let prep_res = self.run_net(
            g,
            pair_pass_budget(),
            pair::prepare_accept_invite(
                invite,
                selected_vaults,
                keys,
                dev_name,
                now,
                cleanup.clone(),
            ),
        );
        cleanup.run_if_needed();
        let prepared = prep_res?;
        let mut s = self.commit_gen(g)?;
        let added_ids = pair::commit_accepted_invites(&mut s.engine, prepared)?;
        for &vid in &added_ids {
            drop(outbox::repack_vault(&mut s, vid, now));
        }
        let infos: Result<Vec<MobileVaultInfo>> = added_ids
            .into_iter()
            .map(|vid| vaults::vault_info_of(&s, s.engine.vault_info(&vid)))
            .collect();
        drop(s);
        self.state.refresh_network_membership();
        // The welcome committed this device's Add and card: let the
        // scheduler reach the inviter (and any other member) at once.
        self.state.push_changes();
        infos
    }
}
