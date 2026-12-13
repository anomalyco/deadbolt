//! The unlocked device: its engine over the sealed store, the passwords
//! made for pages until they're saved, and the network while it runs.
//! Locking drops the whole session; its tasks hold it only weakly.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use anyhow::Result;
use deadbolt_engine::generate::Pending;
use deadbolt_engine::{Clock, Engine, VaultStore};
use deadbolt_net::schedule::Signals;
use n0_future::time::{Instant, SystemTime};
use tokio::sync::{Notify, watch};

use crate::store::ExtStore;
use crate::{Event, Events, NetConfig};

/// The engine's wall clock: the browser's `Date` in a worker.
pub struct WallClock;

impl Clock for WallClock {
    #[cfg_attr(
        not(all(target_family = "wasm", target_os = "unknown")),
        expect(
            clippy::disallowed_methods,
            reason = "the device's one clock, handed to the engine"
        )
    )]
    fn now(&self) -> Duration {
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
    }
}

impl WallClock {
    /// Unix seconds now.
    pub fn now_secs(&self) -> u64 {
        Clock::now(self).as_secs()
    }
}

/// The store, shared by the engine and the session.
pub struct Shared(pub Arc<ExtStore>);

impl VaultStore for Shared {
    fn device_seed(&self) -> &[u8; 32] {
        self.0.device_seed()
    }
    fn for_each_frame(
        &self,
        each: &mut dyn FnMut(deadbolt_core::VaultId, &[u8]) -> Result<()>,
    ) -> Result<()> {
        self.0.for_each_frame(each)
    }
    fn append(
        &self,
        vault: deadbolt_core::VaultId,
        frames: &mut dyn Iterator<Item = &deadbolt_core::v2::Frame>,
    ) -> Result<()> {
        self.0.append(vault, frames)
    }
    fn meta_get(&self, name: &str) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>> {
        self.0.meta_get(name)
    }
    fn meta_set(&self, name: &str, value: &[u8]) -> Result<()> {
        self.0.meta_set(name, value)
    }
    fn delete_vault(&self, vault: deadbolt_core::VaultId) -> Result<()> {
        self.0.delete_vault(vault)
    }
    fn uncertain(&self, error: &anyhow::Error) -> Option<String> {
        self.0.uncertain(error)
    }
}

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

pub struct Session {
    pub(crate) store: Arc<ExtStore>,
    engine: Mutex<Engine>,
    pub(crate) generated: Mutex<Pending>,
    pub(crate) limits: Mutex<crate::browser::Limits>,
    started: Instant,
    pub(crate) events: Events,
    pub(crate) net_config: NetConfig,
    /// The node, once started ([`Session::ensure_network`]).
    pub(crate) net: Mutex<Option<Arc<crate::net::Net>>>,
    /// Held while the node starts, so two callers start one.
    pub(crate) net_start: tokio::sync::Mutex<()>,
    /// What the sync loop should know since it last looked.
    pub(crate) signals: Mutex<Signals>,
    pub(crate) wake: Notify,
    /// True once locked: everything waiting on this session stops.
    pub(crate) closed: watch::Sender<bool>,
    /// The code this device shows, while Add device waits.
    pub(crate) adding: Mutex<Option<crate::pair::Adding>>,
}

impl Session {
    pub fn new(
        store: Arc<ExtStore>,
        engine: Engine,
        events: Events,
        net_config: NetConfig,
    ) -> Arc<Self> {
        Arc::new(Self {
            store,
            engine: Mutex::new(engine),
            generated: Mutex::default(),
            limits: Mutex::default(),
            started: Instant::now(),
            events,
            net_config,
            net: Mutex::new(None),
            net_start: tokio::sync::Mutex::new(()),
            signals: Mutex::default(),
            wake: Notify::new(),
            closed: watch::channel(false).0,
            adding: Mutex::new(None),
        })
    }

    /// Runs `f` on the engine. Whatever it committed is pushed to every
    /// other device and told to the extension.
    pub fn with<T>(&self, f: impl FnOnce(&mut Engine) -> Result<T>) -> Result<T> {
        let mut engine = lock(&self.engine);
        let result = f(&mut engine);
        let changes = std::mem::take(&mut engine.changes);
        if !changes.is_empty() {
            self.refresh_membership(&engine);
        }
        drop(engine);
        if !changes.is_empty() {
            self.push_changes();
            self.tell_changes(&changes);
        }
        result
    }

    /// Reads the engine without recording anything.
    pub fn read<T>(&self, f: impl FnOnce(&Engine) -> T) -> T {
        f(&lock(&self.engine))
    }

    /// The engine itself, for the sync and pairing handlers, which record
    /// and push what they commit themselves.
    pub(crate) fn engine(&self) -> MutexGuard<'_, Engine> {
        lock(&self.engine)
    }

    pub(crate) fn tell_changes(&self, changes: &deadbolt_engine::Changes) {
        if changes.vaults || !changes.items.is_empty() || !changes.edits.is_empty() {
            (self.events)(Event::Items);
        }
        if changes.vaults || !changes.devices.is_empty() {
            (self.events)(Event::Devices);
        }
    }

    /// Resolves once everything written so far is in IndexedDB.
    pub async fn durable(&self) {
        self.store.files().durable().await;
    }

    /// Time since unlock, for the passwords made for pages.
    pub fn elapsed(&self) -> Duration {
        self.started.elapsed()
    }

    pub(crate) fn signal_sync(&self, f: impl FnOnce(&mut Signals)) {
        f(&mut lock(&self.signals));
        self.wake.notify_one();
    }

    /// A local commit: push it to every peer.
    pub fn push_changes(&self) {
        self.signal_sync(|s| s.changed = true);
    }

    /// Locks: stops the network and everything waiting on this session.
    pub fn close(&self) {
        self.closed.send_replace(true);
        lock(&self.adding).take();
        if let Some(net) = lock(&self.net).take() {
            net.shutdown();
        }
        lock(&self.engine).lock();
        self.store.close();
    }

    pub fn is_closed(&self) -> bool {
        *self.closed.borrow()
    }

    /// Resolves once the session is locked.
    pub async fn closing(&self) {
        let mut closed = self.closed.subscribe();
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the sender lives in self, which outlives this wait"
        )]
        let _ = closed.wait_for(|c| *c).await;
    }
}
