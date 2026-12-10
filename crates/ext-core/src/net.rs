//! The device's iroh node while it's unlocked: the membership gate, the
//! sync handler, and one sync schedule per peer, as `deadbolt-mobile`
//! runs them. In a browser the node reaches other devices through relays
//! only.

use std::collections::{HashMap, HashSet};
use std::hash::BuildHasher;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock, Weak};
use std::time::Duration;

use anyhow::{Result, anyhow};
use deadbolt_core::v2::NetPublic;
use deadbolt_core::{Author, DeviceId, Vault, VaultId, VaultWrite};
use deadbolt_engine::Engine;
use deadbolt_net::application::{self, Addr, Hint, ReceiveStream};
use deadbolt_net::schedule::{Attempt, Schedule};
use deadbolt_net::{
    Blob, HandlerError, Membership, Node, PeerAddr, PeerId, SyncConnection, SyncHandler,
};
use n0_future::task::{AbortOnDropHandle, JoinSet};
use n0_future::time::{Instant, sleep, timeout};
use tracing::{debug, warn};

use crate::session::{Session, lock};

/// How long a fresh node may take to reach its home relay before its
/// address is advertised anyway.
const RELAY_WAIT: Duration = Duration::from_secs(5);
/// One peer's dial and exchange.
const PEER_SYNC_TIMEOUT: Duration = Duration::from_secs(20);

pub(crate) fn handler_error(error: impl std::fmt::Display) -> HandlerError {
    error.to_string().into()
}

/// The engine as the application layer's `State`.
pub(crate) struct EngineState<'a>(pub &'a mut Engine);

impl application::State for EngineState<'_> {
    type Error = anyhow::Error;

    fn device_id(&self) -> DeviceId {
        self.0.id
    }

    fn device_name(&self) -> &str {
        &self.0.meta.device_name
    }

    fn vaults(&self) -> impl Iterator<Item = &Vault> {
        self.0.vaults.values()
    }

    fn hints_for(&self, peer: &DeviceId) -> std::collections::BTreeMap<String, Hint> {
        self.0.hints_for(peer)
    }

    fn update<T>(
        &mut self,
        id: VaultId,
        change: impl FnOnce(&mut VaultWrite<'_>, &Author) -> Result<T, application::Error>,
    ) -> Result<T, Self::Error> {
        self.0
            .update(id, |vault, author| Ok(change(vault, author)?))
    }

    fn learn(
        &mut self,
        peer: &DeviceId,
        name: &str,
        addr: Option<Addr>,
        hints: std::collections::BTreeMap<String, Hint>,
    ) -> Result<(), Self::Error> {
        self.0.learn(peer, Some(name), addr, hints);
        self.0.save_peers()
    }

    fn received(&mut self, peer: &DeviceId) -> Result<(), Self::Error> {
        let now = self.0.now();
        self.0.peer_mut(peer).last_seen = Some(now);
        self.0.save_peers()
    }
}

/// The member sets the transport gate consults, refreshed from the engine.
#[derive(Default)]
pub(crate) struct Members {
    sync: RwLock<HashSet<PeerId>>,
    approve: RwLock<HashSet<PeerId>>,
    has_vault: AtomicBool,
}

impl Members {
    pub(crate) fn refresh(&self, engine: &Engine) {
        let nets = |set: HashSet<NetPublic>| set.iter().map(|n| *n.as_bytes()).collect();
        *self.sync.write().unwrap_or_else(|e| e.into_inner()) = nets(engine.admitted_nets());
        *self.approve.write().unwrap_or_else(|e| e.into_inner()) =
            nets(engine.active_approval_nets());
        self.has_vault.store(
            engine.vaults.values().any(|v| v.is_member(&engine.id)),
            Ordering::Relaxed,
        );
    }
}

impl Membership for Members {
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
        self.has_vault.load(Ordering::Relaxed)
    }
}

/// Where to dial `device`: its card's transport key and its last address.
pub(crate) fn peer_addr_for(engine: &Engine, device: &DeviceId) -> Option<PeerAddr> {
    let net = engine.net_of(device)?;
    let addr = engine
        .peer(device)
        .and_then(|peer| peer.hint.addr.clone())
        .unwrap_or_default();
    Some(PeerAddr::of(*net.as_bytes(), &addr))
}

/// The running node and its sync loop.
pub(crate) struct Net {
    pub(crate) node: Arc<Node>,
    pub(crate) members: Arc<Members>,
    sync: std::sync::Mutex<Option<AbortOnDropHandle<()>>>,
}

impl Net {
    pub(crate) fn shutdown(&self) {
        lock(&self.sync).take();
        let node = self.node.clone();
        drop(n0_future::task::spawn(async move { node.shutdown().await }));
    }

    pub(crate) fn addr(&self) -> Addr {
        Addr::from(self.node.addr())
    }
}

impl Session {
    pub(crate) fn net(&self) -> Option<Arc<Net>> {
        lock(&self.net).clone()
    }

    /// The address this device advertises, while its node runs.
    pub(crate) fn current_addr(&self) -> Option<Addr> {
        self.net().map(|net| net.addr())
    }

    /// Applies membership to the gate after a change.
    pub(crate) fn refresh_membership(&self, engine: &Engine) {
        if let Some(net) = self.net() {
            net.members.refresh(engine);
            net.node.enforce_membership();
        }
    }

    /// Starts the node on this device's transport key, if it isn't running.
    pub async fn ensure_network(self: &Arc<Self>) -> Result<()> {
        if self.net().is_some() {
            return Ok(());
        }
        let _start = self.net_start.lock().await;
        if self.net().is_some() {
            return Ok(());
        }
        if self.is_closed() {
            return Err(anyhow!("locked"));
        }
        let members = Arc::new(Members::default());
        let key = self.read(|engine| {
            members.refresh(engine);
            *engine.keys().net_key().to_bytes()
        });
        let handler = Handler {
            session: Arc::downgrade(self),
        };
        let node = Node::spawn((self.net_config)(key), members.clone(), handler).await?;
        node.online(RELAY_WAIT).await;
        let node = Arc::new(node);
        if self.is_closed() {
            node.shutdown().await;
            return Err(anyhow!("locked"));
        }
        let net = Arc::new(Net {
            node,
            members,
            sync: std::sync::Mutex::new(None),
        });
        let task = n0_future::task::spawn(run(Arc::downgrade(self), Arc::downgrade(&net)));
        *lock(&net.sync) = Some(AbortOnDropHandle::new(task));
        *lock(&self.net) = Some(net);
        Ok(())
    }

    /// Every peer is due now (the extension's Sync now).
    pub fn sync_now(&self) {
        self.signal_sync(|s| s.network = true);
    }
}

fn device_of(engine: &Engine, peer: &PeerId) -> Result<DeviceId, HandlerError> {
    engine
        .device_for_net(&NetPublic::from_bytes(*peer))
        .ok_or_else(|| handler_error("no held vault has a card for that transport key"))
}

#[derive(Default)]
pub(crate) struct Receiving {
    stream: ReceiveStream,
    added: bool,
}

/// Inbound and outbound sync: each batch committed through the engine,
/// exactly as the daemon's and the phone's handlers do.
pub(crate) struct Handler {
    session: Weak<Session>,
}

impl Handler {
    fn session(&self) -> Result<Arc<Session>, HandlerError> {
        self.session
            .upgrade()
            .filter(|s| !s.is_closed())
            .ok_or_else(|| handler_error("locked"))
    }
}

impl SyncHandler for Handler {
    type ReceiveState = Receiving;

    fn reset_stream(&self, state: &mut Receiving) {
        state.stream.next_stream();
        state.added = false;
    }

    async fn heads(&self, peer: PeerId) -> Result<Vec<u8>, HandlerError> {
        let session = self.session()?;
        let addr = session.current_addr();
        let mut engine = session.engine();
        match device_of(&engine, &peer) {
            Ok(device) => {
                lock(&session.signals).reachable.insert(device);
                application::hello(&EngineState(&mut engine), &device, addr)
            }
            Err(_) => application::introduction_hello(&EngineState(&mut engine)),
        }
        .map_err(|e| handler_error(format!("{e:#}")))
    }

    async fn missing_for(
        &self,
        peer: PeerId,
        peer_heads: Vec<u8>,
    ) -> Result<deadbolt_net::Outgoing<'_>, HandlerError> {
        let session = self.session()?;
        // This device's own frames go out only once they're durable here.
        session.durable().await;
        let history = {
            let mut engine = session.engine();
            match device_of(&engine, &peer) {
                Ok(device) => application::missing_for(
                    &mut EngineState(&mut engine),
                    &device,
                    &peer_heads,
                    true,
                ),
                Err(_) => Ok(application::OutgoingHistory::nothing(DeviceId::from_bytes(
                    peer,
                ))),
            }
            .map_err(|e| handler_error(format!("{e:#}")))?
        };
        let weak = self.session.clone();
        Ok(history.outgoing(move |history| {
            let session = weak.upgrade().ok_or_else(|| handler_error("locked"))?;
            let mut engine = session.engine();
            history
                .next(&EngineState(&mut engine), true)
                .map_err(|e| handler_error(format!("{e:#}")))
        }))
    }

    async fn receive(
        &self,
        peer: PeerId,
        entries: Vec<Blob>,
        state: &mut Receiving,
        done: bool,
    ) -> Result<(), HandlerError> {
        let session = self.session()?;
        let (result, changes, members_changed) = {
            let mut engine = session.engine();
            let peers_before = engine.peer_set();
            let result = match device_of(&engine, &peer) {
                Ok(device) => application::receive(
                    &mut EngineState(&mut engine),
                    &device,
                    entries,
                    true,
                    &mut state.stream,
                )
                .map(|added| (Some(device), added)),
                Err(_) => application::introduce(
                    &mut EngineState(&mut engine),
                    &peer,
                    entries,
                    done,
                    &mut state.stream,
                )
                .map(|added| (None, added)),
            };
            // Even an errored batch may have committed an earlier vault's
            // removal: refresh before anything else.
            session.refresh_membership(&engine);
            let changes = std::mem::take(&mut engine.changes);
            (result, changes, engine.peer_set() != peers_before)
        };
        session.tell_changes(&changes);
        let (device, added) = result.map_err(|e| handler_error(format!("{e:#}")))?;
        state.added |= added > 0;
        if members_changed || (device.is_none() && added > 0) {
            session.push_changes();
        } else if done
            && state.added
            && let Some(device) = device
        {
            session.signal_sync(|s| {
                s.forwarded.insert(device);
            });
        }
        if state.stream.from_removed_exhausted() {
            return Err(handler_error("removed peer exceeded sync frame limit"));
        }
        Ok(())
    }
}

async fn connect(node: &Arc<Node>, addr: &PeerAddr) -> deadbolt_net::Result<SyncConnection> {
    match timeout(PEER_SYNC_TIMEOUT, node.connect(addr.clone())).await {
        Ok(result) => result,
        Err(_) => Err(deadbolt_net::Error::Connect("dial timed out".into())),
    }
}

/// One session with a peer, on a kept connection or a fresh dial.
async fn attempt(
    node: Arc<Node>,
    id: DeviceId,
    addr: PeerAddr,
    mut kept: Option<SyncConnection>,
) -> (DeviceId, Attempt, Option<SyncConnection>) {
    loop {
        let (conn, reused) = match kept.take() {
            Some(conn) => (conn, true),
            None => match connect(&node, &addr).await {
                Ok(conn) => (conn, false),
                Err(deadbolt_net::Error::Rejected(_)) => return (id, Attempt::Interrupted, None),
                Err(_) => return (id, Attempt::Unreachable, None),
            },
        };
        return match timeout(PEER_SYNC_TIMEOUT, conn.sync()).await {
            Ok(Ok(outcome)) => {
                if outcome.sent + outcome.received > 0 {
                    debug!(peer = %id, sent = outcome.sent, received = outcome.received, "synced");
                }
                (id, Attempt::Complete, Some(conn))
            }
            Ok(Err(_)) if reused => continue,
            Ok(Err(
                deadbolt_net::Error::MembershipRejected(_) | deadbolt_net::Error::Remote(_),
            )) => (id, Attempt::Complete, None),
            Ok(Err(error)) => {
                warn!(peer = %id, %error, "sync with a peer failed");
                (id, Attempt::Interrupted, None)
            }
            Err(_) => (id, Attempt::Interrupted, None),
        };
    }
}

/// The per-peer sync loop, while the node runs.
async fn run(session: Weak<Session>, net: Weak<Net>) {
    let epoch = Instant::now();
    let now = || epoch.elapsed();
    let seed = std::collections::hash_map::RandomState::new().hash_one(now());
    let mut schedule = Schedule::new(seed, true);
    let mut sessions: JoinSet<(DeviceId, Attempt, Option<SyncConnection>)> = JoinSet::new();
    let mut kept: HashMap<DeviceId, SyncConnection> = HashMap::new();
    loop {
        let Some(session) = session.upgrade() else {
            break;
        };
        let Some(net) = net.upgrade() else { break };
        if session.is_closed() {
            break;
        }
        let targets: HashMap<DeviceId, Option<PeerAddr>> = session.read(|engine| {
            engine
                .peer_set()
                .into_iter()
                .map(|id| (id, peer_addr_for(engine, &id)))
                .collect()
        });
        kept.retain(|id, conn| targets.contains_key(id) && !conn.is_closed());
        schedule.set_peers(targets.keys().copied(), now());
        let signals = std::mem::take(&mut *lock(&session.signals));
        schedule.apply(signals, now());
        for id in schedule.take_due(now()) {
            let Some(addr) = targets.get(&id).cloned().flatten() else {
                schedule.finished(&id, Attempt::Unreachable, now());
                continue;
            };
            let conn = kept.remove(&id);
            sessions.spawn(attempt(net.node.clone(), id, addr, conn));
        }
        drop(net);
        let next = schedule.next_due();
        let wait = next.map(|at| at.saturating_sub(now()));
        let woke = session.clone();
        let notified = woke.wake.notified();
        drop(session);
        tokio::select! {
            () = sleep(wait.unwrap_or(Duration::from_secs(3600))), if wait.is_some() => {}
            () = notified => {}
            Some(joined) = sessions.join_next(), if !sessions.is_empty() => {
                if let Ok((id, attempt, conn)) = joined {
                    schedule.finished(&id, attempt, now());
                    if let Some(conn) = conn {
                        kept.insert(id, conn);
                    }
                }
            }
        }
        drop(woke);
    }
    for (_, conn) in kept {
        conn.close();
    }
    sessions.shutdown().await;
}
