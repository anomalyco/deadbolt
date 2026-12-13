//! Direct networking for the mobile core: one iroh node per unlocked session,
//! started lazily by any network-facing method and stopped by `lock()`.

pub(crate) mod approve;
mod leave;
mod local;
mod pair;
mod pending;
mod state;
mod sync;

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use deadbolt_core::DeviceId;
use deadbolt_engine::Engine;
use deadbolt_net::application::Addr;
use deadbolt_net::{Node, NodeConfig, PeerAddr};
use tokio::task::JoinHandle;

use crate::remote::{run_async, shared_runtime};
use crate::session::{MobileSession, SessionState};
use crate::types::{MobileError, MobileNetworkStatus, MobilePendingApproval, Result};

pub use self::pair::MobilePairingHandle;
pub use self::pending::MobilePendingJoin;
pub(crate) use self::state::{MobileMembership, peer_addr_for};
pub use self::sync::MobileSyncSchedule;

/// How long a fresh node may take to reach its home relay before the session
/// advertises its address anyway. A pairing offer or Hello read right after
/// startup must carry the relay URL (and pkarr must have something to
/// publish), or peers store only an ephemeral port that dies on the next
/// lock(). Returns at once when relays are disabled.
const RELAY_WAIT: Duration = Duration::from_secs(3);

/// The live node plus the state its background tasks share.
pub(crate) struct MobileNet {
    pub(crate) node: Arc<Node>,
    pub(crate) membership: Arc<MobileMembership>,
    own_addr: RwLock<Option<Addr>>,
    inbox_task: Mutex<Option<JoinHandle<()>>>,
    /// The per-peer push sync loop, running while the node is up.
    sync_task: Mutex<Option<JoinHandle<()>>>,
}

impl MobileNet {
    fn new(node: Arc<Node>, membership: Arc<MobileMembership>) -> Self {
        let net = Self {
            node,
            membership,
            own_addr: RwLock::new(None),
            inbox_task: Mutex::new(None),
            sync_task: Mutex::new(None),
        };
        net.refresh_addr();
        net
    }

    fn set_inbox(&self, task: JoinHandle<()>) {
        *self
            .inbox_task
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(task);
    }

    fn set_sync(&self, task: JoinHandle<()>) {
        *self
            .sync_task
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(task);
    }

    /// Reads the endpoint address afresh, so every `Hello`/`Offer`/`JoinBlob`
    /// (and `network_status`) advertises current direct and relay addresses.
    pub(crate) fn refresh_addr(&self) -> Option<Addr> {
        let addr = Addr::from(self.node.addr());
        *self
            .own_addr
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(addr.clone());
        Some(addr)
    }

    /// The address cached by the last refresh_addr call.
    pub(crate) fn current_addr(&self) -> Option<Addr> {
        self.own_addr
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn abort_inbox(&self) {
        let task = self
            .inbox_task
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(task) = task {
            task.abort();
        }
    }

    /// Aborts background sync; its kept connections close with the endpoint.
    fn abort_sync(&self) {
        let task = self
            .sync_task
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(task) = task {
            task.abort();
        }
    }

    /// Ends the node now: abort the approval inbox and sync loop, then close
    /// the endpoint in the background (never blocking a `lock()` on network
    /// teardown).
    pub(crate) fn shutdown(&self) {
        self.abort_inbox();
        self.abort_sync();
        if let Ok(runtime) = shared_runtime() {
            let node = self.node.clone();
            drop(runtime.spawn(async move {
                node.shutdown().await;
            }));
        }
    }
}

impl Drop for MobileNet {
    fn drop(&mut self) {
        self.abort_inbox();
        self.abort_sync();
    }
}

/// The address this session currently advertises.
pub(crate) fn current_addr(state: &SessionState) -> Option<Addr> {
    let net = state
        .net
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    net.and_then(|net| net.refresh_addr())
}

/// Re-reads membership and applies it to the gate.
pub(crate) fn refresh_membership(state: &SessionState, engine: &Engine) {
    let net = state
        .net
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    if let Some(net) = net {
        net.membership.refresh(engine);
        net.node.enforce_membership();
        net.refresh_addr();
    }
}

fn network_error(error: deadbolt_net::Error) -> MobileError {
    MobileError::Network {
        message: error.to_string(),
    }
}

impl SessionState {
    pub(crate) fn net_arc(&self) -> Result<Arc<MobileNet>> {
        self.net
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .ok_or_else(|| MobileError::Network {
                message: "direct network is not running".into(),
            })
    }

    /// Starts the node on the device's `D_net` key if it is not already up.
    pub(crate) async fn ensure_network(self: &Arc<Self>) -> Result<()> {
        let epoch = self.net_epoch.load(Ordering::SeqCst);
        if self.net_arc().is_ok() {
            return Ok(());
        }
        let generation = self.generation.load(Ordering::SeqCst);
        let _start = self.net_start.lock().await;
        self.check_start(generation, epoch)?;
        if self.net_arc().is_ok() {
            return Ok(());
        }
        let key = {
            let guard = self.guard();
            let s = guard.as_ref().ok_or(MobileError::Locked)?;
            *s.engine.keys().net_key().to_bytes()
        };
        self.spawn_node(NodeConfig::new(key), generation, epoch)
            .await
    }

    /// Replaces any running node with one built from `config` (tests and
    /// custom relay deployments).
    pub(crate) async fn start_with(self: &Arc<Self>, config: NodeConfig) -> Result<()> {
        let epoch = self.net_epoch.load(Ordering::SeqCst);
        let generation = self.generation.load(Ordering::SeqCst);
        let _start = self.net_start.lock().await;
        let old = {
            let mut slot = self.net.lock().unwrap_or_else(PoisonError::into_inner);
            self.check_start(generation, epoch)?;
            slot.take()
        };
        if let Some(old) = old {
            old.shutdown();
        }
        self.spawn_node(config, generation, epoch).await
    }

    fn check_start(&self, generation: u64, epoch: u64) -> Result<()> {
        if self.generation.load(Ordering::SeqCst) != generation || *self.cancel.borrow() {
            return Err(MobileError::Locked);
        }
        if self.net_epoch.load(Ordering::SeqCst) != epoch {
            return Err(MobileError::Network {
                message: "direct network was stopped".into(),
            });
        }
        Ok(())
    }

    async fn spawn_node(
        self: &Arc<Self>,
        config: NodeConfig,
        generation: u64,
        epoch: u64,
    ) -> Result<()> {
        let membership = Arc::new(MobileMembership::default());
        {
            let guard = self.guard();
            let s = guard.as_ref().ok_or(MobileError::Locked)?;
            membership.refresh(&s.engine);
        }
        let handler = sync::MobileSyncHandler {
            state: Arc::downgrade(self),
        };
        let node = Node::spawn(config, membership.clone(), handler)
            .await
            .map_err(network_error)?;
        node.online(RELAY_WAIT).await;
        let node = Arc::new(node);
        let error = {
            let mut slot = self.net.lock().unwrap_or_else(PoisonError::into_inner);
            // lock() signals cancellation before taking this same slot.
            match self.check_start(generation, epoch) {
                Ok(()) => {
                    let net = Arc::new(MobileNet::new(node, membership));
                    if let Some(task) = approve::spawn_inbox(self, &net.node) {
                        net.set_inbox(task);
                    }
                    if let Some(task) = sync::spawn_sync_loop(self, &net) {
                        net.set_sync(task);
                    }
                    *slot = Some(net);
                    return Ok(());
                }
                Err(error) => error,
            }
        };
        node.shutdown().await;
        Err(error)
    }

    /// The user-visible state of the direct network.
    pub(crate) fn status(&self) -> Result<MobileNetworkStatus> {
        let guard = self.guard();
        let s = guard.as_ref().ok_or(MobileError::Locked)?;
        let pending_approvals = u32::try_from(s.approvals.snapshots.len()).unwrap_or(u32::MAX);
        let known_peers = u32::try_from(s.engine.peer_set().len()).unwrap_or(u32::MAX);
        let pending_received = self.pending_received_total();
        let received_seq = self.received_seq.load(Ordering::Acquire);
        let net = self
            .net
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let Some(net) = net else {
            return Ok(MobileNetworkStatus {
                running: false,
                endpoint_id: None,
                relay_url: None,
                direct_addrs: Vec::new(),
                connected_peers: 0,
                known_peers,
                pending_approvals,
                pending_received,
                received_seq,
            });
        };
        net.refresh_addr();
        let addr = net.current_addr().unwrap_or_default();
        Ok(MobileNetworkStatus {
            running: true,
            endpoint_id: Some(deadbolt_net::fmt_id(&net.node.id())),
            relay_url: addr.relay,
            direct_addrs: addr.direct.iter().map(ToString::to_string).collect(),
            connected_peers: u32::try_from(net.node.connected_peers().len()).unwrap_or(u32::MAX),
            known_peers,
            pending_approvals,
            pending_received,
            received_seq,
        })
    }
}

#[cfg_attr(feature = "ffi", uniffi::export)]
impl MobileSession {
    /// Starts the direct network using the device's transport key, if needed.
    pub fn start_network(&self) -> Result<MobileNetworkStatus> {
        let state = self.state.clone();
        run_async(async move {
            state.ensure_network().await?;
            state.status()
        })
    }

    /// Stops the direct network and cancels all in-flight peer work.
    pub fn stop_network(&self) {
        self.state.stop_network();
    }

    /// Reports whether the network is up, its addresses, peers, and pending approvals.
    pub fn network_status(&self) -> Result<MobileNetworkStatus> {
        self.state.status()
    }

    /// Cached P2P/mailbox approval requests, without touching any mailbox.
    pub fn pending_approvals(&self, now_unix: u64) -> Result<Vec<MobilePendingApproval>> {
        crate::approve::p2p::pending_approvals(&self.state, now_unix)
    }
}

impl MobileSession {
    /// Rust-only: start the node from an explicit configuration (deterministic
    /// `NodeConfig::local_only` tests, custom relays).
    pub fn start_network_with_config(&self, config: NodeConfig) -> Result<MobileNetworkStatus> {
        let state = self.state.clone();
        run_async(async move {
            state.start_with(config).await?;
            state.status()
        })
    }

    /// Rust-only: start the real node bound to one interface address (port 0
    /// picks a free port), advertising only that address. Hosts with several
    /// aliased LAN addresses use this so peers dial the address that reaches
    /// them without a NAT hop.
    pub fn start_network_bound(&self, bind: std::net::SocketAddr) -> Result<MobileNetworkStatus> {
        let state = self.state.clone();
        run_async(async move {
            let key = {
                let guard = state.guard();
                let s = guard.as_ref().ok_or(MobileError::Locked)?;
                *s.engine.keys().net_key().to_bytes()
            };
            let mut config = NodeConfig::new(key);
            config.bind_addr = Some(bind);
            state.start_with(config).await?;
            state.status()
        })
    }

    /// Rust-only: this node's current address, if the network is running.
    pub fn node_addr(&self) -> Result<Option<PeerAddr>> {
        let net = self
            .state
            .net
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        Ok(net.map(|net| net.node.addr()))
    }

    /// Rust-only: persist a dial address for a device (tests and interop).
    pub fn learn_peer_addr(&self, device_id: &str, name: &str, addr: PeerAddr) -> Result<()> {
        let mut guard = self.guard();
        let s = guard.as_mut().ok_or(MobileError::Locked)?;
        let device =
            DeviceId::from_hex(&device_id.trim().to_ascii_lowercase()).ok_or_else(|| {
                MobileError::InvalidInput {
                    message: "device_id must be 64 hex digits".into(),
                }
            })?;
        s.engine.learn(
            &device,
            Some(name),
            Some(Addr::from(addr)),
            Default::default(),
        );
        s.engine.save_peers().map_err(MobileError::from_anyhow)
    }

    /// Rust-only: send a signed request over `deadbolt/approve/1`. A configured
    /// relay origin also wakes the recipient if its own registration matches.
    pub fn send_p2p_approval_request(
        &self,
        peer_device_id: &str,
        signed: &deadbolt_core::approve::SignedRequest,
        push_relay_url: Option<&str>,
    ) -> Result<()> {
        let state = self.state.clone();
        let peer = peer_device_id.to_owned();
        let signed = signed.clone();
        run_async(async move {
            let device =
                DeviceId::from_hex(&peer.trim().to_ascii_lowercase()).ok_or_else(|| {
                    MobileError::InvalidInput {
                        message: "peer_device_id must be 64 hex digits".into(),
                    }
                })?;
            approve::wake_recipient(&state, device, &signed, push_relay_url);
            state.ensure_network().await?;
            approve::send_to_device(
                &state,
                device,
                deadbolt_net::approve::ApprovalMessage::Request(signed),
            )
            .await
        })
    }

    /// Rust-only: send a signed withdraw to a member over `deadbolt/approve/1`.
    pub fn send_p2p_approval_withdraw(
        &self,
        peer_device_id: &str,
        withdraw: &deadbolt_core::approve::SignedWithdraw,
    ) -> Result<()> {
        let state = self.state.clone();
        let peer = peer_device_id.to_owned();
        let withdraw = withdraw.clone();
        run_async(async move {
            state.ensure_network().await?;
            let device =
                DeviceId::from_hex(&peer.trim().to_ascii_lowercase()).ok_or_else(|| {
                    MobileError::InvalidInput {
                        message: "peer_device_id must be 64 hex digits".into(),
                    }
                })?;
            approve::send_to_device(
                &state,
                device,
                deadbolt_net::approve::ApprovalMessage::Withdraw(withdraw),
            )
            .await
        })
    }

    /// Rust-only: ingest a request exactly as the approval inbox does.
    pub fn ingest_p2p_approval_request(
        &self,
        peer: deadbolt_net::PeerId,
        signed: deadbolt_core::approve::SignedRequest,
        now_unix: u64,
    ) -> Result<Option<MobilePendingApproval>> {
        crate::approve::p2p::ingest_request(&self.state, peer, signed, now_unix)
    }

    /// Rust-only: ingest a withdraw exactly as the approval inbox does.
    pub fn ingest_p2p_approval_withdraw(
        &self,
        peer: deadbolt_net::PeerId,
        withdraw: deadbolt_core::approve::SignedWithdraw,
        now_unix: u64,
    ) -> Result<bool> {
        crate::approve::p2p::ingest_withdraw(&self.state, peer, withdraw, now_unix)
    }

    /// Rust-only: validate, seal, and invalidate an approval without network
    /// I/O (deterministic model-based tests).
    pub fn decide_approval_local(
        &self,
        req_id: String,
        allow: bool,
        allow_session: bool,
        chosen: Vec<crate::types::MobileApprovalChoice>,
        uv_verified: bool,
        now_unix: u64,
    ) -> Result<deadbolt_core::approve::SignedResponse> {
        crate::approve::decide::decide_local(
            &self.state,
            req_id,
            allow,
            allow_session,
            chosen,
            uv_verified,
            now_unix,
        )
    }
}
