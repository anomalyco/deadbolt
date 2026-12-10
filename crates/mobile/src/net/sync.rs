//! Inbound and outbound vault sync over `deadbolt/sync/1`.
//!
//! The foreground node runs one session schedule per peer (the same
//! [`deadbolt_net::schedule`] the daemon uses): a local commit, or frames a
//! peer sent, make every other peer due at once; an away peer backs off on its
//! own without holding up anyone else. A completed session keeps its
//! connection for the next one. A peer whose transport key no held vault knows
//! may introduce itself with the membership frames that admit it
//! ([`application::introduce`]), so a device admitted while another member was
//! away still reaches it.

use std::collections::{HashMap, HashSet};
use std::hash::BuildHasher;
use std::sync::{Arc, Weak};
use std::time::Duration;

use deadbolt_core::DeviceId;
use deadbolt_core::v2::NetPublic;
use deadbolt_engine::Engine;
use deadbolt_net::application::{self, ReceiveStream};
use deadbolt_net::schedule::{Attempt, Schedule};
use deadbolt_net::{
    Blob, HandlerError, Node, PeerAddr, PeerId, SyncConnection, SyncHandler, SyncOutcome,
};
use tokio::task::{JoinHandle, JoinSet};
use tracing::{debug, warn};

use super::MobileNet;
use super::state::{EngineState, peer_addr_for};
use crate::remote::shared_runtime;
use crate::session::{MobileSession, SessionState};
use crate::types::{MobileError, MobilePeerSyncResult, Result};

/// Per-peer dial and exchange budget for `sync_peers` and the background
/// loop's sessions.
pub(crate) const PEER_SYNC_TIMEOUT: Duration = Duration::from_secs(15);
/// Whole-pass budget so one stalled peer never pins the caller past `lock()`.
const SYNC_PASS_TIMEOUT: Duration = Duration::from_secs(20);
/// A dial with the stored address, before retrying by the peer's key alone.
const DIAL_TIMEOUT: Duration = Duration::from_secs(5);
/// The key-only retry: iroh's relay/pkarr lookup resolves the current address
/// of a peer whose app restarted and whose stored direct addresses are stale.
const KEY_LOOKUP_TIMEOUT: Duration = Duration::from_secs(10);

fn handler_error(error: impl std::fmt::Display) -> HandlerError {
    error.to_string().into()
}

fn device_of(engine: &Engine, peer: &PeerId) -> std::result::Result<DeviceId, HandlerError> {
    engine
        .device_for_net(&NetPublic::from_bytes(*peer))
        .ok_or_else(|| handler_error("no held vault has a card for that transport key"))
}

/// One incoming stream: what arrived, and whether any of it was accepted.
#[derive(Default)]
pub(crate) struct Receiving {
    stream: ReceiveStream,
    /// Something was committed on this stream: other peers may lack it.
    added: bool,
}

/// The application side of inbound sync: each batch is committed through the
/// engine exactly like the daemon's handler, then the membership gate is
/// refreshed so removals take effect immediately. A transport key no held
/// vault names may introduce itself instead.
pub(crate) struct MobileSyncHandler {
    pub(crate) state: Weak<SessionState>,
}

impl SyncHandler for MobileSyncHandler {
    type ReceiveState = Receiving;

    fn reset_stream(&self, state: &mut Receiving) {
        state.stream.next_stream();
        state.added = false;
    }

    async fn heads(&self, peer: PeerId) -> Result<Vec<u8>, HandlerError> {
        let state = self
            .state
            .upgrade()
            .ok_or_else(|| handler_error("session locked"))?;
        let mut guard = state.guard();
        let s = guard
            .as_mut()
            .ok_or_else(|| handler_error("session locked"))?;
        match device_of(&s.engine, &peer) {
            Ok(device) => {
                // It's there now: its next push shouldn't wait out a backoff.
                state.note_reachable(device);
                let addr = super::current_addr(&state);
                application::hello(&EngineState(&mut s.engine), &device, addr)
                    .map_err(|e| handler_error(format!("{e:#}")))
            }
            Err(_) => application::introduction_hello(&EngineState(&mut s.engine))
                .map_err(|e| handler_error(format!("{e:#}"))),
        }
    }

    async fn missing_for(
        &self,
        peer: PeerId,
        peer_heads: Vec<u8>,
    ) -> std::result::Result<deadbolt_net::Outgoing<'_>, HandlerError> {
        let state = self
            .state
            .upgrade()
            .ok_or_else(|| handler_error("session locked"))?;
        let mut guard = state.guard();
        let s = guard
            .as_mut()
            .ok_or_else(|| handler_error("session locked"))?;
        let history = match device_of(&s.engine, &peer) {
            Ok(device) => application::missing_for(
                &mut EngineState(&mut s.engine),
                &device,
                &peer_heads,
                true,
            ),
            // A key no held vault names gets nothing but the request to
            // introduce itself, which its `heads` answers with.
            Err(_) => Ok(application::OutgoingHistory::nothing(DeviceId::from_bytes(
                peer,
            ))),
        }
        .map_err(|e| handler_error(format!("{e:#}")))?;
        drop(guard);
        let weak = self.state.clone();
        Ok(history.outgoing(move |history| {
            let state = weak
                .upgrade()
                .ok_or_else(|| handler_error("session locked"))?;
            let mut guard = state.guard();
            let s = guard
                .as_mut()
                .ok_or_else(|| handler_error("session locked"))?;
            history
                .next(&EngineState(&mut s.engine), true)
                .map_err(|e| handler_error(format!("{e:#}")))
        }))
    }

    async fn receive(
        &self,
        peer: PeerId,
        entries: Vec<Blob>,
        state: &mut Receiving,
        done: bool,
    ) -> std::result::Result<(), HandlerError> {
        let session = self
            .state
            .upgrade()
            .ok_or_else(|| handler_error("session locked"))?;
        let mut guard = session.guard();
        let s = guard
            .as_mut()
            .ok_or_else(|| handler_error("session locked"))?;
        match device_of(&s.engine, &peer) {
            Ok(device) => {
                let peers_before = s.engine.peer_set();
                let received = application::receive(
                    &mut EngineState(&mut s.engine),
                    &device,
                    entries,
                    true,
                    &mut state.stream,
                );
                // Even an errored batch may have committed an earlier vault's
                // removal, so refresh before propagating the error.
                super::refresh_membership(&session, &s.engine);
                let added = received.map_err(|e| handler_error(format!("{e:#}")))?;
                if added > 0 {
                    // A manual pass later reports these too, so the app's item
                    // list reloads even though this push arrived on its own.
                    session.note_received(device, u32::try_from(added).unwrap_or(u32::MAX));
                }
                state.added |= added > 0;
                if s.engine.peer_set() != peers_before {
                    // Membership goes everywhere at once, the sender included:
                    // what it brought may need this device's rewraps.
                    session.push_changes();
                } else if done && state.added {
                    session.signal_sync(|signals| {
                        signals.forwarded.insert(device);
                    });
                }
            }
            Err(_) => {
                // Count at least the admission itself: the frames may have
                // arrived in an earlier batch and the final one be empty.
                let presented = u32::try_from(entries.len().max(1)).unwrap_or(u32::MAX);
                let introduced = application::introduce(
                    &mut EngineState(&mut s.engine),
                    &peer,
                    entries,
                    done,
                    &mut state.stream,
                );
                super::refresh_membership(&session, &s.engine);
                let admitted = introduced.map_err(|e| handler_error(format!("{e:#}")))?;
                // The sender's own Add is the card this device just gained,
                // so the key resolves only once the introduction committed.
                if let Ok(device) = device_of(&s.engine, &peer) {
                    session.note_received(device, presented);
                }
                if admitted > 0 {
                    // A new member: the scheduler dials it.
                    session.push_changes();
                }
            }
        }
        if state.stream.from_removed_exhausted() {
            return Err(handler_error("removed peer exceeded sync frame limit"));
        }
        Ok(())
    }
}

/// Every other member, its display name, and how to dial it. A member whose
/// `Add` this device hasn't seen yet has no transport key: it stays in the
/// list (and is reported as an error) instead of being silently skipped.
fn sync_targets(engine: &Engine) -> Vec<(DeviceId, Option<String>, Option<PeerAddr>)> {
    let connected = HashSet::new();
    let mut targets: Vec<_> = engine
        .peer_set()
        .into_iter()
        .map(|device| {
            let addr = peer_addr_for(engine, &device);
            let name = engine.device_info(&device, &connected).name;
            (device, name, addr)
        })
        .collect();
    targets.sort_by_key(|(device, _, _)| device.to_string());
    targets
}

/// The address carried hints, so a failed dial is worth retrying by key.
fn has_hints(addr: &PeerAddr) -> bool {
    addr.relay_url.is_some() || !addr.direct_addrs.is_empty()
}

/// Whether a failed dial may be an address that went stale (the peer's app
/// restarted), rather than the peer answering and refusing us.
fn retryable(error: &deadbolt_net::Error) -> bool {
    matches!(
        error,
        deadbolt_net::Error::Connect(_)
            | deadbolt_net::Error::Closed(_)
            | deadbolt_net::Error::Io(_)
            | deadbolt_net::Error::Protocol(_)
            | deadbolt_net::Error::Timeout
    )
}

/// The error a failed key-only retry reports: a bare dial that was answered
/// and refused must survive, so it classifies as an answer (`Interrupted` or
/// `Complete`) rather than an unreachable peer.
fn retry_failure(first: deadbolt_net::Error, bare: deadbolt_net::Error) -> deadbolt_net::Error {
    if retryable(&bare) { first } else { bare }
}

/// The bare-id address to retry when the stored hints failed, if a retry can
/// help: the peer's app restarted and its old ephemeral port (or relay) is
/// dead, while n0's DNS/pkarr lookup still resolves its current address. A
/// refusal, or a node without address lookup (the local-only test nodes), is
/// never retried.
fn key_only_retry(
    addr: &PeerAddr,
    error: &deadbolt_net::Error,
    address_lookup: bool,
) -> Option<PeerAddr> {
    (address_lookup && has_hints(addr) && retryable(error)).then(|| PeerAddr::from(addr.id))
}

/// Opens a sync connection to `addr`, retrying once by the peer's key alone
/// when the stored address doesn't answer. After a peer's app restarts its
/// direct addresses are stale; iroh's relay/pkarr lookup (when enabled) finds
/// the current one. A peer that answered and refused is never re-dialed.
async fn connect(
    node: &Arc<Node>,
    addr: &PeerAddr,
    deadline: tokio::time::Instant,
    address_lookup: bool,
) -> deadbolt_net::Result<SyncConnection> {
    // Only a node that can resolve a bare key splits its dial budget; a
    // local-only node keeps the whole timeout for the address it has.
    let first_budget = if address_lookup && has_hints(addr) {
        DIAL_TIMEOUT
    } else {
        deadline.saturating_duration_since(tokio::time::Instant::now())
    };
    let first = (tokio::time::Instant::now() + first_budget).min(deadline);
    let error = match tokio::time::timeout_at(first, node.connect(addr.clone())).await {
        Ok(Ok(conn)) => return Ok(conn),
        Ok(Err(error)) => error,
        Err(_) => deadbolt_net::Error::Connect("dial timed out".into()),
    };
    let Some(bare) = key_only_retry(addr, &error, address_lookup) else {
        return Err(error);
    };
    let key = (tokio::time::Instant::now() + KEY_LOOKUP_TIMEOUT).min(deadline);
    match tokio::time::timeout_at(key, node.connect(bare)).await {
        Ok(Ok(conn)) => Ok(conn),
        Ok(Err(bare_error)) => Err(retry_failure(error, bare_error)),
        Err(_) => Err(error),
    }
}

type Tried = (
    Attempt,
    Option<SyncConnection>,
    std::result::Result<SyncOutcome, Failure>,
);

/// Why one peer's attempt didn't complete: a fixed kind for the log (the
/// error itself can name an address, which is nobody's business but this
/// device's).
#[derive(Debug)]
struct Failure {
    kind: &'static str,
}

impl Failure {
    fn new(kind: &'static str) -> Self {
        Self { kind }
    }
}

/// One session with a peer, on `kept` (a connection a previous session left
/// open) or a fresh dial. Dial and exchange share one [`PEER_SYNC_TIMEOUT`]
/// deadline. A remote membership refusal is a completed contact; other
/// post-connect errors leave the attempt interrupted. A completed session
/// hands its connection back to be kept.
async fn attempt(
    node: Arc<Node>,
    addr: PeerAddr,
    mut kept: Option<SyncConnection>,
    address_lookup: bool,
) -> Tried {
    let start = tokio::time::Instant::now();
    let deadline = start + PEER_SYNC_TIMEOUT;
    // A reset carries no reason at all: the peer had already dropped the
    // connection when its close (often a refusal) should have reached us, so
    // ours never heard why. Asking once more on a fresh connection gets the
    // answer; a peer that's really away costs one more dial.
    let mut again = true;
    loop {
        let (conn, reused) = match kept.take() {
            Some(conn) => (conn, true),
            None => match connect(&node, &addr, deadline, address_lookup).await {
                Ok(conn) => (conn, false),
                Err(deadbolt_net::Error::Reset) if again => {
                    again = false;
                    continue;
                }
                // A peer at its inbound limit refuses the dial: it is there,
                // so retry it quickly.
                Err(deadbolt_net::Error::Rejected(_)) => {
                    return (Attempt::Interrupted, None, Err(Failure::new("rejected")));
                }
                Err(_) => {
                    return (Attempt::Unreachable, None, Err(Failure::new("dial")));
                }
            },
        };
        return match tokio::time::timeout_at(deadline, conn.sync()).await {
            Ok(Ok(outcome)) => (Attempt::Complete, Some(conn), Ok(outcome)),
            // A kept connection the peer has closed since (its idle timeout,
            // a restart): dial afresh.
            Ok(Err(_)) if reused => continue,
            Ok(Err(deadbolt_net::Error::Reset)) if again => {
                again = false;
                continue;
            }
            Ok(Err(deadbolt_net::Error::MembershipRejected(_))) => {
                (Attempt::Complete, None, Err(Failure::new("refused")))
            }
            // The peer answered and its handler refused: re-dialing the same
            // peer only stalls the loop for a deterministic answer.
            Ok(Err(deadbolt_net::Error::Remote(_))) => {
                (Attempt::Complete, None, Err(Failure::new("refused")))
            }
            Ok(Err(_)) => (Attempt::Interrupted, None, Err(Failure::new("sync"))),
            Err(_) => (
                Attempt::Interrupted,
                None,
                Err(Failure::new("sync-timeout")),
            ),
        };
    }
}

/// The per-peer sync loop, running while the node is up: every peer on its
/// own [`Schedule`], sessions running side by side, each committing and
/// forwarding as it finishes. Holds only weak references, so `lock()` /
/// `stop_network` aborting the task (or dropping the node) ends it.
pub(crate) fn spawn_sync_loop(
    state: &Arc<SessionState>,
    net: &Arc<MobileNet>,
) -> Option<JoinHandle<()>> {
    let runtime = shared_runtime().ok()?;
    let state = Arc::downgrade(state);
    let net = Arc::downgrade(net);
    Some(runtime.spawn(async move { run(state, net).await }))
}

async fn run(state: Weak<SessionState>, net: Weak<MobileNet>) {
    let epoch = tokio::time::Instant::now();
    let now = || epoch.elapsed();
    let seed = std::collections::hash_map::RandomState::new().hash_one(epoch);
    // No membership barrier on mobile: the vault was admitted when it was
    // unlocked or paired, so every peer is attempted on its own schedule.
    let mut schedule = Schedule::new(seed, true);
    let mut sessions: JoinSet<Tried> = JoinSet::new();
    let mut session_of: HashMap<tokio::task::Id, DeviceId> = HashMap::new();
    // Connections to peers whose last session completed, reused until the
    // peer closes them (its idle timeout) or leaves.
    let mut kept: HashMap<DeviceId, SyncConnection> = HashMap::new();
    loop {
        let Some(state) = state.upgrade() else { break };
        let Some(net) = net.upgrade() else { break };
        let (peers, targets) = {
            let guard = state.guard();
            let Some(s) = guard.as_ref() else { break };
            let peers = s.engine.peer_set();
            let targets: Vec<(DeviceId, Option<PeerAddr>)> = peers
                .iter()
                .map(|id| (*id, peer_addr_for(&s.engine, id)))
                .collect();
            (peers, targets)
        };
        let targets: HashMap<DeviceId, Option<PeerAddr>> = targets.into_iter().collect();
        kept.retain(|id, conn| targets.contains_key(id) && !conn.is_closed());
        schedule.set_peers(peers.iter().copied(), now());
        let signals = {
            let mut signals = state
                .sync_signals
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut *signals)
        };
        schedule.apply(signals, now());
        let node = net.node.clone();
        let address_lookup = node.has_address_lookup();
        drop(net);
        for id in schedule.take_due(now()) {
            let Some(addr) = targets.get(&id).cloned().flatten() else {
                // No held vault names this member's transport key: nothing to
                // dial until membership sync brings it.
                debug!(peer = %id, "no transport key to dial");
                schedule.finished(&id, Attempt::Unreachable, now());
                continue;
            };
            let conn = kept.remove(&id);
            let task = sessions.spawn(attempt(node.clone(), addr, conn, address_lookup));
            session_of.insert(task.id(), id);
        }
        let next = schedule.next_due().map(|at| epoch + at);
        tokio::select! {
            () = tokio::time::sleep_until(next.unwrap_or(epoch)), if next.is_some() => {}
            () = state.sync_now.notified() => {}
            Some(joined) = sessions.join_next_with_id(), if !sessions.is_empty() => {
                let (task, tried) = match joined {
                    Ok((task, tried)) => (task, Some(tried)),
                    Err(error) => (error.id(), None),
                };
                let Some(id) = session_of.remove(&task) else {
                    continue;
                };
                // A session that panicked is retried like a broken one.
                let (attempt, conn, result) = tried.unwrap_or((
                    Attempt::Interrupted,
                    None,
                    Err(Failure::new("panic")),
                ));
                schedule.finished(&id, attempt, now());
                if let Some(conn) = conn {
                    kept.insert(id, conn);
                }
                match result {
                    Ok(outcome) if outcome.sent + outcome.received > 0 => debug!(
                        peer = %id,
                        sent = outcome.sent,
                        received = outcome.received,
                        "synced"
                    ),
                    Ok(_) => {}
                    Err(failure) if attempt == Attempt::Unreachable => {
                        debug!(peer = %id, kind = failure.kind, "peer unreachable");
                    }
                    Err(failure) => {
                        warn!(peer = %id, kind = failure.kind, "sync with a peer failed");
                    }
                }
            }
        }
    }
    for (_, conn) in kept {
        conn.close();
    }
    sessions.shutdown().await;
}

#[cfg_attr(feature = "ffi", uniffi::export)]
impl MobileSession {
    /// Dials every known member across all held vaults concurrently and runs
    /// one sync session with each, returning a per-device report.
    pub fn sync_peers(&self) -> Result<Vec<MobilePeerSyncResult>> {
        let state = self.state.clone();
        let (generation, targets) = {
            let (s, generation) = self.lock_gen()?;
            (generation, sync_targets(&s.engine))
        };
        let results = self.run_net(generation, SYNC_PASS_TIMEOUT, async move {
            state.ensure_network().await?;
            let net = state.net_arc()?;
            let mut tasks = JoinSet::new();
            for (device, name, addr) in targets {
                let node = net.node.clone();
                tasks.spawn(async move { (device, name, manual_session(&node, addr).await) });
            }
            let mut results = Vec::new();
            while let Some(joined) = tasks.join_next().await {
                let Ok((device, name, outcome)) = joined else {
                    continue;
                };
                // Frames a background or inbound push committed while the
                // caller wasn't looking are still news: report them even when
                // this pass received nothing, or the peer went away before it
                // could be dialed.
                let committed = state.take_pending_received(&device);
                let (sent, received, error) = match outcome {
                    Ok(outcome) => (
                        u32::try_from(outcome.sent).unwrap_or(u32::MAX),
                        u32::try_from(
                            outcome
                                .received
                                .max(usize::try_from(committed).unwrap_or(usize::MAX)),
                        )
                        .unwrap_or(u32::MAX),
                        None,
                    ),
                    Err(error) => (0, committed, Some(error)),
                };
                results.push(MobilePeerSyncResult {
                    device_id: device.to_string(),
                    device_name: name,
                    sent,
                    received,
                    error,
                });
            }
            results.sort_by(|a, b| a.device_id.cmp(&b.device_id));
            Ok(results)
        })?;
        self.commit_gen(generation)?;
        self.state.refresh_network_membership();
        // The manual pass is also a membership/news check: let the scheduler
        // re-read peers and forget stale backoffs now that it can't race us.
        self.state.signal_sync(|signals| signals.network = true);
        Ok(results)
    }
}

/// One manual sync session: connect (with the key-only retry), run the
/// exchange, and close. `None` means no held vault names the peer's transport
/// key; that is reported per device instead of silently skipping it.
async fn manual_session(
    node: &Arc<Node>,
    addr: Option<PeerAddr>,
) -> std::result::Result<SyncOutcome, String> {
    let Some(addr) = addr else {
        return Err("no held vault has this device's transport key".into());
    };
    let deadline = tokio::time::Instant::now() + PEER_SYNC_TIMEOUT;
    let conn = connect(node, &addr, deadline, node.has_address_lookup())
        .await
        .map_err(|error| error.to_string())?;
    let outcome = tokio::time::timeout_at(deadline, conn.sync()).await;
    conn.close();
    match outcome {
        Ok(Ok(outcome)) => Ok(outcome),
        Ok(Err(error)) => Err(error.to_string()),
        Err(_) => Err("peer sync timed out".into()),
    }
}

/// Resolves a device id as the deterministic sync seams take it.
fn deterministic_device(device_id: &str) -> Result<DeviceId> {
    let id = DeviceId::from_hex(&device_id.trim().to_ascii_lowercase()).ok_or_else(|| {
        MobileError::InvalidInput {
            message: "device_id must be 64 hex digits".into(),
        }
    })?;
    Ok(id)
}

/// Rust-only seams for deterministic model-based tests: the same application
/// frames as `deadbolt/sync/1` and `deadbolt/approve/1`, exchanged as bytes
/// with no sockets, so a test can drive a whole multi-device scenario in
/// process and replay it exactly.
impl MobileSession {
    /// Rust-only: this device's `D_net` public key.
    pub fn net_public(&self) -> Result<[u8; 32]> {
        let s = self.lock_inner()?;
        Ok(*s.engine.keys().net_public().as_bytes())
    }

    /// Rust-only: sign an approval request with this device's `D_sign` key.
    pub fn sign_approval_request(
        &self,
        request: &deadbolt_core::approve::ApprovalRequest,
    ) -> Result<deadbolt_core::approve::SignedRequest> {
        let s = self.lock_inner()?;
        request
            .clone()
            .sign(s.engine.keys().sign_key())
            .map_err(|error| MobileError::InvalidInput {
                message: error.to_string(),
            })
    }

    /// Rust-only: sign an approval withdrawal with this device's `D_sign` key.
    pub fn sign_approval_withdraw(
        &self,
        request: &deadbolt_core::approve::ApprovalRequest,
        reason: deadbolt_core::approve::WithdrawReason,
    ) -> Result<deadbolt_core::approve::SignedWithdraw> {
        let s = self.lock_inner()?;
        deadbolt_core::approve::SignedWithdraw::sign(request, reason, s.engine.keys().sign_key())
            .map_err(|error| MobileError::InvalidInput {
                message: error.to_string(),
            })
    }

    /// Rust-only: this device's sync `Hello` for `peer_device_id`.
    pub fn sync_hello_for(&self, peer_device_id: &str) -> Result<Vec<u8>> {
        let mut guard = self.state.guard();
        let s = guard.as_mut().ok_or(MobileError::Locked)?;
        let device = deterministic_device(peer_device_id)?;
        application::hello(&EngineState(&mut s.engine), &device, None).map_err(|error| {
            MobileError::InvalidInput {
                message: format!("{error:#}"),
            }
        })
    }

    /// Rust-only: the frames `peer_device_id` is missing, given its heads.
    pub fn sync_missing_for(
        &self,
        peer_device_id: &str,
        peer_heads: Vec<u8>,
    ) -> Result<Vec<Vec<u8>>> {
        let mut guard = self.state.guard();
        let s = guard.as_mut().ok_or(MobileError::Locked)?;
        let device = deterministic_device(peer_device_id)?;
        let mut history =
            application::missing_for(&mut EngineState(&mut s.engine), &device, &peer_heads, true)
                .map_err(|error| MobileError::InvalidInput {
                message: format!("{error:#}"),
            })?;
        let mut frames = Vec::new();
        while let Some(blob) = history
            .next(&EngineState(&mut s.engine), true)
            .map_err(|error| MobileError::InvalidInput {
                message: format!("{error:#}"),
            })?
        {
            frames.push(blob.to_vec());
        }
        Ok(frames)
    }

    /// Rust-only: commit frames delivered by `peer_device_id`, as the sync
    /// handler's `receive` does, returning how many frames were added.
    pub fn sync_receive_from(&self, peer_device_id: &str, entries: Vec<Vec<u8>>) -> Result<usize> {
        let mut guard = self.state.guard();
        let s = guard.as_mut().ok_or(MobileError::Locked)?;
        let device = deterministic_device(peer_device_id)?;
        let entries: Vec<deadbolt_net::Blob> = entries.into_iter().map(Into::into).collect();
        let mut stream = application::ReceiveStream::default();
        let added = application::receive(
            &mut EngineState(&mut s.engine),
            &device,
            entries,
            true,
            &mut stream,
        )
        .map_err(|error| MobileError::InvalidInput {
            message: format!("{error:#}"),
        })?;
        super::refresh_membership(&self.state, &s.engine);
        if stream.from_removed_exhausted() {
            return Err(MobileError::Forbidden {
                message: "removed peer exceeded the sync frame limit".into(),
            });
        }
        Ok(added)
    }
}

/// Rust-only: the production per-peer [`Schedule`] for deterministic model
/// tests. Times are milliseconds on the model's own clock; the daemon and the
/// mobile node both drive this same type with tokio's clock.
pub struct MobileSyncSchedule {
    inner: Schedule,
}

impl MobileSession {
    /// Rust-only: a fresh production schedule for a model device.
    pub fn sync_schedule(seed: u64) -> MobileSyncSchedule {
        MobileSyncSchedule::new(seed)
    }
}

impl MobileSyncSchedule {
    pub fn new(seed: u64) -> Self {
        // No membership barrier: a model device is already admitted.
        Self {
            inner: Schedule::new(seed, true),
        }
    }

    pub fn set_peers(&mut self, peers: &[String], now_ms: u64) -> Result<()> {
        let mut ids = Vec::with_capacity(peers.len());
        for peer in peers {
            ids.push(deterministic_device(peer)?);
        }
        self.inner.set_peers(ids, Duration::from_millis(now_ms));
        Ok(())
    }

    pub fn changed(&mut self, now_ms: u64) {
        self.inner.changed(None, Duration::from_millis(now_ms));
    }

    pub fn forwarded(&mut self, from: &str, now_ms: u64) -> Result<()> {
        let from = deterministic_device(from)?;
        self.inner
            .changed(Some(&from), Duration::from_millis(now_ms));
        Ok(())
    }

    pub fn reachable(&mut self, peer: &str, now_ms: u64) -> Result<()> {
        let peer = deterministic_device(peer)?;
        self.inner.reachable(&peer, Duration::from_millis(now_ms));
        Ok(())
    }

    pub fn take_due(&mut self, now_ms: u64) -> Result<Vec<String>> {
        Ok(self
            .inner
            .take_due(Duration::from_millis(now_ms))
            .into_iter()
            .map(|id| id.to_string())
            .collect())
    }

    pub fn finished(&mut self, peer: &str, outcome: &str, now_ms: u64) -> Result<()> {
        let peer = deterministic_device(peer)?;
        let attempt = match outcome {
            "complete" => Attempt::Complete,
            "unreachable" => Attempt::Unreachable,
            "interrupted" => Attempt::Interrupted,
            other => {
                return Err(MobileError::InvalidInput {
                    message: format!("unknown attempt {other:?}"),
                });
            }
        };
        self.inner
            .finished(&peer, attempt, Duration::from_millis(now_ms));
        Ok(())
    }

    pub fn next_due_ms(&self) -> Option<u64> {
        self.inner
            .next_due()
            .map(|due| u64::try_from(due.as_millis()).unwrap_or(u64::MAX))
    }

    pub fn starting(&self) -> bool {
        self.inner.starting()
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    fn stale() -> PeerAddr {
        PeerAddr {
            id: [0x11; 32],
            relay_url: Some("https://use1-1.relay.n0.iroh.link./".into()),
            direct_addrs: vec!["127.0.0.1:1234".parse().unwrap()],
        }
    }

    /// After a peer's app restarts, its stored address names a dead port: a
    /// connect failure is retried once by the peer's key alone, so iroh's
    /// relay/pkarr lookup resolves the current address.
    #[test]
    fn a_stale_stored_address_retries_by_key_only() {
        let stored = stale();
        let retry = key_only_retry(
            &stored,
            &deadbolt_net::Error::Connect("unreachable".into()),
            true,
        )
        .expect("a connect failure retries by key");
        assert_eq!(retry.id, stored.id);
        assert!(retry.relay_url.is_none());
        assert!(retry.direct_addrs.is_empty());
    }

    /// A node without pkarr/DNS lookup (the local-only test nodes) has no way
    /// to resolve a bare key, so it must not waste a second dial on one.
    #[test]
    fn a_bare_id_retry_needs_address_lookup() {
        let stored = stale();
        assert!(
            key_only_retry(
                &stored,
                &deadbolt_net::Error::Connect("unreachable".into()),
                false
            )
            .is_none()
        );
    }

    /// A peer that answered and refused is not re-dialed: only connect-layer
    /// failures can mean a stale address.
    #[test]
    fn a_refusal_is_not_a_stale_address() {
        let stored = stale();
        for error in [
            deadbolt_net::Error::MembershipRejected("removed".into()),
            deadbolt_net::Error::Remote("refused".into()),
            deadbolt_net::Error::Rejected(deadbolt_net::Refusal::Busy),
            deadbolt_net::Error::Reset,
        ] {
            assert!(key_only_retry(&stored, &error, true).is_none(), "{error}");
        }
    }

    /// An address with no hints is already the bare key.
    #[test]
    fn a_key_only_address_is_not_retried() {
        let bare = PeerAddr::from(stale().id);
        assert!(!has_hints(&bare));
        assert!(
            key_only_retry(
                &bare,
                &deadbolt_net::Error::Connect("unreachable".into()),
                true
            )
            .is_none()
        );
    }

    /// The bare-id retry must not mask what the peer answered with: a refusal
    /// classifies as a completed or interrupted contact, never unreachable.
    #[test]
    fn a_bare_dial_refusal_survives_the_retry() {
        let first = || deadbolt_net::Error::Connect("stale address".into());
        for refusal in [
            deadbolt_net::Error::Rejected(deadbolt_net::Refusal::Busy),
            deadbolt_net::Error::MembershipRejected("removed".into()),
            deadbolt_net::Error::Remote("refused".into()),
            deadbolt_net::Error::Reset,
        ] {
            assert!(!retryable(&refusal), "{refusal}");
            let reported = retry_failure(first(), refusal);
            assert!(
                !retryable(&reported),
                "a refusal must not become unreachable: {reported}"
            );
            assert!(
                matches!(
                    reported,
                    deadbolt_net::Error::Rejected(_)
                        | deadbolt_net::Error::MembershipRejected(_)
                        | deadbolt_net::Error::Remote(_)
                        | deadbolt_net::Error::Reset
                ),
                "the bare dial's error must survive"
            );
        }
        // A bare dial that failed at the connect layer reports the first
        // error (the stored address's), which names the more useful cause.
        assert!(matches!(
            retry_failure(first(), deadbolt_net::Error::Connect("no lookup".into())),
            deadbolt_net::Error::Connect(message) if message == "stale address"
        ));
    }
}
