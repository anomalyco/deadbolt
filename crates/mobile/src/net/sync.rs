//! Inbound and outbound vault sync over `deadbolt/sync/1`.

use std::collections::HashSet;
use std::sync::Weak;
use std::time::Duration;

use deadbolt_core::DeviceId;
use deadbolt_core::v2::NetPublic;
use deadbolt_engine::Engine;
use deadbolt_net::application::{self, ReceiveStream};
use deadbolt_net::{Blob, HandlerError, PeerId, SyncHandler};
use tokio::task::JoinSet;

use super::state::{EngineState, peer_addr_for};
use crate::session::{MobileSession, SessionState};
use crate::types::{MobileError, MobilePeerSyncResult, Result};

/// Per-peer dial and exchange budget for `sync_peers`.
pub(crate) const PEER_SYNC_TIMEOUT: Duration = Duration::from_secs(15);
/// Whole-pass budget so one stalled peer never pins the caller past `lock()`.
const SYNC_PASS_TIMEOUT: Duration = Duration::from_secs(20);

fn handler_error(error: impl std::fmt::Display) -> HandlerError {
    error.to_string().into()
}

fn device_of(engine: &Engine, peer: &PeerId) -> std::result::Result<DeviceId, HandlerError> {
    engine
        .device_for_net(&NetPublic::from_bytes(*peer))
        .ok_or_else(|| handler_error("no held vault has a card for that transport key"))
}

/// The application side of inbound sync: each batch is committed through the
/// engine exactly like the daemon's handler, then the membership gate is
/// refreshed so removals take effect immediately.
pub(crate) struct MobileSyncHandler {
    pub(crate) state: Weak<SessionState>,
}

impl SyncHandler for MobileSyncHandler {
    type ReceiveState = ReceiveStream;

    fn reset_stream(&self, state: &mut ReceiveStream) {
        state.next_stream();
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
        let device = device_of(&s.engine, &peer)?;
        let addr = super::current_addr(&state);
        application::hello(&EngineState(&mut s.engine), &device, addr)
            .map_err(|e| handler_error(format!("{e:#}")))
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
        let device = device_of(&s.engine, &peer)?;
        let history =
            application::missing_for(&mut EngineState(&mut s.engine), &device, &peer_heads, true)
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
        state: &mut ReceiveStream,
        _done: bool,
    ) -> std::result::Result<(), HandlerError> {
        let session = self
            .state
            .upgrade()
            .ok_or_else(|| handler_error("session locked"))?;
        let mut guard = session.guard();
        let s = guard
            .as_mut()
            .ok_or_else(|| handler_error("session locked"))?;
        let device = device_of(&s.engine, &peer)?;
        let received = application::receive(
            &mut EngineState(&mut s.engine),
            &device,
            entries,
            true,
            state,
        );
        super::refresh_membership(&session, &s.engine);
        received.map_err(|e| handler_error(format!("{e:#}")))?;
        if state.from_removed_exhausted() {
            return Err(handler_error("removed peer exceeded sync frame limit"));
        }
        Ok(())
    }
}

fn sync_targets(engine: &Engine) -> Vec<(DeviceId, Option<String>, deadbolt_net::PeerAddr)> {
    let connected = HashSet::new();
    let mut targets: Vec<_> = engine
        .peer_set()
        .into_iter()
        .filter_map(|device| {
            let addr = peer_addr_for(engine, &device)?;
            let name = engine.device_info(&device, &connected).name;
            Some((device, name, addr))
        })
        .collect();
    targets.sort_by_key(|(device, _, _)| device.to_string());
    targets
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
                tasks.spawn(async move {
                    let device_id = device.to_string();
                    match tokio::time::timeout(PEER_SYNC_TIMEOUT, node.sync(addr)).await {
                        Ok(Ok(outcome)) => MobilePeerSyncResult {
                            device_id,
                            device_name: name,
                            sent: u32::try_from(outcome.sent).unwrap_or(u32::MAX),
                            received: u32::try_from(outcome.received).unwrap_or(u32::MAX),
                            error: None,
                        },
                        Ok(Err(error)) => MobilePeerSyncResult {
                            device_id,
                            device_name: name,
                            sent: 0,
                            received: 0,
                            error: Some(error.to_string()),
                        },
                        Err(_) => MobilePeerSyncResult {
                            device_id,
                            device_name: name,
                            sent: 0,
                            received: 0,
                            error: Some("peer sync timed out".into()),
                        },
                    }
                });
            }
            let mut results = Vec::new();
            while let Some(joined) = tasks.join_next().await {
                if let Ok(result) = joined {
                    results.push(result);
                }
            }
            results.sort_by(|a, b| a.device_id.cmp(&b.device_id));
            Ok(results)
        })?;
        self.commit_gen(generation)?;
        self.state.refresh_network_membership();
        Ok(results)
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
