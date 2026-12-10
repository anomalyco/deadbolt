//! The `deadbolt/approve/1` inbox and outbound senders.

use std::sync::{Arc, PoisonError};

use deadbolt_core::DeviceId;
use deadbolt_net::approve::{ApprovalMessage, IncomingApproval};
use deadbolt_net::{Node, PeerAddr};
use tokio::task::JoinHandle;

use super::peer_addr_for;
use crate::remote::shared_runtime;
use crate::session::SessionState;
use crate::types::{MobileError, Result};

/// Most responses kept for a caller to read; a bounded, ephemeral cache.
const MAX_CACHED_RESPONSES: usize = 64;

fn network_error(error: deadbolt_net::Error) -> MobileError {
    MobileError::Network {
        message: error.to_string(),
    }
}

/// Starts the single background reader for this node's approval inbox. It
/// holds only a `Weak` session, so locking or dropping the session ends it.
pub(crate) fn spawn_inbox(state: &Arc<SessionState>, node: &Node) -> Option<JoinHandle<()>> {
    let runtime = shared_runtime().ok()?;
    let weak = Arc::downgrade(state);
    let mut inbox = node.approval_inbox();
    Some(runtime.spawn(async move {
        while let Some(IncomingApproval { peer, message }) = inbox.recv().await {
            let Some(state) = weak.upgrade() else { break };
            let now = crate::session::resolve_now(0);
            match message {
                ApprovalMessage::Request(signed) => {
                    if let Err(error) =
                        crate::approve::p2p::ingest_request(&state, peer, signed, now)
                    {
                        tracing::debug!(%error, "ignoring incoming p2p approval request");
                    }
                }
                ApprovalMessage::Withdraw(withdraw) => {
                    if let Err(error) =
                        crate::approve::p2p::ingest_withdraw(&state, peer, withdraw, now)
                    {
                        tracing::debug!(%error, "ignoring incoming p2p approval withdraw");
                    }
                }
                ApprovalMessage::Response(response) => {
                    let hash = response.response.req_hash;
                    let mut responses = state
                        .approval_responses
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    if responses.len() >= MAX_CACHED_RESPONSES
                        && let Some(oldest) = responses.keys().next().copied()
                    {
                        responses.remove(&oldest);
                    }
                    responses.insert(hash, response);
                }
            }
        }
    }))
}

fn dial_addr(state: &SessionState, device: DeviceId) -> Result<PeerAddr> {
    let guard = state.guard();
    let s = guard.as_ref().ok_or(MobileError::Locked)?;
    peer_addr_for(&s.engine, &device).ok_or_else(|| MobileError::NotFound {
        message: "no held vault has a transport key for that device".into(),
    })
}

/// The sender supplies its trusted relay origin from local config. Only send a
/// hint for our own live request, and never let it hold up the P2P send.
pub(crate) fn wake_recipient(
    state: &SessionState,
    device: DeviceId,
    signed: &deadbolt_core::approve::SignedRequest,
    relay_url: Option<&str>,
) {
    let Some(relay) = relay_url.and_then(deadbolt_core::PushRegistration::relay_origin) else {
        return;
    };
    let guard = state.guard();
    let Some(s) = guard.as_ref() else { return };
    if device == s.engine.id
        || signed.request.origin_device != s.engine.id
        || signed.verify(crate::session::resolve_now(0)).is_err()
    {
        return;
    }
    let routes: std::collections::BTreeSet<_> = s
        .engine
        .vaults
        .values()
        .filter(|v| {
            signed.request.vault_hint.is_none_or(|id| v.id() == id)
                && !s.is_self_rolled_back(v.id())
        })
        .filter_map(|v| v.push_registration(&device))
        .filter(|reg| reg.relay() == &relay)
        .collect();
    let expires = signed.request.expires_unix;
    for reg in routes {
        tokio::spawn(async move {
            if !deadbolt_remote::push::wake(&reg, expires).await {
                tracing::debug!("approval wake was not accepted");
            }
        });
    }
}

/// Sends a message to a device this session holds a card for.
pub(crate) async fn send_to_device(
    state: &SessionState,
    device: DeviceId,
    message: ApprovalMessage,
) -> Result<()> {
    let net = state.net_arc()?;
    let addr = dial_addr(state, device)?;
    net.node
        .send_approval(addr, &message)
        .await
        .map_err(network_error)
}

/// Sends a decision back to the request's origin device, falling back to its
/// bare transport key when no dial address has been learned.
pub(crate) async fn send_response(
    state: &SessionState,
    device: DeviceId,
    origin_net: [u8; 32],
    response: deadbolt_core::approve::SignedResponse,
) -> Result<()> {
    let net = state.net_arc()?;
    let addr = dial_addr(state, device).unwrap_or(PeerAddr {
        id: origin_net,
        relay_url: None,
        direct_addrs: Vec::new(),
    });
    net.node
        .send_approval(addr, &ApprovalMessage::Response(response))
        .await
        .map_err(network_error)
}
