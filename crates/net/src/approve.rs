//! Bounded, membership-gated ephemeral messaging. Signing identities use `D_sign`;
//! TLS peers use `D_net`. The host MUST map the authenticated peer to the signed
//! envelope's active vault member before presenting a prompt or accepting a reply.
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use deadbolt_core::approve::{MAX_RESPONSE_BYTES, SignedRequest, SignedResponse, SignedWithdraw};
use iroh::endpoint::Connection;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::{APPROVE_ALPN, Error, Node, PeerAddr, PeerId, Result, error::close, frame};

pub const MAX_APPROVE_FRAME: usize = MAX_RESPONSE_BYTES + 512;
pub const APPROVE_TIMEOUT: Duration = Duration::from_secs(10);
const MESSAGE: u8 = 0x20;
const ACK: u8 = 0x21;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(
    tag = "type",
    content = "envelope",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum ApprovalMessage {
    Request(SignedRequest),
    Response(SignedResponse),
    Withdraw(SignedWithdraw),
}

#[derive(Debug)]
pub struct IncomingApproval {
    pub peer: PeerId,
    pub message: ApprovalMessage,
}

#[derive(Default)]
pub(crate) struct Inbox(Mutex<Option<mpsc::Sender<IncomingApproval>>>);

impl Node {
    /// Installs the sole host receiver. Bounded backpressure refuses new messages
    /// rather than dropping an existing prompt silently. Replacing the receiver
    /// closes the previous one; no task is detached from the node.
    pub fn approval_inbox(&self) -> mpsc::Receiver<IncomingApproval> {
        let (tx, rx) = mpsc::channel(32);
        *self
            .inner
            .approvals
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(tx);
        rx
    }

    pub async fn send_approval(
        &self,
        peer: impl Into<PeerAddr>,
        message: &ApprovalMessage,
    ) -> Result<()> {
        let peer = peer.into();
        self.inner.gate.check_approve_dial(&peer.id)?;
        let bytes =
            serde_json::to_vec(message).map_err(|_| Error::Protocol("approval encoding".into()))?;
        if bytes.len() > MAX_APPROVE_FRAME {
            return Err(Error::FrameTooLarge {
                len: bytes.len(),
                max: MAX_APPROVE_FRAME,
            });
        }
        n0_future::time::timeout(APPROVE_TIMEOUT, async {
            let conn = self
                .inner
                .endpoint
                .connect(peer.to_endpoint_addr()?, APPROVE_ALPN)
                .await
                .map_err(|e| Error::Connect(e.to_string()))?;
            let result = async {
                let (mut send, mut recv) = conn
                    .open_bi()
                    .await
                    .map_err(|e| Error::Connect(e.to_string()))?;
                frame::write(&mut send, MESSAGE, &bytes).await?;
                send.finish().map_err(|e| Error::Protocol(e.to_string()))?;
                let ack = frame::expect(&mut recv, ACK, 0).await?;
                if !ack.is_empty() {
                    return Err(Error::Protocol("invalid approval acknowledgement".into()));
                }
                self.inner.gate.check_approve_dial(&peer.id)?;
                Ok(())
            }
            .await;
            conn.close(close::DONE, b"approval delivered");
            result
        })
        .await
        .map_err(|_| Error::Timeout)?
    }

    pub async fn push_approval_request(
        &self,
        peer: impl Into<PeerAddr>,
        request: &SignedRequest,
    ) -> Result<()> {
        self.send_approval(peer, &ApprovalMessage::Request(request.clone()))
            .await
    }

    pub async fn send_approval_response(
        &self,
        peer: impl Into<PeerAddr>,
        response: &SignedResponse,
    ) -> Result<()> {
        self.send_approval(peer, &ApprovalMessage::Response(response.clone()))
            .await
    }

    /// Fans withdrawal out concurrently; unreachable peers do not delay reachable
    /// ones. Hosts run this alongside mailbox cleanup after settlement.
    pub async fn broadcast_approval_withdraw(
        &self,
        peers: &[PeerAddr],
        withdraw: &SignedWithdraw,
    ) -> Vec<(PeerId, Result<()>)> {
        let msg = Arc::new(ApprovalMessage::Withdraw(withdraw.clone()));
        let mut tasks = n0_future::task::JoinSet::new();
        for peer in peers.iter().cloned() {
            let node = self.clone();
            let msg = msg.clone();
            tasks.spawn(async move {
                let id = peer.id;
                (id, node.send_approval(peer, &msg).await)
            });
        }
        let mut out = Vec::with_capacity(peers.len());
        while let Some(res) = tasks.join_next().await {
            if let Ok(pair) = res {
                out.push(pair);
            }
        }
        out
    }
}

pub(crate) async fn serve(conn: Connection, inbox: Arc<Inbox>) {
    let outcome = n0_future::time::timeout(APPROVE_TIMEOUT, async {
        let (mut send, mut recv) = conn
            .accept_bi()
            .await
            .map_err(|e| Error::Connect(e.to_string()))?;
        let body = frame::expect(&mut recv, MESSAGE, MAX_APPROVE_FRAME).await?;
        let message = serde_json::from_slice(&body)
            .map_err(|_| Error::Protocol("invalid approval message".into()))?;
        let tx = inbox
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .ok_or_else(|| Error::Protocol("no approval host".into()))?;
        tx.try_send(IncomingApproval {
            peer: *conn.remote_id().as_bytes(),
            message,
        })
        .map_err(|_| Error::Protocol("approval inbox full or closed".into()))?;
        frame::write(&mut send, ACK, &[]).await?;
        send.finish().map_err(|e| Error::Protocol(e.to_string()))?;
        // The sender reads the ACK and closes. Do not close ahead of delivery.
        conn.closed().await;
        Ok::<_, Error>(())
    })
    .await;
    if !matches!(outcome, Ok(Ok(()))) {
        conn.close(close::PROTOCOL, b"approval exchange failed");
    }
}

#[cfg(test)]
mod tests;
