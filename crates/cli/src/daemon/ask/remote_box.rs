//! Delivery planes for approval messages: member peers over `deadbolt/approve/1`
//! and `deadbolt_remote::approve`'s blind `<vault>/a/...` mailboxes, with a
//! P2P receiver and a bounded, cancellable mailbox poller.
use std::future::Future;

use super::super::remote::{self, Remote};
use super::*;
use deadbolt_core::{
    VaultId,
    approve::{ApprovalError, SignedRequest, SignedResponse, SignedWithdraw, mailbox_epoch_key},
    v2::EpochKey,
};
use deadbolt_net::approve::{ApprovalMessage, IncomingApproval};
use deadbolt_remote::approve::{self as mailbox, MailboxError};
use tokio::sync::mpsc;
use tokio::task::JoinSet;

/// Poll interval while an outbound ask awaits replies or an incoming mailbox
/// card watches for withdrawal.
const ACTIVE_POLL: Duration = Duration::from_secs(3);
/// Poll interval with nothing pending: each poll is one `LIST` per mailbox.
const IDLE_POLL: Duration = Duration::from_secs(15);
/// One poll of every mailbox, concurrently, never runs longer than this.
pub(super) const MAILBOX_PASS: Duration = Duration::from_secs(5);
/// Expired mailbox objects are deleted at most this often.
const MAILBOX_GC_EVERY: Duration = Duration::from_secs(60);
/// Most requests or responses read from one mailbox listing.
const MAX_LISTED: usize = 32;

pub(in crate::daemon::ask) struct Mailbox {
    pub vault: VaultId,
    pub remote: Remote,
    pub key: EpochKey,
}

/// Both delivery planes for one approval exchange.
pub(super) struct Planes {
    node: deadbolt_net::Node,
    peers: Vec<PeerAddr>,
    mailboxes: Vec<Arc<Mailbox>>,
}

impl Planes {
    /// `peers` plus the mailboxes of the vaults `vault_hint` scopes to.
    pub(super) fn in_session(
        s: &super::super::session::Session,
        peers: Vec<PeerAddr>,
        vault_hint: Option<VaultId>,
    ) -> Self {
        Self {
            node: s.node.clone(),
            peers,
            mailboxes: Daemon::approval_mailboxes_in(s, vault_hint).unwrap_or_default(),
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.peers.is_empty() && self.mailboxes.is_empty()
    }

    pub(super) fn peers(&self) -> &[PeerAddr] {
        &self.peers
    }

    /// Publishes a request on both planes; dropping the future aborts every write.
    pub(super) async fn publish(&self, signed: &SignedRequest) {
        let message = ApprovalMessage::Request(signed.clone());
        let p2p = self.node.broadcast_approval(&self.peers, &message);
        let boxes = self.each_mailbox(|m| {
            let signed = signed.clone();
            async move {
                if let Err(error) = m.publish(&signed).await {
                    tracing::debug!(%error, "mailbox approval publish failed");
                }
            }
        });
        tokio::join!(p2p, boxes);
    }

    /// Delivers a decision to the origin peer and the request's mailboxes.
    pub(super) async fn respond(&self, signed: &SignedRequest, response: &SignedResponse) {
        let message = ApprovalMessage::Response(response.clone());
        let p2p = self.node.broadcast_approval(&self.peers, &message);
        let boxes = self.each_mailbox(|m| {
            let (signed, response) = (signed.clone(), response.clone());
            async move {
                if let Err(error) = m.respond(&signed, &response).await {
                    tracing::debug!(%error, "mailbox approval response failed");
                }
            }
        });
        tokio::join!(p2p, boxes);
    }

    /// Withdraws a request from peers and deletes its mailbox objects, within
    /// `cap` when given.
    pub(super) async fn withdraw(
        &self,
        withdraw: &SignedWithdraw,
        req_id: [u8; 16],
        cap: Option<Duration>,
    ) {
        let work = async {
            let message = ApprovalMessage::Withdraw(withdraw.clone());
            let p2p = self.node.broadcast_approval(&self.peers, &message);
            let boxes = self.each_mailbox(|m| async move { m.cleanup(req_id).await });
            tokio::join!(p2p, boxes);
        };
        match cap {
            Some(cap) => drop(tokio::time::timeout(cap, work).await),
            None => work.await,
        }
    }

    async fn each_mailbox<F, Fut>(&self, f: F)
    where
        F: Fn(Arc<Mailbox>) -> Fut,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let mut tasks = JoinSet::new();
        for m in &self.mailboxes {
            tasks.spawn(f(m.clone()));
        }
        while tasks.join_next().await.is_some() {}
    }
}

impl Daemon {
    pub(super) fn approval_mailboxes(&self, only: Option<VaultId>) -> Result<Vec<Arc<Mailbox>>> {
        self.with(|s| Self::approval_mailboxes_in(s, only))
    }

    pub(super) fn approval_mailboxes_in(
        s: &super::super::session::Session,
        only: Option<VaultId>,
    ) -> Result<Vec<Arc<Mailbox>>> {
        let mut boxes = Vec::new();
        for vault in s.vaults.values() {
            if !vault.is_member(&s.id) || only.is_some_and(|id| id != vault.id()) {
                continue;
            }
            let Some(key) = mailbox_epoch_key(vault) else {
                continue;
            };
            let Some(saved) = remote::load(s, &vault.id())? else {
                continue;
            };
            boxes.push(Arc::new(Mailbox {
                vault: vault.id(),
                remote: Remote::open(&saved.remote)?,
                key,
            }));
        }
        boxes.sort_by_key(|b| b.vault);
        Ok(boxes)
    }

    /// Starts two decoupled session-scoped tasks on unlock:
    /// 1. Live `APPROVE_ALPN` P2P receiver (never touches HTTP or waits on storage).
    /// 2. Bounded, flight-cancellable remote mailbox poller.
    pub(in crate::daemon) fn start_approvals(self: &Arc<Self>) {
        let Ok(rx) = self.with(|s| Ok(s.node.approval_inbox())) else {
            return;
        };
        let p2p = AbortOnDrop(tokio::spawn(run_p2p_loop(self.clone(), rx)));
        let poll = AbortOnDrop(tokio::spawn(run_mailbox_loop(self.clone())));
        let mut tasks = lock(&self.ask.bg_tasks);
        tasks.clear();
        tasks.push(p2p);
        tasks.push(poll);
    }

    /// Polls every mailbox concurrently, each bounded by one shared deadline
    /// `cap` away, so a stalled store never starves a healthy one.
    pub(super) async fn poll_approval_mailboxes(self: &Arc<Self>, cap: Duration) {
        let Ok(boxes) = self.approval_mailboxes(None) else {
            return;
        };
        if boxes.is_empty() {
            return;
        }
        let deadline = Instant::now() + cap;

        if let Some(meta) = self.ask.active_flight_meta() {
            let deadline = deadline.min(meta.expires_at);
            let mut tasks = JoinSet::new();
            for m in boxes {
                if meta
                    .signed
                    .request
                    .vault_hint
                    .is_none_or(|vh| vh == m.vault)
                {
                    let signed = meta.signed.clone();
                    tasks.spawn(tokio::time::timeout_at(deadline, async move {
                        m.responses(&signed).await
                    }));
                }
            }
            loop {
                let next = tokio::select! {
                    () = meta.cancel.cancelled() => return,
                    next = tasks.join_next() => next,
                };
                let Some(fetched) = next else { return };
                for resp in fetched.into_iter().flatten().flatten().flatten() {
                    self.on_approval_response(resp);
                    if meta.cancel.is_cancelled() {
                        return;
                    }
                }
            }
        }

        // Observe `.q` deletion / withdrawal while an incoming mailbox ask is open
        // (including while Touch ID verification is in progress).
        if let Some((id, req_hash, src_vault, signed)) = self.ask.active_incoming_mailbox() {
            if let Some(m) = boxes.iter().find(|b| b.vault == src_vault)
                && let Ok(Ok(false)) =
                    tokio::time::timeout_at(deadline, m.is_request_live(&signed)).await
                && self.ask.settle_incoming(&id, Some(&req_hash))
            {
                self.watchers.clear_ask(id);
            }
            return;
        }
        if self.ask.has_active() {
            return;
        }

        let gc = self.ask.take_gc_turn(MAILBOX_GC_EVERY);
        let mut tasks = JoinSet::new();
        for m in boxes {
            tasks.spawn(tokio::time::timeout_at(deadline, async move {
                let listed = m.requests().await;
                (m, listed)
            }));
        }
        let mut expired = Vec::new();
        while let Some(joined) = tasks.join_next().await {
            let Ok(Ok((m, Ok((requests, stale))))) = joined else {
                continue;
            };
            for req in requests {
                if self.ask.has_active() {
                    break;
                }
                self.on_incoming_request(req, Some(m.vault)).await;
            }
            if gc && !stale.is_empty() {
                expired.push((m, stale));
            }
        }
        let mut deletes = JoinSet::new();
        for (m, stale) in expired {
            deletes.spawn(tokio::time::timeout(cap, async move { m.gc(stale).await }));
        }
        while deletes.join_next().await.is_some() {}
    }
}

impl Mailbox {
    pub async fn publish(&self, request: &SignedRequest) -> Result<()> {
        mailbox::put_request(
            &self.remote,
            self.vault,
            &self.key,
            request,
            super::super::session::now(),
        )
        .await?;
        Ok(())
    }

    pub async fn respond(&self, request: &SignedRequest, response: &SignedResponse) -> Result<()> {
        mailbox::put_response(
            &self.remote,
            self.vault,
            &request.request,
            response,
            super::super::session::now(),
        )
        .await?;
        Ok(())
    }

    pub async fn cleanup(&self, id: [u8; 16]) {
        match mailbox::cleanup_request(&self.remote, self.vault, id).await {
            Ok(report) if report.failed.is_empty() => {}
            Ok(_) => tracing::debug!("approval cleanup incomplete; TTL GC will retry"),
            Err(error) => tracing::debug!(%error, "approval cleanup failed; TTL GC will retry"),
        }
    }

    pub async fn is_request_live(&self, signed: &SignedRequest) -> Result<bool> {
        let now = super::super::session::now();
        match mailbox::get_request(
            &self.remote,
            self.vault,
            &self.key,
            signed.request.req_id,
            now,
        )
        .await
        {
            Ok(Some(_)) => Ok(true),
            Ok(None) | Err(MailboxError::Approval(ApprovalError::Expired)) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    /// One `LIST`: the pending requests (verified, up to `MAX_LISTED`) and the
    /// names of expired objects for `gc`.
    pub async fn requests(&self) -> Result<(Vec<SignedRequest>, Vec<String>)> {
        let now = super::super::session::now();
        let listing =
            mailbox::list_mailbox(&self.remote, self.vault, now.saturating_mul(1000)).await?;
        let mut out = Vec::new();
        for id in listing.pending.into_iter().take(MAX_LISTED) {
            match mailbox::get_request(&self.remote, self.vault, &self.key, id, now).await {
                Ok(Some(request)) => out.push(request),
                Ok(None) => {}
                Err(error) => tracing::debug!(%error, "ignored invalid approval mailbox request"),
            }
        }
        Ok((out, listing.expired))
    }

    pub async fn gc(&self, expired: Vec<String>) {
        let report = mailbox::delete_expired(&self.remote, expired).await;
        if !report.failed.is_empty() {
            tracing::debug!(failed = report.failed.len(), "approval GC incomplete");
        }
    }

    pub async fn responses(&self, request: &SignedRequest) -> Result<Vec<SignedResponse>> {
        let now = super::super::session::now();
        let mut responses = Vec::new();
        for peer in mailbox::list_responses(&self.remote, self.vault, request.request.req_id)
            .await?
            .into_iter()
            .take(MAX_LISTED)
        {
            match mailbox::get_response(&self.remote, self.vault, &request.request, peer, now).await
            {
                Ok(Some(response)) => responses.push(response),
                Ok(None) => {}
                Err(error) => tracing::debug!(%error, "ignored invalid approval mailbox response"),
            }
        }
        Ok(responses)
    }
}

async fn run_p2p_loop(daemon: Arc<Daemon>, mut rx: mpsc::Receiver<IncomingApproval>) {
    while let Some(incoming) = rx.recv().await {
        daemon.handle_net_approval(incoming).await;
    }
}

async fn run_mailbox_loop(daemon: Arc<Daemon>) {
    loop {
        let wait = if daemon.ask.active_flight_meta().is_some()
            || daemon.ask.active_incoming_mailbox().is_some()
        {
            ACTIVE_POLL
        } else {
            IDLE_POLL
        };
        tokio::select! {
            () = daemon.ask.mailbox_wake.notified() => {}
            () = tokio::time::sleep(wait) => {}
        }
        daemon.poll_approval_mailboxes(MAILBOX_PASS).await;
    }
}
