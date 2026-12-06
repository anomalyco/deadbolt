//! Thin host adapter over `deadbolt_remote::approve`'s blind `<vault>/a/...`
//! mailbox, with decoupled P2P and bounded/cancellable HTTP polling loops.
use super::super::remote::{self, Remote};
use super::*;
use deadbolt_core::{
    VaultId,
    approve::{ApprovalError, SignedRequest, SignedResponse, mailbox_epoch_key},
    v2::EpochKey,
};
use deadbolt_net::approve::IncomingApproval;
use deadbolt_remote::approve::{self as mailbox, MailboxError};
use tokio::sync::mpsc;

const FAST_POLL: Duration = Duration::from_millis(400);
const IDLE_POLL: Duration = Duration::from_secs(3);
const MAX_MAILBOX_STEP: Duration = Duration::from_secs(3);
const MAX_MAILBOX_PASS: Duration = Duration::from_secs(6);

pub(in crate::daemon::ask) struct Mailbox {
    pub vault: VaultId,
    pub remote: Remote,
    pub key: EpochKey,
}

impl Daemon {
    pub(super) fn approval_mailboxes(&self, only: Option<VaultId>) -> Result<Vec<Mailbox>> {
        self.with(|s| Self::approval_mailboxes_in(s, only))
    }

    pub(super) fn approval_mailboxes_in(
        s: &super::super::session::Session,
        only: Option<VaultId>,
    ) -> Result<Vec<Mailbox>> {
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
            boxes.push(Mailbox {
                vault: vault.id(),
                remote: Remote::open(&saved.remote)?,
                key,
            });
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
        let p2p_daemon = self.clone();
        let p2p = AbortOnDrop(tokio::spawn(async move {
            run_p2p_loop(p2p_daemon, rx).await;
        }));
        let box_daemon = self.clone();
        let poll = AbortOnDrop(tokio::spawn(async move {
            run_mailbox_loop(box_daemon).await;
        }));
        let mut tasks = lock(&self.ask.bg_tasks);
        tasks.clear();
        tasks.push(p2p);
        tasks.push(poll);
    }

    pub(super) async fn poll_approval_mailboxes(self: &Arc<Self>) {
        self.poll_approval_mailboxes_bounded(MAX_MAILBOX_STEP, MAX_MAILBOX_PASS)
            .await;
    }

    pub(super) async fn poll_approval_mailboxes_bounded(
        self: &Arc<Self>,
        step_cap: Duration,
        pass_cap: Duration,
    ) {
        let Ok(boxes) = self.approval_mailboxes(None) else {
            return;
        };
        let len = boxes.len();
        if len == 0 {
            return;
        }
        let start = self.ask.mailbox_cursor.load(Ordering::Relaxed) % len;
        let pass_deadline = Instant::now() + pass_cap;
        let next_budget = |cap: Instant| -> Option<Duration> {
            let rem = cap
                .min(pass_deadline)
                .saturating_duration_since(Instant::now());
            (!rem.is_zero()).then(|| rem.min(step_cap))
        };

        if let Some(meta) = self.ask.active_flight_meta() {
            let mut visited = 0usize;
            for offset in 0..len {
                let m = &boxes[(start + offset) % len];
                if meta.cancel.is_cancelled() {
                    break;
                }
                if meta
                    .signed
                    .request
                    .vault_hint
                    .is_some_and(|vh| vh != m.vault)
                {
                    visited += 1;
                    continue;
                }
                let Some(step_budget) = next_budget(meta.expires_at) else {
                    break;
                };
                visited += 1;
                let fetched = tokio::select! {
                    () = meta.cancel.cancelled() => break,
                    res = tokio::time::timeout(step_budget, m.responses(&meta.signed)) => res,
                };
                if let Ok(Ok(responses)) = fetched {
                    for resp in responses {
                        self.on_approval_response(resp);
                        if meta.cancel.is_cancelled() {
                            break;
                        }
                    }
                }
            }
            if visited > 0 {
                self.ask
                    .mailbox_cursor
                    .store((start + visited) % len, Ordering::Relaxed);
            }
            return;
        }

        // Observe `.q` deletion / withdrawal while an incoming mailbox ask is open
        // (including while Touch ID verification is in progress).
        if let Some((id, req_hash, src_vault, signed)) = self.ask.active_incoming_mailbox() {
            if let Some(m) = boxes.iter().find(|b| b.vault == src_vault)
                && let Some(step_budget) = next_budget(pass_deadline)
                && let Ok(Ok(false)) =
                    tokio::time::timeout(step_budget, m.is_request_live(&signed)).await
                && self.ask.expire_remote(&id, &req_hash)
            {
                self.watchers.clear_ask(id);
            }
            return;
        }

        if !self.ask.has_active() {
            let mut visited = 0usize;
            for offset in 0..len {
                let m = &boxes[(start + offset) % len];
                let Some(step_budget) = next_budget(pass_deadline) else {
                    break;
                };
                visited += 1;
                if let Ok(Ok(requests)) = tokio::time::timeout(step_budget, m.requests()).await {
                    for req in requests {
                        self.on_incoming_request(req, Some(m.vault)).await;
                        if self.ask.has_active() {
                            break;
                        }
                    }
                }
                if self.ask.has_active() {
                    break;
                }
            }
            if visited > 0 {
                self.ask
                    .mailbox_cursor
                    .store((start + visited) % len, Ordering::Relaxed);
            }
        }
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

    pub async fn requests(&self) -> Result<Vec<SignedRequest>> {
        let now = super::super::session::now();
        let ids =
            mailbox::list_pending_requests(&self.remote, self.vault, now.saturating_mul(1000))
                .await?;
        let mut out = Vec::new();
        for id in ids.into_iter().take(32) {
            match mailbox::get_request(&self.remote, self.vault, &self.key, id, now).await {
                Ok(Some(request)) => out.push(request),
                Ok(None) => {}
                Err(error) => tracing::debug!(%error, "ignored invalid approval mailbox request"),
            }
        }
        if let Err(error) = mailbox::gc_expired(
            &self.remote,
            self.vault,
            now.saturating_mul(1000),
            mailbox::DEFAULT_GC_TTL_MS,
        )
        .await
        {
            tracing::debug!(%error, "approval GC failed");
        }
        Ok(out)
    }

    pub async fn responses(&self, request: &SignedRequest) -> Result<Vec<SignedResponse>> {
        let now = super::super::session::now();
        let mut responses = Vec::new();
        for peer in mailbox::list_responses(&self.remote, self.vault, request.request.req_id)
            .await?
            .into_iter()
            .take(32)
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
            FAST_POLL
        } else {
            IDLE_POLL
        };
        tokio::select! {
            () = daemon.ask.mailbox_wake.notified() => {}
            () = tokio::time::sleep(wait) => {}
        }
        daemon.poll_approval_mailboxes().await;
    }
}
