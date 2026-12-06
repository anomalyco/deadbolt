//! Thin host adapter over `deadbolt_remote::approve`'s blind `<vault>/a/...` mailbox.
use super::super::remote::{self, Remote};
use super::*;
use deadbolt_core::{
    VaultId,
    approve::{SignedRequest, SignedResponse, mailbox_epoch_key},
    v2::EpochKey,
};
use deadbolt_net::approve::IncomingApproval;
use deadbolt_remote::approve as mailbox;
use tokio::sync::mpsc;

pub(super) struct Mailbox {
    pub vault: VaultId,
    pub remote: Remote,
    pub key: EpochKey,
}

impl Daemon {
    pub(super) fn approval_mailboxes(&self, only: Option<VaultId>) -> Result<Vec<Mailbox>> {
        self.with(|s| {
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
            Ok(boxes)
        })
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
const FAST_POLL: Duration = Duration::from_millis(400);
const IDLE_POLL: Duration = Duration::from_secs(3);

impl Daemon {
    /// Starts the session-scoped P2P + remote-mailbox approval task on unlock.
    pub(in crate::daemon) fn start_approvals(self: &Arc<Self>) {
        let Ok(rx) = self.with(|s| Ok(s.node.approval_inbox())) else {
            return;
        };
        let daemon = self.clone();
        let handle = tokio::spawn(async move {
            run_approval_loop(daemon, rx).await;
        });
        *lock(&self.ask.bg_task) = Some(AbortOnDrop(handle));
    }

    pub(super) async fn poll_approval_mailboxes(self: &Arc<Self>) {
        let Ok(boxes) = self.approval_mailboxes(None) else {
            return;
        };
        if boxes.is_empty() {
            return;
        }
        if let Some((flight, _)) = self.ask.active_flight() {
            for m in &boxes {
                if flight
                    .signed
                    .request
                    .vault_hint
                    .is_some_and(|vh| vh != m.vault)
                {
                    continue;
                }
                if let Ok(responses) = m.responses(&flight.signed).await {
                    for resp in responses {
                        self.on_approval_response(resp);
                    }
                }
            }
        }
        if !self.ask.has_active() {
            for m in &boxes {
                if let Ok(requests) = m.requests().await {
                    for req in requests {
                        self.on_incoming_request(req, None).await;
                        if self.ask.has_active() {
                            break;
                        }
                    }
                }
            }
        }
    }
}

async fn run_approval_loop(daemon: Arc<Daemon>, mut rx: mpsc::Receiver<IncomingApproval>) {
    loop {
        let wait = if daemon.ask.active_flight().is_some() {
            FAST_POLL
        } else {
            IDLE_POLL
        };
        tokio::select! {
            incoming = rx.recv() => {
                let Some(incoming) = incoming else { break; };
                daemon.handle_net_approval(incoming).await;
            }
            () = daemon.ask.mailbox_wake.notified() => {
                daemon.poll_approval_mailboxes().await;
            }
            () = tokio::time::sleep(wait) => {
                daemon.poll_approval_mailboxes().await;
            }
        }
    }
}
