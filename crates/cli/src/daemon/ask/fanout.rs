//! Cross-device approval fan-out (`deadbolt/approve/1` P2P + `<vault>/a/...`
//! blind mailbox), incoming remote request handling with mandatory Touch ID UV
//! on `Allow`, signed remote `Deny`, ordered cancellation before cleanup, and
//! atomic active-membership verification.
use deadbolt_core::{
    DeviceId, ItemId,
    approve::{
        ApprovalRequest, DEFAULT_TTL_SECS, DecisionPayload, SignedResponse, SignedWithdraw,
        VERSION, WithdrawReason, new_request_id, sanitize_untrusted_text,
    },
};
use deadbolt_net::approve::{ApprovalMessage, IncomingApproval};

use super::*;
use crate::daemon::short_id;
use crate::protocol::{ActivityEntry, ActivityItem, Outcome as ActivityOutcome, Secret, Tier};

const RETIRE_CLEANUP_TIMEOUT: Duration = Duration::from_secs(2);

impl Daemon {
    pub(super) fn has_cross_device_peers(&self, only: Option<VaultId>) -> bool {
        let has_p2p = self
            .with(|s| {
                let peers_exist = match only {
                    Some(vid) => s
                        .held_vault(&vid)
                        .is_ok_and(|v| v.is_member(&s.id) && v.members().any(|m| m != s.id)),
                    None => !s.active_approval_nets().is_empty(),
                };
                Ok(peers_exist)
            })
            .unwrap_or(false);
        has_p2p
            || self
                .approval_mailboxes(only)
                .is_ok_and(|boxes| !boxes.is_empty())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "outbound request binds vault hint, target specs and canonical display fields"
    )]
    pub(super) async fn fanout_ask(
        self: &Arc<Self>,
        id: &str,
        vault_hint: Option<VaultId>,
        specs: Vec<AskTargetSpec>,
        destination: &str,
        carried: &str,
        command: &str,
        caller: &str,
        purpose: &str,
    ) -> bool {
        if specs.is_empty() || specs.len() > MAX_SPECS {
            return false;
        }
        let Ok((node, signed, kem_sk, peers, origin_epoch)) = self.with(|s| {
            let member_ids: Vec<DeviceId> = match vault_hint {
                Some(vid) => {
                    let v = s.held_vault(&vid)?;
                    if !v.is_member(&s.id) {
                        bail!("not an active member of target vault");
                    }
                    v.members().filter(|m| *m != s.id).collect()
                }
                None => s
                    .vaults
                    .values()
                    .filter(|v| v.is_member(&s.id))
                    .flat_map(|v| v.members().filter(|m| *m != s.id))
                    .collect::<HashSet<_>>()
                    .into_iter()
                    .collect(),
            };
            let peers: Vec<PeerAddr> = member_ids.iter().filter_map(|id| s.addr_of(id)).collect();
            let kem_sk = v2::KemSecret::generate()?;
            let now_ms = s.wall_clock().as_millis() as u64;
            let req_id = new_request_id(now_ms)?;
            let issued_unix = now_ms / 1000;
            let request = ApprovalRequest {
                version: VERSION,
                req_id,
                vault_hint,
                specs,
                destination: destination.to_string(),
                carried: sanitize_untrusted_text(carried, 256),
                command: sanitize_untrusted_text(command, 4096),
                caller: clean_text(caller, 256, "agent"),
                purpose: sanitize_untrusted_text(purpose, 1024),
                origin_device: s.id,
                req_kem_pk: *kem_sk.public_key().as_bytes(),
                issued_unix,
                expires_unix: issued_unix + DEFAULT_TTL_SECS,
            };
            let signed = request.sign(s.keys().sign_key())?;
            Ok::<_, anyhow::Error>((s.node.clone(), signed, kem_sk, peers, s.epoch))
        }) else {
            return false;
        };
        let mailboxes = self.approval_mailboxes(vault_hint).unwrap_or_default();
        if peers.is_empty() && mailboxes.is_empty() {
            return false;
        }

        let req_hash = signed.request.request_hash();
        let cancel = CancelSignal::new();
        let (start_tx, start_rx) = tokio::sync::oneshot::channel::<()>();
        let task_cancel = cancel.clone();
        let task_signed = signed.clone();
        let task_peers = peers.clone();
        let handle = tokio::spawn(async move {
            tokio::select! {
                () = task_cancel.cancelled() => return,
                res = start_rx => {
                    if res.is_err() || task_cancel.is_cancelled() {
                        return;
                    }
                }
            }
            let mut tasks = tokio::task::JoinSet::new();
            for peer in task_peers {
                if task_cancel.is_cancelled() {
                    break;
                }
                let node = node.clone();
                let signed = task_signed.clone();
                let child_cancel = task_cancel.clone();
                tasks.spawn(async move {
                    if child_cancel.is_cancelled() {
                        return;
                    }
                    tokio::select! {
                        () = child_cancel.cancelled() => {}
                        res = node.push_approval_request(peer, &signed) => {
                            if let Err(error) = res {
                                tracing::debug!(%error, "p2p approval push failed");
                            }
                        }
                    }
                });
            }
            for m in mailboxes {
                if task_cancel.is_cancelled() {
                    break;
                }
                let signed = task_signed.clone();
                let child_cancel = task_cancel.clone();
                tasks.spawn(async move {
                    if child_cancel.is_cancelled() {
                        return;
                    }
                    tokio::select! {
                        () = child_cancel.cancelled() => {}
                        res = m.publish(&signed) => {
                            if let Err(error) = res {
                                tracing::debug!(%error, "mailbox approval publish failed");
                            }
                        }
                    }
                });
            }
            loop {
                tokio::select! {
                    () = task_cancel.cancelled() => {
                        tasks.abort_all();
                        while tasks.join_next().await.is_some() {}
                        break;
                    }
                    next = tasks.join_next() => {
                        if next.is_none() {
                            break;
                        }
                    }
                }
            }
        });

        let publish_task = Arc::new(Mutex::new(Some(handle)));
        let meta = OutFlightMeta {
            signed,
            req_hash,
            peers,
            expires_at: Instant::now() + ASK_TIMEOUT,
            cancel: cancel.clone(),
            publish_task,
        };
        let cancel_drain = meta.clone();
        if !self.ask.attach_flight(
            id,
            OutFlight {
                meta,
                origin_epoch,
                kem_sk,
            },
        ) {
            cancel.cancel();
            drop(start_tx);
            abort_and_drain_publish(&cancel_drain).await;
            return false;
        }
        start_tx.send(()).ok();
        true
    }

    pub(super) fn retire_flight(self: &Arc<Self>, meta: OutFlightMeta, reason: WithdrawReason) {
        meta.cancel.cancel();
        let prepared = self
            .with(|s| {
                let w = SignedWithdraw::sign(&meta.signed.request, reason, s.keys().sign_key())?;
                let boxes = Self::approval_mailboxes_in(s, meta.signed.request.vault_hint)
                    .unwrap_or_default();
                Ok::<_, anyhow::Error>((s.node.clone(), w, boxes))
            })
            .ok();
        tokio::spawn(async move {
            abort_and_drain_publish(&meta).await;
            if let Some((node, withdraw, mailboxes)) = prepared {
                let req_id = meta.signed.request.req_id;
                drop(
                    node.broadcast_approval_withdraw(&meta.peers, &withdraw)
                        .await,
                );
                for m in &mailboxes {
                    m.cleanup(req_id).await;
                }
            }
        });
    }

    /// Retires active prompts during lock BEFORE `session.node.shutdown()` so
    /// in-flight `.q` writes are aborted first and peers/mailboxes get withdrawn.
    pub(in crate::daemon) async fn retire_asks_on_lock(
        &self,
        session: Option<&super::super::session::Session>,
    ) {
        let Some((id, maybe_meta)) = self.ask.take_for_lock() else {
            return;
        };
        self.watchers.clear_ask(id);
        if let Some(meta) = maybe_meta {
            self.retire_flight_inline(session, meta).await;
        }
    }

    pub(in crate::daemon) async fn retire_asks_for_shutdown(&self) {
        let Some((id, maybe_meta)) = self.ask.take_for_shutdown() else {
            return;
        };
        self.watchers.clear_ask(id);
        if let Some(meta) = maybe_meta {
            meta.cancel.cancel();
            let prepared = self
                .with(|s| {
                    let w = SignedWithdraw::sign(
                        &meta.signed.request,
                        WithdrawReason::Cancelled,
                        s.keys().sign_key(),
                    )?;
                    let boxes = Self::approval_mailboxes_in(s, meta.signed.request.vault_hint)
                        .unwrap_or_default();
                    Ok::<_, anyhow::Error>((s.node.clone(), w, boxes))
                })
                .ok();
            abort_and_drain_publish(&meta).await;
            if let Some((node, withdraw, boxes)) = prepared {
                let req_id = meta.signed.request.req_id;
                drop(
                    tokio::time::timeout(RETIRE_CLEANUP_TIMEOUT, async {
                        drop(
                            node.broadcast_approval_withdraw(&meta.peers, &withdraw)
                                .await,
                        );
                        for m in &boxes {
                            m.cleanup(req_id).await;
                        }
                    })
                    .await,
                );
            }
        }
    }

    async fn retire_flight_inline(
        &self,
        session: Option<&super::super::session::Session>,
        meta: OutFlightMeta,
    ) {
        meta.cancel.cancel();
        abort_and_drain_publish(&meta).await;
        let Some(s) = session else { return };
        let Ok(withdraw) = SignedWithdraw::sign(
            &meta.signed.request,
            WithdrawReason::Cancelled,
            s.keys().sign_key(),
        ) else {
            return;
        };
        let boxes =
            Self::approval_mailboxes_in(s, meta.signed.request.vault_hint).unwrap_or_default();
        let node = s.node.clone();
        let req_id = meta.signed.request.req_id;
        drop(
            tokio::time::timeout(RETIRE_CLEANUP_TIMEOUT, async move {
                drop(
                    node.broadcast_approval_withdraw(&meta.peers, &withdraw)
                        .await,
                );
                for m in &boxes {
                    m.cleanup(req_id).await;
                }
            })
            .await,
        );
    }

    pub(super) async fn handle_net_approval(self: &Arc<Self>, incoming: IncomingApproval) {
        let Ok(sender) = self.with(|s| s.device_of(&incoming.peer)) else {
            return;
        };
        match incoming.message {
            ApprovalMessage::Request(signed) if signed.request.origin_device == sender => {
                self.on_incoming_request(signed, None).await;
            }
            ApprovalMessage::Response(resp) if resp.response.approver_device == sender => {
                self.on_approval_response(resp);
            }
            ApprovalMessage::Withdraw(withdraw) if withdraw.withdraw.origin_device == sender => {
                if let Some(id) = self.ask.withdraw_remote(&withdraw) {
                    self.watchers.clear_ask(id);
                }
            }
            _ => {}
        }
    }

    pub(super) fn on_approval_response(self: &Arc<Self>, response: SignedResponse) {
        let req_hash = response.response.req_hash;
        let settled = self
            .with(|s| {
                let now = s.now();
                let wall = crate::config::wall_clock();
                let approver = response.response.approver_device;
                if approver == s.id {
                    bail!("self-approval rejected");
                }
                let info = s.device_info(&approver, &HashSet::new());
                let approver_name = clean_text(
                    info.name.as_deref().unwrap_or(""),
                    48,
                    &short_id(approver),
                );

                Ok(self.ask.try_settle_flight(s.epoch, &req_hash, |meta, kem_sk, expected| {
                    let req = &meta.signed.request;
                    let payload = response.open(req, kem_sk, now)?;
                    match payload {
                        DecisionPayload::Deny => {
                            let is_member = s.vaults.values().any(|v| {
                                v.is_member(&s.id)
                                    && v.is_member(&approver)
                                    && req.vault_hint.is_none_or(|vh| vh == v.id())
                            });
                            if !is_member {
                                bail!("approver is not an active vault member");
                            }
                            Ok((Outcome::Decided(AskDecision::Deny), None, None))
                        }
                        DecisionPayload::Allow { lease, grants } => {
                            let mut items = Vec::with_capacity(grants.len());
                            for (idx, (spec, grant)) in req.specs.iter().zip(grants).enumerate() {
                                let v = s.held_vault(&grant.vault)?;
                                if !v.is_member(&s.id) || !v.is_member(&approver) {
                                    bail!("approver is not an active member of granted vault");
                                }
                                if grant.secret.is_empty() || grant.field == "private-key" {
                                    bail!("forbidden or empty granted field");
                                }
                                let local_present =
                                    v.item_without_files(&grant.item).is_some() || expected.is_some();
                                let (spec_ref, secret, target) = match spec {
                                    AskTargetSpec::Exact { vault, item, field } => {
                                        let orig_ref = Reference {
                                            vault: vault.clone(),
                                            item: item.clone(),
                                            field: field.clone(),
                                        };
                                        if &grant.field != field {
                                            bail!("granted field mismatch");
                                        }
                                        if let Some(vs) = vault
                                            && s.resolve(Some(vs))? != grant.vault
                                        {
                                            bail!("granted vault mismatch");
                                        }
                                        if local_present {
                                            let found = find(s, &orig_ref, wall)?;
                                            if found.file
                                                || s.resolve(Some(&found.vault))? != grant.vault
                                                || found.item != grant.item.to_string()
                                                || found.field != grant.field
                                                || found.value.expose() != grant.secret.as_str()
                                            {
                                                bail!("local exact item mismatch or file field");
                                            }
                                            let tgt = ResolvedTarget {
                                                vault: grant.vault,
                                                item_id: found.item.clone(),
                                                field: found.field.clone(),
                                            };
                                            if let Some(exp) = expected {
                                                let Some((er, et)) = exp.get(idx) else {
                                                    bail!("expected target count mismatch");
                                                };
                                                if er != &orig_ref || et != &tgt {
                                                    bail!("item changed while waiting for approval");
                                                }
                                            }
                                            (Some(orig_ref), found, tgt)
                                        } else {
                                            // Unsynced exact item: fail closed unless the exact spec
                                            // carried a full verifiable ItemId matching grant.item!
                                            if ItemId::from_hex(item) != Some(grant.item) {
                                                bail!("unverifiable remote item title; full item id required when unsynced");
                                            }
                                            let vault_name = v.name().to_string();
                                            let item_str = grant.item.to_string();
                                            let title = clean_text(&grant.title, 80, "credential");
                                            let tgt = ResolvedTarget {
                                                vault: grant.vault,
                                                item_id: item_str.clone(),
                                                field: grant.field.clone(),
                                            };
                                            let sec = ResolvedSecret {
                                                vault: vault_name,
                                                item: item_str,
                                                title,
                                                field: grant.field,
                                                value: Secret::from(grant.secret),
                                                file: false,
                                            };
                                            (Some(orig_ref), sec, tgt)
                                        }
                                    }
                                    AskTargetSpec::Fuzzy { field_hint, .. } => {
                                        if let Some(fh) = field_hint
                                            && !grant.field.eq_ignore_ascii_case(fh)
                                        {
                                            bail!("fuzzy field hint mismatch");
                                        }
                                        if v.item_without_files(&grant.item).is_some() {
                                            let id_ref = Reference {
                                                vault: Some(grant.vault.to_string()),
                                                item: grant.item.to_string(),
                                                field: grant.field.clone(),
                                            };
                                            let found = find(s, &id_ref, wall)?;
                                            if found.file
                                                || found.value.expose() != grant.secret.as_str()
                                            {
                                                bail!("local fuzzy item invalid or file");
                                            }
                                            let tgt = ResolvedTarget {
                                                vault: grant.vault,
                                                item_id: found.item.clone(),
                                                field: found.field.clone(),
                                            };
                                            (None, found, tgt)
                                        } else {
                                            let vault_name = v.name().to_string();
                                            let item_str = grant.item.to_string();
                                            let title = clean_text(&grant.title, 80, "credential");
                                            let tgt = ResolvedTarget {
                                                vault: grant.vault,
                                                item_id: item_str.clone(),
                                                field: grant.field.clone(),
                                            };
                                            let sec = ResolvedSecret {
                                                vault: vault_name,
                                                item: item_str,
                                                title,
                                                field: grant.field,
                                                value: Secret::from(grant.secret),
                                                file: false,
                                            };
                                            (None, sec, tgt)
                                        }
                                    }
                                };
                                items.push(RemoteGrantItem {
                                    vault_id: grant.vault,
                                    spec_ref,
                                    secret,
                                    target,
                                });
                            }
                            let outcome = if lease {
                                Outcome::Decided(AskDecision::AllowSession)
                            } else {
                                Outcome::Decided(AskDecision::AllowOnce)
                            };
                            let log_summary: Vec<ResolvedSecret> =
                                items.iter().map(|i| i.secret.clone()).collect();
                            Ok((
                                outcome,
                                Some(RemoteGranted {
                                    approver,
                                    items,
                                    session_epoch: s.epoch,
                                    lease,
                                }),
                                Some((approver_name, req.destination.clone(), log_summary)),
                            ))
                        }
                    }
                }))
            })
            .ok()
            .flatten();

        let Some((id, retired_meta, maybe_log)) = settled else {
            return;
        };
        self.watchers.clear_ask(id);
        self.retire_flight(retired_meta, WithdrawReason::Settled);
        if let Some((approver_name, dest, secrets)) = maybe_log {
            let mut items = Vec::new();
            let mut fields = Vec::new();
            for sec in &secrets {
                items.push(ActivityItem {
                    vault: Some(sec.vault.clone()),
                    id: Some(sec.item.clone()),
                    title: format!("{} · {dest}", sec.title),
                });
                if !fields.contains(&sec.field) {
                    fields.push(sec.field.clone());
                }
            }
            self.record(ActivityEntry {
                id: 0,
                time: super::super::session::now(),
                caller: CallerInfo::unverified(&format!("approved on {approver_name}")),
                tier: Tier::Use,
                command: "ask".into(),
                items,
                fields,
                outcome: ActivityOutcome::Allowed,
                more: 0,
            });
        }
    }
}

async fn abort_and_drain_publish(meta: &OutFlightMeta) {
    meta.cancel.cancel();
    let handle = lock(&meta.publish_task).take();
    if let Some(handle) = handle {
        drop(handle.await);
    }
}
