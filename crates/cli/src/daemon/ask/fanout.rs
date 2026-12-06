//! Cross-device approval fan-out (`deadbolt/approve/1` P2P + `<vault>/a/...`
//! blind mailbox), signed withdrawal on settle, and verification of incoming
//! responses against active membership and this device's copy of each item.
use deadbolt_core::{
    DeviceId, ItemId,
    approve::{
        ApprovalRequest, ApprovedGrant, DEFAULT_TTL_SECS, DecisionPayload, MAX_CALLER_BYTES,
        SignedResponse, SignedWithdraw, VERSION, WithdrawReason, new_request_id,
    },
};
use deadbolt_net::approve::{ApprovalMessage, IncomingApproval};
use subtle::ConstantTimeEq;

use super::remote_box::Planes;
use super::*;
use crate::daemon::short_id;
use crate::protocol::{ActivityEntry, ActivityItem, Outcome as ActivityOutcome, Secret, Tier};

const RETIRE_CLEANUP_TIMEOUT: Duration = Duration::from_secs(2);

type Session = super::super::session::Session;

impl Daemon {
    pub(super) fn has_cross_device_peers(&self, only: Option<VaultId>) -> bool {
        let has_p2p = self
            .with(|s| {
                Ok(match only {
                    Some(vid) => s
                        .held_vault(&vid)
                        .is_ok_and(|v| v.is_member(&s.id) && v.members().any(|m| m != s.id)),
                    None => !s.active_approval_nets().is_empty(),
                })
            })
            .unwrap_or(false);
        has_p2p
            || self
                .approval_mailboxes(only)
                .is_ok_and(|boxes| !boxes.is_empty())
    }

    /// Signs `fanout` as a request to every other active member (scoped to
    /// `vault_hint` when set) and publishes it on both planes. False when there
    /// is nobody to ask or the ask `id` is gone.
    pub(super) async fn fanout_ask(
        self: &Arc<Self>,
        id: &str,
        vault_hint: Option<VaultId>,
        fanout: &Fanout,
    ) -> bool {
        if fanout.specs.is_empty() || fanout.specs.len() > MAX_SPECS {
            return false;
        }
        let Ok((planes, signed, kem_sk, origin_epoch)) = self.with(|s| {
            let member_ids: HashSet<DeviceId> = match vault_hint {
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
                    .collect(),
            };
            let peers = member_ids.iter().filter_map(|id| s.addr_of(id)).collect();
            let kem_sk = v2::KemSecret::generate()?;
            let now_ms = s.wall_clock().as_millis() as u64;
            let issued_unix = now_ms / 1000;
            let request = ApprovalRequest {
                version: VERSION,
                req_id: new_request_id(now_ms)?,
                vault_hint,
                specs: fanout.specs.clone(),
                destination: fanout.destination.clone(),
                carried: wire_text(
                    &fanout.carried,
                    deadbolt_core::approve::MAX_CARRIED_BYTES,
                    "",
                ),
                command: wire_text(&fanout.command, MAX_COMMAND_BYTES, ""),
                caller: wire_text(&fanout.caller, MAX_CALLER_BYTES, "agent"),
                purpose: wire_text(&fanout.purpose, MAX_PURPOSE_BYTES, ""),
                origin_device: s.id,
                req_kem_pk: *kem_sk.public_key().as_bytes(),
                issued_unix,
                expires_unix: issued_unix + DEFAULT_TTL_SECS,
            };
            let signed = request.sign(s.keys().sign_key()).inspect_err(|error| {
                tracing::warn!(%error, "could not sign a cross-device approval request");
            })?;
            Ok::<_, anyhow::Error>((
                Planes::in_session(s, peers, vault_hint),
                signed,
                kem_sk,
                s.epoch,
            ))
        }) else {
            return false;
        };
        if planes.is_empty() {
            return false;
        }

        let req_hash = signed.request.request_hash();
        let cancel = CancelSignal::new();
        let peers = planes.peers().to_vec();
        // The task waits for `start` so nothing is published unless the flight
        // attaches; cancelling drops the publish future, aborting in-flight writes.
        let (start_tx, start_rx) = tokio::sync::oneshot::channel::<()>();
        let task_cancel = cancel.clone();
        let task_signed = signed.clone();
        let handle = tokio::spawn(async move {
            tokio::select! {
                biased;
                () = task_cancel.cancelled() => return,
                res = start_rx => if res.is_err() { return },
            }
            tokio::select! {
                biased;
                () = task_cancel.cancelled() => {}
                () = planes.publish(&task_signed) => {}
            }
        });
        let meta = OutFlightMeta {
            signed,
            req_hash,
            peers,
            expires_at: Instant::now() + ASK_TIMEOUT,
            cancel: cancel.clone(),
            publish_task: Arc::new(Mutex::new(Some(handle))),
        };
        let drain = meta.clone();
        let flight = OutFlight {
            meta,
            origin_epoch,
            kem_sk,
        };
        if !self.ask.attach_flight(id, flight) {
            drop(start_tx);
            abort_and_drain_publish(&drain).await;
            return false;
        }
        start_tx.send(()).ok();
        true
    }

    /// Cancels a settled flight's publishing, then withdraws it on both planes
    /// in the background.
    pub(super) fn retire_flight(&self, meta: OutFlightMeta, reason: WithdrawReason) {
        meta.cancel.cancel();
        let prepared = self
            .with(|s| Ok(withdrawal_in(s, &meta, reason)))
            .ok()
            .flatten();
        tokio::spawn(retire(meta, prepared, None));
    }

    /// Retires active prompts during lock BEFORE `session.node.shutdown()` so
    /// in-flight `.q` writes are aborted first and peers/mailboxes get withdrawn.
    pub(in crate::daemon) async fn retire_asks_on_lock(&self, session: Option<&Session>) {
        let Some((id, meta)) = self.ask.take_all(true) else {
            return;
        };
        self.watchers.clear_ask(id);
        if let Some(meta) = meta {
            let prepared = session.and_then(|s| withdrawal_in(s, &meta, WithdrawReason::Cancelled));
            retire(meta, prepared, Some(RETIRE_CLEANUP_TIMEOUT)).await;
        }
    }

    pub(in crate::daemon) async fn retire_asks_for_shutdown(&self) {
        let Some((id, meta)) = self.ask.take_all(false) else {
            return;
        };
        self.watchers.clear_ask(id);
        if let Some(meta) = meta {
            let prepared = self
                .with(|s| Ok(withdrawal_in(s, &meta, WithdrawReason::Cancelled)))
                .ok()
                .flatten();
            retire(meta, prepared, Some(RETIRE_CLEANUP_TIMEOUT)).await;
        }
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
                let approver = response.response.approver_device;
                if approver == s.id {
                    bail!("self-approval rejected");
                }
                let info = s.device_info(&approver, &HashSet::new());
                let approver_name =
                    clean_text(info.name.as_deref().unwrap_or(""), 48, &short_id(approver));
                Ok(self
                    .ask
                    .try_settle_flight(s.epoch, &req_hash, |meta, kem_sk, expected| {
                        let req = &meta.signed.request;
                        match response.open(req, kem_sk, now)? {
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
                                for (idx, (spec, grant)) in req.specs.iter().zip(grants).enumerate()
                                {
                                    let exp = expected.map(|e| e.get(idx));
                                    items.push(open_grant(s, approver, spec, grant, exp)?);
                                }
                                let outcome = Outcome::Decided(if lease {
                                    AskDecision::AllowSession
                                } else {
                                    AskDecision::AllowOnce
                                });
                                let log: Vec<ResolvedSecret> =
                                    items.iter().map(|i| i.secret.clone()).collect();
                                let granted = RemoteGranted {
                                    approver,
                                    items,
                                    session_epoch: s.epoch,
                                    lease,
                                };
                                Ok((
                                    outcome,
                                    Some(granted),
                                    Some((approver_name, req.destination.clone(), log)),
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
            let mut fields = Vec::new();
            let items = secrets
                .iter()
                .map(|sec| {
                    if !fields.contains(&sec.field) {
                        fields.push(sec.field.clone());
                    }
                    ActivityItem {
                        vault: Some(sec.vault.clone()),
                        id: Some(sec.item.clone()),
                        title: format!("{} · {dest}", sec.title),
                    }
                })
                .collect();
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

/// Checks one grant against its spec, active membership of both devices, and
/// this device's copy of the item when it has one. `expected` is `Some` for
/// an exact ask whose card named targets (`Some(None)` is a count mismatch).
fn open_grant(
    s: &Session,
    approver: DeviceId,
    spec: &AskTargetSpec,
    grant: ApprovedGrant,
    expected: Option<Option<&(Reference, ResolvedTarget)>>,
) -> Result<RemoteGrantItem> {
    let v = s.held_vault(&grant.vault)?;
    if !v.is_member(&s.id) || !v.is_member(&approver) {
        bail!("approver is not an active member of granted vault");
    }
    if grant.secret.is_empty() || grant.field == "private-key" {
        bail!("forbidden or empty granted field");
    }
    let synced = v.item_without_files(&grant.item).is_some();
    // The local lookup to compare against, if any, and the waiter's reference.
    let (lookup, spec_ref) = match spec {
        AskTargetSpec::Exact { vault, item, field } => {
            if &grant.field != field {
                bail!("granted field mismatch");
            }
            if let Some(vs) = vault
                && s.resolve(Some(vs))? != grant.vault
            {
                bail!("granted vault mismatch");
            }
            let r = Reference {
                vault: vault.clone(),
                item: item.clone(),
                field: field.clone(),
            };
            // Unsynced exact item: fail closed unless the spec named the full ItemId.
            if !synced && expected.is_none() && ItemId::from_hex(item) != Some(grant.item) {
                bail!("unverifiable remote item title; full item id required when unsynced");
            }
            ((synced || expected.is_some()).then(|| r.clone()), Some(r))
        }
        AskTargetSpec::Fuzzy { field_hint, .. } => {
            if let Some(fh) = field_hint
                && !grant.field.eq_ignore_ascii_case(fh)
            {
                bail!("fuzzy field hint mismatch");
            }
            let r = Reference {
                vault: Some(grant.vault.to_string()),
                item: grant.item.to_string(),
                field: grant.field.clone(),
            };
            (synced.then_some(r), None)
        }
    };
    let Some(lookup) = lookup else {
        let (secret, target) = unsynced_secret(v.name(), grant);
        return Ok(RemoteGrantItem {
            vault_id: target.vault,
            spec_ref,
            secret,
            target,
        });
    };
    let found = find(s, &lookup, crate::config::wall_clock())?;
    if found.file
        || s.resolve(Some(&found.vault))? != grant.vault
        || found.item != grant.item.to_string()
        || found.field != grant.field
    {
        bail!("local item mismatch or file field");
    }
    if !bool::from(
        found
            .value
            .expose()
            .as_bytes()
            .ct_eq(grant.secret.as_bytes()),
    ) {
        tracing::warn!(
            item = %short_id_str(&found.item),
            "approved secret differs from this device's copy; refusing it until the vault syncs"
        );
        bail!("approved secret differs from the local copy");
    }
    let target = ResolvedTarget {
        vault: grant.vault,
        item_id: found.item.clone(),
        field: found.field.clone(),
    };
    if let (Some(exp), Some(r)) = (expected, &spec_ref) {
        let Some((er, et)) = exp else {
            bail!("expected target count mismatch");
        };
        if er != r || et != &target {
            bail!("item changed while waiting for approval");
        }
    }
    Ok(RemoteGrantItem {
        vault_id: grant.vault,
        spec_ref,
        secret: found,
        target,
    })
}

/// A grant for an item this device hasn't synced: trusted as far as the
/// approver's signature and active membership, which the caller checked.
fn unsynced_secret(vault_name: &str, grant: ApprovedGrant) -> (ResolvedSecret, ResolvedTarget) {
    let item = grant.item.to_string();
    let target = ResolvedTarget {
        vault: grant.vault,
        item_id: item.clone(),
        field: grant.field.clone(),
    };
    let secret = ResolvedSecret {
        vault: vault_name.to_string(),
        item,
        title: clean_text(&grant.title, 80, "credential"),
        field: grant.field,
        value: Secret::from(grant.secret),
        file: false,
    };
    (secret, target)
}

fn short_id_str(item: &str) -> &str {
    &item[..item.len().min(8)]
}

/// The planes and signed withdrawal that retire `meta`'s request.
fn withdrawal_in(
    s: &Session,
    meta: &OutFlightMeta,
    reason: WithdrawReason,
) -> Option<(Planes, SignedWithdraw)> {
    let request = &meta.signed.request;
    let withdraw = SignedWithdraw::sign(request, reason, s.keys().sign_key()).ok()?;
    let planes = Planes::in_session(s, meta.peers.clone(), request.vault_hint);
    Some((planes, withdraw))
}

/// Stops publishing, then withdraws on both planes (bounded by `cap`).
async fn retire(
    meta: OutFlightMeta,
    prepared: Option<(Planes, SignedWithdraw)>,
    cap: Option<Duration>,
) {
    abort_and_drain_publish(&meta).await;
    if let Some((planes, withdraw)) = prepared {
        planes
            .withdraw(&withdraw, meta.signed.request.req_id, cap)
            .await;
    }
}

async fn abort_and_drain_publish(meta: &OutFlightMeta) {
    meta.cancel.cancel();
    let handle = lock(&meta.publish_task).take();
    if let Some(handle) = handle {
        drop(handle.await);
    }
}
