//! Cross-device approval fan-out (`deadbolt/approve/1` P2P + `<vault>/a/...`
//! blind mailbox), incoming remote request handling with mandatory Touch ID UV,
//! withdrawal broadcast, and `"approved on <device>"` Activity logging.
use std::collections::HashSet;

use deadbolt_core::{
    DeviceId, FieldType, ItemId,
    approve::{
        ApprovalRequest, ApprovedGrant, DEFAULT_TTL_SECS, DecisionPayload, SignedResponse,
        SignedWithdraw, VERSION, WithdrawReason, new_request_id, sanitize_untrusted_text,
    },
};
use deadbolt_net::approve::{ApprovalMessage, IncomingApproval};

use super::*;
use crate::daemon::short_id;
use crate::protocol::{ActivityEntry, ActivityItem, Outcome as ActivityOutcome, Secret, Tier};

impl Daemon {
    pub(super) fn has_cross_device_peers(&self, only: Option<VaultId>) -> bool {
        let has_p2p = self
            .with(|s| {
                let peers_exist = match only {
                    Some(vid) => s
                        .held_vault(&vid)
                        .is_ok_and(|v| v.members().any(|m| m != s.id)),
                    None => !s.peer_set().is_empty(),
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
        let Ok((node, signed, kem_sk, peers)) = self.with(|s| {
            let member_ids: Vec<DeviceId> = match vault_hint {
                Some(vid) => s
                    .held_vault(&vid)?
                    .members()
                    .filter(|m| *m != s.id)
                    .collect(),
                None => s.peer_set().into_iter().collect(),
            };
            let peers: Vec<PeerAddr> = member_ids.iter().filter_map(|id| s.addr_of(id)).collect();
            let kem_sk = Arc::new(v2::KemSecret::generate()?);
            let now_ms = s.wall_clock().as_millis() as u64;
            let req_id = new_request_id(now_ms)?;
            let issued_unix = now_ms / 1000;
            let request = ApprovalRequest {
                version: VERSION,
                req_id,
                vault_hint,
                specs,
                destination: sanitize_untrusted_text(destination, 2048),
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
            Ok::<_, anyhow::Error>((s.node.clone(), signed, kem_sk, peers))
        }) else {
            return false;
        };
        let mailboxes = self.approval_mailboxes(vault_hint).unwrap_or_default();
        if peers.is_empty() && mailboxes.is_empty() {
            return false;
        }
        let req_hash = signed.request.request_hash();
        let flight = OutFlight {
            signed: signed.clone(),
            req_hash,
            kem_sk,
            peers: peers.clone(),
        };
        if !self.ask.attach_flight(id, flight) {
            return false;
        }
        tokio::spawn(async move {
            let mut tasks = tokio::task::JoinSet::new();
            for peer in peers {
                let node = node.clone();
                let signed = signed.clone();
                tasks.spawn(async move {
                    if let Err(error) = node.push_approval_request(peer, &signed).await {
                        tracing::debug!(%error, "p2p approval push failed");
                    }
                });
            }
            for m in mailboxes {
                let signed = signed.clone();
                tasks.spawn(async move {
                    if let Err(error) = m.publish(&signed).await {
                        tracing::debug!(%error, "mailbox approval publish failed");
                    }
                });
            }
            while tasks.join_next().await.is_some() {}
        });
        true
    }

    pub(super) fn retire_flight(self: &Arc<Self>, flight: OutFlight, reason: WithdrawReason) {
        let Ok((node, withdraw)) = self.with(|s| {
            let w = SignedWithdraw::sign(&flight.signed.request, reason, s.keys().sign_key())?;
            Ok::<_, anyhow::Error>((s.node.clone(), w))
        }) else {
            return;
        };
        let mailboxes = self
            .approval_mailboxes(flight.signed.request.vault_hint)
            .unwrap_or_default();
        let req_id = flight.signed.request.req_id;
        let peers = flight.peers;
        tokio::spawn(async move {
            let _ = node.broadcast_approval_withdraw(&peers, &withdraw).await;
            for m in &mailboxes {
                m.cleanup(req_id).await;
            }
        });
    }

    pub(super) async fn handle_net_approval(self: &Arc<Self>, incoming: IncomingApproval) {
        let Ok(sender) = self.with(|s| s.device_of(&incoming.peer)) else {
            return;
        };
        match incoming.message {
            ApprovalMessage::Request(signed) if signed.request.origin_device == sender => {
                self.on_incoming_request(signed, Some(incoming.peer)).await;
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

    pub(super) async fn on_incoming_request(
        self: &Arc<Self>,
        signed: SignedRequest,
        _transport_peer: Option<deadbolt_net::PeerId>,
    ) {
        if self.ask.has_active() {
            return;
        }
        let prepared = self.with(|s| {
            let now = s.now();
            let req = signed.verify(now)?;
            if req.origin_device == s.id {
                bail!("self request");
            }
            let shared_vaults: Vec<VaultId> = s
                .vaults
                .values()
                .filter(|v| {
                    v.is_member(&s.id)
                        && v.is_member(&req.origin_device)
                        && req.vault_hint.is_none_or(|vh| vh == v.id())
                })
                .map(|v| v.id())
                .collect();
            if shared_vaults.is_empty() {
                bail!("origin is not an active member of any shared vault");
            }
            let info = s.device_info(&req.origin_device, &HashSet::new());
            let origin_name = clean_text(
                info.name.as_deref().unwrap_or(""),
                48,
                &short_id(req.origin_device),
            );
            let origin_peer = s.addr_of(&req.origin_device);
            let expires_secs = req
                .expires_unix
                .saturating_sub(now)
                .clamp(1, ASK_TIMEOUT.as_secs()) as u32;
            Ok((shared_vaults, origin_name, origin_peer, expires_secs))
        });
        let Ok((shared_vaults, origin_name, origin_peer, expires_secs)) = prepared else {
            return;
        };

        let req = &signed.request;
        let is_fuzzy = req
            .specs
            .iter()
            .all(|sp| matches!(sp, AskTargetSpec::Fuzzy { .. }));
        let (expected_targets, candidates, service, vault_label) = if is_fuzzy {
            let Ok(cands) = self.candidates_in(&req.specs, Some(&shared_vaults)) else {
                return;
            };
            if cands.is_empty() {
                return;
            }
            (None, cands, "Choose credential".to_string(), String::new())
        } else {
            let Ok(resolved) = self.resolve_exact_in_shared(&req.specs, &shared_vaults) else {
                return;
            };
            (
                Some(resolved.targets),
                Vec::new(),
                resolved.service,
                resolved.vault,
            )
        };

        let id = deadbolt_core::hex(&req.req_id);
        let req_hash = req.request_hash();
        let prompt = AskPrompt {
            id: id.clone(),
            origin_device: Some(origin_name.clone()),
            remote: true,
            candidates: candidates.clone(),
            requires_uv: true,
            caller: clean_text(&req.caller, 64, "Remote agent"),
            purpose: clean_text(&req.purpose, MAX_PURPOSE_CHARS, ""),
            service,
            vault: vault_label,
            destination: clean_text(&req.destination, 160, "remote broker"),
            carried: clean_text(&req.carried, 64, "Bearer header"),
            command: clean_text(&req.command, 160, "command"),
            expires_secs,
        };
        let remote = IncomingRemote {
            signed,
            req_hash,
            origin_peer,
            origin_name,
            shared_vaults,
            expected_targets,
            deciding: false,
        };
        if !self.ask.enter_remote(id.clone(), remote, candidates) {
            return;
        }
        let mut delivered = self.watchers.send_ask(prompt.clone());
        if !delivered && !cfg!(test) {
            if self.watchers.try_reserve_app_start() {
                crate::app::spawn_ask_host();
            }
            if self.watchers.wait_for_app(APP_ATTACH_WAIT).await {
                delivered = self.watchers.send_ask(prompt);
            }
        }
        if !delivered {
            drop(self.ask.begin_remote_decide(&id, AskDecision::Cancel, &[]));
        }
    }

    fn resolve_exact_in_shared(
        &self,
        specs: &[AskTargetSpec],
        shared_vaults: &[VaultId],
    ) -> Result<ResolvedBroker> {
        let refs = self.with(|s| {
            let mut out = Vec::with_capacity(specs.len());
            for spec in specs {
                let AskTargetSpec::Exact { vault, item, field } = spec else {
                    bail!("mixed target specs");
                };
                let vid = match vault {
                    Some(v) => {
                        let id = s.resolve(Some(v))?;
                        if !shared_vaults.contains(&id) {
                            return Err(fail(ErrorCode::Forbidden, "vault not shared with peer"));
                        }
                        id
                    }
                    None => *shared_vaults
                        .iter()
                        .find(|id| {
                            let r = Reference {
                                vault: Some(id.to_string()),
                                item: item.clone(),
                                field: field.clone(),
                            };
                            find(s, &r, crate::config::wall_clock()).is_ok()
                        })
                        .ok_or_else(|| fail(ErrorCode::NotFound, "item not found"))?,
                };
                out.push(Reference {
                    vault: Some(vid.to_string()),
                    item: item.clone(),
                    field: field.clone(),
                });
            }
            Ok(out)
        })?;
        self.inspect_broker_refs(&refs)
    }

    /// Handles `AskDecide` when `id` names an incoming remote approval card.
    /// Returns `Ok(Some(Reply::Done))` if handled, or `Ok(None)` if `id` is local.
    pub(super) async fn decide_remote_ask(
        self: &Arc<Self>,
        conv: &Conversation,
        id: &str,
        decision: AskDecision,
        chosen: &[ChosenTarget],
    ) -> Result<Option<Reply>> {
        let is_remote = lock(&self.ask.state)
            .active
            .as_ref()
            .is_some_and(|a| a.id == id && a.incoming_remote.is_some());
        if !is_remote {
            return Ok(None);
        }
        let Some((remote, chosen_targets)) = self.ask.begin_remote_decide(id, decision, chosen)?
        else {
            self.watchers.clear_ask(id.to_owned());
            return Ok(Some(Reply::Done));
        };

        // Mandatory biometric / user verification before signing any ApprovalResponse!
        let reason = format!(
            "approve credential request from {} for {}",
            remote.origin_name, remote.signed.request.destination
        );
        let verified = self
            .verify_user(conv, Verify::Required, &reason, None)
            .await;
        match verified {
            Ok(true) => {}
            Ok(false) => {
                self.ask.abort_remote_decide(id);
                return Err(fail(
                    ErrorCode::Forbidden,
                    "user verification is required to approve a cross-device request",
                ));
            }
            Err(error) => {
                self.ask.abort_remote_decide(id);
                return Err(error);
            }
        }

        let built = self.seal_verified_remote_allow(&remote, decision, &chosen_targets);
        let (node, response, this_device, activity_items, activity_fields) = match built {
            Ok(tuple) => tuple,
            Err(error) => {
                drop(self.ask.begin_remote_decide(id, AskDecision::Cancel, &[]));
                self.watchers.clear_ask(id.to_owned());
                return Err(error);
            }
        };

        if !self.ask.finish_remote_decide(id, &remote.req_hash) {
            return Err(fail(
                ErrorCode::Cancelled,
                "request was withdrawn before approval completed",
            ));
        }
        self.watchers.clear_ask(id.to_owned());

        self.record(ActivityEntry {
            id: 0,
            time: super::super::session::now(),
            caller: CallerInfo::unverified(&format!(
                "approved on {this_device} for {}",
                remote.origin_name
            )),
            tier: Tier::Use,
            command: "ask".into(),
            items: activity_items,
            fields: activity_fields,
            outcome: ActivityOutcome::Allowed,
            more: 0,
        });

        let origin_peer = remote.origin_peer;
        let mailboxes = self
            .approval_mailboxes(remote.signed.request.vault_hint)
            .unwrap_or_default();
        let signed_req = remote.signed;
        tokio::spawn(async move {
            if let Some(peer) = origin_peer
                && let Err(error) = node.send_approval_response(peer, &response).await
            {
                tracing::debug!(%error, "p2p approval response failed");
            }
            for m in &mailboxes {
                if let Err(error) = m.respond(&signed_req, &response).await {
                    tracing::debug!(%error, "mailbox approval response failed");
                }
            }
        });
        Ok(Some(Reply::Done))
    }

    #[expect(
        clippy::type_complexity,
        reason = "returns sealed response, node handle and non-secret activity summary in one lock pass"
    )]
    fn seal_verified_remote_allow(
        &self,
        remote: &IncomingRemote,
        decision: AskDecision,
        chosen: &[ChosenTarget],
    ) -> Result<(
        deadbolt_net::Node,
        SignedResponse,
        String,
        Vec<ActivityItem>,
        Vec<String>,
    )> {
        let resolved = if !chosen.is_empty() {
            self.resolve_chosen(chosen, Some(&remote.shared_vaults))?
        } else {
            let fresh =
                self.resolve_exact_in_shared(&remote.signed.request.specs, &remote.shared_vaults)?;
            if remote.expected_targets.as_deref() != Some(fresh.targets.as_slice()) {
                return Err(fail(
                    ErrorCode::Cancelled,
                    "item changed while waiting for approval; ask again",
                ));
            }
            fresh
        };

        self.with(|s| {
            let now = s.now();
            let req = remote.signed.verify(now)?;
            let mut grants = Vec::with_capacity(resolved.secrets.len());
            let mut act_items = Vec::new();
            let mut act_fields = Vec::new();
            for sec in &resolved.secrets {
                let vid = s.resolve(Some(&sec.vault))?;
                let v = s.held_vault(&vid)?;
                if !v.is_member(&s.id) || !v.is_member(&req.origin_device) {
                    return Err(fail(
                        ErrorCode::Forbidden,
                        "requesting device is no longer a vault member",
                    ));
                }
                let item_id = ItemId::from_hex(&sec.item)
                    .ok_or_else(|| anyhow!("invalid resolved item id"))?;
                grants.push(ApprovedGrant {
                    vault: vid,
                    item: item_id,
                    field: sec.field.clone(),
                    title: clean_text(&sec.title, 256, "credential"),
                    secret: zeroize::Zeroizing::new(sec.value.expose().to_string()),
                });
                act_items.push(ActivityItem {
                    vault: Some(sec.vault.clone()),
                    id: Some(sec.item.clone()),
                    title: format!("{} · {}", sec.title, req.destination),
                });
                if !act_fields.contains(&sec.field) {
                    act_fields.push(sec.field.clone());
                }
            }
            let payload = DecisionPayload::Allow {
                lease: decision == AskDecision::AllowSession,
                grants,
            };
            let response = SignedResponse::seal(req, &payload, s.keys().sign_key(), now)?;
            let dev_name = clean_text(&s.meta.device_name, 48, &short_id(s.id));
            Ok((s.node.clone(), response, dev_name, act_items, act_fields))
        })
    }

    pub(super) fn on_approval_response(self: &Arc<Self>, response: SignedResponse) {
        let Some((flight, expected)) = self.ask.active_flight() else {
            return;
        };
        if response.response.req_hash != flight.req_hash {
            return;
        }
        let verified = self.with(|s| {
            let now = s.now();
            let approver = response.response.approver_device;
            if approver == s.id {
                bail!("self-approval rejected");
            }
            let payload = response.open(&flight.signed.request, &flight.kem_sk, now)?;
            let info = s.device_info(&approver, &HashSet::new());
            let approver_name =
                clean_text(info.name.as_deref().unwrap_or(""), 48, &short_id(approver));
            match payload {
                DecisionPayload::Deny => {
                    let is_member = s.vaults.values().any(|v| {
                        v.is_member(&s.id)
                            && v.is_member(&approver)
                            && flight
                                .signed
                                .request
                                .vault_hint
                                .is_none_or(|vh| vh == v.id())
                    });
                    if !is_member {
                        bail!("approver is not an active vault member");
                    }
                    Ok((Outcome::Decided(AskDecision::Deny), None, approver_name))
                }
                DecisionPayload::Allow { lease, grants } => {
                    let mut secrets = Vec::with_capacity(grants.len());
                    let mut targets = Vec::with_capacity(grants.len());
                    for (idx, (spec, grant)) in
                        flight.signed.request.specs.iter().zip(grants).enumerate()
                    {
                        let v = s.held_vault(&grant.vault)?;
                        if !v.is_member(&s.id) || !v.is_member(&approver) {
                            bail!("approver is not an active member of granted vault");
                        }
                        if let AskTargetSpec::Exact { vault, item, field } = spec {
                            if &grant.field != field {
                                bail!("granted field mismatch");
                            }
                            if let Some(v_spec) = vault
                                && s.resolve(Some(v_spec))? != grant.vault
                            {
                                bail!("granted vault mismatch");
                            }
                            if let Some(exp) = expected.as_deref() {
                                let Some(exp_t) = exp.get(idx) else {
                                    bail!("target count mismatch");
                                };
                                if v.name() != exp_t.vault
                                    || grant.item.to_string() != exp_t.item_id
                                    || grant.field != exp_t.field
                                {
                                    bail!("granted target does not match expected local item");
                                }
                            }
                            if let Some(local_item) = v.item_without_files(&grant.item) {
                                let label = deadbolt_core::listing::label(&local_item);
                                let id_str = local_item.id.to_string();
                                let matches_name = label.eq_ignore_ascii_case(item)
                                    || id_str.starts_with(&item.to_lowercase());
                                if local_item.deleted
                                    || !matches_name
                                    || local_item
                                        .fields
                                        .get(&grant.field)
                                        .is_some_and(|f| f.kind == FieldType::File)
                                {
                                    bail!("local item changed or invalid");
                                }
                            }
                        } else if let Some(local_item) = v.item_without_files(&grant.item)
                            && (local_item.deleted
                                || local_item
                                    .fields
                                    .get(&grant.field)
                                    .is_some_and(|f| f.kind == FieldType::File))
                        {
                            bail!("local fuzzy item deleted or file");
                        }
                        let vault_name = v.name().to_string();
                        let item_str = grant.item.to_string();
                        let title = clean_text(&grant.title, 80, "credential");
                        targets.push(ResolvedTarget {
                            vault: vault_name.clone(),
                            item_id: item_str.clone(),
                            field: grant.field.clone(),
                        });
                        secrets.push(ResolvedSecret {
                            vault: vault_name,
                            item: item_str,
                            title,
                            field: grant.field,
                            value: Secret::from(grant.secret),
                            file: false,
                        });
                    }
                    let outcome = if lease {
                        Outcome::Decided(AskDecision::AllowSession)
                    } else {
                        Outcome::Decided(AskDecision::AllowOnce)
                    };
                    Ok((
                        outcome,
                        Some(RemoteGranted {
                            secrets,
                            targets,
                            session_epoch: s.epoch,
                            lease,
                        }),
                        approver_name,
                    ))
                }
            }
        });

        let Ok((outcome, granted, approver_name)) = verified else {
            return;
        };
        let log_secrets = granted.as_ref().map(|g| g.secrets.clone());
        let dest = flight.signed.request.destination.clone();
        if let Some((id, retired)) =
            self.ask
                .settle_remote_answer(&flight.req_hash, outcome, granted)
        {
            self.watchers.clear_ask(id);
            self.retire_flight(retired, WithdrawReason::Settled);
            if let Some(secrets) = log_secrets {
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
}
