//! Incoming cross-device approval handling: active shared-vault authorization,
//! daemon-owned expiry timers, mandatory Touch ID UV on `Allow`, and signed
//! remote `Deny` responses.
use deadbolt_core::{
    ItemId,
    approve::{ApprovedGrant, DecisionPayload, SignedRequest, SignedResponse, parse_destinations},
};

use super::remote_box::Mailbox;
use super::*;
use crate::daemon::short_id;
use crate::protocol::{ActivityEntry, ActivityItem, Outcome as ActivityOutcome, Tier};

impl Daemon {
    pub(super) async fn on_incoming_request(
        self: &Arc<Self>,
        signed: SignedRequest,
        source_mailbox: Option<VaultId>,
    ) {
        if self.ask.has_active() {
            return;
        }
        let config = Config::load(&self.paths.config).unwrap_or_default();
        let prepared = self.with(|s| {
            let now = s.now();
            let req = signed.verify(now)?;
            if req.origin_device == s.id {
                bail!("self request");
            }
            let dests = parse_destinations(&req.destination)?;
            let canonical_dest = dests
                .iter()
                .map(|d| d.canonical.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            let shared_vaults: Vec<VaultId> = s
                .vaults
                .values()
                .filter(|v| {
                    v.is_member(&s.id)
                        && v.is_member(&req.origin_device)
                        && req.vault_hint.is_none_or(|vh| vh == v.id())
                        && source_mailbox.is_none_or(|mb| mb == v.id())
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
            let is_fuzzy = req
                .specs
                .iter()
                .all(|sp| matches!(sp, AskTargetSpec::Fuzzy { .. }));
            let resolved_exact = if is_fuzzy {
                None
            } else {
                Some(Self::resolve_exact_in_shared_session(
                    s,
                    &config,
                    &req.specs,
                    &shared_vaults,
                )?)
            };
            Ok((
                shared_vaults,
                origin_name,
                origin_peer,
                expires_secs,
                canonical_dest,
                resolved_exact,
            ))
        });
        let Ok((
            shared_vaults,
            origin_name,
            origin_peer,
            expires_secs,
            canonical_dest,
            resolved_exact,
        )) = prepared
        else {
            return;
        };

        let req = &signed.request;
        let (expected_targets, candidates, service, fields, items, vault_label) =
            match resolved_exact {
                Some(resolved) => (
                    Some(resolved.pairs),
                    Vec::new(),
                    resolved.service,
                    resolved.fields,
                    resolved.items,
                    resolved.vault,
                ),
                None => {
                    let Ok(cands) = self.candidates_in(&req.specs, Some(&shared_vaults)) else {
                        return;
                    };
                    if cands.is_empty() {
                        return;
                    }
                    (
                        None,
                        cands,
                        "Choose credential".to_string(),
                        Vec::new(),
                        Vec::new(),
                        String::new(),
                    )
                }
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
            fields,
            items,
            vault: vault_label,
            destination: clean_text(&canonical_dest, 160, "api"),
            carried: clean_text(&req.carried, 64, "Bearer header"),
            command: clean_text(&req.command, 160, "command"),
            expires_secs,
        };

        // Daemon-owned expiry timer ensures an unanswered remote prompt never wedges `AskHub`.
        let timer_daemon = self.clone();
        let timer_id = id.clone();
        let expiry_timer = Arc::new(AbortOnDrop(tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(u64::from(expires_secs))).await;
            if timer_daemon.ask.expire_remote(&timer_id, &req_hash) {
                timer_daemon.watchers.clear_ask(timer_id);
            }
        })));

        let remote = IncomingRemote {
            signed,
            req_hash,
            origin_peer,
            origin_name,
            shared_vaults,
            source_mailbox,
            expected_targets,
            deciding: false,
            _expiry_timer: expiry_timer,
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
        if !delivered && self.ask.expire_remote(&id, &req_hash) {
            self.watchers.clear_ask(id);
        }
    }

    fn resolve_exact_in_shared_session(
        s: &super::super::session::Session,
        config: &Config,
        specs: &[AskTargetSpec],
        shared_vaults: &[VaultId],
    ) -> Result<ResolvedBroker> {
        let mut refs = Vec::with_capacity(specs.len());
        let now_clock = crate::config::wall_clock();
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
                None => {
                    let matches: Vec<VaultId> = shared_vaults
                        .iter()
                        .copied()
                        .filter(|id| {
                            let r = Reference {
                                vault: Some(id.to_string()),
                                item: item.clone(),
                                field: field.clone(),
                            };
                            find(s, &r, now_clock).is_ok()
                        })
                        .collect();
                    let [only] = matches.as_slice() else {
                        return Err(fail(ErrorCode::NotFound, "item not found or ambiguous"));
                    };
                    *only
                }
            };
            refs.push(Reference {
                vault: Some(vid.to_string()),
                item: item.clone(),
                field: field.clone(),
            });
        }
        Self::inspect_broker_refs_in(s, config, &refs)
    }

    /// Handles `AskDecide` when `id` names an incoming remote approval card.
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

        let is_allow = matches!(decision, AskDecision::AllowOnce | AskDecision::AllowSession);
        if is_allow {
            // Mandatory Touch ID user verification before signing an Allow response!
            let reason = format!(
                "approve credential request from {} for {}",
                remote.origin_name, remote.signed.request.destination
            );
            match self
                .verify_user(conv, Verify::Required, &reason, None)
                .await
            {
                Ok(true) => {}
                Ok(false) => {
                    if !self.ask.abort_remote_decide(id, &remote.req_hash) {
                        return Err(fail(
                            ErrorCode::Cancelled,
                            "request was withdrawn before approval completed",
                        ));
                    }
                    return Err(fail(
                        ErrorCode::Forbidden,
                        "user verification is required to approve a cross-device request",
                    ));
                }
                Err(error) => {
                    if !self.ask.abort_remote_decide(id, &remote.req_hash) {
                        return Err(fail(
                            ErrorCode::Cancelled,
                            "request was withdrawn before approval completed",
                        ));
                    }
                    return Err(error);
                }
            }
        }

        let sealed = self.seal_and_finish_remote_decision(id, &remote, decision, &chosen_targets);
        let (node, response, mailboxes, activity) = match sealed {
            Ok(tuple) => tuple,
            Err(error) => {
                let _ = self.ask.expire_remote(id, &remote.req_hash);
                self.watchers.clear_ask(id.to_owned());
                return Err(error);
            }
        };

        self.watchers.clear_ask(id.to_owned());
        self.record(activity);

        let origin_peer = remote.origin_peer;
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

    fn seal_and_finish_remote_decision(
        &self,
        id: &str,
        remote: &IncomingRemote,
        decision: AskDecision,
        chosen: &[ChosenTarget],
    ) -> Result<(
        deadbolt_net::Node,
        SignedResponse,
        Vec<Mailbox>,
        ActivityEntry,
    )> {
        if !self.ask.is_incoming_live(id, &remote.req_hash) {
            return Err(fail(
                ErrorCode::Cancelled,
                "request was withdrawn before approval completed",
            ));
        }
        let config = Config::load(&self.paths.config).unwrap_or_default();
        self.with(|s| {
            let now = s.now();
            let req = remote.signed.verify(now)?;
            let still_shared: Vec<VaultId> = remote
                .shared_vaults
                .iter()
                .copied()
                .filter(|vid| {
                    s.held_vault(vid)
                        .is_ok_and(|v| v.is_member(&s.id) && v.is_member(&req.origin_device))
                })
                .collect();
            if still_shared.is_empty() {
                return Err(fail(
                    ErrorCode::Forbidden,
                    "requesting device is no longer a vault member",
                ));
            }

            let dev_name = clean_text(&s.meta.device_name, 48, &short_id(s.id));
            let (payload, act_items, act_fields, act_outcome) = if decision == AskDecision::Deny {
                (
                    DecisionPayload::Deny,
                    vec![ActivityItem {
                        vault: None,
                        id: None,
                        title: req.destination.clone(),
                    }],
                    Vec::new(),
                    ActivityOutcome::Refused,
                )
            } else {
                let resolved = if !chosen.is_empty() {
                    Self::resolve_chosen_in_session(s, &config, chosen, Some(&still_shared))?
                } else {
                    let fresh = Self::resolve_exact_in_shared_session(
                        s,
                        &config,
                        &req.specs,
                        &still_shared,
                    )?;
                    if remote.expected_targets.as_deref() != Some(fresh.pairs.as_slice()) {
                        return Err(fail(
                            ErrorCode::Cancelled,
                            "item changed while waiting for approval; ask again",
                        ));
                    }
                    fresh
                };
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
                (
                    DecisionPayload::Allow {
                        lease: decision == AskDecision::AllowSession,
                        grants,
                    },
                    act_items,
                    act_fields,
                    ActivityOutcome::Allowed,
                )
            };

            let response = SignedResponse::seal(req, &payload, s.keys().sign_key(), now)?;
            if !self
                .ask
                .finish_remote_decide(id, &remote.req_hash, decision)
            {
                return Err(fail(
                    ErrorCode::Cancelled,
                    "request was withdrawn before approval completed",
                ));
            }
            let mailboxes = Self::approval_mailboxes_in(s, req.vault_hint).unwrap_or_default();
            let verb = if decision == AskDecision::Deny {
                "denied"
            } else {
                "approved"
            };
            let entry = ActivityEntry {
                id: 0,
                time: now,
                caller: CallerInfo::unverified(&format!(
                    "{verb} on {dev_name} for {}",
                    remote.origin_name
                )),
                tier: Tier::Use,
                command: "ask".into(),
                items: act_items,
                fields: act_fields,
                outcome: act_outcome,
                more: 0,
            };
            Ok((s.node.clone(), response, mailboxes, entry))
        })
    }
}
