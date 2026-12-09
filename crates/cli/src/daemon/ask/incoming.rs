//! Incoming cross-device approval handling: active shared-vault authorization,
//! daemon-owned expiry timers, mandatory Touch ID UV on `Allow`, and signed
//! remote `Deny` responses.
use deadbolt_core::{
    ItemId,
    approve::{
        ApprovedGrant, DecisionPayload, MAX_TITLE_BYTES, SignedRequest, SignedResponse,
        parse_destinations,
    },
};

use super::remote_box::Planes;
use super::*;
use crate::daemon::short_id;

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
            let canonical_dest: Vec<&str> = dests.iter().map(|d| d.canonical.as_str()).collect();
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
            let resolved = if req
                .specs
                .iter()
                .all(|sp| matches!(sp, AskTargetSpec::Fuzzy { .. }))
            {
                None
            } else {
                Some(Self::resolve_exact_in_shared_session(
                    s,
                    &config,
                    &req.specs,
                    &shared_vaults,
                )?)
            };
            let info = s.device_info(&req.origin_device, &HashSet::new());
            let origin_name = clean_text(
                info.name.as_deref().unwrap_or(""),
                48,
                &short_id(req.origin_device),
            );
            let mut card = Card::new(
                &deadbolt_core::hex(&req.req_id),
                &clean_text(&req.caller, 64, "Remote agent"),
                &req.purpose,
                &canonical_dest.join(", "),
                &req.carried,
                &req.command,
            );
            card.origin_device = Some(origin_name.clone());
            card.expires_secs = req
                .expires_unix
                .saturating_sub(now)
                .clamp(1, ASK_TIMEOUT.as_secs()) as u32;
            let remote = IncomingRemote {
                signed: signed.clone(),
                req_hash: req.request_hash(),
                origin_peer: s.addr_of(&req.origin_device),
                origin_name,
                shared_vaults,
                source_mailbox,
                expected_targets: resolved.as_ref().map(|r| r.pairs.clone()),
            };
            Ok((remote, card, resolved))
        });
        let Ok((remote, card, resolved)) = prepared else {
            return;
        };
        let (candidates, prompt) = match &resolved {
            Some(resolved) => (Vec::new(), card.exact(resolved)),
            None => match self
                .candidates_in(&remote.signed.request.specs, Some(&remote.shared_vaults))
            {
                Ok(cands) if !cands.is_empty() => (cands.clone(), card.choose(cands)),
                _ => return,
            },
        };

        // Daemon-owned expiry timer ensures an unanswered remote prompt never wedges `AskHub`.
        let (id, req_hash) = (card.id.clone(), remote.req_hash);
        let timer_daemon = self.clone();
        let timer_id = id.clone();
        let expires = Duration::from_secs(u64::from(card.expires_secs));
        let expiry = AbortOnDrop(tokio::spawn(async move {
            tokio::time::sleep(expires).await;
            if timer_daemon.ask.settle_incoming(&timer_id, Some(&req_hash)) {
                timer_daemon.watchers.clear_ask(timer_id);
            }
        }));
        if !self
            .ask
            .enter_remote(id.clone(), remote, candidates, expiry)
        {
            return;
        }
        if !self.deliver_prompt_to_app(prompt).await
            && self.ask.settle_incoming(&id, Some(&req_hash))
        {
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
                            lookup(s, &r, now_clock)
                                .and_then(|f| f.ensure_brokerable())
                                .is_ok()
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
        if !self.ask.is_incoming(id, None) {
            return Ok(None);
        }
        let Some((remote, chosen_targets)) = self.ask.begin_remote_decide(id, decision, chosen)?
        else {
            self.watchers.clear_ask(id.to_owned());
            return Ok(Some(Reply::Done));
        };

        if matches!(decision, AskDecision::AllowOnce | AskDecision::AllowSession) {
            // Mandatory Touch ID user verification before signing an Allow response!
            let reason = format!(
                "approve credential request from {} for {}",
                remote.origin_name, remote.signed.request.destination
            );
            let verified = self
                .verify_user(conv, Verify::Required, &reason, None)
                .await;
            if !matches!(verified, Ok(true)) {
                if !self.ask.abort_remote_decide(id, &remote.req_hash) {
                    return Err(withdrawn());
                }
                return Err(verified.err().unwrap_or_else(|| {
                    fail(
                        ErrorCode::Forbidden,
                        "user verification is required to approve a cross-device request",
                    )
                }));
            }
        }

        let sealed = self.seal_and_finish_remote_decision(id, &remote, decision, &chosen_targets);
        self.watchers.clear_ask(id.to_owned());
        let (planes, response, activity) = match sealed {
            Ok(sealed) => sealed,
            Err(error) => {
                self.ask.settle_incoming(id, Some(&remote.req_hash));
                return Err(error);
            }
        };
        self.record(activity);
        let signed_req = remote.signed;
        tokio::spawn(async move { planes.respond(&signed_req, &response).await });
        Ok(Some(Reply::Done))
    }

    fn seal_and_finish_remote_decision(
        &self,
        id: &str,
        remote: &IncomingRemote,
        decision: AskDecision,
        chosen: &[ChosenTarget],
    ) -> Result<(Planes, SignedResponse, ActivityEntry)> {
        if !self.ask.is_incoming(id, Some(&remote.req_hash)) {
            return Err(withdrawn());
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
            let (payload, used, outcome) = if decision == AskDecision::Deny {
                (DecisionPayload::Deny, Vec::new(), ActivityOutcome::Refused)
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
                        title: wire_text(&sec.title, MAX_TITLE_BYTES, "credential"),
                        secret: zeroize::Zeroizing::new(sec.value.expose().to_string()),
                    });
                }
                let lease = decision == AskDecision::AllowSession;
                let payload = DecisionPayload::Allow { lease, grants };
                (payload, resolved.secrets, ActivityOutcome::Allowed)
            };

            let response = SignedResponse::seal(req, &payload, s.keys().sign_key(), now)?;
            if !self.ask.settle_incoming(id, Some(&remote.req_hash)) {
                return Err(withdrawn());
            }
            let peers = remote.origin_peer.iter().cloned().collect();
            let planes = Planes::in_session(s, peers, req.vault_hint);
            let verb = if decision == AskDecision::Deny {
                "denied"
            } else {
                "approved"
            };
            let caller = format!("{verb} on {dev_name} for {}", remote.origin_name);
            let entry = remote_activity(&caller, now, &req.destination, &used, outcome);
            Ok((planes, response, entry))
        })
    }
}
