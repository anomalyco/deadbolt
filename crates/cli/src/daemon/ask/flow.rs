use super::*;

pub(super) enum RelockKind<'a> {
    Exact(&'a [Reference]),
    Fuzzy { vault: Option<&'a str> },
}

/// What a locked-start ask needs to re-plan itself once the vault unlocks.
pub(super) struct Relock<'a> {
    pub unlocked: watch::Receiver<u64>,
    pub seen: u64,
    pub kind: RelockKind<'a>,
    pub key: &'a AskKey,
    pub card: &'a Card,
    pub fanout: &'a Fanout,
}

impl Daemon {
    pub(in crate::daemon) async fn ask(
        self: Arc<Self>,
        caller: &CallerInfo,
        conv: &Conversation,
        broker: AskBroker,
        purpose: String,
        no_ui: bool,
    ) -> Result<Reply> {
        if matches!(
            caller.class,
            CallerClass::BrowserHost | CallerClass::AutoFill
        ) {
            return Err(fail(
                ErrorCode::Forbidden,
                "this caller cannot request broker approvals",
            ));
        }
        if !broker.matches.is_empty() {
            return self.ask_fuzzy(caller, conv, broker, purpose, no_ui).await;
        }
        if broker.refs.is_empty() {
            bail!("ask needs at least one reference");
        }
        if broker.refs.len() > MAX_REFS {
            bail!("at most {MAX_REFS} references per ask");
        }
        let parsed = broker
            .refs
            .iter()
            .map(|r| Reference::parse(r).map_err(|e| anyhow!(e)))
            .collect::<Result<Vec<Reference>>>()?;
        let (_, canonical_dest) = validate_broker_input(
            &parsed,
            &broker.destination,
            &broker.carried,
            &broker.command,
            &purpose,
            broker.vault.as_deref(),
        )?;
        let caller_name = caller_display(caller);
        let scope = canonical_scope(&parsed, &canonical_dest, &broker.carried);
        let key = AskKey {
            caller: caller_session_key(caller),
            scope: scope.clone(),
        };
        self.ask.ensure_not_cooling(&scope)?;

        let unique_refs = dedup_refs(&parsed);
        let mut unlocked = self.ask.unlocked.subscribe();
        let seen = *unlocked.borrow_and_update();

        // Fast path while unlocked: vault-as-profile or live 15m RAM lease.
        // An item missing here may only lag sync: other devices may still hold it
        // (`remote_exact_grants_enforce_full_id_when_unsynced_and_reject_private_keys`).
        let mut locked_start = false;
        let initial = match self.inspect_broker_refs(&parsed) {
            Ok(info) => {
                let screen_locked = self.is_screen_locked();
                if !screen_locked
                    && (info.auto_approved
                        || self.ask.has_live_lease(
                            &key,
                            info.session_epoch,
                            &info.canonical_targets,
                            Instant::now(),
                        ))
                {
                    return Ok(Reply::Asked {
                        secrets: info.secrets,
                        auto_approved: info.auto_approved,
                    });
                }
                Some(info)
            }
            Err(error) if crate::client::code(&error) == Some(ErrorCode::Locked) => {
                if !self.can_prompt_unlock(no_ui) {
                    return Err(error);
                }
                locked_start = true;
                None
            }
            Err(error)
                if crate::client::code(&error) == Some(ErrorCode::NotFound)
                    && self.has_cross_device_peers() =>
            {
                None
            }
            Err(error) => return Err(error),
        };
        let missing_here = initial.is_none() && !locked_start;

        let leader_expected = initial.as_ref().map(|info| {
            unique_refs
                .iter()
                .filter_map(|ur| info.pairs.iter().find(|(r, _)| r == ur).cloned())
                .collect::<Vec<_>>()
        });
        let (id, mut rx, is_leader) = self.ask.enter(key.clone(), locked_start, leader_expected)?;
        let _guard = AskGuard {
            daemon: &self,
            id: id.clone(),
        };
        let card = Card::new(
            &id,
            &caller_name,
            &purpose,
            &canonical_dest,
            &broker.carried,
            &broker.command,
        );
        let fanout = Fanout {
            specs: unique_refs.iter().map(exact_spec).collect(),
            destination: canonical_dest,
            carried: broker.carried,
            command: broker.command,
            caller: caller_name,
            purpose,
        };

        if is_leader {
            let fanned_out = !locked_start
                && self
                    .fanout_ask(&id, initial.as_ref().and_then(|i| i.vault_hint), &fanout)
                    .await;
            let delivered = match &initial {
                Some(info) => self.deliver_prompt_to_app(card.exact(info)).await,
                None if locked_start => {
                    let (service, items) = locked_service_label(&unique_refs);
                    let mut prompt = card.prompt(service, items, String::new(), Vec::new());
                    prompt.locked = true;
                    self.deliver_prompt_to_app(prompt).await
                }
                None => false,
            };
            if !delivered && !fanned_out {
                if locked_start {
                    self.settle_ask(&id, Outcome::Cancelled);
                    return Err(fail(ErrorCode::Locked, "locked: run `deadbolt unlock`"));
                }
                let verified = self
                    .verify_headless(conv, &card, initial.as_ref(), missing_here)
                    .await;
                let outcome = match &verified {
                    Ok(()) => Outcome::Decided(AskDecision::AllowOnce),
                    Err(_) => Outcome::Cancelled,
                };
                self.settle_ask(&id, outcome);
                verified?;
            }
        }

        let relock = Relock {
            unlocked,
            seen,
            kind: RelockKind::Exact(&unique_refs),
            key: &key,
            card: &card,
            fanout: &fanout,
        };
        let settled = self
            .wait_for_settlement(conv, &id, &mut rx, Some(relock))
            .await?;
        if missing_here
            && matches!(
                settled.outcome,
                Outcome::Cancelled | Outcome::Decided(AskDecision::Cancel)
            )
        {
            return Err(fail(
                ErrorCode::NotFound,
                "requested credential isn't on this device and no other device approved it",
            ));
        }
        self.finish_local(&settled, key, &scope, Some(&parsed), |s| {
            self.resolve_verified(&parsed, s.expected.as_deref())
        })
    }

    /// With no app and no other device to ask, Touch ID alone may approve.
    async fn verify_headless(
        &self,
        conv: &Conversation,
        card: &Card,
        initial: Option<&ResolvedBroker>,
        missing_here: bool,
    ) -> Result<()> {
        let Some(info) = initial.filter(|_| self.biometric_status().is_available()) else {
            return Err(if missing_here {
                fail(
                    ErrorCode::NotFound,
                    "requested credential or field was not found",
                )
            } else {
                fail(
                    ErrorCode::InteractionRequired,
                    "Deadbolt's desktop app isn't running to approve this request; start Deadbolt or configure auto_approve_vaults in config.toml",
                )
            });
        };
        let reason = format!(
            "allow {} to broker {} for {}",
            card.caller, info.service, card.destination
        );
        match self
            .verify_user(conv, Verify::Required, &reason, None)
            .await?
        {
            true => Ok(()),
            false => Err(fail(ErrorCode::Cancelled, "verification did not complete")),
        }
    }

    pub(super) async fn deliver_prompt_to_app(&self, prompt: AskPrompt) -> bool {
        let mut sent = self.watchers.send_ask(prompt.clone());
        if !sent && !cfg!(test) {
            let should_wait = if self.watchers.try_reserve_app_start() {
                crate::app::spawn_ask_host()
            } else {
                true
            };
            if should_wait && self.watchers.wait_for_app(APP_ATTACH_WAIT).await {
                sent = self.watchers.send_ask(prompt);
            }
        }
        sent
    }

    /// Waits for the ask to settle, re-planning a locked-start ask (lease,
    /// auto-approve, card and fan-out) once the vault unlocks.
    pub(super) async fn wait_for_settlement(
        self: &Arc<Self>,
        conv: &Conversation,
        id: &str,
        rx: &mut watch::Receiver<Option<Settled>>,
        mut relock: Option<Relock<'_>>,
    ) -> Result<Settled> {
        let mut deadline = Instant::now() + ASK_TIMEOUT;
        let mut stopping = self.stopping.subscribe();
        loop {
            if let Some(settled) = rx.borrow_and_update().clone() {
                return Ok(settled);
            }
            let waiting_unlock = relock.is_some() && self.ask.is_locked_start(id);
            if waiting_unlock && let Some(r) = relock.as_mut() {
                let current = *r.unlocked.borrow_and_update();
                if current != r.seen {
                    r.seen = current;
                    if self.replan_unlocked(id, r).await? {
                        deadline = Instant::now() + ASK_TIMEOUT;
                    }
                    continue;
                }
                if self.is_screen_locked() {
                    self.settle_ask(id, Outcome::Cancelled);
                    continue;
                }
            }
            tokio::select! {
                res = rx.changed() => {
                    if res.is_err() {
                        return Ok(Settled::CANCELLED);
                    }
                }
                res = async {
                    match relock.as_mut() {
                        Some(r) => r.unlocked.changed().await,
                        None => std::future::pending().await,
                    }
                }, if waiting_unlock => {
                    if res.is_err() {
                        return Ok(Settled::CANCELLED);
                    }
                }
                () = conv.closed() => {
                    return Err(fail(ErrorCode::Cancelled, "caller disconnected"));
                }
                _ = stopping.wait_for(|s| *s) => {
                    let locked_start = self.ask.is_locked_start(id);
                    self.settle_ask(id, Outcome::Cancelled);
                    return Ok(rx.borrow_and_update().clone().unwrap_or(Settled {
                        locked_start,
                        ..Settled::CANCELLED
                    }));
                }
                () = tokio::time::sleep_until(deadline) => {
                    let locked_start = self.ask.is_locked_start(id);
                    self.settle_ask(id, Outcome::Cancelled);
                    return Ok(rx.borrow_and_update().clone().unwrap_or(Settled {
                        locked_start,
                        ..Settled::CANCELLED
                    }));
                }
            }
        }
    }

    /// The vault unlocked under a locked-start ask: settle it from a lease or
    /// auto-approve vault, or show the resolved card and fan it out. Returns
    /// `Ok(true)` when the ask transitioned out of `locked_start`.
    async fn replan_unlocked(self: &Arc<Self>, id: &str, r: &Relock<'_>) -> Result<bool> {
        match r.kind {
            RelockKind::Exact(refs) => {
                let info = match self.inspect_broker_refs(refs) {
                    Ok(info) => info,
                    Err(e) if crate::client::code(&e) == Some(ErrorCode::Locked) => {
                        return Ok(false);
                    }
                    Err(e) => {
                        self.settle_ask(id, Outcome::Cancelled);
                        return Err(e);
                    }
                };
                if !self.ask.take_unlock_refresh(id, Some(info.pairs.clone())) {
                    return Ok(false);
                }
                let screen_locked = self.is_screen_locked();
                if !screen_locked && info.auto_approved {
                    self.settle_ask(id, Outcome::AutoApproved);
                } else if !screen_locked
                    && self.ask.has_live_lease(
                        r.key,
                        info.session_epoch,
                        &info.canonical_targets,
                        Instant::now(),
                    )
                {
                    self.settle_ask(id, Outcome::Decided(AskDecision::AllowOnce));
                } else {
                    self.watchers.send_ask(r.card.exact(&info));
                    self.fanout_ask(id, info.vault_hint, r.fanout).await;
                }
                Ok(true)
            }
            RelockKind::Fuzzy { vault } => {
                let vault_hint = match vault {
                    Some(v) => match self.with(|s| s.resolve(Some(v.trim()))) {
                        Ok(vid) => Some(vid),
                        Err(e) if crate::client::code(&e) == Some(ErrorCode::Locked) => {
                            return Ok(false);
                        }
                        Err(e) => {
                            self.settle_ask(id, Outcome::Cancelled);
                            return Err(scrub_pre_approval_error(e));
                        }
                    },
                    None => None,
                };
                let allowed = vault_hint.map(|vid| vec![vid]);
                let local = match self.candidates_in(&r.fanout.specs, allowed.as_deref()) {
                    Ok(c) => c,
                    Err(e) if crate::client::code(&e) == Some(ErrorCode::Locked) => {
                        return Ok(false);
                    }
                    Err(e) => {
                        self.settle_ask(id, Outcome::Cancelled);
                        return Err(scrub_pre_approval_error(e));
                    }
                };
                if !self.ask.take_unlock_refresh(id, None) {
                    return Ok(false);
                }
                let fanned_out = self.fanout_ask(id, vault_hint, r.fanout).await;
                if local.is_empty() && !fanned_out {
                    self.settle_ask(id, Outcome::Cancelled);
                    return Err(fail(
                        ErrorCode::InteractionRequired,
                        "no matching credential approved; check Deadbolt and try again",
                    ));
                }
                if !local.is_empty() {
                    self.ask.offer_candidates(id, local.clone());
                    self.watchers.send_ask(r.card.choose(local));
                }
                Ok(true)
            }
        }
    }

    /// Ends a local ask: delivers a remote grant (re-verifying session epoch and
    /// active membership, in the waiter's exact ref order), applies an explicit
    /// `Deny`'s cooldown, or resolves the locally approved targets with
    /// `resolve` and records a 15m lease.
    pub(super) fn finish_local(
        &self,
        settled: &Settled,
        key: AskKey,
        scope: &str,
        ordered_refs: Option<&[Reference]>,
        resolve: impl FnOnce(&Settled) -> Result<ResolvedBroker>,
    ) -> Result<Reply> {
        if let Some(remote) = &settled.remote_granted {
            let (secrets, lease_targets) = self.deliver_remote_grant(remote, ordered_refs)?;
            if remote.lease && !lease_targets.is_empty() {
                self.ask
                    .grant_lease(key, remote.session_epoch, lease_targets, Instant::now());
            }
            return Ok(Reply::Asked {
                secrets,
                auto_approved: false,
            });
        }
        match settled.outcome {
            Outcome::Decided(AskDecision::Deny) => {
                self.ask.note_denied(scope, Instant::now());
                return Err(fail(
                    ErrorCode::Denied,
                    "request denied (won't re-prompt for this route for 60s)",
                ));
            }
            Outcome::Decided(AskDecision::Cancel) => {
                return Err(fail(
                    ErrorCode::Cancelled,
                    "approval cancelled or timed out",
                ));
            }
            Outcome::Cancelled => {
                if settled.locked_start && self.with(|_| Ok(())).is_err() {
                    return Err(fail(ErrorCode::Locked, "locked: run `deadbolt unlock`"));
                }
                return Err(fail(
                    ErrorCode::Cancelled,
                    "approval cancelled or timed out",
                ));
            }
            Outcome::AutoApproved
            | Outcome::Decided(AskDecision::AllowOnce | AskDecision::AllowSession) => {}
        }
        let fresh = resolve(settled)?;
        if settled.outcome == Outcome::Decided(AskDecision::AllowSession) {
            self.ask.grant_lease(
                key,
                fresh.session_epoch,
                fresh.canonical_targets,
                Instant::now(),
            );
        }
        Ok(Reply::Asked {
            secrets: fresh.secrets,
            auto_approved: settled.outcome == Outcome::AutoApproved,
        })
    }

    fn deliver_remote_grant(
        &self,
        remote: &RemoteGranted,
        ordered_refs: Option<&[Reference]>,
    ) -> Result<(Vec<ResolvedSecret>, Vec<ResolvedTarget>)> {
        self.with(|s| {
            if s.epoch != remote.session_epoch {
                return Err(fail(
                    ErrorCode::Cancelled,
                    "vault locked before approval completed",
                ));
            }
            for item in &remote.items {
                let v = s.held_vault(&item.vault_id)?;
                if !v.is_member(&s.id) || !v.is_member(&remote.approver) {
                    return Err(fail(
                        ErrorCode::Forbidden,
                        "approving device is no longer a vault member",
                    ));
                }
            }
            let secrets = match ordered_refs {
                Some(refs) => {
                    let mut out = Vec::with_capacity(refs.len());
                    for r in refs {
                        let found = remote
                            .items
                            .iter()
                            .find(|i| i.spec_ref.as_ref() == Some(r))
                            .ok_or_else(|| {
                                fail(ErrorCode::Cancelled, "missing granted secret for reference")
                            })?;
                        out.push(found.secret.clone());
                    }
                    out
                }
                None => remote.items.iter().map(|i| i.secret.clone()).collect(),
            };
            let targets = sorted_unique_targets(remote.items.iter().map(|i| i.target.clone()));
            Ok((secrets, targets))
        })
    }

    pub(in crate::daemon) async fn ask_decide(
        self: &Arc<Self>,
        caller: &CallerInfo,
        conv: &Conversation,
        id: &str,
        decision: AskDecision,
        chosen: Vec<ChosenTarget>,
    ) -> Result<Reply> {
        if !may_decide_ask(caller) {
            return Err(fail(
                ErrorCode::Forbidden,
                "only Deadbolt's desktop app may answer approval prompts",
            ));
        }
        if let Some(reply) = self.decide_remote_ask(conv, id, decision, &chosen).await? {
            return Ok(reply);
        }
        if matches!(decision, AskDecision::AllowOnce | AskDecision::AllowSession) {
            if self.ask.is_locked_start(id) {
                return Err(fail(
                    ErrorCode::Busy,
                    "unlock Deadbolt before approving this request",
                ));
            }
            self.ask.choose(id, &chosen)?;
        }
        let outcome = Outcome::Decided(decision);
        self.settle_ask(id, outcome);
        Ok(Reply::Done)
    }
}
