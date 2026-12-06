use super::*;

impl Daemon {
    pub(in crate::daemon) async fn ask(
        self: Arc<Self>,
        caller: &CallerInfo,
        conv: &Conversation,
        broker: AskBroker,
        purpose: String,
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
            return self.ask_fuzzy(caller, conv, broker, purpose).await;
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
        let now = Instant::now();
        if self.ask.is_cooling_down(&scope, now) {
            return Err(fail(
                ErrorCode::Denied,
                "denied recently; wait a minute before asking again",
            ));
        }

        let unique_refs = dedup_refs(&parsed);
        let mut unlocked_rx = self.ask.unlocked.subscribe();
        let mut seen_unlock = *unlocked_rx.borrow_and_update();

        // Fast path while unlocked: vault-as-profile or live 15m RAM lease.
        let mut locked_start = false;
        let initial = match self.inspect_broker_refs(&parsed) {
            Ok(info) => {
                if info.auto_approved {
                    return Ok(Reply::Asked {
                        secrets: info.secrets,
                        auto_approved: true,
                    });
                }
                if self
                    .ask
                    .has_live_lease(&key, info.session_epoch, &info.canonical_targets, now)
                {
                    return Ok(Reply::Asked {
                        secrets: info.secrets,
                        auto_approved: false,
                    });
                }
                Some(info)
            }
            Err(error) if crate::client::code(&error) == Some(ErrorCode::Locked) => {
                locked_start = true;
                None
            }
            Err(error)
                if crate::client::code(&error) == Some(ErrorCode::NotFound)
                    && self.has_cross_device_peers(None) =>
            {
                None
            }
            Err(error) => return Err(error),
        };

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

        let exact_specs: Vec<AskTargetSpec> = unique_refs
            .iter()
            .map(|r| AskTargetSpec::Exact {
                vault: r.vault.clone(),
                item: r.item.clone(),
                field: r.field.clone(),
            })
            .collect();

        let display_dest = clean_text(&canonical_dest, 160, "api");
        let display_carried = clean_text(&broker.carried, 64, "Bearer header");
        let display_command = clean_text(&broker.command, 160, "command");
        let display_purpose = clean_text(&purpose, MAX_PURPOSE_CHARS, "");

        let make_prompt =
            |service: String, fields: Vec<String>, items: Vec<AskPromptItem>, vault: String| {
                AskPrompt {
                    origin_device: None,
                    remote: false,
                    candidates: vec![],
                    requires_uv: false,
                    id: id.clone(),
                    caller: caller_name.clone(),
                    purpose: display_purpose.clone(),
                    service,
                    fields,
                    items,
                    vault,
                    destination: display_dest.clone(),
                    carried: display_carried.clone(),
                    command: display_command.clone(),
                    expires_secs: ASK_TIMEOUT.as_secs() as u32,
                }
            };

        if is_leader {
            let fanned_out = if !locked_start {
                self.fanout_ask(
                    &id,
                    initial.as_ref().and_then(|i| i.vault_hint),
                    exact_specs.clone(),
                    &canonical_dest,
                    &broker.carried,
                    &broker.command,
                    &caller_name,
                    &purpose,
                )
                .await
            } else {
                false
            };

            let delivered = if initial.is_some() || locked_start {
                let prompt = match &initial {
                    Some(info) => make_prompt(
                        info.service.clone(),
                        info.fields.clone(),
                        info.items.clone(),
                        info.vault.clone(),
                    ),
                    None => {
                        let (label, fields, items) = locked_service_label(&unique_refs);
                        make_prompt(label, fields, items, String::new())
                    }
                };
                self.deliver_prompt_to_app(prompt).await
            } else {
                false
            };

            if !delivered && !fanned_out {
                let verified = match &initial {
                    Some(info) if self.biometric_status().is_available() => {
                        let reason = format!(
                            "allow {caller_name} to broker {} for {display_dest}",
                            info.service
                        );
                        match self
                            .verify_user(conv, Verify::Required, &reason, None)
                            .await
                        {
                            Ok(true) => Ok(()),
                            Ok(false) => {
                                Err(fail(ErrorCode::Cancelled, "verification did not complete"))
                            }
                            Err(error) => Err(error),
                        }
                    }
                    _ => Err(fail(
                        ErrorCode::InteractionRequired,
                        "Deadbolt's desktop app isn't running to approve this request; start Deadbolt or configure auto_approve_vaults in config.toml",
                    )),
                };
                let outcome = match &verified {
                    Ok(()) => Outcome::Decided(AskDecision::AllowOnce),
                    Err(_) => Outcome::Cancelled,
                };
                self.settle_ask(&id, outcome);
                verified?;
            }
        }

        let settled = self
            .wait_for_settlement(
                conv,
                &id,
                &mut rx,
                Some((
                    &mut unlocked_rx,
                    &mut seen_unlock,
                    &unique_refs,
                    &key,
                    |info: &ResolvedBroker| {
                        (
                            make_prompt(
                                info.service.clone(),
                                info.fields.clone(),
                                info.items.clone(),
                                info.vault.clone(),
                            ),
                            info.vault_hint,
                            exact_specs.clone(),
                            canonical_dest.clone(),
                            broker.carried.clone(),
                            broker.command.clone(),
                            caller_name.clone(),
                            purpose.clone(),
                        )
                    },
                )),
            )
            .await?;

        if let Some(reply) = self.finish_remote_or_denied(&settled, &key, &scope, Some(&parsed))? {
            return Ok(reply);
        }

        let fresh = self.resolve_verified(&parsed, settled.expected.as_deref())?;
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

    #[expect(
        clippy::type_complexity,
        reason = "optional unlock-refresh closure carries outbound fan-out parameters for locked-start asks"
    )]
    pub(super) async fn wait_for_settlement<F>(
        self: &Arc<Self>,
        conv: &Conversation,
        id: &str,
        rx: &mut watch::Receiver<Option<Settled>>,
        mut unlock_ctx: Option<(
            &mut watch::Receiver<u64>,
            &mut u64,
            &[Reference],
            &AskKey,
            F,
        )>,
    ) -> Result<Settled>
    where
        F: Fn(
            &ResolvedBroker,
        ) -> (
            AskPrompt,
            Option<VaultId>,
            Vec<AskTargetSpec>,
            String,
            String,
            String,
            String,
            String,
        ),
    {
        let deadline = Instant::now() + ASK_TIMEOUT;
        let mut stopping = self.stopping.subscribe();
        loop {
            if let Some(settled) = rx.borrow_and_update().clone() {
                return Ok(settled);
            }
            if let Some((unlocked_rx, seen_unlock, unique_refs, key, build_fanout)) =
                unlock_ctx.as_mut()
            {
                let current_unlock = *unlocked_rx.borrow_and_update();
                if self.ask.is_locked_start(id) && current_unlock != **seen_unlock {
                    **seen_unlock = current_unlock;
                    match self.inspect_broker_refs(unique_refs) {
                        Ok(info) => {
                            if self.ask.take_unlock_refresh(id, Some(info.pairs.clone())) {
                                let allowed = if info.auto_approved {
                                    Some(Outcome::AutoApproved)
                                } else if self.ask.has_live_lease(
                                    key,
                                    info.session_epoch,
                                    &info.canonical_targets,
                                    Instant::now(),
                                ) {
                                    Some(Outcome::Decided(AskDecision::AllowOnce))
                                } else {
                                    None
                                };
                                match allowed {
                                    Some(outcome) => self.settle_ask(id, outcome),
                                    None => {
                                        let (p, vh, sp, dst, car, cmd, cal, pur) =
                                            build_fanout(&info);
                                        self.watchers.send_ask(p);
                                        let _ = self
                                            .fanout_ask(id, vh, sp, &dst, &car, &cmd, &cal, &pur)
                                            .await;
                                    }
                                }
                            }
                        }
                        Err(e) if crate::client::code(&e) == Some(ErrorCode::Locked) => {}
                        Err(e) => {
                            self.settle_ask(id, Outcome::Cancelled);
                            return Err(e);
                        }
                    }
                    continue;
                }
            }

            let check_unlock = unlock_ctx.is_some() && self.ask.is_locked_start(id);
            tokio::select! {
                res = rx.changed() => {
                    if res.is_err() {
                        return Ok(Settled::CANCELLED);
                    }
                }
                res = async {
                    match unlock_ctx.as_mut() {
                        Some((u, _, _, _, _)) => u.changed().await,
                        None => std::future::pending().await,
                    }
                }, if check_unlock => {
                    if res.is_err() {
                        return Ok(Settled::CANCELLED);
                    }
                }
                () = conv.closed() => {
                    return Err(fail(ErrorCode::Cancelled, "caller disconnected"));
                }
                _ = stopping.wait_for(|s| *s) => {
                    return Ok(Settled::CANCELLED);
                }
                () = tokio::time::sleep_until(deadline) => {
                    return Ok(Settled::CANCELLED);
                }
            }
        }
    }

    /// Shared post-wait handler for remote grants (re-verifying session epoch &
    /// active membership before delivery and remapping exact waiter ref order),
    /// explicit `Deny` cooldowns, and cancellations.
    pub(super) fn finish_remote_or_denied(
        &self,
        settled: &Settled,
        key: &AskKey,
        scope: &str,
        ordered_refs: Option<&[Reference]>,
    ) -> Result<Option<Reply>> {
        if let Some(remote) = &settled.remote_granted {
            let (secrets, lease_targets) = self.deliver_remote_grant(remote, ordered_refs)?;
            if remote.lease && !lease_targets.is_empty() {
                self.ask.grant_lease(
                    key.clone(),
                    remote.session_epoch,
                    lease_targets,
                    Instant::now(),
                );
            }
            return Ok(Some(Reply::Asked {
                secrets,
                auto_approved: false,
            }));
        }
        match settled.outcome {
            Outcome::Decided(AskDecision::Deny) => {
                self.ask.note_denied(scope, Instant::now());
                Err(fail(
                    ErrorCode::Denied,
                    "request denied (won't re-prompt for this route for 60s)",
                ))
            }
            Outcome::Decided(AskDecision::Cancel) | Outcome::Cancelled => Err(fail(
                ErrorCode::Cancelled,
                "approval cancelled or timed out",
            )),
            Outcome::AutoApproved
            | Outcome::Decided(AskDecision::AllowOnce | AskDecision::AllowSession) => Ok(None),
        }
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
            self.ask.choose(id, &chosen)?;
        }
        let outcome = match decision {
            AskDecision::Cancel => Outcome::Cancelled,
            other => Outcome::Decided(other),
        };
        self.settle_ask(id, outcome);
        Ok(Reply::Done)
    }
}
