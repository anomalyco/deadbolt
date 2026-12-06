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
        let destination = clean_text(&broker.destination, 160, "local broker");
        let carried = clean_text(&broker.carried, 64, "Bearer header");
        let command = clean_text(&broker.command, 160, "command");
        let purpose = clean_text(&purpose, MAX_PURPOSE_CHARS, "");
        let caller_name = caller_display(caller);
        let session_key = caller_session_key(caller);
        let scope = canonical_scope(&parsed, &destination, &carried);
        let key = AskKey {
            caller: session_key,
            scope: scope.clone(),
        };
        let now = Instant::now();

        if self.ask.is_cooling_down(&scope, now) {
            return Err(fail(
                ErrorCode::Denied,
                "denied recently; wait a minute before asking again",
            ));
        }

        let mut unlocked_rx = self.ask.unlocked.subscribe();
        let mut seen_unlock = *unlocked_rx.borrow_and_update();

        // Fast path while unlocked: check vault-as-profile or live 15m RAM lease.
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
                    .has_live_lease(&key, info.session_epoch, &info.targets, now)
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
            // If an item was just created on another device and hasn't synced yet,
            // allow cross-device fan-out when peers/mailboxes exist; otherwise fail fast.
            Err(error)
                if crate::client::code(&error) == Some(ErrorCode::NotFound)
                    && self.has_cross_device_peers(None) =>
            {
                None
            }
            Err(error) => return Err(error),
        };

        let (id, mut rx, is_leader) = self.ask.enter(
            key.clone(),
            locked_start,
            initial.as_ref().map(|i| i.targets.clone()),
        )?;
        let _guard = AskGuard {
            daemon: &self,
            id: id.clone(),
        };

        let exact_specs: Vec<AskTargetSpec> = parsed
            .iter()
            .map(|r| AskTargetSpec::Exact {
                vault: r.vault.clone(),
                item: clean_text(&r.item, 256, "credential"),
                field: clean_text(&r.field, 128, "credential"),
            })
            .collect();

        let make_prompt = |service: String, vault: String| AskPrompt {
            origin_device: None,
            remote: false,
            candidates: vec![],
            requires_uv: false,
            id: id.clone(),
            caller: caller_name.clone(),
            purpose: purpose.clone(),
            service,
            vault,
            destination: destination.clone(),
            carried: carried.clone(),
            command: command.clone(),
            expires_secs: ASK_TIMEOUT.as_secs() as u32,
        };

        if is_leader {
            let fanned_out = if !locked_start {
                self.fanout_ask(
                    &id,
                    initial.as_ref().and_then(|i| i.vault_hint),
                    exact_specs.clone(),
                    &destination,
                    &carried,
                    &command,
                    &caller_name,
                    &purpose,
                )
                .await
            } else {
                false
            };

            let delivered = if initial.is_some() || locked_start {
                let prompt = match &initial {
                    Some(info) => make_prompt(info.service.clone(), info.vault.clone()),
                    None => make_prompt(locked_service_label(&parsed), String::new()),
                };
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
            } else {
                false
            };

            if !delivered && !fanned_out {
                // Headless fallback on single-device Mac with Touch ID available.
                let verified = match &initial {
                    Some(info) if self.biometric_status().is_available() => {
                        let reason = format!(
                            "allow {caller_name} to broker {} for {destination}",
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

        let deadline = Instant::now() + ASK_TIMEOUT;
        let mut stopping = self.stopping.subscribe();

        let settled = loop {
            if let Some(settled) = rx.borrow_and_update().clone() {
                break settled;
            }
            let current_unlock = *unlocked_rx.borrow_and_update();
            if self.ask.is_locked_start(&id) && current_unlock != seen_unlock {
                seen_unlock = current_unlock;
                match self.inspect_broker_refs(&parsed) {
                    Ok(info) => {
                        if self
                            .ask
                            .take_unlock_refresh(&id, Some(info.targets.clone()))
                        {
                            let allowed = if info.auto_approved {
                                Some(Outcome::AutoApproved)
                            } else if self.ask.has_live_lease(
                                &key,
                                info.session_epoch,
                                &info.targets,
                                Instant::now(),
                            ) {
                                Some(Outcome::Decided(AskDecision::AllowOnce))
                            } else {
                                None
                            };
                            match allowed {
                                Some(outcome) => self.settle_ask(&id, outcome),
                                None => {
                                    self.watchers
                                        .send_ask(make_prompt(info.service, info.vault));
                                    let _ = self
                                        .fanout_ask(
                                            &id,
                                            info.vault_hint,
                                            exact_specs.clone(),
                                            &destination,
                                            &carried,
                                            &command,
                                            &caller_name,
                                            &purpose,
                                        )
                                        .await;
                                }
                            }
                        }
                    }
                    Err(error) if crate::client::code(&error) == Some(ErrorCode::Locked) => {}
                    Err(error) => {
                        self.settle_ask(&id, Outcome::Cancelled);
                        return Err(error);
                    }
                }
                continue;
            }

            let check_unlock = self.ask.is_locked_start(&id);
            tokio::select! {
                changed = rx.changed() => {
                    if changed.is_err() {
                        break Settled::CANCELLED;
                    }
                }
                res = unlocked_rx.changed(), if check_unlock => {
                    if res.is_err() {
                        break Settled::CANCELLED;
                    }
                }
                () = conv.closed() => {
                    return Err(fail(ErrorCode::Cancelled, "caller disconnected"));
                }
                _ = stopping.wait_for(|s| *s) => {
                    break Settled::CANCELLED;
                }
                () = tokio::time::sleep_until(deadline) => {
                    break Settled::CANCELLED;
                }
            }
        };

        if let Some(remote) = settled.remote_granted {
            if remote.lease && !remote.targets.is_empty() {
                self.ask
                    .grant_lease(key, remote.session_epoch, remote.targets, Instant::now());
            }
            return Ok(Reply::Asked {
                secrets: remote.secrets,
                auto_approved: false,
            });
        }

        let expected = settled.targets.as_deref();
        match settled.outcome {
            Outcome::AutoApproved => {
                let fresh = self.resolve_verified(&parsed, expected)?;
                Ok(Reply::Asked {
                    secrets: fresh.secrets,
                    auto_approved: true,
                })
            }
            Outcome::Decided(AskDecision::AllowOnce) => {
                let fresh = self.resolve_verified(&parsed, expected)?;
                Ok(Reply::Asked {
                    secrets: fresh.secrets,
                    auto_approved: false,
                })
            }
            Outcome::Decided(AskDecision::AllowSession) => {
                let fresh = self.resolve_verified(&parsed, expected)?;
                self.ask
                    .grant_lease(key, fresh.session_epoch, fresh.targets, Instant::now());
                Ok(Reply::Asked {
                    secrets: fresh.secrets,
                    auto_approved: false,
                })
            }
            Outcome::Decided(AskDecision::Deny) => {
                self.ask.note_denied(&scope, Instant::now());
                Err(fail(
                    ErrorCode::Denied,
                    "request denied (won't re-prompt for this route for 60s)",
                ))
            }
            Outcome::Decided(AskDecision::Cancel) | Outcome::Cancelled => Err(fail(
                ErrorCode::Cancelled,
                "approval cancelled or timed out",
            )),
        }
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
