//! Candidate metadata never enters a caller reply. Only app-authenticated
//! watchers see it; selection is checked against the exact offered identities.
use super::*;
use deadbolt_core::{
    FieldType, VaultId,
    approve::{CandidateSummary, rank_candidates},
};

impl Daemon {
    /// Collects and ranks up to 5 candidates per fuzzy spec inside `allowed_vaults`
    /// (`None` means all unlocked held vaults on this device).
    pub(super) fn candidates_in(
        &self,
        specs: &[AskTargetSpec],
        allowed_vaults: Option<&[VaultId]>,
    ) -> Result<Vec<AskCandidate>> {
        self.with(|s| {
            let mut summaries = Vec::new();
            for v in s.vaults.values() {
                if !v.is_member(&s.id) {
                    continue;
                }
                if allowed_vaults.is_some_and(|allowed| !allowed.contains(&v.id())) {
                    continue;
                }
                for item in v.items_without_files().into_iter().filter(|i| !i.deleted) {
                    let fields: Vec<_> = item
                        .fields
                        .iter()
                        .filter(|(n, f)| {
                            !deadbolt_engine::passkeys::private(&item, n)
                                && matches!(
                                    f.kind,
                                    FieldType::Secret | FieldType::Text | FieldType::Otp
                                )
                                && !f.value.is_empty()
                        })
                        .filter(|(_, f)| item.kind != "login" || f.kind != FieldType::Text)
                        .map(|(n, _)| n.clone())
                        .collect();
                    let secret_fields: Vec<_> = item
                        .fields
                        .iter()
                        .filter(|(n, f)| {
                            !deadbolt_engine::passkeys::private(&item, n)
                                && f.kind == FieldType::Secret
                                && !f.value.is_empty()
                        })
                        .map(|(n, _)| n.clone())
                        .collect();
                    let offered_fields = if secret_fields.is_empty() {
                        fields
                    } else {
                        secret_fields
                    };
                    if offered_fields.is_empty() {
                        continue;
                    }
                    summaries.push(CandidateSummary {
                        vault: v.id(),
                        item: item.id,
                        title: deadbolt_core::listing::label(&item),
                        kind: item.kind.clone(),
                        urls: item
                            .fields
                            .values()
                            .filter(|f| f.kind == FieldType::Url)
                            .map(|f| f.value.to_string())
                            .collect(),
                        tags: item.tags.iter().cloned().collect(),
                        username: item
                            .fields
                            .get("username")
                            .filter(|f| f.kind != FieldType::Secret)
                            .map(|f| f.value.to_string())
                            .unwrap_or_default(),
                        field_names: offered_fields,
                    });
                }
            }

            let mut out = Vec::new();
            for (spec_idx, spec) in specs.iter().enumerate() {
                let AskTargetSpec::Fuzzy {
                    query, field_hint, ..
                } = spec
                else {
                    bail!("expected fuzzy target spec");
                };
                for ranked in rank_candidates(spec, &summaries, 5) {
                    let c = ranked.candidate;
                    let Some(field) = field_hint
                        .as_ref()
                        .and_then(|fh| {
                            c.field_names
                                .iter()
                                .find(|n| n.eq_ignore_ascii_case(fh))
                                .cloned()
                        })
                        .or_else(|| {
                            ["credential", "password", "secret", "notes"]
                                .iter()
                                .find_map(|p| c.field_names.iter().find(|n| n == p).cloned())
                        })
                        .or_else(|| c.field_names.first().cloned())
                    else {
                        continue;
                    };
                    out.push(AskCandidate {
                        target: ChosenTarget {
                            spec: spec_idx,
                            vault: c.vault.to_string(),
                            item_id: c.item.to_string(),
                            field,
                        },
                        title: clean_text(&c.title, 80, "credential"),
                        vault_name: clean_text(s.vault(&c.vault).name(), 80, ""),
                        query: clean_text(query, 140, ""),
                    });
                }
            }
            Ok(out)
        })
    }

    pub(super) fn resolve_chosen(
        &self,
        chosen: &[ChosenTarget],
        allowed_vaults: Option<&[VaultId]>,
    ) -> Result<ResolvedBroker> {
        if let Some(allowed) = allowed_vaults {
            self.with(|s| {
                for c in chosen {
                    let vid = s.resolve(Some(&c.vault))?;
                    if !allowed.contains(&vid) {
                        return Err(fail(
                            ErrorCode::Forbidden,
                            "selected vault is not shared with the requesting device",
                        ));
                    }
                }
                Ok(())
            })?;
        }
        let refs: Vec<_> = chosen
            .iter()
            .map(|c| Reference {
                vault: Some(c.vault.clone()),
                item: c.item_id.clone(),
                field: c.field.clone(),
            })
            .collect();
        let resolved = self.inspect_broker_refs(&refs).map_err(|_| {
            fail(
                ErrorCode::Cancelled,
                "selected credential changed; ask again",
            )
        })?;
        for (c, t) in chosen.iter().zip(&resolved.targets) {
            if t.item_id != c.item_id || t.field != c.field {
                return Err(fail(
                    ErrorCode::Cancelled,
                    "selected credential changed; ask again",
                ));
            }
        }
        Ok(resolved)
    }

    pub(super) async fn ask_fuzzy(
        self: Arc<Self>,
        caller: &CallerInfo,
        conv: &Conversation,
        broker: AskBroker,
        purpose: String,
    ) -> Result<Reply> {
        if broker.matches.len() != 1 || !broker.refs.is_empty() {
            bail!("a fuzzy ask takes one match and no exact references");
        }
        let destination = clean_text(&broker.destination, 160, "local broker");
        let carried = clean_text(&broker.carried, 64, "Bearer header");
        let command = clean_text(&broker.command, 160, "command");
        let purpose = clean_text(&purpose, MAX_PURPOSE_CHARS, "");
        let caller_name = caller_display(caller);

        let AskTargetSpec::Fuzzy {
            query,
            destination_host,
            kind_hint,
            field_hint,
        } = &broker.matches[0]
        else {
            bail!("matches requires a fuzzy target");
        };
        let clean_query = clean_text(query, 140, "");
        if clean_query.is_empty() {
            bail!("fuzzy match query cannot be empty");
        }
        let clean_host = deadbolt_core::site::url_host(&destination)
            .ok_or_else(|| anyhow!("invalid broker destination"))?;
        if destination_host != &clean_host {
            bail!("fuzzy destination host does not match the broker route");
        }
        let spec = AskTargetSpec::Fuzzy {
            query: clean_query.clone(),
            destination_host: clean_host,
            kind_hint: kind_hint
                .as_ref()
                .map(|k| clean_text(k, 64, ""))
                .filter(|k| !k.is_empty()),
            field_hint: field_hint
                .as_ref()
                .map(|f| clean_text(f, 128, ""))
                .filter(|f| !f.is_empty()),
        };
        let specs = vec![spec];

        let mut scope_hasher = blake3::Hasher::new();
        scope_hasher.update(b"fuzzy\0");
        scope_hasher.update(destination.as_bytes());
        scope_hasher.update(b"\0");
        scope_hasher.update(carried.as_bytes());
        scope_hasher.update(b"\0");
        scope_hasher.update(&serde_json::to_vec(&specs)?);
        if let Some(v) = &broker.vault {
            scope_hasher.update(b"\0");
            scope_hasher.update(v.as_bytes());
        }
        let scope = scope_hasher.finalize().to_hex().to_string();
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
        if let Ok(epoch) = self.with(|s| Ok(s.epoch))
            && let Some(leased) = self.ask.leased_targets(&key, epoch, now)
        {
            let refs: Vec<Reference> = leased
                .iter()
                .map(|t| Reference {
                    vault: Some(t.vault.clone()),
                    item: t.item_id.clone(),
                    field: t.field.clone(),
                })
                .collect();
            if let Ok(fresh) = self.resolve_verified(&refs, Some(&leased)) {
                return Ok(Reply::Asked {
                    secrets: fresh.secrets,
                    auto_approved: false,
                });
            }
        }

        let vault_hint = match &broker.vault {
            Some(v) => match self.with(|s| s.resolve(Some(v))) {
                Ok(id) => Some(id),
                Err(e) if crate::client::code(&e) == Some(ErrorCode::Locked) => None,
                Err(e) => return Err(e),
            },
            None => None,
        };
        let allowed = vault_hint.map(|id| vec![id]);
        let candidates = match self.candidates_in(&specs, allowed.as_deref()) {
            Ok(c) => Some(c),
            Err(e) if crate::client::code(&e) == Some(ErrorCode::Locked) => None,
            Err(e) => return Err(e),
        };

        let (id, mut rx, leader) = self.ask.enter(key.clone(), candidates.is_none(), None)?;
        let _guard = AskGuard {
            daemon: &self,
            id: id.clone(),
        };

        if leader {
            let fanned_out = self
                .fanout_ask(
                    &id,
                    vault_hint,
                    specs.clone(),
                    &destination,
                    &carried,
                    &command,
                    &caller_name,
                    &purpose,
                )
                .await;

            let local_candidates = candidates.unwrap_or_default();
            if local_candidates.is_empty() && !fanned_out {
                // Zero item names, candidate counts or vault names leak in the error.
                return Err(fail(
                    ErrorCode::InteractionRequired,
                    "no matching credential approved; check Deadbolt and try again",
                ));
            }
            if !local_candidates.is_empty() {
                self.ask.offer_candidates(&id, local_candidates.clone());
                let prompt = AskPrompt {
                    id: id.clone(),
                    origin_device: None,
                    remote: false,
                    candidates: local_candidates,
                    requires_uv: false,
                    caller: caller_name,
                    purpose,
                    service: "Choose credential".into(),
                    vault: String::new(),
                    destination,
                    carried,
                    command,
                    expires_secs: ASK_TIMEOUT.as_secs() as u32,
                };
                let mut delivered = self.watchers.send_ask(prompt.clone());
                if !delivered && !cfg!(test) {
                    if self.watchers.try_reserve_app_start() {
                        crate::app::spawn_ask_host();
                    }
                    if self.watchers.wait_for_app(APP_ATTACH_WAIT).await {
                        delivered = self.watchers.send_ask(prompt);
                    }
                }
                if !delivered && !fanned_out {
                    return Err(fail(
                        ErrorCode::InteractionRequired,
                        "Deadbolt's desktop app isn't running to select a credential; open Deadbolt and retry",
                    ));
                }
            }
        }

        let deadline = Instant::now() + ASK_TIMEOUT;
        let mut stopping = self.stopping.subscribe();
        let settled = loop {
            if let Some(settled) = rx.borrow_and_update().clone() {
                break settled;
            }
            tokio::select! {
                res = rx.changed() => if res.is_err() { break Settled::CANCELLED; },
                () = conv.closed() => return Err(fail(ErrorCode::Cancelled, "caller disconnected")),
                _ = stopping.wait_for(|s| *s) => break Settled::CANCELLED,
                () = tokio::time::sleep_until(deadline) => break Settled::CANCELLED,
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
        match settled.outcome {
            Outcome::Decided(AskDecision::AllowOnce | AskDecision::AllowSession) => {
                if settled.chosen.len() != 1 {
                    return Err(fail(ErrorCode::Cancelled, "no credential selected"));
                }
                let info = self.resolve_chosen(&settled.chosen, allowed.as_deref())?;
                if settled.outcome == Outcome::Decided(AskDecision::AllowSession) {
                    self.ask
                        .grant_lease(key, info.session_epoch, info.targets, Instant::now());
                }
                Ok(Reply::Asked {
                    secrets: info.secrets,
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
            _ => Err(fail(
                ErrorCode::Cancelled,
                "approval cancelled or timed out",
            )),
        }
    }
}
