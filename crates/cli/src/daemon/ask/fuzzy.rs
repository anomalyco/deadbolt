//! Candidate metadata never enters a caller reply. Only app-authenticated
//! watchers see it; selection is checked against the exact offered identities.
use super::*;
use deadbolt_core::{
    FieldType, VaultId,
    approve::{CandidateSummary, is_unsafe_display_char, rank_candidates},
};

impl Daemon {
    /// Collects and ranks up to 5 candidates per fuzzy spec inside `allowed_vaults`
    /// (`None` means all unlocked held vaults on this device).
    pub(super) fn candidates_in(
        &self,
        specs: &[AskTargetSpec],
        allowed_vaults: Option<&[VaultId]>,
    ) -> Result<Vec<AskCandidate>> {
        if specs.len() != 1 {
            bail!("fuzzy candidate selection supports exactly one target spec");
        }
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

            let AskTargetSpec::Fuzzy {
                query, field_hint, ..
            } = &specs[0]
            else {
                bail!("expected fuzzy target spec");
            };
            let mut out = Vec::new();
            for ranked in rank_candidates(&specs[0], &summaries, 5) {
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
                        spec: 0,
                        vault: c.vault.to_string(),
                        item_id: c.item.to_string(),
                        field,
                    },
                    title: clean_text(&c.title, 80, "credential"),
                    vault_name: clean_text(s.vault(&c.vault).name(), 80, ""),
                    query: clean_text(query, 140, ""),
                });
            }
            Ok(out)
        })
    }

    pub(super) fn resolve_chosen_in_session(
        s: &super::super::session::Session,
        config: &Config,
        chosen: &[ChosenTarget],
        allowed_vaults: Option<&[VaultId]>,
    ) -> Result<ResolvedBroker> {
        if let Some(allowed) = allowed_vaults {
            for c in chosen {
                let vid = s.resolve(Some(&c.vault))?;
                if !allowed.contains(&vid) {
                    return Err(fail(
                        ErrorCode::Forbidden,
                        "selected vault is not shared with the requesting device",
                    ));
                }
            }
        }
        let refs: Vec<_> = chosen
            .iter()
            .map(|c| Reference {
                vault: Some(c.vault.clone()),
                item: c.item_id.clone(),
                field: c.field.clone(),
            })
            .collect();
        let resolved = Self::inspect_broker_refs_in(s, config, &refs).map_err(|_| {
            fail(
                ErrorCode::Cancelled,
                "selected credential changed; ask again",
            )
        })?;
        for (c, (_, t)) in chosen.iter().zip(&resolved.pairs) {
            if t.item_id != c.item_id || t.field != c.field {
                return Err(fail(
                    ErrorCode::Cancelled,
                    "selected credential changed; ask again",
                ));
            }
        }
        Ok(resolved)
    }

    pub(super) fn resolve_chosen(
        &self,
        chosen: &[ChosenTarget],
        allowed_vaults: Option<&[VaultId]>,
    ) -> Result<ResolvedBroker> {
        let config = Config::load(&self.paths.config).unwrap_or_default();
        self.with(|s| Self::resolve_chosen_in_session(s, &config, chosen, allowed_vaults))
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
        let (dests, canonical_dest) = validate_broker_input(
            &[],
            &broker.destination,
            &broker.carried,
            &broker.command,
            &purpose,
            broker.vault.as_deref(),
        )?;
        if dests.len() != 1 {
            bail!("a fuzzy ask takes a single destination");
        }
        let AskTargetSpec::Fuzzy {
            query,
            destination_host,
            kind_hint,
            field_hint,
        } = &broker.matches[0]
        else {
            bail!("matches requires a fuzzy target");
        };
        let trimmed_query = query.trim().to_string();
        if trimmed_query.is_empty()
            || trimmed_query.len() > 512
            || trimmed_query.chars().any(is_unsafe_display_char)
        {
            bail!("invalid or oversized fuzzy match query");
        }
        if destination_host != &dests[0].host {
            bail!("fuzzy destination host does not match the broker route");
        }
        if kind_hint.as_ref().is_some_and(|k| {
            k.trim().is_empty() || k.len() > 64 || k.chars().any(is_unsafe_display_char)
        }) || field_hint.as_ref().is_some_and(|f| {
            f.trim().is_empty() || f.len() > 128 || f.chars().any(is_unsafe_display_char)
        }) {
            bail!("invalid fuzzy hint");
        }

        let spec = AskTargetSpec::Fuzzy {
            query: trimmed_query,
            destination_host: dests[0].host.clone(),
            kind_hint: kind_hint.clone(),
            field_hint: field_hint.clone(),
        };
        let specs = vec![spec];

        // Hash the FULL untruncated validated inputs so distinct queries or
        // destinations never collide in lease or deny-cooldown scope!
        let mut scope_hasher = blake3::Hasher::new();
        scope_hasher.update(b"fuzzy\0");
        scope_hasher.update(canonical_dest.as_bytes());
        scope_hasher.update(b"\0");
        scope_hasher.update(&(broker.carried.len() as u64).to_le_bytes());
        scope_hasher.update(broker.carried.as_bytes());
        scope_hasher.update(&serde_json::to_vec(&specs)?);
        if let Some(v) = &broker.vault {
            scope_hasher.update(b"\0");
            scope_hasher.update(v.trim().as_bytes());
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
            let pairs: Vec<(Reference, ResolvedTarget)> = leased
                .iter()
                .map(|t| {
                    (
                        Reference {
                            vault: Some(t.vault.to_string()),
                            item: t.item_id.clone(),
                            field: t.field.clone(),
                        },
                        t.clone(),
                    )
                })
                .collect();
            let refs: Vec<Reference> = pairs.iter().map(|(r, _)| r.clone()).collect();
            if let Ok(fresh) = self.resolve_verified(&refs, Some(&pairs)) {
                return Ok(Reply::Asked {
                    secrets: fresh.secrets,
                    auto_approved: false,
                });
            }
        }

        let vault_hint = match &broker.vault {
            Some(v) => match self.with(|s| s.resolve(Some(v.trim()))) {
                Ok(id) => Some(id),
                Err(e) if crate::client::code(&e) == Some(ErrorCode::Locked) => None,
                Err(e) => return Err(scrub_pre_approval_error(e)),
            },
            None => None,
        };
        let allowed = vault_hint.map(|id| vec![id]);
        let candidates = match self.candidates_in(&specs, allowed.as_deref()) {
            Ok(c) => Some(c),
            Err(e) if crate::client::code(&e) == Some(ErrorCode::Locked) => None,
            Err(e) => return Err(scrub_pre_approval_error(e)),
        };

        let (id, mut rx, leader) = self.ask.enter(key.clone(), candidates.is_none(), None)?;
        let _guard = AskGuard {
            daemon: &self,
            id: id.clone(),
        };
        let caller_name = caller_display(caller);

        if leader {
            let fanned_out = self
                .fanout_ask(
                    &id,
                    vault_hint,
                    specs.clone(),
                    &canonical_dest,
                    &broker.carried,
                    &broker.command,
                    &caller_name,
                    &purpose,
                )
                .await;

            let local_candidates = candidates.unwrap_or_default();
            if local_candidates.is_empty() && !fanned_out {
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
                    purpose: clean_text(&purpose, MAX_PURPOSE_CHARS, ""),
                    service: "Choose credential".into(),
                    fields: Vec::new(),
                    items: Vec::new(),
                    vault: String::new(),
                    destination: clean_text(&canonical_dest, 160, "api"),
                    carried: clean_text(&broker.carried, 64, "Bearer header"),
                    command: clean_text(&broker.command, 160, "command"),
                    expires_secs: ASK_TIMEOUT.as_secs() as u32,
                };
                let delivered = self.deliver_prompt_to_app(prompt).await;
                if !delivered && !fanned_out {
                    return Err(fail(
                        ErrorCode::InteractionRequired,
                        "Deadbolt's desktop app isn't running to select a credential; open Deadbolt and retry",
                    ));
                }
            }
        }

        type NoUnlockFn = fn(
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
        );
        let settled = self
            .wait_for_settlement::<NoUnlockFn>(conv, &id, &mut rx, None)
            .await?;

        if let Some(reply) = self.finish_remote_or_denied(&settled, &key, &scope, None)? {
            return Ok(reply);
        }
        if settled.chosen.len() != 1 {
            return Err(fail(ErrorCode::Cancelled, "no credential selected"));
        }
        let info = self.resolve_chosen(&settled.chosen, allowed.as_deref())?;
        if settled.outcome == Outcome::Decided(AskDecision::AllowSession) {
            self.ask.grant_lease(
                key,
                info.session_epoch,
                info.canonical_targets,
                Instant::now(),
            );
        }
        Ok(Reply::Asked {
            secrets: info.secrets,
            auto_approved: false,
        })
    }
}
