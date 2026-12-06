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

            let AskTargetSpec::Fuzzy { field_hint, .. } = &specs[0] else {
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
                        vault: c.vault.to_string(),
                        item_id: c.item.to_string(),
                        field,
                    },
                    title: clean_text(&c.title, 80, "credential"),
                    vault_name: clean_text(s.vault(&c.vault).name(), 80, ""),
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
        if destination_host != &dests[0].host {
            bail!("fuzzy destination host does not match the broker route");
        }
        let spec = AskTargetSpec::Fuzzy {
            query: query.trim().to_string(),
            destination_host: dests[0].host.clone(),
            kind_hint: kind_hint.clone(),
            field_hint: field_hint.clone(),
        };
        if spec.validate().is_err() {
            bail!("invalid or oversized fuzzy match");
        }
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
        self.ask.ensure_not_cooling(&scope)?;
        let now = Instant::now();
        if let Ok(epoch) = self.with(|s| Ok(s.epoch))
            && let Some(leased) = self.ask.leased_targets(&key, epoch, now)
        {
            let pairs: Vec<(Reference, ResolvedTarget)> = leased
                .iter()
                .map(|t| {
                    let r = Reference {
                        vault: Some(t.vault.to_string()),
                        item: t.item_id.clone(),
                        field: t.field.clone(),
                    };
                    (r, t.clone())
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
        let card = Card::new(
            &id,
            &caller_name,
            &purpose,
            &canonical_dest,
            &broker.carried,
            &broker.command,
        );
        let fanout = Fanout {
            specs,
            destination: canonical_dest,
            carried: broker.carried,
            command: broker.command,
            caller: caller_name,
            purpose,
        };

        if leader {
            let fanned_out = self.fanout_ask(&id, vault_hint, &fanout).await;
            let local = candidates.unwrap_or_default();
            if local.is_empty() && !fanned_out {
                return Err(fail(
                    ErrorCode::InteractionRequired,
                    "no matching credential approved; check Deadbolt and try again",
                ));
            }
            if !local.is_empty() {
                self.ask.offer_candidates(&id, local.clone());
                if !self.deliver_prompt_to_app(card.choose(local)).await && !fanned_out {
                    return Err(fail(
                        ErrorCode::InteractionRequired,
                        "Deadbolt's desktop app isn't running to select a credential; open Deadbolt and retry",
                    ));
                }
            }
        }

        let settled = self.wait_for_settlement(conv, &id, &mut rx, None).await?;
        self.finish_local(&settled, key, &scope, None, |s| {
            if s.chosen.len() != 1 {
                return Err(fail(ErrorCode::Cancelled, "no credential selected"));
            }
            self.resolve_chosen(&s.chosen, allowed.as_deref())
        })
    }
}
