//! Cross-device agent approval inbox (`poll_pending_approvals` & `decide_approval`)
//! built directly on `deadbolt_core::approve` and `deadbolt_remote::approve`.

use std::collections::{BTreeMap, HashMap};

use deadbolt_core::approve::{
    ApprovalRequest, ApprovedGrant, AskTargetSpec, CandidateSummary, DecisionPayload,
    SignedRequest, SignedResponse, mailbox_epoch_key, parse_destinations, rank_candidates,
    sanitize_untrusted_text,
};
use deadbolt_core::totp::Totp;
use deadbolt_core::{FieldType, Item, ItemId, Vault, VaultId};
use deadbolt_engine::Engine;
use deadbolt_remote::approve as mailbox;
use zeroize::Zeroizing;

use crate::remote::{RemoteBackend, load_saved, remote_err};
use crate::types::{
    MobileApprovalCandidate, MobileApprovalChoice, MobileError, MobilePendingApproval, Result,
};

pub(crate) const MAX_CACHED_APPROVALS: usize = 256;
pub(crate) const MAX_INVALIDATED_APPROVALS: usize = 4096;

pub(crate) type ApprovalCacheKey = (VaultId, [u8; 16]);

#[derive(Clone)]
pub(crate) struct CachedApproval {
    pub vault: VaultId,
    pub signed: SignedRequest,
    /// Immutable snapshot of exact `(vault, item_id, field)` targets shown on
    /// first presentation; never overwritten on subsequent polls.
    pub expected_exact: Option<Vec<(VaultId, ItemId, String)>>,
    pub exact_items: Vec<MobileApprovalCandidate>,
    pub offered_candidates: Vec<MobileApprovalCandidate>,
    pub poisoned: bool,
}

/// Session-scoped approval snapshot + irreversible invalidation ledger.
pub(crate) struct ApprovalState {
    pub snapshots: BTreeMap<ApprovalCacheKey, CachedApproval>,
    /// Irreversibly invalidated `(vault, req_id) -> expires_unix` entries
    /// (evicted unexpired snapshots, drifted/poisoned targets, or settled
    /// requests). Never cleared on `Conflict` or re-poll until `expires_unix`.
    pub invalidated: HashMap<ApprovalCacheKey, u64>,
    pub max_snapshots: usize,
    pub max_invalidated: usize,
}

impl Default for ApprovalState {
    fn default() -> Self {
        Self::new()
    }
}

impl ApprovalState {
    pub(crate) fn new() -> Self {
        Self {
            snapshots: BTreeMap::new(),
            invalidated: HashMap::new(),
            max_snapshots: MAX_CACHED_APPROVALS,
            max_invalidated: MAX_INVALIDATED_APPROVALS,
        }
    }

    pub(crate) fn clear(&mut self) {
        self.snapshots.clear();
        self.invalidated.clear();
    }

    pub(crate) fn prune(&mut self, now_unix: u64) {
        self.snapshots
            .retain(|_, c| c.signed.request.expires_unix > now_unix);
        self.invalidated.retain(|_, exp| *exp > now_unix);
    }

    /// Marks `key` irreversibly invalid for `Allow` until `expires_unix`
    /// without ever erasing an existing unexpired invalidation.
    pub(crate) fn mark_invalidated(&mut self, key: ApprovalCacheKey, expires_unix: u64) {
        if let Some(existing_exp) = self.invalidated.get_mut(&key) {
            *existing_exp = (*existing_exp).max(expires_unix);
            self.snapshots.remove(&key);
            return;
        }
        if self.invalidated.len() < self.max_invalidated {
            self.snapshots.remove(&key);
            self.invalidated.insert(key, expires_unix);
        } else if let Some(c) = self.snapshots.get_mut(&key) {
            c.poisoned = true;
        }
    }
}

fn find_item_in_vault<'a>(items: &'a [Item], query: &str) -> Option<&'a Item> {
    let trimmed = query.trim();
    if let Some(id) = ItemId::from_hex(&trimmed.to_ascii_lowercase()) {
        return items.iter().find(|i| i.id == id);
    }
    let exact_title: Vec<&Item> = items
        .iter()
        .filter(|i| deadbolt_core::listing::label(i).eq_ignore_ascii_case(trimmed))
        .collect();
    if let [one] = exact_title.as_slice() {
        return Some(*one);
    }
    if trimmed.len() >= 4 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let low = trimmed.to_ascii_lowercase();
        let pref: Vec<&Item> = items
            .iter()
            .filter(|i| i.id.to_string().starts_with(&low))
            .collect();
        if let [one] = pref.as_slice() {
            return Some(*one);
        }
    }
    None
}

fn secret_for_field(item: &Item, field_name: &str, now_unix: u64) -> Result<Zeroizing<String>> {
    if deadbolt_engine::passkeys::private(item, field_name)
        || deadbolt_engine::ssh_keys::private(item, field_name)
    {
        return Err(MobileError::Forbidden {
            message: format!("field {field_name} cannot be exported to an agent"),
        });
    }
    let field = item
        .fields
        .get(field_name)
        .ok_or_else(|| MobileError::NotFound {
            message: format!("item has no field {field_name}"),
        })?;
    if field.kind == FieldType::File {
        return Err(MobileError::Forbidden {
            message: "file attachments cannot be brokered".into(),
        });
    }
    if field.kind == FieldType::Otp {
        let totp = Totp::parse(&field.value).map_err(|e| MobileError::InvalidInput {
            message: format!("invalid OTP secret: {e}"),
        })?;
        return Ok(Zeroizing::new(totp.code(now_unix)));
    }
    if field.value.is_empty() {
        return Err(MobileError::InvalidInput {
            message: format!("field {field_name} is empty"),
        });
    }
    Ok(Zeroizing::new(field.value.to_string()))
}

struct ExactResolved {
    pairs: Vec<(VaultId, ItemId, String)>,
    shown: Vec<MobileApprovalCandidate>,
    grants: Vec<ApprovedGrant>,
}

fn resolve_exact_specs(
    engine: &Engine,
    shared_vaults: &[VaultId],
    specs: &[AskTargetSpec],
    now_unix: u64,
) -> Result<ExactResolved> {
    let mut pairs = Vec::with_capacity(specs.len());
    let mut shown = Vec::with_capacity(specs.len());
    let mut grants = Vec::with_capacity(specs.len());
    for spec in specs {
        let AskTargetSpec::Exact { vault, item, field } = spec else {
            return Err(MobileError::InvalidInput {
                message: "mixed exact and fuzzy target specs".into(),
            });
        };
        let target_vaults: Vec<VaultId> = match vault {
            Some(v) => {
                let vid = engine.resolve(Some(v)).map_err(MobileError::from_anyhow)?;
                if !shared_vaults.contains(&vid) {
                    return Err(MobileError::Forbidden {
                        message: "requested vault is not shared with origin device".into(),
                    });
                }
                vec![vid]
            }
            None => shared_vaults.to_vec(),
        };
        let mut matches = Vec::new();
        for vid in target_vaults {
            let v = engine.vault(&vid);
            let live: Vec<Item> = v
                .items_without_files()
                .into_iter()
                .filter(|i| !i.deleted)
                .collect();
            if let Some(found) = find_item_in_vault(&live, item)
                && let Ok(secret) = secret_for_field(found, field, now_unix)
            {
                matches.push((
                    vid,
                    v.name().to_owned(),
                    found.id,
                    deadbolt_core::listing::label(found),
                    secret,
                ));
            }
        }
        let [(vid, vname, iid, title, secret)] = matches.as_slice() else {
            return Err(MobileError::NotFound {
                message: "requested item not found or ambiguous across shared vaults".into(),
            });
        };
        let clean_title = sanitize_untrusted_text(title, 256);
        let clean_title = if clean_title.is_empty() {
            "credential".into()
        } else {
            clean_title
        };
        pairs.push((*vid, *iid, field.clone()));
        shown.push(MobileApprovalCandidate {
            vault_id: vid.to_string(),
            vault_name: sanitize_untrusted_text(vname, 80),
            item_id: iid.to_string(),
            field: field.clone(),
            title: clean_title.clone(),
            query: String::new(),
        });
        grants.push(ApprovedGrant {
            vault: *vid,
            item: *iid,
            field: field.clone(),
            title: clean_title,
            secret: secret.clone(),
        });
    }
    Ok(ExactResolved {
        pairs,
        shown,
        grants,
    })
}

fn rank_fuzzy_in_shared(
    engine: &Engine,
    shared_vaults: &[VaultId],
    spec: &AskTargetSpec,
) -> Result<Vec<MobileApprovalCandidate>> {
    let AskTargetSpec::Fuzzy {
        query, field_hint, ..
    } = spec
    else {
        return Err(MobileError::InvalidInput {
            message: "expected fuzzy target spec".into(),
        });
    };
    let mut summaries = Vec::new();
    for &vid in shared_vaults {
        let v = engine.vault(&vid);
        for item in v.items_without_files().into_iter().filter(|i| !i.deleted) {
            let fields: Vec<String> = item
                .fields
                .iter()
                .filter(|(n, f)| {
                    !deadbolt_engine::passkeys::private(&item, n)
                        && !deadbolt_engine::ssh_keys::private(&item, n)
                        && matches!(f.kind, FieldType::Secret | FieldType::Text | FieldType::Otp)
                        && !f.value.is_empty()
                })
                .filter(|(_, f)| item.kind != "login" || f.kind != FieldType::Text)
                .map(|(n, _)| n.clone())
                .collect();
            let secret_fields: Vec<String> = item
                .fields
                .iter()
                .filter(|(n, f)| {
                    !deadbolt_engine::passkeys::private(&item, n)
                        && !deadbolt_engine::ssh_keys::private(&item, n)
                        && f.kind == FieldType::Secret
                        && !f.value.is_empty()
                })
                .map(|(n, _)| n.clone())
                .collect();
            let offered = if secret_fields.is_empty() {
                fields
            } else {
                secret_fields
            };
            if offered.is_empty() {
                continue;
            }
            summaries.push(CandidateSummary {
                vault: vid,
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
                field_names: offered,
            });
        }
    }

    let mut out = Vec::new();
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
        let title = sanitize_untrusted_text(&c.title, 80);
        out.push(MobileApprovalCandidate {
            vault_id: c.vault.to_string(),
            vault_name: sanitize_untrusted_text(engine.vault(&c.vault).name(), 80),
            item_id: c.item.to_string(),
            field,
            title: if title.is_empty() {
                "credential".into()
            } else {
                title
            },
            query: sanitize_untrusted_text(query, 140),
        });
    }
    Ok(out)
}

fn shared_vaults_for(
    engine: &Engine,
    req: &ApprovalRequest,
    source_vault: VaultId,
) -> Vec<VaultId> {
    engine
        .vaults
        .values()
        .filter(|v| {
            v.id() == source_vault
                && v.is_member(&engine.id)
                && v.is_member(&req.origin_device)
                && req.vault_hint.is_none_or(|vh| vh == v.id())
        })
        .map(Vault::id)
        .collect()
}

pub(crate) async fn poll_pending(
    engine: &Engine,
    state: &mut ApprovalState,
    now_unix: u64,
) -> Result<Vec<MobilePendingApproval>> {
    state.prune(now_unix);
    let me = engine.id;
    let mut pending = Vec::new();

    for (&vid, vault) in &engine.vaults {
        if !vault.is_member(&me) {
            continue;
        }
        let Some(epoch_key) = mailbox_epoch_key(vault) else {
            continue;
        };
        let Some(saved) = load_saved(engine.store(), &vid)? else {
            continue;
        };
        let remote = RemoteBackend::open(&saved.remote)?;
        let now_ms = now_unix.saturating_mul(1000);
        let ids = mailbox::list_pending_requests(&remote, vid, now_ms)
            .await
            .map_err(|e| MobileError::Network {
                message: e.to_string(),
            })?;
        drop(mailbox::gc_expired(&remote, vid, now_ms, mailbox::DEFAULT_GC_TTL_MS).await);

        for req_id in ids.into_iter().take(16) {
            let key = (vid, req_id);
            if state.invalidated.contains_key(&key) {
                continue;
            }
            let Ok(Some(signed)) =
                mailbox::get_request(&remote, vid, &epoch_key, req_id, now_unix).await
            else {
                continue;
            };
            let Ok(req) = signed.verify(now_unix) else {
                continue;
            };
            if req.origin_device == me {
                continue;
            }
            let shared = shared_vaults_for(engine, req, vid);
            if shared.is_empty() {
                continue;
            }
            if let Ok(responders) = mailbox::list_responses(&remote, vid, req.req_id).await
                && responders.contains(&me)
            {
                state.mark_invalidated(key, req.expires_unix);
                continue;
            }
            let Ok(dests) = parse_destinations(&req.destination) else {
                continue;
            };
            let canonical_dest = dests
                .iter()
                .map(|d| d.canonical.as_str())
                .collect::<Vec<_>>()
                .join(", ");

            let is_fuzzy = req
                .specs
                .iter()
                .all(|s| matches!(s, AskTargetSpec::Fuzzy { .. }));
            let (live_exact, live_shown, live_cands) = if is_fuzzy {
                if req.specs.len() != 1 {
                    continue;
                }
                let Ok(cands) = rank_fuzzy_in_shared(engine, &shared, &req.specs[0]) else {
                    if let Some(existing) = state.snapshots.get(&key) {
                        let exp = existing.signed.request.expires_unix.max(req.expires_unix);
                        state.mark_invalidated(key, exp);
                    }
                    continue;
                };
                if cands.is_empty() {
                    if let Some(existing) = state.snapshots.get(&key) {
                        let exp = existing.signed.request.expires_unix.max(req.expires_unix);
                        state.mark_invalidated(key, exp);
                    }
                    continue;
                }
                (None, Vec::new(), cands)
            } else {
                let Ok(exact) = resolve_exact_specs(engine, &shared, &req.specs, now_unix) else {
                    if let Some(existing) = state.snapshots.get(&key) {
                        let exp = existing.signed.request.expires_unix.max(req.expires_unix);
                        state.mark_invalidated(key, exp);
                    }
                    continue;
                };
                (Some(exact.pairs), exact.shown, Vec::new())
            };

            let (exact_items, candidates) = if let Some(existing) = state.snapshots.get(&key) {
                let drifted = existing.signed != signed
                    || existing.expected_exact != live_exact
                    || (!is_fuzzy && existing.exact_items != live_shown)
                    || (is_fuzzy && existing.offered_candidates != live_cands);
                if drifted || existing.poisoned {
                    let exp = existing.signed.request.expires_unix.max(req.expires_unix);
                    state.mark_invalidated(key, exp);
                    continue;
                }
                (
                    existing.exact_items.clone(),
                    existing.offered_candidates.clone(),
                )
            } else {
                if state.snapshots.len() >= state.max_snapshots {
                    if state.invalidated.len() >= state.max_invalidated {
                        continue;
                    }
                    let Some((&oldest_key, oldest_val)) = state.snapshots.iter().next() else {
                        continue;
                    };
                    let oldest_exp = oldest_val.signed.request.expires_unix;
                    state.snapshots.remove(&oldest_key);
                    state.invalidated.insert(oldest_key, oldest_exp);
                }
                state.snapshots.insert(
                    key,
                    CachedApproval {
                        vault: vid,
                        signed: signed.clone(),
                        expected_exact: live_exact,
                        exact_items: live_shown.clone(),
                        offered_candidates: live_cands.clone(),
                        poisoned: false,
                    },
                );
                (live_shown, live_cands)
            };

            let hex_id = deadbolt_core::hex(&req.req_id);
            let origin_info = engine.device_info(&req.origin_device, &Default::default());
            let raw_origin = origin_info
                .name
                .unwrap_or_else(|| req.origin_device.to_string()[..8].to_string());
            let origin_name = sanitize_untrusted_text(&raw_origin, 48);

            pending.push(MobilePendingApproval {
                req_id: hex_id,
                vault_id: vid.to_string(),
                vault_name: sanitize_untrusted_text(vault.name(), 80),
                origin_device_id: req.origin_device.to_string(),
                origin_device_name: if origin_name.is_empty() {
                    req.origin_device.to_string()[..8].to_string()
                } else {
                    origin_name
                },
                caller: sanitize_untrusted_text(&req.caller, 64),
                destination: sanitize_untrusted_text(&canonical_dest, 160),
                carried: sanitize_untrusted_text(&req.carried, 64),
                command: sanitize_untrusted_text(&req.command, 160),
                purpose: sanitize_untrusted_text(&req.purpose, 240),
                is_fuzzy,
                candidates,
                exact_items,
                issued_unix: req.issued_unix,
                expires_unix: req.expires_unix,
            });
        }
    }
    pending.sort_by_key(|p| (p.issued_unix, p.req_id.clone()));
    Ok(pending)
}

pub(crate) struct DecideInput<'a> {
    pub req_id_hex: &'a str,
    pub allow: bool,
    pub allow_session: bool,
    pub chosen: &'a [MobileApprovalChoice],
    pub uv_verified: bool,
    pub now_unix: u64,
}

pub(crate) async fn decide(
    engine: &Engine,
    state: &mut ApprovalState,
    input: DecideInput<'_>,
) -> Result<()> {
    let DecideInput {
        req_id_hex,
        allow,
        allow_session,
        chosen,
        uv_verified,
        now_unix,
    } = input;
    if allow && !uv_verified {
        return Err(MobileError::VerificationRequired);
    }
    let clean_hex = req_id_hex.trim().to_ascii_lowercase();
    let req_id: [u8; 16] =
        deadbolt_engine::unhex(&clean_hex).map_err(|_| MobileError::InvalidInput {
            message: "approval req_id must be 32 hex digits".into(),
        })?;

    state.prune(now_unix);

    if allow && state.invalidated.keys().any(|(_, id)| *id == req_id) {
        return Err(MobileError::Conflict {
            message: "credential changed while awaiting approval; ask again".into(),
        });
    }

    let cached_matches: Vec<(ApprovalCacheKey, CachedApproval)> = state
        .snapshots
        .iter()
        .filter(|((_, id), _)| *id == req_id)
        .map(|(k, v)| (*k, v.clone()))
        .collect();

    if cached_matches.len() > 1 {
        for (k, c) in &cached_matches {
            state.mark_invalidated(*k, c.signed.request.expires_unix);
        }
        return Err(MobileError::Conflict {
            message: "ambiguous approval request across multiple vaults".into(),
        });
    }

    let (cache_key, entry) = match cached_matches.into_iter().next() {
        Some((k, c)) => {
            if allow && c.poisoned {
                state.mark_invalidated(k, c.signed.request.expires_unix);
                return Err(MobileError::Conflict {
                    message: "credential changed while awaiting approval; ask again".into(),
                });
            }
            (Some(k), c)
        }
        None if !allow => (None, fetch_for_deny(engine, req_id, now_unix).await?),
        None => {
            return Err(MobileError::Conflict {
                message:
                    "approval request was not presented or its snapshot expired; refresh pending approvals"
                        .into(),
            });
        }
    };

    let entry_exp = entry.signed.request.expires_unix;
    let req = entry.signed.verify(now_unix).map_err(|e| match e {
        deadbolt_core::approve::ApprovalError::Expired => MobileError::Expired {
            message: "approval request has expired".into(),
        },
        other => MobileError::Forbidden {
            message: other.to_string(),
        },
    })?;
    if req.origin_device == engine.id {
        return Err(MobileError::Forbidden {
            message: "a device cannot approve its own request".into(),
        });
    }
    let shared = shared_vaults_for(engine, req, entry.vault);
    if shared.is_empty() {
        if let Some(k) = cache_key {
            state.mark_invalidated(k, entry_exp);
        }
        return Err(MobileError::Forbidden {
            message: "requesting device is no longer an active vault member".into(),
        });
    }

    let saved = load_saved(engine.store(), &entry.vault)?.ok_or_else(|| MobileError::NotFound {
        message: "vault has no configured remote mailbox".into(),
    })?;
    let remote = RemoteBackend::open(&saved.remote)?;
    let epoch_key =
        mailbox_epoch_key(engine.vault(&entry.vault)).ok_or_else(|| MobileError::Forbidden {
            message: "vault has no unambiguous clean-tip epoch".into(),
        })?;
    if mailbox::get_request(&remote, entry.vault, &epoch_key, req_id, now_unix)
        .await
        .map_err(|e| match e {
            mailbox::MailboxError::Approval(deadbolt_core::approve::ApprovalError::Expired) => {
                MobileError::Expired {
                    message: "approval request has expired".into(),
                }
            }
            mailbox::MailboxError::Remote(r) => remote_err(r),
            other => MobileError::Forbidden {
                message: other.to_string(),
            },
        })?
        .is_none()
    {
        if let Some(k) = cache_key {
            state.mark_invalidated(k, entry_exp);
        }
        return Err(MobileError::Expired {
            message: "approval request was withdrawn or already settled".into(),
        });
    }

    let payload = if !allow {
        DecisionPayload::Deny
    } else if req
        .specs
        .iter()
        .all(|s| matches!(s, AskTargetSpec::Fuzzy { .. }))
    {
        let [choice] = chosen else {
            return Err(MobileError::InvalidInput {
                message: "fuzzy approval requires selecting one candidate".into(),
            });
        };
        if entry.offered_candidates.is_empty()
            || !entry.offered_candidates.iter().any(|c| {
                c.vault_id == choice.vault_id
                    && c.item_id == choice.item_id
                    && c.field == choice.field
            })
        {
            return Err(MobileError::Forbidden {
                message: "selected credential was not among the offered candidates".into(),
            });
        }
        let vid = VaultId::from_hex(&choice.vault_id).ok_or_else(|| MobileError::InvalidInput {
            message: "invalid candidate vault id".into(),
        })?;
        if !shared.contains(&vid) {
            return Err(MobileError::Forbidden {
                message: "selected vault is not shared with origin device".into(),
            });
        }
        let iid = ItemId::from_hex(&choice.item_id).ok_or_else(|| MobileError::InvalidInput {
            message: "invalid candidate item id".into(),
        })?;
        let v = engine.vault(&vid);
        let Some(item) = v.item_without_files(&iid).filter(|i| !i.deleted) else {
            if let Some(k) = cache_key {
                state.mark_invalidated(k, entry_exp);
            }
            return Err(MobileError::NotFound {
                message: "selected item is no longer available".into(),
            });
        };
        let secret = match secret_for_field(&item, &choice.field, now_unix) {
            Ok(sec) => sec,
            Err(err) => {
                if let Some(k) = cache_key {
                    state.mark_invalidated(k, entry_exp);
                }
                return Err(err);
            }
        };
        let title = sanitize_untrusted_text(&deadbolt_core::listing::label(&item), 256);
        DecisionPayload::Allow {
            lease: allow_session,
            grants: vec![ApprovedGrant {
                vault: vid,
                item: iid,
                field: choice.field.clone(),
                title: if title.is_empty() {
                    "credential".into()
                } else {
                    title
                },
                secret,
            }],
        }
    } else {
        let Some(expected) = &entry.expected_exact else {
            if let Some(k) = cache_key {
                state.mark_invalidated(k, entry_exp);
            }
            return Err(MobileError::Conflict {
                message: "missing exact approval snapshot; ask again".into(),
            });
        };
        let exact = match resolve_exact_specs(engine, &shared, &req.specs, now_unix) {
            Ok(ex) => ex,
            Err(err) => {
                if let Some(k) = cache_key {
                    state.mark_invalidated(k, entry_exp);
                }
                return Err(err);
            }
        };
        if expected != &exact.pairs {
            if let Some(k) = cache_key {
                state.mark_invalidated(k, entry_exp);
            }
            return Err(MobileError::Conflict {
                message: "credential changed while awaiting approval; ask again".into(),
            });
        }
        DecisionPayload::Allow {
            lease: allow_session,
            grants: exact.grants,
        }
    };

    let signed_resp = SignedResponse::seal(req, &payload, engine.keys().sign_key(), now_unix)
        .map_err(|e| MobileError::InvalidInput {
            message: e.to_string(),
        })?;
    mailbox::put_response(&remote, entry.vault, req, &signed_resp, now_unix)
        .await
        .map_err(|e| match e {
            mailbox::MailboxError::Exists => MobileError::Conflict {
                message: "approval decision was already submitted".into(),
            },
            mailbox::MailboxError::Remote(r) => remote_err(r),
            other => MobileError::InvalidInput {
                message: other.to_string(),
            },
        })?;
    state.mark_invalidated((entry.vault, req.req_id), entry_exp);
    Ok(())
}

async fn fetch_for_deny(
    engine: &Engine,
    req_id: [u8; 16],
    now_unix: u64,
) -> Result<CachedApproval> {
    let mut found = Vec::new();
    for (&vid, vault) in &engine.vaults {
        if !vault.is_member(&engine.id) {
            continue;
        }
        let Some(epoch_key) = mailbox_epoch_key(vault) else {
            continue;
        };
        let Some(saved) = load_saved(engine.store(), &vid)? else {
            continue;
        };
        let remote = RemoteBackend::open(&saved.remote)?;
        if let Ok(Some(signed)) =
            mailbox::get_request(&remote, vid, &epoch_key, req_id, now_unix).await
            && let Ok(req) = signed.verify(now_unix)
            && !shared_vaults_for(engine, req, vid).is_empty()
        {
            found.push(CachedApproval {
                vault: vid,
                signed,
                expected_exact: None,
                exact_items: Vec::new(),
                offered_candidates: Vec::new(),
                poisoned: true,
            });
        }
    }
    match found.len() {
        1 => Ok(found.remove(0)),
        0 => Err(MobileError::NotFound {
            message: "approval request not found or expired".into(),
        }),
        _ => Err(MobileError::Conflict {
            message: "ambiguous approval request across multiple vaults".into(),
        }),
    }
}
