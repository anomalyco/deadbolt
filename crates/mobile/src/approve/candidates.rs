//! Candidate matching, fuzzy ranking, and secret extraction for mobile approvals.

use deadbolt_core::approve::{
    ApprovalRequest, ApprovedGrant, AskTargetSpec, CandidateSummary, rank_candidates,
    sanitize_untrusted_text,
};
use deadbolt_core::{FieldType, Item, ItemId, Vault, VaultId};
use deadbolt_engine::Engine;
use zeroize::Zeroizing;

use crate::types::{MobileApprovalCandidate, MobileError, Result};
pub(super) fn non_empty_title(raw: &str, limit: usize) -> String {
    let clean = sanitize_untrusted_text(raw, limit);
    if clean.is_empty() {
        "credential".into()
    } else {
        clean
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

pub(super) fn secret_for_field(item: &Item, field_name: &str) -> Result<Zeroizing<String>> {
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
        return Err(MobileError::Forbidden {
            message: "one-time password codes cannot be brokered".into(),
        });
    }
    if field.value.is_empty() {
        return Err(MobileError::InvalidInput {
            message: format!("field {field_name} is empty"),
        });
    }
    Ok(Zeroizing::new(field.value.to_string()))
}

pub(super) struct ExactResolved {
    pub pairs: Vec<(VaultId, ItemId, String)>,
    pub shown: Vec<MobileApprovalCandidate>,
    pub grants: Vec<ApprovedGrant>,
}

pub(super) fn resolve_exact_specs(
    engine: &Engine,
    shared_vaults: &[VaultId],
    specs: &[AskTargetSpec],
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
                && let Ok(secret) = secret_for_field(found, field)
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
        let clean_title = non_empty_title(title, 256);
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

pub(super) fn rank_fuzzy_in_shared(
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
            let mut secret_fields = Vec::new();
            let mut text_fields = Vec::new();
            for (n, f) in &item.fields {
                if deadbolt_engine::passkeys::private(&item, n)
                    || deadbolt_engine::ssh_keys::private(&item, n)
                    || f.value.is_empty()
                {
                    continue;
                }
                match f.kind {
                    FieldType::Secret => secret_fields.push(n.clone()),
                    FieldType::Text
                        if !matches!(item.kind.as_str(), "login" | "ssh" | "passkey") =>
                    {
                        text_fields.push(n.clone())
                    }
                    _ => {}
                }
            }
            let offered = if secret_fields.is_empty() {
                text_fields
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
        let Some(field) = (match field_hint.as_ref() {
            Some(fh) => c
                .field_names
                .iter()
                .find(|n| n.eq_ignore_ascii_case(fh))
                .cloned(),
            None => ["credential", "password", "secret", "notes"]
                .iter()
                .find_map(|p| c.field_names.iter().find(|n| n == p).cloned())
                .or_else(|| c.field_names.first().cloned()),
        }) else {
            continue;
        };
        out.push(MobileApprovalCandidate {
            vault_id: c.vault.to_string(),
            vault_name: sanitize_untrusted_text(engine.vault(&c.vault).name(), 80),
            item_id: c.item.to_string(),
            field,
            title: non_empty_title(&c.title, 80),
            query: sanitize_untrusted_text(query, 140),
        });
    }
    Ok(out)
}

pub(super) fn shared_vaults_for(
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

/// Every vault this device and the request's origin both actively belong to,
/// honouring an explicit `vault_hint`. Used for requests that arrive over the
/// transport with no mailbox to name a single source vault.
pub(super) fn shared_vaults_for_p2p(engine: &Engine, req: &ApprovalRequest) -> Vec<VaultId> {
    engine
        .vaults
        .values()
        .filter(|v| {
            v.is_member(&engine.id)
                && v.is_member(&req.origin_device)
                && req.vault_hint.is_none_or(|vh| vh == v.id())
        })
        .map(Vault::id)
        .collect()
}
