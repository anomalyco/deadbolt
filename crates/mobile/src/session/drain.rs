//! Crash-idempotent and strictly validated `outbox/*.wrap` draining for `MobileSession`.

use std::collections::BTreeMap;

use deadbolt_core::{
    DataOp, Error as CoreError, Field, FieldType, Item, ItemId, VaultId, autofill, item, passkeys,
    site, webauthn,
};
use deadbolt_engine::store::{get_json, set_json};
use deadbolt_pack::names::{OUTBOX_DIR, OUTBOX_SUFFIX};
use deadbolt_pack::{Blocks, FsBlocks};
use deadbolt_proto::daemon::LoginRef;
use deadbolt_viewer::{OutboxMutation, ViewerError, open_entry, read_entry};
use p256::ecdsa::SigningKey;
use p256::pkcs8::DecodePrivateKey;
use zeroize::Zeroizing;

use super::SessionInner;
use crate::types::{MobileError, Result};

pub(crate) const MAX_APPLIED_LEDGER: usize = 4096;
pub(crate) const MAX_QUARANTINED_LEDGER: usize = 256;

#[cfg(test)]
thread_local! {
    static QUARANTINE_CAP_OVERRIDE: std::cell::Cell<Option<usize>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(crate) fn set_quarantine_cap_for_test(cap: Option<usize>) {
    QUARANTINE_CAP_OVERRIDE.with(|cell| cell.set(cap));
}

fn quarantine_cap() -> usize {
    #[cfg(test)]
    {
        QUARANTINE_CAP_OVERRIDE
            .with(std::cell::Cell::get)
            .unwrap_or(MAX_QUARANTINED_LEDGER)
            .max(1)
    }
    #[cfg(not(test))]
    {
        MAX_QUARANTINED_LEDGER
    }
}
const MAX_LOGIN_PASSWORD_LEN: usize = 16 * 1024;
const MAX_LOGIN_USER_LEN: usize = 1024;
const MAX_LOGIN_URL_LEN: usize = 4096;
const MAX_CREDENTIAL_ID_BYTES: usize = 1023;
const FUTURE_SKEW_SECS: u64 = 86_400;

enum ApplyOutcome {
    Applied,
    SemanticInvalid,
}

pub(crate) fn outbox_applied_key(vault: &VaultId) -> String {
    format!("vault/{vault}/outbox_applied")
}

fn outbox_quarantined_key(vault: &VaultId) -> String {
    format!("vault/{vault}/outbox_quarantined")
}

fn parse_outbox_entry_id(name: &str) -> Option<(&str, [u8; 16])> {
    let hex = name
        .strip_prefix(OUTBOX_DIR)
        .and_then(|rest| rest.strip_suffix(OUTBOX_SUFFIX))
        .filter(|h| h.len() == 32 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))?;
    let item = ItemId::from_hex(hex)?;
    Some((hex, *item.as_bytes()))
}

fn derive_outbox_item_id(kind: &str, vault: &VaultId, entry_id: &[u8; 16]) -> ItemId {
    let mut h = blake3::Hasher::new_derive_key("deadbolt/v2 mobile outbox item id v1");
    h.update(kind.as_bytes());
    h.update(&[0]);
    h.update(vault.as_bytes());
    h.update(entry_id);
    let digest = h.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest.as_bytes()[..16]);
    ItemId::from_bytes(bytes)
}

fn delete_outbox_file(blocks: &FsBlocks, name: &str) -> Result<()> {
    match blocks.delete(name) {
        Ok(_) => Ok(()),
        Err(e) if e.is_not_found() => Ok(()),
        Err(e) => Err(crate::store::pack_err(e)),
    }
}

fn clean_outbox_title(title: Option<String>) -> Option<String> {
    title
        .map(|t| {
            passkeys::user_text(&t)
                .chars()
                .take(128)
                .collect::<String>()
        })
        .map(|t| t.trim().to_owned())
        .filter(|t| !t.is_empty())
}

fn valid_core_create(kind: &str, name: Option<&str>, fields: &[(String, Field)]) -> bool {
    let mut field_map = BTreeMap::new();
    for (k, v) in fields {
        if item::check_new_value(k, v).is_err() {
            return false;
        }
        if field_map.insert(k.clone(), v.clone()).is_some() {
            return false;
        }
    }
    item::check_create(kind, name, &field_map, None).is_ok()
}

/// Drains `outbox/*.wrap` inside `<data_dir>/v/<vault_id>/` into signed `DBF2`
/// frames with crash-idempotency and strict validation:
/// - Semantically or cryptographically invalid entries are recorded in
///   `outbox_quarantined`, left on disk for inspection, and NEVER block
///   subsequent valid entries.
/// - Storage or I/O failures immediately stop the drain and retain the
///   unapplied `.wrap` entry on disk.
fn record_quarantined(
    store: &dyn deadbolt_engine::VaultStore,
    blocks: &FsBlocks,
    quarantined_key: &str,
    quarantined: &mut Vec<String>,
    hex_id: &str,
    cap: usize,
) -> Result<()> {
    if !quarantined.iter().any(|id| id == hex_id) {
        quarantined.push(hex_id.to_owned());
    }
    let excess = quarantined.len().saturating_sub(cap);
    for old_id in &quarantined[..excess] {
        let old_name = format!("{OUTBOX_DIR}{old_id}{OUTBOX_SUFFIX}");
        delete_outbox_file(blocks, &old_name)?;
    }
    if excess > 0 {
        quarantined.drain(..excess);
    }
    set_json(store, quarantined_key, quarantined).map_err(MobileError::from_anyhow)?;
    Ok(())
}

pub(crate) fn drain_vault_outbox(
    s: &mut SessionInner,
    vault: VaultId,
    now_unix: u64,
) -> Result<(u32, u32)> {
    if s.is_self_rolled_back(vault)
        || !s.engine.vault(&vault).is_member(&s.engine.id)
        || !s.engine.vault(&vault).parked().is_empty()
    {
        return Ok((0, 0));
    }

    let blocks =
        FsBlocks::open(s.store.shared_vault_path(vault)).map_err(crate::store::pack_err)?;
    let names = blocks
        .list_prefix(OUTBOX_DIR)
        .map_err(crate::store::pack_err)?;
    if names.is_empty() {
        return Ok((0, 0));
    }

    let applied_key = outbox_applied_key(&vault);
    let quarantined_key = outbox_quarantined_key(&vault);
    let mut applied_ids: Vec<String> = get_json(s.engine.store(), &applied_key)
        .map_err(MobileError::from_anyhow)?
        .unwrap_or_default();
    let mut quarantined: Vec<String> = get_json(s.engine.store(), &quarantined_key)
        .map_err(MobileError::from_anyhow)?
        .unwrap_or_default();
    let max_quarantined = quarantine_cap();

    let keys = s.engine.keys();
    let vhex = vault.to_string();
    let today = s.engine.today();
    let mut drained_count = 0u32;
    let mut rejected_count = 0u32;

    for name in names {
        let Some((hex_id, entry_id)) = parse_outbox_entry_id(&name) else {
            // `deadbolt-viewer` writes `outbox/<32-hex>.wrap` directly via
            // `create_new`; clean up unrecognized stray/temp files instead of
            // permanently re-counting them on every drain.
            drop(delete_outbox_file(&blocks, &name));
            continue;
        };

        if applied_ids.iter().any(|id| id == hex_id) {
            delete_outbox_file(&blocks, &name)?;
            continue;
        }

        if quarantined.iter().any(|id| id == hex_id) {
            continue;
        }

        let entry = match read_entry(&blocks, &name) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => continue,
            Err(ViewerError::Corrupt { .. }) => {
                record_quarantined(
                    s.engine.store(),
                    &blocks,
                    &quarantined_key,
                    &mut quarantined,
                    hex_id,
                    max_quarantined,
                )?;
                rejected_count += 1;
                continue;
            }
            Err(ViewerError::Io { message }) => return Err(MobileError::Io { message }),
            Err(err) => {
                return Err(MobileError::Corrupt {
                    message: err.to_string(),
                });
            }
        };

        let mutation = match open_entry(vault.as_bytes(), keys.kem_key(), &name, &entry) {
            Ok(m) => m,
            Err(_) => {
                record_quarantined(
                    s.engine.store(),
                    &blocks,
                    &quarantined_key,
                    &mut quarantined,
                    hex_id,
                    max_quarantined,
                )?;
                rejected_count += 1;
                continue;
            }
        };

        match apply_validated_mutation(s, vault, &vhex, &today, now_unix, &entry_id, mutation)? {
            ApplyOutcome::Applied => {
                applied_ids.push(hex_id.to_owned());
                if applied_ids.len() > MAX_APPLIED_LEDGER {
                    let excess = applied_ids.len() - MAX_APPLIED_LEDGER;
                    applied_ids.drain(..excess);
                }
                set_json(s.engine.store(), &applied_key, &applied_ids)
                    .map_err(MobileError::from_anyhow)?;
                delete_outbox_file(&blocks, &name)?;
                drained_count += 1;
            }
            ApplyOutcome::SemanticInvalid => {
                record_quarantined(
                    s.engine.store(),
                    &blocks,
                    &quarantined_key,
                    &mut quarantined,
                    hex_id,
                    max_quarantined,
                )?;
                rejected_count += 1;
            }
        }
    }

    Ok((drained_count, rejected_count))
}

fn apply_validated_mutation(
    s: &mut SessionInner,
    vault: VaultId,
    vhex: &str,
    today: &str,
    now_unix: u64,
    entry_id: &[u8; 16],
    mutation: OutboxMutation,
) -> Result<ApplyOutcome> {
    match mutation {
        OutboxMutation::SaveLogin {
            target_item_id,
            url,
            username,
            password,
            title,
        } => {
            if password.trim().is_empty()
                || password.len() > MAX_LOGIN_PASSWORD_LEN
                || username.len() > MAX_LOGIN_USER_LEN
                || url.len() > MAX_LOGIN_URL_LEN
            {
                return Ok(ApplyOutcome::SemanticInvalid);
            }
            let item_id = derive_outbox_item_id("login", &vault, entry_id);
            if s.engine
                .vault(&vault)
                .item_without_files(&item_id)
                .is_some()
            {
                return Ok(ApplyOutcome::Applied);
            }
            let mut fields: Vec<(String, Field)> = Vec::new();
            let clean_user = passkeys::user_text(&username);
            if !clean_user.is_empty() {
                fields.push(("username".into(), Field::new(FieldType::Text, clean_user)));
            }
            let normalized_url = deadbolt_core::listing::with_scheme(url.trim().to_owned());
            if !normalized_url.is_empty() {
                if url::Url::parse(&normalized_url).is_err() {
                    return Ok(ApplyOutcome::SemanticInvalid);
                }
                fields.push(("url".into(), Field::new(FieldType::Url, normalized_url)));
            }
            if let Some(target) = target_item_id
                .as_deref()
                .and_then(ItemId::from_hex)
                .and_then(|id| s.engine.vault(&vault).item_without_files(&id))
                .filter(|item| !item.deleted && item.kind == "login")
            {
                let mut ops =
                    if autofill::same_password(autofill::value(&target, "password"), &password) {
                        Vec::new()
                    } else {
                        autofill::password_update_at(target.id, &password, today)
                    };
                for (name, field) in fields {
                    if target.fields.get(&name) != Some(&field) {
                        ops.push(DataOp::set(target.id, name, field));
                    }
                }
                if ops.is_empty() {
                    return Ok(ApplyOutcome::Applied);
                }
                return outbox_write_result(s.engine.update(vault, |v, a| Ok(v.write(a, ops)?)));
            }
            fields.push((
                "password".into(),
                Field::new(FieldType::Secret, password.to_string()),
            ));
            fields.push((
                "password-changed".into(),
                Field::new(FieldType::Date, today.to_owned()),
            ));
            let clean_title = clean_outbox_title(title);
            if !valid_core_create("login", clean_title.as_deref(), &fields) {
                return Ok(ApplyOutcome::SemanticInvalid);
            }
            let op = DataOp::create("login", clean_title, fields);
            commit_engine_op(&mut s.engine, vault, item_id, op)
        }
        OutboxMutation::SavePasskey {
            item_id,
            rp_id,
            user_name,
            display_name,
            user_handle,
            credential_id,
            private_key,
            title,
        } => {
            let Ok(canonical_rp_id) = site::valid_rp_id(&rp_id) else {
                return Ok(ApplyOutcome::SemanticInvalid);
            };
            if credential_id.contains('=') || private_key.contains('=') {
                return Ok(ApplyOutcome::SemanticInvalid);
            }
            let Ok(cred_bytes) = webauthn::unb64(&credential_id) else {
                return Ok(ApplyOutcome::SemanticInvalid);
            };
            if cred_bytes.is_empty() || cred_bytes.len() > MAX_CREDENTIAL_ID_BYTES {
                return Ok(ApplyOutcome::SemanticInvalid);
            }
            if webauthn::user_handle(&user_handle).is_err() {
                return Ok(ApplyOutcome::SemanticInvalid);
            }
            let Ok(pk_der) = webauthn::unb64(&private_key).map(Zeroizing::new) else {
                return Ok(ApplyOutcome::SemanticInvalid);
            };
            if SigningKey::from_pkcs8_der(&pk_der).is_err() {
                return Ok(ApplyOutcome::SemanticInvalid);
            }

            let target_id = match &item_id {
                Some(raw) => {
                    let Some(parsed) = ItemId::from_hex(raw) else {
                        return Ok(ApplyOutcome::SemanticInvalid);
                    };
                    if parsed.to_string() != *raw {
                        return Ok(ApplyOutcome::SemanticInvalid);
                    }
                    parsed
                }
                None => derive_outbox_item_id("passkey", &vault, entry_id),
            };

            let matches_cred = |it: &Item| {
                it.kind == "passkey"
                    && it.fields.get("rp-id").map(|f| f.value.as_str())
                        == Some(canonical_rp_id.as_str())
                    && it.fields.get("credential-id").map(|f| f.value.as_str())
                        == Some(credential_id.as_str())
            };

            if let Some(existing) = s.engine.vault(&vault).item_without_files(&target_id) {
                let same_live = !existing.deleted && matches_cred(&existing);
                return Ok(if same_live {
                    ApplyOutcome::Applied
                } else {
                    ApplyOutcome::SemanticInvalid
                });
            }

            // R2 Finding #4a: Refuse duplicate (rp-id, credential-id) across BOTH
            // live items AND deleted/tombstoned items so a second `.wrap` cannot
            // resurrect a deleted credential under a different item ID.
            let v = s.engine.vault(&vault);
            let dup_cred = v.iter_items_without_files().any(|it| matches_cred(&it))
                || v.deleted_without_files()
                    .into_iter()
                    .any(|d| matches_cred(&d.item));
            if dup_cred {
                return Ok(ApplyOutcome::SemanticInvalid);
            }

            let mut fields = vec![
                ("rp-id".into(), Field::new(FieldType::Text, canonical_rp_id)),
                (
                    "credential-id".into(),
                    Field::new(FieldType::Text, credential_id),
                ),
                (
                    "user-handle".into(),
                    Field::new(FieldType::Text, user_handle),
                ),
                (
                    "private-key".into(),
                    Field::new(FieldType::Secret, private_key.to_string()),
                ),
                (
                    "created".into(),
                    Field::new(FieldType::Date, today.to_owned()),
                ),
                ("unconfirmed".into(), Field::new(FieldType::Text, "1")),
            ];
            let clean_user = passkeys::user_text(&user_name);
            if !clean_user.is_empty() {
                fields.push(("username".into(), Field::new(FieldType::Text, clean_user)));
            }
            if let Some(dn) = display_name
                .map(|d| passkeys::user_text(&d))
                .filter(|d| !d.is_empty())
            {
                fields.push(("display-name".into(), Field::new(FieldType::Text, dn)));
            }
            let clean_title = clean_outbox_title(title);
            if !valid_core_create("passkey", clean_title.as_deref(), &fields) {
                return Ok(ApplyOutcome::SemanticInvalid);
            }
            let op = DataOp::create("passkey", clean_title, fields);
            commit_engine_op(&mut s.engine, vault, target_id, op)
        }
        OutboxMutation::TouchUsed { item_id, used_unix } => {
            let Some(parsed) = ItemId::from_hex(&item_id) else {
                return Ok(ApplyOutcome::SemanticInvalid);
            };
            if parsed.to_string() != item_id
                || used_unix == 0
                || used_unix > now_unix.saturating_add(FUTURE_SKEW_SECS)
            {
                return Ok(ApplyOutcome::SemanticInvalid);
            }
            let Some(item) = s
                .engine
                .vault(&vault)
                .item_without_files(&parsed)
                .filter(|i| !i.deleted && matches!(i.kind.as_str(), "login" | "passkey"))
            else {
                return Ok(ApplyOutcome::SemanticInvalid);
            };
            if item.kind == "passkey" {
                let clear_ops: Vec<DataOp> = ["unconfirmed", "rp-unknown"]
                    .into_iter()
                    .filter(|&k| item.fields.contains_key(k))
                    .map(|k| DataOp::remove(parsed, k))
                    .collect();
                if !clear_ops.is_empty() {
                    s.engine
                        .update(vault, |v, a| Ok(v.write(a, clear_ops)?))
                        .map_err(|e| MobileError::Io {
                            message: format!("confirming passkey failed: {e:#}"),
                        })?;
                }
            }
            let login_ref = LoginRef {
                vault: vhex.to_owned(),
                item: item_id,
            };
            s.engine
                .bump_filled(&login_ref, used_unix)
                .map_err(|e| MobileError::Io {
                    message: format!("persisting autofill timestamp failed: {e:#}"),
                })?;
            Ok(ApplyOutcome::Applied)
        }
    }
}

fn commit_engine_op(
    engine: &mut deadbolt_engine::Engine,
    vault: VaultId,
    item_id: ItemId,
    op: DataOp,
) -> Result<ApplyOutcome> {
    outbox_write_result(engine.update(vault, |v, a| Ok(v.create_items_as(a, vec![(item_id, op)])?)))
}

fn outbox_write_result<T>(written: anyhow::Result<T>) -> Result<ApplyOutcome> {
    match written {
        Ok(_) => Ok(ApplyOutcome::Applied),
        Err(err) => {
            if matches!(
                err.downcast_ref::<CoreError>(),
                Some(CoreError::Item(_) | CoreError::InvalidName)
            ) {
                Ok(ApplyOutcome::SemanticInvalid)
            } else {
                Err(MobileError::Io {
                    message: format!("committing outbox frame failed: {err:#}"),
                })
            }
        }
    }
}
