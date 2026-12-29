//! Crash-idempotent and strictly validated `outbox/*.wrap` draining for `MobileSession`.

use std::collections::{BTreeMap, HashSet, VecDeque};

use deadbolt_core::{
    DataOp, Error as CoreError, Field, FieldType, Item, ItemId, VaultId, autofill, item, passkeys,
    site, webauthn,
};
use deadbolt_engine::store::{get_json, set_json};
use deadbolt_pack::names::{OUTBOX_DIR, OUTBOX_SUFFIX};
use deadbolt_pack::{Blocks, FsBlocks};
use deadbolt_proto::daemon::LoginRef;
use deadbolt_viewer::{OutboxMutation, ViewerError, open_entry, read_entry};
use zeroize::Zeroizing;

use super::{MobileSession, SessionInner};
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

/// Batches `outbox_applied` and `outbox_quarantined` ledger updates across a
/// drain pass so sealed local state and its device rollback anchor are
/// persisted once per pass instead of once per outbox entry.
///
/// Crash-safety invariants:
/// - Applied entries are already durably committed to the vault WAL before
///   `record_applied` is called.
/// - Applied `.wrap` files are only unlinked AFTER `outbox_applied` is durably
///   persisted; a crash before `flush` leaves those `.wrap` files on disk so
///   the next drain pass replays them idempotently (deterministic
///   `ItemId::from_outbox`, password equality check, monotonic `bump_filled`).
/// - Evicted quarantined `.wrap` files are unlinked BEFORE `outbox_quarantined`
///   is persisted.
struct DrainLedgers<'a> {
    applied_key: String,
    quarantined_key: String,
    applied_ids: VecDeque<String>,
    applied_set: HashSet<String>,
    quarantined: VecDeque<String>,
    quarantined_set: HashSet<String>,
    max_quarantined: usize,
    applied_dirty: bool,
    quarantined_dirty: bool,
    pending_applied_files: Vec<&'a str>,
}

impl<'a> DrainLedgers<'a> {
    fn load(store: &dyn deadbolt_engine::VaultStore, vault: &VaultId) -> Result<Self> {
        let applied_key = outbox_applied_key(vault);
        let quarantined_key = outbox_quarantined_key(vault);
        let applied_ids: VecDeque<String> = get_json(store, &applied_key)
            .map_err(MobileError::from_anyhow)?
            .unwrap_or_default();
        let applied_set: HashSet<String> = applied_ids.iter().cloned().collect();
        let quarantined: VecDeque<String> = get_json(store, &quarantined_key)
            .map_err(MobileError::from_anyhow)?
            .unwrap_or_default();
        let quarantined_set: HashSet<String> = quarantined.iter().cloned().collect();
        Ok(Self {
            applied_key,
            quarantined_key,
            applied_ids,
            applied_set,
            quarantined,
            quarantined_set,
            max_quarantined: quarantine_cap(),
            applied_dirty: false,
            quarantined_dirty: false,
            pending_applied_files: Vec::new(),
        })
    }

    fn is_applied(&self, hex_id: &str) -> bool {
        self.applied_set.contains(hex_id)
    }

    fn is_quarantined(&self, hex_id: &str) -> bool {
        self.quarantined_set.contains(hex_id)
    }

    fn record_applied(&mut self, hex_id: &str, name: &'a str) {
        if self.applied_set.insert(hex_id.to_owned()) {
            self.applied_ids.push_back(hex_id.to_owned());
            while self.applied_ids.len() > MAX_APPLIED_LEDGER {
                if let Some(old) = self.applied_ids.pop_front() {
                    self.applied_set.remove(&old);
                }
            }
            self.applied_dirty = true;
        }
        self.pending_applied_files.push(name);
    }

    fn record_quarantined(&mut self, blocks: &FsBlocks, hex_id: &str) -> Result<()> {
        if self.quarantined_set.insert(hex_id.to_owned()) {
            self.quarantined.push_back(hex_id.to_owned());
            self.quarantined_dirty = true;
        }
        while self.quarantined.len() > self.max_quarantined {
            let Some(old_id) = self.quarantined.front() else {
                break;
            };
            let old_name = format!("{OUTBOX_DIR}{old_id}{OUTBOX_SUFFIX}");
            delete_outbox_file(blocks, &old_name)?;
            if let Some(evicted) = self.quarantined.pop_front() {
                self.quarantined_set.remove(&evicted);
                self.quarantined_dirty = true;
            }
        }
        Ok(())
    }

    fn flush(&mut self, store: &dyn deadbolt_engine::VaultStore, blocks: &FsBlocks) -> Result<()> {
        if self.applied_dirty {
            set_json(store, &self.applied_key, &self.applied_ids)
                .map_err(MobileError::from_anyhow)?;
            self.applied_dirty = false;
        }
        for name in self.pending_applied_files.drain(..) {
            delete_outbox_file(blocks, name)?;
        }
        if self.quarantined_dirty {
            set_json(store, &self.quarantined_key, &self.quarantined)
                .map_err(MobileError::from_anyhow)?;
            self.quarantined_dirty = false;
        }
        Ok(())
    }
}

/// Drains `outbox/*.wrap` inside `<data_dir>/v/<vault_id>/` into signed `DBF2`
/// frames with crash-idempotency and strict validation:
/// - Semantically or cryptographically invalid entries are recorded in
///   `outbox_quarantined`, left on disk for inspection, and NEVER block
///   subsequent valid entries.
/// - Storage or I/O failures immediately stop the drain and retain the
///   unapplied `.wrap` entry on disk.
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

    let mut ledgers = DrainLedgers::load(s.engine.store(), &vault)?;
    let keys = s.engine.keys();
    let vhex = vault.to_string();
    let today = s.engine.today();
    let mut drained_count = 0u32;
    let mut rejected_count = 0u32;

    // A target ID is causal even if the timestamp/random filenames sort backwards.
    // Keep only filenames waiting for a creator; the sealed entry stays on disk.
    let mut creator_slots: BTreeMap<_, _> = names
        .iter()
        .enumerate()
        .filter_map(|(slot, name)| {
            let (_, entry) = parse_outbox_entry_id(name)?;
            Some((ItemId::from_outbox("login", &vault, &entry), slot))
        })
        .collect();
    let mut deferred: BTreeMap<usize, Vec<&str>> = BTreeMap::new();

    let loop_res: Result<()> = (|| {
        for (slot, first) in names.iter().enumerate() {
            for name in
                std::iter::once(first.as_str()).chain(deferred.remove(&slot).unwrap_or_default())
            {
                let Some((hex_id, entry_id)) = parse_outbox_entry_id(name) else {
                    // `deadbolt-viewer` writes `outbox/<32-hex>.wrap` directly via
                    // `create_new`; clean up unrecognized stray/temp files instead of
                    // permanently re-counting them on every drain.
                    drop(delete_outbox_file(&blocks, name));
                    continue;
                };

                if ledgers.is_applied(hex_id) {
                    delete_outbox_file(&blocks, name)?;
                    continue;
                }

                if ledgers.is_quarantined(hex_id) {
                    continue;
                }

                let entry = match read_entry(&blocks, name) {
                    Ok(Some(bytes)) => bytes,
                    Ok(None) => continue,
                    Err(ViewerError::Corrupt { .. }) => {
                        ledgers.record_quarantined(&blocks, hex_id)?;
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

                let mutation = match open_entry(vault.as_bytes(), keys.kem_key(), name, &entry) {
                    Ok(m) => m,
                    Err(_) => {
                        ledgers.record_quarantined(&blocks, hex_id)?;
                        rejected_count += 1;
                        continue;
                    }
                };

                if let OutboxMutation::SaveLogin {
                    target_item_id: Some(raw),
                    ..
                } = &mutation
                    && let Some(id) = ItemId::from_hex(raw)
                    && let Some(&creator_slot) = creator_slots.get(&id)
                    && creator_slot > slot
                    && s.engine.vault(&vault).item_without_files(&id).is_none()
                {
                    deferred.entry(creator_slot).or_default().push(name);
                    creator_slots.insert(
                        ItemId::from_outbox("login", &vault, &entry_id),
                        creator_slot,
                    );
                    continue;
                }
                match apply_validated_mutation(
                    s, vault, &vhex, &today, now_unix, &entry_id, mutation,
                )? {
                    ApplyOutcome::Applied => {
                        ledgers.record_applied(hex_id, name);
                        drained_count += 1;
                    }
                    ApplyOutcome::SemanticInvalid => {
                        ledgers.record_quarantined(&blocks, hex_id)?;
                        rejected_count += 1;
                    }
                }
            }
        }
        Ok(())
    })();

    match loop_res {
        Ok(()) => {
            ledgers.flush(s.engine.store(), &blocks)?;
            Ok((drained_count, rejected_count))
        }
        Err(err) => {
            // Best-effort persist of entries already committed to the WAL
            // before propagating the mid-pass error.
            drop(ledgers.flush(s.engine.store(), &blocks));
            Err(err)
        }
    }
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
            let item_id = ItemId::from_outbox("login", &vault, entry_id);
            if s.engine
                .vault(&vault)
                .item_without_files(&item_id)
                .is_some()
            {
                return Ok(ApplyOutcome::Applied);
            }
            let normalized_url = deadbolt_core::listing::with_scheme(url.trim().to_owned());
            if !normalized_url.is_empty() && url::Url::parse(&normalized_url).is_err() {
                return Ok(ApplyOutcome::SemanticInvalid);
            }
            if let Some(raw) = target_item_id {
                let Some(id) = ItemId::from_hex(&raw).filter(|id| id.to_string() == raw) else {
                    return Ok(ApplyOutcome::SemanticInvalid);
                };
                if let Some(target) =
                    login_update_target(s, &vault, &id, &normalized_url, &username)
                {
                    if autofill::same_password(autofill::value(&target, "password"), &password) {
                        return Ok(ApplyOutcome::Applied);
                    }
                    let ops = autofill::password_update_at(id, &password, today);
                    return outbox_write_result(
                        s.engine.update(vault, |v, a| Ok(v.write(a, ops)?)),
                    );
                }
            }
            let mut fields = Vec::new();
            let clean_user = passkeys::user_text(&username);
            if !clean_user.is_empty() {
                fields.push(("username".into(), Field::new(FieldType::Text, clean_user)));
            }
            if !normalized_url.is_empty() {
                fields.push(("url".into(), Field::new(FieldType::Url, normalized_url)));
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
            if credential_id.contains('=') || private_key.contains('=') {
                return Ok(ApplyOutcome::SemanticInvalid);
            }
            let Ok(credential_id) = webauthn::unb64(&credential_id) else {
                return Ok(ApplyOutcome::SemanticInvalid);
            };
            let Ok(private_key_pkcs8) = webauthn::unb64(&private_key).map(Zeroizing::new) else {
                return Ok(ApplyOutcome::SemanticInvalid);
            };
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
                None => ItemId::from_outbox("passkey", &vault, entry_id),
            };

            PasskeySave {
                rp_id,
                user_name,
                display_name,
                user_handle,
                credential_id,
                private_key_pkcs8,
                title,
            }
            .save(s, vault, target_id, today)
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

fn login_update_target(
    s: &SessionInner,
    vault: &VaultId,
    id: &ItemId,
    url: &str,
    username: &str,
) -> Option<Item> {
    if url.is_empty() {
        return s.engine.vault(vault).item_without_files(id).filter(|item| {
            !item.deleted
                && item.kind == "login"
                && autofill::urls(item).next().is_none()
                && autofill::same_username(autofill::value(item, "username"), username)
        });
    }
    let site = site::Site::from_origin(url).ok()?;
    let login = deadbolt_engine::autofill::login_ref(vault, id);
    let (_, target) = deadbolt_engine::autofill::find_owned(&s.engine, &login, &site).ok()?;
    Some(target)
}

struct PasskeySave {
    rp_id: String,
    user_name: String,
    display_name: Option<String>,
    user_handle: String,
    credential_id: Vec<u8>,
    private_key_pkcs8: Zeroizing<Vec<u8>>,
    title: Option<String>,
}

impl PasskeySave {
    fn save(
        self,
        s: &mut SessionInner,
        vault: VaultId,
        target_id: ItemId,
        today: &str,
    ) -> Result<ApplyOutcome> {
        let Ok(canonical_rp_id) = site::valid_rp_id(&self.rp_id) else {
            return Ok(ApplyOutcome::SemanticInvalid);
        };
        if self.credential_id.is_empty()
            || self.credential_id.len() > MAX_CREDENTIAL_ID_BYTES
            || webauthn::user_handle(&self.user_handle).is_err()
            || webauthn::attest(
                &canonical_rp_id,
                &self.credential_id,
                &self.private_key_pkcs8,
                false,
            )
            .is_err()
        {
            return Ok(ApplyOutcome::SemanticInvalid);
        }
        let credential_id = webauthn::b64(&self.credential_id);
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
                Field::new(FieldType::Text, self.user_handle),
            ),
            (
                "private-key".into(),
                Field::new(FieldType::Secret, webauthn::b64(&self.private_key_pkcs8)),
            ),
            (
                "created".into(),
                Field::new(FieldType::Date, today.to_owned()),
            ),
            ("unconfirmed".into(), Field::new(FieldType::Text, "1")),
        ];
        let clean_user = passkeys::user_text(&self.user_name);
        if !clean_user.is_empty() {
            fields.push(("username".into(), Field::new(FieldType::Text, clean_user)));
        }
        if let Some(dn) = self
            .display_name
            .map(|d| passkeys::user_text(&d))
            .filter(|d| !d.is_empty())
        {
            fields.push(("display-name".into(), Field::new(FieldType::Text, dn)));
        }
        let clean_title = clean_outbox_title(self.title);
        if !valid_core_create("passkey", clean_title.as_deref(), &fields) {
            return Ok(ApplyOutcome::SemanticInvalid);
        }
        let op = DataOp::create("passkey", clean_title, fields);
        commit_engine_op(&mut s.engine, vault, target_id, op)
    }
}

#[cfg_attr(feature = "ffi", uniffi::export)]
impl MobileSession {
    /// Imports raw WebAuthn identifiers and a DER PKCS#8 P-256 key. Returns the new item ID.
    #[expect(
        clippy::too_many_arguments,
        reason = "typed WebAuthn fields at the UniFFI boundary"
    )]
    pub fn import_passkey(
        &self,
        vault: Option<String>,
        rp_id: String,
        user_name: String,
        user_handle: Vec<u8>,
        credential_id: Vec<u8>,
        private_key_pkcs8: Vec<u8>,
        display_name: Option<String>,
        title: Option<String>,
    ) -> Result<String> {
        let private_key_pkcs8 = Zeroizing::new(private_key_pkcs8);
        let mut s = self.lock_inner()?;
        let vid = s
            .engine
            .resolve(vault.as_deref())
            .map_err(MobileError::from_anyhow)?;
        let target_id = ItemId::random();
        let today = s.engine.today();
        let passkey = PasskeySave {
            rp_id,
            user_name,
            display_name,
            user_handle: webauthn::b64(&user_handle),
            credential_id,
            private_key_pkcs8,
            title,
        };
        match passkey.save(&mut s, vid, target_id, &today)? {
            ApplyOutcome::Applied => Ok(target_id.to_string()),
            ApplyOutcome::SemanticInvalid => Err(MobileError::InvalidInput {
                message: "invalid or duplicate passkey".into(),
            }),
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
