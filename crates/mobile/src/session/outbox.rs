//! AutoFill `outbox/*.wrap` draining, `gen-<n>.pack` compaction, `ViewerKeyBundle`
//! minting, and `sync_and_repack` orchestration for `MobileSession`.

use deadbolt_core::v2::{EpochId, LogKind};
use deadbolt_core::{DataOp, Field, FieldType, ItemId, VaultId, passkeys};
use deadbolt_engine::{Engine, items};
use deadbolt_pack::PackHeader;
use deadbolt_proto::daemon::{FieldInput, LoginRef};
use deadbolt_viewer::{OutboxMutation, ViewerKeyBundle, drain_outbox};

use super::{SessionInner, VIEWER_BUNDLE_TTL_SECS};
use crate::remote::{
    RemoteBackend, describe_anomaly, load_anchor, load_saved, pull_vault, push_and_collect_vault,
    run_async, save_anchor, save_saved,
};
use crate::types::*;

pub(super) fn repack_for_autofill(
    s: &mut SessionInner,
    vault: Option<&str>,
    now_unix: u64,
) -> Result<MobileRepackResult> {
    let vid = s.engine.resolve(vault).map_err(MobileError::from_anyhow)?;
    let _ = drain_vault_outbox(s, vid)?;
    repack_vault(s, vid, now_unix)
}

pub(super) fn sync_and_repack(
    s: &mut SessionInner,
    vault: Option<&str>,
    now_unix: u64,
) -> Result<MobileSyncReport> {
    let vid = s.engine.resolve(vault).map_err(MobileError::from_anyhow)?;
    let (drained_outbox, rejected_outbox) = drain_vault_outbox(s, vid)?;
    let saved = load_saved(s.engine.store(), &vid)?;

    if let Some(mut saved_remote) = saved {
        let remote = RemoteBackend::open(&saved_remote.remote)?;
        let mut anchor = load_anchor(s.engine.store(), &vid)?;
        let pull = run_async(pull_vault(&mut s.engine, &remote, vid, &mut anchor))?;
        let pulled = pull.pulled;
        let checkpoints = pull.checkpoints;
        let mut raw_anomalies = pull.anomalies;

        let repack = repack_vault(s, vid, now_unix).ok();

        let (pushed, collected) = if !pull.rolled_back {
            run_async(push_and_collect_vault(
                &mut s.engine,
                &remote,
                vid,
                &mut anchor,
                &pull.missing,
                now_unix,
                &mut raw_anomalies,
            ))?
        } else {
            (0, 0)
        };
        save_anchor(s.engine.store(), &vid, &anchor)?;
        saved_remote.last_sync = Some(now_unix);
        save_saved(s.engine.store(), &vid, Some(&saved_remote))?;
        let anomalies = raw_anomalies.iter().map(describe_anomaly).collect();

        return Ok(MobileSyncReport {
            vault_id: vid.to_string(),
            drained_outbox,
            rejected_outbox,
            pulled,
            pushed,
            checkpoints,
            collected,
            anomalies,
            repack,
        });
    }

    let repack = repack_vault(s, vid, now_unix).ok();
    Ok(MobileSyncReport {
        vault_id: vid.to_string(),
        drained_outbox,
        rejected_outbox,
        pulled: 0,
        pushed: 0,
        checkpoints: 0,
        collected: 0,
        anomalies: Vec::new(),
        repack,
    })
}

/// Drains `outbox/*.wrap` inside `<data_dir>/v/<vault_id>/` into signed `DBF2`
/// frames, deleting each `.wrap` file ONLY after its `DBF2` frame commits durably.
fn drain_vault_outbox(s: &mut SessionInner, vault: VaultId) -> Result<(u32, u32)> {
    let keys = s.engine.keys();
    let blocks =
        deadbolt_pack::FsBlocks::open(s.store.vault_path(vault)).map_err(crate::store::pack_err)?;
    let vhex = vault.to_string();
    let today = s.engine.today();
    let mut commit_err: Option<MobileError> = None;
    let drained = drain_outbox(&blocks, vault.as_bytes(), keys.kem_key(), |_, mutation| {
        if let Err(err) = apply_outbox_mutation(&mut s.engine, vault, &vhex, &today, mutation) {
            let msg = err.to_string();
            commit_err = Some(err);
            return Err(deadbolt_viewer::ViewerError::Io { message: msg });
        }
        Ok(())
    });
    match drained {
        Ok(d) => Ok((d.applied.len() as u32, d.rejected.len() as u32)),
        Err(err) => Err(commit_err.unwrap_or_else(|| MobileError::Io {
            message: err.to_string(),
        })),
    }
}

fn apply_outbox_mutation(
    engine: &mut Engine,
    vault: VaultId,
    vhex: &str,
    today: &str,
    mutation: OutboxMutation,
) -> Result<()> {
    match mutation {
        OutboxMutation::SaveLogin {
            url,
            username,
            password,
            title,
        } => {
            let mut fields = vec![FieldInput {
                name: "password".into(),
                value: password.to_string(),
                kind: Some("secret".into()),
            }];
            if !username.trim().is_empty() {
                fields.push(FieldInput {
                    name: "username".into(),
                    value: username,
                    kind: Some("text".into()),
                });
            }
            let normalized_url = deadbolt_core::listing::with_scheme(url.trim().to_owned());
            if !normalized_url.is_empty() {
                fields.push(FieldInput {
                    name: "url".into(),
                    value: normalized_url,
                    kind: Some("url".into()),
                });
            }
            items::create(
                engine,
                Some(vhex),
                "login",
                title.filter(|t| !t.trim().is_empty()),
                fields,
            )
            .map_err(MobileError::from_anyhow)?;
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
            let mut fields = vec![
                ("rp-id".into(), Field::new(FieldType::Text, rp_id)),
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
            let chosen_id = item_id
                .as_deref()
                .and_then(ItemId::from_hex)
                .filter(|id| engine.vault(&vault).item_without_files(id).is_none())
                .unwrap_or_else(ItemId::random);
            let op = DataOp::create("passkey", title.filter(|t| !t.trim().is_empty()), fields);
            engine
                .update(vault, |v, a| {
                    Ok(v.create_items_as(a, vec![(chosen_id, op)])?)
                })
                .map_err(MobileError::from_anyhow)?;
        }
        OutboxMutation::TouchUsed { item_id, used_unix } => {
            let login_ref = LoginRef {
                vault: vhex.to_owned(),
                item: item_id,
            };
            drop(engine.set_filled(&login_ref, used_unix));
        }
    }
    Ok(())
}

pub(super) fn repack_vault(
    s: &mut SessionInner,
    vault: VaultId,
    now_unix: u64,
) -> Result<MobileRepackResult> {
    let needs_checkpoint = {
        let v = s
            .engine
            .held_vault(&vault)
            .map_err(MobileError::from_anyhow)?;
        if !v.is_member(&s.engine.id) || !v.parked().is_empty() {
            false
        } else {
            let existing = s
                .engine
                .store()
                .packs()
                .and_then(|p| p.load_pack(vault).ok().flatten());
            match (existing, v.base(), v.base_checkpoint()) {
                (Some(_), Some(base), Some(ckpt_id)) => v
                    .frames()
                    .filter(|f| f.header().kind.log_kind() == LogKind::Data)
                    .any(|f| {
                        f.id() != ckpt_id
                            && base
                                .meta
                                .frontier
                                .get(&f.header().author)
                                .is_none_or(|(seq, _)| f.header().seq > *seq)
                    }),
                _ => true,
            }
        }
    };
    if needs_checkpoint {
        s.engine
            .checkpoint(vault)
            .map_err(MobileError::from_anyhow)?;
    }

    let sealed = s
        .engine
        .store()
        .packs()
        .and_then(|p| p.load_pack(vault).ok().flatten())
        .ok_or_else(|| MobileError::Forbidden {
            message: "vault cannot mint an AutoFill pack while parked or non-member".into(),
        })?;
    let header = PackHeader::decode(&sealed).ok_or_else(|| MobileError::Corrupt {
        message: "installed pack header is malformed".into(),
    })?;
    let epoch = EpochId::from_bytes(header.epoch);
    let epoch_key = s
        .engine
        .vault(&vault)
        .epoch_key(&epoch)
        .cloned()
        .ok_or_else(|| MobileError::Corrupt {
            message: "missing epoch key for installed pack".into(),
        })?;
    let expires_unix = now_unix.saturating_add(VIEWER_BUNDLE_TTL_SECS);
    let bundle = ViewerKeyBundle::derive_for_pack(
        &epoch_key,
        &header,
        &s.engine.keys().kem_public(),
        expires_unix,
    );
    let item_count = s
        .engine
        .vault(&vault)
        .iter_items_without_files()
        .filter(|i| matches!(i.kind.as_str(), "login" | "passkey"))
        .count() as u64;
    Ok(MobileRepackResult {
        vault_id: vault.to_string(),
        vault_dir: s.store.vault_path(vault).display().to_string(),
        generation: header.generation,
        item_count,
        expires_unix,
        bundle: bundle.encode().to_vec(),
    })
}
