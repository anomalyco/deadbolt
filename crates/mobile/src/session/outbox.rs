//! `gen-<n>.pack` compaction, `ViewerKeyBundle` minting, and `sync_and_repack`
//! orchestration for `MobileSession`.

use deadbolt_core::VaultId;
use deadbolt_core::v2::{EpochId, LogKind};
use deadbolt_pack::PackHeader;
use deadbolt_viewer::ViewerKeyBundle;

use super::drain::drain_vault_outbox;
use super::{SessionInner, VIEWER_BUNDLE_TTL_SECS};
use crate::remote::{
    RemoteBackend, describe_anomaly, load_anchor, load_saved, preflight_self_rollback, pull_vault,
    push_and_collect_vault, run_async, save_anchor, save_saved,
};
use crate::types::*;

pub(super) fn repack_for_autofill(
    s: &mut SessionInner,
    vault: Option<&str>,
    now_unix: u64,
) -> Result<MobileRepackResult> {
    let vid = s.engine.resolve(vault).map_err(MobileError::from_anyhow)?;
    ensure_autofill_eligible(s, vid)?;
    let _ = drain_vault_outbox(s, vid, now_unix)?;
    repack_vault(s, vid, now_unix)
}

pub(super) fn sync_and_repack(
    s: &mut SessionInner,
    vault: Option<&str>,
    now_unix: u64,
) -> Result<MobileSyncReport> {
    let vid = s.engine.resolve(vault).map_err(MobileError::from_anyhow)?;
    let saved = load_saved(s.engine.store(), &vid)?;

    if let Some(mut saved_remote) = saved {
        let remote = RemoteBackend::open(&saved_remote.remote)?;
        let mut anchor = load_anchor(s.engine.store(), &vid)?;

        // Finding #10: Preflight self-rollback BEFORE any local signing
        // (neither `drain_vault_outbox` nor `repack_vault` may sign frames on top
        // of a remote stream that moved ahead of this replica).
        let (preflight_rb, _) =
            run_async(preflight_self_rollback(&s.engine, &remote, vid, &anchor))?;
        if preflight_rb {
            let pull_res = run_async(pull_vault(&mut s.engine, &remote, vid, &mut anchor));
            // Finding #9: Persist accepted anchor progress on every exit path.
            let anchor_save = save_anchor(s.engine.store(), &vid, &anchor);
            let pull = match pull_res {
                Ok(p) => {
                    anchor_save?;
                    p
                }
                Err(err) => {
                    drop(anchor_save);
                    return Err(err);
                }
            };
            let anomalies = pull.anomalies.iter().map(describe_anomaly).collect();
            return Ok(MobileSyncReport {
                vault_id: vid.to_string(),
                drained_outbox: 0,
                rejected_outbox: 0,
                pulled: pull.pulled,
                pushed: 0,
                checkpoints: pull.checkpoints,
                collected: 0,
                anomalies,
                repack: None,
            });
        }

        let (drained_outbox, rejected_outbox) = drain_vault_outbox(s, vid, now_unix)?;
        let pull_res = run_async(pull_vault(&mut s.engine, &remote, vid, &mut anchor));
        let pull = match pull_res {
            Ok(p) => p,
            Err(err) => {
                drop(save_anchor(s.engine.store(), &vid, &anchor));
                return Err(err);
            }
        };

        let pulled = pull.pulled;
        let checkpoints = pull.checkpoints;
        let mut raw_anomalies = pull.anomalies;

        if pull.rolled_back {
            save_anchor(s.engine.store(), &vid, &anchor)?;
            let anomalies = raw_anomalies.iter().map(describe_anomaly).collect();
            return Ok(MobileSyncReport {
                vault_id: vid.to_string(),
                drained_outbox,
                rejected_outbox,
                pulled,
                pushed: 0,
                checkpoints,
                collected: 0,
                anomalies,
                repack: None,
            });
        }

        let repack = repack_vault(s, vid, now_unix).ok();

        let push_res = run_async(push_and_collect_vault(
            &mut s.engine,
            &remote,
            vid,
            &mut anchor,
            &pull.missing,
            now_unix,
            &mut raw_anomalies,
        ));
        // Finding #9: Always persist accepted `SyncAnchor` progress even if push fails.
        let anchor_save = save_anchor(s.engine.store(), &vid, &anchor);
        let (pushed, collected) = match push_res {
            Ok(pair) => {
                anchor_save?;
                pair
            }
            Err(err) => {
                drop(anchor_save);
                return Err(err);
            }
        };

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

    let (drained_outbox, rejected_outbox) = drain_vault_outbox(s, vid, now_unix)?;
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

fn ensure_autofill_eligible(s: &SessionInner, vault: VaultId) -> Result<()> {
    let v = s
        .engine
        .held_vault(&vault)
        .map_err(MobileError::from_anyhow)?;
    if !v.is_member(&s.engine.id) {
        return Err(MobileError::Forbidden {
            message: "this device has been removed from the vault; AutoFill is disabled".into(),
        });
    }
    if !v.parked().is_empty() {
        return Err(MobileError::Forbidden {
            message: "vault is parked due to a membership conflict; AutoFill is disabled".into(),
        });
    }
    Ok(())
}

pub(super) fn repack_vault(
    s: &mut SessionInner,
    vault: VaultId,
    now_unix: u64,
) -> Result<MobileRepackResult> {
    // Finding #11: Refuse bundle renewal BEFORE loading any existing pack when
    // this device has been removed or the vault is parked.
    ensure_autofill_eligible(s, vault)?;

    let needs_checkpoint = {
        let v = s
            .engine
            .held_vault(&vault)
            .map_err(MobileError::from_anyhow)?;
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
