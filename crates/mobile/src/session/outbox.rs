//! `gen-<n>.pack` compaction, `ViewerKeyBundle` minting, and AutoFill repack
//! methods on `MobileSession`.

use std::time::Instant;

use deadbolt_core::VaultId;
use deadbolt_core::v2::{EpochId, LogKind};
use deadbolt_pack::PackHeader;
use deadbolt_viewer::ViewerKeyBundle;

use super::drain::drain_vault_outbox;
use super::{MobileSession, SessionInner, VIEWER_BUNDLE_TTL_SECS, resolve_now};
use crate::remote::sync::SYNC_PASS_BUDGET;
use crate::remote::{RemoteBackend, load_anchor, load_saved};
use crate::types::*;

pub(crate) fn empty_sync_report(vault_id: VaultId) -> MobileSyncReport {
    MobileSyncReport {
        vault_id: vault_id.to_string(),
        drained_outbox: 0,
        rejected_outbox: 0,
        pulled: 0,
        pushed: 0,
        checkpoints: 0,
        collected: 0,
        self_rolled_back: false,
        anomalies: Vec::new(),
        repack: None,
    }
}

#[cfg_attr(feature = "ffi", uniffi::export)]
impl MobileSession {
    pub fn repack_for_autofill(
        &self,
        vault: Option<String>,
        now_unix: u64,
    ) -> Result<MobileRepackResult> {
        let now = resolve_now(now_unix);
        let mut s = self.lock_inner()?;
        let vid = s
            .engine
            .resolve(vault.as_deref())
            .map_err(MobileError::from_anyhow)?;
        ensure_autofill_eligible(&s, vid)?;
        let (drained_outbox, rejected_outbox) = drain_vault_outbox(&mut s, vid, now)?;
        if drained_outbox > 0 {
            self.state.push_changes();
        }
        let mut result = repack_vault(&mut s, vid, now)?;
        result.drained_outbox = drained_outbox;
        result.rejected_outbox = rejected_outbox;
        Ok(result)
    }

    pub fn sync_and_repack(
        &self,
        vault: Option<String>,
        now_unix: u64,
    ) -> Result<MobileSyncReport> {
        let now = resolve_now(now_unix);
        let deadline = Instant::now() + SYNC_PASS_BUDGET;
        let (g, vid) = {
            let (s, g) = self.lock_gen()?;
            let vid = s
                .engine
                .resolve(vault.as_deref())
                .map_err(MobileError::from_anyhow)?;
            (g, vid)
        };
        // Serialize concurrent `sync_and_repack` calls per vault WITHOUT holding
        // `self.inner`, so `lock()`, `set_remote`, and other vaults never block.
        let vault_mutex = self.vault_sync_mutex(vid);
        let _vault_sync_guard =
            self.run_net_until(
                g,
                deadline,
                async move { Ok(vault_mutex.lock_owned().await) },
            )?;

        let init = {
            let mut s = self.commit_gen(g)?;
            match load_saved(s.engine.store(), &vid)? {
                Some(saved_remote) => {
                    let remote = RemoteBackend::open(&saved_remote.remote)?;
                    let anchor = load_anchor(s.engine.store(), &vid)?;
                    let (start_rev, rev_rx) = s.subscribe_remote_rev(vid);
                    Ok((saved_remote, remote, anchor, start_rev, rev_rx))
                }
                None => {
                    if s.is_self_rolled_back(vid) {
                        Err(MobileSyncReport {
                            self_rolled_back: true,
                            anomalies: vec![
                                "this device previously detected self-rollback on this vault and remains read-only".into(),
                            ],
                            ..empty_sync_report(vid)
                        })
                    } else {
                        let (drained_outbox, rejected_outbox) =
                            drain_vault_outbox(&mut s, vid, now)?;
                        if drained_outbox > 0 {
                            self.state.push_changes();
                        }
                        let repack = repack_vault(&mut s, vid, now).ok();
                        Err(MobileSyncReport {
                            drained_outbox,
                            rejected_outbox,
                            repack,
                            ..empty_sync_report(vid)
                        })
                    }
                }
            }
        };
        match init {
            Ok((saved_remote, remote, anchor, start_rev, rev_rx)) => self.sync_vault_remote(
                g,
                vid,
                start_rev,
                rev_rx,
                deadline,
                saved_remote,
                remote,
                anchor,
                now,
            ),
            Err(offline_report) => Ok(offline_report),
        }
    }
}

fn ensure_autofill_eligible(s: &SessionInner, vault: VaultId) -> Result<()> {
    if s.is_self_rolled_back(vault) {
        return Err(MobileError::Forbidden {
            message: "vault detected self-rollback; signing and AutoFill repack are disabled"
                .into(),
        });
    }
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

pub(crate) fn repack_vault(
    s: &mut SessionInner,
    vault: VaultId,
    now_unix: u64,
) -> Result<MobileRepackResult> {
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
        vault_dir: s.store.shared_vault_path(vault).display().to_string(),
        generation: header.generation,
        item_count,
        expires_unix,
        drained_outbox: 0,
        rejected_outbox: 0,
        bundle: bundle.encode().to_vec(),
    })
}
