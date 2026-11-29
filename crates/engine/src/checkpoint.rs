//! Checkpoints: when the uncompacted tail reaches 1 MiB or 500 frames
//! (`should_checkpoint`), this device compacts its fold into a pack, the
//! store seals it as the next `gen-<n>.pack`, a `Checkpoint` frame
//! commits to those bytes, and the pack becomes the fold's base. Other
//! devices' checkpoints are judged as they arrive; a dishonest one gets a
//! `Dispute`.

use anyhow::{Context, Result};
use deadbolt_core::v2::{FrameId, Pack};
use deadbolt_core::{Vault, VaultId};

use crate::Engine;
use crate::store::VaultStore;

impl Engine {
    /// Checkpoints `vault` if its tail is due and this device may write.
    /// A failure is logged, never raised: the write that triggered it has
    /// already committed.
    pub fn maybe_checkpoint(&mut self, vault: VaultId) -> Option<FrameId> {
        let due = self.store().packs().is_some()
            && self.vaults.get(&vault).is_some_and(|v| {
                v.is_member(&self.id) && v.parked().is_empty() && v.checkpoint_due()
            });
        if !due {
            return None;
        }
        match self.checkpoint(vault) {
            Ok(frame) => Some(frame),
            Err(error) => {
                tracing::warn!(vault = %vault, %error, "checkpoint failed");
                None
            }
        }
    }

    /// Compacts `vault` into a new local pack and signs its checkpoint.
    pub fn checkpoint(&mut self, vault: VaultId) -> Result<FrameId> {
        self.available(vault)?;
        let author = self.author();
        let changes = &mut self.changes;
        let held = self.vaults.get_mut(&vault).context("vault not held")?;
        let result = held.transact(
            |w| {
                w.checkpoint(&author, |pack, site| {
                    let packs = self.store.packs().ok_or("this store keeps no packs")?;
                    packs.seal_pack(pack, site).map_err(|e| format!("{e:#}"))
                })
                .map_err(anyhow::Error::from)
            },
            |v, frames| {
                self.store.append(vault, &mut frames.iter().copied())?;
                changes.committed(vault, v, frames);
                Ok(())
            },
        );
        let made = self.check_append(result)?;
        let installed = self
            .store
            .packs()
            .context("this store keeps no packs")?
            .install_pack(vault, &made.sealed);
        if let Some(v) = self.vaults.get_mut(&vault) {
            v.set_base(made.frame, made.pack);
        }
        installed?;
        Ok(made.frame)
    }

    /// Judges other devices' checkpoints in `vault`, disputing any whose
    /// state disagrees with this device's fold. Returns how many.
    pub fn judge_checkpoints(&mut self, vault: VaultId) -> Result<usize> {
        if !self
            .vaults
            .get(&vault)
            .is_some_and(|v| v.is_member(&self.id))
        {
            return Ok(0);
        }
        self.update(vault, |w, a| Ok(w.judge_checkpoints(a)?))
    }
}

/// The pack the store holds for `vault`, opened with the epoch key `held`
/// unlocked: what [`Engine::open`] installs as the fold's base before the
/// fold runs, so a vault with a local checkpoint folds its tail once.
pub(crate) fn open_local_pack(
    store: &dyn VaultStore,
    vault: VaultId,
    held: &Vault,
) -> Result<Option<Pack>> {
    let Some(packs) = store.packs() else {
        return Ok(None);
    };
    let Some(sealed) = packs.load_pack(vault)? else {
        return Ok(None);
    };
    Ok(Some(packs.open_pack(&sealed, vault, &|epoch| {
        held.epoch_key(epoch).cloned()
    })?))
}
