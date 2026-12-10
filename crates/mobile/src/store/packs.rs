//! `PackStore` implementation and `gen-<n>.pack` reader/sealer for `MobileStore`.

use deadbolt_core::v2::{EpochId, EpochKey, Pack};
use deadbolt_core::{PackSite, Vault, VaultId};
use deadbolt_engine::PackStore;
use deadbolt_pack::{Blocks, MemBlocks, PackHeader, PackKeys, PackReader, VaultReader, names};
use deadbolt_viewer::{item_key, pack_input, read_pack};

use super::{MobileStore, lock, pack_err};
use crate::types::{MobileError, Result};

/// Decodes and verifies sealed DBPK pack bytes for `vault`.
pub fn open_sealed_pack(
    sealed: &[u8],
    vault: VaultId,
    key_for: &dyn Fn(&EpochId) -> Option<EpochKey>,
) -> Result<Pack> {
    let header = PackHeader::decode(sealed).ok_or_else(|| MobileError::Corrupt {
        message: "not a checkpoint pack".into(),
    })?;
    if header.vault != *vault.as_bytes() {
        return Err(MobileError::Corrupt {
            message: "pack belongs to another vault".into(),
        });
    }
    let epoch = EpochId::from_bytes(header.epoch);
    let key = key_for(&epoch).ok_or_else(|| MobileError::Corrupt {
        message: "missing epoch key for pack".into(),
    })?;
    let blocks = MemBlocks::new();
    blocks.create_new("pack", sealed).map_err(pack_err)?;
    let reader = PackReader::open(&blocks, "pack").map_err(pack_err)?;
    reader.verify_trailer().map_err(pack_err)?;
    let keys = PackKeys::derive(key.as_bytes(), &header.vault, &header.epoch, &reader.id());
    read_pack(&reader, &keys).map_err(|e| MobileError::Corrupt {
        message: e.to_string(),
    })
}

impl MobileStore {
    /// Older and peer-created packs can index reserved IDs. Only renew viewer
    /// keys for a generation whose authenticated index excludes every such ID.
    pub(crate) fn viewer_pack_header(&self, vault: &Vault) -> Result<Option<PackHeader>> {
        let mut inner = lock(&self.inner);
        let held = self.held(&mut inner, vault.id())?;
        let Some(generation) = held.dir.generation() else {
            return Ok(None);
        };
        let reader = match PackReader::open(held.dir.blocks(), &names::gen_pack(generation)) {
            Ok(reader) => reader,
            Err(e) if e.is_not_found() => return Ok(None),
            Err(e) => return Err(pack_err(e)),
        };
        let header = reader.header();
        let Some(key) = vault.epoch_key(&EpochId::from_bytes(header.epoch)) else {
            return Ok(None);
        };
        let keys = PackKeys::derive(key.as_bytes(), &header.vault, &header.epoch, &reader.id());
        let index = reader.read_index(&keys).map_err(pack_err)?;
        let exposed = vault.push_record_ids().iter().any(|id| {
            !index
                .lookup_by_key(&keys, &item_key(id.as_bytes()))
                .is_empty()
        });
        Ok((!exposed && header.vault == *vault.id().as_bytes()).then_some(*header))
    }
}

impl PackStore for MobileStore {
    fn seal_pack(&self, pack: &Pack, site: &PackSite) -> anyhow::Result<Vec<u8>> {
        let mut inner = lock(&self.inner);
        if self.is_rolled_back_locked(&mut inner, site.vault) {
            anyhow::bail!("vault detected self-rollback; refusing to seal checkpoint pack");
        }
        let generation = self.held(&mut inner, site.vault)?.dir.next_generation();
        let input = pack_input(pack, site, generation)?;
        Ok(deadbolt_pack::pack::encode(&input, site.key.as_bytes())?.bytes)
    }

    fn install_pack(&self, vault: VaultId, sealed: &[u8]) -> anyhow::Result<()> {
        let mut inner = lock(&self.inner);
        let held = self.held(&mut inner, vault)?;
        let carried = VaultReader::open(held.dir.blocks())?.wal()?;
        held.dir.compact_encoded(sealed, &carried)?;
        Ok(())
    }

    fn load_pack(&self, vault: VaultId) -> anyhow::Result<Option<Vec<u8>>> {
        let mut inner = lock(&self.inner);
        let held = self.held(&mut inner, vault)?;
        let Some(generation) = held.dir.generation() else {
            return Ok(None);
        };
        match held.dir.blocks().read_all(&names::gen_pack(generation)) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.is_not_found() => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn open_pack(
        &self,
        sealed: &[u8],
        vault: VaultId,
        key_for: &dyn Fn(&EpochId) -> Option<EpochKey>,
    ) -> anyhow::Result<Pack> {
        Ok(open_sealed_pack(sealed, vault, key_for)?)
    }
}
