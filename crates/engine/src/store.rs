//! Where the engine keeps its signed frames and this device's own metadata.
//! The engine does no IO: a host hands it a [`VaultStore`] (the daemon's
//! sealed vault directories; [`MemoryStore`] for tests and hosts without one).

use std::collections::BTreeMap;
use std::sync::Mutex;

use anyhow::{Context, Result};
use deadbolt_core::v2::{EpochId, EpochKey, Frame, Pack};
use deadbolt_core::{PackSite, VaultId};
use serde::Serialize;
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

/// The engine's storage: each vault's signed v2 frames and a map of
/// device-local metadata, sealed at rest by the implementation.
pub trait VaultStore: Send + Sync {
    /// The seed this device's signing, KEM and transport keys derive from.
    fn device_seed(&self) -> &[u8; 32];

    /// Calls `each` with every stored frame's encoding, vault by vault in
    /// the order they were added, each vault's frames in append order.
    /// Stops at the first error, of `each` or of the store (a tampered or
    /// missing frame).
    fn for_each_frame(&self, each: &mut dyn FnMut(VaultId, &[u8]) -> Result<()>) -> Result<()>;

    /// Appends `frames` to `vault` durably, all or none. An error may
    /// leave the outcome unknown; [`VaultStore::uncertain`] says when.
    fn append(&self, vault: VaultId, frames: &mut dyn Iterator<Item = &Frame>) -> Result<()>;

    fn meta_get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>>;

    fn meta_set(&self, name: &str, value: &[u8]) -> Result<()>;

    /// Deletes everything stored for `vault`, all or nothing: a crash part
    /// way reopens with the vault whole or gone, never half of it.
    fn delete_vault(&self, vault: VaultId) -> Result<()> {
        let _ = vault;
        anyhow::bail!("this store can't delete a vault")
    }

    /// A diagnostic when `error`, from [`VaultStore::append`], may have
    /// committed anyway; `None` when the append certainly failed.
    fn uncertain(&self, error: &anyhow::Error) -> Option<String>;

    /// The pack half of this store, when it keeps checkpoint packs
    /// (`gen-<n>.pack`). One without never checkpoints; its vaults fold from
    /// genesis.
    fn packs(&self) -> Option<&dyn PackStore> {
        None
    }
}

/// The pack half of a store: the checkpoint generations it keeps, and the
/// only code that knows how to lay one out and seal it.
pub trait PackStore: Send + Sync {
    /// Lays `pack` out as the vault's next local generation and seals it
    /// under `site.key`: the exact bytes a checkpoint frame commits to.
    fn seal_pack(&self, pack: &Pack, site: &PackSite) -> Result<Vec<u8>>;

    /// Installs sealed pack bytes as `vault`'s newest generation. Every
    /// frame stays: only a remote collects behind a checkpoint.
    fn install_pack(&self, vault: VaultId, sealed: &[u8]) -> Result<()>;

    /// The sealed bytes of `vault`'s newest local pack that verifies.
    fn load_pack(&self, vault: VaultId) -> Result<Option<Vec<u8>>>;

    /// Opens sealed pack bytes of `vault`, local or fetched, with the key
    /// of the epoch its header names.
    fn open_pack(
        &self,
        sealed: &[u8],
        vault: VaultId,
        key_for: &dyn Fn(&EpochId) -> Option<EpochKey>,
    ) -> Result<Pack>;
}

/// Installs `sealed` as `vault`'s pack, re-sealing `pack` as this device's
/// own generation when the store can't take it byte for byte. A store
/// without packs keeps none.
pub fn install_or_reseal(
    store: &dyn VaultStore,
    vault: VaultId,
    pack: &Pack,
    sealed: &[u8],
    site: &PackSite,
) -> Result<()> {
    let Some(packs) = store.packs() else {
        return Ok(());
    };
    if packs.install_pack(vault, sealed).is_err() {
        let fresh = packs.seal_pack(pack, site)?;
        packs.install_pack(vault, &fresh)?;
    }
    Ok(())
}

/// Reads the JSON metadata value `name`.
pub fn get_json<T: DeserializeOwned>(store: &dyn VaultStore, name: &str) -> Result<Option<T>> {
    store
        .meta_get(name)?
        .map(|bytes| serde_json::from_slice(&bytes).with_context(|| format!("reading {name}")))
        .transpose()
}

/// Writes `value` as the JSON metadata value `name`.
pub fn set_json<T: Serialize>(store: &dyn VaultStore, name: &str, value: &T) -> Result<()> {
    // The value may be secret (a remote's credentials): wipe the bytes.
    let bytes = Zeroizing::new(serde_json::to_vec(value)?);
    store.meta_set(name, &bytes)
}

/// A store in memory, gone when dropped.
pub struct MemoryStore {
    seed: Zeroizing<[u8; 32]>,
    frames: Mutex<Vec<(VaultId, Vec<u8>)>>,
    meta: Mutex<BTreeMap<String, Zeroizing<Vec<u8>>>>,
}

impl MemoryStore {
    pub fn new(device_seed: [u8; 32]) -> Self {
        Self {
            seed: Zeroizing::new(device_seed),
            frames: Mutex::default(),
            meta: Mutex::default(),
        }
    }
}

impl VaultStore for MemoryStore {
    fn device_seed(&self) -> &[u8; 32] {
        &self.seed
    }

    fn for_each_frame(&self, each: &mut dyn FnMut(VaultId, &[u8]) -> Result<()>) -> Result<()> {
        let frames = self.frames.lock().unwrap_or_else(|e| e.into_inner());
        frames
            .iter()
            .try_for_each(|(vault, frame)| each(*vault, frame))
    }

    fn append(&self, vault: VaultId, frames: &mut dyn Iterator<Item = &Frame>) -> Result<()> {
        let staged: Vec<_> = frames.map(|f| (vault, f.encode())).collect();
        self.frames
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .extend(staged);
        Ok(())
    }

    fn meta_get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let meta = self.meta.lock().unwrap_or_else(|e| e.into_inner());
        Ok(meta.get(name).cloned())
    }

    fn meta_set(&self, name: &str, value: &[u8]) -> Result<()> {
        self.meta
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(name.into(), Zeroizing::new(value.to_vec()));
        Ok(())
    }

    fn delete_vault(&self, vault: VaultId) -> Result<()> {
        self.frames
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(id, _)| *id != vault);
        let prefix = format!("vault/{vault}/");
        self.meta
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|name, _| !name.starts_with(&prefix));
        Ok(())
    }

    fn uncertain(&self, _: &anyhow::Error) -> Option<String> {
        None
    }
}
