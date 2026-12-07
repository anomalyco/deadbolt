//! On-disk `deadbolt-pack` storage for `deadbolt-mobile`.
//!
//! Split layout (iOS) separates `private_dir` (`Application Support/deadbolt`)
//! from `shared_dir` (`<AppGroup>/deadbolt`):
//! - `<private_dir>/device/local-<m>.sealed`: device seed + per-vault rollback
//!   anchors, wrapped under Argon2id passphrase slot.
//! - `<private_dir>/device/biometric-<n>.slot`: device root wrapped under a
//!   32-byte key stored in `Deadbolt.app`'s private iOS Keychain group.
//! - `<private_dir>/v/<vault_id>/`: `members.log`, `wal-<n>.log`,
//!   `local-<m>.sealed`, `LOCK`, and any private `activity-*.log` / `blob/*`.
//! - `<shared_dir>/v/<vault_id>/`: ONLY `gen-<n>.pack` and `outbox/<id>.wrap`
//!   (`DeadboltAutoFill` queue), alongside `<shared_dir>/vaults.json`.
//!
//! Single-directory mode (`shared_dir = None`) stores everything under `dir`.

mod kdf;
mod packs;
mod split;

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use deadbolt_core::v2::{DeviceKeys, Frame, LogKind};
use deadbolt_core::{DeviceId, VaultId};
use deadbolt_engine::{PackStore, VaultStore};
use deadbolt_pack::local::{self, LocalState};
use deadbolt_pack::{
    Blocks, DeviceRoot, FsBlocks, NoopAnchor, RollbackAnchor, RollbackToken, VaultDir, VaultReader,
    names,
};
use zeroize::Zeroizing;

pub use kdf::KdfParams;
pub(crate) use kdf::random_key;
use kdf::{
    KEY_LEN, KdfHeader, SecretKey, make_passphrase_slot, open_biometric_slot, open_passphrase_slot,
    seal_biometric_slot, split_committed_biometric,
};
pub use packs::open_sealed_pack;
pub use split::migrate_to_split;
use split::{VaultBlocks, normalize_shared_dir};

use crate::types::{MobileError, Result};

const NO_VAULT: [u8; 32] = [0; 32];
pub(super) const DEVICE_DIR: &str = "device";
pub(super) const VAULTS_DIR: &str = "v";
const BIOMETRIC_PREFIX: &str = "biometric-";
const BIOMETRIC_SUFFIX: &str = ".slot";
const BIOMETRIC_TMP_SUFFIX: &str = ".tmp";
const LEGACY_BIOMETRIC_FILE: &str = "biometric.slot";

fn list_biometric_slots(blocks: &FsBlocks) -> Result<Vec<(u64, String)>> {
    let mut slots: Vec<(u64, String)> = blocks
        .list_prefix(BIOMETRIC_PREFIX)
        .map_err(pack_err)?
        .into_iter()
        .filter_map(|name| {
            let generation = names::parse_numbered(&name, BIOMETRIC_PREFIX, BIOMETRIC_SUFFIX)?;
            Some((generation, name))
        })
        .collect();
    slots.sort_by_key(|(generation, _)| *generation);
    Ok(slots)
}

/// Selects the newest structurally complete committed `biometric-<n>.slot`
/// generation, skipping truncated/torn newest files while NEVER falling back
/// across AEAD authentication failures on a complete committed slot.
fn read_newest_biometric_slot(blocks: &FsBlocks) -> Result<Option<Vec<u8>>> {
    let slots = list_biometric_slots(blocks)?;
    for (_, name) in slots.into_iter().rev() {
        match blocks.read_all(&name) {
            Ok(bytes) => {
                if split_committed_biometric(&bytes).is_some() {
                    return Ok(Some(bytes));
                }
            }
            Err(e) if e.is_not_found() => continue,
            Err(e) => return Err(pack_err(e)),
        }
    }
    Ok(None)
}

fn clear_all_biometric_slots(blocks: &FsBlocks) -> Result<bool> {
    let names = blocks.list_prefix(BIOMETRIC_PREFIX).map_err(pack_err)?;
    let mut deleted_any = false;
    for name in names {
        deleted_any |= blocks.delete(&name).map_err(pack_err)?;
    }
    deleted_any |= blocks.delete(LEGACY_BIOMETRIC_FILE).map_err(pack_err)?;
    Ok(deleted_any)
}
const APPEND_UNCERTAIN_PREFIX: &str = "mobile-append-uncertain:";
const SELF_ROLLED_BACK_FIELD: &str = "self_rolled_back";

type MetaMap = BTreeMap<String, Zeroizing<Vec<u8>>>;

pub(super) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn encode_meta(out: &mut Zeroizing<Vec<u8>>, meta: &MetaMap) {
    out.extend_from_slice(&(meta.len() as u32).to_be_bytes());
    for (name, value) in meta {
        out.extend_from_slice(&(name.len() as u16).to_be_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&(value.len() as u32).to_be_bytes());
        out.extend_from_slice(value);
    }
}

fn decode_meta(mut bytes: &[u8]) -> Result<MetaMap> {
    let corrupt = || MobileError::Corrupt {
        message: "local state body is malformed".into(),
    };
    let mut take = |n: usize| -> Result<&[u8]> {
        let (head, rest) = bytes.split_at_checked(n).ok_or_else(corrupt)?;
        bytes = rest;
        Ok(head)
    };
    let count = u32::from_be_bytes(take(4)?.try_into().map_err(|_| corrupt())?);
    let mut meta = MetaMap::new();
    for _ in 0..count {
        let nlen = u16::from_be_bytes(take(2)?.try_into().map_err(|_| corrupt())?);
        let name = String::from_utf8(take(usize::from(nlen))?.to_vec()).map_err(|_| corrupt())?;
        let vlen = u32::from_be_bytes(take(4)?.try_into().map_err(|_| corrupt())?);
        meta.insert(name, Zeroizing::new(take(vlen as usize)?.to_vec()));
    }
    if !bytes.is_empty() {
        return Err(corrupt());
    }
    Ok(meta)
}

pub(super) fn create_private_dir(dir: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir).map_err(|e| MobileError::Io {
        message: e.to_string(),
    })?;
    #[cfg(unix)]
    {
        let meta = fs::symlink_metadata(dir).map_err(|e| MobileError::Io {
            message: e.to_string(),
        })?;
        if meta.file_type().is_symlink() {
            return Err(MobileError::Corrupt {
                message: format!("{} is a symbolic link", dir.display()),
            });
        }
        fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).map_err(
            |e| MobileError::Io {
                message: e.to_string(),
            },
        )?;
    }
    Ok(())
}

pub(crate) fn pack_err(err: deadbolt_pack::Error) -> MobileError {
    match err {
        deadbolt_pack::Error::Locked => MobileError::Conflict {
            message: "device store is already open".into(),
        },
        e @ (deadbolt_pack::Error::CorruptLocal { .. }
        | deadbolt_pack::Error::CorruptLog { .. }
        | deadbolt_pack::Error::CorruptPack { .. }
        | deadbolt_pack::Error::RollbackDetected { .. }
        | deadbolt_pack::Error::Decrypt) => MobileError::Corrupt {
            message: e.to_string(),
        },
        other => MobileError::Io {
            message: other.to_string(),
        },
    }
}

pub(super) fn sync_dir_path(dir: &Path) -> Result<()> {
    let dir_handle = fs::File::open(dir).map_err(|e| MobileError::Io {
        message: format!("opening directory {} for fsync failed: {e}", dir.display()),
    })?;
    dir_handle.sync_all().map_err(|e| MobileError::Io {
        message: format!("fsyncing directory {} failed: {e}", dir.display()),
    })
}

fn device_blocks(dir: &Path) -> Result<FsBlocks> {
    create_private_dir(&dir.join(DEVICE_DIR))?;
    FsBlocks::open(dir.join(DEVICE_DIR)).map_err(pack_err)
}

pub fn is_initialized(dir: &Path) -> bool {
    let device = dir.join(DEVICE_DIR);
    device.is_dir()
        && FsBlocks::open(device)
            .is_ok_and(|blocks| !matches!(local::peek_slots(&blocks), Ok(None)))
}

fn biometric_token_in(blocks: &FsBlocks) -> Result<Option<Vec<u8>>> {
    Ok(read_newest_biometric_slot(blocks)?
        .and_then(|file| split_committed_biometric(&file).map(|(t, _)| t.to_vec())))
}

pub fn biometric_token_at(dir: &Path) -> Result<Option<Vec<u8>>> {
    if !is_initialized(dir) {
        return Err(MobileError::NotInitialized);
    }
    biometric_token_in(&device_blocks(dir)?)
}

pub fn clear_biometric_at(dir: &Path) -> Result<bool> {
    if !is_initialized(dir) {
        return Err(MobileError::NotInitialized);
    }
    clear_all_biometric_slots(&device_blocks(dir)?)
}

fn anchor_name(vault: &VaultId) -> String {
    format!("anchor/{vault}")
}

struct VaultAnchor {
    anchored: Option<RollbackToken>,
    stored: Cell<Option<RollbackToken>>,
}

impl VaultAnchor {
    fn of(meta: &MetaMap, vault: &VaultId) -> Result<Self> {
        let anchored = match meta.get(&anchor_name(vault)) {
            Some(bytes) => {
                Some(
                    RollbackToken::from_bytes(bytes).ok_or_else(|| MobileError::Corrupt {
                        message: "vault rollback anchor is malformed".into(),
                    })?,
                )
            }
            None => None,
        };
        Ok(Self {
            anchored,
            stored: Cell::new(None),
        })
    }
}

impl RollbackAnchor for VaultAnchor {
    fn load(&self) -> deadbolt_pack::Result<Option<RollbackToken>> {
        Ok(self.stored.get().or(self.anchored))
    }

    fn store(&self, token: &RollbackToken) -> deadbolt_pack::Result<()> {
        self.stored.set(Some(*token));
        Ok(())
    }
}

fn vault_meta_key(name: &str) -> Result<Option<(VaultId, &str)>> {
    let Some(rest) = name.strip_prefix("vault/") else {
        return Ok(None);
    };
    let parsed = rest.split_once('/').and_then(|(id, rest)| {
        let bytes = data_encoding::HEXLOWER.decode(id.as_bytes()).ok()?;
        Some((VaultId::from_bytes(bytes.try_into().ok()?), rest))
    });
    parsed.map(Some).ok_or_else(|| MobileError::Corrupt {
        message: format!("{name} names no vault"),
    })
}

pub(super) struct HeldVault {
    pub(super) dir: VaultDir<VaultBlocks>,
    local: Option<LocalState>,
    meta: MetaMap,
}

pub(super) struct StoreInner {
    device: VaultDir<FsBlocks>,
    local: LocalState,
    meta: MetaMap,
    vaults: BTreeMap<VaultId, HeldVault>,
    self_rolled_back: BTreeSet<VaultId>,
}

/// Unlocked mobile store holding `root` and `seed` in `Zeroizing` memory.
pub struct MobileStore {
    dir: PathBuf,
    shared_dir: Option<PathBuf>,
    device_id: DeviceId,
    root: SecretKey,
    seed: SecretKey,
    pub(super) inner: Mutex<StoreInner>,
    #[cfg(test)]
    fail_meta_substr: Mutex<Option<String>>,
    #[cfg(test)]
    fail_meta_get_substr: Mutex<Option<String>>,
    #[cfg(test)]
    fail_dir_sync: AtomicBool,
}

impl MobileStore {
    pub fn init(dir: &Path, passphrase: &[u8], seed: &[u8; 32], params: KdfParams) -> Result<Self> {
        Self::init_split(dir, None, passphrase, seed, params)
    }

    pub fn init_split(
        private_dir: &Path,
        shared_dir: Option<&Path>,
        passphrase: &[u8],
        seed: &[u8; 32],
        params: KdfParams,
    ) -> Result<Self> {
        create_private_dir(private_dir)?;
        let shared = normalize_shared_dir(private_dir, shared_dir);
        if let Some(ref sp) = shared {
            create_private_dir(sp)?;
        }
        let (device, _) = VaultDir::open(device_blocks(private_dir)?).map_err(pack_err)?;
        if local::peek_slots(device.blocks())
            .map_err(pack_err)?
            .is_some()
        {
            return Err(MobileError::AlreadyInitialized);
        }
        let root = random_key()?;
        let slots = make_passphrase_slot(&KdfHeader::generate(params)?, passphrase, &root)?;
        let device_root = DeviceRoot::from_bytes(&root);
        if local::open(device.blocks(), &NoopAnchor, &NO_VAULT, &device_root)
            .map_err(pack_err)?
            .is_some()
        {
            return Err(MobileError::AlreadyInitialized);
        }
        let mut body = Zeroizing::new(seed.to_vec());
        encode_meta(&mut body, &MetaMap::new());
        let state = local::commit(
            device.blocks(),
            &NoopAnchor,
            &NO_VAULT,
            &device_root,
            None,
            &slots,
            &body,
        )
        .map_err(pack_err)?;
        Ok(Self::new(
            private_dir,
            shared,
            device,
            root,
            Zeroizing::new(*seed),
            state,
            MetaMap::new(),
        ))
    }

    pub fn unlock_passphrase(dir: &Path, passphrase: &[u8]) -> Result<Self> {
        Self::unlock_passphrase_split(dir, None, passphrase)
    }

    pub fn unlock_passphrase_split(
        private_dir: &Path,
        shared_dir: Option<&Path>,
        passphrase: &[u8],
    ) -> Result<Self> {
        Self::open_with(private_dir, shared_dir, |device| {
            let slots = local::peek_slots(device.blocks())
                .map_err(pack_err)?
                .ok_or(MobileError::NotInitialized)?;
            open_passphrase_slot(&slots, passphrase)
        })
    }

    pub fn unlock_biometric(dir: &Path, wrapping_key: &[u8]) -> Result<Self> {
        Self::unlock_biometric_split(dir, None, wrapping_key)
    }

    pub fn unlock_biometric_split(
        private_dir: &Path,
        shared_dir: Option<&Path>,
        wrapping_key: &[u8],
    ) -> Result<Self> {
        let key: &[u8; KEY_LEN] = wrapping_key
            .try_into()
            .map_err(|_| MobileError::InvalidBiometric)?;
        Self::open_with(private_dir, shared_dir, |device| {
            let file = read_newest_biometric_slot(device.blocks())?
                .ok_or(MobileError::InvalidBiometric)?;
            open_biometric_slot(&file, key)
        })
    }

    fn open_with(
        private_dir: &Path,
        shared_dir: Option<&Path>,
        unseal: impl FnOnce(&VaultDir<FsBlocks>) -> Result<SecretKey>,
    ) -> Result<Self> {
        if !is_initialized(private_dir) {
            return Err(MobileError::NotInitialized);
        }
        let shared = normalize_shared_dir(private_dir, shared_dir);
        if let Some(ref sp) = shared {
            create_private_dir(sp)?;
        }
        let (device, _) = VaultDir::open(device_blocks(private_dir)?).map_err(pack_err)?;
        let root = unseal(&device)?;
        let state = local::open(
            device.blocks(),
            &NoopAnchor,
            &NO_VAULT,
            &DeviceRoot::from_bytes(&root),
        )
        .map_err(pack_err)?
        .ok_or(MobileError::NotInitialized)?;
        let (seed_bytes, meta_bytes) =
            state
                .body
                .split_first_chunk::<32>()
                .ok_or_else(|| MobileError::Corrupt {
                    message: "local state has no device seed".into(),
                })?;
        let meta = decode_meta(meta_bytes)?;
        Ok(Self::new(
            private_dir,
            shared,
            device,
            root,
            Zeroizing::new(*seed_bytes),
            state,
            meta,
        ))
    }

    fn new(
        dir: &Path,
        shared_dir: Option<PathBuf>,
        device: VaultDir<FsBlocks>,
        root: SecretKey,
        seed: SecretKey,
        local: LocalState,
        meta: MetaMap,
    ) -> Self {
        let device_id = DeviceKeys::from_seed(&seed).device_id();
        Self {
            dir: dir.to_path_buf(),
            shared_dir,
            device_id,
            root,
            seed,
            inner: Mutex::new(StoreInner {
                device,
                local,
                meta,
                vaults: BTreeMap::new(),
                self_rolled_back: BTreeSet::new(),
            }),
            #[cfg(test)]
            fail_meta_substr: Mutex::new(None),
            #[cfg(test)]
            fail_meta_get_substr: Mutex::new(None),
            #[cfg(test)]
            fail_dir_sync: AtomicBool::new(false),
        }
    }

    /// Private directory holding `members.log`, `wal-*.log`, `local-*.sealed`, and `LOCK`.
    pub fn private_vault_path(&self, vault: VaultId) -> PathBuf {
        self.dir.join(VAULTS_DIR).join(vault.to_string())
    }

    /// Shared directory holding `gen-<n>.pack` and `outbox/` for `DeadboltAutoFill`
    /// (equals `private_vault_path` in single-directory mode).
    pub fn shared_vault_path(&self, vault: VaultId) -> PathBuf {
        self.shared_dir
            .as_deref()
            .unwrap_or(&self.dir)
            .join(VAULTS_DIR)
            .join(vault.to_string())
    }

    /// Viewer-visible vault directory (`gen-<n>.pack` and `outbox/`).
    pub fn vault_path(&self, vault: VaultId) -> PathBuf {
        self.shared_vault_path(vault)
    }

    pub fn pack_generation(&self, vault: VaultId) -> Result<Option<u64>> {
        let mut inner = lock(&self.inner);
        Ok(self.held(&mut inner, vault)?.dir.generation())
    }

    pub(super) fn is_rolled_back_locked(&self, inner: &mut StoreInner, vault: VaultId) -> bool {
        if inner.self_rolled_back.contains(&vault) {
            return true;
        }
        let persisted = self.held(inner, vault).is_ok_and(|h| {
            h.meta
                .get(SELF_ROLLED_BACK_FIELD)
                .is_some_and(|v| v.as_slice() == b"true")
        });
        if persisted {
            inner.self_rolled_back.insert(vault);
        }
        persisted
    }

    pub(crate) fn is_self_rolled_back(&self, vault: VaultId) -> bool {
        let mut inner = lock(&self.inner);
        self.is_rolled_back_locked(&mut inner, vault)
    }

    pub(crate) fn mark_self_rolled_back(&self, vault: VaultId) {
        lock(&self.inner).self_rolled_back.insert(vault);
        drop(self.meta_set(&format!("vault/{vault}/{SELF_ROLLED_BACK_FIELD}"), b"true"));
    }

    pub fn verify_passphrase(&self, passphrase: &[u8]) -> bool {
        let slots = lock(&self.inner).local.slots.clone();
        open_passphrase_slot(&slots, passphrase).is_ok_and(|r| *r == *self.root)
    }

    #[cfg(test)]
    pub(crate) fn set_fail_meta_substr_for_test(&self, substr: Option<&str>) {
        *lock(&self.fail_meta_substr) = substr.map(str::to_owned);
    }

    #[cfg(test)]
    pub(crate) fn set_fail_meta_get_substr_for_test(&self, substr: Option<&str>) {
        *lock(&self.fail_meta_get_substr) = substr.map(str::to_owned);
    }

    #[cfg(test)]
    pub(crate) fn set_fail_dir_sync_for_test(&self, fail: bool) {
        self.fail_dir_sync.store(fail, Ordering::SeqCst);
    }

    fn sync_dir(&self, dir: &Path) -> Result<()> {
        #[cfg(test)]
        if self.fail_dir_sync.load(Ordering::SeqCst) {
            return Err(MobileError::Io {
                message: "simulated parent directory fsync failure".into(),
            });
        }
        sync_dir_path(dir)
    }

    /// Writes a new `biometric-<slot_id>.slot` durably without deleting prior
    /// slots. Callers MUST save the returned key to the Keychain first and then
    /// call `commit_biometric(slot_id)` to prune older slots, or
    /// `rollback_biometric(slot_id)` if the Keychain save fails.
    pub fn enroll_biometric(&self, token: &[u8]) -> Result<(u64, SecretKey)> {
        let (key, file) = seal_biometric_slot(&self.root, token)?;
        let inner = lock(&self.inner);
        let blocks = inner.device.blocks();
        let prev_slots = list_biometric_slots(blocks)?;
        let next_gen = prev_slots
            .last()
            .and_then(|(g, _)| g.checked_add(1))
            .unwrap_or(1);
        let tmp_name = format!("{BIOMETRIC_PREFIX}{next_gen}{BIOMETRIC_TMP_SUFFIX}");
        let next_name = format!("{BIOMETRIC_PREFIX}{next_gen}{BIOMETRIC_SUFFIX}");
        drop(blocks.delete(&tmp_name));
        blocks.create_new(&tmp_name, &file).map_err(pack_err)?;
        let dev_dir = self.dir.join(DEVICE_DIR);
        fs::rename(dev_dir.join(&tmp_name), dev_dir.join(&next_name)).map_err(|e| {
            drop(blocks.delete(&tmp_name));
            MobileError::Io {
                message: e.to_string(),
            }
        })?;
        if let Err(err) = self.sync_dir(&dev_dir) {
            drop(blocks.delete(&next_name));
            return Err(err);
        }
        Ok((next_gen, key))
    }

    /// Prunes every biometric slot older than (or different from) `slot_id`
    /// once the caller has durably saved `slot_id`'s wrapping key to Keychain.
    pub fn commit_biometric(&self, slot_id: u64) -> Result<()> {
        let inner = lock(&self.inner);
        let blocks = inner.device.blocks();
        let keep_name = format!("{BIOMETRIC_PREFIX}{slot_id}{BIOMETRIC_SUFFIX}");
        let bytes = match blocks.read_all(&keep_name) {
            Ok(b) => b,
            Err(e) if e.is_not_found() => {
                return Err(MobileError::NotFound {
                    message: format!("biometric slot {slot_id} does not exist"),
                });
            }
            Err(e) => return Err(pack_err(e)),
        };
        if split_committed_biometric(&bytes).is_none() {
            return Err(MobileError::Corrupt {
                message: format!("biometric slot {slot_id} is incomplete"),
            });
        }
        for (generation, name) in list_biometric_slots(blocks)? {
            if generation != slot_id {
                drop(blocks.delete(&name));
            }
        }
        drop(blocks.delete(LEGACY_BIOMETRIC_FILE));
        if let Ok(all) = blocks.list_prefix(BIOMETRIC_PREFIX) {
            for stale_tmp in all
                .into_iter()
                .filter(|n| n.ends_with(BIOMETRIC_TMP_SUFFIX))
            {
                drop(blocks.delete(&stale_tmp));
            }
        }
        self.sync_dir(&self.dir.join(DEVICE_DIR))
    }

    /// Deletes a newly enrolled biometric slot after its Keychain save failed,
    /// keeping all prior slots intact.
    pub fn rollback_biometric(&self, slot_id: u64) -> Result<bool> {
        let inner = lock(&self.inner);
        let blocks = inner.device.blocks();
        let slot_name = format!("{BIOMETRIC_PREFIX}{slot_id}{BIOMETRIC_SUFFIX}");
        let tmp_name = format!("{BIOMETRIC_PREFIX}{slot_id}{BIOMETRIC_TMP_SUFFIX}");
        let mut removed = blocks.delete(&slot_name).map_err(pack_err)?;
        removed |= blocks.delete(&tmp_name).map_err(pack_err)?;
        if removed {
            self.sync_dir(&self.dir.join(DEVICE_DIR))?;
        }
        Ok(removed)
    }

    pub fn biometric_token(&self) -> Result<Option<Vec<u8>>> {
        biometric_token_in(lock(&self.inner).device.blocks())
    }
    pub fn clear_biometric(&self) -> Result<bool> {
        clear_all_biometric_slots(lock(&self.inner).device.blocks())
    }

    fn device_root(&self) -> DeviceRoot {
        DeviceRoot::from_bytes(&self.root)
    }

    pub(super) fn held<'a>(
        &self,
        inner: &'a mut StoreInner,
        vault: VaultId,
    ) -> Result<&'a mut HeldVault> {
        if !inner.vaults.contains_key(&vault) {
            create_private_dir(&self.dir.join(VAULTS_DIR))?;
            let private_path = self.private_vault_path(vault);
            let shared_path = match &self.shared_dir {
                Some(sd) => {
                    create_private_dir(&sd.join(VAULTS_DIR))?;
                    Some(sd.join(VAULTS_DIR).join(vault.to_string()))
                }
                None => None,
            };
            let blocks = VaultBlocks::open(&private_path, shared_path.as_deref())?;
            let (dir, _) = VaultDir::open(blocks).map_err(pack_err)?;
            let anchor = VaultAnchor::of(&inner.meta, &vault)?;
            let local = local::open(dir.blocks(), &anchor, vault.as_bytes(), &self.device_root())
                .map_err(pack_err)?;
            let meta = match &local {
                Some(state) => decode_meta(&state.body)?,
                None => MetaMap::new(),
            };
            self.record_anchor(inner, &vault, &anchor)?;
            inner.vaults.insert(vault, HeldVault { dir, local, meta });
        }
        inner
            .vaults
            .get_mut(&vault)
            .ok_or_else(|| MobileError::Corrupt {
                message: "opened vault missing".into(),
            })
    }

    fn put_device_meta(&self, inner: &mut StoreInner, name: String, val: Vec<u8>) -> Result<()> {
        let prev = inner.meta.insert(name.clone(), Zeroizing::new(val));
        let slots = inner.local.slots.clone();
        if let Err(err) = self.commit_device(inner, &slots) {
            match prev {
                Some(v) => drop(inner.meta.insert(name, v)),
                None => drop(inner.meta.remove(&name)),
            }
            return Err(err);
        }
        Ok(())
    }

    fn record_anchor(
        &self,
        inner: &mut StoreInner,
        vault: &VaultId,
        anchor: &VaultAnchor,
    ) -> Result<()> {
        let Some(token) = anchor.stored.get() else {
            return Ok(());
        };
        self.put_device_meta(inner, anchor_name(vault), token.to_bytes().to_vec())
    }

    fn commit_device(&self, inner: &mut StoreInner, slots: &[u8]) -> Result<()> {
        let mut body = Zeroizing::new(self.seed.to_vec());
        encode_meta(&mut body, &inner.meta);
        inner.local = local::commit(
            inner.device.blocks(),
            &NoopAnchor,
            &NO_VAULT,
            &self.device_root(),
            Some(&inner.local),
            slots,
            &body,
        )
        .map_err(pack_err)?;
        Ok(())
    }
}

impl VaultStore for MobileStore {
    fn device_seed(&self) -> &[u8; 32] {
        &self.seed
    }

    fn for_each_frame(
        &self,
        each: &mut dyn FnMut(VaultId, &[u8]) -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        let mut ids = Vec::new();
        match fs::read_dir(self.dir.join(VAULTS_DIR)) {
            Ok(entries) => {
                for entry in entries {
                    let name = entry?.file_name();
                    let name = name.to_string_lossy();
                    if let Ok(bytes) = data_encoding::HEXLOWER.decode(name.as_bytes())
                        && let Ok(arr) = <[u8; 32]>::try_from(bytes)
                    {
                        ids.push(VaultId::from_bytes(arr));
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        ids.sort();
        for id in ids {
            let frames = {
                let mut inner = lock(&self.inner);
                let held = self.held(&mut inner, id)?;
                let reader = VaultReader::open(held.dir.blocks())?;
                let mut frames = reader.members()?;
                frames.extend(reader.wal()?);
                frames
            };
            for frame in &frames {
                each(id, frame)?;
            }
        }
        Ok(())
    }

    fn append(
        &self,
        vault: VaultId,
        frames: &mut dyn Iterator<Item = &Frame>,
    ) -> anyhow::Result<()> {
        let batch: Vec<&Frame> = frames.collect();
        let mut inner = lock(&self.inner);
        if self.is_rolled_back_locked(&mut inner, vault)
            && batch.iter().any(|f| f.header().author == self.device_id)
        {
            anyhow::bail!("vault detected self-rollback; refusing to append self-authored frame");
        }
        let held = self.held(&mut inner, vault)?;
        for frame in batch {
            let bytes = frame.encode();
            let res = match frame.header().kind.log_kind() {
                LogKind::Member => held.dir.append_member(&bytes),
                LogKind::Data => held.dir.append_wal(&bytes),
            };
            if let Err(err) = res {
                let diag = match &err {
                    deadbolt_pack::Error::Io { source, .. } => {
                        format!("io kind={:?}", source.kind())
                    }
                    _ => "append".into(),
                };
                anyhow::bail!("{APPEND_UNCERTAIN_PREFIX}{diag}");
            }
        }
        Ok(())
    }

    fn meta_get(&self, name: &str) -> anyhow::Result<Option<Zeroizing<Vec<u8>>>> {
        #[cfg(test)]
        if let Some(sub) = lock(&self.fail_meta_get_substr).as_deref()
            && name.contains(sub)
        {
            anyhow::bail!("simulated meta_get failure on {name}");
        }
        let mut inner = lock(&self.inner);
        let meta = match vault_meta_key(name)? {
            Some((vault, rest)) => self.held(&mut inner, vault)?.meta.get(rest),
            None => inner.meta.get(name),
        };
        Ok(meta.cloned())
    }

    fn meta_set(&self, name: &str, value: &[u8]) -> anyhow::Result<()> {
        #[cfg(test)]
        if let Some(sub) = lock(&self.fail_meta_substr).as_deref()
            && name.contains(sub)
        {
            anyhow::bail!("simulated meta_set failure on {name}");
        }
        let mut inner = lock(&self.inner);
        let root = self.device_root();
        match vault_meta_key(name)? {
            Some((vault, rest)) => {
                self.held(&mut inner, vault)?;
                let anchor = VaultAnchor::of(&inner.meta, &vault)?;
                let held = self.held(&mut inner, vault)?;
                held.meta
                    .insert(rest.into(), Zeroizing::new(value.to_vec()));
                let mut body = Zeroizing::new(Vec::new());
                encode_meta(&mut body, &held.meta);
                let state = match local::commit(
                    held.dir.blocks(),
                    &anchor,
                    vault.as_bytes(),
                    &root,
                    held.local.as_ref(),
                    &[],
                    &body,
                ) {
                    Ok(state) => state,
                    Err(err) => {
                        inner.vaults.remove(&vault);
                        return Err(pack_err(err).into());
                    }
                };
                if let Err(err) = self.record_anchor(&mut inner, &vault, &anchor) {
                    inner.vaults.remove(&vault);
                    return Err(err.into());
                }
                if let Some(held) = inner.vaults.get_mut(&vault) {
                    held.local = Some(state);
                }
            }
            None => self.put_device_meta(&mut inner, name.into(), value.to_vec())?,
        }
        Ok(())
    }

    fn uncertain(&self, error: &anyhow::Error) -> Option<String> {
        error
            .to_string()
            .strip_prefix(APPEND_UNCERTAIN_PREFIX)
            .map(str::to_owned)
    }

    fn packs(&self) -> Option<&dyn PackStore> {
        Some(self)
    }
}
