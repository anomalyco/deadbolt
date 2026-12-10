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

mod biometric;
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
    DeviceRoot, FsBlocks, NoopAnchor, RollbackAnchor, RollbackToken, VaultDir, VaultReader,
};
use zeroize::Zeroizing;

use biometric::{
    biometric_token_in, clear_all_biometric_slots, commit_biometric_in, enroll_biometric_in,
    rollback_biometric_in, unseal_biometric,
};
pub use kdf::KdfParams;
pub(crate) use kdf::random_key;
use kdf::{KEY_LEN, KdfHeader, SecretKey, make_passphrase_slot, open_passphrase_slot};
pub use packs::open_sealed_pack;
pub use split::migrate_to_split;
use split::{VaultBlocks, has_unmigrated_private_files, normalize_shared_dir};

use crate::types::{MobileError, Result};

const NO_VAULT: [u8; 32] = [0; 32];
pub(super) const DEVICE_DIR: &str = "device";
pub(super) const VAULTS_DIR: &str = "v";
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
    deadbolt_os::fs::sync_dir(dir).map_err(|e| MobileError::Io {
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

/// Promotes a pending biometric slot while locked (e.g. if the session locked
/// immediately after `KeychainStore.save` succeeded).
pub fn commit_biometric_at(dir: &Path, slot_id: u64) -> Result<()> {
    if !is_initialized(dir) {
        return Err(MobileError::NotInitialized);
    }
    commit_biometric_in(
        &device_blocks(dir)?,
        &dir.join(DEVICE_DIR),
        slot_id,
        sync_dir_path,
    )
}

/// Removes an uncommitted pending biometric slot while locked (e.g. if the
/// session locked while `KeychainStore.save` failed or before saving).
pub fn rollback_biometric_at(dir: &Path, slot_id: u64) -> Result<bool> {
    if !is_initialized(dir) {
        return Err(MobileError::NotInitialized);
    }
    rollback_biometric_in(
        &device_blocks(dir)?,
        &dir.join(DEVICE_DIR),
        slot_id,
        sync_dir_path,
    )
}

const DELETED_PREFIX: &str = ".deleted-";

/// Renames `dir` (`v/<vault>`) to `v/.deleted-<vault>`, outside the vault
/// names `for_each_frame` opens, then clears it.
fn move_aside(dir: &Path, vault: &VaultId) -> Result<()> {
    let io = |e: std::io::Error| MobileError::Io {
        message: e.to_string(),
    };
    let Some(parent) = dir.parent() else {
        return Ok(());
    };
    let to = parent.join(format!("{DELETED_PREFIX}{vault}"));
    if to.exists() {
        fs::remove_dir_all(&to).map_err(io)?;
    }
    match fs::rename(dir, &to) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(io(e)),
    }
    sync_dir_path(parent)?;
    fs::remove_dir_all(&to).map_err(io)
}

/// Clears what a delete moved aside and a crash left behind: `.deleted-*`
/// directories, and a shared vault directory whose private one is gone.
fn sweep_deleted(private_dir: &Path, shared_dir: Option<&Path>) {
    let private = private_dir.join(VAULTS_DIR);
    let mut dirs = vec![private.clone()];
    dirs.extend(shared_dir.map(|d| d.join(VAULTS_DIR)));
    for (n, dir) in dirs.iter().enumerate() {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let orphan = n > 0
                && data_encoding::HEXLOWER
                    .decode(name.as_bytes())
                    .is_ok_and(|b| b.len() == 32)
                && !private.join(&*name).exists();
            if (name.starts_with(DELETED_PREFIX) || orphan)
                && let Err(error) = fs::remove_dir_all(entry.path())
            {
                tracing::warn!(%error, "clearing a deleted vault's files failed");
            }
        }
    }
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
            if has_unmigrated_private_files(sp)? {
                return Err(MobileError::Conflict {
                    message: "legacy shared storage has not finished migrating to split layout"
                        .into(),
                });
            }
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
        let dev_dir = private_dir.join(DEVICE_DIR);
        Self::open_with(private_dir, shared_dir, |device| {
            unseal_biometric(device.blocks(), &dev_dir, key)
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
            if has_unmigrated_private_files(sp)? {
                return Err(MobileError::Conflict {
                    message: "legacy shared storage has not finished migrating to split layout"
                        .into(),
                });
            }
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
        sweep_deleted(private_dir, shared.as_deref());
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

    pub(crate) fn mark_self_rolled_back(&self, vault: VaultId) -> Result<()> {
        lock(&self.inner).self_rolled_back.insert(vault);
        self.meta_set(&format!("vault/{vault}/{SELF_ROLLED_BACK_FIELD}"), b"true")
            .map_err(MobileError::from_anyhow)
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

    /// Stages a new `biometric-<slot_id>.pending` durably without deleting or
    /// superseding prior committed slots. Callers MUST save the returned key to
    /// the Keychain first and then call `commit_biometric(slot_id)` to promote
    /// it to `.slot` and prune older slots, or `rollback_biometric(slot_id)` if
    /// the Keychain save fails.
    pub fn enroll_biometric(&self, token: &[u8]) -> Result<(u64, SecretKey)> {
        let inner = lock(&self.inner);
        enroll_biometric_in(
            inner.device.blocks(),
            &self.dir.join(DEVICE_DIR),
            &self.root,
            token,
            |d| self.sync_dir(d),
        )
    }

    /// Promotes `biometric-<slot_id>.pending` to `.slot` (or validates an
    /// already-promoted `.slot`) and prunes every older slot, pending file,
    /// temp file, and legacy `biometric.slot`.
    pub fn commit_biometric(&self, slot_id: u64) -> Result<()> {
        let inner = lock(&self.inner);
        commit_biometric_in(
            inner.device.blocks(),
            &self.dir.join(DEVICE_DIR),
            slot_id,
            |d| self.sync_dir(d),
        )
    }

    /// Deletes an uncommitted `biometric-<slot_id>.pending` / `.tmp` file after
    /// its Keychain save failed, never touching already-committed `.slot` files.
    pub fn rollback_biometric(&self, slot_id: u64) -> Result<bool> {
        let inner = lock(&self.inner);
        rollback_biometric_in(
            inner.device.blocks(),
            &self.dir.join(DEVICE_DIR),
            slot_id,
            |d| self.sync_dir(d),
        )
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

    /// Drops the vault's rollback anchor, then moves its private directory
    /// out of `v/` in one rename (the commit point), then its shared one
    /// (packs and outbox). What moved is cleared now, or at the next unlock
    /// after a crash.
    fn delete_vault(&self, vault: VaultId) -> anyhow::Result<()> {
        let mut inner = lock(&self.inner);
        // Closing it releases its writer lock.
        inner.vaults.remove(&vault);
        inner.self_rolled_back.remove(&vault);
        let name = anchor_name(&vault);
        if let Some(previous) = inner.meta.remove(&name) {
            let slots = inner.local.slots.clone();
            if let Err(err) = self.commit_device(&mut inner, &slots) {
                inner.meta.insert(name, previous);
                return Err(err.into());
            }
        }
        let private = self.private_vault_path(vault);
        let shared = self.shared_vault_path(vault);
        move_aside(&private, &vault)?;
        if shared != private {
            move_aside(&shared, &vault)?;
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
