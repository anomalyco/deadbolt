//! The extension's sealed store, laid out as `deadbolt-mobile`'s in
//! [`Files`]: `device/local-<m>.sealed` (the device seed and this device's
//! metadata, sealed under a root the passphrase slot unwraps) and one
//! `deadbolt-pack` directory per vault, `v/<vault>/` (`members.log`,
//! `wal-<n>.log`, and `local-<m>.sealed` for the vault's own metadata,
//! anchored against rollback in the device's state).

use std::cell::Cell;
use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use anyhow::{Context, Result, anyhow, bail};
use deadbolt_core::VaultId;
use deadbolt_core::v2::{Frame, LogKind};
use deadbolt_engine::VaultStore;
use deadbolt_pack::local::{self, LocalState};
use deadbolt_pack::{DeviceRoot, NoopAnchor, RollbackAnchor, RollbackToken, VaultDir, VaultReader};
use zeroize::Zeroizing;

use crate::files::{DirBlocks, Files};
use crate::kdf::{self, KdfParams, SecretKey};

const NO_VAULT: [u8; 32] = [0; 32];
const DEVICE_DIR: &str = "device";
const VAULTS_DIR: &str = "v";
const APPEND_UNCERTAIN: &str = "ext-append-uncertain";

type MetaMap = BTreeMap<String, Zeroizing<Vec<u8>>>;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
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
    let corrupt = || anyhow!("local state body is malformed");
    let mut take = |n: usize| -> Result<&[u8]> {
        let (head, rest) = bytes.split_at_checked(n).ok_or_else(corrupt)?;
        bytes = rest;
        Ok(head)
    };
    let count = u32::from_be_bytes(take(4)?.try_into()?);
    let mut meta = MetaMap::new();
    for _ in 0..count {
        let nlen = u16::from_be_bytes(take(2)?.try_into()?);
        let name = String::from_utf8(take(usize::from(nlen))?.to_vec())?;
        let vlen = u32::from_be_bytes(take(4)?.try_into()?);
        meta.insert(name, Zeroizing::new(take(vlen as usize)?.to_vec()));
    }
    if !bytes.is_empty() {
        return Err(corrupt());
    }
    Ok(meta)
}

/// Whether `files` hold a device that's set up.
pub fn is_initialized(files: &Files) -> bool {
    matches!(local::peek_slots(&files.dir(DEVICE_DIR)), Ok(Some(_)))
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
        let anchored = meta
            .get(&anchor_name(vault))
            .map(|bytes| {
                RollbackToken::from_bytes(bytes)
                    .ok_or_else(|| anyhow!("vault rollback anchor is malformed"))
            })
            .transpose()?;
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
    rest.split_once('/')
        .and_then(|(id, rest)| Some((VaultId::from_hex(id)?, rest)))
        .map(Some)
        .ok_or_else(|| anyhow!("{name} names no vault"))
}

struct HeldVault {
    dir: VaultDir<DirBlocks>,
    local: Option<LocalState>,
    meta: MetaMap,
}

struct Inner {
    device: VaultDir<DirBlocks>,
    local: LocalState,
    meta: MetaMap,
    vaults: BTreeMap<VaultId, HeldVault>,
}

/// The unlocked store: the device root and seed, in memory only.
pub struct ExtStore {
    files: Files,
    root: SecretKey,
    seed: SecretKey,
    /// None once closed: every directory's writer lock is released, so the
    /// next unlock can open them while a task still holds this store.
    inner: Mutex<Option<Inner>>,
}

fn closed() -> anyhow::Error {
    deadbolt_engine::fail(
        deadbolt_proto::daemon::ErrorCode::Locked,
        "Deadbolt is locked",
    )
}

impl ExtStore {
    /// Sets the device up: `seed` is its key, sealed with `passphrase`.
    pub fn init(
        files: &Files,
        passphrase: &[u8],
        seed: &[u8; 32],
        params: KdfParams,
    ) -> Result<Self> {
        let (device, _) = VaultDir::open(files.dir(DEVICE_DIR))?;
        if local::peek_slots(device.blocks())?.is_some() {
            bail!("this device is already set up");
        }
        let root = kdf::random_key()?;
        let slots = kdf::make_passphrase_slot(params, passphrase, &root)?;
        let device_root = DeviceRoot::from_bytes(&root);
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
        )?;
        Ok(Self::new(
            files.clone(),
            device,
            root,
            Zeroizing::new(*seed),
            state,
            MetaMap::new(),
        ))
    }

    /// Opens the store with `passphrase`; `wrong_passphrase` if it isn't.
    pub fn unlock(files: &Files, passphrase: &[u8]) -> Result<Self> {
        let (device, _) = VaultDir::open(files.dir(DEVICE_DIR))?;
        let slots = local::peek_slots(device.blocks())?
            .ok_or_else(|| anyhow!("this device isn't set up"))?;
        let root = kdf::open_passphrase_slot(&slots, passphrase)?;
        let state = local::open(
            device.blocks(),
            &NoopAnchor,
            &NO_VAULT,
            &DeviceRoot::from_bytes(&root),
        )?
        .ok_or_else(|| anyhow!("this device isn't set up"))?;
        let (seed, meta) = state
            .body
            .split_first_chunk::<32>()
            .ok_or_else(|| anyhow!("local state has no device seed"))?;
        let meta = decode_meta(meta)?;
        let seed = Zeroizing::new(*seed);
        Ok(Self::new(files.clone(), device, root, seed, state, meta))
    }

    fn new(
        files: Files,
        device: VaultDir<DirBlocks>,
        root: SecretKey,
        seed: SecretKey,
        local: LocalState,
        meta: MetaMap,
    ) -> Self {
        Self {
            files,
            root,
            seed,
            inner: Mutex::new(Some(Inner {
                device,
                local,
                meta,
                vaults: BTreeMap::new(),
            })),
        }
    }

    /// Releases every directory: the store answers nothing more.
    pub fn close(&self) {
        lock(&self.inner).take();
    }

    fn open_inner(&self) -> Result<MutexGuard<'_, Option<Inner>>> {
        let guard = lock(&self.inner);
        if guard.is_none() {
            return Err(closed());
        }
        Ok(guard)
    }

    pub fn files(&self) -> &Files {
        &self.files
    }

    /// Whether `passphrase` is this device's (a passkey ceremony's check).
    pub fn verify_passphrase(&self, passphrase: &[u8]) -> Result<bool> {
        let slots = self
            .open_inner()?
            .as_ref()
            .map(|inner| inner.local.slots.clone())
            .unwrap_or_default();
        match kdf::open_passphrase_slot(&slots, passphrase) {
            Ok(root) => Ok(*root == *self.root),
            Err(e) if deadbolt_engine::code(&e).is_some() => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Seals the root under a new passphrase; the old one stops working.
    pub fn change_passphrase(&self, passphrase: &[u8], params: KdfParams) -> Result<()> {
        let slots = kdf::make_passphrase_slot(params, passphrase, &self.root)?;
        let mut guard = self.open_inner()?;
        let inner = guard.as_mut().ok_or_else(closed)?;
        self.commit_device(inner, &slots)
    }

    fn device_root(&self) -> DeviceRoot {
        DeviceRoot::from_bytes(&self.root)
    }

    fn held<'a>(&self, inner: &'a mut Inner, vault: VaultId) -> Result<&'a mut HeldVault> {
        if !inner.vaults.contains_key(&vault) {
            let blocks = self.files.dir(format!("{VAULTS_DIR}/{vault}"));
            let (dir, _) = VaultDir::open(blocks)?;
            let anchor = VaultAnchor::of(&inner.meta, &vault)?;
            let local = local::open(dir.blocks(), &anchor, vault.as_bytes(), &self.device_root())?;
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
            .ok_or_else(|| anyhow!("opened vault missing"))
    }

    fn put_device_meta(&self, inner: &mut Inner, name: String, value: Vec<u8>) -> Result<()> {
        let previous = inner.meta.insert(name.clone(), Zeroizing::new(value));
        let slots = inner.local.slots.clone();
        if let Err(err) = self.commit_device(inner, &slots) {
            match previous {
                Some(v) => drop(inner.meta.insert(name, v)),
                None => drop(inner.meta.remove(&name)),
            }
            return Err(err);
        }
        Ok(())
    }

    fn record_anchor(
        &self,
        inner: &mut Inner,
        vault: &VaultId,
        anchor: &VaultAnchor,
    ) -> Result<()> {
        let Some(token) = anchor.stored.get() else {
            return Ok(());
        };
        self.put_device_meta(inner, anchor_name(vault), token.to_bytes().to_vec())
    }

    fn commit_device(&self, inner: &mut Inner, slots: &[u8]) -> Result<()> {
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
        )?;
        Ok(())
    }

    fn vault_ids(&self) -> Vec<VaultId> {
        let mut ids: Vec<VaultId> = self
            .files
            .list(VAULTS_DIR)
            .into_iter()
            .filter_map(|name| VaultId::from_hex(name.split('/').next()?))
            .collect();
        ids.sort();
        ids.dedup();
        ids
    }
}

impl VaultStore for ExtStore {
    fn device_seed(&self) -> &[u8; 32] {
        &self.seed
    }

    fn for_each_frame(&self, each: &mut dyn FnMut(VaultId, &[u8]) -> Result<()>) -> Result<()> {
        for id in self.vault_ids() {
            let frames = {
                let mut guard = self.open_inner()?;
                let inner = guard.as_mut().ok_or_else(closed)?;
                let held = self.held(inner, id)?;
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

    fn append(&self, vault: VaultId, frames: &mut dyn Iterator<Item = &Frame>) -> Result<()> {
        let mut guard = self.open_inner()?;
        let inner = guard.as_mut().ok_or_else(closed)?;
        let held = self.held(inner, vault)?;
        for frame in frames {
            let bytes = frame.encode();
            let appended = match frame.header().kind.log_kind() {
                LogKind::Member => held.dir.append_member(&bytes),
                LogKind::Data => held.dir.append_wal(&bytes),
            };
            appended.context(APPEND_UNCERTAIN)?;
        }
        Ok(())
    }

    fn meta_get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let mut guard = self.open_inner()?;
        let inner = guard.as_mut().ok_or_else(closed)?;
        let meta = match vault_meta_key(name)? {
            Some((vault, rest)) => self.held(inner, vault)?.meta.get(rest),
            None => inner.meta.get(name),
        };
        Ok(meta.cloned())
    }

    fn meta_set(&self, name: &str, value: &[u8]) -> Result<()> {
        let mut guard = self.open_inner()?;
        let inner = guard.as_mut().ok_or_else(closed)?;
        let root = self.device_root();
        let Some((vault, rest)) = vault_meta_key(name)? else {
            return self.put_device_meta(inner, name.into(), value.to_vec());
        };
        self.held(inner, vault)?;
        let anchor = VaultAnchor::of(&inner.meta, &vault)?;
        let held = self.held(inner, vault)?;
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
                return Err(err.into());
            }
        };
        if let Err(err) = self.record_anchor(inner, &vault, &anchor) {
            inner.vaults.remove(&vault);
            return Err(err);
        }
        if let Some(held) = inner.vaults.get_mut(&vault) {
            held.local = Some(state);
        }
        Ok(())
    }

    /// Drops the vault's rollback anchor, then its directory, in one batch:
    /// IndexedDB takes both or neither.
    fn delete_vault(&self, vault: VaultId) -> Result<()> {
        let mut guard = self.open_inner()?;
        let inner = guard.as_mut().ok_or_else(closed)?;
        inner.vaults.remove(&vault);
        let name = anchor_name(&vault);
        if let Some(previous) = inner.meta.remove(&name) {
            let slots = inner.local.slots.clone();
            if let Err(err) = self.commit_device(inner, &slots) {
                inner.meta.insert(name, previous);
                return Err(err);
            }
        }
        self.files.remove_dir(&format!("{VAULTS_DIR}/{vault}"));
        Ok(())
    }

    fn uncertain(&self, error: &anyhow::Error) -> Option<String> {
        (error.to_string() == APPEND_UNCERTAIN).then(|| format!("{error:#}"))
    }
}
