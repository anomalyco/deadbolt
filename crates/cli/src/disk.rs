//! This device's storage: sealed local state and each vault's frame logs, in
//! `deadbolt-pack` directories.
//!
//! Directories are `0700` and files `0600`.
//!
//! ```text
//! <data>/                       mode 0700
//!   device/                     the device's own directory (a pseudo-vault, id 0)
//!     local-<m>.sealed          seed + metadata, sealed under the device root,
//!                               with the passphrase slot in its header; the
//!                               metadata holds each vault's rollback anchor
//!     biometric.slot            the root wrapped under a platform key, beside
//!                               its opaque token; created and deleted whole
//!     activity-<k>.log          sealed Activity rows
//!     LOCK                      held while unlocked
//!   v/<vault>/                  one vault (see `deadbolt_pack`)
//!     members.log, wal-<n>.log  its frames
//!     gen-<n>.pack              its newest checkpoint pack (`packs`)
//!     local-<m>.sealed          this device's state for the vault: parking
//!                               memory, remote config and credentials
//! ```
//!
//! The device root is a random 256-bit key. The passphrase slot wraps it
//! under Argon2id of the passphrase (parameters and salt beside it, bound as
//! AAD), and the biometric slot under a key the Secure Enclave guards. A
//! wrong passphrase fails the slot's AEAD ([`Error::WrongPassphrase`]); no
//! passphrase hash is stored. Changing the passphrase rewrites only the
//! slot. Member frames are plaintext and data frames sealed under epoch
//! keys, both signed, so the logs need no sealing of their own.
//!
//! The root and seed live, while unlocked, in `deadbolt_os::mem::LockedSecret`s:
//! pages of their own, locked in RAM and wiped before they're freed.

mod activity;
mod kdf;
mod packs;

use std::cell::Cell;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::lock;
use deadbolt_core::VaultId;
use deadbolt_core::v2::{Frame, LogKind};
use deadbolt_pack::local::{self, LocalState};
use deadbolt_pack::{
    Blocks, DeviceRoot, FsBlocks, NoopAnchor, RollbackAnchor, RollbackToken, VaultDir,
};
pub use zeroize::Zeroizing;

pub use activity::{Budget, Dropped};
pub use kdf::KdfParams;
use kdf::{KEY_LEN, KdfHeader, SecretKey};
pub use packs::open_pack;

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The passphrase did not open its slot. A tampered slot is
    /// indistinguishable from a wrong passphrase and also lands here.
    #[error("wrong passphrase")]
    WrongPassphrase,
    #[error("biometric unlock is not enrolled or its key was rejected")]
    InvalidBiometric,
    #[error("a store already exists at {}", .0.display())]
    AlreadyExists(PathBuf),
    #[error("no store at {}", .0.display())]
    NotInitialized(PathBuf),
    #[error("store is already open")]
    InUse,
    #[error("store is corrupted or was tampered with: {0}")]
    Corrupt(String),
    #[error("invalid KDF parameters: {0}")]
    InvalidKdfParams(String),
    #[error("system random number generator failed: {0}")]
    Rng(getrandom::Error),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("storage error: {0}")]
    Pack(deadbolt_pack::Error),
    /// A frame append was attempted but not acknowledged: some of the
    /// frames may be durable. Discard derived state and reopen.
    #[error("frame append outcome is uncertain: {0}")]
    AppendUncertain(String),
}

impl From<deadbolt_pack::Error> for Error {
    fn from(error: deadbolt_pack::Error) -> Self {
        match error {
            deadbolt_pack::Error::Locked => Error::InUse,
            deadbolt_pack::Error::Rng(e) => Error::Rng(e),
            e @ (deadbolt_pack::Error::CorruptLocal { .. }
            | deadbolt_pack::Error::CorruptLog { .. }
            | deadbolt_pack::Error::CorruptPack { .. }
            | deadbolt_pack::Error::RollbackDetected { .. }
            | deadbolt_pack::Error::Decrypt) => Error::Corrupt(e.to_string()),
            e => Error::Pack(e),
        }
    }
}

impl Error {
    /// Safe for operator diagnostics: only the class and I/O kind.
    pub fn append_diagnostic(&self) -> Option<String> {
        match self {
            Self::AppendUncertain(diagnostic) => Some(diagnostic.clone()),
            _ => None,
        }
    }

    pub(crate) fn corrupt(msg: impl Into<String>) -> Self {
        Error::Corrupt(msg.into())
    }
}

const DEVICE: &str = "device";
const VAULTS: &str = "v";
const BIOMETRIC: &str = "biometric.slot";
/// The device directory's local state is bound to this pseudo-vault id.
const NO_VAULT: [u8; 32] = [0; 32];
const SLOT_PASSPHRASE: u8 = 1;
const AAD_PASSPHRASE: &[u8] = b"deadbolt/v2 passphrase slot";
const AAD_BIOMETRIC: &[u8] = b"deadbolt/v2 biometric slot";

#[cfg(any(unix, windows))]
type LiveKey = deadbolt_os::mem::LockedSecret<KEY_LEN>;
#[cfg(not(any(unix, windows)))]
type LiveKey = Zeroizing<[u8; KEY_LEN]>;

#[cfg(any(unix, windows))]
fn live_key(key: &[u8; KEY_LEN]) -> LiveKey {
    LiveKey::from_bytes(key)
}
#[cfg(not(any(unix, windows)))]
fn live_key(key: &[u8; KEY_LEN]) -> LiveKey {
    Zeroizing::new(*key)
}

/// Metadata values by name, as sealed in a local state body.
type Meta = BTreeMap<String, Zeroizing<Vec<u8>>>;

fn encode_meta(out: &mut Zeroizing<Vec<u8>>, meta: &Meta) {
    out.extend_from_slice(&(meta.len() as u32).to_be_bytes());
    for (name, value) in meta {
        out.extend_from_slice(&(name.len() as u16).to_be_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&(value.len() as u32).to_be_bytes());
        out.extend_from_slice(value);
    }
}

fn decode_meta(mut bytes: &[u8]) -> Result<Meta> {
    let corrupt = || Error::corrupt("local state body is malformed");
    let mut take = |n: usize| -> Result<&[u8]> {
        let (head, rest) = bytes.split_at_checked(n).ok_or_else(corrupt)?;
        bytes = rest;
        Ok(head)
    };
    let count = u32::from_be_bytes(take(4)?.try_into().map_err(|_| corrupt())?);
    let mut meta = Meta::new();
    for _ in 0..count {
        let len = u16::from_be_bytes(take(2)?.try_into().map_err(|_| corrupt())?);
        let name = String::from_utf8(take(len.into())?.to_vec()).map_err(|_| corrupt())?;
        let len = u32::from_be_bytes(take(4)?.try_into().map_err(|_| corrupt())?);
        meta.insert(name, Zeroizing::new(take(len as usize)?.to_vec()));
    }
    if !bytes.is_empty() {
        return Err(corrupt());
    }
    Ok(meta)
}

/// The passphrase slot: `1 || kdf header || sealed root`.
fn passphrase_slot(kdf: &KdfHeader, passphrase: &[u8], root: &[u8; KEY_LEN]) -> Result<Vec<u8>> {
    let header = kdf.encode();
    let key = kdf.derive(passphrase)?;
    let sealed = kdf::seal(&key, &[AAD_PASSPHRASE, &header].concat(), root)?;
    Ok([&[SLOT_PASSPHRASE][..], &header, &sealed].concat())
}

fn read_slot(slots: &[u8]) -> Result<(KdfHeader, &[u8])> {
    let (tag, rest) = slots
        .split_first()
        .ok_or_else(|| Error::corrupt("no key slot"))?;
    if *tag != SLOT_PASSPHRASE || rest.len() < kdf::ENCODED_LEN {
        return Err(Error::corrupt("unknown key slot"));
    }
    let (header, sealed) = rest.split_at(kdf::ENCODED_LEN);
    Ok((KdfHeader::decode(header)?, sealed))
}

fn open_slot(slots: &[u8], passphrase: &[u8]) -> Result<SecretKey> {
    let (kdf, sealed) = read_slot(slots)?;
    let key = kdf.derive(passphrase)?;
    kdf::open(&key, &[AAD_PASSPHRASE, &kdf.encode()].concat(), sealed)
        .and_then(|plain| kdf::key_of(&plain))
        .ok_or(Error::WrongPassphrase)
}

fn open_biometric(file: &[u8], key: &[u8; KEY_LEN]) -> Result<SecretKey> {
    let (token, sealed) = split_biometric(file)?;
    kdf::open(key, &[AAD_BIOMETRIC, token].concat(), sealed)
        .and_then(|plain| kdf::key_of(&plain))
        .ok_or(Error::InvalidBiometric)
}

fn split_biometric(file: &[u8]) -> Result<(&[u8], &[u8])> {
    let corrupt = || Error::corrupt("biometric slot is malformed");
    let (len, rest) = file.split_first_chunk::<4>().ok_or_else(corrupt)?;
    rest.split_at_checked(u32::from_be_bytes(*len) as usize)
        .ok_or_else(corrupt)
}

/// Creates `dir` (and missing parents) `0700`, and makes an existing `dir`
/// `0700` too. A symbolic link where the directory belongs is refused: the
/// create would follow it, and the chmod would widen whatever it points at.
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        deadbolt_os::fs::create_private_dir_all(dir)
    }
    #[cfg(not(windows))]
    {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(dir)?;
        #[cfg(unix)]
        {
            if fs::symlink_metadata(dir)?.file_type().is_symlink() {
                return Err(std::io::Error::other(format!(
                    "{} is a symbolic link",
                    dir.display()
                )));
            }
            fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
        }
        Ok(())
    }
}

fn device_blocks(dir: &Path) -> Result<FsBlocks> {
    create_private_dir(&dir.join(DEVICE))?;
    Ok(FsBlocks::open(dir.join(DEVICE))?)
}

/// Whether `dir` holds a device: a local state whose first commit finished.
/// Torn files alone (a crash during setup) aren't a device; a damaged state
/// is one, so unlocking reports it and setup won't replace it.
pub fn is_initialized(dir: &Path) -> bool {
    let device = dir.join(DEVICE);
    device.is_dir()
        && FsBlocks::open(device)
            .is_ok_and(|blocks| !matches!(local::peek_slots(&blocks), Ok(None)))
}

/// Creates a device in `dir` holding `seed`, its root behind `passphrase`.
/// An existing device is never modified.
pub fn init_with_params(
    dir: &Path,
    passphrase: &[u8],
    seed: &[u8; 32],
    params: KdfParams,
) -> Result<Unlocked> {
    params.validate()?;
    create_private_dir(dir)?;
    let (device, _) = VaultDir::open(device_blocks(dir)?)?;
    if local::peek_slots(device.blocks())?.is_some() {
        return Err(Error::AlreadyExists(dir.to_path_buf()));
    }
    let root = kdf::random_key()?;
    let slots = passphrase_slot(&KdfHeader::generate(params)?, passphrase, &root)?;
    let device_root = DeviceRoot::from_bytes(&root);
    // Clears what an earlier setup cut short, so this commit can take its name.
    if local::open(device.blocks(), &NoopAnchor, &NO_VAULT, &device_root)?.is_some() {
        return Err(Error::AlreadyExists(dir.to_path_buf()));
    }
    let mut body = Zeroizing::new(seed.to_vec());
    encode_meta(&mut body, &Meta::new());
    let state = local::commit(
        device.blocks(),
        &NoopAnchor,
        &NO_VAULT,
        &device_root,
        None,
        &slots,
        &body,
    )?;
    Ok(Unlocked::new(dir, device, &root, seed, state, Meta::new()))
}

/// Opens the device in `dir` with `passphrase`.
pub fn unlock(dir: &Path, passphrase: &[u8]) -> Result<Unlocked> {
    open_with(dir, |device| {
        let slots = local::peek_slots(device.blocks())?
            .ok_or_else(|| Error::NotInitialized(dir.to_path_buf()))?;
        open_slot(&slots, passphrase)
    })
}

/// Opens the device in `dir` with the key the platform released for its
/// biometric slot.
pub fn unlock_biometric(dir: &Path, key: &[u8; KEY_LEN]) -> Result<Unlocked> {
    open_with(dir, |device| {
        let file = match device.blocks().read_all(BIOMETRIC) {
            Ok(file) => file,
            Err(e) if e.is_not_found() => return Err(Error::InvalidBiometric),
            Err(e) => return Err(e.into()),
        };
        open_biometric(&file, key)
    })
}

fn open_with(
    dir: &Path,
    root: impl FnOnce(&VaultDir<FsBlocks>) -> Result<SecretKey>,
) -> Result<Unlocked> {
    if !is_initialized(dir) {
        return Err(Error::NotInitialized(dir.to_path_buf()));
    }
    let (device, _) = VaultDir::open(device_blocks(dir)?)?;
    let root = root(&device)?;
    let state = local::open(
        device.blocks(),
        &NoopAnchor,
        &NO_VAULT,
        &DeviceRoot::from_bytes(&root),
    )?
    .ok_or_else(|| Error::NotInitialized(dir.to_path_buf()))?;
    let (seed, meta) = state
        .body
        .split_first_chunk::<32>()
        .ok_or_else(|| Error::corrupt("local state has no seed"))?;
    let meta = decode_meta(meta)?;
    let seed = Zeroizing::new(*seed);
    sweep_deleted(dir);
    Ok(Unlocked::new(dir, device, &root, &seed, state, meta))
}

/// Where a vault being deleted goes: outside `v/`'s vault names, so
/// nothing opens it again.
fn deleted_dir(dir: &Path, vault: &VaultId) -> PathBuf {
    dir.join(VAULTS).join(format!(".deleted-{vault}"))
}

/// Clears what a delete moved aside and a crash left behind.
fn sweep_deleted(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir.join(VAULTS)) else {
        return;
    };
    for entry in entries.flatten() {
        if entry.file_name().to_string_lossy().starts_with(".deleted-")
            && let Err(error) = fs::remove_dir_all(entry.path())
        {
            tracing::warn!(%error, "clearing a deleted vault's files failed");
        }
    }
}

/// The opaque token enrolled beside the biometric slot, read while locked.
pub fn biometric_token(dir: &Path) -> Result<Option<Vec<u8>>> {
    if !is_initialized(dir) {
        return Err(Error::NotInitialized(dir.to_path_buf()));
    }
    match device_blocks(dir)?.read_all(BIOMETRIC) {
        Ok(file) => Ok(Some(split_biometric(&file)?.0.to_vec())),
        Err(e) if e.is_not_found() => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Removes the biometric slot, locked or not. Returns whether there was one.
pub fn clear_biometric(dir: &Path) -> Result<bool> {
    if !is_initialized(dir) {
        return Err(Error::NotInitialized(dir.to_path_buf()));
    }
    Ok(device_blocks(dir)?.delete(BIOMETRIC)?)
}

/// A fresh 256-bit wrapping key for [`Unlocked::set_biometric`].
#[cfg_attr(
    all(not(any(target_os = "macos", windows)), not(test)),
    expect(dead_code, reason = "Quick unlock enrolls on macOS and Windows")
)]
pub fn generate_biometric_key() -> Result<SecretKey> {
    kdf::random_key()
}

/// AEAD-seals a short secret under a 32-byte key (used for Windows quick-unlock envelopes).
#[cfg(windows)]
pub(crate) fn aead_seal_slot(key: &[u8; KEY_LEN], aad: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
    kdf::seal(key, aad, plain)
}

/// AEAD-opens a short secret sealed by [`aead_seal_slot`].
#[cfg(windows)]
pub(crate) fn aead_open_slot(
    key: &[u8; KEY_LEN],
    aad: &[u8],
    sealed: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    kdf::open(key, aad, sealed)
}

/// The device metadata name holding a vault's rollback anchor.
fn anchor_name(vault: &VaultId) -> String {
    format!("anchor/{vault}")
}

/// A vault's rollback anchor: the token of its newest local state, kept in
/// the device's own sealed state, so deleting or restoring a vault's
/// `local-<m>.sealed` is caught. `store` only records the token; the caller
/// commits it to the device after the vault's commit (`record_anchor`), and a
/// crash between the two is a commit one past the anchor, which pack's open
/// accepts and heals.
struct VaultAnchor {
    anchored: Option<RollbackToken>,
    stored: Cell<Option<RollbackToken>>,
}

impl VaultAnchor {
    fn of(meta: &Meta, vault: &VaultId) -> Result<Self> {
        let anchored = match meta.get(&anchor_name(vault)) {
            Some(bytes) => Some(
                RollbackToken::from_bytes(bytes)
                    .ok_or_else(|| Error::corrupt("a vault's rollback anchor is malformed"))?,
            ),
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

/// One vault's directory and this device's state for it.
struct Held {
    dir: VaultDir<FsBlocks>,
    local: Option<LocalState>,
    meta: Meta,
}

struct Inner {
    device: VaultDir<FsBlocks>,
    local: LocalState,
    meta: Meta,
    vaults: BTreeMap<VaultId, Held>,
    activity: Option<activity::Index>,
}

/// An open device. Holds the root and seed in locked memory and the device
/// directory's writer lock; dropping it locks the device.
pub struct Unlocked {
    dir: PathBuf,
    root: LiveKey,
    seed: LiveKey,
    inner: Mutex<Inner>,
    /// Test fault: the frame append that brings this to zero lands, then
    /// reports failure, like a lost sync acknowledgement.
    #[cfg(test)]
    pub(crate) lost_ack: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl std::fmt::Debug for Unlocked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Unlocked")
            .field("dir", &self.dir)
            .finish_non_exhaustive()
    }
}

/// A vault's per-device metadata name: `vault/<id>/<rest>`; `None` for
/// a device-wide name. A `vault/` name without a vault id is refused,
/// never kept with the device's own metadata.
fn vault_meta(name: &str) -> Result<Option<(VaultId, &str)>> {
    let Some(rest) = name.strip_prefix("vault/") else {
        return Ok(None);
    };
    let parsed = rest.split_once('/').and_then(|(id, rest)| {
        let bytes = data_encoding::HEXLOWER.decode(id.as_bytes()).ok()?;
        Some((VaultId::from_bytes(bytes.try_into().ok()?), rest))
    });
    match parsed {
        Some(parsed) => Ok(Some(parsed)),
        None => Err(Error::corrupt(format!("{name} names no vault"))),
    }
}

impl Unlocked {
    fn new(
        dir: &Path,
        device: VaultDir<FsBlocks>,
        root: &[u8; KEY_LEN],
        seed: &[u8; 32],
        local: LocalState,
        meta: Meta,
    ) -> Self {
        Self {
            dir: dir.to_path_buf(),
            root: live_key(root),
            seed: live_key(seed),
            inner: Mutex::new(Inner {
                device,
                local,
                meta,
                vaults: BTreeMap::new(),
                activity: None,
            }),
            #[cfg(test)]
            lost_ack: Default::default(),
        }
    }

    fn inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        lock(&self.inner)
    }

    fn device_root(&self) -> DeviceRoot {
        DeviceRoot::from_bytes(&self.root)
    }

    /// The seed this device's keys derive from.
    pub fn device_seed(&self) -> &[u8; 32] {
        &self.seed
    }

    fn vault_dir(&self, vault: &VaultId) -> PathBuf {
        self.dir.join(VAULTS).join(vault.to_string())
    }

    /// The vault's directory, opened (and created) on first use, its local
    /// state checked against the anchor the device holds for it.
    fn held<'a>(&self, inner: &'a mut Inner, vault: VaultId) -> Result<&'a mut Held> {
        if !inner.vaults.contains_key(&vault) {
            create_private_dir(&self.dir.join(VAULTS))?;
            let path = self.vault_dir(&vault);
            create_private_dir(&path)?;
            let (dir, _) = VaultDir::open(FsBlocks::open(path)?)?;
            let anchor = VaultAnchor::of(&inner.meta, &vault)?;
            let local = local::open(dir.blocks(), &anchor, vault.as_bytes(), &self.device_root())?;
            let meta = match &local {
                Some(state) => decode_meta(&state.body)?,
                None => Meta::new(),
            };
            self.record_anchor(inner, &vault, &anchor)?;
            inner.vaults.insert(vault, Held { dir, local, meta });
        }
        inner
            .vaults
            .get_mut(&vault)
            .ok_or_else(|| Error::corrupt("an opened vault is missing"))
    }

    /// Commits the token a vault's anchor was given, if any, to the device.
    fn record_anchor(
        &self,
        inner: &mut Inner,
        vault: &VaultId,
        anchor: &VaultAnchor,
    ) -> Result<()> {
        let Some(token) = anchor.stored.get() else {
            return Ok(());
        };
        let name = anchor_name(vault);
        let previous = inner
            .meta
            .insert(name.clone(), Zeroizing::new(token.to_bytes().to_vec()));
        let slots = inner.local.slots.clone();
        if let Err(err) = self.commit_device(inner, &slots) {
            // The device didn't take the token: keep its metadata as it was,
            // so the vault's one unanchored commit is healed by a reopen
            // instead of a second one landing on top of it.
            match previous {
                Some(previous) => drop(inner.meta.insert(name, previous)),
                None => drop(inner.meta.remove(&name)),
            }
            return Err(err);
        }
        Ok(())
    }

    /// Calls `each` with every stored frame, vault by vault, membership
    /// first. Stops at the first error.
    pub fn for_each_frame(
        &self,
        each: &mut dyn FnMut(VaultId, &[u8]) -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        let mut ids = Vec::new();
        match fs::read_dir(self.dir.join(VAULTS)) {
            Ok(entries) => {
                for entry in entries {
                    let name = entry?.file_name();
                    let name = name.to_string_lossy();
                    if let Ok(bytes) = data_encoding::HEXLOWER.decode(name.as_bytes())
                        && let Ok(bytes) = <[u8; 32]>::try_from(bytes)
                    {
                        ids.push(VaultId::from_bytes(bytes));
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        ids.sort();
        for id in ids {
            let frames = {
                let mut inner = self.inner();
                let held = self.held(&mut inner, id)?;
                let reader = deadbolt_pack::VaultReader::open(held.dir.blocks())?;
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

    fn map_append_err(e: deadbolt_pack::Error) -> Error {
        Error::AppendUncertain(match &e {
            deadbolt_pack::Error::Io { source, .. } => {
                format!("io kind={:?} os={:?}", source.kind(), source.raw_os_error())
            }
            _ => "append".into(),
        })
    }

    /// Appends `frames` to `vault`'s logs, batching each log's records into a
    /// single write and sync. A crash part way keeps a prefix, every frame of
    /// which stands alone.
    pub fn append_frames(
        &self,
        vault: VaultId,
        frames: &mut dyn Iterator<Item = &Frame>,
    ) -> Result<()> {
        let mut inner = self.inner();
        let held = self.held(&mut inner, vault)?;
        #[cfg(test)]
        if self.lost_ack.load(std::sync::atomic::Ordering::SeqCst) > 0 {
            return self.append_frames_unbatched(held, frames);
        }
        let mut members = Vec::new();
        let mut data = Vec::new();
        for frame in frames {
            let bytes = frame.encode();
            match frame.header().kind.log_kind() {
                LogKind::Member => members.push(bytes),
                LogKind::Data => data.push(bytes),
            }
        }
        if !members.is_empty() {
            let refs: Vec<&[u8]> = members.iter().map(Vec::as_slice).collect();
            held.dir
                .append_member_batch(&refs)
                .map_err(Self::map_append_err)?;
        }
        if !data.is_empty() {
            let refs: Vec<&[u8]> = data.iter().map(Vec::as_slice).collect();
            held.dir
                .append_wal_batch(&refs)
                .map_err(Self::map_append_err)?;
        }
        Ok(())
    }

    #[cfg(test)]
    fn append_frames_unbatched(
        &self,
        held: &mut Held,
        frames: &mut dyn Iterator<Item = &Frame>,
    ) -> Result<()> {
        use std::sync::atomic::Ordering::SeqCst;
        for frame in frames {
            let bytes = frame.encode();
            let result = match frame.header().kind.log_kind() {
                LogKind::Member => held.dir.append_member(&bytes),
                LogKind::Data => held.dir.append_wal(&bytes),
            };
            result.map_err(Self::map_append_err)?;
            if self
                .lost_ack
                .try_update(SeqCst, SeqCst, |n| n.checked_sub(1))
                == Ok(1)
            {
                return Err(Error::AppendUncertain("lost sync acknowledgement".into()));
            }
        }
        Ok(())
    }

    /// Deletes `vault` from this device: its directory and its rollback
    /// anchor. The anchor goes first (a crash then leaves the vault whole and
    /// unanchored, which opens as a vault never anchored does), then one
    /// rename moves the directory out of `v/`, the commit point: before it
    /// the vault is whole, after it gone. What it moved is cleared now, or
    /// at the next unlock after a crash. Pack's files are never renamed
    /// (W1): the rename is of the directory holding them.
    pub fn delete_vault(&self, vault: VaultId) -> Result<()> {
        let mut inner = self.inner();
        // Closing it releases its writer lock.
        inner.vaults.remove(&vault);
        let name = anchor_name(&vault);
        if let Some(previous) = inner.meta.remove(&name) {
            let slots = inner.local.slots.clone();
            if let Err(err) = self.commit_device(&mut inner, &slots) {
                inner.meta.insert(name, previous);
                return Err(err);
            }
        }
        let from = self.vault_dir(&vault);
        let to = deleted_dir(&self.dir, &vault);
        if to.exists() {
            fs::remove_dir_all(&to)?;
        }
        match fs::rename(&from, &to) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        }
        deadbolt_os::fs::sync_dir(&self.dir.join(VAULTS))?;
        fs::remove_dir_all(&to)?;
        Ok(())
    }

    /// Reads a metadata value.
    pub fn meta_get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let mut inner = self.inner();
        let meta = match vault_meta(name)? {
            Some((vault, rest)) => self.held(&mut inner, vault)?.meta.get(rest),
            None => inner.meta.get(name),
        };
        Ok(meta.cloned())
    }

    /// Sets a metadata value, sealing a new local state.
    pub fn meta_set(&self, name: &str, value: &[u8]) -> Result<()> {
        let mut inner = self.inner();
        let root = self.device_root();
        match vault_meta(name)? {
            Some((vault, rest)) => {
                // Open the vault first: that may record its anchor.
                self.held(&mut inner, vault)?;
                let anchor = VaultAnchor::of(&inner.meta, &vault)?;
                let held = self.held(&mut inner, vault)?;
                held.meta
                    .insert(rest.into(), Zeroizing::new(value.to_vec()));
                let mut body = Zeroizing::new(Vec::new());
                encode_meta(&mut body, &held.meta);
                // The vault's commit first, then its token in the device's.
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
                        // The value is in no file: drop the vault, so the next
                        // operation reopens it from what's on disk rather than
                        // serving metadata no local state holds.
                        inner.vaults.remove(&vault);
                        return Err(err.into());
                    }
                };
                // The state is this device's only once the device holds its
                // token. If that fails, the vault is dropped so the next
                // operation reopens it: open sees one commit past the anchor
                // and heals it, where committing again here would write a
                // second unanchored commit that no heal window accepts.
                if let Err(err) = self.record_anchor(&mut inner, &vault, &anchor) {
                    inner.vaults.remove(&vault);
                    return Err(err);
                }
                if let Some(held) = inner.vaults.get_mut(&vault) {
                    held.local = Some(state);
                }
            }
            None => {
                let previous = inner
                    .meta
                    .insert(name.into(), Zeroizing::new(value.to_vec()));
                let slots = inner.local.slots.clone();
                if let Err(err) = self.commit_device(&mut inner, &slots) {
                    // The new value reached no local state: put the old one
                    // back, so a failed write never shows as the device's
                    // metadata.
                    match previous {
                        Some(previous) => drop(inner.meta.insert(name.into(), previous)),
                        None => drop(inner.meta.remove(name)),
                    }
                    return Err(err);
                }
            }
        }
        Ok(())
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

    /// What checks a passphrase against this device without holding it
    /// while the KDF runs.
    pub fn passphrase_check(&self) -> Result<PassphraseCheck> {
        Ok(PassphraseCheck {
            slots: self.inner().local.slots.clone(),
            root: Zeroizing::new(*self.root),
        })
    }

    /// Wraps the root under `key`, beside the opaque platform `token`,
    /// replacing any earlier biometric slot.
    pub fn set_biometric(&self, key: &[u8; KEY_LEN], token: &[u8]) -> Result<()> {
        use std::io::Write;
        if token.is_empty() {
            return Err(Error::InvalidBiometric);
        }
        let sealed = kdf::seal(key, &[AAD_BIOMETRIC, token].concat(), self.root.as_ref())?;
        let file = [&(token.len() as u32).to_be_bytes()[..], token, &sealed].concat();
        let _inner = self.inner();
        let dir = self.dir.join(DEVICE);
        let dest = dir.join(BIOMETRIC);
        // Atomic rename-replace avoids leaving the slot missing on crash and
        // avoids NTFS `DELETE_PENDING` collisions from delete + create_new.
        #[cfg(windows)]
        {
            let (mut tmp, tmp_path) =
                deadbolt_os::fs::create_private_temp_file(&dir, ".biometric-")?;
            let written = (|| -> std::io::Result<()> {
                tmp.write_all(&file)?;
                deadbolt_os::fs::sync_file(&tmp)?;
                drop(tmp);
                deadbolt_os::fs::replace_file_atomic(&tmp_path, &dest)?;
                deadbolt_os::fs::sync_dir(&dir)
            })();
            if written.is_err() {
                let _removed = deadbolt_os::fs::delete_posix(&tmp_path);
            }
            written?;
        }
        #[cfg(not(windows))]
        {
            let mut builder = tempfile::Builder::new();
            builder.prefix(".biometric-");
            #[cfg(unix)]
            builder.permissions(std::os::unix::fs::PermissionsExt::from_mode(0o600));
            let mut tmp = builder.tempfile_in(&dir)?;
            tmp.write_all(&file)?;
            deadbolt_os::fs::sync_file(tmp.as_file())?;
            tmp.persist(&dest).map_err(|e| e.error)?;
            deadbolt_os::fs::sync_dir(&dir)?;
        }
        Ok(())
    }

    /// The enrolled biometric token, if any.
    pub fn biometric_token(&self) -> Result<Option<Vec<u8>>> {
        match self.inner().device.blocks().read_all(BIOMETRIC) {
            Ok(file) => Ok(Some(split_biometric(&file)?.0.to_vec())),
            Err(e) if e.is_not_found() => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Whether `key` opens the biometric slot, as [`unlock_biometric`]
    /// would, while the device stays open.
    pub fn check_biometric(&self, key: &[u8; KEY_LEN]) -> Result<bool> {
        let file = match self.inner().device.blocks().read_all(BIOMETRIC) {
            Ok(file) => file,
            Err(e) if e.is_not_found() => return Ok(false),
            Err(e) => return Err(e.into()),
        };
        Ok(open_biometric(&file, key).is_ok_and(|root| *root == *self.root))
    }

    /// Domain-separated key derived from `device_root` used to seal/open the
    /// Windows Hello `root_refresh_box` so passphrase unlock refreshes the
    /// slot's timestamp with zero interactive Windows Hello dialogs.
    #[cfg(windows)]
    pub fn win_hello_refresh_key(&self) -> Zeroizing<[u8; KEY_LEN]> {
        Zeroizing::new(blake3::derive_key(
            "deadbolt/win-hello-refresh/v1",
            self.root.as_ref(),
        ))
    }

    /// Removes the biometric slot. Returns whether there was one.
    pub fn clear_biometric(&self) -> Result<bool> {
        Ok(self.inner().device.blocks().delete(BIOMETRIC)?)
    }
}

/// The passphrase slot of an open device, from [`Unlocked::passphrase_check`].
pub struct PassphraseCheck {
    slots: Vec<u8>,
    root: SecretKey,
}

impl PassphraseCheck {
    /// Whether `passphrase` opens the open device's slot. Runs the KDF.
    pub fn matches(&self, passphrase: &[u8]) -> bool {
        open_slot(&self.slots, passphrase).is_ok_and(|root| *root == *self.root)
    }
}

#[cfg(test)]
mod tests;
