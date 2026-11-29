//! `local-<m>.sealed`: the device's own state, one file per commit, plus a
//! two-phase rollback anchor in the OS keystore.
//!
//! ```text
//! file = "DBLS\x02\0\0\0" || m u64_be || prev_mac 24 || slots_len u32_be || slots
//!        || sealed_len u32_be || sealed            sealed = nonce 24 || AEAD(K_seal, body)
//! aad  = "deadbolt/v2 local\0" || vault 32 || m u64_be || prev_mac 24 || slots
//! cur_mac = BLAKE3-keyed(K_mac, file)[..24]        K_seal, K_mac = KDF(DeviceRoot)
//! ```
//!
//! `slots` are the plaintext key slots that unwrap `DeviceRoot` (Argon2id,
//! Secure Enclave, PRF, Hello); they're opaque here but bound into the AAD.
//!
//! Commit `s` never renames or overwrites:
//!
//! 1. create-new and sync `local-<s>.sealed`;
//! 2. store `RollbackToken { s, prev_mac, cur_mac }` in the anchor;
//! 3. delete `local-<s-1>.sealed` (best effort).
//!
//! Open takes the newest file that decrypts and checks it against the anchor:
//! the same commit is accepted; the next commit whose `prev_mac` is the
//! anchor's `cur_mac` is a power cut between steps 1 and 2, and the anchor is
//! healed forward; anything else is [`Error::RollbackDetected`].
//!
//! Every length is explicit, so a file cut short anywhere (the ciphertext
//! included) is [`Error::CorruptLocal`], never [`Error::Decrypt`]: a torn
//! step 1 is told apart from a wrong root. With nothing anchored yet, torn
//! files alone are a first commit that never finished, and open clears them
//! so the next commit can take their names.
//!
//! An anchor without a hardware counter can't stop a restore that rolls the
//! disk and the keychain back together (Time Machine). The remote stream
//! comparison and the self-rollback check cover that case.

use std::cmp::Ordering;
#[cfg(test)]
use std::sync::{Mutex, PoisonError};

use zeroize::Zeroizing;

use crate::blocks::Blocks;
use crate::crypto::{self, KEY_LEN, Key, SEAL_OVERHEAD};
use crate::error::{Error, Result};
use crate::names::{LOCAL_PREFIX, LOCAL_SUFFIX, local_sealed, numbered};
use crate::pack::Cursor;

pub const LOCAL_MAGIC: [u8; 8] = *b"DBLS\x02\0\0\0";
const AAD_PREFIX: &[u8] = b"deadbolt/v2 local\0";
pub const MAC_LEN: usize = 24;
pub type Mac = [u8; MAC_LEN];
/// Magic, sequence, `prev_mac` and the key slots' length.
const HEADER_LEN: usize = 8 + 8 + MAC_LEN + 4;

/// The anchor's record of the newest commit: 56 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RollbackToken {
    pub seq: u64,
    pub prev_mac: Mac,
    pub cur_mac: Mac,
}

impl RollbackToken {
    pub const LEN: usize = 8 + 2 * MAC_LEN;

    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let mut out = [0; Self::LEN];
        out[..8].copy_from_slice(&self.seq.to_be_bytes());
        out[8..8 + MAC_LEN].copy_from_slice(&self.prev_mac);
        out[8 + MAC_LEN..].copy_from_slice(&self.cur_mac);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::LEN {
            return None;
        }
        let mut cursor = Cursor { bytes };
        Some(Self {
            seq: u64::from_be_bytes(cursor.take()?),
            prev_mac: cursor.take()?,
            cur_mac: cursor.take()?,
        })
    }
}

/// Where the newest [`RollbackToken`] lives: the OS keystore on a device.
pub trait RollbackAnchor {
    fn load(&self) -> Result<Option<RollbackToken>>;
    fn store(&self, token: &RollbackToken) -> Result<()>;
}

impl<A: RollbackAnchor + ?Sized> RollbackAnchor for &A {
    fn load(&self) -> Result<Option<RollbackToken>> {
        (**self).load()
    }

    fn store(&self, token: &RollbackToken) -> Result<()> {
        (**self).store(token)
    }
}

/// No anchor (tests, headless hosts with no keystore): open accepts the
/// newest valid file.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopAnchor;

impl RollbackAnchor for NoopAnchor {
    fn load(&self) -> Result<Option<RollbackToken>> {
        Ok(None)
    }

    fn store(&self, _token: &RollbackToken) -> Result<()> {
        Ok(())
    }
}

/// An in-memory anchor that can fail its next store, for crash tests.
#[cfg(test)]
#[derive(Debug, Default)]
pub struct MemAnchor {
    state: Mutex<(Option<RollbackToken>, bool)>,
}

#[cfg(test)]
impl MemAnchor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn token(&self) -> Option<RollbackToken> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).0
    }

    pub fn set(&self, token: Option<RollbackToken>) {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).0 = token;
    }

    /// The next [`RollbackAnchor::store`] fails and changes nothing, like a
    /// power cut between commit steps 1 and 2.
    pub fn fail_next_store(&self) {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).1 = true;
    }
}

#[cfg(test)]
impl RollbackAnchor for MemAnchor {
    fn load(&self) -> Result<Option<RollbackToken>> {
        Ok(self.token())
    }

    fn store(&self, token: &RollbackToken) -> Result<()> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if std::mem::take(&mut state.1) {
            return Err(Error::Anchor("simulated keystore failure".to_owned()));
        }
        state.0 = Some(*token);
        Ok(())
    }
}

/// The device's root secret, as the two keys local state needs.
pub struct DeviceRoot {
    seal: Key,
    mac: Key,
}

impl DeviceRoot {
    pub fn from_bytes(root: &[u8; KEY_LEN]) -> Self {
        Self {
            seal: crypto::kdf("deadbolt/v2 local seal", &[root]),
            mac: crypto::kdf("deadbolt/v2 local mac", &[root]),
        }
    }
}

/// One opened commit: its place in the anchor's chain and its plaintext.
pub struct LocalState {
    pub token: RollbackToken,
    pub slots: Vec<u8>,
    pub body: Zeroizing<Vec<u8>>,
}

fn aad(vault: &[u8; 32], seq: u64, prev_mac: &Mac, slots: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(AAD_PREFIX.len() + 32 + 8 + MAC_LEN + slots.len());
    aad.extend_from_slice(AAD_PREFIX);
    aad.extend_from_slice(vault);
    aad.extend_from_slice(&seq.to_be_bytes());
    aad.extend_from_slice(prev_mac);
    aad.extend_from_slice(slots);
    aad
}

fn mac(root: &DeviceRoot, file: &[u8]) -> Mac {
    let hash = crypto::keyed_hash(&root.mac, &[file]);
    let mut out = [0; MAC_LEN];
    out.copy_from_slice(&hash[..MAC_LEN]);
    out
}

/// A commit's file bytes and MAC.
pub fn encode(
    vault: &[u8; 32],
    root: &DeviceRoot,
    seq: u64,
    prev_mac: &Mac,
    slots: &[u8],
    body: &[u8],
) -> Result<(Vec<u8>, Mac)> {
    let slots_len =
        u32::try_from(slots.len()).map_err(|_| Error::InvalidInput("key slots too large"))?;
    let sealed = crypto::seal(&root.seal, &aad(vault, seq, prev_mac, slots), body)?;
    let sealed_len =
        u32::try_from(sealed.len()).map_err(|_| Error::InvalidInput("local state too large"))?;
    let mut file = Vec::with_capacity(HEADER_LEN + slots.len() + 4 + sealed.len());
    file.extend_from_slice(&LOCAL_MAGIC);
    file.extend_from_slice(&seq.to_be_bytes());
    file.extend_from_slice(prev_mac);
    file.extend_from_slice(&slots_len.to_be_bytes());
    file.extend_from_slice(slots);
    file.extend_from_slice(&sealed_len.to_be_bytes());
    file.extend_from_slice(&sealed);
    let cur_mac = mac(root, &file);
    Ok((file, cur_mac))
}

/// A local file's header and the parts its length words bound, read as far
/// as its bytes go: a torn prefix and a complete commit share this one
/// layout, so the crash rules can never disagree about it.
struct Layout<'a> {
    /// Whether the first eight bytes are the magic, once all of them are.
    magic: Option<bool>,
    seq: Option<u64>,
    prev_mac: Option<Mac>,
    /// The key slots' length, once its word is there.
    slots_len: Option<usize>,
    /// The key slots, once the header and all of them are there.
    slots: Option<&'a [u8]>,
    /// The sealed body's length and every byte after its length word, once
    /// the slots are there.
    tail: Option<(&'a [u8], usize)>,
}

impl<'a> Layout<'a> {
    fn read(file: &'a [u8]) -> Self {
        let magic = file.first_chunk::<8>().map(|m| *m == LOCAL_MAGIC);
        let seq = file
            .get(8..16)
            .and_then(|b| b.try_into().ok())
            .map(u64::from_be_bytes);
        let prev_mac = file.get(16..16 + MAC_LEN).and_then(|b| b.try_into().ok());
        let slots_len = file
            .get(16 + MAC_LEN..HEADER_LEN)
            .and_then(|b| b.try_into().ok())
            .map(u32::from_be_bytes)
            .and_then(|n| usize::try_from(n).ok());
        let slots = slots_len.and_then(|len| {
            let end = HEADER_LEN.checked_add(len)?;
            file.get(HEADER_LEN..end)
        });
        let tail = slots.and_then(|slots| {
            let rest = file.get(HEADER_LEN + slots.len()..)?;
            let len = u32::from_be_bytes(*rest.first_chunk::<4>()?);
            Some((rest.get(4..)?, usize::try_from(len).ok()?))
        });
        Self {
            magic,
            seq,
            prev_mac,
            slots_len,
            slots,
            tail,
        }
    }

    /// The file's length once complete, once its slots and tail are there.
    fn full_len(&self) -> Option<usize> {
        let (_, sealed_len) = self.tail?;
        HEADER_LEN
            .checked_add(self.slots?.len())?
            .checked_add(4)?
            .checked_add(sealed_len)
    }
}

/// Parses and opens one file that should hold commit `seq`.
pub fn decode(
    name: &str,
    vault: &[u8; 32],
    root: &DeviceRoot,
    seq: u64,
    file: &[u8],
) -> Result<LocalState> {
    let corrupt = |reason| Error::corrupt_local(name, reason);
    let layout = Layout::read(file);
    if layout.magic != Some(true) {
        return Err(corrupt("bad magic"));
    }
    let file_seq = layout.seq.ok_or_else(|| corrupt("short header"))?;
    if file_seq != seq {
        return Err(corrupt("sequence does not match the name"));
    }
    let prev_mac = layout.prev_mac.ok_or_else(|| corrupt("short header"))?;
    if layout.slots_len.is_none() {
        return Err(corrupt("short header"));
    }
    let slots = layout.slots.ok_or_else(|| corrupt("short key slots"))?;
    let (sealed, sealed_len) = layout.tail.ok_or_else(|| corrupt("short sealed length"))?;
    match sealed_len.cmp(&sealed.len()) {
        Ordering::Equal => {}
        Ordering::Greater => return Err(corrupt("short sealed body")),
        Ordering::Less => return Err(corrupt("bytes after the sealed body")),
    }
    if sealed.len() < SEAL_OVERHEAD {
        return Err(corrupt("sealed body too short"));
    }
    // Every byte is present: from here a failure is a wrong key or tampering.
    let body = crypto::open(&root.seal, &aad(vault, seq, &prev_mac, slots), sealed)?;
    Ok(LocalState {
        token: RollbackToken {
            seq,
            prev_mac,
            cur_mac: mac(root, file),
        },
        slots: slots.to_vec(),
        body,
    })
}

/// Whether `file` is a strict prefix of a commit-`seq` file: what a power
/// cut during commit step 1 leaves behind.
fn is_torn(seq: u64, file: &[u8]) -> bool {
    let layout = Layout::read(file);
    let magic = match layout.magic {
        Some(ok) => ok,
        None => LOCAL_MAGIC.starts_with(file),
    };
    if !magic {
        return false;
    }
    match layout.seq {
        Some(seen) if seen != seq => false,
        Some(_) => layout.full_len().is_none_or(|len| file.len() < len),
        None => seq
            .to_be_bytes()
            .starts_with(file.get(8..).unwrap_or_default()),
    }
}

/// The key slots of the newest complete local state, read without any key:
/// what a passphrase or platform key unwraps the root from before [`open`].
/// Torn files (a commit cut short) are skipped, so `None` means no commit
/// ever finished; a file that isn't torn but won't parse is
/// [`Error::CorruptLocal`], never mistaken for no state.
pub fn peek_slots<B: Blocks>(blocks: &B) -> Result<Option<Vec<u8>>> {
    for seq in numbered(blocks, LOCAL_PREFIX, LOCAL_SUFFIX)?
        .into_iter()
        .rev()
    {
        let name = local_sealed(seq);
        let bytes = match blocks.read_all(&name) {
            Ok(bytes) => bytes,
            Err(err) if err.is_not_found() => continue,
            Err(err) => return Err(err),
        };
        if is_torn(seq, &bytes) {
            continue;
        }
        let layout = Layout::read(&bytes);
        if layout.magic != Some(true) {
            return Err(Error::corrupt_local(&name, "bad magic"));
        }
        if layout.seq != Some(seq) {
            return Err(Error::corrupt_local(
                &name,
                "sequence does not match the name",
            ));
        }
        return match layout.slots {
            Some(slots) => Ok(Some(slots.to_vec())),
            None => Err(Error::corrupt_local(&name, "short key slots")),
        };
    }
    Ok(None)
}

/// Opens the newest local state and checks it against the anchor. The caller
/// is the single writer: once a state is accepted, torn or unreadable files
/// above it and superseded files below it are deleted.
///
/// With nothing decoded, a file that is there but won't open is reported as
/// what it is: [`Error::Decrypt`] when a complete file fails authentication
/// (a wrong root), [`Error::CorruptLocal`] for other damage. Both leave every
/// file in place, anchor or not. With no file at all, a newer anchor is
/// [`Error::RollbackDetected`]; otherwise this is `Ok(None)`, clearing only
/// torn files (a first commit cut short) so the next commit succeeds.
pub fn open<B: Blocks, A: RollbackAnchor>(
    blocks: &B,
    anchor: &A,
    vault: &[u8; 32],
    root: &DeviceRoot,
) -> Result<Option<LocalState>> {
    let present = numbered(blocks, LOCAL_PREFIX, LOCAL_SUFFIX)?;
    let mut torn = Vec::new();
    let mut unreadable = Vec::new();
    let mut failure = None;
    let mut newest = None;
    for &seq in present.iter().rev() {
        let name = local_sealed(seq);
        let bytes = match blocks.read_all(&name) {
            Ok(bytes) => bytes,
            Err(err) if err.is_not_found() => continue,
            Err(err) => return Err(err),
        };
        match decode(&name, vault, root, seq, &bytes) {
            Ok(state) => {
                newest = Some(state);
                break;
            }
            Err(Error::CorruptLocal { .. }) if is_torn(seq, &bytes) => torn.push(seq),
            Err(err @ (Error::Decrypt | Error::CorruptLocal { .. })) => {
                unreadable.push(seq);
                // A wrong root explains every file; report it first.
                if !matches!(failure, Some(Error::Decrypt)) {
                    failure = Some(err);
                }
            }
            Err(err) => return Err(err),
        }
    }
    let Some(disk) = newest else {
        // A complete file that won't open (a wrong root, a damaged file) is
        // the specific answer, and it stays on disk for inspection: blaming
        // a rollback instead would hide what happened and throw away the one
        // file that can still say it. Only with nothing unreadable is a
        // newer anchor a rollback the disk can prove.
        if let Some(err) = failure {
            return Err(err);
        }
        return match anchor.load()? {
            Some(token) => Err(Error::RollbackDetected {
                disk: None,
                anchor: token.seq,
            }),
            None => {
                for seq in torn {
                    blocks.delete(&local_sealed(seq))?;
                }
                Ok(None)
            }
        };
    };
    match anchor.load()? {
        Some(token) if disk.token.seq == token.seq && disk.token.cur_mac == token.cur_mac => {}
        Some(token)
            if Some(disk.token.seq) == token.seq.checked_add(1)
                && disk.token.prev_mac == token.cur_mac =>
        {
            // Power cut between commit steps 1 and 2: finish step 2.
            anchor.store(&disk.token)?;
        }
        Some(token) => {
            return Err(Error::RollbackDetected {
                disk: Some(disk.token.seq),
                anchor: token.seq,
            });
        }
        // A fresh keystore (or none): start anchoring from here.
        None => anchor.store(&disk.token)?,
    }
    for seq in torn.into_iter().chain(unreadable) {
        blocks.delete(&local_sealed(seq))?;
    }
    for &seq in present.iter().filter(|&&seq| seq < disk.token.seq) {
        blocks.delete(&local_sealed(seq))?;
    }
    Ok(Some(disk))
}

/// Commits a new local state after `prev` (`None` for the first). If the
/// anchor fails to store, the error comes back but the new file is on disk;
/// the next [`open`] heals the anchor forward, so reopen before committing
/// again.
pub fn commit<B: Blocks, A: RollbackAnchor>(
    blocks: &B,
    anchor: &A,
    vault: &[u8; 32],
    root: &DeviceRoot,
    prev: Option<&LocalState>,
    slots: &[u8],
    body: &[u8],
) -> Result<LocalState> {
    let (seq, prev_mac) = match prev {
        Some(prev) => (
            prev.token
                .seq
                .checked_add(1)
                .ok_or(Error::InvalidInput("commit sequence overflow"))?,
            prev.token.cur_mac,
        ),
        None => (1, [0; MAC_LEN]),
    };
    let (file, cur_mac) = encode(vault, root, seq, &prev_mac, slots, body)?;
    blocks.create_new(&local_sealed(seq), &file)?;
    let state = LocalState {
        token: RollbackToken {
            seq,
            prev_mac,
            cur_mac,
        },
        slots: slots.to_vec(),
        body: Zeroizing::new(body.to_vec()),
    };
    anchor.store(&state.token)?;
    // Best effort: open deletes any superseded file this misses.
    let older = numbered(blocks, LOCAL_PREFIX, LOCAL_SUFFIX).unwrap_or_default();
    for old in older.into_iter().filter(|&old| old < seq) {
        if blocks.delete(&local_sealed(old)).is_err() {
            break;
        }
    }
    Ok(state)
}
