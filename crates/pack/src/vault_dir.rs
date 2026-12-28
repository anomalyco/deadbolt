//! One vault directory, `<base>/v/<vault>/`, and its crash rules.
//!
//! - **W3 Open** ([`VaultDir::open`]): the highest `gen-<n>.pack` whose
//!   trailer verifies (a pack cut short mid-write is skipped and the one below
//!   used). An unfinished pack write from compaction step 1 is skipped like
//!   that; a pack that was the commit point (its `wal-<n>.log` exists) and
//!   no longer verifies is [`Error::CorruptPack`], never a quietly empty
//!   vault. The frames are read by a [`VaultReader`]: that pack, then
//!   `members.log` and **every** `wal-*.log` present, oldest first, so no
//!   frame is lost across an interrupted compaction. Frames the pack already
//!   covers come back too; folding them again is a no-op.
//! - **W4 Torn tails** are cut off the two logs the writer can still append
//!   to, `members.log` and the generation's WAL, on open, and off an
//!   activity log before the first append to it. Every other log is closed
//!   for good (names are never reused), and readers skip a torn tail.
//! - **W5 Compaction** ([`VaultDir::compact`]): write and sync
//!   `gen-(n+1).pack`, then create and sync `wal-(n+1).log` holding the
//!   carried tail, and only then delete every older generation and WAL. A
//!   crash at any step leaves a state W3 opens to the same frames. That
//!   holds because the carried tail comes only from the WALs on disk, which
//!   survive until step 3; a frame only the old pack holds can't be carried,
//!   and compaction refuses one ([`Error::InvalidCompactionInput`]).
//! - **W6 Readers** ([`VaultReader`]) take no lock and see a consistent
//!   snapshot while a writer appends or compacts.
//!
//! Generation numbers only go up, past every `gen-` and `wal-` file seen, so
//! no name is created twice.

use std::collections::HashSet;
use std::sync::{Mutex, PoisonError};

use crate::blocks::{BlockReader, Blocks};
use crate::crypto::KEY_LEN;
use crate::error::{Error, Result};
use crate::log;
use crate::names::{
    self, ACTIVITY_PREFIX, ACTIVITY_SUFFIX, GEN_PREFIX, GEN_SUFFIX, MEMBERS_LOG, WAL_PREFIX,
    WAL_SUFFIX, numbered,
};
use crate::objects;
use crate::pack::{self, PackInput, PackReader, PackSummary};

/// How far past a directory's own next generation a whole pack another
/// device sealed may name (a fetched checkpoint, adopted whole): a leaky
/// ceiling on a header that would otherwise leap the counter to `u64::MAX`.
const GENERATION_JUMP: u64 = 1_000_000;

/// What the writer found on open: which pack is the base. The frames are
/// not part of it. An open is not charged for reading, checking and copying
/// the whole history; whoever wants the frames reads them through a
/// [`VaultReader`].
pub struct Loaded<R> {
    /// The generation in use, if any pack verified.
    pub generation: Option<u64>,
    pub pack: Option<PackReader<R>>,
    pub pack_hash: Option<[u8; 32]>,
    /// Newer packs that failed to verify and were passed over.
    pub skipped: Vec<u64>,
}

/// The single writer of one vault directory. Holds `LOCK` while it lives.
pub struct VaultDir<B: Blocks> {
    blocks: B,
    _lock: B::Lock,
    generation: Option<u64>,
    next_gen: u64,
    /// Activity logs whose torn tail this writer has already cut (W4).
    activity_cut: Mutex<HashSet<u64>>,
}

impl<B: Blocks> VaultDir<B> {
    /// Takes the writer lock and opens the directory (W3), cutting torn tails
    /// off the logs it can append to (W4).
    pub fn open(blocks: B) -> Result<(Self, Loaded<B::Reader>)> {
        let lock = blocks.try_lock_writer()?;
        let gens = numbered(&blocks, GEN_PREFIX, GEN_SUFFIX)?;
        let wals = numbered(&blocks, WAL_PREFIX, WAL_SUFFIX)?;
        let mut skipped = Vec::new();
        let mut chosen = None;
        for &n in gens.iter().rev() {
            match open_verified(&blocks, n) {
                Ok(found) => {
                    chosen = Some((n, found));
                    break;
                }
                Err(err) if is_bad_pack(&err) => skipped.push(n),
                Err(err) => return Err(err),
            }
        }
        // An unfinished pack write from compaction step 1 has no WAL at its
        // generation and is still covered by the base below it. Once
        // `wal-<n>.log` (`n >= 1`) exists, `gen-<n>.pack` was the compaction's
        // commit point: opening with no pack or falling back to an older pack
        // would silently drop compacted history and append to a stale WAL.
        if let Some(newest_pack) = missing_base(chosen.as_ref().map(|(n, _)| *n), &gens, &wals) {
            return Err(Error::corrupt_pack(
                &names::gen_pack(newest_pack),
                "committed base pack is missing or does not verify",
            ));
        }
        let newest = gens
            .last()
            .into_iter()
            .chain(wals.last())
            .copied()
            .max()
            .unwrap_or(0);
        let next_gen = newest
            .checked_add(1)
            .ok_or(Error::InvalidInput("generation overflow"))?;
        let (generation, pack, pack_hash) = match chosen {
            Some((n, (reader, hash))) => (Some(n), Some(reader), Some(hash)),
            None => (None, None, None),
        };
        let dir = Self {
            blocks,
            _lock: lock,
            generation,
            next_gen,
            activity_cut: Mutex::default(),
        };
        // W4, for the only two logs an append can still reach. An older WAL
        // is never written again, so its torn tail is left for readers to
        // skip, and its records are read when someone asks for them.
        log::cut_torn_tail(&dir.blocks, MEMBERS_LOG)?;
        log::cut_torn_tail(&dir.blocks, &dir.active_wal())?;
        Ok((
            dir,
            Loaded {
                generation,
                pack,
                pack_hash,
                skipped,
            },
        ))
    }

    pub fn blocks(&self) -> &B {
        &self.blocks
    }

    pub fn generation(&self) -> Option<u64> {
        self.generation
    }

    /// The generation the next [`VaultDir::compact`] writes.
    pub fn next_generation(&self) -> u64 {
        self.next_gen
    }

    /// The WAL new frames go to.
    pub fn active_wal(&self) -> String {
        names::wal_log(self.generation.unwrap_or(0))
    }

    pub fn append_member(&self, frame: &[u8]) -> Result<u64> {
        log::append(&self.blocks, MEMBERS_LOG, frame)
    }

    pub fn append_member_batch(&self, frames: &[&[u8]]) -> Result<u64> {
        log::append_batch(&self.blocks, MEMBERS_LOG, frames)
    }

    pub fn append_wal(&self, frame: &[u8]) -> Result<u64> {
        log::append(&self.blocks, &self.active_wal(), frame)
    }

    pub fn append_wal_batch(&self, frames: &[&[u8]]) -> Result<u64> {
        log::append_batch(&self.blocks, &self.active_wal(), frames)
    }

    /// W5. `input` must cover every frame the directory holds except
    /// `carried`, which starts the new WAL. `input.generation` is set to
    /// [`VaultDir::next_generation`].
    ///
    /// `carried` must come from the current WAL tail: every frame in it must
    /// already be in a `wal-*.log` on disk, or nothing is written and this
    /// returns [`Error::InvalidCompactionInput`]. Those WALs stay until the
    /// new pack and WAL are both durable, so a crash before then, or a
    /// lock-free [`VaultReader`] that opened the old files, still finds every
    /// carried frame. A frame that only the old pack holds would be in no file
    /// at all between step 2's crash point and step 3's delete.
    pub fn compact(
        &mut self,
        mut input: PackInput,
        epoch_key: &[u8; KEY_LEN],
        carried: &[Vec<u8>],
    ) -> Result<PackSummary> {
        self.check_carried(carried)?;
        input.generation = self.next_gen;
        let encoded = pack::encode(&input, epoch_key)?;
        self.install(&encoded.bytes, carried)?;
        Ok(encoded.summary)
    }

    /// W5 with a pack already laid out and sealed: `bytes` exactly as a
    /// checkpoint frame committed to them (its nonces are random, so a
    /// re-encode would not hash the same). Its header must name
    /// [`VaultDir::next_generation`] or a later one (a pack another device
    /// sealed, fetched whole), which becomes this directory's generation.
    pub fn compact_encoded(&mut self, bytes: &[u8], carried: &[Vec<u8>]) -> Result<PackSummary> {
        let header = pack::PackHeader::decode(bytes).ok_or(Error::InvalidInput("not a pack"))?;
        if header.generation < self.next_gen {
            return Err(Error::InvalidInput("the pack names an older generation"));
        }
        // The generation must have a successor this directory can name, and
        // must not leap past every generation it could ever write: a pack
        // names itself, so a wild header is a refusal, not a new floor.
        if header.generation == u64::MAX {
            return Err(Error::InvalidInput("the pack's generation overflows"));
        }
        if header.generation > self.next_gen.saturating_add(GENERATION_JUMP) {
            return Err(Error::InvalidInput(
                "the pack's generation is too far ahead",
            ));
        }
        header
            .validate_for_size(bytes.len() as u64)
            .map_err(Error::InvalidInput)?;
        let (body, trailer) = bytes
            .split_last_chunk::<{ pack::TRAILER_LEN }>()
            .ok_or(Error::InvalidInput("not a pack"))?;
        let hash: [u8; 32] = blake3::hash(body).into();
        if hash != *trailer {
            return Err(Error::InvalidInput("the pack's trailer does not verify"));
        }
        self.check_carried(carried)?;
        self.next_gen = header.generation;
        self.install(bytes, carried)?;
        Ok(PackSummary {
            header,
            id: header.id(),
            trailer: hash,
            len: bytes.len() as u64,
        })
    }

    /// Steps 1–3 of W5 for a verified pack at the next generation.
    fn install(&mut self, bytes: &[u8], carried: &[Vec<u8>]) -> Result<()> {
        let m = self.next_gen;
        // The directory goes on naming generations after this one, and the
        // largest u64 has no successor, so refuse before writing anything.
        let next = m
            .checked_add(1)
            .ok_or(Error::InvalidInput("generation overflow"))?;
        // 1. The new pack, synced.
        self.blocks.create_new(&names::gen_pack(m), bytes)?;
        // 2. The new WAL with the carried tail, synced in one write: torn, it
        //    is cut back on open, and the old WAL still holds those frames.
        if let Err(err) = self.write_wal(m, carried) {
            // `gen-m.pack` landed but its WAL did not. W3 opens the pair to the
            // same frames (the old WALs still hold the tail), but a retry at
            // this generation would find the pack already there. Move past it
            // so the retry writes `gen-(m+1)` and deletes it with the rest.
            self.next_gen = next;
            return Err(err);
        }
        self.generation = Some(m);
        self.next_gen = next;
        // 3. Everything older, including packs a crash left unverifiable.
        self.delete_below(GEN_PREFIX, GEN_SUFFIX, m)?;
        self.delete_below(WAL_PREFIX, WAL_SUFFIX, m)?;
        Ok(())
    }

    /// Deletes every `<prefix><n><suffix>` below `m`.
    fn delete_below(&self, prefix: &str, suffix: &str, m: u64) -> Result<()> {
        for n in numbered(&self.blocks, prefix, suffix)?
            .into_iter()
            .filter(|&n| n < m)
        {
            self.blocks.delete(&format!("{prefix}{n}{suffix}"))?;
        }
        Ok(())
    }

    /// Step 2 of W5: the new WAL, holding `carried`, synced in one write.
    fn write_wal(&self, m: u64, carried: &[Vec<u8>]) -> Result<()> {
        let mut tail = Vec::new();
        for frame in carried {
            tail.extend(log::encode(frame)?);
        }
        self.blocks.create_new(&names::wal_log(m), &tail)
    }

    /// `carried` must be the tail of the WALs' records: every frame in it is a
    /// record of some WAL on disk, and the WALs, oldest first, end with exactly
    /// those records in that order.
    ///
    /// A carried frame that no WAL holds is [`Error::InvalidCompactionInput`]:
    /// only the old pack holds it, so it belongs in `input`. A WAL record after
    /// the carried tail is [`Error::InvalidInput`]: step 3 deletes these WALs,
    /// a pack's contents are opaque here, and a frame appended after the
    /// caller's tail is in no pack it wrote, so deleting its WAL would lose it.
    fn check_carried(&self, carried: &[Vec<u8>]) -> Result<()> {
        let mut on_disk = Vec::new();
        for n in numbered(&self.blocks, WAL_PREFIX, WAL_SUFFIX)? {
            on_disk.extend(log::read(&self.blocks, &names::wal_log(n))?);
        }
        let present: HashSet<&[u8]> = on_disk.iter().map(Vec::as_slice).collect();
        let count = carried
            .iter()
            .filter(|frame| !present.contains(frame.as_slice()))
            .count();
        if count > 0 {
            return Err(Error::InvalidCompactionInput { count });
        }
        let tail = on_disk.len().checked_sub(carried.len());
        let ends_with_carried = tail.is_some_and(|tail| {
            on_disk[tail..]
                .iter()
                .map(Vec::as_slice)
                .eq(carried.iter().map(Vec::as_slice))
        });
        if !ends_with_carried {
            return Err(Error::InvalidInput(
                "the carried tail leaves WAL records behind",
            ));
        }
        Ok(())
    }

    /// Stores a blob under its hash. Only the writer stores blobs: replacing
    /// a damaged copy deletes it first, which a second writer could race.
    pub fn put_blob(&self, bytes: &[u8]) -> Result<[u8; 32]> {
        objects::put_blob(&self.blocks, bytes)
    }

    pub fn get_blob(&self, hash: &[u8; 32]) -> Result<Vec<u8>> {
        objects::get_blob(&self.blocks, hash)
    }

    pub fn list_outbox(&self) -> Result<Vec<String>> {
        objects::list_outbox(&self.blocks)
    }

    fn prepare_activity(&self, k: u64) -> String {
        let name = names::activity_log(k);
        let first = self
            .activity_cut
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(k);
        if first {
            drop(log::cut_torn_tail(&self.blocks, &name));
        }
        name
    }

    /// Appends to activity log `k`, cutting a torn tail off it first (W4)
    /// the first time this writer appends to it.
    ///
    /// Activity is a convenience log, and never a reason a device can't
    /// unlock or record what happened: a chunk that doesn't scan is appended
    /// to as it is and skipped by its readers (see the CLI's activity).
    pub fn append_activity(&self, k: u64, sealed: &[u8]) -> Result<u64> {
        let name = self.prepare_activity(k);
        log::append(&self.blocks, &name, sealed)
    }

    /// Appends multiple records to activity log `k` in one write and sync,
    /// cutting a torn tail off it first (W4) the first time this writer appends
    /// to it.
    pub fn append_activity_batch(&self, k: u64, sealed: &[&[u8]]) -> Result<u64> {
        if sealed.is_empty() {
            return Ok(0);
        }
        let name = self.prepare_activity(k);
        log::append_batch(&self.blocks, &name, sealed)
    }

    pub fn read_activity(&self, k: u64) -> Result<Vec<Vec<u8>>> {
        log::read(&self.blocks, &names::activity_log(k))
    }

    pub fn activity_logs(&self) -> Result<Vec<u64>> {
        numbered(&self.blocks, ACTIVITY_PREFIX, ACTIVITY_SUFFIX)
    }

    /// Drops one activity log (retention).
    pub fn delete_activity(&self, k: u64) -> Result<bool> {
        self.blocks.delete(&names::activity_log(k))
    }
}

fn open_verified<B: Blocks>(blocks: &B, n: u64) -> Result<(PackReader<B::Reader>, [u8; 32])> {
    let name = names::gen_pack(n);
    let reader = PackReader::open(blocks, &name)?;
    let hash = reader.verify_trailer()?;
    if reader.header().generation != n {
        return Err(Error::corrupt_pack(
            &name,
            "generation does not match the name",
        ));
    }
    Ok((reader, hash))
}

fn is_bad_pack(err: &Error) -> bool {
    matches!(err, Error::CorruptPack { .. } | Error::OutOfRange { .. })
}

/// The newest pack generation when no pack verified and the directory must
/// not open with an empty base: its `wal-<n>.log` exists, so the pack was a
/// compaction's commit point and no other file holds its frames. Without such
/// a WAL the pack is an unfinished step-1 write, and the WALs below it are
/// the whole state.
///
/// Under W5, `wal-<n>.log` (`n >= 1`) is created only after `gen-<n>.pack` is
/// durable, so any valid or crash-interrupted directory must verify a pack at
/// generation `>= newest_wal`. Falling back to `None` or to an older verified
/// pack would silently drop history (and point `active_wal()` at a stale log).
fn missing_base(chosen: Option<u64>, gens: &[u64], wals: &[u64]) -> Option<u64> {
    let newest_wal = *wals.last()?;
    if newest_wal >= 1 {
        return chosen.is_none_or(|g| g < newest_wal).then_some(newest_wal);
    }
    chosen
        .is_none()
        .then(|| gens.iter().rev().copied().find(|&g| g <= newest_wal))
        .flatten()
}

/// How many times [`VaultReader::open`] starts over when a compaction
/// deletes a file between listing and opening it, or moves the WALs under
/// the handles being taken.
const READER_ATTEMPTS: usize = 16;

/// A lock-free snapshot of one vault directory (W6): open handles on the
/// newest verified pack, `members.log` and every WAL. A writer may append,
/// compact and delete underneath; the handles keep reading what they opened.
///
/// A pack is a whole state only beside the WALs its compaction carried its
/// tail from, so the handles must be of one moment. The WALs are listed and
/// opened first, the pack chosen, and the WALs listed again: names are never
/// reused, so the same listing says no compaction created or deleted a WAL
/// in between, and the WALs held are the ones the pack's tail is in. A
/// listing that moved starts the open over. (Opening the WALs first is not
/// enough alone: two compactions in that window leave a pack whose tail is
/// in a WAL that was never opened.)
pub struct VaultReader<R> {
    pack: Option<PackReader<R>>,
    members: Option<R>,
    wals: Vec<(u64, R)>,
}

impl<R: BlockReader> VaultReader<R> {
    pub fn open<B: Blocks<Reader = R>>(blocks: &B) -> Result<Self> {
        let mut last = None;
        for _ in 0..READER_ATTEMPTS {
            match Self::try_open(blocks) {
                Ok(reader) => return Ok(reader),
                Err(err) if err.is_not_found() => last = Some(err),
                Err(err) => return Err(err),
            }
        }
        Err(last.unwrap_or_else(|| Error::not_found(MEMBERS_LOG)))
    }

    fn try_open<B: Blocks<Reader = R>>(blocks: &B) -> Result<Self> {
        let listed = numbered(blocks, WAL_PREFIX, WAL_SUFFIX)?;
        let mut wals = Vec::new();
        for &n in &listed {
            wals.push((n, blocks.open_read(&names::wal_log(n))?));
        }
        let members = match blocks.open_read(MEMBERS_LOG) {
            Ok(reader) => Some(reader),
            Err(err) if err.is_not_found() => None,
            Err(err) => return Err(err),
        };
        let mut pack = None;
        let generations = numbered(blocks, GEN_PREFIX, GEN_SUFFIX)?;
        for &n in generations.iter().rev() {
            match open_verified(blocks, n) {
                Ok((reader, _)) => {
                    pack = Some(reader);
                    break;
                }
                // Cut short or still being written: fall back a generation.
                Err(err) if is_bad_pack(&err) => {}
                Err(err) => return Err(err),
            }
        }
        // A compaction moved the WALs while the handles were being taken:
        // the pack may be newer than them, its tail in a WAL not held. Not
        // found, as a WAL deleted before it was opened is, so `open` starts
        // over.
        let now = numbered(blocks, WAL_PREFIX, WAL_SUFFIX)?;
        if now != listed {
            let moved = listed
                .iter()
                .find(|n| !now.contains(n))
                .or_else(|| now.iter().find(|n| !listed.contains(n)));
            return Err(Error::not_found(&names::wal_log(
                moved.copied().unwrap_or_default(),
            )));
        }
        // The same refusal the writer makes: an empty or stale-pack snapshot
        // would hide a pack the compaction committed to behind a newer WAL.
        if let Some(newest_pack) = missing_base(
            pack.as_ref().map(|p| p.header().generation),
            &generations,
            &listed,
        ) {
            return Err(Error::corrupt_pack(
                &names::gen_pack(newest_pack),
                "committed base pack is missing or does not verify",
            ));
        }
        Ok(Self {
            pack,
            members,
            wals,
        })
    }

    pub fn pack(&self) -> Option<&PackReader<R>> {
        self.pack.as_ref()
    }

    pub fn members(&self) -> Result<Vec<Vec<u8>>> {
        match &self.members {
            Some(reader) => log::read_from(MEMBERS_LOG, reader),
            None => Ok(Vec::new()),
        }
    }

    /// Every complete WAL record, oldest generation first.
    pub fn wal(&self) -> Result<Vec<Vec<u8>>> {
        let mut out = Vec::new();
        for (n, reader) in &self.wals {
            out.extend(log::read_from(&names::wal_log(*n), reader)?);
        }
        Ok(out)
    }
}
