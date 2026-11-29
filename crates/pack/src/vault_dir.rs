//! One vault directory, `<base>/v/<vault>/`, and its crash rules.
//!
//! - **W3 Open** ([`VaultDir::open`]): the highest `gen-<n>.pack` whose
//!   trailer verifies (a pack cut short mid-write is skipped and the one below
//!   used), then `members.log` and **every** `wal-*.log` present, oldest
//!   first, so no frame is lost across an interrupted compaction. Frames the
//!   pack already covers come back too; folding them again is a no-op. An
//!   unfinished pack write from compaction step 1 is skipped like that; a
//!   pack that was the commit point (its `wal-<n>.log` exists) and no longer
//!   verifies is [`Error::CorruptPack`], never a quietly empty vault.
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

/// What the writer found on open.
pub struct Loaded<R> {
    /// The generation in use, if any pack verified.
    pub generation: Option<u64>,
    pub pack: Option<PackReader<R>>,
    pub pack_hash: Option<[u8; 32]>,
    /// Newer packs that failed to verify and were passed over.
    pub skipped: Vec<u64>,
    pub members: Vec<Vec<u8>>,
    /// Records of every WAL, oldest generation first.
    pub wal: Vec<Vec<u8>>,
}

/// The single writer of one vault directory. Holds `LOCK` while it lives.
pub struct VaultDir<B: Blocks> {
    blocks: B,
    _lock: B::Lock,
    generation: Option<u64>,
    next_gen: u64,
}

impl<B: Blocks> VaultDir<B> {
    /// Takes the writer lock and opens the directory (W3), cutting torn tails
    /// off every log (W4).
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
        // Every pack that failed to verify and no older one that did: an
        // unfinished pack write from compaction step 1 is still covered by
        // the WALs below it, which step 3 hasn't reached; but once a WAL
        // at the pack's generation exists, the pack was the compaction's
        // commit point, and no WAL or older pack holds its frames. An open
        // with no base would quietly throw them away: refuse, and say which
        // pack.
        if chosen.is_none()
            && let Some(newest_pack) = missing_base(&gens, &wals)
        {
            return Err(Error::corrupt_pack(
                &names::gen_pack(newest_pack),
                "no pack in the directory verifies",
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
        let members = log::recover(&blocks, MEMBERS_LOG)?;
        let mut wal = Vec::new();
        for &n in &wals {
            wal.extend(log::recover(&blocks, &names::wal_log(n))?);
        }
        for k in numbered(&blocks, ACTIVITY_PREFIX, ACTIVITY_SUFFIX)? {
            // Activity is a convenience log, cut back when it holds a torn
            // append, and never a reason a device can't unlock: a chunk that
            // doesn't scan is skipped by its readers (see the CLI's activity).
            if log::recover(&blocks, &names::activity_log(k)).is_err() {
                continue;
            }
        }
        let (generation, pack, pack_hash) = match chosen {
            Some((n, (reader, hash))) => (Some(n), Some(reader), Some(hash)),
            None => (None, None, None),
        };
        let dir = Self {
            blocks,
            _lock: lock,
            generation,
            next_gen,
        };
        Ok((
            dir,
            Loaded {
                generation,
                pack,
                pack_hash,
                skipped,
                members,
                wal,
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

    pub fn append_wal(&self, frame: &[u8]) -> Result<u64> {
        log::append(&self.blocks, &self.active_wal(), frame)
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
        for n in numbered(&self.blocks, GEN_PREFIX, GEN_SUFFIX)?
            .into_iter()
            .filter(|&n| n < m)
        {
            self.blocks.delete(&names::gen_pack(n))?;
        }
        for n in numbered(&self.blocks, WAL_PREFIX, WAL_SUFFIX)?
            .into_iter()
            .filter(|&n| n < m)
        {
            self.blocks.delete(&names::wal_log(n))?;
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

    pub fn read_outbox(&self, name: &str) -> Result<Vec<u8>> {
        self.blocks.read_all(name)
    }

    pub fn delete_outbox(&self, name: &str) -> Result<bool> {
        self.blocks.delete(name)
    }

    pub fn append_activity(&self, k: u64, sealed: &[u8]) -> Result<u64> {
        log::append(&self.blocks, &names::activity_log(k), sealed)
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
/// The newest pack may sit above one a WAL commits to (a torn step-1 write
/// above a corrupt committed pack), so the search walks the generations down
/// from the newest WAL rather than comparing the two newest files only.
fn missing_base(gens: &[u64], wals: &[u64]) -> Option<u64> {
    let newest_wal = *wals.last()?;
    gens.iter().rev().copied().find(|&g| g <= newest_wal)
}

/// How many times [`VaultReader::open`] starts over when a compaction
/// deletes a file between listing and opening it.
const READER_ATTEMPTS: usize = 16;

/// A lock-free snapshot of one vault directory (W6): open handles on the
/// newest verified pack, `members.log` and every WAL, taken WALs first so the
/// pack is never older than the WALs beside it. A writer may append, compact
/// and delete underneath; the handles keep reading what they opened.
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
        let mut wals = Vec::new();
        for n in numbered(blocks, WAL_PREFIX, WAL_SUFFIX)? {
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
        // The same refusal the writer makes: an empty snapshot would hide a
        // pack the compaction committed to behind a WAL that still exists.
        let wal_generations: Vec<u64> = wals.iter().map(|(n, _)| *n).collect();
        if pack.is_none()
            && let Some(newest_pack) = missing_base(&generations, &wal_generations)
        {
            return Err(Error::corrupt_pack(
                &names::gen_pack(newest_pack),
                "no pack in the directory verifies",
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

    /// Generations of the WALs this snapshot holds.
    pub fn wal_generations(&self) -> Vec<u64> {
        self.wals.iter().map(|(n, _)| *n).collect()
    }
}
