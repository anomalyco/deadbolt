use std::cell::RefCell;
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use super::{EPOCH_KEY, frame, logical, pack_input};
use crate::blocks::{MemLock, MemReader};
use crate::{Blocks, Error, MemBlocks, Result, VaultDir, VaultReader, log};

fn members() -> Vec<Vec<u8>> {
    vec![b"member-0".to_vec(), b"member-1".to_vec()]
}

/// Every WAL record on disk, oldest generation first, read the way a
/// writer that wants the frames reads them: an open hands none back.
fn wal_of<B: Blocks>(blocks: &B) -> Result<Vec<Vec<u8>>> {
    VaultReader::open(blocks)?.wal()
}

/// A directory holding frames 0..9: with `compacted`, gen-1 covers 0..4,
/// wal-1 carries 4..6 and 6..9 came after; without, all nine are in wal-0.
fn base(compacted: bool) -> (MemBlocks, BTreeSet<Vec<u8>>) {
    let blocks = MemBlocks::new();
    let (mut dir, _) = VaultDir::open(blocks.clone()).unwrap();
    for member in members() {
        dir.append_member(&member).unwrap();
    }
    let frames: Vec<Vec<u8>> = (0..9).map(frame).collect();
    if compacted {
        for frame in &frames[..6] {
            dir.append_wal(frame).unwrap();
        }
        dir.compact(pack_input(&frames[..4]), &EPOCH_KEY, &frames[4..6])
            .unwrap();
        for frame in &frames[6..] {
            dir.append_wal(frame).unwrap();
        }
        assert_eq!(blocks.names(), ["gen-1.pack", "members.log", "wal-1.log"]);
    } else {
        for frame in &frames {
            dir.append_wal(frame).unwrap();
        }
    }
    drop(dir);
    (blocks.reboot(), frames.into_iter().collect())
}

/// Opens and compacts: all but the last two frames into the pack, those two
/// carried into the new WAL.
fn compact_all<B: Blocks + Clone>(blocks: &B) -> Result<()> {
    let (mut dir, loaded) = VaultDir::open(blocks.clone())?;
    let all: Vec<Vec<u8>> = logical(loaded.pack.as_ref(), &wal_of(blocks)?)
        .into_iter()
        .collect();
    let split = all.len().saturating_sub(2);
    dir.compact(pack_input(&all[..split]), &EPOCH_KEY, &all[split..])?;
    Ok(())
}

/// W3 opens exactly `expected`, for the writer and for a lock-free reader.
fn check_open(blocks: &MemBlocks, expected: &BTreeSet<Vec<u8>>, ctx: &str) {
    let (dir, loaded) = VaultDir::open(blocks.clone()).unwrap_or_else(|err| panic!("{ctx}: {err}"));
    assert_eq!(
        log::read(blocks, "members.log").unwrap(),
        members(),
        "{ctx}"
    );
    assert_eq!(
        &logical(loaded.pack.as_ref(), &wal_of(blocks).unwrap()),
        expected,
        "{ctx}"
    );
    drop(dir);
    let reader = VaultReader::open(blocks).unwrap();
    assert_eq!(reader.members().unwrap(), members(), "{ctx}: reader");
    assert_eq!(
        &logical(reader.pack(), &reader.wal().unwrap()),
        expected,
        "{ctx}: reader"
    );
}

/// Power cuts that land none, some or all of a write's bytes.
const KEEPS: [Option<usize>; 8] = [
    None,
    Some(0),
    Some(1),
    Some(4),
    Some(13),
    Some(140),
    Some(400),
    Some(usize::MAX),
];

fn crash_matrix(compacted: bool) -> usize {
    let (base, expected) = base(compacted);
    let probe = base.reboot();
    compact_all(&probe).unwrap();
    let ops = probe.ops();
    // generation, wal, then a delete per older generation and WAL.
    assert_eq!(ops, if compacted { 4 } else { 3 });
    check_open(&probe, &expected, "no crash");

    let mut cases = 0;
    for op in 0..ops {
        for keep in KEEPS {
            let ctx = format!("compacted={compacted}, crash at op {op} keeping {keep:?}");
            let blocks = base.reboot();
            blocks.crash_at(op, keep);
            assert!(matches!(compact_all(&blocks), Err(Error::Crashed)), "{ctx}");
            let after = blocks.reboot();
            check_open(&after, &expected, &ctx);

            // The directory keeps working: append, compact, reopen.
            let (dir, _) = VaultDir::open(after.clone()).unwrap();
            dir.append_wal(&frame(100)).unwrap();
            drop(dir);
            compact_all(&after).unwrap();
            let mut more = expected.clone();
            more.insert(frame(100));
            check_open(&after, &more, &format!("{ctx}, then compacted again"));
            let names = after.names();
            let count = |prefix: &str| names.iter().filter(|name| name.starts_with(prefix)).count();
            assert_eq!(
                (count("gen-"), count("wal-")),
                (1, 1),
                "{ctx}: old generations cleaned up: {names:?}"
            );
            cases += 1;
        }
    }
    cases
}

#[test]
fn a_crash_at_every_compaction_step_loses_no_frame() {
    assert_eq!(crash_matrix(true), 4 * KEEPS.len());
}

#[test]
fn a_crash_during_the_first_compaction_loses_no_frame() {
    assert_eq!(crash_matrix(false), 3 * KEEPS.len());
}

#[test]
fn the_named_compaction_crash_states_open_correctly() {
    let (base, expected) = base(true);

    // A pack cut short mid-write is skipped, and its number never reused.
    let blocks = base.reboot();
    blocks.crash_at(0, Some(200));
    assert!(compact_all(&blocks).is_err());
    let after = blocks.reboot();
    let (dir, loaded) = VaultDir::open(after.clone()).unwrap();
    assert_eq!(
        (loaded.generation, loaded.skipped.as_slice()),
        (Some(1), [2].as_slice())
    );
    assert_eq!(dir.next_generation(), 3);
    assert_eq!(dir.active_wal(), "wal-1.log");
    drop(dir);
    check_open(&after, &expected, "partial gen-2");

    // A complete pack with no new WAL: the old WAL still holds the tail.
    let blocks = base.reboot();
    blocks.crash_at(1, None);
    assert!(compact_all(&blocks).is_err());
    let after = blocks.reboot();
    assert_eq!(
        after.names(),
        ["gen-1.pack", "gen-2.pack", "members.log", "wal-1.log"]
    );
    let (dir, loaded) = VaultDir::open(after.clone()).unwrap();
    assert_eq!(loaded.generation, Some(2));
    assert_eq!(dir.active_wal(), "wal-2.log");
    drop(dir);
    check_open(&after, &expected, "gen-2 without wal-2");

    // Both written, gen-1 deleted, wal-1 not yet.
    let blocks = base.reboot();
    blocks.crash_at(3, None);
    assert!(compact_all(&blocks).is_err());
    let after = blocks.reboot();
    assert_eq!(
        after.names(),
        ["gen-2.pack", "members.log", "wal-1.log", "wal-2.log"]
    );
    check_open(&after, &expected, "gen-1 deleted, wal-1 kept");
}

/// A [`Blocks`] that fails one named `create_new` once, as a full disk
/// would, then works again.
#[derive(Clone)]
struct FullDiskOnce {
    blocks: MemBlocks,
    fail: Arc<Mutex<Option<String>>>,
}

impl FullDiskOnce {
    fn new(blocks: MemBlocks, fail: &str) -> Self {
        Self {
            blocks,
            fail: Arc::new(Mutex::new(Some(fail.to_owned()))),
        }
    }
}

impl Blocks for FullDiskOnce {
    type Reader = MemReader;
    type Lock = MemLock;

    fn create_new(&self, name: &str, bytes: &[u8]) -> Result<()> {
        let mut fail = self.fail.lock().unwrap();
        if fail.as_deref() == Some(name) {
            fail.take();
            return Err(Error::Io {
                name: name.to_owned(),
                source: std::io::Error::other("no space left on device"),
            });
        }
        drop(fail);
        self.blocks.create_new(name, bytes)
    }

    fn append_sync(&self, name: &str, bytes: &[u8]) -> Result<u64> {
        self.blocks.append_sync(name, bytes)
    }

    fn open_read(&self, name: &str) -> Result<MemReader> {
        self.blocks.open_read(name)
    }

    fn list_prefix(&self, prefix: &str) -> Result<Vec<String>> {
        self.blocks.list_prefix(prefix)
    }

    fn delete(&self, name: &str) -> Result<bool> {
        self.blocks.delete(name)
    }

    fn truncate_tail(&self, name: &str, len: u64) -> Result<()> {
        self.blocks.truncate_tail(name, len)
    }

    fn try_lock_writer(&self) -> Result<MemLock> {
        self.blocks.try_lock_writer()
    }
}

/// A WAL write that fails after the pack landed must not wedge the writer:
/// retrying writes the next generation instead of finding the pack there.
#[test]
fn a_failed_wal_write_does_not_wedge_the_next_compaction() {
    let (base, expected) = base(true);
    let blocks = FullDiskOnce::new(base.reboot(), "wal-2.log");
    let (mut dir, loaded) = VaultDir::open(blocks.clone()).unwrap();
    let wal = wal_of(&blocks).unwrap();
    let all: Vec<Vec<u8>> = logical(loaded.pack.as_ref(), &wal).into_iter().collect();
    let split = all.len().saturating_sub(2);
    assert!(matches!(
        dir.compact(pack_input(&all[..split]), &EPOCH_KEY, &all[split..]),
        Err(Error::Io { .. })
    ));
    assert_eq!(dir.next_generation(), 3, "past the pack that landed");
    // The same writer retries: `gen-2.pack` must not make it fail.
    dir.compact(pack_input(&all[..split]), &EPOCH_KEY, &all[split..])
        .unwrap();
    drop(dir);
    let after = blocks.blocks.reboot();
    assert_eq!(after.names(), ["gen-3.pack", "members.log", "wal-3.log"]);
    check_open(&after, &expected, "after a failed WAL and a retry");
}

#[test]
fn only_one_writer_at_a_time() {
    let blocks = MemBlocks::new();
    let (dir, _) = VaultDir::open(blocks.clone()).unwrap();
    assert!(matches!(VaultDir::open(blocks.clone()), Err(Error::Locked)));
    // Readers never need the lock.
    assert!(VaultReader::open(&blocks).is_ok());
    drop(dir);
    assert!(VaultDir::open(blocks).is_ok());
}

#[test]
fn a_reader_keeps_its_snapshot_while_the_writer_compacts() {
    let (blocks, expected) = base(true);
    let reader = VaultReader::open(&blocks).unwrap();
    compact_all(&blocks).unwrap();
    compact_all(&blocks).unwrap();
    assert!(!blocks.names().contains(&"gen-1.pack".to_owned()));
    assert_eq!(logical(reader.pack(), &reader.wal().unwrap()), expected);
}

#[test]
fn torn_tails_are_cut_before_a_log_is_appended_to() {
    let (blocks, expected) = base(true);
    let whole: Vec<Vec<u8>> = ["members.log", "wal-1.log"]
        .map(|name| blocks.file(name).unwrap())
        .into();
    for name in ["members.log", "wal-1.log"] {
        let mut bytes = blocks.file(name).unwrap();
        bytes.extend_from_slice(&[9, 0, 0, 0, 1, 2]);
        blocks.put_raw(name, &bytes);
    }
    blocks.put_raw("activity-7.log", &[3, 0, 0]);
    // The two logs the writer appends to, on open.
    let (dir, loaded) = VaultDir::open(blocks.clone()).unwrap();
    assert_eq!(
        whole,
        ["members.log", "wal-1.log"].map(|name| blocks.file(name).unwrap())
    );
    assert_eq!(log::read(&blocks, "members.log").unwrap(), members());
    assert_eq!(
        logical(loaded.pack.as_ref(), &wal_of(&blocks).unwrap()),
        expected
    );
    // An activity log, before the first append to it.
    assert_eq!(blocks.file("activity-7.log").unwrap(), [3, 0, 0]);
    dir.append_activity(7, b"seen").unwrap();
    assert_eq!(dir.read_activity(7).unwrap(), [b"seen".to_vec()]);
    assert_eq!(dir.activity_logs().unwrap(), [7]);
    assert!(dir.delete_activity(7).unwrap());
}

#[test]
fn middle_corruption_in_a_wal_fails_the_open() {
    let (blocks, _) = base(true);
    blocks.flip_bit("wal-1.log", 6, 0);
    assert!(matches!(
        VaultDir::open(blocks),
        Err(Error::CorruptLog { offset: 0, .. })
    ));
}

#[test]
fn carrying_a_frame_no_wal_holds_is_refused() {
    let (blocks, expected) = base(true);
    let names = blocks.names();
    let (mut dir, loaded) = VaultDir::open(blocks.clone()).unwrap();
    let wal = wal_of(&blocks).unwrap();
    let all: Vec<Vec<u8>> = logical(loaded.pack.as_ref(), &wal).into_iter().collect();
    // frame 0 lives only in gen-1.pack; frame 500 nowhere.
    for (carried, count) in [
        (vec![frame(0)], 1),
        (vec![frame(8), frame(500)], 1),
        (vec![frame(0), frame(500)], 2),
    ] {
        let rest: Vec<Vec<u8>> = all
            .iter()
            .filter(|f| !carried.contains(f))
            .cloned()
            .collect();
        assert!(
            matches!(
                dir.compact(pack_input(&rest), &EPOCH_KEY, &carried),
                Err(Error::InvalidCompactionInput { count: n }) if n == count
            ),
            "{carried:?}"
        );
        assert_eq!(blocks.names(), names, "nothing written");
    }
    assert_eq!(dir.next_generation(), 2);

    // The WAL tail carries, and a reader opened before the compaction and
    // one opened after it both see every frame.
    let before = VaultReader::open(&blocks).unwrap();
    let split = all.len() - 3;
    assert!(wal.contains(&all[split]));
    dir.compact(pack_input(&all[..split]), &EPOCH_KEY, &all[split..])
        .unwrap();
    drop(dir);
    assert_eq!(logical(before.pack(), &before.wal().unwrap()), expected);
    check_open(&blocks, &expected, "after a valid carry");
}

#[test]
fn a_pack_generation_at_the_top_or_far_ahead_is_refused() {
    let blocks = MemBlocks::new();
    let (mut dir, _) = VaultDir::open(blocks.clone()).unwrap();
    let frames: Vec<Vec<u8>> = (0..4).map(frame).collect();
    // `u64::MAX` has no successor to name, and a generation a million past
    // the directory's own would make every later pack number a leap away.
    for generation in [u64::MAX, 2_000_000] {
        let mut input = pack_input(&frames);
        input.generation = generation;
        let encoded = crate::pack::encode(&input, &EPOCH_KEY).unwrap();
        assert!(
            matches!(
                dir.compact_encoded(&encoded.bytes, &frames),
                Err(Error::InvalidInput(_))
            ),
            "{generation}"
        );
        assert!(blocks.names().is_empty(), "{generation}: nothing written");
    }
    assert_eq!(dir.next_generation(), 1, "the counter never moved");
    // The last generation it may accept still works.
    let mut input = pack_input(&frames);
    input.generation = 1_000_001;
    let encoded = crate::pack::encode(&input, &EPOCH_KEY).unwrap();
    assert_eq!(
        dir.compact_encoded(&encoded.bytes, &[])
            .unwrap()
            .header
            .generation,
        1_000_001
    );
}

#[test]
fn a_corrupt_sole_pack_with_its_wal_refuses_an_empty_open() {
    let (blocks, _) = base(true);
    // gen-1 is the only pack and wal-1 was written with it: the compaction
    // committed, so no other file holds those frames. An open with no base
    // would drop them; the writer must report the pack instead.
    blocks.flip_bit("gen-1.pack", 200, 0);
    assert!(matches!(
        VaultDir::open(blocks.clone()),
        Err(Error::CorruptPack { .. })
    ));
    // A lock-free reader refuses the same empty snapshot: it must never
    // serve an empty vault from a pack that is still there but broken.
    assert!(matches!(
        VaultReader::open(&blocks),
        Err(Error::CorruptPack { .. })
    ));
}

#[test]
fn a_corrupt_committed_pack_beneath_a_torn_newer_one_refuses_an_empty_open() {
    let (blocks, _) = base(true);
    // gen-2 is a step-1 write a crash cut short: it has no WAL, so on its own
    // it would be passed over. Present but torn, it must not hide gen-1,
    // which was the commit point (wal-1 exists) and whose frames no other
    // file holds.
    let gen1 = blocks.read_all("gen-1.pack").unwrap();
    blocks
        .create_new("gen-2.pack", &gen1[..gen1.len() / 2])
        .unwrap();
    blocks.flip_bit("gen-1.pack", 200, 0);
    assert!(matches!(
        VaultDir::open(blocks.clone()),
        Err(Error::CorruptPack { .. })
    ));
    assert!(matches!(
        VaultReader::open(&blocks),
        Err(Error::CorruptPack { .. })
    ));
}

#[test]
fn a_missing_committed_pack_with_its_wal_refuses_an_empty_open() {
    let (blocks, _) = base(true);
    // Deleting gen-1.pack while wal-1.log remains must fail closed instead of
    // opening with an empty base and silently dropping compacted history.
    assert!(blocks.delete("gen-1.pack").unwrap());
    assert!(matches!(
        VaultDir::open(blocks.clone()),
        Err(Error::CorruptPack { ref file, .. }) if file == "gen-1.pack"
    ));
    assert!(matches!(
        VaultReader::open(&blocks),
        Err(Error::CorruptPack { ref file, .. }) if file == "gen-1.pack"
    ));

    // Even with a torn newer step-1 pack above it, the missing committed base
    // is still refused.
    blocks.create_new("gen-2.pack", b"torn").unwrap();
    assert!(matches!(
        VaultDir::open(blocks.clone()),
        Err(Error::CorruptPack { ref file, .. }) if file == "gen-1.pack"
    ));
    assert!(matches!(
        VaultReader::open(&blocks),
        Err(Error::CorruptPack { ref file, .. }) if file == "gen-1.pack"
    ));

    // An uncompacted directory (only wal-0.log, no pack) still opens cleanly.
    let fresh = MemBlocks::new();
    let (dir, _) = VaultDir::open(fresh.clone()).unwrap();
    dir.append_wal(&frame(0)).unwrap();
    drop(dir);
    assert!(VaultDir::open(fresh.clone()).is_ok());
    assert!(VaultReader::open(&fresh).is_ok());
}

#[test]
fn a_stale_older_pack_never_masks_a_missing_or_corrupt_committed_pack() {
    let (gen1_blocks, _) = base(true);
    let gen1_bytes = gen1_blocks.read_all("gen-1.pack").unwrap();
    let wal1_bytes = gen1_blocks.read_all("wal-1.log").unwrap();

    // Compact to gen-2 + wal-2.
    let blocks = gen1_blocks.reboot();
    compact_all(&blocks).unwrap();
    assert_eq!(blocks.names(), ["gen-2.pack", "members.log", "wal-2.log"]);

    // Case 1: valid gen-1 alongside wal-2 with gen-2 deleted.
    let stale_missing = blocks.reboot();
    stale_missing.create_new("gen-1.pack", &gen1_bytes).unwrap();
    assert!(stale_missing.delete("gen-2.pack").unwrap());
    assert!(matches!(
        VaultDir::open(stale_missing.clone()),
        Err(Error::CorruptPack { ref file, .. }) if file == "gen-2.pack"
    ));
    assert!(matches!(
        VaultReader::open(&stale_missing),
        Err(Error::CorruptPack { ref file, .. }) if file == "gen-2.pack"
    ));

    // Case 2: valid gen-1 + wal-1 alongside corrupt gen-2 + wal-2.
    let stale_corrupt = blocks.reboot();
    stale_corrupt.create_new("gen-1.pack", &gen1_bytes).unwrap();
    stale_corrupt.create_new("wal-1.log", &wal1_bytes).unwrap();
    stale_corrupt.flip_bit("gen-2.pack", 200, 0);
    assert!(matches!(
        VaultDir::open(stale_corrupt.clone()),
        Err(Error::CorruptPack { ref file, .. }) if file == "gen-2.pack"
    ));
    assert!(matches!(
        VaultReader::open(&stale_corrupt),
        Err(Error::CorruptPack { ref file, .. }) if file == "gen-2.pack"
    ));

    // Case 3: corrupt gen-1 + missing gen-2 with wal-2 reports gen-2.pack.
    let both_bad = blocks.reboot();
    both_bad.create_new("gen-1.pack", &gen1_bytes).unwrap();
    both_bad.flip_bit("gen-1.pack", 200, 0);
    assert!(both_bad.delete("gen-2.pack").unwrap());
    assert!(matches!(
        VaultDir::open(both_bad.clone()),
        Err(Error::CorruptPack { ref file, .. }) if file == "gen-2.pack"
    ));
    assert!(matches!(
        VaultReader::open(&both_bad),
        Err(Error::CorruptPack { ref file, .. }) if file == "gen-2.pack"
    ));
}

#[test]
fn a_corrupt_activity_log_never_stops_an_open() {
    let blocks = MemBlocks::new();
    let (dir, _) = VaultDir::open(blocks.clone()).unwrap();
    dir.append_activity(0, b"one").unwrap();
    dir.append_activity(0, b"two").unwrap();
    drop(dir);
    // A flipped byte in the first record, with a valid one after it, is
    // corruption, not a torn append: activity skips it, and the device still
    // opens.
    blocks.flip_bit("activity-0.log", 16, 0);
    let (dir, _) = VaultDir::open(blocks.clone()).unwrap();
    assert!(matches!(
        dir.read_activity(0),
        Err(Error::CorruptLog { .. })
    ));
    // A later append starts a fresh chunk rather than writing after junk.
    dir.append_activity(1, b"three").unwrap();
    assert_eq!(dir.read_activity(1).unwrap(), [b"three".to_vec()]);
}

#[test]
fn a_carried_list_that_is_not_the_wal_tail_is_refused() {
    let (blocks, expected) = base(true);
    let names = blocks.names();
    let (mut dir, loaded) = VaultDir::open(blocks.clone()).unwrap();
    let wal = wal_of(&blocks).unwrap();
    let all: Vec<Vec<u8>> = logical(loaded.pack.as_ref(), &wal).into_iter().collect();
    // wal-1 holds frames 4..8. A tail that stops before the last record
    // leaves frames behind that the pack has never seen: step 3 would delete
    // their WAL, so the compaction writes nothing and reports it.
    for carried in [vec![frame(7)], all[4..8].to_vec()] {
        assert!(
            matches!(
                dir.compact(pack_input(&all[..4]), &EPOCH_KEY, &carried),
                Err(Error::InvalidInput(_))
            ),
            "{carried:?}"
        );
        assert_eq!(blocks.names(), names, "nothing written");
    }
    // The records that are the tail still compact.
    dir.compact(pack_input(&all[..7]), &EPOCH_KEY, &all[7..])
        .unwrap();
    drop(dir);
    check_open(&blocks, &expected, "after a tail carry");
}

/// A [`Blocks`] that runs `during` once in the middle of a reader's open:
/// after it has listed and opened the WALs, as it lists the generations.
struct WriterCutsIn {
    blocks: MemBlocks,
    during: RefCell<Option<Box<dyn FnOnce()>>>,
}

impl Blocks for WriterCutsIn {
    type Reader = MemReader;
    type Lock = MemLock;

    fn create_new(&self, name: &str, bytes: &[u8]) -> Result<()> {
        self.blocks.create_new(name, bytes)
    }

    fn append_sync(&self, name: &str, bytes: &[u8]) -> Result<u64> {
        self.blocks.append_sync(name, bytes)
    }

    fn open_read(&self, name: &str) -> Result<MemReader> {
        self.blocks.open_read(name)
    }

    fn list_prefix(&self, prefix: &str) -> Result<Vec<String>> {
        if prefix == crate::names::GEN_PREFIX
            && let Some(during) = self.during.borrow_mut().take()
        {
            during();
        }
        self.blocks.list_prefix(prefix)
    }

    fn delete(&self, name: &str) -> Result<bool> {
        self.blocks.delete(name)
    }

    fn truncate_tail(&self, name: &str, len: u64) -> Result<()> {
        self.blocks.truncate_tail(name, len)
    }

    fn try_lock_writer(&self) -> Result<MemLock> {
        self.blocks.try_lock_writer()
    }
}

/// W6 across two compactions. A reader holds `wal-1`, and before it picks
/// its pack the writer compacts, appends two frames and compacts again:
/// `gen-3` leaves those two to `wal-3` (and `wal-2`, now gone), neither of
/// which the reader opened. It used to pair `gen-3` with `wal-1` and hand
/// back a vault without two frames that were synced before the pack was
/// written, with no error.
#[test]
fn a_reader_never_holds_a_pack_newer_than_its_wals() {
    let (blocks, mut expected) = base(true);
    expected.extend([frame(9), frame(10)]);
    let writer = blocks.clone();
    let racing = WriterCutsIn {
        blocks: blocks.clone(),
        during: RefCell::new(Some(Box::new(move || {
            compact_all(&writer).unwrap();
            let (dir, _) = VaultDir::open(writer.clone()).unwrap();
            dir.append_wal(&frame(9)).unwrap();
            dir.append_wal(&frame(10)).unwrap();
            drop(dir);
            compact_all(&writer).unwrap();
        }))),
    };
    let reader = VaultReader::open(&racing).unwrap();
    assert!(racing.during.borrow().is_none(), "the writer cut in");
    assert_eq!(blocks.names(), ["gen-3.pack", "members.log", "wal-3.log"]);
    assert_eq!(logical(reader.pack(), &reader.wal().unwrap()), expected);
}

/// The same window with no WAL to hold at all: a reader that listed an
/// empty directory must not take the pack of the compaction that followed.
#[test]
fn a_reader_of_an_empty_directory_never_takes_a_later_pack_alone() {
    let blocks = MemBlocks::new();
    let writer = blocks.clone();
    let frames: Vec<Vec<u8>> = (0..4).map(frame).collect();
    let appended = frames.clone();
    let racing = WriterCutsIn {
        blocks: blocks.clone(),
        during: RefCell::new(Some(Box::new(move || {
            let (mut dir, _) = VaultDir::open(writer.clone()).unwrap();
            for frame in &appended {
                dir.append_wal(frame).unwrap();
            }
            dir.compact(pack_input(&appended[..2]), &EPOCH_KEY, &appended[2..])
                .unwrap();
        }))),
    };
    let reader = VaultReader::open(&racing).unwrap();
    assert_eq!(blocks.names(), ["gen-1.pack", "wal-1.log"]);
    assert_eq!(
        logical(reader.pack(), &reader.wal().unwrap()),
        frames.into_iter().collect()
    );
}

/// W6 over a log that grows: a reader's handle is the file, not a copy of
/// it, so frames synced after it opened are there when it reads, and an
/// append the power cut short is skipped.
#[test]
fn a_reader_sees_what_is_appended_after_it_opened() {
    let (blocks, mut expected) = base(true);
    let reader = VaultReader::open(&blocks).unwrap();
    let (dir, _) = VaultDir::open(blocks.clone()).unwrap();
    dir.append_wal(&frame(9)).unwrap();
    dir.append_member(b"member-2").unwrap();
    blocks.crash_at(blocks.ops(), Some(5));
    assert!(matches!(dir.append_wal(&frame(10)), Err(Error::Crashed)));

    expected.insert(frame(9));
    assert_eq!(logical(reader.pack(), &reader.wal().unwrap()), expected);
    let mut all_members = members();
    all_members.push(b"member-2".to_vec());
    assert_eq!(reader.members().unwrap(), all_members);
}

/// An open reads the pack it chooses and the two logs it can append to. It
/// used to read, checksum and copy every record of every WAL and every
/// activity log, for callers that dropped them all and read the frames
/// again through a [`VaultReader`].
#[test]
fn an_open_reads_only_the_logs_it_can_append_to() {
    let (base, expected) = base(true);
    // gen-2 and wal-2 written, wal-1 not yet deleted: a closed WAL.
    let crashed = base.reboot();
    crashed.crash_at(3, None);
    assert!(compact_all(&crashed).is_err());
    let blocks = crashed.reboot();
    assert_eq!(
        blocks.names(),
        ["gen-2.pack", "members.log", "wal-1.log", "wal-2.log"]
    );
    let torn = [9, 0, 0, 0, 1, 2];
    let mut closed = blocks.file("wal-1.log").unwrap();
    closed.extend_from_slice(&torn);
    blocks.put_raw("wal-1.log", &closed);
    let mut activity = log::encode(b"one").unwrap();
    activity.extend_from_slice(&torn);
    blocks.put_raw("activity-0.log", &activity);
    blocks.put_raw("activity-1.log", &log::encode(b"later").unwrap());

    blocks.take_reads();
    let ops = blocks.ops();
    let (dir, loaded) = VaultDir::open(blocks.clone()).unwrap();
    let read: BTreeSet<String> = blocks.take_reads().into_iter().map(|r| r.name).collect();
    assert_eq!(
        read.into_iter().collect::<Vec<_>>(),
        ["gen-2.pack", "members.log", "wal-2.log"]
    );
    assert_eq!(blocks.ops(), ops, "nothing was torn in a log it appends to");
    assert_eq!(blocks.file("wal-1.log").unwrap(), closed);
    assert_eq!(blocks.file("activity-0.log").unwrap(), activity);

    // Nothing is lost by it: the frames are all there for whoever reads
    // them, the closed WAL's torn tail skipped.
    assert_eq!(
        logical(loaded.pack.as_ref(), &wal_of(&blocks).unwrap()),
        expected
    );
    // And the activity log is cut before it is appended to, once.
    dir.append_activity(0, b"two").unwrap();
    dir.append_activity(0, b"three").unwrap();
    assert_eq!(
        dir.read_activity(0).unwrap(),
        [b"one".to_vec(), b"two".to_vec(), b"three".to_vec()]
    );
    assert_eq!(blocks.ops(), ops + 3, "one cut, two appends");
}
