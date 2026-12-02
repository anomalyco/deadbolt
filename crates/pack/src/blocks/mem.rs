//! [`MemBlocks`]: pure in-memory [`Blocks`] for wasm32 hosts and tests, with
//! fault injection. [`MemBlocks::crash_at`] cuts the power during the n-th
//! mutating call, landing none, some or all of its bytes;
//! [`MemBlocks::reboot`] then returns the surviving bytes as a fresh
//! instance, the way the next process would find them on disk.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use super::{BlockReader, Blocks, check_name, slice, split_prefix};
use crate::error::{Error, Result};

/// One read a [`MemReader`] served, for asserting what a reader touched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadOp {
    pub name: String,
    pub offset: u64,
    pub len: u64,
}

#[derive(Clone, Copy, Debug)]
struct Crash {
    at_op: u64,
    keep: Option<usize>,
}

/// What happens to a mutating call.
enum Fate {
    Whole,
    /// The power fails during it. `None`: nothing lands. `Some(n)`: the
    /// first `n` bytes of a write land (a delete or truncate completes).
    Crash(Option<usize>),
}

/// One file's bytes, shared with every reader that has it open: a reader
/// sees the file grow, and still has the bytes once the name is deleted.
type File = Arc<Mutex<Vec<u8>>>;

fn bytes(file: &File) -> MutexGuard<'_, Vec<u8>> {
    file.lock().unwrap_or_else(PoisonError::into_inner)
}

fn new_file(data: &[u8]) -> File {
    Arc::new(Mutex::new(data.to_vec()))
}

#[derive(Default)]
struct Inner {
    files: BTreeMap<String, File>,
    locked: bool,
    crashed: bool,
    ops: u64,
    crash: Option<Crash>,
    reads: Vec<ReadOp>,
}

impl Inner {
    fn alive(&self) -> Result<()> {
        if self.crashed {
            Err(Error::Crashed)
        } else {
            Ok(())
        }
    }

    fn step(&mut self) -> Result<Fate> {
        self.alive()?;
        let op = self.ops;
        self.ops += 1;
        match self.crash {
            Some(crash) if crash.at_op == op => {
                self.crashed = true;
                Ok(Fate::Crash(crash.keep))
            }
            _ => Ok(Fate::Whole),
        }
    }
}

/// In-memory files. Clones share the same files.
#[derive(Clone, Default)]
pub struct MemBlocks {
    inner: Arc<Mutex<Inner>>,
}

impl MemBlocks {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Cut the power during mutating call number `op` (0-based, counted by
    /// [`MemBlocks::ops`]). With `keep = Some(n)` the first `n` bytes of a
    /// write land, and a delete or truncate completes; with `None` nothing
    /// lands. That call and every later one return [`Error::Crashed`].
    pub fn crash_at(&self, op: u64, keep: Option<usize>) {
        self.lock().crash = Some(Crash { at_op: op, keep });
    }

    /// Mutating calls so far (create, append, delete, truncate).
    pub fn ops(&self) -> u64 {
        self.lock().ops
    }

    pub fn crashed(&self) -> bool {
        self.lock().crashed
    }

    /// The bytes that survived, as a new instance with no lock held, no
    /// faults planned and fresh counters.
    pub fn reboot(&self) -> MemBlocks {
        let files = self
            .lock()
            .files
            .iter()
            .map(|(name, file)| (name.clone(), new_file(&bytes(file))))
            .collect();
        let fresh = MemBlocks::new();
        fresh.lock().files = files;
        fresh
    }

    pub fn file(&self, name: &str) -> Option<Vec<u8>> {
        self.lock().files.get(name).map(|file| bytes(file).clone())
    }

    pub fn names(&self) -> Vec<String> {
        self.lock().files.keys().cloned().collect()
    }

    /// Replaces a file outside the W1 rules, to stage damage: a new file
    /// under the name, which a reader of the old one doesn't see.
    pub fn put_raw(&self, name: &str, data: &[u8]) {
        self.lock().files.insert(name.to_owned(), new_file(data));
    }

    /// Removes a file outside the W1 rules, to stage damage.
    pub fn remove_raw(&self, name: &str) -> Option<Vec<u8>> {
        self.lock()
            .files
            .remove(name)
            .map(|file| bytes(&file).clone())
    }

    /// Flips one bit of a file in place, to stage damage.
    pub fn flip_bit(&self, name: &str, offset: usize, bit: u8) {
        let inner = self.lock();
        if let Some(file) = inner.files.get(name)
            && let Some(byte) = bytes(file).get_mut(offset)
        {
            *byte ^= 1 << (bit & 7);
        }
    }

    /// Reads served since the last call.
    pub fn take_reads(&self) -> Vec<ReadOp> {
        std::mem::take(&mut self.lock().reads)
    }
}

impl Blocks for MemBlocks {
    type Reader = MemReader;
    type Lock = MemLock;

    fn create_new(&self, name: &str, data: &[u8]) -> Result<()> {
        check_name(name)?;
        let mut inner = self.lock();
        inner.alive()?;
        if inner.files.contains_key(name) {
            return Err(Error::AlreadyExists {
                name: name.to_owned(),
            });
        }
        match inner.step()? {
            Fate::Whole => {
                inner.files.insert(name.to_owned(), new_file(data));
                Ok(())
            }
            Fate::Crash(keep) => {
                if let Some(n) = keep {
                    let landed = &data[..n.min(data.len())];
                    inner.files.insert(name.to_owned(), new_file(landed));
                }
                Err(Error::Crashed)
            }
        }
    }

    fn append_sync(&self, name: &str, data: &[u8]) -> Result<u64> {
        check_name(name)?;
        let mut inner = self.lock();
        let fate = inner.step()?;
        let landed = match fate {
            Fate::Whole => data,
            Fate::Crash(None) => return Err(Error::Crashed),
            Fate::Crash(Some(n)) => &data[..n.min(data.len())],
        };
        // In place, under the readers that have the file open.
        let mut file = bytes(inner.files.entry(name.to_owned()).or_default());
        let offset = file.len() as u64;
        file.extend_from_slice(landed);
        drop(file);
        match fate {
            Fate::Whole => Ok(offset),
            Fate::Crash(_) => Err(Error::Crashed),
        }
    }

    fn open_read(&self, name: &str) -> Result<MemReader> {
        check_name(name)?;
        let inner = self.lock();
        inner.alive()?;
        let data = inner
            .files
            .get(name)
            .cloned()
            .ok_or_else(|| Error::not_found(name))?;
        Ok(MemReader {
            name: name.to_owned(),
            data,
            blocks: self.clone(),
        })
    }

    fn list_prefix(&self, prefix: &str) -> Result<Vec<String>> {
        let (dir, file) = split_prefix(prefix)?;
        let inner = self.lock();
        inner.alive()?;
        Ok(inner
            .files
            .keys()
            .filter(|name| {
                name.strip_prefix(dir)
                    .is_some_and(|rest| rest.starts_with(file) && !rest.contains('/'))
            })
            .cloned()
            .collect())
    }

    fn delete(&self, name: &str) -> Result<bool> {
        check_name(name)?;
        let mut inner = self.lock();
        match inner.step()? {
            Fate::Whole => Ok(inner.files.remove(name).is_some()),
            Fate::Crash(None) => Err(Error::Crashed),
            Fate::Crash(Some(_)) => {
                inner.files.remove(name);
                Err(Error::Crashed)
            }
        }
    }

    fn truncate_tail(&self, name: &str, len: u64) -> Result<()> {
        check_name(name)?;
        let mut inner = self.lock();
        inner.alive()?;
        let current = inner
            .files
            .get(name)
            .map(|file| bytes(file).len())
            .ok_or_else(|| Error::not_found(name))?;
        let keep = usize::try_from(len).ok().filter(|&keep| keep <= current);
        let Some(keep) = keep else {
            return Err(Error::InvalidTruncate {
                name: name.to_owned(),
                len,
            });
        };
        let fate = inner.step()?;
        if let Fate::Crash(None) = fate {
            return Err(Error::Crashed);
        }
        if let Some(file) = inner.files.get(name) {
            bytes(file).truncate(keep);
        }
        match fate {
            Fate::Whole => Ok(()),
            Fate::Crash(_) => Err(Error::Crashed),
        }
    }

    fn try_lock_writer(&self) -> Result<MemLock> {
        let mut inner = self.lock();
        inner.alive()?;
        if inner.locked {
            return Err(Error::Locked);
        }
        inner.locked = true;
        Ok(MemLock {
            blocks: self.clone(),
        })
    }
}

/// The writer lock on a [`MemBlocks`]; released on drop.
pub struct MemLock {
    blocks: MemBlocks,
}

impl Drop for MemLock {
    fn drop(&mut self) {
        self.blocks.lock().locked = false;
    }
}

/// An open handle on one file, as [`super::BlockReader`] says and as a file
/// system's is: it reads the file as it is now, appends made since it was
/// opened included, and goes on reading a file deleted since. Every read is
/// logged ([`MemBlocks::take_reads`]).
pub struct MemReader {
    name: String,
    data: File,
    blocks: MemBlocks,
}

impl MemReader {
    fn log(&self, offset: u64, len: u64) {
        self.blocks.lock().reads.push(ReadOp {
            name: self.name.clone(),
            offset,
            len,
        });
    }
}

impl BlockReader for MemReader {
    fn size(&self) -> Result<u64> {
        Ok(bytes(&self.data).len() as u64)
    }

    fn read_range(&self, offset: u64, len: usize) -> Result<Vec<u8>> {
        let read = slice(&self.name, &bytes(&self.data), offset, len)?.to_vec();
        self.log(offset, len as u64);
        Ok(read)
    }

    fn read_all(&self) -> Result<Vec<u8>> {
        let read = bytes(&self.data).clone();
        self.log(0, read.len() as u64);
        Ok(read)
    }
}
