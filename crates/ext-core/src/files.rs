//! The extension's files: every file the store keeps, held in memory and
//! written through to the browser's IndexedDB by the vault worker.
//!
//! IndexedDB is asynchronous and [`Blocks`] is not, so a write lands here at
//! once and is journaled as [`Op`]s; the worker takes each batch
//! ([`Files::take`]), commits it in one IndexedDB transaction, and reports it
//! ([`Files::flushed`]). A transaction lands whole or not at all, so what
//! survives a crash is always a prefix of the writes made here, which is what
//! `deadbolt-pack`'s crash rules (W1–W6) are built for: a write not yet
//! flushed is one the power cut before it was synced.
//!
//! Nothing is acknowledged before it is durable: a request that wrote
//! answers, and a sync or pairing sends this device's own frames, only after
//! [`Files::durable`] (a frame sent and then lost here could be signed again
//! differently, which other devices would take for equivocation).
//!
//! A file is kept in IndexedDB as chunks keyed `[path, offset]`: an append is
//! one new chunk, so a log never rewrites what it already holds. Opening
//! merges a file of many chunks back into one.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use deadbolt_pack::blocks::{BlockReader, Blocks, check_name};
use deadbolt_pack::{Error, Result};
use tokio::sync::{Notify, watch};

/// One change to the files, as the worker writes it to IndexedDB.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    /// The chunk of `path` starting at `at`, new or replacing one there.
    Put {
        path: String,
        at: u64,
        bytes: Vec<u8>,
    },
    /// Deletes one chunk.
    Drop { path: String, at: u64 },
    /// Deletes every chunk of a file.
    Remove { path: String },
}

/// A file's bytes, shared with the readers that have it open: a reader sees
/// the file grow, and keeps its bytes once the name is deleted.
type Shared = Arc<Mutex<Vec<u8>>>;

fn bytes(file: &Shared) -> MutexGuard<'_, Vec<u8>> {
    file.lock().unwrap_or_else(PoisonError::into_inner)
}

struct File {
    data: Shared,
    /// Where each stored chunk starts, ascending; the first is 0.
    chunks: Vec<u64>,
}

/// A file split into more chunks than this is merged into one on open.
const MERGE_CHUNKS: usize = 64;

#[derive(Default)]
struct Inner {
    files: BTreeMap<String, File>,
    /// Directories whose single writer holds the lock.
    locked: BTreeSet<String>,
    journal: Vec<Op>,
    /// Mutating calls so far.
    written: u64,
    /// No IndexedDB behind these files: every write is durable at once.
    memory: bool,
}

impl Inner {
    fn record(&mut self, op: Op) {
        self.written += 1;
        if !self.memory {
            self.journal.push(op);
        }
    }
}

/// Every file of the extension's store. Clones share them.
#[derive(Clone)]
pub struct Files {
    inner: Arc<Mutex<Inner>>,
    /// How many writes the worker has made durable.
    flushed: Arc<watch::Sender<u64>>,
    /// Woken when the journal has something to write.
    dirty: Arc<Notify>,
}

impl Files {
    /// Files with no IndexedDB behind them, durable as soon as written
    /// (tests, and a join's welcome held before its passphrase).
    pub fn memory() -> Self {
        Self::with(Inner {
            memory: true,
            ..Inner::default()
        })
    }

    /// The files IndexedDB holds, chunk by chunk (`path`, `at`, `bytes`), in
    /// any order. A file whose chunks don't follow on from each other keeps
    /// only the run from offset 0 (a store written by this module never has
    /// a gap: each transaction lands whole).
    pub fn load(chunks: impl IntoIterator<Item = (String, u64, Vec<u8>)>) -> Self {
        let mut by_path: BTreeMap<String, BTreeMap<u64, Vec<u8>>> = BTreeMap::new();
        for (path, at, bytes) in chunks {
            by_path.entry(path).or_default().insert(at, bytes);
        }
        let mut inner = Inner::default();
        for (path, chunks) in by_path {
            let mut data = Vec::new();
            let mut starts = Vec::new();
            let mut stray = Vec::new();
            for (at, chunk) in chunks {
                if at == data.len() as u64 && (stray.is_empty()) {
                    starts.push(at);
                    data.extend_from_slice(&chunk);
                } else {
                    stray.push(at);
                }
            }
            for at in stray {
                inner.journal.push(Op::Drop {
                    path: path.clone(),
                    at,
                });
            }
            if starts.is_empty() {
                continue;
            }
            if starts.len() > MERGE_CHUNKS {
                // One transaction: the merged chunk and the drops land together.
                inner.journal.push(Op::Put {
                    path: path.clone(),
                    at: 0,
                    bytes: data.clone(),
                });
                for at in starts.drain(1..) {
                    inner.journal.push(Op::Drop {
                        path: path.clone(),
                        at,
                    });
                }
            }
            inner.files.insert(
                path,
                File {
                    data: Arc::new(Mutex::new(data)),
                    chunks: starts,
                },
            );
        }
        inner.written = inner.journal.len() as u64;
        Self::with(inner)
    }

    fn with(inner: Inner) -> Self {
        let written = if inner.memory { 0 } else { inner.written };
        let (flushed, _) = watch::channel(if inner.journal.is_empty() { written } else { 0 });
        let files = Self {
            inner: Arc::new(Mutex::new(inner)),
            flushed: Arc::new(flushed),
            dirty: Arc::new(Notify::new()),
        };
        files.dirty.notify_one();
        files
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn wrote(&self, inner: MutexGuard<'_, Inner>) {
        let memory = inner.memory;
        let written = inner.written;
        drop(inner);
        if memory {
            self.flushed.send_replace(written);
        } else {
            self.dirty.notify_one();
        }
    }

    /// The writes not yet taken, and the count they bring the flushed writes
    /// to once IndexedDB holds them ([`Files::flushed`]).
    pub fn take(&self) -> (Vec<Op>, u64) {
        let mut inner = self.lock();
        (std::mem::take(&mut inner.journal), inner.written)
    }

    /// IndexedDB holds every write up to `written` (from [`Files::take`]).
    pub fn flushed(&self, written: u64) {
        self.flushed.send_if_modified(|at| {
            let newer = written > *at;
            if newer {
                *at = written;
            }
            newer
        });
    }

    /// Puts back writes IndexedDB didn't take, ahead of any made since.
    pub fn requeue(&self, mut ops: Vec<Op>) {
        let mut inner = self.lock();
        ops.append(&mut inner.journal);
        inner.journal = ops;
    }

    /// Resolves once something waits to be taken.
    pub async fn dirty(&self) {
        loop {
            if !self.lock().journal.is_empty() {
                return;
            }
            self.dirty.notified().await;
        }
    }

    /// Resolves once every write made so far is durable.
    pub async fn durable(&self) {
        let target = self.lock().written;
        let mut flushed = self.flushed.subscribe();
        // The sender lives as long as `self`, so this only ends when it's there.
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the sender is held by `self` and never dropped first"
        )]
        let _ = flushed.wait_for(|at| *at >= target).await;
    }

    /// Whether every write made so far is durable.
    pub fn is_durable(&self) -> bool {
        *self.flushed.borrow() >= self.lock().written
    }

    /// The names under `dir/`, relative to it.
    pub fn list(&self, dir: &str) -> Vec<String> {
        let prefix = format!("{dir}/");
        self.lock()
            .files
            .range(prefix.clone()..)
            .take_while(|(path, _)| path.starts_with(&prefix))
            .map(|(path, _)| path[prefix.len()..].to_owned())
            .collect()
    }

    /// Deletes every file under `dir/`, all in one batch.
    pub fn remove_dir(&self, dir: &str) {
        let prefix = format!("{dir}/");
        let mut inner = self.lock();
        let names: Vec<String> = inner
            .files
            .range(prefix.clone()..)
            .take_while(|(path, _)| path.starts_with(&prefix))
            .map(|(path, _)| path.clone())
            .collect();
        for path in names {
            inner.files.remove(&path);
            inner.record(Op::Remove { path });
        }
        self.wrote(inner);
    }

    /// Deletes every file: this device forgets everything it held.
    pub fn clear(&self) {
        let mut inner = self.lock();
        let names: Vec<String> = inner.files.keys().cloned().collect();
        inner.files.clear();
        for path in names {
            inner.record(Op::Remove { path });
        }
        self.wrote(inner);
    }

    /// One directory's files, as `deadbolt-pack` reads and writes them.
    pub fn dir(&self, dir: impl Into<String>) -> DirBlocks {
        DirBlocks {
            files: self.clone(),
            dir: dir.into(),
        }
    }

    #[cfg(test)]
    pub fn paths(&self) -> Vec<String> {
        self.lock().files.keys().cloned().collect()
    }

    #[cfg(test)]
    pub fn read(&self, path: &str) -> Option<Vec<u8>> {
        self.lock().files.get(path).map(|f| bytes(&f.data).clone())
    }
}

/// One directory of [`Files`] (`device`, or `v/<vault>`): a [`Blocks`].
#[derive(Clone)]
pub struct DirBlocks {
    files: Files,
    dir: String,
}

impl DirBlocks {
    fn path(&self, name: &str) -> Result<String> {
        check_name(name)?;
        Ok(format!("{}/{name}", self.dir))
    }
}

/// The writer lock on a [`DirBlocks`]; released on drop.
pub struct DirLock {
    files: Files,
    dir: String,
}

impl Drop for DirLock {
    fn drop(&mut self) {
        self.files.lock().locked.remove(&self.dir);
    }
}

/// An open handle on one file ([`BlockReader`]).
pub struct DirReader {
    name: String,
    data: Shared,
}

impl BlockReader for DirReader {
    fn size(&self) -> Result<u64> {
        Ok(bytes(&self.data).len() as u64)
    }

    fn read_range(&self, offset: u64, len: usize) -> Result<Vec<u8>> {
        let data = bytes(&self.data);
        usize::try_from(offset)
            .ok()
            .and_then(|start| data.get(start..start.checked_add(len)?))
            .map(<[u8]>::to_vec)
            .ok_or_else(|| Error::OutOfRange {
                name: self.name.clone(),
                offset,
                len: len as u64,
            })
    }

    fn read_all(&self) -> Result<Vec<u8>> {
        Ok(bytes(&self.data).clone())
    }
}

impl Blocks for DirBlocks {
    type Reader = DirReader;
    type Lock = DirLock;

    fn create_new(&self, name: &str, data: &[u8]) -> Result<()> {
        let path = self.path(name)?;
        let mut inner = self.files.lock();
        if inner.files.contains_key(&path) {
            return Err(Error::AlreadyExists {
                name: name.to_owned(),
            });
        }
        inner.files.insert(
            path.clone(),
            File {
                data: Arc::new(Mutex::new(data.to_vec())),
                chunks: vec![0],
            },
        );
        inner.record(Op::Put {
            path,
            at: 0,
            bytes: data.to_vec(),
        });
        self.files.wrote(inner);
        Ok(())
    }

    fn append_sync(&self, name: &str, data: &[u8]) -> Result<u64> {
        let path = self.path(name)?;
        let mut inner = self.files.lock();
        let file = inner.files.entry(path.clone()).or_insert_with(|| File {
            data: Arc::new(Mutex::new(Vec::new())),
            chunks: Vec::new(),
        });
        let mut held = bytes(&file.data);
        let at = held.len() as u64;
        if data.is_empty() && !file.chunks.is_empty() {
            return Ok(at);
        }
        held.extend_from_slice(data);
        drop(held);
        file.chunks.push(at);
        inner.record(Op::Put {
            path,
            at,
            bytes: data.to_vec(),
        });
        self.files.wrote(inner);
        Ok(at)
    }

    fn open_read(&self, name: &str) -> Result<DirReader> {
        let path = self.path(name)?;
        let inner = self.files.lock();
        let data = inner
            .files
            .get(&path)
            .map(|f| f.data.clone())
            .ok_or_else(|| Error::NotFound {
                name: name.to_owned(),
            })?;
        Ok(DirReader {
            name: name.to_owned(),
            data,
        })
    }

    fn list_prefix(&self, prefix: &str) -> Result<Vec<String>> {
        let (dir, file) = match prefix.rfind('/') {
            Some(i) => (&prefix[..=i], &prefix[i + 1..]),
            None => ("", prefix),
        };
        if !dir.is_empty() {
            check_name(&dir[..dir.len() - 1])?;
        }
        Ok(self
            .files
            .list(&self.dir)
            .into_iter()
            .filter(|name| {
                name.strip_prefix(dir)
                    .is_some_and(|rest| rest.starts_with(file) && !rest.contains('/'))
            })
            .collect())
    }

    fn delete(&self, name: &str) -> Result<bool> {
        let path = self.path(name)?;
        let mut inner = self.files.lock();
        let found = inner.files.remove(&path).is_some();
        if found {
            inner.record(Op::Remove { path });
            self.files.wrote(inner);
        }
        Ok(found)
    }

    fn truncate_tail(&self, name: &str, len: u64) -> Result<()> {
        let path = self.path(name)?;
        let mut inner = self.files.lock();
        let file = inner.files.get_mut(&path).ok_or_else(|| Error::NotFound {
            name: name.to_owned(),
        })?;
        let mut held = bytes(&file.data);
        let keep = usize::try_from(len)
            .ok()
            .filter(|&keep| keep <= held.len())
            .ok_or_else(|| Error::InvalidTruncate {
                name: name.to_owned(),
                len,
            })?;
        if keep == held.len() {
            return Ok(());
        }
        held.truncate(keep);
        let mut ops = Vec::new();
        while file.chunks.last().is_some_and(|&at| at >= len && at > 0) {
            if let Some(at) = file.chunks.pop() {
                ops.push(Op::Drop {
                    path: path.clone(),
                    at,
                });
            }
        }
        // The chunk the cut falls in keeps only its bytes before it.
        if let Some(&at) = file.chunks.last() {
            let start = usize::try_from(at).unwrap_or(usize::MAX).min(keep);
            ops.push(Op::Put {
                path: path.clone(),
                at,
                bytes: held[start..].to_vec(),
            });
        }
        drop(held);
        for op in ops {
            inner.record(op);
        }
        self.files.wrote(inner);
        Ok(())
    }

    fn try_lock_writer(&self) -> Result<DirLock> {
        let mut inner = self.files.lock();
        if !inner.locked.insert(self.dir.clone()) {
            return Err(Error::Locked);
        }
        Ok(DirLock {
            files: self.files.clone(),
            dir: self.dir.clone(),
        })
    }
}
