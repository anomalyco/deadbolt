//! The files' journal: what IndexedDB is told, and what it rebuilds.

use std::collections::BTreeMap;

use deadbolt_pack::blocks::{BlockReader, Blocks};

use crate::files::{Files, Op};

/// IndexedDB's chunks, as the worker keeps them.
pub type Stored = BTreeMap<(String, u64), Vec<u8>>;

/// Applies one op as the worker's IndexedDB transaction does.
pub fn apply(stored: &mut Stored, op: Op) {
    match op {
        Op::Put { path, at, bytes } => {
            stored.insert((path, at), bytes);
        }
        Op::Drop { path, at } => {
            stored.remove(&(path, at));
        }
        Op::Remove { path } => stored.retain(|(p, _), _| *p != path),
    }
}

fn reload(stored: &Stored) -> Files {
    Files::load(
        stored
            .iter()
            .map(|((path, at), bytes)| (path.clone(), *at, bytes.clone())),
    )
}

fn flush(files: &Files, stored: &mut Stored) {
    let (ops, written) = files.take();
    for op in ops {
        apply(stored, op);
    }
    files.flushed(written);
}

#[test]
fn appends_are_chunks_and_reload_whole() {
    let files = Files::load(Vec::new());
    let dir = files.dir("v/x");
    dir.create_new("members.log", b"abc").unwrap();
    assert_eq!(dir.append_sync("members.log", b"def").unwrap(), 3);
    assert_eq!(dir.append_sync("wal-0.log", b"123").unwrap(), 0);
    assert!(!files.is_durable());
    let mut stored = Stored::new();
    flush(&files, &mut stored);
    assert!(files.is_durable());
    assert_eq!(stored.len(), 3, "one chunk per write");
    let back = reload(&stored);
    assert_eq!(back.read("v/x/members.log").unwrap(), b"abcdef");
    assert_eq!(
        back.dir("v/x").list_prefix("wal-").unwrap(),
        vec!["wal-0.log"]
    );
}

#[test]
fn a_cut_tail_drops_and_trims_chunks() {
    let files = Files::load(Vec::new());
    let dir = files.dir("d");
    dir.append_sync("log", b"aaaa").unwrap();
    dir.append_sync("log", b"bbbb").unwrap();
    dir.append_sync("log", b"cccc").unwrap();
    let mut stored = Stored::new();
    flush(&files, &mut stored);
    dir.truncate_tail("log", 6).unwrap();
    flush(&files, &mut stored);
    assert_eq!(reload(&stored).read("d/log").unwrap(), b"aaaabb");
    assert_eq!(dir.open_read("log").unwrap().read_all().unwrap(), b"aaaabb");
}

#[test]
fn a_reader_keeps_a_deleted_file_and_a_delete_reaches_indexeddb() {
    let files = Files::load(Vec::new());
    let dir = files.dir("d");
    dir.create_new("gen-1.pack", b"pack").unwrap();
    let reader = dir.open_read("gen-1.pack").unwrap();
    let mut stored = Stored::new();
    flush(&files, &mut stored);
    assert!(dir.delete("gen-1.pack").unwrap());
    flush(&files, &mut stored);
    assert_eq!(reader.read_all().unwrap(), b"pack");
    assert!(stored.is_empty());
    assert!(dir.create_new("gen-1.pack", b"x").is_ok());
    assert!(dir.create_new("gen-1.pack", b"y").is_err());
}

#[test]
fn many_chunks_merge_on_open() {
    let files = Files::load(Vec::new());
    let dir = files.dir("d");
    for _ in 0..100 {
        dir.append_sync("log", b"x").unwrap();
    }
    let mut stored = Stored::new();
    flush(&files, &mut stored);
    assert_eq!(stored.len(), 100);
    let merged = reload(&stored);
    flush(&merged, &mut stored);
    assert_eq!(stored.len(), 1);
    assert_eq!(reload(&stored).read("d/log").unwrap(), vec![b'x'; 100]);
}

#[test]
fn a_gap_keeps_only_what_follows_on_from_the_start() {
    let mut stored = Stored::new();
    stored.insert(("d/log".into(), 0), b"ab".to_vec());
    stored.insert(("d/log".into(), 5), b"zz".to_vec());
    let files = reload(&stored);
    assert_eq!(files.read("d/log").unwrap(), b"ab");
}

#[test]
fn one_writer_per_directory() {
    let files = Files::memory();
    let lock = files.dir("d").try_lock_writer().unwrap();
    assert!(files.dir("d").try_lock_writer().is_err());
    assert!(files.dir("e").try_lock_writer().is_ok());
    drop(lock);
    assert!(files.dir("d").try_lock_writer().is_ok());
}

#[tokio::test]
async fn durable_waits_for_the_flush() {
    let files = Files::load(Vec::new());
    files.dir("d").append_sync("log", b"x").unwrap();
    let waiting = files.clone();
    let task = tokio::spawn(async move { waiting.durable().await });
    tokio::task::yield_now().await;
    assert!(!task.is_finished());
    let (_, written) = files.take();
    files.flushed(written);
    task.await.unwrap();
}
