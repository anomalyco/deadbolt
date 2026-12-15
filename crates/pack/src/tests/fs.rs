use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;

use super::{EPOCH_KEY, frame, keys_for, logical, pack_input, secret_of};
use crate::{BlockReader, Blocks, Error, FsBlocks, Result, VaultDir, VaultReader, log};

fn temp() -> (tempfile::TempDir, FsBlocks) {
    let dir = tempfile::tempdir().unwrap();
    let blocks = FsBlocks::open(dir.path().join("v").join("vault")).unwrap();
    (dir, blocks)
}

/// Files are `0600` and directories `0700`, whatever the umask allows more.
#[cfg(unix)]
#[test]
fn fs_blocks_keep_files_and_directories_private() {
    use std::os::unix::fs::PermissionsExt;
    let (dir, blocks) = temp();
    blocks.create_new("gen-1.pack", b"abc").unwrap();
    blocks.append_sync("wal-0.log", b"12").unwrap();
    blocks.create_new("blob/abcd", b"blob").unwrap();
    let _lock = blocks.try_lock_writer().unwrap();
    let mode =
        |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    let root = dir.path().join("v");
    for path in [root.clone(), root.join("vault"), root.join("vault/blob")] {
        assert_eq!(mode(&path), 0o700, "{}", path.display());
    }
    for name in ["gen-1.pack", "wal-0.log", "blob/abcd", "LOCK"] {
        assert_eq!(mode(&root.join("vault").join(name)), 0o600, "{name}");
    }
}

#[test]
fn fs_blocks_create_append_read_list_delete_truncate() {
    let (_dir, blocks) = temp();
    blocks.create_new("gen-1.pack", b"abc").unwrap();
    assert!(matches!(
        blocks.create_new("gen-1.pack", b"x"),
        Err(Error::AlreadyExists { .. })
    ));
    assert_eq!(blocks.read_all("gen-1.pack").unwrap(), b"abc");

    assert_eq!(blocks.append_sync("wal-0.log", b"12").unwrap(), 0);
    assert_eq!(blocks.append_sync("wal-0.log", b"345").unwrap(), 2);
    assert_eq!(blocks.read_range("wal-0.log", 1, 3).unwrap(), b"234");
    assert!(matches!(
        blocks.read_range("wal-0.log", 3, 5),
        Err(Error::OutOfRange { .. })
    ));

    blocks.create_new("blob/abcd", b"blob").unwrap();
    assert_eq!(blocks.list_prefix("blob/").unwrap(), ["blob/abcd"]);
    assert_eq!(blocks.list_prefix("wal-").unwrap(), ["wal-0.log"]);
    let _lock = blocks.try_lock_writer().unwrap();
    assert_eq!(
        blocks.list_prefix("").unwrap(),
        ["gen-1.pack", "wal-0.log"],
        "LOCK is never listed"
    );
    assert!(blocks.list_prefix("outbox/").unwrap().is_empty());

    blocks.truncate_tail("wal-0.log", 2).unwrap();
    assert_eq!(blocks.read_all("wal-0.log").unwrap(), b"12");
    assert!(matches!(
        blocks.truncate_tail("wal-0.log", 10),
        Err(Error::InvalidTruncate { .. })
    ));

    assert!(blocks.delete("gen-1.pack").unwrap());
    assert!(!blocks.delete("gen-1.pack").unwrap());
    assert!(matches!(
        blocks.read_all("gen-1.pack"),
        Err(Error::NotFound { .. })
    ));
    assert!(matches!(
        blocks.create_new("../escape", b""),
        Err(Error::InvalidName { .. })
    ));
}

#[test]
fn the_writer_lock_is_exclusive() {
    let (dir, blocks) = temp();
    let other = FsBlocks::open(dir.path().join("v").join("vault")).unwrap();
    let (writer, _) = VaultDir::open(blocks).unwrap();
    assert!(matches!(VaultDir::open(other), Err(Error::Locked)));
    drop(writer);
    let again = FsBlocks::open(dir.path().join("v").join("vault")).unwrap();
    assert!(VaultDir::open(again).is_ok());
}

#[test]
fn an_open_handle_outlives_a_delete() {
    let (_dir, blocks) = temp();
    blocks.create_new("gen-1.pack", b"immutable").unwrap();
    let reader = blocks.open_read("gen-1.pack").unwrap();
    assert!(blocks.delete("gen-1.pack").unwrap());
    // W6: before dropping the live reader, the directory entry is already gone
    // on every platform (including Windows NTFS via POSIX delete), a fresh
    // open sees NotFound, and the existing handle keeps reading the exact
    // original bytes cleanly.
    assert!(
        blocks.list_prefix("").unwrap().is_empty(),
        "deleted name must disappear immediately while reader is still open"
    );
    assert!(blocks.list_prefix("gen-").unwrap().is_empty());
    assert!(matches!(
        blocks.open_read("gen-1.pack"),
        Err(Error::NotFound { .. })
    ));
    assert!(!blocks.delete("gen-1.pack").unwrap());
    assert_eq!(reader.size().unwrap(), b"immutable".len() as u64);
    assert_eq!(reader.read_all().unwrap(), b"immutable");
    assert_eq!(reader.read_range(2, 3).unwrap(), b"mut");
    // Names are never reused, but nothing stops a new file under another.
    blocks.create_new("gen-2.pack", b"next").unwrap();
    assert_eq!(blocks.list_prefix("").unwrap(), ["gen-2.pack"]);
}

#[test]
fn readers_see_every_committed_frame_while_the_writer_compacts() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("vault");
    let committed = Arc::new(AtomicUsize::new(0));
    let done = Arc::new(AtomicBool::new(false));

    let writer = {
        let (root, committed, done) = (root.clone(), committed.clone(), done.clone());
        thread::spawn(move || -> Result<()> {
            let (mut vault, _) = VaultDir::open(FsBlocks::open(root)?)?;
            let mut frames = Vec::new();
            for round in 0..12 {
                for j in 0..4 {
                    let frame = frame(round * 4 + j);
                    vault.append_wal(&frame)?;
                    frames.push(frame);
                    committed.store(frames.len(), Ordering::SeqCst);
                }
                let split = frames.len() - 2;
                vault.compact(pack_input(&frames[..split]), &EPOCH_KEY, &frames[split..])?;
            }
            done.store(true, Ordering::SeqCst);
            Ok(())
        })
    };
    let readers: Vec<_> = (0..3)
        .map(|_| {
            let (root, committed, done) = (root.clone(), committed.clone(), done.clone());
            thread::spawn(move || -> Result<usize> {
                let blocks = FsBlocks::open(root)?;
                let mut snapshots = 0;
                while !done.load(Ordering::SeqCst) || snapshots == 0 {
                    let floor = committed.load(Ordering::SeqCst);
                    let reader = VaultReader::open(&blocks)?;
                    let seen = logical(reader.pack(), &reader.wal()?);
                    for i in 0..floor {
                        assert!(
                            seen.contains(&frame(i)),
                            "frame {i} missing from a snapshot taken at {floor}"
                        );
                    }
                    if let Some(pack) = reader.pack() {
                        let keys = keys_for(pack);
                        let index = pack.read_index(&keys)?;
                        if let Some(item) = index.items().first() {
                            let head = pack.read_head(&keys, item)?;
                            let frame = &head[b"head:".len()..];
                            let hit = index.lookup_by_key(&keys, frame)[0];
                            assert_eq!(&pack.read_secret(&keys, &hit)?[..], secret_of(frame));
                        }
                    }
                    snapshots += 1;
                }
                Ok(snapshots)
            })
        })
        .collect();
    writer.join().unwrap().unwrap();
    for reader in readers {
        assert!(reader.join().unwrap().unwrap() > 0);
    }
    let reader = VaultReader::open(&FsBlocks::open(&root).unwrap()).unwrap();
    assert_eq!(logical(reader.pack(), &reader.wal().unwrap()).len(), 48);
}

#[test]
fn a_failed_partial_append_leaves_nothing_behind_for_the_retry() {
    let (dir, blocks) = temp();
    let root = dir.path().join("v").join("vault");
    let (vault, _) = VaultDir::open(blocks).unwrap();
    for i in 0..3 {
        vault.append_wal(&frame(i)).unwrap();
    }
    let wal = vault.active_wal();
    let before = vault.blocks().read_all(&wal).unwrap();
    for landed in [1, 7, log::RECORD_OVERHEAD + 3] {
        vault.blocks().fail_next_append(landed);
        assert!(matches!(
            vault.append_wal(&frame(99)),
            Err(Error::Io { .. })
        ));
        assert_eq!(
            vault.blocks().read_all(&wal).unwrap(),
            before,
            "{landed} landed bytes were cut back"
        );
    }
    // The retry lands on a record boundary.
    vault.append_wal(&frame(99)).unwrap();
    drop(vault);

    let expected: Vec<Vec<u8>> = [0, 1, 2, 99].into_iter().map(frame).collect();
    let reader = VaultReader::open(&FsBlocks::open(&root).unwrap()).unwrap();
    assert_eq!(reader.wal().unwrap(), expected);
    // The writer's open leaves them as they are.
    let (vault, _) = VaultDir::open(FsBlocks::open(&root).unwrap()).unwrap();
    let reader = VaultReader::open(vault.blocks()).unwrap();
    assert_eq!(reader.wal().unwrap(), expected);
}

/// A link where a vault's name belongs is someone else's file: never read,
/// appended to or truncated through, and never written through a linked
/// directory or opened through a linked root.
#[cfg(unix)]
#[test]
fn fs_blocks_refuse_symbolic_links() {
    use std::os::unix::fs::symlink;

    let (dir, blocks) = temp();
    let root = dir.path().join("v").join("vault");

    let linked_target = dir.path().join("linked_root_target");
    std::fs::create_dir(&linked_target).unwrap();
    let linked_root = dir.path().join("linked_root");
    symlink(&linked_target, &linked_root).unwrap();
    assert!(matches!(
        FsBlocks::open(&linked_root),
        Err(Error::Io { .. })
    ));

    let outside = dir.path().join("outside.log");
    std::fs::write(&outside, b"not ours").unwrap();
    symlink(&outside, root.join("wal-9.log")).unwrap();

    assert!(matches!(
        blocks.read_all("wal-9.log"),
        Err(Error::Io { .. })
    ));
    assert!(matches!(
        blocks.append_sync("wal-9.log", b"x"),
        Err(Error::Io { .. })
    ));
    assert!(matches!(
        blocks.truncate_tail("wal-9.log", 0),
        Err(Error::Io { .. })
    ));
    assert!(matches!(blocks.delete("wal-9.log"), Err(Error::Io { .. })));
    // A link is not a file the writer lists either.
    assert!(blocks.list_prefix("wal-").unwrap().is_empty());
    assert_eq!(std::fs::read(&outside).unwrap(), b"not ours");

    let elsewhere = dir.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    symlink(&elsewhere, root.join("blob")).unwrap();
    assert!(matches!(
        blocks.create_new("blob/abcd", b"blob"),
        Err(Error::Io { .. })
    ));
    assert!(
        !elsewhere.join("abcd").exists(),
        "nothing created through it"
    );
    // A file the link's target already holds, for the operations below.
    std::fs::write(elsewhere.join("abcd"), b"someone else's").unwrap();
    // `O_NOFOLLOW` only covers the basename: every operation through a
    // linked directory is refused too, not just the one that creates.
    assert!(matches!(
        blocks.open_read("blob/abcd"),
        Err(Error::Io { .. })
    ));
    assert!(matches!(
        blocks.append_sync("blob/abcd", b"x"),
        Err(Error::Io { .. })
    ));
    assert!(matches!(blocks.list_prefix("blob/"), Err(Error::Io { .. })));
    assert!(matches!(blocks.delete("blob/abcd"), Err(Error::Io { .. })));
    assert!(matches!(
        blocks.truncate_tail("blob/abcd", 0),
        Err(Error::Io { .. })
    ));
    assert_eq!(
        std::fs::read(elsewhere.join("abcd")).unwrap(),
        b"someone else's",
        "the linked directory's file is untouched"
    );
}

#[cfg(windows)]
mod windows_tests {
    use std::collections::BTreeSet;
    use std::fs::OpenOptions;
    use std::io::{ErrorKind, Write};
    use std::os::windows::fs::MetadataExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use super::*;
    use crate::pack;
    use deadbolt_os::test_support::enter_restricted_caller;

    const FILE_ATTRIBUTE_NOT_CONTENT_INDEXED: u32 = 0x0000_2000;

    fn create_junction(link: &Path, target: &Path) {
        let status = Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &link.to_string_lossy(),
                &target.to_string_lossy(),
            ])
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J failed: {status}");
    }

    /// Reads the canonical SDDL DACL string for `path` via `icacls /save`
    /// (UTF-16LE, locale-independent).
    fn sddl_dacl(path: &Path) -> String {
        let acl_dir = tempfile::tempdir().unwrap();
        let acl_file = acl_dir.path().join("acl.txt");
        let output = Command::new("icacls")
            .arg(path)
            .arg("/save")
            .arg(&acl_file)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "icacls /save failed for {}: {}",
            path.display(),
            String::from_utf8_lossy(&output.stderr)
        );
        let raw = std::fs::read(&acl_file).unwrap();
        let units: Vec<u16> = raw
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&pair| u16::from_le_bytes(pair))
            .collect();
        let text = String::from_utf16_lossy(&units);
        let trimmed = text.strip_prefix('\u{feff}').unwrap_or(&text);
        trimmed
            .lines()
            .find(|line| line.starts_with("D:"))
            .unwrap_or_else(|| panic!("no SDDL DACL line in icacls output: {trimmed:?}"))
            .trim()
            .to_owned()
    }

    fn assert_protected_private_dacl_and_not_indexed(path: &Path) {
        let attrs = std::fs::metadata(path).unwrap().file_attributes();
        assert_ne!(
            attrs & FILE_ATTRIBUTE_NOT_CONTENT_INDEXED,
            0,
            "missing FILE_ATTRIBUTE_NOT_CONTENT_INDEXED on {}",
            path.display()
        );

        let dacl = sddl_dacl(path);
        let (header, _) = dacl
            .split_once('(')
            .unwrap_or_else(|| panic!("expected SDDL ACEs on {}, got: {dacl}", path.display()));
        let flags = header.strip_prefix("D:").unwrap_or_else(|| {
            panic!(
                "expected SDDL DACL header (`D:...`) on {}, got: {dacl}",
                path.display()
            )
        });
        assert!(
            flags.contains('P'),
            "expected SE_DACL_PROTECTED (`P`) in SDDL flags {flags:?} on {}, got: {dacl}",
            path.display()
        );

        // Parse SDDL ACE tuples `(ace_type;ace_flags;rights;obj;inh_obj;sid)`.
        let mut ace_count = 0usize;
        let mut rest = &dacl[header.len()..];
        while let Some(after_open) = rest.strip_prefix('(') {
            let end = after_open
                .find(')')
                .unwrap_or_else(|| panic!("malformed SDDL ACE in {dacl}"));
            let ace = &after_open[..end];
            let fields: Vec<&str> = ace.split(';').collect();
            assert_eq!(fields.len(), 6, "unexpected SDDL ACE {ace:?} in {dacl}");
            let ace_type = fields[0];
            let ace_flags = fields[1];
            let sid = fields[5];

            assert_eq!(ace_type, "A", "unexpected ACE type in {dacl}");
            assert!(
                !ace_flags.contains("ID"),
                "unexpected inherited ACE flag (`ID`) on {}: {dacl}",
                path.display()
            );
            assert!(
                !matches!(
                    sid,
                    "WD" | "BU"
                        | "AU"
                        | "AN"
                        | "BG"
                        | "IU"
                        | "S-1-1-0"
                        | "S-1-5-32-545"
                        | "S-1-5-11"
                        | "S-1-5-7"
                ),
                "broad principal {sid:?} must not appear in protected DACL on {}: {dacl}",
                path.display()
            );
            ace_count += 1;
            rest = &after_open[end + 1..];
        }
        assert!(
            (1..=3).contains(&ace_count),
            "expected 1..=3 explicit ACEs (user, SYSTEM, Administrators) on {}, got {ace_count}: {dacl}",
            path.display()
        );
    }

    #[test]
    fn fs_blocks_windows_protected_dacl_and_not_indexed() {
        let (dir, blocks) = temp();
        blocks.create_new("gen-1.pack", b"pack-bytes").unwrap();
        blocks.append_sync("wal-0.log", b"wal-bytes").unwrap();
        blocks.append_sync("members.log", b"member-bytes").unwrap();
        blocks.create_new("local-1.sealed", b"sealed").unwrap();
        blocks.create_new("blob/abcd", b"blob-bytes").unwrap();
        blocks.create_new("outbox/entry.wrap", b"wrap").unwrap();
        let _lock = blocks.try_lock_writer().unwrap();

        let v_dir = dir.path().join("v");
        let vault = v_dir.join("vault");
        for subdir in [
            v_dir,
            vault.clone(),
            vault.join("blob"),
            vault.join("outbox"),
        ] {
            assert_protected_private_dacl_and_not_indexed(&subdir);
        }
        for name in [
            "gen-1.pack",
            "wal-0.log",
            "members.log",
            "local-1.sealed",
            "blob/abcd",
            "outbox/entry.wrap",
            "LOCK",
        ] {
            assert_protected_private_dacl_and_not_indexed(&vault.join(name));
        }
    }

    #[test]
    fn fs_blocks_refuse_reparse_points_and_junctions() {
        let (dir, blocks) = temp();
        let root = dir.path().join("v").join("vault");

        // 1. Directory junction planted at the vault root itself is refused.
        let outside_root = dir.path().join("outside_root");
        std::fs::create_dir(&outside_root).unwrap();
        std::fs::write(outside_root.join("marker.txt"), b"outside").unwrap();
        let junction_root = dir.path().join("vault_junction");
        create_junction(&junction_root, &outside_root);
        assert!(matches!(
            FsBlocks::open(&junction_root),
            Err(Error::Io { .. })
        ));
        assert!(
            !outside_root.join("LOCK").exists(),
            "refused root junction must never write into target"
        );
        assert_eq!(
            std::fs::read(outside_root.join("marker.txt")).unwrap(),
            b"outside"
        );

        // 2. Directory junction planted at `vault/blob -> elsewhere` is refused
        //    on every operation without touching outside files.
        let elsewhere = dir.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        create_junction(&root.join("blob"), &elsewhere);
        assert!(matches!(
            blocks.create_new("blob/abcd", b"blob"),
            Err(Error::Io { .. })
        ));
        assert!(
            !elsewhere.join("abcd").exists(),
            "nothing created through junction"
        );
        std::fs::write(elsewhere.join("abcd"), b"someone else's").unwrap();
        assert!(matches!(
            blocks.open_read("blob/abcd"),
            Err(Error::Io { .. })
        ));
        assert!(matches!(
            blocks.append_sync("blob/abcd", b"x"),
            Err(Error::Io { .. })
        ));
        assert!(matches!(blocks.list_prefix("blob/"), Err(Error::Io { .. })));
        assert!(matches!(blocks.delete("blob/abcd"), Err(Error::Io { .. })));
        assert!(matches!(
            blocks.truncate_tail("blob/abcd", 0),
            Err(Error::Io { .. })
        ));
        assert_eq!(
            std::fs::read(elsewhere.join("abcd")).unwrap(),
            b"someone else's",
            "junction target file must stay untouched"
        );

        // 3. Directory junction planted at `vault/outbox` is refused too.
        create_junction(&root.join("outbox"), &elsewhere);
        assert!(matches!(
            blocks.create_new("outbox/item.wrap", b"wrap"),
            Err(Error::Io { .. })
        ));
        assert!(matches!(
            blocks.list_prefix("outbox/"),
            Err(Error::Io { .. })
        ));

        // 4. Directory junction planted at a child file name (`wal-9.log`) is
        //    refused and excluded from listings.
        create_junction(&root.join("wal-9.log"), &elsewhere);
        assert!(matches!(
            blocks.read_all("wal-9.log"),
            Err(Error::Io { .. })
        ));
        assert!(matches!(
            blocks.append_sync("wal-9.log", b"x"),
            Err(Error::Io { .. })
        ));
        assert!(matches!(
            blocks.truncate_tail("wal-9.log", 0),
            Err(Error::Io { .. })
        ));
        assert!(matches!(blocks.delete("wal-9.log"), Err(Error::Io { .. })));
        assert!(blocks.list_prefix("wal-").unwrap().is_empty());
        assert_eq!(
            std::fs::read(elsewhere.join("abcd")).unwrap(),
            b"someone else's"
        );
    }

    /// Restores a test-only deny ACE on drop so tempdir cleanup always succeeds.
    struct RestoreDenyAce(PathBuf);

    impl Drop for RestoreDenyAce {
        fn drop(&mut self) {
            let _restored = Command::new("icacls")
                .arg(&self.0)
                .args(["/remove:d", "*S-1-1-0"])
                .status();
        }
    }

    #[test]
    fn fs_blocks_windows_preserves_real_acl_denial() {
        let (dir, blocks) = temp();
        blocks.create_new("gen-1.pack", b"secret").unwrap();
        let target = dir.path().join("v").join("vault").join("gen-1.pack");

        let _restore = RestoreDenyAce(target.clone());
        let status = Command::new("icacls")
            .arg(&target)
            .args(["/deny", "*S-1-1-0:(R)"])
            .status()
            .unwrap();
        assert!(status.success(), "icacls /deny failed: {status}");

        // Git Bash/MSYS used by Windows CI can inherit SeBackupPrivilege
        // enabled; FILE_FLAG_BACKUP_SEMANTICS in open_read_no_follow would
        // otherwise grant read access independently of the DACL. Exercise the
        // real denial as an ordinary non-elevated same-user caller.
        let restricted = enter_restricted_caller();
        let read_result = blocks.open_read("gen-1.pack");
        drop(restricted);
        let err = read_result.err().unwrap_or_else(|| {
            panic!(
                "open_read unexpectedly succeeded despite deny Everyone (R) ACL on {}",
                target.display()
            )
        });
        assert!(
            matches!(
                &err,
                Error::Io { source, .. } if source.kind() == ErrorKind::PermissionDenied
            ),
            "real ACL denial must stay PermissionDenied (never NotFound), got: {err:?}"
        );
    }

    #[test]
    fn fs_blocks_ntfs_w3_w4_w5_reopen_recovery() {
        // --- W4: torn tail on members.log and wal-1.log on real NTFS ---
        let (dir, blocks) = temp();
        let root = dir.path().join("v").join("vault");
        let frames: Vec<Vec<u8>> = (0..8).map(frame).collect();
        let members = vec![b"member-0".to_vec(), b"member-1".to_vec()];
        {
            let (mut vault, _) = VaultDir::open(blocks).unwrap();
            for m in &members {
                vault.append_member(m).unwrap();
            }
            for f in &frames[..6] {
                vault.append_wal(f).unwrap();
            }
            vault
                .compact(pack_input(&frames[..4]), &EPOCH_KEY, &frames[4..6])
                .unwrap();
            for f in &frames[6..] {
                vault.append_wal(f).unwrap();
            }
        }
        let whole_members = std::fs::read(root.join("members.log")).unwrap();
        let whole_wal = std::fs::read(root.join("wal-1.log")).unwrap();
        for name in ["members.log", "wal-1.log"] {
            let mut file = OpenOptions::new()
                .append(true)
                .open(root.join(name))
                .unwrap();
            file.write_all(&[9, 0, 0, 0, 1, 2]).unwrap();
            file.sync_all().unwrap();
        }
        let expected: BTreeSet<Vec<u8>> = frames.iter().cloned().collect();
        // Lock-free reader skips the torn tail cleanly.
        let reader = VaultReader::open(&FsBlocks::open(&root).unwrap()).unwrap();
        assert_eq!(reader.members().unwrap(), members);
        assert_eq!(logical(reader.pack(), &reader.wal().unwrap()), expected);
        drop(reader);
        // Writer reopen cuts the torn tails back to exact prior lengths (W4).
        {
            let (vault, loaded) = VaultDir::open(FsBlocks::open(&root).unwrap()).unwrap();
            assert_eq!(loaded.generation, Some(1));
            assert_eq!(
                std::fs::read(root.join("members.log")).unwrap(),
                whole_members
            );
            assert_eq!(std::fs::read(root.join("wal-1.log")).unwrap(), whole_wal);
            vault.append_wal(&frame(8)).unwrap();
        }
        let mut expected_9 = expected.clone();
        expected_9.insert(frame(8));
        let reader = VaultReader::open(&FsBlocks::open(&root).unwrap()).unwrap();
        assert_eq!(logical(reader.pack(), &reader.wal().unwrap()), expected_9);
        drop(reader);

        // --- W4: middle corruption in a WAL fails reopen on real NTFS ---
        let corrupt_dir = tempfile::tempdir().unwrap();
        let corrupt_root = corrupt_dir.path().join("vault");
        {
            let (vault, _) = VaultDir::open(FsBlocks::open(&corrupt_root).unwrap()).unwrap();
            for i in 0..4 {
                vault.append_wal(&frame(i)).unwrap();
            }
        }
        let mut wal_bytes = std::fs::read(corrupt_root.join("wal-0.log")).unwrap();
        wal_bytes[6] ^= 1;
        std::fs::write(corrupt_root.join("wal-0.log"), &wal_bytes).unwrap();
        assert!(matches!(
            VaultDir::open(FsBlocks::open(&corrupt_root).unwrap()),
            Err(Error::CorruptLog { offset: 0, .. })
        ));

        // --- W3 + W5: interrupted compaction recovery on real NTFS ---
        let mut all_frames = frames;
        all_frames.push(frame(8));
        let mut gen2_input = pack_input(&all_frames[..7]);
        gen2_input.generation = 2;
        let gen2_bytes = pack::encode(&gen2_input, &EPOCH_KEY).unwrap().bytes;

        // Step 1 interrupted: partial `gen-2.pack`, no `wal-2.log`.
        let fs_blocks = FsBlocks::open(&root).unwrap();
        fs_blocks
            .create_new("gen-2.pack", &gen2_bytes[..200])
            .unwrap();
        {
            let (vault, loaded) = VaultDir::open(FsBlocks::open(&root).unwrap()).unwrap();
            assert_eq!(loaded.generation, Some(1));
            assert_eq!(loaded.skipped, [2]);
            assert_eq!(vault.next_generation(), 3);
            assert_eq!(vault.active_wal(), "wal-1.log");
        }
        let reader = VaultReader::open(&fs_blocks).unwrap();
        assert_eq!(logical(reader.pack(), &reader.wal().unwrap()), expected_9);
        drop(reader);

        // Step 2 interrupted: complete `gen-2.pack` without `wal-2.log` yet.
        assert!(fs_blocks.delete("gen-2.pack").unwrap());
        fs_blocks.create_new("gen-2.pack", &gen2_bytes).unwrap();
        {
            let (vault, loaded) = VaultDir::open(FsBlocks::open(&root).unwrap()).unwrap();
            assert_eq!(loaded.generation, Some(2));
            assert_eq!(vault.active_wal(), "wal-2.log");
        }
        let reader = VaultReader::open(&fs_blocks).unwrap();
        assert_eq!(logical(reader.pack(), &reader.wal().unwrap()), expected_9);
        drop(reader);

        // Step 3 interrupted: `wal-2.log` landed and `gen-1.pack` deleted,
        // `wal-1.log` still present; reopen + next compaction cleans up cleanly.
        let mut wal2_tail = Vec::new();
        for f in &all_frames[7..] {
            wal2_tail.extend(log::encode(f).unwrap());
        }
        fs_blocks.create_new("wal-2.log", &wal2_tail).unwrap();
        assert!(fs_blocks.delete("gen-1.pack").unwrap());
        let reader = VaultReader::open(&fs_blocks).unwrap();
        assert_eq!(logical(reader.pack(), &reader.wal().unwrap()), expected_9);
        drop(reader);

        {
            let (mut vault, loaded) = VaultDir::open(FsBlocks::open(&root).unwrap()).unwrap();
            assert_eq!(loaded.generation, Some(2));
            vault.append_wal(&frame(9)).unwrap();
            let mut next_all = all_frames;
            next_all.push(frame(9));
            vault
                .compact(pack_input(&next_all[..8]), &EPOCH_KEY, &next_all[8..])
                .unwrap();
        }
        assert_eq!(fs_blocks.list_prefix("gen-").unwrap(), ["gen-3.pack"]);
        assert_eq!(fs_blocks.list_prefix("wal-").unwrap(), ["wal-3.log"]);
        let mut expected_10 = expected_9;
        expected_10.insert(frame(9));
        let reader = VaultReader::open(&fs_blocks).unwrap();
        assert_eq!(logical(reader.pack(), &reader.wal().unwrap()), expected_10);
    }
}
