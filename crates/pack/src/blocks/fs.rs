//! [`FsBlocks`]: a vault directory on a real file system.
//!
//! - Create is `O_CREAT | O_EXCL` (`create_new`), append is `O_APPEND`, and
//!   both sync through `deadbolt_os::fs::sync_file` before returning (W2:
//!   `F_FULLFSYNC` on Apple platforms, where `fsync` alone can stay in the
//!   drive's cache), then sync the directory on Unix so the new name is
//!   durable too.
//! - Every file is opened without following symbolic links or Windows reparse
//!   points (`O_NOFOLLOW` on Unix; `FILE_FLAG_OPEN_REPARSE_POINT` plus handle
//!   verification on Windows), and neither the vault root nor any directory
//!   below it (`blob/`, `outbox/`) may be a symbolic link or NTFS reparse
//!   point (directory junction, symlink, mount point, AppExecLink): a link
//!   where a vault's name belongs is someone else's file, never read, listed,
//!   deleted, or written through.
//! - On Windows, handles open with `FILE_SHARE_READ | FILE_SHARE_WRITE |
//!   FILE_SHARE_DELETE` and deletes use NTFS POSIX delete semantics
//!   (`deadbolt_os::fs::delete_posix`), so unlinking an open pack or WAL
//!   removes its directory entry immediately while existing [`FsReader`]
//!   handles continue reading cleanly without `DELETE_PENDING` ghost entries
//!   (W6). On a microsecond `ERROR_ACCESS_DENIED` race during a closing POSIX
//!   delete, `open_read` yields once and retries once so it resolves to
//!   `NotFound` without ever masking real ACL denials.
//! - `LOCK` holds an advisory exclusive lock for the single writer only. Its
//!   bytes are never written; readers never touch it.
//! - On Unix every file this creates is `0600` and every directory `0700`. On
//!   Windows every directory and file created receives a creation-time
//!   protected NTFS DACL (`SE_DACL_PROTECTED`, current user, `LocalSystem`,
//!   and `Administrators` only) and `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED`,
//!   failing closed on volumes without persistent ACLs: a vault's frames and
//!   sealed state are for this user alone.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use super::{BlockReader, Blocks, check_name, out_of_range, split_prefix};
use crate::error::{Error, Result};
use crate::names::LOCK;

/// Win32 `ERROR_ACCESS_DENIED`: returned briefly by NTFS when a racing reader
/// opens a file during the microsecond `STATUS_DELETE_PENDING` window inside
/// `delete_posix`, as well as for real ACL denials.
#[cfg(windows)]
const ERROR_ACCESS_DENIED: i32 = 5;

pub struct FsBlocks {
    root: PathBuf,
    /// Test fault: the next append writes this many bytes, then fails.
    #[cfg(test)]
    fail_append: Mutex<Option<usize>>,
}

impl FsBlocks {
    /// The vault directory at `root`, created if missing.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        let root_name = root.to_string_lossy();
        refuse_symlink(&root, &root_name)?;
        create_dirs(&root).map_err(io_error(&root_name))?;
        Ok(Self {
            root,
            #[cfg(test)]
            fail_append: Mutex::new(None),
        })
    }

    /// Makes the next [`Blocks::append_sync`] write only `landed` bytes and
    /// then fail, like a full disk or an I/O error part way through.
    #[cfg(test)]
    pub(crate) fn fail_next_append(&self, landed: usize) {
        *self
            .fail_append
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(landed);
    }

    fn write_append(&self, file: &mut File, bytes: &[u8]) -> io::Result<()> {
        #[cfg(test)]
        if let Some(landed) = self
            .fail_append
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            file.write_all(&bytes[..landed.min(bytes.len())])?;
            return Err(io::Error::other("injected append failure"));
        }
        file.write_all(bytes)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn path(&self, name: &str) -> Result<PathBuf> {
        check_name(name)?;
        refuse_symlink(&self.root, name)?;
        let mut path = self.root.clone();
        path.extend(name.split('/'));
        // No-follow opens cover only the last component, so a linked or
        // junctioned `blob/` or `outbox/` would still send a read, append, or
        // delete wherever it points. Every operation refuses one on both Unix
        // and Windows.
        if let Some(dir) = path.parent()
            && dir != self.root
        {
            refuse_symlink(dir, name)?;
        }
        Ok(path)
    }

    /// The directory a new file goes in, created (and made durable) if needed.
    /// A directory below the root that is a symbolic link or Windows reparse
    /// point is refused: writing through it would put a vault's bytes wherever
    /// it points.
    fn parent_of(&self, path: &Path, name: &str) -> Result<PathBuf> {
        let dir = path
            .parent()
            .map_or_else(|| self.root.clone(), Path::to_path_buf);
        if dir != self.root {
            refuse_symlink(&dir, name)?;
            if !dir.is_dir() {
                create_dirs(&dir).map_err(io_error(name))?;
                sync_dir(&self.root, name)?;
            }
        }
        Ok(dir)
    }
}

/// Returns whether `meta` (from [`fs::symlink_metadata`]) is a symbolic link
/// or, on Windows, any NTFS reparse point (directory junction, symlink, mount
/// point, AppExecLink, etc.).
fn is_link_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// Refuses a path that is a symbolic link or Windows reparse point: a vault's
/// bytes belong inside the vault, never wherever a link or junction points.
fn refuse_symlink(path: &Path, name: &str) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if is_link_or_reparse(&meta) => Err(Error::Io {
            name: name.to_owned(),
            source: io::Error::other("refusing a symbolic link or reparse point"),
        }),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(io_error(name)(err)),
    }
}

impl Blocks for FsBlocks {
    type Reader = FsReader;
    type Lock = FsLock;

    fn create_new(&self, name: &str, bytes: &[u8]) -> Result<()> {
        let path = self.path(name)?;
        let dir = self.parent_of(&path, name)?;
        let mut file = match open_new(&path) {
            Ok(file) => file,
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                return Err(Error::AlreadyExists {
                    name: name.to_owned(),
                });
            }
            Err(err) => return Err(io_error(name)(err)),
        };
        if let Err(err) = file
            .write_all(bytes)
            .and_then(|()| deadbolt_os::fs::sync_file(&file))
        {
            drop(file);
            // Don't leave a half-written file behind a failed (not crashed)
            // write. If this fails too, the next open treats the leftover as a
            // torn write; the caller sees the write's own error either way.
            let _cleanup = remove_file(&path);
            return Err(io_error(name)(err));
        }
        sync_dir(&dir, name)
    }

    fn append_sync(&self, name: &str, bytes: &[u8]) -> Result<u64> {
        let path = self.path(name)?;
        let (mut file, created) = match open_append_existing(&path) {
            Ok(file) => (file, false),
            Err(err) if err.kind() == ErrorKind::NotFound => {
                self.parent_of(&path, name)?;
                (open_append_create(&path).map_err(io_error(name))?, true)
            }
            Err(err) => return Err(io_error(name)(err)),
        };
        let offset = file.metadata().map_err(io_error(name))?.len();
        if let Err(err) = self
            .write_append(&mut file, bytes)
            .and_then(|()| deadbolt_os::fs::sync_file(&file))
        {
            drop(file);
            // A failed (not crashed) append mustn't leave part of a record
            // behind: the caller retries, and a record appended after junk
            // would read as corruption. Cut back to where this append started,
            // through a plain write handle (an append-only one can't truncate
            // on Windows). If that fails too, the caller still sees the
            // write's own error, and the next writer's open cuts the junk off
            // as a torn tail.
            let _rollback = open_write(&path).and_then(|file| {
                file.set_len(offset)
                    .and_then(|()| deadbolt_os::fs::sync_file(&file))
            });
            return Err(io_error(name)(err));
        }
        if created {
            let dir = path
                .parent()
                .map_or_else(|| self.root.clone(), Path::to_path_buf);
            sync_dir(&dir, name)?;
        }
        Ok(offset)
    }

    fn open_read(&self, name: &str) -> Result<FsReader> {
        let path = self.path(name)?;
        let file = open_read_file(&path).map_err(io_error(name))?;
        Ok(FsReader {
            name: name.to_owned(),
            file: Mutex::new(file),
        })
    }

    fn list_prefix(&self, prefix: &str) -> Result<Vec<String>> {
        let (dir, file_prefix) = split_prefix(prefix)?;
        refuse_symlink(&self.root, prefix)?;
        let mut path = self.root.clone();
        path.extend(dir.split('/').filter(|part| !part.is_empty()));
        // A linked or junctioned directory would list someone else's files as
        // the vault's.
        if path != self.root {
            refuse_symlink(&path, prefix)?;
        }
        let entries = match fs::read_dir(&path) {
            Ok(entries) => entries,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(io_error(prefix)(err)),
        };
        let mut out = Vec::new();
        for entry in entries {
            let entry = entry.map_err(io_error(prefix))?;
            if !entry.file_type().map_err(io_error(prefix))?.is_file() {
                continue;
            }
            let Some(file) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let name = format!("{dir}{file}");
            if file.starts_with(file_prefix) && name != LOCK && check_name(&name).is_ok() {
                #[cfg(windows)]
                match is_reparse_entry(&entry.path()).map_err(io_error(prefix))? {
                    Some(false) => {}
                    Some(true) | None => continue,
                }
                out.push(name);
            }
        }
        out.sort();
        Ok(out)
    }

    fn delete(&self, name: &str) -> Result<bool> {
        let path = self.path(name)?;
        refuse_symlink(&path, name)?;
        match remove_file(&path) {
            Ok(()) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(io_error(name)(err)),
        }
        let dir = path
            .parent()
            .map_or_else(|| self.root.clone(), Path::to_path_buf);
        sync_dir(&dir, name)?;
        Ok(true)
    }

    fn truncate_tail(&self, name: &str, len: u64) -> Result<()> {
        let file = open_write(&self.path(name)?).map_err(io_error(name))?;
        if len > file.metadata().map_err(io_error(name))?.len() {
            return Err(Error::InvalidTruncate {
                name: name.to_owned(),
                len,
            });
        }
        file.set_len(len)
            .and_then(|()| deadbolt_os::fs::sync_file(&file))
            .map_err(io_error(name))
    }

    fn try_lock_writer(&self) -> Result<FsLock> {
        refuse_symlink(&self.root, LOCK)?;
        let file = open_lock(&self.root.join(LOCK)).map_err(io_error(LOCK))?;
        // A lock stays held for a moment after its writer drops it while a
        // child process spawned elsewhere in this process still has the
        // inherited handle, until its exec closes it. Wait that out briefly.
        for _ in 0..LOCK_TRIES - 1 {
            match file.try_lock() {
                Ok(()) => return Ok(FsLock { _file: file }),
                Err(TryLockError::WouldBlock) => std::thread::sleep(LOCK_WAIT),
                Err(TryLockError::Error(err)) => return Err(io_error(LOCK)(err)),
            }
        }
        match file.try_lock() {
            Ok(()) => Ok(FsLock { _file: file }),
            Err(TryLockError::WouldBlock) => Err(Error::Locked),
            Err(TryLockError::Error(err)) => Err(io_error(LOCK)(err)),
        }
    }
}

/// Attempts at `LOCK` before reporting [`Error::Locked`], `LOCK_WAIT` apart.
const LOCK_TRIES: u32 = 10;
const LOCK_WAIT: std::time::Duration = std::time::Duration::from_millis(10);

/// The writer's exclusive lock on `LOCK`; the OS releases it when this drops
/// (or the process dies).
pub struct FsLock {
    _file: File,
}

/// An open handle: it keeps reading a file a writer has since deleted.
pub struct FsReader {
    name: String,
    file: Mutex<File>,
}

impl BlockReader for FsReader {
    fn size(&self) -> Result<u64> {
        let file = self.file.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(file.metadata().map_err(io_error(&self.name))?.len())
    }

    fn read_range(&self, offset: u64, len: usize) -> Result<Vec<u8>> {
        let mut file = self.file.lock().unwrap_or_else(PoisonError::into_inner);
        let mut buf = vec![0; len];
        file.seek(SeekFrom::Start(offset))
            .map_err(io_error(&self.name))?;
        match file.read_exact(&mut buf) {
            Ok(()) => Ok(buf),
            Err(err) if err.kind() == ErrorKind::UnexpectedEof => {
                Err(out_of_range(&self.name, offset, len))
            }
            Err(err) => Err(io_error(&self.name)(err)),
        }
    }

    fn read_all(&self) -> Result<Vec<u8>> {
        let mut file = self.file.lock().unwrap_or_else(PoisonError::into_inner);
        let mut buf = Vec::new();
        file.seek(SeekFrom::Start(0))
            .map_err(io_error(&self.name))?;
        file.read_to_end(&mut buf).map_err(io_error(&self.name))?;
        Ok(buf)
    }
}

fn io_error(name: &str) -> impl FnOnce(io::Error) -> Error + '_ {
    move |source| {
        if source.kind() == ErrorKind::NotFound {
            Error::not_found(name)
        } else {
            Error::Io {
                name: name.to_owned(),
                source,
            }
        }
    }
}

/// Options for opening a file that may be created: `0600` on Unix.
#[cfg(not(windows))]
fn new_file() -> OpenOptions {
    #[cfg(unix)]
    {
        let mut options = OpenOptions::new();
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        options
    }
    #[cfg(not(unix))]
    {
        OpenOptions::new()
    }
}

/// Creates a file that must not exist yet, with private permissions/DACL and
/// `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED` on Windows, and never follows a link.
fn open_new(path: &Path) -> io::Result<File> {
    #[cfg(windows)]
    {
        deadbolt_os::fs::create_private_file(path)
    }
    #[cfg(not(windows))]
    {
        let mut options = new_file();
        options.write(true).create_new(true);
        deadbolt_os::fs::open_no_follow(&mut options, path)
    }
}

/// Opens an existing file for appending without following a link or reparse
/// point.
fn open_append_existing(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.append(true);
    deadbolt_os::fs::open_no_follow(&mut options, path)
}

/// Creates (if missing) and opens a file for appending, with private
/// permissions/DACL and `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED` on Windows, and
/// never follows a link or reparse point.
fn open_append_create(path: &Path) -> io::Result<File> {
    #[cfg(windows)]
    {
        match deadbolt_os::fs::create_private_file(path) {
            Ok(created) => {
                drop(created);
                open_append_existing(path)
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => open_append_existing(path),
            Err(err) => Err(err),
        }
    }
    #[cfg(not(windows))]
    {
        let mut options = new_file();
        options.append(true).create(true);
        deadbolt_os::fs::open_no_follow(&mut options, path)
    }
}

/// Opens (or creates with private permissions/DACL) the `LOCK` file without
/// following a link or reparse point.
fn open_lock(path: &Path) -> io::Result<File> {
    #[cfg(windows)]
    {
        let open_existing = || {
            let mut options = OpenOptions::new();
            options.read(true).write(true);
            deadbolt_os::fs::open_no_follow(&mut options, path)
        };
        match open_existing() {
            Ok(file) => Ok(file),
            Err(err) if err.kind() == ErrorKind::NotFound => {
                match deadbolt_os::fs::create_private_file(path) {
                    Ok(file) => Ok(file),
                    Err(err) if err.kind() == ErrorKind::AlreadyExists => open_existing(),
                    Err(err) => Err(err),
                }
            }
            Err(err) => Err(err),
        }
    }
    #[cfg(not(windows))]
    {
        let mut options = new_file();
        options.read(true).write(true).create(true).truncate(false);
        deadbolt_os::fs::open_no_follow(&mut options, path)
    }
}

/// Opens `path` read-only without following a link or reparse point.
///
/// On Windows, a concurrent [`deadbolt_os::fs::delete_posix`] briefly places
/// the entry in `STATUS_DELETE_PENDING` between `SetFileInformationByHandle`
/// and `CloseHandle`, which surfaces as `ERROR_ACCESS_DENIED`. Yield once and
/// retry once so a closing POSIX delete resolves cleanly to `NotFound` without
/// ever masking real ACL denials.
fn open_read_file(path: &Path) -> io::Result<File> {
    #[cfg(windows)]
    {
        match deadbolt_os::fs::open_read_no_follow(path) {
            Err(err) if err.raw_os_error() == Some(ERROR_ACCESS_DENIED) => {
                std::thread::yield_now();
                deadbolt_os::fs::open_read_no_follow(path)
            }
            other => other,
        }
    }
    #[cfg(not(windows))]
    {
        deadbolt_os::fs::open_read_no_follow(path)
    }
}

/// Checks whether a directory entry on Windows is a reparse point (catching
/// non-symlink reparse tags like AppExecLink too), yielding once on the
/// microsecond `delete_posix` `ERROR_ACCESS_DENIED` race and returning `None`
/// if the entry disappeared concurrently.
#[cfg(windows)]
fn is_reparse_entry(path: &Path) -> io::Result<Option<bool>> {
    let res = match fs::symlink_metadata(path) {
        Err(err) if err.raw_os_error() == Some(ERROR_ACCESS_DENIED) => {
            std::thread::yield_now();
            fs::symlink_metadata(path)
        }
        other => other,
    };
    match res {
        Ok(meta) => Ok(Some(is_link_or_reparse(&meta))),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

/// Opens an existing file for writing, and never follows a link or reparse
/// point.
fn open_write(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true);
    deadbolt_os::fs::open_no_follow(&mut options, path)
}

/// Removes a file: NTFS POSIX delete on Windows (W6), `remove_file` elsewhere.
fn remove_file(path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        deadbolt_os::fs::delete_posix(path)
    }
    #[cfg(not(windows))]
    {
        fs::remove_file(path)
    }
}

/// Creates `dir` and any missing parents: `0700` on Unix, creation-time
/// protected NTFS DACL + `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED` on Windows.
fn create_dirs(dir: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        create_private_dir_all(dir)
    }
    #[cfg(not(windows))]
    {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(dir)
    }
}

/// Recursively creates only missing ancestor directories via
/// [`deadbolt_os::fs::create_private_dir`], and creates or verifies/tightens
/// `dir` itself (via `secure_dir`). Existing ancestors above `dir` are left
/// untouched.
#[cfg(windows)]
fn create_private_dir_all(dir: &Path) -> io::Result<()> {
    match deadbolt_os::fs::create_private_dir(dir) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let Some(parent) = dir.parent() else {
                return Err(err);
            };
            if parent == dir || parent.as_os_str().is_empty() {
                return Err(err);
            }
            create_private_dir_all(parent)?;
            deadbolt_os::fs::create_private_dir(dir)
        }
        Err(err) => Err(err),
    }
}

/// Makes a directory entry (a create or a delete) durable.
fn sync_dir(dir: &Path, name: &str) -> Result<()> {
    deadbolt_os::fs::sync_dir(dir).map_err(io_error(name))
}
