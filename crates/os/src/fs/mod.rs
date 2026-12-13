//! Making a file's or a directory's bytes reach the disk, exchanging two
//! names atomically, opening a file without following a symbolic link or
//! reparse point, and (on Windows) protected NTFS DACLs, POSIX delete,
//! Known Folder lookup, and Named Pipe security descriptors.
//!
//! On Apple platforms `fsync` hands a file's bytes to the drive's own cache
//! and returns: a power cut can still lose them. `F_FULLFSYNC` waits for the
//! drive to write them, and is what a commit point needs. Some file systems
//! don't implement it (ram disks, and some network and virtual mounts answer
//! `ENOTSUP` or `EINVAL`); there `sync_all` is the strongest call there is,
//! and a store that refused to commit at all would be worse.

#![cfg_attr(
    any(target_os = "macos", target_os = "ios"),
    expect(
        unsafe_code,
        reason = "libc::fcntl with F_FULLFSYNC, and macOS's libc::renamex_np with RENAME_SWAP"
    )
)]

#[cfg(windows)]
pub(crate) mod acl;
#[cfg(windows)]
mod meta;
#[cfg(windows)]
pub(crate) mod windows;

use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;

#[cfg(windows)]
pub use acl::{SecurityDescriptor, current_user_sid_bytes, named_pipe_dacl};
#[cfg(windows)]
pub use meta::{
    FileId, delete_hkcu_key, delete_volatile_session_secret, file_id, file_id_no_follow,
    read_hkcu_default_string, read_volatile_session_secret, set_hkcu_default_string,
    system_windows_dir, write_volatile_session_secret,
};
#[cfg(windows)]
pub use windows::{
    computer_name, create_private_dir, create_private_dir_all, create_private_file,
    create_private_temp_file, delete_posix, has_protected_private_dacl, is_filesystem_loop,
    is_not_content_indexed, local_app_data_dir, open_private_append_file, replace_file_atomic,
    secure_dir, set_not_content_indexed,
};

/// Makes `file`'s bytes and metadata durable before returning.
pub fn sync_file(file: &File) -> io::Result<()> {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        match full_fsync(file) {
            Ok(()) => Ok(()),
            // No `F_FULLFSYNC` on this file system: plain `fsync`, which is
            // all it has, is still better than not syncing at all.
            Err(err) if matches!(err.raw_os_error(), Some(libc::ENOTSUP | libc::EINVAL)) => {
                file.sync_all()
            }
            Err(err) => Err(err),
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    {
        file.sync_all()
    }
}

/// `fcntl(fd, F_FULLFSYNC)`: a synchronous flush all the way to the drive.
#[cfg(any(target_os = "macos", target_os = "ios"))]
fn full_fsync(file: &File) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    // SAFETY: `fcntl` is called with an open descriptor from `file` and
    // `F_FULLFSYNC`, which takes no third argument and only reports a status.
    let status = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_FULLFSYNC) };
    if status == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Makes a directory's entries (a rename's or a create's new name)
/// durable. Some file systems refuse to sync a directory at all
/// (`EINVAL`, `ENOTSUP`); there is no stronger call, so that refusal is not
/// an error.
#[cfg(unix)]
pub fn sync_dir(dir: &Path) -> io::Result<()> {
    let file = File::open(dir)?;
    sync_file(&file).or_else(|error| match error.raw_os_error() {
        Some(libc::EINVAL | libc::ENOTSUP) => Ok(()),
        _ => Err(error),
    })
}

/// Windows has no directory handle to sync; NTFS journals the entry.
#[cfg(not(unix))]
pub fn sync_dir(_dir: &Path) -> io::Result<()> {
    Ok(())
}

/// Exchanges the names `a` and `b` in one atomic step (`renamex_np` with
/// `RENAME_SWAP`): after it each names what the other did, and neither is
/// ever missing. A file system that can't, or a platform with no such call,
/// reports `ErrorKind::Unsupported`, so the caller falls back.
#[cfg(target_os = "macos")]
pub fn rename_swap(a: &Path, b: &Path) -> io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let c = |path: &Path| {
        CString::new(path.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "a path holds a NUL"))
    };
    let (from, to) = (c(a)?, c(b)?);
    // SAFETY: both pointers are NUL-terminated strings that outlive the call;
    // `renamex_np` neither keeps nor writes them.
    let status = unsafe { libc::renamex_np(from.as_ptr(), to.as_ptr(), libc::RENAME_SWAP) };
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Other platforms have no atomic exchange.
#[cfg(not(target_os = "macos"))]
pub fn rename_swap(_a: &Path, _b: &Path) -> io::Result<()> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

/// Whether a failed [`rename_swap`] says the file system has no exchange to
/// offer (`EINVAL`, `ENOTSUP`, `ENOSYS`): only then may a caller fall back to
/// moving the names aside. Any other error is the swap itself failing, with
/// both names as they were, and must not be worked around.
pub fn is_unsupported_swap(error: &io::Error) -> bool {
    #[cfg(unix)]
    {
        error.kind() == io::ErrorKind::Unsupported
            || matches!(
                error.raw_os_error(),
                Some(libc::EINVAL | libc::ENOTSUP | libc::ENOSYS)
            )
    }
    #[cfg(not(unix))]
    {
        error.kind() == io::ErrorKind::Unsupported
    }
}

/// Opens `path` with `options` without following a symbolic link or reparse
/// point in its last component: on Unix a link fails with `ELOOP`
/// (`ErrorKind::FilesystemLoop`); on Windows a reparse point, directory or
/// non-disk object is rejected on the open handle with
/// `ErrorKind::FilesystemLoop`. A store's names are its own; a link there is
/// someone else's file, or none yet.
#[cfg(unix)]
pub fn open_no_follow(options: &mut OpenOptions, path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;

    options.custom_flags(libc::O_NOFOLLOW);
    options.open(path)
}

/// Zero-TOCTOU Windows no-follow open: opens with
/// `FILE_FLAG_OPEN_REPARSE_POINT | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS`
/// and verifies on the open handle that it is a regular disk file.
#[cfg(windows)]
pub fn open_no_follow(options: &mut OpenOptions, path: &Path) -> io::Result<File> {
    windows::open_no_follow(options, path)
}

/// Other platforms have no `O_NOFOLLOW`; `options.open` as it is.
#[cfg(not(any(unix, windows)))]
pub fn open_no_follow(options: &mut OpenOptions, path: &Path) -> io::Result<File> {
    options.open(path)
}

/// Opens `path` read-only without following a symbolic link or reparse point
/// in its last component, and without blocking on a FIFO or device node.
#[cfg(unix)]
pub fn open_read_no_follow(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;

    let mut options = OpenOptions::new();
    options.read(true);
    options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    options.open(path)
}

/// Zero-TOCTOU Windows read-only no-follow open.
#[cfg(windows)]
pub fn open_read_no_follow(path: &Path) -> io::Result<File> {
    windows::open_read_no_follow(path)
}

/// Other platforms have no `O_NOFOLLOW`: a plain read, checked as a regular
/// file by the caller.
#[cfg(not(any(unix, windows)))]
pub fn open_read_no_follow(path: &Path) -> io::Result<File> {
    OpenOptions::new().read(true).open(path)
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    /// The two names trade places in one call, each holding what the other
    /// did.
    #[test]
    fn rename_swap_exchanges_two_names() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        std::fs::write(&a, "a").unwrap();
        std::fs::write(&b, "b").unwrap();
        rename_swap(&a, &b).unwrap();
        assert_eq!(std::fs::read_to_string(&a).unwrap(), "b");
        assert_eq!(std::fs::read_to_string(&b).unwrap(), "a");
    }

    /// One side missing is an error with neither name created.
    #[test]
    fn rename_swap_needs_both_names() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a");
        std::fs::write(&a, "a").unwrap();
        let missing = dir.path().join("missing");
        assert!(rename_swap(&a, &missing).is_err());
        assert_eq!(std::fs::read_to_string(&a).unwrap(), "a");
        assert!(!missing.exists());
    }
}
