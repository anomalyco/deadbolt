//! Making a file's bytes reach the disk, and opening one without following
//! a symbolic link.
//!
//! On Apple platforms `fsync` hands a file's bytes to the drive's own cache
//! and returns: a power cut can still lose them. `F_FULLFSYNC` waits for the
//! drive to write them, and is what a commit point needs. Some file systems
//! don't implement it (ram disks, and some network and virtual mounts answer
//! `ENOTSUP` or `EINVAL`); there `sync_all` is the strongest call there is,
//! and a store that refused to commit at all would be worse.

#![cfg_attr(
    any(target_os = "macos", target_os = "ios"),
    expect(unsafe_code, reason = "libc::fcntl with F_FULLFSYNC")
)]

use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;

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

/// Opens `path` with `options` without following a symbolic link in its last
/// component: on Unix a link fails with `ELOOP` (`ErrorKind::FilesystemLoop`)
/// instead of being read or written through. A store's names are its own; a
/// link there is someone else's file, or none yet.
#[cfg(unix)]
pub fn open_no_follow(options: &mut OpenOptions, path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;

    options.custom_flags(libc::O_NOFOLLOW);
    options.open(path)
}

/// Other platforms have no `O_NOFOLLOW`; `options.open` as it is.
#[cfg(not(unix))]
pub fn open_no_follow(options: &mut OpenOptions, path: &Path) -> io::Result<File> {
    options.open(path)
}

/// Opens `path` read-only without following a symbolic link in its last
/// component, and without waiting on one: a FIFO or a device node opens at
/// once instead of blocking, and the caller checks `File::metadata` is a
/// regular file. A name that should be a file is someone else's if it isn't.
#[cfg(unix)]
pub fn open_read_no_follow(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;

    let mut options = OpenOptions::new();
    options.read(true);
    options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    options.open(path)
}

/// Other platforms have no `O_NOFOLLOW`: a plain read, checked as a regular
/// file by the caller.
#[cfg(not(unix))]
pub fn open_read_no_follow(path: &Path) -> io::Result<File> {
    OpenOptions::new().read(true).open(path)
}
