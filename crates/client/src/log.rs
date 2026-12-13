//! The daemon's and the app's log files: one per program, readable only by
//! its owner, rotated before it grows without bound.
//!
//! Both write nothing a request carried: names, counts and paths, never a
//! secret, an item's title, a username, a URL or a vault's name.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// When a log reaches this many bytes it is rotated to `<name>.1` first, so
/// the file a person tails stays small and one older file is kept.
pub const MAX_BYTES: u64 = 8 * 1024 * 1024;

/// Opens `path` for appending, readable and writable by this user only
/// (`0600` on Unix; protected NTFS DACL + `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED`
/// on Windows), after rotating it to `<name>.1` when it holds `max_bytes` or
/// more. The parent directory is hardened first.
///
/// Nothing here follows a symlink or reparse point: a link where the log, the
/// rotation or the directory should be is refused, so a log path can't be
/// turned into a write anywhere this user can reach.
///
/// The rotation is one rename, which replaces whatever `<name>.1` held: a
/// crash leaves the old log, the new one, or neither, never half of one.
pub fn open_rotating_log(path: &Path, max_bytes: u64) -> io::Result<File> {
    if let Some(dir) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
        private_dir(dir)?;
    }
    let too_big = match fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.is_file() {
                return Err(not_a_file());
            }
            meta.len() >= max_bytes
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => return Err(error),
    };
    if too_big {
        // A rotation target that isn't a regular file (a directory, a FIFO,
        // a symlink) is left alone rather than replaced.
        let dst = rotated(path);
        if let Ok(meta) = fs::symlink_metadata(&dst)
            && !meta.is_file()
        {
            return Err(not_a_file());
        }
        // A rotation that fails (the file went, or the directory refuses
        // the name) leaves the old log to be appended to: a log that can't
        // rotate is still a log.
        #[cfg(windows)]
        drop(deadbolt_os::fs::replace_file_atomic(path, &dst));
        #[cfg(not(windows))]
        drop(fs::rename(path, &dst));
    }
    open_append(path)
}

/// Opens `path` for reading, refusing anything but a regular file, so a log
/// a person reads is never a symlink or reparse point to somewhere else.
pub fn open_read_log(path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    {
        use rustix::fs::{FileType, Mode, OFlags};
        let opened = rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| match error {
            // A symlink, dangling or not.
            rustix::io::Errno::LOOP => not_a_file(),
            error => io::Error::from(error),
        })?;
        let file = File::from(opened);
        let stat = rustix::fs::fstat(&file)?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            return Err(not_a_file());
        }
        Ok(file)
    }
    #[cfg(windows)]
    {
        deadbolt_os::fs::open_read_no_follow(path).map_err(|error| {
            if deadbolt_os::fs::is_filesystem_loop(&error) {
                not_a_file()
            } else {
                error
            }
        })
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "open_read_log is not supported on this platform",
        ))
    }
}

/// The refusal every path check here shares.
fn not_a_file() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "log path is not a regular file",
    )
}

/// `path` opened for appending, created private when it isn't there. The open,
/// type check, ownership check, and permission tightening all run on one open
/// handle, so the path can't be swapped between them.
#[cfg(unix)]
fn open_append(path: &Path) -> io::Result<File> {
    use rustix::fs::{FileType, Mode, OFlags};
    let file = File::from(rustix::fs::open(
        path,
        OFlags::WRONLY | OFlags::CREATE | OFlags::APPEND | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )?);
    let stat = rustix::fs::fstat(&file)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(not_a_file());
    }
    if stat.st_uid != rustix::process::getuid().as_raw() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "log file belongs to another user",
        ));
    }
    // `mode` applies to a file created now; a log an older build or a wider
    // umask left readable is closed up here.
    if (stat.st_mode & 0o7777) != 0o600 {
        rustix::fs::fchmod(&file, Mode::from_raw_mode(0o600))?;
    }
    Ok(file)
}

#[cfg(windows)]
fn open_append(path: &Path) -> io::Result<File> {
    deadbolt_os::fs::open_private_append_file(path).map_err(|error| {
        if deadbolt_os::fs::is_filesystem_loop(&error) {
            not_a_file()
        } else {
            error
        }
    })
}

#[cfg(not(any(unix, windows)))]
fn open_append(_path: &Path) -> io::Result<File> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "open_append is not supported on this platform",
    ))
}

/// Appends `text` as one line to `path`, rotating it first
/// ([open_rotating_log]).
pub fn append(path: &Path, max_bytes: u64, text: &str) -> io::Result<()> {
    let mut file = open_rotating_log(path, max_bytes)?;
    writeln!(file, "{text}")
}

/// The file a rotated log moves to: `daemon.log` -> `daemon.log.1`.
fn rotated(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".1");
    PathBuf::from(name)
}

/// Makes `dir`, and everything above it that is missing, a directory only
/// this user can look into. An existing directory is checked and tightened
/// too ([crate::paths::secure_dir]): one that is a symlink or another user's
/// is refused rather than written into.
fn private_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
        crate::paths::secure_dir(dir)
    }
    #[cfg(windows)]
    {
        if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty())
            && !parent.exists()
        {
            fs::create_dir_all(parent)?;
        }
        deadbolt_os::fs::create_private_dir(dir)
            .and_then(|()| crate::paths::secure_dir(dir))
            .map_err(|error| {
                if deadbolt_os::fs::is_filesystem_loop(&error) {
                    not_a_file()
                } else {
                    error
                }
            })
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = dir;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "private_dir is not supported on this platform",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read as _;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt as _;

    #[cfg(unix)]
    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    /// A log at the limit moves to `.1` (replacing an older rotation) and a
    /// fresh, private file takes its place; one under it is appended to.
    #[test]
    fn a_full_log_rotates_into_one_private_file() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("state").join("daemon.log");
        let rotated = rotated(&path);

        let mut log = open_rotating_log(&path, 8).unwrap();
        log.write_all(b"first\n").unwrap();
        drop(log);
        #[cfg(unix)]
        {
            assert_eq!(mode(&path), 0o600);
            assert_eq!(mode(path.parent().unwrap()), 0o700);
        }
        #[cfg(windows)]
        {
            assert!(deadbolt_os::fs::has_protected_private_dacl(&path).unwrap());
            assert!(deadbolt_os::fs::is_not_content_indexed(&path).unwrap());
            assert!(deadbolt_os::fs::has_protected_private_dacl(path.parent().unwrap()).unwrap());
        }

        // Under the limit: the same file grows.
        let mut log = open_rotating_log(&path, 8).unwrap();
        log.write_all(b"second").unwrap();
        drop(log);
        assert!(!rotated.exists());

        // At it: the old log becomes `.1`, an older rotation is replaced,
        // and the new log starts empty.
        fs::write(&rotated, b"older rotation").unwrap();
        let mut log = open_rotating_log(&path, 8).unwrap();
        log.write_all(b"third\n").unwrap();
        drop(log);
        assert_eq!(fs::read(&rotated).unwrap(), b"first\nsecond");
        assert_eq!(fs::read(&path).unwrap(), b"third\n");
        #[cfg(unix)]
        {
            assert_eq!(mode(&rotated), 0o600);
            assert_eq!(mode(&path), 0o600);
        }
        #[cfg(windows)]
        {
            assert!(deadbolt_os::fs::has_protected_private_dacl(&rotated).unwrap());
            assert!(deadbolt_os::fs::has_protected_private_dacl(&path).unwrap());
            assert!(deadbolt_os::fs::is_not_content_indexed(&path).unwrap());
        }

        // An existing log someone made readable by all is tightened.
        #[cfg(unix)]
        {
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            drop(open_rotating_log(&path, 16).unwrap());
            assert_eq!(mode(&path), 0o600, "an old file is closed up again");
        }
    }

    /// On Windows, `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE`
    /// allows rotating a live log while a writer still holds the old handle open.
    #[cfg(windows)]
    #[test]
    fn windows_log_rotates_while_open_and_open_read_rejects_dir() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("state").join("daemon.log");
        let rotated_path = rotated(&path);

        // Hold `live` open while triggering rotation via another open_rotating_log call.
        let mut live = open_rotating_log(&path, 8).unwrap();
        live.write_all(b"0123456789\n").unwrap();
        live.flush().unwrap();

        let mut next = open_rotating_log(&path, 8).unwrap();
        next.write_all(b"after-rotate\n").unwrap();
        next.flush().unwrap();
        drop(next);
        drop(live);

        assert_eq!(fs::read(&rotated_path).unwrap(), b"0123456789\n");
        assert_eq!(fs::read(&path).unwrap(), b"after-rotate\n");
        assert!(deadbolt_os::fs::has_protected_private_dacl(&path).unwrap());
        assert!(deadbolt_os::fs::is_not_content_indexed(&path).unwrap());

        // `open_read_log` reads the regular log and refuses a directory.
        let mut read_text = String::new();
        open_read_log(&path)
            .unwrap()
            .read_to_string(&mut read_text)
            .unwrap();
        assert_eq!(read_text, "after-rotate\n");

        let dir_err = open_read_log(path.parent().unwrap()).unwrap_err();
        assert_eq!(dir_err.kind(), io::ErrorKind::PermissionDenied);
    }

    /// `append` adds one line and leaves what was there.
    #[test]
    fn append_keeps_the_lines_before() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("deadbolt-ui.log");
        append(&path, MAX_BYTES, "started pid=1").unwrap();
        append(&path, MAX_BYTES, "stopped pid=1").unwrap();
        let mut text = String::new();
        fs::File::open(&path)
            .unwrap()
            .read_to_string(&mut text)
            .unwrap();
        assert_eq!(text, "started pid=1\nstopped pid=1\n");
    }

    /// A symlink where the log, its rotation or its directory should be is
    /// refused, and whatever it points at keeps its contents and its mode.
    #[cfg(unix)]
    #[test]
    fn a_symlink_is_never_followed() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        fs::create_dir(&state).unwrap();
        let path = state.join("daemon.log");
        let rotated = rotated(&path);

        // A real file outside the log directory, one a link must not reach.
        let target = root.path().join("target.log");
        fs::write(&target, b"not a log the daemon writes\n").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        let untouched = (fs::read(&target).unwrap(), mode(&target));

        // The log itself: dangling and at a real file, the link shorter than
        // the rotation size and longer than it, all refused.
        for (name, destination) in [("dangling", None), ("existing", Some(target.as_path()))] {
            for max_bytes in [MAX_BYTES, 8] {
                drop(fs::remove_file(&path));
                match destination {
                    Some(destination) => symlink(destination, &path).unwrap(),
                    None => symlink(root.path().join("nowhere"), &path).unwrap(),
                }
                let refused = open_rotating_log(&path, max_bytes).unwrap_err();
                assert_eq!(
                    refused.kind(),
                    io::ErrorKind::PermissionDenied,
                    "{name} link, {max_bytes}: {refused}"
                );
                assert!(
                    !rotated.exists(),
                    "{name} link, {max_bytes}: nothing rotated"
                );
                assert_eq!(
                    (fs::read(&target).unwrap(), mode(&target)),
                    untouched,
                    "{name} link, {max_bytes}: the target is untouched"
                );
            }
        }

        // The rotation target too: a full log with a link at `daemon.log.1`
        // stays where it is, never renamed over the link.
        drop(fs::remove_file(&path));
        fs::write(&path, vec![b'x'; 64]).unwrap();
        symlink(&target, &rotated).unwrap();
        let refused = open_rotating_log(&path, 8).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied, "{refused}");
        assert_eq!(fs::read(&path).unwrap(), vec![b'x'; 64], "the log stays");
        assert_eq!(
            (fs::read(&target).unwrap(), mode(&target)),
            untouched,
            "the rotation's target is untouched"
        );

        // And the directory: a state directory that is a link is refused
        // before anything inside it is opened.
        let elsewhere = root.path().join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        fs::set_permissions(&elsewhere, fs::Permissions::from_mode(0o700)).unwrap();
        let linked = root.path().join("linked");
        symlink(&elsewhere, &linked).unwrap();
        let refused = open_rotating_log(&linked.join("daemon.log"), MAX_BYTES).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied, "{refused}");
        assert!(
            fs::read_dir(&elsewhere).unwrap().next().is_none(),
            "nothing is written through the link"
        );

        // Reading refuses a link as well, dangling or not, and a regular
        // file still reads.
        for (name, destination) in [("dangling", None), ("existing", Some(target.as_path()))] {
            let read = root.path().join(format!("read-{name}.log"));
            match destination {
                Some(destination) => symlink(destination, &read).unwrap(),
                None => symlink(root.path().join("nowhere"), &read).unwrap(),
            }
            let refused = open_read_log(&read).unwrap_err();
            assert_eq!(
                refused.kind(),
                io::ErrorKind::PermissionDenied,
                "{name}: {refused}"
            );
        }
        drop(open_read_log(&path).unwrap());
    }
}
