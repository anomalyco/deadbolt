//! Tracking installed executables across atomic updates.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// This host's own program file, as it was when the host started. An update
/// puts a new file where it was (a rename, so a new inode), and the browser
/// only runs the new one once this host has gone: leaving is how an old host
/// hands an open browser over to it.
pub(crate) struct Binary {
    path: PathBuf,
    started: Option<FileIdentity>,
}

impl Binary {
    /// The program this process runs, by the path the browser started it
    /// from.
    pub(crate) fn current() -> Self {
        // Nowhere to look is never replaced.
        program(std::env::args_os().next(), std::env::current_exe().ok()).map_or(
            Self {
                path: PathBuf::new(),
                started: None,
            },
            Self::at,
        )
    }

    pub(crate) fn at(path: PathBuf) -> Self {
        let started = identity(&path);
        Self { path, started }
    }

    /// Whether another file now stands where this host started from. A path
    /// with nothing at it (an update part-way through) isn't one yet: the
    /// browser would find no host to start.
    pub(crate) fn replaced(&self) -> bool {
        matches!(
            (self.started, identity(&self.path)),
            (Some(then), Some(now)) if then != now
        )
    }
}

/// Where to look for this program: the path it was started by (`arg0`) when
/// that is absolute, as a browser's is (its manifest names one), else where
/// the system says it runs from (`exe`). An install is often a link to a
/// versioned file (Homebrew's `bin/deadbolt`), and an update points the link
/// at the next version: the system's answer may be the old target, which no
/// update touches, where the link is what the browser will start next.
pub(crate) fn program(arg0: Option<OsString>, exe: Option<PathBuf>) -> Option<PathBuf> {
    arg0.map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or(exe)
}

#[cfg(unix)]
type FileIdentity = (u64, u64);
#[cfg(windows)]
type FileIdentity = deadbolt_os::fs::FileId;
#[cfg(not(any(unix, windows)))]
type FileIdentity = ();

/// The file at `path`, links followed: its device and inode on Unix, or
/// 128-bit `FileIdInfo` (opened with `FILE_SHARE_DELETE`) on Windows.
fn identity(path: &Path) -> Option<FileIdentity> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let file = std::fs::metadata(path).ok()?;
        Some((file.dev(), file.ino()))
    }
    #[cfg(windows)]
    {
        deadbolt_os::fs::file_id(path).ok()
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        None
    }
}

/// Start from the kernel's path, never an unverified argv[0]. Keep an
/// absolute install link only if it names this exact image at startup.
pub(crate) struct Install {
    binary: Binary,
    target: PathBuf,
}

impl Install {
    pub(crate) fn current() -> Option<Self> {
        let exe = std::env::current_exe().ok()?;
        let target = exe.canonicalize().ok()?;
        let path = program(std::env::args_os().next(), None)
            .filter(|p| p.canonicalize().ok().as_ref() == Some(&target))
            .unwrap_or_else(|| target.clone());
        Some(Self {
            binary: Binary::at(path),
            target,
        })
    }

    /// The updated program to hand a request to, once another file stands
    /// where this one started: the file the next launch of the same path
    /// would run. A restart runs whatever is there anyway, so this asks no
    /// more of it than a launch would: a regular file that only its owner (the
    /// user or root) can write, and on macOS one signed as Deadbolt's daemon.
    /// A regular install that turns into a link isn't an update.
    pub(crate) fn replacement(&self) -> Option<PathBuf> {
        if !self.binary.replaced() {
            return None;
        }
        let path = self.binary.path.canonicalize().ok()?;
        if self.binary.path == self.target && path != self.target {
            return None;
        }
        if !trusted(&path) {
            return None;
        }
        #[cfg(target_os = "macos")]
        if let Some(team) = deadbolt_client::peer::team() {
            use deadbolt_client::peer::{DAEMON_ID, macos::file_signature};
            if !file_signature(&path)?.signed_as(None, Some(team), DAEMON_ID) {
                return None;
            }
        }
        Some(path)
    }
}

/// A regular file only the user or root can write. Its directories aren't
/// checked: an app bundle's `/Applications` is writable by the admin group,
/// and a launch of the same path trusts them already.
#[cfg(unix)]
fn trusted(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let me = rustix::process::geteuid().as_raw();
    std::fs::symlink_metadata(path)
        .is_ok_and(|m| m.is_file() && (m.uid() == me || m.uid() == 0) && m.mode() & 0o022 == 0)
}

#[cfg(windows)]
fn trusted(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file())
}

#[cfg(not(any(unix, windows)))]
fn trusted(_: &Path) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn install(target: &Path) -> Install {
        Install {
            binary: Binary::at(target.to_path_buf()),
            target: target.to_path_buf(),
        }
    }

    /// Stages `body` beside `dest` and renames it into place, as an update does.
    fn update(dest: &Path, body: &str) -> PathBuf {
        let next = dest.with_extension("next");
        std::fs::write(&next, body).unwrap();
        std::fs::rename(&next, dest).unwrap();
        dest.to_path_buf()
    }

    #[test]
    fn an_update_renamed_into_place_is_the_replacement() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().canonicalize().unwrap().join("deadbolt");
        std::fs::write(&target, "old").unwrap();
        let install = install(&target);
        assert_eq!(install.replacement(), None, "not replaced yet");
        // Part-way through an update nothing stands there: not replaced yet.
        let aside = target.with_extension("old");
        std::fs::rename(&target, &aside).unwrap();
        assert_eq!(install.replacement(), None);
        assert_eq!(install.replacement(), None);
        update(&target, "new");
        assert_eq!(install.replacement(), Some(target));
    }

    #[cfg(unix)]
    #[test]
    fn a_link_or_writable_file_in_place_of_a_regular_executable_is_not_an_update() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().canonicalize().unwrap().join("deadbolt");
        std::fs::write(&target, "old").unwrap();
        let install = install(&target);
        let new = tmp.path().join("new");
        std::fs::write(&new, "next").unwrap();
        std::fs::remove_file(&target).unwrap();
        symlink(&new, &target).unwrap();
        assert!(install.replacement().is_none());
        std::fs::remove_file(&target).unwrap();
        std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o777)).unwrap();
        std::fs::rename(&new, &target).unwrap();
        assert!(install.replacement().is_none());
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(install.replacement(), Some(target));
    }

    /// Homebrew's and Deadbolt.app's `bin/deadbolt` are links: an update
    /// replaces what the link names, and the link leads to it.
    #[cfg(unix)]
    #[test]
    fn a_link_install_follows_its_target_to_the_update() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let target = root.join("Helpers-deadbolt");
        std::fs::write(&target, "old").unwrap();
        let link = root.join("deadbolt");
        symlink(&target, &link).unwrap();
        let install = Install {
            binary: Binary::at(link),
            target: target.clone(),
        };
        assert_eq!(install.replacement(), None);
        update(&target, "new");
        assert_eq!(install.replacement(), Some(target));
    }
}
