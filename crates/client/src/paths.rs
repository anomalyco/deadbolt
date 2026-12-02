//! Where deadbolt keeps its files.
//!
//! ```text
//! $DEADBOLT_HOME or $XDG_DATA_HOME/deadbolt       the sealed store (device/, v/<vault>/)
//! $XDG_CONFIG_HOME/deadbolt/config.toml           settings (see config.rs)
//! $XDG_STATE_HOME/deadbolt<suffix>/daemon.log     daemon log
//! $XDG_STATE_HOME/deadbolt<suffix>/deadbolt-ui.log  the app's log
//! $XDG_RUNTIME_DIR/deadbolt<suffix>/daemon.sock   control socket (0600, dir 0700)
//! $XDG_RUNTIME_DIR/deadbolt<suffix>/daemon.lock   single-instance lock
//! ```
//!
//! Older builds named these `agent.*`; the daemon stops a process still on
//! `agent.sock` when it starts (`daemon/legacy.rs` in the CLI).
//!
//! Without `XDG_RUNTIME_DIR` (e.g. a non-login ssh session) the runtime dir is
//! `/run/user/<uid>/deadbolt<suffix>` if that directory exists, so every
//! session of the same user finds the same daemon; otherwise
//! `$TMPDIR/deadbolt<suffix>-<uid>`.
//! `<suffix>` is empty for the default store and `-<hash of the store's
//! path>` when `DEADBOLT_HOME` or `XDG_DATA_HOME` puts the store somewhere
//! else, so every store gets its own daemon. (A store that moved with
//! `HOME` alone keeps the default names; `ensure_running` refuses a daemon
//! that serves another store than the one asked for.)
//!
//! The daemon takes the runtime dir only if it is a directory of this user's,
//! not a symlink, and makes it 0700 ([`secure_dir`]): the fallback in a shared
//! `$TMPDIR` could have been made by someone else first.

use std::env;
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct Paths {
    pub data: PathBuf,
    pub config: PathBuf,
    pub socket: PathBuf,
    pub lock: PathBuf,
    pub log: PathBuf,
}

impl Paths {
    pub fn get() -> Self {
        Self::from_vars(|name| env::var_os(name))
    }

    /// The desktop app's log, beside the daemon's: both are `0600` and
    /// rotate at 8 MiB ([crate::log]).
    pub fn ui_log(&self) -> PathBuf {
        self.log.with_file_name("deadbolt-ui.log")
    }

    /// Where the browser extension's recordings (Record) are logged,
    /// one JSON-lines file per recording, beside the daemon's log.
    pub fn learn_dir(&self) -> PathBuf {
        self.log.with_file_name("learn")
    }

    /// The marker beside `config.toml` that says Touch ID was reset (a
    /// wiped or expired key slot) and has not been enrolled again since, so
    /// the daemon still says so after a restart. Written when a reset is
    /// found; removed when enrollment succeeds.
    pub fn touch_id_reset(&self) -> PathBuf {
        self.config.with_file_name("touch-id-reset")
    }

    /// The paths for an environment given by `vars` instead of the process's
    /// own (`$TMPDIR` aside), e.g. for a test that starts its own daemon.
    pub fn from_vars(vars: impl Fn(&str) -> Option<OsString>) -> Self {
        let var = |name: &str| vars(name).filter(|v| !v.is_empty()).map(PathBuf::from);
        let home = vars("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(env::temp_dir);
        let under_home = |parts: &[&str]| {
            parts
                .iter()
                .fold(home.clone(), |path, part| path.join(part))
        };
        let xdg = |variable: &str, fallback: &[&str]| {
            var(variable).unwrap_or_else(|| under_home(fallback))
        };
        let default_data = under_home(&[".local", "share"]).join("deadbolt");
        let data = var("DEADBOLT_HOME")
            .unwrap_or_else(|| xdg("XDG_DATA_HOME", &[".local", "share"]).join("deadbolt"));
        // A store somewhere of its own gets a daemon of its own, however it
        // was chosen. The default store keeps the unsuffixed names, an
        // `XDG_DATA_HOME` that only spells out the default included: the
        // daemons already running there are found where they are.
        let own = var("DEADBOLT_HOME").is_some() || data != default_data;
        let suffix = if own {
            let hash = blake3::hash(data.as_os_str().as_encoded_bytes());
            format!("-{}", &hash.to_hex()[..8])
        } else {
            String::new()
        };
        let uid = user_id();
        let runtime = match var("XDG_RUNTIME_DIR").or_else(|| user_runtime_dir(uid)) {
            Some(dir) => dir.join(format!("deadbolt{suffix}")),
            None => env::temp_dir().join(format!("deadbolt{suffix}-{uid}")),
        };
        let state = xdg("XDG_STATE_HOME", &[".local", "state"]).join(format!("deadbolt{suffix}"));
        Self {
            data,
            config: xdg("XDG_CONFIG_HOME", &[".config"])
                .join("deadbolt")
                .join("config.toml"),
            socket: runtime.join("daemon.sock"),
            lock: runtime.join("daemon.lock"),
            log: state.join("daemon.log"),
        }
    }
}

/// `/run/user/<uid>`, if it exists and belongs to `uid`.
fn user_runtime_dir(uid: u32) -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let dir = PathBuf::from(format!("/run/user/{uid}"));
    let meta = std::fs::metadata(&dir).ok()?;
    (meta.is_dir() && meta.uid() == uid).then_some(dir)
}

fn user_id() -> u32 {
    rustix::process::getuid().as_raw()
}

/// Checks that `dir` is a directory of this user's, not a symlink, and
/// makes it 0700 if it isn't. The checks and the change are on one open
/// handle, so the path can't be swapped in between.
pub fn secure_dir(dir: &Path) -> io::Result<()> {
    use rustix::fs::{FileType, Mode, OFlags};
    let refuse = |why: &str| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} {why}", dir.display()),
        )
    };
    let handle = rustix::fs::open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| match error {
        rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR => {
            refuse("is not a directory (a symlink?)")
        }
        error => io::Error::from(error),
    })?;
    let stat = rustix::fs::fstat(&handle)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
        return Err(refuse("is not a directory"));
    }
    if stat.st_uid != user_id() {
        return Err(refuse(&format!(
            "belongs to uid {}, not this user ({})",
            stat.st_uid,
            user_id()
        )));
    }
    if Mode::from_raw_mode(stat.st_mode).bits() & 0o7777 != 0o700 {
        rustix::fs::fchmod(&handle, Mode::from_raw_mode(0o700))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn paths_with(vars: &[(&str, &str)]) -> Paths {
        Paths::from_vars(|name| {
            let fixed = [("HOME", "/home/someone"), ("XDG_RUNTIME_DIR", "/run/me")];
            vars.iter()
                .chain(&fixed)
                .find(|(key, _)| *key == name)
                .map(|(_, value)| OsString::from(value))
        })
    }

    /// Every store gets its own daemon, however the store was chosen.
    /// `XDG_DATA_HOME` used to move the store and leave the socket where it
    /// was, so a second store's commands, passphrase included, went to the
    /// first store's daemon.
    #[test]
    fn a_store_somewhere_else_gets_its_own_daemon() {
        let default = paths_with(&[]);
        assert_eq!(
            default.data,
            Path::new("/home/someone/.local/share/deadbolt")
        );
        // The default store's names never move: its daemon is running there.
        assert_eq!(default.socket, Path::new("/run/me/deadbolt/daemon.sock"));
        assert_eq!(
            default.log,
            Path::new("/home/someone/.local/state/deadbolt/daemon.log")
        );
        // Nor when `XDG_DATA_HOME` only spells the default out.
        let spelled = paths_with(&[("XDG_DATA_HOME", "/home/someone/.local/share")]);
        assert_eq!(
            (&spelled.data, &spelled.socket),
            (&default.data, &default.socket)
        );

        let xdg = paths_with(&[("XDG_DATA_HOME", "/alt")]);
        assert_eq!(xdg.data, Path::new("/alt/deadbolt"));
        assert_ne!(xdg.socket, default.socket);
        assert_ne!(xdg.lock, default.lock);
        assert_ne!(xdg.log, default.log);
        let other = paths_with(&[("XDG_DATA_HOME", "/other")]);
        assert_ne!(other.socket, xdg.socket);

        // `DEADBOLT_HOME` names its daemon as it always has, by its path.
        let home = paths_with(&[("DEADBOLT_HOME", "/alt/deadbolt")]);
        let hash = blake3::hash(b"/alt/deadbolt").to_hex();
        assert_eq!(
            home.socket,
            Path::new(&format!("/run/me/deadbolt-{}/daemon.sock", &hash[..8]))
        );
        // One store, one daemon, whichever variable named it.
        assert_eq!((&home.data, &home.socket), (&xdg.data, &xdg.socket));
        // And `DEADBOLT_HOME` wins over `XDG_DATA_HOME`.
        let both = paths_with(&[
            ("DEADBOLT_HOME", "/alt/deadbolt"),
            ("XDG_DATA_HOME", "/other"),
        ]);
        assert_eq!(both.socket, home.socket);
    }

    #[test]
    fn a_runtime_dir_is_ours_and_private() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("deadbolt");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        secure_dir(&dir).unwrap();
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
        assert_eq!(mode & 0o7777, 0o700);

        let link = root.path().join("link");
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        let refused = secure_dir(&link).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied, "{refused}");

        let file = root.path().join("file");
        std::fs::write(&file, b"").unwrap();
        assert!(secure_dir(&file).is_err());

        // Someone else's directory, as `/` is.
        if user_id() != 0 {
            let refused = secure_dir(Path::new("/")).unwrap_err();
            assert!(refused.to_string().contains("belongs to uid"), "{refused}");
        }
    }
}
