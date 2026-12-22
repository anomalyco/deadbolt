//! Where deadbolt keeps its files.
//!
//! Unix:
//! ```text
//! $DEADBOLT_HOME or $XDG_DATA_HOME/deadbolt       the sealed store (device/, v/<vault>/)
//! $XDG_CONFIG_HOME/deadbolt/config.toml           settings (see config.rs)
//! $XDG_STATE_HOME/deadbolt<suffix>/daemon.log     daemon log
//! $XDG_STATE_HOME/deadbolt<suffix>/deadbolt-ui.log  the app's log
//! $XDG_RUNTIME_DIR/deadbolt<suffix>/daemon.sock   control socket (0600, dir 0700)
//! $XDG_RUNTIME_DIR/deadbolt<suffix>/daemon.lock   single-instance lock
//! $XDG_RUNTIME_DIR/deadbolt<suffix>/taints.json   `deadbolt run` taints, kept across daemon restarts
//! ```
//!
//! Windows:
//! ```text
//! %LOCALAPPDATA%\Deadbolt\data                    the sealed store (or $DEADBOLT_HOME / $XDG_DATA_HOME\deadbolt)
//! %LOCALAPPDATA%\Deadbolt\config.toml             settings (or $XDG_CONFIG_HOME\deadbolt\config.toml)
//! %LOCALAPPDATA%\Deadbolt\state<suffix>\daemon.log  daemon log (or $XDG_STATE_HOME\deadbolt<suffix>\daemon.log)
//! %LOCALAPPDATA%\Deadbolt\run<suffix>\daemon.lock   single-instance lock (or $XDG_RUNTIME_DIR\deadbolt<suffix>\daemon.lock)
//! %LOCALAPPDATA%\Deadbolt\run<suffix>\taints.json   `deadbolt run` taints, kept across daemon restarts
//! \\.\pipe\deadbolt-<sid16><suffix>               Named Pipe address (34 or 43 ASCII chars; never passed to fs ops)
//! ```
//!
//! Older builds named these `agent.*`; the daemon stops a process still on
//! `agent.sock` when it starts (`daemon/legacy.rs` in the CLI).
//!
//! `<suffix>` is empty for the default store and `-<hash of the store's
//! path>` when `DEADBOLT_HOME` or `XDG_DATA_HOME` puts the store somewhere
//! else, so every store gets its own daemon. (A store that moved with
//! `HOME` alone keeps the default names; `ensure_running` refuses a daemon
//! that serves another store than the one asked for.)
//!
//! The daemon takes the runtime dir only if it is a directory of this user's,
//! not a symlink or reparse point, and enforces private permissions
//! ([`secure_dir`]).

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

    /// The desktop app's log, beside the daemon's: both are private and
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

    /// Ledger of persisted Windows VBS per-boot key names (`state/vbs-keys.ledger`)
    /// swept on startup, rotation, reset, and disable so orphaned keys never accumulate.
    pub fn vbs_keys_ledger(&self) -> PathBuf {
        self.log.with_file_name("vbs-keys.ledger")
    }

    /// Locked-readable HMAC-SHA256 cache of enrolled browser profile IDs
    /// (`state/enrolled-profiles`), preventing unenrolled extensions from
    /// triggering Windows Hello unlock prompts while locked.
    pub fn enrolled_profiles(&self) -> PathBuf {
        self.log.with_file_name("enrolled-profiles")
    }

    /// The `deadbolt run` taints the daemon keeps across its own restarts
    /// (`crates/cli/src/daemon/taint.rs`), beside the single-instance lock
    /// in the runtime directory the daemon secures before it serves, so a
    /// run outlives an update's daemon restart and every store's daemon
    /// keeps its own runs.
    pub fn taints(&self) -> PathBuf {
        self.lock.with_file_name("taints.json")
    }

    /// The paths for an environment given by `vars` instead of the process's
    /// own, e.g. for a test that starts its own daemon.
    pub fn from_vars(vars: impl Fn(&str) -> Option<OsString>) -> Self {
        #[cfg(unix)]
        {
            Self::from_vars_unix(vars)
        }
        #[cfg(windows)]
        {
            Self::from_vars_windows(vars)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = vars;
            let base = PathBuf::from("deadbolt");
            Self {
                data: base.join("data"),
                config: base.join("config.toml"),
                socket: base.join("daemon.sock"),
                lock: base.join("daemon.lock"),
                log: base.join("daemon.log"),
            }
        }
    }

    #[cfg(unix)]
    fn from_vars_unix(vars: impl Fn(&str) -> Option<OsString>) -> Self {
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

    #[cfg(windows)]
    fn from_vars_windows(vars: impl Fn(&str) -> Option<OsString>) -> Self {
        let var = |name: &str| vars(name).filter(|v| !v.is_empty()).map(PathBuf::from);
        let base = windows_base_dir(&var);
        let default_data = base.join("data");
        let data = var("DEADBOLT_HOME").unwrap_or_else(|| {
            var("XDG_DATA_HOME")
                .map(|dir| dir.join("deadbolt"))
                .unwrap_or_else(|| default_data.clone())
        });
        let own = var("DEADBOLT_HOME").is_some() || !same_store_path(&data, &default_data);
        let suffix = if own {
            windows_store_suffix(&data)
        } else {
            String::new()
        };
        let runtime = var("XDG_RUNTIME_DIR")
            .map(|dir| dir.join(format!("deadbolt{suffix}")))
            .unwrap_or_else(|| base.join(format!("run{suffix}")));
        let state = var("XDG_STATE_HOME")
            .map(|dir| dir.join(format!("deadbolt{suffix}")))
            .unwrap_or_else(|| base.join(format!("state{suffix}")));
        let config = var("XDG_CONFIG_HOME")
            .map(|dir| dir.join("deadbolt"))
            .unwrap_or(base)
            .join("config.toml");
        let socket = windows_pipe_path(&suffix);
        Self {
            data,
            config,
            socket,
            lock: runtime.join("daemon.lock"),
            log: state.join("daemon.log"),
        }
    }
}

/// Whether two store paths name the same directory (case-insensitive,
/// separator- and `\\?\`-normalized on Windows; exact on Unix).
pub(crate) fn same_store_path(a: &Path, b: &Path) -> bool {
    #[cfg(windows)]
    {
        crate::peer::windows::same_path(a, b)
    }
    #[cfg(not(windows))]
    {
        a == b
    }
}

/// Resolves the Windows default base directory `%LOCALAPPDATA%\Deadbolt` via
/// `SHGetKnownFolderPath(FOLDERID_LocalAppData)` (never `%TEMP%` and never
/// roaming `%APPDATA%`).
#[cfg(windows)]
fn windows_base_dir(var: &impl Fn(&str) -> Option<PathBuf>) -> PathBuf {
    deadbolt_os::fs::local_app_data_dir()
        .ok()
        .or_else(|| var("LOCALAPPDATA"))
        .or_else(|| var("USERPROFILE").map(|u| u.join("AppData").join("Local")))
        .unwrap_or_else(|| PathBuf::from("."))
        .join("Deadbolt")
}

/// Computes `-<8-hex>` from the normalized UTF-16LE bytes of a Windows store path.
#[cfg(windows)]
fn windows_store_suffix(data: &Path) -> String {
    let normalized = crate::peer::windows::normalize_path_u16(data);
    let mut hasher = blake3::Hasher::new();
    for unit in normalized {
        hasher.update(&unit.to_le_bytes());
    }
    format!("-{}", &hasher.finalize().to_hex()[..8])
}

/// Derives the Windows Named Pipe address:
/// `\\.\pipe\deadbolt-<blake3(current_user_sid_bytes)[..16]><store_suffix>`
/// (34 ASCII chars for the default store, 43 ASCII chars with a store suffix).
#[cfg(windows)]
fn windows_pipe_path(suffix: &str) -> PathBuf {
    use std::sync::OnceLock;
    static SID_HEX16: OnceLock<String> = OnceLock::new();
    let sid_hex = SID_HEX16.get_or_init(|| {
        let sid_bytes = deadbolt_os::fs::current_user_sid_bytes().unwrap_or_default();
        blake3::hash(&sid_bytes).to_hex()[..16].to_owned()
    });
    PathBuf::from(format!(r"\\.\pipe\deadbolt-{sid_hex}{suffix}"))
}

/// `/run/user/<uid>`, if it exists and belongs to `uid`.
#[cfg(unix)]
fn user_runtime_dir(uid: u32) -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let dir = PathBuf::from(format!("/run/user/{uid}"));
    let meta = std::fs::metadata(&dir).ok()?;
    (meta.is_dir() && meta.uid() == uid).then_some(dir)
}

#[cfg(unix)]
fn user_id() -> u32 {
    rustix::process::getuid().as_raw()
}

/// Checks that `dir` is a directory of this user's, not a symlink or reparse
/// point, and enforces private permissions (0700 on Unix; protected NTFS DACL
/// and `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED` on Windows). The checks and the
/// change are on one open handle, so the path can't be swapped in between.
pub fn secure_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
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
    #[cfg(windows)]
    {
        deadbolt_os::fs::secure_dir(dir)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = dir;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "secure_dir is not supported on this platform",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    #[cfg(unix)]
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
    #[cfg(unix)]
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

    #[cfg(unix)]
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

    #[cfg(windows)]
    #[test]
    fn windows_default_paths_use_local_app_data_and_named_pipe() {
        let local = deadbolt_os::fs::local_app_data_dir().unwrap();
        let base = local.join("Deadbolt");
        let default = Paths::from_vars(|_| None);
        assert_eq!(default.data, base.join("data"));
        assert_eq!(default.config, base.join("config.toml"));
        assert_eq!(default.lock, base.join("run").join("daemon.lock"));
        assert_eq!(default.log, base.join("state").join("daemon.log"));

        // Never `%TEMP%` or roaming `%APPDATA%`.
        let temp = env::temp_dir();
        assert!(!default.data.starts_with(&temp));
        assert!(!default.lock.starts_with(&temp));
        assert!(!default.log.starts_with(&temp));

        // Named Pipe address: `\\.\pipe\deadbolt-<blake3(sid)[..16]>` (34 ASCII chars).
        let sid = deadbolt_os::fs::current_user_sid_bytes().unwrap();
        let expected_pipe = format!(r"\\.\pipe\deadbolt-{}", &blake3::hash(&sid).to_hex()[..16]);
        assert_eq!(default.socket, Path::new(&expected_pipe));
        assert_eq!(default.socket.to_string_lossy().len(), 34);

        // Hermetic `DEADBOLT_HOME` & `XDG_*` overrides get a 43-char suffixed pipe.
        let win_vars = |pairs: &[(&str, &str)]| {
            Paths::from_vars(|name| {
                pairs
                    .iter()
                    .find(|(k, _)| *k == name)
                    .map(|(_, v)| OsString::from(v))
            })
        };
        let a = win_vars(&[
            ("DEADBOLT_HOME", r"C:\Work\Vault\"),
            ("XDG_CONFIG_HOME", r"C:\Work\Cfg"),
            ("XDG_STATE_HOME", r"C:\Work\State"),
            ("XDG_RUNTIME_DIR", r"C:\Work\Run"),
        ]);
        let b = win_vars(&[("DEADBOLT_HOME", r"\\?\c:/work/vault///")]);
        assert_eq!(a.socket, b.socket, "normalized paths must share one pipe");
        assert_ne!(a.socket, default.socket);
        assert_eq!(a.socket.to_string_lossy().len(), 43);
        assert_eq!(a.config, Path::new(r"C:\Work\Cfg\deadbolt\config.toml"));
        assert!(a.log.starts_with(r"C:\Work\State"));
        assert!(a.lock.starts_with(r"C:\Work\Run"));
    }

    #[cfg(windows)]
    #[test]
    fn windows_secure_dir_hardens_ntfs_dacl_and_rejects_files() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("deadbolt");
        std::fs::create_dir(&dir).unwrap();
        secure_dir(&dir).unwrap();
        assert!(deadbolt_os::fs::has_protected_private_dacl(&dir).unwrap());
        assert!(deadbolt_os::fs::is_not_content_indexed(&dir).unwrap());

        let file = root.path().join("file");
        std::fs::write(&file, b"").unwrap();
        assert!(secure_dir(&file).is_err());
    }
}
