//! Finding the `deadbolt` that runs the daemon for `deadbolt-ui`. Bundle
//! discovery is deliberately independent of the shell's PATH.
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

/// The daemon binary name on this platform.
pub const DAEMON_BIN: &str = if cfg!(windows) {
    "deadbolt.exe"
} else {
    "deadbolt"
};

/// A bundle must use its own helper, even if it is missing (surface the error,
/// rather than quietly starting a different installation).
pub fn bundled(exe: &Path) -> Option<PathBuf> {
    let macos = exe.parent()?;
    let contents = macos.parent()?;
    let app = contents.parent()?;
    (macos.file_name()? == "MacOS"
        && contents.file_name()? == "Contents"
        && app.extension()? == "app")
        .then(|| contents.join("Helpers/deadbolt"))
}

/// Whether `path` has the shape of a bundle's helper,
/// `<Something>.app/Contents/Helpers/deadbolt`, whether or not it exists.
pub fn is_helper(path: &Path) -> bool {
    let mut up = path.ancestors().skip(1);
    path.file_name().is_some_and(|n| n == "deadbolt")
        && up
            .next()
            .and_then(Path::file_name)
            .is_some_and(|n| n == "Helpers")
        && up
            .next()
            .and_then(Path::file_name)
            .is_some_and(|n| n == "Contents")
        && up
            .next()
            .and_then(Path::extension)
            .is_some_and(|e| e == "app")
}

/// Where commands live even when the app's PATH doesn't say so: Finder,
/// the Dock and Spotlight start apps with only `/usr/bin:/bin:/usr/sbin:/sbin`,
/// and Windows Start Menu / Explorer launches can lag behind freshly installed
/// user-PATH entries.
pub fn well_known_dirs(home: Option<&Path>) -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        let mut dirs = Vec::new();
        let mut push_unique = |dir: PathBuf| {
            if !dirs.contains(&dir) {
                dirs.push(dir);
            }
        };
        let local_app_data = std::env::var_os("LOCALAPPDATA")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        if let Some(local) = &local_app_data {
            push_unique(local.join("Programs").join("deadbolt").join("bin"));
        }
        if let Some(home) = home {
            push_unique(
                home.join("AppData")
                    .join("Local")
                    .join("Programs")
                    .join("deadbolt")
                    .join("bin"),
            );
            push_unique(home.join(".local").join("bin"));
            push_unique(home.join("scoop").join("shims"));
        }
        if let Some(local) = &local_app_data {
            push_unique(local.join("Microsoft").join("WinGet").join("Links"));
        }
        if let Some(home) = home {
            push_unique(
                home.join("AppData")
                    .join("Local")
                    .join("Microsoft")
                    .join("WinGet")
                    .join("Links"),
            );
            push_unique(home.join(".cargo").join("bin"));
        }
        dirs
    }
    #[cfg(not(windows))]
    {
        let mut dirs = Vec::new();
        if let Some(home) = home {
            dirs.push(home.join(".local/bin"));
        }
        dirs.extend(["/opt/homebrew/bin", "/usr/local/bin"].map(PathBuf::from));
        if let Some(home) = home {
            dirs.push(home.join(".cargo/bin"));
        }
        dirs
    }
}

/// PATH's absolute directories, then the well-known ones it lacks, in order.
pub fn search_dirs(path: &OsStr, home: Option<&Path>) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::env::split_paths(path)
        .filter(|p| p.is_absolute())
        .collect();
    for dir in well_known_dirs(home) {
        if !dirs.contains(&dir) {
            dirs.push(dir);
        }
    }
    dirs
}

/// This program's path with symlinks resolved, so a link named like a
/// bundle's executable (`Some.app/Contents/MacOS/Deadbolt`) doesn't make its
/// directory this app's bundle, with that bundle's helper as the daemon, and
/// a linked `deadbolt-ui` finds the `deadbolt` installed beside the real one.
pub fn resolved(exe: PathBuf) -> PathBuf {
    std::fs::canonicalize(&exe).unwrap_or(exe)
}

/// The daemon program for the app at `exe` ([`resolved`]): the bundle's own
/// helper inside Deadbolt.app, else `override_bin` (`DEADBOLT_BIN`), else
/// the `deadbolt` beside `exe` (a build's `target/<profile>`, an install's
/// directory), else the first in `search` ([`search_dirs`]) that `usable`
/// takes, else plain `deadbolt`, which fails to start with a message that
/// says to install it.
pub fn discover(
    exe: Option<&Path>,
    override_bin: Option<&OsStr>,
    search: &[PathBuf],
    usable: impl Fn(&Path) -> bool,
) -> PathBuf {
    if let Some(binary) = exe.and_then(bundled) {
        return binary;
    }
    if let Some(binary) = override_bin.filter(|s| !s.is_empty()) {
        return binary.into();
    }
    exe.and_then(Path::parent)
        .into_iter()
        .chain(search.iter().map(PathBuf::as_path))
        .map(|dir| dir.join(DAEMON_BIN))
        .find(|binary| usable(binary))
        .unwrap_or_else(|| DAEMON_BIN.into())
}

pub fn executable(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    {
        std::fs::metadata(path).is_ok_and(|m| m.is_file())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundle_wins_even_when_missing_and_override_is_set() {
        let exe = Path::new("/Applications/Deadbolt.app/Contents/MacOS/Deadbolt");
        assert_eq!(
            discover(Some(exe), Some(OsStr::new("/other/deadbolt")), &[], |_| {
                true
            }),
            Path::new("/Applications/Deadbolt.app/Contents/Helpers/deadbolt")
        );
        assert!(bundled(Path::new("/tmp/MacOS/Deadbolt")).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn a_link_shaped_like_a_bundle_is_not_one() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("bin/deadbolt");
        let link = dir.path().join("Fake.app/Contents/MacOS/Deadbolt");
        std::fs::create_dir_all(real.parent().unwrap()).unwrap();
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::fs::write(&real, "").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(bundled(&link).is_some());
        let exe = resolved(link);
        assert!(bundled(&exe).is_none());
        assert_eq!(
            discover(Some(&exe), Some(OsStr::new("/override")), &[], |_| true),
            Path::new("/override")
        );
        let gone = dir.path().join("gone");
        assert_eq!(resolved(gone.clone()), gone);
    }

    #[test]
    fn helpers_are_recognised_by_shape_alone() {
        for helper in [
            "/Applications/Deadbolt.app/Contents/Helpers/deadbolt",
            "/Volumes/Deadbolt/Deadbolt.app/Contents/Helpers/deadbolt",
            "/gone/Deadbolt 2.app/Contents/Helpers/deadbolt",
        ] {
            assert!(is_helper(Path::new(helper)), "{helper}");
        }
        for other in [
            "/opt/homebrew/Cellar/deadbolt/1/bin/deadbolt",
            "/Applications/Deadbolt.app/Contents/MacOS/Deadbolt",
            "/Applications/Deadbolt/Contents/Helpers/deadbolt",
            "Contents/Helpers/deadbolt",
        ] {
            assert!(!is_helper(Path::new(other)), "{other}");
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn a_finder_launch_still_searches_the_usual_places() {
        let home = Path::new("/Users/sam");
        let dirs = search_dirs(OsStr::new("/usr/bin:/bin:/usr/sbin:/sbin"), Some(home));
        for dir in [
            "/opt/homebrew/bin",
            "/usr/local/bin",
            "/Users/sam/.cargo/bin",
            "/Users/sam/.local/bin",
        ] {
            assert!(dirs.contains(&PathBuf::from(dir)), "{dir}");
        }
        assert_eq!(dirs[0], Path::new("/usr/bin"));
        let once = search_dirs(OsStr::new("/opt/homebrew/bin:relative"), Some(home));
        assert_eq!(
            once.iter()
                .filter(|d| *d == Path::new("/opt/homebrew/bin"))
                .count(),
            1
        );
        assert!(!once.contains(&PathBuf::from("relative")));
    }

    #[cfg(windows)]
    #[test]
    fn a_windows_launch_still_searches_the_usual_places() {
        let home = Path::new(r"C:\Users\sam");
        let path = std::env::join_paths([Path::new(r"C:\Windows\System32"), Path::new("relative")])
            .unwrap();
        let dirs = search_dirs(&path, Some(home));
        assert_eq!(dirs[0], Path::new(r"C:\Windows\System32"));
        assert!(!dirs.contains(&PathBuf::from("relative")));
        for expected in [
            home.join("AppData")
                .join("Local")
                .join("Programs")
                .join("deadbolt")
                .join("bin"),
            home.join(".local").join("bin"),
            home.join("scoop").join("shims"),
            home.join("AppData")
                .join("Local")
                .join("Microsoft")
                .join("WinGet")
                .join("Links"),
            home.join(".cargo").join("bin"),
        ] {
            assert!(dirs.contains(&expected), "missing {}", expected.display());
        }
        let dup = home.join(".cargo").join("bin");
        let once_path = std::env::join_paths([dup.as_path(), Path::new("relative")]).unwrap();
        let once = search_dirs(&once_path, Some(home));
        assert_eq!(once.iter().filter(|d| *d == &dup).count(), 1);
    }

    #[test]
    fn outside_a_bundle_the_daemon_is_the_deadbolt_beside_else_on_the_path() {
        let exe = Path::new("/home/alex/.local/bin/deadbolt-ui");
        let beside = Path::new("/home/alex/.local/bin").join(DAEMON_BIN);
        let search = [
            PathBuf::from("/usr/bin"),
            PathBuf::from("/opt/homebrew/bin"),
        ];
        let all = |_: &Path| true;
        assert_eq!(discover(Some(exe), None, &search, all), beside);
        assert_eq!(
            discover(Some(exe), Some(OsStr::new("")), &search, all),
            beside
        );
        assert_eq!(
            discover(Some(exe), Some(OsStr::new("/override")), &search, all),
            Path::new("/override")
        );
        let found = Path::new("/opt/homebrew/bin").join(DAEMON_BIN);
        let brew = |p: &Path| p == found;
        assert_eq!(discover(Some(exe), None, &search, brew), found);
        let none = |_: &Path| false;
        assert_eq!(
            discover(Some(exe), None, &search, none),
            Path::new(DAEMON_BIN)
        );
        assert_eq!(discover(None, None, &[], all), Path::new(DAEMON_BIN));
    }
}
