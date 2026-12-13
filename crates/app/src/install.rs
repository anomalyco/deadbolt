//! Installing the command only creates a symlink to the bundle's helper, or
//! repoints one of ours after the app moved. Existing commands belong to
//! their installer; neither files nor somebody else's links are replaced.
//! Scans and installs run off the UI thread: PATH can name slow or
//! unreadable directories.

pub(crate) mod ashes;
mod view;

pub use view::{offer, page, setting};

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use deadbolt_client::Paths;
use rune::{Tx, Waker};

use crate::binary;
use crate::worker::Inbox;

/// How long a copied command's button shows a check, in seconds.
const COPIED_FOR: f64 = 1.6;

#[derive(Clone, Debug, PartialEq)]
pub enum Existing {
    /// A link to this app's helper.
    Ours,
    /// A link to another Deadbolt bundle's helper, live or not: the app moved,
    /// was deleted, or ran from a disk image. Ours to repoint.
    Moved(PathBuf),
    Homebrew,
    Cargo,
    Other,
}

impl Existing {
    fn ours(&self) -> bool {
        matches!(self, Existing::Ours | Existing::Moved(_))
    }
}

#[derive(Debug, thiserror::Error)]
pub enum InstallError {
    #[error("Deadbolt is damaged: its deadbolt helper is missing. Reinstall Deadbolt.")]
    MissingHelper,
    #[error(
        "Move Deadbolt to Applications first. A command linked to this copy would stop working once it's moved or ejected."
    )]
    Temporary,
    #[error("{} already exists. Remove it with its installer, then try again.", .0.display())]
    Taken(PathBuf),
    #[error("Couldn't check {}: {}", .0.display(), .1)]
    Inspect(PathBuf, io::Error),
    #[error("Couldn't create {}: {}", .0.display(), .1)]
    CreateDir(PathBuf, io::Error),
    #[error("Couldn't link {}: {}", .0.display(), .1)]
    Link(PathBuf, io::Error),
}

pub fn existing(link: &Path, source: &Path) -> io::Result<Option<Existing>> {
    let metadata = match fs::symlink_metadata(link) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if metadata.file_type().is_symlink() {
        let target = fs::read_link(link)?;
        let target = if target.is_absolute() {
            target
        } else {
            link.parent().unwrap_or(Path::new(".")).join(target)
        };
        if target == source
            || fs::canonicalize(&target)
                .ok()
                .zip(fs::canonicalize(source).ok())
                .is_some_and(|(a, b)| a == b)
        {
            return Ok(Some(Existing::Ours));
        }
        if binary::is_helper(&target) {
            return Ok(Some(Existing::Moved(target)));
        }
        if target
            .components()
            .any(|c| c.as_os_str() == "Cellar" || c.as_os_str() == "Homebrew")
        {
            return Ok(Some(Existing::Homebrew));
        }
    }
    Ok(Some(
        if link.components().any(|c| c.as_os_str() == ".cargo") {
            Existing::Cargo
        } else {
            Existing::Other
        },
    ))
}

/// A copy running from a disk image or under App Translocation goes away, and
/// a link to it would dangle.
pub fn temporary(source: &Path) -> bool {
    source.starts_with("/Volumes")
        || source
            .components()
            .any(|c| c.as_os_str() == "AppTranslocation")
}

/// Links `destination` to `source`. `symlink` is the no-clobber operation: a
/// file created after inspection also wins, and a dangling symlink that isn't
/// ours is preserved. Only a link to a moved Deadbolt is replaced.
#[cfg(unix)]
pub fn install(source: &Path, destination: &Path) -> Result<(), InstallError> {
    if temporary(source) {
        return Err(InstallError::Temporary);
    }
    if !binary::executable(source) {
        return Err(InstallError::MissingHelper);
    }
    let link = |at: &Path| {
        std::os::unix::fs::symlink(source, at).map_err(|e| InstallError::Link(at.into(), e))
    };
    match existing(destination, source).map_err(|e| InstallError::Inspect(destination.into(), e))? {
        Some(Existing::Ours) => Ok(()),
        // Link beside it, then rename over it: the command never goes missing.
        Some(Existing::Moved(_)) => {
            const MAX_ATTEMPTS: u32 = 8;
            let fresh = (0..MAX_ATTEMPTS)
                .find_map(|attempt| {
                    let candidate = temp_link_path(destination, attempt);
                    match std::os::unix::fs::symlink(source, &candidate) {
                        Ok(()) => Some(Ok(candidate)),
                        Err(e)
                            if e.kind() == io::ErrorKind::AlreadyExists
                                && attempt + 1 < MAX_ATTEMPTS =>
                        {
                            None
                        }
                        Err(e) => Some(Err(InstallError::Link(candidate, e))),
                    }
                })
                .transpose()?
                .ok_or_else(|| {
                    InstallError::Link(
                        destination.into(),
                        io::Error::new(
                            io::ErrorKind::AlreadyExists,
                            "couldn't allocate a unique temporary symlink name",
                        ),
                    )
                })?;
            fs::rename(&fresh, destination).map_err(|e| {
                fs::remove_file(&fresh).ok();
                InstallError::Link(destination.into(), e)
            })
        }
        Some(_) => Err(InstallError::Taken(destination.into())),
        None => {
            let parent = destination.parent().unwrap_or(Path::new("/"));
            fs::create_dir_all(parent).map_err(|e| InstallError::CreateDir(parent.into(), e))?;
            link(destination)
        }
    }
}

/// Command symlink installation is only used by macOS `.app` bundles.
#[cfg(not(unix))]
pub fn install(_source: &Path, destination: &Path) -> Result<(), InstallError> {
    Err(InstallError::Link(
        destination.into(),
        io::Error::new(
            io::ErrorKind::Unsupported,
            "command symlink installation is only supported on Unix",
        ),
    ))
}

#[cfg(unix)]
fn unique_nonce(attempt: u32) -> [u8; 16] {
    let mut bytes = [0u8; 16];
    if let Ok(mut f) = fs::File::open("/dev/urandom")
        && io::Read::read_exact(&mut f, &mut bytes).is_ok()
    {
        return bytes;
    }
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut h1 = RandomState::new().build_hasher();
    h1.write_u32(std::process::id());
    h1.write_u64(n);
    let mut h2 = RandomState::new().build_hasher();
    h2.write_u32(attempt);
    h2.write_u64(n);
    bytes[..8].copy_from_slice(&h1.finish().to_le_bytes());
    bytes[8..].copy_from_slice(&h2.finish().to_le_bytes());
    bytes
}

#[cfg(unix)]
fn temp_link_path(destination: &Path, attempt: u32) -> PathBuf {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let nonce = unique_nonce(attempt);
    let mut name = format!(".deadbolt-{}-", std::process::id());
    for b in nonce {
        name.push(HEX[usize::from(b >> 4)] as char);
        name.push(HEX[usize::from(b & 0x0f)] as char);
    }
    destination.with_file_name(name)
}

#[cfg(unix)]
fn source_for_exe(exe: PathBuf) -> Option<PathBuf> {
    let resolved = binary::resolved(exe);
    binary::bundled(&resolved)
}

fn writable(path: &Path) -> bool {
    let mut parent = path;
    while !parent.exists() {
        let Some(next) = parent.parent() else {
            return false;
        };
        parent = next;
    }
    #[cfg(unix)]
    {
        parent.is_dir() && rustix::fs::access(parent, rustix::fs::Access::WRITE_OK).is_ok()
    }
    #[cfg(not(unix))]
    {
        parent.is_dir()
    }
}

pub fn destination(home: &Path, path: &[PathBuf]) -> (PathBuf, bool) {
    let preferred = [
        home.join(".local/bin"),
        PathBuf::from("/opt/homebrew/bin"),
        PathBuf::from("/usr/local/bin"),
    ];
    let dir = preferred
        .iter()
        .find(|p| path.contains(p) && writable(p))
        .or_else(|| preferred.iter().find(|p| writable(p)))
        .or_else(|| preferred.iter().find(|p| path.contains(p)))
        .unwrap_or(&preferred[0]);
    (dir.join("deadbolt"), path.contains(dir))
}

pub fn quote(path: &Path) -> String {
    format!("'{}'", path.to_string_lossy().replace('\'', "'\\''"))
}

/// What's installed, and where the link goes.
#[derive(Clone, Debug, PartialEq)]
pub struct Scan {
    /// Where the link is or would go: ours if one exists, else the best directory.
    pub destination: PathBuf,
    /// Whether the app's own PATH has that directory.
    pub on_path: bool,
    /// The first `deadbolt` found, ours before anybody else's.
    pub found: Option<(PathBuf, Existing)>,
    /// The directory isn't writable without an administrator.
    pub manual: bool,
}

impl Scan {
    pub fn installed(&self) -> bool {
        matches!(self.found, Some((_, Existing::Ours)))
    }
}

/// Looks for `deadbolt` in `search` ([`binary::search_dirs`]: PATH, then the
/// usual places a Finder launch's PATH lacks). Directories that can't be read
/// count as not having one.
pub fn scan(source: &Path, home: &Path, path: &OsStr, search: &[PathBuf]) -> Scan {
    let dirs: Vec<PathBuf> = std::env::split_paths(path)
        .filter(|p| p.is_absolute())
        .collect();
    let (mut destination, _) = destination(home, &dirs);
    let extra = destination
        .parent()
        .is_none_or(|dir| !search.iter().any(|d| d == dir))
        .then(|| destination.clone());
    let mut found: Vec<(PathBuf, Existing)> = search
        .iter()
        .map(|dir| dir.join("deadbolt"))
        .chain(extra)
        .filter_map(|p| existing(&p, source).ok().flatten().map(|kind| (p, kind)))
        .collect();
    let found = match found.iter().position(|(_, kind)| kind.ours()) {
        Some(i) => Some(found.swap_remove(i)),
        None => found.into_iter().next(),
    };
    if let Some((at, kind)) = &found
        && kind.ours()
    {
        destination = at.clone();
    }
    let dir = destination.parent().unwrap_or(Path::new("/"));
    Scan {
        on_path: dirs.iter().any(|d| d == dir),
        manual: !writable(dir),
        destination,
        found,
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Copied {
    Command,
    Path,
}

struct Outcome {
    seq: u64,
    scan: Scan,
    error: Option<String>,
    installing: bool,
}

/// Runs scans and installs on short-lived threads and posts what they find.
struct Live {
    home: PathBuf,
    path: OsString,
    search: Vec<PathBuf>,
    inbox: Inbox<Outcome>,
}

pub struct Installer {
    /// The vault's one-time offer was answered; remembered across launches.
    pub offered: bool,
    pub source: PathBuf,
    /// The latest scan; `None` until the first one lands.
    pub scan: Option<Scan>,
    /// A scan or install is running.
    pub busy: bool,
    pub error: Option<String>,
    /// Which command was copied, and when on the app's clock (stamped by the
    /// first `poll` after, since the clock is stale after idle).
    pub copied: Option<(Copied, Option<f64>)>,
    /// When the page first drew an installed command, stamped by the first
    /// `poll` after, so the ash mark can play from the app's clock.
    installed_at: Option<f64>,
    seq: u64,
    marker: Option<PathBuf>,
    live: Option<Live>,
}

impl Installer {
    /// An installer for this process when running from a macOS `.app` bundle.
    pub fn from_env(paths: &Paths) -> Option<Self> {
        #[cfg(unix)]
        {
            let source = std::env::current_exe().ok().and_then(source_for_exe)?;
            let home = std::env::var_os("HOME")?;
            Some(Self::live(
                source,
                home.into(),
                paths.config.with_file_name("app-command-offered"),
            ))
        }
        #[cfg(not(unix))]
        {
            let _ = paths;
            None
        }
    }

    pub fn live(source: PathBuf, home: PathBuf, marker: PathBuf) -> Self {
        let path = std::env::var_os("PATH").unwrap_or_default();
        let search = binary::search_dirs(&path, Some(&home));
        let mut state = Self {
            offered: marker.exists(),
            source,
            scan: None,
            busy: false,
            error: None,
            copied: None,
            installed_at: None,
            seq: 0,
            marker: Some(marker),
            live: Some(Live {
                home,
                path,
                search,
                inbox: Inbox::new(),
            }),
        };
        state.refresh();
        state
    }

    /// For scenes and tests: a fresh Mac with nothing installed, never touching disk.
    pub fn fixture() -> Self {
        Self {
            offered: false,
            source: "/Applications/Deadbolt.app/Contents/Helpers/deadbolt".into(),
            scan: Some(Scan {
                destination: "/Users/sam/.local/bin/deadbolt".into(),
                on_path: true,
                found: None,
                manual: false,
            }),
            busy: false,
            error: None,
            copied: None,
            installed_at: None,
            seq: 0,
            marker: None,
            live: None,
        }
    }

    pub fn set_waker(&self, waker: Waker) {
        if let Some(live) = &self.live {
            live.inbox.set_waker(waker);
        }
    }

    pub fn installed(&self) -> bool {
        self.scan.as_ref().is_some_and(Scan::installed)
    }

    /// When the page began drawing an installed command, on the app's clock.
    pub fn entered_at(&self) -> Option<f64> {
        self.installed_at
    }

    /// Whether the vault should offer the command: not answered yet, and
    /// nothing else already provides it.
    pub fn offering(&self) -> bool {
        !self.offered
            && self
                .scan
                .as_ref()
                .is_some_and(|s| matches!(s.found, None | Some((_, Existing::Moved(_)))))
    }

    pub fn refresh(&mut self) {
        self.run(false);
    }

    pub fn apply(&mut self) {
        if self.live.is_none() {
            if let Some(scan) = &mut self.scan {
                scan.found = Some((scan.destination.clone(), Existing::Ours));
            }
            return;
        }
        self.run(true);
    }

    fn run(&mut self, installing: bool) {
        let Some(live) = &self.live else {
            return;
        };
        self.seq += 1;
        let seq = self.seq;
        self.error = None;
        self.busy = true;
        let (source, home) = (self.source.clone(), live.home.clone());
        let (path, search) = (live.path.clone(), live.search.clone());
        let spawned = live.inbox.poster().spawn("deadbolt-install", move |post| {
            let mut error = None;
            if installing {
                let before = scan(&source, &home, &path, &search);
                // Somebody else's command wins; the page says whose.
                if before.found.as_ref().is_none_or(|(_, kind)| kind.ours())
                    && let Err(e) = install(&source, &before.destination)
                {
                    error = Some(e.to_string());
                }
            }
            post.send(Outcome {
                seq,
                scan: scan(&source, &home, &path, &search),
                error,
                installing,
            });
        });
        if let Err(e) = spawned {
            self.busy = false;
            self.error = Some(format!("Couldn't check for the command: {e}"));
        }
    }

    /// Stamps a fresh copy with this frame's time and wakes for its lapse.
    pub fn stamp_copy(&mut self, now: f64, tx: &mut Tx) {
        if let Some((_, at @ None)) = &mut self.copied {
            *at = Some(now);
            tx.wake_after(Duration::from_secs_f64(COPIED_FOR));
        }
    }

    /// Applies finished work and lets a "Copied" lapse. True when anything changed.
    pub fn poll(&mut self, now: f64) -> bool {
        let mut changed = self
            .copied
            .take_if(|(_, at)| at.is_some_and(|at| now - at >= COPIED_FOR - 1e-3))
            .is_some();
        let outcomes = match &mut self.live {
            Some(live) => live.inbox.drain(),
            None => Vec::new(),
        };
        for outcome in outcomes {
            if outcome.seq != self.seq {
                continue;
            }
            changed = true;
            self.busy = false;
            self.error = outcome.error;
            self.scan = Some(outcome.scan);
            if outcome.installing && self.installed() {
                self.answer();
            }
        }
        // Stamp the moment the page draws a linked command, so the mark's rise
        // starts on the app's clock and snapshots stay deterministic. Losing
        // the link resets it, so a later install plays again.
        if self.installed() {
            if self.installed_at.is_none() {
                self.installed_at = Some(now);
                changed = true;
            }
        } else {
            self.installed_at = None;
        }
        changed
    }

    pub fn copy(&mut self, which: Copied, tx: &mut Tx) {
        let command = match which {
            Copied::Command => self.command(),
            Copied::Path => self.path_command(),
        };
        tx.copy(command);
        self.copied = Some((which, None));
    }

    pub fn copied(&self, which: Copied, now: f64) -> bool {
        self.copied
            .is_some_and(|(c, at)| c == which && at.is_none_or(|at| now - at < COPIED_FOR))
    }

    /// The install page opened (`App::show_installer`): a fresh scan,
    /// answering the vault's offer.
    pub fn show(&mut self) {
        self.answer();
        self.refresh();
    }

    /// "Not now" on the vault's offer.
    pub fn dismiss(&mut self) {
        self.answer();
    }

    fn answer(&mut self) {
        if self.offered {
            return;
        }
        self.offered = true;
        if let Some(marker) = self.marker.clone() {
            let write = move || {
                let result = marker
                    .parent()
                    .map_or(Ok(()), fs::create_dir_all)
                    .and_then(|()| fs::write(&marker, b"1\n"));
                if let Err(e) = result {
                    eprintln!("Couldn't save the command offer's answer: {e}");
                }
            };
            if self.live.is_some() {
                if !crate::worker::enqueue_disk_op(write) {
                    eprintln!("Couldn't save the command offer's answer: disk worker unavailable");
                }
            } else {
                write();
            }
        }
    }

    fn destination(&self) -> PathBuf {
        self.scan.as_ref().map_or_else(
            || PathBuf::from("/usr/local/bin/deadbolt"),
            |s| s.destination.clone(),
        )
    }

    pub fn command(&self) -> String {
        let destination = self.destination();
        if let Some(Scan {
            found: Some((_, Existing::Moved(_))),
            ..
        }) = &self.scan
        {
            return format!(
                "sudo ln -sfh {} {}",
                quote(&self.source),
                quote(&destination)
            );
        }
        let dir = destination.parent().unwrap_or(Path::new("/usr/local/bin"));
        format!(
            "sudo mkdir -p {} && sudo ln -s {} {}",
            quote(dir),
            quote(&self.source),
            quote(&destination)
        )
    }

    pub fn path_command(&self) -> String {
        let destination = self.destination();
        format!(
            "export PATH={}:\"$PATH\"",
            quote(destination.parent().unwrap_or(Path::new(".")))
        )
    }
}

impl crate::model::App {
    /// Opens the install page over the vault. It takes no drops, so a drag in
    /// progress is forgotten: the window won't hear when it ends.
    pub fn show_installer(&mut self) {
        if self.installer.is_none() {
            return;
        }
        self.import.hover = false;
        self.set_pane(crate::model::VaultPane::Install);
        if let Some(i) = &mut self.installer {
            i.show();
        }
    }

    /// Leaves the install page for the vault.
    pub fn close_installer(&mut self) {
        self.close_pane(crate::model::VaultPane::Install);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[cfg(unix)]
    fn helper(dir: &Path, app: &str) -> PathBuf {
        let source = dir.join(app).join("Contents/Helpers/deadbolt");
        fs::create_dir_all(source.parent().unwrap()).unwrap();
        fs::write(&source, "binary").unwrap();
        fs::set_permissions(&source, fs::Permissions::from_mode(0o755)).unwrap();
        source
    }

    #[cfg(unix)]
    #[test]
    fn installs_once_and_preserves_every_other_entry() {
        let dir = tempfile::tempdir().unwrap();
        let source = helper(dir.path(), "Deadbolt.app");
        let link = dir.path().join("bin/deadbolt");
        install(&source, &link).unwrap();
        install(&source, &link).unwrap();
        assert_eq!(existing(&link, &source).unwrap(), Some(Existing::Ours));
        fs::remove_file(&link).unwrap();
        fs::write(&link, "cargo install").unwrap();
        assert!(matches!(
            install(&source, &link),
            Err(InstallError::Taken(_))
        ));
        assert_eq!(fs::read_to_string(&link).unwrap(), "cargo install");
        fs::remove_file(&link).unwrap();
        symlink("/missing/Cellar/deadbolt/1/bin/deadbolt", &link).unwrap();
        assert_eq!(existing(&link, &source).unwrap(), Some(Existing::Homebrew));
        assert!(install(&source, &link).is_err());
        assert_eq!(
            fs::read_link(&link).unwrap(),
            Path::new("/missing/Cellar/deadbolt/1/bin/deadbolt")
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_link_to_a_moved_app_is_ours_and_gets_repointed() {
        let dir = tempfile::tempdir().unwrap();
        let source = helper(dir.path(), "Applications/Deadbolt.app");
        let link = dir.path().join("bin/deadbolt");
        fs::create_dir_all(link.parent().unwrap()).unwrap();
        for old in [
            // Deleted, a disk image, App Translocation: all dangling now.
            "/Users/sam/Downloads/Deadbolt.app/Contents/Helpers/deadbolt",
            "/Volumes/Deadbolt/Deadbolt.app/Contents/Helpers/deadbolt",
            "/private/var/folders/x/T/AppTranslocation/1/d/Deadbolt.app/Contents/Helpers/deadbolt",
        ] {
            fs::remove_file(&link).ok();
            symlink(old, &link).unwrap();
            assert_eq!(
                existing(&link, &source).unwrap(),
                Some(Existing::Moved(old.into()))
            );
            install(&source, &link).unwrap();
            assert_eq!(fs::read_link(&link).unwrap(), source);
            assert_eq!(fs::read_dir(link.parent().unwrap()).unwrap().count(), 1);
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_disk_image_or_translocated_copy_refuses_to_install() {
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("bin/deadbolt");
        for source in [
            "/Volumes/Deadbolt/Deadbolt.app/Contents/Helpers/deadbolt",
            "/private/var/folders/x/T/AppTranslocation/1/d/Deadbolt.app/Contents/Helpers/deadbolt",
        ] {
            let error = install(Path::new(source), &link).unwrap_err();
            assert!(matches!(error, InstallError::Temporary));
            assert!(
                error
                    .to_string()
                    .starts_with("Move Deadbolt to Applications first")
            );
        }
        assert!(fs::symlink_metadata(&link).is_err());
        assert!(!temporary(Path::new(
            "/Applications/Deadbolt.app/Contents/Helpers/deadbolt"
        )));
    }

    #[cfg(unix)]
    #[test]
    fn a_missing_helper_says_reinstall() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("Deadbolt.app/Contents/Helpers/deadbolt");
        let error = install(&source, &dir.path().join("deadbolt")).unwrap_err();
        assert!(matches!(error, InstallError::MissingHelper));
        assert!(error.to_string().contains("Reinstall Deadbolt"));
    }

    #[cfg(unix)]
    #[test]
    fn writable_path_and_missing_path_are_distinct() {
        let home = tempfile::tempdir().unwrap();
        let bin = home.path().join(".local/bin");
        assert_eq!(
            destination(home.path(), std::slice::from_ref(&bin)),
            (bin.join("deadbolt"), true)
        );
        assert_eq!(destination(home.path(), &[]), (bin.join("deadbolt"), false));
    }

    #[cfg(unix)]
    #[test]
    fn a_finder_path_still_finds_a_cargo_install() {
        let home = tempfile::tempdir().unwrap();
        let source = helper(home.path(), "Deadbolt.app");
        let cargo = home.path().join(".cargo/bin/deadbolt");
        fs::create_dir_all(cargo.parent().unwrap()).unwrap();
        fs::write(&cargo, "cargo").unwrap();
        let finder = OsStr::new("/usr/bin:/bin:/usr/sbin:/sbin");
        // The app's list, less the machine-wide places this test can't control.
        let search: Vec<_> = binary::search_dirs(finder, Some(home.path()))
            .into_iter()
            .filter(|d| !d.starts_with("/opt/homebrew") && !d.starts_with("/usr/local"))
            .collect();
        let found = scan(&source, home.path(), finder, &search);
        assert_eq!(found.found, Some((cargo.clone(), Existing::Cargo)));
        // Our own link elsewhere is what the page reports.
        let ours = home.path().join(".local/bin/deadbolt");
        install(&source, &ours).unwrap();
        let found = scan(&source, home.path(), finder, &search);
        assert!(found.installed());
        assert_eq!(found.destination, ours);
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_directories_count_as_empty() {
        let home = tempfile::tempdir().unwrap();
        let source = helper(home.path(), "Deadbolt.app");
        let locked = home.path().join("locked");
        fs::create_dir(&locked).unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        let found = scan(
            &source,
            home.path(),
            locked.as_os_str(),
            std::slice::from_ref(&locked),
        );
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(found.found, None);
        assert_eq!(found.destination, home.path().join(".local/bin/deadbolt"));
        assert!(!found.manual);
    }

    #[test]
    fn shell_paths_are_quoted() {
        assert_eq!(
            quote(Path::new("/Sam's Mac/Deadbolt.app")),
            "'/Sam'\\''s Mac/Deadbolt.app'"
        );
    }

    #[cfg(unix)]
    #[test]
    fn cargo_and_foreign_symlinks_are_identified_without_replacing_them() {
        let dir = tempfile::tempdir().unwrap();
        let cargo = dir.path().join(".cargo/bin/deadbolt");
        fs::create_dir_all(cargo.parent().unwrap()).unwrap();
        fs::write(&cargo, "cargo").unwrap();
        let source = dir.path().join("bundle/deadbolt");
        assert_eq!(existing(&cargo, &source).unwrap(), Some(Existing::Cargo));
        let link = dir.path().join("deadbolt");
        symlink("some-other-app", &link).unwrap();
        assert_eq!(existing(&link, &source).unwrap(), Some(Existing::Other));
    }

    #[test]
    fn the_offer_is_answered_once_but_the_fixture_never_touches_disk() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("config/app-command-offered");
        let mut state = Installer::fixture();
        assert!(state.offering());
        state.dismiss();
        assert!(!state.offering());
        assert!(!marker.exists());
        state.marker = Some(marker.clone());
        state.offered = false;
        state.show();
        assert!(state.offered, "opening the page answers the offer");
        assert!(!state.offering());
        assert_eq!(fs::read_to_string(&marker).unwrap(), "1\n");
    }

    #[cfg(unix)]
    #[test]
    fn stale_scan_outcomes_do_not_clobber_newer_install_state() {
        let home = tempfile::tempdir().unwrap();
        let source = helper(home.path(), "Deadbolt.app");
        let marker = home.path().join("app-command-offered");
        let inbox = Inbox::new();
        let post = inbox.poster();
        let destination = home.path().join(".local/bin/deadbolt");
        let mut state = Installer {
            offered: false,
            source,
            scan: None,
            busy: true,
            error: None,
            copied: None,
            installed_at: None,
            seq: 2,
            marker: Some(marker),
            live: Some(Live {
                home: home.path().into(),
                path: OsString::new(),
                search: Vec::new(),
                inbox,
            }),
        };
        post.send(Outcome {
            seq: 1,
            scan: Scan {
                destination: destination.clone(),
                on_path: true,
                found: None,
                manual: false,
            },
            error: None,
            installing: false,
        });
        assert!(!state.poll(0.0));
        assert!(state.busy && state.scan.is_none());

        post.send(Outcome {
            seq: 2,
            scan: Scan {
                destination: destination.clone(),
                on_path: true,
                found: Some((destination, Existing::Ours)),
                manual: false,
            },
            error: None,
            installing: true,
        });
        assert!(state.poll(0.0));
        assert!(!state.busy && state.installed());
    }

    #[cfg(unix)]
    #[test]
    fn source_for_exe_canonicalizes_symlinks_before_checking_bundle() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("bin/deadbolt-ui");
        fs::create_dir_all(outside.parent().unwrap()).unwrap();
        fs::write(&outside, b"").unwrap();

        // A symlink shaped like a macOS app bundle pointing outside must NOT be treated as bundled.
        let fake_exe = dir.path().join("Fake.app/Contents/MacOS/Deadbolt");
        let fake_helper = dir.path().join("Fake.app/Contents/Helpers/deadbolt");
        fs::create_dir_all(fake_exe.parent().unwrap()).unwrap();
        fs::create_dir_all(fake_helper.parent().unwrap()).unwrap();
        fs::write(&fake_helper, b"").unwrap();
        symlink(&outside, &fake_exe).unwrap();
        assert_eq!(source_for_exe(fake_exe), None);

        // A symlink outside pointing into a real bundle resolves to the real bundle's helper.
        let real_exe = dir.path().join("Real.app/Contents/MacOS/Deadbolt");
        let real_helper = dir.path().join("Real.app/Contents/Helpers/deadbolt");
        fs::create_dir_all(real_exe.parent().unwrap()).unwrap();
        fs::create_dir_all(real_helper.parent().unwrap()).unwrap();
        fs::write(&real_exe, b"").unwrap();
        fs::write(&real_helper, b"").unwrap();
        let alias = dir.path().join("deadbolt-ui-link");
        symlink(&real_exe, &alias).unwrap();
        assert_eq!(
            source_for_exe(alias),
            Some(fs::canonicalize(&real_helper).unwrap())
        );
    }

    #[cfg(unix)]
    #[test]
    fn install_replaces_moved_link_with_unique_temp_name_without_touching_pid_file() {
        let dir = tempfile::tempdir().unwrap();
        let old = helper(dir.path(), "Old/Deadbolt.app");
        let new = helper(dir.path(), "New/Deadbolt.app");
        let bin = dir.path().join("bin");
        fs::create_dir_all(&bin).unwrap();
        let destination = bin.join("deadbolt");
        symlink(&old, &destination).unwrap();

        // Pre-plant the old predictable temp path `.deadbolt-<pid>`: atomic
        // replacement must use a unique nonce and leave it untouched.
        let predictable = bin.join(format!(".deadbolt-{}", std::process::id()));
        fs::write(&predictable, b"keep-me").unwrap();

        install(&new, &destination).unwrap();
        assert_eq!(fs::read_link(&destination).unwrap(), new);
        assert_eq!(fs::read(&predictable).unwrap(), b"keep-me");
    }
}
