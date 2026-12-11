//! Daemon status handshake and change-stream watcher for the native messaging host.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use tokio::sync::mpsc;
use zeroize::Zeroizing;

use deadbolt_proto::browser::{CAPABILITIES, Change, HostStatus, PROTOCOL};

use super::protocol::{Body, Envelope, InFlight, encode};
use crate::client;
use crate::paths::Paths;
use crate::protocol::{Change as DaemonChange, Command, ErrorCode, Reply};

/// How often to look for a daemon to watch while none runs.
pub(super) const RECONNECT: Duration = Duration::from_secs(2);

/// How often the watch rereads the registered extension's manifest:
/// `deadbolt update` may replace the directory while this host stays up,
/// whatever became of its daemon, and an open browser hears of the new
/// version as a `started` (see [`extension_versions`]).
pub(super) const EXTENSION_POLL: Duration = Duration::from_secs(5);

/// Whether the watcher must say `started` when it next finds a daemon.
/// The lock is held across a `hello` that may start one, so the watcher
/// reads its answer only once hello knows it.
pub(super) struct Announce(tokio::sync::Mutex<bool>);

impl Announce {
    pub(super) fn new(announced: bool) -> Self {
        Self(tokio::sync::Mutex::new(announced))
    }

    /// Locks the state: a caller may hold it across a `hello`.
    pub(super) async fn lock(&self) -> tokio::sync::MutexGuard<'_, bool> {
        self.0.lock().await
    }
}

/// Starts the daemon if none runs, never unlocking it.
/// Also whether a daemon answered. `profile`: the extension's hello carried
/// its profile, which the host now sends with every request; unlocked, an
/// unenrolled one hears `locked` with `enroll`, so its menu offers to
/// connect it. One that doesn't name one hears `unavailable`: the host
/// serves it nothing from the vault.
pub(super) async fn hello(paths: &Paths, profile: bool) -> (Body, bool) {
    let mut touch_id_ready = false;
    let mut enroll = false;
    let (status, detail) = match client::ensure_running(paths).await {
        Ok(status) if !status.initialized => (
            HostStatus::NotSetUp,
            Some("Set up Deadbolt to fill passwords: run `deadbolt init`".to_string()),
        ),
        Ok(status) if !status.unlocked => {
            touch_id_ready = status.quick_unlock_ready || status.touch_id_ready;
            (
                HostStatus::Locked,
                Some("Unlock Deadbolt to fill passwords".to_string()),
            )
        }
        // The host serves nothing from the vault to an extension that
        // doesn't name its profile.
        Ok(_) if !profile => (
            HostStatus::Unavailable,
            Some("Update Deadbolt's browser extension: this one doesn't say which browser profile it is".into()),
        ),
        Ok(status) => match client::simple(paths, Command::BrowserProfile).await {
            Ok(Reply::BrowserProfile { enrolled: true }) => (HostStatus::Ready, None),
            Ok(Reply::BrowserProfile { enrolled: false }) => {
                enroll = true;
                // What `browser-enroll` asks with: Touch ID once its slot is good.
                touch_id_ready = status.touch_id_ready;
                (
                    HostStatus::Locked,
                    Some("Connect this browser to Deadbolt to fill passwords".into()),
                )
            }
            // Locked between the two: say so, as the status would have.
            Err(error) if error.code() == Some(ErrorCode::Locked) => (
                HostStatus::Locked,
                Some("Unlock Deadbolt to fill passwords".to_string()),
            ),
            Ok(_) => (HostStatus::Unavailable, Some("unexpected reply from the daemon".into())),
            Err(error) => (HostStatus::Unavailable, Some(format!("{error:#}"))),
        },
        Err(error) => (HostStatus::Unavailable, Some(format!("{error:#}"))),
    };
    let body = Body::Hello {
        protocol: PROTOCOL,
        version: client::version(),
        status,
        detail,
        capabilities: CAPABILITIES.map(String::from).to_vec(),
        touch_id_ready,
        enroll,
        // Read-only, and None unless an unpacked copy is registered with a
        // readable manifest: a Chrome Web Store install ignores it.
        extension_version: crate::update::registered_extension_version(&paths.config),
    };
    (body, status != HostStatus::Unavailable)
}

/// The registered extension's manifest version whenever it changes, checked
/// every `poll`. `deadbolt update` replaces the directory before it
/// restarts the daemon, and the daemon it starts may be one this host can't
/// talk to; a package manager may replace the extension with nothing
/// restarting at all. Either way an open browser has to hear of it as a
/// `started` so it reloads onto the new files. None
/// (nothing registered, or a manifest half-written) says nothing; only a new
/// version is news.
///
/// `seen` is the version the browser already knows of. Each look reads
/// files, so it runs off the async workers.
async fn extension_versions(config: PathBuf, seen: Option<String>, poll: Duration) -> String {
    let mut unregistered = None;
    let look = async |unregistered: &mut Option<Stamp>| {
        let (config, was) = (config.clone(), *unregistered);
        let (version, now) = tokio::task::spawn_blocking(move || registered_version(&config, was))
            .await
            .unwrap_or((None, was));
        *unregistered = now;
        version
    };
    let mut ticker = tokio::time::interval(poll);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // The first tick is immediate: `seen` is the baseline.
    ticker.tick().await;
    loop {
        ticker.tick().await;
        if let Some(version) = look(&mut unregistered).await
            && Some(&version) != seen.as_ref()
        {
            // The caller arms the next look with this as its baseline.
            return version;
        }
    }
}

/// A config file as it was when read: when it was written and how long it is.
type Stamp = (SystemTime, u64);

fn stamp(config: &Path) -> Option<Stamp> {
    let file = std::fs::metadata(config).ok()?;
    Some((file.modified().ok()?, file.len()))
}

/// The registered extension's version, and the config's stamp if it
/// registers none. Most installs register none (the store's extension needs
/// no directory), and `unregistered` is that answer from the last look: the
/// same file isn't read and parsed again to learn it.
pub(super) fn registered_version(
    config: &Path,
    unregistered: Option<Stamp>,
) -> (Option<String>, Option<Stamp>) {
    let now = stamp(config);
    if now.is_some() && now == unregistered {
        return (None, unregistered);
    }
    let dirs = crate::update::registered_extension_dirs(config);
    if dirs.is_empty() {
        return (None, now);
    }
    (crate::update::extension_version_in(&dirs), None)
}

/// This host's own program file, as it was when the host started. An update
/// puts a new file where it was (a rename, so a new inode), and the browser
/// only runs the new one once this host has gone: leaving is how an old host
/// hands an open browser over to it.
pub(super) struct Binary {
    path: PathBuf,
    started: Option<FileIdentity>,
}

impl Binary {
    /// The program this process runs, by the path the browser started it
    /// from.
    pub(super) fn current() -> Self {
        // Nowhere to look is never replaced.
        program(std::env::args_os().next(), std::env::current_exe().ok()).map_or(
            Self {
                path: PathBuf::new(),
                started: None,
            },
            Self::at,
        )
    }

    pub(super) fn at(path: PathBuf) -> Self {
        let started = identity(&path);
        Self { path, started }
    }

    /// Whether another file now stands where this host started from. A path
    /// with nothing at it (an update part-way through) isn't one yet: the
    /// browser would find no host to start.
    fn replaced(&self) -> bool {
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
pub(super) fn program(arg0: Option<OsString>, exe: Option<PathBuf>) -> Option<PathBuf> {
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

/// Why the watch ended.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum End {
    /// The browser hung up: nothing more can be pushed.
    Gone,
    /// This host's program was replaced and nothing waits on it: the host
    /// exits, and the browser starts the new one.
    Replaced,
}

/// Whether a daemon is there and this host can't watch it: it speaks another
/// protocol, or it isn't this host's own (another build's, which fails the
/// client's check before anything is sent).
pub(super) fn refusing(error: &deadbolt_client::Error) -> bool {
    error.code() == Some(ErrorCode::Version)
        || matches!(error, deadbolt_client::Error::UnverifiedDaemon(_))
}

/// Whether `binary` was replaced. If so the host is told it is leaving, once
/// nothing is under way: never from under a ceremony or a request, as Touch
/// ID may be up.
async fn replaced(binary: &Binary, in_flight: &InFlight) -> bool {
    if !binary.replaced() {
        return false;
    }
    in_flight.leave_when_idle().await;
    true
}

/// Pushes the daemon's changes. While no daemon runs it looks for one every
/// `reconnect`. A stream counts only once the daemon said it's watching: one
/// that hangs up first is no change. Says `started` on finding a daemon if
/// `announce` is set.
///
/// Every `versions` it reads the registered extension's manifest (see
/// [`extension_versions`]), with a daemon or without: a browser on the old
/// extension has to hear of the new one even when this host can't talk to
/// the daemon that came with it.
///
/// A daemon this host can't watch ([`refusing`]) is said once, as a
/// `started`, each time one is found: the browser's hello then gets the real
/// answer (`unavailable`, naming the daemon) instead of sitting on what the
/// daemon before it said. And `binary` is looked at before each look for a
/// daemon and after each one goes: an update replaced this host's program,
/// so the watch ends with [`End::Replaced`] once `in_flight` is idle, having
/// told the host it is leaving. Before, because an update that stops the
/// daemon, replaces the program and starts the daemon again would otherwise
/// hand this old host a daemon it can watch, and it would never go.
pub(super) async fn watch(
    paths: Paths,
    frames: mpsc::Sender<Zeroizing<Vec<u8>>>,
    announce: Arc<Announce>,
    reconnect: Duration,
    versions: Duration,
    binary: Binary,
    in_flight: InFlight,
) -> End {
    let push = |change: Change| {
        let frames = frames.clone();
        let paths = paths.clone();
        async move {
            // Whether Touch ID can unlock it now, for the menu's unlock row.
            // A status, never a hello: a daemon that's stopping (`locked`
            // comes just before `stopped`) mustn't be started again.
            let touch_id_ready = change == Change::Locked
                && client::status(&paths)
                    .await
                    .is_some_and(|s| !s.unlocked && (s.quick_unlock_ready || s.touch_id_ready));
            let envelope = Envelope {
                id: None,
                body: Body::Changed {
                    change,
                    touch_id_ready,
                },
            };
            match encode(&envelope) {
                Ok(frame) => frames.send(frame).await.is_ok(),
                Err(_) => false,
            }
        }
    };
    // The version as the watch starts is the baseline: read before anything
    // is pushed, off the async workers as every later look is.
    let config = paths.config.clone();
    let seen =
        tokio::task::spawn_blocking(move || crate::update::registered_extension_version(&config))
            .await
            .ok()
            .flatten();
    let mut extension = Box::pin(extension_versions(paths.config.clone(), seen, versions));
    // A new manifest in the registered directory: the same word a daemon
    // coming back gives, so the browser asks hello and reloads onto it.
    macro_rules! new_extension {
        ($version:expr) => {{
            extension.as_mut().set(extension_versions(
                paths.config.clone(),
                Some($version),
                versions,
            ));
            if !push(Change::Started).await {
                return End::Gone;
            }
        }};
    }
    // Whether the daemon found last refused the watch for its protocol: said
    // once per daemon found, not at every look.
    let mut refused = false;
    // Said once for the daemon found, and never by a host that is on its way
    // out: the new one says hello itself.
    macro_rules! refusal {
        () => {{
            if !std::mem::replace(&mut refused, true) && !binary.replaced() {
                // The daemon that answers when one this host can watch comes
                // back is news too.
                *announce.lock().await = true;
                if !push(Change::Started).await {
                    return End::Gone;
                }
            }
        }};
    }
    loop {
        if replaced(&binary, &in_flight).await {
            return End::Replaced;
        }
        match deadbolt_client::watch(&paths, false).await {
            Ok(mut stream) => {
                let mut watching = false;
                let mut stopped = false;
                loop {
                    let next = tokio::select! {
                        next = stream.next() => next,
                        version = extension.as_mut() => {
                            new_extension!(version);
                            continue;
                        }
                    };
                    match next {
                        Ok(Some(DaemonChange::Watching)) => {
                            watching = true;
                            refused = false;
                            // Taken under the lock: a hello in flight keeps the
                            // watcher from announcing a daemon it never started.
                            let announced = {
                                let mut armed = announce.lock().await;
                                std::mem::take(&mut *armed)
                            };
                            if announced && !push(Change::Started).await {
                                return End::Gone;
                            }
                        }
                        Ok(Some(change)) => {
                            stopped |= change == DaemonChange::Stopping;
                            if let Some(change) = Change::of(&change)
                                && !push(change).await
                            {
                                return End::Gone;
                            }
                        }
                        Err(error) if !watching && refusing(&error) => {
                            refusal!();
                            break;
                        }
                        Ok(None) | Err(_) => break,
                    }
                }
                if watching {
                    *announce.lock().await = true;
                    if !stopped && !push(Change::Stopped).await {
                        return End::Gone;
                    }
                }
            }
            // Nothing at the socket: the next daemon found is another one.
            Err(deadbolt_client::Error::Connect(..)) => refused = false,
            Err(error) if refusing(&error) => refusal!(),
            Err(_) => {}
        }
        if replaced(&binary, &in_flight).await {
            return End::Replaced;
        }
        tokio::select! {
            () = tokio::time::sleep(reconnect) => {}
            version = extension.as_mut() => new_extension!(version),
        }
    }
}
