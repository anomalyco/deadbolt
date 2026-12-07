//! Daemon status handshake and change-stream watcher for the native messaging host.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use zeroize::Zeroizing;

use deadbolt_proto::browser::{CAPABILITIES, Change, HostStatus, PROTOCOL};

use super::protocol::{Body, Envelope, InFlight, encode};
use crate::client;
use crate::paths::Paths;
use crate::protocol::{Change as DaemonChange, ErrorCode};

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
/// Also whether a daemon answered.
pub(super) async fn hello(paths: &Paths) -> (Body, bool) {
    let mut touch_id_ready = false;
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
        Ok(_) => (HostStatus::Ready, None),
        Err(error) => (HostStatus::Unavailable, Some(format!("{error:#}"))),
    };
    let body = Body::Hello {
        protocol: PROTOCOL,
        version: client::version(),
        status,
        detail,
        capabilities: CAPABILITIES.map(String::from).to_vec(),
        touch_id_ready,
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
async fn extension_versions(config: PathBuf, seen: Option<String>, poll: Duration) -> String {
    let mut ticker = tokio::time::interval(poll);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // The first tick is immediate: the version at start is the baseline.
    ticker.tick().await;
    loop {
        ticker.tick().await;
        let now = crate::update::registered_extension_version(&config);
        if let Some(version) = now
            && Some(&version) != seen.as_ref()
        {
            // The caller arms the next look with this as its baseline.
            return version;
        }
    }
}

/// This host's own program file, as it was when the host started. An update
/// puts a new file where it was (a rename, so a new inode), and the browser
/// only runs the new one once this host has gone: leaving is how an old host
/// hands an open browser over to it.
pub(super) struct Binary {
    path: PathBuf,
    started: Option<(u64, u64)>,
}

impl Binary {
    /// The program this process runs.
    pub(super) fn current() -> Self {
        // Nowhere to look is never replaced.
        std::env::current_exe().map_or(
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

/// The file at `path`, links followed: its device and inode.
fn identity(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let file = std::fs::metadata(path).ok()?;
    Some((file.dev(), file.ino()))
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

/// Whether the daemon refused the watch because it speaks another protocol.
fn another_protocol(error: &deadbolt_client::Error) -> bool {
    error.code() == Some(ErrorCode::Version)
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
/// A daemon of another protocol refuses the watch. That is said once, as a
/// `started`, each time one is found: the browser's hello then gets the real
/// answer (`unavailable`, naming the daemon) instead of sitting on what the
/// daemon before it said. And whenever no daemon is being watched, `binary`
/// is looked at: an update replaced this host's program, so the watch ends
/// with [`End::Replaced`] once `in_flight` is idle.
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
    let mut extension = Box::pin(extension_versions(
        paths.config.clone(),
        crate::update::registered_extension_version(&paths.config),
        versions,
    ));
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
    loop {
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
                        Err(error) if !watching && another_protocol(&error) => {
                            if !std::mem::replace(&mut refused, true) && !binary.replaced() {
                                // The daemon that answers when one of this
                                // protocol comes back is news too.
                                *announce.lock().await = true;
                                if !push(Change::Started).await {
                                    return End::Gone;
                                }
                            }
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
            Err(_) => {}
        }
        if binary.replaced() {
            // Never from under a ceremony or a request: Touch ID may be up.
            while !in_flight.idle() {
                tokio::time::sleep(reconnect).await;
            }
            return End::Replaced;
        }
        tokio::select! {
            () = tokio::time::sleep(reconnect) => {}
            version = extension.as_mut() => new_extension!(version),
        }
    }
}
