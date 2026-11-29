//! Daemon status handshake and change-stream watcher for the native messaging host.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use zeroize::Zeroizing;

use deadbolt_proto::browser::{CAPABILITIES, Change, HostStatus, PROTOCOL};

use super::protocol::{Body, Envelope, encode};
use crate::client;
use crate::paths::Paths;
use crate::protocol::Change as DaemonChange;

/// How often to look for a daemon to watch while none runs.
pub(super) const RECONNECT: Duration = Duration::from_secs(2);

/// How often the watch rereads the registered extension's manifest:
/// `deadbolt update` may replace the directory while this host, and its
/// daemon, stay up, and an open browser hears of the new version as a
/// `started` (see [`extension_versions`]).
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
/// restarts the daemon, but a package manager may replace the extension
/// without this host, or its daemon, restarting at all: an open browser then
/// has to hear of it as a `started` so it reloads onto the new files. None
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

/// Pushes the daemon's changes. While no daemon runs it looks for one every
/// `reconnect`, and every `versions` it reads the registered extension's
/// manifest (see [`extension_versions`]). A stream counts only once the
/// daemon said it's watching: one that refuses or hangs up first (a daemon of
/// another protocol) is no change. Says `started` on finding a daemon if
/// `announce` is set.
pub(super) async fn watch(
    paths: Paths,
    frames: mpsc::Sender<Zeroizing<Vec<u8>>>,
    announce: Arc<Announce>,
    reconnect: Duration,
    versions: Duration,
) {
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
    loop {
        if let Ok(mut stream) = deadbolt_client::watch(&paths, false).await {
            let mut watching = false;
            let mut stopped = false;
            let mut extension = Box::pin(extension_versions(
                paths.config.clone(),
                crate::update::registered_extension_version(&paths.config),
                versions,
            ));
            loop {
                let next = tokio::select! {
                    next = stream.next() => next,
                    version = extension.as_mut(), if watching => {
                        // A new manifest in the registered directory: the same
                        // word a daemon coming back gives, so the browser asks
                        // hello and reloads onto it. Only once it's watching:
                        // before that there is no daemon of ours to reload onto.
                        extension.as_mut().set(extension_versions(
                            paths.config.clone(),
                            Some(version),
                            versions,
                        ));
                        if !push(Change::Started).await {
                            return;
                        }
                        continue;
                    }
                };
                match next {
                    Ok(Some(DaemonChange::Watching)) => {
                        watching = true;
                        // Taken under the lock: a hello in flight keeps the
                        // watcher from announcing a daemon it never started.
                        let announced = {
                            let mut armed = announce.lock().await;
                            std::mem::take(&mut *armed)
                        };
                        if announced && !push(Change::Started).await {
                            return;
                        }
                    }
                    Ok(Some(change)) => {
                        stopped |= change == DaemonChange::Stopping;
                        if let Some(change) = Change::of(&change)
                            && !push(change).await
                        {
                            return;
                        }
                    }
                    Ok(None) | Err(_) => break,
                }
            }
            if watching {
                *announce.lock().await = true;
                if !stopped && !push(Change::Stopped).await {
                    return;
                }
            }
        }
        tokio::time::sleep(reconnect).await;
    }
}
