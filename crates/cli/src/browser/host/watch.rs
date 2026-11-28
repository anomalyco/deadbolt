//! Daemon status handshake and change-stream watcher for the native messaging host.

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
            touch_id_ready = status.touch_id_ready;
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
    };
    (body, status != HostStatus::Unavailable)
}

/// Pushes the daemon's changes. While no daemon runs it looks for one every
/// `reconnect`. A stream counts only once the daemon said it's watching: one
/// that refuses or hangs up first (a daemon of another protocol) is no
/// change. Says `started` on finding a daemon if `announce` is set.
pub(super) async fn watch(
    paths: Paths,
    frames: mpsc::Sender<Zeroizing<Vec<u8>>>,
    announce: Arc<Announce>,
    reconnect: Duration,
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
                    .is_some_and(|s| !s.unlocked && s.touch_id_ready);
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
            loop {
                match stream.next().await {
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
