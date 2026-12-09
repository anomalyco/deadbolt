//! Approving a device into the vault (`Command::Pair`), on its own thread
//! beside the app's request worker: the daemon looks for the new device for
//! up to minutes, and the rest of the app keeps answering meanwhile.
//! Cancelling hangs up, which stops the daemon's search.

use std::thread::JoinHandle;

use deadbolt_client::{Launch, Paths};
use deadbolt_proto::daemon::{Command, DeviceInfo, Reply};
use rune::Waker;
use tokio::sync::oneshot;

use crate::daemon::Failure;
use crate::worker::{Inbox, Poster};

/// The approval asked for as `seq`: the device added, or why not.
pub struct Approved {
    pub seq: u64,
    pub result: Result<DeviceInfo, Failure>,
}

pub struct Worker {
    daemon: Option<(Paths, Launch)>,
    inbox: Inbox<Approved>,
    cancel: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl Worker {
    pub fn new(paths: Paths, launch: Launch) -> Self {
        Self {
            daemon: Some((paths, launch)),
            ..Self::offline()
        }
    }

    /// No daemon: approvals go nowhere, for scenes and tests.
    pub fn offline() -> Self {
        Self {
            daemon: None,
            inbox: Inbox::new(),
            cancel: None,
            thread: None,
        }
    }

    pub fn set_waker(&self, waker: Waker) {
        self.inbox.set_waker(waker);
    }

    pub(crate) fn drain(&mut self) -> Vec<Approved> {
        self.inbox.drain()
    }

    /// Approves the device showing `code` into the default vault.
    pub(crate) fn approve(&mut self, seq: u64, code: String) {
        self.cancel();
        let Some((paths, launch)) = self.daemon.clone() else {
            return;
        };
        if let Some(previous) = self.thread.take() {
            previous.join().ok();
        }
        let (cancel, cancelled) = oneshot::channel();
        self.cancel = Some(cancel);
        let post = self.inbox.poster();
        let spawned = post
            .clone()
            .spawn("deadbolt-approve", move |post: Poster<Approved>| {
                let result = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime.block_on(run(&paths, &launch, code, cancelled)),
                    Err(error) => Err(Failure::new(format!(
                        "starting the request thread: {error}"
                    ))),
                };
                post.send(Approved { seq, result });
            });
        match spawned {
            Ok(thread) => self.thread = Some(thread),
            Err(error) => post.send(Approved {
                seq,
                result: Err(Failure::new(format!(
                    "starting the request thread: {error}"
                ))),
            }),
        }
    }

    pub(crate) fn cancel(&mut self) {
        if let Some(cancel) = self.cancel.take() {
            cancel.send(()).ok();
        }
    }
}

async fn run(
    paths: &Paths,
    launch: &Launch,
    code: String,
    cancelled: oneshot::Receiver<()>,
) -> Result<DeviceInfo, Failure> {
    deadbolt_client::ensure_running(paths, launch).await?;
    let command = Command::Pair { code, vault: None };
    tokio::select! {
        biased;
        _ = cancelled => Err(Failure::new("cancelled")),
        reply = deadbolt_client::simple(paths, command) => match reply? {
            Reply::Device { device, .. } => Ok(device),
            _ => Err(Failure::new("unexpected reply from the daemon")),
        },
    }
}
