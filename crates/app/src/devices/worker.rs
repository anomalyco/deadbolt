//! Adding a device (`Command::DeviceAdd`), on its own thread beside the
//! app's request worker: the conversation stays open until a device joins or
//! the sheet closes, while the rest of the app keeps answering. Hanging up
//! ends the code and the QR invite with it.

use std::thread::JoinHandle;

use deadbolt_client::{Launch, Paths};
use deadbolt_proto::daemon::{Command, DeviceInfo, Event, QrPairMode, Reply};
use rune::Waker;
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use crate::daemon::Failure;
use crate::worker::{Inbox, Poster};

/// What the add asked for as `seq` brought.
pub enum Progress {
    /// The code to type on the new device, working until `expires_unix`.
    Code {
        seq: u64,
        code: Zeroizing<String>,
        expires_unix: u64,
    },
    /// The `dbjoin1:` invite a phone scans.
    Qr { seq: u64, uri: Zeroizing<String> },
    /// The device that joined, or why none did.
    Added {
        seq: u64,
        result: Result<DeviceInfo, Failure>,
    },
}

pub struct Worker {
    daemon: Option<(Paths, Launch)>,
    inbox: Inbox<Progress>,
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

    /// No daemon: adds go nowhere, for scenes and tests.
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

    pub(crate) fn drain(&mut self) -> Vec<Progress> {
        self.inbox.drain()
    }

    /// Shows a code for `vault` (the default with `None`) and waits for a
    /// device to use it.
    pub(crate) fn add(&mut self, seq: u64, vault: Option<String>) {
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
        let spawned = post.clone().spawn("deadbolt-device-add", move |post| {
            let result = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime.block_on(run(&paths, &launch, seq, vault, cancelled, &post)),
                Err(error) => Err(Failure::new(format!(
                    "starting the request thread: {error}"
                ))),
            };
            post.send(Progress::Added { seq, result });
        });
        match spawned {
            Ok(thread) => self.thread = Some(thread),
            Err(error) => post.send(Progress::Added {
                seq,
                result: Err(Failure::new(format!(
                    "starting the request thread: {error}"
                ))),
            }),
        }
    }

    /// Hangs up: the code stops working.
    pub(crate) fn cancel(&mut self) {
        if let Some(cancel) = self.cancel.take() {
            cancel.send(()).ok();
        }
    }

    /// Cancels, then waits for the thread to end (the window is closing).
    pub(crate) fn stop(&mut self) {
        self.cancel();
        if let Some(thread) = self.thread.take() {
            thread.join().ok();
        }
    }
}

async fn run(
    paths: &Paths,
    launch: &Launch,
    seq: u64,
    vault: Option<String>,
    cancelled: oneshot::Receiver<()>,
    post: &Poster<Progress>,
) -> Result<DeviceInfo, Failure> {
    deadbolt_client::ensure_running(paths, launch).await?;
    let command = Command::DeviceAdd {
        vault,
        mode: QrPairMode::Auto,
    };
    let call = deadbolt_client::call(paths, command, |event| {
        match event {
            Event::Code { code, expires_unix } => post.send(Progress::Code {
                seq,
                code: Zeroizing::new(code),
                expires_unix,
            }),
            Event::QrReady(ready) => post.send(Progress::Qr {
                seq,
                uri: Zeroizing::new(ready.uri.expose().to_owned()),
            }),
            _ => {}
        }
        Ok::<_, std::convert::Infallible>(None)
    });
    tokio::select! {
        biased;
        _ = cancelled => Err(Failure::new("cancelled")),
        reply = call => match reply? {
            Reply::Device { device, .. } => Ok(device),
            _ => Err(Failure::new("unexpected reply from the daemon")),
        },
    }
}
