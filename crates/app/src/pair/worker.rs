//! Background streaming conversation for `Command::QrPair`.
//!
//! Runs on its own thread alongside the daemon request worker because a QR
//! pairing session holds its socket open for up to 5 minutes waiting on a scan
//! and human confirmation. Cancelling drops the socket immediately so the
//! daemon tears down the 1-shot LAN listener or deletes remote `.o`/`.j` blobs.

use std::convert::Infallible;
use std::thread::JoinHandle;

use deadbolt_client::{Launch, Paths};
use deadbolt_proto::daemon::{Answer, Command, DeviceInfo, Event, QrPairMode, Reply, VaultInfo};
use rune::Waker;
use tokio::sync::oneshot;

use crate::daemon::Failure;
use crate::view::qr::QrMatrix;
use crate::worker::{Inbox, Poster};

pub enum Progress {
    Ready {
        seq: u64,
        qr: QrMatrix,
        fingerprint: String,
        transport_label: String,
        listen_hint: String,
        vaults: Vec<String>,
        ttl_secs: u32,
    },
    Confirm {
        seq: u64,
        device_id: String,
        device_name: String,
        fingerprint: String,
        vaults: Vec<String>,
        decide: oneshot::Sender<bool>,
    },
    Finished {
        seq: u64,
        result: Result<(DeviceInfo, Vec<VaultInfo>), Failure>,
    },
}

pub struct Worker {
    daemon: Option<(Paths, Launch)>,
    mode: QrPairMode,
    inbox: Inbox<Progress>,
    cancel: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
    busy: bool,
}

impl Worker {
    pub fn new(paths: Paths, launch: Launch) -> Self {
        Self {
            daemon: Some((paths, launch)),
            ..Self::offline()
        }
    }

    pub fn offline() -> Self {
        Self {
            daemon: None,
            mode: QrPairMode::Auto,
            inbox: Inbox::new(),
            cancel: None,
            thread: None,
            busy: false,
        }
    }

    pub fn set_waker(&self, waker: Waker) {
        self.inbox.set_waker(waker);
    }

    pub fn set_mode(&mut self, mode: QrPairMode) {
        self.mode = mode;
    }

    pub(super) fn is_busy(&self) -> bool {
        self.busy
    }

    pub(super) fn drain(&mut self) -> Vec<Progress> {
        let out = self.inbox.drain();
        if out.iter().any(|p| matches!(p, Progress::Finished { .. })) {
            self.busy = false;
        }
        out
    }

    pub(super) fn start(&mut self, seq: u64, vaults: Vec<String>) {
        self.cancel();
        let Some((paths, launch)) = self.daemon.clone() else {
            return;
        };
        if let Some(prev) = self.thread.take() {
            prev.join().ok();
        }
        let (cancel_tx, cancel_rx) = oneshot::channel();
        self.cancel = Some(cancel_tx);
        self.busy = true;
        let mode = self.mode.clone();
        let post = self.inbox.poster();
        let spawned = post.clone().spawn("deadbolt-qr-pair", move |post| {
            let result = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt.block_on(run_pair(
                    &paths, &launch, vaults, mode, seq, cancel_rx, &post,
                )),
                Err(error) => Err(Failure::new(format!(
                    "starting pairing worker runtime: {error}"
                ))),
            };
            post.send(Progress::Finished { seq, result });
        });
        match spawned {
            Ok(thread) => self.thread = Some(thread),
            Err(error) => {
                self.busy = false;
                post.send(Progress::Finished {
                    seq,
                    result: Err(Failure::new(format!("starting pairing thread: {error}"))),
                });
            }
        }
    }

    pub fn cancel(&mut self) {
        self.busy = false;
        if let Some(cancel) = self.cancel.take() {
            cancel.send(()).ok();
        }
    }

    pub fn stop(&mut self) {
        self.cancel();
        if let Some(thread) = self.thread.take() {
            thread.join().ok();
        }
    }
}

async fn run_pair(
    paths: &Paths,
    launch: &Launch,
    vaults: Vec<String>,
    mode: QrPairMode,
    seq: u64,
    mut cancelled: oneshot::Receiver<()>,
    post: &Poster<Progress>,
) -> Result<(DeviceInfo, Vec<VaultInfo>), Failure> {
    let cancel_err = || Failure::new("cancelled");
    tokio::select! {
        biased;
        _ = &mut cancelled => return Err(cancel_err()),
        res = deadbolt_client::ensure_running(paths, launch) => { res?; }
    }

    let command = Command::QrPair {
        vaults,
        all: false,
        mode,
    };
    let qr_encode_err = std::cell::RefCell::new(None::<String>);

    let converse_fut = deadbolt_client::converse(paths, command, |event| {
        let post = post.clone();
        if let Event::QrReady(ref ready) = event
            && let Err(err) = QrMatrix::encode(ready.uri.expose())
        {
            *qr_encode_err.borrow_mut() = Some(err);
        }
        async move {
            match event {
                Event::QrReady(ready) => {
                    if let Ok(qr) = QrMatrix::encode(ready.uri.expose()) {
                        let now = crate::activity::now();
                        let ttl_secs = ready.expires_unix.saturating_sub(now).clamp(1, 3600) as u32;
                        post.send(Progress::Ready {
                            seq,
                            qr,
                            fingerprint: ready.fingerprint,
                            transport_label: ready.transport_label,
                            listen_hint: ready.listen_hint,
                            vaults: ready.vaults,
                            ttl_secs,
                        });
                    }
                    Ok::<_, Infallible>(None)
                }
                Event::QrConfirm(confirm) => {
                    let device_id = confirm.device_id;
                    let device_name = confirm.device_name;
                    let fingerprint = confirm.fingerprint;
                    let vaults = confirm.vaults;
                    let (tx, rx) = oneshot::channel();
                    post.send(Progress::Confirm {
                        seq,
                        device_id,
                        device_name,
                        fingerprint,
                        vaults,
                        decide: tx,
                    });
                    let approved = rx.await.unwrap_or(false);
                    Ok(Some(if approved {
                        Answer::yes()
                    } else {
                        Answer::no()
                    }))
                }
                Event::QrDone { .. } | Event::Code { .. } | Event::Joined { .. } => Ok(None),
            }
        }
    });

    let reply = tokio::select! {
        biased;
        _ = &mut cancelled => return Err(cancel_err()),
        res = converse_fut => {
            if let Some(err) = qr_encode_err.into_inner() {
                return Err(Failure::new(err));
            }
            res?
        }
    };

    match reply {
        Reply::QrPaired { device, vaults } => Ok((device, vaults)),
        _ => Err(Failure::new("unexpected reply from the daemon")),
    }
}
