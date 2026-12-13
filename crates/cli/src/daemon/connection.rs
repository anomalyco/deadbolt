//! One control connection: the request line, the conversation events and
//! answers go over, and the handler that turns a request into a reply.

use std::sync::Arc;

use anyhow::{Result, bail};

use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio::sync::{mpsc, watch};

#[cfg(unix)]
pub(super) type Stream = UnixStream;
#[cfg(unix)]
pub(crate) type WriteHalf = tokio::net::unix::OwnedWriteHalf;
#[cfg(windows)]
pub(super) type Stream = tokio::net::windows::named_pipe::NamedPipeServer;
#[cfg(windows)]
pub(crate) type WriteHalf = tokio::io::WriteHalf<Stream>;
use zeroize::Zeroizing;

use super::{AbortOnDrop, Daemon, ErrorCode, IO_TIMEOUT, fail, macos_autofill};
use crate::client::{DaemonError, protocol};
use crate::protocol::{Answer, Command, Event, Message, Reply, Request};

/// What a request in another protocol is told. `ours` is this daemon's and
/// `theirs` the caller's; which is older decides what has to move. An older
/// daemon is stopped and started again, which is what `deadbolt debug daemon
/// stop` is for. An older client is the one that has to update or restart
/// instead — a `deadbolt mcp` or an app left running across `deadbolt
/// update` — and stopping the daemon only strands it while it locks the
/// vaults the newer daemon serves.
fn protocol_mismatch(ours: u32, theirs: u32) -> String {
    debug_assert_ne!(ours, theirs);
    if theirs < ours {
        // The browser host cuts a detail at 200 characters
        // (`browser/host/protocol.rs`), so this stays short enough to keep
        // its point.
        format!(
            "the daemon speaks protocol {ours}, not {theirs}: update or restart this client — for `deadbolt mcp`, restart the MCP server; for Deadbolt.app, reopen it"
        )
    } else {
        format!("the daemon speaks protocol {ours}, not {theirs}; run `deadbolt debug daemon stop`")
    }
}

/// Limit each line before buffering it, preserving buffered answers for the next read.
pub(super) async fn request_line(
    read: &mut (impl AsyncBufRead + Unpin),
    max: usize,
) -> Result<Option<Zeroizing<String>>> {
    // Requests carry passphrases and whole exports: the line grows in a
    // buffer that is wiped, also when it is outgrown. Past `max` (plus a
    // `\r`) it stops growing and the rest of the line is skipped.
    let mut line = Zeroizing::new(Vec::new());
    let mut read_any = false;
    let mut too_large = false;
    loop {
        let bytes = read.fill_buf().await?;
        if bytes.is_empty() {
            break;
        }
        read_any = true;
        let newline = bytes.iter().position(|b| *b == b'\n');
        let end = newline.unwrap_or(bytes.len());
        if !too_large && line.len() + end > max + 1 {
            too_large = true;
            line = Zeroizing::new(Vec::new());
        }
        if !too_large {
            deadbolt_client::append(&mut line, &bytes[..end], max + 1);
        }
        read.consume(newline.map_or(end, |i| i + 1));
        if newline.is_some() {
            break;
        }
    }
    if !read_any {
        return Ok(None);
    }
    if line.ends_with(b"\r") {
        line.pop();
    }
    if too_large || line.len() > max {
        return Err(fail(ErrorCode::Failed, "request too large"));
    }
    match String::from_utf8(std::mem::take(&mut *line)) {
        Ok(line) => Ok(Some(Zeroizing::new(line))),
        Err(error) => {
            drop(Zeroizing::new(error.into_bytes()));
            Err(fail(ErrorCode::Failed, "invalid request: not UTF-8"))
        }
    }
}

/// Why a request isn't valid, by position only: serde's messages can
/// quote the values in it.
pub(super) fn invalid_request(error: &serde_json::Error) -> anyhow::Error {
    let what = match error.classify() {
        serde_json::error::Category::Io => "unreadable",
        serde_json::error::Category::Syntax => "not valid JSON",
        serde_json::error::Category::Data => "not a request this daemon knows",
        serde_json::error::Category::Eof => "cut short",
    };
    fail(
        ErrorCode::Failed,
        format!(
            "invalid request: {what} (line {} column {})",
            error.line(),
            error.column()
        ),
    )
}

/// One control connection: sends events and reads answers.
pub struct Conversation {
    pub(crate) write: tokio::sync::Mutex<WriteHalf>,
    pub(crate) answers: tokio::sync::Mutex<mpsc::Receiver<Answer>>,
    pub(crate) closed: watch::Receiver<bool>,
}

impl Conversation {
    pub(super) async fn send(&self, message: &Message) -> Result<()> {
        // Replies carry secrets.
        let body = deadbolt_client::encode_json(b"", message, b"\n")?;
        tokio::time::timeout(IO_TIMEOUT, async {
            self.write.lock().await.write_all(&body).await
        })
        .await??;
        Ok(())
    }

    pub async fn event(&self, event: Event) -> Result<()> {
        self.send(&Message::Event { event }).await
    }

    /// Sends an event and waits for the client's answer; `None` if it hangs up.
    pub async fn ask(&self, event: Event) -> Option<Answer> {
        self.event(event).await.ok()?;
        self.answers.lock().await.recv().await
    }

    /// Resolves once the client hangs up.
    pub async fn closed(&self) {
        let mut closed = self.closed.clone();
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a dropped sender also means the connection closed"
        )]
        let _ = closed.wait_for(|closed| *closed).await;
    }
}

impl Daemon {
    pub(super) async fn handle(self: Arc<Self>, stream: Stream, max_line: usize) -> Result<()> {
        self.handle_on(stream, max_line, macos_autofill::SocketKind::Control)
            .await
    }

    pub(super) async fn handle_on(
        self: Arc<Self>,
        stream: Stream,
        max_line: usize,
        socket: macos_autofill::SocketKind,
    ) -> Result<()> {
        #[cfg(unix)]
        let (peer, mut read, write) = {
            // The socket's directory keeps other users out; this holds even if
            // it didn't. (macOS keeps a peer's uid, but not its audit token, once
            // it hangs up.)
            match deadbolt_client::peer::uid(&stream) {
                Ok(uid) if uid == rustix::process::getuid().as_raw() => {}
                Ok(uid) => bail!("refused a connection from uid {uid}: not this user"),
                Err(error) => bail!("refused a connection: reading its credentials: {error}"),
            }
            let peer = deadbolt_client::peer::Peer::of(&stream);
            let (read, write) = stream.into_split();
            (peer, BufReader::new(read), write)
        };
        #[cfg(windows)]
        let (peer, mut read, write) = {
            use std::os::windows::io::AsHandle;
            let peer_handle = stream
                .as_handle()
                .try_clone_to_owned()
                .map_err(|error| anyhow::anyhow!("cloning pipe handle: {error}"))?;
            let (read, write) = tokio::io::split(stream);
            let mut read = BufReader::new(read);
            // Win32 requires reading at least one byte from a Named Pipe before
            // `ImpersonateNamedPipeClient` succeeds. Peek via `fill_buf` so we
            // authenticate Medium+ IL and exact `TokenUser` SID before parsing
            // any request or reading further bytes.
            let peek = tokio::time::timeout(IO_TIMEOUT, read.fill_buf()).await??;
            if peek.is_empty() {
                return Ok(());
            }
            let peer = match deadbolt_client::peer::Peer::of_client(&peer_handle) {
                Ok(peer) if peer.is_same_user() => Ok(peer),
                Ok(peer) => bail!("refused a connection from pid {}: not this user", peer.pid),
                Err(error) => bail!("refused a connection: reading its credentials: {error}"),
            };
            drop(peer_handle);
            (peer, read, write)
        };
        let request =
            match tokio::time::timeout(IO_TIMEOUT, request_line(&mut read, max_line)).await? {
                Ok(Some(line)) => {
                    serde_json::from_str::<Request>(&line).map_err(|e| invalid_request(&e))
                }
                Ok(None) => return Ok(()),
                Err(error) => Err(error),
            };
        let (answers_tx, answers) = mpsc::channel(4);
        let (closed_tx, closed) = watch::channel(false);
        let _reader = AbortOnDrop(tokio::spawn(async move {
            while let Ok(Some(line)) = request_line(&mut read, max_line).await {
                let Ok(answer) = serde_json::from_str::<Answer>(&line) else {
                    break;
                };
                if answers_tx.send(answer).await.is_err() {
                    break;
                }
            }
            closed_tx.send_replace(true);
        }));
        let conversation = Conversation {
            write: tokio::sync::Mutex::new(write),
            answers: tokio::sync::Mutex::new(answers),
            closed,
        };
        let mut stop = false;
        // The protocol first, then (in `answer`) the socket's access rules,
        // and only then a run's screen: a request either of them refuses
        // never reaches a run's capability, so it can't use one up.
        let result = match request {
            Err(error) => Err(error),
            Ok(request)
                if request.v != protocol()
                    && !matches!(request.command, Command::Status | Command::Stop) =>
            {
                Err(fail(
                    ErrorCode::Version,
                    protocol_mismatch(protocol(), request.v),
                ))
            }
            Ok(Request {
                command: Command::Watch { app },
                ..
            }) if socket == macos_autofill::SocketKind::Control => {
                let kernel = peer.as_ref().ok().copied();
                let daemon = self.clone();
                let caller = tokio::task::spawn_blocking(move || daemon.callers.identify(peer))
                    .await
                    .unwrap_or_else(|_| super::caller::nobody());
                let screened =
                    match macos_autofill::check_access(socket, &caller, &Command::Watch { app }) {
                        Err(error) => Some(Err(error)),
                        Ok(()) => self.screen(kernel.as_ref(), &Command::Watch { app }),
                    };
                match screened {
                    Some(screened) => screened,
                    None => {
                        let is_app = app && super::ask::may_decide_ask(&caller);
                        return self
                            .watch(&conversation, self.watchers.subscribe(is_app))
                            .await;
                    }
                }
            }
            Ok(Request {
                command: Command::BrowserWatch,
                profile,
                ..
            }) if socket == macos_autofill::SocketKind::Control => {
                let kernel = peer.as_ref().ok().copied();
                let daemon = self.clone();
                let caller = tokio::task::spawn_blocking(move || daemon.callers.identify(peer))
                    .await
                    .unwrap_or_else(|_| super::caller::nobody());
                let screened =
                    match macos_autofill::check_access(socket, &caller, &Command::BrowserWatch) {
                        Err(error) => Some(Err(error)),
                        Ok(()) => self.screen(kernel.as_ref(), &Command::BrowserWatch),
                    };
                let watching = match screened {
                    Some(screened) => Err(screened),
                    None => self.browser_watcher(&caller, profile.as_ref()).map_err(Err),
                };
                match watching {
                    Ok(profile) => {
                        return self
                            .watch(&conversation, self.watchers.subscribe_browser(profile))
                            .await;
                    }
                    Err(screened) => screened,
                }
            }
            Ok(request) => {
                let asked_stop = matches!(request.command, Command::Stop);
                let (result, entry) = self
                    .clone()
                    .answer(socket, peer, request, &conversation)
                    .await;
                // Recorded before the reply goes: a client that never
                // reads it, or the daemon stopping, can't lose the entry.
                if let Some(entry) = entry {
                    self.record(entry);
                }
                stop = asked_stop && result.is_ok();
                result
            }
        };
        let delivered_kits =
            matches!(&result, Ok(Reply::Unlocked { migrated }) if !migrated.is_empty());
        let message = match result {
            Ok(reply) => Message::Ok { reply },
            Err(error) => {
                // The same classifier names the failure in the span and
                // the log line (`commands::error_code`).
                let code = super::commands::reply_code(&error);
                let message = match error.downcast::<DaemonError>() {
                    Ok(error) => error.message,
                    Err(error) => format!("{error:#}"),
                };
                Message::Error { code, message }
            }
        };
        let sent = async {
            conversation.send(&message).await?;
            // macOS reports ENOTCONN closing this half when the client read
            // the reply and hung up first: the reply did go, so it isn't a
            // failed delivery. Anything else still is.
            match conversation.write.lock().await.shutdown().await {
                Err(error) if error.kind() == std::io::ErrorKind::NotConnected => {}
                closed => closed?,
            }
            Ok(())
        }
        .await;
        if delivered_kits && sent.is_err() {
            self.lock().await;
        }
        if sent.is_ok() && delivered_kits {
            self.with(|s| {
                super::session::set_json(
                    s.store(),
                    super::upgrade::PENDING_KITS,
                    &Vec::<crate::protocol::MigratedVault>::new(),
                )
            })?;
        }
        if stop {
            self.shutdown.notify_one();
        }
        sent
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The daemon is newer than the caller, as right after `deadbolt update`
    /// leaves a `deadbolt mcp` running: the client is what has to restart,
    /// and telling the person to stop the daemon strands that client while it
    /// locks the vaults the newer daemon serves.
    #[test]
    fn a_client_older_than_the_daemon_is_told_to_restart_itself() {
        let message = protocol_mismatch(protocol(), protocol() - 1);
        assert!(
            message.contains(&format!("protocol {}, not {}", protocol(), protocol() - 1)),
            "{message}"
        );
        assert!(message.contains("restart the MCP server"), "{message}");
        assert!(!message.contains("debug daemon stop"), "{message}");
        // The browser host cuts its detail at 200 characters.
        assert!(message.chars().count() <= 200, "{message}");
    }

    /// The daemon is older than the caller: it is the daemon that restarts.
    #[test]
    fn a_daemon_older_than_the_client_is_told_to_stop() {
        let message = protocol_mismatch(protocol(), protocol() + 1);
        assert!(
            message.contains(&format!("protocol {}, not {}", protocol(), protocol() + 1)),
            "{message}"
        );
        assert!(message.contains("deadbolt debug daemon stop"), "{message}");
        assert!(!message.contains("restart"), "{message}");
    }
}
