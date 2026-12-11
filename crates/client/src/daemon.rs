//! Async client for the local Deadbolt daemon over its control socket (Unix
//! domain socket on Unix, Named Pipe on Windows).

use std::cmp::Ordering;
use std::fs;
#[cfg(unix)]
use std::os::unix::process::CommandExt;
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command as Process, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use zeroize::Zeroizing;

use deadbolt_proto::daemon::{
    Answer, Change, Command, ErrorCode, Event, MAX_LINE, Message, PROTOCOL_VERSION, Reply, Request,
    Secret, Status, TraceParent,
};

use crate::{Paths, append, log, peer, telemetry};

mod transport;
#[cfg(windows)]
use transport::windows_daemon_cwd;
use transport::{ReadHalf, Stream, WriteHalf, clone_peer_handle, connect, split_stream};

const STATUS_TIMEOUT: Duration = Duration::from_secs(3);

/// Checks who holds the other end of a connection (a duplicate of its
/// socket/pipe handle), before the client talks to it. `Err` says why not.
pub type DaemonCheck = Box<dyn Fn(peer::PeerHandle) -> Result<(), String> + Send + Sync>;

static DAEMON_CHECK: OnceLock<DaemonCheck> = OnceLock::new();
/// The daemon process that last passed the [`DaemonCheck`], as the kernel
/// names it (audit token on macOS, start ticks on Linux, `TokenUser` SID +
/// 64-bit FILETIME creation timestamp on Windows), so each connection to it
/// doesn't run the check again and recycled PIDs never collide.
static CHECKED: Mutex<Option<peer::Peer>> = Mutex::new(None);

/// Sets how this client checks the daemon, on every connection. Without
/// one, requests that carry a passphrase (`setup`, `unlock`) fail, and the
/// rest only check that the daemon runs as this user. The first call wins.
pub fn set_daemon_check(check: DaemonCheck) {
    drop(DAEMON_CHECK.set(check));
}

/// The browser profile every request carries ([`Request::profile`]), once
/// set: `deadbolt browser-host` serves one extension, one profile, per
/// process.
static PROFILE: Mutex<Option<Secret>> = Mutex::new(None);

/// Makes every request this process sends from now on carry `profile`, a
/// browser profile's install secret: only `deadbolt browser-host` calls
/// it, when its extension says hello. A request that carries one is a
/// secret of the client's, so it only goes to a daemon that passed the
/// [`DaemonCheck`].
pub fn carry_profile(profile: Secret) {
    *PROFILE.lock().unwrap_or_else(|e| e.into_inner()) = Some(profile);
}

/// The profile `command` carries: none on `status` or `stop`, which go to
/// whatever same-user daemon holds the socket, code-checked or not, and need none.
fn profile_for(command: &Command) -> Option<Secret> {
    if matches!(command, Command::Status | Command::Stop) {
        return None;
    }
    PROFILE.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

fn request(command: Command) -> Request {
    Request {
        v: PROTOCOL_VERSION,
        // Where this client's span sits, so the daemon's joins its trace.
        // Absent when telemetry is off: nothing then has a span to join.
        trace: telemetry::current().map(|ctx| {
            let (trace, span) = ctx.parts();
            TraceParent::new(trace, span)
        }),
        profile: profile_for(&command),
        command,
    }
}

/// Enforces that `stream`'s server runs as the current OS user (exact UID on
/// Unix, exact `TokenUser` SID on Windows) BEFORE a single byte is sent or
/// read — even on `Status` and `Stop`, dropping cross-user pipe squatters at once.
fn verify_same_user(stream: &Stream) -> Result<peer::Peer, String> {
    let daemon = peer::Peer::of_server(stream)
        .map_err(|e| format!("reading the daemon's credentials: {e}"))?;
    if !daemon.is_same_user() {
        return Err(format!(
            "the daemon (pid {}) runs as another user",
            daemon.pid
        ));
    }
    Ok(daemon)
}

/// Runs [`DAEMON_CHECK`] on `stream` for an already same-user-verified `daemon`,
/// unless that exact process (including `pid_version`) passed already.
async fn check_daemon_peer(
    stream: &Stream,
    daemon: peer::Peer,
    required: bool,
) -> Result<(), String> {
    if *CHECKED.lock().unwrap_or_else(|e| e.into_inner()) == Some(daemon) {
        return Ok(());
    }
    let Some(check) = DAEMON_CHECK.get() else {
        return if required {
            Err("this client has no way to check the daemon".into())
        } else {
            Ok(())
        };
    };
    let handle = clone_peer_handle(stream)?;
    tokio::task::spawn_blocking(move || check(handle))
        .await
        .map_err(|e| e.to_string())??;
    *CHECKED.lock().unwrap_or_else(|e| e.into_inner()) = Some(daemon);
    Ok(())
}

/// Verifies `stream`'s peer for `command`. Same-user enforcement ALWAYS runs
/// (even on `Stop`, dropping cross-user squatters before any I/O); `Stop`
/// skips only the optional [`DaemonCheck`] so a same-user daemon of another
/// build can still be stopped.
async fn check_for(stream: &Stream, command: &Command) -> Result<(), Error> {
    let secret = command.carries_client_secret();
    let to_err = |why| {
        if secret {
            Error::UncheckedDaemon(why)
        } else {
            Error::UnverifiedDaemon(why)
        }
    };
    let daemon = verify_same_user(stream).map_err(to_err)?;
    if matches!(command, Command::Stop) {
        return Ok(());
    }
    // A browser profile's secret goes only to a checked daemon too, but
    // this is the browser host talking to a daemon it can't use: said as
    // such, so it announces it and the extension names it.
    let required = secret || profile_for(command).is_some();
    check_daemon_peer(stream, daemon, required)
        .await
        .map_err(to_err)
}

/// An error reported by the daemon.
pub use deadbolt_proto::daemon::DaemonError;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Daemon(#[from] DaemonError),
    #[error(
        "connecting to the daemon at {} (its log is {}): {}",
        .0.display(),
        .1.display(),
        .2
    )]
    Connect(PathBuf, PathBuf, #[source] std::io::Error),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Encode(serde_json::Error),
    #[error("invalid reply from the daemon")]
    InvalidReply(#[source] serde_json::Error),
    #[error("the daemon closed the connection")]
    Closed,
    /// The caller's event handler failed.
    #[error(transparent)]
    Event(Box<dyn std::error::Error + Send + Sync>),
    #[error("unexpected event {0:?}")]
    UnexpectedEvent(Event),
    #[error("unexpected change {0:?}")]
    UnexpectedChange(Change),
    #[error("opening {}", .0.display())]
    OpenLog(PathBuf, #[source] std::io::Error),
    #[error("starting the daemon from {}", .0.display())]
    Spawn(PathBuf, #[source] std::io::Error),
    #[error("the daemon did not start; see {}", .0.display())]
    NotStarted(PathBuf),
    #[error("the daemon did not stop")]
    NotStopped,
    /// The daemon failed the [`DaemonCheck`], so the secret wasn't sent.
    #[error("not sending a secret to an unverified daemon: {0}")]
    UncheckedDaemon(String),
    /// The daemon failed the [`DaemonCheck`], so nothing was sent to it.
    #[error("not talking to the daemon: {0}")]
    UnverifiedDaemon(String),
    /// A line from the daemon was longer than the protocol allows.
    #[error("the daemon sent a line longer than {MAX_LINE} bytes")]
    LineTooLong,
    #[error(
        "a newer Deadbolt daemon is running ({}, version {}, pid {}): it speaks protocol {}, and this copy speaks {}. Update this copy of Deadbolt — or reopen Deadbolt.app if it was already updated — and try again",
        .0.program.as_deref().unwrap_or("unknown program"),
        .0.version,
        .0.pid,
        .0.protocol,
        PROTOCOL_VERSION
    )]
    NewerDaemon(Box<DaemonId>),
    #[error(
        "a Deadbolt daemon of another build is running ({}, version {}, pid {}): it says protocol {} but its status doesn't match this copy's. Stop it with `deadbolt debug daemon stop` and try again",
        .0.program.as_deref().unwrap_or("unknown program"),
        .0.version,
        .0.pid,
        .0.protocol
    )]
    MismatchedDaemon(Box<DaemonId>),
    /// The daemon at this socket serves another store than the one asked
    /// for, so nothing more was sent to it.
    #[error(
        "the Deadbolt daemon running here (pid {}) serves another store: {}, not {}. Stop it with `deadbolt debug daemon stop` and try again, or set DEADBOLT_HOME to give this store a daemon of its own",
        .daemon.pid,
        .serves,
        .wanted.display()
    )]
    OtherStore {
        daemon: Box<DaemonId>,
        serves: String,
        wanted: PathBuf,
    },
}

/// The fields every protocol's status reply carries, so a client can tell
/// which daemon is running even when the rest of its reply has another shape.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct DaemonId {
    pub pid: u32,
    pub version: String,
    pub protocol: u32,
    #[serde(default)]
    pub program: Option<String>,
}

impl Error {
    /// The daemon's error code, when the daemon refused the request.
    pub fn code(&self) -> Option<ErrorCode> {
        match self {
            Self::Daemon(error) => Some(error.code),
            _ => None,
        }
    }
}

/// How to start a daemon when none is running.
#[derive(Debug, Clone)]
pub struct Launch {
    /// A `deadbolt` binary; the daemon runs as `<program> daemon`.
    pub program: PathBuf,
}

/// Sends one request. `on_event` handles interactive events and returns the
/// answer to send back, if the event asks for one.
pub async fn call<E>(
    paths: &Paths,
    command: Command,
    mut on_event: impl FnMut(Event) -> Result<Option<Answer>, E>,
) -> Result<Reply, Error>
where
    E: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    converse(paths, command, |event| std::future::ready(on_event(event))).await
}

/// [`call`] with an event handler that may take its time, such as one waiting
/// for a person to choose a passphrase. If the daemon finishes while an answer
/// is pending, its final message ends the call at once and the pending answer
/// is dropped.
pub async fn converse<E, F>(
    paths: &Paths,
    command: Command,
    on_event: impl FnMut(Event) -> F,
) -> Result<Reply, Error>
where
    E: Into<Box<dyn std::error::Error + Send + Sync>>,
    F: Future<Output = Result<Option<Answer>, E>>,
{
    // One span per request, under whatever the caller runs in, and that
    // span's place on the wire: a trace runs from the CLI or the app
    // through the daemon's own spans, not one trace per process.
    let mut span = telemetry::child("client.request").attr("command", command.name());
    let result = telemetry::scope(span.ctx(), converse_body(paths, command, on_event)).await;
    match &result {
        Ok(_) => span.ok(),
        Err(error) => span.fail(Some(error.code().map_or("failed", ErrorCode::name))),
    }
    span.end();
    result
}

/// [`converse`]'s traffic, under its span.
async fn converse_body<E, F>(
    paths: &Paths,
    command: Command,
    mut on_event: impl FnMut(Event) -> F,
) -> Result<Reply, Error>
where
    E: Into<Box<dyn std::error::Error + Send + Sync>>,
    F: Future<Output = Result<Option<Answer>, E>>,
{
    let stream = connect(paths).await?;
    check_for(&stream, &command).await?;
    let (read, mut write) = split_stream(stream);
    let mut lines = LineReader::new(BufReader::new(read));
    let body = encode_line(&request(command))?;
    write.write_all(&body).await?;
    let mut queued = std::collections::VecDeque::new();
    loop {
        let message = match queued.pop_front() {
            Some(message) => message,
            None => read_message(&mut lines).await?,
        };
        match message {
            Message::Event { event } => {
                let answer = on_event(event);
                tokio::pin!(answer);
                // Events that arrive while one is being answered wait their turn.
                let answer = loop {
                    tokio::select! {
                        biased;
                        answer = &mut answer => break answer,
                        message = read_message(&mut lines) => match message? {
                            Message::Ok { reply } => return Ok(reply),
                            Message::Error { code, message } => {
                                return Err(DaemonError { code, message }.into());
                            }
                            event => queued.push_back(event),
                        },
                    }
                };
                if let Some(answer) = answer.map_err(|e| Error::Event(e.into()))? {
                    write.write_all(&encode_line(&answer)?).await?;
                }
            }
            Message::Change { change } => return Err(Error::UnexpectedChange(change)),
            Message::Ok { reply } => return Ok(reply),
            Message::Error { code, message } => {
                return Err(DaemonError { code, message }.into());
            }
        }
    }
}

async fn read_message(lines: &mut LineReader<BufReader<ReadHalf>>) -> Result<Message, Error> {
    let Some(line) = lines.line().await? else {
        return Err(Error::Closed);
    };
    serde_json::from_slice::<Message>(&line).map_err(Error::InvalidReply)
}

/// A line past [`LineReader`]'s limit.
#[derive(Debug, thiserror::Error)]
#[error("line too long")]
struct TooLong;

/// Reads the daemon's lines, which carry values, into buffers that are wiped
/// on drop and grow without leaving copies behind ([`append`]), up to
/// [`MAX_LINE`] bytes each.
struct LineReader<R> {
    reader: R,
    /// The line so far, kept across a cancelled read.
    line: Zeroizing<Vec<u8>>,
    max: usize,
}

impl<R: AsyncBufRead + Unpin> LineReader<R> {
    fn new(reader: R) -> Self {
        Self::with_max(reader, MAX_LINE)
    }

    fn with_max(reader: R, max: usize) -> Self {
        Self {
            reader,
            line: Zeroizing::new(Vec::new()),
            max,
        }
    }

    /// The next line without its `\n` (or `\r\n`), or `None` at the end.
    /// A line longer than the limit is an [`io::ErrorKind::InvalidData`]
    /// error. Cancel-safe.
    async fn next_line(&mut self) -> std::io::Result<Option<Zeroizing<Vec<u8>>>> {
        loop {
            let available = self.reader.fill_buf().await?;
            if available.is_empty() {
                if self.line.is_empty() {
                    return Ok(None);
                }
                return Ok(Some(std::mem::take(&mut self.line)));
            }
            let (end, used) = match available.iter().position(|b| *b == b'\n') {
                Some(at) => (Some(at), at + 1),
                None => (None, available.len()),
            };
            let bytes = &available[..end.unwrap_or(used)];
            // Room for a `\r` before the `\n`, dropped below.
            if self.line.len() + bytes.len() > self.max + 1 {
                self.line = Zeroizing::new(Vec::new());
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    TooLong,
                ));
            }
            append(&mut self.line, bytes, self.max + 1);
            self.reader.consume(used);
            if end.is_some() {
                if self.line.last() == Some(&b'\r') {
                    self.line.pop();
                }
                if self.line.len() > self.max {
                    self.line = Zeroizing::new(Vec::new());
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        TooLong,
                    ));
                }
                return Ok(Some(std::mem::take(&mut self.line)));
            }
        }
    }

    /// [`LineReader::next_line`], with a line too long as
    /// [`Error::LineTooLong`].
    async fn line(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>, Error> {
        self.next_line().await.map_err(|error| {
            if error.get_ref().is_some_and(|e| e.is::<TooLong>()) {
                Error::LineTooLong
            } else {
                Error::Io(error)
            }
        })
    }
}

/// `value` as one JSON line. Requests can carry a passphrase.
fn encode_line(value: &impl serde::Serialize) -> Result<Zeroizing<Vec<u8>>, Error> {
    crate::encode_line(value).map_err(Error::Encode)
}

/// Sends a request that expects no events.
pub async fn simple(paths: &Paths, command: Command) -> Result<Reply, Error> {
    call(paths, command, |event| Err(Error::UnexpectedEvent(event))).await
}

/// A live `watch` stream. Dropping it hangs up.
pub struct Watch {
    lines: LineReader<BufReader<ReadHalf>>,
    /// Held open: the daemon ends the stream when the client stops writing.
    _write: WriteHalf,
}

impl Watch {
    /// The next change, or `None` once the daemon ended the stream (after
    /// [`Change::Stopping`]). Cancel-safe.
    pub async fn next(&mut self) -> Result<Option<Change>, Error> {
        let Some(line) = self.lines.line().await? else {
            return Err(Error::Closed);
        };
        match serde_json::from_slice::<Message>(&line).map_err(Error::InvalidReply)? {
            Message::Change { change } => Ok(Some(change)),
            Message::Ok { .. } => Ok(None),
            Message::Error { code, message } => Err(DaemonError { code, message }.into()),
            Message::Event { event } => Err(Error::UnexpectedEvent(event)),
        }
    }
}

/// Subscribes to the running daemon's changes. The first is
/// [`Change::Watching`]; fetch state after it so nothing is missed. `app`
/// marks the desktop app's main window, which alone gets
/// [`Change::Activate`].
pub async fn watch(paths: &Paths, app: bool) -> Result<Watch, Error> {
    watch_with(paths, Command::Watch { app }).await
}

/// `watch` as a browser agents' sign-ins can reach (`browser-watch`), for
/// the profile this process carries ([`carry_profile`]).
pub async fn watch_browser(paths: &Paths) -> Result<Watch, Error> {
    watch_with(paths, Command::BrowserWatch).await
}

async fn watch_with(paths: &Paths, command: Command) -> Result<Watch, Error> {
    let stream = connect(paths).await?;
    check_for(&stream, &command).await?;
    let (read, mut write) = split_stream(stream);
    let body = encode_line(&request(command))?;
    write.write_all(&body).await?;
    Ok(Watch {
        lines: LineReader::new(BufReader::new(read)),
        _write: write,
    })
}

/// The running daemon's status, or `None` when none is running, it fails
/// this client's [`DaemonCheck`], or it speaks a protocol whose status this
/// copy can't read.
pub async fn status(paths: &Paths) -> Option<Status> {
    let probe = probe(paths).await?;
    probe.checked.ok().and(probe.status)
}

/// Which daemon is running, whatever its protocol, or `None` when none is.
/// What it says isn't checked: this only names it.
pub async fn running(paths: &Paths) -> Option<DaemonId> {
    probe(paths).await.map(|probe| probe.daemon)
}

/// What one `status` asked of the running daemon found.
struct Probe {
    daemon: DaemonId,
    status: Option<Status>,
    /// Whether it passed this client's [`DaemonCheck`], and if not, why.
    checked: Result<(), String>,
}

/// Asks the running daemon for its status once. Every daemon answers `status`
/// whatever the request's protocol, but a status of another protocol may not
/// decode as ours, so its identity is read on its own.
async fn probe(paths: &Paths) -> Option<Probe> {
    #[derive(serde::Deserialize)]
    struct Head {
        reply: DaemonId,
    }
    let (line, checked) = tokio::time::timeout(STATUS_TIMEOUT, status_line(paths))
        .await
        .ok()?
        .ok()?;
    let daemon = serde_json::from_slice::<Head>(&line).ok()?.reply;
    let status = match serde_json::from_slice::<Message>(&line) {
        Ok(Message::Ok {
            reply: Reply::Status(status),
        }) => Some(*status),
        _ => None,
    };
    Some(Probe {
        daemon,
        status,
        checked,
    })
}

async fn status_line(paths: &Paths) -> Result<(Zeroizing<Vec<u8>>, Result<(), String>), Error> {
    let stream = connect(paths).await?;
    // Drop cross-user pipe/socket squatters BEFORE sending or reading a byte.
    let daemon = verify_same_user(&stream).map_err(Error::UnverifiedDaemon)?;
    // A status carries nothing secret either way, and naming a same-user daemon
    // that fails the check is how a client says which one to stop.
    let checked = check_daemon_peer(&stream, daemon, false).await;
    let (read, mut write) = split_stream(stream);
    let body = encode_line(&request(Command::Status))?;
    write.write_all(&body).await?;
    let line = LineReader::new(BufReader::new(read))
        .line()
        .await?
        .ok_or(Error::Closed)?;
    Ok((line, checked))
}

/// Whether the daemon that sent `status` serves `paths`' store. Its `home`
/// is its own `Paths::data` as text: the same path, or the same text where
/// the path isn't UTF-8 and the text is all there is to compare.
///
/// A daemon tells a caller it doesn't trust (one running inside
/// `deadbolt run`) nothing of where its store is, and the same caller
/// nothing from the store either: an empty `home` is not another store.
fn serves(status: &Status, paths: &Paths) -> bool {
    status.home.is_empty()
        || crate::paths::same_store_path(Path::new(&status.home), &paths.data)
        || status.home == paths.data.display().to_string()
}

/// The status of the daemon that answered `probe`, if this client can use
/// it: it speaks [`PROTOCOL_VERSION`], passed the [`DaemonCheck`], and
/// serves `paths`' store ([`serves`]). Otherwise the error that names it
/// and says why not.
fn accept(probe: Probe, paths: &Paths) -> Result<Status, Error> {
    let Probe {
        daemon,
        status,
        checked,
    } = probe;
    match daemon.protocol.cmp(&PROTOCOL_VERSION) {
        Ordering::Equal => {
            checked.map_err(Error::UnverifiedDaemon)?;
            let Some(status) = status else {
                return Err(Error::MismatchedDaemon(Box::new(daemon)));
            };
            if serves(&status, paths) {
                return Ok(status);
            }
            Err(Error::OtherStore {
                daemon: Box::new(daemon),
                serves: status.home,
                wanted: paths.data.clone(),
            })
        }
        Ordering::Greater => Err(Error::NewerDaemon(Box::new(daemon))),
        Ordering::Less => Err(Error::MismatchedDaemon(Box::new(daemon))),
    }
}

/// Starts the daemon unless one that speaks [`PROTOCOL_VERSION`] is running.
///
/// The app and the CLI share this rule, so two builds never take turns
/// replacing each other's daemon:
///
/// - same protocol: reuse it, whatever its build
/// - older protocol: stop it, then start `launch.program`
/// - newer protocol: [`Error::NewerDaemon`], leaving it running
///
/// A daemon is only reused for the store it serves. The socket's name
/// follows the store (`Paths`), but not when `HOME` alone moved it, and a
/// client that asked for one store must never unlock, read or write
/// another: that is [`Error::OtherStore`], leaving the daemon running.
///
/// A rebuilt daemon of the same protocol is only picked up once the running
/// one stops (`deadbolt debug daemon stop`).
pub async fn ensure_running(paths: &Paths, launch: &Launch) -> Result<Status, Error> {
    if let Some(probe) = probe(paths).await {
        if probe.daemon.protocol < PROTOCOL_VERSION {
            stop(paths).await?;
        } else {
            return accept(probe, paths);
        }
    }
    spawn(paths, launch)?;
    for _ in 0..250 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        // The daemon that answers may be one another client started
        // meanwhile: it is held to what one found running is, and one this
        // client can't use is named now, not waited on.
        if let Some(probe) = probe(paths).await {
            return accept(probe, paths);
        }
    }
    Err(Error::NotStarted(paths.log.clone()))
}

/// Starts `launch.program`'s daemon, for when none runs, and waits until an
/// daemon answers. Unlike [`ensure_running`] it doesn't apply the [`DaemonCheck`]:
/// an updater's own binary may be gone or replaced by then, so the check,
/// which wants that very binary, can't vouch for the new daemon. Nothing is
/// sent to it but `status`.
pub async fn start(paths: &Paths, launch: &Launch) -> Result<DaemonId, Error> {
    spawn(paths, launch)?;
    for _ in 0..250 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        if let Some(daemon) = running(paths).await {
            return Ok(daemon);
        }
    }
    Err(Error::NotStarted(paths.log.clone()))
}

/// Runs `<launch.program> daemon` detached from the caller's process group /
/// console, scrubbing `DEADBOLT_PASSPHRASE` and logging to `paths.log`.
fn daemon_command(paths: &Paths, launch: &Launch, log: fs::File) -> Result<Process, Error> {
    let mut cmd = Process::new(&launch.program);
    cmd.arg("daemon")
        .env_remove("DEADBOLT_PASSPHRASE")
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log);
    #[cfg(unix)]
    {
        let _ = paths;
        cmd.process_group(0);
    }
    #[cfg(windows)]
    {
        // Detached console-free daemon in its own process group. Never combine
        // `DETACHED_PROCESS | CREATE_NO_WINDOW` (returns `ERROR_INVALID_PARAMETER`).
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
        if let Some(dir) = windows_daemon_cwd(paths) {
            cmd.current_dir(dir);
        }
    }
    Ok(cmd)
}

fn spawn(paths: &Paths, launch: &Launch) -> Result<(), Error> {
    let log = log::open_rotating_log(&paths.log, log::MAX_BYTES)
        .map_err(|e| Error::OpenLog(paths.log.clone(), e))?;
    #[cfg(windows)]
    let _no_inherit = deadbolt_os::console::StdioNoInheritGuard::acquire();
    daemon_command(paths, launch, log)?
        .spawn()
        .map_err(|e| Error::Spawn(launch.program.clone(), e))?;
    Ok(())
}

/// True when no process holds the daemon lock file. A runtime directory
/// that has gone (a logout clearing `/run/user/…`) took the lock with it,
/// so there is nothing to wait for.
fn lock_free(paths: &Paths) -> bool {
    match fs::File::options()
        .create(false)
        .truncate(false)
        .write(true)
        .open(&paths.lock)
    {
        Ok(file) => file.try_lock().is_ok(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
        Err(_) => false,
    }
}

/// Stops the daemon. Returns whether one was running.
///
/// Waits until the lock file is really free before returning, so a new daemon
/// started right after `stop` (e.g. `deadbolt debug daemon stop && deadbolt unlock`)
/// doesn't fail with "the daemon is already running" while the old process is
/// still releasing the lock.
pub async fn stop(paths: &Paths) -> Result<bool, Error> {
    if running(paths).await.is_none() {
        return Ok(false);
    }
    simple(paths, Command::Stop).await?;
    for _ in 0..150 {
        if running(paths).await.is_none() && lock_free(paths) {
            return Ok(true);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err(Error::NotStopped)
}

#[cfg(test)]
mod tests {
    use super::*;
    use deadbolt_proto::daemon::CallerInfo;
    #[cfg(unix)]
    use deadbolt_proto::daemon::{DeviceInfo, Secret};
    #[cfg(unix)]
    use std::sync::{Arc, Mutex};
    #[cfg(unix)]
    use tokio::net::{UnixListener, UnixStream};

    /// Reply lines land in wiped buffers, whole however the reads split them.
    #[test]
    fn reply_lines_are_read_into_wiped_buffers() {
        run(async {
            let bytes = b"{\"a\":1}\r\n{\"value\":\"hunter22\"}\npartial".as_slice();
            let mut lines = LineReader::new(BufReader::with_capacity(3, bytes));
            let mut read = Vec::new();
            loop {
                let line: Option<Zeroizing<Vec<u8>>> = lines.next_line().await.unwrap();
                let Some(line) = line else { break };
                read.push(String::from_utf8(line.to_vec()).unwrap());
            }
            assert_eq!(read, ["{\"a\":1}", "{\"value\":\"hunter22\"}", "partial"]);
        });
    }

    fn paths(dir: &std::path::Path) -> Paths {
        Paths {
            data: dir.join("data"),
            config: dir.join("config.toml"),
            socket: dir.join("daemon.sock"),
            lock: dir.join("daemon.lock"),
            log: dir.join("daemon.log"),
        }
    }

    /// A request carries the span this task sits under, so the daemon's span
    /// joins the same trace; with telemetry off it carries nothing.
    #[test]
    fn a_request_carries_the_task_s_span() {
        assert!(request(Command::Status).trace.is_none());
        let ctx = crate::telemetry::Ctx::from_parts(0x0af7651916cd43dd8448eb211c80319c, 7);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(crate::telemetry::scope(Some(ctx), async {
            assert_eq!(
                request(Command::Status).trace,
                Some(TraceParent::new(0x0af7651916cd43dd8448eb211c80319c, 7))
            );
        }));
        assert!(request(Command::Status).trace.is_none());
    }

    /// A request for the fake daemons below. Not `join`, which carries a
    /// passphrase and so needs a daemon check these tests don't install.
    #[cfg(unix)]
    fn join() -> Command {
        Command::DeviceAdd {
            vault: None,
            mode: deadbolt_proto::daemon::QrPairMode::Auto,
        }
    }

    #[cfg(unix)]
    fn joining() -> Message {
        Message::Event {
            event: Event::Joined {
                vault: "personal".into(),
                inviter: DeviceInfo {
                    id: "d1".into(),
                    name: Some("studio".into()),
                    this: false,
                    connected: true,
                    last_seen: None,
                },
                passphrase: true,
            },
        }
    }

    /// A one-request daemon: reads the request, sends `joining`, then runs `rest`.
    #[cfg(unix)]
    async fn daemon<F, Fut>(listener: UnixListener, rest: F)
    where
        F: FnOnce(
            tokio::io::Lines<BufReader<tokio::net::unix::OwnedReadHalf>>,
            tokio::net::unix::OwnedWriteHalf,
        ) -> Fut,
        Fut: Future<Output = ()>,
    {
        let (stream, _) = listener.accept().await.unwrap();
        let (read, mut write) = stream.into_split();
        let mut lines = BufReader::new(read).lines();
        lines.next_line().await.unwrap().unwrap();
        write
            .write_all(&encode_line(&joining()).unwrap())
            .await
            .unwrap();
        rest(lines, write).await;
    }

    fn run(test: impl Future<Output = ()>) {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(test);
    }

    fn status_of(protocol: u32, home: &std::path::Path) -> Status {
        Status {
            pid: 41,
            version: "another-build".into(),
            protocol,
            program: Some("/opt/homebrew/bin/deadbolt".into()),
            home: home.display().to_string(),
            initialized: true,
            unlocked: false,
            locks_in_secs: None,
            unlock_timeout_secs: None,
            lock_on_sleep: true,
            lock_on_screen_lock: true,
            breach_checks_enabled: false,
            clipboard_clear_secs: 30,
            auto_approve_vaults: vec![],
            device: None,
            vaults: vec![],
            peers_online: 0,
            peers: 0,
            touch_id_available: false,
            enclave_available: false,
            unlock_method: deadbolt_proto::daemon::UnlockMethod::Passphrase,
            passphrase_after_secs: None,
            touch_id_enabled: false,
            touch_id_ready: false,
            touch_id_reset: false,
            quick_unlock_ready: false,
            quick_unlock_reset: false,
            v1_store: false,
            caller: CallerInfo::unverified("test"),
            update: None,
            telemetry_endpoint: None,
            telemetry_dropped: 0,
        }
    }

    /// A running daemon of `protocol` that answers `status` and `stop`, and
    /// records what it was asked. It goes away on `stop`, like a real one.
    /// Of another protocol, its status has another shape, as a real one's does.
    #[cfg(unix)]
    fn fake_daemon(paths: &Paths, protocol: u32) -> Arc<Mutex<Vec<&'static str>>> {
        fake_daemon_serving(paths, protocol, &paths.data)
    }

    /// [`fake_daemon`] at `paths`' socket, serving the store at `home`.
    #[cfg(unix)]
    fn fake_daemon_serving(
        paths: &Paths,
        protocol: u32,
        home: &std::path::Path,
    ) -> Arc<Mutex<Vec<&'static str>>> {
        let home = home.to_path_buf();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let listener = UnixListener::bind(&paths.socket).unwrap();
        let socket = paths.socket.clone();
        let log = asked.clone();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let (read, mut write) = stream.into_split();
                let mut lines = BufReader::new(read).lines();
                let request: Request =
                    serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
                let reply = match request.command {
                    Command::Status => Reply::Status(Box::new(status_of(protocol, &home))),
                    Command::Stop => Reply::Done,
                    other => panic!("a daemon of another build was sent {other:?}"),
                };
                let stopping = matches!(reply, Reply::Done);
                log.lock()
                    .unwrap()
                    .push(if stopping { "stop" } else { "status" });
                let reply = if stopping || protocol == PROTOCOL_VERSION {
                    encode_line(&Message::Ok { reply }).unwrap().to_vec()
                } else {
                    let mut line = serde_json::to_vec(&serde_json::json!({
                        "type": "ok",
                        "reply": {
                            "reply": "status",
                            "pid": 41,
                            "version": "another-build",
                            "protocol": protocol,
                            "program": "/opt/homebrew/bin/deadbolt",
                            "a-field-of-another-protocol": true,
                        },
                    }))
                    .unwrap();
                    line.push(b'\n');
                    line
                };
                write.write_all(&reply).await.unwrap();
                if stopping {
                    fs::remove_file(&socket).unwrap();
                    return;
                }
            }
        });
        asked
    }

    #[cfg(unix)]
    fn launch(dir: &std::path::Path) -> Launch {
        Launch {
            program: dir.join("our-deadbolt"),
        }
    }

    /// A runtime directory that has gone is free: `stop` must not wait out
    /// its 15 seconds for a lock file nothing can hold.
    #[test]
    fn a_vanished_runtime_dir_is_lock_free() {
        let dir = tempfile::tempdir().unwrap();
        assert!(lock_free(&paths(&dir.path().join("gone"))));
    }

    #[test]
    fn a_held_lock_is_not_free() {
        let dir = tempfile::tempdir().unwrap();
        let paths = paths(dir.path());
        let held = fs::File::create(&paths.lock).unwrap();
        held.lock().unwrap();
        assert!(!lock_free(&paths));
    }

    #[cfg(unix)]
    #[test]
    fn a_daemon_of_the_same_protocol_is_reused_whatever_its_build() {
        run(async {
            let dir = tempfile::tempdir().unwrap();
            let paths = paths(dir.path());
            let asked = fake_daemon(&paths, PROTOCOL_VERSION);
            let status = ensure_running(&paths, &launch(dir.path())).await.unwrap();
            assert_eq!((status.pid, status.version.as_str()), (41, "another-build"));
            // A second client of yet another build reuses it too: nobody replaces anybody.
            ensure_running(&paths, &launch(dir.path())).await.unwrap();
            assert_eq!(*asked.lock().unwrap(), ["status", "status"]);
        });
    }

    /// A daemon is reused for its own store only. One socket can be reached
    /// for two stores (`HOME` moved, or a daemon from before the socket
    /// followed `XDG_DATA_HOME`), and the second store's client used to
    /// take the first one's daemon, and send it a passphrase.
    #[cfg(unix)]
    #[test]
    fn a_daemon_serving_another_store_is_refused_and_left_running() {
        run(async {
            let dir = tempfile::tempdir().unwrap();
            let paths = paths(dir.path());
            let elsewhere = dir.path().join("another-store");
            let asked = fake_daemon_serving(&paths, PROTOCOL_VERSION, &elsewhere);
            let error = ensure_running(&paths, &launch(dir.path()))
                .await
                .unwrap_err();
            let Error::OtherStore { serves, wanted, .. } = &error else {
                panic!("{error:?}");
            };
            assert_eq!(std::path::Path::new(serves), elsewhere);
            assert_eq!(*wanted, paths.data);
            let message = error.to_string();
            for part in ["pid 41", "another-store", "deadbolt debug daemon stop"] {
                assert!(message.contains(part), "{message}");
            }
            // Asked what it is, and nothing else: not stopped, not replaced.
            assert_eq!(*asked.lock().unwrap(), ["status"]);
        });
    }

    /// `ensure_running` with no daemon there, where another client's
    /// daemon of `protocol`, serving `home`, takes the socket once ours has
    /// been started (its log is there). Ours is a program that starts and
    /// serves nothing.
    #[cfg(unix)]
    async fn started_beside(
        paths: &Paths,
        protocol: u32,
        home: &std::path::Path,
    ) -> Result<Status, Error> {
        let (theirs, home) = (paths.clone(), home.to_path_buf());
        tokio::spawn(async move {
            while !theirs.log.exists() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            fake_daemon_serving(&theirs, protocol, &home);
        });
        let started = Launch {
            program: "true".into(),
        };
        ensure_running(paths, &started).await
    }

    /// The daemon that answers after a start is checked like one found
    /// running: another client can start one for its own store at this
    /// socket in between, and it used to be taken for ours.
    #[cfg(unix)]
    #[test]
    fn a_daemon_that_comes_up_for_another_store_is_refused_too() {
        run(async {
            let dir = tempfile::tempdir().unwrap();
            let paths = paths(dir.path());
            let elsewhere = dir.path().join("another-store");
            let error = started_beside(&paths, PROTOCOL_VERSION, &elsewhere)
                .await
                .unwrap_err();
            let Error::OtherStore { serves, wanted, .. } = &error else {
                panic!("{error:?}");
            };
            assert_eq!(std::path::Path::new(serves), elsewhere);
            assert_eq!(*wanted, paths.data);
        });
    }

    /// A daemon this client can't use that answers after a start is named
    /// at once, as one found running is. It used to be asked again for five
    /// seconds, and then reported as a daemon that did not start.
    #[cfg(unix)]
    #[test]
    fn a_daemon_that_comes_up_unusable_is_named_at_once() {
        run(async {
            for (protocol, newer) in [(PROTOCOL_VERSION + 1, true), (PROTOCOL_VERSION - 1, false)] {
                let dir = tempfile::tempdir().unwrap();
                let paths = paths(dir.path());
                let began = std::time::Instant::now();
                let error = started_beside(&paths, protocol, &paths.data)
                    .await
                    .unwrap_err();
                match (&error, newer) {
                    (Error::NewerDaemon(daemon), true)
                    | (Error::MismatchedDaemon(daemon), false) => {
                        assert_eq!((daemon.pid, daemon.protocol), (41, protocol));
                    }
                    _ => panic!("{error:?}"),
                }
                assert!(
                    began.elapsed() < Duration::from_secs(4),
                    "{:?}",
                    began.elapsed()
                );
            }
        });
    }

    /// A daemon withholds its store's path from a caller inside
    /// `deadbolt run`. That caller still reaches it, to be refused whatever
    /// it asks for by the daemon itself.
    #[cfg(unix)]
    #[test]
    fn a_daemon_that_withholds_its_store_is_still_the_daemon() {
        run(async {
            let dir = tempfile::tempdir().unwrap();
            let paths = paths(dir.path());
            fake_daemon_serving(&paths, PROTOCOL_VERSION, std::path::Path::new(""));
            let status = ensure_running(&paths, &launch(dir.path())).await.unwrap();
            assert_eq!(status.home, "");
        });
    }

    #[cfg(unix)]
    #[test]
    fn an_older_daemon_is_stopped_before_ours_starts() {
        run(async {
            let dir = tempfile::tempdir().unwrap();
            let paths = paths(dir.path());
            let asked = fake_daemon(&paths, PROTOCOL_VERSION - 1);
            let result = ensure_running(&paths, &launch(dir.path())).await;
            assert_eq!(*asked.lock().unwrap(), ["status", "status", "stop"]);
            // Then it starts our binary, which this test doesn't have.
            assert!(matches!(result, Err(Error::Spawn(..))), "{result:?}");
        });
    }

    #[cfg(unix)]
    #[test]
    fn a_newer_daemon_is_left_running_and_named() {
        run(async {
            let dir = tempfile::tempdir().unwrap();
            let paths = paths(dir.path());
            let asked = fake_daemon(&paths, PROTOCOL_VERSION + 1);
            let error = ensure_running(&paths, &launch(dir.path()))
                .await
                .unwrap_err();
            assert!(matches!(error, Error::NewerDaemon(_)), "{error:?}");
            let message = error.to_string();
            for part in [
                "/opt/homebrew/bin/deadbolt",
                "another-build",
                "pid 41",
                "Update this copy of Deadbolt",
                "reopen Deadbolt.app",
            ] {
                assert!(message.contains(part), "{message}");
            }
            // This copy is the older one: stopping the daemon wouldn't update it.
            assert!(!message.contains("debug daemon stop"), "{message}");
            assert_eq!(*asked.lock().unwrap(), ["status"]);
        });
    }

    #[cfg(unix)]
    #[test]
    fn an_answer_goes_back_and_the_reply_ends_the_call() {
        run(async {
            let dir = tempfile::tempdir().unwrap();
            let paths = paths(dir.path());
            let listener = UnixListener::bind(&paths.socket).unwrap();
            let server = daemon(listener, |mut lines, mut write| async move {
                let answer = lines.next_line().await.unwrap().unwrap();
                assert_eq!(answer, r#"{"answer":true,"passphrase":"hunter2"}"#);
                let done = Message::Ok { reply: Reply::Done };
                write.write_all(&encode_line(&done).unwrap()).await.unwrap();
            });
            let client = converse(&paths, join(), |_| async {
                Ok::<_, std::convert::Infallible>(Some(Answer::passphrase(Secret::new("hunter2"))))
            });
            let (reply, ()) = tokio::join!(client, server);
            assert!(matches!(reply, Ok(Reply::Done)));
        });
    }

    /// The process an impostor test runs in, re-run from this test binary:
    /// it holds the socket at `DEADBOLT_TEST_IMPOSTOR`, answers every line
    /// with a status of this protocol, and appends what it was sent to
    /// `<socket>.sent`.
    #[cfg(unix)]
    #[test]
    #[ignore = "run by every_connection_waits_for_the_daemon_check"]
    fn impostor() {
        let Some(socket) = std::env::var_os("DEADBOLT_TEST_IMPOSTOR") else {
            return;
        };
        let socket = PathBuf::from(socket);
        let sent = socket.with_extension("sent");
        run(async move {
            let listener = UnixListener::bind(&socket).unwrap();
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let sent = sent.clone();
                tokio::spawn(async move {
                    let (read, mut write) = stream.into_split();
                    let mut lines = BufReader::new(read).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        let mut log = fs::OpenOptions::new()
                            .create(true)
                            .append(true)
                            .open(&sent)
                            .unwrap();
                        std::io::Write::write_all(&mut log, format!("{line}\n").as_bytes())
                            .unwrap();
                        let reply = Message::Ok {
                            reply: Reply::Status(Box::new(status_of(
                                PROTOCOL_VERSION,
                                std::path::Path::new(""),
                            ))),
                        };
                        if write
                            .write_all(&encode_line(&reply).unwrap())
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                });
            }
        });
    }

    /// Every connection waits for the client's check, which sees the very
    /// connection the request would travel on, and runs once per daemon
    /// process. Something else holding the socket gets nothing: not a
    /// passphrase, not a request, not a watcher, and its status isn't taken.
    #[cfg(unix)]
    #[test]
    fn every_connection_waits_for_the_daemon_check() {
        // The sockets each check was for. The other tests' connections are
        // checked too, concurrently, so only this test's socket is counted.
        static CHECKS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
        run(async {
            let dir = tempfile::tempdir().unwrap();
            let paths = paths(dir.path());
            let listener = UnixListener::bind(&paths.socket).unwrap();
            let unlock = || Command::Unlock {
                passphrase: "hunter22".to_string().into(),
                timeout_secs: None,
            };
            // No check set yet: nothing is sent.
            let refused = tokio::join!(simple(&paths, unlock()), async {
                let (stream, _) = listener.accept().await.unwrap();
                let mut line = String::new();
                BufReader::new(stream).read_line(&mut line).await.unwrap();
                line
            });
            assert!(
                matches!(refused.0, Err(Error::UncheckedDaemon(_))),
                "{:?}",
                refused.0
            );
            assert_eq!(refused.1, "");
            drop(listener);
            fs::remove_file(&paths.socket).unwrap();

            // The other tests' daemons run in this process, and pass.
            set_daemon_check(Box::new(|socket| {
                let socket = std::os::unix::net::UnixStream::from(socket.into_fd());
                if let Some(path) = socket
                    .peer_addr()
                    .ok()
                    .and_then(|a| a.as_pathname().map(Into::into))
                {
                    CHECKS.lock().unwrap().push(path);
                }
                let daemon = peer::Peer::of(&socket).map_err(|e| e.to_string())?;
                if daemon.pid == std::process::id() {
                    Ok(())
                } else {
                    Err(format!("pid {} is an impostor", daemon.pid))
                }
            }));

            let impostor = Paths {
                socket: dir.path().join("impostor.sock"),
                ..paths.clone()
            };
            struct Killed(std::process::Child);
            impl Drop for Killed {
                fn drop(&mut self) {
                    drop(self.0.kill());
                    drop(self.0.wait());
                }
            }
            let child = Killed(
                std::process::Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "daemon::tests::impostor",
                        "--ignored",
                        "--test-threads=1",
                    ])
                    .env("DEADBOLT_TEST_IMPOSTOR", &impostor.socket)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .unwrap(),
            );
            // Its socket file appears at `bind`, before it listens: wait
            // until it takes a connection. Sending nothing, this one isn't
            // in what it was sent.
            for _ in 0..500 {
                if UnixStream::connect(&impostor.socket).await.is_ok() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let impostor_said = |error: Error| {
                let message = error.to_string();
                assert!(message.contains("is an impostor"), "{message}");
                error
            };
            let error = impostor_said(simple(&impostor, unlock()).await.unwrap_err());
            assert!(matches!(error, Error::UncheckedDaemon(_)), "{error:?}");
            let error = impostor_said(simple(&impostor, Command::VaultList).await.unwrap_err());
            assert!(matches!(error, Error::UnverifiedDaemon(_)), "{error:?}");
            let Err(error) = watch(&impostor, true).await else {
                panic!("an impostor's watch was taken");
            };
            assert!(matches!(impostor_said(error), Error::UnverifiedDaemon(_)));
            assert!(status(&impostor).await.is_none());
            assert_eq!(running(&impostor).await.map(|a| a.pid), Some(41));
            let error = ensure_running(&impostor, &launch(dir.path()))
                .await
                .unwrap_err();
            assert!(matches!(impostor_said(error), Error::UnverifiedDaemon(_)));
            let sent = fs::read_to_string(impostor.socket.with_extension("sent")).unwrap();
            assert!(!sent.is_empty());
            for line in sent.lines() {
                let request: Request = serde_json::from_str(line).unwrap();
                assert!(matches!(request.command, Command::Status), "{line}");
            }
            drop(child);

            // A daemon that passes is checked once, however often it's asked.
            fake_daemon(&paths, PROTOCOL_VERSION);
            for _ in 0..5 {
                assert!(status(&paths).await.is_some());
            }
            let checks = CHECKS.lock().unwrap();
            assert!(checks.iter().filter(|p| **p == paths.socket).count() <= 1);
        });
    }

    /// A reply line longer than the protocol allows ends the read.
    #[test]
    fn reply_lines_are_capped() {
        run(async {
            let bytes = b"0123456789\nabc\r\n0123456789a\n".as_slice();
            let mut lines = LineReader::with_max(BufReader::with_capacity(4, bytes), 10);
            assert_eq!(&**lines.next_line().await.unwrap().unwrap(), b"0123456789");
            assert_eq!(&**lines.next_line().await.unwrap().unwrap(), b"abc");
            assert!(matches!(lines.line().await, Err(Error::LineTooLong)));
        });
    }

    #[cfg(unix)]
    #[test]
    fn the_daemon_finishing_drops_a_pending_answer() {
        run(async {
            let dir = tempfile::tempdir().unwrap();
            let paths = paths(dir.path());
            let listener = UnixListener::bind(&paths.socket).unwrap();
            // The daemon gives up while this one is still asking for the passphrase.
            let server = daemon(listener, |_lines, mut write| async move {
                let declined = Message::Error {
                    code: ErrorCode::Failed,
                    message: "the daemon stopped".into(),
                };
                write
                    .write_all(&encode_line(&declined).unwrap())
                    .await
                    .unwrap();
            });
            let client = converse(&paths, join(), |_| {
                std::future::pending::<Result<Option<Answer>, std::convert::Infallible>>()
            });
            let (reply, ()) = tokio::join!(client, server);
            let error = reply.unwrap_err();
            assert_eq!(error.code(), Some(ErrorCode::Failed));
            assert!(error.to_string().contains("stopped"));
        });
    }

    #[test]
    fn daemon_command_scrubs_deadbolt_passphrase() {
        let dir = tempfile::tempdir().unwrap();
        let paths = paths(dir.path());
        let log_file = fs::File::create(&paths.log).unwrap();
        let launch = Launch {
            program: PathBuf::from("/usr/local/bin/deadbolt"),
        };
        let cmd = daemon_command(&paths, &launch, log_file).unwrap();
        let envs: Vec<_> = cmd.get_envs().collect();
        assert!(
            envs.iter()
                .any(|(k, v)| *k == std::ffi::OsStr::new("DEADBOLT_PASSPHRASE") && v.is_none()),
            "daemon spawner must scrub DEADBOLT_PASSPHRASE: {envs:?}"
        );
    }

    #[cfg(windows)]
    mod windows_tests {
        use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
        use tokio::net::windows::named_pipe::ServerOptions;

        use super::*;

        static PIPE_SEQ: AtomicU64 = AtomicU64::new(0);

        fn win_paths(dir: &Path) -> Paths {
            let n = PIPE_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
            Paths {
                data: dir.join("data"),
                config: dir.join("config.toml"),
                socket: PathBuf::from(format!(
                    r"\\.\pipe\deadbolt-client-test-{}-{n}",
                    std::process::id()
                )),
                lock: dir.join("daemon.lock"),
                log: dir.join("daemon.log"),
            }
        }

        #[test]
        fn named_pipe_qos_peer_auth_and_protocol_roundtrip() {
            run(async {
                let dir = tempfile::tempdir().unwrap();
                let paths = win_paths(dir.path());
                let pipe_name = paths.socket.clone();
                let home = paths.data.clone();

                let server = ServerOptions::new()
                    .first_pipe_instance(true)
                    .reject_remote_clients(true)
                    .create(&pipe_name)
                    .unwrap();

                let server_task = tokio::spawn(async move {
                    server.connect().await.unwrap();
                    let (read, write) = tokio::io::split(server);
                    let mut lines = BufReader::new(read).lines();
                    let line = lines.next_line().await.unwrap().unwrap();
                    let req: Request = serde_json::from_str(&line).unwrap();
                    assert!(matches!(req.command, Command::Status));

                    // Reunite handle after reading 1+ byte to inspect client QoS & peer identity.
                    let server = lines.into_inner().into_inner().unsplit(write);
                    let level = deadbolt_os::net::pipe_client_impersonation_level(
                        std::os::windows::io::AsHandle::as_handle(&server),
                    )
                    .unwrap();
                    assert_eq!(
                        level,
                        deadbolt_os::net::SECURITY_IMPERSONATION_LEVEL_IDENTIFICATION,
                        "client must connect with SECURITY_IDENTIFICATION QoS"
                    );
                    let client_peer = peer::Peer::of_client(&server).unwrap();
                    assert_eq!(client_peer.pid, std::process::id());
                    assert_eq!(client_peer.uid, None);
                    assert!(client_peer.is_same_user());
                    assert!(client_peer.pid_version.is_some_and(|v| v > 0));
                    assert!(client_peer.sid_hash.is_some());

                    let (_, mut write) = tokio::io::split(server);
                    let reply = Message::Ok {
                        reply: Reply::Status(Box::new(status_of(PROTOCOL_VERSION, &home))),
                    };
                    write
                        .write_all(&encode_line(&reply).unwrap())
                        .await
                        .unwrap();
                    client_peer
                });

                // Client connects via `connect`, inspects server peer & checks binary, then sends Status.
                let client = connect(&paths).await.unwrap();
                let server_peer = peer::Peer::of_server(&client).unwrap();
                assert_eq!(server_peer.pid, std::process::id());
                assert_eq!(server_peer.uid, None);
                assert!(server_peer.is_same_user());
                assert!(server_peer.pid_version.is_some_and(|v| v > 0));
                assert!(server_peer.sid_hash.is_some());

                let me_exe = std::env::current_exe().unwrap();
                assert_eq!(
                    peer::check(&client, &me_exe).unwrap(),
                    peer::Accepted::Expected
                );

                let (read, mut write) = split_stream(client);
                write
                    .write_all(&encode_line(&request(Command::Status)).unwrap())
                    .await
                    .unwrap();
                let line = LineReader::new(BufReader::new(read))
                    .line()
                    .await
                    .unwrap()
                    .unwrap();
                let msg: Message = serde_json::from_slice(&line).unwrap();
                assert!(matches!(
                    msg,
                    Message::Ok {
                        reply: Reply::Status(_)
                    }
                ));

                let client_peer = server_task.await.unwrap();
                assert_eq!(client_peer.sid_hash, server_peer.sid_hash);
                assert_eq!(client_peer.pid_version, server_peer.pid_version);
            });
        }

        #[test]
        fn connect_retries_error_pipe_busy_asynchronously() {
            run(async {
                let dir = tempfile::tempdir().unwrap();
                let paths = win_paths(dir.path());
                let pipe_name = paths.socket.clone();

                // While client 1 holds the only open server instance, client 2 gets ERROR_PIPE_BUSY (231).
                let server1 = ServerOptions::new()
                    .first_pipe_instance(true)
                    .max_instances(2)
                    .reject_remote_clients(true)
                    .create(&pipe_name)
                    .unwrap();
                let _client1 = connect(&paths).await.unwrap();
                server1.connect().await.unwrap();

                // Spawn a second server instance after 40ms; client 2 must retry ERROR_PIPE_BUSY and succeed.
                let pipe_for_server2 = pipe_name.clone();
                let server2_task = tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    let server2 = ServerOptions::new()
                        .max_instances(2)
                        .reject_remote_clients(true)
                        .create(&pipe_for_server2)
                        .unwrap();
                    server2.connect().await.unwrap();
                    server2
                });

                let started = std::time::Instant::now();
                let _client2 = connect(&paths).await.unwrap();
                let _server2 = server2_task.await.unwrap();
                assert!(
                    started.elapsed() >= Duration::from_millis(30),
                    "expected async retry wait, took {:?}",
                    started.elapsed()
                );
            });
        }

        #[test]
        fn serves_matches_normalized_windows_store_paths() {
            let dir = tempfile::tempdir().unwrap();
            let paths = Paths {
                data: PathBuf::from(r"C:\Users\Alice\Deadbolt\data"),
                ..win_paths(dir.path())
            };
            let mut st = status_of(
                PROTOCOL_VERSION,
                Path::new(r"\\?\c:/users/alice/deadbolt/data///"),
            );
            assert!(serves(&st, &paths));
            st.home = r"C:\Users\Alice\Other".into();
            assert!(!serves(&st, &paths));
        }

        #[test]
        fn windows_daemon_command_sets_cwd_and_scrubs_passphrase() {
            let dir = tempfile::tempdir().unwrap();
            let paths = win_paths(dir.path());
            let log_file = fs::File::create(&paths.log).unwrap();
            let launch = Launch {
                program: dir.path().join("deadbolt.exe"),
            };
            let cmd = daemon_command(&paths, &launch, log_file).unwrap();
            assert!(
                cmd.get_current_dir().is_some(),
                "Windows daemon spawn must set current_dir so it never locks caller CWD"
            );
            let envs: Vec<_> = cmd.get_envs().collect();
            assert!(
                envs.iter()
                    .any(|(k, v)| *k == std::ffi::OsStr::new("DEADBOLT_PASSPHRASE") && v.is_none()),
                "daemon spawner must scrub DEADBOLT_PASSPHRASE"
            );
        }
    }
}
