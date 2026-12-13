//! The native messaging host: the browser extension's connection to the
//! daemon. The message set is specified in `docs/autofill.md`.
//!
//! The browser starts it per `connectNative` and talks over stdin/stdout in
//! frames of a native-endian `u32` length and that many bytes of UTF-8 JSON.
//! Requests are answered in order, but for passkey ceremonies, which answer
//! when done ([`super::passkeys`]), and their cancels, which answer at once
//! however busy the daemon is; `changed` messages from the daemon's watch
//! stream are pushed in between. It exits when stdin closes, or once an
//! update has replaced its own program and nothing waits on it ([`watch`]):
//! it stops reading, what it had read is answered and written, and the
//! browser then starts the new one.
//!
//! The host only checks requests' shape and turns them into daemon commands:
//! the daemon finds a page's site from its origin and decides what it gets.
//! The host never prompts for a passphrase. It asks for Touch ID, or brings
//! Deadbolt's window forward, only on `unlock-prompt` ([`unlock`]), which
//! the user's click in the extension's locked menu sends.

mod clipboard;
mod diag;
mod learn;
mod logins;
mod protocol;
mod unlock;
mod watch;

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use deadbolt_client::telemetry::{self, Span};
use deadbolt_core::site::recipe::MAX_RECIPE_BYTES;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use super::passkeys::{self, Ceremonies};
use super::{EXTENSION_ID, extension_origin};
use crate::client;
use crate::paths::Paths;
use crate::protocol::{Command, FieldInput, FormKind, LoginRef, Reply, Secret};
use learn::{learn, learn_read, learn_session};
use protocol::MAX_REQUEST;
pub(super) use protocol::{Body, Code, Envelope, Refusal, encode, parse_ref};
pub(crate) use protocol::{Bucket, InFlight};
use protocol::{Entered, NOT_RUNNING};
use protocol::{
    Head, MAX_TITLE, MAX_URL, Request, check_login, field_rules, form_fields, form_kinds,
    generated_id, invalid, profile_secret, refuse, site, write_frames,
};
use watch::{Announce, Binary, EXTENSION_POLL, RECONNECT, hello, watch};

/// Checks are a password oracle and fills hand out secrets, so a runaway
/// or hostile caller gets them slowly: a burst, then one per interval.
const CHECKS: (u32, Duration) = (20, Duration::from_secs(1));
const FILLS: (u32, Duration) = (60, Duration::from_millis(250));
/// Learning logs a line per sign-in step and frame: a burst, then a steady trickle.
const LEARNS: (u32, Duration) = (100, Duration::from_millis(100));
/// Each unlock prompt raises Touch ID or a window: a few, then one every two seconds.
const UNLOCKS: (u32, Duration) = (3, Duration::from_secs(2));

/// Serves the extension at `origin` until stdin closes.
pub async fn run(paths: Paths, origin: &str) -> Result<()> {
    // Prevent spawned children (such as an auto-started daemon) from
    // inheriting Chrome's native-messaging stdin/stdout pipes and blocking EOF.
    #[cfg(windows)]
    drop(deadbolt_os::console::clear_stdio_inherit());
    if origin != extension_origin() {
        bail!(
            "refusing {origin:?}: only the Deadbolt extension ({EXTENSION_ID}) may use this host"
        );
    }
    let input = stdin()?;
    let (frames, outbox) = mpsc::channel(16);
    let mut writer = tokio::spawn(write_frames(tokio::io::stdout(), outbox));
    // Before anything is served: the program as the browser started it.
    let binary = Binary::current();
    let mut host = Host::new(paths);
    let watcher = tokio::spawn(watch(
        host.serial.paths.clone(),
        frames.clone(),
        host.serial.announce.clone(),
        RECONNECT,
        EXTENSION_POLL,
        binary,
        host.serial.in_flight.clone(),
    ));
    // One span for this browser session, and the trace every daemon command
    // it makes hangs from: the extension's work reads as one trace end to end.
    let mut span = Span::root("browser_host.request").attr("extension", true);
    let ctx = span.ctx();
    // The browser hanging up closes stdout as well as stdin: stop on either.
    let served = tokio::select! {
        served = telemetry::scope(ctx, host.serve(input, &frames)) => served,
        written = &mut writer => {
            watcher.abort();
            span.end();
            return written?;
        }
    };
    match &served {
        Ok(()) => span.ok(),
        Err(error) => span.fail(Some(crate::daemon::error_code(error))),
    }
    span.end();
    watcher.abort();
    // The watch found this program replaced, with nothing under way, and
    // `serve` stopped reading for it: what it had read is answered by now.
    let replaced = host.serial.in_flight.leaving();
    if replaced {
        // A ceremony begun as the host was told: it ends as it would have.
        let in_flight = host.serial.in_flight.clone();
        in_flight.drained().await;
    }
    // Stdin EOF ends every ceremony this connection had going: Touch ID
    // mustn't stay up for a browser that has gone.
    drop(host);
    drop(frames);
    let written = writer.await?;
    if replaced && served.is_ok() && written.is_ok() {
        // Everything answered and pushed is written. Then out, whatever
        // stdin is doing: the browser sees the port close and connects
        // again, which runs the program that replaced this one.
        std::process::exit(0);
    }
    served.and(written)
}

/// Stdin, readable without a blocking thread when it's a pipe (as a
/// browser runs the host), so the host can stop while a read waits.
fn stdin() -> Result<Box<dyn AsyncRead + Unpin + Send>> {
    #[cfg(unix)]
    {
        use std::os::fd::AsFd;
        let fd = std::io::stdin().as_fd().try_clone_to_owned()?;
        Ok(match tokio::net::unix::pipe::Receiver::from_owned_fd(fd) {
            Ok(pipe) => Box::new(pipe),
            Err(_) => Box::new(tokio::io::stdin()),
        })
    }
    #[cfg(not(unix))]
    {
        Ok(Box::new(tokio::io::stdin()))
    }
}

pub(super) async fn call(paths: &Paths, command: Command) -> Result<Reply, Refusal> {
    Ok(client::simple(paths, command)
        .await
        .map_err(anyhow::Error::from)?)
}

/// The daemon answered `request`, so it must have said `done`.
pub(super) fn done(reply: Reply, request: &'static str) -> Result<(), Refusal> {
    match reply {
        Reply::Done => Ok(()),
        _ => Err(unexpected(request)),
    }
}

/// The daemon's answer to `request` was not the reply it owes: naming the
/// request is what makes this line worth reading, never the reply's content.
pub(super) fn unexpected(request: &'static str) -> Refusal {
    Refusal {
        code: Code::Failed,
        message: format!("unexpected reply from the daemon to {request}"),
    }
}

/// One connection's state. Requests that ask the daemon are answered one
/// at a time, in order ([`Serial`]); passkey ceremonies and cancels are
/// dealt with as they arrive, so a cancel never waits behind them.
struct Host {
    serial: Serial,
    ceremonies: Ceremonies,
}

/// This connection's browser profile, pinned by the first hello that names
/// one, as it's read: a passkey ceremony read right behind it carries it.
#[derive(Default)]
struct PinInner {
    secret: Option<Secret>,
    logins: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for PinInner {
    fn drop(&mut self) {
        if let Some(task) = self.logins.take() {
            task.abort();
        }
    }
}

#[derive(Clone, Default)]
struct Pin(Arc<std::sync::Mutex<PinInner>>);

impl Pin {
    /// Pins `profile`, which every daemon request carries from then on, and
    /// spawns `start` once when new. A hello naming another later is refused:
    /// one profile per connection.
    fn set(
        &self,
        profile: &Secret,
        start: impl FnOnce() -> tokio::task::JoinHandle<()>,
    ) -> Result<(), Refusal> {
        let secret = profile_secret(profile)?;
        let mut held = self.0.lock().unwrap_or_else(|e| e.into_inner());
        match &held.secret {
            Some(known) if *known != secret => {
                Err(Refusal::bad("this connection already has a profile"))
            }
            Some(_) => Ok(()),
            None => {
                deadbolt_client::carry_profile(secret.clone());
                held.secret = Some(secret);
                held.logins = Some(start());
                Ok(())
            }
        }
    }

    fn is_set(&self) -> bool {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .secret
            .is_some()
    }
}

/// What the host answers before the extension names its profile: hello,
/// and what never reaches the vault (unlocking, the app, recording a site,
/// a generator's rules, a cancel).
fn open_without_profile(request: &Request) -> bool {
    matches!(
        request,
        Request::Hello { .. }
            | Request::UnlockPrompt
            | Request::OpenApp
            | Request::Learn { .. }
            | Request::LearnRead { .. }
            | Request::LearnDelete { .. }
            | Request::GenerateCheck { .. }
            | Request::PasskeyCancel(_)
    )
}

/// The state of requests answered in order.
struct Serial {
    paths: Paths,
    /// Whether the watcher says `started` when it next finds a daemon: set
    /// when a watched daemon goes away or hello couldn't reach one, cleared
    /// when hello did. Its lock is held across a hello, so the watcher never
    /// reads a half-answered hello.
    announce: Arc<Announce>,
    checks: Bucket,
    fills: Bucket,
    passkey_lists: Bucket,
    learns: Bucket,
    unlocks: Bucket,
    /// How `unlock-prompt` brings Deadbolt's window forward.
    open_app: unlock::OpenApp,
    /// What `copy-card` put on the clipboard and has yet to clear.
    copies: clipboard::Copies,
    /// What this connection has under way, ceremonies included.
    in_flight: InFlight,
    /// The browser profile its extension named in hello.
    pin: Pin,
    /// Whether a request that reaches the vault needs that profile first.
    /// Always, but for tests of requests themselves (and a debug build's
    /// `DEADBOLT_TEST_UNPROFILED_HOST=1`).
    require_profile: bool,
}

/// Where a request goes once read.
enum Triage {
    /// One-way telemetry, outside the request queue.
    Diagnostic,
    /// Answered at once.
    Now(Envelope),
    /// A passkey ceremony, which answers on `frames` when it's done.
    Later,
    /// Answered in order, after the requests before it.
    Queue(Value, Request),
}

/// Requests read but not yet answered in order; past this they're refused.
const QUEUED: usize = 64;

impl Host {
    fn new(paths: Paths) -> Self {
        let now = Instant::now();
        let in_flight = InFlight::default();
        Self {
            ceremonies: Ceremonies::new(now, in_flight.clone()),
            serial: Serial {
                paths,
                announce: Arc::new(Announce::new(false)),
                checks: Bucket::new(CHECKS, now),
                fills: Bucket::new(FILLS, now),
                passkey_lists: Bucket::new(passkeys::LISTS, now),
                learns: Bucket::new(LEARNS, now),
                unlocks: Bucket::new(UNLOCKS, now),
                open_app: None,
                copies: clipboard::Copies::system(),
                in_flight,
                pin: Pin::default(),
                require_profile: !cfg!(test)
                    && crate::config::test_env("DEADBOLT_TEST_UNPROFILED_HOST").as_deref()
                        != Some("1"),
            },
        }
    }

    async fn serve(
        &mut self,
        mut input: impl AsyncRead + Unpin,
        frames: &mpsc::Sender<Zeroizing<Vec<u8>>>,
    ) -> Result<()> {
        let (queue, mut queued) = mpsc::channel::<(Value, Request, Entered)>(QUEUED);
        let Self { serial, ceremonies } = self;
        let paths = serial.paths.clone();
        let pin = (serial.pin.clone(), serial.require_profile);
        let in_flight = serial.in_flight.clone();
        let answering = async {
            // Under way until its answer is the writer's: the host never
            // leaves between an answer and its frame.
            while let Some((id, request, under_way)) = queued.recv().await {
                let envelope = serial.answer(id, request).await;
                let sent = frames.send(encode(&envelope)?).await;
                drop(under_way);
                if sent.is_err() {
                    break;
                }
            }
            anyhow::Ok(())
        };
        let mut diagnostics = diag::Sink::new(paths.log.with_file_name("extension.log"));
        let reading = async move {
            loop {
                let mut prefix = [0u8; 4];
                // A host that is leaving reads no more: the queue closes
                // behind what was read, and `answering` ends once it's
                // answered. Only between requests, so none is cut short.
                let read = tokio::select! {
                    biased;
                    () = in_flight.left() => return Ok(()),
                    read = input.read_exact(&mut prefix) => read,
                };
                match read {
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
                    Err(e) => return Err(e.into()),
                }
                let len = u32::from_ne_bytes(prefix) as usize;
                let envelope = if len > MAX_REQUEST {
                    let skipped =
                        tokio::io::copy(&mut (&mut input).take(len as u64), &mut tokio::io::sink())
                            .await?;
                    if skipped < len as u64 {
                        return Ok(());
                    }
                    refuse(
                        Value::Null,
                        Refusal::bad(format!(
                            "a request is at most {MAX_REQUEST} bytes; this was {len}"
                        )),
                    )
                } else {
                    let mut body = Zeroizing::new(vec![0u8; len]);
                    match input.read_exact(&mut body).await {
                        Ok(_) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
                        Err(e) => return Err(e.into()),
                    }
                    match triage(&paths, &pin, ceremonies, &body, frames).await {
                        Triage::Now(envelope) => envelope,
                        Triage::Diagnostic => {
                            diagnostics.submit(&body);
                            continue;
                        }
                        Triage::Later => continue,
                        Triage::Queue(id, request) => {
                            match queue.try_send((id, request, in_flight.enter())) {
                                Ok(()) => continue,
                                Err(mpsc::error::TrySendError::Full((id, ..))) => {
                                    refuse(id, Refusal::slow_down())
                                }
                                Err(mpsc::error::TrySendError::Closed(_)) => return Ok(()),
                            }
                        }
                    }
                };
                if frames.send(encode(&envelope)?).await.is_err() {
                    return Ok(());
                }
            }
        };
        let (read, answered) = tokio::join!(reading, answering);
        read.and(answered)
    }

    /// The answer to one request, or `None` for a passkey ceremony that
    /// answers on `frames` when it's done.
    #[cfg(test)]
    #[cfg(unix)]
    async fn answer(
        &mut self,
        body: &[u8],
        frames: &mpsc::Sender<Zeroizing<Vec<u8>>>,
    ) -> Option<Envelope> {
        let pin = (self.serial.pin.clone(), self.serial.require_profile);
        match triage(&self.serial.paths, &pin, &mut self.ceremonies, body, frames).await {
            Triage::Now(envelope) => Some(envelope),
            Triage::Later | Triage::Diagnostic => None,
            Triage::Queue(id, request) => Some(self.serial.answer(id, request).await),
        }
    }
}

/// Reads one request: answers it at once if it's malformed, a passkey
/// cancel or one that needs a profile none named, starts it if it's a
/// passkey ceremony, else queues it. `pin`: the connection's profile, and
/// whether one is needed.
async fn triage(
    paths: &Paths,
    (pin, require_profile): &(Pin, bool),
    ceremonies: &mut Ceremonies,
    body: &[u8],
    frames: &mpsc::Sender<Zeroizing<Vec<u8>>>,
) -> Triage {
    let id = match serde_json::from_slice::<Head>(body) {
        Ok(Head { kind, .. }) if kind == "diag" => return Triage::Diagnostic,
        Ok(Head {
            id: id @ (Value::String(_) | Value::Number(_)),
            ..
        }) if id.as_str().is_none_or(|s| s.len() <= 200) => id,
        Ok(_) => {
            return Triage::Now(refuse(Value::Null, Refusal::bad("a request needs an id")));
        }
        Err(_) => {
            return Triage::Now(refuse(
                Value::Null,
                Refusal::bad("a request is a JSON object"),
            ));
        }
    };
    let request = match serde_json::from_slice::<Request>(body) {
        Ok(request) => request,
        Err(e) => return Triage::Now(refuse(id, Refusal::bad(invalid(&e)))),
    };
    if let Request::Hello {
        profile: Some(profile),
    } = &request
        && let Err(refusal) = pin.set(profile, || {
            // Named: agents' sign-ins can reach this browser now.
            tokio::spawn(logins::forward(paths.clone(), frames.downgrade()))
        })
    {
        return Triage::Now(refuse(id, refusal));
    }
    // The daemon holds a profile to its enrollment; a request naming none
    // would be any caller's, so the extension has to name one.
    if *require_profile && !pin.is_set() && !open_without_profile(&request) {
        return Triage::Now(refuse(
            id,
            Refusal {
                code: Code::NotEnrolled,
                message: "Update Deadbolt's browser extension: this one doesn't say which browser profile it is".into(),
            },
        ));
    }
    let ceremony = match request {
        Request::PasskeyCreate(create) => passkeys::create_command(create),
        Request::PasskeyGet(get) => passkeys::get_command(get),
        Request::PasskeyCancel(cancel) => {
            let body = ceremonies.cancel(cancel, frames).await;
            return Triage::Now(Envelope { id: Some(id), body });
        }
        request => return Triage::Queue(id, request),
    };
    match ceremonies.start(paths, id.clone(), ceremony, frames) {
        Ok(()) => Triage::Later,
        Err(refusal) => Triage::Now(refuse(id, refusal)),
    }
}

impl Serial {
    async fn answer(&mut self, id: Value, request: Request) -> Envelope {
        match self.handle(request).await {
            Ok(body) => Envelope { id: Some(id), body },
            Err(refusal) => {
                // No daemon, and the watch may not have had one to see go:
                // the browser takes this for `stopped`, so the next daemon
                // found has to be said.
                if refusal.message == NOT_RUNNING {
                    *self.announce.lock().await = true;
                }
                refuse(id, refusal)
            }
        }
    }

    async fn handle(&mut self, request: Request) -> Result<Body, Refusal> {
        match request {
            // Its profile was pinned as it was read (`triage`).
            Request::Hello { .. } => {
                // Held across the call: the daemon this hello may start is
                // announced only once hello knows whether one answered, and
                // the watcher can't read the answer mid-flight.
                let mut announce = self.announce.lock().await;
                *announce = false;
                // A host that needs no profile (a test's) is served as one that has it.
                let profiled = self.pin.is_set() || !self.require_profile;
                let (body, reached) = hello(&self.paths, profiled).await;
                *announce = !reached;
                Ok(body)
            }
            Request::List { origin } => {
                site(&origin)?;
                let Reply::SiteLogins { site, logins } =
                    call(&self.paths, Command::SiteLogins { origin }).await?
                else {
                    return Err(unexpected("list"));
                };
                Ok(Body::List {
                    site,
                    accounts: logins.into_iter().map(Into::into).collect(),
                })
            }
            Request::Fill {
                origin,
                login,
                mut want,
            } => {
                site(&origin)?;
                let login = parse_ref(&login)?;
                if !self.fills.take(Instant::now()) {
                    return Err(Refusal::slow_down());
                }
                want.sort_unstable_by_key(|f| *f as u8);
                want.dedup();
                if want.is_empty() || want.len() > 3 {
                    return Err(Refusal::bad("want names username, password and/or totp"));
                }
                let Reply::SiteFill { values } = call(
                    &self.paths,
                    Command::SiteFill {
                        origin,
                        login,
                        want,
                    },
                )
                .await?
                else {
                    return Err(unexpected("fill"));
                };
                Ok(Body::Fill { values })
            }
            Request::Generate { origin, field } => {
                site(&origin)?;
                let field = field_rules(field)?;
                if !self.fills.take(Instant::now()) {
                    return Err(Refusal::slow_down());
                }
                let Reply::SiteGenerated { password, id } =
                    call(&self.paths, Command::SiteGenerate { origin, field }).await?
                else {
                    return Err(unexpected("generate"));
                };
                Ok(Body::Generate {
                    password,
                    generated: id,
                })
            }
            Request::GenerateCheck { origin, field } => {
                site(&origin)?;
                let field = field_rules(field)?;
                if !self.checks.take(Instant::now()) {
                    return Err(Refusal::slow_down());
                }
                let reply = call(&self.paths, Command::SiteGenerateCheck { origin, field }).await?;
                done(reply, "generate-check")?;
                Ok(Body::GenerateCheck)
            }
            Request::GenerateKeep { origin, generated } => {
                site(&origin)?;
                let id = generated_id(&generated)?;
                let reply = call(&self.paths, Command::SiteGenerateKeep { origin, id }).await?;
                done(reply, "generate-keep")?;
                Ok(Body::GenerateKeep)
            }
            Request::GenerateDrop { origin, generated } => {
                site(&origin)?;
                let id = generated_id(&generated)?;
                let reply = call(&self.paths, Command::SiteGenerateDrop { origin, id }).await?;
                done(reply, "generate-drop")?;
                Ok(Body::GenerateDrop)
            }
            Request::Check {
                origin,
                username,
                password,
                generated,
            } => {
                site(&origin)?;
                let password =
                    check_login(username.as_deref().unwrap_or_default(), password, generated)?;
                let username = username.filter(|u| !u.trim().is_empty());
                if !self.checks.take(Instant::now()) {
                    return Err(Refusal::slow_down());
                }
                let Reply::SiteCheck { status, matches } = call(
                    &self.paths,
                    Command::SiteCheck {
                        origin,
                        username,
                        password,
                    },
                )
                .await?
                else {
                    return Err(unexpected("check"));
                };
                Ok(Body::Check {
                    status,
                    matches: matches.iter().map(ToString::to_string).collect(),
                })
            }
            Request::Save {
                origin,
                entry,
                login,
            } => {
                site(&origin)?;
                if !self.fills.take(Instant::now()) {
                    return Err(Refusal::slow_down());
                }
                let login = login.as_deref().map(parse_ref).transpose()?;
                let title = entry.title.trim();
                if let Some(link) = entry.sign_in {
                    if login.is_some()
                        || entry.password.is_some()
                        || entry.generated.is_some()
                        || !entry.username.is_empty()
                    {
                        return Err(Refusal::bad(
                            "a sign-in link is a new login with no username or password",
                        ));
                    }
                    if title.is_empty()
                        || title.chars().count() > MAX_TITLE
                        || entry.url.len() > MAX_URL
                    {
                        return Err(Refusal::bad(format!(
                            "a title is 1 to {MAX_TITLE} characters, entry.url at most {MAX_URL} bytes"
                        )));
                    }
                    let url = crate::site::page_url(&entry.url)
                        .map_err(|reason| Refusal::bad(format!("entry.url: {reason}")))?;
                    let Reply::SiteSaved { login, created } = call(
                        &self.paths,
                        Command::SiteLink {
                            origin,
                            title: title.into(),
                            url: url.into(),
                            provider: link.provider,
                            account: link.account.as_deref().map(parse_ref).transpose()?,
                        },
                    )
                    .await?
                    else {
                        return Err(unexpected("save"));
                    };
                    return Ok(Body::Save {
                        login: login.to_string(),
                        created,
                    });
                }
                let password = check_login(&entry.username, entry.password, entry.generated)?;
                if title.is_empty() || title.chars().count() > MAX_TITLE {
                    return Err(Refusal::bad(format!(
                        "a title is 1 to {MAX_TITLE} characters"
                    )));
                }
                if entry.url.len() > MAX_URL {
                    return Err(Refusal::bad(format!(
                        "entry.url is at most {MAX_URL} bytes"
                    )));
                }
                let url = crate::site::page_url(&entry.url)
                    .map_err(|reason| Refusal::bad(format!("entry.url: {reason}")))?;
                let Reply::SiteSaved { login, created } = call(
                    &self.paths,
                    Command::SiteSave {
                        origin,
                        login,
                        title: title.into(),
                        url: url.into(),
                        username: entry.username,
                        password,
                    },
                )
                .await?
                else {
                    return Err(unexpected("save"));
                };
                Ok(Body::Save {
                    login: login.to_string(),
                    created,
                })
            }
            Request::Forms { origin, kinds } => {
                site(&origin)?;
                let kinds = form_kinds(kinds)?;
                let Reply::FormItems {
                    identities,
                    cards,
                    can_verify,
                } = call(&self.paths, Command::FormItems { origin, kinds }).await?
                else {
                    return Err(unexpected("forms"));
                };
                Ok(Body::Forms {
                    identities: identities.into_iter().map(Into::into).collect(),
                    cards: cards.into_iter().map(Into::into).collect(),
                    can_verify,
                })
            }
            // A card's number or code may wait on Touch ID: requests behind
            // it wait too, as the user is at the prompt.
            Request::FillForm {
                origin,
                item,
                fields,
            } => {
                site(&origin)?;
                let item = parse_ref(&item)?;
                let fields = form_fields(fields)?;
                if !self.fills.take(Instant::now()) {
                    return Err(Refusal::slow_down());
                }
                let Reply::FormFill {
                    values, verified, ..
                } = call(
                    &self.paths,
                    Command::FormFill {
                        origin,
                        item,
                        fields,
                    },
                )
                .await?
                else {
                    return Err(unexpected("fill-form"));
                };
                Ok(Body::FillForm { values, verified })
            }
            // What the user typed into a form and chose to keep: an item the
            // daemon creates or changes as it does for the CLI, with only an
            // identity's or a card's form fields, never a security code.
            Request::SaveForm {
                origin,
                kind,
                item,
                fields,
            } => {
                site(&origin)?;
                let target = item.as_deref().map(parse_ref).transpose()?;
                if !self.fills.take(Instant::now()) {
                    return Err(Refusal::slow_down());
                }
                let fields = deadbolt_core::forms::saved_fields(
                    kind.as_str(),
                    fields
                        .iter()
                        .map(|(name, value)| (name.clone(), value.expose().to_owned())),
                    target.is_some(),
                )
                .map_err(|error| Refusal::bad(error.to_string()))?;
                let inputs: Vec<FieldInput> = fields
                    .into_iter()
                    .map(|(name, field)| FieldInput {
                        name,
                        kind: None,
                        value: field.value.to_string(),
                    })
                    .collect();
                if let Some(target) = target {
                    // Only an identity or card of that kind, as `forms` lists it.
                    if !form_refs(&self.paths, &origin, kind)
                        .await?
                        .contains(&target)
                    {
                        return Err(Refusal {
                            code: Code::NotFound,
                            message: format!("no such {}", kind.as_str()),
                        });
                    }
                    // By its vault and its whole id, which names that item
                    // only (never a text match: see the daemon's item lookup).
                    let Reply::Item { item } = call(
                        &self.paths,
                        Command::ItemSet {
                            vault: Some(target.vault.clone()),
                            query: vec![target.item.clone()],
                            fields: inputs,
                            name: None,
                            unset: Vec::new(),
                            favorite: None,
                            add_tags: Vec::new(),
                            remove_tags: Vec::new(),
                        },
                    )
                    .await?
                    else {
                        return Err(unexpected("save-form"));
                    };
                    if item.id != target.item {
                        return Err(unexpected("save-form"));
                    }
                    return Ok(Body::SaveForm {
                        item: target.to_string(),
                        created: false,
                    });
                }
                let Reply::Item { item } = call(
                    &self.paths,
                    Command::ItemNew {
                        vault: None,
                        kind: kind.as_str().into(),
                        name: None,
                        fields: inputs,
                        favorite: false,
                        tags: Vec::new(),
                    },
                )
                .await?
                else {
                    return Err(unexpected("save-form"));
                };
                // Its vault, as `forms` names the new item.
                let created = form_refs(&self.paths, &origin, kind)
                    .await?
                    .into_iter()
                    .find(|r| r.item == item.id)
                    .ok_or_else(|| unexpected("save-form"))?;
                Ok(Body::SaveForm {
                    item: created.to_string(),
                    created: true,
                })
            }
            // A number or code may wait on Touch ID, as a fill of one does.
            Request::CopyCard(copy) => self.copy_card(copy).await,
            Request::PasskeyList(list) => {
                if !self.passkey_lists.take(Instant::now()) {
                    return Err(Refusal::slow_down());
                }
                passkeys::list(&self.paths, list).await
            }
            Request::PasskeySignal { origin, signal } => {
                if !self.passkey_lists.take(Instant::now()) {
                    return Err(Refusal::slow_down());
                }
                passkeys::signal(&self.paths, &origin, signal).await
            }
            Request::PasskeyCreate(_) | Request::PasskeyGet(_) | Request::PasskeyCancel(_) => {
                Err(unexpected("passkey-list"))
            }
            Request::Learn { session, line } => {
                if !self.learns.take(Instant::now()) {
                    return Err(Refusal::slow_down());
                }
                learn(&self.paths, &session, &line)?;
                Ok(Body::Learned)
            }
            Request::LearnRead { session, offset } => {
                if !self.learns.take(Instant::now()) {
                    return Err(Refusal::slow_down());
                }
                learn_read(&self.paths, &session, offset.unwrap_or(0))
            }
            Request::LearnDelete { session } => {
                if !learn_session(&session) {
                    return Err(Refusal::bad("session is a lowercase UUID"));
                }
                let path = self.paths.learn_dir().join(format!("{session}.jsonl"));
                Ok(Body::LearnDeleted {
                    found: std::fs::remove_file(path).is_ok(),
                })
            }
            // Touch ID waits on the user: requests behind it wait too.
            Request::UnlockPrompt => {
                if !self.unlocks.take(Instant::now()) {
                    return Err(Refusal::slow_down());
                }
                unlock::prompt(&self.paths, self.open_app, self.pin.is_set()).await
            }
            // Starting the app takes as long as an unlock prompt: same burst.
            Request::OpenApp => {
                if !self.unlocks.take(Instant::now()) {
                    return Err(Refusal::slow_down());
                }
                unlock::open(&self.paths, self.open_app).await?;
                Ok(Body::OpenApp)
            }
            Request::SaveRecipe {
                origin,
                login,
                recipe,
            } => {
                site(&origin)?;
                let login = parse_ref(&login)?;
                if recipe.as_ref().is_some_and(|r| r.len() > MAX_RECIPE_BYTES) {
                    return Err(Refusal::bad(format!(
                        "a recipe is at most {MAX_RECIPE_BYTES} bytes"
                    )));
                }
                if !self.checks.take(Instant::now()) {
                    return Err(Refusal::slow_down());
                }
                done(
                    call(
                        &self.paths,
                        Command::SiteRecipe {
                            origin,
                            login,
                            recipe,
                        },
                    )
                    .await?,
                    "save-recipe",
                )?;
                Ok(Body::SaveRecipe)
            }
            Request::NoteUsed { origin, login } => {
                site(&origin)?;
                let login = parse_ref(&login)?;
                if !self.checks.take(Instant::now()) {
                    return Err(Refusal::slow_down());
                }
                done(
                    call(&self.paths, Command::SiteUsed { origin, login }).await?,
                    "note-used",
                )?;
                Ok(Body::NoteUsed)
            }
            Request::LoginReport { request, report } => {
                logins::report(&self.paths, request, report).await?;
                Ok(Body::LoginReport)
            }
        }
    }
}

/// The identities or cards (`kind`) the daemon lists for forms on `origin`.
async fn form_refs(paths: &Paths, origin: &str, kind: FormKind) -> Result<Vec<LoginRef>, Refusal> {
    let Reply::FormItems {
        identities, cards, ..
    } = call(
        paths,
        Command::FormItems {
            origin: origin.into(),
            kinds: vec![kind],
        },
    )
    .await?
    else {
        return Err(unexpected("form-items"));
    };
    Ok(identities
        .into_iter()
        .map(|i| i.item)
        .chain(cards.into_iter().map(|c| c.item))
        .collect())
}

#[cfg(test)]
#[cfg(unix)]
mod tests;
