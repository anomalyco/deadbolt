//! The connection to the daemon: requests run in order on one worker thread
//! (each is one socket connection, like the CLI's) and their results land in
//! an inbox the UI drains each frame. A second thread holds a `watch` stream
//! open, reconnecting with backoff, and posts each change to the same inbox.
//! Both wake the window when something lands; nothing polls. The main
//! window's stream watches as the app, so another launch brings it forward.

#[cfg(target_os = "macos")]
mod installation;
#[cfg(target_os = "macos")]
pub use installation::Recovery;
mod worker;

pub(crate) use worker::call;

use std::cell::RefCell;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};

use deadbolt_client::export::ExportError;
use deadbolt_client::{Error, Launch, Paths};
use deadbolt_proto::daemon::{
    ActivityEntry, AppAction, AskDecision, Change, Code, DeviceInfo, ErrorCode, FieldInput,
    ImportReport, ItemInfo, SshKeyKind, Status,
};
use rune::Waker;
use tokio::sync::oneshot;
use zeroize::{Zeroize, Zeroizing};

use worker::{Post, watch, work};

/// Whose connection this is. The main window's watch is the app's, which a
/// second launch brings forward (`app-activate`); the quick panel's isn't.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Window {
    Main,
    Panel,
}

pub enum Job {
    #[cfg(target_os = "macos")]
    Restart(PathBuf),
    /// Start the daemon if needed and read its status.
    Connect,
    Status,
    Unlock(Zeroizing<String>),
    UnlockBiometric,
    Lock,
    /// The list; `generation` tells a reply from before a lock from a current one.
    List {
        generation: u64,
    },
    /// One item with its values, and its one-time code if it has one (the
    /// daemon leaves otp secrets out); `seq` tells a stale reply from the
    /// current one. `cached` when its page already shows from the cache:
    /// then the reads ahead (`Peek`) go first.
    Get {
        id: String,
        seq: u64,
        cached: bool,
    },
    /// An item's values for the page cache (`cache::Cache`), read ahead of
    /// the selection. Only when nothing else waits: the worker runs these
    /// last, and drops a batch once a newer one comes (`next_jobs`). `epoch`
    /// tells a reply from before the cache was cleared.
    Peek {
        id: String,
        epoch: u64,
        batch: u64,
    },
    /// The item's current one-time code, tagged like `Get`.
    Code {
        id: String,
        seq: u64,
    },
    /// Reads an export and has the daemon import it into the default vault,
    /// or only say what it would import. The text never leaves this thread.
    Import {
        path: PathBuf,
        /// The digest of the export as previewed, to import it; `None` to
        /// preview. The file imports only if it still has that digest.
        apply: Option<blake3::Hash>,
        seq: u64,
    },
    /// Adds an item to the default vault. `seq` tells the edit it's for (`edit::Edit`).
    Create {
        kind: String,
        name: Option<String>,
        fields: Vec<FieldInput>,
        favorite: bool,
        tags: Vec<String>,
        seq: u64,
    },
    /// Changes an item in one entry: sets `fields`, removes `unset`, updates
    /// `favorite` / tags, and renames it (`Some("")` clears the name).
    Save {
        id: String,
        name: Option<String>,
        fields: Vec<FieldInput>,
        unset: Vec<String>,
        favorite: Option<bool>,
        add_tags: Vec<String>,
        remove_tags: Vec<String>,
        seq: u64,
    },
    /// Stars or unstars an item in place (`⌘D`).
    Favorite {
        id: String,
        favorite: bool,
        seq: u64,
    },
    Remove {
        id: String,
        seq: u64,
    },
    /// Writes an item's file field to `path`: the daemon sends its contents
    /// (`ItemGet` with `files`), written readable only by the owner.
    SaveFile {
        id: String,
        title: String,
        field: String,
        path: PathBuf,
    },
    /// A password from the daemon's generator.
    Generate {
        length: usize,
        symbols: bool,
        url: Option<String>,
        seq: u64,
    },
    /// Changes the idle timeout, locking on sleep, or the clipboard clear
    /// time in the daemon's `config.toml`. `key` names the Settings row the
    /// change came from, for its error.
    SettingsSet {
        key: &'static str,
        unlock_timeout_secs: Option<u64>,
        lock_on_sleep: Option<bool>,
        lock_on_screen_lock: Option<bool>,
        clipboard_clear_secs: Option<u64>,
        unlock_method: Option<deadbolt_proto::daemon::UnlockMethod>,
        passphrase_after_secs: Option<u64>,
    },
    /// Renames `vault`; answers as a Settings change keyed `vault-name`.
    VaultRename {
        vault: String,
        name: String,
    },
    /// Takes this device out of `vault` (by id) and deletes it here
    /// (`Command::VaultLeave`), then reads the status.
    VaultLeave {
        vault: String,
        force: bool,
        delete: bool,
    },
    /// A new SSH key pair from the daemon's generator.
    SshGenerate {
        kind: SshKeyKind,
        comment: Option<String>,
        seq: u64,
    },
    /// Reads an SSH private key file and normalizes it in the daemon.
    SshImportFile {
        path: PathBuf,
        comment: Option<String>,
        seq: u64,
    },
    /// The newest Activity entries (`activity::Activity`).
    Activity {
        seq: u64,
    },
    /// The default vault's devices (`devices`).
    Devices {
        seq: u64,
    },
    /// Takes `device` out of the default vault.
    RemoveDevice {
        device: String,
    },
    /// Recently Deleted: restores `restore` if asked, then lists the
    /// deleted items (`trash::Trash`).
    Trash {
        seq: u64,
        restore: Option<String>,
    },
    /// A deleted item with its values, to show read-only.
    TrashItem {
        id: String,
        seq: u64,
    },
    /// Tells the daemon the app showed or copied a field, for Activity.
    Report {
        action: AppAction,
        item: String,
        title: String,
        field: String,
    },
    /// Answers a pending `deadbolt ask` prompt.
    AskDecide {
        id: String,
        decision: AskDecision,
        chosen: Vec<deadbolt_proto::daemon::ChosenTarget>,
    },
    /// Brings a pending `browser-fill` prompt's candidate tab forward (`Open tab`).
    BrowserFillFocus {
        request: String,
    },
}

pub enum Done {
    #[cfg(target_os = "macos")]
    Installation(Recovery),
    #[cfg(target_os = "macos")]
    Restarted,
    Connected(Result<Status, Failure>),
    Status(Option<Status>),
    /// The status right after unlocking.
    Unlocked(Result<Status, Failure>),
    /// DELETABLE(v1-migrate): an unlock that moved a v1 store to v2, with
    /// each moved vault's new recovery kit.
    Upgraded {
        status: Option<Box<Status>>,
        migrated: Vec<deadbolt_proto::daemon::MigratedVault>,
    },
    /// The outcome of a Touch ID unlock attempt, plus the fresh status when it
    /// failed so the lock screen sees if the biometric slot was reset.
    UnlockedBiometric(Result<Status, (Failure, Option<Box<Status>>)>),
    Locked(Result<(), Failure>),
    Items {
        generation: u64,
        result: Result<Vec<ItemInfo>, Failure>,
    },
    Item {
        seq: u64,
        result: Result<Values, Failure>,
    },
    /// A `Peek`'s values, for `id`.
    Peeked {
        id: String,
        epoch: u64,
        result: Result<Values, Failure>,
    },
    Code {
        seq: u64,
        result: Result<Code, Failure>,
    },
    Imported {
        seq: u64,
        /// An import was attempted: false for a preview, or for an import
        /// that turned into one because the file changed.
        applied: bool,
        result: Result<Imported, ImportFailure>,
    },
    /// An item added or changed, without its values.
    Saved {
        seq: u64,
        result: Result<ItemInfo, Failure>,
    },
    Favorited {
        seq: u64,
        result: Result<ItemInfo, Failure>,
    },
    Removed {
        seq: u64,
        result: Result<ItemInfo, Failure>,
    },
    Generated {
        seq: u64,
        result: Result<Zeroizing<String>, Failure>,
    },
    SshGenerated {
        seq: u64,
        result: Result<crate::ssh::SshGeneratedKey, Failure>,
    },
    /// A file saved (its name), or why not.
    FileSaved {
        id: String,
        title: String,
        field: String,
        result: Result<String, Failure>,
    },
    Activity {
        seq: u64,
        result: Result<Vec<ActivityEntry>, Failure>,
    },
    Devices {
        seq: u64,
        result: Result<Vec<DeviceInfo>, Failure>,
    },
    DeviceRemoved {
        result: Result<(), Failure>,
    },
    Trash {
        seq: u64,
        result: Result<crate::trash::Listing, Failure>,
    },
    TrashItem {
        seq: u64,
        result: Result<Values, Failure>,
    },
    /// The status after a settings change, or why it failed.
    SettingsSet {
        key: &'static str,
        result: Result<Status, Failure>,
    },
    /// The vault was left (or deleted) here, and the status after.
    VaultLeft {
        result: Result<Status, Failure>,
    },
    /// A report went, or didn't: nothing waits on it.
    Reported,
    /// Outcome of answering an `Ask` prompt (`AskDecide`).
    AskDecided {
        id: String,
        decision: AskDecision,
        result: Result<(), Failure>,
    },
    /// From the watch stream.
    Changed(Change),
    /// The watch stream broke without the daemon saying it was stopping.
    WatchLost,
}

/// An item with its values, and its one-time code if it has one, wiped when
/// dropped, so a reply nobody takes (a stale one, or one left in a hidden
/// window's inbox) doesn't keep them.
pub struct Values(ItemInfo, Option<Result<Code, Failure>>);

impl Values {
    pub fn new(item: ItemInfo) -> Values {
        Values(without_otp(item), None)
    }

    pub fn with_code(item: ItemInfo, code: Result<Code, Failure>) -> Values {
        Values(without_otp(item), Some(code))
    }

    /// The item, for the taker to wipe (`model::forget`), and its code.
    pub fn take(mut self) -> (ItemInfo, Option<Result<Code, Failure>>) {
        let item = ItemInfo {
            id: std::mem::take(&mut self.0.id),
            short: std::mem::take(&mut self.0.short),
            kind: std::mem::take(&mut self.0.kind),
            label: std::mem::take(&mut self.0.label),
            detail: self.0.detail.take(),
            fields: std::mem::take(&mut self.0.fields),
            favorite: self.0.favorite,
            tags: std::mem::take(&mut self.0.tags),
            deleted_at: self.0.deleted_at,
        };
        (item, self.1.take())
    }
}

/// Wipes any one-time password secret on arrival, should one have come.
fn without_otp(mut item: ItemInfo) -> ItemInfo {
    for field in item.fields.iter_mut().filter(|f| f.kind == "otp") {
        field.value.zeroize();
    }
    item
}

impl Drop for Values {
    fn drop(&mut self) {
        crate::model::forget(&mut self.0);
    }
}

/// A request that failed: the daemon's code if it refused, and a message for people.
#[derive(Debug, Clone, PartialEq)]
pub struct Failure {
    pub code: Option<ErrorCode>,
    pub message: String,
}

impl Failure {
    /// A failure the daemon gave no code for: just what went wrong.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            code: None,
            message: message.into(),
        }
    }

    pub fn locked(&self) -> bool {
        self.code == Some(ErrorCode::Locked)
    }
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        let message = match &error {
            Error::Spawn(program, e) if e.kind() == std::io::ErrorKind::NotFound => {
                if crate::binary::is_helper(program) {
                    "Deadbolt is damaged: its deadbolt helper is missing. Reinstall Deadbolt."
                        .into()
                } else {
                    "Couldn't find the deadbolt command. Install it, or set DEADBOLT_BIN to its path."
                        .into()
                }
            }
            _ => error_chain(&error),
        };
        Failure {
            code: error.code(),
            message,
        }
    }
}

/// What the daemon did with an export.
#[derive(Debug, Clone, PartialEq)]
pub enum Imported {
    /// What it would import. `changed` when this was to be an import but the
    /// file no longer had the digest previewed, so nothing was imported.
    Preview {
        report: ImportReport,
        digest: blake3::Hash,
        changed: bool,
    },
    Done(ImportReport),
}

/// Why an export wasn't read or imported.
#[derive(Debug, Clone, PartialEq)]
pub enum ImportFailure {
    /// The file isn't an export Deadbolt reads: not text, empty, too large.
    NotExport(String),
    /// The file couldn't be read.
    Read(String),
    Daemon(Failure),
}

impl From<ExportError> for ImportFailure {
    fn from(error: ExportError) -> Self {
        match error {
            // The path is on screen already; say only what went wrong.
            ExportError::Read(_, e) | ExportError::Io(e) => ImportFailure::Read(e.to_string()),
            e => ImportFailure::NotExport(error_chain(&e)),
        }
    }
}

pub(crate) fn error_chain(error: &dyn std::error::Error) -> String {
    let mut message = error.to_string();
    let mut source = error.source();
    while let Some(e) = source {
        message.push_str(": ");
        message.push_str(&e.to_string());
        source = e.source();
    }
    message
}

/// The worker, and the vault its item, Devices and Recently Deleted requests
/// name (`None`: the default).
pub struct Daemon(Mode, Arc<Mutex<Option<String>>>);

enum Mode {
    Offline,
    /// A worker on this thread, on the app's clock, for scenes and tests.
    Loopback(RefCell<Loopback>),
    Channel {
        jobs: Sender<Job>,
        /// The worker's inbox, and our own sender into it: when the worker
        /// has died, a request that can't be sent posts the bad news itself
        /// instead of leaving the UI waiting forever.
        results: Sender<Done>,
        inbox: Receiver<Done>,
        waker: Arc<Mutex<Option<Waker>>>,
        /// Dropping it ends the watch thread.
        _watching: Option<oneshot::Sender<()>>,
    },
}

/// Item reads (`Get`, `Peek`) the worker runs at once, each on its own
/// connection, so a selection the cache missed still reads ahead.
pub const LANES: usize = 3;

/// Picks the worker's next jobs from what's waiting (`prune`, then the
/// first of the highest rank, with up to `LANES` item reads together):
/// `Peek`s run only when nothing else waits but a `cached` `Get`, so while
/// an arrow is held, reading ahead keeps the pages coming.
pub fn next_jobs(queue: &mut VecDeque<Job>) -> Vec<Job> {
    prune(queue, |j| j);
    take_next(queue, queue.len(), |j| j)
}

/// `next_jobs` among the first `seen` waiting, unpruned.
fn take_next<T>(queue: &mut VecDeque<T>, seen: usize, job: impl Fn(&T) -> &Job) -> Vec<T> {
    let read = |j: &Job| matches!(j, Job::Get { .. } | Job::Peek { .. });
    let Some(first) = pick(queue.iter().take(seen).map(&job)).and_then(|at| queue.remove(at))
    else {
        return Vec::new();
    };
    let mut jobs = vec![first];
    // Anything but a read runs alone, in order.
    while jobs.len() < LANES && read(job(&jobs[0])) {
        match pick(queue.iter().take(seen - jobs.len()).map(&job)) {
            Some(at) if read(job(&queue[at])) => jobs.extend(queue.remove(at)),
            _ => break,
        }
    }
    jobs
}

/// Drops what waits that nobody needs any more: every list, item or code
/// request but the newest (an older one's reply would be dropped as stale),
/// a `cached` `Get` when the same was hurried (a copy waiting), and every
/// `Peek` but the newest batch's.
pub fn prune<T>(queue: &mut VecDeque<T>, job: impl Fn(&T) -> &Job) {
    let newest_at = |rank: &dyn Fn(&Job) -> Option<(u64, bool)>| {
        queue
            .iter()
            .enumerate()
            .filter_map(|(i, item)| Some((rank(job(item))?, std::cmp::Reverse(i), i)))
            .max()
            .map(|(_, _, i)| i)
    };
    let keep_get = newest_at(&|j| match j {
        Job::Get { seq, cached, .. } => Some((*seq, !*cached)),
        _ => None,
    });
    let keep_list = newest_at(&|j| match j {
        Job::List { generation } => Some((*generation, false)),
        _ => None,
    });
    let newest_seq = queue
        .iter()
        .filter_map(|item| match job(item) {
            Job::Get { seq, .. } | Job::Code { seq, .. } => Some(*seq),
            _ => None,
        })
        .max();
    let keep_code = newest_at(&|j| match j {
        Job::Code { seq, .. } if newest_seq.is_none_or(|n| *seq >= n) => Some((*seq, false)),
        _ => None,
    });
    let newest_batch = queue
        .iter()
        .filter_map(|item| match job(item) {
            Job::Peek { batch, .. } => Some(*batch),
            _ => None,
        })
        .max();
    let mut i = 0;
    queue.retain(|item| {
        let at = i;
        i += 1;
        match job(item) {
            Job::Get { .. } => keep_get == Some(at),
            Job::List { .. } => keep_list == Some(at),
            Job::Code { .. } => keep_code == Some(at),
            Job::Peek { batch, .. } => newest_batch.is_none_or(|n| *batch >= n),
            _ => true,
        }
    });
}

/// Where the next job to run is among `jobs`.
fn pick<'a>(jobs: impl Iterator<Item = &'a Job>) -> Option<usize> {
    let rank = |j: &Job| match j {
        Job::Peek { .. } => 1,
        Job::Get { cached: true, .. } => 2,
        _ => 0,
    };
    jobs.enumerate()
        .min_by_key(|(_, j)| rank(j))
        .map(|(i, _)| i)
}

/// A daemon answered on the UI thread by `answer`: each round of requests
/// takes `cost` seconds of the app's clock, picked as the worker picks them
/// (`next_jobs`).
struct Loopback {
    /// What waits, with when it was sent, pruned as the worker would.
    queue: VecDeque<(f64, Job)>,
    answer: fn(Job) -> Option<Done>,
    cost: f64,
    /// When the worker is next free.
    free_at: f64,
    /// The clock at the last drain: what's sent since was sent then.
    last: f64,
    /// The most requests ever waiting at once.
    most: usize,
}

impl Daemon {
    /// Starts the worker. Nothing is sent until the first job.
    #[expect(
        clippy::expect_used,
        reason = "the app can't run without its daemon thread"
    )]
    pub fn spawn(paths: Paths, launch: Launch, window: Window) -> Daemon {
        let (jobs, requests) = channel::<Job>();
        let (results, inbox) = channel();
        let waker: Arc<Mutex<Option<Waker>>> = Arc::default();
        let (watching, stop) = oneshot::channel();
        let post = Post {
            results,
            waker: waker.clone(),
        };
        let watch_post = post.clone();
        let worker_post = post.clone();
        let vault: Arc<Mutex<Option<String>>> = Arc::default();
        let worker_vault = vault.clone();
        let watch_paths = paths.clone();
        std::thread::Builder::new()
            .name("deadbolt-watch".into())
            .spawn(move || watch(watch_paths, window == Window::Main, watch_post, stop))
            .expect("spawning the watch thread");
        std::thread::Builder::new()
            .name("deadbolt-daemon".into())
            .spawn(move || work(paths, launch, worker_vault, requests, worker_post))
            .expect("spawning the daemon thread");
        Daemon(
            Mode::Channel {
                jobs,
                results: post.results,
                inbox,
                waker,
                _watching: Some(watching),
            },
            vault,
        )
    }

    /// A connection that never answers, for scenes and snapshots.
    pub fn offline() -> Daemon {
        Daemon(Mode::Offline, Arc::default())
    }

    /// A daemon `answer` answers, each request taking `cost` seconds of the
    /// app's clock, for scenes and tests that need replies without a socket.
    pub fn loopback(answer: fn(Job) -> Option<Done>, cost: f64) -> Daemon {
        Daemon(
            Mode::Loopback(RefCell::new(Loopback {
                queue: VecDeque::new(),
                answer,
                cost,
                free_at: 0.0,
                last: 0.0,
                most: 0,
            })),
            Arc::default(),
        )
    }

    /// A loopback's requests still waiting, and the most that ever were.
    pub fn backlog(&self) -> Option<(usize, usize)> {
        match &self.0 {
            Mode::Loopback(lb) => {
                let lb = lb.borrow();
                Some((lb.queue.len(), lb.most))
            }
            _ => None,
        }
    }

    /// A connection the caller answers for, in tests: it reads the jobs and
    /// posts the replies.
    pub fn scripted() -> (Daemon, Receiver<Job>, Sender<Done>) {
        let (jobs, requests) = channel();
        let (results, inbox) = channel();
        let daemon = Daemon(
            Mode::Channel {
                jobs,
                results: results.clone(),
                inbox,
                waker: Arc::default(),
                _watching: None,
            },
            Arc::default(),
        );
        (daemon, requests, results)
    }

    /// Names `vault` on the requests sent from now on.
    pub fn set_vault(&self, vault: Option<String>) {
        *self.1.lock().unwrap_or_else(|e| e.into_inner()) = vault;
    }

    pub fn is_live(&self) -> bool {
        !matches!(self.0, Mode::Offline)
    }

    pub fn send(&self, job: Job) {
        match &self.0 {
            Mode::Offline => {}
            Mode::Loopback(lb) => {
                let mut lb = lb.borrow_mut();
                let at = lb.last;
                lb.queue.push_back((at, job));
                prune(&mut lb.queue, |(_, j)| j);
                lb.most = lb.most.max(lb.queue.len());
            }
            Mode::Channel { jobs, results, .. } => {
                // The worker thread can be gone while the app lives (a panic
                // it caught, or its loop ended). Say the daemon went away now,
                // so a request nobody will answer never freezes the window.
                if jobs.send(job).is_err() {
                    results.send(Done::Status(None)).ok();
                }
            }
        }
    }

    pub fn set_waker(&self, waker: Waker) {
        if let Mode::Channel { waker: slot, .. } = &self.0 {
            *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(waker);
        }
    }

    /// What's landed by `now`, on the app's clock.
    pub fn drain(&self, now: f64) -> Vec<Done> {
        match &self.0 {
            Mode::Offline => Vec::new(),
            Mode::Channel { inbox, .. } => inbox.try_iter().collect(),
            Mode::Loopback(lb) => {
                let lb = &mut *lb.borrow_mut();
                let mut done = Vec::new();
                let mut at = lb.free_at;
                while let Some((sent, _)) = lb.queue.front() {
                    at = at.max(*sent);
                    if at + lb.cost > now + 1e-9 {
                        break;
                    }
                    // What was sent by the time the worker's free: sent times only grow.
                    let seen = lb.queue.iter().take_while(|(sent, _)| *sent <= at).count();
                    let jobs = take_next(&mut lb.queue, seen, |(_, j)| j);
                    if jobs.is_empty() {
                        break;
                    }
                    at += lb.cost;
                    done.extend(jobs.into_iter().filter_map(|(_, job)| (lb.answer)(job)));
                }
                lb.free_at = at;
                lb.last = now;
                done
            }
        }
    }
}

/// Bundles always launch their own helper; otherwise the daemon is the
/// `deadbolt` beside this `deadbolt-ui`, else one on the PATH
/// ([`crate::binary::discover`]). Development runs allow an override.
/// A passphrase goes only to Deadbolt's daemon, by its code signature: that
/// program, or for a Developer ID build any daemon the team signed (a Homebrew
/// or npm `deadbolt` the user started first). Talking to that program, the
/// `deadbolt-enclave` beside it must be the one this build pinned (macOS);
/// another daemon checks its own helper against its own pin.
pub fn launch() -> Launch {
    let exe = std::env::current_exe().ok().map(crate::binary::resolved);
    let home = std::env::var_os("HOME")
        .or_else(|| {
            cfg!(windows)
                .then(|| std::env::var_os("USERPROFILE"))
                .flatten()
        })
        .or_else(|| {
            cfg!(windows)
                .then(|| std::env::var_os("LOCALAPPDATA"))
                .flatten()
        })
        .map(std::path::PathBuf::from);
    let search = crate::binary::search_dirs(
        &std::env::var_os("PATH").unwrap_or_default(),
        home.as_deref(),
    );
    let program = crate::binary::discover(
        exe.as_deref(),
        std::env::var_os("DEADBOLT_BIN").as_deref(),
        &search,
        crate::binary::executable,
    );
    let expected = std::fs::canonicalize(&program).unwrap_or_else(|_| program.clone());
    deadbolt_client::set_daemon_check(Box::new(move |socket| {
        use deadbolt_client::peer::{Accepted, check};
        if check(&socket, &expected)? == Accepted::Expected {
            let helper_name = if cfg!(windows) {
                "deadbolt-hello.exe"
            } else {
                "deadbolt-enclave"
            };
            crate::enclave::verify(&expected.with_file_name(helper_name))?;
        }
        Ok(())
    }));
    Launch { program }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_helper_means_a_damaged_app_not_a_missing_command() {
        let missing = || std::io::Error::from(std::io::ErrorKind::NotFound);
        let helper = "/Applications/Deadbolt.app/Contents/Helpers/deadbolt";
        let failure = Failure::from(Error::Spawn(helper.into(), missing()));
        assert!(
            failure.message.contains("Reinstall Deadbolt"),
            "{failure:?}"
        );
        assert!(!failure.message.contains("DEADBOLT_BIN"));
        let failure = Failure::from(Error::Spawn("deadbolt".into(), missing()));
        assert!(failure.message.contains("DEADBOLT_BIN"), "{failure:?}");
    }
}
