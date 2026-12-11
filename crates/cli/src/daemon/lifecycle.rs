//! Running the daemon: the pid lock, the control socket/pipe, and the accept
//! loop that serves connections until a signal or a `Stop` request.

#[cfg(unix)]
use std::fs;
use std::fs::{File, TryLockError};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
#[cfg(unix)]
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use deadbolt_client::telemetry;
#[cfg(unix)]
use tokio::net::UnixListener;
#[cfg(unix)]
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tracing::{debug, info, warn};

use super::{AbortOnDrop, DRAIN_TIMEOUT, Daemon, biometric, ssh_cleanup, system, updates};
#[cfg(unix)]
use super::{legacy, macos_autofill};
use crate::client::version;
use crate::paths::Paths;
use crate::protocol::MAX_LINE;

/// How long an accept loop first waits after a transient accept error, and
/// the longest it waits while they persist: a resource limit that is being
/// hit (EMFILE, ENFILE) needs room to clear, not a spin.
const ACCEPT_BACKOFF_START: Duration = Duration::from_millis(50);
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_secs(5);
/// At most one accept warning per this, so a limit hit for hours can't fill
/// the log with 20 lines a second.
const ACCEPT_WARN_EVERY: Duration = Duration::from_secs(1);

/// An accept loop's error backoff: doubling from [`ACCEPT_BACKOFF_START`]
/// to [`ACCEPT_BACKOFF_MAX`], back to the start on the next accept.
#[derive(Default)]
struct AcceptBackoff {
    wait: Option<Duration>,
    warned: Option<Instant>,
    /// Errors since the last warning, so the next one says how many.
    suppressed: u64,
}

impl AcceptBackoff {
    /// Records an error and returns how long to wait before accepting again,
    /// logging it at most once per [`ACCEPT_WARN_EVERY`].
    fn failed(&mut self, socket: &'static str, error: &std::io::Error) -> Duration {
        let wait = self.wait.map_or(ACCEPT_BACKOFF_START, |wait| {
            (wait * 2).min(ACCEPT_BACKOFF_MAX)
        });
        self.wait = Some(wait);
        let now = Instant::now();
        let due = self
            .warned
            .is_none_or(|warned| now.duration_since(warned) >= ACCEPT_WARN_EVERY);
        if due {
            warn!(
                socket,
                error = %error,
                suppressed = self.suppressed,
                retry_ms = wait.as_millis() as u64,
                "accepting a connection failed; backing off"
            );
            self.warned = Some(now);
            self.suppressed = 0;
        } else {
            self.suppressed += 1;
            debug!(socket, error = %error, "accepting a connection failed");
        }
        wait
    }

    /// The next accept worked: the loop is back to its fast path.
    fn accepted(&mut self) {
        if self.wait.take().is_some() {
            debug!("accepting connections recovered");
        }
        self.warned = None;
        self.suppressed = 0;
    }
}

/// The most bytes a Unix socket path may hold: `sun_path` is 104 bytes on
/// macOS and 108 on Linux, a trailing NUL included, so a longer path is cut
/// short (and binds somewhere else) or fails with a bare `ENAMETOOLONG`.
#[cfg(target_os = "linux")]
const SOCKET_PATH_MAX: usize = 107;
/// See [`SOCKET_PATH_MAX`]: macOS's `sun_path`, without its NUL.
#[cfg(all(unix, not(target_os = "linux")))]
const SOCKET_PATH_MAX: usize = macos_autofill::SUN_PATH_MAX;

/// Refuses a socket path Unix can't hold ([`SOCKET_PATH_MAX`]).
#[cfg(unix)]
fn check_socket_path(path: &Path) -> Result<()> {
    let len = path.as_os_str().as_encoded_bytes().len();
    if len > SOCKET_PATH_MAX {
        bail!(
            "the daemon socket path {} is {len} bytes; Unix sockets allow at most {SOCKET_PATH_MAX} (check TMPDIR and HOME)",
            path.display(),
        );
    }
    Ok(())
}

/// Runs the daemon until it's stopped. `old_name`: an older build's update
/// started it as `deadbolt agent` and waits for it at the old socket
/// ([`legacy`], Unix only).
pub async fn serve(paths: Paths, old_name: bool) -> Result<()> {
    harden();
    #[cfg(unix)]
    {
        Box::pin(serve_unix(paths, old_name)).await
    }
    #[cfg(windows)]
    {
        let _ = old_name;
        Box::pin(serve_windows(paths)).await
    }
}

#[cfg(unix)]
async fn serve_unix(paths: Paths, old_name: bool) -> Result<()> {
    check_socket_path(&paths.socket)?;
    let runtime = paths.socket.parent().context("socket has no parent")?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(runtime)
        .with_context(|| format!("creating {}", runtime.display()))?;
    // Only this user can reach the socket, from the moment it's bound.
    deadbolt_client::paths::secure_dir(runtime)
        .with_context(|| format!("checking {}", runtime.display()))?;
    let lock = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&paths.lock)
        .with_context(|| format!("opening {}", paths.lock.display()))?;
    match lock.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => bail!(
            "the daemon is already running (socket {}, log {})",
            paths.socket.display(),
            paths.log.display()
        ),
        Err(TryLockError::Error(error)) => return Err(error).context("locking the daemon"),
    }
    legacy::stop(&paths).await;
    remove_socket(&paths.socket)?;
    let listener = UnixListener::bind(&paths.socket)
        .with_context(|| format!("binding {}", paths.socket.display()))?;
    fs::set_permissions(&paths.socket, fs::Permissions::from_mode(0o600))?;
    let old_link = if old_name { legacy::link(&paths) } else { None };

    let env = crate::config::Environment::load();
    let local_net = env.local_net;
    let kdf_cost = env.kdf.m_cost_kib;
    let socket = paths.socket.clone();
    let log = paths.log.clone();
    drop(
        tokio::time::timeout(Duration::from_millis(500), {
            let data_dir = paths.data.clone();
            tokio::task::spawn_blocking(move || biometric::refresh_status_for(&data_dir))
        })
        .await,
    );
    ssh_cleanup::run(&paths);
    let daemon = Daemon::new(paths, local_net, env.kdf);
    // Its own memory and CPU, with a line in the log when either runs away.
    procwatch::watch(if cfg!(debug_assertions) {
        procwatch::Config::dev("deadbolt daemon")
    } else {
        procwatch::Config::release("deadbolt daemon")
    });
    let mut autofill = macos_autofill::bind_default().await;
    // Paths and flags only: what a person needs to find the daemon, its log
    // and where its traces go, never a secret or a vault's name.
    info!(
        pid = std::process::id(),
        version = %version(),
        local_net,
        socket = %socket.display(),
        log = %log.display(),
        autofill_socket = autofill.as_ref().map(|(_, p)| p.display().to_string()),
        filter = crate::active_filter(),
        telemetry = telemetry::active_endpoint().is_some(),
        kdf_cost_kib = kdf_cost,
        "daemon started"
    );
    let (system, events) = mpsc::channel(64);
    let _sources = system::spawn(system);
    let _follow = AbortOnDrop(tokio::spawn(daemon.clone().follow_system(events)));
    let _updates = AbortOnDrop(tokio::spawn(updates::run(daemon.clone())));

    let mut connections = JoinSet::new();
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    // Its own task: locking on an idle timeout waits for an unlock or lock
    // in progress, and the accept loop must keep serving meanwhile.
    let _idle = AbortOnDrop(tokio::spawn({
        let daemon = daemon.clone();
        async move {
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            loop {
                tick.tick().await;
                daemon.check_idle().await;
            }
        }
    }));
    #[cfg(debug_assertions)]
    let _test_parent = watch_test_parent(&daemon);
    let mut control_errors = AcceptBackoff::default();
    let mut autofill_errors = AcceptBackoff::default();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        control_errors.accepted();
                        let daemon = daemon.clone();
                        connections.spawn(async move { daemon.handle(stream, MAX_LINE).await });
                    }
                    // A connection lost between the kernel and here is not
                    // the daemon to die for: log it, back off, let the kernel
                    // recover, and keep the vault served. Returning out of
                    // serve would stop the daemon without draining. The wait
                    // holds the other listener too, which is what a
                    // process-wide limit (EMFILE, ENFILE) leaves anyway; a
                    // spin would only burn CPU.
                    Err(error) => {
                        tokio::time::sleep(control_errors.failed("control", &error)).await;
                    }
                }
            }
            accepted = async {
                match autofill.as_ref() {
                    Some((autofill_listener, _)) => autofill_listener.accept().await,
                    None => std::future::pending().await,
                }
            } => match accepted {
                Ok((stream, _)) => {
                    autofill_errors.accepted();
                    let daemon = daemon.clone();
                    connections.spawn(async move {
                        daemon
                            .handle_on(
                                stream,
                                crate::protocol::MAX_AUTOFILL_LINE,
                                macos_autofill::SocketKind::AutoFill,
                            )
                            .await
                    });
                }
                // The same: a transient accept error never ends the daemon.
                Err(error) => {
                    tokio::time::sleep(autofill_errors.failed("autofill", &error)).await;
                }
            },
            Some(result) = connections.join_next(), if !connections.is_empty() => report_connection(result),
            _ = daemon.shutdown.notified() => break,
            _ = terminate.recv() => break,
            _ = interrupt.recv() => break,
        }
    }
    info!(
        socket = %socket.display(),
        log = %log.display(),
        "daemon stopping"
    );
    drop(listener);
    let autofill_socket = autofill.take().map(|(autofill_listener, path)| {
        drop(autofill_listener);
        path
    });
    daemon.cancel_biometric_prompt();
    daemon.retire_asks_for_shutdown().await;
    daemon.interrupt_op();
    daemon.watchers.stopping();
    daemon.stop_sends().await;
    drain_connections(&mut connections).await;
    daemon.lock().await;
    if let Some(old_link) = old_link {
        drop(remove_socket(&old_link));
    }
    remove_socket(&socket)?;
    if let Some(autofill_socket) = autofill_socket {
        drop(remove_socket(&autofill_socket));
    }
    drop(lock);
    Ok(())
}

#[cfg(windows)]
async fn serve_windows(paths: Paths) -> Result<()> {
    let runtime = paths.lock.parent().context("lock has no parent")?;
    deadbolt_os::fs::create_private_dir_all(runtime)
        .with_context(|| format!("creating {}", runtime.display()))?;
    deadbolt_client::paths::secure_dir(runtime)
        .with_context(|| format!("checking {}", runtime.display()))?;
    let lock = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&paths.lock)
        .with_context(|| format!("opening {}", paths.lock.display()))?;
    match lock.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => bail!(
            "the daemon is already running (pipe {}, log {})",
            paths.socket.display(),
            paths.log.display()
        ),
        Err(TryLockError::Error(error)) => return Err(error).context("locking the daemon"),
    }
    let mut listener = Some(
        deadbolt_os::net::create_named_pipe_server(&paths.socket, true)
            .with_context(|| format!("binding {}", paths.socket.display()))?,
    );

    let env = crate::config::Environment::load();
    let local_net = env.local_net;
    let kdf_cost = env.kdf.m_cost_kib;
    let socket = paths.socket.clone();
    let log = paths.log.clone();
    drop(
        tokio::time::timeout(Duration::from_millis(500), {
            let data_dir = paths.data.clone();
            tokio::task::spawn_blocking(move || biometric::refresh_status_for(&data_dir))
        })
        .await,
    );
    ssh_cleanup::run(&paths);
    let daemon = Daemon::new(paths, local_net, env.kdf);
    info!(
        pid = std::process::id(),
        version = %version(),
        local_net,
        socket = %socket.display(),
        log = %log.display(),
        filter = crate::active_filter(),
        telemetry = telemetry::active_endpoint().is_some(),
        kdf_cost_kib = kdf_cost,
        "daemon started"
    );
    let (system, events) = mpsc::channel(64);
    let _sources = system::spawn(system);
    let _follow = AbortOnDrop(tokio::spawn(daemon.clone().follow_system(events)));
    let _updates = AbortOnDrop(tokio::spawn(updates::run(daemon.clone())));

    let mut connections = JoinSet::new();
    let mut ctrl_break = tokio::signal::windows::ctrl_break()?;
    let mut ctrl_close = tokio::signal::windows::ctrl_close()?;
    let mut ctrl_shutdown = tokio::signal::windows::ctrl_shutdown()?;
    let _idle = AbortOnDrop(tokio::spawn({
        let daemon = daemon.clone();
        async move {
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            loop {
                tick.tick().await;
                daemon.check_idle().await;
            }
        }
    }));
    #[cfg(debug_assertions)]
    let _test_parent = watch_test_parent(&daemon);
    let mut control_errors = AcceptBackoff::default();
    'accept: while let Some(server) = listener.as_ref() {
        tokio::select! {
            connected = server.connect() => {
                match connected {
                    Ok(()) => {
                        control_errors.accepted();
                        // CRITICAL: create the next listening pipe instance
                        // synchronously BEFORE spawning the connection handler
                        // so a burst of concurrent clients never hits
                        // `ERROR_FILE_NOT_FOUND` (pipe vanished between
                        // connects).
                        let Some(client_pipe) = listener.take() else {
                            break 'accept;
                        };
                        match deadbolt_os::net::create_named_pipe_server(&socket, false) {
                            Ok(next) => {
                                listener = Some(next);
                                let daemon = daemon.clone();
                                connections.spawn(async move { daemon.handle(client_pipe, MAX_LINE).await });
                            }
                            Err(error) => {
                                let wait = control_errors.failed("control", &error);
                                let daemon_for_conn = daemon.clone();
                                connections.spawn(async move {
                                    daemon_for_conn.handle(client_pipe, MAX_LINE).await
                                });
                                tokio::select! {
                                    () = tokio::time::sleep(wait) => {}
                                    _ = daemon.shutdown.notified() => break 'accept,
                                }
                                loop {
                                    match deadbolt_os::net::create_named_pipe_server(&socket, false) {
                                        Ok(next) => {
                                            listener = Some(next);
                                            break;
                                        }
                                        Err(retry_err) => {
                                            let w = control_errors.failed("control", &retry_err);
                                            tokio::select! {
                                                () = tokio::time::sleep(w) => {}
                                                _ = daemon.shutdown.notified() => break 'accept,
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Err(error) => {
                        tokio::time::sleep(control_errors.failed("control", &error)).await;
                    }
                }
            }
            Some(result) = connections.join_next(), if !connections.is_empty() => report_connection(result),
            _ = daemon.shutdown.notified() => break,
            _ = tokio::signal::ctrl_c() => break,
            _ = ctrl_break.recv() => break,
            _ = ctrl_close.recv() => break,
            _ = ctrl_shutdown.recv() => break,
        }
    }
    info!(
        socket = %socket.display(),
        log = %log.display(),
        "daemon stopping"
    );
    drop(listener);
    daemon.cancel_biometric_prompt();
    daemon.retire_asks_for_shutdown().await;
    daemon.interrupt_op();
    daemon.watchers.stopping();
    daemon.stop_sends().await;
    drain_connections(&mut connections).await;
    daemon.lock().await;
    drop(lock);
    Ok(())
}

/// Keeps keys out of core dumps and, where the OS allows, away from other
/// processes and debuggers, before the daemon holds any. In release builds,
/// macOS `PT_DENY_ATTACH` / Windows protected process DACL is unconditional;
/// debug builds and tests leave it off so debuggers can attach. A refusal (a
/// sandbox or container) is logged, and the daemon runs on without it.
fn harden() {
    let report = deadbolt_os::mem::harden_process(deadbolt_os::mem::HardeningOptions {
        deny_debugger: !cfg!(any(debug_assertions, test)),
        gui: false,
    });
    info!(
        core_dumps = %report.core_dumps,
        dumpable = %report.dumpable,
        debugger = %report.debugger,
        "process hardened"
    );
    for (protection, outcome) in report.failures() {
        warn!(protection, %outcome, "process hardening failed; running without it");
    }
}

#[cfg(unix)]
pub(crate) fn remove_socket(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).context("removing control socket"),
    }
}

fn report_connection(result: Result<Result<()>, tokio::task::JoinError>) {
    match result {
        Ok(Ok(())) => {}
        Ok(Err(error)) => warn!("control connection failed: {error:#}"),
        Err(error) => warn!("control connection task failed: {error}"),
    }
}

pub(super) async fn drain_connections(connections: &mut JoinSet<Result<()>>) {
    let drain = async {
        while let Some(result) = connections.join_next().await {
            report_connection(result);
        }
    };
    if tokio::time::timeout(DRAIN_TIMEOUT, drain).await.is_err() {
        warn!("control connections did not finish during shutdown; cancelling them");
        connections.shutdown().await;
    }
}

/// A debug build's daemon started by a test (`DEADBOLT_TEST_PARENT_PID`, set
/// by the CLI integration tests) stops once that test's process is gone, by
/// the same path as `debug daemon stop`, so its `deadbolt-enclave watch`
/// child goes with it. A test binary killed before its cleanup runs (a
/// SIGPIPE from piping its output into `head`, a SIGKILL) otherwise leaves
/// its daemons running.
#[cfg(all(unix, debug_assertions))]
fn watch_test_parent(daemon: &std::sync::Arc<Daemon>) -> Option<AbortOnDrop> {
    let parent = crate::config::test_env("DEADBOLT_TEST_PARENT_PID")?
        .parse::<i32>()
        .ok()
        .and_then(rustix::process::Pid::from_raw)?;
    let daemon = daemon.clone();
    Some(AbortOnDrop(tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(500));
        loop {
            tick.tick().await;
            // Only `ESRCH` proves it gone: `EPERM` is a live process.
            if rustix::process::test_kill_process(parent) == Err(rustix::io::Errno::SRCH) {
                info!(
                    parent = parent.as_raw_nonzero().get(),
                    "test process gone; stopping"
                );
                daemon.shutdown.notify_one();
                return;
            }
        }
    })))
}

#[cfg(all(windows, debug_assertions))]
fn watch_test_parent(daemon: &std::sync::Arc<Daemon>) -> Option<AbortOnDrop> {
    use std::os::windows::io::AsHandle;
    let parent_pid = crate::config::test_env("DEADBOLT_TEST_PARENT_PID")?
        .parse::<u32>()
        .ok()?;
    let daemon = daemon.clone();
    Some(AbortOnDrop(tokio::spawn(async move {
        let handle = match deadbolt_os::process::open_process_limited(parent_pid) {
            Ok(h) => h,
            Err(deadbolt_os::process::Absent::Gone) => {
                info!(parent = parent_pid, "test process gone; stopping");
                daemon.shutdown.notify_one();
                return;
            }
            Err(deadbolt_os::process::Absent::Unreadable) => return,
        };
        let mut tick = tokio::time::interval(Duration::from_millis(500));
        loop {
            tick.tick().await;
            if !deadbolt_os::process::is_alive(handle.as_handle()) {
                info!(parent = parent_pid, "test process gone; stopping");
                daemon.shutdown.notify_one();
                return;
            }
        }
    })))
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::path::PathBuf;

    use super::*;

    /// Accept errors double the wait from 50 ms to 5 s, and one accept
    /// puts the loop straight back on its fast path.
    #[test]
    fn accept_errors_back_off_and_recover() {
        let error = std::io::Error::from_raw_os_error(24); // EMFILE
        let mut backoff = AcceptBackoff::default();
        assert_eq!(backoff.failed("control", &error), ACCEPT_BACKOFF_START);
        assert_eq!(
            backoff.failed("control", &error),
            Duration::from_millis(100)
        );
        assert_eq!(
            backoff.failed("control", &error),
            Duration::from_millis(200)
        );
        let mut last = Duration::ZERO;
        for _ in 0..20 {
            last = backoff.failed("control", &error);
            assert!(last <= ACCEPT_BACKOFF_MAX, "{last:?}");
        }
        assert_eq!(last, ACCEPT_BACKOFF_MAX, "the wait stops growing at 5 s");
        backoff.accepted();
        assert_eq!(backoff.failed("control", &error), ACCEPT_BACKOFF_START);
    }

    /// A persistent error warns once and then counts, rather than writing
    /// a line per failed accept.
    #[test]
    fn accept_warnings_are_rate_limited() {
        let error = std::io::Error::from_raw_os_error(24);
        let mut backoff = AcceptBackoff::default();
        backoff.failed("control", &error);
        assert_eq!(backoff.suppressed, 0);
        for _ in 0..20 {
            backoff.failed("control", &error);
        }
        assert_eq!(backoff.suppressed, 20, "quiet, but counted");
        backoff.accepted();
        assert_eq!(backoff.suppressed, 0);
    }

    /// A path at the limit is accepted; one byte over is refused by name,
    /// instead of by the kernel's bare `ENAMETOOLONG`.
    #[cfg(unix)]
    #[test]
    fn a_socket_path_over_the_limit_is_refused() {
        let at = PathBuf::from("x".repeat(SOCKET_PATH_MAX));
        assert!(check_socket_path(&at).is_ok());
        let over = PathBuf::from("x".repeat(SOCKET_PATH_MAX + 1));
        let error = check_socket_path(&over).unwrap_err().to_string();
        assert!(
            error.contains(&format!("{} bytes", SOCKET_PATH_MAX + 1)),
            "{error}"
        );
        assert!(
            error.contains(&format!("at most {SOCKET_PATH_MAX}")),
            "{error}"
        );
    }
}
