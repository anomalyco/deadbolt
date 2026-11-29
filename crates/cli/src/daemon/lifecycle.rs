//! Running the daemon: the pid lock, the control socket, and the accept loop
//! that serves connections until a signal or a `Stop` request.

use std::fs::{self, File, TryLockError};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tokio::net::UnixListener;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tracing::{info, warn};

use super::{
    AbortOnDrop, DRAIN_TIMEOUT, Daemon, biometric, legacy, macos_autofill, ssh_cleanup, system,
    updates,
};
use crate::client::version;
use crate::paths::Paths;
use crate::protocol::MAX_LINE;

/// How long an accept loop waits after a transient accept error before
/// trying again.
const ACCEPT_RETRY: Duration = Duration::from_millis(50);

/// The most bytes a Unix socket path may hold: `sun_path` is 104 bytes on
/// macOS and 108 on Linux, a trailing NUL included, so a longer path is cut
/// short (and binds somewhere else) or fails with a bare `ENAMETOOLONG`.
#[cfg(target_os = "linux")]
const SOCKET_PATH_MAX: usize = 107;
/// See [`SOCKET_PATH_MAX`]: macOS's `sun_path`, without its NUL.
#[cfg(not(target_os = "linux"))]
const SOCKET_PATH_MAX: usize = macos_autofill::SUN_PATH_MAX;

/// Refuses a socket path Unix can't hold ([`SOCKET_PATH_MAX`]).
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
/// ([`legacy`]).
pub async fn serve(paths: Paths, old_name: bool) -> Result<()> {
    harden();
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
        Err(TryLockError::WouldBlock) => bail!("the daemon is already running"),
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
    let socket = paths.socket.clone();
    drop(
        tokio::time::timeout(
            Duration::from_millis(500),
            tokio::task::spawn_blocking(biometric::refresh_status),
        )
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
    info!(
        pid = std::process::id(),
        version = %version(),
        local_net,
        autofill_socket = autofill.as_ref().map(|(_, p)| p.display().to_string()),
        "daemon started"
    );
    let (system, events) = mpsc::channel(8);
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
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        let daemon = daemon.clone();
                        connections.spawn(async move { daemon.handle(stream, MAX_LINE).await });
                    }
                    // A connection lost between the kernel and here is not
                    // the daemon to die for: log it, let the kernel recover,
                    // and keep the vault served. Returning out of serve
                    // would stop the daemon without draining.
                    Err(error) => {
                        warn!("accepting a control connection failed: {error}");
                        tokio::time::sleep(ACCEPT_RETRY).await;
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
                    warn!("accepting a macOS AutoFill connection failed: {error}");
                    tokio::time::sleep(ACCEPT_RETRY).await;
                }
            },
            Some(result) = connections.join_next(), if !connections.is_empty() => report_connection(result),
            _ = daemon.shutdown.notified() => break,
            _ = terminate.recv() => break,
            _ = interrupt.recv() => break,
        }
    }
    info!("daemon stopping");
    drop(listener);
    let autofill_socket = autofill.take().map(|(autofill_listener, path)| {
        drop(autofill_listener);
        path
    });
    daemon.cancel_biometric_prompt();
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

/// Keeps keys out of core dumps and, where the OS allows, away from other
/// processes and debuggers, before the daemon holds any. In release builds,
/// macOS `PT_DENY_ATTACH` is unconditional; debug builds and tests leave it
/// off so debuggers can attach. A refusal (a sandbox or container) is logged,
/// and the daemon runs on without it.
fn harden() {
    let report = deadbolt_os::mem::harden_process(deadbolt_os::mem::HardeningOptions {
        deny_debugger: !cfg!(any(debug_assertions, test)),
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

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    /// A path at the limit is accepted; one byte over is refused by name,
    /// instead of by the kernel's bare `ENAMETOOLONG`.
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
