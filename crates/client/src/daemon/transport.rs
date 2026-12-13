//! Platform IPC transport for the local Deadbolt daemon: Unix domain sockets
//! on Unix, Named Pipes (`SECURITY_IDENTIFICATION` QoS + bounded async
//! `ERROR_PIPE_BUSY` retry) on Windows.

#[cfg(windows)]
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::time::Duration;

#[cfg(unix)]
use tokio::net::UnixStream;

use super::Error;
use crate::{Paths, peer};

#[cfg(unix)]
pub(super) type Stream = UnixStream;
#[cfg(unix)]
pub(super) type ReadHalf = tokio::net::unix::OwnedReadHalf;
#[cfg(unix)]
pub(super) type WriteHalf = tokio::net::unix::OwnedWriteHalf;

#[cfg(windows)]
pub(super) type Stream = tokio::net::windows::named_pipe::NamedPipeClient;
#[cfg(windows)]
pub(super) type ReadHalf = tokio::io::ReadHalf<Stream>;
#[cfg(windows)]
pub(super) type WriteHalf = tokio::io::WriteHalf<Stream>;

#[cfg(unix)]
pub(super) fn split_stream(stream: Stream) -> (ReadHalf, WriteHalf) {
    stream.into_split()
}

#[cfg(windows)]
pub(super) fn split_stream(stream: Stream) -> (ReadHalf, WriteHalf) {
    tokio::io::split(stream)
}

#[cfg(unix)]
pub(super) fn clone_peer_handle(stream: &Stream) -> Result<peer::PeerHandle, String> {
    use std::os::fd::AsFd;
    stream
        .as_fd()
        .try_clone_to_owned()
        .map(peer::PeerHandle::from_fd)
        .map_err(|e| e.to_string())
}

#[cfg(windows)]
pub(super) fn clone_peer_handle(stream: &Stream) -> Result<peer::PeerHandle, String> {
    use std::os::windows::io::AsHandle;
    stream
        .as_handle()
        .try_clone_to_owned()
        .map(peer::PeerHandle::from_handle)
        .map_err(|e| e.to_string())
}

/// Connects to the daemon's socket/pipe, naming it and the log a person can
/// read when nothing is there to answer.
///
/// On Windows, every open sets `SECURITY_IDENTIFICATION` QoS (blocking
/// Medium-to-High impersonation EoP) and retries `ERROR_PIPE_BUSY` (`231`)
/// with bounded async exponential backoff (2ms..25ms under a single 1.5s
/// deadline) instead of blocking `WaitNamedPipeW`.
pub(super) async fn connect(paths: &Paths) -> Result<Stream, Error> {
    #[cfg(unix)]
    {
        UnixStream::connect(&paths.socket)
            .await
            .map_err(|error| Error::Connect(paths.socket.clone(), paths.log.clone(), error))
    }
    #[cfg(windows)]
    {
        use tokio::net::windows::named_pipe::ClientOptions;

        const BUSY_DEADLINE: Duration = Duration::from_millis(1500);
        const MAX_BACKOFF: Duration = Duration::from_millis(25);

        let deadline = tokio::time::Instant::now() + BUSY_DEADLINE;
        let mut backoff = Duration::from_millis(2);
        loop {
            match ClientOptions::new()
                .security_qos_flags(deadbolt_os::net::SECURITY_IDENTIFICATION)
                .open(&paths.socket)
            {
                Ok(client) => return Ok(client),
                Err(error) if error.raw_os_error() == Some(deadbolt_os::net::ERROR_PIPE_BUSY) => {
                    let now = tokio::time::Instant::now();
                    if now >= deadline {
                        return Err(Error::Connect(
                            paths.socket.clone(),
                            paths.log.clone(),
                            error,
                        ));
                    }
                    let wait = backoff.min(deadline - now);
                    tokio::time::sleep(wait).await;
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                }
                Err(error) => {
                    return Err(Error::Connect(
                        paths.socket.clone(),
                        paths.log.clone(),
                        error,
                    ));
                }
            }
        }
    }
}

/// Working directory for a spawned Windows daemon so it never holds a lock on
/// the user's current working directory (or a test's temporary directory).
#[cfg(windows)]
pub(super) fn windows_daemon_cwd(paths: &Paths) -> Option<PathBuf> {
    std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .or_else(|| paths.data.is_dir().then(|| paths.data.clone()))
        .or_else(|| {
            paths
                .log
                .parent()
                .filter(|p| p.is_dir())
                .map(Path::to_path_buf)
        })
}
