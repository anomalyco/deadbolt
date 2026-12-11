//! Which process holds the client end of a loopback TCP connection, looked
//! for only in one process tree, plus platform peer-credential helpers (Unix
//! socket credentials and Windows Named Pipe peer PID & impersonated identity).

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

#[cfg(not(windows))]
use std::collections::{HashSet, VecDeque};

#[cfg(target_os = "linux")]
pub use linux::{PeerCredentials, peer_credentials};
#[cfg(target_os = "macos")]
pub use macos::{local_peer_token, local_peer_uid};
#[cfg(windows)]
pub use windows::{
    ERROR_PIPE_BUSY, PipeClientIdentity, SECURITY_IDENTIFICATION,
    SECURITY_IMPERSONATION_LEVEL_IDENTIFICATION, create_named_pipe_server, pipe_client_identity,
    pipe_client_impersonation_level, pipe_client_matches_current_user, pipe_client_pid,
    pipe_client_sid_bytes, pipe_server_pid,
};

/// The audit token's effective uid (`token[1]`).
#[cfg(unix)]
pub fn audit_token_euid(token: &[u32; 8]) -> u32 {
    token[1]
}

/// The audit token's pid (`token[5]`).
#[cfg(unix)]
pub fn audit_token_pid(token: &[u32; 8]) -> u32 {
    token[5]
}

/// The audit token's pid version (`token[7]`): a pid reused after its process
/// exits has a new one.
#[cfg(unix)]
pub fn audit_token_pidver(token: &[u32; 8]) -> u32 {
    token[7]
}

/// A connection to a server on `127.0.0.1`, as the server's `accept()` saw
/// it: the client's port and the server's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LoopbackConnection {
    pub client_port: u16,
    pub server_port: u16,
}

/// The most processes a tree walk visits.
pub const MAX_SUBTREE: usize = 4096;

/// `127.0.0.1` as `in_addr`'s bytes.
#[cfg(any(target_os = "macos", target_os = "linux", windows))]
pub(crate) const LOOPBACK: [u8; 4] = [127, 0, 0, 1];
/// `::ffff:127.0.0.1`, a dual-stack socket's view of it.
#[cfg(any(target_os = "macos", target_os = "linux", windows))]
pub(crate) const MAPPED_LOOPBACK: [u8; 16] =
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1];

#[cfg(target_os = "linux")]
use linux::{Socket, children};
#[cfg(target_os = "macos")]
use macos::{Socket, children};
#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
use other::{Socket, children};
#[cfg(windows)]
use windows::Socket;

/// `root` and its live descendants, `root` first, breadth first, at most
/// [`MAX_SUBTREE`]. Tests walk a tree to check the owner lookup.
#[cfg(test)]
pub fn subtree(root: u32) -> Vec<u32> {
    let mut order = Vec::new();
    walk(root, |pid| {
        order.push(pid);
        false
    });
    order
}

/// The process in `root`'s tree (itself included) that holds the client
/// end of `connection`, if any. Tests use it; the broker wants the confirmed
/// walk below.
#[cfg(test)]
pub fn owner_in_subtree(root: u32, connection: LoopbackConnection) -> Option<u32> {
    let socket = Socket::find(connection)?;
    #[cfg(windows)]
    {
        let candidate = socket.owner_pid();
        walk(root, |pid| pid == candidate)
    }
    #[cfg(not(windows))]
    {
        // Most connections come from the root or its first children: check
        // each pid as the walk reaches it instead of listing the tree first.
        walk(root, |pid| socket.held_by(pid))
    }
}

/// Like [`owner_in_subtree`], but the owner must pass `confirm` and then,
/// asked again of the same socket, still hold it: whatever `confirm` read
/// about the owner (its start time, its ancestry) is about the process that
/// holds the socket now, not one whose pid was reused mid-check.
pub fn owner_in_subtree_confirmed(
    root: u32,
    connection: LoopbackConnection,
    confirm: &mut dyn FnMut(u32) -> bool,
) -> Option<u32> {
    let socket = Socket::find(connection)?;
    #[cfg(windows)]
    let owner = {
        let candidate = socket.owner_pid();
        walk(root, |pid| pid == candidate)?
    };
    #[cfg(not(windows))]
    let owner = walk(root, |pid| socket.held_by(pid))?;
    (confirm(owner) && socket.held_by(owner)).then_some(owner)
}

/// Whether `pid` holds the client end of `connection`.
#[cfg(test)]
pub fn holds(pid: u32, connection: LoopbackConnection) -> bool {
    Socket::find(connection).is_some_and(|socket| socket.held_by(pid))
}

/// Visits `root` and its descendants breadth first until `stop` says so,
/// and returns the pid it stopped at. A pid listed twice (a race with
/// exits and forks) is visited once.
#[cfg(not(windows))]
fn walk(root: u32, mut stop: impl FnMut(u32) -> bool) -> Option<u32> {
    let mut seen = HashSet::from([root]);
    let mut queue = VecDeque::from([root]);
    while let Some(pid) = queue.pop_front() {
        if stop(pid) {
            return Some(pid);
        }
        for child in children(pid) {
            if seen.len() >= MAX_SUBTREE {
                break;
            }
            if child != 0 && seen.insert(child) {
                queue.push_back(child);
            }
        }
    }
    None
}

#[cfg(windows)]
fn walk(root: u32, stop: impl FnMut(u32) -> bool) -> Option<u32> {
    windows::walk_subtree(root, stop)
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
mod other {
    use super::LoopbackConnection;

    /// No lookup on this platform: nothing is found, so the broker refuses.
    pub(super) struct Socket;

    impl Socket {
        pub(super) fn find(_connection: LoopbackConnection) -> Option<Self> {
            None
        }

        pub(super) fn held_by(&self, _pid: u32) -> bool {
            false
        }
    }

    pub(super) fn children(_pid: u32) -> Vec<u32> {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use super::*;

    const CHILD: &str = "DEADBOLT_OS_NET_CONNECT";
    const SLEEPER: &str = "DEADBOLT_OS_NET_SLEEPER";

    fn listen() -> (TcpListener, u16) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        (listener, port)
    }

    /// `accept`, giving up after 30 seconds.
    fn accept(listener: &TcpListener) -> (TcpStream, SocketAddr) {
        listener.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            match listener.accept() {
                Ok(accepted) => return accepted,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "nobody connected");
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("{e}"),
            }
        }
    }

    #[test]
    fn this_process_holds_its_own_connection() {
        let (listener, server_port) = listen();
        let _client = TcpStream::connect(("127.0.0.1", server_port)).unwrap();
        let (_server, peer) = accept(&listener);
        let connection = LoopbackConnection {
            client_port: peer.port(),
            server_port,
        };
        let me = std::process::id();
        assert!(holds(me, connection));
        assert_eq!(owner_in_subtree(me, connection), Some(me));
        assert_eq!(subtree(me).first(), Some(&me));
        // A connection nobody holds.
        let other = LoopbackConnection {
            client_port: peer.port(),
            server_port: server_port.wrapping_add(1),
        };
        assert_eq!(owner_in_subtree(me, other), None);

        let mut times: Vec<Duration> = (0..100)
            .map(|_| {
                let start = Instant::now();
                assert_eq!(owner_in_subtree(me, connection), Some(me));
                start.elapsed()
            })
            .collect();
        times.sort();
        eprintln!("owner_in_subtree: p50 {:?}, p95 {:?}", times[49], times[94]);
        assert!(times[94] < Duration::from_millis(50), "{:?}", times[94]);
    }

    /// Run by [`a_process_is_found_only_in_its_own_tree`]: connects, and
    /// holds the connection until its stdin closes.
    #[test]
    fn connecting_child() {
        if std::env::var_os(SLEEPER).is_some() {
            let mut rest = Vec::new();
            let _read = std::io::stdin().read_to_end(&mut rest);
            return;
        }
        let Some(port) = std::env::var_os(CHILD) else {
            return;
        };
        let port: u16 = port.to_str().unwrap().parse().unwrap();
        let stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let mut rest = Vec::new();
        std::io::stdin().read_to_end(&mut rest).unwrap();
        drop(stream);
    }

    #[test]
    fn a_process_is_found_only_in_its_own_tree() {
        let (listener, server_port) = listen();
        // An unrelated process: the authorized root in this test.
        let mut outsider = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "net::tests::connecting_child", "--nocapture"])
            .env(SLEEPER, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "net::tests::connecting_child", "--nocapture"])
            .env(CHILD, server_port.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let (_server, peer) = accept(&listener);
        let connection = LoopbackConnection {
            client_port: peer.port(),
            server_port,
        };
        let me = std::process::id();
        let child_pid = child.id();
        assert_eq!(owner_in_subtree(outsider.id(), connection), None);
        assert!(!holds(me, connection));
        assert!(!holds(outsider.id(), connection));
        assert_eq!(owner_in_subtree(child_pid, connection), Some(child_pid));
        // It is this process's descendant, so this tree finds it too.
        assert_eq!(owner_in_subtree(me, connection), Some(child_pid));
        // The owner is handed to the check, and refused if it fails it.
        let mut asked = Vec::new();
        let mut confirm = |pid| {
            asked.push(pid);
            true
        };
        assert_eq!(
            owner_in_subtree_confirmed(me, connection, &mut confirm),
            Some(child_pid)
        );
        assert_eq!(asked, [child_pid]);
        assert_eq!(
            owner_in_subtree_confirmed(me, connection, &mut |_| false),
            None
        );
        assert!(subtree(me).contains(&child_pid));
        assert!(!subtree(outsider.id()).contains(&child_pid));

        drop(child.stdin.take());
        assert!(child.wait().unwrap().success());
        drop(outsider.stdin.take());
        assert!(outsider.wait().unwrap().success());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn unix_socket_reports_peer_token_and_uid() {
        use std::os::fd::AsFd;
        use std::os::unix::net::UnixStream;

        let (ours, theirs) = UnixStream::pair().unwrap();
        let token = local_peer_token(ours.as_fd()).unwrap();
        let uid = local_peer_uid(ours.as_fd()).unwrap();
        assert_eq!(audit_token_pid(&token), std::process::id());
        assert_eq!(audit_token_euid(&token), uid);
        assert_eq!(audit_token_pidver(&token), token[7]);
        // LOCAL_PEERCRED stays readable after the peer closes its end.
        drop(theirs);
        assert_eq!(local_peer_uid(ours.as_fd()).unwrap(), uid);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unix_socket_reports_peer_credentials() {
        use std::os::fd::AsFd;
        use std::os::unix::net::UnixStream;

        let (ours, _theirs) = UnixStream::pair().unwrap();
        let creds = peer_credentials(ours.as_fd()).unwrap();
        assert_eq!(creds.pid, i32::try_from(std::process::id()).unwrap());
    }
}
