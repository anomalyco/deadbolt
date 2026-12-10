//! Linux loopback socket owner lookup (`NETLINK_SOCK_DIAG` / `/proc/net/tcp`)
//! and `SO_PEERCRED` peer credentials.

#![expect(unsafe_code, reason = "peer-credential getsockopt(SO_PEERCRED) call")]

use std::fs;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rustix::net::netlink::{self, SocketAddrNetlink};
use rustix::net::sockopt::{Timeout, set_socket_timeout};
use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType};

use super::{LOOPBACK, LoopbackConnection, MAPPED_LOOPBACK};

/// The peer's pid and effective uid (`getsockopt(SOL_SOCKET, SO_PEERCRED)`)
/// on a connected Unix socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCredentials {
    pub pid: i32,
    pub uid: u32,
}

/// The peer's credentials (`getsockopt(SOL_SOCKET, SO_PEERCRED)`) on a
/// connected Unix socket.
pub fn peer_credentials(fd: BorrowedFd<'_>) -> io::Result<PeerCredentials> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `fd` is a valid open descriptor for the duration of the call, and
    // `cred` is writable for `len` bytes, matching `struct ucred`.
    let status = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    if usize::try_from(len).ok() != Some(size_of::<libc::ucred>()) {
        return Err(io::Error::other("unexpected SO_PEERCRED length"));
    }
    Ok(PeerCredentials {
        pid: cred.pid,
        uid: cred.uid,
    })
}

/// Set only when the kernel rejects `SOCK_DIAG`/`INET_DIAG` as
/// `Unsupported` (no diag handler for the family or protocol). A missing
/// socket (`ENOENT`), a timeout or any other transient failure never
/// latches it, so netlink is asked again on the next lookup.
static NO_NETLINK: AtomicBool = AtomicBool::new(false);

/// The connection's socket, by inode.
pub(super) struct Socket {
    link: String,
}

impl Socket {
    pub(super) fn find(connection: LoopbackConnection) -> Option<Self> {
        let of = |inode: u64| Self {
            link: format!("socket:[{inode}]"),
        };
        if !NO_NETLINK.load(Ordering::Relaxed) {
            match by_netlink(connection) {
                Ok(Lookup::Found(inode)) => return Some(of(inode)),
                // Only a kernel that cannot answer `SOCK_DIAG`/`INET_DIAG`
                // latches. A missing socket (`ENOENT`), a full fd table or a
                // recv timeout may not repeat, so the next call asks netlink
                // again instead of scanning the tables forever.
                Ok(Lookup::Unsupported) => NO_NETLINK.store(true, Ordering::Relaxed),
                Ok(Lookup::Absent) | Err(_) => {}
            }
        }
        let inode = ["/proc/net/tcp", "/proc/net/tcp6"]
            .into_iter()
            .filter_map(|table| fs::read_to_string(table).ok())
            .find_map(|text| inode_in(&text, connection))?;
        Some(of(inode))
    }

    pub(super) fn held_by(&self, pid: u32) -> bool {
        let Ok(fds) = fs::read_dir(format!("/proc/{pid}/fd")) else {
            return false;
        };
        fds.flatten().any(|fd| {
            fs::read_link(fd.path()).is_ok_and(|target| target.as_os_str() == self.link.as_str())
        })
    }
}

/// `SOCK_DIAG_BY_FAMILY`, `NLM_F_REQUEST` and `NLMSG_ERROR` (`<linux/netlink.h>`,
/// `<linux/sock_diag.h>`).
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLM_F_REQUEST: u16 = 1;
const NLMSG_ERROR: u16 = 2;
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;
const IPPROTO_TCP: u8 = 6;
const ENOENT: i32 = 2;
/// A request: `nlmsghdr` (16 bytes) and `inet_diag_req_v2` (56), whose
/// `inet_diag_sockid` starts at 24.
const REQUEST: usize = 72;
/// In a reply's `inet_diag_msg` (after the 16-byte header): the ports at
/// 20 and 22, the inode at 84.
const REPLY_SPORT: usize = 20;
const REPLY_DPORT: usize = 22;
const REPLY_INODE: usize = 84;

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn port_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

/// A `NETLINK_SOCK_DIAG` lookup's answer.
#[derive(Debug)]
enum Lookup {
    /// The socket's inode.
    Found(u64),
    /// No such socket, or a failure that may not repeat.
    Absent,
    /// This kernel has no `SOCK_DIAG`/`INET_DIAG` to answer with.
    Unsupported,
}

/// Whether `errno` says the kernel lacks `SOCK_DIAG` or `INET_DIAG`:
/// `EINVAL`/`ENOPROTOOPT` is a `NLMSG_ERROR` for a family or protocol it
/// has no diag handler for.
fn unsupported(errno: rustix::io::Errno) -> bool {
    matches!(
        errno,
        rustix::io::Errno::PROTONOSUPPORT
            | rustix::io::Errno::AFNOSUPPORT
            | rustix::io::Errno::INVAL
            | rustix::io::Errno::NOPROTOOPT
    )
}

/// The client socket's inode by one exact `NETLINK_SOCK_DIAG` lookup,
/// as IPv4 then as a dual-stack socket's v4-mapped address.
fn by_netlink(connection: LoopbackConnection) -> rustix::io::Result<Lookup> {
    let fd = match rustix::net::socket_with(
        AddressFamily::NETLINK,
        SocketType::DGRAM,
        SocketFlags::CLOEXEC,
        Some(netlink::SOCK_DIAG),
    ) {
        Ok(fd) => fd,
        Err(errno) if unsupported(errno) => return Ok(Lookup::Unsupported),
        Err(errno) => return Err(errno),
    };
    set_socket_timeout(&fd, Timeout::Recv, Some(Duration::from_millis(500)))?;
    for (family, address) in [(AF_INET, &LOOPBACK[..]), (AF_INET6, &MAPPED_LOOPBACK[..])] {
        let mut request = [0u8; REQUEST];
        request[0..4].copy_from_slice(&(REQUEST as u32).to_ne_bytes());
        request[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        request[6..8].copy_from_slice(&NLM_F_REQUEST.to_ne_bytes());
        request[8..12].copy_from_slice(&1u32.to_ne_bytes());
        request[16] = family;
        request[17] = IPPROTO_TCP;
        // Every state.
        request[20..24].copy_from_slice(&u32::MAX.to_ne_bytes());
        // The socket's own end, then its peer, then no interface or cookie.
        request[24..26].copy_from_slice(&connection.client_port.to_be_bytes());
        request[26..28].copy_from_slice(&connection.server_port.to_be_bytes());
        request[28..28 + address.len()].copy_from_slice(address);
        request[44..44 + address.len()].copy_from_slice(address);
        request[64..72].copy_from_slice(&[0xff; 8]);
        rustix::net::sendto(
            &fd,
            &request,
            SendFlags::empty(),
            &SocketAddrNetlink::new(0, 0),
        )?;
        let mut reply = [0u8; 4096];
        let (length, _) = rustix::net::recv(&fd, &mut reply[..], RecvFlags::empty())?;
        let reply = &reply[..length.min(reply.len())];
        match u16_at(reply, 4) {
            Some(SOCK_DIAG_BY_FAMILY)
                if port_at(reply, REPLY_SPORT) == Some(connection.client_port)
                    && port_at(reply, REPLY_DPORT) == Some(connection.server_port) =>
            {
                return Ok(match u32_at(reply, REPLY_INODE).filter(|i| *i != 0) {
                    Some(inode) => Lookup::Found(u64::from(inode)),
                    None => Lookup::Absent,
                });
            }
            Some(NLMSG_ERROR) => {
                let errno = u32_at(reply, 16).map_or(0, |e| (e as i32).wrapping_neg());
                // `ENOENT`: this family has no such socket (or no
                // `INET_DIAG`, which is not provable here; both fall back
                // to the tables without latching).
                if errno != ENOENT {
                    let errno = rustix::io::Errno::from_raw_os_error(errno);
                    return if unsupported(errno) {
                        Ok(Lookup::Unsupported)
                    } else {
                        Err(errno)
                    };
                }
            }
            _ => return Err(rustix::io::Errno::PROTO),
        }
    }
    Ok(Lookup::Absent)
}

/// A `/proc/net/tcp{,6}` address, `0100007F:1F90`: the address as the
/// kernel's native-order words, then the port.
fn address(text: &str) -> Option<(Vec<u8>, u16)> {
    let (address, port) = text.split_once(':')?;
    if address.is_empty() || address.len() % 8 != 0 {
        return None;
    }
    let mut bytes = Vec::with_capacity(address.len() / 2);
    for word in address.as_bytes().chunks(8) {
        let word = std::str::from_utf8(word).ok()?;
        bytes.extend(u32::from_str_radix(word, 16).ok()?.to_ne_bytes());
    }
    Some((bytes, u16::from_str_radix(port, 16).ok()?))
}

fn is_loopback(bytes: &[u8]) -> bool {
    bytes == LOOPBACK || bytes == MAPPED_LOOPBACK
}

/// The inode of the socket whose local end is `127.0.0.1:client_port`
/// and remote end `127.0.0.1:server_port`, from a `/proc/net/tcp` table.
pub(super) fn inode_in(table: &str, connection: LoopbackConnection) -> Option<u64> {
    table.lines().skip(1).find_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (local, local_port) = address(fields.get(1)?)?;
        let (remote, remote_port) = address(fields.get(2)?)?;
        let inode: u64 = fields.get(9)?.parse().ok()?;
        (inode != 0
            && local_port == connection.client_port
            && remote_port == connection.server_port
            && is_loopback(&local)
            && is_loopback(&remote))
        .then_some(inode)
    })
}

/// `pid`'s live children, from every thread's `children` list.
pub(super) fn children(pid: u32) -> Vec<u32> {
    let Ok(tasks) = fs::read_dir(format!("/proc/{pid}/task")) else {
        return Vec::new();
    };
    let mut children = Vec::new();
    let mut listed = false;
    for task in tasks.flatten() {
        if let Ok(text) = fs::read_to_string(task.path().join("children")) {
            listed = true;
            children.extend(
                text.split_whitespace()
                    .filter_map(|c| c.parse::<u32>().ok()),
            );
        }
    }
    if listed {
        children
    } else {
        // A kernel without `CONFIG_PROC_CHILDREN`: every process's parent.
        scan_children(pid)
    }
}

fn scan_children(parent: u32) -> Vec<u32> {
    let Ok(entries) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.parse::<u32>().ok())
        .filter(|pid| {
            fs::read_to_string(format!("/proc/{pid}/stat"))
                .ok()
                .and_then(|stat| {
                    // The name may hold spaces and parentheses.
                    let rest = &stat[stat.rfind(')')? + 1..];
                    rest.split_whitespace().nth(1)?.parse::<u32>().ok()
                })
                == Some(parent)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tcp_table_names_the_client_end_by_inode() {
        let le = cfg!(target_endian = "little");
        let local = if le { "0100007F" } else { "7F000001" };
        let table = format!(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
             0: {local}:1F90 {local}:C350 01 00000000:00000000 00:00000000 00000000  1000        0 111 1 0\n\
             1: {local}:C350 {local}:1F90 01 00000000:00000000 00:00000000 00000000  1000        0 222 1 0\n\
             2: {local}:C351 {local}:1F90 06 00000000:00000000 00:00000000 00000000  1000        0 0 1 0\n"
        );
        let connection = |client_port, server_port| LoopbackConnection {
            client_port,
            server_port,
        };
        assert_eq!(inode_in(&table, connection(50000, 8080)), Some(222));
        assert_eq!(inode_in(&table, connection(8080, 50000)), Some(111));
        // TIME_WAIT has no inode, and no owner.
        assert_eq!(inode_in(&table, connection(50001, 8080)), None);
    }

    /// Netlink and the table name the same socket, and netlink is fast.
    #[test]
    fn netlink_finds_what_the_table_finds() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let server_port = listener.local_addr().unwrap().port();
        let _client = std::net::TcpStream::connect(("127.0.0.1", server_port)).unwrap();
        let (_server, peer) = listener.accept().unwrap();
        let connection = LoopbackConnection {
            client_port: peer.port(),
            server_port,
        };
        let table = fs::read_to_string("/proc/net/tcp").unwrap();
        let start = std::time::Instant::now();
        let found = by_netlink(connection);
        eprintln!("netlink lookup: {:?}", start.elapsed());
        let Ok(Lookup::Found(found)) = found else {
            // A kernel without INET_DIAG, or a sandbox: the tables answer.
            // One with it (built in or loaded by this request) must find it.
            assert!(
                !std::path::Path::new("/sys/module/inet_diag").exists(),
                "INET_DIAG is here but netlink didn't find the socket: {found:?}"
            );
            eprintln!("netlink can't look sockets up here: {found:?}");
            return;
        };
        assert_eq!(Some(found), inode_in(&table, connection));
        let none = LoopbackConnection {
            client_port: peer.port(),
            server_port: server_port.wrapping_add(1),
        };
        assert!(matches!(by_netlink(none).unwrap(), Lookup::Absent));
    }
}
