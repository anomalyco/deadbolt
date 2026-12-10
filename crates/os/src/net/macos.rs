//! macOS loopback socket owner lookup (`libproc`) and Unix socket peer
//! credential `getsockopt` wrappers.

#![expect(
    unsafe_code,
    reason = "libproc and peer-credential getsockopt calls nothing wraps safely"
)]

use std::ffi::{c_int, c_void};
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};

use super::{LOOPBACK, LoopbackConnection, MAPPED_LOOPBACK};

/// The peer's audit token (`getsockopt(SOL_LOCAL, LOCAL_PEERTOKEN)`) on a
/// connected Unix socket. Read its fields with [`super::audit_token_euid`],
/// [`super::audit_token_pid`] and [`super::audit_token_pidver`].
pub fn local_peer_token(fd: BorrowedFd<'_>) -> io::Result<[u32; 8]> {
    let mut token = [0u32; 8];
    let mut len = size_of::<[u32; 8]>() as libc::socklen_t;
    // SAFETY: `fd` is a valid open descriptor for the duration of the call, and
    // `token` is writable for `len` bytes, matching `audit_token_t` (`[c_uint; 8]`).
    let status = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERTOKEN,
            (&raw mut token).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    if usize::try_from(len).ok() != Some(size_of::<[u32; 8]>()) {
        return Err(io::Error::other("unexpected LOCAL_PEERTOKEN length"));
    }
    Ok(token)
}

/// The peer's effective uid (`getsockopt(SOL_LOCAL, LOCAL_PEERCRED)`) on a
/// connected Unix socket. Unlike [`local_peer_token`], the kernel keeps it
/// after the peer closes its end.
pub fn local_peer_uid(fd: BorrowedFd<'_>) -> io::Result<u32> {
    // SAFETY: `libc::xucred` is plain integers, for which all zeroes is valid.
    let mut cred: libc::xucred = unsafe { std::mem::zeroed() };
    let mut len = size_of::<libc::xucred>() as libc::socklen_t;
    // SAFETY: `fd` is a valid open descriptor for the duration of the call, and
    // `cred` is writable for `len` bytes, matching `struct xucred`.
    let status = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERCRED,
            (&raw mut cred).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    if usize::try_from(len).ok() != Some(size_of::<libc::xucred>()) {
        return Err(io::Error::other("unexpected LOCAL_PEERCRED length"));
    }
    Ok(cred.cr_uid)
}

/// `PROC_PIDFDSOCKETINFO`, which `libc` doesn't declare.
const PROC_PIDFDSOCKETINFO: c_int = 3;
/// `SOCKINFO_TCP`, `soi_kind` for a TCP socket.
const SOCKINFO_TCP: i32 = 2;
/// `INI_IPV4` and `INI_IPV6`, `insi_vflag`'s bits.
const INI_IPV4: u8 = 1;
const INI_IPV6: u8 = 2;

/// `struct socket_fdinfo`'s size and the offsets of the fields read
/// (`<sys/proc_info.h>`: `psi` follows the 24-byte `proc_fileinfo`,
/// `soi_proto.pri_tcp.tcpsi_ini` starts at 264).
const SOCKET_FDINFO_SIZE: usize = 792;
const SOI_FAMILY: usize = 184;
const SOI_KIND: usize = 256;
const INSI_FPORT: usize = 264;
const INSI_LPORT: usize = 268;
const INSI_VFLAG: usize = 288;
const INSI_FADDR: usize = 296;
const INSI_FADDR4: usize = 308;
const INSI_LADDR: usize = 312;
const INSI_LADDR4: usize = 324;

/// The connection to look for; macOS reads each process's sockets.
pub(super) struct Socket(LoopbackConnection);

impl Socket {
    pub(super) fn find(connection: LoopbackConnection) -> Option<Self> {
        Some(Self(connection))
    }

    pub(super) fn held_by(&self, pid: u32) -> bool {
        let Ok(pid) = c_int::try_from(pid) else {
            return false;
        };
        fds(pid)
            .into_iter()
            .filter(|fd| i64::from(fd.proc_fdtype) == i64::from(libc::PROX_FDTYPE_SOCKET))
            .filter_map(|fd| socket_info(pid, fd.proc_fd))
            .any(|info| info.is(self.0))
    }
}

/// `pid`'s live children.
pub(super) fn children(pid: u32) -> Vec<u32> {
    let Ok(pid) = c_int::try_from(pid) else {
        return Vec::new();
    };
    let mut capacity = 64usize;
    loop {
        let mut buffer = vec![0 as c_int; capacity];
        let Ok(bytes) = c_int::try_from(capacity * size_of::<c_int>()) else {
            return Vec::new();
        };
        // SAFETY: `buffer` is writable for `bytes` bytes of pids; the
        // call writes at most that many and returns how many pids.
        let count =
            unsafe { libc::proc_listchildpids(pid, buffer.as_mut_ptr().cast::<c_void>(), bytes) };
        let Ok(count) = usize::try_from(count) else {
            return Vec::new();
        };
        if count < capacity || capacity >= super::MAX_SUBTREE {
            buffer.truncate(count.min(capacity));
            return buffer
                .into_iter()
                .filter_map(|child| u32::try_from(child).ok())
                .collect();
        }
        capacity *= 4;
    }
}

/// `pid`'s open files, by number and kind.
fn fds(pid: c_int) -> Vec<libc::proc_fdinfo> {
    // SAFETY: a null buffer of size 0 asks only for the size needed;
    // the call writes nothing.
    let needed =
        unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
    let Ok(needed) = usize::try_from(needed) else {
        return Vec::new();
    };
    let entry = size_of::<libc::proc_fdinfo>();
    // Room for files opened between the two calls.
    let capacity = needed / entry + 32;
    let blank = libc::proc_fdinfo {
        proc_fd: 0,
        proc_fdtype: 0,
    };
    let mut buffer = vec![blank; capacity];
    let Ok(bytes) = c_int::try_from(capacity * entry) else {
        return Vec::new();
    };
    // SAFETY: `buffer` is writable for `bytes` bytes of `proc_fdinfo`,
    // the flavor's struct; the call writes at most that and returns the
    // bytes written.
    let written = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDLISTFDS,
            0,
            buffer.as_mut_ptr().cast::<c_void>(),
            bytes,
        )
    };
    let Ok(written) = usize::try_from(written) else {
        return Vec::new();
    };
    buffer.truncate(written / entry);
    buffer
}

/// A `socket_fdinfo`, as bytes.
struct SocketInfo([u8; SOCKET_FDINFO_SIZE]);

impl SocketInfo {
    fn i32_at(&self, at: usize) -> i32 {
        let mut bytes = [0u8; 4];
        bytes.copy_from_slice(&self.0[at..at + 4]);
        i32::from_ne_bytes(bytes)
    }

    /// A port, which the kernel keeps in network order in an `int`.
    fn port_at(&self, at: usize) -> u16 {
        let [a, b, ..] = self.0[at..at + 4] else {
            return 0;
        };
        u16::from_be_bytes([a, b])
    }

    fn address_is_loopback(&self, v4: usize, v6: usize) -> bool {
        let vflag = self.0[INSI_VFLAG];
        (vflag & INI_IPV4 != 0 && self.0[v4..v4 + 4] == LOOPBACK)
            || (vflag & INI_IPV6 != 0 && self.0[v6..v6 + 16] == MAPPED_LOOPBACK)
    }

    fn is(&self, connection: LoopbackConnection) -> bool {
        let family = self.i32_at(SOI_FAMILY);
        (family == libc::AF_INET || family == libc::AF_INET6)
            && self.i32_at(SOI_KIND) == SOCKINFO_TCP
            && self.port_at(INSI_LPORT) == connection.client_port
            && self.port_at(INSI_FPORT) == connection.server_port
            && self.address_is_loopback(INSI_LADDR4, INSI_LADDR)
            && self.address_is_loopback(INSI_FADDR4, INSI_FADDR)
    }
}

fn socket_info(pid: c_int, fd: i32) -> Option<SocketInfo> {
    let mut buffer = [0u8; SOCKET_FDINFO_SIZE];
    let size = c_int::try_from(SOCKET_FDINFO_SIZE).ok()?;
    // SAFETY: `buffer` is writable for `size` bytes, exactly a
    // `socket_fdinfo`; the call writes at most that and returns the
    // bytes written.
    let written = unsafe {
        libc::proc_pidfdinfo(
            pid,
            fd,
            PROC_PIDFDSOCKETINFO,
            buffer.as_mut_ptr().cast::<c_void>(),
            size,
        )
    };
    (usize::try_from(written).ok() == Some(SOCKET_FDINFO_SIZE)).then_some(SocketInfo(buffer))
}
