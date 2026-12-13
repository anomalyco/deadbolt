//! Windows Named Pipe peer identity (`GetNamedPipe{Client,Server}ProcessId`,
//! leak-proof synchronous impersonation with `OpenThreadToken(OpenAsSelf = TRUE)`,
//! Medium integrity level enforcement, and fail-fast `RevertToSelf`) and
//! loopback TCP socket-creator ownership (`GetExtendedTcpTable` with
//! `TCP_TABLE_OWNER_MODULE_ALL`, `liCreateTimestamp` verification, and a single
//! `CreateToolhelp32Snapshot` enforcing `child.create >= parent.create`).

#![expect(
    unsafe_code,
    reason = "Win32 Named Pipe peer/impersonation calls, GetExtendedTcpTable and CreateToolhelp32Snapshot"
)]

use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::c_void;
use std::io;
use std::marker::PhantomData;
use std::mem::offset_of;
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle};
use std::ptr;

use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, ERROR_PIPE_BUSY as WIN32_ERROR_PIPE_BUSY, HANDLE, NO_ERROR,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCP6ROW_OWNER_MODULE, MIB_TCP6TABLE_OWNER_MODULE,
    MIB_TCPROW_OWNER_MODULE, MIB_TCPTABLE_OWNER_MODULE, TCP_TABLE_OWNER_MODULE_ALL,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::Security::SecurityIdentification;
use windows_sys::Win32::Security::{RevertToSelf, TOKEN_QUERY};
use windows_sys::Win32::Storage::FileSystem::SECURITY_IDENTIFICATION as WIN32_SECURITY_IDENTIFICATION;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Pipes::{
    GetNamedPipeClientProcessId, GetNamedPipeServerProcessId, ImpersonateNamedPipeClient,
};
use windows_sys::Win32::System::SystemServices::SECURITY_MANDATORY_MEDIUM_RID;
use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

use super::{LOOPBACK, LoopbackConnection, MAPPED_LOOPBACK, MAX_SUBTREE};
use crate::fs::acl::{OwnedSid, token_impersonation_level, token_integrity_rid};

/// Win32 `SECURITY_IDENTIFICATION` QoS flag for Named Pipe clients, preventing
/// servers from impersonating the client's token against local or remote objects.
pub const SECURITY_IDENTIFICATION: u32 = WIN32_SECURITY_IDENTIFICATION;

/// Win32 `ERROR_PIPE_BUSY` (231) raw OS error code returned when all Named Pipe
/// server instances are momentarily busy.
pub const ERROR_PIPE_BUSY: i32 = WIN32_ERROR_PIPE_BUSY as i32;

/// Win32 `SecurityIdentification` (`SECURITY_IMPERSONATION_LEVEL == 1`).
pub const SECURITY_IMPERSONATION_LEVEL_IDENTIFICATION: u32 = SecurityIdentification as u32;
use crate::process::{
    Absent, creation_time, handle_or_invalid, handle_or_null, open_process_limited,
    system_processes,
};

/// Creates a Windows Named Pipe server instance bound at `path` with
/// `reject_remote_clients(true)`, `first_pipe_instance(first_instance)`, and
/// the protected Named Pipe DACL (`S-1-5-2` deny + current `TokenUser` allow).
pub fn create_named_pipe_server(
    path: &std::path::Path,
    first_instance: bool,
) -> io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    let mut sd = crate::fs::named_pipe_dacl()?;
    let mut opts = tokio::net::windows::named_pipe::ServerOptions::new();
    opts.first_pipe_instance(first_instance)
        .reject_remote_clients(true);
    // SAFETY: `sd` stays alive for the duration of the synchronous
    // `CreateNamedPipeW` call and `security_attributes_mut_ptr` returns a
    // valid `SECURITY_ATTRIBUTES` pointer backed by `sd`.
    unsafe { opts.create_with_security_attributes_raw(path, sd.security_attributes_mut_ptr()) }
}

/// Minimum mandatory integrity level required for Named Pipe clients
/// (`SECURITY_MANDATORY_MEDIUM_RID`, `S-1-16-8192`).
const MIN_PIPE_CLIENT_INTEGRITY_RID: u32 = SECURITY_MANDATORY_MEDIUM_RID as u32;

/// Returns the PID of the client connected to server-side Named Pipe `pipe`.
pub fn pipe_client_pid(pipe: BorrowedHandle<'_>) -> io::Result<u32> {
    let mut pid: u32 = 0;
    // SAFETY: `pipe` is a live Named Pipe server handle and `pid` is writable.
    if unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &raw mut pid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(pid)
}

/// Returns the PID of the server behind client-side Named Pipe `pipe`.
pub fn pipe_server_pid(pipe: BorrowedHandle<'_>) -> io::Result<u32> {
    let mut pid: u32 = 0;
    // SAFETY: `pipe` is a live Named Pipe client handle and `pid` is writable.
    if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &raw mut pid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(pid)
}

/// Verified identity of a Named Pipe client extracted during brief
/// thread-local impersonation: binary `TokenUser` SID and mandatory integrity
/// level RID (guaranteed `>= SECURITY_MANDATORY_MEDIUM_RID`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipeClientIdentity {
    pub sid: Vec<u8>,
    pub integrity_rid: u32,
}

/// Private synchronous `!Send + !Sync` RAII guard used exclusively inside
/// [`with_pipe_client_impersonated`] so callers can never `mem::forget` it or
/// hold impersonation across `.await`. Calls `RevertToSelf()` on drop and
/// immediately aborts the process if `RevertToSelf()` ever fails.
struct RevertGuard {
    _not_send_sync: PhantomData<*mut ()>,
}

impl Drop for RevertGuard {
    fn drop(&mut self) {
        // SAFETY: `RevertToSelf` restores the calling thread's security
        // context; aborting on failure prevents privilege confusion.
        if unsafe { RevertToSelf() } == 0 {
            std::process::abort();
        }
    }
}

/// Runs `f` synchronously while impersonating the client connected to `pipe`,
/// guaranteeing `RevertToSelf()` runs before returning.
fn with_pipe_client_impersonated<R>(
    pipe: BorrowedHandle<'_>,
    f: impl FnOnce() -> io::Result<R>,
) -> io::Result<R> {
    // SAFETY: `pipe` is a live connected Named Pipe server handle.
    if unsafe { ImpersonateNamedPipeClient(pipe.as_raw_handle()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let _guard = RevertGuard {
        _not_send_sync: PhantomData,
    };
    f()
}

/// Reads the connected Named Pipe client's `TokenUser` SID and mandatory
/// integrity level RID by briefly impersonating the client inside a leak-proof
/// synchronous closure, calling
/// `OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE /* OpenAsSelf */)`,
/// and immediately reverting to self. Fails closed with `PermissionDenied` if
/// the client's integrity level is below Medium (`S-1-16-8192`).
pub fn pipe_client_identity(pipe: BorrowedHandle<'_>) -> io::Result<PipeClientIdentity> {
    let identity = with_pipe_client_impersonated(pipe, || {
        // SAFETY: `GetCurrentThread` returns the current thread pseudo-handle.
        let thread = unsafe { GetCurrentThread() };
        let mut raw_token: HANDLE = ptr::null_mut();
        // SAFETY: `OpenAsSelf = 1` checks access against our process token
        // rather than the impersonated client token; `raw_token` is writable.
        if unsafe { OpenThreadToken(thread, TOKEN_QUERY, 1, &raw mut raw_token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw_token` was just returned by a successful `OpenThreadToken`.
        let token = unsafe { handle_or_null(raw_token) }?;
        let sid = OwnedSid::from_token(token.as_raw_handle())?;
        let integrity_rid = token_integrity_rid(token.as_raw_handle())?;
        drop(token);
        Ok(PipeClientIdentity {
            sid: sid.as_bytes().to_vec(),
            integrity_rid,
        })
    })?;

    if identity.integrity_rid < MIN_PIPE_CLIENT_INTEGRITY_RID {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "pipe client integrity level is below Medium",
        ));
    }
    Ok(identity)
}

/// Reads the connected Named Pipe client's `TokenUser` binary SID bytes after
/// enforcing Medium+ integrity level.
pub fn pipe_client_sid_bytes(pipe: BorrowedHandle<'_>) -> io::Result<Vec<u8>> {
    Ok(pipe_client_identity(pipe)?.sid)
}

/// Reads the connected Named Pipe client's `SECURITY_IMPERSONATION_LEVEL`
/// (e.g. `SecurityIdentification == 1`) via leak-proof synchronous impersonation.
pub fn pipe_client_impersonation_level(pipe: BorrowedHandle<'_>) -> io::Result<u32> {
    with_pipe_client_impersonated(pipe, || {
        // SAFETY: `GetCurrentThread` returns the current thread pseudo-handle.
        let thread = unsafe { GetCurrentThread() };
        let mut raw_token: HANDLE = ptr::null_mut();
        // SAFETY: `OpenAsSelf = 1` checks access against our process token;
        // `raw_token` is a valid out-parameter.
        if unsafe { OpenThreadToken(thread, TOKEN_QUERY, 1, &raw mut raw_token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw_token` was returned by a successful `OpenThreadToken`.
        let token = unsafe { handle_or_null(raw_token) }?;
        token_impersonation_level(token.as_raw_handle())
    })
}

/// Returns whether the client connected to `pipe` has Medium+ integrity level
/// and the exact same `TokenUser` SID as the current process.
pub fn pipe_client_matches_current_user(pipe: BorrowedHandle<'_>) -> io::Result<bool> {
    let identity = pipe_client_identity(pipe)?;
    let self_sid = crate::fs::current_user_sid_bytes()?;
    Ok(identity.sid == self_sid)
}

/// Converts a Windows `MIB_TCPROW` / `MIB_TCP6ROW` port field (network byte
/// order in the low 16 bits of a `u32`) to a host-order `u16`.
fn mib_port(raw: u32) -> u16 {
    u16::from_be((raw & 0xFFFF) as u16)
}

/// Socket creator PID and kernel socket-creation `FILETIME` timestamp from
/// `GetExtendedTcpTable(..., TCP_TABLE_OWNER_MODULE_ALL)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TcpSocketOwner {
    pid: u32,
    create_timestamp: u64,
}

/// Queries `GetExtendedTcpTable(..., TCP_TABLE_OWNER_MODULE_ALL)` into an
/// 8-byte aligned `Vec<u64>` (required by `MIB_TCPROW_OWNER_MODULE` /
/// `MIB_TCP6ROW_OWNER_MODULE` `i64`/`u64` fields).
fn query_tcp_module_table(af: u32) -> Option<(Vec<u64>, usize)> {
    let mut bytes_cap: usize = 32 * 1024;
    for _ in 0..8 {
        let words = bytes_cap.div_ceil(size_of::<u64>());
        let mut buf = vec![0u64; words];
        let mut size = u32::try_from(words * size_of::<u64>()).ok()?;
        // SAFETY: `buf` is 8-byte aligned and writable for `size` bytes.
        let rc = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr().cast::<c_void>(),
                &raw mut size,
                0,
                af,
                TCP_TABLE_OWNER_MODULE_ALL,
                0,
            )
        };
        if rc == NO_ERROR {
            let filled = usize::try_from(size)
                .ok()
                .filter(|&n| n <= words * size_of::<u64>())
                .unwrap_or(words * size_of::<u64>());
            return Some((buf, filled));
        }
        if rc == ERROR_INSUFFICIENT_BUFFER {
            let needed = usize::try_from(size).ok()?;
            bytes_cap = needed.saturating_add(8192).max(bytes_cap * 2);
            continue;
        }
        return None;
    }
    None
}

fn tcp4_owner_module(connection: LoopbackConnection) -> Option<TcpSocketOwner> {
    let (buf, filled) = query_tcp_module_table(u32::from(AF_INET))?;
    let table_offset = offset_of!(MIB_TCPTABLE_OWNER_MODULE, table);
    if filled < table_offset {
        return None;
    }
    // SAFETY: `buf` is 8-byte aligned and at least `table_offset >= 4` bytes.
    let count = usize::try_from(unsafe { ptr::read(buf.as_ptr().cast::<u32>()) }).ok()?;
    let rows_bytes = count.checked_mul(size_of::<MIB_TCPROW_OWNER_MODULE>())?;
    let total_bytes = table_offset.checked_add(rows_bytes)?;
    if total_bytes > filled {
        return None;
    }
    let rows_base = buf.as_ptr().cast::<u8>().wrapping_add(table_offset);
    for i in 0..count {
        let offset = i * size_of::<MIB_TCPROW_OWNER_MODULE>();
        let row_ptr = rows_base
            .wrapping_add(offset)
            .cast::<MIB_TCPROW_OWNER_MODULE>();
        // SAFETY: `table_offset + offset + size_of::<MIB_TCPROW_OWNER_MODULE>() <= filled`.
        let row = unsafe { ptr::read_unaligned(row_ptr) };
        let Some(create_timestamp) = u64::try_from(row.liCreateTimestamp)
            .ok()
            .filter(|&ts| ts > 0)
        else {
            continue;
        };
        if row.dwLocalAddr.to_ne_bytes() == LOOPBACK
            && row.dwRemoteAddr.to_ne_bytes() == LOOPBACK
            && mib_port(row.dwLocalPort) == connection.client_port
            && mib_port(row.dwRemotePort) == connection.server_port
            && row.dwOwningPid != 0
            && row.dwOwningPid.is_multiple_of(4)
        {
            return Some(TcpSocketOwner {
                pid: row.dwOwningPid,
                create_timestamp,
            });
        }
    }
    None
}

fn tcp6_owner_module(connection: LoopbackConnection) -> Option<TcpSocketOwner> {
    let (buf, filled) = query_tcp_module_table(u32::from(AF_INET6))?;
    let table_offset = offset_of!(MIB_TCP6TABLE_OWNER_MODULE, table);
    if filled < table_offset {
        return None;
    }
    // SAFETY: `buf` is 8-byte aligned and at least `table_offset >= 4` bytes.
    let count = usize::try_from(unsafe { ptr::read(buf.as_ptr().cast::<u32>()) }).ok()?;
    let rows_bytes = count.checked_mul(size_of::<MIB_TCP6ROW_OWNER_MODULE>())?;
    let total_bytes = table_offset.checked_add(rows_bytes)?;
    if total_bytes > filled {
        return None;
    }
    let rows_base = buf.as_ptr().cast::<u8>().wrapping_add(table_offset);
    for i in 0..count {
        let offset = i * size_of::<MIB_TCP6ROW_OWNER_MODULE>();
        let row_ptr = rows_base
            .wrapping_add(offset)
            .cast::<MIB_TCP6ROW_OWNER_MODULE>();
        // SAFETY: `table_offset + offset + size_of::<MIB_TCP6ROW_OWNER_MODULE>() <= filled`.
        let row = unsafe { ptr::read_unaligned(row_ptr) };
        let Some(create_timestamp) = u64::try_from(row.liCreateTimestamp)
            .ok()
            .filter(|&ts| ts > 0)
        else {
            continue;
        };
        if row.ucLocalAddr == MAPPED_LOOPBACK
            && row.ucRemoteAddr == MAPPED_LOOPBACK
            && mib_port(row.dwLocalPort) == connection.client_port
            && mib_port(row.dwRemotePort) == connection.server_port
            && row.dwOwningPid != 0
            && row.dwOwningPid.is_multiple_of(4)
        {
            return Some(TcpSocketOwner {
                pid: row.dwOwningPid,
                create_timestamp,
            });
        }
    }
    None
}

fn tcp_owner_module(connection: LoopbackConnection) -> Option<TcpSocketOwner> {
    tcp4_owner_module(connection).or_else(|| tcp6_owner_module(connection))
}

/// Checks whether a candidate process's creation time (`owner_create_time`)
/// predates or equals the socket's `liCreateTimestamp`, blocking stale-creator
/// PID reuse spoofing where a newer process inherits a dead socket creator's PID.
fn owner_predates_socket(owner_create_time: u64, socket_create_timestamp: u64) -> bool {
    owner_create_time > 0 && owner_create_time <= socket_create_timestamp
}

fn verify_owner_create_time(owner: TcpSocketOwner) -> bool {
    let Ok(handle) = open_process_limited(owner.pid) else {
        return false;
    };
    let Ok(proc_create) = creation_time(handle.as_handle()) else {
        return false;
    };
    owner_predates_socket(proc_create, owner.create_timestamp)
}

/// Verified loopback TCP socket-creator lookup backed by
/// `GetExtendedTcpTable(TCP_TABLE_OWNER_MODULE_ALL)`.
///
/// `find` resolves the socket's creator PID and `liCreateTimestamp` once and
/// verifies on a pinned process handle that `owner_create_time <= liCreateTimestamp`
/// (rejecting PID reuse by a process spawned after a staged socket). `held_by`
/// performs one fresh live `GetExtendedTcpTable` re-query confirming both
/// `dwOwningPid == pid` and `liCreateTimestamp` are unchanged after `confirm`.
pub(super) struct Socket {
    connection: LoopbackConnection,
    owner: TcpSocketOwner,
}

impl Socket {
    pub(super) fn find(connection: LoopbackConnection) -> Option<Self> {
        let owner = tcp_owner_module(connection)?;
        if !verify_owner_create_time(owner) {
            return None;
        }
        Some(Self { connection, owner })
    }

    pub(super) fn owner_pid(&self) -> u32 {
        self.owner.pid
    }

    pub(super) fn held_by(&self, pid: u32) -> bool {
        if pid != self.owner.pid {
            return false;
        }
        let Some(fresh) = tcp_owner_module(self.connection) else {
            return false;
        };
        fresh.pid == pid
            && fresh.create_timestamp == self.owner.create_timestamp
            && verify_owner_create_time(fresh)
    }
}

/// Single `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)` building a
/// `ppid -> Vec<pid>` adjacency table.
fn snapshot_children_map() -> HashMap<u32, Vec<u32>> {
    // SAFETY: `CreateToolhelp32Snapshot` takes only flags and a process id (0 for all).
    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    // SAFETY: `raw` was returned by `CreateToolhelp32Snapshot` above.
    let Ok(snap) = (unsafe { handle_or_invalid(raw) }) else {
        return HashMap::new();
    };
    let mut entry = PROCESSENTRY32W {
        dwSize: u32::try_from(size_of::<PROCESSENTRY32W>()).unwrap_or(0),
        ..PROCESSENTRY32W::default()
    };
    // SAFETY: `snap` is a live toolhelp snapshot and `entry.dwSize` is set.
    if unsafe { Process32FirstW(snap.as_raw_handle(), &raw mut entry) } == 0 {
        return HashMap::new();
    }
    let mut map: HashMap<u32, Vec<u32>> = HashMap::new();
    loop {
        if entry.th32ProcessID != 0 && entry.th32ProcessID != entry.th32ParentProcessID {
            map.entry(entry.th32ParentProcessID)
                .or_default()
                .push(entry.th32ProcessID);
        }
        // SAFETY: `snap` is live and `entry.dwSize` remains set.
        if unsafe { Process32NextW(snap.as_raw_handle(), &raw mut entry) } == 0 {
            break;
        }
    }
    map
}

/// Lazily caches process creation timestamps for a single subtree walk so
/// recycled PIDs (`child.create < parent.create`) are excluded without
/// querying unrelated processes.
struct CreateTimeCache {
    times: HashMap<u32, Option<u64>>,
    snapshot: Option<HashMap<u32, u64>>,
}

impl CreateTimeCache {
    fn new() -> Self {
        Self {
            times: HashMap::new(),
            snapshot: None,
        }
    }

    fn get(&mut self, pid: u32) -> Option<u64> {
        if let Some(&cached) = self.times.get(&pid) {
            return cached;
        }
        let time = match open_process_limited(pid) {
            Ok(handle) => creation_time(handle.as_handle()).ok(),
            Err(Absent::Gone) => None,
            Err(Absent::Unreadable) => {
                let snap = self.snapshot.get_or_insert_with(|| {
                    system_processes()
                        .unwrap_or_default()
                        .into_iter()
                        .map(|e| (e.pid, e.create_time))
                        .collect()
                });
                snap.get(&pid).copied()
            }
        };
        self.times.insert(pid, time);
        time
    }
}

/// Walks `root` and its descendants using a single `CreateToolhelp32Snapshot`
/// and verifying `child.create >= parent.create` at every parent->child edge.
pub(super) fn walk_subtree(root: u32, mut stop: impl FnMut(u32) -> bool) -> Option<u32> {
    if stop(root) {
        return Some(root);
    }

    let children_map = snapshot_children_map();
    let mut create_times = CreateTimeCache::new();
    let mut seen = HashSet::from([root]);
    let mut queue = VecDeque::from([root]);

    while let Some(parent) = queue.pop_front() {
        let Some(kids) = children_map.get(&parent) else {
            continue;
        };
        let Some(parent_create) = create_times.get(parent) else {
            continue;
        };
        for &child in kids {
            if seen.len() >= MAX_SUBTREE {
                break;
            }
            if child == 0 || seen.contains(&child) {
                continue;
            }
            let Some(child_create) = create_times.get(child) else {
                continue;
            };
            // Reject recycled-PID false parenthood: a real child must be
            // created at or after its parent.
            if child_create < parent_create {
                continue;
            }
            if seen.insert(child) {
                if stop(child) {
                    return Some(child);
                }
                queue.push_back(child);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::io::Write;
    use std::net::{TcpListener, TcpStream};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsHandle, FromRawHandle, OwnedHandle};
    use std::thread;

    use windows_sys::Win32::Foundation::{
        ERROR_PIPE_CONNECTED, GetLastError, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
        OPEN_EXISTING, PIPE_ACCESS_DUPLEX, ReadFile, SECURITY_IDENTIFICATION,
        SECURITY_SQOS_PRESENT,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
        PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };

    use super::*;
    use crate::fs::named_pipe_dacl;

    #[test]
    fn tcp_owner_module_records_socket_timestamp_and_rejects_post_socket_process() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server_port = listener.local_addr().unwrap().port();
        let _client = TcpStream::connect(("127.0.0.1", server_port)).unwrap();
        let (_server, peer) = listener.accept().unwrap();
        let conn = LoopbackConnection {
            client_port: peer.port(),
            server_port,
        };

        let owner = tcp_owner_module(conn).unwrap();
        let me = std::process::id();
        assert_eq!(owner.pid, me);
        assert!(owner.create_timestamp > 0);

        let self_handle = open_process_limited(me).unwrap();
        let self_create = creation_time(self_handle.as_handle()).unwrap();
        assert!(
            owner_predates_socket(self_create, owner.create_timestamp),
            "process create time {self_create} must be <= socket liCreateTimestamp {}",
            owner.create_timestamp
        );
        // A PID-reusing process born after the staged socket MUST be rejected.
        assert!(!owner_predates_socket(
            owner.create_timestamp + 1,
            owner.create_timestamp
        ));
        assert!(!owner_predates_socket(0, owner.create_timestamp));

        // Socket::held_by checks both PID and exact `liCreateTimestamp`.
        let sock = Socket::find(conn).unwrap();
        assert!(sock.held_by(me));
        let tampered = Socket {
            connection: conn,
            owner: TcpSocketOwner {
                pid: me,
                create_timestamp: owner.create_timestamp - 1,
            },
        };
        assert!(
            !tampered.held_by(me),
            "mismatched liCreateTimestamp must fail held_by"
        );
    }

    #[test]
    fn named_pipe_peer_pid_and_impersonated_identity_match_self() {
        let pipe_name = format!(r"\\.\pipe\deadbolt-os-test-peer-{}", std::process::id());
        let wide: Vec<u16> = OsStr::new(&pipe_name)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        let mut sd = named_pipe_dacl().unwrap();
        let sa_ptr = sd
            .security_attributes_mut_ptr()
            .cast::<windows_sys::Win32::Security::SECURITY_ATTRIBUTES>();

        // SAFETY: `wide` is NUL-terminated UTF-16 and `sa_ptr` points to a live `SECURITY_ATTRIBUTES`.
        let server_raw = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                4096,
                4096,
                0,
                sa_ptr,
            )
        };
        assert_ne!(server_raw, INVALID_HANDLE_VALUE);
        // SAFETY: `server_raw` is a newly created pipe handle.
        let server = unsafe { OwnedHandle::from_raw_handle(server_raw) };

        let client_wide = wide.clone();
        let client_thread = thread::spawn(move || {
            // SAFETY: connecting to the test pipe we just created with `SECURITY_IDENTIFICATION`.
            let client_raw = unsafe {
                CreateFileW(
                    client_wide.as_ptr(),
                    FILE_GENERIC_READ | FILE_GENERIC_WRITE,
                    0,
                    ptr::null(),
                    OPEN_EXISTING,
                    SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                    ptr::null_mut(),
                )
            };
            assert_ne!(
                client_raw,
                INVALID_HANDLE_VALUE,
                "{}",
                io::Error::last_os_error()
            );
            // SAFETY: `client_raw` is a valid client pipe handle.
            let client = unsafe { OwnedHandle::from_raw_handle(client_raw) };
            let server_pid = pipe_server_pid(client.as_handle()).unwrap();
            assert_eq!(server_pid, std::process::id());
            // Send 1 byte so the server can impersonate after reading.
            let mut file = std::fs::File::from(client);
            file.write_all(&[0x5a]).unwrap();
            file
        });

        // SAFETY: synchronous `ConnectNamedPipe` on `server`.
        let connected = unsafe { ConnectNamedPipe(server.as_raw_handle(), ptr::null_mut()) };
        if connected == 0 {
            // SAFETY: `GetLastError` reads this thread's last error slot.
            assert_eq!(unsafe { GetLastError() }, ERROR_PIPE_CONNECTED);
        }

        // Read the 1 byte sent by client (Win32 requires at least one message
        // read from a pipe before `ImpersonateNamedPipeClient`).
        let mut byte = [0u8; 1];
        let mut read: u32 = 0;
        // SAFETY: `server` is connected and `byte` is writable for 1 byte.
        let read_ok = unsafe {
            ReadFile(
                server.as_raw_handle(),
                byte.as_mut_ptr(),
                1,
                &raw mut read,
                ptr::null_mut(),
            )
        };
        assert_ne!(read_ok, 0);
        assert_eq!(byte, [0x5a]);

        assert_eq!(
            pipe_client_pid(server.as_handle()).unwrap(),
            std::process::id()
        );
        let identity = pipe_client_identity(server.as_handle()).unwrap();
        assert!(identity.integrity_rid >= MIN_PIPE_CLIENT_INTEGRITY_RID);
        assert_eq!(identity.sid, crate::fs::current_user_sid_bytes().unwrap());
        assert!(pipe_client_matches_current_user(server.as_handle()).unwrap());

        let _client_file = client_thread.join().unwrap();
    }
}
