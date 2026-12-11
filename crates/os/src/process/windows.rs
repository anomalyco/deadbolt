//! Windows process inspection and PID-reuse-safe termination:
//! `OpenProcess` (rejecting non-multiple-of-4 PIDs), `GetProcessTimes`,
//! `WaitForSingleObject` liveness (never `STILL_ACTIVE == 259`), live
//! `QueryFullProcessImageNameW` (`flags = 0`), `NtQueryInformationProcess`,
//! and `NtQuerySystemInformation(SystemProcessInformation)` snapshot fallback
//! for `SYSTEM` ancestors.

#![expect(
    unsafe_code,
    reason = "Windows OpenProcess, GetProcessTimes, QueryFullProcessImageNameW, NtQueryInformationProcess and NtQuerySystemInformation"
)]

use std::ffi::{OsString, c_void};
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
use std::path::PathBuf;
use std::ptr;
use std::slice;

use windows_sys::Wdk::System::SystemInformation::{
    NtQuerySystemInformation, SystemProcessInformation,
};
use windows_sys::Wdk::System::Threading::{
    NtQueryInformationProcess, ProcessBasicInformation, ProcessCommandLineInformation,
};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_PARAMETER, FILETIME,
    GetLastError, HANDLE, INVALID_HANDLE_VALUE, STATUS_BUFFER_OVERFLOW, STATUS_BUFFER_TOO_SMALL,
    STATUS_INFO_LENGTH_MISMATCH, UNICODE_STRING, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::TOKEN_QUERY;
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject,
};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, OpenProcessToken, PROCESS_BASIC_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_QUOTA, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject,
};
use windows_sys::Win32::System::WindowsProgramming::SYSTEM_PROCESS_INFORMATION;

use super::Absent;
use crate::fs::acl::OwnedSid;

/// Converts a raw Win32 handle whose sentinel for failure is `NULL`
/// (e.g. `OpenProcess`, `OpenProcessToken`) into an [`OwnedHandle`].
///
/// # Safety
/// If `raw` is non-null, it must be an owned, closeable OS handle not owned
/// elsewhere.
pub(crate) unsafe fn handle_or_null(raw: HANDLE) -> io::Result<OwnedHandle> {
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: caller guarantees `raw` is a valid owned OS handle.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

/// Converts a raw Win32 handle whose sentinel for failure is
/// `INVALID_HANDLE_VALUE` (e.g. `CreateFileW`, `CreateToolhelp32Snapshot`)
/// into an [`OwnedHandle`].
///
/// # Safety
/// If `raw` is neither null nor `INVALID_HANDLE_VALUE`, it must be an owned,
/// closeable OS handle not owned elsewhere.
pub(crate) unsafe fn handle_or_invalid(raw: HANDLE) -> io::Result<OwnedHandle> {
    if raw == INVALID_HANDLE_VALUE || raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: caller guarantees `raw` is a valid owned OS handle.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

/// Opens `pid` with `PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE`
/// (falling back to `PROCESS_QUERY_LIMITED_INFORMATION` alone if `SYNCHRONIZE`
/// is denied). Rejects `pid == 0` and non-multiple-of-4 PIDs before calling
/// `OpenProcess` (Windows kernel PIDs are always multiples of 4 and
/// `OpenProcess` silently masks off the low 2 bits). Maps invalid/absent PIDs
/// (`ERROR_INVALID_PARAMETER`) to [`Absent::Gone`], and `ERROR_ACCESS_DENIED`
/// (or other errors) to [`Absent::Unreadable`].
pub fn open_process_limited(pid: u32) -> Result<OwnedHandle, Absent> {
    if pid == 0 || !pid.is_multiple_of(4) {
        return Err(Absent::Gone);
    }
    // SAFETY: `OpenProcess` takes only an access mask, inherit flag and PID.
    let raw = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            pid,
        )
    };
    if !raw.is_null() {
        // SAFETY: `raw` is a valid newly opened process handle.
        return Ok(unsafe { OwnedHandle::from_raw_handle(raw) });
    }
    // SAFETY: `GetLastError` reads this thread's last error slot.
    let err = unsafe { GetLastError() };
    if err == ERROR_ACCESS_DENIED {
        // Retry without SYNCHRONIZE for restricted targets where query-limited
        // alone is permitted.
        // SAFETY: `OpenProcess` takes only an access mask, inherit flag and PID.
        let retry = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if !retry.is_null() {
            // SAFETY: `retry` is a valid newly opened process handle.
            return Ok(unsafe { OwnedHandle::from_raw_handle(retry) });
        }
        // SAFETY: `GetLastError` reads this thread's last error slot.
        let retry_err = unsafe { GetLastError() };
        return Err(if retry_err == ERROR_INVALID_PARAMETER {
            Absent::Gone
        } else {
            Absent::Unreadable
        });
    }
    if err == ERROR_INVALID_PARAMETER {
        Err(Absent::Gone)
    } else {
        Err(Absent::Unreadable)
    }
}

fn filetime_to_u64(ft: FILETIME) -> u64 {
    (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)
}

/// Process creation and exit timestamps in 100-nanosecond FILETIME ticks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessTimes {
    pub creation: u64,
    pub exit: u64,
}

/// Reads `GetProcessTimes` on `handle` as 64-bit FILETIME values.
pub fn process_times(handle: BorrowedHandle<'_>) -> io::Result<ProcessTimes> {
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: `handle` is live and all four `FILETIME` pointers are writable.
    let ok = unsafe {
        GetProcessTimes(
            handle.as_raw_handle(),
            &raw mut creation,
            &raw mut exit,
            &raw mut kernel,
            &raw mut user,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(ProcessTimes {
        creation: filetime_to_u64(creation),
        exit: filetime_to_u64(exit),
    })
}

/// Returns the 64-bit FILETIME creation timestamp of `handle`.
pub fn creation_time(handle: BorrowedHandle<'_>) -> io::Result<u64> {
    Ok(process_times(handle)?.creation)
}

/// Reads the `TokenUser` SID in raw binary form from an open process handle
/// (`PROCESS_QUERY_LIMITED_INFORMATION`).
pub fn process_user_sid_bytes(handle: BorrowedHandle<'_>) -> io::Result<Vec<u8>> {
    let mut raw_token: HANDLE = ptr::null_mut();
    // SAFETY: `handle` is a live process handle and `raw_token` is a valid out-parameter.
    if unsafe { OpenProcessToken(handle.as_raw_handle(), TOKEN_QUERY, &raw mut raw_token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw_token` was just returned by a successful `OpenProcessToken`.
    let token = unsafe { handle_or_null(raw_token) }?;
    let sid = OwnedSid::from_token(token.as_raw_handle())?;
    Ok(sid.as_bytes().to_vec())
}

/// Returns whether the process behind `handle` has the exact same `TokenUser`
/// SID as the current process.
pub fn process_matches_current_user(handle: BorrowedHandle<'_>) -> io::Result<bool> {
    let peer_sid = process_user_sid_bytes(handle)?;
    let self_sid = crate::fs::current_user_sid_bytes()?;
    Ok(peer_sid == self_sid)
}

/// Whether the process behind `handle` is still alive.
///
/// Uses `WaitForSingleObject(h, 0) == WAIT_TIMEOUT` and `lpExitTime == 0`,
/// NEVER `GetExitCodeProcess == STILL_ACTIVE (259)` (which breaks whenever a
/// process exits with code 259).
pub fn is_alive(handle: BorrowedHandle<'_>) -> bool {
    // SAFETY: `WaitForSingleObject` with timeout 0 polls handle signaling state
    // without blocking.
    let wait = unsafe { WaitForSingleObject(handle.as_raw_handle(), 0) };
    if wait == WAIT_OBJECT_0 {
        return false;
    }
    if wait == WAIT_TIMEOUT {
        return process_times(handle).map_or(true, |t| t.exit == 0);
    }
    // Handle lacks SYNCHRONIZE: fall back to `lpExitTime == 0`.
    process_times(handle).is_ok_and(|t| t.exit == 0)
}

/// Live Win32 executable path (`QueryFullProcessImageNameW` with `flags = 0`).
/// Always tracks renames of a running `.exe`, unlike `PROCESS_NAME_NATIVE`
/// which can return a stale pre-rename path.
pub fn image_path_win32(handle: BorrowedHandle<'_>) -> io::Result<PathBuf> {
    let mut cap: usize = 512;
    loop {
        let mut buf = vec![0u16; cap];
        let mut len = u32::try_from(buf.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "image path too large"))?;
        // SAFETY: `buf` is writable for `len` UTF-16 code units.
        let ok = unsafe {
            QueryFullProcessImageNameW(handle.as_raw_handle(), 0, buf.as_mut_ptr(), &raw mut len)
        };
        if ok != 0 {
            buf.truncate(len as usize);
            return Ok(PathBuf::from(OsString::from_wide(&buf)));
        }
        // SAFETY: `GetLastError` reads this thread's last error slot.
        let err = unsafe { GetLastError() };
        if err == ERROR_INSUFFICIENT_BUFFER && cap < 32_768 {
            cap *= 2;
            continue;
        }
        return Err(io::Error::from_raw_os_error(err as i32));
    }
}

/// Parent PID from `NtQueryInformationProcess(ProcessBasicInformation)`.
pub fn parent_pid(handle: BorrowedHandle<'_>) -> io::Result<u32> {
    let mut info = PROCESS_BASIC_INFORMATION::default();
    let mut ret_len: u32 = 0;
    let info_len = u32::try_from(size_of::<PROCESS_BASIC_INFORMATION>())
        .map_err(|_| io::Error::other("PROCESS_BASIC_INFORMATION size overflow"))?;
    // SAFETY: `info` is writable for `info_len` bytes and matches
    // `ProcessBasicInformation`.
    let status = unsafe {
        NtQueryInformationProcess(
            handle.as_raw_handle(),
            ProcessBasicInformation,
            (&raw mut info).cast::<c_void>(),
            info_len,
            &raw mut ret_len,
        )
    };
    if status < 0 {
        return Err(io::Error::from_raw_os_error(status));
    }
    u32::try_from(info.InheritedFromUniqueProcessId)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "parent pid out of u32 range"))
}

/// Process command line via `NtQueryInformationProcess(ProcessCommandLineInformation)`,
/// which works with only `PROCESS_QUERY_LIMITED_INFORMATION` on Windows 8.1+.
pub fn command_line(handle: BorrowedHandle<'_>) -> io::Result<String> {
    let mut bytes_cap: usize = 1024;
    let max_cap: usize = 1024 * 1024;
    loop {
        let words = bytes_cap.div_ceil(size_of::<u64>());
        let mut buf = vec![0u64; words];
        let buf_len = u32::try_from(words * size_of::<u64>()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "command line buffer overflow")
        })?;
        let mut ret_len: u32 = 0;
        // SAFETY: `buf` is 8-byte aligned and writable for `buf_len` bytes.
        let status = unsafe {
            NtQueryInformationProcess(
                handle.as_raw_handle(),
                ProcessCommandLineInformation,
                buf.as_mut_ptr().cast::<c_void>(),
                buf_len,
                &raw mut ret_len,
            )
        };
        if status == STATUS_INFO_LENGTH_MISMATCH
            || status == STATUS_BUFFER_TOO_SMALL
            || status == STATUS_BUFFER_OVERFLOW
        {
            let needed = usize::try_from(ret_len).unwrap_or(bytes_cap * 2);
            let next = needed.max(bytes_cap * 2);
            if next > max_cap {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "command line exceeds 1 MiB limit",
                ));
            }
            bytes_cap = next;
            continue;
        }
        if status < 0 {
            return Err(io::Error::from_raw_os_error(status));
        }

        let buf_start = buf.as_ptr() as usize;
        let buf_end = buf_start + words * size_of::<u64>();
        if buf_end - buf_start < size_of::<UNICODE_STRING>() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "short UNICODE_STRING buffer",
            ));
        }
        // SAFETY: `buf` is 8-byte aligned and at least `size_of::<UNICODE_STRING>()`.
        let us = unsafe { ptr::read(buf.as_ptr().cast::<UNICODE_STRING>()) };
        return decode_unicode_string_in_buffer(&us, buf_start, buf_end);
    }
}

fn decode_unicode_string_in_buffer(
    us: &UNICODE_STRING,
    buf_start: usize,
    buf_end: usize,
) -> io::Result<String> {
    if us.Length == 0 || us.Buffer.is_null() {
        return Ok(String::new());
    }
    let byte_len = usize::from(us.Length);
    if !byte_len.is_multiple_of(size_of::<u16>()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "odd UNICODE_STRING byte length",
        ));
    }
    let ptr_addr = us.Buffer as usize;
    let Some(end_addr) = ptr_addr.checked_add(byte_len) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "UNICODE_STRING pointer overflow",
        ));
    };
    if ptr_addr < buf_start || end_addr > buf_end || !ptr_addr.is_multiple_of(align_of::<u16>()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "UNICODE_STRING outside query buffer",
        ));
    }
    let units = byte_len / size_of::<u16>();
    // SAFETY: `us.Buffer` was verified aligned to `u16` and within `buf_start..=buf_end`.
    let slice = unsafe { slice::from_raw_parts(us.Buffer, units) };
    Ok(String::from_utf16_lossy(slice))
}

/// One process entry from `NtQuerySystemInformation(SystemProcessInformation)`.
/// Works even for `SYSTEM` / PPL ancestors where `OpenProcess` returns
/// `ERROR_ACCESS_DENIED`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemProcessEntry {
    pub pid: u32,
    pub ppid: u32,
    /// 64-bit FILETIME creation timestamp (100ns ticks since 1601-01-01).
    pub create_time: u64,
    pub image_name: String,
}

/// Takes a system-wide process snapshot via
/// `NtQuerySystemInformation(SystemProcessInformation)`.
pub fn system_processes() -> io::Result<Vec<SystemProcessEntry>> {
    let mut bytes_cap: usize = 256 * 1024;
    let max_cap: usize = 64 * 1024 * 1024;
    loop {
        let words = bytes_cap.div_ceil(size_of::<u64>());
        let mut buf = vec![0u64; words];
        let buf_bytes = words * size_of::<u64>();
        let buf_len = u32::try_from(buf_bytes).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "process snapshot too large")
        })?;
        let mut ret_len: u32 = 0;
        // SAFETY: `buf` is 8-byte aligned and writable for `buf_len` bytes.
        let status = unsafe {
            NtQuerySystemInformation(
                SystemProcessInformation,
                buf.as_mut_ptr().cast::<c_void>(),
                buf_len,
                &raw mut ret_len,
            )
        };
        if status == STATUS_INFO_LENGTH_MISMATCH
            || status == STATUS_BUFFER_TOO_SMALL
            || status == STATUS_BUFFER_OVERFLOW
        {
            let needed = usize::try_from(ret_len).unwrap_or(bytes_cap * 2);
            let next = needed.saturating_add(64 * 1024).max(bytes_cap * 2);
            if next > max_cap {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "SystemProcessInformation exceeds 64 MiB limit",
                ));
            }
            bytes_cap = next;
            continue;
        }
        if status < 0 {
            return Err(io::Error::from_raw_os_error(status));
        }

        let filled_bytes = usize::try_from(ret_len)
            .ok()
            .filter(|&n| n > 0 && n <= buf_bytes)
            .unwrap_or(buf_bytes);
        let base_ptr = buf.as_ptr().cast::<u8>();
        let buf_start = base_ptr as usize;
        let buf_end = buf_start + filled_bytes;

        let mut out = Vec::new();
        let mut offset = 0usize;
        while offset + size_of::<SYSTEM_PROCESS_INFORMATION>() <= filled_bytes {
            let entry_ptr = base_ptr
                .wrapping_add(offset)
                .cast::<SYSTEM_PROCESS_INFORMATION>();
            // SAFETY: `offset + size_of::<SYSTEM_PROCESS_INFORMATION>() <= filled_bytes`
            // and `read_unaligned` handles arbitrary entry offsets.
            let entry = unsafe { ptr::read_unaligned(entry_ptr) };
            let pid = u32::try_from(entry.UniqueProcessId as usize).unwrap_or(0);
            // In `SYSTEM_PROCESS_INFORMATION`, `Reserved2` is `InheritedFromUniqueProcessId`.
            let ppid = u32::try_from(entry.Reserved2 as usize).unwrap_or(0);
            // In `SYSTEM_PROCESS_INFORMATION`, `CreateTime` (LARGE_INTEGER) sits
            // at struct offset 0x20, which is `Reserved1[24..32]`.
            let create_bytes: [u8; 8] = [
                entry.Reserved1[24],
                entry.Reserved1[25],
                entry.Reserved1[26],
                entry.Reserved1[27],
                entry.Reserved1[28],
                entry.Reserved1[29],
                entry.Reserved1[30],
                entry.Reserved1[31],
            ];
            let create_time = u64::try_from(i64::from_le_bytes(create_bytes)).unwrap_or(0);
            let image_name = decode_unicode_string_in_buffer(&entry.ImageName, buf_start, buf_end)
                .unwrap_or_default();

            out.push(SystemProcessEntry {
                pid,
                ppid,
                create_time,
                image_name,
            });

            if entry.NextEntryOffset == 0 {
                break;
            }
            let Some(next) = offset.checked_add(entry.NextEntryOffset as usize) else {
                break;
            };
            if next <= offset {
                break;
            }
            offset = next;
        }
        return Ok(out);
    }
}

/// Process facts resolved either from a pinned `OpenProcess` handle or, for
/// privileged `SYSTEM` ancestors (`ERROR_ACCESS_DENIED`), from
/// `NtQuerySystemInformation(SystemProcessInformation)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessFacts {
    pub pid: u32,
    pub ppid: u32,
    pub create_time: u64,
    pub alive: bool,
    pub image_name: Option<String>,
    pub win32_path: Option<PathBuf>,
}

/// Reads process facts for `pid`, falling back to `system_processes()` when
/// `OpenProcess` returns [`Absent::Unreadable`] (e.g. `SYSTEM` ancestors).
pub fn process_facts_state(pid: u32) -> Result<ProcessFacts, Absent> {
    match open_process_limited(pid) {
        Ok(handle) => {
            let borrowed = handle.as_handle();
            let times = process_times(borrowed).map_err(|_| Absent::Unreadable)?;
            let alive = is_alive(borrowed);
            let ppid = parent_pid(borrowed).unwrap_or(0);
            let win32_path = image_path_win32(borrowed).ok();
            let image_name = win32_path
                .as_ref()
                .and_then(|p| p.file_name())
                .map(|n| n.to_string_lossy().into_owned());
            Ok(ProcessFacts {
                pid,
                ppid,
                create_time: times.creation,
                alive,
                image_name,
                win32_path,
            })
        }
        Err(Absent::Gone) => Err(Absent::Gone),
        Err(Absent::Unreadable) => {
            let entries = system_processes().map_err(|_| Absent::Unreadable)?;
            let entry = entries
                .into_iter()
                .find(|e| e.pid == pid)
                .ok_or(Absent::Gone)?;
            Ok(ProcessFacts {
                pid: entry.pid,
                ppid: entry.ppid,
                create_time: entry.create_time,
                alive: true,
                image_name: (!entry.image_name.is_empty()).then_some(entry.image_name),
                win32_path: None,
            })
        }
    }
}

/// Terminates `pid` ONLY if `pid` is a valid multiple-of-4 PID, the opened
/// handle is still alive, and its `GetProcessTimes` creation timestamp matches
/// `expected_create_time` (preventing PID-reuse kills).
pub fn terminate_pid(pid: u32, expected_create_time: u64) -> bool {
    if pid == 0 || !pid.is_multiple_of(4) {
        return false;
    }
    // SAFETY: `OpenProcess` takes only an access mask, inherit flag and PID.
    let raw = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE | PROCESS_TERMINATE,
            0,
            pid,
        )
    };
    // SAFETY: `raw` was returned by `OpenProcess` above.
    let Ok(handle) = (unsafe { handle_or_null(raw) }) else {
        return false;
    };
    let borrowed = handle.as_handle();
    if !is_alive(borrowed) {
        return false;
    }
    if creation_time(borrowed).ok() != Some(expected_create_time) {
        return false;
    }
    // SAFETY: `handle` is open with `PROCESS_TERMINATE` and verified alive with
    // matching creation time.
    unsafe { TerminateProcess(handle.as_raw_handle(), 1) != 0 }
}

/// Windows Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`,
/// ensuring every assigned child process tree terminates automatically if the
/// parent exits or is killed.
pub struct JobObject(OwnedHandle);

impl JobObject {
    /// Creates an anonymous Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
    pub fn new_kill_on_close() -> io::Result<Self> {
        // SAFETY: creating an anonymous job object with default security attrs.
        let raw = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        // SAFETY: `raw` was returned by `CreateJobObjectW` (null sentinel).
        let handle = unsafe { handle_or_null(raw) }?;

        // SAFETY: `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` is plain C POD.
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let len = u32::try_from(size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())
            .map_err(|_| io::Error::other("JOBOBJECT_EXTENDED_LIMIT_INFORMATION size overflow"))?;
        // SAFETY: `handle` is a live job handle and `info` is valid for `len` bytes.
        let ok = unsafe {
            SetInformationJobObject(
                handle.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                (&raw const info).cast::<c_void>(),
                len,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(handle))
    }

    /// Assigns the process referenced by `process` to this Job Object.
    pub fn assign_process(&self, process: BorrowedHandle<'_>) -> io::Result<()> {
        // SAFETY: both `self.0` (job) and `process` are live OS handles.
        if unsafe { AssignProcessToJobObject(self.0.as_raw_handle(), process.as_raw_handle()) } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Opens `pid` with `PROCESS_SET_QUOTA | PROCESS_TERMINATE` (rejecting
    /// non-multiple-of-4 PIDs) and assigns it to this Job Object.
    pub fn assign_pid(&self, pid: u32) -> io::Result<()> {
        if pid == 0 || !pid.is_multiple_of(4) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid pid"));
        }
        // SAFETY: `OpenProcess` takes only an access mask, inherit flag and PID.
        let raw = unsafe { OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid) };
        // SAFETY: `raw` was returned by `OpenProcess` (null sentinel).
        let proc_handle = unsafe { handle_or_null(raw) }?;
        self.assign_process(proc_handle.as_handle())
    }
}

#[cfg(test)]
mod tests {
    use std::os::windows::io::AsHandle;
    use std::process::Command;

    use super::*;

    #[test]
    fn current_process_handle_facts_match_system_snapshot() {
        let me = std::process::id();
        let handle = open_process_limited(me).unwrap();
        let borrowed = handle.as_handle();

        assert!(is_alive(borrowed));
        let times = process_times(borrowed).unwrap();
        assert!(times.creation > 0);
        assert_eq!(times.exit, 0);

        let win32 = image_path_win32(borrowed).unwrap();
        let exe = std::env::current_exe().unwrap();
        assert_eq!(
            win32.file_name().unwrap().to_ascii_lowercase(),
            exe.file_name().unwrap().to_ascii_lowercase()
        );

        let cmd = command_line(borrowed).unwrap();
        assert!(!cmd.is_empty());

        let ppid = parent_pid(borrowed).unwrap();

        // Cross-check `NtQuerySystemInformation` ABI offsets against `GetProcessTimes` & `ProcessBasicInformation`.
        let snapshot = system_processes().unwrap();
        let self_entry = snapshot.iter().find(|e| e.pid == me).unwrap();
        assert_eq!(self_entry.create_time, times.creation);
        assert_eq!(self_entry.ppid, ppid);
        assert!(!self_entry.image_name.is_empty());
    }

    #[test]
    fn non_multiple_of_four_pids_are_rejected_before_open_process() {
        let me = std::process::id();
        assert_eq!(me % 4, 0);
        // Without the `% 4` guard, Windows `OpenProcess` masks off the low 2
        // bits and would silently open `me` for `me + 1`, `me + 2`, `me + 3`!
        assert_eq!(open_process_limited(me + 1).unwrap_err(), Absent::Gone);
        assert_eq!(open_process_limited(me + 2).unwrap_err(), Absent::Gone);
        assert_eq!(open_process_limited(me + 3).unwrap_err(), Absent::Gone);
        assert_eq!(open_process_limited(0).unwrap_err(), Absent::Gone);
    }

    #[test]
    fn absent_distinguishes_gone_from_system_process() {
        assert_eq!(open_process_limited(0).unwrap_err(), Absent::Gone);
        assert_eq!(
            open_process_limited(u32::MAX - 3).unwrap_err(),
            Absent::Gone
        );
        // PID 4 is the Windows System kernel process; non-admin `OpenProcess`
        // gets `ERROR_ACCESS_DENIED`, while `process_facts_state` succeeds via
        // `NtQuerySystemInformation` fallback.
        let facts = process_facts_state(4).unwrap();
        assert_eq!(facts.pid, 4);
    }

    #[test]
    fn exited_process_with_code_259_is_not_mistaken_for_alive() {
        // Exit code 259 == STILL_ACTIVE! Our liveness check MUST report false.
        let mut child = Command::new("cmd")
            .args(["/C", "exit", "259"])
            .spawn()
            .unwrap();
        let handle = open_process_limited(child.id()).unwrap();
        let status = child.wait().unwrap();
        assert_eq!(status.code(), Some(259));
        assert!(
            !is_alive(handle.as_handle()),
            "process exited with code 259 (STILL_ACTIVE) must NOT be reported alive"
        );
        let times = process_times(handle.as_handle()).unwrap();
        assert_ne!(times.exit, 0);
    }
}
