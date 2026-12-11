//! Hardened, handle-pinned child process launch for `deadbolt-hello.exe`.
//!
//! Security invariants:
//! - Resolves the helper beside the live executable path (`image_path_win32`)
//!   or an explicit caller-supplied path (never `PATH` or CWD).
//! - Opens `hFile` with `FILE_READ_DATA | SYNCHRONIZE`, `FILE_SHARE_READ` ONLY
//!   (blocking concurrent writes, renames, and deletes), refusing reparse
//!   points, directories, and non-disk objects.
//! - Verifies whole-file SHA-256 against `expected_sha256_hex`, plus offline
//!   handle-pinned Authenticode when `signer_pins` is non-empty.
//! - Spawns `GetFinalPathNameByHandleW(hFile)` with `CREATE_SUSPENDED |
//!   CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT |
//!   EXTENDED_STARTUPINFO_PRESENT`, explicit `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`,
//!   protected birth process & thread DACLs, minimal env (`SystemRoot`,
//!   `SystemDrive`, `WINDIR`), `%SystemRoot%\System32` CWD, and creation-time
//!   mitigations (`EXTENSION_POINT_DISABLE | PROHIBIT_DYNAMIC_CODE |
//!   IMAGE_LOAD_NO_REMOTE | IMAGE_LOAD_NO_LOW_LABEL`, deliberately omitting
//!   `BLOCK_NON_MICROSOFT_BINARIES_ALWAYS_ON` so Windows doesn't reject our own
//!   unsigned/Anomaly-signed helper with `ERROR_INVALID_IMAGE_HASH (577)` —
//!   `deadbolt-hello.exe` enables `MicrosoftSignedOnly` as statement #1 of
//!   `main()` before `RoInitialize`).
//! - Assigns the suspended child to an anonymous Job Object with
//!   `KILL_ON_JOB_CLOSE | DIE_ON_UNHANDLED_EXCEPTION` before resuming.
//! - Holds `hFile` open until `pi.hProcess` exits, then closes `hFile` so
//!   upgrades never get locked.

#![expect(
    unsafe_code,
    reason = "CreateFileW, CreatePipe, CreateProcessW with STARTUPINFOEXW, JobObject, DuplicateHandle and WaitForSingleObject"
)]

use std::ffi::{OsStr, c_void};
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsHandle, AsRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr;
use std::time::Duration;

use sha2::{Digest, Sha256};
use windows_sys::Win32::Foundation::{
    DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_CANT_RESOLVE_FILENAME, ERROR_INSUFFICIENT_BUFFER,
    GENERIC_WRITE, GetLastError, HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation, WAIT_OBJECT_0,
    WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    SET_ACCESS, TRUSTEE_IS_USER, TRUSTEE_IS_WELL_KNOWN_GROUP,
};
use windows_sys::Win32::Security::{
    NO_INHERITANCE, SECURITY_ATTRIBUTES, WinCreatorOwnerRightsSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_DATA, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FILE_TYPE_DISK, GetFileInformationByHandle, GetFileType,
    GetFinalPathNameByHandleW, OPEN_EXISTING, ReadFile, SECURITY_ANONYMOUS, SECURITY_SQOS_PRESENT,
    SYNCHRONIZE, VOLUME_NAME_DOS, VOLUME_NAME_NT,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectExtendedLimitInformation, SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW,
    DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess,
    GetExitCodeProcess, InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, PROCESS_ALL_ACCESS,
    PROCESS_INFORMATION, PROCESS_NAME_NATIVE, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, QueryFullProcessImageNameW, ResumeThread,
    STARTF_USESTDHANDLES, STARTUPINFOEXW, THREAD_ALL_ACCESS, THREAD_QUERY_LIMITED_INFORMATION,
    THREAD_SYNCHRONIZE, TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject,
};

use super::windows::{handle_or_invalid, handle_or_null, image_path_win32};
use crate::fs::acl::{OwnedSid, SecurityDescriptor, build_acl, sid_access};
use crate::fs::windows::to_wide_nul;

const MAX_HELPER_BYTES: usize = 64 * 1024 * 1024;

// Win32 PROCESS_CREATION_MITIGATION_POLICY_* bit flags (winbase.h).
// Deliberately EXCLUDES BLOCK_NON_MICROSOFT_BINARIES_ALWAYS_ON (1 << 44).
const MITIGATION_EXTENSION_POINT_DISABLE_ALWAYS_ON: u64 = 1u64 << 32;
const MITIGATION_PROHIBIT_DYNAMIC_CODE_ALWAYS_ON: u64 = 1u64 << 36;
const MITIGATION_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON: u64 = 1u64 << 52;
const MITIGATION_IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON: u64 = 1u64 << 56;

/// Returns the live Win32 executable path of the current process via
/// `QueryFullProcessImageNameW(GetCurrentProcess(), 0)` (tracks renames).
pub fn current_exe_win32() -> io::Result<PathBuf> {
    // SAFETY: `GetCurrentProcess` returns the pseudo-handle for this process.
    let me = unsafe { GetCurrentProcess() };
    // SAFETY: pseudo-handle is valid for the duration of the call.
    let borrowed = unsafe { std::os::windows::io::BorrowedHandle::borrow_raw(me) };
    image_path_win32(borrowed)
}

/// Thread-safe cancellation handle that terminates a spawned [`PinnedChild`]
/// and its entire Job Object immediately.
pub struct PinnedChildKiller {
    job: OwnedHandle,
    process: OwnedHandle,
}

impl PinnedChildKiller {
    /// Immediately terminates the helper's Job Object and process.
    pub fn kill(&self) {
        // SAFETY: `self.job` is a live Job Object handle.
        let _ = unsafe { TerminateJobObject(self.job.as_raw_handle(), 1) };
        // SAFETY: `self.process` is a live process handle.
        let _ = unsafe { TerminateProcess(self.process.as_raw_handle(), 1) };
    }
}

/// A running helper spawned from a verified, `FILE_SHARE_READ`-pinned file
/// handle inside a kill-on-close Job Object.
///
/// Field drop order is security-critical: `stdin`/`stdout` close first, then
/// `Drop` terminates and waits for `process` to exit, and ONLY THEN closes
/// `pinned_file` so upgrades are never blocked by a leaked handle and the image
/// cannot be swapped while the helper executes.
pub struct PinnedChild {
    stdin: Option<File>,
    stdout: Option<File>,
    job: OwnedHandle,
    process: OwnedHandle,
    exited: bool,
    pinned_file: Option<OwnedHandle>,
}

impl PinnedChild {
    /// Takes the child's stdin write handle.
    pub fn take_stdin(&mut self) -> Option<File> {
        self.stdin.take()
    }

    /// Takes the child's stdout read handle.
    pub fn take_stdout(&mut self) -> Option<File> {
        self.stdout.take()
    }

    /// Creates a [`PinnedChildKiller`] that another thread can invoke to
    /// terminate the helper immediately (e.g. on cancellation or timeout).
    pub fn killer(&self) -> io::Result<PinnedChildKiller> {
        // SAFETY: `GetCurrentProcess` returns the current process pseudo-handle.
        let me = unsafe { GetCurrentProcess() };
        let mut dup_job: HANDLE = ptr::null_mut();
        // SAFETY: duplicates our live Job Object handle with identical access.
        if unsafe {
            DuplicateHandle(
                me,
                self.job.as_raw_handle(),
                me,
                &raw mut dup_job,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `dup_job` was just returned by `DuplicateHandle`.
        let job = unsafe { handle_or_null(dup_job) }?;

        let mut dup_proc: HANDLE = ptr::null_mut();
        // SAFETY: duplicates our live process handle with identical access.
        if unsafe {
            DuplicateHandle(
                me,
                self.process.as_raw_handle(),
                me,
                &raw mut dup_proc,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `dup_proc` was just returned by `DuplicateHandle`.
        let process = unsafe { handle_or_null(dup_proc) }?;
        Ok(PinnedChildKiller { job, process })
    }

    /// Terminates the child Job Object and waits until the process exits,
    /// releasing the pinned file handle immediately afterward.
    pub fn kill_and_wait(&mut self) {
        if !self.exited {
            // SAFETY: `self.job` is a live Job Object handle.
            let _ = unsafe { TerminateJobObject(self.job.as_raw_handle(), 1) };
            // SAFETY: `self.process` is a live process handle.
            let _ = unsafe { TerminateProcess(self.process.as_raw_handle(), 1) };
            // SAFETY: waits for the terminated process to finish exiting before releasing `pinned_file`.
            let _ = unsafe { WaitForSingleObject(self.process.as_raw_handle(), 5_000) };
            self.exited = true;
        }
        self.pinned_file = None;
    }

    /// Waits up to `timeout` for the child to exit. When it has exited, closes
    /// the pinned file handle and returns `Ok(Some(exit_code))`; returns
    /// `Ok(None)` if still running.
    pub fn wait_timeout(&mut self, timeout: Duration) -> io::Result<Option<u32>> {
        let ms = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX - 1);
        // SAFETY: `self.process` is a live process handle with `SYNCHRONIZE`.
        let wait = unsafe { WaitForSingleObject(self.process.as_raw_handle(), ms) };
        if wait == WAIT_TIMEOUT {
            return Ok(None);
        }
        if wait != WAIT_OBJECT_0 {
            return Err(io::Error::last_os_error());
        }
        let mut code: u32 = 1;
        // SAFETY: process has signaled exit; `GetExitCodeProcess` reads its exit code.
        if unsafe { GetExitCodeProcess(self.process.as_raw_handle(), &raw mut code) } == 0 {
            return Err(io::Error::last_os_error());
        }
        self.exited = true;
        // Release the `FILE_SHARE_READ` file pin as soon as the child exits.
        self.pinned_file = None;
        Ok(Some(code))
    }
}

impl Drop for PinnedChild {
    fn drop(&mut self) {
        self.stdin = None;
        self.stdout = None;
        self.kill_and_wait();
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

fn final_path_by_handle(handle: HANDLE, flags: u32) -> io::Result<Vec<u16>> {
    // SAFETY: size query on live file handle.
    let needed = unsafe { GetFinalPathNameByHandleW(handle, ptr::null_mut(), 0, flags) };
    if needed == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut wide = vec![0u16; needed as usize];
    // SAFETY: `wide` has space for `needed` UTF-16 code units.
    let written = unsafe { GetFinalPathNameByHandleW(handle, wide.as_mut_ptr(), needed, flags) };
    if written == 0 || written >= needed {
        return Err(io::Error::last_os_error());
    }
    wide.truncate(written as usize);
    Ok(wide)
}

fn query_process_image_name_native(process: HANDLE) -> io::Result<Vec<u16>> {
    let mut cap: usize = 512;
    loop {
        let mut buf = vec![0u16; cap];
        let mut len = u32::try_from(buf.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "image path too large"))?;
        // SAFETY: `buf` is writable for `len` UTF-16 code units; `PROCESS_NAME_NATIVE`
        // requests the canonical kernel NT device path (`\Device\HarddiskVolumeN\...`).
        let ok = unsafe {
            QueryFullProcessImageNameW(process, PROCESS_NAME_NATIVE, buf.as_mut_ptr(), &raw mut len)
        };
        if ok != 0 {
            buf.truncate(len as usize);
            return Ok(buf);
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

struct PinnedExecutable {
    handle: OwnedHandle,
    final_wide: Vec<u16>,
    pinned_nt: Vec<u16>,
    bytes: Vec<u8>,
}

fn open_pinned_executable(path: &Path) -> io::Result<PinnedExecutable> {
    let wide = to_wide_nul(path.as_os_str())?;
    let flags = FILE_FLAG_OPEN_REPARSE_POINT | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS;
    // SAFETY: `wide` is NUL-terminated UTF-16; `FILE_SHARE_READ` blocks concurrent
    // writes, renames, and deletes for the entire lifetime of the handle.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_DATA | SYNCHRONIZE,
            FILE_SHARE_READ,
            ptr::null(),
            OPEN_EXISTING,
            flags,
            ptr::null_mut(),
        )
    };
    // SAFETY: `raw` was returned by `CreateFileW`.
    let handle = unsafe { handle_or_invalid(raw) }?;

    // SAFETY: `handle` is live.
    if unsafe { GetFileType(handle.as_raw_handle()) } != FILE_TYPE_DISK {
        return Err(io::Error::from_raw_os_error(
            ERROR_CANT_RESOLVE_FILENAME as i32,
        ));
    }
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `handle` is live and `info` is writable.
    if unsafe { GetFileInformationByHandle(handle.as_raw_handle(), &raw mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0 {
        return Err(io::Error::from_raw_os_error(
            ERROR_CANT_RESOLVE_FILENAME as i32,
        ));
    }
    let file_size = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
    if file_size == 0 || file_size > MAX_HELPER_BYTES as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "helper binary size out of bounds",
        ));
    }
    let mut bytes = Vec::with_capacity(file_size as usize);
    let mut chunk = [0u8; 64 * 1024];
    loop {
        let mut read: u32 = 0;
        // SAFETY: `handle` is open with `FILE_READ_DATA` and `chunk` is writable.
        let ok = unsafe {
            ReadFile(
                handle.as_raw_handle(),
                chunk.as_mut_ptr(),
                chunk.len() as u32,
                &raw mut read,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        if read == 0 {
            break;
        }
        if bytes.len().saturating_add(read as usize) > MAX_HELPER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "helper binary exceeds maximum size",
            ));
        }
        bytes.extend_from_slice(&chunk[..read as usize]);
    }

    // Resolve BOTH canonical DOS path (for CreateProcessW / Authenticode) and
    // native NT device path (for post-CreateProcessW verification before ResumeThread)
    // from the SAME pinned handle.
    let mut final_wide = final_path_by_handle(handle.as_raw_handle(), VOLUME_NAME_DOS)?;
    final_wide.push(0);
    let pinned_nt = final_path_by_handle(handle.as_raw_handle(), VOLUME_NAME_NT)?;

    Ok(PinnedExecutable {
        handle,
        final_wide,
        pinned_nt,
        bytes,
    })
}

fn create_inheritable_pipe(child_is_read: bool) -> io::Result<(OwnedHandle, OwnedHandle)> {
    let mut sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: ptr::null_mut(),
        bInheritHandle: 1,
    };
    let mut read_raw: HANDLE = ptr::null_mut();
    let mut write_raw: HANDLE = ptr::null_mut();
    // SAFETY: creates an anonymous pipe pair with inheritable handles.
    if unsafe { CreatePipe(&raw mut read_raw, &raw mut write_raw, &raw mut sa, 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: both raw handles were just returned by `CreatePipe`.
    let read_h = unsafe { handle_or_null(read_raw) }?;
    // SAFETY: `write_raw` was just returned by `CreatePipe`.
    let write_h = unsafe { handle_or_null(write_raw) }?;

    // Strip HANDLE_FLAG_INHERIT from the parent's end so only the child's end is inheritable.
    let parent_raw = if child_is_read {
        write_h.as_raw_handle()
    } else {
        read_h.as_raw_handle()
    };
    // SAFETY: `parent_raw` is our newly created pipe handle.
    if unsafe { SetHandleInformation(parent_raw, HANDLE_FLAG_INHERIT, 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((read_h, write_h))
}

fn open_inheritable_nul() -> io::Result<OwnedHandle> {
    let wide = to_wide_nul(OsStr::new("NUL"))?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: ptr::null_mut(),
        bInheritHandle: 1,
    };
    // SAFETY: opens the `NUL` device with inheritable handle for child stderr suppression.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &raw const sa,
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    };
    // SAFETY: `raw` was returned by `CreateFileW`.
    unsafe { handle_or_invalid(raw) }
}

fn build_protected_kernel_sd(is_process: bool) -> io::Result<SecurityDescriptor> {
    let user_sid = OwnedSid::current_user()?;
    let system_sid = OwnedSid::well_known(WinLocalSystemSid)?;
    let owner_rights_sid = OwnedSid::well_known(WinCreatorOwnerRightsSid)?;
    let (sys_access, user_access) = if is_process {
        (
            PROCESS_ALL_ACCESS,
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE | PROCESS_TERMINATE,
        )
    } else {
        (
            THREAD_ALL_ACCESS,
            THREAD_SYNCHRONIZE | THREAD_QUERY_LIMITED_INFORMATION,
        )
    };
    let entries = [
        sid_access(
            &system_sid,
            sys_access,
            SET_ACCESS,
            NO_INHERITANCE,
            TRUSTEE_IS_WELL_KNOWN_GROUP,
        ),
        sid_access(
            &user_sid,
            user_access,
            SET_ACCESS,
            NO_INHERITANCE,
            TRUSTEE_IS_USER,
        ),
        sid_access(
            &owner_rights_sid,
            user_access,
            SET_ACCESS,
            NO_INHERITANCE,
            TRUSTEE_IS_WELL_KNOWN_GROUP,
        ),
    ];
    let acl = build_acl(&entries)?;
    SecurityDescriptor::from_acl(acl)
}

fn minimal_env_block() -> (Vec<u16>, PathBuf) {
    let sys_root = std::env::var_os("SystemRoot")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "C:\\Windows".into());
    let sys_drive = std::env::var_os("SystemDrive")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "C:".into());
    let windir = std::env::var_os("WINDIR")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| sys_root.clone());

    let mut pairs: Vec<(&str, std::ffi::OsString)> = vec![
        ("SystemDrive", sys_drive),
        ("SystemRoot", sys_root.clone()),
        ("WINDIR", windir),
    ];
    pairs.sort_by_key(|a| a.0.to_ascii_uppercase());

    let mut block = Vec::new();
    for (k, v) in pairs {
        block.extend(k.encode_utf16());
        block.push(b'=' as u16);
        block.extend(v.encode_wide());
        block.push(0);
    }
    block.push(0);
    let cwd = PathBuf::from(sys_root).join("System32");
    (block, cwd)
}

fn quote_win_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.bytes().any(|b| matches!(b, b' ' | b'\t' | b'"')) {
        return arg.to_owned();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut slashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => slashes += 1,
            '"' => {
                for _ in 0..(slashes * 2 + 1) {
                    out.push('\\');
                }
                slashes = 0;
                out.push('"');
            }
            c => {
                for _ in 0..slashes {
                    out.push('\\');
                }
                slashes = 0;
                out.push(c);
            }
        }
    }
    for _ in 0..(slashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

fn build_command_line(app_wide_nul: &[u16], args: &[&str]) -> Vec<u16> {
    let app_str = String::from_utf16_lossy(&app_wide_nul[..app_wide_nul.len().saturating_sub(1)]);
    let mut cmd = quote_win_arg(&app_str);
    for arg in args {
        cmd.push(' ');
        cmd.push_str(&quote_win_arg(arg));
    }
    cmd.encode_utf16().chain(core::iter::once(0)).collect()
}

fn new_helper_job() -> io::Result<OwnedHandle> {
    // SAFETY: creates an anonymous Job Object with default security.
    let raw = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
    // SAFETY: `raw` was returned by `CreateJobObjectW`.
    let handle = unsafe { handle_or_null(raw) }?;
    // SAFETY: `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` is plain C POD.
    let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    info.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    let len = u32::try_from(size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())
        .map_err(|_| io::Error::other("JOBOBJECT_EXTENDED_LIMIT_INFORMATION size overflow"))?;
    // SAFETY: `handle` is live and `info` is valid for `len` bytes.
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
    Ok(handle)
}

/// Verifies `path` on a `FILE_SHARE_READ`-pinned handle against
/// `expected_sha256_hex` (and `signer_pins` when non-empty) and launches it
/// inside a hardened kill-on-close Job Object.
pub fn spawn_pinned_helper(
    path: &Path,
    expected_sha256_hex: &str,
    signer_pins: &[[u8; 32]],
    args: &[&str],
) -> io::Result<PinnedChild> {
    if expected_sha256_hex.len() != 64 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "missing or malformed SHA-256 pin for Windows Hello helper",
        ));
    }

    let PinnedExecutable {
        handle: pinned_file,
        final_wide,
        pinned_nt,
        bytes,
    } = open_pinned_executable(path)?;
    if sha256_hex(&bytes) != expected_sha256_hex {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "Windows Hello helper at {} failed SHA-256 verification",
                path.display()
            ),
        ));
    }
    if !signer_pins.is_empty() {
        crate::code::verify_handle_pinned(pinned_file.as_handle(), &final_wide, signer_pins)?;
    }

    let (child_stdin, parent_stdin) = create_inheritable_pipe(true)?;
    let (parent_stdout, child_stdout) = create_inheritable_pipe(false)?;
    let child_stderr = open_inheritable_nul()?;

    let mut handle_list: [HANDLE; 3] = [
        child_stdin.as_raw_handle(),
        child_stdout.as_raw_handle(),
        child_stderr.as_raw_handle(),
    ];
    let mut mitigation_policy: u64 = MITIGATION_EXTENSION_POINT_DISABLE_ALWAYS_ON
        | MITIGATION_PROHIBIT_DYNAMIC_CODE_ALWAYS_ON
        | MITIGATION_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON
        | MITIGATION_IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON;

    // Query and allocate PROC_THREAD_ATTRIBUTE_LIST for 2 attributes.
    let mut attr_size: usize = 0;
    // SAFETY: size query for 2 attributes.
    unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), 2, 0, &raw mut attr_size) };
    if attr_size == 0 {
        return Err(io::Error::last_os_error());
    }
    let words = attr_size.div_ceil(size_of::<usize>());
    let mut attr_buf = vec![0usize; words];
    let attr_list = attr_buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
    // SAFETY: `attr_buf` is aligned to `usize` and has at least `attr_size` bytes.
    if unsafe { InitializeProcThreadAttributeList(attr_list, 2, 0, &raw mut attr_size) } == 0 {
        return Err(io::Error::last_os_error());
    }
    struct AttrGuard(LPPROC_THREAD_ATTRIBUTE_LIST);
    impl Drop for AttrGuard {
        fn drop(&mut self) {
            // SAFETY: balances `InitializeProcThreadAttributeList`.
            unsafe { DeleteProcThreadAttributeList(self.0) };
        }
    }
    let _attr_guard = AttrGuard(attr_list);

    // SAFETY: `handle_list` stays alive until `CreateProcessW` returns.
    if unsafe {
        UpdateProcThreadAttribute(
            attr_list,
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
            handle_list.as_mut_ptr().cast::<c_void>(),
            size_of_val(&handle_list),
            ptr::null_mut(),
            ptr::null(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: `mitigation_policy` stays alive until `CreateProcessW` returns.
    if unsafe {
        UpdateProcThreadAttribute(
            attr_list,
            0,
            PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY as usize,
            (&raw mut mitigation_policy).cast::<c_void>(),
            size_of_val(&mitigation_policy),
            ptr::null_mut(),
            ptr::null(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }

    let mut proc_sd = build_protected_kernel_sd(true)?;
    let mut thread_sd = build_protected_kernel_sd(false)?;
    let proc_sa = *proc_sd.as_security_attributes();
    let thread_sa = *thread_sd.as_security_attributes();

    let (mut env_block, cwd_path) = minimal_env_block();
    let cwd_wide = to_wide_nul(cwd_path.as_os_str())?;
    let mut cmd_line = build_command_line(&final_wide, args);

    // SAFETY: `STARTUPINFOEXW` is plain C POD.
    let mut si: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    si.StartupInfo.cb = u32::try_from(size_of::<STARTUPINFOEXW>())
        .map_err(|_| io::Error::other("STARTUPINFOEXW size overflow"))?;
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = child_stdin.as_raw_handle();
    si.StartupInfo.hStdOutput = child_stdout.as_raw_handle();
    si.StartupInfo.hStdError = child_stderr.as_raw_handle();
    si.lpAttributeList = attr_list;

    let mut pi = PROCESS_INFORMATION::default();
    let flags = CREATE_SUSPENDED
        | CREATE_NO_WINDOW
        | CREATE_UNICODE_ENVIRONMENT
        | EXTENDED_STARTUPINFO_PRESENT;

    // SAFETY: all pointers (`final_wide`, `cmd_line`, `proc_sa`, `thread_sa`,
    // `env_block`, `cwd_wide`, `si`, `handle_list`, `mitigation_policy`) live
    // through the entire `CreateProcessW` call.
    let created = unsafe {
        CreateProcessW(
            final_wide.as_ptr(),
            cmd_line.as_mut_ptr(),
            &raw const proc_sa,
            &raw const thread_sa,
            1,
            flags,
            env_block.as_mut_ptr().cast::<c_void>(),
            cwd_wide.as_ptr(),
            &raw const si.StartupInfo,
            &raw mut pi,
        )
    };
    if created == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `pi.hProcess` and `pi.hThread` are newly owned kernel handles.
    let process = unsafe { handle_or_null(pi.hProcess) }?;
    // SAFETY: `pi.hThread` was returned by `CreateProcessW`.
    let thread = unsafe { handle_or_null(pi.hThread) }?;

    // Assign suspended child to kill-on-close Job Object BEFORE resuming.
    let job = match new_helper_job().and_then(|job| {
        // SAFETY: both `job` and `process` are live kernel handles.
        if unsafe { AssignProcessToJobObject(job.as_raw_handle(), process.as_raw_handle()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(job)
    }) {
        Ok(job) => job,
        Err(err) => {
            // SAFETY: terminate suspended child before returning error.
            let _ = unsafe { TerminateProcess(process.as_raw_handle(), 1) };
            // SAFETY: wait for the terminated child to exit before releasing handles.
            let _ = unsafe { WaitForSingleObject(process.as_raw_handle(), 5_000) };
            return Err(err);
        }
    };

    // Verify the suspended child's kernel native NT image path matches our
    // pinned `hFile`'s `VOLUME_NAME_NT` path BEFORE resuming its primary thread
    // (defeats per-logon `\Sessions\0\DosDevices\...` shadow drive redirects).
    let nt_verified =
        query_process_image_name_native(process.as_raw_handle()).and_then(|child_nt| {
            if child_nt == pinned_nt {
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "spawned helper native NT image path does not match pinned executable",
                ))
            }
        });
    if let Err(err) = nt_verified {
        // SAFETY: terminate Job Object on native NT path mismatch.
        let _ = unsafe { TerminateJobObject(job.as_raw_handle(), 1) };
        // SAFETY: terminate suspended child process before waiting.
        let _ = unsafe { TerminateProcess(process.as_raw_handle(), 1) };
        // SAFETY: wait for the terminated child to exit before releasing handles.
        let _ = unsafe { WaitForSingleObject(process.as_raw_handle(), 5_000) };
        return Err(err);
    }

    // SAFETY: resumes the child's primary thread after Job assignment and NT path proof.
    if unsafe { ResumeThread(thread.as_raw_handle()) } == u32::MAX {
        let err = io::Error::last_os_error();
        // SAFETY: terminate child on resume failure.
        let _ = unsafe { TerminateJobObject(job.as_raw_handle(), 1) };
        // SAFETY: wait for the terminated child to exit before releasing handles.
        let _ = unsafe { WaitForSingleObject(process.as_raw_handle(), 5_000) };
        return Err(err);
    }
    drop(thread);
    drop(child_stdin);
    drop(child_stdout);
    drop(child_stderr);

    Ok(PinnedChild {
        stdin: Some(File::from(parent_stdin)),
        stdout: Some(File::from(parent_stdout)),
        job,
        process,
        exited: false,
        pinned_file: Some(pinned_file),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_exe_pinned_nt_path_matches_process_image_name_native() {
        let exe = current_exe_win32().unwrap();
        let pinned = open_pinned_executable(&exe).unwrap();
        // SAFETY: `GetCurrentProcess` returns the current process pseudo-handle.
        let me = unsafe { GetCurrentProcess() };
        let proc_nt = query_process_image_name_native(me).unwrap();
        assert_eq!(
            proc_nt, pinned.pinned_nt,
            "QueryFullProcessImageNameW(PROCESS_NAME_NATIVE) must match GetFinalPathNameByHandleW(VOLUME_NAME_NT)"
        );
    }
}
