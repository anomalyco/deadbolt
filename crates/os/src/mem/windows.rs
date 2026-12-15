//! Windows process hardening (WER suppression, protected process & thread
//! DACLs + `TokenDefaultDacl`, DLL search hardening, process mitigation
//! policies) and `VirtualAlloc` + `VirtualLock` +
//! `WerRegisterExcludedMemoryBlock`-backed [`LockedSecret`].

#![expect(
    unsafe_code,
    reason = "VirtualAlloc/VirtualLock/WER, SetSecurityInfo, SetTokenInformation, SetErrorMode, SetDefaultDllDirectories and SetProcessMitigationPolicy"
)]

use std::alloc::{self, Layout};
use std::ffi::c_void;
use std::fmt;
use std::ops::{Deref, DerefMut};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{self, NonNull};
use std::sync::{Mutex, OnceLock};

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED, ERROR_SUCCESS,
    ERROR_WORKING_SET_QUOTA, GetLastError, HANDLE,
};
use windows_sys::Win32::Security::Authorization::{
    SE_KERNEL_OBJECT, SET_ACCESS, SetSecurityInfo, TRUSTEE_IS_USER, TRUSTEE_IS_WELL_KNOWN_GROUP,
};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, NO_INHERITANCE, PROTECTED_DACL_SECURITY_INFORMATION,
    SetTokenInformation, TOKEN_ADJUST_DEFAULT, TOKEN_DEFAULT_DACL, TokenDefaultDacl,
    WinCreatorOwnerRightsSid, WinLocalSystemSid,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SEM_NOOPENFILEERRORBOX, SetErrorMode,
};
use windows_sys::Win32::System::ErrorReporting::{
    WER_FAULT_REPORTING_DISABLE_SNAPSHOT_CRASH, WER_FAULT_REPORTING_DISABLE_SNAPSHOT_HANG,
    WER_FAULT_REPORTING_FLAG_NO_HEAP_ON_QUEUE, WER_FAULT_REPORTING_FLAG_NOHEAP,
    WER_FAULT_REPORTING_NO_UI, WerRegisterExcludedMemoryBlock, WerSetFlags,
    WerUnregisterExcludedMemoryBlock,
};
use windows_sys::Win32::System::LibraryLoader::{
    LOAD_LIBRARY_SEARCH_APPLICATION_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories,
};
use windows_sys::Win32::System::Memory::{
    GetProcessWorkingSetSizeEx, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE,
    QUOTA_LIMITS_HARDWS_MAX_ENABLE, QUOTA_LIMITS_HARDWS_MIN_ENABLE, SetProcessWorkingSetSizeEx,
    VirtualAlloc, VirtualFree, VirtualLock, VirtualUnlock,
};
use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};
use windows_sys::Win32::System::SystemServices::{
    PROCESS_MITIGATION_DYNAMIC_CODE_POLICY, PROCESS_MITIGATION_DYNAMIC_CODE_POLICY_0,
    PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY,
    PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY_0, PROCESS_MITIGATION_IMAGE_LOAD_POLICY,
    PROCESS_MITIGATION_IMAGE_LOAD_POLICY_0, PROCESS_MITIGATION_REDIRECTION_TRUST_POLICY,
    PROCESS_MITIGATION_REDIRECTION_TRUST_POLICY_0, PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY,
    PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY_0,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, OpenProcessToken, PROCESS_ALL_ACCESS,
    PROCESS_MITIGATION_POLICY, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    PROCESS_TERMINATE, ProcessDynamicCodePolicy, ProcessExtensionPointDisablePolicy,
    ProcessImageLoadPolicy, ProcessRedirectionTrustPolicy, ProcessStrictHandleCheckPolicy,
    SetProcessMitigationPolicy, THREAD_ALL_ACCESS, THREAD_QUERY_LIMITED_INFORMATION,
    THREAD_SYNCHRONIZE,
};
use zeroize::Zeroize;

use super::{HardeningOptions, HardeningReport, Outcome, alloc_size};
use crate::fs::acl::{OwnedSid, build_acl, sid_access};

/// Serializes soft working-set bumps when `VirtualLock` hits
/// `ERROR_WORKING_SET_QUOTA`.
static WORKING_SET_LOCK: Mutex<()> = Mutex::new(());

/// Hardens this process on Windows: disables WER heap/snapshot dumps and error
/// dialogs, restricts DLL search (`System32`, plus application directory when
/// `options.gui` is set for sibling GPU/shader DLLs), enables process
/// mitigation policies (skipping dynamic-code and strict-handle policies when
/// `options.gui` is set), and optionally applies protected process + thread
/// DACLs and `TokenDefaultDacl` stripping memory-read, thread-context, and
/// handle-duplication rights.
pub fn harden_process(options: HardeningOptions) -> HardeningReport {
    let core_dumps = suppress_wer_and_dialogs();
    let dll_dirs = harden_dll_directories(options.gui);
    let mitigations = apply_mitigations(options.gui);
    let dumpable = combine_outcomes(&[dll_dirs, mitigations]);
    let debugger = if options.deny_debugger {
        harden_process_and_thread_dacls()
    } else {
        Outcome::Disabled
    };
    HardeningReport {
        core_dumps,
        dumpable,
        debugger,
    }
}

fn suppress_wer_and_dialogs() -> Outcome {
    let wanted = SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX;
    // SAFETY: `SetErrorMode` takes a plain bitmask and returns the previous
    // process error mode.
    let previous = unsafe { SetErrorMode(wanted) };
    // SAFETY: restoring `previous | wanted` preserves existing bits set by the
    // host while keeping our suppression bits enabled.
    let _restored: u32 = unsafe { SetErrorMode(previous | wanted) };

    let wer_flags = WER_FAULT_REPORTING_NO_UI
        | WER_FAULT_REPORTING_FLAG_NOHEAP
        | WER_FAULT_REPORTING_FLAG_NO_HEAP_ON_QUEUE
        | WER_FAULT_REPORTING_DISABLE_SNAPSHOT_CRASH
        | WER_FAULT_REPORTING_DISABLE_SNAPSHOT_HANG;
    // SAFETY: `WerSetFlags` takes a plain bitmask and touches no caller memory.
    let hr = unsafe { WerSetFlags(wer_flags) };
    if hr >= 0 {
        Outcome::Applied
    } else {
        Outcome::Failed(hr)
    }
}

/// Applies:
/// 1. A protected DACL on the current process stripping `PROCESS_VM_READ`,
///    `PROCESS_VM_WRITE`, `PROCESS_DUP_HANDLE`, and `WRITE_DAC`.
/// 2. A protected DACL on the current thread stripping `THREAD_SET_CONTEXT`,
///    `THREAD_GET_CONTEXT`, `THREAD_SUSPEND_RESUME`, and `THREAD_ALL_ACCESS`.
/// 3. `TokenDefaultDacl` on the current process token so newly spawned threads
///    inherit the restricted thread DACL automatically.
fn harden_process_and_thread_dacls() -> Outcome {
    let user_sid = match OwnedSid::current_user() {
        Ok(sid) => sid,
        Err(err) => return Outcome::Failed(err.raw_os_error().unwrap_or(0)),
    };
    let system_sid = match OwnedSid::well_known(WinLocalSystemSid) {
        Ok(sid) => sid,
        Err(err) => return Outcome::Failed(err.raw_os_error().unwrap_or(0)),
    };
    let owner_rights_sid = match OwnedSid::well_known(WinCreatorOwnerRightsSid) {
        Ok(sid) => sid,
        Err(err) => return Outcome::Failed(err.raw_os_error().unwrap_or(0)),
    };

    let limited_proc_rights =
        PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE | PROCESS_TERMINATE;
    let proc_entries = [
        sid_access(
            &system_sid,
            PROCESS_ALL_ACCESS,
            SET_ACCESS,
            NO_INHERITANCE,
            TRUSTEE_IS_WELL_KNOWN_GROUP,
        ),
        sid_access(
            &user_sid,
            limited_proc_rights,
            SET_ACCESS,
            NO_INHERITANCE,
            TRUSTEE_IS_USER,
        ),
        sid_access(
            &owner_rights_sid,
            limited_proc_rights,
            SET_ACCESS,
            NO_INHERITANCE,
            TRUSTEE_IS_WELL_KNOWN_GROUP,
        ),
    ];

    let proc_dacl = match build_acl(&proc_entries) {
        Ok(acl) => acl,
        Err(err) => return Outcome::Failed(err.raw_os_error().unwrap_or(0)),
    };

    // SAFETY: `GetCurrentProcess` returns the pseudo-handle for this process.
    let process = unsafe { GetCurrentProcess() };
    // SAFETY: `process` is the current process pseudo-handle and `proc_dacl` is
    // a valid ACL allocated by `SetEntriesInAclW`. `SetSecurityInfo` returns a
    // `WIN32_ERROR` directly (never consult `GetLastError`).
    let proc_status = unsafe {
        SetSecurityInfo(
            process,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            proc_dacl.as_ptr(),
            ptr::null(),
        )
    };
    if proc_status != ERROR_SUCCESS {
        return Outcome::Failed(proc_status as i32);
    }

    // Restrict main thread DACL and set TokenDefaultDacl for future threads.
    let limited_thread_rights = THREAD_SYNCHRONIZE | THREAD_QUERY_LIMITED_INFORMATION;
    let thread_entries = [
        sid_access(
            &system_sid,
            THREAD_ALL_ACCESS,
            SET_ACCESS,
            NO_INHERITANCE,
            TRUSTEE_IS_WELL_KNOWN_GROUP,
        ),
        sid_access(
            &user_sid,
            limited_thread_rights,
            SET_ACCESS,
            NO_INHERITANCE,
            TRUSTEE_IS_USER,
        ),
        sid_access(
            &owner_rights_sid,
            limited_thread_rights,
            SET_ACCESS,
            NO_INHERITANCE,
            TRUSTEE_IS_WELL_KNOWN_GROUP,
        ),
    ];

    let mut thread_dacl = match build_acl(&thread_entries) {
        Ok(acl) => acl,
        Err(err) => return Outcome::Failed(err.raw_os_error().unwrap_or(0)),
    };

    // SAFETY: `GetCurrentThread` returns the pseudo-handle for this thread.
    let thread = unsafe { GetCurrentThread() };
    // SAFETY: `thread` is the current thread pseudo-handle and `thread_dacl` is
    // a valid ACL. `SetSecurityInfo` returns a `WIN32_ERROR` directly.
    let thread_status = unsafe {
        SetSecurityInfo(
            thread,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            thread_dacl.as_ptr(),
            ptr::null(),
        )
    };
    if thread_status != ERROR_SUCCESS {
        return Outcome::Failed(thread_status as i32);
    }

    // Set `TokenDefaultDacl` so threads created afterwards inherit the same
    // restricted DACL instead of the default permissive user DACL.
    let mut raw_token: HANDLE = ptr::null_mut();
    // SAFETY: `process` is the current process pseudo-handle and `raw_token` is
    // a valid out-parameter.
    if unsafe { OpenProcessToken(process, TOKEN_ADJUST_DEFAULT, &raw mut raw_token) } == 0 {
        // SAFETY: `GetLastError` reads this thread's last error slot.
        return Outcome::Failed(unsafe { GetLastError() } as i32);
    }
    // SAFETY: `raw_token` was just returned by `OpenProcessToken`.
    let token = unsafe { OwnedHandle::from_raw_handle(raw_token) };

    let default_dacl = TOKEN_DEFAULT_DACL {
        DefaultDacl: thread_dacl.as_mut_ptr(),
    };
    let dacl_struct_len = u32::try_from(size_of::<TOKEN_DEFAULT_DACL>()).unwrap_or(0);
    // SAFETY: `token` is open with `TOKEN_ADJUST_DEFAULT` and `default_dacl`
    // points to our live `thread_dacl` for the duration of the call.
    let set_tok = unsafe {
        SetTokenInformation(
            token.as_raw_handle(),
            TokenDefaultDacl,
            (&raw const default_dacl).cast::<c_void>(),
            dacl_struct_len,
        )
    };
    if set_tok == 0 {
        // SAFETY: `GetLastError` reads this thread's last error slot.
        return Outcome::Failed(unsafe { GetLastError() } as i32);
    }

    Outcome::Applied
}

fn map_win32_mitigation_error(err: u32) -> Outcome {
    if matches!(
        err,
        ERROR_NOT_SUPPORTED | ERROR_INVALID_PARAMETER | ERROR_ACCESS_DENIED
    ) {
        Outcome::Unsupported
    } else {
        Outcome::Failed(err as i32)
    }
}

fn harden_dll_directories(gui: bool) -> Outcome {
    let flags = if gui {
        LOAD_LIBRARY_SEARCH_SYSTEM32 | LOAD_LIBRARY_SEARCH_APPLICATION_DIR
    } else {
        LOAD_LIBRARY_SEARCH_SYSTEM32
    };
    // SAFETY: `SetDefaultDllDirectories` takes a plain flag mask and touches no
    // caller memory.
    let ok = unsafe { SetDefaultDllDirectories(flags) };
    if ok != 0 {
        Outcome::Applied
    } else {
        // SAFETY: `GetLastError` reads the calling thread's last error slot.
        map_win32_mitigation_error(unsafe { GetLastError() })
    }
}

fn apply_mitigation<T>(policy: PROCESS_MITIGATION_POLICY, value: &T) -> Outcome {
    // SAFETY: `value` points to an initialized mitigation policy struct of
    // `size_of::<T>()` bytes matching `policy`.
    let ok = unsafe {
        SetProcessMitigationPolicy(
            policy,
            ptr::from_ref(value).cast::<c_void>(),
            size_of::<T>(),
        )
    };
    if ok != 0 {
        Outcome::Applied
    } else {
        // SAFETY: `GetLastError` reads the calling thread's last error slot.
        map_win32_mitigation_error(unsafe { GetLastError() })
    }
}

fn apply_mitigations(gui: bool) -> Outcome {
    // Bit 0: DisableExtensionPoints.
    let ext_point = PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY {
        Anonymous: PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY_0 { Flags: 1 },
    };
    // Bit 0: NoRemoteImages, Bit 1: NoLowMandatoryLabelImages.
    let image_load = PROCESS_MITIGATION_IMAGE_LOAD_POLICY {
        Anonymous: PROCESS_MITIGATION_IMAGE_LOAD_POLICY_0 { Flags: 0x1 | 0x2 },
    };
    // Bit 0: EnforceRedirectionTrust.
    let redir_trust = PROCESS_MITIGATION_REDIRECTION_TRUST_POLICY {
        Anonymous: PROCESS_MITIGATION_REDIRECTION_TRUST_POLICY_0 { Flags: 1 },
    };

    let mut outcomes = [
        apply_mitigation(ProcessExtensionPointDisablePolicy, &ext_point),
        apply_mitigation(ProcessImageLoadPolicy, &image_load),
        apply_mitigation(ProcessRedirectionTrustPolicy, &redir_trust),
        Outcome::Disabled,
        Outcome::Disabled,
    ];

    if !gui {
        // Bit 0: ProhibitDynamicCode.
        let dyn_code = PROCESS_MITIGATION_DYNAMIC_CODE_POLICY {
            Anonymous: PROCESS_MITIGATION_DYNAMIC_CODE_POLICY_0 { Flags: 1 },
        };
        // Bit 0: RaiseExceptionOnInvalidHandleReference,
        // Bit 1: HandleExceptionsPermanentlyEnabled.
        let strict_handle = PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY {
            Anonymous: PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY_0 { Flags: 0x1 | 0x2 },
        };
        outcomes[3] = apply_mitigation(ProcessDynamicCodePolicy, &dyn_code);
        outcomes[4] = apply_mitigation(ProcessStrictHandleCheckPolicy, &strict_handle);
    }

    combine_outcomes(&outcomes)
}

fn combine_outcomes(outcomes: &[Outcome]) -> Outcome {
    if let Some(&failed) = outcomes.iter().find(|o| matches!(o, Outcome::Failed(_))) {
        return failed;
    }
    if outcomes.iter().any(|o| matches!(o, Outcome::Applied)) {
        return Outcome::Applied;
    }
    Outcome::Unsupported
}

/// The VM page size, cached from `GetSystemInfo().dwPageSize`.
pub(super) fn page_size() -> usize {
    static PAGE: OnceLock<usize> = OnceLock::new();
    *PAGE.get_or_init(|| {
        let mut info = SYSTEM_INFO::default();
        // SAFETY: `info` is a writable `SYSTEM_INFO` struct for `GetSystemInfo`
        // to populate.
        unsafe { GetSystemInfo(&raw mut info) };
        usize::try_from(info.dwPageSize)
            .ok()
            .filter(|size| size.is_power_of_two())
            .unwrap_or(4096)
    })
}

/// Locks `raw..raw + size` in physical RAM with `VirtualLock`. On
/// `ERROR_WORKING_SET_QUOTA` (1453) only, bumps the soft working-set limits
/// under a global mutex (never setting hard limits or passing `usize::MAX`)
/// and retries once.
fn try_virtual_lock(raw: *mut c_void, size: usize) -> bool {
    // SAFETY: `raw` is a live `VirtualAlloc` region of `size` bytes.
    if unsafe { VirtualLock(raw, size) } != 0 {
        return true;
    }
    // SAFETY: `GetLastError` reads the calling thread's last error slot.
    let err = unsafe { GetLastError() };
    if err != ERROR_WORKING_SET_QUOTA {
        return false;
    }

    let _guard = WORKING_SET_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    // SAFETY: `GetCurrentProcess` returns the current process pseudo-handle.
    let process = unsafe { GetCurrentProcess() };
    let mut min_ws: usize = 0;
    let mut max_ws: usize = 0;
    let mut flags: u32 = 0;
    // SAFETY: `min_ws`, `max_ws` and `flags` are valid writable out-parameters.
    let got = unsafe {
        GetProcessWorkingSetSizeEx(process, &raw mut min_ws, &raw mut max_ws, &raw mut flags)
    };
    if got == 0 {
        return false;
    }

    let Some(new_min) = min_ws.checked_add(size) else {
        return false;
    };
    let Some(bumped_max) = new_min.checked_add(size) else {
        return false;
    };
    let new_max = max_ws.max(bumped_max);
    if new_min == usize::MAX || new_max == usize::MAX {
        return false;
    }
    // Never set QUOTA_LIMITS_HARDWS_MIN_ENABLE (or HARDWS_MAX_ENABLE): use soft
    // limits only so normal allocations never fail with OOM.
    let soft_flags = flags & !(QUOTA_LIMITS_HARDWS_MIN_ENABLE | QUOTA_LIMITS_HARDWS_MAX_ENABLE);
    // SAFETY: `process` is the current process pseudo-handle and `new_min <= new_max < usize::MAX`.
    let set = unsafe { SetProcessWorkingSetSizeEx(process, new_min, new_max, soft_flags) };
    if set == 0 {
        return false;
    }

    // SAFETY: `raw` is still a live `VirtualAlloc` region of `size` bytes.
    unsafe { VirtualLock(raw, size) != 0 }
}

/// `N` secret bytes in dedicated `VirtualAlloc` pages, locked in RAM with
/// `VirtualLock` and excluded from Windows Error Reporting dumps with
/// `WerRegisterExcludedMemoryBlock`. Dropping it wipes the bytes while still
/// locked, unregisters from WER, unlocks, and releases the pages.
pub struct LockedSecret<const N: usize> {
    bytes: NonNull<[u8; N]>,
    size: usize,
    locked: bool,
    wer_excluded: bool,
}

// SAFETY: the pages belong to this handle alone, like a `Box<[u8; N]>`'s
// allocation, and are reached only through `&self` or `&mut self`.
unsafe impl<const N: usize> Send for LockedSecret<N> {}
// SAFETY: `&LockedSecret` only reads the bytes; writing needs `&mut`.
unsafe impl<const N: usize> Sync for LockedSecret<N> {}

impl<const N: usize> LockedSecret<N> {
    /// All zeroes, ready to be filled in place through `DerefMut`.
    pub fn new() -> Self {
        let page = page_size();
        let Some(size) = alloc_size(N, page) else {
            panic!("a {N}-byte secret doesn't fit in memory");
        };
        let Ok(layout) = Layout::from_size_align(size, page) else {
            panic!("a {N}-byte secret has invalid page layout");
        };
        // SAFETY: `VirtualAlloc` with null base address reserves and commits
        // zero-initialized page-aligned memory of `size` bytes.
        let raw =
            unsafe { VirtualAlloc(ptr::null(), size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) };
        let Some(bytes) = NonNull::new(raw.cast::<[u8; N]>()) else {
            alloc::handle_alloc_error(layout);
        };
        let locked = try_virtual_lock(raw, size);
        let wer_excluded = match u32::try_from(size) {
            Ok(wer_size) => {
                // SAFETY: `raw` is a live allocation of `wer_size` bytes; WER
                // records the address range to exclude from crash dumps.
                let hr = unsafe { WerRegisterExcludedMemoryBlock(raw.cast_const(), wer_size) };
                hr >= 0
            }
            Err(_) => false,
        };
        Self {
            bytes,
            size,
            locked,
            wer_excluded,
        }
    }

    /// A locked copy of `bytes`. The caller wipes its own copy.
    pub fn from_bytes(bytes: &[u8; N]) -> Self {
        let mut secret = Self::new();
        secret.copy_from_slice(bytes);
        secret
    }

    /// A second, independently locked copy.
    pub fn try_clone(&self) -> Self {
        Self::from_bytes(self)
    }

    /// Whether `VirtualLock` succeeded: the bytes are pinned in the working set.
    pub fn is_locked(&self) -> bool {
        self.locked
    }
}

impl<const N: usize> Default for LockedSecret<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Deref for LockedSecret<N> {
    type Target = [u8; N];

    fn deref(&self) -> &[u8; N] {
        // SAFETY: `bytes` points to our own live, zero-initialized
        // `VirtualAlloc` allocation, page-aligned and at least `N` bytes, and
        // `&self` rules out a writer.
        unsafe { self.bytes.as_ref() }
    }
}

impl<const N: usize> DerefMut for LockedSecret<N> {
    fn deref_mut(&mut self) -> &mut [u8; N] {
        // SAFETY: as in `deref`, and `&mut self` makes this the only reference.
        unsafe { self.bytes.as_mut() }
    }
}

impl<const N: usize> AsRef<[u8]> for LockedSecret<N> {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl<const N: usize> fmt::Debug for LockedSecret<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LockedSecret<{N}>([REDACTED])")
    }
}

impl<const N: usize> Drop for LockedSecret<N> {
    fn drop(&mut self) {
        // 1. Wipe while STILL locked and WER-excluded.
        self.deref_mut().zeroize();
        #[cfg(test)]
        super::tests::record_drop(self);

        let start = self.bytes.as_ptr().cast::<c_void>();
        // 2. Unregister from WER before releasing the address range.
        if self.wer_excluded {
            // SAFETY: `start` was previously registered with
            // `WerRegisterExcludedMemoryBlock` and is still live.
            let _hr: i32 = unsafe { WerUnregisterExcludedMemoryBlock(start.cast_const()) };
        }
        // 3. Unlock only if `VirtualLock` succeeded.
        if self.locked {
            // SAFETY: `start` and `self.size` are the exact range locked in `new`.
            let _unlocked: i32 = unsafe { VirtualUnlock(start, self.size) };
        }
        // 4. Release the entire `VirtualAlloc` region (`dwSize` MUST be 0 with
        //    `MEM_RELEASE`).
        // SAFETY: `start` was returned by `VirtualAlloc(..., MEM_COMMIT | MEM_RESERVE, ...)`
        // and is freed exactly once here; nothing accesses it afterward.
        let _freed: i32 = unsafe { VirtualFree(start, 0, MEM_RELEASE) };
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::process::{Command, Stdio};
    use std::sync::mpsc;

    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ACCESS_DENIED, GetLastError, HANDLE};
    use windows_sys::Win32::Security::{
        CreateRestrictedToken, DISABLE_MAX_PRIVILEGE, ImpersonateLoggedOnUser, RevertToSelf,
        SID_AND_ATTRIBUTES, TOKEN_DUPLICATE, TOKEN_QUERY, WinBuiltinAdministratorsSid,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentThreadId, OpenProcess, OpenProcessToken, OpenThread,
        PROCESS_VM_READ, THREAD_ALL_ACCESS,
    };

    use super::*;
    use crate::fs::acl::OwnedSid;

    const THREAD_CHILD: &str = "DEADBOLT_OS_HARDEN_THREAD_CHILD";

    struct RestrictedCallerGuard;

    impl Drop for RestrictedCallerGuard {
        fn drop(&mut self) {
            // SAFETY: `ImpersonateLoggedOnUser` succeeded on this thread and
            // `RevertToSelf` restores its process token. Abort rather than
            // leave the test thread impersonating if restoration fails.
            if unsafe { RevertToSelf() } == 0 {
                std::process::abort();
            }
        }
    }

    /// Runs the calling test thread under the current user's non-elevated token
    /// shape for this fixture: `BUILTIN\Administrators` is deny-only and every
    /// privilege except `SeChangeNotifyPrivilege` is removed.
    fn enter_restricted_caller() -> RestrictedCallerGuard {
        // SAFETY: `GetCurrentProcess` takes no arguments and returns this
        // process's pseudo-handle.
        let process = unsafe { GetCurrentProcess() };
        let mut raw_process_token: HANDLE = ptr::null_mut();
        // SAFETY: `process` is this process's pseudo-handle and
        // `raw_process_token` is a writable out-parameter.
        if unsafe {
            OpenProcessToken(
                process,
                TOKEN_DUPLICATE | TOKEN_QUERY,
                &raw mut raw_process_token,
            )
        } == 0
        {
            panic!(
                "OpenProcessToken failed: {}",
                std::io::Error::last_os_error()
            );
        }
        // SAFETY: `raw_process_token` was just returned by a successful
        // `OpenProcessToken` and is owned by this guard.
        let process_token = unsafe { OwnedHandle::from_raw_handle(raw_process_token) };

        let admins = OwnedSid::well_known(WinBuiltinAdministratorsSid).unwrap();
        let disable = [SID_AND_ATTRIBUTES {
            Sid: admins.as_psid(),
            Attributes: 0,
        }];
        let mut raw_restricted: HANDLE = ptr::null_mut();
        // SAFETY: `process_token` is live with `TOKEN_DUPLICATE`, `disable`
        // contains one valid Administrators SID that outlives this call, and
        // `raw_restricted` is writable.
        if unsafe {
            CreateRestrictedToken(
                process_token.as_raw_handle(),
                DISABLE_MAX_PRIVILEGE,
                1,
                disable.as_ptr(),
                0,
                ptr::null(),
                0,
                ptr::null(),
                &raw mut raw_restricted,
            )
        } == 0
        {
            panic!(
                "CreateRestrictedToken failed: {}",
                std::io::Error::last_os_error()
            );
        }
        // SAFETY: `raw_restricted` was just returned by a successful
        // `CreateRestrictedToken` and is owned by this guard.
        let restricted = unsafe { OwnedHandle::from_raw_handle(raw_restricted) };

        // SAFETY: `restricted` is a live primary token created from this
        // process's token with `TOKEN_DUPLICATE | TOKEN_QUERY` access.
        if unsafe { ImpersonateLoggedOnUser(restricted.as_raw_handle()) } == 0 {
            panic!(
                "ImpersonateLoggedOnUser failed: {}",
                std::io::Error::last_os_error()
            );
        }
        RestrictedCallerGuard
    }

    #[test]
    fn hardened_thread_child_helper() {
        if std::env::var_os(THREAD_CHILD).is_none() {
            return;
        }
        let report = harden_process(HardeningOptions {
            deny_debugger: true,
            gui: false,
        });
        assert_eq!(report.debugger, Outcome::Applied);
        assert_eq!(report.failures().count(), 0, "{report:?}");

        // SAFETY: `GetCurrentThreadId` takes no arguments.
        let main_tid = unsafe { GetCurrentThreadId() };
        let (tid_tx, tid_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            // SAFETY: `GetCurrentThreadId` takes no arguments.
            let worker_tid = unsafe { GetCurrentThreadId() };
            tid_tx.send(worker_tid).unwrap();
            done_rx.recv().unwrap();
        });
        let worker_tid = tid_rx.recv().unwrap();

        let mut stdout = std::io::stdout().lock();
        writeln!(stdout, "{main_tid} {worker_tid}").unwrap();
        stdout.flush().unwrap();

        let mut rest = Vec::new();
        let _read = std::io::stdin().read_to_end(&mut rest);
        done_tx.send(()).unwrap();
        worker.join().unwrap();
    }

    #[test]
    fn hardened_child_denies_open_thread_all_access_and_process_vm_read() {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "mem::windows::tests::hardened_thread_child_helper",
                "--nocapture",
            ])
            .env(THREAD_CHILD, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();

        let stdout = child.stdout.take().unwrap();
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line).unwrap();
            assert!(n > 0, "child exited before reporting TIDs");
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() == 2
                && parts[0].parse::<u32>().is_ok()
                && parts[1].parse::<u32>().is_ok()
            {
                break;
            }
        }
        let mut parts = line.split_whitespace();
        let main_tid: u32 = parts.next().unwrap().parse().unwrap();
        let worker_tid: u32 = parts.next().unwrap().parse().unwrap();

        let restricted_caller = enter_restricted_caller();

        // Same-user `OpenProcess(PROCESS_VM_READ)` MUST fail with ERROR_ACCESS_DENIED.
        // SAFETY: `OpenProcess` takes only an access mask, inherit flag and PID.
        let vm_handle = unsafe { OpenProcess(PROCESS_VM_READ, 0, child.id()) };
        if !vm_handle.is_null() {
            // SAFETY: closing unexpected handle before failing assertion.
            let _closed: i32 = unsafe { CloseHandle(vm_handle) };
        }
        assert!(vm_handle.is_null(), "PROCESS_VM_READ must be denied");
        // SAFETY: `GetLastError` reads this thread's last error slot.
        assert_eq!(unsafe { GetLastError() }, ERROR_ACCESS_DENIED);

        // Same-user `OpenThread(THREAD_ALL_ACCESS)` on BOTH main thread and
        // newly spawned worker thread MUST fail with ERROR_ACCESS_DENIED.
        for (label, tid) in [("main", main_tid), ("spawned worker", worker_tid)] {
            // SAFETY: `OpenThread` takes only an access mask, inherit flag and TID.
            let th = unsafe { OpenThread(THREAD_ALL_ACCESS, 0, tid) };
            if !th.is_null() {
                // SAFETY: closing unexpected handle before failing assertion.
                let _closed: i32 = unsafe { CloseHandle(th) };
            }
            assert!(
                th.is_null(),
                "OpenThread(THREAD_ALL_ACCESS) on {label} thread must be denied"
            );
            // SAFETY: `GetLastError` reads this thread's last error slot.
            let err = unsafe { GetLastError() };
            assert_eq!(
                err, ERROR_ACCESS_DENIED,
                "{label} thread must return ERROR_ACCESS_DENIED"
            );
        }
        drop(restricted_caller);

        drop(child.stdin.take());
        assert!(child.wait().unwrap().success());
    }
}
