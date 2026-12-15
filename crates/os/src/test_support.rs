//! Test-only fixture support shared with workspace integration tests.

#![expect(
    unsafe_code,
    reason = "test-only restricted-token fixture (CreateRestrictedToken, ImpersonateLoggedOnUser, RevertToSelf)"
)]

use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Security::{
    CreateRestrictedToken, DISABLE_MAX_PRIVILEGE, ImpersonateLoggedOnUser, RevertToSelf,
    SID_AND_ATTRIBUTES, TOKEN_DUPLICATE, TOKEN_QUERY, WinBuiltinAdministratorsSid,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::fs::acl::OwnedSid;

/// Restores the calling thread's process token when dropped.
#[must_use = "keep the guard alive for the duration of the access check"]
pub struct RestrictedCallerGuard(std::marker::PhantomData<*mut ()>);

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
/// shape: `BUILTIN\Administrators` is deny-only and every privilege except
/// `SeChangeNotifyPrivilege` is removed.
pub fn enter_restricted_caller() -> RestrictedCallerGuard {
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

    let admins = match OwnedSid::well_known(WinBuiltinAdministratorsSid) {
        Ok(sid) => sid,
        Err(err) => panic!("Administrators SID unavailable: {err}"),
    };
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
    RestrictedCallerGuard(std::marker::PhantomData)
}
