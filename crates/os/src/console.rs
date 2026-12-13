//! Windows console and standard-handle helpers:
//! - Enabling `ENABLE_VIRTUAL_TERMINAL_PROCESSING` on stderr before ANSI output.
//! - Clearing `HANDLE_FLAG_INHERIT` on stdin/stdout (preventing Chrome native
//!   messaging pipe EOF hangs when a daemon is spawned).
//! - Redirecting `STD_INPUT_HANDLE` to `NUL` after reading a one-shot broker
//!   config frame.
//! - Preserving and restoring the exact original `CONIN$` console mode via
//!   `SetConsoleCtrlHandler` when Ctrl+C / Ctrl+Break interrupts a hidden
//!   passphrase prompt.

#![expect(
    unsafe_code,
    reason = "Windows console mode, SetConsoleCtrlHandler, SetHandleInformation, CreateFileW and SetStdHandle FFI calls"
)]

use std::ffi::OsStr;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, IntoRawHandle, OwnedHandle};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Mutex, MutexGuard};

use windows_sys::Win32::Foundation::{
    CloseHandle, GENERIC_READ, GENERIC_WRITE, GetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT,
    INVALID_HANDLE_VALUE, SetHandleInformation,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Console::{
    CTRL_BREAK_EVENT, CTRL_C_EVENT, ENABLE_VIRTUAL_TERMINAL_PROCESSING, GetConsoleMode,
    GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetConsoleCtrlHandler,
    SetConsoleMode, SetStdHandle,
};

use crate::fs::windows::to_wide_nul;

/// Enables `ENABLE_VIRTUAL_TERMINAL_PROCESSING` on `STD_ERROR_HANDLE` when
/// stderr is attached to a Windows console. Returns `true` if VT sequences are
/// enabled on stderr, `false` otherwise.
pub fn enable_virtual_terminal_stderr() -> bool {
    // SAFETY: `GetStdHandle` takes a standard handle constant and touches no
    // caller memory.
    let handle = unsafe { GetStdHandle(STD_ERROR_HANDLE) };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return false;
    }
    let mut mode: u32 = 0;
    // SAFETY: `handle` is non-null/valid and `mode` is a writable `u32`.
    if unsafe { GetConsoleMode(handle, &raw mut mode) } == 0 {
        return false;
    }
    if (mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0 {
        return true;
    }
    // SAFETY: `handle` was just confirmed as a console handle by `GetConsoleMode`.
    unsafe { SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0 }
}

/// Clears `HANDLE_FLAG_INHERIT` on `STD_INPUT_HANDLE` and `STD_OUTPUT_HANDLE`
/// so child processes (such as an auto-started daemon) cannot inherit the
/// browser native-messaging pipes and delay Chrome's EOF detection.
pub fn clear_stdio_inherit() -> io::Result<()> {
    for which in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE] {
        // SAFETY: `GetStdHandle` takes a standard handle constant.
        let handle = unsafe { GetStdHandle(which) };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            continue;
        }
        // SAFETY: clearing `HANDLE_FLAG_INHERIT` on an open standard handle
        // affects only child handle inheritance.
        if unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// RAII guard that temporarily clears `HANDLE_FLAG_INHERIT` on
/// `STD_INPUT_HANDLE`, `STD_OUTPUT_HANDLE`, and `STD_ERROR_HANDLE` around a
/// detached child spawn (such as auto-starting `deadbolt daemon`) and restores
/// the exact original flags on drop.
///
/// Without this, `CreateProcessW(..., bInheritHandles = TRUE)` inherits the
/// CLI's own redirected stdout/stderr pipes into the background daemon, causing
/// callers (`2>&1`, `$(deadbolt status)`, `Command::output()`) to hang forever
/// waiting for pipe EOF.
pub struct StdioNoInheritGuard {
    _lock: MutexGuard<'static, ()>,
    saved: [(HANDLE, u32); 3],
}

static STDIO_INHERIT_LOCK: Mutex<()> = Mutex::new(());

impl StdioNoInheritGuard {
    /// Temporarily clears `HANDLE_FLAG_INHERIT` on stdin, stdout, and stderr.
    pub fn acquire() -> Self {
        let lock = STDIO_INHERIT_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut saved = [(ptr::null_mut(), 0u32); 3];
        for (slot, which) in
            saved
                .iter_mut()
                .zip([STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE])
        {
            // SAFETY: `GetStdHandle` takes a standard handle constant.
            let handle = unsafe { GetStdHandle(which) };
            if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                continue;
            }
            let mut flags: u32 = 0;
            // SAFETY: `handle` is non-null/valid and `flags` is writable.
            if unsafe { GetHandleInformation(handle, &raw mut flags) } == 0 {
                continue;
            }
            if (flags & HANDLE_FLAG_INHERIT) != 0 {
                // SAFETY: clearing `HANDLE_FLAG_INHERIT` prevents detached
                // children from inheriting the caller's redirected stdio pipes.
                if unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) } != 0 {
                    *slot = (handle, HANDLE_FLAG_INHERIT);
                }
            }
        }
        Self { _lock: lock, saved }
    }
}

impl Drop for StdioNoInheritGuard {
    fn drop(&mut self) {
        for (handle, restore_bits) in self.saved {
            if !handle.is_null() && restore_bits != 0 {
                // SAFETY: restores the exact `HANDLE_FLAG_INHERIT` bit saved in
                // `acquire` on the live standard handle.
                let _restored = unsafe { SetHandleInformation(handle, restore_bits, restore_bits) };
            }
        }
    }
}

/// Redirects `STD_INPUT_HANDLE` to `NUL` and closes the previous stdin handle
/// so any parent pipe writer sees EOF immediately.
pub fn redirect_stdin_to_nul() -> io::Result<()> {
    let nul_wide = to_wide_nul(OsStr::new("NUL"))?;
    // SAFETY: `nul_wide` is NUL-terminated UTF-16; opens `NUL` non-inheritable.
    let new_raw = unsafe {
        CreateFileW(
            nul_wide.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ptr::null(),
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    };
    if new_raw == INVALID_HANDLE_VALUE || new_raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `new_raw` is a newly opened OS handle owned until handed to
    // `SetStdHandle`.
    let new_handle = unsafe { OwnedHandle::from_raw_handle(new_raw) };

    // SAFETY: `GetStdHandle` reads the current process standard-input slot.
    let old_raw = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    let transfer = new_handle.into_raw_handle();
    // SAFETY: `transfer` is a valid open handle to `NUL`.
    if unsafe { SetStdHandle(STD_INPUT_HANDLE, transfer) } == 0 {
        let err = io::Error::last_os_error();
        // SAFETY: `SetStdHandle` failed, so we still own `transfer`.
        let _closed = unsafe { CloseHandle(transfer) };
        return Err(err);
    }
    if !old_raw.is_null() && old_raw != INVALID_HANDLE_VALUE && old_raw != transfer {
        // SAFETY: `old_raw` was replaced in the process std table by `transfer`
        // and is no longer referenced there.
        let _closed = unsafe { CloseHandle(old_raw) };
    }
    Ok(())
}

/// Serializes active [`ConsoleModeGuard`] instances so the static ctrl-handler
/// always tracks one saved `CONIN$` mode at a time.
static CONSOLE_GUARD_LOCK: Mutex<()> = Mutex::new(());
static SAVED_CONIN_ACTIVE: AtomicBool = AtomicBool::new(false);
static SAVED_CONIN_MODE: AtomicU32 = AtomicU32::new(0);

fn open_conin() -> Option<OwnedHandle> {
    let wide = to_wide_nul(OsStr::new("CONIN$")).ok()?;
    // SAFETY: `wide` is NUL-terminated UTF-16; opens the active console input
    // buffer with read/write access required for `GetConsoleMode`/`SetConsoleMode`.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ptr::null(),
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE || raw.is_null() {
        return None;
    }
    // SAFETY: `raw` is a newly opened valid console handle.
    Some(unsafe { OwnedHandle::from_raw_handle(raw) })
}

fn restore_conin_mode(mode: u32) {
    if let Some(conin) = open_conin() {
        // SAFETY: `conin` is an open `CONIN$` handle and `mode` is the exact
        // console mode captured before prompting.
        let _ok = unsafe { SetConsoleMode(conin.as_raw_handle(), mode) };
    }
}

unsafe extern "system" fn ctrl_restore_handler(ctrl_type: u32) -> i32 {
    if matches!(ctrl_type, CTRL_C_EVENT | CTRL_BREAK_EVENT)
        && SAVED_CONIN_ACTIVE.load(Ordering::Acquire)
    {
        let mode = SAVED_CONIN_MODE.load(Ordering::Acquire);
        restore_conin_mode(mode);
    }
    // Return FALSE (0) so the default handler terminates the process cleanly.
    0
}

/// Restores the exact original `CONIN$` console mode both on normal drop and
/// asynchronously inside `SetConsoleCtrlHandler` if Ctrl+C / Ctrl+Break
/// interrupts a hidden passphrase prompt (`rpassword`).
pub struct ConsoleModeGuard {
    _lock: MutexGuard<'static, ()>,
    saved_mode: u32,
    handler_installed: bool,
}

impl ConsoleModeGuard {
    /// Captures the current `CONIN$` console mode and registers a
    /// `SetConsoleCtrlHandler` callback to restore it on Ctrl+C / Ctrl+Break.
    /// Returns `None` if this process has no interactive `CONIN$` console.
    pub fn acquire() -> Option<Self> {
        let guard = CONSOLE_GUARD_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let conin = open_conin()?;
        let mut mode: u32 = 0;
        // SAFETY: `conin` is a valid `CONIN$` handle and `mode` is writable.
        if unsafe { GetConsoleMode(conin.as_raw_handle(), &raw mut mode) } == 0 {
            return None;
        }
        drop(conin);
        SAVED_CONIN_MODE.store(mode, Ordering::Release);
        SAVED_CONIN_ACTIVE.store(true, Ordering::Release);
        // SAFETY: `ctrl_restore_handler` has the required `extern "system"` ABI
        // and accesses only atomic state and `CONIN$`.
        let handler_installed =
            unsafe { SetConsoleCtrlHandler(Some(ctrl_restore_handler), 1) != 0 };
        Some(Self {
            _lock: guard,
            saved_mode: mode,
            handler_installed,
        })
    }
}

impl Drop for ConsoleModeGuard {
    fn drop(&mut self) {
        restore_conin_mode(self.saved_mode);
        SAVED_CONIN_ACTIVE.store(false, Ordering::Release);
        if self.handler_installed {
            // SAFETY: unregisters the exact handler registered in `acquire`.
            let _removed = unsafe { SetConsoleCtrlHandler(Some(ctrl_restore_handler), 0) };
        }
    }
}

/// Opens `CONIN$` as a readable `std::fs::File` (the Windows counterpart to
/// `/dev/tty` when stdin carries piped payload data).
pub fn open_console_input() -> io::Result<std::fs::File> {
    let wide = to_wide_nul(OsStr::new("CONIN$"))?;
    // SAFETY: `wide` is NUL-terminated UTF-16.
    let raw: HANDLE = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ptr::null(),
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE || raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a newly opened valid OS handle owned solely by `File`.
    Ok(unsafe { std::fs::File::from_raw_handle(raw) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clear_stdio_inherit_succeeds() {
        clear_stdio_inherit().unwrap();
    }

    #[test]
    fn enable_virtual_terminal_stderr_does_not_panic() {
        let _enabled = enable_virtual_terminal_stderr();
    }
}
