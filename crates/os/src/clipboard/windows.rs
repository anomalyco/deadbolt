//! Concealed Windows clipboard writes using a call-local message-only owner
//! `HWND`, all three Windows clipboard concealment formats published BEFORE
//! `CF_UNICODETEXT`, per-lease randomly salted SHA-256 verification (redacted
//! in `Debug` and zeroized on `Drop`), and atomic verification + clear under
//! one clipboard lock.

#![expect(
    unsafe_code,
    reason = "Win32 clipboard, hidden message-only HWND, and GlobalAlloc/GlobalLock FFI"
)]

use std::fmt;
use std::io;
use std::mem;
use std::ptr;
use std::slice;
use std::thread;
use std::time::Duration;

use sha2::{Digest, Sha256};
use windows_sys::Win32::Foundation::{GetLastError, GlobalFree, HGLOBAL, HWND, SetLastError};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, OpenClipboard, RegisterClipboardFormatW,
    SetClipboardData,
};
use windows_sys::Win32::System::Memory::{
    GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock,
};
use windows_sys::Win32::System::Ole::CF_UNICODETEXT;
use windows_sys::Win32::UI::WindowsAndMessaging::{CreateWindowExW, DestroyWindow, HWND_MESSAGE};
use windows_sys::core::{PCWSTR, w};
use zeroize::{Zeroize, Zeroizing};

/// Retry `OpenClipboard` briefly in case another app holds the clipboard lock.
const OPEN_ATTEMPTS: usize = 10;
const OPEN_RETRY_DELAY: Duration = Duration::from_millis(5);

/// All three concealment formats published BEFORE `CF_UNICODETEXT` so clipboard
/// history, cloud sync, and monitor tools exclude the secret.
const CONCEAL_FORMATS: [PCWSTR; 3] = [
    w!("ExcludeClipboardContentFromMonitorProcessing"),
    w!("CanIncludeInClipboardHistory"),
    w!("CanUploadToCloudClipboard"),
];

/// Randomly salted SHA-256 lease over the copied UTF-8 text. Holds no `HWND`
/// (so `Lease` is `Send + Sync`), redacts `Debug`, and zeroizes its salt and
/// digest on `Drop`.
pub struct Lease {
    salt: [u8; 32],
    digest: [u8; 32],
}

impl fmt::Debug for Lease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Lease([REDACTED])")
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.salt.zeroize();
        self.digest.zeroize();
    }
}

fn keyed_digest(salt: &[u8; 32], text: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(salt);
    hasher.update(text);
    hasher.finalize().into()
}

/// Hidden message-only owner window created and destroyed on the call thread.
struct MessageWindow(HWND);

impl MessageWindow {
    fn new() -> io::Result<Self> {
        // SAFETY: creating a hidden `STATIC` message-only window (`HWND_MESSAGE`)
        // requires no custom class registration and belongs to the calling thread.
        let hwnd = unsafe {
            CreateWindowExW(
                0,
                w!("STATIC"),
                ptr::null(),
                0,
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null(),
            )
        };
        if hwnd.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(hwnd))
    }
}

impl Drop for MessageWindow {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was created on this thread by `CreateWindowExW`.
            let _destroyed: i32 = unsafe { DestroyWindow(self.0) };
        }
    }
}

/// RAII lock around `OpenClipboard`/`CloseClipboard`.
struct ClipboardLock {
    open: bool,
}

impl ClipboardLock {
    fn open(owner: &MessageWindow) -> io::Result<Self> {
        let mut last_err = io::Error::other("OpenClipboard failed");
        for attempt in 0..OPEN_ATTEMPTS {
            // SAFETY: `owner.0` is a live message-only `HWND` on this thread.
            if unsafe { OpenClipboard(owner.0) } != 0 {
                return Ok(Self { open: true });
            }
            last_err = io::Error::last_os_error();
            if attempt + 1 < OPEN_ATTEMPTS {
                thread::sleep(OPEN_RETRY_DELAY);
            }
        }
        Err(last_err)
    }

    fn close(mut self) {
        if self.open {
            self.open = false;
            // SAFETY: this thread currently holds the clipboard lock opened in `open`.
            let _closed: i32 = unsafe { CloseClipboard() };
        }
    }
}

impl Drop for ClipboardLock {
    fn drop(&mut self) {
        if self.open {
            self.open = false;
            // SAFETY: this thread currently holds the clipboard lock opened in `open`.
            let _closed: i32 = unsafe { CloseClipboard() };
        }
    }
}

/// RAII guard for an `HGLOBAL` until ownership is transferred to
/// `SetClipboardData`. Never double-freed once transferred; if dropped before
/// transfer (e.g. `SetClipboardData` failed), zeroes the buffer before
/// `GlobalFree`.
struct GlobalMem {
    handle: HGLOBAL,
    len: usize,
}

impl GlobalMem {
    fn from_bytes(bytes: &[u8]) -> io::Result<Self> {
        // SAFETY: `GlobalAlloc(GMEM_MOVEABLE, len)` allocates a moveable memory
        // object owned by this guard until freed or handed to `SetClipboardData`.
        let handle = unsafe { GlobalAlloc(GMEM_MOVEABLE, bytes.len()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        let guard = Self {
            handle,
            len: bytes.len(),
        };

        // SAFETY: `guard.handle` is a live `GMEM_MOVEABLE` allocation of `bytes.len()` bytes.
        let dst = unsafe { GlobalLock(guard.handle) };
        if dst.is_null() {
            return Err(io::Error::last_os_error());
        }

        // SAFETY: `bytes.as_ptr()` is valid for `bytes.len()` bytes, `dst` is
        // writable for `bytes.len()` bytes, and the regions do not overlap.
        unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), dst.cast::<u8>(), bytes.len()) };

        // SAFETY: clear thread last error before `GlobalUnlock` so we can
        // distinguish an error from lock-count reaching 0 (`== 0 && err == 0`).
        unsafe { SetLastError(0) };
        // SAFETY: `guard.handle` was just locked by `GlobalLock` above.
        let unlocked = unsafe { GlobalUnlock(guard.handle) };
        if unlocked == 0 {
            // SAFETY: `GetLastError` reads this thread's last error slot.
            let err = unsafe { GetLastError() };
            if err != 0 {
                return Err(io::Error::from_raw_os_error(err as i32));
            }
        }
        Ok(guard)
    }

    fn set_on_clipboard(self, format: u32) -> io::Result<()> {
        let handle = self.handle;
        // SAFETY: the caller holds the clipboard lock and `handle` is an
        // unlocked `GMEM_MOVEABLE` block. On non-null return, Windows owns
        // `handle` and we MUST NOT call `GlobalFree`.
        let res = unsafe { SetClipboardData(format, handle) };
        if res.is_null() {
            let err = io::Error::last_os_error();
            drop(self);
            return Err(err);
        }
        // Ownership transferred to the clipboard subsystem.
        mem::forget(self);
        Ok(())
    }
}

impl Drop for GlobalMem {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            if self.len > 0 {
                // SAFETY: `self.handle` is still owned by us (transfer failed);
                // lock to zeroize secret bytes before freeing.
                let ptr = unsafe { GlobalLock(self.handle) };
                if !ptr.is_null() {
                    // SAFETY: `ptr` is writable for `self.len` bytes.
                    let slice = unsafe { slice::from_raw_parts_mut(ptr.cast::<u8>(), self.len) };
                    slice.zeroize();
                    // SAFETY: `self.handle` was locked by `GlobalLock` just above.
                    let _unlocked: i32 = unsafe { GlobalUnlock(self.handle) };
                }
            }
            // SAFETY: `self.handle` was allocated by `GlobalAlloc` and ownership
            // was not transferred to `SetClipboardData`.
            let _rem = unsafe { GlobalFree(self.handle) };
        }
    }
}

/// Guard for unlocking a clipboard-owned `HGLOBAL` returned by `GetClipboardData`.
struct ClipboardGlobalLock(HGLOBAL);

impl Drop for ClipboardGlobalLock {
    fn drop(&mut self) {
        // SAFETY: `self.0` was locked with `GlobalLock` while holding the
        // clipboard lock; unlock without freeing (clipboard owns the handle).
        let _unlocked: i32 = unsafe { GlobalUnlock(self.0) };
    }
}

fn register_format(name_wide_nul: PCWSTR) -> io::Result<u32> {
    // SAFETY: `name_wide_nul` is a static NUL-terminated UTF-16 string from `w!`.
    let fmt = unsafe { RegisterClipboardFormatW(name_wide_nul) };
    if fmt == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fmt)
}

pub fn copy(text: &str) -> io::Result<Lease> {
    if text.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "clipboard text contains an embedded NUL",
        ));
    }

    // Exact pre-allocation so secret UTF-16 bytes never reallocate onto freed heap pages.
    let exact_units =
        text.encode_utf16().count().checked_add(1).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "clipboard text too large")
        })?;
    let mut utf16 = Zeroizing::new(Vec::with_capacity(exact_units));
    utf16.extend(text.encode_utf16());
    utf16.push(0);

    let byte_len = utf16
        .len()
        .checked_mul(size_of::<u16>())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "clipboard text too large"))?;

    let mut salt = [0u8; 32];
    getrandom::fill(&mut salt).map_err(io::Error::other)?;
    let digest = keyed_digest(&salt, text.as_bytes());

    let mut formats = [0u32; 3];
    for (slot, name) in formats.iter_mut().zip(CONCEAL_FORMATS) {
        *slot = register_format(name)?;
    }

    let owner = MessageWindow::new()?;
    let lock = ClipboardLock::open(&owner)?;

    // SAFETY: `lock` holds the open clipboard owned by `owner`.
    if unsafe { EmptyClipboard() } == 0 {
        salt.zeroize();
        return Err(io::Error::last_os_error());
    }

    let write_all = || -> io::Result<()> {
        let zero_dword = 0u32.to_ne_bytes();
        // Publish ALL THREE concealment formats BEFORE `CF_UNICODETEXT`.
        for format in formats {
            GlobalMem::from_bytes(&zero_dword)?.set_on_clipboard(format)?;
        }
        // SAFETY: `utf16` is initialized for `utf16.len()` `u16`s (`byte_len` bytes).
        let text_bytes = unsafe { slice::from_raw_parts(utf16.as_ptr().cast::<u8>(), byte_len) };
        GlobalMem::from_bytes(text_bytes)?.set_on_clipboard(u32::from(CF_UNICODETEXT))?;
        Ok(())
    };

    if let Err(err) = write_all() {
        // Never leave partial/unconcealed data on the clipboard.
        // SAFETY: `lock` still holds the clipboard open.
        let _emptied: i32 = unsafe { EmptyClipboard() };
        lock.close();
        salt.zeroize();
        return Err(err);
    }

    lock.close();
    Ok(Lease { salt, digest })
}

/// Reads and keyed-hashes the current `CF_UNICODETEXT` while the caller holds
/// `ClipboardLock`, wiping all temporary buffers before returning.
fn current_text_keyed_digest(_lock: &ClipboardLock, salt: &[u8; 32]) -> Option<[u8; 32]> {
    // SAFETY: caller holds `ClipboardLock`.
    let handle = unsafe { GetClipboardData(u32::from(CF_UNICODETEXT)) };
    if handle.is_null() {
        return None;
    }
    // SAFETY: `handle` is a valid clipboard `HGLOBAL` while `_lock` is held.
    let size_bytes = unsafe { GlobalSize(handle) };
    if size_bytes < size_of::<u16>() {
        return None;
    }
    // SAFETY: `handle` is a valid clipboard `HGLOBAL` while `_lock` is held.
    let locked_ptr = unsafe { GlobalLock(handle) };
    if locked_ptr.is_null() {
        return None;
    }
    let _unlock = ClipboardGlobalLock(handle);

    let max_units = size_bytes / size_of::<u16>();
    let mut units = Zeroizing::new(Vec::with_capacity(max_units.min(4096)));
    for i in 0..max_units {
        let elem_ptr = locked_ptr.cast::<u16>().wrapping_add(i);
        // SAFETY: `i < max_units`, so `elem_ptr` is within the locked
        // `GlobalSize` allocation; `read_unaligned` avoids alignment assumptions.
        let unit = unsafe { ptr::read_unaligned(elem_ptr) };
        if unit == 0 {
            break;
        }
        units.push(unit);
    }
    drop(_unlock);

    let decoded = Zeroizing::new(String::from_utf16(&units).ok()?);
    Some(keyed_digest(salt, decoded.as_bytes()))
}

pub fn clear(lease: &Lease) -> bool {
    let Ok(owner) = MessageWindow::new() else {
        return false;
    };
    let Ok(lock) = ClipboardLock::open(&owner) else {
        return false;
    };

    // Verify the randomly salted digest authoritatively under ONE `OpenClipboard`
    // lock (so a benign sequence-number bump without changing text still clears
    // our secret, while anything copied since is left untouched).
    if current_text_keyed_digest(&lock, &lease.salt) != Some(lease.digest) {
        return false;
    }
    // SAFETY: `lock` holds the clipboard open.
    let cleared = unsafe { EmptyClipboard() } != 0;
    lock.close();
    cleared
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use windows_sys::Win32::System::DataExchange::IsClipboardFormatAvailable;

    use super::*;

    /// Serializes tests that touch the desktop's shared system clipboard.
    static CLIPBOARD_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn copy_concealed_sets_all_three_markers_and_clears_if_unchanged() {
        let _guard = CLIPBOARD_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        let lease = copy("deadbolt-secret-42").unwrap();
        assert_eq!(format!("{lease:?}"), "Lease([REDACTED])");

        // All three concealment formats + CF_UNICODETEXT must be present.
        for name in CONCEAL_FORMATS {
            let fmt = register_format(name).unwrap();
            // SAFETY: `IsClipboardFormatAvailable` takes only a format id.
            assert_ne!(unsafe { IsClipboardFormatAvailable(fmt) }, 0);
        }
        // SAFETY: checking `CF_UNICODETEXT` availability.
        let has_unicode = unsafe { IsClipboardFormatAvailable(u32::from(CF_UNICODETEXT)) };
        assert_ne!(has_unicode, 0);

        assert!(clear(&lease));
        // Second clear sees an empty clipboard and does nothing.
        assert!(!clear(&lease));
    }

    #[test]
    fn something_copied_since_is_left_alone() {
        let _guard = CLIPBOARD_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        let first = copy("first-secret").unwrap();
        let second = copy("second-secret").unwrap();

        // Clearing the older lease must NOT touch the newer secret.
        assert!(!clear(&first));
        assert!(clear(&second));
    }

    #[test]
    fn embedded_nul_is_rejected() {
        let err = copy("bad\0secret").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn lease_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Lease>();
    }
}
