//! Windows sleep, hibernate, screen-lock, session-disconnect, and HID idle
//! observer.
//!
//! Runs a dedicated OS message-pump thread hosting a **real hidden top-level
//! `WS_OVERLAPPED` window** (never `HWND_MESSAGE`, which misses
//! `WM_WTSSESSION_CHANGE` broadcasts):
//! - `PowerRegisterSuspendResumeNotification` (`DEVICE_NOTIFY_CALLBACK`) for
//!   `PBT_APMSUSPEND` (covers both legacy S3 sleep and Modern Standby S0ix).
//! - `WTSRegisterSessionNotification` (`NOTIFY_FOR_THIS_SESSION`) for
//!   `WTS_SESSION_LOCK`, `WTS_CONSOLE_DISCONNECT`, `WTS_REMOTE_DISCONNECT`,
//!   `WTS_SESSION_LOGOFF` -> `ScreenLocked`, and `WTS_SESSION_UNLOCK` ->
//!   `ScreenUnlocked`.
//! - Initial `WTSQuerySessionInformationW(WTSSessionInfoEx)` snapshot failing
//!   closed unless `SessionFlags == WTS_SESSIONSTATE_UNLOCK` (`== 1`, NOT a
//!   bitmask; `WTS_SESSIONSTATE_LOCK (0)`, `WTS_SESSIONSTATE_UNKNOWN (-1)`,
//!   and query errors all report locked).
//! - Periodic `GetLastInputInfo` + 32-bit wrapping
//!   `GetTickCount().wrapping_sub(lii.dwTime)` HID idle accounting.

#![expect(
    unsafe_code,
    reason = "Windows top-level WS_OVERLAPPED message loop, PowerRegisterSuspendResumeNotification, WTSRegisterSessionNotification, WTSQuerySessionInformationW and GetLastInputInfo"
)]

use std::ffi::{OsStr, c_void};
use std::io;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, mpsc};
use std::thread::JoinHandle;
use std::time::Duration;

use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

use windows_sys::Wdk::System::SystemInformation::NtQuerySystemInformation;
use windows_sys::Win32::Foundation::{
    ERROR_CLASS_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, GetLastError, HANDLE, HWND,
    LPARAM, LRESULT, WPARAM,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TOKEN_QUERY, TOKEN_STATISTICS, TokenStatistics,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Power::{
    DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS, HPOWERNOTIFY, PowerRegisterSuspendResumeNotification,
    PowerUnregisterSuspendResumeNotification,
};
use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RegGetValueW};
use windows_sys::Win32::System::RemoteDesktop::{
    NOTIFY_FOR_THIS_SESSION, ProcessIdToSessionId, WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION,
    WTS_SESSIONSTATE_UNLOCK, WTSActive, WTSClientProtocolType, WTSFreeMemory,
    WTSGetActiveConsoleSessionId, WTSINFOEXW, WTSQuerySessionInformationW,
    WTSRegisterSessionNotification, WTSSessionInfoEx, WTSUnRegisterSessionNotification,
};
use windows_sys::Win32::System::SystemInformation::GetTickCount;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, OpenProcessToken,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DEVICE_NOTIFY_CALLBACK, DefWindowProcW, DestroyWindow, DispatchMessageW,
    GWLP_USERDATA, GetMessageW, GetWindowLongPtrW, KillTimer, MSG, PBT_APMSUSPEND, PostMessageW,
    PostQuitMessage, RegisterClassExW, SetTimer, SetWindowLongPtrW, TranslateMessage, WM_CLOSE,
    WM_DESTROY, WM_POWERBROADCAST, WM_TIMER, WM_WTSSESSION_CHANGE, WNDCLASSEXW, WS_OVERLAPPED,
    WTS_CONSOLE_DISCONNECT, WTS_REMOTE_DISCONNECT, WTS_SESSION_LOCK, WTS_SESSION_LOGOFF,
    WTS_SESSION_UNLOCK,
};

use crate::fs::windows::to_wide_nul;

const CLASS_NAME: &str = "DeadboltSystemWatcherWindow";
const IDLE_TIMER_ID: usize = 1;
const IDLE_POLL_MS: u32 = 2_000;

/// System power, session-lock, and HID idle events observed on Windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowsSystemEvent {
    Sleep,
    ScreenLocked,
    ScreenUnlocked,
    ScreenState { locked: bool },
    HidIdle(Duration),
}

type EventCallback = Arc<dyn Fn(WindowsSystemEvent) + Send + Sync + 'static>;

struct WatcherState {
    on_event: EventCallback,
}

static WINDOW_CLASS: OnceLock<Result<(), i32>> = OnceLock::new();

fn ensure_window_class() -> io::Result<()> {
    let result = WINDOW_CLASS.get_or_init(|| {
        let class_wide = match to_wide_nul(OsStr::new(CLASS_NAME)) {
            Ok(w) => w,
            Err(_) => return Err(87),
        };
        // SAFETY: `GetModuleHandleW(null)` returns this executable's HINSTANCE.
        let hinstance = unsafe { GetModuleHandleW(ptr::null()) };
        let cb_size = u32::try_from(size_of::<WNDCLASSEXW>()).unwrap_or(0);
        let wc = WNDCLASSEXW {
            cbSize: cb_size,
            style: 0,
            lpfnWndProc: Some(watcher_wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinstance,
            hIcon: ptr::null_mut(),
            hCursor: ptr::null_mut(),
            hbrBackground: ptr::null_mut(),
            lpszMenuName: ptr::null(),
            lpszClassName: class_wide.as_ptr(),
            hIconSm: ptr::null_mut(),
        };
        // SAFETY: `wc` is fully initialized and `class_wide` outlives the call.
        let atom = unsafe { RegisterClassExW(&raw const wc) };
        if atom != 0 {
            return Ok(());
        }
        // SAFETY: `GetLastError` reads this thread's last error slot.
        let err = unsafe { GetLastError() };
        if err == ERROR_CLASS_ALREADY_EXISTS {
            Ok(())
        } else {
            Err(err as i32)
        }
    });
    match result {
        Ok(()) => Ok(()),
        Err(code) => Err(io::Error::from_raw_os_error(*code)),
    }
}

/// Fails closed: only explicit `WTS_SESSIONSTATE_UNLOCK` (`1`) reads as
/// unlocked; `WTS_SESSIONSTATE_LOCK` (`0`), `WTS_SESSIONSTATE_UNKNOWN`
/// (`-1`), and any other value read as locked.
fn session_flags_locked(flags: i32) -> bool {
    flags != WTS_SESSIONSTATE_UNLOCK as i32
}

/// Queries the current session's lock state via
/// `WTSQuerySessionInformationW(WTSSessionInfoEx)`. Fails closed unless
/// `SessionFlags == WTS_SESSIONSTATE_UNLOCK` (`== 1`), never using a bitmask
/// so `WTS_SESSIONSTATE_UNKNOWN (-1)` cannot read as unlocked.
pub fn query_session_locked() -> io::Result<bool> {
    let mut raw_buf: *mut u16 = ptr::null_mut();
    let mut bytes: u32 = 0;
    // SAFETY: `raw_buf` and `bytes` are valid out-parameters; buffer is freed
    // below via `WTSFreeMemory`.
    let ok = unsafe {
        WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            WTS_CURRENT_SESSION,
            WTSSessionInfoEx,
            &raw mut raw_buf,
            &raw mut bytes,
        )
    };
    if ok == 0 || raw_buf.is_null() {
        return Err(io::Error::last_os_error());
    }
    struct WtsGuard(*mut c_void);
    impl Drop for WtsGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `WTSQuerySessionInformationW`.
                unsafe { WTSFreeMemory(self.0) };
            }
        }
    }
    let _guard = WtsGuard(raw_buf.cast::<c_void>());
    if (bytes as usize) < size_of::<WTSINFOEXW>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "WTSSessionInfoEx buffer smaller than WTSINFOEXW",
        ));
    }
    // SAFETY: `raw_buf` contains at least `size_of::<WTSINFOEXW>()` bytes
    // populated by `WTSQuerySessionInformationW`.
    let info = unsafe { ptr::read_unaligned(raw_buf.cast::<WTSINFOEXW>()) };
    if info.Level != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected WTSSessionInfoEx level {}", info.Level),
        ));
    }
    // SAFETY: `info.Level == 1` guarantees `WTSInfoExLevel1` is the active
    // union member.
    let flags = unsafe { info.Data.WTSInfoExLevel1.SessionFlags };
    // Fail closed: only explicit `WTS_SESSIONSTATE_UNLOCK` (1) is unlocked;
    // `WTS_SESSIONSTATE_LOCK` (0) and `WTS_SESSIONSTATE_UNKNOWN` (-1) are locked.
    Ok(session_flags_locked(flags))
}

/// `SystemTimeOfDayInformation` (class 3) for `NtQuerySystemInformation`.
const SYSTEM_TIME_OF_DAY_INFORMATION_CLASS: i32 = 3;
/// `SystemBootEnvironmentInformation` (class 90) for `NtQuerySystemInformation`.
const SYSTEM_BOOT_ENVIRONMENT_INFORMATION_CLASS: i32 = 90;
/// Fixed read-only user-mode address of `KUSER_SHARED_DATA.BootId` (`ULONG`).
const KUSER_SHARED_DATA_BOOT_ID_ADDR: usize = 0x7FFE_02C4;
const PREFETCH_PARAMS_KEY: &str =
    "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management\\PrefetchParameters";
const INVALID_SESSION_ID: u32 = 0xFFFF_FFFF;

/// Raw per-boot Windows kernel state used to derive the 16-byte boot identifier:
/// - `boot_id`: `KUSER_SHARED_DATA.BootId` (verified against `PrefetchParameters\BootId`),
/// - `boot_time`: `SystemTimeOfDayInformation.BootTime` (100ns ticks since 1601-01-01),
/// - `bcd_guid`: `SystemBootEnvironmentInformation.BootIdentifier`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootState {
    pub boot_id: u32,
    pub boot_time: i64,
    pub bcd_guid: [u8; 16],
}

/// Raw inputs for deriving the Windows boot + logon session anchor:
/// `boot_guid` (derived from per-boot `BootId` + `BootTime` + BCD GUID),
/// `logon_luid` (`TokenStatistics` `AuthenticationId`), and `session_id`
/// (`ProcessIdToSessionId`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionAnchorInputs {
    pub boot_guid: [u8; 16],
    pub logon_luid: u64,
    pub session_id: u32,
}

/// Snapshot of the daemon's WTS session state used to gate quick unlock on an
/// active, unlocked, physical (non-RDP) console session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionDetails {
    pub daemon_session_id: u32,
    pub active_console_session_id: u32,
    /// `0` = physical console, `1` = ICA, `2` = RDP.
    pub client_protocol_type: u16,
    /// `WTSActive` (`0`) when active.
    pub connect_state: i32,
    /// `WTS_SESSIONSTATE_UNLOCK` (`1`) when unlocked; `0` = locked, `-1` = unknown.
    pub session_flags: i32,
}

/// Pure predicate checking that `details` represents an active, unlocked,
/// physical console session matching `caller_session_id` (when known).
/// Fails closed on RDP (`client_protocol_type != 0`), locked/unknown
/// `session_flags != 1`, inactive state, or session mismatch.
pub fn is_physical_unlocked_console(
    details: &SessionDetails,
    caller_session_id: Option<u32>,
) -> bool {
    if details.daemon_session_id == INVALID_SESSION_ID
        || details.active_console_session_id == INVALID_SESSION_ID
    {
        return false;
    }
    if details.daemon_session_id != details.active_console_session_id {
        return false;
    }
    if let Some(caller) = caller_session_id
        && caller != details.daemon_session_id
    {
        return false;
    }
    details.client_protocol_type == 0
        && details.connect_state == WTSActive
        && !session_flags_locked(details.session_flags)
}

/// Queries the WTS session ID of `pid`.
pub fn process_session_id(pid: u32) -> io::Result<u32> {
    let mut sid: u32 = INVALID_SESSION_ID;
    // SAFETY: `sid` is a valid writable `u32` out-parameter.
    if unsafe { ProcessIdToSessionId(pid, &raw mut sid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(sid)
}

/// Derives the 16-byte per-boot identifier from `KUSER_SHARED_DATA.BootId`,
/// `SystemTimeOfDayInformation.BootTime`, and the BCD boot-entry GUID:
/// `BLAKE3("deadbolt/win-boot-id/v1" || boot_id_le4 || boot_time_le8 || bcd_guid_16)[..16]`.
pub fn derive_boot_identifier(boot_id: u32, boot_time: i64, bcd_guid: &[u8; 16]) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"deadbolt/win-boot-id/v1");
    hasher.update(&boot_id.to_le_bytes());
    hasher.update(&boot_time.to_le_bytes());
    hasher.update(bcd_guid);
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest.as_bytes()[..16]);
    out
}

fn read_prefetch_boot_id() -> io::Result<Option<u32>> {
    let key_wide = to_wide_nul(OsStr::new(PREFETCH_PARAMS_KEY))?;
    let val_wide = to_wide_nul(OsStr::new("BootId"))?;
    let mut reg_val: u32 = 0;
    let mut len: u32 = 4;
    // SAFETY: reads strictly `REG_DWORD` from `HKLM\...\PrefetchParameters\BootId`.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key_wide.as_ptr(),
            val_wide.as_ptr(),
            RRF_RT_REG_DWORD,
            ptr::null_mut(),
            (&raw mut reg_val).cast::<c_void>(),
            &raw mut len,
        )
    };
    if status == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if status != ERROR_SUCCESS || len != 4 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    Ok(Some(reg_val))
}

fn read_kuser_boot_id() -> io::Result<u32> {
    let ptr_boot_id = KUSER_SHARED_DATA_BOOT_ID_ADDR as *const u32;
    // SAFETY: `KUSER_SHARED_DATA` is mapped read-only at `0x7FFE_0000` in every
    // user-mode Windows process; offset `0x2C4` is `ULONG BootId`.
    let boot_id = unsafe { ptr::read_volatile(ptr_boot_id) };
    if boot_id == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "KUSER_SHARED_DATA.BootId is 0",
        ));
    }
    if let Ok(Some(reg_boot_id)) = read_prefetch_boot_id()
        && reg_boot_id != boot_id
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "KUSER_SHARED_DATA.BootId ({boot_id}) disagrees with PrefetchParameters\\BootId ({reg_boot_id})"
            ),
        ));
    }
    Ok(boot_id)
}

fn query_boot_time() -> io::Result<i64> {
    #[repr(C)]
    struct SystemTimeOfDayInfo {
        boot_time: i64,
        current_time: i64,
        time_zone_bias: i64,
        time_zone_id: u32,
        reserved: u32,
        boot_time_bias: u64,
        sleep_time_bias: u64,
    }
    let mut info = SystemTimeOfDayInfo {
        boot_time: 0,
        current_time: 0,
        time_zone_bias: 0,
        time_zone_id: 0,
        reserved: 0,
        boot_time_bias: 0,
        sleep_time_bias: 0,
    };
    let mut ret_len: u32 = 0;
    let info_len = u32::try_from(size_of::<SystemTimeOfDayInfo>())
        .map_err(|_| io::Error::other("SystemTimeOfDayInfo size overflow"))?;
    // SAFETY: `info` is writable for `info_len` bytes and matches
    // `SYSTEM_TIMEOFDAY_INFORMATION` (class 3).
    let status = unsafe {
        NtQuerySystemInformation(
            SYSTEM_TIME_OF_DAY_INFORMATION_CLASS,
            (&raw mut info).cast::<c_void>(),
            info_len,
            &raw mut ret_len,
        )
    };
    if status < 0 {
        return Err(io::Error::from_raw_os_error(status));
    }
    if (ret_len as usize) < size_of::<i64>() || info.boot_time <= 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SystemTimeOfDayInformation returned invalid BootTime",
        ));
    }
    Ok(info.boot_time)
}

fn query_bcd_boot_guid() -> io::Result<[u8; 16]> {
    #[repr(C)]
    struct BootEnvInfo {
        boot_identifier: [u8; 16],
        firmware_type: u32,
        _pad: u32,
        boot_flags: u64,
    }
    let mut info = BootEnvInfo {
        boot_identifier: [0u8; 16],
        firmware_type: 0,
        _pad: 0,
        boot_flags: 0,
    };
    let mut ret_len: u32 = 0;
    let info_len = u32::try_from(size_of::<BootEnvInfo>())
        .map_err(|_| io::Error::other("BootEnvInfo size overflow"))?;
    // SAFETY: `info` is writable for `info_len` bytes and matches
    // `SYSTEM_BOOT_ENVIRONMENT_INFORMATION` (class 90).
    let status = unsafe {
        NtQuerySystemInformation(
            SYSTEM_BOOT_ENVIRONMENT_INFORMATION_CLASS,
            (&raw mut info).cast::<c_void>(),
            info_len,
            &raw mut ret_len,
        )
    };
    if status < 0 {
        return Err(io::Error::from_raw_os_error(status));
    }
    if (ret_len as usize) < 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SystemBootEnvironmentInformation returned fewer than 16 bytes",
        ));
    }
    Ok(info.boot_identifier)
}

/// Queries the live per-boot kernel state (`KUSER_SHARED_DATA.BootId`,
/// `SystemTimeOfDayInformation.BootTime`, and BCD boot-entry GUID).
pub fn query_boot_state() -> io::Result<BootState> {
    let boot_id = read_kuser_boot_id()?;
    let boot_time = query_boot_time()?;
    let bcd_guid = query_bcd_boot_guid()?;
    Ok(BootState {
        boot_id,
        boot_time,
        bcd_guid,
    })
}

/// Queries the real per-boot 16-byte identifier derived via BLAKE3 from
/// `KUSER_SHARED_DATA.BootId` (verified against `PrefetchParameters\BootId`),
/// `SystemTimeOfDayInformation.BootTime`, and the BCD GUID.
pub fn query_boot_identifier() -> io::Result<[u8; 16]> {
    let state = query_boot_state()?;
    Ok(derive_boot_identifier(
        state.boot_id,
        state.boot_time,
        &state.bcd_guid,
    ))
}

/// Queries the current process token's logon `AuthenticationId` LUID via
/// `GetTokenInformation(TokenStatistics)`.
pub fn query_logon_luid() -> io::Result<u64> {
    // SAFETY: `GetCurrentProcess` returns the current process pseudo-handle.
    let process = unsafe { GetCurrentProcess() };
    let mut raw_token: HANDLE = ptr::null_mut();
    // SAFETY: opens current process token with `TOKEN_QUERY`.
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &raw mut raw_token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw_token` was just returned by `OpenProcessToken`.
    let token = unsafe { OwnedHandle::from_raw_handle(raw_token) };
    // SAFETY: `TOKEN_STATISTICS` is plain C POD.
    let mut stats: TOKEN_STATISTICS = unsafe { std::mem::zeroed() };
    let mut ret_len: u32 = 0;
    let stats_len = u32::try_from(size_of::<TOKEN_STATISTICS>())
        .map_err(|_| io::Error::other("TOKEN_STATISTICS size overflow"))?;
    // SAFETY: `token` is open with `TOKEN_QUERY` and `stats` is writable for `stats_len` bytes.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenStatistics,
            (&raw mut stats).cast::<c_void>(),
            stats_len,
            &raw mut ret_len,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let hi = u64::from(stats.AuthenticationId.HighPart as u32);
    let lo = u64::from(stats.AuthenticationId.LowPart);
    Ok((hi << 32) | lo)
}

/// Collects `BootIdentifier`, logon `AuthenticationId` LUID, and current WTS
/// session ID to form a per-boot, per-logon session anchor.
pub fn query_session_anchor_inputs() -> io::Result<SessionAnchorInputs> {
    let boot_guid = query_boot_identifier()?;
    let logon_luid = query_logon_luid()?;
    // SAFETY: `GetCurrentProcessId` takes no arguments.
    let session_id = process_session_id(unsafe { GetCurrentProcessId() })?;
    Ok(SessionAnchorInputs {
        boot_guid,
        logon_luid,
        session_id,
    })
}

/// Queries live WTS session details (`WTSSessionInfoEx`, `WTSClientProtocolType`,
/// own session ID, and active physical console session ID).
pub fn query_session_details() -> io::Result<SessionDetails> {
    // SAFETY: `GetCurrentProcessId` takes no arguments.
    let daemon_session_id = process_session_id(unsafe { GetCurrentProcessId() })?;
    // SAFETY: `WTSGetActiveConsoleSessionId` takes no arguments.
    let active_console_session_id = unsafe { WTSGetActiveConsoleSessionId() };

    struct WtsGuard(*mut c_void);
    impl Drop for WtsGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `WTSQuerySessionInformationW`.
                unsafe { WTSFreeMemory(self.0) };
            }
        }
    }

    // 1. Query `WTSClientProtocolType` (0 = console, 1 = ICA, 2 = RDP).
    let mut proto_buf: *mut u16 = ptr::null_mut();
    let mut proto_bytes: u32 = 0;
    // SAFETY: `proto_buf` and `proto_bytes` are valid out-parameters.
    let ok = unsafe {
        WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            WTS_CURRENT_SESSION,
            WTSClientProtocolType,
            &raw mut proto_buf,
            &raw mut proto_bytes,
        )
    };
    if ok == 0 || proto_buf.is_null() {
        return Err(io::Error::last_os_error());
    }
    let _proto_guard = WtsGuard(proto_buf.cast::<c_void>());
    if (proto_bytes as usize) < size_of::<u16>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "WTSClientProtocolType buffer too small",
        ));
    }
    // SAFETY: `proto_buf` contains at least 2 bytes populated by `WTSQuerySessionInformationW`.
    let client_protocol_type = unsafe { ptr::read_unaligned(proto_buf) };

    // 2. Query `WTSSessionInfoEx` for `SessionState` and `SessionFlags`.
    let mut ex_buf: *mut u16 = ptr::null_mut();
    let mut ex_bytes: u32 = 0;
    // SAFETY: `ex_buf` and `ex_bytes` are valid out-parameters.
    let ok = unsafe {
        WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            WTS_CURRENT_SESSION,
            WTSSessionInfoEx,
            &raw mut ex_buf,
            &raw mut ex_bytes,
        )
    };
    if ok == 0 || ex_buf.is_null() {
        return Err(io::Error::last_os_error());
    }
    let _ex_guard = WtsGuard(ex_buf.cast::<c_void>());
    if (ex_bytes as usize) < size_of::<WTSINFOEXW>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "WTSSessionInfoEx buffer smaller than WTSINFOEXW",
        ));
    }
    // SAFETY: `ex_buf` contains at least `size_of::<WTSINFOEXW>()` bytes.
    let info = unsafe { ptr::read_unaligned(ex_buf.cast::<WTSINFOEXW>()) };
    if info.Level != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected WTSSessionInfoEx level {}", info.Level),
        ));
    }
    // SAFETY: `info.Level == 1` guarantees `WTSInfoExLevel1` is the active union arm.
    let connect_state = unsafe { info.Data.WTSInfoExLevel1.SessionState };
    // SAFETY: `info.Level == 1` guarantees `WTSInfoExLevel1` is the active union arm.
    let session_flags = unsafe { info.Data.WTSInfoExLevel1.SessionFlags };

    Ok(SessionDetails {
        daemon_session_id,
        active_console_session_id,
        client_protocol_type,
        connect_state,
        session_flags,
    })
}

/// Computes elapsed HID idle duration from `GetLastInputInfo` using 32-bit
/// wrapping subtraction against `GetTickCount()` (safe across the 49.7-day
/// tick rollover).
pub fn query_hid_idle() -> Option<Duration> {
    let cb_size = u32::try_from(size_of::<LASTINPUTINFO>()).ok()?;
    let mut lii = LASTINPUTINFO {
        cbSize: cb_size,
        dwTime: 0,
    };
    // SAFETY: `lii` has `cbSize` initialized to `size_of::<LASTINPUTINFO>()`.
    if unsafe { GetLastInputInfo(&raw mut lii) } == 0 {
        return None;
    }
    // SAFETY: `GetTickCount` takes no arguments and returns 32-bit uptime ms.
    let now = unsafe { GetTickCount() };
    let elapsed_ms = now.wrapping_sub(lii.dwTime);
    Some(Duration::from_millis(u64::from(elapsed_ms)))
}

fn emit_from_hwnd(hwnd: HWND, event: WindowsSystemEvent) {
    // SAFETY: `hwnd` is a valid window owned by our watcher thread.
    let raw = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) };
    let ptr = raw as *const WatcherState;
    if ptr.is_null() {
        return;
    }
    // SAFETY: `ptr` points to a live `WatcherState` allocated before
    // `SetWindowLongPtrW` and freed only after `GWLP_USERDATA` is cleared and
    // the message loop ends.
    let state = unsafe { &*ptr };
    (state.on_event)(event);
}

unsafe extern "system" fn watcher_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_WTSSESSION_CHANGE => {
            match wparam as u32 {
                WTS_SESSION_LOCK
                | WTS_CONSOLE_DISCONNECT
                | WTS_REMOTE_DISCONNECT
                | WTS_SESSION_LOGOFF => {
                    emit_from_hwnd(hwnd, WindowsSystemEvent::ScreenLocked);
                }
                WTS_SESSION_UNLOCK => {
                    // Re-verify against WTS before emitting unlock so another
                    // same-user Medium-IL process cannot spoof `PostMessageW`
                    // with `WM_WTSSESSION_CHANGE / WTS_SESSION_UNLOCK`.
                    if matches!(query_session_locked(), Ok(false)) {
                        emit_from_hwnd(hwnd, WindowsSystemEvent::ScreenUnlocked);
                    }
                }
                _ => {}
            }
            0
        }
        WM_POWERBROADCAST => {
            if wparam as u32 == PBT_APMSUSPEND {
                emit_from_hwnd(hwnd, WindowsSystemEvent::Sleep);
            }
            1
        }
        WM_TIMER => {
            if wparam == IDLE_TIMER_ID
                && let Some(idle) = query_hid_idle()
            {
                emit_from_hwnd(hwnd, WindowsSystemEvent::HidIdle(idle));
            }
            0
        }
        WM_CLOSE => {
            // SAFETY: `hwnd` is our own hidden watcher window.
            let _destroyed = unsafe { DestroyWindow(hwnd) };
            0
        }
        WM_DESTROY => {
            // SAFETY: posts `WM_QUIT` to this message-pump thread's queue.
            unsafe { PostQuitMessage(0) };
            0
        }
        _ => {
            // SAFETY: forwards all unhandled messages to `DefWindowProcW`.
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
    }
}

unsafe extern "system" fn power_callback(
    context: *const c_void,
    event_type: u32,
    _setting: *const c_void,
) -> u32 {
    if event_type == PBT_APMSUSPEND && !context.is_null() {
        // SAFETY: `context` is the `WatcherState` pointer kept alive until
        // `PowerUnregisterSuspendResumeNotification` synchronously finishes.
        let state = unsafe { &*context.cast::<WatcherState>() };
        (state.on_event)(WindowsSystemEvent::Sleep);
    }
    ERROR_SUCCESS
}

/// Active Windows system-event watcher. Dropping it posts `WM_CLOSE` to the
/// hidden `WS_OVERLAPPED` window, unregisters power & WTS notifications, and
/// joins the message-pump thread.
pub struct SystemWatcher {
    hwnd: isize,
    stopping: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Drop for SystemWatcher {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::Release);
        if self.hwnd != 0 {
            let hwnd = self.hwnd as HWND;
            // SAFETY: posting `WM_CLOSE` wakes `GetMessageW` on the watcher
            // thread so it destroys the window and exits cleanly.
            let _posted = unsafe { PostMessageW(hwnd, WM_CLOSE, 0, 0) };
        }
        if let Some(thread) = self.thread.take() {
            let _joined = thread.join();
        }
    }
}

/// Spawns the Windows sleep / screen-lock / HID-idle observer on a dedicated OS
/// thread. Waits until the hidden top-level `WS_OVERLAPPED` window, WTS
/// registration, and power registration succeed before returning.
pub fn spawn_watcher(
    on_event: impl Fn(WindowsSystemEvent) + Send + Sync + 'static,
    on_exit: impl FnOnce(Option<io::Error>) + Send + 'static,
) -> io::Result<SystemWatcher> {
    ensure_window_class()?;
    let callback: EventCallback = Arc::new(on_event);
    let stopping = Arc::new(AtomicBool::new(false));
    let stopping_thread = Arc::clone(&stopping);
    let (ready_tx, ready_rx) = mpsc::sync_channel::<io::Result<isize>>(1);

    let thread = std::thread::Builder::new()
        .name("deadbolt-sys-watch".into())
        .spawn(move || {
            run_watcher_thread(callback, stopping_thread, ready_tx, on_exit);
        })?;

    let hwnd = match ready_rx.recv() {
        Ok(Ok(hwnd)) => hwnd,
        Ok(Err(err)) => {
            let _joined = thread.join();
            return Err(err);
        }
        Err(_) => {
            let _joined = thread.join();
            return Err(io::Error::other(
                "Windows system watcher thread exited during startup",
            ));
        }
    };

    Ok(SystemWatcher {
        hwnd,
        stopping,
        thread: Some(thread),
    })
}

fn run_watcher_thread(
    on_event: EventCallback,
    stopping: Arc<AtomicBool>,
    ready_tx: mpsc::SyncSender<io::Result<isize>>,
    on_exit: impl FnOnce(Option<io::Error>),
) {
    let class_wide = match to_wide_nul(OsStr::new(CLASS_NAME)) {
        Ok(w) => w,
        Err(err) => {
            let _sent = ready_tx.send(Err(err));
            return;
        }
    };
    let title_wide = match to_wide_nul(OsStr::new("DeadboltWatcher")) {
        Ok(w) => w,
        Err(err) => {
            let _sent = ready_tx.send(Err(err));
            return;
        }
    };
    // SAFETY: `GetModuleHandleW(null)` returns this executable's HINSTANCE.
    let hinstance = unsafe { GetModuleHandleW(ptr::null()) };
    // Real hidden top-level `WS_OVERLAPPED` window (`hwndParent = NULL`, NEVER
    // `HWND_MESSAGE` which misses `WM_WTSSESSION_CHANGE`!). Never shown.
    // SAFETY: `class_wide` and `title_wide` are NUL-terminated UTF-16 strings
    // and the class was registered by `ensure_window_class`.
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            class_wide.as_ptr(),
            title_wide.as_ptr(),
            WS_OVERLAPPED,
            0,
            0,
            0,
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            hinstance,
            ptr::null(),
        )
    };
    if hwnd.is_null() {
        let _sent = ready_tx.send(Err(io::Error::last_os_error()));
        return;
    }

    let state_ptr = Box::into_raw(Box::new(WatcherState {
        on_event: Arc::clone(&on_event),
    }));
    // SAFETY: `hwnd` is our newly created window and `state_ptr` lives until
    // cleared after all registrations are torn down.
    let _prev = unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr as isize) };

    // SAFETY: `hwnd` is a top-level window on this thread.
    let wts_ok = unsafe { WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION) } != 0;
    if !wts_ok {
        let err = io::Error::last_os_error();
        // SAFETY: clears `GWLP_USERDATA` before destroying window and freeing state.
        let _prev = unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0) };
        // SAFETY: destroys our own window on startup failure.
        let _destroyed = unsafe { DestroyWindow(hwnd) };
        // SAFETY: `state_ptr` is no longer referenced anywhere.
        drop(unsafe { Box::from_raw(state_ptr) });
        let _sent = ready_tx.send(Err(err));
        return;
    }

    let params = DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS {
        Callback: Some(power_callback),
        Context: state_ptr.cast::<c_void>(),
    };
    let mut power_reg: *mut c_void = ptr::null_mut();
    // SAFETY: `params` is valid for the duration of the registration call and
    // `state_ptr` stays live until `PowerUnregisterSuspendResumeNotification`.
    let power_status = unsafe {
        PowerRegisterSuspendResumeNotification(
            DEVICE_NOTIFY_CALLBACK,
            (&raw const params).cast_mut().cast::<c_void>(),
            &raw mut power_reg,
        )
    };
    if power_status != ERROR_SUCCESS || power_reg.is_null() {
        let err = io::Error::from_raw_os_error(power_status as i32);
        // SAFETY: unregisters WTS notification we just registered.
        let _unreg = unsafe { WTSUnRegisterSessionNotification(hwnd) };
        // SAFETY: clears `GWLP_USERDATA` before destroying window and freeing state.
        let _prev = unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0) };
        // SAFETY: destroys our own window on startup failure.
        let _destroyed = unsafe { DestroyWindow(hwnd) };
        // SAFETY: `state_ptr` is no longer referenced anywhere.
        drop(unsafe { Box::from_raw(state_ptr) });
        let _sent = ready_tx.send(Err(err));
        return;
    }

    // Emit initial screen-lock snapshot so daemon syncs `screen_locked` before
    // any transition arrives, failing closed as locked if the query errors.
    let locked = query_session_locked().unwrap_or(true);
    (on_event)(WindowsSystemEvent::ScreenState { locked });
    if let Some(idle) = query_hid_idle() {
        (on_event)(WindowsSystemEvent::HidIdle(idle));
    }

    // SAFETY: creates a periodic `WM_TIMER` on `hwnd` for HID idle polling.
    let timer_id = unsafe { SetTimer(hwnd, IDLE_TIMER_ID, IDLE_POLL_MS, None) };

    if ready_tx.send(Ok(hwnd as isize)).is_err() {
        stopping.store(true, Ordering::Release);
    }

    let mut exit_err: Option<io::Error> = None;
    if !stopping.load(Ordering::Acquire) {
        let mut msg = MSG::default();
        loop {
            // SAFETY: `msg` is writable and `GetMessageW` pumps this thread's
            // window messages until `WM_QUIT` (`0`) or error (`-1`).
            let ret = unsafe { GetMessageW(&raw mut msg, ptr::null_mut(), 0, 0) };
            if ret == 0 {
                break;
            }
            if ret < 0 {
                exit_err = Some(io::Error::last_os_error());
                break;
            }
            // SAFETY: `msg` was populated by `GetMessageW`.
            let _translated = unsafe { TranslateMessage(&raw const msg) };
            // SAFETY: dispatches `msg` to `watcher_wnd_proc`.
            let _dispatched = unsafe { DispatchMessageW(&raw const msg) };
        }
    }

    if timer_id != 0 {
        // SAFETY: stops the periodic timer on `hwnd`.
        let _killed = unsafe { KillTimer(hwnd, IDLE_TIMER_ID) };
    }
    // SAFETY: unregisters WTS session notifications before tearing down `hwnd`.
    let _unreg_wts = unsafe { WTSUnRegisterSessionNotification(hwnd) };
    // SAFETY: `power_reg` was returned by `PowerRegisterSuspendResumeNotification`;
    // unregistering waits for any active `power_callback` to finish before
    // `state_ptr` is freed below.
    let _unreg_power =
        unsafe { PowerUnregisterSuspendResumeNotification(power_reg as HPOWERNOTIFY) };
    // SAFETY: clears `GWLP_USERDATA` before freeing `state_ptr`.
    let _prev = unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0) };
    // SAFETY: ensures the window is destroyed if the loop exited without `WM_CLOSE`.
    let _destroyed = unsafe { DestroyWindow(hwnd) };
    // SAFETY: WTS, Power, Timer, and `GWLP_USERDATA` are all unregistered/cleared,
    // so `state_ptr` has exclusive ownership here.
    drop(unsafe { Box::from_raw(state_ptr) });

    if !stopping.load(Ordering::Acquire) {
        on_exit(exit_err);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watcher_starts_emits_snapshot_and_shuts_down_cleanly() {
        let (tx, rx) = mpsc::channel();
        let watcher = spawn_watcher(
            move |ev| {
                let _sent = tx.send(ev);
            },
            |_| {},
        )
        .unwrap();

        let first = rx.recv_timeout(Duration::from_secs(3)).unwrap();
        assert!(matches!(
            first,
            WindowsSystemEvent::ScreenState { .. } | WindowsSystemEvent::HidIdle(_)
        ));
        drop(watcher);
    }

    #[test]
    fn session_flags_fail_closed_for_unknown_and_locked() {
        use windows_sys::Win32::System::RemoteDesktop::{
            WTS_SESSIONSTATE_LOCK, WTS_SESSIONSTATE_UNKNOWN,
        };
        assert!(session_flags_locked(WTS_SESSIONSTATE_LOCK as i32));
        assert!(session_flags_locked(WTS_SESSIONSTATE_UNKNOWN as i32));
        assert!(session_flags_locked(-1));
        assert!(session_flags_locked(42));
        assert!(!session_flags_locked(WTS_SESSIONSTATE_UNLOCK as i32));
    }

    #[test]
    fn hid_idle_wrapping_tick_subtraction_handles_rollover() {
        let before: u32 = u32::MAX - 500;
        let after: u32 = 1000;
        assert_eq!(after.wrapping_sub(before), 1501);
    }

    #[test]
    fn session_anchor_inputs_are_populated_and_stable() {
        let a = query_session_anchor_inputs().unwrap();
        let b = query_session_anchor_inputs().unwrap();
        assert_eq!(a, b);
        assert_ne!(a.boot_guid, [0u8; 16]);
        assert_ne!(a.logon_luid, 0);
    }

    #[test]
    fn real_per_boot_state_is_nonzero_and_changes_boot_identifier() {
        let state = query_boot_state().unwrap();
        assert!(state.boot_id > 0, "KUSER_SHARED_DATA.BootId must be > 0");
        assert!(
            state.boot_time > 0,
            "SystemTimeOfDayInformation.BootTime must be > 0"
        );
        assert_ne!(state.bcd_guid, [0u8; 16]);
        if let Ok(Some(reg_id)) = read_prefetch_boot_id() {
            assert_eq!(
                reg_id, state.boot_id,
                "PrefetchParameters\\BootId must match KUSER_SHARED_DATA.BootId"
            );
        }

        let base = derive_boot_identifier(state.boot_id, state.boot_time, &state.bcd_guid);
        let diff_boot_id = derive_boot_identifier(
            state.boot_id.wrapping_add(1),
            state.boot_time,
            &state.bcd_guid,
        );
        let diff_boot_time = derive_boot_identifier(
            state.boot_id,
            state.boot_time.wrapping_add(1),
            &state.bcd_guid,
        );
        let mut flipped_bcd = state.bcd_guid;
        flipped_bcd[0] ^= 0xff;
        let diff_bcd = derive_boot_identifier(state.boot_id, state.boot_time, &flipped_bcd);

        assert_ne!(base, [0u8; 16]);
        assert_ne!(
            base, diff_boot_id,
            "changing boot_id must change boot identifier"
        );
        assert_ne!(
            base, diff_boot_time,
            "changing boot_time must change boot identifier"
        );
        assert_ne!(
            base, diff_bcd,
            "changing bcd_guid must change boot identifier"
        );
        assert_eq!(base, query_boot_identifier().unwrap());
    }

    #[test]
    fn physical_console_predicate_refuses_rdp_locked_unknown_and_mismatch() {
        let ok = SessionDetails {
            daemon_session_id: 1,
            active_console_session_id: 1,
            client_protocol_type: 0,
            connect_state: WTSActive,
            session_flags: WTS_SESSIONSTATE_UNLOCK as i32,
        };
        assert!(is_physical_unlocked_console(&ok, None));
        assert!(is_physical_unlocked_console(&ok, Some(1)));
        // Mismatched caller session refused.
        assert!(!is_physical_unlocked_console(&ok, Some(2)));
        // RDP (2) and ICA (1) refused.
        assert!(!is_physical_unlocked_console(
            &SessionDetails {
                client_protocol_type: 2,
                ..ok
            },
            Some(1)
        ));
        assert!(!is_physical_unlocked_console(
            &SessionDetails {
                client_protocol_type: 1,
                ..ok
            },
            Some(1)
        ));
        // Locked (0) and UNKNOWN (-1) refused.
        assert!(!is_physical_unlocked_console(
            &SessionDetails {
                session_flags: 0,
                ..ok
            },
            Some(1)
        ));
        assert!(!is_physical_unlocked_console(
            &SessionDetails {
                session_flags: -1,
                ..ok
            },
            Some(1)
        ));
        // Disconnected / inactive state refused.
        assert!(!is_physical_unlocked_console(
            &SessionDetails {
                connect_state: 4,
                ..ok
            },
            Some(1)
        ));
        // Non-console session refused.
        assert!(!is_physical_unlocked_console(
            &SessionDetails {
                active_console_session_id: 2,
                ..ok
            },
            Some(1)
        ));
    }
}
