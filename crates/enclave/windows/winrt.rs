//! Real WinRT `KeyCredentialManager` STA implementation for `deadbolt-hello.exe`.

use super::*;
use core::sync::atomic::AtomicU32;

const RO_INIT_SINGLETHREADED: i32 = 0;
const S_OK: i32 = 0;
const S_FALSE: i32 = 1;
const E_NOINTERFACE: i32 = 0x8000_4002_u32 as i32;
const E_POINTER: i32 = 0x8000_4003_u32 as i32;

const KEY_CREDENTIAL_CREATION_REPLACE_EXISTING: i32 = 0;
const KEY_CREDENTIAL_STATUS_SUCCESS: i32 = 0;
const KEY_CREDENTIAL_STATUS_NOT_FOUND: i32 = 2;
const KEY_CREDENTIAL_STATUS_USER_CANCELED: i32 = 3;
const KEY_CREDENTIAL_STATUS_USER_PREFERS_PASSWORD: i32 = 4;
const KEY_CREDENTIAL_STATUS_SECURITY_DEVICE_LOCKED: i32 = 6;

const KEY_CREDENTIAL_ATTESTATION_UNKNOWN_ERROR: u32 = 1;

const WAIT_OBJECT_0: u32 = 0;
const INFINITE: u32 = 0xFFFF_FFFF;
const QS_ALLINPUT: u32 = 0x04FF;
const MWMO_INPUTAVAILABLE: u32 = 0x0004;
const PM_REMOVE: u32 = 0x0001;
const GA_ROOTOWNER: u32 = 3;

const WS_POPUP: u32 = 0x8000_0000;
const WS_EX_TOPMOST: u32 = 0x0000_0008;
const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;

const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_USER_CLASS: u32 = 1;
const INVALID_SESSION_ID: u32 = 0xFFFF_FFFF;

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct Guid {
    d1: u32,
    d2: u16,
    d3: u16,
    d4: [u8; 8],
}

const fn guid(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> Guid {
    Guid { d1, d2, d3, d4 }
}

const IID_IUNKNOWN: Guid = guid(0x0000_0000, 0x0000, 0x0000, [0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46]);
const IID_IAGILE_OBJECT: Guid = guid(0x94ea_2b94, 0xe9cc, 0x49e0, [0xc0, 0xff, 0xee, 0x64, 0xca, 0x8f, 0x5b, 0x90]);
const IID_KEY_CREDENTIAL_MANAGER_STATICS: Guid =
    guid(0x6aac_468b, 0x0ef1, 0x4ce0, [0x82, 0x90, 0x41, 0x06, 0xda, 0x6a, 0x63, 0xb5]);
const IID_KEY_CREDENTIAL_MANAGER_CREATE_WITH_WINDOW_STATICS: Guid =
    guid(0x30b1_b9c9, 0x61ef, 0x43e8, [0x88, 0xac, 0xcc, 0x43, 0x3b, 0x38, 0xd1, 0xa6]);
const IID_KEY_CREDENTIAL_WITH_WINDOW: Guid =
    guid(0x050d_eb3b, 0xb19c, 0x4635, [0x9d, 0xf6, 0x56, 0x50, 0xd6, 0x6c, 0x62, 0xb1]);
const IID_IBUFFER_FACTORY: Guid =
    guid(0x71af_914d, 0xc10f, 0x484b, [0xbc, 0x50, 0x14, 0xbc, 0x62, 0x3b, 0x3a, 0x27]);
const IID_IBUFFER_BYTE_ACCESS: Guid =
    guid(0x905a_0fef, 0xbc53, 0x11df, [0x8c, 0x49, 0x00, 0x1e, 0x4f, 0xc6, 0x86, 0xda]);

const IID_HANDLER_BOOL: Guid =
    guid(0xc1d3_d1a2, 0xae17, 0x5a5f, [0xb5, 0xa2, 0xbd, 0xcc, 0x88, 0x44, 0x88, 0x9a]);
const IID_HANDLER_RETRIEVAL: Guid =
    guid(0x03ea_60b1, 0xa874, 0x58ce, [0x8e, 0x8e, 0xff, 0xf4, 0x48, 0xb6, 0x73, 0x3e]);
const IID_HANDLER_OPERATION: Guid =
    guid(0x39b4_609a, 0x0202, 0x55fa, [0x80, 0x05, 0x6f, 0x83, 0x70, 0x9e, 0x20, 0xf3]);
const IID_HANDLER_ATTESTATION: Guid =
    guid(0x2c16_e103, 0xf783, 0x5dd9, [0xa5, 0xf3, 0x33, 0x62, 0xbc, 0xbd, 0xaa, 0xbd]);
const IID_HANDLER_ACTION: Guid =
    guid(0xa4ed_5c81, 0x76c9, 0x40bd, [0x8b, 0xe6, 0xb1, 0xd9, 0x0f, 0xb2, 0x0a, 0xe7]);

#[repr(C)]
#[derive(Clone, Copy)]
struct WindowId {
    value: u64,
}

#[repr(C)]
#[derive(Default)]
struct Point {
    x: i32,
    y: i32,
}

#[repr(C)]
#[derive(Default)]
struct Msg {
    hwnd: *mut c_void,
    message: u32,
    wparam: usize,
    lparam: isize,
    time: u32,
    pt: Point,
    lprivate: u32,
}

#[repr(C)]
struct SidAndAttributes {
    sid: *mut c_void,
    attributes: u32,
}

#[repr(C)]
struct TokenUser {
    user: SidAndAttributes,
}

#[link(name = "runtimeobject")]
unsafe extern "system" {
    fn RoInitialize(init_type: i32) -> i32;
    fn RoUninitialize();
    fn WindowsCreateString(
        source_string: *const u16,
        length: u32,
        string: *mut *mut c_void,
    ) -> i32;
    fn WindowsDeleteString(string: *mut c_void) -> i32;
    fn RoGetActivationFactory(
        activatable_class_id: *mut c_void,
        iid: *const Guid,
        factory: *mut *mut c_void,
    ) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateEventW(
        attrs: *const c_void,
        manual_reset: i32,
        initial_state: i32,
        name: *const u16,
    ) -> *mut c_void;
    fn SetEvent(h_event: *mut c_void) -> i32;
    fn CloseHandle(handle: *mut c_void) -> i32;
    fn GetCurrentProcess() -> *mut c_void;
    fn GetCurrentProcessId() -> u32;
    fn OpenProcess(desired_access: u32, inherit: i32, pid: u32) -> *mut c_void;
    fn ProcessIdToSessionId(pid: u32, session_id: *mut u32) -> i32;
    fn WTSGetActiveConsoleSessionId() -> u32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenProcessToken(
        process_handle: *mut c_void,
        desired_access: u32,
        token_handle: *mut *mut c_void,
    ) -> i32;
    fn GetTokenInformation(
        token_handle: *mut c_void,
        token_information_class: u32,
        token_information: *mut c_void,
        token_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
    fn EqualSid(sid1: *mut c_void, sid2: *mut c_void) -> i32;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn GetForegroundWindow() -> *mut c_void;
    fn IsWindow(hwnd: *mut c_void) -> i32;
    fn IsWindowVisible(hwnd: *mut c_void) -> i32;
    fn GetWindowThreadProcessId(hwnd: *mut c_void, process_id: *mut u32) -> u32;
    fn GetAncestor(hwnd: *mut c_void, flags: u32) -> *mut c_void;
    fn CreateWindowExW(
        ex_style: u32,
        class_name: *const u16,
        window_name: *const u16,
        style: u32,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        parent: *mut c_void,
        menu: *mut c_void,
        instance: *mut c_void,
        param: *const c_void,
    ) -> *mut c_void;
    fn DestroyWindow(hwnd: *mut c_void) -> i32;
    fn MsgWaitForMultipleObjectsEx(
        count: u32,
        handles: *const *mut c_void,
        milliseconds: u32,
        wake_mask: u32,
        flags: u32,
    ) -> u32;
    fn PeekMessageW(
        msg: *mut Msg,
        hwnd: *mut c_void,
        filter_min: u32,
        filter_max: u32,
        remove_msg: u32,
    ) -> i32;
    fn TranslateMessage(msg: *const Msg) -> i32;
    fn DispatchMessageW(msg: *const Msg) -> isize;
}

// --- COM / WinRT vtable layouts (verified against Windows SDK 10.0.26100.0) ---

#[repr(C)]
struct IUnknownVtbl {
    qi: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
}

#[repr(C)]
struct IInspectableVtbl {
    unk: IUnknownVtbl,
    get_iids: unsafe extern "system" fn(*mut c_void, *mut u32, *mut *mut Guid) -> i32,
    get_runtime_class_name: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32,
    get_trust_level: unsafe extern "system" fn(*mut c_void, *mut i32) -> i32,
}

#[repr(C)]
struct IKeyCredentialManagerStaticsVtbl {
    insp: IInspectableVtbl,
    is_supported_async: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32,
    renew_attestation_async: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32,
    request_create_async:
        unsafe extern "system" fn(*mut c_void, *mut c_void, i32, *mut *mut c_void) -> i32,
    open_async: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut *mut c_void) -> i32,
    delete_async: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut *mut c_void) -> i32,
}

#[repr(C)]
struct IKeyCredentialManagerCreateWithWindowStaticsVtbl {
    insp: IInspectableVtbl,
    request_create_for_window_async: unsafe extern "system" fn(
        *mut c_void,
        WindowId,
        *mut c_void,
        i32,
        *mut *mut c_void,
    ) -> i32,
}

#[repr(C)]
struct IKeyCredentialVtbl {
    insp: IInspectableVtbl,
    get_name: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32,
    retrieve_public_key_default:
        unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32,
    retrieve_public_key_with_type:
        unsafe extern "system" fn(*mut c_void, i32, *mut *mut c_void) -> i32,
    request_sign_async:
        unsafe extern "system" fn(*mut c_void, *mut c_void, *mut *mut c_void) -> i32,
    get_attestation_async: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32,
}

#[repr(C)]
struct IKeyCredentialWithWindowVtbl {
    insp: IInspectableVtbl,
    request_sign_for_window_async: unsafe extern "system" fn(
        *mut c_void,
        WindowId,
        *mut c_void,
        *mut *mut c_void,
    ) -> i32,
}

#[repr(C)]
struct IKeyCredentialRetrievalResultVtbl {
    insp: IInspectableVtbl,
    get_credential: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32,
    get_status: unsafe extern "system" fn(*mut c_void, *mut i32) -> i32,
}

#[repr(C)]
struct IKeyCredentialOperationResultVtbl {
    insp: IInspectableVtbl,
    get_result: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32,
    get_status: unsafe extern "system" fn(*mut c_void, *mut i32) -> i32,
}

#[repr(C)]
struct IKeyCredentialAttestationResultVtbl {
    insp: IInspectableVtbl,
    get_cert_chain: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32,
    get_attestation_buffer: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32,
    get_status: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32,
}

#[repr(C)]
struct IBufferFactoryVtbl {
    insp: IInspectableVtbl,
    create: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32,
}

#[repr(C)]
struct IBufferVtbl {
    insp: IInspectableVtbl,
    get_capacity: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32,
    get_length: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32,
    put_length: unsafe extern "system" fn(*mut c_void, u32) -> i32,
}

#[repr(C)]
struct IBufferByteAccessVtbl {
    unk: IUnknownVtbl,
    buffer: unsafe extern "system" fn(*mut c_void, *mut *mut u8) -> i32,
}

#[repr(C)]
struct IAsyncOperationVtbl<T> {
    insp: IInspectableVtbl,
    put_completed: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32,
    get_completed: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32,
    get_results: unsafe extern "system" fn(*mut c_void, *mut T) -> i32,
}

#[repr(C)]
struct IAsyncActionVtbl {
    insp: IInspectableVtbl,
    put_completed: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32,
    get_completed: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32,
    get_results: unsafe extern "system" fn(*mut c_void) -> i32,
}

struct ComPtr(*mut c_void);

impl ComPtr {
    fn new(ptr: *mut c_void) -> Result<Self, (u8, String)> {
        if ptr.is_null() {
            Err((ST_FAILED, "null COM interface".into()))
        } else {
            Ok(Self(ptr))
        }
    }

    fn as_ptr(&self) -> *mut c_void {
        self.0
    }

    unsafe fn vtbl<V>(&self) -> &V {
        // SAFETY: every valid COM object begins with a non-null vtable pointer.
        unsafe { &**(self.0.cast::<*const V>()) }
    }

    fn query_interface(&self, iid: &Guid) -> Result<ComPtr, i32> {
        let mut out: *mut c_void = null_mut();
        // SAFETY: `self.0` is a valid COM object with an `IUnknownVtbl`.
        let hr = unsafe { (self.vtbl::<IUnknownVtbl>().qi)(self.0, iid, &raw mut out) };
        if hr >= 0 && !out.is_null() {
            Ok(ComPtr(out))
        } else {
            Err(if hr < 0 { hr } else { E_NOINTERFACE })
        }
    }
}

impl Drop for ComPtr {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is an owned COM reference.
            unsafe { (self.vtbl::<IUnknownVtbl>().release)(self.0) };
        }
    }
}

struct HString(*mut c_void);

impl HString {
    fn from_str(s: &str) -> Result<Self, (u8, String)> {
        let wide: Vec<u16> = s.encode_utf16().collect();
        let len = u32::try_from(wide.len())
            .map_err(|_| (ST_INVALID_INPUT, "string too long".into()))?;
        let mut raw: *mut c_void = null_mut();
        // SAFETY: `wide` is valid UTF-16 of length `len`.
        let hr = unsafe { WindowsCreateString(wide.as_ptr(), len, &raw mut raw) };
        if hr < 0 {
            return Err((ST_FAILED, format!("WindowsCreateString 0x{:08x}", hr as u32)));
        }
        Ok(Self(raw))
    }

    fn as_raw(&self) -> *mut c_void {
        self.0
    }
}

impl Drop for HString {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was created by `WindowsCreateString`.
            unsafe { WindowsDeleteString(self.0) };
        }
    }
}

struct WinHandle(*mut c_void);

impl Drop for WinHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is an owned Win32 kernel handle.
            unsafe { CloseHandle(self.0) };
        }
    }
}

struct RoGuard;
impl Drop for RoGuard {
    fn drop(&mut self) {
        // SAFETY: balances successful `RoInitialize`.
        unsafe { RoUninitialize() };
    }
}

struct AnchorWindow {
    hwnd: *mut c_void,
    owned: bool,
}

impl Drop for AnchorWindow {
    fn drop(&mut self) {
        if self.owned && !self.hwnd.is_null() {
            // SAFETY: `self.hwnd` is our own 0x0 popup anchor window.
            unsafe { DestroyWindow(self.hwnd) };
        }
    }
}

// --- STA-safe WinRT Async CompletedHandler ---

#[repr(C)]
struct AsyncHandlerVtbl {
    qi: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
    invoke: unsafe extern "system" fn(*mut c_void, *mut c_void, i32) -> i32,
}

#[repr(C)]
struct AsyncHandler {
    vtbl: *const AsyncHandlerVtbl,
    ref_count: AtomicU32,
    expected_iid: Guid,
    event: *mut c_void,
}

static ASYNC_HANDLER_VTBL: AsyncHandlerVtbl = AsyncHandlerVtbl {
    qi: handler_qi,
    add_ref: handler_add_ref,
    release: handler_release,
    invoke: handler_invoke,
};

unsafe extern "system" fn handler_qi(
    this: *mut c_void,
    iid: *const Guid,
    out: *mut *mut c_void,
) -> i32 {
    if out.is_null() || iid.is_null() {
        return E_POINTER;
    }
    // SAFETY: `this` is an `AsyncHandler` allocated via `Box::into_raw`.
    let me = unsafe { &*this.cast::<AsyncHandler>() };
    // SAFETY: `iid` is non-null.
    let want = unsafe { *iid };
    if want == IID_IUNKNOWN || want == IID_IAGILE_OBJECT || want == me.expected_iid {
        me.ref_count.fetch_add(1, Ordering::Relaxed);
        // SAFETY: `out` is non-null.
        unsafe { *out = this };
        S_OK
    } else {
        // SAFETY: `out` is non-null.
        unsafe { *out = null_mut() };
        E_NOINTERFACE
    }
}

unsafe extern "system" fn handler_add_ref(this: *mut c_void) -> u32 {
    // SAFETY: `this` is a live `AsyncHandler`.
    let me = unsafe { &*this.cast::<AsyncHandler>() };
    me.ref_count.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "system" fn handler_release(this: *mut c_void) -> u32 {
    // SAFETY: `this` is a live `AsyncHandler`.
    let prev = unsafe { &*this.cast::<AsyncHandler>() }
        .ref_count
        .fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        // SAFETY: last reference dropped; reclaim the `Box` allocation.
        drop(unsafe { Box::from_raw(this.cast::<AsyncHandler>()) });
        0
    } else {
        prev - 1
    }
}

unsafe extern "system" fn handler_invoke(
    this: *mut c_void,
    _async_info: *mut c_void,
    _status: i32,
) -> i32 {
    // SAFETY: `this` is a live `AsyncHandler`; `event` stays valid until wait completes.
    let me = unsafe { &*this.cast::<AsyncHandler>() };
    let _ = unsafe { SetEvent(me.event) };
    S_OK
}

fn pump_until_event(event: *mut c_void) -> Result<(), (u8, String)> {
    loop {
        // SAFETY: `event` is a valid Win32 event handle; STA messages are pumped
        // whenever `WAIT_OBJECT_0 + 1` is returned (never blocking STA!).
        let wait = unsafe {
            MsgWaitForMultipleObjectsEx(1, &raw const event, INFINITE, QS_ALLINPUT, MWMO_INPUTAVAILABLE)
        };
        if wait == WAIT_OBJECT_0 {
            return Ok(());
        }
        if wait == WAIT_OBJECT_0 + 1 {
            let mut msg = Msg::default();
            // SAFETY: pumps all queued STA window/COM messages.
            while unsafe { PeekMessageW(&raw mut msg, null_mut(), 0, 0, PM_REMOVE) } != 0 {
                unsafe {
                    TranslateMessage(&raw const msg);
                    DispatchMessageW(&raw const msg);
                }
            }
            continue;
        }
        return Err((ST_FAILED, format!("MsgWaitForMultipleObjectsEx failed ({wait})")));
    }
}

fn await_op<T: Copy>(op: &ComPtr, handler_iid: Guid, default: T) -> Result<T, (u8, String)> {
    // SAFETY: creates an unnamed manual-reset event.
    let raw_ev = unsafe { CreateEventW(null(), 1, 0, null()) };
    if raw_ev.is_null() {
        return Err((ST_FAILED, "CreateEventW failed".into()));
    }
    let event = WinHandle(raw_ev);
    let handler = Box::into_raw(Box::new(AsyncHandler {
        vtbl: &raw const ASYNC_HANDLER_VTBL,
        ref_count: AtomicU32::new(1),
        expected_iid: handler_iid,
        event: event.0,
    }))
    .cast::<c_void>();
    // SAFETY: `op` is a WinRT `IAsyncOperation<T>`; `handler` implements its CompletedHandler.
    let hr = unsafe { (op.vtbl::<IAsyncOperationVtbl<T>>().put_completed)(op.as_ptr(), handler) };
    if hr < 0 {
        // SAFETY: release our ref to `handler`.
        unsafe { handler_release(handler) };
        return Err((ST_FAILED, format!("put_Completed 0x{:08x}", hr as u32)));
    }
    let wait_res = pump_until_event(event.0);
    // SAFETY: release our ref to `handler` after the event signaled.
    unsafe { handler_release(handler) };
    wait_res?;

    let mut result = default;
    // SAFETY: operation has completed; `GetResults` writes `result`.
    let hr = unsafe { (op.vtbl::<IAsyncOperationVtbl<T>>().get_results)(op.as_ptr(), &raw mut result) };
    if hr < 0 {
        return Err((ST_FAILED, format!("GetResults 0x{:08x}", hr as u32)));
    }
    Ok(result)
}

fn await_action(action: &ComPtr) -> Result<(), (u8, String)> {
    // SAFETY: creates an unnamed manual-reset event.
    let raw_ev = unsafe { CreateEventW(null(), 1, 0, null()) };
    if raw_ev.is_null() {
        return Err((ST_FAILED, "CreateEventW failed".into()));
    }
    let event = WinHandle(raw_ev);
    let handler = Box::into_raw(Box::new(AsyncHandler {
        vtbl: &raw const ASYNC_HANDLER_VTBL,
        ref_count: AtomicU32::new(1),
        expected_iid: IID_HANDLER_ACTION,
        event: event.0,
    }))
    .cast::<c_void>();
    // SAFETY: `action` is a WinRT `IAsyncAction`.
    let hr = unsafe { (action.vtbl::<IAsyncActionVtbl>().put_completed)(action.as_ptr(), handler) };
    if hr < 0 {
        // SAFETY: release our ref.
        unsafe { handler_release(handler) };
        return Err((ST_FAILED, format!("action put_Completed 0x{:08x}", hr as u32)));
    }
    let wait_res = pump_until_event(event.0);
    // SAFETY: release our ref.
    unsafe { handler_release(handler) };
    wait_res?;
    // SAFETY: action has completed.
    let hr = unsafe { (action.vtbl::<IAsyncActionVtbl>().get_results)(action.as_ptr()) };
    if hr < 0 {
        return Err((ST_FAILED, format!("action GetResults 0x{:08x}", hr as u32)));
    }
    Ok(())
}

fn query_token_user_buf(process: *mut c_void) -> Option<Vec<u8>> {
    let mut raw_tok: *mut c_void = null_mut();
    // SAFETY: `process` is a valid process handle.
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &raw mut raw_tok) } == 0 {
        return None;
    }
    let tok = WinHandle(raw_tok);
    let mut needed: u32 = 0;
    // SAFETY: size query.
    unsafe { GetTokenInformation(tok.0, TOKEN_USER_CLASS, null_mut(), 0, &raw mut needed) };
    if needed == 0 || needed > 4096 {
        return None;
    }
    let mut buf = vec![0u8; needed as usize];
    // SAFETY: `buf` is writable for `needed` bytes.
    if unsafe {
        GetTokenInformation(
            tok.0,
            TOKEN_USER_CLASS,
            buf.as_mut_ptr().cast::<c_void>(),
            needed,
            &raw mut needed,
        )
    } == 0
    {
        return None;
    }
    Some(buf)
}

fn same_user_sid(pid: u32) -> bool {
    // SAFETY: `GetCurrentProcess` returns our pseudo-handle.
    let Some(own_buf) = query_token_user_buf(unsafe { GetCurrentProcess() }) else {
        return false;
    };
    // SAFETY: opens `pid` with limited query rights only.
    let raw_proc = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if raw_proc.is_null() {
        return false;
    }
    let proc = WinHandle(raw_proc);
    let Some(peer_buf) = query_token_user_buf(proc.0) else {
        return false;
    };
    if own_buf.len() < core::mem::size_of::<TokenUser>()
        || peer_buf.len() < core::mem::size_of::<TokenUser>()
    {
        return false;
    }
    // SAFETY: both buffers were populated by `GetTokenInformation(TokenUser)`.
    let own_tu = unsafe { ptr::read_unaligned(own_buf.as_ptr().cast::<TokenUser>()) };
    let peer_tu = unsafe { ptr::read_unaligned(peer_buf.as_ptr().cast::<TokenUser>()) };
    if own_tu.user.sid.is_null() || peer_tu.user.sid.is_null() {
        return false;
    }
    // SAFETY: both SID pointers live inside `own_buf` / `peer_buf`.
    unsafe { EqualSid(own_tu.user.sid, peer_tu.user.sid) != 0 }
}

/// Selects a safe parent HWND: foreground window ONLY if it belongs to the
/// same user SID and active console SessionId; otherwise creates a 0x0
/// `WS_POPUP | WS_EX_TOOLWINDOW | WS_EX_TOPMOST` anchor window.
fn resolve_parent_hwnd() -> Result<AnchorWindow, (u8, String)> {
    let mut own_session: u32 = INVALID_SESSION_ID;
    // SAFETY: queries our own process's session ID and the active console session ID.
    let console_session = unsafe { WTSGetActiveConsoleSessionId() };
    let own_ok = unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &raw mut own_session) } != 0;

    if own_ok && own_session != INVALID_SESSION_ID && own_session == console_session {
        // SAFETY: reads the foreground window handle.
        let fg = unsafe { GetForegroundWindow() };
        if !fg.is_null()
            && unsafe { IsWindow(fg) != 0 }
            && unsafe { IsWindowVisible(fg) != 0 }
        {
            let mut fg_pid: u32 = 0;
            // SAFETY: reads owning PID of `fg`.
            let _ = unsafe { GetWindowThreadProcessId(fg, &raw mut fg_pid) };
            let mut fg_session: u32 = INVALID_SESSION_ID;
            if fg_pid != 0
                && unsafe { ProcessIdToSessionId(fg_pid, &raw mut fg_session) != 0 }
                && fg_session == own_session
                && same_user_sid(fg_pid)
            {
                // SAFETY: obtains top-level root owner for clean dialog parenting.
                let root = unsafe { GetAncestor(fg, GA_ROOTOWNER) };
                let target = if !root.is_null() && unsafe { IsWindow(root) != 0 } {
                    root
                } else {
                    fg
                };
                return Ok(AnchorWindow {
                    hwnd: target,
                    owned: false,
                });
            }
        }
    }

    let class_static: Vec<u16> = "STATIC\0".encode_utf16().collect();
    let empty: [u16; 1] = [0];
    // SAFETY: creates a 0x0 hidden topmost tool popup window as WinRT dialog anchor.
    let hwnd = unsafe {
        CreateWindowExW(
            WS_EX_TOOLWINDOW | WS_EX_TOPMOST,
            class_static.as_ptr(),
            empty.as_ptr(),
            WS_POPUP,
            0,
            0,
            0,
            0,
            null_mut(),
            null_mut(),
            null_mut(),
            null(),
        )
    };
    if hwnd.is_null() {
        return Err((ST_FAILED, "failed to create WinRT anchor window".into()));
    }
    Ok(AnchorWindow { hwnd, owned: true })
}

fn make_ibuffer(bytes: &[u8]) -> Result<ComPtr, (u8, String)> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| (ST_INVALID_INPUT, "buffer too large".into()))?;
    let class = HString::from_str("Windows.Storage.Streams.Buffer")?;
    let mut raw_factory: *mut c_void = null_mut();
    // SAFETY: retrieves `IBufferFactory` activation factory.
    let hr = unsafe {
        RoGetActivationFactory(class.as_raw(), &IID_IBUFFER_FACTORY, &raw mut raw_factory)
    };
    if hr < 0 {
        return Err((ST_FAILED, format!("Buffer factory 0x{:08x}", hr as u32)));
    }
    let factory = ComPtr::new(raw_factory)?;
    let mut raw_buf: *mut c_void = null_mut();
    // SAFETY: creates a WinRT `Buffer` with `len` capacity.
    let hr = unsafe { (factory.vtbl::<IBufferFactoryVtbl>().create)(factory.as_ptr(), len, &raw mut raw_buf) };
    if hr < 0 {
        return Err((ST_FAILED, format!("Buffer::Create 0x{:08x}", hr as u32)));
    }
    let buf = ComPtr::new(raw_buf)?;
    let byte_access = buf
        .query_interface(&IID_IBUFFER_BYTE_ACCESS)
        .map_err(|hr| (ST_FAILED, format!("QI IBufferByteAccess 0x{:08x}", hr as u32)))?;
    let mut dst: *mut u8 = null_mut();
    // SAFETY: obtains writable backing pointer of capacity `len`.
    let hr = unsafe { (byte_access.vtbl::<IBufferByteAccessVtbl>().buffer)(byte_access.as_ptr(), &raw mut dst) };
    if hr < 0 || (len > 0 && dst.is_null()) {
        return Err((ST_FAILED, format!("IBufferByteAccess::Buffer 0x{:08x}", hr as u32)));
    }
    if !bytes.is_empty() {
        // SAFETY: `dst` has at least `len == bytes.len()` writable bytes.
        unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len()) };
    }
    // SAFETY: sets logical length of `IBuffer`.
    let hr = unsafe { (buf.vtbl::<IBufferVtbl>().put_length)(buf.as_ptr(), len) };
    if hr < 0 {
        return Err((ST_FAILED, format!("IBuffer::put_Length 0x{:08x}", hr as u32)));
    }
    Ok(buf)
}

fn read_ibuffer(buf: &ComPtr) -> Result<WipeVec, (u8, String)> {
    let mut len: u32 = 0;
    // SAFETY: reads `IBuffer::Length`.
    let hr = unsafe { (buf.vtbl::<IBufferVtbl>().get_length)(buf.as_ptr(), &raw mut len) };
    if hr < 0 {
        return Err((ST_FAILED, format!("IBuffer::get_Length 0x{:08x}", hr as u32)));
    }
    if len == 0 {
        return Ok(WipeVec(Vec::new()));
    }
    if len > 65_536 {
        return Err((ST_FAILED, "IBuffer exceeds 64 KiB".into()));
    }
    let byte_access = buf
        .query_interface(&IID_IBUFFER_BYTE_ACCESS)
        .map_err(|hr| (ST_FAILED, format!("QI IBufferByteAccess 0x{:08x}", hr as u32)))?;
    let mut src: *mut u8 = null_mut();
    // SAFETY: obtains readable backing pointer of at least `len` bytes.
    let hr = unsafe { (byte_access.vtbl::<IBufferByteAccessVtbl>().buffer)(byte_access.as_ptr(), &raw mut src) };
    if hr < 0 || src.is_null() {
        return Err((ST_FAILED, format!("IBufferByteAccess::Buffer 0x{:08x}", hr as u32)));
    }
    let mut out = WipeVec(vec![0u8; len as usize]);
    // SAFETY: `src` holds `len` initialized bytes owned by `buf`.
    unsafe { ptr::copy_nonoverlapping(src, out.0.as_mut_ptr(), len as usize) };
    Ok(out)
}

fn map_kcm_status(status: i32) -> (u8, String) {
    match status {
        KEY_CREDENTIAL_STATUS_NOT_FOUND => (ST_NOT_FOUND, "Windows Hello credential not found".into()),
        KEY_CREDENTIAL_STATUS_USER_CANCELED | KEY_CREDENTIAL_STATUS_USER_PREFERS_PASSWORD => {
            (ST_CANCELLED, "Windows Hello prompt was cancelled".into())
        }
        KEY_CREDENTIAL_STATUS_SECURITY_DEVICE_LOCKED => {
            (ST_UNAVAILABLE, "Windows Hello security device is locked".into())
        }
        other => (ST_UNAVAILABLE, format!("Windows Hello failed (status {other})")),
    }
}

fn get_manager_statics() -> Result<ComPtr, (u8, String)> {
    let class = HString::from_str("Windows.Security.Credentials.KeyCredentialManager")?;
    let mut raw: *mut c_void = null_mut();
    // SAFETY: fetches `IKeyCredentialManagerStatics` activation factory.
    let hr = unsafe {
        RoGetActivationFactory(
            class.as_raw(),
            &IID_KEY_CREDENTIAL_MANAGER_STATICS,
            &raw mut raw,
        )
    };
    if hr < 0 {
        return Err((ST_UNAVAILABLE, format!("KeyCredentialManager unavailable (0x{:08x})", hr as u32)));
    }
    ComPtr::new(raw)
}

fn retrieve_pubkey(cred: &ComPtr) -> Result<WipeVec, (u8, String)> {
    let mut raw_buf: *mut c_void = null_mut();
    // SAFETY: `RetrievePublicKeyWithDefaultBlobType` returns X.509 SPKI DER.
    let hr = unsafe { (cred.vtbl::<IKeyCredentialVtbl>().retrieve_public_key_default)(cred.as_ptr(), &raw mut raw_buf) };
    if hr < 0 {
        return Err((ST_FAILED, format!("RetrievePublicKey 0x{:08x}", hr as u32)));
    }
    let buf = ComPtr::new(raw_buf)?;
    read_ibuffer(&buf)
}

fn get_attestation_status(cred: &ComPtr) -> u32 {
    let mut raw_op: *mut c_void = null_mut();
    // SAFETY: queries attestation asynchronously.
    let hr = unsafe { (cred.vtbl::<IKeyCredentialVtbl>().get_attestation_async)(cred.as_ptr(), &raw mut raw_op) };
    if hr < 0 || raw_op.is_null() {
        return KEY_CREDENTIAL_ATTESTATION_UNKNOWN_ERROR;
    }
    let op = ComPtr(raw_op);
    let Ok(raw_res) = await_op::<*mut c_void>(&op, IID_HANDLER_ATTESTATION, null_mut()) else {
        return KEY_CREDENTIAL_ATTESTATION_UNKNOWN_ERROR;
    };
    if raw_res.is_null() {
        return KEY_CREDENTIAL_ATTESTATION_UNKNOWN_ERROR;
    }
    let res = ComPtr(raw_res);
    let mut status: u32 = KEY_CREDENTIAL_ATTESTATION_UNKNOWN_ERROR;
    // SAFETY: reads `IKeyCredentialAttestationResult::Status`.
    let hr = unsafe { (res.vtbl::<IKeyCredentialAttestationResultVtbl>().get_status)(res.as_ptr(), &raw mut status) };
    if hr < 0 {
        KEY_CREDENTIAL_ATTESTATION_UNKNOWN_ERROR
    } else {
        status
    }
}

fn sign_challenge(cred: &ComPtr, challenge: &[u8]) -> Result<WipeVec, (u8, String)> {
    let anchor = resolve_parent_hwnd()?;
    let data_buf = make_ibuffer(challenge)?;
    let mut raw_op: *mut c_void = null_mut();

    // Try Win11 `IKeyCredentialWithWindow::RequestSignForWindowAsync` first,
    // falling back on `E_NOINTERFACE` to classic `RequestSignAsync`.
    let win_hr = match cred.query_interface(&IID_KEY_CREDENTIAL_WITH_WINDOW) {
        Ok(with_win) => {
            // SAFETY: calls `RequestSignForWindowAsync` with verified WindowId.
            unsafe {
                (with_win.vtbl::<IKeyCredentialWithWindowVtbl>().request_sign_for_window_async)(
                    with_win.as_ptr(),
                    WindowId {
                        value: anchor.hwnd as usize as u64,
                    },
                    data_buf.as_ptr(),
                    &raw mut raw_op,
                )
            }
        }
        Err(hr) => hr,
    };
    let hr = if win_hr == E_NOINTERFACE || (win_hr < 0 && raw_op.is_null()) {
        // SAFETY: fallback to classic `IKeyCredential::RequestSignAsync`.
        unsafe {
            (cred.vtbl::<IKeyCredentialVtbl>().request_sign_async)(
                cred.as_ptr(),
                data_buf.as_ptr(),
                &raw mut raw_op,
            )
        }
    } else {
        win_hr
    };
    if hr < 0 {
        return Err((ST_FAILED, format!("RequestSignAsync 0x{:08x}", hr as u32)));
    }
    let op = ComPtr::new(raw_op)?;
    let raw_res = await_op::<*mut c_void>(&op, IID_HANDLER_OPERATION, null_mut())?;
    let res = ComPtr::new(raw_res)?;
    let mut status: i32 = 1;
    // SAFETY: reads `IKeyCredentialOperationResult::Status`.
    let hr = unsafe { (res.vtbl::<IKeyCredentialOperationResultVtbl>().get_status)(res.as_ptr(), &raw mut status) };
    if hr < 0 {
        return Err((ST_FAILED, format!("OperationResult::Status 0x{:08x}", hr as u32)));
    }
    if status != KEY_CREDENTIAL_STATUS_SUCCESS {
        return Err(map_kcm_status(status));
    }
    let mut raw_sig: *mut c_void = null_mut();
    // SAFETY: reads signature `IBuffer`.
    let hr = unsafe { (res.vtbl::<IKeyCredentialOperationResultVtbl>().get_result)(res.as_ptr(), &raw mut raw_sig) };
    if hr < 0 {
        return Err((ST_FAILED, format!("OperationResult::Result 0x{:08x}", hr as u32)));
    }
    let sig_buf = ComPtr::new(raw_sig)?;
    read_ibuffer(&sig_buf)
}

fn open_credential(statics: &ComPtr, name: &str) -> Result<ComPtr, (u8, String)> {
    let hname = HString::from_str(name)?;
    let mut raw_op: *mut c_void = null_mut();
    // SAFETY: non-interactive `KeyCredentialManager::OpenAsync`.
    let hr = unsafe {
        (statics.vtbl::<IKeyCredentialManagerStaticsVtbl>().open_async)(
            statics.as_ptr(),
            hname.as_raw(),
            &raw mut raw_op,
        )
    };
    if hr < 0 {
        return Err((ST_FAILED, format!("OpenAsync 0x{:08x}", hr as u32)));
    }
    let op = ComPtr::new(raw_op)?;
    let raw_res = await_op::<*mut c_void>(&op, IID_HANDLER_RETRIEVAL, null_mut())?;
    let res = ComPtr::new(raw_res)?;
    let mut status: i32 = 1;
    // SAFETY: reads retrieval status.
    let hr = unsafe { (res.vtbl::<IKeyCredentialRetrievalResultVtbl>().get_status)(res.as_ptr(), &raw mut status) };
    if hr < 0 {
        return Err((ST_FAILED, format!("OpenAsync Status 0x{:08x}", hr as u32)));
    }
    if status != KEY_CREDENTIAL_STATUS_SUCCESS {
        return Err(map_kcm_status(status));
    }
    let mut raw_cred: *mut c_void = null_mut();
    // SAFETY: reads `IKeyCredential`.
    let hr = unsafe { (res.vtbl::<IKeyCredentialRetrievalResultVtbl>().get_credential)(res.as_ptr(), &raw mut raw_cred) };
    if hr < 0 {
        return Err((ST_FAILED, format!("get_Credential 0x{:08x}", hr as u32)));
    }
    ComPtr::new(raw_cred)
}

pub(super) fn handle(req: Request) -> Result<WipeVec, (u8, String)> {
    // SAFETY: initialize WinRT on STA.
    let hr = unsafe { RoInitialize(RO_INIT_SINGLETHREADED) };
    if hr != S_OK && hr != S_FALSE {
        return Err((ST_UNAVAILABLE, format!("RoInitialize failed (0x{:08x})", hr as u32)));
    }
    let _ro = RoGuard;

    let statics = get_manager_statics()?;
    match req {
        Request::Status => {
            let mut raw_op: *mut c_void = null_mut();
            // SAFETY: calls `KeyCredentialManager::IsSupportedAsync`.
            let hr = unsafe {
                (statics.vtbl::<IKeyCredentialManagerStaticsVtbl>().is_supported_async)(
                    statics.as_ptr(),
                    &raw mut raw_op,
                )
            };
            if hr < 0 {
                return Err((ST_UNAVAILABLE, format!("IsSupportedAsync 0x{:08x}", hr as u32)));
            }
            let op = ComPtr::new(raw_op)?;
            let supported = await_op::<u8>(&op, IID_HANDLER_BOOL, 0)?;
            Ok(WipeVec(vec![u8::from(supported != 0)]))
        }
        Request::Create { name, challenge } => {
            let anchor = resolve_parent_hwnd()?;
            let hname = HString::from_str(&name)?;
            let mut raw_op: *mut c_void = null_mut();

            // Classic deterministic RSA-2048 overload only (NO 24H2 CacheConfiguration).
            // Try `IKeyCredentialManagerCreateWithWindowStatics` first, falling back on `E_NOINTERFACE`.
            let win_hr = match statics.query_interface(&IID_KEY_CREDENTIAL_MANAGER_CREATE_WITH_WINDOW_STATICS) {
                Ok(with_win) => {
                    // SAFETY: calls `RequestCreateForWindowAsync`.
                    unsafe {
                        (with_win
                            .vtbl::<IKeyCredentialManagerCreateWithWindowStaticsVtbl>()
                            .request_create_for_window_async)(
                            with_win.as_ptr(),
                            WindowId {
                                value: anchor.hwnd as usize as u64,
                            },
                            hname.as_raw(),
                            KEY_CREDENTIAL_CREATION_REPLACE_EXISTING,
                            &raw mut raw_op,
                        )
                    }
                }
                Err(hr) => hr,
            };
            let hr = if win_hr == E_NOINTERFACE || (win_hr < 0 && raw_op.is_null()) {
                // SAFETY: fallback to classic `RequestCreateAsync`.
                unsafe {
                    (statics.vtbl::<IKeyCredentialManagerStaticsVtbl>().request_create_async)(
                        statics.as_ptr(),
                        hname.as_raw(),
                        KEY_CREDENTIAL_CREATION_REPLACE_EXISTING,
                        &raw mut raw_op,
                    )
                }
            } else {
                win_hr
            };
            if hr < 0 {
                return Err((ST_FAILED, format!("RequestCreateAsync 0x{:08x}", hr as u32)));
            }
            let op = ComPtr::new(raw_op)?;
            let raw_res = await_op::<*mut c_void>(&op, IID_HANDLER_RETRIEVAL, null_mut())?;
            let res = ComPtr::new(raw_res)?;
            let mut status: i32 = 1;
            // SAFETY: reads retrieval status.
            let hr = unsafe { (res.vtbl::<IKeyCredentialRetrievalResultVtbl>().get_status)(res.as_ptr(), &raw mut status) };
            if hr < 0 {
                return Err((ST_FAILED, format!("Create Status 0x{:08x}", hr as u32)));
            }
            if status != KEY_CREDENTIAL_STATUS_SUCCESS {
                return Err(map_kcm_status(status));
            }
            let mut raw_cred: *mut c_void = null_mut();
            // SAFETY: reads `IKeyCredential`.
            let hr = unsafe { (res.vtbl::<IKeyCredentialRetrievalResultVtbl>().get_credential)(res.as_ptr(), &raw mut raw_cred) };
            if hr < 0 {
                return Err((ST_FAILED, format!("get_Credential 0x{:08x}", hr as u32)));
            }
            let cred = ComPtr::new(raw_cred)?;
            let spki = retrieve_pubkey(&cred)?;
            let att_status = get_attestation_status(&cred);
            let sig = sign_challenge(&cred, &challenge.0)?;

            let mut body = WipeVec(Vec::with_capacity(4 + 4 + spki.0.len() + 4 + sig.0.len()));
            body.0.extend_from_slice(&att_status.to_le_bytes());
            body.0.extend_from_slice(&(spki.0.len() as u32).to_le_bytes());
            body.0.extend_from_slice(&spki.0);
            body.0.extend_from_slice(&(sig.0.len() as u32).to_le_bytes());
            body.0.extend_from_slice(&sig.0);
            Ok(body)
        }
        Request::OpenPubkey { name } => {
            let cred = open_credential(&statics, &name)?;
            let spki = retrieve_pubkey(&cred)?;
            let att_status = get_attestation_status(&cred);
            let mut body = WipeVec(Vec::with_capacity(4 + 4 + spki.0.len()));
            body.0.extend_from_slice(&att_status.to_le_bytes());
            body.0.extend_from_slice(&(spki.0.len() as u32).to_le_bytes());
            body.0.extend_from_slice(&spki.0);
            Ok(body)
        }
        Request::Sign { name, challenge } => {
            let cred = open_credential(&statics, &name)?;
            let spki = retrieve_pubkey(&cred)?;
            let sig = sign_challenge(&cred, &challenge.0)?;
            let mut body = WipeVec(Vec::with_capacity(4 + spki.0.len() + 4 + sig.0.len()));
            body.0.extend_from_slice(&(spki.0.len() as u32).to_le_bytes());
            body.0.extend_from_slice(&spki.0);
            body.0.extend_from_slice(&(sig.0.len() as u32).to_le_bytes());
            body.0.extend_from_slice(&sig.0);
            Ok(body)
        }
        Request::Delete { name } => {
            let hname = HString::from_str(&name)?;
            let mut raw_act: *mut c_void = null_mut();
            // SAFETY: calls `KeyCredentialManager::DeleteAsync`.
            let hr = unsafe {
                (statics.vtbl::<IKeyCredentialManagerStaticsVtbl>().delete_async)(
                    statics.as_ptr(),
                    hname.as_raw(),
                    &raw mut raw_act,
                )
            };
            if hr < 0 {
                return Err((ST_FAILED, format!("DeleteAsync 0x{:08x}", hr as u32)));
            }
            let act = ComPtr::new(raw_act)?;
            await_action(&act)?;
            Ok(WipeVec(Vec::new()))
        }
    }
}
