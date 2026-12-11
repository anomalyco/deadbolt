//! Windows SID, protected DACL (`SE_DACL_PROTECTED`), and `SECURITY_ATTRIBUTES`
//! builders shared by `fs`, `mem`, and `net`.

#![expect(
    unsafe_code,
    reason = "Windows SID, TokenUser, TokenIntegrityLevel, SetEntriesInAclW and SecurityDescriptor FFI calls"
)]

use std::ffi::c_void;
use std::io;
use std::ptr;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, GENERIC_ALL, GetLastError, HANDLE,
    LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ACCESS_MODE, DENY_ACCESS, EXPLICIT_ACCESS_W, GetSecurityInfo, NO_MULTIPLE_TRUSTEE,
    SE_FILE_OBJECT, SET_ACCESS, SetEntriesInAclW, TRUSTEE_IS_SID, TRUSTEE_IS_USER,
    TRUSTEE_IS_WELL_KNOWN_GROUP, TRUSTEE_TYPE, TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_FLAGS, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
    CopySid, CreateWellKnownSid, DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetAclInformation,
    GetLengthSid, GetSecurityDescriptorControl, GetSidSubAuthority, GetSidSubAuthorityCount,
    GetTokenInformation, InitializeSecurityDescriptor, IsValidSid, NO_INHERITANCE,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED, SECURITY_ATTRIBUTES,
    SECURITY_DESCRIPTOR, SECURITY_DESCRIPTOR_CONTROL, SECURITY_MAX_SID_SIZE,
    SUB_CONTAINERS_AND_OBJECTS_INHERIT, SetSecurityDescriptorControl, SetSecurityDescriptorDacl,
    TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TOKEN_USER, TokenImpersonationLevel, TokenIntegrityLevel,
    TokenUser, WELL_KNOWN_SID_TYPE, WinBuiltinAdministratorsSid, WinLocalSystemSid, WinNetworkSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ALL_ACCESS, FILE_GENERIC_READ, FILE_GENERIC_WRITE, SYNCHRONIZE,
};
use windows_sys::Win32::System::Registry::KEY_ALL_ACCESS;
use windows_sys::Win32::System::SystemServices::{
    ACCESS_ALLOWED_ACE_TYPE, SECURITY_DESCRIPTOR_REVISION,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// RAII wrapper for a `HANDLE` closed via `CloseHandle`.
struct TokenHandle(HANDLE);

impl Drop for TokenHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is an owned token handle opened by `OpenProcessToken`.
            let _closed: i32 = unsafe { CloseHandle(self.0) };
        }
    }
}

/// Owned, validated binary Windows SID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OwnedSid(Vec<u8>);

impl OwnedSid {
    /// Copies and validates a raw `PSID` into an owned buffer.
    pub(crate) fn from_raw(raw: PSID) -> io::Result<Self> {
        if raw.is_null() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "null SID"));
        }
        // SAFETY: `raw` is checked non-null; `IsValidSid` validates its header.
        if unsafe { IsValidSid(raw) } == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid SID"));
        }
        // SAFETY: `raw` was just validated by `IsValidSid`.
        let len = unsafe { GetLengthSid(raw) };
        let len_usize = usize::try_from(len)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SID length overflow"))?;
        if len_usize == 0 || len > SECURITY_MAX_SID_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SID length out of bounds",
            ));
        }
        let mut buf = vec![0u8; len_usize];
        // SAFETY: `buf` is writable for `len` bytes and `raw` is a valid SID of
        // `len` bytes.
        let ok = unsafe { CopySid(len, buf.as_mut_ptr().cast::<c_void>(), raw) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(buf))
    }

    /// Reads the `TokenUser` SID from an open access token handle.
    pub(crate) fn from_token(token: HANDLE) -> io::Result<Self> {
        let buf = query_token_buffer(token, TokenUser, size_of::<TOKEN_USER>())?;
        // SAFETY: `buf` holds a valid `TOKEN_USER` populated by
        // `GetTokenInformation`, aligned to `usize`.
        let token_user = unsafe { ptr::read(buf.as_ptr().cast::<TOKEN_USER>()) };
        Self::from_raw(token_user.User.Sid)
    }

    /// Reads the current process's `TokenUser` SID.
    pub(crate) fn current_user() -> io::Result<Self> {
        // SAFETY: `GetCurrentProcess` returns the pseudo-handle for this process.
        let process = unsafe { GetCurrentProcess() };
        let mut raw_token: HANDLE = ptr::null_mut();
        // SAFETY: `raw_token` is a valid out-parameter for `OpenProcessToken`.
        let ok = unsafe { OpenProcessToken(process, TOKEN_QUERY, &raw mut raw_token) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = TokenHandle(raw_token);
        Self::from_token(token.0)
    }

    /// Creates a well-known Windows SID (e.g. LocalSystem, Administrators,
    /// Creator Owner Rights, Network).
    pub(crate) fn well_known(kind: WELL_KNOWN_SID_TYPE) -> io::Result<Self> {
        let mut size = SECURITY_MAX_SID_SIZE;
        let mut buf = vec![0u8; size as usize];
        // SAFETY: `buf` is writable for `size` bytes (`SECURITY_MAX_SID_SIZE`).
        let ok = unsafe {
            CreateWellKnownSid(
                kind,
                ptr::null_mut(),
                buf.as_mut_ptr().cast::<c_void>(),
                &raw mut size,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        buf.truncate(size as usize);
        Ok(Self(buf))
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub(crate) fn as_psid(&self) -> PSID {
        self.0.as_ptr().cast_mut().cast::<c_void>()
    }

    pub(crate) fn equals_raw(&self, other: PSID) -> bool {
        if other.is_null() {
            return false;
        }
        // SAFETY: `other` is checked non-null; verify validity before `EqualSid`.
        if unsafe { IsValidSid(other) } == 0 {
            return false;
        }
        // SAFETY: both `self.as_psid()` and `other` are valid SIDs.
        unsafe { EqualSid(self.as_psid(), other) != 0 }
    }
}

fn query_token_buffer(token: HANDLE, class: i32, min_bytes: usize) -> io::Result<Vec<usize>> {
    let mut needed: u32 = 0;
    // SAFETY: passing null buffer and 0 length queries the required buffer
    // size into `needed`.
    let first = unsafe { GetTokenInformation(token, class, ptr::null_mut(), 0, &raw mut needed) };
    if first == 0 {
        // SAFETY: `GetLastError` reads this thread's last error slot.
        let err = unsafe { GetLastError() };
        if err != ERROR_INSUFFICIENT_BUFFER {
            return Err(io::Error::from_raw_os_error(err as i32));
        }
    }
    let needed_usize = usize::try_from(needed)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "token length overflow"))?;
    if needed_usize < min_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "token buffer smaller than expected struct",
        ));
    }
    let words = needed_usize.div_ceil(size_of::<usize>());
    let mut buf = vec![0usize; words];
    let buf_bytes = u32::try_from(words * size_of::<usize>())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "token buffer overflow"))?;
    // SAFETY: `buf` is aligned to `usize` and writable for `buf_bytes` bytes.
    let ok = unsafe {
        GetTokenInformation(
            token,
            class,
            buf.as_mut_ptr().cast::<c_void>(),
            buf_bytes,
            &raw mut needed,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(buf)
}

/// Reads the mandatory integrity level RID from `token` (`TokenIntegrityLevel`,
/// e.g. `SECURITY_MANDATORY_MEDIUM_RID == 8192`).
pub(crate) fn token_integrity_rid(token: HANDLE) -> io::Result<u32> {
    let buf = query_token_buffer(
        token,
        TokenIntegrityLevel,
        size_of::<TOKEN_MANDATORY_LABEL>(),
    )?;
    // SAFETY: `buf` holds a valid `TOKEN_MANDATORY_LABEL` aligned to `usize`.
    let label = unsafe { ptr::read(buf.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()) };
    let sid = label.Label.Sid;
    if sid.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "null integrity SID",
        ));
    }
    // SAFETY: `sid` is checked non-null; validate before reading sub-authorities.
    if unsafe { IsValidSid(sid) } == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid integrity SID",
        ));
    }
    // SAFETY: `sid` was validated by `IsValidSid`.
    let count_ptr = unsafe { GetSidSubAuthorityCount(sid) };
    if count_ptr.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing SID sub-authority count",
        ));
    }
    // SAFETY: `count_ptr` is non-null and points inside `sid` in `buf`.
    let count = unsafe { *count_ptr };
    if count == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty integrity SID sub-authorities",
        ));
    }
    let last_index = u32::from(count - 1);
    // SAFETY: `last_index < count` and `sid` is valid inside `buf`.
    let rid_ptr = unsafe { GetSidSubAuthority(sid, last_index) };
    if rid_ptr.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "null integrity RID pointer",
        ));
    }
    // SAFETY: `rid_ptr` is non-null and points to the final `u32` sub-authority.
    Ok(unsafe { *rid_ptr })
}

/// Reads the impersonation level (`SECURITY_IMPERSONATION_LEVEL`) of an
/// impersonation access token handle (`TokenImpersonationLevel`).
pub(crate) fn token_impersonation_level(token: HANDLE) -> io::Result<u32> {
    let mut level: u32 = 0;
    let mut returned: u32 = 0;
    let len = u32::try_from(size_of::<u32>()).map_err(|_| io::Error::other("u32 size overflow"))?;
    // SAFETY: `token` is a live impersonation token opened with `TOKEN_QUERY`
    // and `level` is a writable 4-byte `SECURITY_IMPERSONATION_LEVEL`.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenImpersonationLevel,
            (&raw mut level).cast::<c_void>(),
            len,
            &raw mut returned,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(level)
}

/// Returns the current process `TokenUser` SID in raw binary form.
pub fn current_user_sid_bytes() -> io::Result<Vec<u8>> {
    Ok(OwnedSid::current_user()?.as_bytes().to_vec())
}

/// RAII wrapper around an `*mut ACL` allocated by `SetEntriesInAclW` and freed
/// with `LocalFree`.
pub(crate) struct OwnedAcl(*mut ACL);

impl OwnedAcl {
    pub(crate) fn as_ptr(&self) -> *const ACL {
        self.0.cast_const()
    }

    pub(crate) fn as_mut_ptr(&mut self) -> *mut ACL {
        self.0
    }
}

impl Drop for OwnedAcl {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by `SetEntriesInAclW` and must be
            // released once via `LocalFree`.
            let _rem = unsafe { LocalFree(self.0.cast::<c_void>()) };
        }
    }
}

/// Builds an `EXPLICIT_ACCESS_W` entry targeting `sid`. The returned entry
/// borrows `sid`'s buffer and must not outlive `sid`.
pub(crate) fn sid_access(
    sid: &OwnedSid,
    permissions: u32,
    mode: ACCESS_MODE,
    inheritance: ACE_FLAGS,
    trustee_type: TRUSTEE_TYPE,
) -> EXPLICIT_ACCESS_W {
    EXPLICIT_ACCESS_W {
        grfAccessPermissions: permissions,
        grfAccessMode: mode,
        grfInheritance: inheritance,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: ptr::null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: trustee_type,
            ptstrName: sid.as_psid().cast::<u16>(),
        },
    }
}

/// Builds a fresh ACL containing only `entries` (no inherited/old entries).
pub(crate) fn build_acl(entries: &[EXPLICIT_ACCESS_W]) -> io::Result<OwnedAcl> {
    let count = u32::try_from(entries.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "too many ACL entries"))?;
    let mut raw_acl: *mut ACL = ptr::null_mut();
    // SAFETY: `entries` is valid for `count` items, `oldacl` is null to start a
    // fresh DACL, and `raw_acl` receives the allocated `ACL`. `SetEntriesInAclW`
    // returns a `WIN32_ERROR` directly.
    let status =
        unsafe { SetEntriesInAclW(count, entries.as_ptr(), ptr::null(), &raw mut raw_acl) };
    if status != ERROR_SUCCESS || raw_acl.is_null() {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    Ok(OwnedAcl(raw_acl))
}

/// Builds a protected NTFS DACL granting `FILE_ALL_ACCESS` only to the current
/// `TokenUser`, `LocalSystem`, and `Administrators`, stripping `Users`,
/// `Authenticated Users`, and `Everyone`.
pub(crate) fn build_private_file_dacl(inherit: bool) -> io::Result<OwnedAcl> {
    let user = OwnedSid::current_user()?;
    let system = OwnedSid::well_known(WinLocalSystemSid)?;
    let admins = OwnedSid::well_known(WinBuiltinAdministratorsSid)?;
    let inheritance = if inherit {
        SUB_CONTAINERS_AND_OBJECTS_INHERIT
    } else {
        NO_INHERITANCE
    };
    let entries = [
        sid_access(
            &user,
            FILE_ALL_ACCESS,
            SET_ACCESS,
            inheritance,
            TRUSTEE_IS_USER,
        ),
        sid_access(
            &system,
            FILE_ALL_ACCESS,
            SET_ACCESS,
            inheritance,
            TRUSTEE_IS_WELL_KNOWN_GROUP,
        ),
        sid_access(
            &admins,
            FILE_ALL_ACCESS,
            SET_ACCESS,
            inheritance,
            TRUSTEE_IS_WELL_KNOWN_GROUP,
        ),
    ];
    build_acl(&entries)
}

/// Builds a protected Named Pipe DACL with:
/// 1. Explicit `ACCESS_DENIED_ACE` for `NETWORK` (`S-1-5-2`) on `GENERIC_ALL`
///    (blocking SMB network-logon tokens even without `PIPE_REJECT_REMOTE_CLIENTS`).
/// 2. Explicit allow ACE granting ONLY the current `TokenUser`
///    `FILE_GENERIC_READ | FILE_GENERIC_WRITE | SYNCHRONIZE` (excluding
///    `Everyone`, `Users`, `Authenticated Users`, and `ANONYMOUS LOGON`, while
///    allowing the same-user daemon to create subsequent listening instances).
pub(crate) fn build_named_pipe_dacl() -> io::Result<OwnedAcl> {
    let network = OwnedSid::well_known(WinNetworkSid)?;
    let user = OwnedSid::current_user()?;
    let access = FILE_GENERIC_READ | FILE_GENERIC_WRITE | SYNCHRONIZE;
    let entries = [
        sid_access(
            &network,
            GENERIC_ALL,
            DENY_ACCESS,
            NO_INHERITANCE,
            TRUSTEE_IS_WELL_KNOWN_GROUP,
        ),
        sid_access(&user, access, SET_ACCESS, NO_INHERITANCE, TRUSTEE_IS_USER),
    ];
    build_acl(&entries)
}

/// Owned Windows `SECURITY_DESCRIPTOR` with `SE_DACL_PROTECTED` and its
/// backing `ACL`, ready to hand to `CreateFileW`, `CreateDirectoryW`, or
/// `CreateNamedPipeW` via [`Self::security_attributes_mut_ptr`].
pub struct SecurityDescriptor {
    sd: Box<SECURITY_DESCRIPTOR>,
    _acl: OwnedAcl,
    attrs: SECURITY_ATTRIBUTES,
}

impl SecurityDescriptor {
    pub(crate) fn from_acl(acl: OwnedAcl) -> io::Result<Self> {
        // SAFETY: `SECURITY_DESCRIPTOR` is plain C POD; zero-init before
        // `InitializeSecurityDescriptor`.
        let mut sd = Box::new(unsafe { std::mem::zeroed::<SECURITY_DESCRIPTOR>() });
        let sd_ptr = (&raw mut *sd).cast::<c_void>();
        // SAFETY: `sd_ptr` points to a valid writable `SECURITY_DESCRIPTOR`.
        if unsafe { InitializeSecurityDescriptor(sd_ptr, SECURITY_DESCRIPTOR_REVISION) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `sd_ptr` is initialized and `acl` stays owned inside `Self`
        // for the full lifetime of `sd`.
        if unsafe { SetSecurityDescriptorDacl(sd_ptr, 1, acl.as_ptr(), 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `sd_ptr` is initialized; `SE_DACL_PROTECTED` blocks
        // inherited ACEs (`Users`, `Authenticated Users`, `Everyone`).
        if unsafe { SetSecurityDescriptorControl(sd_ptr, SE_DACL_PROTECTED, SE_DACL_PROTECTED) }
            == 0
        {
            return Err(io::Error::last_os_error());
        }
        let attrs_len = u32::try_from(size_of::<SECURITY_ATTRIBUTES>())
            .map_err(|_| io::Error::other("SECURITY_ATTRIBUTES size overflow"))?;
        // `lpSecurityDescriptor` is re-derived on demand from `&mut *self.sd`
        // so pointer provenance stays valid after moves of `Self`.
        let attrs = SECURITY_ATTRIBUTES {
            nLength: attrs_len,
            lpSecurityDescriptor: ptr::null_mut(),
            bInheritHandle: 0,
        };
        Ok(Self {
            sd,
            _acl: acl,
            attrs,
        })
    }

    /// Protected DACL for a private directory (inheritable by child objects):
    /// `TokenUser`, `LocalSystem`, `Administrators` only.
    pub fn private_dir() -> io::Result<Self> {
        Self::from_acl(build_private_file_dacl(true)?)
    }

    /// Protected DACL for a private file (no inheritance flags):
    /// `TokenUser`, `LocalSystem`, `Administrators` only.
    pub fn private_file() -> io::Result<Self> {
        Self::from_acl(build_private_file_dacl(false)?)
    }

    /// Protected DACL for a private Named Pipe: explicit `DENY` for `NETWORK`
    /// (`S-1-5-2`) before allowing ONLY the current `TokenUser`
    /// `FILE_GENERIC_READ | FILE_GENERIC_WRITE | SYNCHRONIZE`.
    pub fn named_pipe() -> io::Result<Self> {
        Self::from_acl(build_named_pipe_dacl()?)
    }

    /// Protected DACL for a per-user volatile registry key: explicit `DENY`
    /// for `NETWORK` (`S-1-5-2`) before allowing ONLY the current `TokenUser`
    /// `KEY_ALL_ACCESS` under `SE_DACL_PROTECTED`.
    pub fn registry_user_only() -> io::Result<Self> {
        let network = OwnedSid::well_known(WinNetworkSid)?;
        let user = OwnedSid::current_user()?;
        let entries = [
            sid_access(
                &network,
                GENERIC_ALL,
                DENY_ACCESS,
                NO_INHERITANCE,
                TRUSTEE_IS_WELL_KNOWN_GROUP,
            ),
            sid_access(
                &user,
                KEY_ALL_ACCESS,
                SET_ACCESS,
                NO_INHERITANCE,
                TRUSTEE_IS_USER,
            ),
        ];
        Self::from_acl(build_acl(&entries)?)
    }

    /// Re-derives `lpSecurityDescriptor` with fresh provenance and returns a
    /// pointer to the internal `SECURITY_ATTRIBUTES`, valid while `&mut self`
    /// is borrowed. Suitable for Win32 creation APIs and
    /// `tokio::net::windows::named_pipe::ServerOptions::create_with_security_attributes_raw`.
    pub fn security_attributes_mut_ptr(&mut self) -> *mut c_void {
        self.attrs.lpSecurityDescriptor = (&raw mut *self.sd).cast::<c_void>();
        (&raw mut self.attrs).cast::<c_void>()
    }

    pub(crate) fn as_security_attributes(&mut self) -> &SECURITY_ATTRIBUTES {
        self.attrs.lpSecurityDescriptor = (&raw mut *self.sd).cast::<c_void>();
        &self.attrs
    }

    #[cfg(test)]
    pub(crate) fn dacl_ptr(&self) -> *const ACL {
        self._acl.as_ptr()
    }
}

/// Protected Named Pipe security descriptor with an explicit `NETWORK`
/// (`S-1-5-2`) deny ACE ahead of allowing ONLY the current `TokenUser`
/// `FILE_GENERIC_READ | FILE_GENERIC_WRITE | SYNCHRONIZE` under
/// `SE_DACL_PROTECTED`.
pub fn named_pipe_dacl() -> io::Result<SecurityDescriptor> {
    SecurityDescriptor::named_pipe()
}

/// RAII guard for a `LocalAlloc`-allocated security descriptor from
/// `GetSecurityInfo`.
pub(crate) struct LocalSecurityDescriptor(pub(crate) PSECURITY_DESCRIPTOR);

impl Drop for LocalSecurityDescriptor {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by `GetSecurityInfo` and must be
            // released via `LocalFree`.
            let _rem = unsafe { LocalFree(self.0) };
        }
    }
}

/// Verifies on `handle` that its owner is `TokenUser`, `Administrators`, or
/// `LocalSystem`, failing closed with `PermissionDenied` otherwise.
pub(crate) fn verify_owner_trusted(handle: HANDLE) -> io::Result<()> {
    let mut owner_sid: PSID = ptr::null_mut();
    let mut sd_ptr: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `handle` is open with `READ_CONTROL`; `owner_sid` and `sd_ptr`
    // are valid out-parameters. `GetSecurityInfo` returns a `WIN32_ERROR`.
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &raw mut owner_sid,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &raw mut sd_ptr,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let _sd_guard = LocalSecurityDescriptor(sd_ptr);

    let user = OwnedSid::current_user()?;
    let admins = OwnedSid::well_known(WinBuiltinAdministratorsSid)?;
    let system = OwnedSid::well_known(WinLocalSystemSid)?;
    if !(user.equals_raw(owner_sid) || admins.equals_raw(owner_sid) || system.equals_raw(owner_sid))
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "object owner is not current user, Administrators, or SYSTEM",
        ));
    }
    Ok(())
}

/// Returns whether `handle` (opened with `READ_CONTROL`) carries
/// `SE_DACL_PROTECTED` and grants access ONLY to
/// `{TokenUser, LocalSystem, Administrators}`.
pub(crate) fn handle_has_protected_private_dacl(handle: HANDLE) -> io::Result<bool> {
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `handle` is open with `READ_CONTROL`; `dacl` and `sd` are out-params.
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &raw mut dacl,
            ptr::null_mut(),
            &raw mut sd,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let _sd_guard = LocalSecurityDescriptor(sd);

    let mut control: SECURITY_DESCRIPTOR_CONTROL = 0;
    let mut rev: u32 = 0;
    // SAFETY: `sd` is valid until `_sd_guard` drops.
    if unsafe { GetSecurityDescriptorControl(sd, &raw mut control, &raw mut rev) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if (control & SE_DACL_PROTECTED) == 0 || dacl.is_null() {
        return Ok(false);
    }

    let mut size_info = ACL_SIZE_INFORMATION::default();
    let size_len = u32::try_from(size_of::<ACL_SIZE_INFORMATION>())
        .map_err(|_| io::Error::other("ACL_SIZE_INFORMATION size overflow"))?;
    // SAFETY: `dacl` points inside `sd` and `size_info` is writable.
    if unsafe {
        GetAclInformation(
            dacl.cast_const(),
            (&raw mut size_info).cast::<c_void>(),
            size_len,
            AclSizeInformation,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if size_info.AceCount == 0 {
        return Ok(false);
    }

    let user = OwnedSid::current_user()?;
    let admins = OwnedSid::well_known(WinBuiltinAdministratorsSid)?;
    let system = OwnedSid::well_known(WinLocalSystemSid)?;
    for idx in 0..size_info.AceCount {
        let mut ace_ptr: *mut c_void = ptr::null_mut();
        // SAFETY: `idx < size_info.AceCount` and `dacl` is live.
        if unsafe { GetAce(dacl.cast_const(), idx, &raw mut ace_ptr) } == 0 || ace_ptr.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `ace_ptr` points to a valid `ACE_HEADER` inside `dacl`.
        let hdr = unsafe { ptr::read_unaligned(ace_ptr.cast::<ACE_HEADER>()) };
        if u32::from(hdr.AceType) != ACCESS_ALLOWED_ACE_TYPE {
            return Ok(false);
        }
        let sid_ptr = ace_ptr
            .cast::<u8>()
            .wrapping_add(std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart))
            .cast::<c_void>();
        if !(user.equals_raw(sid_ptr) || admins.equals_raw(sid_ptr) || system.equals_raw(sid_ptr)) {
            return Ok(false);
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACCESS_DENIED_ACE, ACE_HEADER, ACL_SIZE_INFORMATION,
        AclSizeInformation, GetAce, GetAclInformation,
    };
    use windows_sys::Win32::System::SystemServices::{
        ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE,
    };

    use super::*;

    #[test]
    fn named_pipe_dacl_denies_network_sid_before_allowing_current_user() {
        let sd = named_pipe_dacl().unwrap();
        let dacl = sd.dacl_ptr();

        let mut size_info = ACL_SIZE_INFORMATION::default();
        let size_len = u32::try_from(size_of::<ACL_SIZE_INFORMATION>()).unwrap();
        // SAFETY: `dacl` is a live ACL owned by `sd` and `size_info` is writable.
        let got_info = unsafe {
            GetAclInformation(
                dacl,
                (&raw mut size_info).cast::<c_void>(),
                size_len,
                AclSizeInformation,
            )
        };
        assert_ne!(got_info, 0);
        assert_eq!(
            size_info.AceCount, 2,
            "expected exactly DENY NETWORK + ALLOW USER"
        );

        let network_sid = OwnedSid::well_known(WinNetworkSid).unwrap();
        let user_sid = OwnedSid::current_user().unwrap();

        // ACE 0: explicit ACCESS_DENIED_ACE for S-1-5-2 (NETWORK).
        let mut ace0_ptr: *mut c_void = ptr::null_mut();
        // SAFETY: index 0 < AceCount.
        assert_ne!(unsafe { GetAce(dacl, 0, &raw mut ace0_ptr) }, 0);
        // SAFETY: `ace0_ptr` points to a valid `ACE_HEADER` inside `dacl`.
        let hdr0 = unsafe { ptr::read_unaligned(ace0_ptr.cast::<ACE_HEADER>()) };
        assert_eq!(u32::from(hdr0.AceType), ACCESS_DENIED_ACE_TYPE);
        let deny_sid_ptr = ace0_ptr
            .cast::<u8>()
            .wrapping_add(std::mem::offset_of!(ACCESS_DENIED_ACE, SidStart))
            .cast::<c_void>();
        assert!(
            network_sid.equals_raw(deny_sid_ptr),
            "ACE 0 must deny WinNetworkSid (S-1-5-2)"
        );

        // ACE 1: explicit ACCESS_ALLOWED_ACE for current TokenUser.
        let mut ace1_ptr: *mut c_void = ptr::null_mut();
        // SAFETY: index 1 < AceCount.
        assert_ne!(unsafe { GetAce(dacl, 1, &raw mut ace1_ptr) }, 0);
        // SAFETY: `ace1_ptr` points to a valid `ACE_HEADER` inside `dacl`.
        let hdr1 = unsafe { ptr::read_unaligned(ace1_ptr.cast::<ACE_HEADER>()) };
        assert_eq!(u32::from(hdr1.AceType), ACCESS_ALLOWED_ACE_TYPE);
        let allow_sid_ptr = ace1_ptr
            .cast::<u8>()
            .wrapping_add(std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart))
            .cast::<c_void>();
        assert!(
            user_sid.equals_raw(allow_sid_ptr),
            "ACE 1 must allow only current TokenUser"
        );
    }
}
