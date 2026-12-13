//! Windows 128-bit file identity (`FileIdInfo`), canonical Windows system
//! directory (`GetSystemWindowsDirectoryW`), and HKCU Registry string helpers
//! for Chromium Native Messaging Hosts.

#![expect(
    unsafe_code,
    reason = "Windows CreateFileW, GetFileInformationByHandleEx(FileIdInfo), GetSystemWindowsDirectoryW and HKCU Registry FFI calls"
)]

use std::ffi::{OsStr, OsString, c_void};
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr;

use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_INFO,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FileIdInfo,
    GetFileInformationByHandleEx, OPEN_EXISTING, SECURITY_ANONYMOUS, SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_CREATE_SUB_KEY, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_BINARY,
    REG_OPTION_NON_VOLATILE, REG_OPTION_VOLATILE, REG_SZ, RRF_RT_REG_BINARY, RRF_RT_REG_SZ,
    RegCloseKey, RegCreateKeyExW, RegDeleteKeyW, RegGetValueW, RegOpenKeyExW, RegSetValueExW,
};
use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
use zeroize::Zeroizing;

use super::acl::SecurityDescriptor;
use super::windows::to_wide_nul;

const VOLATILE_PARENT_KEY: &str = "Software\\Anomaly\\Deadbolt";
const VOLATILE_SESSION_ROOT: &str = "Software\\Anomaly\\Deadbolt\\Session";
const VOLATILE_SECRET_VALUE: &str = "secret";

const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

/// 128-bit NTFS/ReFS file identity (`FILE_ID_INFO`: volume serial + 128-bit
/// object id), replacing Unix `(dev, ino)` without truncation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileId {
    pub volume_serial: u64,
    pub file_id: [u8; 16],
}

fn query_file_id(path: &Path, follow_reparse: bool) -> io::Result<FileId> {
    let wide = to_wide_nul(path.as_os_str())?;
    let mut flags = FILE_FLAG_BACKUP_SEMANTICS | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS;
    if !follow_reparse {
        flags |= FILE_FLAG_OPEN_REPARSE_POINT;
    }
    // SAFETY: `wide` is NUL-terminated UTF-16; requests attribute read only with
    // full sharing (`FILE_SHARE_DELETE` included so live updates never collide).
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            SHARE_ALL,
            ptr::null(),
            OPEN_EXISTING,
            flags,
            ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE || raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a newly opened valid OS handle owned solely by `handle`.
    let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut info = FILE_ID_INFO::default();
    let len = u32::try_from(size_of::<FILE_ID_INFO>())
        .map_err(|_| io::Error::other("FILE_ID_INFO size overflow"))?;
    // SAFETY: `handle` is open with `FILE_READ_ATTRIBUTES` and `info` is
    // writable for `len` bytes.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            handle.as_raw_handle(),
            FileIdInfo,
            (&raw mut info).cast::<c_void>(),
            len,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(FileId {
        volume_serial: info.VolumeSerialNumber,
        file_id: info.FileId.Identifier,
    })
}

/// Returns the 128-bit [`FileId`] of `path` (following symlinks/reparse points,
/// supporting both regular files and directories, opening with
/// `FILE_SHARE_DELETE`).
pub fn file_id(path: &Path) -> io::Result<FileId> {
    query_file_id(path, true)
}

/// Returns the 128-bit [`FileId`] of `path` without following a final reparse
/// point (`FILE_FLAG_OPEN_REPARSE_POINT`, opening with `FILE_SHARE_DELETE`).
pub fn file_id_no_follow(path: &Path) -> io::Result<FileId> {
    query_file_id(path, false)
}

/// Returns the authoritative Windows directory via `GetSystemWindowsDirectoryW`
/// (e.g. `C:\Windows`), never trusting caller environment variables such as
/// `SystemRoot` or `WINDIR`.
pub fn system_windows_dir() -> io::Result<PathBuf> {
    // SAFETY: passing null buffer and 0 length queries the required `u16`
    // buffer length including the terminating NUL.
    let needed = unsafe { GetSystemWindowsDirectoryW(ptr::null_mut(), 0) };
    if needed == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buf = vec![0u16; needed as usize];
    // SAFETY: `buf` is writable for `needed` UTF-16 code units.
    let written = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), needed) };
    if written == 0 || written >= needed {
        return Err(io::Error::last_os_error());
    }
    buf.truncate(written as usize);
    Ok(PathBuf::from(OsString::from_wide(&buf)))
}

struct OwnedRegKey(HKEY);

impl Drop for OwnedRegKey {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is an owned registry key handle from `RegCreateKeyExW`.
            let _status = unsafe { RegCloseKey(self.0) };
        }
    }
}

/// Creates or opens `HKCU\<subkey>` and writes `value` to its `(Default)`
/// `REG_SZ` value.
pub fn set_hkcu_default_string(subkey: &str, value: &str) -> io::Result<()> {
    let subkey_wide = to_wide_nul(OsStr::new(subkey))?;
    let value_wide = to_wide_nul(OsStr::new(value))?;
    let mut raw_key: HKEY = ptr::null_mut();
    // SAFETY: `subkey_wide` is NUL-terminated UTF-16; `raw_key` receives the
    // opened/created `HKEY`.
    let status = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            subkey_wide.as_ptr(),
            0,
            ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            ptr::null(),
            &raw mut raw_key,
            ptr::null_mut(),
        )
    };
    if status != ERROR_SUCCESS || raw_key.is_null() {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let key = OwnedRegKey(raw_key);
    let byte_len = u32::try_from(value_wide.len().saturating_mul(size_of::<u16>()))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "registry value too long"))?;
    // SAFETY: `key.0` is open with `KEY_SET_VALUE`, `value_wide` is a
    // NUL-terminated UTF-16 buffer of `byte_len` bytes, and null value name
    // targets the key's `(Default)` value.
    let set_status = unsafe {
        RegSetValueExW(
            key.0,
            ptr::null(),
            0,
            REG_SZ,
            value_wide.as_ptr().cast::<u8>(),
            byte_len,
        )
    };
    if set_status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(set_status as i32));
    }
    Ok(())
}

/// Deletes `HKCU\<subkey>`. Returns `Ok(true)` if the key existed and was
/// deleted, `Ok(false)` if it was already absent.
pub fn delete_hkcu_key(subkey: &str) -> io::Result<bool> {
    let subkey_wide = to_wide_nul(OsStr::new(subkey))?;
    // SAFETY: `subkey_wide` is NUL-terminated UTF-16.
    let status = unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, subkey_wide.as_ptr()) };
    if status == ERROR_SUCCESS {
        Ok(true)
    } else if status == ERROR_FILE_NOT_FOUND {
        Ok(false)
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}

/// Reads the `(Default)` `REG_SZ` string value of `HKCU\<subkey>`, returning
/// `Ok(None)` if the key or value does not exist.
pub fn read_hkcu_default_string(subkey: &str) -> io::Result<Option<String>> {
    let subkey_wide = to_wide_nul(OsStr::new(subkey))?;
    let mut bytes: u32 = 0;
    // SAFETY: passing null buffer queries the required byte size in `bytes`.
    let first = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            subkey_wide.as_ptr(),
            ptr::null(),
            RRF_RT_REG_SZ,
            ptr::null_mut(),
            ptr::null_mut(),
            &raw mut bytes,
        )
    };
    if first == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if first != ERROR_SUCCESS && first != ERROR_MORE_DATA {
        return Err(io::Error::from_raw_os_error(first as i32));
    }
    if bytes == 0 {
        return Ok(Some(String::new()));
    }
    let units = (bytes as usize).div_ceil(size_of::<u16>());
    let mut buf = vec![0u16; units];
    let mut actual = u32::try_from(units.saturating_mul(size_of::<u16>()))
        .map_err(|_| io::Error::other("registry buffer size overflow"))?;
    // SAFETY: `buf` is writable for `actual` bytes.
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            subkey_wide.as_ptr(),
            ptr::null(),
            RRF_RT_REG_SZ,
            ptr::null_mut(),
            buf.as_mut_ptr().cast::<c_void>(),
            &raw mut actual,
        )
    };
    if status == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let count = (actual as usize) / size_of::<u16>();
    buf.truncate(count);
    while buf.last() == Some(&0) {
        buf.pop();
    }
    Ok(Some(String::from_utf16_lossy(&buf)))
}

fn validate_slot_id(slot_id: &str) -> io::Result<()> {
    if slot_id.is_empty() || slot_id.len() > 64 || !slot_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid volatile session slot identifier",
        ));
    }
    Ok(())
}

fn volatile_slot_subkey(slot_id: &str) -> io::Result<String> {
    validate_slot_id(slot_id)?;
    Ok(format!("{VOLATILE_SESSION_ROOT}\\{slot_id}"))
}

/// Stores a 32-byte random secret in a kernel-RAM-only `REG_OPTION_VOLATILE`
/// registry key under `HKCU\Software\Anomaly\Deadbolt\Session\<slot_id>`
/// protected by a current-user-only `SECURITY_DESCRIPTOR` (`SE_DACL_PROTECTED`).
///
/// The key survives daemon restarts within the same logon session and vanishes
/// automatically on logoff, reboot, or power loss without ever touching disk.
pub fn write_volatile_session_secret(slot_id: &str, secret: &[u8; 32]) -> io::Result<()> {
    let slot_subkey = volatile_slot_subkey(slot_id)?;
    let parent_wide = to_wide_nul(OsStr::new(VOLATILE_PARENT_KEY))?;
    let session_wide = to_wide_nul(OsStr::new(VOLATILE_SESSION_ROOT))?;
    let slot_wide = to_wide_nul(OsStr::new(&slot_subkey))?;
    let value_wide = to_wide_nul(OsStr::new(VOLATILE_SECRET_VALUE))?;

    // Ensure persistent ancestor exists so we never turn `Software\Anomaly` or
    // `Deadbolt` itself into a volatile key (which would reject future
    // persistent siblings with ERROR_CHILD_MUST_BE_VOLATILE).
    let mut parent_raw: HKEY = ptr::null_mut();
    // SAFETY: `parent_wide` is NUL-terminated UTF-16; `parent_raw` receives the handle.
    let p_status = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            parent_wide.as_ptr(),
            0,
            ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_CREATE_SUB_KEY,
            ptr::null(),
            &raw mut parent_raw,
            ptr::null_mut(),
        )
    };
    if p_status != ERROR_SUCCESS || parent_raw.is_null() {
        return Err(io::Error::from_raw_os_error(p_status as i32));
    }
    let _parent_guard = OwnedRegKey(parent_raw);

    let mut sd = SecurityDescriptor::registry_user_only()?;
    let sa = *sd.as_security_attributes();

    let mut session_raw: HKEY = ptr::null_mut();
    // SAFETY: creates `Session` as `REG_OPTION_VOLATILE` with user-only protected DACL.
    let s_status = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            session_wide.as_ptr(),
            0,
            ptr::null(),
            REG_OPTION_VOLATILE,
            KEY_CREATE_SUB_KEY,
            &raw const sa,
            &raw mut session_raw,
            ptr::null_mut(),
        )
    };
    if s_status != ERROR_SUCCESS || session_raw.is_null() {
        return Err(io::Error::from_raw_os_error(s_status as i32));
    }
    let _session_guard = OwnedRegKey(session_raw);

    let mut slot_raw: HKEY = ptr::null_mut();
    // SAFETY: creates `Session\<slot_id>` as `REG_OPTION_VOLATILE` with user-only protected DACL.
    let status = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            slot_wide.as_ptr(),
            0,
            ptr::null(),
            REG_OPTION_VOLATILE,
            KEY_SET_VALUE | KEY_QUERY_VALUE,
            &raw const sa,
            &raw mut slot_raw,
            ptr::null_mut(),
        )
    };
    if status != ERROR_SUCCESS || slot_raw.is_null() {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let key = OwnedRegKey(slot_raw);

    // SAFETY: `key.0` is open with `KEY_SET_VALUE`, `value_wide` is NUL-terminated UTF-16,
    // and `secret` is 32 readable bytes.
    let set_status = unsafe {
        RegSetValueExW(
            key.0,
            value_wide.as_ptr(),
            0,
            REG_BINARY,
            secret.as_ptr(),
            32,
        )
    };
    if set_status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(set_status as i32));
    }
    Ok(())
}

/// Reads the 32-byte volatile session secret from
/// `HKCU\Software\Anomaly\Deadbolt\Session\<slot_id>`. Returns `Ok(None)`
/// when the key or value is absent (e.g. after logoff, reboot, or reset).
pub fn read_volatile_session_secret(slot_id: &str) -> io::Result<Option<Zeroizing<[u8; 32]>>> {
    let slot_subkey = volatile_slot_subkey(slot_id)?;
    let slot_wide = to_wide_nul(OsStr::new(&slot_subkey))?;
    let value_wide = to_wide_nul(OsStr::new(VOLATILE_SECRET_VALUE))?;

    let mut buf = Zeroizing::new([0u8; 32]);
    let mut len: u32 = 32;
    // SAFETY: reads strictly `REG_BINARY` into the 32-byte `buf`.
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            slot_wide.as_ptr(),
            value_wide.as_ptr(),
            RRF_RT_REG_BINARY,
            ptr::null_mut(),
            buf.as_mut_ptr().cast::<c_void>(),
            &raw mut len,
        )
    };
    if status == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if status == ERROR_MORE_DATA {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "volatile session secret has unexpected length (>32 bytes)",
        ));
    }
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    if len != 32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("volatile session secret has unexpected length ({len} bytes)"),
        ));
    }
    Ok(Some(buf))
}

/// Overwrites (best effort) and deletes the volatile session secret key at
/// `HKCU\Software\Anomaly\Deadbolt\Session\<slot_id>`. Returns `Ok(true)`
/// if deleted, `Ok(false)` if already absent.
pub fn delete_volatile_session_secret(slot_id: &str) -> io::Result<bool> {
    let slot_subkey = volatile_slot_subkey(slot_id)?;
    let slot_wide = to_wide_nul(OsStr::new(&slot_subkey))?;
    let value_wide = to_wide_nul(OsStr::new(VOLATILE_SECRET_VALUE))?;

    let mut raw_key: HKEY = ptr::null_mut();
    // SAFETY: best-effort open to zero out the in-memory value before key deletion.
    let open_status = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            slot_wide.as_ptr(),
            0,
            KEY_SET_VALUE,
            &raw mut raw_key,
        )
    };
    if open_status == ERROR_SUCCESS && !raw_key.is_null() {
        let key = OwnedRegKey(raw_key);
        let zeros = [0u8; 32];
        // SAFETY: overwrites `secret` value with zeros before deleting the key.
        let _wiped = unsafe {
            RegSetValueExW(
                key.0,
                value_wide.as_ptr(),
                0,
                REG_BINARY,
                zeros.as_ptr(),
                32,
            )
        };
    }

    // SAFETY: `slot_wide` is NUL-terminated UTF-16.
    let status = unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, slot_wide.as_ptr()) };
    if status == ERROR_SUCCESS {
        Ok(true)
    } else if status == ERROR_FILE_NOT_FOUND {
        Ok(false)
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_id_distinguishes_files_and_tracks_directories() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a.txt");
        let b = dir.path().join("b.txt");
        std::fs::write(&a, b"a").unwrap();
        std::fs::write(&b, b"b").unwrap();

        let id_dir = file_id(dir.path()).unwrap();
        let id_a = file_id(&a).unwrap();
        let id_a_nf = file_id_no_follow(&a).unwrap();
        let id_b = file_id(&b).unwrap();

        assert_eq!(id_a, id_a_nf);
        assert_ne!(id_a, id_b);
        assert_ne!(id_dir, id_a);
    }

    #[test]
    fn system_windows_dir_returns_existing_directory() {
        let win = system_windows_dir().unwrap();
        assert!(win.is_absolute());
        assert!(win.is_dir());
    }

    #[test]
    fn hkcu_default_string_round_trips_and_deletes() {
        let key = format!("Software\\DeadboltTest\\meta-unit-{}", std::process::id());
        set_hkcu_default_string(&key, r"C:\Users\test\manifest.json").unwrap();
        assert_eq!(
            read_hkcu_default_string(&key).unwrap().as_deref(),
            Some(r"C:\Users\test\manifest.json")
        );
        assert!(delete_hkcu_key(&key).unwrap());
        assert!(!delete_hkcu_key(&key).unwrap());
        assert_eq!(read_hkcu_default_string(&key).unwrap(), None);
        let _cleaned = delete_hkcu_key("Software\\DeadboltTest");
    }

    #[test]
    fn volatile_session_secret_round_trips_is_kernel_volatile_and_deletes() {
        let mut rand = [0u8; 8];
        getrandom::fill(&mut rand).unwrap();
        let slot_id: String = rand.iter().map(|b| format!("{b:02x}")).collect();
        let secret = [0xa5u8; 32];

        write_volatile_session_secret(&slot_id, &secret).unwrap();
        assert_eq!(
            *read_volatile_session_secret(&slot_id).unwrap().unwrap(),
            secret
        );

        // Prove the key is genuinely `REG_OPTION_VOLATILE` in the kernel: Windows
        // refuses creating a persistent child under a volatile parent with
        // `ERROR_CHILD_MUST_BE_VOLATILE (1021)`.
        let child_wide = to_wide_nul(OsStr::new(&format!(
            "{VOLATILE_SESSION_ROOT}\\{slot_id}\\persist"
        )))
        .unwrap();
        let mut child_raw: HKEY = ptr::null_mut();
        // SAFETY: probe attempting non-volatile child under volatile key.
        let st = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                child_wide.as_ptr(),
                0,
                ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE,
                ptr::null(),
                &raw mut child_raw,
                ptr::null_mut(),
            )
        };
        if !child_raw.is_null() {
            drop(OwnedRegKey(child_raw));
        }
        assert_eq!(
            st, 1021,
            "expected ERROR_CHILD_MUST_BE_VOLATILE (1021) proving key is volatile, got {st}"
        );

        assert!(delete_volatile_session_secret(&slot_id).unwrap());
        assert!(!delete_volatile_session_secret(&slot_id).unwrap());
        assert_eq!(read_volatile_session_secret(&slot_id).unwrap(), None);

        // Path traversal / non-hex slot IDs must be rejected.
        assert!(write_volatile_session_secret("..\\evil", &secret).is_err());
        assert!(read_volatile_session_secret("").is_err());
        assert!(delete_volatile_session_secret("not-hex!").is_err());
    }
}
