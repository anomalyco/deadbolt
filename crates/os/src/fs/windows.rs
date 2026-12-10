//! Windows filesystem security primitives: zero-TOCTOU no-follow opens,
//! protected private directories and files, `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED`,
//! NTFS POSIX delete (W6), Known Folder lookup, and host computer name.

#![expect(
    unsafe_code,
    reason = "Windows CreateFileW, CreateDirectoryW, SetSecurityInfo, SetFileInformationByHandle, GetVolumeInformationByHandleW, SHGetKnownFolderPath and GetComputerNameExW"
)]

use std::ffi::{OsStr, OsString, c_void};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr;

use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_CANT_RESOLVE_FILENAME, ERROR_MORE_DATA, ERROR_SUCCESS,
    GetLastError, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{SE_FILE_OBJECT, SetSecurityInfo};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateDirectoryW, CreateFileW, DELETE,
    FILE_APPEND_DATA, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NOT_CONTENT_INDEXED,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_BASIC_INFO, FILE_DISPOSITION_FLAG_DELETE,
    FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_DISK, FILE_WRITE_ATTRIBUTES,
    FileBasicInfo, FileDispositionInfo, FileDispositionInfoEx, GetFileInformationByHandle,
    GetFileInformationByHandleEx, GetFileType, GetVolumeInformationByHandleW,
    MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW, OPEN_ALWAYS, OPEN_EXISTING,
    READ_CONTROL, SECURITY_ANONYMOUS, SECURITY_SQOS_PRESENT, SYNCHRONIZE,
    SetFileInformationByHandle, WRITE_DAC,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::SystemInformation::{
    ComputerNameDnsHostname, ComputerNameNetBIOS, GetComputerNameExW,
};
use windows_sys::Win32::System::SystemServices::FILE_PERSISTENT_ACLS;
use windows_sys::Win32::UI::Shell::{FOLDERID_LocalAppData, SHGetKnownFolderPath};

use super::acl::{
    SecurityDescriptor, build_private_file_dacl, handle_has_protected_private_dacl,
    verify_owner_trusted,
};

const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

/// RAII guard for a COM task-memory pointer from `SHGetKnownFolderPath`.
struct CoTaskMemPath(*mut u16);

impl Drop for CoTaskMemPath {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by `SHGetKnownFolderPath` and must
            // be released via `CoTaskMemFree`.
            unsafe { CoTaskMemFree(self.0.cast::<c_void>()) };
        }
    }
}

pub(crate) fn to_wide_nul(text: &OsStr) -> io::Result<Vec<u16>> {
    let mut wide: Vec<u16> = Vec::with_capacity(text.len() + 1);
    for unit in text.encode_wide() {
        if unit == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "path contains an embedded NUL",
            ));
        }
        wide.push(unit);
    }
    wide.push(0);
    Ok(wide)
}

/// Returns an `io::Error` with `ERROR_CANT_RESOLVE_FILENAME` (1921), the
/// Windows equivalent of POSIX `ELOOP`.
pub(crate) fn filesystem_loop_error() -> io::Error {
    io::Error::from_raw_os_error(ERROR_CANT_RESOLVE_FILENAME as i32)
}

/// Whether `error` is `ERROR_CANT_RESOLVE_FILENAME` (1921), returned when a
/// zero-TOCTOU no-follow open rejects a reparse point, directory, or non-disk object.
pub fn is_filesystem_loop(error: &io::Error) -> bool {
    error.raw_os_error() == Some(ERROR_CANT_RESOLVE_FILENAME as i32)
}

/// Verifies on `handle` that its backing volume supports persistent ACLs
/// (`FILE_PERSISTENT_ACLS`, i.e. NTFS/ReFS), failing closed on FAT32/exFAT.
fn verify_persistent_acls(handle: HANDLE) -> io::Result<()> {
    let mut fs_flags: u32 = 0;
    // SAFETY: `handle` is a live open handle and `fs_flags` is a writable `u32`.
    let ok = unsafe {
        GetVolumeInformationByHandleW(
            handle,
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            &raw mut fs_flags,
            ptr::null_mut(),
            0,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if (fs_flags & FILE_PERSISTENT_ACLS) == 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "volume does not support persistent NTFS ACLs",
        ));
    }
    Ok(())
}

/// Sets `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED` directly on an already-open
/// `handle` via `FileBasicInfo` without modifying timestamps or clobbering
/// existing attributes.
fn set_not_content_indexed_handle(handle: HANDLE) -> io::Result<()> {
    let mut basic = FILE_BASIC_INFO::default();
    let basic_len = u32::try_from(size_of::<FILE_BASIC_INFO>())
        .map_err(|_| io::Error::other("FILE_BASIC_INFO size overflow"))?;
    // SAFETY: `handle` is open with `FILE_READ_ATTRIBUTES` and `basic` is writable.
    if unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileBasicInfo,
            (&raw mut basic).cast::<c_void>(),
            basic_len,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if (basic.FileAttributes & FILE_ATTRIBUTE_NOT_CONTENT_INDEXED) != 0 {
        return Ok(());
    }
    // Setting timestamps to 0 instructs NTFS not to alter them.
    let updated = FILE_BASIC_INFO {
        CreationTime: 0,
        LastAccessTime: 0,
        LastWriteTime: 0,
        ChangeTime: 0,
        FileAttributes: basic.FileAttributes | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED,
    };
    // SAFETY: `handle` is open with `FILE_WRITE_ATTRIBUTES` and `updated` is valid.
    if unsafe {
        SetFileInformationByHandle(
            handle,
            FileBasicInfo,
            (&raw const updated).cast::<c_void>(),
            basic_len,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Verifies on the open handle that it refers to a regular disk file (not a
/// reparse point, directory, pipe, or device).
fn verify_regular_disk_file(handle: HANDLE) -> io::Result<()> {
    // SAFETY: `handle` is a live open OS handle.
    if unsafe { GetFileType(handle) } != FILE_TYPE_DISK {
        return Err(filesystem_loop_error());
    }
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `handle` is live and `info` is a writable output struct.
    if unsafe { GetFileInformationByHandle(handle, &raw mut info) } == 0 {
        return Err(filesystem_loop_error());
    }
    let forbidden = FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY;
    if (info.dwFileAttributes & forbidden) != 0 {
        return Err(filesystem_loop_error());
    }
    Ok(())
}

/// Opens `path` with `options` without following a reparse point or
/// impersonating across named pipes. Verifies on the open handle that the
/// target is a regular disk file; otherwise closes the handle and returns
/// `ERROR_CANT_RESOLVE_FILENAME` (`FilesystemLoop`).
pub fn open_no_follow(options: &mut OpenOptions, path: &Path) -> io::Result<File> {
    options.share_mode(SHARE_ALL);
    options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS);
    let file = options.open(path)?;
    if let Err(err) = verify_regular_disk_file(file.as_raw_handle()) {
        drop(file);
        return Err(err);
    }
    Ok(file)
}

/// Zero-TOCTOU read-only open that rejects reparse points, directories and
/// non-disk handles with `ERROR_CANT_RESOLVE_FILENAME` (`FilesystemLoop`).
pub fn open_read_no_follow(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    options.share_mode(SHARE_ALL);
    options.custom_flags(
        FILE_FLAG_OPEN_REPARSE_POINT
            | FILE_FLAG_BACKUP_SEMANTICS
            | SECURITY_SQOS_PRESENT
            | SECURITY_ANONYMOUS,
    );
    let file = options.open(path)?;
    if let Err(err) = verify_regular_disk_file(file.as_raw_handle()) {
        drop(file);
        return Err(err);
    }
    Ok(file)
}

/// Creates a private directory with a creation-time protected NTFS DACL
/// (`TokenUser`, `LocalSystem`, `Administrators` only), verifies the volume
/// supports `FILE_PERSISTENT_ACLS`, and marks it
/// `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED` on the open directory handle. If the
/// directory already exists, verifies and tightens it via [`secure_dir`].
pub fn create_private_dir(path: &Path) -> io::Result<()> {
    let wide = to_wide_nul(path.as_os_str())?;
    let mut sd = SecurityDescriptor::private_dir()?;
    // SAFETY: `wide` is NUL-terminated UTF-16 and `sd` remains live for the call.
    let ok = unsafe { CreateDirectoryW(wide.as_ptr(), sd.as_security_attributes()) };
    if ok != 0 {
        return secure_dir(path);
    }
    // SAFETY: `GetLastError` reads this thread's last error slot.
    let err = unsafe { GetLastError() };
    if err == ERROR_ALREADY_EXISTS {
        return secure_dir(path);
    }
    Err(io::Error::from_raw_os_error(err as i32))
}

/// Verifies an existing directory on a single open handle (disk object, real
/// directory, not a reparse point, volume has `FILE_PERSISTENT_ACLS`, owner in
/// `{TokenUser, Administrators, LocalSystem}`), applies a protected NTFS DACL
/// directly on that handle, and sets `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED` via
/// `FileBasicInfo` on that same handle.
pub fn secure_dir(path: &Path) -> io::Result<()> {
    let wide = to_wide_nul(path.as_os_str())?;
    let flags = FILE_FLAG_BACKUP_SEMANTICS
        | FILE_FLAG_OPEN_REPARSE_POINT
        | SECURITY_SQOS_PRESENT
        | SECURITY_ANONYMOUS;
    // SAFETY: `wide` is NUL-terminated UTF-16; no template or security attrs.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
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

    // SAFETY: `handle` is live.
    if unsafe { GetFileType(handle.as_raw_handle()) } != FILE_TYPE_DISK {
        return Err(filesystem_loop_error());
    }
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `handle` is live and `info` is writable.
    if unsafe { GetFileInformationByHandle(handle.as_raw_handle(), &raw mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(filesystem_loop_error());
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is not a directory",
        ));
    }

    // Fail closed on filesystems without persistent ACLs (FAT32/exFAT).
    verify_persistent_acls(handle.as_raw_handle())?;

    verify_owner_trusted(handle.as_raw_handle())?;

    let dacl = build_private_file_dacl(true)?;
    // SAFETY: `handle` is open with `WRITE_DAC` and `dacl` is a valid ACL.
    // `SetSecurityInfo` returns a `WIN32_ERROR` directly.
    let set_status = unsafe {
        SetSecurityInfo(
            handle.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            dacl.as_ptr(),
            ptr::null(),
        )
    };
    if set_status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(set_status as i32));
    }

    // Apply `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED` directly on the open handle
    // via `FileBasicInfo` (no post-close path race).
    set_not_content_indexed_handle(handle.as_raw_handle())
}

/// Atomically creates a new private file (`CREATE_NEW`) with a creation-time
/// protected NTFS DACL and `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED`, verifying on
/// the open handle that it is a regular disk file on a `FILE_PERSISTENT_ACLS`
/// volume.
pub fn create_private_file(path: &Path) -> io::Result<File> {
    let wide = to_wide_nul(path.as_os_str())?;
    let mut sd = SecurityDescriptor::private_file()?;
    // Never combine `FILE_ATTRIBUTE_NORMAL` with other attributes: Win32 ignores
    // `FILE_ATTRIBUTE_NORMAL` when paired and NTFS may inherit indexing from the
    // parent directory, so we also enforce `NOT_CONTENT_INDEXED` on the open handle.
    let flags = FILE_ATTRIBUTE_NOT_CONTENT_INDEXED
        | FILE_FLAG_OPEN_REPARSE_POINT
        | SECURITY_SQOS_PRESENT
        | SECURITY_ANONYMOUS;
    // SAFETY: `wide` is NUL-terminated UTF-16 and `sd` outlives the call.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
            SHARE_ALL,
            sd.as_security_attributes(),
            CREATE_NEW,
            flags,
            ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE || raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a newly created valid file handle owned solely by `file`.
    let file = unsafe { File::from_raw_handle(raw) };
    if let Err(err) = verify_regular_disk_file(file.as_raw_handle()) {
        drop(file);
        return Err(err);
    }
    if let Err(err) = verify_persistent_acls(file.as_raw_handle()) {
        drop(file);
        let _removed = delete_posix(path);
        return Err(err);
    }
    if let Err(err) = set_not_content_indexed_handle(file.as_raw_handle()) {
        drop(file);
        let _removed = delete_posix(path);
        return Err(err);
    }
    Ok(file)
}

/// Sets `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED` on `path` via an open
/// no-follow handle (`FileBasicInfo`) while preserving all existing attributes
/// and timestamps.
pub fn set_not_content_indexed(path: &Path) -> io::Result<()> {
    let wide = to_wide_nul(path.as_os_str())?;
    let flags = FILE_FLAG_BACKUP_SEMANTICS
        | FILE_FLAG_OPEN_REPARSE_POINT
        | SECURITY_SQOS_PRESENT
        | SECURITY_ANONYMOUS;
    // SAFETY: `wide` is NUL-terminated UTF-16; requests only attribute read/write.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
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
    // SAFETY: `raw` is a newly opened handle owned solely by `handle`.
    let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
    // SAFETY: `handle` is live.
    if unsafe { GetFileType(handle.as_raw_handle()) } != FILE_TYPE_DISK {
        return Err(filesystem_loop_error());
    }
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `handle` is live and `info` is writable.
    if unsafe { GetFileInformationByHandle(handle.as_raw_handle(), &raw mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(filesystem_loop_error());
    }
    set_not_content_indexed_handle(handle.as_raw_handle())
}

/// Deletes `path` using NTFS POSIX delete semantics (`FileDispositionInfoEx`
/// with `FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS |
/// FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE`), falling back without
/// `IGNORE_READONLY_ATTRIBUTE` and then to legacy `FileDispositionInfo`.
/// Explicitly closes the delete handle before returning so the directory entry
/// disappears immediately even while other readers keep the file open (W6).
pub fn delete_posix(path: &Path) -> io::Result<()> {
    let wide = to_wide_nul(path.as_os_str())?;
    let flags = FILE_FLAG_OPEN_REPARSE_POINT | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS;
    // SAFETY: `wide` is NUL-terminated UTF-16; `DELETE` + `SHARE_ALL` opens the
    // leaf entry even if readers hold it open.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            DELETE,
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
    // SAFETY: `raw` is a newly opened valid handle owned solely by `handle`.
    let handle = unsafe { OwnedHandle::from_raw_handle(raw) };

    let full_ex = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE
            | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS
            | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    };
    let ex_len = u32::try_from(size_of::<FILE_DISPOSITION_INFO_EX>())
        .map_err(|_| io::Error::other("FILE_DISPOSITION_INFO_EX size overflow"))?;
    // SAFETY: `handle` is open with `DELETE` and `full_ex` is valid for `ex_len` bytes.
    let mut ok = unsafe {
        SetFileInformationByHandle(
            handle.as_raw_handle(),
            FileDispositionInfoEx,
            (&raw const full_ex).cast::<c_void>(),
            ex_len,
        )
    };

    if ok == 0 {
        let basic_ex = FILE_DISPOSITION_INFO_EX {
            Flags: FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
        };
        // SAFETY: `handle` is open with `DELETE` and `basic_ex` is valid for `ex_len` bytes.
        ok = unsafe {
            SetFileInformationByHandle(
                handle.as_raw_handle(),
                FileDispositionInfoEx,
                (&raw const basic_ex).cast::<c_void>(),
                ex_len,
            )
        };
    }

    if ok == 0 {
        let legacy = FILE_DISPOSITION_INFO { DeleteFile: true };
        let legacy_len = u32::try_from(size_of::<FILE_DISPOSITION_INFO>())
            .map_err(|_| io::Error::other("FILE_DISPOSITION_INFO size overflow"))?;
        // SAFETY: `handle` is open with `DELETE` and `legacy` is a 1-byte
        // `FILE_DISPOSITION_INFO` struct.
        ok = unsafe {
            SetFileInformationByHandle(
                handle.as_raw_handle(),
                FileDispositionInfo,
                (&raw const legacy).cast::<c_void>(),
                legacy_len,
            )
        };
    }

    if ok == 0 {
        let err = io::Error::last_os_error();
        drop(handle);
        return Err(err);
    }

    // Explicitly close the handle BEFORE returning so NTFS unlinks the name
    // synchronously under POSIX delete semantics.
    drop(handle);
    Ok(())
}

/// Recursively creates missing parents of `path`, then creates and secures
/// `path` with a protected NTFS DACL and `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED`.
pub fn create_private_dir_all(path: &Path) -> io::Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty())
        && !parent.exists()
    {
        std::fs::create_dir_all(parent)?;
    }
    create_private_dir(path)
}

/// Zero-TOCTOU append open for private log files: opens or creates `path` with
/// `FILE_APPEND_DATA`, `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE`
/// (mandatory for live log rotation), a creation-time protected NTFS DACL, and
/// `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED`. Verifies on the single open handle
/// that it is a regular disk file (no reparse point) on a `FILE_PERSISTENT_ACLS`
/// volume owned by `{TokenUser, Administrators, SYSTEM}`, and tightens its
/// protected DACL and `NOT_CONTENT_INDEXED` attribute.
pub fn open_private_append_file(path: &Path) -> io::Result<File> {
    let wide = to_wide_nul(path.as_os_str())?;
    let mut sd = SecurityDescriptor::private_file()?;
    let flags = FILE_ATTRIBUTE_NOT_CONTENT_INDEXED
        | FILE_FLAG_OPEN_REPARSE_POINT
        | SECURITY_SQOS_PRESENT
        | SECURITY_ANONYMOUS;
    // SAFETY: `wide` is NUL-terminated UTF-16 and `sd` outlives the call.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_APPEND_DATA
                | SYNCHRONIZE
                | READ_CONTROL
                | WRITE_DAC
                | FILE_READ_ATTRIBUTES
                | FILE_WRITE_ATTRIBUTES,
            SHARE_ALL,
            sd.as_security_attributes(),
            OPEN_ALWAYS,
            flags,
            ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE || raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a newly opened valid OS file handle owned solely by `file`.
    let file = unsafe { File::from_raw_handle(raw) };
    let handle = file.as_raw_handle();
    if let Err(err) = verify_regular_disk_file(handle) {
        drop(file);
        return Err(err);
    }
    if let Err(err) = verify_persistent_acls(handle) {
        drop(file);
        return Err(err);
    }
    if let Err(err) = verify_owner_trusted(handle) {
        drop(file);
        return Err(err);
    }
    let dacl = build_private_file_dacl(false)?;
    // SAFETY: `handle` is open with `WRITE_DAC` and `dacl` is a valid ACL.
    let set_status = unsafe {
        SetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            dacl.as_ptr(),
            ptr::null(),
        )
    };
    if set_status != ERROR_SUCCESS {
        drop(file);
        return Err(io::Error::from_raw_os_error(set_status as i32));
    }
    if let Err(err) = set_not_content_indexed_handle(handle) {
        drop(file);
        return Err(err);
    }
    Ok(file)
}

/// Creates a CSPRNG-suffixed private sibling file `<dir>/<prefix><32-hex>`
/// via [`create_private_file`] (`CREATE_NEW`, protected NTFS DACL,
/// `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED`).
pub fn create_private_temp_file(dir: &Path, prefix: &str) -> io::Result<(File, PathBuf)> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for _ in 0..16 {
        let mut raw = [0u8; 16];
        getrandom::fill(&mut raw).map_err(|e| io::Error::other(format!("getrandom: {e}")))?;
        let mut suffix = String::with_capacity(32);
        for b in raw {
            suffix.push(char::from(HEX[usize::from(b >> 4)]));
            suffix.push(char::from(HEX[usize::from(b & 0x0f)]));
        }
        let candidate = dir.join(format!("{prefix}{suffix}"));
        match create_private_file(&candidate) {
            Ok(file) => return Ok((file, candidate)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate unique private temp file",
    ))
}

/// Atomically renames `from` over `to` via
/// `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`,
/// preserving `from`'s protected NTFS DACL and `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED`.
pub fn replace_file_atomic(from: &Path, to: &Path) -> io::Result<()> {
    let from_wide = to_wide_nul(from.as_os_str())?;
    let to_wide = to_wide_nul(to.as_os_str())?;
    // SAFETY: both pointers are NUL-terminated UTF-16 paths outliving the call.
    let ok = unsafe {
        MoveFileExW(
            from_wide.as_ptr(),
            to_wide.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Returns whether `path` (opened no-follow) has `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED` set.
pub fn is_not_content_indexed(path: &Path) -> io::Result<bool> {
    let wide = to_wide_nul(path.as_os_str())?;
    let flags = FILE_FLAG_BACKUP_SEMANTICS
        | FILE_FLAG_OPEN_REPARSE_POINT
        | SECURITY_SQOS_PRESENT
        | SECURITY_ANONYMOUS;
    // SAFETY: `wide` is NUL-terminated UTF-16; requests attribute read only.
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
    // SAFETY: `raw` is a newly opened handle owned solely by `handle`.
    let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `handle` is live and `info` is writable.
    if unsafe { GetFileInformationByHandle(handle.as_raw_handle(), &raw mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(filesystem_loop_error());
    }
    Ok((info.dwFileAttributes & FILE_ATTRIBUTE_NOT_CONTENT_INDEXED) != 0)
}

/// Returns whether `path` (opened no-follow) carries `SE_DACL_PROTECTED` and
/// grants access ONLY to `{TokenUser, LocalSystem, Administrators}`.
pub fn has_protected_private_dacl(path: &Path) -> io::Result<bool> {
    let wide = to_wide_nul(path.as_os_str())?;
    let flags = FILE_FLAG_BACKUP_SEMANTICS
        | FILE_FLAG_OPEN_REPARSE_POINT
        | SECURITY_SQOS_PRESENT
        | SECURITY_ANONYMOUS;
    // SAFETY: `wide` is NUL-terminated UTF-16; requests `READ_CONTROL` only.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            READ_CONTROL,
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
    // SAFETY: `raw` is a newly opened handle owned solely by `handle`.
    let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
    handle_has_protected_private_dacl(handle.as_raw_handle())
}

/// Returns the current user's Local AppData directory via
/// `SHGetKnownFolderPath(FOLDERID_LocalAppData)`.
pub fn local_app_data_dir() -> io::Result<PathBuf> {
    let folder_id = FOLDERID_LocalAppData;
    let mut raw_ptr: *mut u16 = ptr::null_mut();
    // SAFETY: `folder_id` is a live `GUID` and `raw_ptr` receives a
    // COM-allocated NUL-terminated UTF-16 string.
    let hr =
        unsafe { SHGetKnownFolderPath(&raw const folder_id, 0, ptr::null_mut(), &raw mut raw_ptr) };
    if hr < 0 || raw_ptr.is_null() {
        return Err(io::Error::from_raw_os_error(hr));
    }
    let _guard = CoTaskMemPath(raw_ptr);

    let mut len = 0usize;
    loop {
        let elem_ptr = raw_ptr.wrapping_add(len);
        // SAFETY: `raw_ptr` is a valid NUL-terminated UTF-16 string from
        // `SHGetKnownFolderPath` until `_guard` drops.
        let unit = unsafe { *elem_ptr };
        if unit == 0 {
            break;
        }
        len += 1;
    }
    // SAFETY: `raw_ptr` is valid for `len` `u16` elements before the NUL.
    let slice = unsafe { std::slice::from_raw_parts(raw_ptr, len) };
    Ok(PathBuf::from(OsString::from_wide(slice)))
}

fn query_computer_name(kind: i32) -> io::Result<String> {
    let mut len: u32 = 0;
    // SAFETY: passing null buffer and 0 length queries the required `u16` count.
    let first = unsafe { GetComputerNameExW(kind, ptr::null_mut(), &raw mut len) };
    if first == 0 {
        // SAFETY: `GetLastError` reads this thread's last error slot.
        let err = unsafe { GetLastError() };
        if err != ERROR_MORE_DATA {
            return Err(io::Error::from_raw_os_error(err as i32));
        }
    }
    if len == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty computer name",
        ));
    }
    let mut buf = vec![0u16; len as usize];
    // SAFETY: `buf` is writable for `len` UTF-16 code units.
    if unsafe { GetComputerNameExW(kind, buf.as_mut_ptr(), &raw mut len) } == 0 {
        return Err(io::Error::last_os_error());
    }
    buf.truncate(len as usize);
    Ok(String::from_utf16_lossy(&buf))
}

/// Returns this host's computer name via `GetComputerNameExW` (DNS hostname,
/// falling back to NetBIOS name).
pub fn computer_name() -> io::Result<String> {
    match query_computer_name(ComputerNameDnsHostname) {
        Ok(name) if !name.is_empty() => Ok(name),
        _ => query_computer_name(ComputerNameNetBIOS),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::process::Command;

    use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, GetLastError, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Authorization::GetSecurityInfo;
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorControl, PSECURITY_DESCRIPTOR,
        SE_DACL_PROTECTED, SECURITY_DESCRIPTOR_CONTROL,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_READONLY, FILE_FLAG_FIRST_PIPE_INSTANCE, GetFileAttributesW,
        INVALID_FILE_ATTRIBUTES, PIPE_ACCESS_DUPLEX, SetFileAttributesW,
    };
    use windows_sys::Win32::System::Pipes::{
        CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
        PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };

    use super::*;
    use crate::fs::acl::LocalSecurityDescriptor;

    #[test]
    fn private_dir_and_file_have_protected_dacl_and_not_indexed() {
        let tmp = tempfile::tempdir().unwrap();
        let private_dir = tmp.path().join("vault");
        create_private_dir(&private_dir).unwrap();
        // Calling again on an existing dir exercises `secure_dir`.
        create_private_dir(&private_dir).unwrap();

        let dir_wide = to_wide_nul(private_dir.as_os_str()).unwrap();
        // SAFETY: `dir_wide` is NUL-terminated UTF-16.
        let dir_attrs = unsafe { GetFileAttributesW(dir_wide.as_ptr()) };
        assert_ne!(dir_attrs, INVALID_FILE_ATTRIBUTES);
        assert_ne!(dir_attrs & FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, 0);

        // Verify SE_DACL_PROTECTED on the directory.
        // SAFETY: opening the test directory with READ_CONTROL.
        let raw = unsafe {
            CreateFileW(
                dir_wide.as_ptr(),
                READ_CONTROL,
                SHARE_ALL,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        assert_ne!(raw, INVALID_HANDLE_VALUE);
        // SAFETY: `raw` is a newly opened handle owned by `handle`.
        let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
        let mut dacl: *mut ACL = ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `handle` is open with `READ_CONTROL`.
        let rc = unsafe {
            GetSecurityInfo(
                handle.as_raw_handle(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                &raw mut dacl,
                ptr::null_mut(),
                &raw mut sd,
            )
        };
        assert_eq!(rc, ERROR_SUCCESS);
        let _sd_guard = LocalSecurityDescriptor(sd);
        let mut control: SECURITY_DESCRIPTOR_CONTROL = 0;
        let mut revision: u32 = 0;
        // SAFETY: `sd` is valid until `_sd_guard` drops.
        let got = unsafe { GetSecurityDescriptorControl(sd, &raw mut control, &raw mut revision) };
        assert_ne!(got, 0);
        assert_ne!(control & SE_DACL_PROTECTED, 0, "DACL must be protected");

        // Private file creation sets NOT_CONTENT_INDEXED and rejects duplicate.
        let secret_path = private_dir.join("key.bin");
        let mut file = create_private_file(&secret_path).unwrap();
        file.write_all(b"top-secret").unwrap();
        drop(file);
        assert!(create_private_file(&secret_path).is_err());

        let file_wide = to_wide_nul(secret_path.as_os_str()).unwrap();
        // SAFETY: `file_wide` is NUL-terminated UTF-16.
        let file_attrs = unsafe { GetFileAttributesW(file_wide.as_ptr()) };
        assert_ne!(file_attrs & FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, 0);

        // `set_not_content_indexed` via handle FileBasicInfo preserves READONLY.
        let ro_path = tmp.path().join("readonly.txt");
        std::fs::write(&ro_path, b"hello").unwrap();
        let ro_wide = to_wide_nul(ro_path.as_os_str()).unwrap();
        // SAFETY: `ro_wide` is NUL-terminated UTF-16.
        let before = unsafe { GetFileAttributesW(ro_wide.as_ptr()) };
        // SAFETY: setting READONLY bit on test file.
        let set_ro =
            unsafe { SetFileAttributesW(ro_wide.as_ptr(), before | FILE_ATTRIBUTE_READONLY) };
        assert_ne!(set_ro, 0);
        set_not_content_indexed(&ro_path).unwrap();
        // SAFETY: reading back attributes.
        let after = unsafe { GetFileAttributesW(ro_wide.as_ptr()) };
        assert_ne!(after & FILE_ATTRIBUTE_READONLY, 0);
        assert_ne!(after & FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, 0);
        // Clear readonly so tempdir cleanup succeeds.
        // SAFETY: clearing READONLY bit for cleanup.
        let _ok = unsafe { SetFileAttributesW(ro_wide.as_ptr(), before) };
    }

    #[test]
    fn directory_junction_is_refused_by_no_follow_and_secure_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("target_dir");
        let junction = tmp.path().join("junction_dir");
        std::fs::create_dir(&target).unwrap();

        let status = Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &junction.to_string_lossy(),
                &target.to_string_lossy(),
            ])
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J failed: {status}");

        let err_secure = secure_dir(&junction).unwrap_err();
        assert_eq!(
            err_secure.raw_os_error(),
            Some(ERROR_CANT_RESOLVE_FILENAME as i32)
        );

        let err_read = open_read_no_follow(&junction).unwrap_err();
        assert_eq!(
            err_read.raw_os_error(),
            Some(ERROR_CANT_RESOLVE_FILENAME as i32)
        );

        let mut opts = OpenOptions::new();
        opts.read(true);
        let err_open = open_no_follow(&mut opts, &junction).unwrap_err();
        assert!(
            matches!(
                err_open.raw_os_error(),
                Some(code) if code == ERROR_CANT_RESOLVE_FILENAME as i32 || code == ERROR_ACCESS_DENIED as i32
            ),
            "expected junction refusal, got: {err_open:?}"
        );
    }

    #[test]
    fn delete_posix_unlinks_name_immediately_with_live_reader() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("gen-1.pack");
        std::fs::write(&path, b"payload-v1").unwrap();

        // Keep an open reader handle with FILE_SHARE_DELETE (same as open_read_no_follow).
        let mut reader = open_read_no_follow(&path).unwrap();

        // W6: POSIX delete removes the directory entry immediately while reader is open.
        delete_posix(&path).unwrap();
        assert!(
            !path.exists(),
            "POSIX delete must unlink name even while reader handle is open"
        );

        // A new file can immediately reuse the exact same name!
        std::fs::write(&path, b"payload-v2").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"payload-v2");

        // The live reader still reads the original unlinked file's bytes.
        let mut buf = Vec::new();
        reader.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"payload-v1");
    }

    #[test]
    fn known_folder_computer_name_and_user_sid_succeed() {
        let app_data = local_app_data_dir().unwrap();
        assert!(app_data.is_absolute());
        assert!(app_data.exists());

        let host = computer_name().unwrap();
        assert!(!host.is_empty());

        let sid = super::super::current_user_sid_bytes().unwrap();
        assert!(sid.len() >= 8);
    }

    #[test]
    fn named_pipe_dacl_supports_multi_instance_and_blocks_duplicate_first() {
        let pipe_name = format!(r"\\.\pipe\deadbolt-os-test-dacl-{}", std::process::id());
        let wide = to_wide_nul(OsStr::new(&pipe_name)).unwrap();
        let mut sd = super::super::named_pipe_dacl().unwrap();
        let sa_ptr = sd
            .security_attributes_mut_ptr()
            .cast::<windows_sys::Win32::Security::SECURITY_ATTRIBUTES>();

        // 1. First instance with FILE_FLAG_FIRST_PIPE_INSTANCE | PIPE_REJECT_REMOTE_CLIENTS succeeds.
        // SAFETY: `wide` is NUL-terminated UTF-16 and `sa_ptr` points to a valid `SECURITY_ATTRIBUTES`.
        let first_raw = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                4096,
                4096,
                0,
                sa_ptr,
            )
        };
        assert_ne!(
            first_raw,
            INVALID_HANDLE_VALUE,
            "{}",
            io::Error::last_os_error()
        );
        // SAFETY: `first_raw` is a valid pipe handle owned by `first`.
        let first = unsafe { OwnedHandle::from_raw_handle(first_raw) };

        // 2. Duplicate FILE_FLAG_FIRST_PIPE_INSTANCE MUST fail with ERROR_ACCESS_DENIED.
        // SAFETY: `wide` and `sa_ptr` are valid.
        let dup_raw = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                4096,
                4096,
                0,
                sa_ptr,
            )
        };
        assert_eq!(dup_raw, INVALID_HANDLE_VALUE);
        // SAFETY: `GetLastError` reads this thread's last error slot.
        assert_eq!(unsafe { GetLastError() }, ERROR_ACCESS_DENIED);

        // 3. Second listening instance (without FILE_FLAG_FIRST_PIPE_INSTANCE) with the SAME DACL succeeds!
        // SAFETY: `wide` and `sa_ptr` are valid.
        let second_raw = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                4096,
                4096,
                0,
                sa_ptr,
            )
        };
        assert_ne!(
            second_raw,
            INVALID_HANDLE_VALUE,
            "{}",
            io::Error::last_os_error()
        );
        // SAFETY: `second_raw` is a valid pipe handle owned by `second`.
        let second = unsafe { OwnedHandle::from_raw_handle(second_raw) };

        drop(second);
        drop(first);
    }
}
