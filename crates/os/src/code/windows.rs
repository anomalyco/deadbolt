//! Zero-TOCTOU, handle-pinned, offline Windows Authenticode verification
//! (`WinVerifyTrust` + `WTHelper*` + `CertGetEnhancedKeyUsage`).
//!
//! # Offline Revocation & Root-Store Security Model
//!
//! All calls here run strictly offline (`WTD_REVOKE_NONE` +
//! `WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_DISABLE_MD2_MD4`) so peer verification
//! never stalls on OCSP/CRL network requests or captive portals. Because
//! `WinVerifyTrust` trusts certificates in the current user's writable
//! `CurrentUser\Root` store (and skips online revocation), a raw chain-valid
//! result alone does **not** prove the signer is Deadbolt or Microsoft.
//!
//! Therefore every trust decision MUST pin the expected primary signer leaf
//! SHA-256 thumbprint(s) via [`verify_process_image`] or
//! [`verify_authenticode_pinned`]. [`inspect_authenticode`] is provided solely
//! for diagnostics / extracting a thumbprint without making a trust decision.

#![expect(
    unsafe_code,
    reason = "WinVerifyTrust, WTHelper* chain inspection, CertGetEnhancedKeyUsage, CreateFileW and GetFinalPathNameByHandleW"
)]

use std::ffi::{CStr, OsString, c_void};
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr;
use std::slice;

use sha2::{Digest, Sha256};
use windows_sys::Win32::Foundation::{
    ERROR_CANT_RESOLVE_FILENAME, INVALID_HANDLE_VALUE, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Cryptography::{
    CERT_CONTEXT, CTL_USAGE, CertGetEnhancedKeyUsage,
};
use windows_sys::Win32::Security::WinTrust::{
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_DISABLE_MD2_MD4, WTD_REVOKE_NONE,
    WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE, WTHelperGetProvCertFromChain,
    WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_DATA, FILE_SHARE_READ,
    FILE_TYPE_DISK, GetFileInformationByHandle, GetFileType, GetFinalPathNameByHandleW,
    OPEN_EXISTING, SECURITY_ANONYMOUS, SECURITY_SQOS_PRESENT, SYNCHRONIZE, VOLUME_NAME_DOS,
};
use windows_sys::Win32::System::Threading::WaitForSingleObject;
use windows_sys::core::GUID;

use crate::process::{image_path_win32, is_alive};

/// PKIX Code Signing Extended Key Usage OID (`szOID_PKIX_KP_CODE_SIGNING`).
const CODE_SIGNING_EKU_OID: &[u8] = b"1.3.6.1.5.5.7.3.3";

/// Verified Authenticode signer facts extracted from the primary signer leaf
/// certificate of a handle-pinned binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticodeInfo {
    /// SHA-256 thumbprint of the primary signer leaf certificate's DER bytes.
    pub leaf_sha256: [u8; 32],
    /// Guaranteed `true` on success: the leaf certificate carries the PKIX
    /// Code Signing EKU (`1.3.6.1.5.5.7.3.3`).
    pub code_signing_eku: bool,
}

/// Stack RAII guard that ALWAYS runs `WinVerifyTrust(..., WTD_STATEACTION_CLOSE)`
/// on drop — even when `WTD_STATEACTION_VERIFY` returned an error — so
/// `hWVTStateData` never leaks.
struct WvtStateGuard {
    action: GUID,
    data: WINTRUST_DATA,
    needs_close: bool,
}

impl Drop for WvtStateGuard {
    fn drop(&mut self) {
        if self.needs_close {
            self.data.dwStateAction = WTD_STATEACTION_CLOSE;
            // SAFETY: `self.data` was previously passed to `WinVerifyTrust`
            // with `WTD_STATEACTION_VERIFY`; `WTD_STATEACTION_CLOSE` releases
            // its state handle. `INVALID_HANDLE_VALUE` is the documented
            // `HWND` for `WTD_UI_NONE`.
            let _closed: i32 = unsafe {
                WinVerifyTrust(
                    INVALID_HANDLE_VALUE,
                    &raw mut self.action,
                    (&raw mut self.data).cast::<c_void>(),
                )
            };
        }
    }
}

fn encode_wide_nul(path: &Path) -> io::Result<Vec<u16>> {
    let mut wide: Vec<u16> = Vec::with_capacity(path.as_os_str().len() + 1);
    for unit in path.as_os_str().encode_wide() {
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

/// Opens `path` with `FILE_READ_DATA | SYNCHRONIZE` and `FILE_SHARE_READ` ONLY
/// (blocking concurrent writes, renames, and deletes while the handle is held),
/// rejecting reparse points, directories, and non-disk objects.
fn open_share_pinned(wide_nul: &[u16]) -> io::Result<OwnedHandle> {
    let flags = FILE_FLAG_OPEN_REPARSE_POINT | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS;
    // SAFETY: `wide_nul` is NUL-terminated UTF-16; `FILE_SHARE_READ` pins the
    // file against concurrent writes, renames, or deletes while verifying.
    let raw = unsafe {
        CreateFileW(
            wide_nul.as_ptr(),
            FILE_READ_DATA | SYNCHRONIZE,
            FILE_SHARE_READ,
            ptr::null(),
            OPEN_EXISTING,
            flags,
            ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE || raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a newly opened file handle owned solely by `handle`.
    let handle = unsafe { OwnedHandle::from_raw_handle(raw) };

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
    Ok(handle)
}

fn final_dos_path(handle: BorrowedHandle<'_>) -> io::Result<PathBuf> {
    // SAFETY: passing null buffer and 0 length queries the required buffer size
    // including the trailing NUL.
    let needed = unsafe {
        GetFinalPathNameByHandleW(handle.as_raw_handle(), ptr::null_mut(), 0, VOLUME_NAME_DOS)
    };
    if needed == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buf = vec![0u16; needed as usize];
    // SAFETY: `buf` is writable for `needed` UTF-16 code units.
    let written = unsafe {
        GetFinalPathNameByHandleW(
            handle.as_raw_handle(),
            buf.as_mut_ptr(),
            needed,
            VOLUME_NAME_DOS,
        )
    };
    if written == 0 || written >= needed {
        return Err(io::Error::last_os_error());
    }
    buf.truncate(written as usize);
    Ok(PathBuf::from(OsString::from_wide(&buf)))
}

fn strip_dos_prefix(path: &Path) -> Vec<u16> {
    let wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    // Strip leading `\\?\` returned by `GetFinalPathNameByHandleW(VOLUME_NAME_DOS)`.
    const EXTENDED: [u16; 4] = [b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16];
    let stripped = wide.strip_prefix(&EXTENDED).unwrap_or(&wide);
    stripped.to_vec()
}

fn dos_paths_match(a: &Path, b: &Path) -> bool {
    let a = strip_dos_prefix(a);
    let b = strip_dos_prefix(b);
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b.iter()).all(|(&ca, &cb)| {
        let lower = |c: u16| {
            if (b'A' as u16..=b'Z' as u16).contains(&c) {
                c + 32
            } else {
                c
            }
        };
        lower(ca) == lower(cb)
    })
}

fn has_code_signing_eku(cert_ctx: *const CERT_CONTEXT) -> io::Result<bool> {
    let mut bytes_needed: u32 = 0;
    // SAFETY: `cert_ctx` is a valid `CERT_CONTEXT` owned by the live WVT state;
    // passing null `pusage` queries the required buffer size.
    if unsafe { CertGetEnhancedKeyUsage(cert_ctx, 0, ptr::null_mut(), &raw mut bytes_needed) } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let needed = usize::try_from(bytes_needed)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "EKU buffer size overflow"))?;
    if needed < size_of::<CTL_USAGE>() {
        return Ok(false);
    }
    let words = needed.div_ceil(size_of::<usize>());
    let mut buf = vec![0usize; words];
    let mut actual_bytes = u32::try_from(words * size_of::<usize>())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "EKU buffer overflow"))?;
    // SAFETY: `buf` is aligned to `usize` and writable for `actual_bytes` bytes.
    if unsafe {
        CertGetEnhancedKeyUsage(
            cert_ctx,
            0,
            buf.as_mut_ptr().cast::<CTL_USAGE>(),
            &raw mut actual_bytes,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `buf` holds a valid `CTL_USAGE` written by `CertGetEnhancedKeyUsage`.
    let usage = unsafe { ptr::read(buf.as_ptr().cast::<CTL_USAGE>()) };
    if usage.cUsageIdentifier == 0 || usage.rgpszUsageIdentifier.is_null() {
        return Ok(false);
    }
    let count = usize::try_from(usage.cUsageIdentifier)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "EKU count overflow"))?;
    // SAFETY: `rgpszUsageIdentifier` points into `buf` with `count` OID pointers.
    let oids = unsafe { slice::from_raw_parts(usage.rgpszUsageIdentifier, count) };
    for &oid_ptr in oids {
        if oid_ptr.is_null() {
            continue;
        }
        // SAFETY: `oid_ptr` is a non-null NUL-terminated ASCII OID inside `buf`.
        let oid = unsafe { CStr::from_ptr(oid_ptr.cast::<i8>()) };
        if oid.to_bytes() == CODE_SIGNING_EKU_OID {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Runs offline `WinVerifyTrust` against an already-opened, `FILE_SHARE_READ`-pinned
/// file handle and its NUL-terminated UTF-16 path, enforcing Code Signing EKU.
fn run_wvt_on_handle(
    handle: BorrowedHandle<'_>,
    wide_path_nul: &[u16],
) -> io::Result<AuthenticodeInfo> {
    let file_info_len = u32::try_from(size_of::<WINTRUST_FILE_INFO>())
        .map_err(|_| io::Error::other("WINTRUST_FILE_INFO size overflow"))?;
    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: file_info_len,
        pcwszFilePath: wide_path_nul.as_ptr(),
        hFile: handle.as_raw_handle(),
        pgKnownSubject: ptr::null_mut(),
    };

    let data_len = u32::try_from(size_of::<WINTRUST_DATA>())
        .map_err(|_| io::Error::other("WINTRUST_DATA size overflow"))?;
    let mut guard = WvtStateGuard {
        action: WINTRUST_ACTION_GENERIC_VERIFY_V2,
        data: WINTRUST_DATA {
            cbStruct: data_len,
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_NONE,
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: WINTRUST_DATA_0 {
                pFile: &raw mut file_info,
            },
            dwStateAction: WTD_STATEACTION_VERIFY,
            hWVTStateData: ptr::null_mut(),
            dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_DISABLE_MD2_MD4,
            ..WINTRUST_DATA::default()
        },
        needs_close: true,
    };

    // SAFETY: `guard.data` and `file_info` stay pinned on this stack frame for
    // both `VERIFY` and `guard`'s `Drop` (`CLOSE`), and `handle` stays open for
    // the entire call.
    let status = unsafe {
        WinVerifyTrust(
            INVALID_HANDLE_VALUE,
            &raw mut guard.action,
            (&raw mut guard.data).cast::<c_void>(),
        )
    };
    // Exact `== 0` check: any non-zero HRESULT means untrusted or invalid.
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status));
    }

    // SAFETY: `guard.data.hWVTStateData` was populated by a successful
    // `WinVerifyTrust(..., WTD_STATEACTION_VERIFY)` and remains valid until
    // `guard` drops.
    let prov_data = unsafe { WTHelperProvDataFromStateData(guard.data.hWVTStateData) };
    if prov_data.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing WinVerifyTrust provider data",
        ));
    }
    // SAFETY: `prov_data` is non-null and live until `guard` drops; index 0 is
    // the primary signer.
    let signer = unsafe { WTHelperGetProvSignerFromChain(prov_data, 0, 0, 0) };
    if signer.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing primary Authenticode signer",
        ));
    }
    // SAFETY: `signer` is non-null and live until `guard` drops; index 0 is the
    // leaf signer certificate.
    let prov_cert = unsafe { WTHelperGetProvCertFromChain(signer, 0) };
    if prov_cert.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing primary signer leaf certificate",
        ));
    }
    // SAFETY: `prov_cert` is non-null and valid until `guard` drops.
    let cert_ctx = unsafe { (*prov_cert).pCert };
    if cert_ctx.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "null CERT_CONTEXT on signer leaf",
        ));
    }
    // SAFETY: `cert_ctx` is non-null and valid until `guard` drops.
    let encoded_ptr = unsafe { (*cert_ctx).pbCertEncoded };
    // SAFETY: `cert_ctx` is non-null and valid until `guard` drops.
    let encoded_len = unsafe { (*cert_ctx).cbCertEncoded };
    let encoded_len_usize = usize::try_from(encoded_len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "cert length overflow"))?;
    if encoded_ptr.is_null() || encoded_len_usize == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty signer leaf certificate DER",
        ));
    }
    // SAFETY: `encoded_ptr` points to `encoded_len_usize` DER bytes owned by
    // the live WVT state until `guard` drops.
    let der = unsafe { slice::from_raw_parts(encoded_ptr, encoded_len_usize) };
    let leaf_sha256: [u8; 32] = Sha256::digest(der).into();

    if !has_code_signing_eku(cert_ctx)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "signer certificate lacks Code Signing EKU (1.3.6.1.5.5.7.3.3)",
        ));
    }

    Ok(AuthenticodeInfo {
        leaf_sha256,
        code_signing_eku: true,
    })
}

/// Inspects a file's offline Authenticode signature and Code Signing EKU
/// without pinning the signer leaf thumbprint.
///
/// **Security warning:** because Windows `WinVerifyTrust` trusts the current
/// user's writable `CurrentUser\Root` store (and runs offline with
/// `WTD_REVOKE_NONE`), this function alone MUST NOT be used for peer trust
/// decisions. Use [`verify_authenticode_pinned`] or [`verify_process_image`]
/// with an explicit allowlist of leaf SHA-256 thumbprints.
pub fn inspect_authenticode(path: &Path) -> io::Result<AuthenticodeInfo> {
    let wide = encode_wide_nul(path)?;
    let handle = open_share_pinned(&wide)?;
    run_wvt_on_handle(handle.as_handle(), &wide)
}

/// Verifies an already-opened, `FILE_SHARE_READ`-pinned file handle's offline
/// Authenticode signature, enforcing Code Signing EKU (`1.3.6.1.5.5.7.3.3`)
/// and requiring the primary signer leaf SHA-256 thumbprint to appear in
/// `allowed_leaf_sha256`.
pub(crate) fn verify_handle_pinned(
    handle: BorrowedHandle<'_>,
    wide_path_nul: &[u16],
    allowed_leaf_sha256: &[[u8; 32]],
) -> io::Result<AuthenticodeInfo> {
    if allowed_leaf_sha256.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "allowed_leaf_sha256 allowlist must not be empty",
        ));
    }
    let info = run_wvt_on_handle(handle, wide_path_nul)?;
    if !allowed_leaf_sha256.contains(&info.leaf_sha256) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "signer leaf SHA-256 thumbprint is not in allowed_leaf_sha256",
        ));
    }
    Ok(info)
}

/// Verifies `path`'s offline Authenticode signature on a `FILE_SHARE_READ`-pinned
/// handle, enforces Code Signing EKU (`1.3.6.1.5.5.7.3.3`), and requires the
/// primary signer leaf certificate's SHA-256 thumbprint to appear in
/// `allowed_leaf_sha256` (defeating `CurrentUser\Root` self-minted cert attacks).
pub fn verify_authenticode_pinned(
    path: &Path,
    allowed_leaf_sha256: &[[u8; 32]],
) -> io::Result<AuthenticodeInfo> {
    if allowed_leaf_sha256.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "allowed_leaf_sha256 allowlist must not be empty",
        ));
    }
    let info = inspect_authenticode(path)?;
    if !allowed_leaf_sha256.contains(&info.leaf_sha256) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "signer leaf SHA-256 thumbprint is not in allowed_leaf_sha256",
        ));
    }
    Ok(info)
}

/// Zero-TOCTOU, rename-safe verification of a live process's executable image:
///
/// 1. Reads the live Win32 image path `p1` via `QueryFullProcessImageNameW(..., 0)`.
/// 2. Opens `hFile` with `FILE_READ_DATA | SYNCHRONIZE` and `FILE_SHARE_READ`
///    only (blocking renames/writes while open) and rejects reparse points.
/// 3. Re-reads live path `p2` from `process_handle`, verifies `p1 == p2`,
///    verifies `GetFinalPathNameByHandleW(hFile, VOLUME_NAME_DOS)` matches `p1`,
///    and verifies `process_handle` is still alive (`WaitForSingleObject == WAIT_TIMEOUT`).
/// 4. Runs offline `WinVerifyTrust` on that pinned `hFile`, enforces Code
///    Signing EKU (`1.3.6.1.5.5.7.3.3`), and requires `allowed_leaf_sha256` to
///    contain the primary signer leaf SHA-256 thumbprint.
pub fn verify_process_image(
    process_handle: BorrowedHandle<'_>,
    allowed_leaf_sha256: &[[u8; 32]],
) -> io::Result<AuthenticodeInfo> {
    if allowed_leaf_sha256.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "allowed_leaf_sha256 allowlist must not be empty",
        ));
    }

    let p1 = image_path_win32(process_handle)?;
    let wide = encode_wide_nul(&p1)?;
    let file_handle = open_share_pinned(&wide)?;

    let p2 = image_path_win32(process_handle)?;
    if !dos_paths_match(&p1, &p2) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "process image path changed during verification",
        ));
    }

    let final_path = final_dos_path(file_handle.as_handle())?;
    if !dos_paths_match(&final_path, &p1) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "pinned executable handle does not match live process image path",
        ));
    }

    // Confirm the process is still alive after pinning its executable handle.
    // SAFETY: `WaitForSingleObject` with timeout 0 polls process signaling state.
    let wait = unsafe { WaitForSingleObject(process_handle.as_raw_handle(), 0) };
    let still_alive = if wait == WAIT_TIMEOUT {
        is_alive(process_handle)
    } else {
        false
    };
    if !still_alive {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "process exited before executable verification completed",
        ));
    }

    let info = run_wvt_on_handle(file_handle.as_handle(), &wide)?;
    if !allowed_leaf_sha256.contains(&info.leaf_sha256) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "process signer leaf SHA-256 thumbprint is not in allowed_leaf_sha256",
        ));
    }
    Ok(info)
}

#[cfg(test)]
mod tests {
    use std::os::windows::io::AsHandle;
    use std::process::{Command, Stdio};

    use super::*;
    use crate::process::open_process_limited;

    #[test]
    fn wintrust_dll_verifies_pinned_and_rejects_unpinned_or_wrong_pin() {
        let system_root = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let dll = system_root.join(r"System32\wintrust.dll");

        let info = inspect_authenticode(&dll).unwrap();
        assert!(info.code_signing_eku);
        assert_ne!(info.leaf_sha256, [0u8; 32]);

        // Matching leaf pin succeeds.
        let verified = verify_authenticode_pinned(&dll, &[info.leaf_sha256]).unwrap();
        assert_eq!(verified, info);

        // Empty allowlist fails closed.
        let empty_err = verify_authenticode_pinned(&dll, &[]).unwrap_err();
        assert_eq!(empty_err.kind(), io::ErrorKind::PermissionDenied);

        // Mismatched pin fails closed (defeats CurrentUser\Root self-minted certs).
        let mut wrong = info.leaf_sha256;
        wrong[0] ^= 0xff;
        let wrong_err = verify_authenticode_pinned(&dll, &[wrong]).unwrap_err();
        assert_eq!(wrong_err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn verify_process_image_enforces_leaf_pin_on_live_process() {
        let system_root = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let cmd_exe = system_root.join(r"System32\cmd.exe");

        // Spawn a live signed Windows binary waiting on stdin EOF.
        let mut child = Command::new(&cmd_exe)
            .args(["/C", "findstr", "^"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();

        let proc_handle = open_process_limited(child.id()).unwrap();

        // Empty allowlist MUST fail closed.
        let empty_err = verify_process_image(proc_handle.as_handle(), &[]).unwrap_err();
        assert_eq!(empty_err.kind(), io::ErrorKind::PermissionDenied);

        // Wrong pin MUST fail closed (either pin mismatch or TRUST_E_NOSIGNATURE
        // when the inbox binary is catalog-signed rather than embedded-signed).
        let wrong_pin = [0x11u8; 32];
        if let Ok(expected) = inspect_authenticode(&cmd_exe) {
            let wrong_err =
                verify_process_image(proc_handle.as_handle(), &[wrong_pin]).unwrap_err();
            assert_eq!(wrong_err.kind(), io::ErrorKind::PermissionDenied);
            let verified =
                verify_process_image(proc_handle.as_handle(), &[expected.leaf_sha256]).unwrap();
            assert_eq!(verified, expected);
        } else {
            assert!(verify_process_image(proc_handle.as_handle(), &[wrong_pin]).is_err());
        }

        // Unsigned test process (`std::process::id()`) MUST also fail closed.
        let me = open_process_limited(std::process::id()).unwrap();
        assert!(verify_process_image(me.as_handle(), &[wrong_pin]).is_err());

        drop(child.stdin.take());
        drop(child.wait());
    }

    #[test]
    fn unsigned_file_fails_authenticode_verification() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("unsigned.bin");
        std::fs::write(&file, b"not a signed PE binary").unwrap();
        assert!(inspect_authenticode(&file).is_err());
        assert!(verify_authenticode_pinned(&file, &[[0xaa; 32]]).is_err());
    }
}
