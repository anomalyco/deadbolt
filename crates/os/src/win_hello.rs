//! Windows Hello hardware proof, RSASSA-PKCS1-v1_5 verification, VBS per-boot
//! `ECDH_P256` keys (`0x60000`), TPM 2.0 `MS_PLATFORM_CRYPTO_PROVIDER`
//! ephemeral `OpaqueKeyBlob`, and non-elevated `IShellItem2` BitLocker
//! protection checks.
//!
//! All Win32 CNG / CryptoAPI / COM FFI stays confined to this module with one
//! unsafe operation per `unsafe` block and explicit RAII handle cleanup.

#![expect(
    unsafe_code,
    reason = "Windows CNG (NCrypt/BCrypt), CryptDecodeObjectEx/CryptImportPublicKeyInfoEx2, and IShellItem2 BitLocker property queries"
)]

use std::ffi::{OsStr, c_void};
use std::io;
use std::path::{Path, PathBuf};
use std::ptr;

use sha2::{Digest, Sha256};
use windows_sys::Win32::Foundation::{LocalFree, PROPERTYKEY, RPC_E_CHANGED_MODE, S_FALSE, S_OK};
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_ALG_HANDLE, BCRYPT_ECCPUBLIC_BLOB, BCRYPT_ECDH_P256_ALGORITHM, BCRYPT_KDF_HASH,
    BCRYPT_KEY_HANDLE, BCRYPT_KEY_STRENGTH, BCRYPT_OPAQUE_KEY_BLOB, BCRYPT_PAD_PKCS1,
    BCRYPT_PKCS1_PADDING_INFO, BCRYPT_RSAPUBLIC_BLOB, BCRYPT_RSAPUBLIC_MAGIC,
    BCRYPT_SHA256_ALGORITHM, BCryptBuffer, BCryptBufferDesc, BCryptDestroyKey, BCryptExportKey,
    BCryptGetProperty, BCryptVerifySignature, CERT_PUBLIC_KEY_INFO, CRYPT_DECODE_ALLOC_FLAG,
    CryptDecodeObjectEx, CryptImportPublicKeyInfoEx2, KDF_HASH_ALGORITHM, MS_KEY_STORAGE_PROVIDER,
    MS_NGC_KEY_STORAGE_PROVIDER, MS_PLATFORM_CRYPTO_PROVIDER, NCRYPT_HANDLE,
    NCRYPT_IMPL_HARDWARE_FLAG, NCRYPT_IMPL_SOFTWARE_FLAG, NCRYPT_IMPL_TYPE_PROPERTY,
    NCRYPT_KEY_HANDLE, NCRYPT_PCP_TPM_VERSION_PROPERTY, NCRYPT_PROV_HANDLE, NCRYPT_SECRET_HANDLE,
    NCRYPT_SILENT_FLAG, NCryptCreatePersistedKey, NCryptDeleteKey, NCryptDeriveKey, NCryptEnumKeys,
    NCryptExportKey, NCryptFinalizeKey, NCryptFreeBuffer, NCryptFreeObject, NCryptGetProperty,
    NCryptImportKey, NCryptKeyName, NCryptOpenKey, NCryptOpenStorageProvider,
    NCryptSecretAgreement, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO,
};
use windows_sys::Win32::Storage::FileSystem::GetVolumePathNameW;
use windows_sys::Win32::System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx, CoUninitialize};
use windows_sys::Win32::UI::Shell::SHCreateItemFromParsingName;
use windows_sys::core::GUID;
use zeroize::Zeroizing;

use crate::fs::windows::to_wide_nul;
pub use crate::fs::{
    delete_volatile_session_secret, read_volatile_session_secret, write_volatile_session_secret,
};

/// `NCRYPT_REQUIRE_VBS_FLAG` (`0x20000`) | `NCRYPT_USE_PER_BOOT_KEY_FLAG` (`0x40000`).
pub const NCRYPT_VBS_PER_BOOT_FLAGS: u32 = 0x0002_0000 | 0x0004_0000;
const NCRYPT_OVERWRITE_KEY_FLAG: u32 = 0x0000_0080;
const NTE_NO_MORE_ITEMS: i32 = 0x8009_002a_u32 as i32;
const NTE_BAD_KEYSET: i32 = 0x8009_0016_u32 as i32;
const NTE_NOT_FOUND: i32 = 0x8009_0011_u32 as i32;
const BCRYPTBUFFER_VERSION: u32 = 0;

/// Minimum RSA modulus strength (bits) accepted for Windows Hello keys.
const MIN_RSA_BITS: u32 = 2048;

/// `IID_IShellItem2` (`7e9fb0d3-919f-4307-ab2e-9b1860310c93`).
const IID_ISHELLITEM2: GUID = GUID {
    data1: 0x7e9f_b0d3,
    data2: 0x919f,
    data3: 0x4307,
    data4: [0xab, 0x2e, 0x9b, 0x18, 0x60, 0x31, 0x0c, 0x93],
};

/// `PKEY_Volume_BitLockerProtection` (`2d15a9a1-a556-4189-91ad-027458f11a07`, pid `1717`).
const PKEY_VOLUME_BITLOCKER_PROTECTION: PROPERTYKEY = PROPERTYKEY {
    fmtid: GUID {
        data1: 0x2d15_a9a1,
        data2: 0xa556,
        data3: 0x4189,
        data4: [0x91, 0xad, 0x02, 0x74, 0x58, 0xf1, 0x1a, 0x07],
    },
    pid: 1717,
};

struct NcryptHandle(NCRYPT_HANDLE);

impl Drop for NcryptHandle {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: `self.0` is an owned NCrypt provider/key/secret handle.
            let _ = unsafe { NCryptFreeObject(self.0) };
        }
    }
}

struct BcryptKey(BCRYPT_KEY_HANDLE);

impl Drop for BcryptKey {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is an owned BCrypt key handle.
            let _ = unsafe { BCryptDestroyKey(self.0) };
        }
    }
}

fn hr_err(ctx: &str, hr: i32) -> io::Error {
    io::Error::other(format!("{ctx}: HRESULT/NTSTATUS 0x{:08x}", hr as u32))
}

fn open_provider(name: *const u16) -> io::Result<NcryptHandle> {
    let mut prov: NCRYPT_PROV_HANDLE = 0;
    // SAFETY: `name` is a static NUL-terminated wide provider name constant.
    let hr = unsafe { NCryptOpenStorageProvider(&raw mut prov, name, 0) };
    if hr != 0 || prov == 0 {
        return Err(hr_err("NCryptOpenStorageProvider", hr));
    }
    Ok(NcryptHandle(prov))
}

fn ncrypt_get_u32(handle: NCRYPT_HANDLE, prop: *const u16) -> io::Result<u32> {
    let mut val: u32 = 0;
    let mut out_len: u32 = 0;
    // SAFETY: `handle` is live, `prop` is NUL-terminated UTF-16, and `val` is 4 writable bytes.
    let hr = unsafe {
        NCryptGetProperty(
            handle,
            prop,
            (&raw mut val).cast::<u8>(),
            4,
            &raw mut out_len,
            0,
        )
    };
    if hr != 0 || out_len != 4 {
        return Err(hr_err("NCryptGetProperty(u32)", hr));
    }
    Ok(val)
}

/// Hardware TPM 2.0 probe result from `MS_PLATFORM_CRYPTO_PROVIDER`
/// (non-elevated; NEVER calls WMI `Win32_Tpm`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tpm2Status {
    pub hardware: bool,
    pub version: u32,
}

impl Tpm2Status {
    /// True when backed by a hardware TPM 2.0 (`version >= 0x0002_0000`).
    pub fn is_hardware_tpm2(self) -> bool {
        self.hardware && self.version >= 0x0002_0000
    }
}

/// Probes `MS_PLATFORM_CRYPTO_PROVIDER` non-elevated for a hardware TPM 2.0.
pub fn probe_tpm2_hardware() -> io::Result<Tpm2Status> {
    let prov = open_provider(MS_PLATFORM_CRYPTO_PROVIDER)?;
    let impl_type = ncrypt_get_u32(prov.0, NCRYPT_IMPL_TYPE_PROPERTY)?;
    let hardware = (impl_type & NCRYPT_IMPL_HARDWARE_FLAG) != 0
        && (impl_type & NCRYPT_IMPL_SOFTWARE_FLAG) == 0;
    // `NCRYPT_PCP_TPM_VERSION_PROPERTY` may return a 4-byte DWORD (`0x00020000`
    // or `2`) or a UTF-16 string (`"2.0"`). Parse both cleanly while failing
    // closed on anything below 2.0.
    let version = match ncrypt_get_u32(prov.0, NCRYPT_PCP_TPM_VERSION_PROPERTY) {
        Ok(2) => 0x0002_0000,
        Ok(v) => v,
        Err(_) => parse_tpm_version_string(prov.0)?,
    };
    Ok(Tpm2Status { hardware, version })
}

fn parse_tpm_version_string(prov: NCRYPT_HANDLE) -> io::Result<u32> {
    let mut needed: u32 = 0;
    // SAFETY: size query on live provider handle.
    let hr = unsafe {
        NCryptGetProperty(
            prov,
            NCRYPT_PCP_TPM_VERSION_PROPERTY,
            ptr::null_mut(),
            0,
            &raw mut needed,
            0,
        )
    };
    if hr != 0 || needed == 0 || needed > 256 || !needed.is_multiple_of(2) {
        return Err(hr_err("NCryptGetProperty(PCP_TPM_VERSION)", hr));
    }
    let mut buf = vec![0u16; (needed / 2) as usize];
    let mut actual: u32 = 0;
    // SAFETY: `buf` is writable for `needed` bytes.
    let hr = unsafe {
        NCryptGetProperty(
            prov,
            NCRYPT_PCP_TPM_VERSION_PROPERTY,
            buf.as_mut_ptr().cast::<u8>(),
            needed,
            &raw mut actual,
            0,
        )
    };
    if hr != 0 {
        return Err(hr_err("NCryptGetProperty(PCP_TPM_VERSION)", hr));
    }
    let text = String::from_utf16_lossy(&buf);
    let trimmed = text.trim_end_matches('\0').trim();
    if let Some((maj, min)) = trimmed.split_once('.') {
        let maj: u32 = maj
            .parse()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad TPM major version"))?;
        let min: u32 = min
            .parse()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad TPM minor version"))?;
        return Ok((maj << 16) | (min & 0xffff));
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        format!("unrecognized PCP_TPM_VERSION {trimmed:?}"),
    ))
}

/// Pure predicate checking `NgcKeyImplType`: requires `NCRYPT_IMPL_HARDWARE_FLAG`
/// (`0x1`) set and `NCRYPT_IMPL_SOFTWARE_FLAG` (`0x2`) clear.
pub fn is_hardware_ngc_impl_type(impl_type: u32) -> bool {
    (impl_type & NCRYPT_IMPL_HARDWARE_FLAG) != 0 && (impl_type & NCRYPT_IMPL_SOFTWARE_FLAG) == 0
}

/// Extracts `(public_exponent, modulus)` big-endian byte slices from a
/// `BCRYPT_RSAPUBLIC_BLOB` (`BCRYPT_RSAKEY_BLOB` header + exponent + modulus),
/// enforcing `BCRYPT_RSAPUBLIC_MAGIC` and at least `MIN_RSA_BITS` bits.
pub fn parse_bcrypt_rsa_public_blob(blob: &[u8]) -> io::Result<(&[u8], &[u8])> {
    const HDR_LEN: usize = 24;
    if blob.len() < HDR_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "BCRYPT_RSAPUBLIC_BLOB shorter than 24-byte header",
        ));
    }
    let read_u32 = |off: usize| -> u32 {
        u32::from_le_bytes([blob[off], blob[off + 1], blob[off + 2], blob[off + 3]])
    };
    let magic = read_u32(0);
    let bit_length = read_u32(4);
    let cb_pub_exp = read_u32(8) as usize;
    let cb_modulus = read_u32(12) as usize;
    let cb_prime1 = read_u32(16);
    let cb_prime2 = read_u32(20);
    if magic != BCRYPT_RSAPUBLIC_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected RSA blob magic 0x{magic:08x}"),
        ));
    }
    if bit_length < MIN_RSA_BITS {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("RSA public key strength {bit_length} bits is below {MIN_RSA_BITS}"),
        ));
    }
    if cb_pub_exp == 0 || cb_modulus == 0 || cb_prime1 != 0 || cb_prime2 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed BCRYPT_RSAPUBLIC_BLOB component sizes",
        ));
    }
    let expected_len = HDR_LEN
        .checked_add(cb_pub_exp)
        .and_then(|v| v.checked_add(cb_modulus))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "RSA blob size overflow"))?;
    if blob.len() != expected_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "BCRYPT_RSAPUBLIC_BLOB length mismatch: got {}, expected {expected_len}",
                blob.len()
            ),
        ));
    }
    let exp = &blob[HDR_LEN..HDR_LEN + cb_pub_exp];
    let modulus = &blob[HDR_LEN + cb_pub_exp..expected_len];
    Ok((exp, modulus))
}

fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let first_nz = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    &bytes[first_nz..]
}

/// Compares the canonical big-endian `(exponent, modulus)` of two
/// `BCRYPT_RSAPUBLIC_BLOB` buffers.
pub fn rsa_public_blobs_match(a: &[u8], b: &[u8]) -> io::Result<bool> {
    let (exp_a, mod_a) = parse_bcrypt_rsa_public_blob(a)?;
    let (exp_b, mod_b) = parse_bcrypt_rsa_public_blob(b)?;
    let exp_a = strip_leading_zeros(exp_a);
    let mod_a = strip_leading_zeros(mod_a);
    let exp_b = strip_leading_zeros(exp_b);
    let mod_b = strip_leading_zeros(mod_b);
    if exp_a.is_empty() || mod_a.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "RSA public key has zero exponent or modulus",
        ));
    }
    Ok(exp_a == exp_b && mod_a == mod_b)
}

fn export_bcrypt_blob(key: BCRYPT_KEY_HANDLE, blob_type: *const u16) -> io::Result<Vec<u8>> {
    let mut needed: u32 = 0;
    // SAFETY: size query for exporting `blob_type` from live BCrypt key `key`.
    let st = unsafe {
        BCryptExportKey(
            key,
            ptr::null_mut(),
            blob_type,
            ptr::null_mut(),
            0,
            &raw mut needed,
            0,
        )
    };
    if st != 0 || needed == 0 {
        return Err(hr_err("BCryptExportKey(size)", st));
    }
    let mut out = vec![0u8; needed as usize];
    let mut actual: u32 = 0;
    // SAFETY: `out` is writable for `needed` bytes.
    let st = unsafe {
        BCryptExportKey(
            key,
            ptr::null_mut(),
            blob_type,
            out.as_mut_ptr(),
            needed,
            &raw mut actual,
            0,
        )
    };
    if st != 0 {
        return Err(hr_err("BCryptExportKey", st));
    }
    out.truncate(actual as usize);
    Ok(out)
}

/// Non-interactively opens the enrolled Windows Hello NGC container on
/// `MS_NGC_KEY_STORAGE_PROVIDER` (`NCRYPT_SILENT_FLAG = 0x40`), asserts that
/// `NgcKeyImplType` is strictly hardware-backed (`HARDWARE` set, `SOFTWARE`
/// clear), and cross-checks that `BCRYPT_RSAPUBLIC_BLOB` exported from that
/// exact `NCRYPT_KEY_HANDLE` has the same `(exponent, modulus)` as
/// `expected_spki_der`.
pub fn verify_ngc_key_is_hardware(cred_name: &str, expected_spki_der: &[u8]) -> io::Result<u32> {
    let expected_key = import_spki_as_bcrypt_key(expected_spki_der)?;
    let expected_blob = export_bcrypt_blob(expected_key.0, BCRYPT_RSAPUBLIC_BLOB)?;

    let prov = open_provider(MS_NGC_KEY_STORAGE_PROVIDER)?;
    let key = open_ngc_key_silent(prov.0, cred_name)?;
    let prop = to_wide_nul(OsStr::new("NgcKeyImplType"))?;
    let impl_type = ncrypt_get_u32(key.0, prop.as_ptr())?;
    if !is_hardware_ngc_impl_type(impl_type) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "Windows Hello key is not hardware-backed (NgcKeyImplType=0x{impl_type:x}); refusing software fallback"
            ),
        ));
    }
    let ngc_blob = export_ncrypt_blob(key.0, BCRYPT_RSAPUBLIC_BLOB)?;
    if !rsa_public_blobs_match(&ngc_blob, &expected_blob)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Windows Hello NGC container public key does not match enrolled SPKI",
        ));
    }
    Ok(impl_type)
}

fn open_ngc_key_silent(prov: NCRYPT_PROV_HANDLE, cred_name: &str) -> io::Result<NcryptHandle> {
    let direct = to_wide_nul(OsStr::new(cred_name))?;
    let mut key: NCRYPT_KEY_HANDLE = 0;
    // SAFETY: opens NGC key silently (`NCRYPT_SILENT_FLAG = 0x40`).
    let hr = unsafe { NCryptOpenKey(prov, &raw mut key, direct.as_ptr(), 0, NCRYPT_SILENT_FLAG) };
    if hr == 0 && key != 0 {
        return Ok(NcryptHandle(key));
    }

    // WinRT `KeyCredentialManager` stores keys under a SID/app-scoped container
    // name ending in `/<cred_name>` inside `MS_NGC_KEY_STORAGE_PROVIDER`.
    let suffix = format!("/{cred_name}");
    let mut enum_state: *mut c_void = ptr::null_mut();
    struct EnumGuard(*mut c_void);
    impl Drop for EnumGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is an `NCryptEnumKeys` state pointer.
                let _ = unsafe { NCryptFreeBuffer(self.0) };
            }
        }
    }
    let mut state_guard = EnumGuard(ptr::null_mut());
    loop {
        let mut item: *mut NCryptKeyName = ptr::null_mut();
        // SAFETY: enumerates NGC keys silently on live provider `prov`.
        let ehr = unsafe {
            NCryptEnumKeys(
                prov,
                ptr::null(),
                &raw mut item,
                &raw mut enum_state,
                NCRYPT_SILENT_FLAG,
            )
        };
        state_guard.0 = enum_state;
        if ehr == NTE_NO_MORE_ITEMS {
            break;
        }
        if ehr != 0 || item.is_null() {
            return Err(hr_err("NCryptEnumKeys(MS_NGC_KEY_STORAGE_PROVIDER)", ehr));
        }
        struct KeyNameGuard(*mut c_void);
        impl Drop for KeyNameGuard {
            fn drop(&mut self) {
                if !self.0.is_null() {
                    // SAFETY: `self.0` was allocated by `NCryptEnumKeys`.
                    let _ = unsafe { NCryptFreeBuffer(self.0) };
                }
            }
        }
        let _item_guard = KeyNameGuard(item.cast::<c_void>());
        // SAFETY: `item` is non-null and populated by `NCryptEnumKeys`.
        let name_ptr = unsafe { (*item).pszName };
        if name_ptr.is_null() {
            continue;
        }
        let found = wide_ptr_to_string(name_ptr);
        if found == cred_name || found.ends_with(&suffix) {
            let mut found_key: NCRYPT_KEY_HANDLE = 0;
            // SAFETY: `name_ptr` is NUL-terminated UTF-16 owned by `_item_guard`.
            let ohr =
                unsafe { NCryptOpenKey(prov, &raw mut found_key, name_ptr, 0, NCRYPT_SILENT_FLAG) };
            if ohr == 0 && found_key != 0 {
                return Ok(NcryptHandle(found_key));
            }
            return Err(hr_err("NCryptOpenKey(NGC)", ohr));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "enrolled Windows Hello NGC key not found in Microsoft Passport Key Storage Provider",
    ))
}

fn wide_ptr_to_string(ptr_w: *const u16) -> String {
    let mut len = 0usize;
    while len < 4096 {
        // SAFETY: computes pointer to next UTF-16 code unit within NUL-terminated Win32 string.
        let elem = unsafe { ptr_w.add(len) };
        // SAFETY: `elem` points to a readable UTF-16 code unit.
        let unit = unsafe { *elem };
        if unit == 0 {
            break;
        }
        len += 1;
    }
    // SAFETY: `ptr_w` has `len` readable UTF-16 code units.
    let slice = unsafe { std::slice::from_raw_parts(ptr_w, len) };
    String::from_utf16_lossy(slice)
}

fn import_spki_as_bcrypt_key(spki_der: &[u8]) -> io::Result<BcryptKey> {
    if spki_der.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty SPKI"));
    }
    let spki_len = u32::try_from(spki_der.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "SPKI too large"))?;

    let mut decoded_ptr: *mut c_void = ptr::null_mut();
    let mut decoded_len: u32 = 0;
    // SAFETY: `CRYPT_DECODE_ALLOC_FLAG` allocates the decoded `CERT_PUBLIC_KEY_INFO`
    // via `LocalAlloc`, freed below by `LocalGuard`.
    let ok = unsafe {
        CryptDecodeObjectEx(
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            X509_PUBLIC_KEY_INFO,
            spki_der.as_ptr(),
            spki_len,
            CRYPT_DECODE_ALLOC_FLAG,
            ptr::null(),
            (&raw mut decoded_ptr).cast::<c_void>(),
            &raw mut decoded_len,
        )
    };
    if ok == 0 || decoded_ptr.is_null() {
        return Err(io::Error::last_os_error());
    }
    struct LocalGuard(*mut c_void);
    impl Drop for LocalGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `CryptDecodeObjectEx(..., CRYPT_DECODE_ALLOC_FLAG)`.
                let _ = unsafe { LocalFree(self.0) };
            }
        }
    }
    let _local = LocalGuard(decoded_ptr);

    let mut raw_key: BCRYPT_KEY_HANDLE = ptr::null_mut();
    // SAFETY: `decoded_ptr` points to a valid `CERT_PUBLIC_KEY_INFO`.
    let ok = unsafe {
        CryptImportPublicKeyInfoEx2(
            X509_ASN_ENCODING,
            decoded_ptr.cast::<CERT_PUBLIC_KEY_INFO>(),
            0,
            ptr::null(),
            &raw mut raw_key,
        )
    };
    if ok == 0 || raw_key.is_null() {
        return Err(io::Error::last_os_error());
    }
    let key = BcryptKey(raw_key);

    // Enforce >= 2048-bit key strength.
    let mut bits: u32 = 0;
    let mut out_len: u32 = 0;
    // SAFETY: `key.0` is a live BCrypt public key handle.
    let st = unsafe {
        BCryptGetProperty(
            key.0 as BCRYPT_ALG_HANDLE,
            BCRYPT_KEY_STRENGTH,
            (&raw mut bits).cast::<u8>(),
            4,
            &raw mut out_len,
            0,
        )
    };
    if st != 0 || bits < MIN_RSA_BITS {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("RSA public key strength {bits} bits is below {MIN_RSA_BITS}"),
        ));
    }
    Ok(key)
}

/// Verifies an RSASSA-PKCS1-v1_5 / SHA-256 signature offline against a DER
/// X.509 `SubjectPublicKeyInfo` (`spki_der`), enforcing at least 2048-bit RSA.
pub fn verify_rsa_pkcs1_sha256(
    spki_der: &[u8],
    message: &[u8],
    signature: &[u8],
) -> io::Result<()> {
    if spki_der.is_empty() || signature.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty SPKI or signature",
        ));
    }
    let sig_len = u32::try_from(signature.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "signature too large"))?;
    let key = import_spki_as_bcrypt_key(spki_der)?;

    let digest: [u8; 32] = Sha256::digest(message).into();
    let pad = BCRYPT_PKCS1_PADDING_INFO {
        pszAlgId: BCRYPT_SHA256_ALGORITHM,
    };
    // SAFETY: `key.0` is a live RSA public key, `pad` references static `L"SHA256"`,
    // `digest` is 32 bytes, and `signature` has `sig_len` bytes.
    let status = unsafe {
        BCryptVerifySignature(
            key.0,
            (&raw const pad).cast::<c_void>(),
            digest.as_ptr(),
            32,
            signature.as_ptr(),
            sig_len,
            BCRYPT_PAD_PKCS1,
        )
    };
    if status != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "RSASSA-PKCS1-v1_5/SHA-256 verification failed (0x{:08x})",
                status as u32
            ),
        ));
    }
    Ok(())
}

/// Derives a 32-byte key from an `NCryptSecretAgreement` handle using
/// `BCRYPT_KDF_HASH` with `SHA256`, which is supported by both
/// `MS_KEY_STORAGE_PROVIDER` (VBS) and `MS_PLATFORM_CRYPTO_PROVIDER` (TPM 2.0).
fn derive_agreement_sha256(
    priv_key: NCRYPT_KEY_HANDLE,
    pub_key: NCRYPT_KEY_HANDLE,
) -> io::Result<Zeroizing<[u8; 32]>> {
    let mut raw_secret: NCRYPT_SECRET_HANDLE = 0;
    // SAFETY: both `priv_key` and `pub_key` are live ECDH_P256 handles in the same provider.
    let hr = unsafe { NCryptSecretAgreement(priv_key, pub_key, &raw mut raw_secret, 0) };
    if hr != 0 || raw_secret == 0 {
        return Err(hr_err("NCryptSecretAgreement", hr));
    }
    let secret = NcryptHandle(raw_secret);

    // Wide NUL-terminated "SHA256" (7 UTF-16 code units = 14 bytes).
    let mut sha256_w: [u16; 7] = [
        b'S' as u16,
        b'H' as u16,
        b'A' as u16,
        b'2' as u16,
        b'5' as u16,
        b'6' as u16,
        0,
    ];
    let mut param = BCryptBuffer {
        cbBuffer: (sha256_w.len() * 2) as u32,
        BufferType: KDF_HASH_ALGORITHM,
        pvBuffer: sha256_w.as_mut_ptr().cast::<c_void>(),
    };
    let desc = BCryptBufferDesc {
        ulVersion: BCRYPTBUFFER_VERSION,
        cBuffers: 1,
        pBuffers: &raw mut param,
    };

    let mut derived = Zeroizing::new([0u8; 32]);
    let mut out_len: u32 = 0;
    // SAFETY: `secret.0` is live, `desc` points to valid `BCryptBuffer`, and `derived` is 32 bytes.
    let hr = unsafe {
        NCryptDeriveKey(
            secret.0,
            BCRYPT_KDF_HASH,
            &raw const desc,
            derived.as_mut_ptr(),
            32,
            &raw mut out_len,
            0,
        )
    };
    if hr != 0 || out_len != 32 {
        return Err(hr_err("NCryptDeriveKey(HASH/SHA256)", hr));
    }
    Ok(derived)
}

fn export_ncrypt_blob(key: NCRYPT_KEY_HANDLE, blob_type: *const u16) -> io::Result<Vec<u8>> {
    let mut needed: u32 = 0;
    // SAFETY: size query for exporting `blob_type` from live key `key`.
    let hr = unsafe {
        NCryptExportKey(
            key,
            0,
            blob_type,
            ptr::null(),
            ptr::null_mut(),
            0,
            &raw mut needed,
            0,
        )
    };
    if hr != 0 || needed == 0 {
        return Err(hr_err("NCryptExportKey(size)", hr));
    }
    let mut out = vec![0u8; needed as usize];
    let mut actual: u32 = 0;
    // SAFETY: `out` is writable for `needed` bytes.
    let hr = unsafe {
        NCryptExportKey(
            key,
            0,
            blob_type,
            ptr::null(),
            out.as_mut_ptr(),
            needed,
            &raw mut actual,
            0,
        )
    };
    if hr != 0 {
        return Err(hr_err("NCryptExportKey", hr));
    }
    out.truncate(actual as usize);
    Ok(out)
}

/// Creates an ephemeral software `ECDH_P256` keypair on `MS_KEY_STORAGE_PROVIDER`
/// and returns its public `BCRYPT_ECCPUBLIC_BLOB` (72 bytes) together with the
/// private key's ECDH agreement against `peer_pub_blob`, OR simply exports its
/// public blob so the hardware/VBS key can run `NCryptSecretAgreement`.
fn generate_ephemeral_p256_public_blob() -> io::Result<Vec<u8>> {
    let sw_prov = open_provider(MS_KEY_STORAGE_PROVIDER)?;
    let mut raw_eph: NCRYPT_KEY_HANDLE = 0;
    // SAFETY: creates an ephemeral (`pszKeyName = null`) ECDH_P256 keypair.
    let hr = unsafe {
        NCryptCreatePersistedKey(
            sw_prov.0,
            &raw mut raw_eph,
            BCRYPT_ECDH_P256_ALGORITHM,
            ptr::null(),
            0,
            0,
        )
    };
    if hr != 0 || raw_eph == 0 {
        return Err(hr_err("NCryptCreatePersistedKey(ephemeral P256)", hr));
    }
    let eph = NcryptHandle(raw_eph);
    // SAFETY: finalizes our newly created ephemeral key.
    let hr = unsafe { NCryptFinalizeKey(eph.0, NCRYPT_SILENT_FLAG) };
    if hr != 0 {
        return Err(hr_err("NCryptFinalizeKey(ephemeral P256)", hr));
    }
    export_ncrypt_blob(eph.0, BCRYPT_ECCPUBLIC_BLOB)
}

/// Probes whether VBS per-boot `ECDH_P256` keys (`0x60000`) are supported on
/// this machine by creating and immediately deleting a temporary probe key.
pub fn probe_vbs_per_boot_available() -> bool {
    let mut rand = [0u8; 8];
    if getrandom::fill(&mut rand).is_err() {
        return false;
    }
    let mut suffix = String::with_capacity(16);
    for b in rand {
        suffix.push_str(&format!("{b:02x}"));
    }
    let name = format!("deadbolt-vbs-probe-{suffix}");
    let Ok(prov) = open_provider(MS_KEY_STORAGE_PROVIDER) else {
        return false;
    };
    let Ok(wide_name) = to_wide_nul(OsStr::new(&name)) else {
        return false;
    };
    let mut raw_key: NCRYPT_KEY_HANDLE = 0;
    // SAFETY: attempts to create a VBS per-boot `ECDH_P256` key (`0x60000`).
    let hr = unsafe {
        NCryptCreatePersistedKey(
            prov.0,
            &raw mut raw_key,
            BCRYPT_ECDH_P256_ALGORITHM,
            wide_name.as_ptr(),
            0,
            NCRYPT_VBS_PER_BOOT_FLAGS | NCRYPT_OVERWRITE_KEY_FLAG,
        )
    };
    if hr != 0 || raw_key == 0 {
        return false;
    }
    // SAFETY: finalizes probe key to confirm VBS key isolation actually works.
    let fin_hr = unsafe { NCryptFinalizeKey(raw_key, NCRYPT_SILENT_FLAG) };
    // Always delete the probe key immediately (`NCryptDeleteKey` frees the handle on success).
    // SAFETY: `raw_key` is our own probe key handle.
    let del_hr = unsafe { NCryptDeleteKey(raw_key, 0) };
    if del_hr != 0 {
        // SAFETY: `NCryptDeleteKey` failed; free the handle directly.
        let _ = unsafe { NCryptFreeObject(raw_key) };
    }
    fin_hr == 0
}

/// Mode B Tier B1: creates a persisted VBS per-boot `ECDH_P256` key
/// (`NCRYPT_REQUIRE_VBS_FLAG | NCRYPT_USE_PER_BOOT_KEY_FLAG = 0x60000`) under
/// `key_name`, generates a fresh peer ephemeral P-256 public blob, and derives
/// a 32-byte wrapping key via `NCryptSecretAgreement` + SHA-256 KDF.
///
/// Caller MUST record `key_name` in `state/vbs-keys.ledger` BEFORE calling this!
pub fn vbs_seal_derive(key_name: &str) -> io::Result<(Vec<u8>, Zeroizing<[u8; 32]>)> {
    let prov = open_provider(MS_KEY_STORAGE_PROVIDER)?;
    let wide_name = to_wide_nul(OsStr::new(key_name))?;
    let mut raw_key: NCRYPT_KEY_HANDLE = 0;
    // SAFETY: creates VBS per-boot `ECDH_P256` key (`0x60000`).
    let hr = unsafe {
        NCryptCreatePersistedKey(
            prov.0,
            &raw mut raw_key,
            BCRYPT_ECDH_P256_ALGORITHM,
            wide_name.as_ptr(),
            0,
            NCRYPT_VBS_PER_BOOT_FLAGS | NCRYPT_OVERWRITE_KEY_FLAG,
        )
    };
    if hr != 0 || raw_key == 0 {
        return Err(hr_err("NCryptCreatePersistedKey(VBS per-boot)", hr));
    }
    let vbs_key = NcryptHandle(raw_key);
    // SAFETY: finalizes our newly created VBS key silently.
    let hr = unsafe { NCryptFinalizeKey(vbs_key.0, NCRYPT_SILENT_FLAG) };
    if hr != 0 {
        return Err(hr_err("NCryptFinalizeKey(VBS per-boot)", hr));
    }

    let eph_pub = generate_ephemeral_p256_public_blob()?;
    let eph_len = u32::try_from(eph_pub.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ephemeral pub too large"))?;
    let mut raw_pub: NCRYPT_KEY_HANDLE = 0;
    // SAFETY: imports `eph_pub` (`BCRYPT_ECCPUBLIC_BLOB`) into `prov`.
    let hr = unsafe {
        NCryptImportKey(
            prov.0,
            0,
            BCRYPT_ECCPUBLIC_BLOB,
            ptr::null(),
            &raw mut raw_pub,
            eph_pub.as_ptr(),
            eph_len,
            0,
        )
    };
    if hr != 0 || raw_pub == 0 {
        return Err(hr_err("NCryptImportKey(eph_pub)", hr));
    }
    let pub_key = NcryptHandle(raw_pub);
    let derived = derive_agreement_sha256(vbs_key.0, pub_key.0)?;
    Ok((eph_pub, derived))
}

/// Mode B Tier B1 unseal: opens persisted VBS per-boot key `key_name` silently
/// and re-derives the 32-byte wrapping key against `eph_pub`.
pub fn vbs_unseal_derive(key_name: &str, eph_pub: &[u8]) -> io::Result<Zeroizing<[u8; 32]>> {
    let prov = open_provider(MS_KEY_STORAGE_PROVIDER)?;
    let wide_name = to_wide_nul(OsStr::new(key_name))?;
    let mut raw_key: NCRYPT_KEY_HANDLE = 0;
    // SAFETY: opens persisted VBS per-boot key silently.
    let hr = unsafe {
        NCryptOpenKey(
            prov.0,
            &raw mut raw_key,
            wide_name.as_ptr(),
            0,
            NCRYPT_SILENT_FLAG,
        )
    };
    if hr == NTE_BAD_KEYSET || hr == NTE_NOT_FOUND {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "VBS per-boot key is missing or expired across reboot",
        ));
    }
    if hr != 0 || raw_key == 0 {
        return Err(hr_err("NCryptOpenKey(VBS per-boot)", hr));
    }
    let vbs_key = NcryptHandle(raw_key);

    let eph_len = u32::try_from(eph_pub.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "ephemeral pub too large"))?;
    let mut raw_pub: NCRYPT_KEY_HANDLE = 0;
    // SAFETY: imports `eph_pub` (`BCRYPT_ECCPUBLIC_BLOB`) into `prov`.
    let hr = unsafe {
        NCryptImportKey(
            prov.0,
            0,
            BCRYPT_ECCPUBLIC_BLOB,
            ptr::null(),
            &raw mut raw_pub,
            eph_pub.as_ptr(),
            eph_len,
            0,
        )
    };
    if hr != 0 || raw_pub == 0 {
        return Err(hr_err("NCryptImportKey(eph_pub)", hr));
    }
    let pub_key = NcryptHandle(raw_pub);
    derive_agreement_sha256(vbs_key.0, pub_key.0)
}

/// Deletes a persisted VBS key by name from `MS_KEY_STORAGE_PROVIDER`.
/// Returns `Ok(true)` if deleted, `Ok(false)` if it did not exist.
pub fn vbs_delete_key(key_name: &str) -> io::Result<bool> {
    let prov = open_provider(MS_KEY_STORAGE_PROVIDER)?;
    let wide_name = to_wide_nul(OsStr::new(key_name))?;
    let mut raw_key: NCRYPT_KEY_HANDLE = 0;
    // SAFETY: opens VBS key silently for deletion.
    let hr = unsafe {
        NCryptOpenKey(
            prov.0,
            &raw mut raw_key,
            wide_name.as_ptr(),
            0,
            NCRYPT_SILENT_FLAG,
        )
    };
    if hr == NTE_BAD_KEYSET || hr == NTE_NOT_FOUND {
        return Ok(false);
    }
    if hr != 0 || raw_key == 0 {
        return Err(hr_err("NCryptOpenKey(VBS delete)", hr));
    }
    // SAFETY: `NCryptDeleteKey` deletes the key and frees `raw_key` on success.
    let del_hr = unsafe { NCryptDeleteKey(raw_key, 0) };
    if del_hr != 0 {
        // SAFETY: `NCryptDeleteKey` failed; free the handle directly.
        let _ = unsafe { NCryptFreeObject(raw_key) };
        return Err(hr_err("NCryptDeleteKey(VBS)", del_hr));
    }
    Ok(true)
}

/// Output of [`tpm_seal_derive`]: TPM-bound `OpaqueKeyBlob`, ephemeral peer
/// `BCRYPT_ECCPUBLIC_BLOB`, and 32-byte ECDH-derived wrapping key.
pub struct TpmSealResult {
    pub opaque_blob: Vec<u8>,
    pub eph_pub: Vec<u8>,
    pub derived_key: Zeroizing<[u8; 32]>,
}

/// Mode B Tier B2: creates an **ephemeral** (`pszKeyName = NULL`, zero named
/// keys on disk!) `ECDH_P256` key on `MS_PLATFORM_CRYPTO_PROVIDER` (hardware
/// TPM 2.0), exports its TPM-wrapped `OpaqueKeyBlob` (~482 bytes), and derives
/// a 32-byte wrapping key against a fresh ephemeral P-256 public blob.
pub fn tpm_seal_derive() -> io::Result<TpmSealResult> {
    let status = probe_tpm2_hardware()?;
    if !status.is_hardware_tpm2() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "hardware TPM 2.0 is required",
        ));
    }
    let prov = open_provider(MS_PLATFORM_CRYPTO_PROVIDER)?;
    let mut raw_key: NCRYPT_KEY_HANDLE = 0;
    // SAFETY: creates an ephemeral (`pszKeyName = null`) TPM 2.0 `ECDH_P256` key.
    let hr = unsafe {
        NCryptCreatePersistedKey(
            prov.0,
            &raw mut raw_key,
            BCRYPT_ECDH_P256_ALGORITHM,
            ptr::null(),
            0,
            0,
        )
    };
    if hr != 0 || raw_key == 0 {
        return Err(hr_err("NCryptCreatePersistedKey(TPM ECDH_P256)", hr));
    }
    let tpm_key = NcryptHandle(raw_key);
    // SAFETY: finalizes ephemeral TPM key silently.
    let hr = unsafe { NCryptFinalizeKey(tpm_key.0, NCRYPT_SILENT_FLAG) };
    if hr != 0 {
        return Err(hr_err("NCryptFinalizeKey(TPM ECDH_P256)", hr));
    }

    let opaque_blob = export_ncrypt_blob(tpm_key.0, BCRYPT_OPAQUE_KEY_BLOB)?;
    let eph_pub = generate_ephemeral_p256_public_blob()?;
    let eph_len = u32::try_from(eph_pub.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ephemeral pub too large"))?;
    let mut raw_pub: NCRYPT_KEY_HANDLE = 0;
    // SAFETY: imports `eph_pub` (`BCRYPT_ECCPUBLIC_BLOB`) into the TPM provider.
    let hr = unsafe {
        NCryptImportKey(
            prov.0,
            0,
            BCRYPT_ECCPUBLIC_BLOB,
            ptr::null(),
            &raw mut raw_pub,
            eph_pub.as_ptr(),
            eph_len,
            0,
        )
    };
    if hr != 0 || raw_pub == 0 {
        return Err(hr_err("NCryptImportKey(TPM eph_pub)", hr));
    }
    let pub_key = NcryptHandle(raw_pub);
    let derived = derive_agreement_sha256(tpm_key.0, pub_key.0)?;
    Ok(TpmSealResult {
        opaque_blob,
        eph_pub,
        derived_key: derived,
    })
}

/// Mode B Tier B2 unseal: imports TPM-wrapped `opaque_blob` into
/// `MS_PLATFORM_CRYPTO_PROVIDER` and re-derives the 32-byte wrapping key
/// against `eph_pub`.
pub fn tpm_unseal_derive(opaque_blob: &[u8], eph_pub: &[u8]) -> io::Result<Zeroizing<[u8; 32]>> {
    let status = probe_tpm2_hardware()?;
    if !status.is_hardware_tpm2() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "hardware TPM 2.0 is required",
        ));
    }
    let prov = open_provider(MS_PLATFORM_CRYPTO_PROVIDER)?;
    let opaque_len = u32::try_from(opaque_blob.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "opaque blob too large"))?;
    let mut raw_key: NCRYPT_KEY_HANDLE = 0;
    // SAFETY: imports TPM-bound `OpaqueKeyBlob` silently into `MS_PLATFORM_CRYPTO_PROVIDER`.
    let hr = unsafe {
        NCryptImportKey(
            prov.0,
            0,
            BCRYPT_OPAQUE_KEY_BLOB,
            ptr::null(),
            &raw mut raw_key,
            opaque_blob.as_ptr(),
            opaque_len,
            NCRYPT_SILENT_FLAG,
        )
    };
    if hr != 0 || raw_key == 0 {
        return Err(hr_err("NCryptImportKey(TPM OpaqueKeyBlob)", hr));
    }
    let tpm_key = NcryptHandle(raw_key);

    let eph_len = u32::try_from(eph_pub.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "ephemeral pub too large"))?;
    let mut raw_pub: NCRYPT_KEY_HANDLE = 0;
    // SAFETY: imports `eph_pub` (`BCRYPT_ECCPUBLIC_BLOB`) into the TPM provider.
    let hr = unsafe {
        NCryptImportKey(
            prov.0,
            0,
            BCRYPT_ECCPUBLIC_BLOB,
            ptr::null(),
            &raw mut raw_pub,
            eph_pub.as_ptr(),
            eph_len,
            0,
        )
    };
    if hr != 0 || raw_pub == 0 {
        return Err(hr_err("NCryptImportKey(TPM eph_pub)", hr));
    }
    let pub_key = NcryptHandle(raw_pub);
    derive_agreement_sha256(tpm_key.0, pub_key.0)
}

/// BitLocker volume protection status verdict across both the vault volume and
/// `%SystemRoot%`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BitLockerVerdict {
    /// Both vault volume and `%SystemRoot%` explicitly report `1` (`On`).
    Protected,
    /// At least one volume explicitly reported a non-`1` BitLocker state
    /// (`0` / `2` Off / `3` Encrypting / `4` Decrypting / `5` Suspended /
    /// `6` OnLocked / `7` Unknown / `8` WaitingForActivation).
    Downgraded { vault: u32, os: u32 },
    /// Non-elevated shell property query could not read status.
    Unavailable(String),
}

/// Pure BitLocker evaluation helper (only `1 == On` on BOTH volumes passes;
/// `0, 2, 3, 4, 5, 6, 7, 8` are all refused as downgraded!).
pub fn evaluate_bitlocker_pair(vault_status: u32, os_status: u32) -> BitLockerVerdict {
    if vault_status == 1 && os_status == 1 {
        BitLockerVerdict::Protected
    } else {
        BitLockerVerdict::Downgraded {
            vault: vault_status,
            os: os_status,
        }
    }
}

/// Minimal COM vtable prefix for `IShellItem2` up through slot 18 (`GetUInt32`),
/// verified against Windows SDK `ShObjIdl_core.h`.
#[repr(C)]
struct IShellItem2Vtbl {
    query_interface: *const c_void,
    add_ref: *const c_void,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
    bind_to_handler: *const c_void,
    get_parent: *const c_void,
    get_display_name: *const c_void,
    get_attributes: *const c_void,
    compare: *const c_void,
    get_property_store: *const c_void,
    get_property_store_with_create_object: *const c_void,
    get_property_store_for_keys: *const c_void,
    get_property_description_list: *const c_void,
    update: *const c_void,
    get_property: *const c_void,
    get_clsid: *const c_void,
    get_file_time: *const c_void,
    get_int32: *const c_void,
    get_string: *const c_void,
    get_uint32: unsafe extern "system" fn(*mut c_void, *const PROPERTYKEY, *mut u32) -> i32,
}

fn volume_root_of(path: &Path) -> io::Result<Vec<u16>> {
    // Use an existing ancestor if `path` doesn't exist yet (e.g. uninitialized data_dir).
    let mut probe = path;
    while !probe.exists() {
        let Some(parent) = probe.parent() else {
            break;
        };
        if parent.as_os_str().is_empty() {
            break;
        }
        probe = parent;
    }
    let wide = to_wide_nul(probe.as_os_str())?;
    let mut vol = vec![0u16; 260];
    // SAFETY: `wide` is NUL-terminated UTF-16 and `vol` has space for 260 UTF-16 code units.
    let ok = unsafe { GetVolumePathNameW(wide.as_ptr(), vol.as_mut_ptr(), vol.len() as u32) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let end = vol.iter().position(|&c| c == 0).unwrap_or(vol.len());
    vol.truncate(end + 1);
    Ok(vol)
}

/// Non-elevated BitLocker protection status for the volume hosting `path` via
/// `SHCreateItemFromParsingName` -> `IShellItem2::GetUInt32(PKEY_Volume_BitLockerProtection)`.
///
/// Returns `1` ONLY when BitLocker protection is actively ON.
pub fn query_volume_bitlocker(path: &Path) -> io::Result<u32> {
    let vol_wide = volume_root_of(path)?;

    // SAFETY: initializes COM STA on this thread (tolerates `RPC_E_CHANGED_MODE`).
    let co_hr = unsafe { CoInitializeEx(ptr::null(), COINIT_APARTMENTTHREADED as u32) };
    let need_uninit = co_hr == S_OK || co_hr == S_FALSE;
    if !need_uninit && co_hr != RPC_E_CHANGED_MODE {
        return Err(hr_err("CoInitializeEx", co_hr));
    }
    struct ComGuard(bool);
    impl Drop for ComGuard {
        fn drop(&mut self) {
            if self.0 {
                // SAFETY: balances successful `CoInitializeEx` on this thread.
                unsafe { CoUninitialize() };
            }
        }
    }
    let _com = ComGuard(need_uninit);

    let mut raw_item: *mut c_void = ptr::null_mut();
    // SAFETY: `vol_wide` is NUL-terminated UTF-16 volume root (`C:\`).
    let hr = unsafe {
        SHCreateItemFromParsingName(
            vol_wide.as_ptr(),
            ptr::null_mut(),
            &IID_ISHELLITEM2,
            &raw mut raw_item,
        )
    };
    if hr < 0 || raw_item.is_null() {
        return Err(hr_err("SHCreateItemFromParsingName", hr));
    }
    struct ShellItemGuard(*mut c_void);
    impl Drop for ShellItemGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is an owned `IShellItem2` COM interface pointer.
                let vtbl_ptr = unsafe { *(self.0.cast::<*const IShellItem2Vtbl>()) };
                // SAFETY: `vtbl_ptr` is the non-null COM vtable for `IShellItem2`.
                let vtbl = unsafe { &*vtbl_ptr };
                // SAFETY: releases COM reference.
                unsafe { (vtbl.release)(self.0) };
            }
        }
    }
    let item = ShellItemGuard(raw_item);

    // SAFETY: `item.0` is a live `IShellItem2` COM interface pointer.
    let vtbl_ptr = unsafe { *(item.0.cast::<*const IShellItem2Vtbl>()) };
    // SAFETY: `vtbl_ptr` is the non-null COM vtable for `IShellItem2`.
    let vtbl = unsafe { &*vtbl_ptr };
    let mut status: u32 = 0;
    // SAFETY: calls `IShellItem2::GetUInt32` for `PKEY_Volume_BitLockerProtection`.
    let hr =
        unsafe { (vtbl.get_uint32)(item.0, &PKEY_VOLUME_BITLOCKER_PROTECTION, &raw mut status) };
    if hr < 0 {
        return Err(hr_err("IShellItem2::GetUInt32(BitLockerProtection)", hr));
    }
    Ok(status)
}

/// Checks BitLocker protection (`== 1`) on BOTH the volume containing `vault_dir`
/// AND `%SystemRoot%`.
pub fn check_bitlocker_for_vault_and_os(vault_dir: &Path) -> BitLockerVerdict {
    let sys_root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let vault_st = match query_volume_bitlocker(vault_dir) {
        Ok(v) => v,
        Err(e) => return BitLockerVerdict::Unavailable(format!("vault volume: {e}")),
    };
    let os_st = match query_volume_bitlocker(&sys_root) {
        Ok(v) => v,
        Err(e) => return BitLockerVerdict::Unavailable(format!("OS volume: {e}")),
    };
    evaluate_bitlocker_pair(vault_st, os_st)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_missing_tpm_error(err: &std::io::Error) -> bool {
        let expected = hr_err("NCryptOpenStorageProvider", 0x80090030_u32 as i32);
        err.kind() == expected.kind() && err.to_string() == expected.to_string()
    }

    #[test]
    fn only_exact_provider_device_not_ready_error_is_missing_tpm() {
        let expected = hr_err("NCryptOpenStorageProvider", 0x80090030_u32 as i32);
        assert!(is_missing_tpm_error(&expected));

        let other_status = hr_err("NCryptOpenStorageProvider", NTE_BAD_KEYSET);
        assert!(!is_missing_tpm_error(&other_status));
        let other_context = hr_err("NCryptGetProperty(PCP_TPM_VERSION)", 0x80090030_u32 as i32);
        assert!(!is_missing_tpm_error(&other_context));
        let different_kind =
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, expected.to_string());
        assert!(!is_missing_tpm_error(&different_kind));
        let different_message =
            std::io::Error::new(expected.kind(), "NCryptOpenStorageProvider: other failure");
        assert!(!is_missing_tpm_error(&different_message));
    }

    #[test]
    fn bcrypt_rsa_public_blob_matching_enforces_exact_exponent_and_modulus() {
        let make_blob = |bits: u32, exp: &[u8], modulus: &[u8]| -> Vec<u8> {
            let mut b = Vec::with_capacity(24 + exp.len() + modulus.len());
            b.extend_from_slice(&BCRYPT_RSAPUBLIC_MAGIC.to_le_bytes());
            b.extend_from_slice(&bits.to_le_bytes());
            b.extend_from_slice(&(exp.len() as u32).to_le_bytes());
            b.extend_from_slice(&(modulus.len() as u32).to_le_bytes());
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(exp);
            b.extend_from_slice(modulus);
            b
        };
        let exp = [0x01u8, 0x00, 0x01];
        let mut mod_a = vec![0xabu8; 256];
        mod_a[0] = 0x80;
        let blob_a = make_blob(2048, &exp, &mod_a);
        let blob_padded = make_blob(2048, &[0x00, 0x01, 0x00, 0x01], &mod_a);
        assert!(rsa_public_blobs_match(&blob_a, &blob_a).unwrap());
        assert!(rsa_public_blobs_match(&blob_a, &blob_padded).unwrap());

        let mut mod_b = mod_a.clone();
        mod_b[255] ^= 0x01;
        let blob_mod_diff = make_blob(2048, &exp, &mod_b);
        assert!(!rsa_public_blobs_match(&blob_a, &blob_mod_diff).unwrap());

        let blob_exp_diff = make_blob(2048, &[0x03], &mod_a);
        assert!(!rsa_public_blobs_match(&blob_a, &blob_exp_diff).unwrap());

        let weak_blob = make_blob(1024, &exp, &mod_a);
        assert!(parse_bcrypt_rsa_public_blob(&weak_blob).is_err());
        assert!(parse_bcrypt_rsa_public_blob(&blob_a[..20]).is_err());
    }

    #[test]
    fn hardware_ngc_impl_type_rejects_software_fallback() {
        assert!(is_hardware_ngc_impl_type(NCRYPT_IMPL_HARDWARE_FLAG));
        assert!(!is_hardware_ngc_impl_type(0));
        assert!(!is_hardware_ngc_impl_type(NCRYPT_IMPL_SOFTWARE_FLAG));
        assert!(!is_hardware_ngc_impl_type(
            NCRYPT_IMPL_HARDWARE_FLAG | NCRYPT_IMPL_SOFTWARE_FLAG
        ));
    }

    #[test]
    fn bitlocker_pair_accepts_only_explicit_on_for_both_volumes() {
        assert_eq!(evaluate_bitlocker_pair(1, 1), BitLockerVerdict::Protected);
        for bad in [0u32, 2, 3, 4, 5, 6, 7, 8] {
            assert!(
                matches!(
                    evaluate_bitlocker_pair(bad, 1),
                    BitLockerVerdict::Downgraded { .. }
                ),
                "vault={bad} must be refused"
            );
            assert!(
                matches!(
                    evaluate_bitlocker_pair(1, bad),
                    BitLockerVerdict::Downgraded { .. }
                ),
                "os={bad} must be refused"
            );
        }
    }

    #[test]
    fn live_tpm2_opaque_blob_and_bitlocker_query() {
        let sys_root = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let bl = query_volume_bitlocker(&sys_root).unwrap();
        // Status is a valid Windows PKEY_Volume_BitLockerProtection enum value (0..=8).
        assert!(bl <= 8, "unexpected BitLocker status {bl}");

        let tpm = match probe_tpm2_hardware() {
            Ok(tpm) => tpm,
            Err(err) if is_missing_tpm_error(&err) => {
                eprintln!("skipping TPM OpaqueKeyBlob test: no TPM ready on this host");
                return;
            }
            Err(err) => panic!("TPM probe failed: {err}"),
        };
        if tpm.is_hardware_tpm2() {
            let TpmSealResult {
                opaque_blob: opaque,
                eph_pub,
                derived_key: k1,
            } = tpm_seal_derive().unwrap();
            assert!(!opaque.is_empty(), "TPM OpaqueKeyBlob must be non-empty");
            assert_eq!(eph_pub.len(), 72, "P-256 ECCPUBLIC_BLOB is 72 bytes");
            let k2 = tpm_unseal_derive(&opaque, &eph_pub).unwrap();
            assert_eq!(
                *k1, *k2,
                "TPM OpaqueKeyBlob ECDH must re-derive identical key"
            );

            // Corrupted opaque blob MUST fail unseal.
            let mut bad = opaque.clone();
            let mid = bad.len() / 2;
            bad[mid] ^= 0xff;
            assert!(tpm_unseal_derive(&bad, &eph_pub).is_err());
        }
    }

    #[test]
    fn live_vbs_per_boot_roundtrip_and_delete() {
        if !probe_vbs_per_boot_available() {
            eprintln!("skipping VBS per-boot hardware test: VBS not active on this host");
            return;
        }
        let mut rand = [0u8; 8];
        getrandom::fill(&mut rand).unwrap();
        let name = format!(
            "deadbolt-vbs-test-{}",
            rand.iter().map(|b| format!("{b:02x}")).collect::<String>()
        );
        let (eph_pub, k1) = vbs_seal_derive(&name).unwrap();
        let k2 = vbs_unseal_derive(&name, &eph_pub).unwrap();
        assert_eq!(*k1, *k2, "VBS per-boot ECDH must re-derive identical key");
        assert!(vbs_delete_key(&name).unwrap());
        assert!(!vbs_delete_key(&name).unwrap());
        assert!(vbs_unseal_derive(&name, &eph_pub).is_err());
    }
}
