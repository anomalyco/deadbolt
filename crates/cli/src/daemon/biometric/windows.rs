//! Windows Hello (Mode A) & VBS Per-Boot / TPM 2.0 + BitLocker (Mode B)
//! quick-unlock implementation.
//!
//! Zero `unsafe` code here: all Win32 CNG, CryptoAPI, COM/Shell, WTS, and
//! handle-pinned Job Object process-launch primitives live in `deadbolt-os`.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{OnceLock, mpsc};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
#[cfg(not(test))]
use deadbolt_os::process::current_exe_win32;
use deadbolt_os::process::{PinnedChild, spawn_pinned_helper};
use deadbolt_os::system::{
    SessionDetails, is_physical_unlocked_console, process_session_id, query_session_anchor_inputs,
    query_session_details,
};
use deadbolt_os::win_hello::{
    BitLockerVerdict, TpmSealResult, check_bitlocker_for_vault_and_os, probe_tpm2_hardware,
    probe_vbs_per_boot_available, tpm_seal_derive, tpm_unseal_derive, vbs_delete_key,
    vbs_seal_derive, vbs_unseal_derive, verify_ngc_key_is_hardware, verify_rsa_pkcs1_sha256,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{
    BiometricStatus, CancelHandle, FLAG_BIOMETRY_CURRENT_SET, FLAG_DEVICE_SESSION, PROBE_TIMEOUT,
    SealedBiometric, SlotMode, UnlockError, encode_header_with_flags, hkdf_sha256, parse_token,
};
use crate::lock;

const OP_STATUS: u8 = 0x01;
const OP_CREATE: u8 = 0x02;
const OP_OPEN_PUBKEY: u8 = 0x03;
const OP_SIGN: u8 = 0x04;
const OP_DELETE: u8 = 0x05;

const ST_OK: u8 = 0x00;
const ST_CANCELLED: u8 = 0x01;
const ST_NOT_FOUND: u8 = 0x02;
const ST_UNAVAILABLE: u8 = 0x03;
const ST_INVALID_INPUT: u8 = 0x04;

const MAX_RESPONSE_LEN: usize = 65_536;
const ATTESTATION_NOT_SUPPORTED: u32 = 2;

const MODE_A_SUBKIND_RSA2048: u8 = 0x01;
const MODE_B_TIER_VBS: u8 = 0x01;
const MODE_B_TIER_TPM_BITLOCKER: u8 = 0x02;

/// Sealed device metadata key storing the enrolled Windows Hello credential
/// name and X.509 SPKI public key, authenticated under `device_root` so UV
/// verification never trusts `biometric.slot` on disk alone.
pub(crate) const WIN_HELLO_ANCHOR_META: &str = "cli/win-hello-anchor";

/// Authenticated Windows Hello credential identity stored inside
/// `device_root`-sealed local state metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WinHelloAnchor {
    pub cred_name: String,
    pub pubkey_spki: Vec<u8>,
}

/// Runtime knobs for spawning `deadbolt-hello.exe` (in production always
/// points to the pinned sibling binary with real hardware NGC proof; tests can
/// point at `deadbolt-hello-test.exe` with deterministic RSA-2048 flags).
#[derive(Debug, Clone)]
pub(crate) struct HelperSpec {
    pub path: PathBuf,
    pub expected_sha256: String,
    pub signer_pins: Vec<[u8; 32]>,
    pub args: Vec<String>,
    /// Always `true` in production; tests may flip to `false` when exercising
    /// deterministic `deadbolt-hello-test.exe` without a live NGC container, or
    /// supply an explicit simulated `NgcKeyImplType` check.
    pub enforce_ngc_hardware: bool,
    #[cfg(test)]
    pub simulated_ngc_impl_type: Option<u32>,
}

impl HelperSpec {
    /// Production specification: resolves `<live_own_exe_dir>\deadbolt-hello.exe`
    /// via `image_path_win32(GetCurrentProcess())`, pins `deadbolt_enclave::SHA256`
    /// and compiled-in Authenticode leaf pins, zero CLI args, strict hardware
    /// NGC proof.
    pub fn production() -> Result<Self, UnlockError> {
        #[cfg(not(test))]
        let (path, expected_sha256, signer_pins, enforce_ngc_hardware) = {
            let exe = current_exe_win32()
                .map_err(|e| UnlockError::Unavailable(format!("locating deadbolt.exe: {e}")))?;
            let dir = exe
                .parent()
                .ok_or_else(|| UnlockError::Unavailable("deadbolt.exe has no parent dir".into()))?;
            (
                dir.join("deadbolt-hello.exe"),
                deadbolt_enclave::SHA256.to_owned(),
                deadbolt_client::peer::win_signer_pins(),
                true,
            )
        };
        #[cfg(test)]
        let (path, expected_sha256, signer_pins, enforce_ngc_hardware) = (
            PathBuf::from(deadbolt_enclave::STAGED_BIN),
            deadbolt_enclave::SHA256.to_owned(),
            Vec::new(),
            true,
        );

        if expected_sha256.len() != 64 {
            return Err(UnlockError::Unavailable(
                "Windows Hello helper was not compiled into this build".into(),
            ));
        }
        Ok(Self {
            path,
            expected_sha256,
            signer_pins,
            args: Vec::new(),
            enforce_ngc_hardware,
            #[cfg(test)]
            simulated_ngc_impl_type: None,
        })
    }

    #[cfg(test)]
    pub fn for_test_bin(store_dir: &Path) -> Self {
        Self {
            path: PathBuf::from(deadbolt_enclave::TEST_BIN),
            expected_sha256: deadbolt_enclave::TEST_SHA256.to_owned(),
            signer_pins: Vec::new(),
            args: vec!["--store".into(), store_dir.display().to_string()],
            enforce_ngc_hardware: false,
            simulated_ngc_impl_type: None,
        }
    }
}

/// Computes the 16-byte Windows boot + logon session anchor:
/// `BLAKE3("deadbolt/win-session-anchor/v1" || boot_guid_16 || logon_luid_8 || session_id_4)[..16]`.
pub(crate) fn compute_session_anchor(
    boot_guid: &[u8; 16],
    logon_luid: u64,
    session_id: u32,
) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"deadbolt/win-session-anchor/v1");
    hasher.update(boot_guid);
    hasher.update(&logon_luid.to_le_bytes());
    hasher.update(&session_id.to_le_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest.as_bytes()[..16]);
    out
}

/// Reads the live Windows boot + logon session anchor.
pub(crate) fn current_session_anchor() -> Option<[u8; 16]> {
    let inputs = query_session_anchor_inputs().ok()?;
    Some(compute_session_anchor(
        &inputs.boot_guid,
        inputs.logon_luid,
        inputs.session_id,
    ))
}

/// Checks whether VBS per-boot keys (`0x60000`) are available on this boot
/// (cached once per process because VBS boot state is immutable within a boot).
pub(crate) fn vbs_per_boot_available() -> bool {
    static VBS_OK: OnceLock<bool> = OnceLock::new();
    *VBS_OK.get_or_init(probe_vbs_per_boot_available)
}

/// Validates that the daemon and optional caller process share the active,
/// unlocked, physical (non-RDP) local console session.
pub(crate) fn require_physical_unlocked_console(
    caller_pid: Option<u32>,
) -> Result<(), UnlockError> {
    let details = query_session_details().map_err(|e| {
        UnlockError::Unavailable(format!("cannot verify local console session: {e}"))
    })?;
    let caller_session = match caller_pid {
        Some(pid) if pid != 0 => Some(process_session_id(pid).map_err(|e| {
            UnlockError::Unavailable(format!("cannot verify caller console session: {e}"))
        })?),
        _ => None,
    };
    validate_console_details(&details, caller_session)
}

pub(crate) fn validate_console_details(
    details: &SessionDetails,
    caller_session: Option<u32>,
) -> Result<(), UnlockError> {
    if is_physical_unlocked_console(details, caller_session) {
        Ok(())
    } else {
        Err(UnlockError::Unavailable(
            "Windows quick unlock requires an active, unlocked local console session (RDP and locked sessions are refused)"
                .into(),
        ))
    }
}

/// Probes live Windows Hello (Mode A) and "With this PC" (Mode B) capabilities.
pub fn status(vault_dir: &Path) -> Result<BiometricStatus> {
    let tpm_hw = probe_tpm2_hardware().is_ok_and(|t| t.is_hardware_tpm2());
    let vbs_ok = vbs_per_boot_available();
    let bitlocker_ok = matches!(
        check_bitlocker_for_vault_and_os(vault_dir),
        BitLockerVerdict::Protected
    );
    let session_anchor = current_session_anchor();
    let console_unlocked =
        query_session_details().is_ok_and(|d| is_physical_unlocked_console(&d, None));

    let hello_supported = if tpm_hw {
        match HelperSpec::production() {
            Ok(spec) => {
                let cancel = CancelHandle::default();
                invoke_status(&spec, &cancel, PROBE_TIMEOUT).unwrap_or(false)
            }
            Err(_) => false,
        }
    } else {
        false
    };

    Ok(BiometricStatus {
        // Mode B ("With this PC"): VBS per-boot OR (hardware TPM 2.0 + BitLocker ON).
        enclave: vbs_ok || (tpm_hw && bitlocker_ok),
        // Mode A (Windows Hello): hardware TPM 2.0 + KeyCredentialManager supported.
        biometrics: tpm_hw && hello_supported,
        console_unlocked,
        boot_uuid: session_anchor,
    })
}

/// Invokes `deadbolt-hello.exe` with one length-prefixed request frame under
/// `FILE_SHARE_READ` handle pinning, Job Object isolation, `cancel`, and `timeout`.
pub(crate) fn invoke_helper(
    spec: &HelperSpec,
    request: &[u8],
    cancel: &CancelHandle,
    timeout: Duration,
) -> Result<Zeroizing<Vec<u8>>, UnlockError> {
    if cancel.is_cancelled() {
        return Err(UnlockError::Cancelled);
    }
    let req_len = u32::try_from(request.len())
        .map_err(|_| UnlockError::Invalidated("helper request too large".into()))?;
    let arg_refs: Vec<&str> = spec.args.iter().map(String::as_str).collect();
    let mut child: PinnedChild = spawn_pinned_helper(
        &spec.path,
        &spec.expected_sha256,
        &spec.signer_pins,
        &arg_refs,
    )
    .map_err(|e| UnlockError::Unavailable(format!("launching Windows Hello helper: {e}")))?;

    let killer = child
        .killer()
        .map_err(|e| UnlockError::Other(anyhow!("creating helper cancel handle: {e}")))?;

    {
        let mut stdin = child
            .take_stdin()
            .ok_or_else(|| UnlockError::Other(anyhow!("missing helper stdin")))?;
        let mut frame = Zeroizing::new(Vec::with_capacity(4 + request.len()));
        frame.extend_from_slice(&req_len.to_le_bytes());
        frame.extend_from_slice(request);
        if let Err(err) = stdin.write_all(&frame).and_then(|()| stdin.flush()) {
            drop(stdin);
            child.kill_and_wait();
            return Err(UnlockError::Other(
                anyhow!(err).context("writing request to deadbolt-hello.exe"),
            ));
        }
    }

    let mut stdout = child
        .take_stdout()
        .ok_or_else(|| UnlockError::Other(anyhow!("missing helper stdout")))?;

    let (tx, rx) = mpsc::sync_channel::<Result<Zeroizing<Vec<u8>>, std::io::Error>>(1);
    let reader = std::thread::spawn(move || {
        let read_res = (|| -> std::io::Result<Zeroizing<Vec<u8>>> {
            let mut hdr = [0u8; 4];
            stdout.read_exact(&mut hdr)?;
            let len = u32::from_le_bytes(hdr) as usize;
            if len == 0 || len > MAX_RESPONSE_LEN {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("helper response length {len} out of bounds"),
                ));
            }
            let mut body = Zeroizing::new(vec![0u8; len]);
            stdout.read_exact(&mut body)?;
            Ok(body)
        })();
        drop(tx.send(read_res));
    });

    let deadline = Instant::now() + timeout;
    let response = loop {
        if let Ok(res) = rx.try_recv() {
            break res;
        }
        if cancel.is_cancelled() {
            killer.kill();
            child.kill_and_wait();
            drop(reader.join());
            return Err(UnlockError::Cancelled);
        }
        let now = Instant::now();
        if now >= deadline {
            killer.kill();
            child.kill_and_wait();
            drop(reader.join());
            return Err(UnlockError::TimedOut);
        }
        let wait_for = (deadline - now).min(Duration::from_millis(25));
        let guard = lock(&cancel.cancelled);
        if *guard {
            drop(guard);
            killer.kill();
            child.kill_and_wait();
            drop(reader.join());
            return Err(UnlockError::Cancelled);
        }
        drop(cancel.cv.wait_timeout(guard, wait_for));
    };

    drop(reader.join());
    // Wait briefly for child exit so `PinnedChild` drops its `FILE_SHARE_READ`
    // handle cleanly before returning (so upgrades are never blocked).
    if child
        .wait_timeout(Duration::from_secs(2))
        .ok()
        .flatten()
        .is_none()
    {
        child.kill_and_wait();
    }

    let raw = response.map_err(|e| {
        UnlockError::Unavailable(format!("reading deadbolt-hello.exe response: {e}"))
    })?;
    let (&status_byte, body) = raw
        .split_first()
        .ok_or_else(|| UnlockError::Invalidated("empty helper response".into()))?;
    if status_byte == ST_OK {
        return Ok(Zeroizing::new(body.to_vec()));
    }
    let detail = String::from_utf8_lossy(body).trim().to_owned();
    Err(match status_byte {
        ST_CANCELLED => UnlockError::Cancelled,
        ST_NOT_FOUND => UnlockError::Invalidated(if detail.is_empty() {
            "Windows Hello credential was removed".into()
        } else {
            detail
        }),
        ST_UNAVAILABLE => UnlockError::Unavailable(detail),
        ST_INVALID_INPUT => UnlockError::Invalidated(detail),
        _ => UnlockError::Other(anyhow!("deadbolt-hello.exe failed: {detail}")),
    })
}

pub(crate) fn invoke_status(
    spec: &HelperSpec,
    cancel: &CancelHandle,
    timeout: Duration,
) -> Result<bool, UnlockError> {
    let body = invoke_helper(spec, &[OP_STATUS], cancel, timeout)?;
    Ok(body.first().copied() == Some(1))
}

fn encode_name_req(
    op: u8,
    name: &str,
    challenge: Option<&[u8]>,
) -> Result<Zeroizing<Vec<u8>>, UnlockError> {
    let nlen = u16::try_from(name.len())
        .map_err(|_| UnlockError::Invalidated("credential name too long".into()))?;
    let cap = 1 + 2 + name.len() + challenge.map_or(0, |c| 4 + c.len());
    let mut req = Zeroizing::new(Vec::with_capacity(cap));
    req.push(op);
    req.extend_from_slice(&nlen.to_le_bytes());
    req.extend_from_slice(name.as_bytes());
    if let Some(ch) = challenge {
        let clen = u32::try_from(ch.len())
            .map_err(|_| UnlockError::Invalidated("challenge too long".into()))?;
        req.extend_from_slice(&clen.to_le_bytes());
        req.extend_from_slice(ch);
    }
    Ok(req)
}

fn take_u16_le(slice: &mut &[u8]) -> Result<u16, UnlockError> {
    if slice.len() < 2 {
        return Err(UnlockError::Invalidated("truncated u16 field".into()));
    }
    let val = u16::from_le_bytes([slice[0], slice[1]]);
    *slice = &slice[2..];
    Ok(val)
}

fn take_u32_le(slice: &mut &[u8]) -> Result<u32, UnlockError> {
    if slice.len() < 4 {
        return Err(UnlockError::Invalidated("truncated u32 field".into()));
    }
    let val = u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]);
    *slice = &slice[4..];
    Ok(val)
}

fn take_bytes<'a>(slice: &mut &'a [u8], len: usize) -> Result<&'a [u8], UnlockError> {
    if slice.len() < len {
        return Err(UnlockError::Invalidated("truncated byte slice".into()));
    }
    let (head, rest) = slice.split_at(len);
    *slice = rest;
    Ok(head)
}

fn random_bytes<const N: usize>() -> Result<[u8; N], UnlockError> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|e| UnlockError::Other(anyhow!("RNG failed: {e}")))?;
    Ok(out)
}

fn hex_lower(bytes: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(char::from(H[usize::from(b >> 4)]));
        s.push(char::from(H[usize::from(b & 0x0f)]));
    }
    s
}

fn mode_a_domain_challenge(cred_name: &str, challenge_nonce: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"deadbolt/win-hello-slot/v1");
    h.update(&(cred_name.len() as u32).to_le_bytes());
    h.update(cred_name.as_bytes());
    h.update(challenge_nonce);
    *h.finalize().as_bytes()
}

fn mode_a_hkdf_slot_key(
    hkdf_salt: &[u8; 32],
    sig: &[u8],
    pubkey_spki: &[u8],
) -> Zeroizing<[u8; 32]> {
    let mut info = Vec::with_capacity(b"deadbolt-win-hello/v1".len() + pubkey_spki.len());
    info.extend_from_slice(b"deadbolt-win-hello/v1");
    info.extend_from_slice(pubkey_spki);
    hkdf_sha256(hkdf_salt, sig, &info)
}

fn mode_a_refresh_aad(
    cred_name: &str,
    challenge_nonce: &[u8; 32],
    hkdf_salt: &[u8; 32],
    pubkey_spki: &[u8],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        b"deadbolt/win-hello-refresh-aad/v1".len()
            + 2
            + cred_name.len()
            + 32
            + 32
            + 2
            + pubkey_spki.len(),
    );
    aad.extend_from_slice(b"deadbolt/win-hello-refresh-aad/v1");
    aad.extend_from_slice(&(cred_name.len() as u16).to_le_bytes());
    aad.extend_from_slice(cred_name.as_bytes());
    aad.extend_from_slice(challenge_nonce);
    aad.extend_from_slice(hkdf_salt);
    aad.extend_from_slice(&(pubkey_spki.len() as u16).to_le_bytes());
    aad.extend_from_slice(pubkey_spki);
    aad
}

fn check_ngc_hardware(spec: &HelperSpec, cred_name: &str) -> Result<(), UnlockError> {
    #[cfg(test)]
    if let Some(sim) = spec.simulated_ngc_impl_type {
        if deadbolt_os::win_hello::is_hardware_ngc_impl_type(sim) {
            return Ok(());
        }
        return Err(UnlockError::Invalidated(format!(
            "Windows Hello key is software-backed (NgcKeyImplType=0x{sim:x}); refusing software fallback"
        )));
    }
    if !spec.enforce_ngc_hardware {
        return Ok(());
    }
    verify_ngc_key_is_hardware(cred_name).map_err(|e| {
        UnlockError::Invalidated(format!("Windows Hello hardware proof failed: {e}"))
    })?;
    Ok(())
}

struct ModeABody {
    cred_name: String,
    challenge_nonce: [u8; 32],
    hkdf_salt: [u8; 32],
    pubkey_spki: Vec<u8>,
    root_refresh_box: Vec<u8>,
}

fn encode_mode_a_body(body: &ModeABody) -> Result<Vec<u8>, UnlockError> {
    let name_len = u16::try_from(body.cred_name.len())
        .map_err(|_| UnlockError::Invalidated("cred_name too long".into()))?;
    let spki_len = u16::try_from(body.pubkey_spki.len())
        .map_err(|_| UnlockError::Invalidated("SPKI too long".into()))?;
    let box_len = u16::try_from(body.root_refresh_box.len())
        .map_err(|_| UnlockError::Invalidated("refresh box too long".into()))?;
    let mut out = Vec::with_capacity(
        1 + 2
            + body.cred_name.len()
            + 32
            + 32
            + 2
            + body.pubkey_spki.len()
            + 2
            + body.root_refresh_box.len(),
    );
    out.push(MODE_A_SUBKIND_RSA2048);
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(body.cred_name.as_bytes());
    out.extend_from_slice(&body.challenge_nonce);
    out.extend_from_slice(&body.hkdf_salt);
    out.extend_from_slice(&spki_len.to_le_bytes());
    out.extend_from_slice(&body.pubkey_spki);
    out.extend_from_slice(&box_len.to_le_bytes());
    out.extend_from_slice(&body.root_refresh_box);
    Ok(out)
}

fn decode_mode_a_body(mut bytes: &[u8]) -> Result<ModeABody, UnlockError> {
    let (&subkind, rest) = bytes
        .split_first()
        .ok_or_else(|| UnlockError::Invalidated("empty Windows Hello body".into()))?;
    if subkind != MODE_A_SUBKIND_RSA2048 {
        return Err(UnlockError::Invalidated(format!(
            "unsupported Windows Hello token subkind {subkind}"
        )));
    }
    bytes = rest;
    let name_len = usize::from(take_u16_le(&mut bytes)?);
    let cred_name = std::str::from_utf8(take_bytes(&mut bytes, name_len)?)
        .map_err(|_| UnlockError::Invalidated("credential name is not UTF-8".into()))?
        .to_owned();
    let challenge_nonce: [u8; 32] = take_bytes(&mut bytes, 32)?
        .try_into()
        .map_err(|_| UnlockError::Invalidated("short challenge nonce".into()))?;
    let hkdf_salt: [u8; 32] = take_bytes(&mut bytes, 32)?
        .try_into()
        .map_err(|_| UnlockError::Invalidated("short hkdf salt".into()))?;
    let spki_len = usize::from(take_u16_le(&mut bytes)?);
    let pubkey_spki = take_bytes(&mut bytes, spki_len)?.to_vec();
    let box_len = usize::from(take_u16_le(&mut bytes)?);
    let root_refresh_box = take_bytes(&mut bytes, box_len)?.to_vec();
    if !bytes.is_empty() {
        return Err(UnlockError::Invalidated(
            "trailing bytes in Windows Hello token".into(),
        ));
    }
    Ok(ModeABody {
        cred_name,
        challenge_nonce,
        hkdf_salt,
        pubkey_spki,
        root_refresh_box,
    })
}

/// Interactive Mode A (Windows Hello) enrollment.
///
/// Caller MUST run this **outside** `self.transition` with `PROMPT_TIMEOUT`
/// and a registered `CancelHandle`, then re-check `session.epoch` before
/// committing the slot into the store!
pub(crate) fn seal_mode_a_with(
    spec: &HelperSpec,
    refresh_key: &[u8; 32],
    now_secs: u64,
    cancel: &CancelHandle,
    timeout: Duration,
) -> Result<SealedBiometric, UnlockError> {
    require_physical_unlocked_console(None)?;

    let rand_id = random_bytes::<16>()?;
    let cred_name = format!("deadbolt-hello-{}", hex_lower(&rand_id));
    let challenge_nonce = random_bytes::<32>()?;
    let hkdf_salt = random_bytes::<32>()?;
    let domain_challenge = mode_a_domain_challenge(&cred_name, &challenge_nonce);

    let req = encode_name_req(OP_CREATE, &cred_name, Some(&domain_challenge))?;
    let resp = invoke_helper(spec, &req, cancel, timeout)?;
    let mut slice = resp.as_slice();
    let attestation_status = take_u32_le(&mut slice)?;
    let spki_len = take_u32_le(&mut slice)? as usize;
    let pubkey_spki = take_bytes(&mut slice, spki_len)?.to_vec();
    let sig_len = take_u32_le(&mut slice)? as usize;
    let sig = Zeroizing::new(take_bytes(&mut slice, sig_len)?.to_vec());
    if !slice.is_empty() {
        return Err(UnlockError::Invalidated(
            "trailing bytes in helper CREATE response".into(),
        ));
    }

    if attestation_status == ATTESTATION_NOT_SUPPORTED {
        delete_credential_best_effort(spec, &cred_name);
        return Err(UnlockError::Invalidated(
            "Windows Hello key attestation is NotSupported (refusing software Hello key)".into(),
        ));
    }
    if let Err(err) = check_ngc_hardware(spec, &cred_name) {
        delete_credential_best_effort(spec, &cred_name);
        return Err(err);
    }
    if let Err(err) = verify_rsa_pkcs1_sha256(&pubkey_spki, &domain_challenge, &sig) {
        delete_credential_best_effort(spec, &cred_name);
        return Err(UnlockError::Invalidated(format!(
            "Windows Hello RSA-2048 PKCS#1 v1.5 proof failed: {err}"
        )));
    }

    let slot_key = mode_a_hkdf_slot_key(&hkdf_salt, &sig, &pubkey_spki);
    drop(sig);

    let refresh_aad = mode_a_refresh_aad(&cred_name, &challenge_nonce, &hkdf_salt, &pubkey_spki);
    let root_refresh_box =
        crate::disk::aead_seal_slot(refresh_key, &refresh_aad, slot_key.as_ref())?;

    let body = ModeABody {
        cred_name: cred_name.clone(),
        challenge_nonce,
        hkdf_salt,
        pubkey_spki: pubkey_spki.clone(),
        root_refresh_box,
    };
    let encoded_body = encode_mode_a_body(&body)?;
    let header = encode_header_with_flags(FLAG_BIOMETRY_CURRENT_SET, now_secs);
    let mut token = Vec::with_capacity(header.len() + encoded_body.len());
    token.extend_from_slice(&header);
    token.extend_from_slice(&encoded_body);
    let meta = parse_token(&token).map_err(UnlockError::Other)?.meta;

    Ok(SealedBiometric {
        key: slot_key,
        token,
        meta,
        win_hello_anchor: Some(WinHelloAnchor {
            cred_name,
            pubkey_spki,
        }),
    })
}

/// Production entry point for interactive Mode A (Windows Hello) enrollment.
pub(crate) fn seal_mode_a(
    refresh_key: &[u8; 32],
    now_secs: u64,
    cancel: &CancelHandle,
    timeout: Duration,
) -> Result<SealedBiometric, UnlockError> {
    let spec = HelperSpec::production()?;
    seal_mode_a_with(&spec, refresh_key, now_secs, cancel, timeout)
}

/// Best-effort cleanup of an orphaned Windows Hello credential (e.g. if the
/// session locked while enrollment was on screen, or attestation failed).
pub(crate) fn delete_credential_best_effort(spec: &HelperSpec, cred_name: &str) {
    if let Ok(req) = encode_name_req(OP_DELETE, cred_name, None) {
        let cancel = CancelHandle::default();
        drop(invoke_helper(spec, &req, &cancel, PROBE_TIMEOUT));
    }
}

/// Zero-prompt Mode A passphrase-unlock refresh:
/// 1. Opens `root_refresh_box` (wrapped under `device_root`-derived `refresh_key`).
/// 2. Non-interactively verifies `OpenAsync(cred_name)` + `RetrievePublicKey() == pubkey_spki`
///    + `attestation_status != NotSupported` + hardware `NgcKeyImplType`.
/// 3. Refreshes `created_at = now_secs` in the `DBWH` header so the caller can
///    re-seal `biometric.slot` with **zero interactive Windows Hello popups**!
pub(crate) fn refresh_mode_a_silent_with(
    spec: &HelperSpec,
    existing_token: &[u8],
    refresh_key: &[u8; 32],
    now_secs: u64,
) -> Result<SealedBiometric, UnlockError> {
    let parsed = parse_token(existing_token)
        .map_err(|e| UnlockError::Invalidated(format!("corrupt Windows Hello token: {e}")))?;
    if parsed.meta.flags & FLAG_BIOMETRY_CURRENT_SET == 0
        || parsed.meta.flags & FLAG_DEVICE_SESSION != 0
    {
        return Err(UnlockError::Invalidated(
            "existing token is not a Windows Hello slot".into(),
        ));
    }
    let body = decode_mode_a_body(parsed.enclave_blob)?;
    let refresh_aad = mode_a_refresh_aad(
        &body.cred_name,
        &body.challenge_nonce,
        &body.hkdf_salt,
        &body.pubkey_spki,
    );
    let plain_key = crate::disk::aead_open_slot(refresh_key, &refresh_aad, &body.root_refresh_box)
        .ok_or_else(|| UnlockError::Invalidated("root_refresh_box authentication failed".into()))?;
    let slot_key: [u8; 32] = plain_key
        .as_slice()
        .try_into()
        .map_err(|_| UnlockError::Invalidated("root_refresh_box key length mismatch".into()))?;
    let slot_key = Zeroizing::new(slot_key);

    // Non-interactive OPEN_PUBKEY verification against Windows Hello.
    let req = encode_name_req(OP_OPEN_PUBKEY, &body.cred_name, None)?;
    let cancel = CancelHandle::default();
    let resp = invoke_helper(spec, &req, &cancel, PROBE_TIMEOUT)?;
    let mut slice = resp.as_slice();
    let attestation_status = take_u32_le(&mut slice)?;
    let spki_len = take_u32_le(&mut slice)? as usize;
    let live_spki = take_bytes(&mut slice, spki_len)?;
    if !slice.is_empty() {
        return Err(UnlockError::Invalidated(
            "trailing bytes in helper OPEN_PUBKEY response".into(),
        ));
    }
    if attestation_status == ATTESTATION_NOT_SUPPORTED {
        return Err(UnlockError::Invalidated(
            "Windows Hello credential attestation is NotSupported".into(),
        ));
    }
    if live_spki != body.pubkey_spki.as_slice() {
        return Err(UnlockError::Invalidated(
            "Windows Hello public key no longer matches enrolled slot".into(),
        ));
    }
    check_ngc_hardware(spec, &body.cred_name)?;

    let new_header = encode_header_with_flags(FLAG_BIOMETRY_CURRENT_SET, now_secs);
    let mut refreshed_token = Vec::with_capacity(new_header.len() + parsed.enclave_blob.len());
    refreshed_token.extend_from_slice(&new_header);
    refreshed_token.extend_from_slice(parsed.enclave_blob);
    let meta = parse_token(&refreshed_token)
        .map_err(UnlockError::Other)?
        .meta;

    Ok(SealedBiometric {
        key: slot_key,
        token: refreshed_token,
        meta,
        win_hello_anchor: Some(WinHelloAnchor {
            cred_name: body.cred_name,
            pubkey_spki: body.pubkey_spki,
        }),
    })
}

/// Production entry point for zero-prompt Mode A passphrase-unlock refresh.
pub(crate) fn refresh_mode_a_silent(
    existing_token: &[u8],
    refresh_key: &[u8; 32],
    now_secs: u64,
) -> Result<SealedBiometric, UnlockError> {
    let spec = HelperSpec::production()?;
    refresh_mode_a_silent_with(&spec, existing_token, refresh_key, now_secs)
}

pub(crate) fn unseal_mode_a_with(
    spec: &HelperSpec,
    enclave_blob: &[u8],
    caller_pid: Option<u32>,
    cancel: &CancelHandle,
    timeout: Duration,
) -> Result<Zeroizing<[u8; 32]>, UnlockError> {
    require_physical_unlocked_console(caller_pid)?;
    let body = decode_mode_a_body(enclave_blob)?;
    let domain_challenge = mode_a_domain_challenge(&body.cred_name, &body.challenge_nonce);

    let req = encode_name_req(OP_SIGN, &body.cred_name, Some(&domain_challenge))?;
    let resp = invoke_helper(spec, &req, cancel, timeout)?;
    let mut slice = resp.as_slice();
    let spki_len = take_u32_le(&mut slice)? as usize;
    let live_spki = take_bytes(&mut slice, spki_len)?;
    let sig_len = take_u32_le(&mut slice)? as usize;
    let sig = Zeroizing::new(take_bytes(&mut slice, sig_len)?.to_vec());
    if !slice.is_empty() {
        return Err(UnlockError::Invalidated(
            "trailing bytes in helper SIGN response".into(),
        ));
    }
    if live_spki != body.pubkey_spki.as_slice() {
        return Err(UnlockError::Invalidated(
            "Windows Hello public key does not match enrolled slot".into(),
        ));
    }
    check_ngc_hardware(spec, &body.cred_name)?;
    verify_rsa_pkcs1_sha256(&body.pubkey_spki, &domain_challenge, &sig).map_err(|e| {
        UnlockError::Invalidated(format!("Windows Hello signature verification failed: {e}"))
    })?;

    Ok(mode_a_hkdf_slot_key(
        &body.hkdf_salt,
        &sig,
        &body.pubkey_spki,
    ))
}

/// Domain-separated UV transcript signing (`verify_user`): signs a fresh
/// random-nonce transcript bound to `(reason, caller_pid, session_epoch)` and
/// verifies the RSASSA-PKCS1-v1_5/SHA-256 signature offline against the
/// `device_root`-authenticated `anchor.pubkey_spki` (immune to disk-swapped
/// `biometric.slot`).
pub(crate) fn verify_uv_transcript_with(
    spec: &HelperSpec,
    anchor: &WinHelloAnchor,
    reason: &str,
    caller_pid: Option<u32>,
    session_epoch: u64,
    cancel: &CancelHandle,
    timeout: Duration,
) -> Result<(), UnlockError> {
    require_physical_unlocked_console(caller_pid)?;
    let nonce = random_bytes::<32>()?;
    let mut h = blake3::Hasher::new();
    h.update(b"deadbolt/win-hello-uv/v1");
    h.update(&(reason.len() as u32).to_le_bytes());
    h.update(reason.as_bytes());
    h.update(&caller_pid.unwrap_or(0).to_le_bytes());
    h.update(&session_epoch.to_le_bytes());
    h.update(&nonce);
    let transcript = *h.finalize().as_bytes();

    let req = encode_name_req(OP_SIGN, &anchor.cred_name, Some(&transcript))?;
    let resp = invoke_helper(spec, &req, cancel, timeout)?;
    let mut slice = resp.as_slice();
    let spki_len = take_u32_le(&mut slice)? as usize;
    let live_spki = take_bytes(&mut slice, spki_len)?;
    let sig_len = take_u32_le(&mut slice)? as usize;
    let sig = Zeroizing::new(take_bytes(&mut slice, sig_len)?.to_vec());
    if !slice.is_empty() {
        return Err(UnlockError::Invalidated(
            "trailing bytes in helper UV SIGN response".into(),
        ));
    }
    if live_spki != anchor.pubkey_spki.as_slice() {
        return Err(UnlockError::Invalidated(
            "Windows Hello public key does not match authenticated vault anchor".into(),
        ));
    }
    check_ngc_hardware(spec, &anchor.cred_name)?;
    verify_rsa_pkcs1_sha256(&anchor.pubkey_spki, &transcript, &sig).map_err(|e| {
        UnlockError::Invalidated(format!(
            "Windows Hello UV transcript signature verification failed: {e}"
        ))
    })
}

/// Production entry point for Windows Hello UV transcript signing.
pub(crate) fn verify_uv_transcript(
    anchor: &WinHelloAnchor,
    reason: &str,
    caller_pid: Option<u32>,
    session_epoch: u64,
    cancel: &CancelHandle,
    timeout: Duration,
) -> Result<(), UnlockError> {
    let spec = HelperSpec::production()?;
    verify_uv_transcript_with(
        &spec,
        anchor,
        reason,
        caller_pid,
        session_epoch,
        cancel,
        timeout,
    )
}

// --- Mode B ("With this PC"): VBS per-boot (Tier B1) & TPM 2.0 + BitLocker (Tier B2) ---

fn write_private_lines(path: &Path, lines: &[String]) -> std::io::Result<()> {
    if lines.is_empty() {
        match std::fs::remove_file(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            res => return res,
        }
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    deadbolt_os::fs::create_private_dir_all(parent)?;
    let (mut file, tmp) = deadbolt_os::fs::create_private_temp_file(parent, ".vbs-ledger-")?;
    let written = (|| -> std::io::Result<()> {
        for line in lines {
            writeln!(file, "{line}")?;
        }
        deadbolt_os::fs::sync_file(&file)?;
        drop(file);
        deadbolt_os::fs::replace_file_atomic(&tmp, path)
    })();
    if written.is_err() {
        drop(deadbolt_os::fs::delete_posix(&tmp));
    }
    written
}

fn read_vbs_ledger(path: &Path) -> Vec<String> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && l.starts_with("deadbolt-vbs-"))
        .map(ToOwned::to_owned)
        .collect()
}

/// Records `key_name` into `state/vbs-keys.ledger` BEFORE creating the VBS key
/// so even a crash mid-enrollment cannot leak an untracked key.
pub(crate) fn record_vbs_key_in_ledger(
    ledger_path: &Path,
    key_name: &str,
) -> Result<(), UnlockError> {
    let mut keys = read_vbs_ledger(ledger_path);
    if !keys.iter().any(|k| k == key_name) {
        keys.push(key_name.to_owned());
    }
    write_private_lines(ledger_path, &keys)
        .map_err(|e| UnlockError::Other(anyhow!("recording VBS key ledger: {e}")))
}

/// Sweeps every stale VBS key recorded in `state/vbs-keys.ledger` (except
/// `keep_key_name`, if any) via `NCryptDeleteKey`, then rewrites the ledger.
pub(crate) fn sweep_vbs_ledger(ledger_path: &Path, keep_key_name: Option<&str>) -> usize {
    let existing = read_vbs_ledger(ledger_path);
    if existing.is_empty() {
        return 0;
    }
    let mut deleted = 0usize;
    let mut kept = Vec::new();
    for key_name in existing {
        if keep_key_name == Some(key_name.as_str()) {
            kept.push(key_name);
            continue;
        }
        match vbs_delete_key(&key_name) {
            Ok(true) => deleted += 1,
            Ok(false) => {}
            Err(err) => {
                tracing::warn!(key = %key_name, "failed deleting stale VBS key: {err}");
                // Keep in ledger to retry on the next sweep.
                kept.push(key_name);
            }
        }
    }
    if let Err(err) = write_private_lines(ledger_path, &kept) {
        tracing::warn!("updating VBS key ledger: {err}");
    }
    deleted
}

/// Extracts the active VBS key name from a raw `DBWH` Mode B Tier B1 token, if any.
pub(crate) fn mode_b_vbs_key_name(token: &[u8]) -> Option<String> {
    let parsed = parse_token(token).ok()?;
    if parsed.meta.flags & FLAG_DEVICE_SESSION == 0 {
        return None;
    }
    let mut slice = parsed.enclave_blob;
    if slice.len() < 18 || slice[0] != 16 {
        return None;
    }
    slice = &slice[17..];
    if slice.first().copied() != Some(MODE_B_TIER_VBS) {
        return None;
    }
    slice = &slice[1..];
    let len = usize::from(take_u16_le(&mut slice).ok()?);
    std::str::from_utf8(take_bytes(&mut slice, len).ok()?)
        .ok()
        .map(ToOwned::to_owned)
}

/// Called on daemon startup: if an enrolled Windows Mode B slot's
/// `session_anchor` no longer matches the current boot/logon anchor, wipes
/// `biometric.slot` and sweeps all stale keys from `state/vbs-keys.ledger`.
pub(crate) fn cleanup_on_startup(data_dir: &Path, ledger_path: &Path) {
    let current_anchor = current_session_anchor();
    let active_vbs_key = if crate::disk::is_initialized(data_dir) {
        match crate::disk::biometric_token(data_dir) {
            Ok(Some(token)) => match parse_token(&token) {
                Ok(parsed) if parsed.meta.flags & FLAG_DEVICE_SESSION != 0 => {
                    if current_anchor.is_none() || parsed.meta.boot_uuid != current_anchor {
                        drop(crate::disk::clear_biometric(data_dir));
                        None
                    } else {
                        mode_b_vbs_key_name(&token)
                    }
                }
                _ => None,
            },
            _ => None,
        }
    } else {
        None
    };
    let _ = sweep_vbs_ledger(ledger_path, active_vbs_key.as_deref());
}

fn mode_b_aead_key(domain: &[u8], derived: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut h = blake3::Hasher::new();
    h.update(domain);
    h.update(derived);
    Zeroizing::new(*h.finalize().as_bytes())
}

/// Mode B Tier B1 (VBS per-boot `0x60000`) seal.
pub(crate) fn seal_mode_b_vbs(
    ledger_path: &Path,
    now_secs: u64,
) -> Result<SealedBiometric, UnlockError> {
    require_physical_unlocked_console(None)?;
    let anchor = current_session_anchor().ok_or_else(|| {
        UnlockError::Unavailable("cannot read Windows boot/session anchor".into())
    })?;
    let slot_key = crate::disk::generate_biometric_key()?;
    let rand_id = random_bytes::<8>()?;
    let key_name = format!("deadbolt-vbs-{}", hex_lower(&rand_id));

    // Record key name in ledger BEFORE creating the persisted VBS key!
    record_vbs_key_in_ledger(ledger_path, &key_name)?;
    let (eph_pub, wrap_secret) = vbs_seal_derive(&key_name).map_err(|e| {
        drop(vbs_delete_key(&key_name));
        UnlockError::Unavailable(format!("VBS per-boot key creation failed: {e}"))
    })?;

    let header = encode_header_with_flags(FLAG_DEVICE_SESSION, now_secs);
    let aead_key = mode_b_aead_key(b"deadbolt/win-vbs-slot/v1", &wrap_secret);
    let mut aad = Vec::with_capacity(header.len() + 17 + 1 + key_name.len() + eph_pub.len());
    aad.extend_from_slice(&header);
    aad.push(16u8);
    aad.extend_from_slice(&anchor);
    aad.push(MODE_B_TIER_VBS);
    aad.extend_from_slice(key_name.as_bytes());
    aad.extend_from_slice(&eph_pub);
    let wrapped = crate::disk::aead_seal_slot(&aead_key, &aad, slot_key.as_ref())?;

    let name_len = u16::try_from(key_name.len())
        .map_err(|_| UnlockError::Invalidated("VBS key name too long".into()))?;
    let eph_len = u16::try_from(eph_pub.len())
        .map_err(|_| UnlockError::Invalidated("ephemeral pubkey too long".into()))?;
    let wrap_len = u16::try_from(wrapped.len())
        .map_err(|_| UnlockError::Invalidated("wrapped key too long".into()))?;

    let mut token = Vec::with_capacity(
        header.len() + 17 + 1 + 2 + key_name.len() + 2 + eph_pub.len() + 2 + wrapped.len(),
    );
    token.extend_from_slice(&header);
    token.push(16u8);
    token.extend_from_slice(&anchor);
    token.push(MODE_B_TIER_VBS);
    token.extend_from_slice(&name_len.to_le_bytes());
    token.extend_from_slice(key_name.as_bytes());
    token.extend_from_slice(&eph_len.to_le_bytes());
    token.extend_from_slice(&eph_pub);
    token.extend_from_slice(&wrap_len.to_le_bytes());
    token.extend_from_slice(&wrapped);

    let meta = parse_token(&token).map_err(UnlockError::Other)?.meta;
    Ok(SealedBiometric {
        key: slot_key,
        token,
        meta,
        win_hello_anchor: None,
    })
}

/// Mode B Tier B2 (TPM 2.0 ephemeral `OpaqueKeyBlob` + BitLocker ON on BOTH
/// vault and OS volumes) seal.
pub(crate) fn seal_mode_b_tpm_with_verdict(
    bitlocker: BitLockerVerdict,
    now_secs: u64,
) -> Result<SealedBiometric, UnlockError> {
    require_physical_unlocked_console(None)?;
    match bitlocker {
        BitLockerVerdict::Protected => {}
        BitLockerVerdict::Downgraded { vault, os } => {
            return Err(UnlockError::Unavailable(format!(
                "With this PC requires VBS or BitLocker protection ON for both the vault (status {vault}) and system (status {os}) drives"
            )));
        }
        BitLockerVerdict::Unavailable(msg) => {
            return Err(UnlockError::Unavailable(format!(
                "cannot verify BitLocker protection: {msg}"
            )));
        }
    }
    let anchor = current_session_anchor().ok_or_else(|| {
        UnlockError::Unavailable("cannot read Windows boot/session anchor".into())
    })?;
    let slot_key = crate::disk::generate_biometric_key()?;
    let TpmSealResult {
        opaque_blob,
        eph_pub,
        derived_key: wrap_secret,
    } = tpm_seal_derive()
        .map_err(|e| UnlockError::Unavailable(format!("TPM 2.0 key creation failed: {e}")))?;

    let header = encode_header_with_flags(FLAG_DEVICE_SESSION, now_secs);
    let aead_key = mode_b_aead_key(b"deadbolt/win-tpm-slot/v1", &wrap_secret);
    let mut aad = Vec::with_capacity(header.len() + 17 + 1 + opaque_blob.len() + eph_pub.len());
    aad.extend_from_slice(&header);
    aad.push(16u8);
    aad.extend_from_slice(&anchor);
    aad.push(MODE_B_TIER_TPM_BITLOCKER);
    aad.extend_from_slice(&opaque_blob);
    aad.extend_from_slice(&eph_pub);
    let wrapped = crate::disk::aead_seal_slot(&aead_key, &aad, slot_key.as_ref())?;

    let opaque_len = u16::try_from(opaque_blob.len())
        .map_err(|_| UnlockError::Invalidated("TPM opaque blob too large".into()))?;
    let eph_len = u16::try_from(eph_pub.len())
        .map_err(|_| UnlockError::Invalidated("ephemeral pubkey too large".into()))?;
    let wrap_len = u16::try_from(wrapped.len())
        .map_err(|_| UnlockError::Invalidated("wrapped key too large".into()))?;

    let mut token = Vec::with_capacity(
        header.len() + 17 + 1 + 2 + opaque_blob.len() + 2 + eph_pub.len() + 2 + wrapped.len(),
    );
    token.extend_from_slice(&header);
    token.push(16u8);
    token.extend_from_slice(&anchor);
    token.push(MODE_B_TIER_TPM_BITLOCKER);
    token.extend_from_slice(&opaque_len.to_le_bytes());
    token.extend_from_slice(&opaque_blob);
    token.extend_from_slice(&eph_len.to_le_bytes());
    token.extend_from_slice(&eph_pub);
    token.extend_from_slice(&wrap_len.to_le_bytes());
    token.extend_from_slice(&wrapped);

    let meta = parse_token(&token).map_err(UnlockError::Other)?.meta;
    Ok(SealedBiometric {
        key: slot_key,
        token,
        meta,
        win_hello_anchor: None,
    })
}

/// Mode B ("With this PC") seal: prefers Tier B1 (VBS per-boot `0x60000`),
/// falling back to Tier B2 (TPM 2.0 `OpaqueKeyBlob` + BitLocker ON on BOTH
/// vault and `%SystemRoot%` volumes).
pub(crate) fn seal_mode_b(
    vault_dir: &Path,
    ledger_path: &Path,
    now_secs: u64,
) -> Result<SealedBiometric, UnlockError> {
    if vbs_per_boot_available()
        && let Ok(sealed) = seal_mode_b_vbs(ledger_path, now_secs)
    {
        return Ok(sealed);
    }
    let verdict = check_bitlocker_for_vault_and_os(vault_dir);
    seal_mode_b_tpm_with_verdict(verdict, now_secs)
}

pub(crate) fn unseal_mode_b_with_verdict(
    header_aad: &[u8],
    enclave_blob: &[u8],
    bitlocker_fn: impl FnOnce() -> BitLockerVerdict,
    caller_pid: Option<u32>,
) -> Result<Zeroizing<[u8; 32]>, UnlockError> {
    require_physical_unlocked_console(caller_pid)?;
    let current_anchor = current_session_anchor().ok_or_else(|| {
        UnlockError::Unavailable("cannot read Windows boot/session anchor".into())
    })?;

    let mut slice = enclave_blob;
    let (&anchor_len, rest) = slice
        .split_first()
        .ok_or_else(|| UnlockError::Invalidated("truncated Mode B anchor".into()))?;
    if anchor_len != 16 {
        return Err(UnlockError::Invalidated(
            "invalid Mode B anchor length".into(),
        ));
    }
    slice = rest;
    let token_anchor = take_bytes(&mut slice, 16)?;
    if token_anchor != current_anchor.as_slice() {
        return Err(UnlockError::Invalidated(
            "PC restarted or logon session changed since quick unlock was enrolled".into(),
        ));
    }
    let (&tier, rest) = slice
        .split_first()
        .ok_or_else(|| UnlockError::Invalidated("missing Mode B tier".into()))?;
    slice = rest;

    match tier {
        MODE_B_TIER_VBS => {
            let name_len = usize::from(take_u16_le(&mut slice)?);
            let key_name = std::str::from_utf8(take_bytes(&mut slice, name_len)?)
                .map_err(|_| UnlockError::Invalidated("VBS key name is not UTF-8".into()))?;
            let eph_len = usize::from(take_u16_le(&mut slice)?);
            let eph_pub = take_bytes(&mut slice, eph_len)?;
            let wrap_len = usize::from(take_u16_le(&mut slice)?);
            let wrapped = take_bytes(&mut slice, wrap_len)?;
            if !slice.is_empty() {
                return Err(UnlockError::Invalidated(
                    "trailing bytes in VBS Mode B token".into(),
                ));
            }
            let wrap_secret = vbs_unseal_derive(key_name, eph_pub).map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    UnlockError::Invalidated(e.to_string())
                } else {
                    UnlockError::Invalidated(format!("VBS per-boot unseal failed: {e}"))
                }
            })?;
            let aead_key = mode_b_aead_key(b"deadbolt/win-vbs-slot/v1", &wrap_secret);
            let mut aad =
                Vec::with_capacity(header_aad.len() + 17 + 1 + key_name.len() + eph_pub.len());
            aad.extend_from_slice(header_aad);
            aad.push(16u8);
            aad.extend_from_slice(token_anchor);
            aad.push(MODE_B_TIER_VBS);
            aad.extend_from_slice(key_name.as_bytes());
            aad.extend_from_slice(eph_pub);
            let plain = crate::disk::aead_open_slot(&aead_key, &aad, wrapped)
                .ok_or_else(|| UnlockError::Invalidated("VBS slot AEAD check failed".into()))?;
            let key: [u8; 32] = plain
                .as_slice()
                .try_into()
                .map_err(|_| UnlockError::Invalidated("invalid VBS slot key length".into()))?;
            Ok(Zeroizing::new(key))
        }
        MODE_B_TIER_TPM_BITLOCKER => {
            match bitlocker_fn() {
                BitLockerVerdict::Protected => {}
                BitLockerVerdict::Downgraded { vault, os } => {
                    // Confirmed downgrade: return Invalidated so daemon wipes `biometric.slot`!
                    return Err(UnlockError::Invalidated(format!(
                        "BitLocker protection is no longer active (vault={vault}, os={os})"
                    )));
                }
                BitLockerVerdict::Unavailable(msg) => {
                    return Err(UnlockError::Unavailable(format!(
                        "cannot verify BitLocker protection: {msg}"
                    )));
                }
            }
            let opaque_len = usize::from(take_u16_le(&mut slice)?);
            let opaque_blob = take_bytes(&mut slice, opaque_len)?;
            let eph_len = usize::from(take_u16_le(&mut slice)?);
            let eph_pub = take_bytes(&mut slice, eph_len)?;
            let wrap_len = usize::from(take_u16_le(&mut slice)?);
            let wrapped = take_bytes(&mut slice, wrap_len)?;
            if !slice.is_empty() {
                return Err(UnlockError::Invalidated(
                    "trailing bytes in TPM Mode B token".into(),
                ));
            }
            let wrap_secret = tpm_unseal_derive(opaque_blob, eph_pub)
                .map_err(|e| UnlockError::Invalidated(format!("TPM 2.0 unseal failed: {e}")))?;
            let aead_key = mode_b_aead_key(b"deadbolt/win-tpm-slot/v1", &wrap_secret);
            let mut aad =
                Vec::with_capacity(header_aad.len() + 17 + 1 + opaque_blob.len() + eph_pub.len());
            aad.extend_from_slice(header_aad);
            aad.push(16u8);
            aad.extend_from_slice(token_anchor);
            aad.push(MODE_B_TIER_TPM_BITLOCKER);
            aad.extend_from_slice(opaque_blob);
            aad.extend_from_slice(eph_pub);
            let plain = crate::disk::aead_open_slot(&aead_key, &aad, wrapped)
                .ok_or_else(|| UnlockError::Invalidated("TPM slot AEAD check failed".into()))?;
            let key: [u8; 32] = plain
                .as_slice()
                .try_into()
                .map_err(|_| UnlockError::Invalidated("invalid TPM slot key length".into()))?;
            Ok(Zeroizing::new(key))
        }
        other => Err(UnlockError::Invalidated(format!(
            "unsupported Windows Mode B tier {other}"
        ))),
    }
}

pub fn unseal(
    header_aad: &[u8],
    enclave_blob: &[u8],
    mode: SlotMode,
    vault_dir: &Path,
    caller_pid: Option<u32>,
    cancel: &CancelHandle,
    timeout: Duration,
) -> Result<Zeroizing<[u8; 32]>, UnlockError> {
    match mode {
        SlotMode::Biometry => {
            let spec = HelperSpec::production()?;
            unseal_mode_a_with(&spec, enclave_blob, caller_pid, cancel, timeout)
        }
        SlotMode::DeviceSession => unseal_mode_b_with_verdict(
            header_aad,
            enclave_blob,
            || check_bitlocker_for_vault_and_os(vault_dir),
            caller_pid,
        ),
    }
}
/// Loads the `device_root`-authenticated Windows Hello anchor from sealed
/// device metadata, returning `Ok(None)` when absent or cleared.
pub(crate) fn load_anchor(store: &crate::disk::Unlocked) -> anyhow::Result<Option<WinHelloAnchor>> {
    let Some(bytes) = store
        .meta_get(WIN_HELLO_ANCHOR_META)
        .context("reading Windows Hello anchor")?
    else {
        return Ok(None);
    };
    if bytes.is_empty() {
        return Ok(None);
    }
    serde_json::from_slice(&bytes)
        .map(Some)
        .context("decoding Windows Hello anchor")
}

/// Persists (or clears) the `device_root`-authenticated Windows Hello anchor in
/// sealed device metadata so UV verification never trusts `biometric.slot` alone.
pub(crate) fn persist_anchor(
    store: &crate::disk::Unlocked,
    anchor: Option<&WinHelloAnchor>,
) -> anyhow::Result<()> {
    match anchor {
        Some(a) => {
            let bytes = serde_json::to_vec(a).context("encoding Windows Hello anchor")?;
            store
                .meta_set(WIN_HELLO_ANCHOR_META, &bytes)
                .context("saving Windows Hello anchor")?;
        }
        None => {
            drop(store.meta_set(WIN_HELLO_ANCHOR_META, &[]));
        }
    }
    Ok(())
}

/// Called during passphrase unlock on Windows:
/// - **Mode A (Windows Hello):** ZERO ambush interactive popups! Decrypts
///   `root_refresh_box` + non-interactively verifies `OPEN_PUBKEY` + hardware
///   `NgcKeyImplType`, refreshes `created_at = now_secs`, and re-seals
///   `biometric.slot`. If no valid existing Mode A slot is present, clears any
///   stale slot silently without prompting.
/// - **Mode B ("With this PC"):** rotates silently and sweeps old VBS keys from
///   `state/vbs-keys.ledger`.
pub(crate) fn refresh_on_passphrase_unlock(
    store: &crate::disk::Unlocked,
    vault_dir: &Path,
    ledger_path: &Path,
    mode: SlotMode,
    now_secs: u64,
) -> Result<(), UnlockError> {
    match mode {
        SlotMode::Biometry => {
            let Some(existing) = store.biometric_token()? else {
                // Never ambush the user with an interactive Windows Hello
                // creation dialog on passphrase unlock.
                return Ok(());
            };
            let refresh_key = store.win_hello_refresh_key();
            match refresh_mode_a_silent(&existing, &refresh_key, now_secs) {
                Ok(refreshed) => {
                    store.set_biometric(&refreshed.key, &refreshed.token)?;
                    if let Err(err) = persist_anchor(store, refreshed.win_hello_anchor.as_ref()) {
                        tracing::warn!("updating Windows Hello anchor metadata: {err:#}");
                    }
                    Ok(())
                }
                Err(err) => {
                    // Stale/tampered/removed credential: clear so status reports reset.
                    drop(store.clear_biometric());
                    Err(err)
                }
            }
        }
        SlotMode::DeviceSession => {
            let sealed = seal_mode_b(vault_dir, ledger_path, now_secs)?;
            let keep = mode_b_vbs_key_name(&sealed.token);
            store.set_biometric(&sealed.key, &sealed.token)?;
            let _ = sweep_vbs_ledger(ledger_path, keep.as_deref());
            Ok(())
        }
    }
}
