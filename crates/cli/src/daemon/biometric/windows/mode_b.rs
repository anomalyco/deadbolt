//! Mode B ("With this PC"): VBS per-boot `ECDH_P256` (Tier B1) and hardware
//! TPM 2.0 ephemeral `OpaqueKeyBlob` + verified BitLocker ON + kernel-RAM-only
//! `REG_OPTION_VOLATILE` session secret (Tier B2).

use std::io::Write;
use std::path::Path;

use anyhow::anyhow;
use deadbolt_os::system::query_session_anchor_inputs;
use deadbolt_os::win_hello::{
    BitLockerVerdict, TpmSealResult, check_bitlocker_for_vault_and_os,
    delete_volatile_session_secret, read_volatile_session_secret, tpm_seal_derive,
    tpm_unseal_derive, vbs_delete_key, vbs_seal_derive, vbs_unseal_derive,
    write_volatile_session_secret,
};
use zeroize::Zeroizing;

use super::{
    MODE_B_TIER_TPM_BITLOCKER, MODE_B_TIER_VBS, compute_session_anchor, current_session_anchor,
    hex_lower, random_bytes, require_physical_unlocked_console, take_bytes, take_u16_le,
    vbs_per_boot_available,
};
use crate::daemon::biometric::{
    FLAG_DEVICE_SESSION, SealedBiometric, UnlockError, encode_header_with_flags, parse_token,
};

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

/// Returns true when `token` is a Mode B Tier B2 (TPM 2.0 + BitLocker) token.
pub(crate) fn is_mode_b_tpm_token(token: &[u8]) -> bool {
    let Ok(parsed) = parse_token(token) else {
        return false;
    };
    parsed.meta.flags & FLAG_DEVICE_SESSION != 0
        && parsed.enclave_blob.len() >= 18
        && parsed.enclave_blob[0] == 16
        && parsed.enclave_blob[17] == MODE_B_TIER_TPM_BITLOCKER
}

/// Derives the 16-hex-char volatile registry subkey name under
/// `HKCU\Software\Anomaly\Deadbolt\Session\<id>` from
/// `hex(blake3(store_id || boot_id || logon_luid))[..16]`.
pub(crate) fn volatile_session_slot_id(
    vault_dir: &Path,
    boot_id: &[u8; 16],
    logon_luid: u64,
) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"deadbolt/win-tpm-volatile-slot/v1");
    if let Ok(fid) = deadbolt_os::fs::file_id(&vault_dir.join("device")) {
        h.update(b"fid:");
        h.update(&fid.volume_serial.to_le_bytes());
        h.update(&fid.file_id);
    } else {
        let canon = std::fs::canonicalize(vault_dir).unwrap_or_else(|_| vault_dir.to_path_buf());
        h.update(b"path:");
        h.update(canon.to_string_lossy().to_ascii_lowercase().as_bytes());
    }
    h.update(boot_id);
    h.update(&logon_luid.to_le_bytes());
    let digest = h.finalize();
    hex_lower(&digest.as_bytes()[..8])
}

/// Best-effort deletion of the current logon session's volatile Tier B2 secret.
pub(crate) fn delete_mode_b_volatile_secret(data_dir: &Path) {
    if let Ok(inputs) = query_session_anchor_inputs() {
        let slot_id = volatile_session_slot_id(data_dir, &inputs.boot_guid, inputs.logon_luid);
        drop(delete_volatile_session_secret(&slot_id));
    }
}

/// Called on daemon startup: if an enrolled Windows Mode B slot's
/// `session_anchor` no longer matches (or a Tier B2 volatile secret is absent),
/// wipes `biometric.slot`, deletes any stale volatile secret, and sweeps
/// `state/vbs-keys.ledger`.
pub(crate) fn cleanup_on_startup(data_dir: &Path, ledger_path: &Path) {
    let inputs = query_session_anchor_inputs().ok();
    let current_anchor =
        inputs.map(|i| compute_session_anchor(&i.boot_guid, i.logon_luid, i.session_id));
    let mut keep_volatile = false;
    let active_vbs_key = if crate::disk::is_initialized(data_dir) {
        match crate::disk::biometric_token(data_dir) {
            Ok(Some(token)) => match parse_token(&token) {
                Ok(parsed) if parsed.meta.flags & FLAG_DEVICE_SESSION != 0 => {
                    if current_anchor.is_none() || parsed.meta.boot_uuid != current_anchor {
                        drop(crate::disk::clear_biometric(data_dir));
                        None
                    } else if is_mode_b_tpm_token(&token) {
                        let present = inputs.is_some_and(|i| {
                            let id = volatile_session_slot_id(data_dir, &i.boot_guid, i.logon_luid);
                            read_volatile_session_secret(&id).ok().flatten().is_some()
                        });
                        if present {
                            keep_volatile = true;
                        } else {
                            drop(crate::disk::clear_biometric(data_dir));
                        }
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
    if !keep_volatile {
        delete_mode_b_volatile_secret(data_dir);
    }
    let _ = sweep_vbs_ledger(ledger_path, active_vbs_key.as_deref());
}

fn mode_b_aead_key(
    domain: &[u8],
    derived: &[u8; 32],
    volatile_secret: Option<&[u8; 32]>,
) -> Zeroizing<[u8; 32]> {
    let mut h = blake3::Hasher::new();
    h.update(domain);
    h.update(derived);
    if let Some(secret) = volatile_secret {
        h.update(secret);
    }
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
    let aead_key = mode_b_aead_key(b"deadbolt/win-vbs-slot/v1", &wrap_secret, None);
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
/// vault and OS volumes + kernel-RAM-only `REG_OPTION_VOLATILE` session secret)
/// seal.
pub(crate) fn seal_mode_b_tpm_with_verdict(
    vault_dir: &Path,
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
    let inputs = query_session_anchor_inputs().map_err(|e| {
        UnlockError::Unavailable(format!("cannot read Windows boot/session anchor: {e}"))
    })?;
    let anchor = compute_session_anchor(&inputs.boot_guid, inputs.logon_luid, inputs.session_id);
    let slot_id = volatile_session_slot_id(vault_dir, &inputs.boot_guid, inputs.logon_luid);
    let volatile_secret = Zeroizing::new(random_bytes::<32>()?);
    write_volatile_session_secret(&slot_id, &volatile_secret).map_err(|e| {
        UnlockError::Unavailable(format!("cannot store Windows volatile session secret: {e}"))
    })?;

    let slot_key = crate::disk::generate_biometric_key()?;
    let TpmSealResult {
        opaque_blob,
        eph_pub,
        derived_key: wrap_secret,
    } = tpm_seal_derive().map_err(|e| {
        drop(delete_volatile_session_secret(&slot_id));
        UnlockError::Unavailable(format!("TPM 2.0 key creation failed: {e}"))
    })?;

    let header = encode_header_with_flags(FLAG_DEVICE_SESSION, now_secs);
    let aead_key = mode_b_aead_key(
        b"deadbolt/win-tpm-slot/v2",
        &wrap_secret,
        Some(&volatile_secret),
    );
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
        delete_mode_b_volatile_secret(vault_dir);
        return Ok(sealed);
    }
    let verdict = check_bitlocker_for_vault_and_os(vault_dir);
    seal_mode_b_tpm_with_verdict(vault_dir, verdict, now_secs)
}

pub(crate) fn unseal_mode_b_with_verdict(
    vault_dir: &Path,
    header_aad: &[u8],
    enclave_blob: &[u8],
    bitlocker_fn: impl FnOnce() -> BitLockerVerdict,
    caller_pid: Option<u32>,
) -> Result<Zeroizing<[u8; 32]>, UnlockError> {
    require_physical_unlocked_console(caller_pid)?;
    let inputs = query_session_anchor_inputs().map_err(|e| {
        UnlockError::Unavailable(format!("cannot read Windows boot/session anchor: {e}"))
    })?;
    let current_anchor =
        compute_session_anchor(&inputs.boot_guid, inputs.logon_luid, inputs.session_id);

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
            let aead_key = mode_b_aead_key(b"deadbolt/win-vbs-slot/v1", &wrap_secret, None);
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
            let slot_id = volatile_session_slot_id(vault_dir, &inputs.boot_guid, inputs.logon_luid);
            let volatile_secret = read_volatile_session_secret(&slot_id)
                .map_err(|e| {
                    UnlockError::Invalidated(format!(
                        "Windows volatile session secret check failed: {e}"
                    ))
                })?
                .ok_or_else(|| {
                    UnlockError::Invalidated(
                        "Windows volatile session secret is absent (PC restarted, logged off, or quick unlock was reset)"
                            .into(),
                    )
                })?;
            let wrap_secret = tpm_unseal_derive(opaque_blob, eph_pub)
                .map_err(|e| UnlockError::Invalidated(format!("TPM 2.0 unseal failed: {e}")))?;
            let aead_key = mode_b_aead_key(
                b"deadbolt/win-tpm-slot/v2",
                &wrap_secret,
                Some(&volatile_secret),
            );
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
