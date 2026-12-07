use std::path::PathBuf;
use tempfile::TempDir;

use super::*;

const FAST: crate::disk::KdfParams = crate::disk::KdfParams {
    m_cost_kib: 8,
    t_cost: 1,
    p_cost: 1,
};
const PASS: &[u8] = b"correct horse battery staple";
const SECRET: [u8; 32] = [0x42; 32];

#[test]
fn staged_production_helper_matches_pinned_sha256() {
    let staged = PathBuf::from(deadbolt_enclave::STAGED_BIN);
    let expected = deadbolt_enclave::SHA256;
    assert_eq!(expected.len(), 64);
    macos::verify_helper_at(&staged, expected).unwrap();
}

#[test]
fn adhoc_helper_refuses_app_group_without_touching_containermanager() {
    assert_eq!(
        group_container("5NZ4Q7NXJ4.anomaly.deadbolt").unwrap(),
        None
    );
    assert!(group_container("not-a-team-group").is_err());
}

#[test]
fn helper_sha256_verification_rejects_tampered_binary() {
    let tmp = TempDir::new().unwrap();
    let fake_helper = tmp.path().join("deadbolt-enclave");
    let expected = deadbolt_enclave::TEST_SHA256;
    std::fs::copy(deadbolt_enclave::TEST_BIN, &fake_helper).unwrap();
    macos::verify_helper_at(&fake_helper, expected).unwrap();
    // Same inode and length, different bytes. A warm digest is not enough.
    std::io::Write::write_all(
        &mut std::fs::OpenOptions::new()
            .write(true)
            .open(&fake_helper)
            .unwrap(),
        b"BAD!",
    )
    .unwrap();
    assert!(macos::verify_helper_at(&fake_helper, expected).is_err());
    std::fs::write(&fake_helper, b"#!/bin/sh\necho tampered\n").unwrap();
    assert!(macos::verify_helper_at(&fake_helper, deadbolt_enclave::TEST_SHA256).is_err());
    assert!(macos::verify_helper_at(&fake_helper, "").is_err());
}

/// Without its helper, Deadbolt names the file it's missing rather than
/// going on unchecked.
#[test]
fn a_missing_helper_is_named() {
    let tmp = TempDir::new().unwrap();
    let gone = tmp.path().join("deadbolt-enclave");
    let error = macos::verify_helper_at(&gone, deadbolt_enclave::TEST_SHA256)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains(&format!("{} is missing", gone.display())),
        "{error}"
    );
}

#[test]
fn fat_binary_requires_arm64_and_x86_64_and_matches_current_arch() {
    const ARM64: u32 = deadbolt_enclave::CPU_TYPE_ARM64;
    const X86_64: u32 = deadbolt_enclave::CPU_TYPE_X86_64;
    const OTHER: u32 = 0x0000_0007;

    const ARM64_SUB: u32 = deadbolt_enclave::CPU_SUBTYPE_ARM64_ALL;
    const X86_64_SUB: u32 = deadbolt_enclave::CPU_SUBTYPE_X86_64_ALL;

    fn macho64(cpu: u32, subtype: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 + payload.len());
        out.extend_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
        out.extend_from_slice(&cpu.to_le_bytes());
        out.extend_from_slice(&subtype.to_le_bytes());
        out.resize(32, 0);
        out.extend_from_slice(payload);
        out
    }

    let arm_slice = macho64(ARM64, ARM64_SUB, b"arm64-helper-slice");
    let x86_slice = macho64(X86_64, X86_64_SUB, b"x86_64-helper-slice");
    let arm_slice = arm_slice.as_slice();
    let x86_slice = x86_slice.as_slice();
    let arm_sha = deadbolt_enclave::sha256_hex(arm_slice);
    let x86_sha = deadbolt_enclave::sha256_hex(x86_slice);

    fn build_fat(slices: &[(u32, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
        out.extend_from_slice(&(slices.len() as u32).to_be_bytes());
        let mut offset = 8 + slices.len() * 20;
        let mut offsets = Vec::with_capacity(slices.len());
        for &(cpu, data) in slices {
            let subtype = match cpu {
                ARM64 => ARM64_SUB,
                X86_64 => X86_64_SUB,
                _ => 0,
            };
            let align = 12u32;
            let alignment = 1usize << align;
            let rem = offset % alignment;
            if rem != 0 {
                offset += alignment - rem;
            }
            offsets.push(offset);
            out.extend_from_slice(&cpu.to_be_bytes());
            out.extend_from_slice(&subtype.to_be_bytes());
            out.extend_from_slice(&(offset as u32).to_be_bytes());
            out.extend_from_slice(&(data.len() as u32).to_be_bytes());
            out.extend_from_slice(&align.to_be_bytes());
            offset += data.len();
        }
        for (&(_, data), start) in slices.iter().zip(offsets) {
            out.resize(start, 0);
            out.extend_from_slice(data);
        }
        out
    }

    let valid_fat = build_fat(&[(ARM64, arm_slice), (X86_64, x86_slice)]);
    // Current arch matches its own slice and rejects the other arch's hash.
    assert!(deadbolt_enclave::matches_sha256_or_fat_slice(
        &valid_fat, &arm_sha, ARM64
    ));
    assert!(!deadbolt_enclave::matches_sha256_or_fat_slice(
        &valid_fat, &x86_sha, ARM64
    ));
    assert!(deadbolt_enclave::matches_sha256_or_fat_slice(
        &valid_fat, &x86_sha, X86_64
    ));
    assert!(!deadbolt_enclave::matches_sha256_or_fat_slice(
        &valid_fat, &arm_sha, X86_64
    ));

    // Fat binary with duplicate arch or wrong arch pair is rejected.
    let dup_arch = build_fat(&[(ARM64, arm_slice), (ARM64, x86_slice)]);
    assert!(!deadbolt_enclave::matches_sha256_or_fat_slice(
        &dup_arch, &arm_sha, ARM64
    ));
    let wrong_arch = build_fat(&[(ARM64, arm_slice), (OTHER, x86_slice)]);
    assert!(!deadbolt_enclave::matches_sha256_or_fat_slice(
        &wrong_arch,
        &arm_sha,
        ARM64
    ));
    let single_slice_fat = build_fat(&[(ARM64, arm_slice)]);
    assert!(!deadbolt_enclave::matches_sha256_or_fat_slice(
        &single_slice_fat,
        &arm_sha,
        ARM64
    ));
}

#[test]
fn secure_enclave_headless_roundtrip_and_invalidation() {
    let cap = refresh_status();
    if !cap.enclave {
        eprintln!("skipping Secure Enclave test: no Secure Enclave on this macOS host");
        return;
    }

    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    let now = 1_700_000_000;

    let store = crate::disk::init_with_params(dir, PASS, &SECRET, FAST).unwrap();
    store.meta_set("vault_id", b"v-touchid").unwrap();
    assert!(store.biometric_token().unwrap().is_none());

    let meta = match enroll_with_policy(&store, SealPolicy::HEADLESS_TEST, now) {
        Ok(meta) => meta,
        Err(UnlockError::Unavailable(msg)) => {
            eprintln!(
                "skipping Secure Enclave test: Secure Enclave unavailable in this session ({msg})"
            );
            return;
        }
        Err(err) => panic!("unexpected Secure Enclave enrollment failure: {err}"),
    };
    assert_eq!(meta.created_at, now);
    drop(store);

    assert!(read_token_meta(dir).is_some_and(|m| m.created_at == now));

    let cancel = CancelHandle::new();
    // Headless unseal via Secure Enclave ECDH + HKDF + AES-GCM opens the store
    // with no UI prompt.
    let unlocked = unlock_with_policy(
        dir,
        SealPolicy::HEADLESS_TEST,
        now + 60,
        "",
        &cancel,
        PROMPT_TIMEOUT,
    )
    .unwrap();
    assert_eq!(unlocked.device_seed(), &SECRET);
    assert_eq!(
        unlocked
            .meta_get("vault_id")
            .unwrap()
            .as_deref()
            .map(Vec::as_slice),
        Some(&b"v-touchid"[..])
    );
    drop(unlocked);

    // Requiring `.biometryCurrentSet` against a non-biometric token is rejected
    // and wipes the slot.
    assert!(matches!(
        unlock_with_policy(
            dir,
            SealPolicy::TOUCH_ID,
            now + 60,
            "",
            &cancel,
            PROMPT_TIMEOUT
        ),
        Err(UnlockError::Invalidated(_))
    ));
    assert!(crate::disk::biometric_token(dir).unwrap().is_none());

    // Re-enroll and verify 14-day age expiry wipes the slot.
    let store = crate::disk::unlock(dir, PASS).unwrap();
    enroll_with_policy(&store, SealPolicy::HEADLESS_TEST, now).unwrap();
    drop(store);
    let expired = now + MAX_AGE_SECS + 1;
    assert!(matches!(
        unlock_with_policy(
            dir,
            SealPolicy::HEADLESS_TEST,
            expired,
            "",
            &cancel,
            PROMPT_TIMEOUT
        ),
        Err(UnlockError::Expired(_))
    ));
    assert!(crate::disk::biometric_token(dir).unwrap().is_none());

    // Re-enroll, mutate the recorded biometric stateHash inside the token,
    // and verify that a fingerprint-set stateHash change wipes the slot.
    let store = crate::disk::unlock(dir, PASS).unwrap();
    enroll_with_policy(&store, SealPolicy::HEADLESS_TEST, now).unwrap();
    let mut mutated_token = store.biometric_token().unwrap().unwrap();
    mutated_token[HEADER_LEN + 1] ^= 0xff;
    let fresh_key = crate::disk::generate_biometric_key().unwrap();
    store.set_biometric(&fresh_key, &mutated_token).unwrap();
    drop(store);
    assert!(matches!(
        unlock_with_policy(
            dir,
            SealPolicy::HEADLESS_TEST,
            now + 60,
            "",
            &cancel,
            PROMPT_TIMEOUT
        ),
        Err(UnlockError::Invalidated(_))
    ));
    assert!(crate::disk::biometric_token(dir).unwrap().is_none());
}

#[test]
fn cancel_and_timeout_kill_in_flight_helper_and_preserve_slot() {
    let cap = refresh_status();
    if !cap.enclave {
        eprintln!("skipping Secure Enclave test: no Secure Enclave on this macOS host");
        return;
    }

    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    let now = 1_700_000_000;
    let store = crate::disk::init_with_params(dir, PASS, &SECRET, FAST).unwrap();
    if matches!(
        enroll_with_policy(&store, SealPolicy::HEADLESS_TEST, now),
        Err(UnlockError::Unavailable(_))
    ) {
        return;
    }
    drop(store);

    let slow_policy = SealPolicy {
        require_biometry: false,
        interactive: false,
        sleep_ms: 5_000,
    };

    // 1. Explicit cancellation kills the helper immediately and returns Cancelled.
    let cancel = CancelHandle::new();
    let cancel_clone = cancel.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(80));
        cancel_clone.cancel();
    });
    let start = Instant::now();
    let err = unlock_with_policy(dir, slow_policy, now + 1, "", &cancel, PROMPT_TIMEOUT)
        .err()
        .unwrap();
    assert!(matches!(err, UnlockError::Cancelled), "got {err:?}");
    assert!(start.elapsed() < Duration::from_secs(2));
    assert!(crate::disk::biometric_token(dir).unwrap().is_some());

    // 2. Timeout kills the helper and returns Unavailable without wiping the slot.
    let timeout_cancel = CancelHandle::new();
    let start = Instant::now();
    let err = unlock_with_policy(
        dir,
        slow_policy,
        now + 1,
        "",
        &timeout_cancel,
        Duration::from_millis(80),
    )
    .err()
    .unwrap();
    assert!(matches!(err, UnlockError::Unavailable(_)), "got {err:?}");
    assert!(start.elapsed() < Duration::from_secs(2));
    assert!(crate::disk::biometric_token(dir).unwrap().is_some());
}

#[test]
fn biometry_current_set_never_prompts_when_non_interactive() {
    let cap = refresh_status();
    if !cap.enclave {
        eprintln!("skipping Secure Enclave test: no Secure Enclave on this macOS host");
        return;
    }

    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    let now = 1_700_000_000;

    let store = crate::disk::init_with_params(dir, PASS, &SECRET, FAST).unwrap();
    let policy = SealPolicy {
        require_biometry: true,
        interactive: false,
        sleep_ms: 0,
    };
    let cancel = CancelHandle::new();
    match enroll_with_policy(&store, policy, now) {
        Ok(_) => {
            drop(store);
            let err = unlock_with_policy(dir, policy, now + 1, "", &cancel, PROMPT_TIMEOUT)
                .err()
                .unwrap();
            assert!(
                matches!(err, UnlockError::Unavailable(_)),
                "expected Unavailable for non-interactive biometric unseal, got {err:?}"
            );
            assert!(crate::disk::biometric_token(dir).unwrap().is_some());
        }
        Err(UnlockError::Unavailable(_)) => {
            // On a headless Mac without enrolled fingerprints (e.g. Mac mini or CI VM),
            // `.biometryCurrentSet` fails cleanly with Unavailable (exit 11).
        }
        Err(err) => {
            panic!("unexpected enrollment error on host without Touch ID: {err:?}");
        }
    }
}

#[test]
fn device_session_roundtrip_console_lock_and_reboot_invalidation() {
    let cap = refresh_status();
    if !cap.is_session_available() {
        eprintln!("skipping DeviceSession test: Secure Enclave or boot UUID unavailable");
        return;
    }

    let now = 1_700_000_000;
    let sealed = match seal_new_for(SlotMode::DeviceSession, now) {
        Ok(sealed) => sealed,
        Err(UnlockError::Unavailable(msg)) => {
            eprintln!("skipping DeviceSession test: Secure Enclave unavailable ({msg})");
            return;
        }
        Err(err) => panic!("unexpected DeviceSession seal failure: {err}"),
    };
    assert_eq!(sealed.meta.flags, FLAG_DEVICE_SESSION);
    assert_eq!(sealed.meta.boot_uuid, cap.boot_uuid);

    // Cross-mode replay: a DeviceSession token is never valid as Touch ID.
    assert!(matches!(
        validate_token_for(&sealed.token, SlotMode::Biometry, true, None, None, now + 1),
        Err(UnlockError::Invalidated(_))
    ));
    // Boot UUID mismatch invalidates immediately before touching the enclave.
    let mut other_boot = cap.boot_uuid.unwrap();
    other_boot[0] ^= 0xff;
    assert!(matches!(
        validate_token_for(
            &sealed.token,
            SlotMode::DeviceSession,
            false,
            Some(8 * 3600),
            Some(other_boot),
            now + 1
        ),
        Err(UnlockError::Invalidated(_))
    ));
    // Cadence expiry invalidates cleanly.
    assert!(matches!(
        validate_token_for(
            &sealed.token,
            SlotMode::DeviceSession,
            false,
            Some(8 * 3600),
            cap.boot_uuid,
            now + 8 * 3600 + 1
        ),
        Err(UnlockError::Expired(_))
    ));

    // Direct helper tests for console-locked refusal (exit 11) and reboot (exit 12).
    let parsed = parse_token(&sealed.token).unwrap();
    let aad_len = u16::try_from(parsed.header_aad.len()).unwrap();
    let mut stdin_bytes =
        Vec::with_capacity(2 + parsed.header_aad.len() + parsed.enclave_blob.len());
    stdin_bytes.extend_from_slice(&aad_len.to_le_bytes());
    stdin_bytes.extend_from_slice(parsed.header_aad);
    stdin_bytes.extend_from_slice(parsed.enclave_blob);

    let run_helper = |envs: &[(&str, &str)]| {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let mut cmd = Command::new(deadbolt_enclave::TEST_BIN);
        cmd.args(["unseal", "--mode", "session"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for &(k, v) in envs {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().unwrap();
        child.stdin.take().unwrap().write_all(&stdin_bytes).unwrap();
        child.wait_with_output().unwrap()
    };

    // 1. Unlocked console + matching boot UUID returns the exact 32-byte key.
    let ok = run_helper(&[("DEADBOLT_TEST_CONSOLE_UNLOCKED", "1")]);
    assert!(
        ok.status.success(),
        "expected session unseal success, got {:?}: {}",
        ok.status,
        String::from_utf8_lossy(&ok.stderr)
    );
    assert_eq!(ok.stdout.as_slice(), sealed.key.as_slice());

    // 2. Locked console refuses with exit 11 (Unavailable, slot preserved).
    let locked = run_helper(&[("DEADBOLT_TEST_CONSOLE_UNLOCKED", "0")]);
    assert_eq!(locked.status.code(), Some(11));

    // 3. Different boot UUID (Mac restarted) refuses with exit 12 (Invalidated).
    let rebooted = run_helper(&[
        ("DEADBOLT_TEST_CONSOLE_UNLOCKED", "1"),
        (
            "DEADBOLT_TEST_BOOT_UUID",
            "00000000-0000-0000-0000-000000000000",
        ),
    ]);
    assert_eq!(rebooted.status.code(), Some(12));
}
