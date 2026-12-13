//! Comprehensive Windows Hello (Mode A) & VBS Per-Boot / TPM 2.0 + BitLocker
//! (Mode B) integration & security tests.

use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use deadbolt_os::system::SessionDetails;
use deadbolt_os::win_hello::{
    BitLockerVerdict, probe_tpm2_hardware, probe_vbs_per_boot_available, query_volume_bitlocker,
    vbs_unseal_derive,
};

use super::windows::{
    HelperSpec, cleanup_on_startup, compute_session_anchor, current_session_anchor,
    delete_mode_b_volatile_secret, invoke_status, load_anchor, mode_b_vbs_key_name, persist_anchor,
    refresh_mode_a_on_passphrase_unlock_with, refresh_mode_a_silent_with, seal_mode_a_with,
    seal_mode_b_tpm_with_verdict, seal_mode_b_vbs, sweep_vbs_ledger, unseal_mode_a_with,
    unseal_mode_b_with_verdict, validate_console_details, verify_uv_transcript_with,
};
use super::{
    CancelHandle, FLAG_BIOMETRY_CURRENT_SET, FLAG_DEVICE_SESSION, MAX_AGE_SECS, PROMPT_TIMEOUT,
    SlotMode, UnlockError, parse_token, validate_token_for,
};

fn fast_kdf() -> crate::disk::KdfParams {
    crate::disk::KdfParams {
        m_cost_kib: 64,
        t_cost: 1,
        p_cost: 1,
    }
}

#[expect(clippy::unwrap_used, reason = "test helper")]
fn init_store(dir: &std::path::Path) -> crate::disk::Unlocked {
    let seed = [0x42u8; 32];
    crate::disk::init_with_params(dir, b"test-passphrase", &seed, fast_kdf()).unwrap()
}

#[test]
fn real_hello_helper_status_pin_tamper_reparse_and_cancel_kill() {
    // 1. Spawn the real production `deadbolt-hello.exe` via handle-pinned Job Object.
    let prod = HelperSpec::production().unwrap();
    let cancel = CancelHandle::default();
    let supported = invoke_status(&prod, &cancel, Duration::from_secs(5)).unwrap();
    let _ = supported; // true or false depending on host PIN/Hello enrollment, must not error.

    // 2. Copy helper to a tempdir, verify it runs AND releases its `FILE_SHARE_READ`
    //    handle after exit so an atomic rename-aside upgrade succeeds immediately.
    let tmp = tempfile::tempdir().unwrap();
    let copy = tmp.path().join("deadbolt-hello.exe");
    std::fs::copy(&prod.path, &copy).unwrap();
    let copy_spec = HelperSpec {
        path: copy.clone(),
        expected_sha256: prod.expected_sha256.clone(),
        signer_pins: Vec::new(),
        args: Vec::new(),
        enforce_ngc_hardware: false,
        simulated_ngc_impl_type: None,
    };
    invoke_status(&copy_spec, &cancel, Duration::from_secs(5)).unwrap();
    let renamed = tmp.path().join("deadbolt-hello.old.exe");
    std::fs::rename(&copy, &renamed).expect("hFile must be closed after helper exits");

    // 3. Tampered binary MUST be refused by SHA-256 verification before spawn.
    let mut tampered_bytes = std::fs::read(&renamed).unwrap();
    let last = tampered_bytes.len() - 1;
    tampered_bytes[last] ^= 0x01;
    let tampered = tmp.path().join("tampered-hello.exe");
    std::fs::write(&tampered, &tampered_bytes).unwrap();
    let tampered_spec = HelperSpec {
        path: tampered,
        expected_sha256: prod.expected_sha256.clone(),
        signer_pins: Vec::new(),
        args: Vec::new(),
        enforce_ngc_hardware: false,
        simulated_ngc_impl_type: None,
    };
    let err = invoke_status(&tampered_spec, &cancel, Duration::from_secs(5)).unwrap_err();
    assert!(
        matches!(err, UnlockError::Unavailable(_)),
        "tampered binary must be refused: {err:?}"
    );

    // 4. Directory / reparse point (junction) passed as helper path MUST be refused.
    let real_dir = tmp.path().join("real_dir");
    std::fs::create_dir(&real_dir).unwrap();
    let junction = tmp.path().join("junc_dir");
    let mklink = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&junction)
        .arg(&real_dir)
        .output()
        .unwrap();
    assert!(mklink.status.success(), "mklink /J failed");
    let junc_spec = HelperSpec {
        path: junction,
        expected_sha256: prod.expected_sha256.clone(),
        signer_pins: Vec::new(),
        args: Vec::new(),
        enforce_ngc_hardware: false,
        simulated_ngc_impl_type: None,
    };
    assert!(invoke_status(&junc_spec, &cancel, Duration::from_secs(5)).is_err());

    // 5. `CancelHandle` kills an in-flight sleeping helper via its Job Object immediately.
    let store_dir = tmp.path().join("test-keys");
    let mut slow_spec = HelperSpec::for_test_bin(&store_dir);
    slow_spec.args.extend(["--sleep-ms".into(), "15000".into()]);
    let cancel_arc = CancelHandle::new();
    let killer_cancel = Arc::clone(&cancel_arc);
    let stopper = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(120));
        killer_cancel.cancel();
    });
    let started = Instant::now();
    let err = invoke_status(&slow_spec, &cancel_arc, Duration::from_secs(15)).unwrap_err();
    stopper.join().unwrap();
    assert!(
        matches!(err, UnlockError::Cancelled),
        "expected Cancelled, got {err:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "CancelHandle must kill helper quickly, took {:?}",
        started.elapsed()
    );
}

#[test]
fn deterministic_mode_a_seal_silent_refresh_unseal_uv_and_security_refusals() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("vault");
    let key_store = tmp.path().join("hello-keys");
    let spec = HelperSpec::for_test_bin(&key_store);
    let cancel = CancelHandle::default();
    let t0: u64 = 1_750_000_000;

    // 1. Seal Mode A with real CNG RSA-2048 PKCS#1 v1.5 signature + offline verification.
    let unlocked = init_store(&data_dir);
    let refresh_key = unlocked.win_hello_refresh_key();
    let sealed = seal_mode_a_with(&spec, &refresh_key, t0, &cancel, PROMPT_TIMEOUT).unwrap();
    assert_eq!(&sealed.token[..4], b"DBWH");
    assert_eq!(sealed.meta.flags, FLAG_BIOMETRY_CURRENT_SET);
    assert_eq!(sealed.meta.created_at, t0);
    let anchor = sealed.win_hello_anchor.clone().unwrap();

    unlocked.set_biometric(&sealed.key, &sealed.token).unwrap();
    persist_anchor(&unlocked, Some(&anchor)).unwrap();
    assert_eq!(load_anchor(&unlocked).unwrap(), Some(anchor.clone()));

    // 2. Zero-prompt passphrase-unlock refresh via `root_refresh_box` + `OPEN_PUBKEY`:
    //    advances `created_at` without invoking `SIGN` and produces identical `slot_key`.
    let t1 = t0 + 10_000;
    let refreshed = refresh_mode_a_silent_with(&spec, &sealed.token, &refresh_key, t1).unwrap();
    assert_eq!(refreshed.meta.created_at, t1);
    assert_eq!(*refreshed.key, *sealed.key);
    unlocked
        .set_biometric(&refreshed.key, &refreshed.token)
        .unwrap();
    drop(unlocked);

    // 3. Unseal Mode A against the refreshed token and unlock the sealed store on disk.
    let disk_token = crate::disk::biometric_token(&data_dir).unwrap().unwrap();
    let parsed = validate_token_for(
        &disk_token,
        SlotMode::Biometry,
        true,
        Some(MAX_AGE_SECS),
        None,
        t1 + 60,
    )
    .unwrap();
    assert_eq!(parsed.meta.created_at, t1);
    let unsealed_key =
        unseal_mode_a_with(&spec, parsed.enclave_blob, None, &cancel, PROMPT_TIMEOUT).unwrap();
    assert_eq!(*unsealed_key, *sealed.key);
    let reopened = crate::disk::unlock_biometric(&data_dir, &unsealed_key).unwrap();
    assert_eq!(load_anchor(&reopened).unwrap(), Some(anchor.clone()));

    // 4. Domain-separated UV transcript signing verified offline against `device_root` anchor.
    verify_uv_transcript_with(
        &spec,
        &anchor,
        "sign in to github.com with a passkey",
        Some(std::process::id()),
        7,
        &cancel,
        PROMPT_TIMEOUT,
    )
    .unwrap();

    // 5. Corrupt signature MUST fail offline RSASSA-PKCS1-v1_5 verification at seal, unseal, and UV.
    let mut bad_sig_spec = HelperSpec::for_test_bin(&key_store);
    bad_sig_spec.args.push("--corrupt-sig".into());
    assert!(matches!(
        seal_mode_a_with(&bad_sig_spec, &refresh_key, t1, &cancel, PROMPT_TIMEOUT),
        Err(UnlockError::Invalidated(_))
    ));
    assert!(matches!(
        unseal_mode_a_with(
            &bad_sig_spec,
            parsed.enclave_blob,
            None,
            &cancel,
            PROMPT_TIMEOUT
        ),
        Err(UnlockError::Invalidated(_))
    ));
    assert!(matches!(
        verify_uv_transcript_with(
            &bad_sig_spec,
            &anchor,
            "export SSH key",
            None,
            7,
            &cancel,
            PROMPT_TIMEOUT
        ),
        Err(UnlockError::Invalidated(_))
    ));

    // 6. `NotSupported (2)` attestation MUST be refused at seal & refresh.
    let mut no_att_spec = HelperSpec::for_test_bin(&key_store);
    no_att_spec
        .args
        .extend(["--attestation".into(), "2".into()]);
    assert!(matches!(
        seal_mode_a_with(&no_att_spec, &refresh_key, t1, &cancel, PROMPT_TIMEOUT),
        Err(UnlockError::Invalidated(_))
    ));
    assert!(matches!(
        refresh_mode_a_silent_with(&no_att_spec, &refreshed.token, &refresh_key, t1 + 1),
        Err(UnlockError::Invalidated(_))
    ));

    // 7. Software `NgcKeyImplType` (0x2 or 0x3) MUST be refused at seal, refresh, unseal, & UV.
    for sw_flag in [0u32, 2, 3] {
        let mut sw_spec = HelperSpec::for_test_bin(&key_store);
        sw_spec.simulated_ngc_impl_type = Some(sw_flag);
        assert!(matches!(
            seal_mode_a_with(&sw_spec, &refresh_key, t1, &cancel, PROMPT_TIMEOUT),
            Err(UnlockError::Invalidated(_))
        ));
        assert!(matches!(
            refresh_mode_a_silent_with(&sw_spec, &refreshed.token, &refresh_key, t1 + 1),
            Err(UnlockError::Invalidated(_))
        ));
        assert!(matches!(
            unseal_mode_a_with(&sw_spec, parsed.enclave_blob, None, &cancel, PROMPT_TIMEOUT),
            Err(UnlockError::Invalidated(_))
        ));
        assert!(matches!(
            verify_uv_transcript_with(&sw_spec, &anchor, "uv", None, 7, &cancel, PROMPT_TIMEOUT),
            Err(UnlockError::Invalidated(_))
        ));
    }

    // 8. Wrong `refresh_key` (different vault root) MUST fail `root_refresh_box`.
    let wrong_root = [0x99u8; 32];
    assert!(matches!(
        refresh_mode_a_silent_with(&spec, &refreshed.token, &wrong_root, t1 + 1),
        Err(UnlockError::Invalidated(_))
    ));

    // 9. Transient refresh error (missing helper -> Unavailable) MUST preserve
    //    enrollment; confirmed Invalidated (`--attestation 2`) MUST clear it.
    let mut missing_spec = HelperSpec::for_test_bin(&key_store);
    missing_spec.path = tmp.path().join("nonexistent-deadbolt-hello.exe");
    let transient_err =
        refresh_mode_a_on_passphrase_unlock_with(&missing_spec, &reopened, t1 + 2).unwrap_err();
    assert!(
        matches!(transient_err, UnlockError::Unavailable(_)),
        "expected Unavailable, got {transient_err:?}"
    );
    assert!(
        reopened.biometric_token().unwrap().is_some(),
        "transient helper error must preserve Mode A enrollment"
    );
    assert_eq!(load_anchor(&reopened).unwrap(), Some(anchor));

    let inv_err =
        refresh_mode_a_on_passphrase_unlock_with(&no_att_spec, &reopened, t1 + 3).unwrap_err();
    assert!(
        matches!(inv_err, UnlockError::Invalidated(_)),
        "expected Invalidated, got {inv_err:?}"
    );
    assert!(
        reopened.biometric_token().unwrap().is_none(),
        "confirmed Invalidated must clear Mode A slot"
    );
    assert_eq!(load_anchor(&reopened).unwrap(), None);
}

#[test]
fn live_hardware_mode_b_vbs_per_boot_enroll_unlock_rotate_and_ledger_sweep() {
    if !probe_vbs_per_boot_available() {
        eprintln!("skipping live VBS per-boot test: VBS not active on this host");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("vault");
    let ledger = tmp.path().join("state").join("vbs-keys.ledger");
    let now = 1_750_000_000u64;

    let unlocked = init_store(&data_dir);
    let s1 = seal_mode_b_vbs(&ledger, now).unwrap();
    assert_eq!(&s1.token[..4], b"DBWH");
    assert_eq!(s1.meta.flags, FLAG_DEVICE_SESSION);
    assert_eq!(s1.meta.boot_uuid, current_session_anchor());
    let key1 = mode_b_vbs_key_name(&s1.token).expect("Tier B1 token must carry VBS key name");
    assert!(
        std::fs::read_to_string(&ledger).unwrap().contains(&key1),
        "VBS key must be recorded in ledger"
    );

    unlocked.set_biometric(&s1.key, &s1.token).unwrap();
    drop(unlocked);

    // Unlock locked store via VBS per-boot Mode B.
    let token1 = crate::disk::biometric_token(&data_dir).unwrap().unwrap();
    let parsed1 = parse_token(&token1).unwrap();
    let k1 = unseal_mode_b_with_verdict(
        &data_dir,
        parsed1.header_aad,
        parsed1.enclave_blob,
        || BitLockerVerdict::Downgraded { vault: 2, os: 2 }, // VBS does NOT require BitLocker!
        Some(std::process::id()),
    )
    .unwrap();
    assert_eq!(*k1, *s1.key);
    let reopened = crate::disk::unlock_biometric(&data_dir, &k1).unwrap();

    // Rotate to a second VBS key and sweep ledger keeping only `key2`.
    let s2 = seal_mode_b_vbs(&ledger, now + 60).unwrap();
    let key2 = mode_b_vbs_key_name(&s2.token).unwrap();
    assert_ne!(key1, key2);
    reopened.set_biometric(&s2.key, &s2.token).unwrap();
    let deleted = sweep_vbs_ledger(&ledger, Some(&key2));
    assert_eq!(deleted, 1, "stale VBS key1 must be deleted on rotation");
    assert!(
        vbs_unseal_derive(&key1, &[0u8; 72]).is_err(),
        "deleted VBS key1 must no longer exist"
    );
    drop(reopened);

    // Disable / full sweep deletes `key2` and removes the ledger file.
    let deleted2 = sweep_vbs_ledger(&ledger, None);
    assert_eq!(deleted2, 1);
    assert!(!ledger.exists());

    // Startup cleanup wipes a Mode B slot whose `session_anchor` mismatches current boot/logon.
    let s3 = seal_mode_b_vbs(&ledger, now + 120).unwrap();
    let key3 = mode_b_vbs_key_name(&s3.token).unwrap();
    let mut mismatched = s3.token.clone();
    mismatched[15] ^= 0xff; // flip a byte in `session_anchor`
    let unlocked3 = crate::disk::unlock(&data_dir, b"test-passphrase").unwrap();
    unlocked3.set_biometric(&s3.key, &mismatched).unwrap();
    drop(unlocked3);
    cleanup_on_startup(&data_dir, &ledger);
    assert!(
        crate::disk::biometric_token(&data_dir).unwrap().is_none(),
        "startup must wipe mismatched session_anchor slot"
    );
    assert!(vbs_unseal_derive(&key3, &[0u8; 72]).is_err());
    assert!(!ledger.exists());
}

#[test]
fn live_hardware_mode_b_tpm2_opaque_blob_bitlocker_and_wts_gates() {
    // 1. Live non-elevated `IShellItem2` BitLocker check on `%SystemRoot%`.
    let sys_root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let live_bl = query_volume_bitlocker(&sys_root).unwrap();
    assert!(live_bl <= 8, "unexpected BitLocker status {live_bl}");

    // 2. Mocked BitLocker non-`1` states (`0, 2, 3, 4, 5, 6, 7, 8`) MUST fail seal.
    let now = 1_750_000_000u64;
    let tmp_downgrade = tempfile::tempdir().unwrap();
    for bad in [0u32, 2, 3, 4, 5, 6, 7, 8] {
        assert!(matches!(
            seal_mode_b_tpm_with_verdict(
                tmp_downgrade.path(),
                BitLockerVerdict::Downgraded { vault: bad, os: 1 },
                now
            ),
            Err(UnlockError::Unavailable(_))
        ));
    }

    // 3. Real hardware TPM 2.0 `OpaqueKeyBlob` + `REG_OPTION_VOLATILE` binding:
    //    seal + unlock + downgrade invalidation + missing-volatile-secret refusal.
    if probe_tpm2_hardware().is_ok_and(|t| t.is_hardware_tpm2()) {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("vault");
        let unlocked = init_store(&data_dir);
        let sealed =
            seal_mode_b_tpm_with_verdict(&data_dir, BitLockerVerdict::Protected, now).unwrap();
        unlocked.set_biometric(&sealed.key, &sealed.token).unwrap();
        drop(unlocked);

        let token = crate::disk::biometric_token(&data_dir).unwrap().unwrap();
        let parsed = parse_token(&token).unwrap();

        // Confirmed BitLocker downgrade (`2`, `5`, `8`) returns `Invalidated` (wipes slot!).
        for downgraded in [2u32, 5, 8] {
            let err = unseal_mode_b_with_verdict(
                &data_dir,
                parsed.header_aad,
                parsed.enclave_blob,
                || BitLockerVerdict::Downgraded {
                    vault: downgraded,
                    os: 1,
                },
                Some(std::process::id()),
            )
            .unwrap_err();
            assert!(
                matches!(err, UnlockError::Invalidated(_)),
                "BitLocker={downgraded} must return Invalidated so slot is wiped, got {err:?}"
            );
        }

        // Protected (`1` on both volumes) + live volatile secret unseals cleanly!
        let key = unseal_mode_b_with_verdict(
            &data_dir,
            parsed.header_aad,
            parsed.enclave_blob,
            || BitLockerVerdict::Protected,
            Some(std::process::id()),
        )
        .unwrap();
        assert_eq!(*key, *sealed.key);
        let reopened = crate::disk::unlock_biometric(&data_dir, &key).unwrap();
        drop(reopened);

        // Deleting the `REG_OPTION_VOLATILE` secret MUST make Tier B2 unseal fail
        // closed with `Invalidated` even with intact `biometric.slot` + live TPM 2.0
        // + BitLocker ON (models reboot/logoff/offline disk extraction!).
        delete_mode_b_volatile_secret(&data_dir);
        let missing_err = unseal_mode_b_with_verdict(
            &data_dir,
            parsed.header_aad,
            parsed.enclave_blob,
            || BitLockerVerdict::Protected,
            Some(std::process::id()),
        )
        .unwrap_err();
        assert!(
            matches!(missing_err, UnlockError::Invalidated(_)),
            "missing volatile secret must fail closed with Invalidated, got {missing_err:?}"
        );

        // Startup cleanup must also wipe a Tier B2 slot whose volatile secret vanished.
        let ledger = tmp.path().join("state").join("vbs-keys.ledger");
        cleanup_on_startup(&data_dir, &ledger);
        assert!(
            crate::disk::biometric_token(&data_dir).unwrap().is_none(),
            "startup cleanup must wipe Tier B2 slot when volatile secret is absent"
        );
    }

    // 4. Mocked WTS LOCK (0), UNKNOWN (-1), RDP (2), and mismatched caller session MUST be refused.
    let valid = SessionDetails {
        daemon_session_id: 1,
        active_console_session_id: 1,
        client_protocol_type: 0,
        connect_state: 0,
        session_flags: 1,
    };
    assert!(validate_console_details(&valid, Some(1)).is_ok());
    assert!(
        validate_console_details(
            &SessionDetails {
                session_flags: 0,
                ..valid
            },
            Some(1)
        )
        .is_err()
    );
    assert!(
        validate_console_details(
            &SessionDetails {
                session_flags: -1,
                ..valid
            },
            Some(1)
        )
        .is_err()
    );
    assert!(
        validate_console_details(
            &SessionDetails {
                client_protocol_type: 2,
                ..valid
            },
            Some(1)
        )
        .is_err()
    );
    assert!(validate_console_details(&valid, Some(2)).is_err());

    // 5. Session anchor changes if boot GUID, logon LUID, or session ID changes.
    let a1 = compute_session_anchor(&[1u8; 16], 100, 1);
    let a2 = compute_session_anchor(&[2u8; 16], 100, 1);
    let a3 = compute_session_anchor(&[1u8; 16], 101, 1);
    let a4 = compute_session_anchor(&[1u8; 16], 100, 2);
    assert_ne!(a1, a2);
    assert_ne!(a1, a3);
    assert_ne!(a1, a4);
}

#[tokio::test]
async fn browser_host_unlock_biometric_blocks_unenrolled_and_allows_enrolled_while_locked() {
    use crate::daemon::passkeys::tests::daemon::{conversation, unlocked};
    use crate::protocol::{CallerClass, CallerInfo, Command, ErrorCode, Secret};

    let f = unlocked().await;
    let (conv, _closed) = conversation();
    let d = &f.daemon;

    let mut browser_caller = CallerInfo::unverified("browser host (Edge)");
    browser_caller.identified = true;
    browser_caller.class = CallerClass::BrowserHost;

    let enrolled_secret = Secret::new(deadbolt_engine::hex(&[0x11; 32]));
    let unenrolled_secret = Secret::new(deadbolt_engine::hex(&[0x22; 32]));
    let cmd = Command::UnlockBiometric { timeout_secs: None };

    // Enroll one browser profile using the test biometric hook.
    let key = f.key;
    *d.biometric_hook.lock().unwrap() = Some(Arc::new(move |_| Ok(zeroize::Zeroizing::new(key))));
    d.browser_enroll(&browser_caller, &conv, Some(&enrolled_secret))
        .await
        .unwrap();

    // Lock the vault so `state/enrolled-profiles` is exercised while locked!
    d.lock().await;
    assert!(d.paths.enrolled_profiles().exists());
    assert!(
        deadbolt_os::fs::has_protected_private_dacl(&d.paths.enrolled_profiles()).unwrap(),
        "state/enrolled-profiles must have a protected NTFS DACL"
    );

    // Unenrolled & missing browser profiles MUST get `ErrorCode::NotEnrolled`!
    for bad in [None, Some(&unenrolled_secret)] {
        let err = d.check_profile(&browser_caller, &cmd, bad).unwrap_err();
        assert_eq!(
            crate::client::code(&err),
            Some(ErrorCode::NotEnrolled),
            "unenrolled browser must not prompt-bomb Windows Hello: {err:#}"
        );
    }

    // Enrolled browser profile MUST pass `check_profile` while locked!
    assert!(
        d.check_profile(&browser_caller, &cmd, Some(&enrolled_secret))
            .is_ok(),
        "enrolled browser must still be able to request UnlockBiometric while locked"
    );

    // Also verify `CallerClass::App` is NOT exempt from SSH export verification on Windows!
    let mut app_caller = CallerInfo::unverified("deadbolt-ui");
    app_caller.identified = true;
    app_caller.class = CallerClass::App;
    // Re-unlock with passphrase to check `asks_before_ssh_export` when `can_verify()` is true.
    d.unlock_for(zeroize::Zeroizing::new("test".into()), None, true)
        .await
        .unwrap();
    assert!(
        d.asks_before_ssh_export(&app_caller),
        "Windows must NOT exempt CallerClass::App from SSH export verification"
    );
}

#[test]
fn config_accepts_windows_hello_serde_alias_and_wire_stays_touch_id() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("config.toml");
    std::fs::write(&cfg_path, "unlock_method = \"windows-hello\"\n").unwrap();
    let cfg = crate::config::Config::load(&cfg_path).unwrap();
    assert_eq!(cfg.unlock_method(), crate::protocol::UnlockMethod::TouchId);
    assert!(cfg.touch_id());
    // Wire JSON stays `"touch-id"` (zero breaking wire/extension changes!).
    assert_eq!(
        serde_json::to_string(&cfg.unlock_method()).unwrap(),
        "\"touch-id\""
    );
}
