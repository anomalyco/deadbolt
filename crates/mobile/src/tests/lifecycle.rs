use std::process::Command;

use deadbolt_core::webauthn;
use deadbolt_pack::{Blocks, FsBlocks};

use super::{NOW, PASS, field, test_session};
use crate::{
    MobileError, MobileFieldInput, MobileSession, mobile_biometric_token,
    mobile_check_passphrase_strength, mobile_clear_biometric, mobile_generate_password,
    mobile_generate_ssh_key, mobile_is_initialized, mobile_item_schemas,
};

#[test]
fn mobile_stays_free_of_desktop_gui_deps() {
    let output = Command::new(env!("CARGO"))
        .args([
            "tree",
            "-p",
            "deadbolt-mobile",
            "--edges",
            "normal",
            "--prefix",
            "none",
            "--locked",
        ])
        .output()
        .expect("cargo tree");
    assert!(output.status.success());
    let crates: Vec<String> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .filter_map(|l| l.split_whitespace().next().map(str::to_owned))
        .collect();
    // Phase 2 gives the mobile core the iroh transport on purpose; the
    // desktop GUI must still never be pulled into iOS/Android.
    for forbidden in ["rune", "wgpu", "redb"] {
        assert!(
            !crates.iter().any(|c| c == forbidden),
            "deadbolt-mobile pulled forbidden dependency `{forbidden}`"
        );
    }
}

#[test]
fn setup_biometric_lock_zeroization_and_item_crud_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().display().to_string();
    assert!(!mobile_is_initialized(path.clone()));

    let weak = mobile_check_passphrase_strength("123456".into());
    assert!(!weak.valid);
    let strong = mobile_check_passphrase_strength(PASS.into());
    assert!(strong.valid);

    let schemas = mobile_item_schemas();
    assert_eq!(schemas.len(), 18);
    assert_eq!(schemas[0].kind, "login");

    let generated_pw =
        mobile_generate_password(24, true, Some("https://github.com".into())).unwrap();
    assert_eq!(generated_pw.len(), 24);

    let generated_ssh =
        mobile_generate_ssh_key("ed25519".into(), Some("iphone-key".into())).unwrap();
    assert!(generated_ssh.public_key.starts_with("ssh-ed25519 "));
    assert!(generated_ssh.fingerprint.starts_with("SHA256:"));

    let session = test_session(dir.path(), "Sam's iPhone");
    assert!(mobile_is_initialized(path.clone()));
    assert!(!session.is_locked());
    assert_eq!(session.device_name().unwrap(), "Sam's iPhone");
    assert!(session.check_passphrase(PASS.into()).unwrap());
    assert!(
        !session
            .check_passphrase("wrong-passphrase-123".into())
            .unwrap()
    );

    let created = session.create_vault("personal".into()).unwrap();
    assert_eq!(created.vault.name, "personal");
    assert_eq!(created.recovery_kit.split_whitespace().count(), 24);

    let login = session
        .create_item(
            None,
            "login".into(),
            Some("GitHub".into()),
            vec![
                field("username", "octocat"),
                field("password", "hunter2"),
                field("url", "github.com/login"),
                field("otp", "JBSWY3DPEHPK3PXP"),
            ],
            true,
            vec!["work/dev".into()],
        )
        .unwrap();
    assert_eq!(login.label, "GitHub");
    assert!(login.has_totp);
    assert!(login.favorite);

    let totp = session
        .item_totp(None, login.id.clone(), NOW * 1000)
        .unwrap();
    assert_eq!(totp.code.len(), 6);
    assert_eq!(totp.period, 30);

    let _reused_login = session
        .create_item(
            None,
            "login".into(),
            Some("GitLab".into()),
            vec![
                field("username", "octocat"),
                field("password", "hunter2"),
                field("url", "https://gitlab.com"),
            ],
            false,
            Vec::new(),
        )
        .unwrap();

    let ssh_item = session
        .create_item(
            None,
            "ssh".into(),
            Some("Deploy Key".into()),
            vec![field("private-key", &generated_ssh.private_key)],
            false,
            Vec::new(),
        )
        .unwrap();
    assert!(ssh_item.fields.iter().any(|f| f.name == "fingerprint"));

    let _note_item = session
        .create_item(
            None,
            "note".into(),
            Some("Recovery Notes".into()),
            vec![field("notes", "top secret multi-line\nnote")],
            false,
            Vec::new(),
        )
        .unwrap();

    let health = session.health_report(None).unwrap();
    assert!(health.counts.weak >= 2);
    assert!(health.counts.reused >= 2);
    let after_ignore = session
        .ignore_health_finding(None, login.id.clone(), "weak".into(), true)
        .unwrap();
    assert_eq!(after_ignore.counts.weak, health.counts.weak - 1);

    let updated = session
        .update_item(
            None,
            login.id.clone(),
            Some("GitHub Enterprise".into()),
            vec![field("username", "sam")],
            Vec::new(),
            Some(false),
            vec!["infra".into()],
            vec!["work/dev".into()],
        )
        .unwrap();
    assert_eq!(updated.label, "GitHub Enterprise");
    assert_eq!(updated.tags, vec!["infra"]);
    assert_eq!(session.list_tags(None).unwrap().len(), 1);

    session.delete_item(None, login.id.clone()).unwrap();
    assert_eq!(
        session
            .list_items(None, Vec::new(), None, Vec::new(), false, true)
            .unwrap()
            .len(),
        1
    );
    let restored = session.restore_item(None, login.id.clone()).unwrap();
    assert_eq!(restored.id, login.id);

    let enrolled = session
        .enroll_biometric(b"lacontext-domain-state-v1".to_vec())
        .unwrap();
    session.lock();
    assert!(session.is_locked());
    assert_eq!(session.list_vaults().unwrap_err(), MobileError::Locked);
    assert_eq!(
        session.get_item(None, login.id.clone(), false).unwrap_err(),
        MobileError::Locked
    );

    let bio_unlocked =
        MobileSession::unlock_biometric(path.clone(), enrolled.wrapping_key).unwrap();
    assert_eq!(bio_unlocked.list_vaults().unwrap().len(), 1);
    bio_unlocked.lock();

    assert!(mobile_clear_biometric(path.clone()).unwrap());
    assert_eq!(mobile_biometric_token(path.clone()).unwrap(), None);
    assert_eq!(
        MobileSession::unlock_passphrase(path.clone(), "wrong".into())
            .err()
            .unwrap(),
        MobileError::WrongPassphrase
    );
    let pw_unlocked = MobileSession::unlock_passphrase(path, PASS.into()).unwrap();
    let fetched = pw_unlocked.get_item(None, login.id, false).unwrap();
    assert_eq!(fetched.label, "GitHub Enterprise");
}

#[test]
fn biometric_slot_framing_recovers_torn_newest_and_never_falls_back_across_aead_tamper() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().display().to_string();
    let session = test_session(dir.path(), "Sam's iPhone");
    session.create_vault("personal".into()).unwrap();

    let enrolled_v1 = session
        .enroll_biometric(b"lacontext-domain-state-v1".to_vec())
        .unwrap();
    session.commit_biometric(enrolled_v1.slot_id).unwrap();
    let dev_blocks = FsBlocks::open(dir.path().join("device")).unwrap();
    let bytes_v1 = dev_blocks.read_all("biometric-1.slot").unwrap();

    let enrolled_v2 = session
        .enroll_biometric(b"lacontext-domain-state-v2".to_vec())
        .unwrap();
    assert!(dir.path().join("device/biometric-1.slot").exists());
    session.commit_biometric(enrolled_v2.slot_id).unwrap();
    assert!(!dir.path().join("device/biometric-1.slot").exists());
    let bytes_v2 = dev_blocks.read_all("biometric-2.slot").unwrap();
    session.lock();

    // Case 1: Two complete valid slots on disk (`biometric-1.slot` + `biometric-2.slot`)
    // -> selects newest (`biometric-2.slot`); older wrapping key MUST be rejected!
    dev_blocks
        .create_new("biometric-1.slot", &bytes_v1)
        .unwrap();
    assert_eq!(
        mobile_biometric_token(path.clone()).unwrap().as_deref(),
        Some(b"lacontext-domain-state-v2".as_slice())
    );
    assert_eq!(
        MobileSession::unlock_biometric(path.clone(), enrolled_v1.wrapping_key.clone())
            .err()
            .unwrap(),
        MobileError::InvalidBiometric
    );
    let ok_v2 =
        MobileSession::unlock_biometric(path.clone(), enrolled_v2.wrapping_key.clone()).unwrap();
    ok_v2.lock();

    // Case 2: Truncated header on newest (`biometric-3.slot` only 7 bytes) + valid older
    // -> skips torn newest, recovers `biometric-2.slot`!
    dev_blocks
        .create_new("biometric-3.slot", &bytes_v2[..7])
        .unwrap();
    assert_eq!(
        mobile_biometric_token(path.clone()).unwrap().as_deref(),
        Some(b"lacontext-domain-state-v2".as_slice())
    );
    let recovered_hdr =
        MobileSession::unlock_biometric(path.clone(), enrolled_v2.wrapping_key.clone()).unwrap();
    recovered_hdr.lock();
    dev_blocks.delete("biometric-3.slot").unwrap();

    // Case 3: Truncated ciphertext on newest (`biometric-3.slot` missing last 3 bytes) + valid older
    // -> skips torn newest, recovers `biometric-2.slot`!
    dev_blocks
        .create_new("biometric-3.slot", &bytes_v2[..bytes_v2.len() - 3])
        .unwrap();
    assert_eq!(
        mobile_biometric_token(path.clone()).unwrap().as_deref(),
        Some(b"lacontext-domain-state-v2".as_slice())
    );
    let recovered_ct =
        MobileSession::unlock_biometric(path.clone(), enrolled_v2.wrapping_key.clone()).unwrap();
    recovered_ct.lock();
    dev_blocks.delete("biometric-3.slot").unwrap();

    // Case 4: Tampered AEAD tag on structurally COMPLETE newest (`biometric-3.slot`)
    // -> MUST fail with `InvalidBiometric` and NEVER silently roll back to `biometric-2.slot`!
    let mut tampered = bytes_v2.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xff;
    dev_blocks
        .create_new("biometric-3.slot", &tampered)
        .unwrap();
    assert_eq!(
        MobileSession::unlock_biometric(path.clone(), enrolled_v2.wrapping_key)
            .err()
            .unwrap(),
        MobileError::InvalidBiometric
    );
    assert_eq!(
        MobileSession::unlock_biometric(path, enrolled_v1.wrapping_key)
            .err()
            .unwrap(),
        MobileError::InvalidBiometric
    );
}

#[test]
fn passkey_private_key_never_crosses_get_item_and_autofill_identities_filter_dead_and_empty_items()
{
    let dir = tempfile::tempdir().unwrap();
    let session = test_session(dir.path(), "iPhone");
    session.create_vault("personal".into()).unwrap();

    let gen_live = webauthn::generate().unwrap();
    let pk_live_b64 = webauthn::b64(&gen_live.private_key);
    let live_passkey = session
        .create_item(
            None,
            "passkey".into(),
            Some("Live Passkey".into()),
            vec![
                field("rp-id", "acme.example.com"),
                field("username", "alice@example.com"),
                field("credential-id", &webauthn::b64(&gen_live.credential_id)),
                field("user-handle", &webauthn::b64(b"user-42")),
                MobileFieldInput {
                    name: "private-key".into(),
                    value: pk_live_b64.clone(),
                    kind: Some("secret".into()),
                },
                field("unconfirmed", "1"),
            ],
            false,
            Vec::new(),
        )
        .unwrap();

    let gen_dead = webauthn::generate().unwrap();
    let dead_passkey = session
        .create_item(
            None,
            "passkey".into(),
            Some("Dead Passkey".into()),
            vec![
                field("rp-id", "dead.example.com"),
                field("username", "alice@example.com"),
                field("credential-id", &webauthn::b64(&gen_dead.credential_id)),
                field("user-handle", &webauthn::b64(b"user-dead")),
                MobileFieldInput {
                    name: "private-key".into(),
                    value: webauthn::b64(&gen_dead.private_key),
                    kind: Some("secret".into()),
                },
                field("rp-unknown", "1"),
            ],
            false,
            Vec::new(),
        )
        .unwrap();

    assert!(!live_passkey.fields.iter().any(|f| f.name == "private-key"));
    let fetched = session
        .get_item(None, live_passkey.id.clone(), false)
        .unwrap();
    assert!(
        !fetched
            .fields
            .iter()
            .any(|f| f.name == "private-key" || f.value == pk_live_b64),
        "passkey private-key leaked in get_item!"
    );

    let full_login = session
        .create_item(
            None,
            "login".into(),
            Some("Acme Login".into()),
            vec![
                field("username", "alice"),
                field("password", "top-secret-password"),
                field("url", "https://acme.example.com/login"),
                field("otp", "JBSWY3DPEHPK3PXP"),
            ],
            false,
            Vec::new(),
        )
        .unwrap();

    let totp_only_login = session
        .create_item(
            None,
            "login".into(),
            Some("OTP Only Login".into()),
            vec![
                field("username", "alice-otp"),
                field("url", "https://otp.example.com"),
                field("otp", "JBSWY3DPEHPK3PXP"),
            ],
            false,
            Vec::new(),
        )
        .unwrap();

    let empty_login = session
        .create_item(
            None,
            "login".into(),
            Some("Empty Bookmark Login".into()),
            vec![
                field("username", "alice-empty"),
                field("url", "https://empty.example.com"),
            ],
            false,
            Vec::new(),
        )
        .unwrap();

    let summaries = session
        .list_items(None, Vec::new(), None, Vec::new(), false, false)
        .unwrap();
    let dead_sum = summaries.iter().find(|s| s.id == dead_passkey.id).unwrap();
    assert!(dead_sum.rp_unknown);
    assert!(!dead_sum.unconfirmed);
    let live_sum = summaries.iter().find(|s| s.id == live_passkey.id).unwrap();
    assert!(live_sum.unconfirmed);
    assert!(!live_sum.rp_unknown);

    // Extra #10 + Steer: `list_autofill_identities` skips `rp-unknown == "1"` passkeys
    // and skips logins with neither password nor TOTP, while populating `has_password`!
    let identities = session.list_autofill_identities().unwrap();
    assert_eq!(identities.len(), 3);
    assert!(!identities.iter().any(|i| i.item_id == dead_passkey.id));
    assert!(!identities.iter().any(|i| i.item_id == empty_login.id));

    let full_id = identities
        .iter()
        .find(|i| i.item_id == full_login.id)
        .unwrap();
    assert!(full_id.has_password);
    assert!(full_id.has_totp);

    let otp_id = identities
        .iter()
        .find(|i| i.item_id == totp_only_login.id)
        .unwrap();
    assert!(!otp_id.has_password);
    assert!(otp_id.has_totp);

    let pk_id = identities
        .iter()
        .find(|i| i.item_id == live_passkey.id)
        .unwrap();
    assert!(!pk_id.has_password);
    assert!(!pk_id.has_totp);
    assert_eq!(pk_id.rp_id.as_deref(), Some("acme.example.com"));
}

#[test]
fn passkey_outbox_unconfirmed_contract_touch_used_confirmation_and_identity_domains() {
    use std::path::Path;

    use deadbolt_viewer::{OutboxMutation, PackViewer, ViewerKeyBundle, queue_save};
    use zeroize::Zeroizing;

    let dir = tempfile::tempdir().unwrap();
    let session = test_session(dir.path(), "Sam's iPhone");
    let created = session.create_vault("personal".into()).unwrap();
    let vault_path = Path::new(&created.vault.vault_dir);

    // Login on twitter.com populates `domains` via `deadbolt_core::site::login_domains` (including shared `x.com`).
    let social_login = session
        .create_item(
            None,
            "login".into(),
            Some("Social".into()),
            vec![
                field("username", "sam"),
                field("password", "strong-social-pass-1!"),
                field("url", "https://twitter.com/login"),
            ],
            false,
            Vec::new(),
        )
        .unwrap();

    // Passkey with only `display-name` (no `username`) and passkey with neither (`""` fallback).
    let gen_dn = webauthn::generate().unwrap();
    let dn_pk = session
        .create_item(
            None,
            "passkey".into(),
            Some("Display Only Passkey".into()),
            vec![
                field("rp-id", "linear.app"),
                field("display-name", "Sam Ops"),
                field("credential-id", &webauthn::b64(&gen_dn.credential_id)),
                field("user-handle", &webauthn::b64(b"u-dn")),
                MobileFieldInput {
                    name: "private-key".into(),
                    value: webauthn::b64(&gen_dn.private_key),
                    kind: Some("secret".into()),
                },
            ],
            false,
            Vec::new(),
        )
        .unwrap();

    let gen_anon = webauthn::generate().unwrap();
    let anon_pk = session
        .create_item(
            None,
            "passkey".into(),
            Some("Nameless Passkey".into()),
            vec![
                field("rp-id", "example.org"),
                field("credential-id", &webauthn::b64(&gen_anon.credential_id)),
                field("user-handle", &webauthn::b64(b"u-anon")),
                MobileFieldInput {
                    name: "private-key".into(),
                    value: webauthn::b64(&gen_anon.private_key),
                    kind: Some("secret".into()),
                },
                field("rp-unknown", "1"),
                field("unconfirmed", "1"),
            ],
            false,
            Vec::new(),
        )
        .unwrap();

    // Queue `SavePasskey` in outbox -> drained passkey starts with `unconfirmed == true`.
    let repack1 = session.repack_for_autofill(None, NOW).unwrap();
    let bundle1 = ViewerKeyBundle::decode(&repack1.bundle).unwrap();
    let viewer = PackViewer::open_dir(vault_path, &bundle1, NOW).unwrap();
    let blocks = FsBlocks::open(vault_path).unwrap();
    let kem = deadbolt_core::v2::KemPublic::from_bytes(*viewer.device_kem());

    let gen_outbox = webauthn::generate().unwrap();
    let outbox_pk_id = "fedcba9876543210fedcba9876543210".to_owned();
    queue_save(
        &blocks,
        viewer.vault(),
        &kem,
        &OutboxMutation::SavePasskey {
            item_id: Some(outbox_pk_id.clone()),
            rp_id: "acme.example.com".into(),
            user_name: "sam@example.com".into(),
            display_name: Some("Sam".into()),
            user_handle: webauthn::b64(b"u-outbox"),
            credential_id: webauthn::b64(&gen_outbox.credential_id),
            private_key: Zeroizing::new(webauthn::b64(&gen_outbox.private_key)),
            title: None,
        },
        NOW * 1000 + 1,
    )
    .unwrap();

    session.repack_for_autofill(None, NOW + 5).unwrap();
    let sums1 = session
        .list_items(
            None,
            Vec::new(),
            Some("passkey".into()),
            Vec::new(),
            false,
            false,
        )
        .unwrap();
    let outbox_sum1 = sums1.iter().find(|s| s.id == outbox_pk_id).unwrap();
    assert!(
        outbox_sum1.unconfirmed,
        "newly drained SavePasskey must set unconfirmed=1"
    );
    assert!(!outbox_sum1.rp_unknown);

    // Queue `TouchUsed` on both `outbox_pk_id` (`unconfirmed=1`) and `anon_pk` (`unconfirmed=1`, `rp-unknown=1`).
    queue_save(
        &blocks,
        viewer.vault(),
        &kem,
        &OutboxMutation::TouchUsed {
            item_id: outbox_pk_id.clone(),
            used_unix: NOW + 10,
        },
        NOW * 1000 + 10,
    )
    .unwrap();
    queue_save(
        &blocks,
        viewer.vault(),
        &kem,
        &OutboxMutation::TouchUsed {
            item_id: anon_pk.id.clone(),
            used_unix: NOW + 11,
        },
        NOW * 1000 + 11,
    )
    .unwrap();

    session.repack_for_autofill(None, NOW + 15).unwrap();
    let sums2 = session
        .list_items(
            None,
            Vec::new(),
            Some("passkey".into()),
            Vec::new(),
            false,
            false,
        )
        .unwrap();
    for id in [&outbox_pk_id, &anon_pk.id] {
        let s = sums2.iter().find(|x| &x.id == id).unwrap();
        assert!(!s.unconfirmed, "TouchUsed must clear unconfirmed on {id}");
        assert!(!s.rp_unknown, "TouchUsed must clear rp-unknown on {id}");
    }

    // Verify `list_autofill_identities`: `domains` on login + `username -> display-name -> ""` on passkeys.
    let ids = session.list_autofill_identities().unwrap();
    let social_id = ids.iter().find(|i| i.item_id == social_login.id).unwrap();
    assert!(social_id.domains.contains(&"twitter.com".to_owned()));
    assert!(social_id.domains.contains(&"x.com".to_owned()));

    let dn_id = ids.iter().find(|i| i.item_id == dn_pk.id).unwrap();
    assert_eq!(dn_id.username.as_deref(), Some("Sam Ops"));
    assert!(dn_id.domains.is_empty());

    let anon_id = ids.iter().find(|i| i.item_id == anon_pk.id).unwrap();
    assert_eq!(anon_id.username.as_deref(), Some(""));
    assert!(anon_id.domains.is_empty());
}

#[test]
fn biometric_parent_dir_fsync_failure_propagates_and_preserves_previous_slot() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().display().to_string();
    let session = test_session(dir.path(), "iPhone");
    session.create_vault("personal".into()).unwrap();

    let enroll1 = session.enroll_biometric(b"tok-gen-1".to_vec()).unwrap();
    session.commit_biometric(enroll1.slot_id).unwrap();
    assert_eq!(
        session.biometric_token().unwrap(),
        Some(b"tok-gen-1".to_vec())
    );
    assert!(dir.path().join("device/biometric-1.slot").exists());

    // Inject parent-directory fsync failure before older slots are unlinked.
    session.set_fail_dir_sync_for_test(true);
    let err = session.enroll_biometric(b"tok-gen-2".to_vec()).unwrap_err();
    session.set_fail_dir_sync_for_test(false);
    assert!(
        matches!(err, MobileError::Io { .. }),
        "expected Io error from directory fsync barrier, got {err:?}"
    );

    // `biometric-1.slot` must remain intact and usable with `enroll1.wrapping_key`.
    assert!(dir.path().join("device/biometric-1.slot").exists());
    assert_eq!(
        session.biometric_token().unwrap(),
        Some(b"tok-gen-1".to_vec())
    );
    session.lock();

    let reopened = MobileSession::unlock_biometric(path, enroll1.wrapping_key).unwrap();
    assert_eq!(reopened.list_vaults().unwrap().len(), 1);
}

#[test]
fn touch_used_transient_filled_read_failure_retains_wrap_and_preserves_newer_timestamp() {
    use deadbolt_core::v2::KemPublic;
    use deadbolt_viewer::{OutboxMutation, PackViewer, ViewerKeyBundle, queue_save};
    use zeroize::Zeroizing;

    let dir = tempfile::tempdir().unwrap();
    let session = test_session(dir.path(), "iPhone");
    let created = session.create_vault("personal".into()).unwrap();
    let vid = &created.vault.id;

    let login_a = session
        .create_item(
            None,
            "login".into(),
            Some("Alpha".into()),
            vec![
                field("username", "alice"),
                field("password", "pw-alpha-123!"),
                field("url", "https://example.com"),
            ],
            false,
            Vec::new(),
        )
        .unwrap();
    let login_b = session
        .create_item(
            None,
            "login".into(),
            Some("Beta".into()),
            vec![
                field("username", "bob"),
                field("password", "pw-beta-456!"),
                field("url", "https://example.com"),
            ],
            false,
            Vec::new(),
        )
        .unwrap();

    let r0 = session.repack_for_autofill(None, NOW).unwrap();
    let viewer0 = PackViewer::open_dir(
        std::path::Path::new(&r0.vault_dir),
        &ViewerKeyBundle::decode(&Zeroizing::new(r0.bundle)).unwrap(),
        NOW,
    )
    .unwrap();
    let kem = KemPublic::from_bytes(*viewer0.device_kem());
    let blocks = FsBlocks::open(&r0.vault_dir).unwrap();

    // Seed `login_a` with newer timestamp `NOW + 50` and `login_b` with `NOW + 40`.
    queue_save(
        &blocks,
        viewer0.vault(),
        &kem,
        &OutboxMutation::TouchUsed {
            item_id: login_a.id.clone(),
            used_unix: NOW + 50,
        },
        NOW * 1000 + 1,
    )
    .unwrap();
    queue_save(
        &blocks,
        viewer0.vault(),
        &kem,
        &OutboxMutation::TouchUsed {
            item_id: login_b.id.clone(),
            used_unix: NOW + 40,
        },
        NOW * 1000 + 2,
    )
    .unwrap();
    session.repack_for_autofill(None, NOW + 60).unwrap();

    let key_a = format!("{vid}:{}", login_a.id);
    let key_b = format!("{vid}:{}", login_b.id);

    // (1) Queue an older `TouchUsed` (`NOW + 10` < `NOW + 50`) for `login_a` under
    // transient `cli/autofill-filled` read failure: drain must fail and retain `.wrap`.
    let wrap_stale = queue_save(
        &blocks,
        viewer0.vault(),
        &kem,
        &OutboxMutation::TouchUsed {
            item_id: login_a.id.clone(),
            used_unix: NOW + 10,
        },
        NOW * 1000 + 3,
    )
    .unwrap();
    session.set_fail_meta_get_substr_for_test(Some("cli/autofill-filled"));
    let err1 = session.repack_for_autofill(None, NOW + 70).unwrap_err();
    session.set_fail_meta_get_substr_for_test(None);
    assert!(
        matches!(err1, MobileError::Io { .. }),
        "transient cli/autofill-filled read failure must abort drain, got {err1:?}"
    );
    assert!(blocks.list_prefix("outbox/").unwrap().contains(&wrap_stale));
    {
        let g = session.state.inner.lock().unwrap();
        let filled = g.as_ref().unwrap().engine.filled();
        assert_eq!(filled.get(&key_a), Some(&(NOW + 50)));
        assert_eq!(filled.get(&key_b), Some(&(NOW + 40)));
    }

    // Once transient error clears, draining `wrap_stale` (`NOW + 10`) preserves `NOW + 50`.
    session.repack_for_autofill(None, NOW + 75).unwrap();
    assert!(blocks.list_prefix("outbox/").unwrap().is_empty());
    {
        let g = session.state.inner.lock().unwrap();
        let filled = g.as_ref().unwrap().engine.filled();
        assert_eq!(filled.get(&key_a), Some(&(NOW + 50)));
        assert_eq!(filled.get(&key_b), Some(&(NOW + 40)));
    }

    // (2) Queue a newer `TouchUsed` (`NOW + 90` > `NOW + 50`) under transient read failure:
    // fails without clobbering `login_b`, retains `.wrap`, and advances on retry.
    let wrap_newer = queue_save(
        &blocks,
        viewer0.vault(),
        &kem,
        &OutboxMutation::TouchUsed {
            item_id: login_a.id.clone(),
            used_unix: NOW + 90,
        },
        NOW * 1000 + 4,
    )
    .unwrap();
    session.set_fail_meta_get_substr_for_test(Some("cli/autofill-filled"));
    assert!(session.repack_for_autofill(None, NOW + 95).is_err());
    session.set_fail_meta_get_substr_for_test(None);
    assert!(blocks.list_prefix("outbox/").unwrap().contains(&wrap_newer));

    session.repack_for_autofill(None, NOW + 95).unwrap();
    assert!(blocks.list_prefix("outbox/").unwrap().is_empty());
    {
        let g = session.state.inner.lock().unwrap();
        let filled = g.as_ref().unwrap().engine.filled();
        assert_eq!(filled.get(&key_a), Some(&(NOW + 90)));
        assert_eq!(filled.get(&key_b), Some(&(NOW + 40)));
    }
}

#[test]
fn repack_replaces_a_legacy_index_that_lists_a_push_record() {
    use std::path::Path;

    use deadbolt_core::v2::DeviceKeys;
    use deadbolt_core::{Author, DataOp, Field, FieldType, VaultId};
    use deadbolt_engine::PackStore;
    use deadbolt_viewer::{PackViewer, ViewerError, ViewerKeyBundle, item_key, site_key};

    let dir = tempfile::tempdir().unwrap();
    let session = test_session(dir.path(), "phone");
    let created = session.create_vault("personal".into()).unwrap();
    let vid = VaultId::from_hex(&created.vault.id).unwrap();
    let record = {
        let mut s = session.lock_inner().unwrap();
        let (id, made) = s
            .engine
            .update(vid, |v, author| {
                let peer = Author::new(DeviceKeys::from_seed(&[21; 32]), NOW * 1000);
                let consent = peer.join_consent(&vid, &author.id());
                let before = v.push_record_ids().clone();
                v.add(author, peer.id(), peer.keys().kem_public(), consent)?;
                let id = *v.push_record_ids().difference(&before).next().unwrap();
                // A credential-shaped record on a device that has never registered:
                // no field on its Head identifies it as reserved.
                let login = DataOp::create(
                    "login",
                    None,
                    [
                        (
                            "url".into(),
                            Field::new(FieldType::Url, "https://example.com"),
                        ),
                        (
                            "password".into(),
                            Field::new(FieldType::Secret, "test-password"),
                        ),
                    ],
                );
                v.create_items_as(author, vec![(id, login)])?;
                assert!(v.item(&id).is_none());

                let made = v.checkpoint(author, |pack, site| {
                    let mut input = deadbolt_viewer::pack_input(pack, site, 1).unwrap();
                    assert_eq!(input.items.len(), 1);
                    assert!(!input.items[0].keys.contains(&site_key("example.com")));
                    // The old pack had a valid state MAC but indexed this as a login.
                    input.items[0].keys = vec![item_key(id.as_bytes()), site_key("example.com")];
                    Ok(deadbolt_pack::pack::encode(&input, site.key.as_bytes())
                        .unwrap()
                        .bytes)
                })?;
                Ok((id, made))
            })
            .unwrap();
        s.store.install_pack(vid, &made.sealed).unwrap();
        id.to_string()
    };
    session.lock();
    let session =
        MobileSession::unlock_passphrase(dir.path().display().to_string(), PASS.into()).unwrap();
    {
        let s = session.lock_inner().unwrap();
        assert!(s.engine.vault(&vid).base().is_some());
    }
    let fixed = session.repack_for_autofill(None, NOW).unwrap();
    assert_eq!(fixed.generation, 2);
    let bundle = ViewerKeyBundle::decode(&fixed.bundle).unwrap();
    let viewer = PackViewer::open_dir(Path::new(&fixed.vault_dir), &bundle, NOW).unwrap();
    assert_eq!(
        viewer.item_count(),
        1,
        "checkpoint still contains the record"
    );
    assert!(viewer.list().unwrap().is_empty());
    assert!(viewer.lookup_site("example.com").unwrap().is_empty());
    assert_eq!(viewer.lookup_item(&record).unwrap(), None);
    assert_eq!(viewer.fill_secret(&record), Err(ViewerError::NotFound));
    assert_eq!(
        session
            .repack_for_autofill(None, NOW + 1)
            .unwrap()
            .generation,
        2
    );
}
