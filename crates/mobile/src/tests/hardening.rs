//! Focused tests for Lane 5 iOS isolation, migration, biometric rollback,
//! approval polling errors, recovery validation, and outbox quarantine bounds.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::time::Duration;

use deadbolt_core::VaultId;
use deadbolt_core::v2::KemPublic;
use deadbolt_engine::store::get_json;
use deadbolt_pack::{Blocks, FsBlocks};
use deadbolt_viewer::{OutboxMutation, PackViewer, ViewerKeyBundle, queue_save};
use zeroize::Zeroizing;

use super::{NOW, PASS, faulty_remote, field, mem_remote, test_session};
use crate::remote::sync::set_post_pull_hook_for_test;
use crate::session::drain::set_quarantine_cap_for_test;
use crate::{
    KdfParams, MobileError, MobileRemoteConfig, MobileSession, mobile_biometric_token,
    mobile_commit_biometric, mobile_is_initialized, mobile_migrate_to_split,
    mobile_rollback_biometric,
};

fn collect_relative_paths(root: &Path) -> BTreeSet<String> {
    fn walk(base: &Path, cur: &Path, out: &mut BTreeSet<String>) {
        let Ok(entries) = fs::read_dir(cur) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let rel = path
                .strip_prefix(base)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            if path.is_dir() {
                walk(base, &path, out);
            } else {
                out.insert(rel);
            }
        }
    }
    let mut out = BTreeSet::new();
    walk(root, root, &mut out);
    out
}

#[test]
fn split_storage_isolates_device_and_logs_from_shared_container() {
    let private_dir = tempfile::tempdir().unwrap();
    let shared_dir = tempfile::tempdir().unwrap();

    let session = MobileSession::setup_split_with_params(
        private_dir.path(),
        Some(shared_dir.path()),
        PASS,
        "Test iPhone",
        KdfParams::FAST_TEST,
    )
    .unwrap();
    assert!(mobile_is_initialized(
        private_dir.path().display().to_string()
    ));
    assert!(!mobile_is_initialized(
        shared_dir.path().display().to_string()
    ));

    let enrolled = session.enroll_biometric(b"bio-tok-1".to_vec()).unwrap();
    session.commit_biometric(enrolled.slot_id).unwrap();

    let created = session.create_vault("personal".into()).unwrap();
    let vid = VaultId::from_hex(&created.vault.id).unwrap();
    assert_eq!(
        Path::new(&created.vault.vault_dir),
        shared_dir.path().join("v").join(&created.vault.id)
    );
    session
        .create_item(
            None,
            "login".into(),
            Some("Example".into()),
            vec![
                field("username", "alice"),
                field("password", "hunter2-secret-pass"),
                field("url", "https://example.com"),
            ],
            false,
            vec![],
        )
        .unwrap();

    let repack = session.repack_for_autofill(None, NOW).unwrap();
    assert_eq!(repack.drained_outbox, 0);
    assert_eq!(repack.rejected_outbox, 0);
    assert_eq!(
        Path::new(&repack.vault_dir),
        shared_dir.path().join("v").join(&created.vault.id)
    );

    // Extension opens ONLY from `shared_dir/v/<id>` and queues an outbox login.
    let bundle = ViewerKeyBundle::decode(&repack.bundle).unwrap();
    let viewer = PackViewer::open_dir(Path::new(&repack.vault_dir), &bundle, NOW).unwrap();
    assert_eq!(viewer.lookup_site("example.com").unwrap().len(), 1);
    let shared_blocks = FsBlocks::open(Path::new(&repack.vault_dir)).unwrap();
    queue_save(
        &shared_blocks,
        vid.as_bytes(),
        &KemPublic::from_bytes(bundle.device_kem),
        &OutboxMutation::SaveLogin {
            target_item_id: None,
            url: "https://saved.example".into(),
            username: "bob".into(),
            password: Zeroizing::new("saved-in-extension-pw".into()),
            title: Some("Saved".into()),
        },
        NOW * 1000,
    )
    .unwrap();

    let shared_files = collect_relative_paths(shared_dir.path());
    assert!(
        shared_files
            .iter()
            .any(|p| p.ends_with(".pack") && p.starts_with(&format!("v/{}/gen-", created.vault.id))),
        "shared dir must hold gen-<n>.pack: {shared_files:?}"
    );
    assert!(
        shared_files
            .iter()
            .any(|p| p.starts_with(&format!("v/{}/outbox/", created.vault.id))),
        "shared dir must hold outbox/*.wrap: {shared_files:?}"
    );
    for forbidden in [
        "device/",
        "members.log",
        "wal-",
        ".sealed",
        "biometric",
        "LOCK",
    ] {
        assert!(
            !shared_files.iter().any(|p| p.contains(forbidden)),
            "shared dir leaked private file matching {forbidden:?}: {shared_files:?}"
        );
    }

    let private_files = collect_relative_paths(private_dir.path());
    assert!(
        private_files.iter().any(|p| p.starts_with("device/local-")),
        "private dir must hold device/local-*.sealed: {private_files:?}"
    );
    assert!(
        private_files.iter().any(|p| p == "device/biometric-1.slot"),
        "private dir must hold device/biometric-1.slot: {private_files:?}"
    );
    assert!(
        private_files.iter().any(|p| p.ends_with("/members.log")),
        "private dir must hold members.log: {private_files:?}"
    );
    assert!(
        !private_files.iter().any(|p| p.ends_with(".pack")),
        "private dir must not duplicate gen-<n>.pack: {private_files:?}"
    );
    assert!(
        !private_files.iter().any(|p| p.contains("/outbox/")),
        "private dir must not hold outbox files: {private_files:?}"
    );

    // Local-only repack drains the extension's outbox save and reports the count.
    let repack2 = session.repack_for_autofill(None, NOW + 10).unwrap();
    assert_eq!(repack2.drained_outbox, 1);
    assert_eq!(repack2.rejected_outbox, 0);
    session.lock();

    // Both passphrase and biometric split unlocks succeed and see both items.
    let by_bio = MobileSession::unlock_biometric_split(
        private_dir.path().display().to_string(),
        shared_dir.path().display().to_string(),
        enrolled.wrapping_key,
    )
    .unwrap();
    let items = by_bio
        .list_items(None, vec![], None, vec![], false, false)
        .unwrap();
    assert_eq!(items.len(), 2);
    by_bio.lock();

    let by_pw = MobileSession::unlock_passphrase_split(
        private_dir.path().display().to_string(),
        shared_dir.path().display().to_string(),
        PASS.into(),
    )
    .unwrap();
    assert_eq!(
        by_pw
            .list_items(None, vec![], None, vec![], false, false)
            .unwrap()
            .len(),
        2
    );
    by_pw.lock();
}

#[test]
fn migrate_to_split_is_crash_safe_idempotent_and_preserves_shared_files() {
    let shared_dir = tempfile::tempdir().unwrap();
    let private_dir = tempfile::tempdir().unwrap();

    // Populate a legacy single-directory install inside `shared_dir`.
    let legacy = test_session(shared_dir.path(), "Legacy iPhone");
    let bio = legacy.enroll_biometric(b"legacy-bio".to_vec()).unwrap();
    legacy.commit_biometric(bio.slot_id).unwrap();
    let created = legacy.create_vault("personal".into()).unwrap();
    let vid = VaultId::from_hex(&created.vault.id).unwrap();
    legacy
        .create_item(
            None,
            "login".into(),
            Some("LegacyLogin".into()),
            vec![
                field("username", "ada"),
                field("password", "legacy-secret-pw"),
                field("url", "https://legacy.example"),
            ],
            false,
            vec![],
        )
        .unwrap();
    let repack = legacy.repack_for_autofill(None, NOW).unwrap();
    let bundle = ViewerKeyBundle::decode(&repack.bundle).unwrap();
    let vault_shared = shared_dir.path().join("v").join(&created.vault.id);
    let shared_blocks = FsBlocks::open(&vault_shared).unwrap();
    let wrap_name = queue_save(
        &shared_blocks,
        vid.as_bytes(),
        &KemPublic::from_bytes(bundle.device_kem),
        &OutboxMutation::SaveLogin {
            target_item_id: None,
            url: "https://queued.example".into(),
            username: "grace".into(),
            password: Zeroizing::new("queued-before-upgrade".into()),
            title: Some("Queued".into()),
        },
        NOW * 1000 + 5,
    )
    .unwrap();
    legacy.lock();

    // Write Swift's `vaults.json` manifest in `shared_dir`.
    let manifest_path = shared_dir.path().join("vaults.json");
    let manifest_bytes = br#"{"vaults":[],"updatedUnix":1}"#;
    fs::write(&manifest_path, manifest_bytes).unwrap();

    // Same-dir migration must be a no-op and never delete anything.
    assert!(
        !mobile_migrate_to_split(
            shared_dir.path().display().to_string(),
            shared_dir.path().display().to_string(),
        )
        .unwrap()
    );
    assert!(shared_dir.path().join("device").is_dir());

    // Simulate an interrupted earlier migration: one identical file already
    // copied into `private_dir/device/` plus a stale `.migrate.tmp` file.
    let priv_dev = private_dir.path().join("device");
    fs::create_dir_all(&priv_dev).unwrap();
    fs::copy(
        shared_dir.path().join("device/biometric-1.slot"),
        priv_dev.join("biometric-1.slot"),
    )
    .unwrap();
    fs::write(priv_dev.join(".partial.migrate.tmp"), b"torn-bytes").unwrap();

    let migrated = mobile_migrate_to_split(
        private_dir.path().display().to_string(),
        shared_dir.path().display().to_string(),
    )
    .unwrap();
    assert!(migrated);
    assert!(!priv_dev.join(".partial.migrate.tmp").exists());
    assert!(!shared_dir.path().join("device").exists());

    // Second run is a clean idempotent no-op.
    assert!(
        !mobile_migrate_to_split(
            private_dir.path().display().to_string(),
            shared_dir.path().display().to_string(),
        )
        .unwrap()
    );

    // `shared_dir` keeps ONLY `vaults.json`, `v/<id>/gen-<n>.pack`, and `v/<id>/outbox/<id>.wrap`.
    let shared_files = collect_relative_paths(shared_dir.path());
    assert_eq!(fs::read(&manifest_path).unwrap(), manifest_bytes);
    assert!(shared_files.contains("vaults.json"));
    assert!(
        shared_files.contains(&format!("v/{}/{wrap_name}", created.vault.id)),
        "outbox wrap must survive migration: {shared_files:?}"
    );
    assert!(
        shared_files
            .iter()
            .any(|p| p.starts_with(&format!("v/{}/gen-", created.vault.id)) && p.ends_with(".pack")),
        "pack must survive migration: {shared_files:?}"
    );
    assert_eq!(
        shared_files.len(),
        3,
        "unexpected leftover files in shared dir: {shared_files:?}"
    );

    // Preserved pack still opens in `PackViewer`.
    let viewer = PackViewer::open_dir(&vault_shared, &bundle, NOW).unwrap();
    assert_eq!(viewer.lookup_site("legacy.example").unwrap().len(), 1);

    // Unlocking via migrated biometric slot works and drains the preserved outbox save.
    let unlocked = MobileSession::unlock_biometric_split(
        private_dir.path().display().to_string(),
        shared_dir.path().display().to_string(),
        bio.wrapping_key,
    )
    .unwrap();
    let post = unlocked.repack_for_autofill(None, NOW + 20).unwrap();
    assert_eq!(post.drained_outbox, 1);
    assert_eq!(
        unlocked
            .list_items(None, vec![], None, vec![], false, false)
            .unwrap()
            .len(),
        2
    );
    unlocked.lock();
}

#[test]
fn migrate_to_split_refuses_conflict_and_allows_extended_log_resume() {
    let shared_dir = tempfile::tempdir().unwrap();
    let private_dir = tempfile::tempdir().unwrap();
    let vid_hex = "a".repeat(64);

    // Conflicting non-log file must fail without clobbering either side.
    fs::create_dir_all(shared_dir.path().join("device")).unwrap();
    fs::create_dir_all(private_dir.path().join("device")).unwrap();
    fs::write(shared_dir.path().join("device/local-1.sealed"), b"old").unwrap();
    fs::write(private_dir.path().join("device/local-1.sealed"), b"new").unwrap();
    let err = mobile_migrate_to_split(
        private_dir.path().display().to_string(),
        shared_dir.path().display().to_string(),
    )
    .unwrap_err();
    assert!(matches!(err, MobileError::Conflict { .. }), "got {err:?}");
    assert_eq!(
        fs::read(private_dir.path().join("device/local-1.sealed")).unwrap(),
        b"new"
    );
    assert_eq!(
        fs::read(shared_dir.path().join("device/local-1.sealed")).unwrap(),
        b"old"
    );
    fs::remove_dir_all(shared_dir.path().join("device")).unwrap();

    // Extended `members.log` in private dir (appended after crash before unlink) resumes cleanly.
    let src_v = shared_dir.path().join("v").join(&vid_hex);
    let dst_v = private_dir.path().join("v").join(&vid_hex);
    fs::create_dir_all(&src_v).unwrap();
    fs::create_dir_all(&dst_v).unwrap();
    fs::write(src_v.join("members.log"), b"frame1").unwrap();
    fs::write(dst_v.join("members.log"), b"frame1-frame2").unwrap();
    assert!(
        mobile_migrate_to_split(
            private_dir.path().display().to_string(),
            shared_dir.path().display().to_string(),
        )
        .unwrap()
    );
    assert!(!src_v.join("members.log").exists());
    assert_eq!(
        fs::read(dst_v.join("members.log")).unwrap(),
        b"frame1-frame2"
    );

    #[cfg(unix)]
    {
        let link_target = tempfile::tempdir().unwrap();
        let sym_shared = tempfile::tempdir().unwrap();
        let sym_priv = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(link_target.path(), sym_shared.path().join("device")).unwrap();
        let sym_err = mobile_migrate_to_split(
            sym_priv.path().display().to_string(),
            sym_shared.path().display().to_string(),
        )
        .unwrap_err();
        assert!(
            matches!(sym_err, MobileError::Corrupt { .. }),
            "expected symlink refusal, got {sym_err:?}"
        );
    }
}

#[test]
fn biometric_two_phase_preserves_prior_slot_on_rollback_and_prunes_on_commit() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().display().to_string();
    let session = test_session(dir.path(), "iPhone");
    session.create_vault("personal".into()).unwrap();

    let e1 = session.enroll_biometric(b"tok-1".to_vec()).unwrap();
    assert_eq!(e1.slot_id, 1);
    session.commit_biometric(e1.slot_id).unwrap();
    assert!(dir.path().join("device/biometric-1.slot").exists());

    // Second enrollment MUST stage as `.pending` and retain `biometric-1.slot`.
    let e2 = session.enroll_biometric(b"tok-2".to_vec()).unwrap();
    assert_eq!(e2.slot_id, 2);
    assert!(dir.path().join("device/biometric-1.slot").exists());
    assert!(dir.path().join("device/biometric-2.pending").exists());
    assert!(!dir.path().join("device/biometric-2.slot").exists());

    // Committing a bogus slot id must fail and preserve existing files.
    assert!(matches!(
        session.commit_biometric(999),
        Err(MobileError::NotFound { .. })
    ));
    assert!(dir.path().join("device/biometric-1.slot").exists());
    assert!(dir.path().join("device/biometric-2.pending").exists());

    // Rollback must NEVER delete an already-committed `.slot`.
    assert!(!session.rollback_biometric(e1.slot_id).unwrap());
    assert!(dir.path().join("device/biometric-1.slot").exists());

    // Simulate Keychain save failure -> roll back pending slot 2 -> slot 1 stays usable.
    assert!(session.rollback_biometric(e2.slot_id).unwrap());
    assert!(!dir.path().join("device/biometric-2.pending").exists());
    assert!(dir.path().join("device/biometric-1.slot").exists());
    assert_eq!(
        mobile_biometric_token(path.clone()).unwrap().as_deref(),
        Some(b"tok-1".as_slice())
    );
    session.lock();

    // Crash simulation A: crash between enroll (`.pending`) and Keychain save -> old key still unlocks!
    let unlocked1 = MobileSession::unlock_biometric(path.clone(), e1.wrapping_key.clone()).unwrap();
    let e_pre_crash = unlocked1.enroll_biometric(b"tok-crash-a".to_vec()).unwrap();
    assert!(
        dir.path()
            .join(format!("device/biometric-{}.pending", e_pre_crash.slot_id))
            .exists()
    );
    unlocked1.lock();
    // Locked-safe rollback cleans pending without unlocking.
    let still_old = MobileSession::unlock_biometric(path.clone(), e1.wrapping_key.clone()).unwrap();
    still_old.lock();
    assert!(mobile_rollback_biometric(path.clone(), e_pre_crash.slot_id).unwrap());
    assert!(
        !dir.path()
            .join(format!("device/biometric-{}.pending", e_pre_crash.slot_id))
            .exists()
    );

    // Crash simulation B: crash between Keychain save and commit -> new key heals forward to `.slot`!
    let unlocked_b =
        MobileSession::unlock_biometric(path.clone(), e1.wrapping_key.clone()).unwrap();
    let e_heal = unlocked_b.enroll_biometric(b"tok-heal".to_vec()).unwrap();
    unlocked_b.lock();
    let healed =
        MobileSession::unlock_biometric(path.clone(), e_heal.wrapping_key.clone()).unwrap();
    assert!(!dir.path().join("device/biometric-1.slot").exists());
    assert!(
        dir.path()
            .join(format!("device/biometric-{}.slot", e_heal.slot_id))
            .exists()
    );
    assert!(
        !dir.path()
            .join(format!("device/biometric-{}.pending", e_heal.slot_id))
            .exists()
    );

    // Locked-safe commit promotes pending slot after session locks.
    let e_final = healed.enroll_biometric(b"tok-final".to_vec()).unwrap();
    healed.lock();
    mobile_commit_biometric(path.clone(), e_final.slot_id).unwrap();
    assert!(
        !dir.path()
            .join(format!("device/biometric-{}.slot", e_heal.slot_id))
            .exists()
    );
    assert!(
        dir.path()
            .join(format!("device/biometric-{}.slot", e_final.slot_id))
            .exists()
    );

    assert_eq!(
        MobileSession::unlock_biometric(path.clone(), e_heal.wrapping_key)
            .err()
            .unwrap(),
        MobileError::InvalidBiometric
    );
    let unlocked_final = MobileSession::unlock_biometric(path, e_final.wrapping_key).unwrap();
    unlocked_final.lock();
}

#[test]
fn poll_pending_approvals_errors_when_every_configured_mailbox_fails() {
    let dir = tempfile::tempdir().unwrap();
    let phone = test_session(dir.path(), "iPhone");
    let v1 = phone.create_vault("alpha".into()).unwrap().vault;

    // Zero configured remote mailboxes -> Ok(empty).
    assert!(phone.poll_pending_approvals(NOW).unwrap().is_empty());

    // Single configured remote mailbox fails -> Err(Network) preserving cause.
    let (faulty1, cfg1) = faulty_remote("poll-all-fail-1");
    phone.set_remote(Some(v1.id.clone()), cfg1).unwrap();
    faulty1.fail_next(1);
    let err = phone.poll_pending_approvals(NOW + 1).unwrap_err();
    assert!(
        matches!(err, MobileError::Network { ref message } if !message.is_empty()),
        "expected Network error when sole mailbox fails, got {err:?}"
    );

    // Two configured vaults: both fail -> Err(Network).
    let v2 = phone.create_vault("beta".into()).unwrap().vault;
    let (faulty2, cfg2) = faulty_remote("poll-all-fail-2");
    phone.set_remote(Some(v2.id.clone()), cfg2).unwrap();
    faulty1.fail_next(1);
    faulty2.fail_next(1);
    let err_both = phone.poll_pending_approvals(NOW + 2).unwrap_err();
    assert!(
        matches!(err_both, MobileError::Network { .. }),
        "expected Network error when all mailboxes fail, got {err_both:?}"
    );

    // Partial failure (v1 fails, v2 succeeds) -> Ok(empty) isolates the healthy vault.
    let (_ok_store, ok_cfg) = mem_remote("poll-partial-ok");
    phone.set_remote(Some(v2.id.clone()), ok_cfg).unwrap();
    faulty1.fail_next(1);
    assert!(
        phone
            .poll_pending_approvals_with_timeout(NOW + 3, Duration::from_secs(5))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn outbox_quarantine_is_bounded_and_stray_files_are_cleaned_without_recounting() {
    let dir = tempfile::tempdir().unwrap();
    let session = test_session(dir.path(), "iPhone");
    let created = session.create_vault("personal".into()).unwrap();
    let vid = VaultId::from_hex(&created.vault.id).unwrap();
    let blocks = FsBlocks::open(Path::new(&created.vault.vault_dir)).unwrap();

    // Seed 5 corrupt `.wrap` entries with sorted deterministic 32-hex IDs.
    let ids: Vec<String> = (1u8..=5).map(|i| format!("{i:032x}")).collect();
    for id in &ids {
        blocks
            .create_new(&format!("outbox/{id}.wrap"), b"not-a-valid-dbox-entry")
            .unwrap();
    }
    // Also drop unrecognized stray / temp files in `outbox/`.
    blocks.create_new("outbox/stray.tmp", b"temp").unwrap();
    blocks.create_new("outbox/notes.txt", b"hello").unwrap();
    blocks.create_new("outbox/short.wrap", b"bad").unwrap();

    set_quarantine_cap_for_test(Some(3));
    let first = session.repack_for_autofill(None, NOW).unwrap();
    set_quarantine_cap_for_test(None);

    // Only the 5 `.wrap` entries count as rejected; stray files are cleaned up, not counted.
    assert_eq!(first.drained_outbox, 0);
    assert_eq!(first.rejected_outbox, 5);

    let remaining = blocks.list_prefix("outbox/").unwrap();
    assert_eq!(
        remaining,
        vec![
            format!("outbox/{}.wrap", ids[2]),
            format!("outbox/{}.wrap", ids[3]),
            format!("outbox/{}.wrap", ids[4]),
        ],
        "oldest quarantined entries and stray files must be removed"
    );

    let ledger: Vec<String> = {
        let guard = session.state.inner.lock().unwrap();
        let inner = guard.as_ref().unwrap();
        get_json(
            inner.engine.store(),
            &format!("vault/{vid}/outbox_quarantined"),
        )
        .unwrap()
        .unwrap()
    };
    assert_eq!(ledger, vec![ids[2].clone(), ids[3].clone(), ids[4].clone()]);

    // Subsequent drain must NOT re-count already-quarantined entries or cleaned stray files.
    let second = session.repack_for_autofill(None, NOW + 5).unwrap();
    assert_eq!(second.rejected_outbox, 0);
    assert_eq!(second.drained_outbox, 0);
}

#[test]
fn partial_vault_migration_keeps_device_unmigrated_and_blocks_split_open() {
    let shared_dir = tempfile::tempdir().unwrap();
    let private_dir = tempfile::tempdir().unwrap();

    // Create a legacy single-dir store in `shared_dir` with a vault.
    let legacy = test_session(shared_dir.path(), "Legacy");
    let created = legacy.create_vault("personal".into()).unwrap();
    legacy.lock();

    // Plant a conflicting `members.log` in `private_dir` so vault migration fails.
    let priv_vault = private_dir.path().join("v").join(&created.vault.id);
    fs::create_dir_all(&priv_vault).unwrap();
    fs::write(priv_vault.join("members.log"), b"conflicting-bytes").unwrap();

    let err = mobile_migrate_to_split(
        private_dir.path().display().to_string(),
        shared_dir.path().display().to_string(),
    )
    .unwrap_err();
    assert!(matches!(err, MobileError::Conflict { .. }), "got {err:?}");

    // `device/` MUST NOT have been migrated yet (`private_dir` stays uninitialized).
    assert!(!mobile_is_initialized(
        private_dir.path().display().to_string()
    ));
    assert!(shared_dir.path().join("device").is_dir());

    // `setup_split_with_params` and `unlock_passphrase_split` refuse while unmigrated files exist.
    assert!(matches!(
        MobileSession::setup_split_with_params(
            private_dir.path(),
            Some(shared_dir.path()),
            PASS,
            "Dup",
            KdfParams::FAST_TEST,
        )
        .err(),
        Some(MobileError::Conflict { .. })
    ));

    // Resolve the conflict -> migration finishes cleanly and unlock succeeds.
    fs::remove_file(priv_vault.join("members.log")).unwrap();
    assert!(
        mobile_migrate_to_split(
            private_dir.path().display().to_string(),
            shared_dir.path().display().to_string(),
        )
        .unwrap()
    );
    assert!(mobile_is_initialized(
        private_dir.path().display().to_string()
    ));

    // Even when `private_dir` IS initialized, a stray unmigrated private file in `shared_dir` blocks unlock.
    let shared_vault = shared_dir.path().join("v").join(&created.vault.id);
    fs::write(shared_vault.join("wal-99.log"), b"stray").unwrap();
    assert!(matches!(
        MobileSession::unlock_passphrase_split(
            private_dir.path().display().to_string(),
            shared_dir.path().display().to_string(),
            PASS.into(),
        )
        .err(),
        Some(MobileError::Conflict { .. })
    ));
    fs::remove_file(shared_vault.join("wal-99.log")).unwrap();
    let ok = MobileSession::unlock_passphrase_split(
        private_dir.path().display().to_string(),
        shared_dir.path().display().to_string(),
        PASS.into(),
    )
    .unwrap();
    assert_eq!(ok.list_vaults().unwrap().len(), 1);
    ok.lock();
}

#[test]
fn migrate_to_split_rejects_subdir_log_extension_and_lock_directory() {
    let shared_dir = tempfile::tempdir().unwrap();
    let private_dir = tempfile::tempdir().unwrap();
    let vid_hex = "b".repeat(64);

    // A file named `members.log` inside `blob/` MUST NOT be treated as an append-only log!
    let src_blob = shared_dir.path().join("v").join(&vid_hex).join("blob");
    let dst_blob = private_dir.path().join("v").join(&vid_hex).join("blob");
    fs::create_dir_all(&src_blob).unwrap();
    fs::create_dir_all(&dst_blob).unwrap();
    fs::write(src_blob.join("members.log"), b"blob1").unwrap();
    fs::write(dst_blob.join("members.log"), b"blob1-extended").unwrap();
    let err = mobile_migrate_to_split(
        private_dir.path().display().to_string(),
        shared_dir.path().display().to_string(),
    )
    .unwrap_err();
    assert!(matches!(err, MobileError::Conflict { .. }), "got {err:?}");
    fs::remove_dir_all(shared_dir.path().join("v")).unwrap();

    // A directory named `LOCK` must be rejected as Corrupt.
    fs::create_dir_all(shared_dir.path().join("device/LOCK")).unwrap();
    let lock_err = mobile_migrate_to_split(
        private_dir.path().display().to_string(),
        shared_dir.path().display().to_string(),
    )
    .unwrap_err();
    assert!(
        matches!(lock_err, MobileError::Corrupt { .. }),
        "got {lock_err:?}"
    );
}

#[test]
fn push_time_self_rollback_and_meta_failure_preserve_invariants() {
    let (_store, cfg) = mem_remote("push-self-rollback");
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();

    let phone = test_session(dir_a.path(), "iPhone");
    let v = phone.create_vault("personal".into()).unwrap().vault;
    let vid = VaultId::from_hex(&v.id).unwrap();
    phone.set_remote(Some(v.id.clone()), cfg.clone()).unwrap();
    phone
        .create_item(
            None,
            "login".into(),
            Some("Site".into()),
            vec![
                field("username", "alice"),
                field("password", "pw-initial-123"),
                field("url", "https://example.com"),
            ],
            false,
            vec![],
        )
        .unwrap();
    let init = phone.sync_and_repack(None, NOW).unwrap();
    assert!(init.pushed > 0);
    phone.lock();

    // Clone directory to simulate an old restored backup at the exact same seq.
    fn copy_tree(src: &Path, dst: &Path) {
        fs::create_dir_all(dst).unwrap();
        for entry in fs::read_dir(src).unwrap().flatten() {
            let name = entry.file_name();
            if name == "LOCK" {
                continue;
            }
            let sp = entry.path();
            let dp = dst.join(name);
            if sp.is_dir() {
                copy_tree(&sp, &dp);
            } else {
                fs::copy(sp, dp).unwrap();
            }
        }
    }
    copy_tree(dir_a.path(), dir_b.path());

    // Restored replica writes a conflicting item locally at the same seq.
    let restored =
        MobileSession::unlock_passphrase(dir_b.path().display().to_string(), PASS.into()).unwrap();
    restored
        .create_item(
            None,
            "note".into(),
            Some("BackupNote".into()),
            vec![field("notes", "diverged-offline")],
            false,
            vec![],
        )
        .unwrap();
    let prev_last_sync = restored.get_remote(None).unwrap().unwrap().last_sync;

    // Between restored's pull and push, advance `live` and push a different frame at the same seq
    // so `push_report.stopped` returns `Some(RemoteAnomaly::SelfRollback(_))`!
    let live_path = dir_a.path().display().to_string();
    set_post_pull_hook_for_test(
        vid,
        Some(Box::new(move || {
            let live = MobileSession::unlock_passphrase(live_path, PASS.into()).unwrap();
            live.create_item(
                None,
                "note".into(),
                Some("LiveNote".into()),
                vec![field("notes", "live-won-the-race")],
                false,
                vec![],
            )
            .unwrap();
            let r = live.sync_and_repack(None, NOW + 10).unwrap();
            assert!(r.pushed > 0);
            live.lock();
        })),
    );

    let report = restored.sync_and_repack(None, NOW + 20).unwrap();
    assert!(
        report.self_rolled_back,
        "push-time SelfRollback must set self_rolled_back: {report:?}"
    );
    assert!(report.repack.is_none());
    assert_eq!(report.collected, 0);
    assert_eq!(
        restored.get_remote(None).unwrap().unwrap().last_sync,
        prev_last_sync,
        "last_sync must not advance after push-time SelfRollback"
    );
    assert!(
        restored.list_autofill_identities().unwrap().is_empty(),
        "self-rolled-back vault must be excluded from list_autofill_identities"
    );
    assert!(matches!(
        restored.repack_for_autofill(None, NOW + 25),
        Err(MobileError::Forbidden { .. })
    ));
    restored.lock();

    // Persistence failure on `self_rolled_back` must propagate instead of silently advancing anchor.
    let dir_c = tempfile::tempdir().unwrap();
    let phone_c = test_session(dir_c.path(), "iPhoneC");
    let vc = phone_c.create_vault("c".into()).unwrap().vault;
    let (_sc, cfg_c) = mem_remote("pull-rb-meta-fail");
    phone_c.set_remote(Some(vc.id.clone()), cfg_c).unwrap();
    phone_c.sync_and_repack(None, NOW).unwrap();
    phone_c.lock();
    let dir_c_bak = tempfile::tempdir().unwrap();
    copy_tree(dir_c.path(), dir_c_bak.path());

    let live_c =
        MobileSession::unlock_passphrase(dir_c.path().display().to_string(), PASS.into()).unwrap();
    live_c
        .create_item(
            None,
            "note".into(),
            Some("Ahead".into()),
            vec![field("notes", "ahead")],
            false,
            vec![],
        )
        .unwrap();
    live_c.sync_and_repack(None, NOW + 5).unwrap();
    live_c.lock();

    let bak_c =
        MobileSession::unlock_passphrase(dir_c_bak.path().display().to_string(), PASS.into())
            .unwrap();
    bak_c.set_fail_meta_substr_for_test(Some("self_rolled_back"));
    let err = bak_c.sync_and_repack(None, NOW + 10).unwrap_err();
    bak_c.set_fail_meta_substr_for_test(None);
    assert!(
        matches!(
            err,
            MobileError::InvalidInput { .. } | MobileError::Io { .. }
        ),
        "expected propagated meta_set failure, got {err:?}"
    );
    bak_c.lock();
}

#[test]
fn outbox_quarantine_evicts_file_before_persisting_json() {
    let dir = tempfile::tempdir().unwrap();
    let session = test_session(dir.path(), "iPhone");
    let created = session.create_vault("personal".into()).unwrap();
    let blocks = FsBlocks::open(Path::new(&created.vault.vault_dir)).unwrap();

    let ids: Vec<String> = (1u8..=3).map(|i| format!("{i:032x}")).collect();
    for id in &ids[..2] {
        blocks
            .create_new(&format!("outbox/{id}.wrap"), b"corrupt")
            .unwrap();
    }
    set_quarantine_cap_for_test(Some(2));
    assert_eq!(
        session
            .repack_for_autofill(None, NOW)
            .unwrap()
            .rejected_outbox,
        2
    );

    // Add a 3rd corrupt entry and fail `set_json` for `outbox_quarantined`:
    // evicted `ids[0].wrap` must already be deleted before `set_json` runs.
    blocks
        .create_new(&format!("outbox/{}.wrap", ids[2]), b"corrupt")
        .unwrap();
    session.set_fail_meta_substr_for_test(Some("outbox_quarantined"));
    let res = session.repack_for_autofill(None, NOW + 5);
    session.set_fail_meta_substr_for_test(None);
    set_quarantine_cap_for_test(None);
    assert!(res.is_err());

    let on_disk = blocks.list_prefix("outbox/").unwrap();
    assert!(
        !on_disk.contains(&format!("outbox/{}.wrap", ids[0])),
        "evicted file must be unlinked before persisting JSON: {on_disk:?}"
    );
}

#[test]
fn recover_vault_error_reports_64_hex_digits() {
    let dir = tempfile::tempdir().unwrap();
    let session = test_session(dir.path(), "iPhone");
    let err = session
        .recover_vault(
            "a".repeat(32),
            "abandon ".repeat(24).trim().into(),
            MobileRemoteConfig::Webdav {
                url: "https://dav.example.com/vault".into(),
                username: None,
                password: None,
            },
        )
        .unwrap_err();
    assert_eq!(
        err,
        MobileError::InvalidInput {
            message: "vault_id must be 64 hex digits".into()
        }
    );
}
