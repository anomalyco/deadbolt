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
use crate::session::drain::set_quarantine_cap_for_test;
use crate::{
    KdfParams, MobileError, MobileRemoteConfig, MobileSession, mobile_biometric_token,
    mobile_is_initialized, mobile_migrate_to_split,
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

    // Second enrollment MUST retain `biometric-1.slot` until committed.
    let e2 = session.enroll_biometric(b"tok-2".to_vec()).unwrap();
    assert_eq!(e2.slot_id, 2);
    assert!(dir.path().join("device/biometric-1.slot").exists());
    assert!(dir.path().join("device/biometric-2.slot").exists());

    // Committing a bogus slot id must fail and preserve existing slots.
    assert!(matches!(
        session.commit_biometric(999),
        Err(MobileError::NotFound { .. })
    ));
    assert!(dir.path().join("device/biometric-1.slot").exists());
    assert!(dir.path().join("device/biometric-2.slot").exists());

    // Simulate Keychain save failure -> roll back slot 2 -> slot 1 stays usable.
    assert!(session.rollback_biometric(e2.slot_id).unwrap());
    assert!(!dir.path().join("device/biometric-2.slot").exists());
    assert!(dir.path().join("device/biometric-1.slot").exists());
    assert_eq!(
        mobile_biometric_token(path.clone()).unwrap().as_deref(),
        Some(b"tok-1".as_slice())
    );
    session.lock();

    let unlocked1 = MobileSession::unlock_biometric(path.clone(), e1.wrapping_key.clone()).unwrap();
    // Third enrollment succeeds in Keychain -> commit prunes slot 1.
    let e3 = unlocked1.enroll_biometric(b"tok-3".to_vec()).unwrap();
    assert!(dir.path().join("device/biometric-1.slot").exists());
    assert!(
        dir.path()
            .join(format!("device/biometric-{}.slot", e3.slot_id))
            .exists()
    );
    unlocked1.commit_biometric(e3.slot_id).unwrap();
    assert!(!dir.path().join("device/biometric-1.slot").exists());
    assert!(
        dir.path()
            .join(format!("device/biometric-{}.slot", e3.slot_id))
            .exists()
    );
    unlocked1.lock();

    assert_eq!(
        MobileSession::unlock_biometric(path.clone(), e1.wrapping_key)
            .err()
            .unwrap(),
        MobileError::InvalidBiometric
    );
    let unlocked3 = MobileSession::unlock_biometric(path, e3.wrapping_key).unwrap();
    unlocked3.lock();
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
        let guard = session.inner.lock().unwrap();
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
