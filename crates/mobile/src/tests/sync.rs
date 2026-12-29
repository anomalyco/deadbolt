use std::path::Path;

use deadbolt_core::v2::{
    DeviceKeys, Frame, FraudProof, LogKind, PackCommitment, RecoverySecret, sign_join_consent,
};
use deadbolt_core::{Author, Error, Field, FieldType, Vault, VaultId};
use deadbolt_engine::store::{get_json, set_json};
use deadbolt_pack::{Blocks, FsBlocks};
use deadbolt_remote::{Outbox, plan_push, push};
use deadbolt_viewer::{OutboxMutation, PackViewer, ViewerKeyBundle, queue_save};
use p256::ecdsa::Signature;
use p256::ecdsa::signature::Verifier;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{NOW, PASS, faulty_remote, field, mem_remote, pair_vault_over_remote, test_session};
use crate::remote::load_anchor;
use crate::session::VIEWER_BUNDLE_TTL_SECS;
use crate::{MobileError, MobileNetworkStatus, MobileSession};

#[test]
fn imported_passkeys_validate_before_writing_and_sign_from_the_viewer() {
    use deadbolt_core::webauthn;

    let dir = tempfile::tempdir().unwrap();
    let session = test_session(dir.path(), "iPhone");
    session.create_vault("personal".into()).unwrap();
    let key = webauthn::generate().unwrap();
    let import = |rp: &str, handle: &[u8], credential: &[u8], der: &[u8]| {
        session.import_passkey(
            None,
            rp.into(),
            "  alice  ".into(),
            handle.to_vec(),
            credential.to_vec(),
            der.to_vec(),
            Some(" Alice ".into()),
            Some(" Account ".into()),
        )
    };
    let handle = b"user-handle";
    let credential = key.credential_id.as_slice();
    let der = key.private_key.as_slice();
    for (rp, handle, credential, der) in [
        ("https://example.com", handle.as_slice(), credential, der),
        ("example.com", &[], credential, der),
        ("example.com", &[1; 65], credential, der),
        ("example.com", handle, &[], der),
        ("example.com", handle, &[0; 1024], der),
        ("example.com", handle, credential, &[0x30, 0x00]),
    ] {
        assert!(matches!(
            import(rp, handle, credential, der),
            Err(MobileError::InvalidInput { .. })
        ));
    }
    let id = import("EXAMPLE.COM", handle, credential, der).unwrap();
    assert!(matches!(
        import("example.com", handle, credential, der),
        Err(MobileError::InvalidInput { .. })
    ));
    let item = session.get_item(None, id.clone(), false).unwrap();
    assert_eq!(item.name.as_deref(), Some("Account"));
    for (name, value) in [
        ("rp-id", "example.com"),
        ("username", "alice"),
        ("display-name", "Alice"),
        ("unconfirmed", "1"),
    ] {
        assert!(
            item.fields
                .iter()
                .any(|f| f.name == name && f.value == value)
        );
    }
    assert!(
        item.fields
            .iter()
            .any(|f| f.name == "created" && f.kind == "date")
    );
    assert!(item.fields.iter().all(|f| f.name != "private-key"));
    let pack = session.repack_for_autofill(None, NOW).unwrap();
    assert_eq!(pack.item_count, 1);
    let bundle = ViewerKeyBundle::decode(&pack.bundle).unwrap();
    let viewer = PackViewer::open_dir(Path::new(&pack.vault_dir), &bundle, NOW).unwrap();
    let challenge = [0x42; 32];
    let signed = viewer
        .sign_passkey(&id, "example.com", &challenge, true)
        .unwrap();
    assert_eq!(signed.credential_id, credential);
    assert_eq!(signed.user_handle, handle);
    verifying_key_from_pkcs8(der)
        .verify(
            &[signed.authenticator_data.as_slice(), &challenge].concat(),
            &Signature::from_der(&signed.signature).unwrap(),
        )
        .unwrap();

    session.delete_item(None, id).unwrap();
    assert!(matches!(
        import("example.com", handle, credential, der),
        Err(MobileError::InvalidInput { .. })
    ));
}

#[test]
fn autofill_outbox_drains_into_dbf2_and_repacks_without_redundant_checkpoints() {
    let dir = tempfile::tempdir().unwrap();
    let session = test_session(dir.path(), "iPhone");
    let created = session.create_vault("personal".into()).unwrap();

    session
        .create_item(
            None,
            "login".into(),
            Some("Acme".into()),
            vec![
                field("username", "alice"),
                field("password", "s3cr3t-acme-pw!"),
                field("url", "https://acme.example.com"),
            ],
            false,
            Vec::new(),
        )
        .unwrap();

    let repack1 = session.repack_for_autofill(None, NOW).unwrap();
    assert_eq!(repack1.generation, 1);
    assert_eq!(repack1.item_count, 1);
    assert_eq!(repack1.expires_unix, NOW + VIEWER_BUNDLE_TTL_SECS);

    let repack_same = session.repack_for_autofill(None, NOW + 60).unwrap();
    assert_eq!(repack_same.generation, 1);
    assert_eq!(repack_same.expires_unix, NOW + 60 + VIEWER_BUNDLE_TTL_SECS);

    let bundle1 = ViewerKeyBundle::decode(&repack1.bundle).unwrap();
    let viewer1 = PackViewer::open_dir(Path::new(&created.vault.vault_dir), &bundle1, NOW).unwrap();
    let blocks = FsBlocks::open(Path::new(&created.vault.vault_dir)).unwrap();
    let kem = deadbolt_core::v2::KemPublic::from_bytes(*viewer1.device_kem());

    let saved_login_name = queue_save(
        &blocks,
        viewer1.vault(),
        &kem,
        &OutboxMutation::SaveLogin {
            target_item_id: None,
            url: "https://linear.app/login".into(),
            username: "sam@example.com".into(),
            password: Zeroizing::new("linear-strong-pass-99!".into()),
            title: Some("Linear".into()),
        },
        NOW * 1000 + 1,
    )
    .unwrap();
    let saved_login_bytes = blocks.read_all(&saved_login_name).unwrap();

    let key = deadbolt_core::webauthn::generate().unwrap();
    let pk_verify = verifying_key_from_pkcs8(&key.private_key);
    let chosen_passkey_id = "0123456789abcdef0123456789abcdef".to_owned();
    let saved_pk_name = queue_save(
        &blocks,
        viewer1.vault(),
        &kem,
        &OutboxMutation::SavePasskey {
            item_id: Some(chosen_passkey_id.clone()),
            rp_id: "github.com".into(),
            user_name: "octocat".into(),
            display_name: Some("Octocat".into()),
            user_handle: deadbolt_core::webauthn::b64(b"uid-octo"),
            credential_id: deadbolt_core::webauthn::b64(&key.credential_id),
            private_key: Zeroizing::new(deadbolt_core::webauthn::b64(&key.private_key)),
            title: Some("GitHub Passkey".into()),
        },
        NOW * 1000 + 2,
    )
    .unwrap();
    let saved_pk_bytes = blocks.read_all(&saved_pk_name).unwrap();

    queue_save(
        &blocks,
        viewer1.vault(),
        &kem,
        &OutboxMutation::TouchUsed {
            item_id: chosen_passkey_id.clone(),
            used_unix: NOW + 10,
        },
        NOW * 1000 + 3,
    )
    .unwrap();

    let report = session.sync_and_repack(None, NOW + 120).unwrap();
    assert_eq!(report.drained_outbox, 3);
    assert_eq!(report.rejected_outbox, 0);
    let repack2 = report.repack.unwrap();
    assert_eq!(repack2.generation, 2);
    assert_eq!(repack2.item_count, 3);

    blocks
        .create_new(&saved_login_name, &saved_login_bytes)
        .unwrap();
    blocks.create_new(&saved_pk_name, &saved_pk_bytes).unwrap();
    let replay_report = session.sync_and_repack(None, NOW + 130).unwrap();
    assert_eq!(replay_report.drained_outbox, 0);
    assert_eq!(replay_report.rejected_outbox, 0);
    assert!(blocks.list_prefix("outbox/").unwrap().is_empty());
    assert_eq!(
        session
            .list_items(None, Vec::new(), None, Vec::new(), false, false)
            .unwrap()
            .len(),
        3
    );

    let bundle2 = ViewerKeyBundle::decode(&repack2.bundle).unwrap();
    let viewer2 =
        PackViewer::open_dir(Path::new(&created.vault.vault_dir), &bundle2, NOW + 120).unwrap();
    let assertion = viewer2
        .sign_passkey(&chosen_passkey_id, "github.com", &[0x77; 32], true)
        .unwrap();
    assert_eq!(assertion.credential_id, key.credential_id);
    assert_eq!(
        &assertion.authenticator_data[..32],
        Sha256::digest(b"github.com").as_slice()
    );
    let mut msg = assertion.authenticator_data.clone();
    msg.extend_from_slice(&[0x77; 32]);
    let sig = Signature::from_der(&assertion.signature).unwrap();
    pk_verify.verify(&msg, &sig).unwrap();
}

#[test]
fn queued_login_id_targets_a_password_change_before_the_first_drain() {
    use deadbolt_core::{ItemId, VaultId};
    use deadbolt_pack::names::{OUTBOX_DIR, OUTBOX_SUFFIX};

    for (url, update_ms) in [
        ("https://example.com", NOW * 1000 + 1),
        ("https://example.com", NOW * 1000 - 1),
        ("", NOW * 1000 + 1),
        ("", NOW * 1000 - 1),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let session = test_session(dir.path(), "iPhone");
        session.create_vault("personal".into()).unwrap();
        let pack = session.repack_for_autofill(None, NOW).unwrap();
        let bundle = ViewerKeyBundle::decode(&pack.bundle).unwrap();
        let blocks = FsBlocks::open(&pack.vault_dir).unwrap();
        let queue = |target_item_id, username: &str, password: &str, ms| {
            queue_save(
                &blocks,
                &bundle.vault,
                &bundle.device_kem(),
                &OutboxMutation::SaveLogin {
                    target_item_id,
                    username: username.into(),
                    url: url.into(),
                    password: Zeroizing::new(password.to_owned()),
                    title: None,
                },
                ms,
            )
            .unwrap()
        };
        let name = queue(None, "alex", "first", NOW * 1000);
        let entry_hex = name
            .strip_prefix(OUTBOX_DIR)
            .unwrap()
            .strip_suffix(OUTBOX_SUFFIX)
            .unwrap();
        let entry = ItemId::from_hex(entry_hex).unwrap();
        let id = ItemId::from_outbox(
            "login",
            &VaultId::from_bytes(bundle.vault),
            entry.as_bytes(),
        )
        .to_string();
        queue(Some(id.clone()), " ALEX ", "changed", update_ms);
        let drained = session.repack_for_autofill(None, NOW + 1).unwrap();
        assert_eq!(
            (
                drained.drained_outbox,
                drained.rejected_outbox,
                drained.item_count
            ),
            (2, 0, 1),
            "url={url:?}, update_ms={update_ms}"
        );
        assert!(blocks.list_prefix(OUTBOX_DIR).unwrap().is_empty());
        if url.is_empty() {
            queue(Some(id.clone()), "different user", "separate", update_ms);
            let separate = session.repack_for_autofill(None, NOW + 2).unwrap();
            assert_eq!(
                (
                    separate.drained_outbox,
                    separate.rejected_outbox,
                    separate.item_count
                ),
                (1, 0, 2)
            );
        }
        let saved = session.get_item(None, id, false).unwrap();
        assert!(
            saved
                .fields
                .iter()
                .any(|f| f.name == "password" && f.value == "changed")
        );
    }
}

#[test]
fn save_login_updates_only_its_live_login_target() {
    let dir = tempfile::tempdir().unwrap();
    let session = test_session(dir.path(), "iPhone");
    session.create_vault("personal".into()).unwrap();
    let login = session
        .create_item(
            None,
            "login".into(),
            Some("Original".into()),
            vec![
                field("password", "old"),
                field("username", "alice"),
                field("url", "https://example.com"),
            ],
            true,
            vec!["work".into()],
        )
        .unwrap();
    let note = session
        .create_item(
            None,
            "note".into(),
            Some("Note".into()),
            vec![field("notes", "keep")],
            false,
            vec![],
        )
        .unwrap();
    let repack = session.repack_for_autofill(None, NOW).unwrap();
    let bundle = ViewerKeyBundle::decode(&repack.bundle).unwrap();
    let blocks = FsBlocks::open(&repack.vault_dir).unwrap();
    let save = |target: Option<&str>, url: &str, username: &str, password: &str| {
        queue_save(
            &blocks,
            &bundle.vault,
            &bundle.device_kem(),
            &OutboxMutation::SaveLogin {
                target_item_id: target.map(str::to_owned),
                url: url.into(),
                username: username.into(),
                password: Zeroizing::new(password.into()),
                title: Some("New".into()),
            },
            NOW * 1000,
        )
        .unwrap();
        session.repack_for_autofill(None, NOW).unwrap()
    };
    let check_login = || {
        let saved = session.get_item(None, login.id.clone(), false).unwrap();
        assert_eq!(saved.name, login.name);
        assert_eq!(saved.tags, login.tags);
        assert!(saved.favorite);
        assert!(saved.password_changed.is_some());
        for (name, value) in [
            ("password", "new"),
            ("username", "alice"),
            ("url", "https://example.com"),
        ] {
            assert!(
                saved
                    .fields
                    .iter()
                    .any(|f| f.name == name && f.value == value)
            );
        }
    };

    let changed = save(Some(&login.id), "sub.example.com/form", "bob", "new");
    assert_eq!(changed.item_count, 1);
    check_login();
    assert_eq!(
        save(Some(&login.id), "example.com", "bob", "new").generation,
        changed.generation
    );
    let invalid = save(
        Some("ABCDEF0123456789ABCDEF0123456789"),
        "example.com",
        "bob",
        "invalid",
    );
    assert_eq!((invalid.drained_outbox, invalid.rejected_outbox), (0, 1));
    assert_eq!(
        save(Some(&login.id), "example.org", "bob", "cross-site").item_count,
        2
    );
    assert_eq!(
        save(Some(&login.id), "", "alice", "missing-site").item_count,
        3
    );

    // Even the same site and username cannot trigger an update without the ID.
    assert_eq!(save(None, "example.com", "alice", "separate").item_count, 4);
    check_login();
    assert_eq!(
        save(Some(&note.id), "example.com", "", "separate").item_count,
        5
    );
    assert_eq!(
        session.get_item(None, note.id, false).unwrap().fields,
        note.fields
    );
    session.delete_item(None, login.id.clone()).unwrap();
    assert_eq!(
        save(Some(&login.id), "example.com", "", "replacement").item_count,
        5
    );
    assert!(
        session
            .get_item(None, login.id, true)
            .unwrap()
            .deleted_at
            .is_some()
    );
}

#[test]
fn outbox_core_url_validation_tombstone_passkey_dedup_and_monotonic_touch_used() {
    let dir = tempfile::tempdir().unwrap();
    let session = test_session(dir.path(), "iPhone");
    let created = session.create_vault("personal".into()).unwrap();
    let vid = deadbolt_core::VaultId::from_hex(&created.vault.id).unwrap();
    let existing = session
        .create_item(
            None,
            "login".into(),
            Some("Existing".into()),
            vec![field("password", "existing-pass-123")],
            false,
            Vec::new(),
        )
        .unwrap();
    let repack = session.repack_for_autofill(None, NOW).unwrap();
    let bundle = ViewerKeyBundle::decode(&repack.bundle).unwrap();
    let viewer = PackViewer::open_dir(Path::new(&created.vault.vault_dir), &bundle, NOW).unwrap();
    let blocks = FsBlocks::open(Path::new(&created.vault.vault_dir)).unwrap();
    let kem = deadbolt_core::v2::KemPublic::from_bytes(*viewer.device_kem());
    let valid_key = deadbolt_core::webauthn::generate().unwrap();

    // 1. Invalid P-256 PKCS#8 private key -> quarantined!
    queue_save(
        &blocks,
        viewer.vault(),
        &kem,
        &OutboxMutation::SavePasskey {
            item_id: None,
            rp_id: "github.com".into(),
            user_name: "alice".into(),
            display_name: None,
            user_handle: deadbolt_core::webauthn::b64(b"u1"),
            credential_id: deadbolt_core::webauthn::b64(b"cred-123456789012"),
            private_key: Zeroizing::new(deadbolt_core::webauthn::b64(b"not-a-pkcs8-key")),
            title: None,
        },
        NOW * 1000 + 1,
    )
    .unwrap();

    // 2. Supplied `item_id` colliding with an existing login -> quarantined!
    queue_save(
        &blocks,
        viewer.vault(),
        &kem,
        &OutboxMutation::SavePasskey {
            item_id: Some(existing.id.clone()),
            rp_id: "github.com".into(),
            user_name: "alice".into(),
            display_name: None,
            user_handle: deadbolt_core::webauthn::b64(b"u2"),
            credential_id: deadbolt_core::webauthn::b64(&valid_key.credential_id),
            private_key: Zeroizing::new(deadbolt_core::webauthn::b64(&valid_key.private_key)),
            title: None,
        },
        NOW * 1000 + 2,
    )
    .unwrap();

    // 3. R2 Finding #3: Whitespace URL `"https://example.com/a b"` (passes WHATWG `Url::parse`,
    //    rejected by `deadbolt_core::item::check_create`) -> quarantined as `SemanticInvalid`,
    //    NOT treated as an IO error, and does NOT block the valid login after it!
    queue_save(
        &blocks,
        viewer.vault(),
        &kem,
        &OutboxMutation::SaveLogin {
            target_item_id: None,
            url: "https://example.com/a b".into(),
            username: "bad-url@example.com".into(),
            password: Zeroizing::new("bad-url-password".into()),
            title: Some("Bad Space URL".into()),
        },
        NOW * 1000 + 3,
    )
    .unwrap();

    // 4. Valid SaveLogin queued AFTER the invalid URL -> still drains cleanly!
    queue_save(
        &blocks,
        viewer.vault(),
        &kem,
        &OutboxMutation::SaveLogin {
            target_item_id: None,
            url: "https://cloudflare.com".into(),
            username: "ops@example.com".into(),
            password: Zeroizing::new("valid-password-after-bad-entry".into()),
            title: Some("Cloudflare".into()),
        },
        NOW * 1000 + 4,
    )
    .unwrap();

    let report = session.sync_and_repack(None, NOW + 20).unwrap();
    assert_eq!(report.drained_outbox, 1);
    assert_eq!(report.rejected_outbox, 3);

    let items = session
        .list_items(None, Vec::new(), None, Vec::new(), false, false)
        .unwrap();
    assert_eq!(items.len(), 2);
    assert!(items.iter().any(|i| i.label == "Cloudflare"));

    // --- R2 Finding #4a: Deleted/tombstoned passkey blocks duplicate `(rp_id, credential_id)` resurrection ---
    let pk_cred_b64 = deadbolt_core::webauthn::b64(&valid_key.credential_id);
    let pk_der_b64 = deadbolt_core::webauthn::b64(&valid_key.private_key);
    queue_save(
        &blocks,
        viewer.vault(),
        &kem,
        &OutboxMutation::SavePasskey {
            item_id: None,
            rp_id: "acme.example.com".into(),
            user_name: "alice".into(),
            display_name: None,
            user_handle: deadbolt_core::webauthn::b64(b"u-tomb"),
            credential_id: pk_cred_b64.clone(),
            private_key: Zeroizing::new(pk_der_b64.clone()),
            title: Some("Tombstoned Passkey".into()),
        },
        NOW * 1000 + 10,
    )
    .unwrap();
    let r_pk1 = session.sync_and_repack(None, NOW + 25).unwrap();
    assert_eq!(r_pk1.drained_outbox, 1);
    let created_pk = session
        .list_items(
            None,
            Vec::new(),
            Some("passkey".into()),
            Vec::new(),
            false,
            false,
        )
        .unwrap();
    assert_eq!(created_pk.len(), 1);
    session.delete_item(None, created_pk[0].id.clone()).unwrap();
    assert!(
        session
            .list_items(
                None,
                Vec::new(),
                Some("passkey".into()),
                Vec::new(),
                false,
                false
            )
            .unwrap()
            .is_empty()
    );

    // Queue a SECOND `.wrap` for the exact same `(rp_id, credential_id)` -> MUST be quarantined, NOT resurrected!
    queue_save(
        &blocks,
        viewer.vault(),
        &kem,
        &OutboxMutation::SavePasskey {
            item_id: None,
            rp_id: "acme.example.com".into(),
            user_name: "alice".into(),
            display_name: None,
            user_handle: deadbolt_core::webauthn::b64(b"u-tomb"),
            credential_id: pk_cred_b64,
            private_key: Zeroizing::new(pk_der_b64),
            title: Some("Resurrected Passkey".into()),
        },
        NOW * 1000 + 11,
    )
    .unwrap();
    let r_pk2 = session.sync_and_repack(None, NOW + 26).unwrap();
    assert_eq!(r_pk2.drained_outbox, 0);
    assert_eq!(r_pk2.rejected_outbox, 1);
    assert!(
        session
            .list_items(
                None,
                Vec::new(),
                Some("passkey".into()),
                Vec::new(),
                false,
                false
            )
            .unwrap()
            .is_empty(),
        "tombstoned passkey must never be resurrected under a new item ID!"
    );

    // --- R2 Finding #4b: Monotonic `TouchUsed` after ledger eviction ---
    let older_touch_name = queue_save(
        &blocks,
        viewer.vault(),
        &kem,
        &OutboxMutation::TouchUsed {
            item_id: existing.id.clone(),
            used_unix: NOW + 50,
        },
        NOW * 1000 + 20,
    )
    .unwrap();
    let older_touch_bytes = blocks.read_all(&older_touch_name).unwrap();
    queue_save(
        &blocks,
        viewer.vault(),
        &kem,
        &OutboxMutation::TouchUsed {
            item_id: existing.id.clone(),
            used_unix: NOW + 500,
        },
        NOW * 1000 + 21,
    )
    .unwrap();
    let r_touch1 = session.sync_and_repack(None, NOW + 510).unwrap();
    assert_eq!(r_touch1.drained_outbox, 2);

    // Simulate 4,096-entry ledger eviction of `older_touch_name` + restored `.wrap` file!
    {
        let mut guard = session.state.inner.lock().unwrap();
        let inner = guard.as_mut().unwrap();
        let empty_ledger: Vec<String> = Vec::new();
        set_json(
            inner.engine.store(),
            &crate::session::drain::outbox_applied_key(&vid),
            &empty_ledger,
        )
        .unwrap();
    }
    blocks
        .create_new(&older_touch_name, &older_touch_bytes)
        .unwrap();
    let r_touch_replay = session.sync_and_repack(None, NOW + 520).unwrap();
    assert_eq!(r_touch_replay.drained_outbox, 1);
    {
        let guard = session.state.inner.lock().unwrap();
        let inner = guard.as_ref().unwrap();
        let filled_at = inner
            .engine
            .filled()
            .get(&format!("{vid}:{}", existing.id))
            .copied();
        assert_eq!(
            filled_at,
            Some(NOW + 500),
            "replaying an older TouchUsed after ledger eviction must never move filled_at backward!"
        );
    }
}

#[test]
fn anchor_persists_on_post_apply_error_and_push_error_and_removed_or_parked_blocks_repack() {
    let (faulty, cfg) = faulty_remote("mobile-sync-faults");
    let mac = Author::new(DeviceKeys::from_seed(&[0x51; 32]), NOW * 1000);
    let mac_b_keys = DeviceKeys::from_seed(&[0x53; 32]);
    let mac_b = Author::new(DeviceKeys::from_seed(&[0x53; 32]), NOW * 1000);
    let root = RecoverySecret::from_bytes([0x52; 32]);
    let (mut mac_vault, _) = Vault::create(&root, &mac, "shared", "Work Mac").unwrap();
    let b_consent = sign_join_consent(&mac_b_keys, &mac_vault.id(), &mac.id());
    mac_vault
        .transact(
            |w| {
                w.add(&mac, mac_b.id(), mac_b_keys.kem_public(), b_consent)?;
                w.card(&mac, mac_b.id(), mac_b_keys.net_public(), "Second Mac")?;
                Ok::<_, Error>(())
            },
            |_, _| Ok(()),
        )
        .unwrap();

    let phone_dir = tempfile::tempdir().unwrap();
    let phone = test_session(phone_dir.path(), "Sam's iPhone");
    let joined = pair_vault_over_remote(&faulty, &cfg, &mac, &mut mac_vault, &phone, NOW + 2, true);
    let phone_dev = deadbolt_core::DeviceId::from_hex(&phone.device_id().unwrap()).unwrap();
    let vid = mac_vault.id();

    // --- R2 Finding #2: Fault AFTER `apply_fetched` commits frames and BEFORE `save_proofs` completes! ---
    // Build a real `FraudProof` on two forked `mac_b` clones + a valid `mac` data frame.
    let mut b_fork_1 = Vault::open(&mac_b_keys, mac_vault.frames().cloned()).unwrap();
    let mut b_fork_2 = Vault::open(&mac_b_keys, mac_vault.frames().cloned()).unwrap();
    let mut f_b1 = Vec::new();
    let mut f_b2 = Vec::new();
    b_fork_1
        .transact(
            |w| {
                w.create_item(
                    &mac_b,
                    "note",
                    Some("Fork 1".into()),
                    vec![("notes".into(), Field::new(FieldType::Secret, "one"))],
                )
            },
            |_, made| {
                f_b1.extend(made.iter().map(|f| (*f).clone()));
                Ok::<_, Error>(())
            },
        )
        .unwrap();
    b_fork_2
        .transact(
            |w| {
                w.create_item(
                    &mac_b,
                    "note",
                    Some("Fork 2".into()),
                    vec![("notes".into(), Field::new(FieldType::Secret, "two"))],
                )
            },
            |_, made| {
                f_b2.extend(made.iter().map(|f| (*f).clone()));
                Ok::<_, Error>(())
            },
        )
        .unwrap();
    let proof = FraudProof::from_frames(&f_b1[0], &f_b2[0]).unwrap();

    let mut mac_item_frames = Vec::new();
    mac_vault
        .transact(
            |w| {
                w.create_item(
                    &mac,
                    "login",
                    Some("Stripe".into()),
                    vec![(
                        "password".into(),
                        Field::new(FieldType::Secret, "sk-stripe"),
                    )],
                )
            },
            |_, made| {
                mac_item_frames.extend(made.iter().map(|f| (*f).clone()));
                Ok::<_, Error>(())
            },
        )
        .unwrap();
    let expected_mac_tip = (mac_item_frames[0].header().seq, mac_item_frames[0].id());
    crate::remote::run_async(async {
        let plan = plan_push(
            &vid,
            Outbox {
                frauds: vec![proof],
                frames: mac_item_frames,
                ..Outbox::default()
            },
        )
        .unwrap();
        push(&faulty, &plan).await.unwrap();
        Ok(())
    })
    .unwrap();

    // Inject failure in `save_proofs` (right after `apply_fetched` durably commits `Stripe`!).
    phone.set_fail_meta_substr_for_test(Some("proofs"));
    assert!(phone.sync_and_repack(None, NOW + 20).is_err());
    phone.set_fail_meta_substr_for_test(None);

    // Saved `SyncAnchor` MUST already include `mac`'s accepted data frame (`expected_mac_tip`),
    // while `frauds` stays empty so the next sync re-fetches and durably saves `proofs`!
    {
        let guard = phone.state.inner.lock().unwrap();
        let anchor = load_anchor(guard.as_ref().unwrap().engine.store(), &vid).unwrap();
        assert_eq!(
            anchor.tip(LogKind::Data, &mac.id()),
            Some(expected_mac_tip),
            "SyncAnchor must record durably accepted frames before save_proofs/judge_checkpoints fails!"
        );
        assert!(anchor.frauds.is_empty());
    }

    // Next sync with push fault: `save_proofs` succeeds, push fails, anchor persists!
    phone
        .create_item(
            None,
            "note".into(),
            Some("Local Note".into()),
            vec![field("notes", "pending push")],
            false,
            Vec::new(),
        )
        .unwrap();
    faulty.lose_put_responses(1);
    let err = phone.sync_and_repack(None, NOW + 30).unwrap_err();
    assert!(matches!(err, MobileError::Network { .. }));
    faulty.heal();
    let clean_sync = phone.sync_and_repack(None, NOW + 35).unwrap();
    assert!(
        clean_sync.anomalies.is_empty(),
        "{:?}",
        clean_sync.anomalies
    );

    // --- Extra #9: Parked-vault AutoFill renewal regression test (`phone` still a member, vault parked!) ---
    let mut mac_vault_for_a = mac_vault.clone();
    let mut mac_vault_for_b = Vault::open(&mac_b_keys, mac_vault.frames().cloned()).unwrap();
    let mut mut_rm_frames = Vec::new();
    mac_vault_for_a
        .transact(
            |w| w.remove(&mac, mac_b.id()),
            |_, made| {
                mut_rm_frames.extend(made.iter().map(|f| (*f).clone()));
                Ok::<_, Error>(())
            },
        )
        .unwrap();
    mac_vault_for_b
        .transact(
            |w| w.remove(&mac_b, mac.id()),
            |_, made| {
                mut_rm_frames.extend(made.iter().map(|f| (*f).clone()));
                Ok::<_, Error>(())
            },
        )
        .unwrap();

    // Clone `phone_dir` before parking so we can test BOTH parked-device AND removed-device paths!
    let parked_phone_dir = tempfile::tempdir().unwrap();
    copy_dir_without_locks(phone_dir.path(), parked_phone_dir.path());
    let (_, parked_cfg) = faulty_remote("mobile-sync-parked");
    let parked_faulty = crate::remote::RemoteBackend::open(&parked_cfg).unwrap();
    crate::remote::run_async(async {
        let mut all: Vec<Frame> = mac_vault.frames().cloned().collect();
        all.extend(mut_rm_frames);
        let plan = plan_push(
            &vid,
            Outbox {
                frames: all,
                ..Outbox::default()
            },
        )
        .unwrap();
        push(&parked_faulty, &plan).await.unwrap();
        Ok(())
    })
    .unwrap();
    let parked_phone = crate::MobileSession::unlock_passphrase(
        parked_phone_dir.path().display().to_string(),
        PASS.into(),
    )
    .unwrap();
    parked_phone
        .set_remote(Some(joined.id.clone()), parked_cfg)
        .unwrap();
    let after_park = parked_phone.sync_and_repack(None, NOW + 38).unwrap();
    assert!(
        after_park.repack.is_none(),
        "parked vault must not renew ViewerKeyBundle during sync_and_repack even when device is a member"
    );
    assert!(matches!(
        parked_phone.repack_for_autofill(Some(joined.id.clone()), NOW + 39),
        Err(MobileError::Forbidden { .. })
    ));
    assert!(parked_phone.list_autofill_identities().unwrap().is_empty());

    // And test removed-device path on `phone`:
    let mut rm_frames = Vec::new();
    mac_vault
        .transact(
            |w| w.remove(&mac, phone_dev),
            |_, made| {
                rm_frames.extend(made.iter().map(|f| (*f).clone()));
                Ok::<_, Error>(())
            },
        )
        .unwrap();
    crate::remote::run_async(async {
        let plan = plan_push(
            &vid,
            Outbox {
                frames: rm_frames,
                ..Outbox::default()
            },
        )
        .unwrap();
        push(&faulty, &plan).await.unwrap();
        Ok(())
    })
    .unwrap();

    let after_rm = phone.sync_and_repack(None, NOW + 40).unwrap();
    assert!(after_rm.repack.is_none());
    assert!(matches!(
        phone.repack_for_autofill(Some(joined.id), NOW + 41),
        Err(MobileError::Forbidden { .. })
    ));
}

#[test]
fn self_rollback_is_truly_non_signing_even_with_checkpoint_due_tail_and_disputable_checkpoint() {
    let (faulty, cfg) = faulty_remote("mobile-self-rollback");
    let mac = Author::new(DeviceKeys::from_seed(&[0x91; 32]), NOW * 1000);
    let root = RecoverySecret::from_bytes([0x92; 32]);
    let (mut mac_vault, _) = Vault::create(&root, &mac, "shared", "Work Mac").unwrap();

    let phone_dir = tempfile::tempdir().unwrap();
    let backup_dir = tempfile::tempdir().unwrap();
    let phone = test_session(phone_dir.path(), "Sam's iPhone");
    pair_vault_over_remote(&faulty, &cfg, &mac, &mut mac_vault, &phone, NOW + 2, true);
    let vid = mac_vault.id();
    let phone_id = deadbolt_core::DeviceId::from_hex(&phone.device_id().unwrap()).unwrap();

    // Sync `phone` once so its anchor and initial pack are persisted, then take offline backup!
    let init_sync = phone.sync_and_repack(None, NOW + 5).unwrap();
    let repack_init = init_sync.repack.unwrap();
    phone.lock();
    copy_dir_without_locks(phone_dir.path(), backup_dir.path());

    // Advance `live_phone` on the remote store so `backup_dir` has a genuine `SelfRollback`!
    let live_phone = crate::MobileSession::unlock_passphrase(
        phone_dir.path().display().to_string(),
        PASS.into(),
    )
    .unwrap();
    live_phone
        .create_item(
            None,
            "note".into(),
            Some("Newer Live Item".into()),
            vec![field("notes", "written after backup")],
            false,
            Vec::new(),
        )
        .unwrap();
    let live_sync = live_phone.sync_and_repack(None, NOW + 10).unwrap();
    assert!(live_sync.pushed > 0);
    // Grab `live_phone`'s ahead frames so `mac` can observe them before signing a checkpoint!
    let ahead_frames: Vec<Frame> = {
        let guard = live_phone.state.inner.lock().unwrap();
        guard
            .as_ref()
            .unwrap()
            .engine
            .vault(&vid)
            .frames()
            .filter(|f| f.header().author == phone_id)
            .cloned()
            .collect()
    };
    live_phone.lock();

    // `mac` applies `live_phone`'s ahead frames, writes a >1.1 MiB item (`checkpoint_due() == true`!),
    // AND signs a `Checkpoint` whose frontier cites `live_phone`'s ahead seq (which `restored`
    // lacks and would immediately dispute via `v.contradicts(&frontier)` if `judge_checkpoints` ran!).
    let mac_kem = mac.keys().kem_key();
    mac_vault
        .transact(
            |w| w.apply(mac_kem, ahead_frames).map(drop),
            |_, _| Ok::<_, Error>(()),
        )
        .unwrap();
    let big_note = "x".repeat(1_150_000);
    let mut mac_due_frames = Vec::new();
    mac_vault
        .transact(
            |w| {
                w.create_item(
                    &mac,
                    "note",
                    Some("Over One MiB Tail".into()),
                    vec![("notes".into(), Field::new(FieldType::Secret, big_note))],
                )
            },
            |_, made| {
                mac_due_frames.extend(made.iter().map(|f| (*f).clone()));
                Ok::<_, Error>(())
            },
        )
        .unwrap();
    let mut sealed_pack = Vec::new();
    let mut mac_ckpt_frames = Vec::new();
    mac_vault
        .transact(
            |w| {
                w.checkpoint(&mac, |pack, site| {
                    let input =
                        deadbolt_viewer::pack_input(pack, site, 1).map_err(|e| e.to_string())?;
                    let enc = deadbolt_pack::pack::encode(&input, site.key.as_bytes())
                        .map_err(|e| e.to_string())?;
                    sealed_pack = enc.bytes.clone();
                    Ok(enc.bytes)
                })
            },
            |_, made| {
                mac_ckpt_frames.extend(made.iter().map(|f| (*f).clone()));
                Ok::<_, Error>(())
            },
        )
        .unwrap();
    let ckpt_id = mac_ckpt_frames[0].id();
    let commitment = PackCommitment::of(&sealed_pack);
    crate::remote::run_async(async {
        let mut out_frames = mac_due_frames;
        out_frames.extend(mac_ckpt_frames);
        let plan = plan_push(
            &vid,
            Outbox {
                packs: vec![(commitment.hash, sealed_pack)],
                frames: out_frames,
                ..Outbox::default()
            },
        )
        .unwrap();
        push(&faulty, &plan).await.unwrap();
        Ok(())
    })
    .unwrap();

    // Queue an outbox login on `backup_dir` BEFORE unlocking `restored`!
    let backup_vault_dir = backup_dir.path().join("v").join(vid.to_string());
    let bundle = ViewerKeyBundle::decode(&repack_init.bundle).unwrap();
    let viewer = PackViewer::open_dir(&backup_vault_dir, &bundle, NOW + 20).unwrap();
    let blocks = FsBlocks::open(&backup_vault_dir).unwrap();
    let kem = deadbolt_core::v2::KemPublic::from_bytes(*viewer.device_kem());
    let outbox_name = queue_save(
        &blocks,
        viewer.vault(),
        &kem,
        &OutboxMutation::SaveLogin {
            target_item_id: None,
            url: "https://example.com".into(),
            username: "bob".into(),
            password: Zeroizing::new("must-not-sign-on-rollback".into()),
            title: Some("Example".into()),
        },
        NOW * 1000 + 50,
    )
    .unwrap();

    let restored = crate::MobileSession::unlock_passphrase(
        backup_dir.path().display().to_string(),
        PASS.into(),
    )
    .unwrap();
    let before_own_frames: Vec<deadbolt_core::v2::FrameId> = {
        let guard = restored.state.inner.lock().unwrap();
        guard
            .as_ref()
            .unwrap()
            .engine
            .vault(&vid)
            .frames()
            .filter(|f| f.header().author == phone_id)
            .map(Frame::id)
            .collect()
    };

    // R2 Finding #1: `sync_and_repack` ingests `mac`'s >1.1 MiB tail + disputable checkpoint,
    // detects `SelfRollback`, and signs ZERO local frames (neither outbox `Data`, nor
    // `maybe_checkpoint` `Checkpoint`, nor `judge_checkpoints` `Dispute`!).
    let rb_report = restored.sync_and_repack(None, NOW + 30).unwrap();
    assert!(rb_report.self_rolled_back);
    assert!(rb_report.pulled >= 2);
    assert_eq!(rb_report.drained_outbox, 0);
    assert_eq!(rb_report.pushed, 0);
    assert!(rb_report.repack.is_none());
    assert!(
        rb_report
            .anomalies
            .iter()
            .any(|a| a.contains("moved on the store without it")),
        "expected self-rollback anomaly, got {:?}",
        rb_report.anomalies
    );

    {
        let guard = restored.state.inner.lock().unwrap();
        let v = guard.as_ref().unwrap().engine.vault(&vid);
        // Confirm the vault genuinely has BOTH a checkpoint-due tail AND a disputable checkpoint!
        assert!(
            v.checkpoint_due(),
            "test fixture must exercise checkpoint_due() == true on the rolled-back replica!"
        );
        let (_, payload) = v.checkpoints().find(|(f, _)| f.id == ckpt_id).unwrap();
        assert!(
            v.contradicts(&payload.frontier_map()),
            "test fixture must exercise a disputable checkpoint on the rolled-back replica!"
        );
        assert!(!v.is_disputed(&ckpt_id));

        let after_own_frames: Vec<deadbolt_core::v2::FrameId> = v
            .frames()
            .filter(|f| f.header().author == phone_id)
            .map(Frame::id)
            .collect();
        assert_eq!(
            after_own_frames, before_own_frames,
            "rolled-back replica MUST NOT author any local frames!"
        );
    }
    // Follow-up repack_for_autofill MUST refuse with Forbidden and sign zero frames,
    // and list_autofill_identities must omit the rolled-back vault.
    assert!(restored.list_autofill_identities().unwrap().is_empty());
    assert!(matches!(
        restored.repack_for_autofill(None, NOW + 35),
        Err(MobileError::Forbidden { .. })
    ));
    // Guard persists across lock/unlock and across a second sync pass.
    restored.lock();
    let reopened = crate::MobileSession::unlock_passphrase(
        backup_dir.path().display().to_string(),
        PASS.into(),
    )
    .unwrap();
    let own_frames_of = |sess: &crate::MobileSession| -> Vec<(
        deadbolt_core::v2::FrameId,
        deadbolt_core::v2::FrameKind,
        u64,
    )> {
        let guard = sess.state.inner.lock().unwrap();
        guard
            .as_ref()
            .unwrap()
            .engine
            .vault(&vid)
            .frames()
            .filter(|f| f.header().author == phone_id)
            .map(|f| (f.id(), f.header().kind, f.header().seq))
            .collect()
    };
    let after_unlock = own_frames_of(&reopened);
    assert_eq!(
        after_unlock
            .iter()
            .map(|(id, _, _)| *id)
            .collect::<Vec<_>>(),
        before_own_frames,
        "after unlock frames: {after_unlock:?}"
    );
    assert!(matches!(
        reopened.repack_for_autofill(None, NOW + 40),
        Err(MobileError::Forbidden { .. })
    ));
    let second_rb = reopened.sync_and_repack(None, NOW + 45).unwrap();
    assert!(second_rb.self_rolled_back);
    assert!(second_rb.repack.is_none());
    assert_eq!(second_rb.drained_outbox, 0);
    let after_second_sync = own_frames_of(&reopened);
    assert_eq!(
        after_second_sync
            .iter()
            .map(|(id, _, _)| *id)
            .collect::<Vec<_>>(),
        before_own_frames,
        "after second sync frames: {after_second_sync:?}"
    );
    assert_eq!(blocks.list_prefix("outbox/").unwrap(), vec![outbox_name]);
}

#[test]
fn checkpoint_anti_withholding_gate_refuses_pack_when_prior_member_has_not_acked() {
    let (faulty, cfg) = faulty_remote("mobile-anti-withholding");
    let mac = Author::new(DeviceKeys::from_seed(&[0x81; 32]), NOW * 1000);
    let root = RecoverySecret::from_bytes([0x82; 32]);
    let (mut mac_vault, _) = Vault::create(&root, &mac, "team", "Work Mac").unwrap();

    let phone_dir = tempfile::tempdir().unwrap();
    let phone = test_session(phone_dir.path(), "Sam's iPhone");
    pair_vault_over_remote(&faulty, &cfg, &mac, &mut mac_vault, &phone, NOW + 2, true);
    assert!(
        phone
            .sync_and_repack(None, NOW + 5)
            .unwrap()
            .anomalies
            .is_empty()
    );

    let mut item_frames = Vec::new();
    mac_vault
        .transact(
            |w| {
                w.create_item(
                    &mac,
                    "login",
                    Some("Withheld Item".into()),
                    vec![("password".into(), Field::new(FieldType::Secret, "pw"))],
                )
            },
            |_, made| {
                item_frames.extend(made.iter().map(|f| (*f).clone()));
                Ok::<_, Error>(())
            },
        )
        .unwrap();
    let mut sealed_pack = Vec::new();
    let mut ckpt_frames = Vec::new();
    mac_vault
        .transact(
            |w| {
                w.checkpoint(&mac, |pack, site| {
                    let input =
                        deadbolt_viewer::pack_input(pack, site, 1).map_err(|e| e.to_string())?;
                    let enc = deadbolt_pack::pack::encode(&input, site.key.as_bytes())
                        .map_err(|e| e.to_string())?;
                    sealed_pack = enc.bytes.clone();
                    Ok(enc.bytes)
                })
            },
            |_, made| {
                ckpt_frames.extend(made.iter().map(|f| (*f).clone()));
                Ok::<_, Error>(())
            },
        )
        .unwrap();
    let commitment = PackCommitment::of(&sealed_pack);

    crate::remote::run_async(async {
        let plan = plan_push(
            &mac_vault.id(),
            Outbox {
                packs: vec![(commitment.hash, sealed_pack)],
                frames: ckpt_frames,
                ..Outbox::default()
            },
        )
        .unwrap();
        push(&faulty, &plan).await.unwrap();
        Ok(())
    })
    .unwrap();

    let report = phone.sync_and_repack(None, NOW + 10).unwrap();
    assert_eq!(report.checkpoints, 0);
    assert!(!report.anomalies.is_empty());
}

#[test]
fn remote_sync_and_24_word_recovery_roundtrip() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let (_, cfg) = mem_remote("mobile-sync-recovery");

    let a = test_session(dir_a.path(), "Primary iPhone");
    let created = a.create_vault("shared".into()).unwrap();
    a.set_remote(None, cfg.clone()).unwrap();
    a.create_item(
        None,
        "api".into(),
        Some("OpenAI Prod".into()),
        vec![
            field("credential", "sk-live-secret-12345"),
            field("url", "https://api.openai.com"),
        ],
        true,
        vec!["ai".into()],
    )
    .unwrap();

    let sync_a = a.sync_and_repack(None, NOW).unwrap();
    assert!(sync_a.pushed > 0);
    assert!(sync_a.anomalies.is_empty(), "{:?}", sync_a.anomalies);

    let b = test_session(dir_b.path(), "Replacement iPhone");
    let recovered = b
        .recover_vault(created.vault.id, created.recovery_kit, cfg)
        .unwrap();
    assert_eq!(recovered.name, "shared");
    assert_eq!(recovered.members, 1);

    let items_b = b
        .list_items(None, Vec::new(), None, Vec::new(), false, false)
        .unwrap();
    assert_eq!(items_b.len(), 1);
    assert_eq!(items_b[0].label, "OpenAI Prod");
}

/// A live inbound push must be visible through `network_status()` without
/// dialing peers: `pending_received` counts what `sync_peers()` has not
/// drained yet, and `received_seq` keeps counting past the drain.
#[test]
fn inbound_pushes_advance_pending_received_and_received_seq_past_sync_peers_drains() {
    fn net_key(session: &MobileSession) -> [u8; 32] {
        let guard = session.state.inner.lock().unwrap();
        *guard.as_ref().unwrap().engine.keys().net_key().to_bytes()
    }
    fn start_network(session: &MobileSession, rendezvous: &Path) {
        let mut config = deadbolt_net::NodeConfig::local_only(net_key(session));
        config.rendezvous = deadbolt_net::Rendezvous::Dir(rendezvous.to_path_buf());
        session.start_network_with_config(config).unwrap();
    }
    fn add_item(session: &MobileSession, vault_id: &str, label: &str, secret: &str) {
        session
            .create_item(
                Some(vault_id.to_owned()),
                "login".into(),
                Some(label.into()),
                vec![
                    field("username", "sam@example.com"),
                    field("password", secret),
                ],
                false,
                Vec::new(),
            )
            .unwrap();
    }
    fn wait_for_push(session: &MobileSession) -> MobileNetworkStatus {
        for _ in 0..400 {
            let status = session.network_status().unwrap();
            if status.pending_received > 0 {
                return status;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        panic!("no inbound push reached the session");
    }

    let rendezvous = tempfile::tempdir().unwrap();
    let a_dir = tempfile::tempdir().unwrap();
    let b_dir = tempfile::tempdir().unwrap();
    let a = test_session(a_dir.path(), "Pixel 8a");
    let b = test_session(b_dir.path(), "iPhone 17e");
    let vault = a.create_vault("personal".into()).unwrap();
    let vault_id = vault.vault.id;
    b.pair_local(&a, VaultId::from_hex(&vault_id).unwrap())
        .unwrap();
    start_network(&a, rendezvous.path());
    start_network(&b, rendezvous.path());
    let a_id = a.device_id().unwrap();
    let b_id = b.device_id().unwrap();
    a.learn_peer_addr(&b_id, "iPhone 17e", b.node_addr().unwrap().unwrap())
        .unwrap();
    b.learn_peer_addr(&a_id, "Pixel 8a", a.node_addr().unwrap().unwrap())
        .unwrap();

    // The background push commits on B without B dialing anyone.
    add_item(&a, &vault_id, "Pixel-to-iPhone", "pixel-secret-1");
    let pushed = wait_for_push(&b);
    assert!(
        pushed.received_seq > 0,
        "the committed push did not advance received_seq: {pushed:?}"
    );

    // A manual pass reports the frames and clears the pending count, while the
    // monotonic counter keeps at least the value the push reported.
    b.sync_peers().unwrap();
    let drained = b.network_status().unwrap();
    assert_eq!(drained.pending_received, 0, "{drained:?}");
    // More background frames may have landed between the wait and the drain,
    // so the counter can only move forward from what the push reported.
    assert!(
        drained.received_seq >= pushed.received_seq,
        "received_seq went backwards across a drain: {drained:?}"
    );

    // The next inbound push advances both again.
    add_item(&a, &vault_id, "Pixel-to-iPhone-2", "pixel-secret-2");
    let pushed_again = wait_for_push(&b);
    assert!(
        pushed_again.received_seq > drained.received_seq,
        "received_seq went backwards across pushes: {pushed_again:?}"
    );

    a.stop_network();
    b.stop_network();
}

fn copy_dir_without_locks(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).unwrap();
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let ty = entry.file_type().unwrap();
        let to = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_without_locks(&entry.path(), &to);
        } else if entry.file_name() != "LOCK" {
            std::fs::copy(entry.path(), to).unwrap();
        }
    }
}

fn verifying_key_from_pkcs8(der: &[u8]) -> p256::ecdsa::VerifyingKey {
    use p256::pkcs8::DecodePrivateKey;
    *p256::ecdsa::SigningKey::from_pkcs8_der(der)
        .unwrap()
        .verifying_key()
}

#[test]
fn outbox_batch_drain_persists_once_and_preserves_crash_safety() {
    let dir = tempfile::tempdir().unwrap();
    let session = test_session(dir.path(), "iPhone");
    let created = session.create_vault("personal".into()).unwrap();
    let vid = deadbolt_core::VaultId::from_hex(&created.vault.id).unwrap();
    let repack = session.repack_for_autofill(None, NOW).unwrap();
    let bundle = ViewerKeyBundle::decode(&repack.bundle).unwrap();
    let viewer = PackViewer::open_dir(Path::new(&created.vault.vault_dir), &bundle, NOW).unwrap();
    let blocks = FsBlocks::open(Path::new(&created.vault.vault_dir)).unwrap();
    let kem = deadbolt_core::v2::KemPublic::from_bytes(*viewer.device_kem());

    // Queue 5 valid SaveLogin entries and 2 corrupt entries.
    let mut valid_names = Vec::new();
    for i in 0..5u64 {
        let name = queue_save(
            &blocks,
            viewer.vault(),
            &kem,
            &OutboxMutation::SaveLogin {
                target_item_id: None,
                url: format!("https://batch-{i}.example.com"),
                username: format!("user{i}@example.com"),
                password: Zeroizing::new(format!("secret-password-{i}")),
                title: Some(format!("Batch {i}")),
            },
            NOW * 1000 + i + 1,
        )
        .unwrap();
        valid_names.push(name);
    }
    let corrupt_a = format!("outbox/{:032x}.wrap", 0xdead_beef_u64);
    let corrupt_b = format!("outbox/{:032x}.wrap", 0xdead_c0de_u64);
    blocks.create_new(&corrupt_a, b"corrupt-a").unwrap();
    blocks.create_new(&corrupt_b, b"corrupt-b").unwrap();

    // 1. Simulate failure persisting `outbox_applied` at the end of the pass:
    //    WAL frames are committed, but `.wrap` files MUST NOT be unlinked yet!
    session.set_fail_meta_substr_for_test(Some("outbox_applied"));
    let err = session.repack_for_autofill(None, NOW + 10);
    session.set_fail_meta_substr_for_test(None);
    assert!(
        err.is_err(),
        "expected outbox_applied persistence failure to propagate"
    );

    let on_disk_after_fail = blocks.list_prefix("outbox/").unwrap();
    for name in &valid_names {
        assert!(
            on_disk_after_fail.contains(name),
            "applied outbox file {name} must stay on disk when outbox_applied flush fails"
        );
    }

    // 2. Retry after transient failure clears: entries replay idempotently
    //    (no duplicate items), all applied `.wrap` files are unlinked, and
    //    both corrupt entries are quarantined.
    let retry = session.repack_for_autofill(None, NOW + 20).unwrap();
    assert_eq!(retry.drained_outbox, 5);
    assert_eq!(retry.rejected_outbox, 2);

    let items = session
        .list_items(
            None,
            Vec::new(),
            Some("login".into()),
            Vec::new(),
            false,
            false,
        )
        .unwrap();
    assert_eq!(
        items.len(),
        5,
        "replaying after outbox_applied flush failure must not create duplicate logins"
    );

    let on_disk_after_retry = blocks.list_prefix("outbox/").unwrap();
    assert_eq!(
        on_disk_after_retry,
        vec![corrupt_a.clone(), corrupt_b.clone()],
        "only quarantined files should remain in outbox/"
    );

    // 3. Reappearing already-applied `.wrap` file is unlinked without re-applying.
    let replay_name = &valid_names[0];
    blocks.create_new(replay_name, b"stale-duplicate").unwrap();
    let dedup = session.repack_for_autofill(None, NOW + 30).unwrap();
    assert_eq!(dedup.drained_outbox, 0);
    assert_eq!(dedup.rejected_outbox, 0);
    assert!(
        !blocks.list_prefix("outbox/").unwrap().contains(replay_name),
        "already-applied outbox file must be unlinked on next drain"
    );

    let applied_ledger: Vec<String> = {
        let guard = session.state.inner.lock().unwrap();
        let inner = guard.as_ref().unwrap();
        get_json(
            inner.engine.store(),
            &crate::session::drain::outbox_applied_key(&vid),
        )
        .unwrap()
        .unwrap()
    };
    assert_eq!(applied_ledger.len(), 5);
}
