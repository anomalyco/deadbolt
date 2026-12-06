use std::path::Path;

use deadbolt_core::v2::{DeviceKeys, Frame, RecoverySecret};
use deadbolt_core::{Author, Error, Field, FieldType, Vault};
use deadbolt_pack::{Blocks, FsBlocks};
use deadbolt_remote::{Outbox, plan_push, push};
use deadbolt_viewer::{OutboxMutation, PackViewer, ViewerKeyBundle, queue_save};
use p256::ecdsa::Signature;
use p256::ecdsa::signature::Verifier;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{NOW, faulty_remote, field, test_session};
use crate::MobileError;
use crate::pair::{
    INVITE_TTL_SECS, INVITE_VERSION, PairOffer, PairTransport, PairWelcome, QrInvite, fetch_join,
    publish_offer, publish_welcome,
};
use crate::session::VIEWER_BUNDLE_TTL_SECS;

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

    // Finding #6: Replaying the exact same `.wrap` files (simulated crash right
    // before unlink) deletes them idempotently and creates ZERO duplicate items!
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
fn invalid_outbox_entries_are_quarantined_without_blocking_later_valid_entries() {
    let dir = tempfile::tempdir().unwrap();
    let session = test_session(dir.path(), "iPhone");
    let created = session.create_vault("personal".into()).unwrap();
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

    // 1. Invalid P-256 PKCS#8 private key -> quarantined, never applied!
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

    // 2. Supplied `item_id` colliding with an existing login -> quarantined, NEVER randomized!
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

    // 3. Valid SaveLogin queued AFTER the bad entries -> still drains cleanly!
    queue_save(
        &blocks,
        viewer.vault(),
        &kem,
        &OutboxMutation::SaveLogin {
            url: "https://cloudflare.com".into(),
            username: "ops@example.com".into(),
            password: Zeroizing::new("valid-password-after-bad-entry".into()),
            title: Some("Cloudflare".into()),
        },
        NOW * 1000 + 3,
    )
    .unwrap();

    let report = session.sync_and_repack(None, NOW + 20).unwrap();
    assert_eq!(report.drained_outbox, 1);
    assert_eq!(report.rejected_outbox, 2);

    let items = session
        .list_items(None, Vec::new(), None, Vec::new(), false, false)
        .unwrap();
    assert_eq!(items.len(), 2);
    assert!(items.iter().any(|i| i.label == "Cloudflare"));
    assert!(!items.iter().any(|i| i.kind == "passkey"));
}

#[test]
fn anchor_persists_on_push_error_and_self_rollback_blocks_local_signing_and_removed_blocks_repack()
{
    let (faulty, cfg) = faulty_remote("mobile-sync-faults");
    let mac = Author::new(DeviceKeys::from_seed(&[0x51; 32]), NOW * 1000);
    let root = RecoverySecret::from_bytes([0x52; 32]);
    let (mut mac_vault, _) = Vault::create(&root, &mac, "shared", "Work Mac").unwrap();

    let phone_dir = tempfile::tempdir().unwrap();
    let phone = test_session(phone_dir.path(), "Sam's iPhone");
    let invite = QrInvite::generate(
        mac_vault.id(),
        PairTransport::Remote {
            config: cfg.clone(),
        },
        NOW,
        INVITE_TTL_SECS,
    )
    .unwrap();
    let offer = PairOffer {
        v: INVITE_VERSION,
        vault: mac_vault.id().to_string(),
        vault_name: "shared".into(),
        inviter: mac.id().to_string(),
        inviter_name: "Work Mac".into(),
        issued_unix: NOW,
        expires_unix: NOW + INVITE_TTL_SECS,
        member_frames: mac_vault
            .frames()
            .filter(|f| f.header().kind == deadbolt_core::v2::FrameKind::Member)
            .map(Frame::encode)
            .collect(),
    };
    crate::remote::run_async(publish_offer(&faulty, &invite, &offer)).unwrap();

    let faulty_bg = faulty.clone();
    let invite_bg = invite.clone();
    let cfg_bg = cfg.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        crate::remote::run_async(async move {
            let j = loop {
                if let Some(j) = fetch_join(&faulty_bg, &invite_bg).await? {
                    break j;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            };
            let (dev, label, kem, net, consent) = j.parse()?;
            mac_vault
                .transact(
                    |w| {
                        w.add(&mac, dev, kem, consent)?;
                        w.card(&mac, dev, net, &label)?;
                        Ok::<_, Error>(())
                    },
                    |_, _| Ok(()),
                )
                .unwrap();
            let all_frames: Vec<Frame> = mac_vault.frames().cloned().collect();
            let plan = plan_push(
                &mac_vault.id(),
                Outbox {
                    frames: all_frames,
                    ..Outbox::default()
                },
            )
            .unwrap();
            push(&faulty_bg, &plan).await.unwrap();
            let welcome = PairWelcome {
                v: INVITE_VERSION,
                vault: mac_vault.id().to_string(),
                vault_name: "shared".into(),
                inviter: mac.id().to_string(),
                inviter_name: "Work Mac".into(),
                frames: mac_vault.frames().map(Frame::encode).collect(),
                proofs: Vec::new(),
                base_pack: None,
                remote: Some(cfg_bg),
            };
            publish_welcome(&faulty_bg, &invite_bg, &welcome).await?;
            tx.send((mac_vault, mac, dev)).unwrap();
            Ok(())
        })
    });
    let joined = phone
        .accept_qr_invite(invite.encode().unwrap().to_string(), NOW + 2)
        .unwrap();
    worker.join().unwrap().unwrap();
    let (mut mac_vault, mac, phone_dev) = rx.recv().unwrap();

    // Mac writes a new item and pushes it to the remote store.
    let mut new_frames = Vec::new();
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
                new_frames.extend(made.iter().map(|f| (*f).clone()));
                Ok::<_, Error>(())
            },
        )
        .unwrap();
    crate::remote::run_async(async {
        let plan = plan_push(
            &mac_vault.id(),
            Outbox {
                frames: new_frames,
                ..Outbox::default()
            },
        )
        .unwrap();
        push(&faulty, &plan).await.unwrap();
        Ok(())
    })
    .unwrap();

    // Phone creates a local item so it also wants to push, then inject a PUT failure!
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

    // Finding #9: Pull succeeds, push fails with Network error, AND SyncAnchor
    // MUST still be persisted on disk with the pulled streams!
    let err = phone.sync_and_repack(None, NOW + 30).unwrap_err();
    assert!(matches!(err, MobileError::Network { .. }));
    let rem_info = phone.get_remote(None).unwrap().unwrap();
    assert!(
        rem_info.anchored_streams >= 2,
        "SyncAnchor must persist pulled streams even when push errors: {rem_info:?}"
    );
    faulty.heal();
    let clean_sync = phone.sync_and_repack(None, NOW + 35).unwrap();
    assert!(
        clean_sync.anomalies.is_empty(),
        "{:?}",
        clean_sync.anomalies
    );

    // Finding #11: Remove mobile device on Mac and push -> phone pulls removal
    // and MUST refuse `repack_for_autofill` even though `gen-<n>.pack` already exists!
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
            &mac_vault.id(),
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
    assert!(
        after_rm.repack.is_none(),
        "removed device must not renew ViewerKeyBundle during sync_and_repack"
    );
    assert!(matches!(
        phone.repack_for_autofill(Some(joined.id), NOW + 41),
        Err(MobileError::Forbidden { .. })
    ));
}

#[test]
fn self_rollback_preflight_blocks_outbox_signing_and_checkpointing() {
    fn copy_dir_all(src: &Path, dst: &Path) {
        std::fs::create_dir_all(dst).unwrap();
        for entry in std::fs::read_dir(src).unwrap() {
            let entry = entry.unwrap();
            let ty = entry.file_type().unwrap();
            let to = dst.join(entry.file_name());
            if ty.is_dir() {
                // Skip writer LOCK files when snapshotting an offline backup.
                copy_dir_all(&entry.path(), &to);
            } else if entry.file_name() != "LOCK" {
                std::fs::copy(entry.path(), to).unwrap();
            }
        }
    }

    let (_, cfg) = faulty_remote("mobile-self-rollback");
    let phone_dir = tempfile::tempdir().unwrap();
    let backup_dir = tempfile::tempdir().unwrap();

    let phone = test_session(phone_dir.path(), "iPhone");
    let created = phone.create_vault("personal".into()).unwrap();
    phone.set_remote(None, cfg).unwrap();

    let init_sync = phone.sync_and_repack(None, NOW).unwrap();
    let repack_init = init_sync.repack.unwrap();

    // Lock `phone` cleanly and take a filesystem backup snapshot of `phone_dir`.
    phone.lock();
    copy_dir_all(phone_dir.path(), backup_dir.path());

    // Unlock live `phone`, write a new item, and push it to the remote so the
    // remote moves ahead of `backup_dir`'s state with a real signed frame!
    let live_phone = crate::MobileSession::unlock_passphrase(
        phone_dir.path().display().to_string(),
        super::PASS.into(),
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
    live_phone.lock();

    // Now simulate the backup-restored phone (`backup_dir`): queue an AutoFill
    // outbox login BEFORE syncing against the ahead remote store!
    let backup_vault_dir = backup_dir.path().join("v").join(&created.vault.id);
    let bundle = ViewerKeyBundle::decode(&repack_init.bundle).unwrap();
    let viewer = PackViewer::open_dir(&backup_vault_dir, &bundle, NOW + 20).unwrap();
    let blocks = FsBlocks::open(&backup_vault_dir).unwrap();
    let kem = deadbolt_core::v2::KemPublic::from_bytes(*viewer.device_kem());
    let outbox_name = queue_save(
        &blocks,
        viewer.vault(),
        &kem,
        &OutboxMutation::SaveLogin {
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
        super::PASS.into(),
    )
    .unwrap();

    // Finding #10: `sync_and_repack` detects self-rollback BEFORE draining outbox or repacking!
    let rb_report = restored.sync_and_repack(None, NOW + 30).unwrap();
    assert_eq!(rb_report.drained_outbox, 0);
    assert!(rb_report.repack.is_none());
    assert!(
        rb_report
            .anomalies
            .iter()
            .any(|a| a.contains("moved on the store without it")),
        "expected self-rollback anomaly, got {:?}",
        rb_report.anomalies
    );
    // Outbox entry remains safely queued on disk without signing conflicting frames!
    assert_eq!(blocks.list_prefix("outbox/").unwrap(), vec![outbox_name]);
}
fn verifying_key_from_pkcs8(der: &[u8]) -> p256::ecdsa::VerifyingKey {
    use p256::pkcs8::DecodePrivateKey;
    *p256::ecdsa::SigningKey::from_pkcs8_der(der)
        .unwrap()
        .verifying_key()
}
#[test]
fn checkpoint_anti_withholding_gate_refuses_pack_when_prior_member_has_not_acked() {
    use deadbolt_core::v2::PackCommitment;

    let (faulty, cfg) = faulty_remote("mobile-anti-withholding");
    let mac = Author::new(DeviceKeys::from_seed(&[0x81; 32]), NOW * 1000);
    let root = RecoverySecret::from_bytes([0x82; 32]);
    let (mut mac_vault, _) = Vault::create(&root, &mac, "team", "Work Mac").unwrap();

    // Pair iPhone into `team` so `team` has 2 members (`mac` and `phone`) BEFORE
    // `mac` writes a checkpoint!
    let phone_dir = tempfile::tempdir().unwrap();
    let phone = test_session(phone_dir.path(), "Sam's iPhone");
    let invite = QrInvite::generate(
        mac_vault.id(),
        PairTransport::Remote {
            config: cfg.clone(),
        },
        NOW,
        INVITE_TTL_SECS,
    )
    .unwrap();
    let offer = PairOffer {
        v: INVITE_VERSION,
        vault: mac_vault.id().to_string(),
        vault_name: "team".into(),
        inviter: mac.id().to_string(),
        inviter_name: "Work Mac".into(),
        issued_unix: NOW,
        expires_unix: NOW + INVITE_TTL_SECS,
        member_frames: mac_vault
            .frames()
            .filter(|f| f.header().kind == deadbolt_core::v2::FrameKind::Member)
            .map(Frame::encode)
            .collect(),
    };
    crate::remote::run_async(publish_offer(&faulty, &invite, &offer)).unwrap();
    let faulty_bg = faulty.clone();
    let invite_bg = invite.clone();
    let cfg_bg = cfg.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        crate::remote::run_async(async move {
            let j = loop {
                if let Some(j) = fetch_join(&faulty_bg, &invite_bg).await? {
                    break j;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            };
            let (dev, label, kem, net, consent) = j.parse()?;
            mac_vault
                .transact(
                    |w| {
                        w.add(&mac, dev, kem, consent)?;
                        w.card(&mac, dev, net, &label)?;
                        Ok::<_, Error>(())
                    },
                    |_, _| Ok(()),
                )
                .unwrap();
            let all: Vec<Frame> = mac_vault.frames().cloned().collect();
            let plan = plan_push(
                &mac_vault.id(),
                Outbox {
                    frames: all,
                    ..Outbox::default()
                },
            )
            .unwrap();
            push(&faulty_bg, &plan).await.unwrap();
            let welcome = PairWelcome {
                v: INVITE_VERSION,
                vault: mac_vault.id().to_string(),
                vault_name: "team".into(),
                inviter: mac.id().to_string(),
                inviter_name: "Work Mac".into(),
                frames: mac_vault.frames().map(Frame::encode).collect(),
                proofs: Vec::new(),
                base_pack: None,
                remote: Some(cfg_bg),
            };
            publish_welcome(&faulty_bg, &invite_bg, &welcome).await?;
            tx.send((mac_vault, mac)).unwrap();
            Ok(())
        })
    });
    phone
        .accept_qr_invite(invite.encode().unwrap().to_string(), NOW + 2)
        .unwrap();
    worker.join().unwrap().unwrap();
    let (mut mac_vault, mac) = rx.recv().unwrap();
    // Initial sync establishes phone's anchor on the remote.
    assert!(
        phone
            .sync_and_repack(None, NOW + 5)
            .unwrap()
            .anomalies
            .is_empty()
    );

    // Now Mac writes a new item AND a Checkpoint, then store WITHHOLDS the item's
    // data frame while serving only the Checkpoint + Pack (before phone ever acked it!).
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

    // Push ONLY the checkpoint frame + pack to the store (withholding `item_frames[0]`)!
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

    // Finding #8: Phone MUST refuse to adopt the unacked checkpoint/pack behind
    // the missing frame and report the anomaly (`checkpoints == 0`)!
    let report = phone.sync_and_repack(None, NOW + 10).unwrap();
    assert_eq!(report.checkpoints, 0);
    assert!(
        !report.anomalies.is_empty(),
        "expected withholding/gap anomaly when store withholds data frame behind unacked checkpoint"
    );
}
#[test]
fn remote_sync_and_24_word_recovery_roundtrip() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let (_, cfg) = super::mem_remote("mobile-sync-recovery");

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
        .recover_vault(created.vault.id.clone(), created.recovery_kit, cfg)
        .unwrap();
    assert_eq!(recovered.name, "shared");
    assert_eq!(recovered.members, 1);

    let items_b = b
        .list_items(None, Vec::new(), None, Vec::new(), false, false)
        .unwrap();
    assert_eq!(items_b.len(), 1);
    assert_eq!(items_b[0].label, "OpenAI Prod");
}
