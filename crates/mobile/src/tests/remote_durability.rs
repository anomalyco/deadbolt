use std::time::{Duration, Instant};

use deadbolt_core::v2::{DeviceKeys, FrameKind, LogKind, RecoverySecret};
use deadbolt_core::{Author, Error, Field, FieldType, Vault, VaultId};
use deadbolt_remote::{ObjStore, Outbox, RemotePath, plan_push, push};

use super::{NOW, PASS, faulty_remote, field, mem_remote, slow_remote, test_session};
use crate::pair::{
    INVITE_TTL_SECS, INVITE_VERSION, PairOffer, PairTransport, PairWelcome, QrInvite, fetch_join,
    publish_offer, publish_welcome,
};
use crate::{MobileError, MobileRemoteConfig, MobileSession};

fn pair_phone_with_mac(
    store: &(impl ObjStore + Sync),
    cfg: &MobileRemoteConfig,
    mac: &Author,
    mac_vault: &mut Vault,
    phone: &MobileSession,
) {
    let invite = QrInvite::generate(
        mac_vault.id(),
        PairTransport::Remote {
            config: cfg.clone(),
        },
        NOW,
        INVITE_TTL_SECS,
    )
    .unwrap();
    let qr = invite.encode().unwrap().to_string();
    let offer = PairOffer {
        v: INVITE_VERSION,
        vault: mac_vault.id().to_string(),
        vault_name: mac_vault.name().to_owned(),
        inviter: mac.id().to_string(),
        inviter_name: "Work Mac".into(),
        issued_unix: NOW,
        expires_unix: invite.expires_unix,
        member_frames: mac_vault
            .frames()
            .filter(|f| f.header().kind == FrameKind::Member)
            .map(|f| f.encode())
            .collect(),
    };
    crate::remote::run_async(publish_offer(store, &invite, &offer)).unwrap();

    std::thread::scope(|s| {
        let h = s.spawn(|| {
            crate::remote::run_async(async {
                let join = loop {
                    if let Some(j) = fetch_join(store, &invite).await? {
                        break j;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                };
                let (dev_id, label, kem, net, consent) = join.parse()?;
                mac_vault
                    .transact(
                        |w| {
                            w.add(mac, dev_id, kem, consent)?;
                            w.card(mac, dev_id, net, &label)?;
                            Ok::<_, Error>(())
                        },
                        |_, _| Ok(()),
                    )
                    .unwrap();
                let welcome = PairWelcome {
                    v: INVITE_VERSION,
                    vault: mac_vault.id().to_string(),
                    vault_name: mac_vault.name().to_owned(),
                    inviter: mac.id().to_string(),
                    inviter_name: "Work Mac".into(),
                    frames: mac_vault.frames().map(|f| f.encode()).collect(),
                    proofs: Vec::new(),
                    base_pack: None,
                    remote: Some(cfg.clone()),
                };
                publish_welcome(store, &invite, &welcome).await
            })
        });
        phone.accept_qr_invite(qr, NOW).unwrap();
        h.join().unwrap().unwrap();
    });

    let baseline: Vec<_> = mac_vault.frames().cloned().collect();
    crate::remote::run_async(async {
        let plan = plan_push(
            &mac_vault.id(),
            Outbox {
                frames: baseline,
                ..Outbox::default()
            },
        )
        .unwrap();
        push(store, &plan).await.unwrap();
        Ok(())
    })
    .unwrap();
}

#[test]
fn concurrent_same_vault_syncs_serialize_cleanly_over_delayed_remote() {
    let (fast_store, fast_cfg) = faulty_remote("sync-concurrent-seed");
    let mac = Author::new(DeviceKeys::from_seed(&[0xb1; 32]), NOW * 1000);
    let root = RecoverySecret::from_bytes([0xb2; 32]);
    let (mut mac_vault, _) = Vault::create(&root, &mac, "shared", "Work Mac").unwrap();

    let phone_dir = tempfile::tempdir().unwrap();
    let phone = test_session(phone_dir.path(), "iPhone");
    pair_phone_with_mac(&fast_store, &fast_cfg, &mac, &mut mac_vault, &phone);

    let slow_url = crate::remote::register_slow_store(
        "sync-concurrent-slow",
        fast_store.clone(),
        Duration::from_millis(80),
    );
    let slow_cfg = MobileRemoteConfig::Webdav {
        url: slow_url,
        username: None,
        password: None,
    };
    phone.set_remote(None, slow_cfg).unwrap();

    let mut mac_new = Vec::new();
    mac_vault
        .transact(
            |w| {
                w.create_item(
                    &mac,
                    "login",
                    Some("Mac Login".into()),
                    vec![
                        (
                            "username".into(),
                            Field::new(FieldType::Text, "mac@example.com"),
                        ),
                        (
                            "password".into(),
                            Field::new(FieldType::Secret, "mac-pw-123!"),
                        ),
                    ],
                )
            },
            |_, made| {
                mac_new.extend(made.iter().map(|f| (*f).clone()));
                Ok::<_, Error>(())
            },
        )
        .unwrap();
    crate::remote::run_async(async {
        let plan = plan_push(
            &mac_vault.id(),
            Outbox {
                frames: mac_new,
                ..Outbox::default()
            },
        )
        .unwrap();
        push(&fast_store, &plan).await.unwrap();
        Ok(())
    })
    .unwrap();

    phone
        .create_item(
            None,
            "login".into(),
            Some("Phone Login".into()),
            vec![
                field("username", "phone@example.com"),
                field("password", "phone-pw-456!"),
            ],
            false,
            Vec::new(),
        )
        .unwrap();

    let p1 = phone.clone();
    let p2 = phone.clone();
    let t1 = std::thread::spawn(move || p1.sync_and_repack(None, NOW + 10));
    std::thread::sleep(Duration::from_millis(25));
    let t2 = std::thread::spawn(move || p2.sync_and_repack(None, NOW + 20));

    let r1 = t1.join().unwrap().unwrap();
    let r2 = t2.join().unwrap().unwrap();
    assert!(r1.anomalies.is_empty(), "r1 anomalies: {:?}", r1.anomalies);
    assert!(r2.anomalies.is_empty(), "r2 anomalies: {:?}", r2.anomalies);
    assert_eq!(r1.pulled + r2.pulled, 1);

    let info = phone.get_remote(None).unwrap().unwrap();
    assert_eq!(info.last_sync, Some(NOW + 20));
    assert!(info.anchored_streams >= 3);

    phone.set_remote(None, fast_cfg).unwrap();
    let r3 = phone.sync_and_repack(None, NOW + 30).unwrap();
    assert!(r3.anomalies.is_empty(), "r3 anomalies: {:?}", r3.anomalies);
}

#[test]
fn remove_remote_and_set_remote_cancel_in_flight_sync_without_overwriting_destination() {
    // (b) `remove_remote()` during in-flight slow sync
    let (_slow_store_a, slow_cfg_a) = slow_remote("sync-cancel-remove", Duration::from_millis(350));
    let dir1 = tempfile::tempdir().unwrap();
    let phone1 = test_session(dir1.path(), "iPhone 1");
    phone1.create_vault("work".into()).unwrap();
    phone1.set_remote(None, slow_cfg_a).unwrap();

    let p1_bg = phone1.clone();
    let sync1 = std::thread::spawn(move || p1_bg.sync_and_repack(None, NOW + 10));
    std::thread::sleep(Duration::from_millis(50));

    let rm_start = Instant::now();
    phone1.remove_remote(None).unwrap();
    assert!(
        rm_start.elapsed() < Duration::from_millis(200),
        "remove_remote must not block on in-flight HTTP"
    );
    let err1 = sync1.join().unwrap().unwrap_err();
    assert!(
        matches!(err1, MobileError::Conflict { .. }),
        "in-flight sync must abort with Conflict when remote is removed, got {err1:?}"
    );
    assert!(
        phone1.get_remote(None).unwrap().is_none(),
        "cancelled sync must never restore a removed remote"
    );

    // (c) `set_remote()` switching destination during in-flight slow sync
    let (_slow_store_old, slow_cfg_old) =
        slow_remote("sync-cancel-switch-old", Duration::from_millis(350));
    let (store_new, cfg_new) = mem_remote("sync-cancel-switch-new");
    let dir2 = tempfile::tempdir().unwrap();
    let phone2 = test_session(dir2.path(), "iPhone 2");
    let created2 = phone2.create_vault("personal".into()).unwrap();
    phone2
        .create_item(
            None,
            "login".into(),
            Some("Switch Dest".into()),
            vec![
                field("username", "u@example.com"),
                field("password", "pw-switch-789!"),
            ],
            false,
            Vec::new(),
        )
        .unwrap();
    phone2.set_remote(None, slow_cfg_old).unwrap();

    let p2_bg = phone2.clone();
    let sync2 = std::thread::spawn(move || p2_bg.sync_and_repack(None, NOW + 15));
    std::thread::sleep(Duration::from_millis(50));

    let switched = phone2.set_remote(None, cfg_new.clone()).unwrap();
    let MobileRemoteConfig::Webdav {
        url: ref new_url, ..
    } = cfg_new
    else {
        unreachable!();
    };
    assert_eq!(&switched.url, new_url);

    let err2 = sync2.join().unwrap().unwrap_err();
    assert!(
        matches!(err2, MobileError::Conflict { .. }),
        "in-flight sync must abort with Conflict when destination switches, got {err2:?}"
    );

    let info_after = phone2.get_remote(None).unwrap().unwrap();
    assert_eq!(&info_after.url, new_url);
    assert_eq!(info_after.last_sync, None);
    assert_eq!(info_after.anchored_streams, 0);

    let report_new = phone2.sync_and_repack(None, NOW + 25).unwrap();
    assert!(report_new.pushed > 0);
    assert!(report_new.anomalies.is_empty());
    let vid2 = VaultId::from_hex(&created2.vault.id).unwrap();
    crate::remote::run_async(async {
        let listed = store_new
            .list(
                &deadbolt_remote::path::area_prefix(&vid2, deadbolt_remote::Area::Data),
                None,
            )
            .await
            .unwrap();
        assert!(!listed.is_empty());
        Ok(())
    })
    .unwrap();
}

#[test]
fn pulled_frames_persist_sync_anchor_on_save_removed_error_and_immediate_post_pull_lock() {
    // (a) `save_removed` fails inside `apply_fetched` AFTER `store.append` committed pulled frames:
    // `SyncAnchor` must STILL record those durably committed frames!
    let (store1, cfg1) = faulty_remote("sync-save-removed-anchor");
    let mac = Author::new(DeviceKeys::from_seed(&[0xc1; 32]), NOW * 1000);
    let temp_dev = Author::new(DeviceKeys::from_seed(&[0xc2; 32]), NOW * 1000 + 1);
    let root = RecoverySecret::from_bytes([0xc3; 32]);
    let (mut mac_vault, _) = Vault::create(&root, &mac, "ops", "Work Mac").unwrap();

    let dir1 = tempfile::tempdir().unwrap();
    let phone1 = test_session(dir1.path(), "Phone 1");
    pair_phone_with_mac(&store1, &cfg1, &mac, &mut mac_vault, &phone1);
    phone1.sync_and_repack(None, NOW + 1).unwrap();

    let consent = temp_dev.join_consent(&mac_vault.id(), &mac.id());
    let mut delta_frames = Vec::new();
    mac_vault
        .transact(
            |w| {
                w.add(&mac, temp_dev.id(), temp_dev.keys().kem_public(), consent)?;
                w.remove(&mac, temp_dev.id())?;
                w.create_item(
                    &mac,
                    "login",
                    Some("Post Removal".into()),
                    vec![
                        (
                            "username".into(),
                            Field::new(FieldType::Text, "ops@example.com"),
                        ),
                        (
                            "password".into(),
                            Field::new(FieldType::Secret, "ops-pw-999!"),
                        ),
                    ],
                )
            },
            |_, made| {
                delta_frames.extend(made.iter().map(|f| (*f).clone()));
                Ok::<_, Error>(())
            },
        )
        .unwrap();
    let newest_data = delta_frames
        .iter()
        .rfind(|f| f.header().kind.log_kind() == LogKind::Data)
        .unwrap()
        .clone();
    crate::remote::run_async(async {
        let plan = plan_push(
            &mac_vault.id(),
            Outbox {
                frames: delta_frames,
                ..Outbox::default()
            },
        )
        .unwrap();
        push(&store1, &plan).await.unwrap();
        Ok(())
    })
    .unwrap();

    phone1.set_fail_meta_substr_for_test(Some("/removed"));
    let err_removed = phone1.sync_and_repack(None, NOW + 10).unwrap_err();
    phone1.set_fail_meta_substr_for_test(None);
    assert!(
        err_removed
            .to_string()
            .contains("simulated meta_set failure"),
        "expected save_removed error, got {err_removed:?}"
    );

    let newest_path = RemotePath::frame(
        mac_vault.id(),
        newest_data.header().kind,
        newest_data.header().author,
        newest_data.header().seq,
    )
    .to_name();
    crate::remote::run_async(async {
        store1.delete(&newest_path).await.unwrap();
        Ok(())
    })
    .unwrap();
    let after_wipe1 = phone1.sync_and_repack(None, NOW + 20).unwrap();
    assert!(
        !after_wipe1.anomalies.is_empty(),
        "expected regression anomaly proving SyncAnchor persisted on save_removed failure"
    );

    // (b) `lock()` fires IMMEDIATELY after pull ingestion releases the session mutex:
    // accepted `SyncAnchor` progress must ALREADY be durably persisted on disk!
    let (store2, cfg2) = faulty_remote("sync-post-pull-lock-anchor");
    let mac2 = Author::new(DeviceKeys::from_seed(&[0xd1; 32]), NOW * 1000);
    let root2 = RecoverySecret::from_bytes([0xd2; 32]);
    let (mut mac_vault2, _) = Vault::create(&root2, &mac2, "eng", "Work Mac 2").unwrap();

    let dir2 = tempfile::tempdir().unwrap();
    let dir2_path = dir2.path().display().to_string();
    let phone2 = test_session(dir2.path(), "Phone 2");
    pair_phone_with_mac(&store2, &cfg2, &mac2, &mut mac_vault2, &phone2);

    let mut mac2_frames = Vec::new();
    mac_vault2
        .transact(
            |w| {
                w.create_item(
                    &mac2,
                    "login",
                    Some("Anchored Before Lock".into()),
                    vec![
                        (
                            "username".into(),
                            Field::new(FieldType::Text, "eng@example.com"),
                        ),
                        (
                            "password".into(),
                            Field::new(FieldType::Secret, "eng-pw-111!"),
                        ),
                    ],
                )
            },
            |_, made| {
                mac2_frames.extend(made.iter().map(|f| (*f).clone()));
                Ok::<_, Error>(())
            },
        )
        .unwrap();
    let pulled_frame = mac2_frames[0].clone();
    crate::remote::run_async(async {
        let plan = plan_push(
            &mac_vault2.id(),
            Outbox {
                frames: mac2_frames,
                ..Outbox::default()
            },
        )
        .unwrap();
        push(&store2, &plan).await.unwrap();
        Ok(())
    })
    .unwrap();

    struct ResetHook(deadbolt_core::VaultId);
    impl Drop for ResetHook {
        fn drop(&mut self) {
            crate::remote::sync::set_post_pull_hook_for_test(self.0, None);
        }
    }
    let _reset = ResetHook(mac_vault2.id());
    let p2_lock = phone2.clone();
    crate::remote::sync::set_post_pull_hook_for_test(
        mac_vault2.id(),
        Some(Box::new(move || {
            p2_lock.lock();
        })),
    );
    let err_locked = phone2.sync_and_repack(None, NOW + 15).unwrap_err();
    assert!(
        matches!(err_locked, MobileError::Locked),
        "got {err_locked:?}"
    );

    let pulled_path = RemotePath::frame(
        mac_vault2.id(),
        pulled_frame.header().kind,
        pulled_frame.header().author,
        pulled_frame.header().seq,
    )
    .to_name();
    crate::remote::run_async(async {
        store2.delete(&pulled_path).await.unwrap();
        Ok(())
    })
    .unwrap();

    let reopened2 = MobileSession::unlock_passphrase(dir2_path, PASS.into()).unwrap();
    let after_wipe2 = reopened2.sync_and_repack(None, NOW + 25).unwrap();
    assert!(
        !after_wipe2.anomalies.is_empty(),
        "expected regression anomaly proving SyncAnchor was saved before releasing mutex on pull"
    );
}
