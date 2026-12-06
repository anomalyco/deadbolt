use deadbolt_core::v2::{DeviceKeys, FrameKind, RecoverySecret, sign_join_consent};
use deadbolt_core::{Author, Error, Field, FieldType, Vault};
use deadbolt_remote::ObjStore;

use super::{NOW, faulty_remote, mem_remote, test_session};
use crate::MobileError;
use crate::pair::{
    INVITE_TTL_SECS, INVITE_VERSION, PairOffer, PairTransport, PairWelcome, QrInvite, fetch_join,
    publish_offer, publish_welcome, set_post_verify_pause_ms_for_test,
};
use crate::remote::validate_lan_pair_url;

#[test]
fn qr_pairing_verifies_lineage_before_disk_persistence_and_admits_member() {
    let (store, cfg) = mem_remote("qr-pair-happy");
    let mac = Author::new(DeviceKeys::from_seed(&[0x31; 32]), NOW * 1000);
    let root = RecoverySecret::from_bytes([0x32; 32]);
    let (mut mac_vault, _) = Vault::create(&root, &mac, "team", "Work Mac").unwrap();
    mac_vault
        .transact(
            |w| {
                w.create_item(
                    &mac,
                    "login",
                    Some("Cloudflare".into()),
                    vec![
                        (
                            "username".into(),
                            Field::new(FieldType::Text, "ops@example.com"),
                        ),
                        (
                            "password".into(),
                            Field::new(FieldType::Secret, "cf-token-xyz"),
                        ),
                        (
                            "url".into(),
                            Field::new(FieldType::Url, "https://dash.cloudflare.com"),
                        ),
                    ],
                )
            },
            |_, _| Ok::<_, Error>(()),
        )
        .unwrap();

    let invite = QrInvite::generate(
        mac_vault.id(),
        PairTransport::Remote {
            config: cfg.clone(),
        },
        NOW,
        INVITE_TTL_SECS,
    )
    .unwrap();
    let qr_uri = invite.encode().unwrap().to_string();
    assert!(qr_uri.starts_with("dbjoin1:"));
    assert_eq!(invite.fingerprint().len(), 8);

    let member_frames: Vec<Vec<u8>> = mac_vault
        .frames()
        .filter(|f| f.header().kind == FrameKind::Member)
        .map(|f| f.encode())
        .collect();
    let offer = PairOffer {
        v: INVITE_VERSION,
        vault: mac_vault.id().to_string(),
        vault_name: "team".into(),
        inviter: mac.id().to_string(),
        inviter_name: "Work Mac".into(),
        issued_unix: NOW,
        expires_unix: NOW + INVITE_TTL_SECS,
        member_frames,
    };
    crate::remote::run_async(publish_offer(&store, &invite, &offer)).unwrap();

    let phone_dir = tempfile::tempdir().unwrap();
    let phone = test_session(phone_dir.path(), "Sam's iPhone");

    let preview = phone.inspect_qr_invite(qr_uri.clone(), NOW + 5).unwrap();
    assert_eq!(preview.vault_name, "team");
    assert_eq!(preview.inviter_name, "Work Mac");
    assert_eq!(preview.fingerprint, invite.fingerprint());
    assert!(!phone_dir.path().join("v").exists());

    assert!(matches!(
        phone.inspect_qr_invite(qr_uri.clone(), NOW + INVITE_TTL_SECS),
        Err(MobileError::Expired { .. })
    ));

    let store_bg = store.clone();
    let invite_bg = invite.clone();
    let cfg_bg = cfg.clone();
    let responder = std::thread::spawn(move || {
        crate::remote::run_async(async move {
            let join = loop {
                if let Some(j) = fetch_join(&store_bg, &invite_bg).await? {
                    break j;
                }
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            };
            let (dev_id, label, kem, net, consent) = join.parse()?;
            mac_vault
                .transact(
                    |w| {
                        w.add(&mac, dev_id, kem, consent)?;
                        w.card(&mac, dev_id, net, &label)?;
                        Ok::<_, Error>(())
                    },
                    |_, _| Ok(()),
                )
                .unwrap();

            let welcome = PairWelcome {
                v: INVITE_VERSION,
                vault: mac_vault.id().to_string(),
                vault_name: "team".into(),
                inviter: mac.id().to_string(),
                inviter_name: "Work Mac".into(),
                frames: mac_vault.frames().map(|f| f.encode()).collect(),
                proofs: Vec::new(),
                base_pack: None,
                remote: Some(cfg_bg),
            };
            publish_welcome(&store_bg, &invite_bg, &welcome).await
        })
    });

    let joined = phone.accept_qr_invite(qr_uri, NOW + 10).unwrap();
    responder.join().unwrap().unwrap();

    assert_eq!(joined.name, "team");
    assert_eq!(joined.members, 2);
    assert!(joined.is_member);
    assert!(joined.has_remote);
    assert_eq!(joined.generation, Some(1));

    crate::remote::run_async(async {
        assert!(
            store
                .get(&invite.offer_path(), None)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .get(&invite.join_path(), None)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .get(&invite.welcome_path(), None)
                .await
                .unwrap()
                .is_none()
        );
        Ok(())
    })
    .unwrap();
}

#[test]
fn lan_url_validator_rejects_metadata_mapped_ipv6_and_alternate_encodings() {
    for allowed in [
        "http://127.0.0.1:8080/",
        "http://192.168.1.42:54321/",
        "http://10.0.1.9:9000/",
        "http://172.16.10.2:4000/",
        "http://[::1]:8080/",
        "http://[fd12:3456:789a::1]:8080/",
    ] {
        assert!(
            validate_lan_pair_url(allowed).is_ok(),
            "expected {allowed} to be accepted"
        );
    }

    for rejected in [
        "http://169.254.169.254:80/",
        "http://169.254.1.10:8080/",
        "http://100.100.100.200:80/",
        "http://100.64.0.1:8080/",
        "http://[::ffff:169.254.169.254]:8080/",
        "http://[::ffff:127.0.0.1]:8080/",
        "http://[fe80::1]:8080/",
        "http://[fe80::1%25en0]:8080/",
        "http://0.0.0.0:8080/",
        "http://255.255.255.255:8080/",
        "http://224.0.0.1:8080/",
        "http://8.8.8.8:8080/",
        "http://[::]:8080/",
        "http://192.168.1.10/",
        "http://localhost:8080/",
        "http://2130706433:8080/",
        "http://0177.0.0.1:8080/",
        "http://0x7f.0.0.1:8080/",
        "http://user:pass@127.0.0.1:8080/",
        "http://127.0.0.1:8080/?foo=1",
        "http://127.0.0.1:8080/../etc",
    ] {
        assert!(
            validate_lan_pair_url(rejected).is_err(),
            "expected {rejected} to be rejected!"
        );
    }
}

#[test]
fn welcome_from_different_member_or_forged_inviter_is_rejected_and_cleaned_up() {
    let (store, cfg) = mem_remote("qr-pair-wrong-adder");
    let mac_a = Author::new(DeviceKeys::from_seed(&[0x41; 32]), NOW * 1000);
    let mac_b_keys = DeviceKeys::from_seed(&[0x42; 32]);
    let mac_b = Author::new(DeviceKeys::from_seed(&[0x42; 32]), NOW * 1000);
    let root = RecoverySecret::from_bytes([0x43; 32]);
    let (mut vault, _) = Vault::create(&root, &mac_a, "team", "Mac A").unwrap();
    let b_consent = sign_join_consent(&mac_b_keys, &vault.id(), &mac_a.id());
    vault
        .transact(
            |w| {
                w.add(&mac_a, mac_b.id(), mac_b_keys.kem_public(), b_consent)?;
                w.card(&mac_a, mac_b.id(), mac_b_keys.net_public(), "Mac B")?;
                Ok::<_, Error>(())
            },
            |_, _| Ok(()),
        )
        .unwrap();

    let invite = QrInvite::generate(
        vault.id(),
        PairTransport::Remote {
            config: cfg.clone(),
        },
        NOW,
        INVITE_TTL_SECS,
    )
    .unwrap();
    let offer = PairOffer {
        v: INVITE_VERSION,
        vault: vault.id().to_string(),
        vault_name: "team".into(),
        inviter: mac_a.id().to_string(),
        inviter_name: "Mac A".into(),
        issued_unix: NOW,
        expires_unix: NOW + 60,
        member_frames: vault
            .frames()
            .filter(|f| f.header().kind == FrameKind::Member)
            .map(|f| f.encode())
            .collect(),
    };
    crate::remote::run_async(publish_offer(&store, &invite, &offer)).unwrap();

    let phone_dir = tempfile::tempdir().unwrap();
    let phone = test_session(phone_dir.path(), "iPhone");
    let uri = invite.encode().unwrap().to_string();

    let store_bg = store.clone();
    let invite_bg = invite.clone();
    let responder = std::thread::spawn(move || {
        crate::remote::run_async(async move {
            let join = loop {
                if let Some(j) = fetch_join(&store_bg, &invite_bg).await? {
                    break j;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            };
            let (dev_id, label, kem, net, consent) = join.parse()?;
            vault
                .transact(
                    |w| {
                        w.add(&mac_a, dev_id, kem, consent)?;
                        w.card(&mac_a, dev_id, net, &label)?;
                        Ok::<_, Error>(())
                    },
                    |_, _| Ok(()),
                )
                .unwrap();
            let bad_welcome = PairWelcome {
                v: INVITE_VERSION,
                vault: vault.id().to_string(),
                vault_name: "team".into(),
                inviter: mac_b.id().to_string(),
                inviter_name: "Mac B".into(),
                frames: vault.frames().map(|f| f.encode()).collect(),
                proofs: Vec::new(),
                base_pack: None,
                remote: Some(cfg),
            };
            publish_welcome(&store_bg, &invite_bg, &bad_welcome).await
        })
    });

    let err = phone.accept_qr_invite(uri, NOW + 2).unwrap_err();
    responder.join().unwrap().unwrap();
    assert!(matches!(err, MobileError::Forbidden { .. }));
    assert!(phone.list_vaults().unwrap().is_empty());
    assert!(!phone_dir.path().join("v").exists());
    crate::remote::run_async(async {
        assert!(
            store
                .get(&invite.join_path(), None)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .get(&invite.welcome_path(), None)
                .await
                .unwrap()
                .is_none()
        );
        Ok(())
    })
    .unwrap();
}

#[test]
fn ambiguous_join_put_cleans_up_while_already_exists_preserves_burned_object_and_deadline_blocks_late_save()
 {
    let (faulty, cfg) = faulty_remote("qr-pair-pre-put-and-deadline");
    let mac = Author::new(DeviceKeys::from_seed(&[0x47; 32]), NOW * 1000);
    let root = RecoverySecret::from_bytes([0x48; 32]);
    let (mut vault, _) = Vault::create(&root, &mac, "team", "Work Mac").unwrap();
    struct ResetPause(deadbolt_core::VaultId);
    impl Drop for ResetPause {
        fn drop(&mut self) {
            set_post_verify_pause_ms_for_test(self.0, 0);
        }
    }
    let _reset = ResetPause(vault.id());

    // 1. R2 Finding #8: Store persists `.j` on PUT and drops the HTTP response ->
    //    `accept_qr_invite` enters cleanup guard BEFORE PUT and removes stranded `.j`!
    let invite1 = QrInvite::generate(
        vault.id(),
        PairTransport::Remote {
            config: cfg.clone(),
        },
        NOW,
        60,
    )
    .unwrap();
    let offer1 = PairOffer {
        v: INVITE_VERSION,
        vault: vault.id().to_string(),
        vault_name: "team".into(),
        inviter: mac.id().to_string(),
        inviter_name: "Work Mac".into(),
        issued_unix: NOW,
        expires_unix: NOW + 60,
        member_frames: vault
            .frames()
            .filter(|f| f.header().kind == FrameKind::Member)
            .map(|f| f.encode())
            .collect(),
    };
    crate::remote::run_async(publish_offer(&faulty, &invite1, &offer1)).unwrap();
    faulty.lose_put_responses(1);

    let phone_dir = tempfile::tempdir().unwrap();
    let phone = test_session(phone_dir.path(), "iPhone");
    let err_drop = phone
        .accept_qr_invite(invite1.encode().unwrap().to_string(), NOW + 1)
        .unwrap_err();
    assert!(matches!(err_drop, MobileError::Network { .. }));
    faulty.heal();
    crate::remote::run_async(async {
        assert!(
            faulty
                .get(&invite1.join_path(), None)
                .await
                .unwrap()
                .is_none(),
            "ambiguous join PUT failure must clean up stranded .j object!"
        );
        Ok(())
    })
    .unwrap();

    // 2. R2 Finding #8 subtlety: Explicit `AlreadyExists` on `.j` MUST NOT delete `.j` or `.o`!
    let invite2 = QrInvite::generate(
        vault.id(),
        PairTransport::Remote {
            config: cfg.clone(),
        },
        NOW,
        60,
    )
    .unwrap();
    crate::remote::run_async(async {
        publish_offer(&faulty, &invite2, &offer1).await.unwrap();
        faulty
            .put(&invite2.join_path(), b"other-joiner-payload", true)
            .await
            .unwrap();
        Ok(())
    })
    .unwrap();
    let err_exists = phone
        .accept_qr_invite(invite2.encode().unwrap().to_string(), NOW + 1)
        .unwrap_err();
    assert!(matches!(err_exists, MobileError::Conflict { .. }));
    crate::remote::run_async(async {
        assert_eq!(
            faulty
                .get(&invite2.join_path(), None)
                .await
                .unwrap()
                .as_deref(),
            Some(b"other-joiner-payload".as_slice()),
            "AlreadyExists must NOT delete another attempt's .j object!"
        );
        assert!(
            faulty
                .get(&invite2.offer_path(), None)
                .await
                .unwrap()
                .is_some()
        );
        Ok(())
    })
    .unwrap();

    // 3. R2 Finding #7: Deadline / expiry crossed AFTER welcome GET + verification and
    //    IMMEDIATELY BEFORE mobile's first persistent write -> returns `Expired`, writes nothing!
    let invite3 = QrInvite::generate(
        vault.id(),
        PairTransport::Remote {
            config: cfg.clone(),
        },
        NOW,
        1,
    )
    .unwrap();
    let offer3 = PairOffer {
        expires_unix: NOW + 1,
        ..offer1
    };
    crate::remote::run_async(publish_offer(&faulty, &invite3, &offer3)).unwrap();
    set_post_verify_pause_ms_for_test(vault.id(), 1_200);

    let faulty_bg = faulty.clone();
    let invite3_bg = invite3.clone();
    let responder = std::thread::spawn(move || {
        crate::remote::run_async(async move {
            let join = loop {
                if let Some(j) = fetch_join(&faulty_bg, &invite3_bg).await? {
                    break j;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            };
            let (dev_id, label, kem, net, consent) = join.parse()?;
            vault
                .transact(
                    |w| {
                        w.add(&mac, dev_id, kem, consent)?;
                        w.card(&mac, dev_id, net, &label)?;
                        Ok::<_, Error>(())
                    },
                    |_, _| Ok(()),
                )
                .unwrap();
            let welcome = PairWelcome {
                v: INVITE_VERSION,
                vault: vault.id().to_string(),
                vault_name: "team".into(),
                inviter: mac.id().to_string(),
                inviter_name: "Work Mac".into(),
                frames: vault.frames().map(|f| f.encode()).collect(),
                proofs: Vec::new(),
                base_pack: None,
                remote: Some(cfg),
            };
            publish_welcome(&faulty_bg, &invite3_bg, &welcome).await
        })
    });

    let err_late = phone
        .accept_qr_invite(invite3.encode().unwrap().to_string(), NOW)
        .unwrap_err();
    responder.join().unwrap().unwrap();
    assert!(
        matches!(err_late, MobileError::Expired { .. }),
        "expected Expired when deadline passes right before persistent write, got {err_late:?}"
    );
    assert!(phone.list_vaults().unwrap().is_empty());
    assert!(!phone_dir.path().join("v").exists());
    crate::remote::run_async(async {
        assert!(
            faulty
                .get(&invite3.join_path(), None)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            faulty
                .get(&invite3.welcome_path(), None)
                .await
                .unwrap()
                .is_none()
        );
        Ok(())
    })
    .unwrap();
}

#[test]
fn qr_pairing_cleans_up_join_object_on_lock_cancellation_and_outer_budget_expiry() {
    use deadbolt_remote::Call;
    use std::time::{Duration, Instant};

    struct ResetPairBudget;
    impl Drop for ResetPairBudget {
        fn drop(&mut self) {
            crate::session::set_pair_pass_budget_ms_for_test(60_000);
        }
    }
    let _reset = ResetPairBudget;

    let mac = Author::new(DeviceKeys::from_seed(&[0x91; 32]), NOW * 1000);
    let root = RecoverySecret::from_bytes([0x92; 32]);
    let (vault, _) = Vault::create(&root, &mac, "team", "Work Mac").unwrap();

    // (a) `lock()` cancels `accept_qr_invite` AFTER the store accepted `.j`:
    // `lock()` completes in `< 1s` and `.j` is deleted from the remote store.
    let (store1, cfg1) = faulty_remote("qr-pair-lock-cleanup");
    let invite1 = QrInvite::generate(
        vault.id(),
        PairTransport::Remote { config: cfg1 },
        NOW,
        INVITE_TTL_SECS,
    )
    .unwrap();
    let make_offer = |expires_unix: u64| PairOffer {
        v: INVITE_VERSION,
        vault: vault.id().to_string(),
        vault_name: "team".into(),
        inviter: mac.id().to_string(),
        inviter_name: "Work Mac".into(),
        issued_unix: NOW,
        expires_unix,
        member_frames: vault
            .frames()
            .filter(|f| f.header().kind == FrameKind::Member)
            .map(|f| f.encode())
            .collect(),
    };
    let offer1 = make_offer(invite1.expires_unix);
    crate::remote::run_async(publish_offer(&store1, &invite1, &offer1)).unwrap();

    let dir1 = tempfile::tempdir().unwrap();
    let phone1 = test_session(dir1.path(), "Phone 1");
    let p1_bg = phone1.clone();
    let qr1 = invite1.encode().unwrap().to_string();
    let join_thread = std::thread::spawn(move || p1_bg.accept_qr_invite(qr1, NOW));

    // Wait until `.j` has been accepted by `store1` while phone1 awaits `.w`.
    crate::remote::run_async(async {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if store1
                .get(&invite1.join_path(), None)
                .await
                .unwrap()
                .is_some()
            {
                break;
            }
            assert!(Instant::now() < deadline, "timed out waiting for .j PUT");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Ok(())
    })
    .unwrap();

    let lock_start = Instant::now();
    phone1.lock();
    assert!(lock_start.elapsed() < Duration::from_secs(1));
    let err1 = join_thread.join().unwrap().unwrap_err();
    assert!(matches!(err1, MobileError::Locked), "got {err1:?}");
    crate::remote::run_async(async {
        assert!(
            store1
                .get(&invite1.join_path(), None)
                .await
                .unwrap()
                .is_none(),
            "stranded `.j` must be deleted when `lock()` cancels `accept_qr_invite`"
        );
        Ok(())
    })
    .unwrap();

    // (b) Outer pass budget (`pair_pass_budget`) expires AFTER `.j` was accepted:
    // returns `MobileError::Network` and still deletes `.j`.
    crate::session::set_pair_pass_budget_ms_for_test(180);
    let (store2, cfg2) = faulty_remote("qr-pair-budget-cleanup");
    let invite2 = QrInvite::generate(
        vault.id(),
        PairTransport::Remote { config: cfg2 },
        NOW,
        INVITE_TTL_SECS,
    )
    .unwrap();
    let offer2 = make_offer(invite2.expires_unix);
    crate::remote::run_async(publish_offer(&store2, &invite2, &offer2)).unwrap();

    let dir2 = tempfile::tempdir().unwrap();
    let phone2 = test_session(dir2.path(), "Phone 2");
    let err2 = phone2
        .accept_qr_invite(invite2.encode().unwrap().to_string(), NOW)
        .unwrap_err();
    assert!(
        matches!(err2, MobileError::Network { .. }),
        "expected Network timeout from outer pair budget, got {err2:?}"
    );
    let join_name2 = invite2.join_path();
    let calls2 = store2.calls();
    assert!(
        calls2
            .iter()
            .any(|c| matches!(c, Call::Put { name, create_only: true } if *name == join_name2)),
        "phone2 must have PUT .j before outer budget expired: {calls2:?}"
    );
    crate::remote::run_async(async {
        assert!(
            store2.get(&join_name2, None).await.unwrap().is_none(),
            "stranded `.j` must be deleted when outer pair budget expires"
        );
        Ok(())
    })
    .unwrap();

    // (c) Explicit `AlreadyExists` on `.j` must NEVER delete the legitimate joiner's `.j`.
    crate::session::set_pair_pass_budget_ms_for_test(60_000);
    let (store3, cfg3) = faulty_remote("qr-pair-already-exists-preserved");
    let invite3 = QrInvite::generate(
        vault.id(),
        PairTransport::Remote { config: cfg3 },
        NOW,
        INVITE_TTL_SECS,
    )
    .unwrap();
    crate::remote::run_async(async {
        publish_offer(&store3, &invite3, &make_offer(invite3.expires_unix)).await?;
        store3
            .put(&invite3.join_path(), b"first-joiner-j", true)
            .await
            .unwrap();
        Ok(())
    })
    .unwrap();

    let dir3 = tempfile::tempdir().unwrap();
    let phone3 = test_session(dir3.path(), "Phone 3");
    let err3 = phone3
        .accept_qr_invite(invite3.encode().unwrap().to_string(), NOW)
        .unwrap_err();
    assert!(matches!(err3, MobileError::Conflict { .. }), "got {err3:?}");
    crate::remote::run_async(async {
        assert_eq!(
            store3
                .get(&invite3.join_path(), None)
                .await
                .unwrap()
                .as_deref(),
            Some(b"first-joiner-j".as_slice()),
            "AlreadyExists must never delete another joiner's `.j`"
        );
        Ok(())
    })
    .unwrap();
}
