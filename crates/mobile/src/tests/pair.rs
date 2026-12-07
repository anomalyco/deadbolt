use deadbolt_core::v2::{DeviceKeys, RecoverySecret, sign_join_consent};
use deadbolt_core::{Author, Error, Field, FieldType, Vault, VaultId};
use deadbolt_remote::ObjStore;

use super::{NOW, faulty_remote, mem_remote, test_session};
use crate::MobileError;
use crate::pair::{
    INVITE_TTL_SECS, INVITE_VERSION, PairOffer, PairTransport, PairWelcome, QrInvite, VaultOffer,
    VaultWelcome, fetch_join, publish_offer, publish_welcome, set_post_verify_pause_ms_for_test,
};
use crate::remote::validate_lan_pair_url;

#[test]
fn qr_pairing_verifies_lineage_before_disk_persistence_and_admits_member() {
    let (store, cfg) = mem_remote("qr-pair-happy");
    let mac = Author::new(DeviceKeys::from_seed(&[0x31; 32]), NOW * 1000);
    let root = RecoverySecret::from_bytes([0x32; 32]);
    let (mut mac_vault, _) = Vault::create(&root, &mac, "team", "Work Mac").unwrap();
    let vid_str = mac_vault.id().to_string();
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

    let offer = PairOffer {
        v: INVITE_VERSION,
        inviter: mac.id().to_string(),
        inviter_name: "Work Mac".into(),
        issued_unix: NOW,
        expires_unix: NOW + INVITE_TTL_SECS,
        vaults: vec![VaultOffer::from_vault(&mac_vault, true)],
    };
    crate::remote::run_async(publish_offer(&store, &invite, &offer)).unwrap();

    let phone_dir = tempfile::tempdir().unwrap();
    let phone = test_session(phone_dir.path(), "Sam's iPhone");

    let preview = phone.inspect_qr_invite(qr_uri.clone(), NOW + 5).unwrap();
    assert_eq!(preview.vaults.len(), 1);
    assert_eq!(preview.vaults[0].name, "team");
    assert_eq!(preview.vaults[0].vault_id, vid_str);
    assert!(!preview.vaults[0].already_joined);
    assert!(preview.vaults[0].has_remote);
    assert_eq!(preview.inviter_name, "Work Mac");
    assert_eq!(preview.fingerprint, invite.fingerprint());
    assert_eq!(preview.transport, "Remote");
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
            let parsed = join.parse()?;
            let (_, consent) = parsed.vault_consents.into_iter().next().unwrap();
            mac_vault
                .transact(
                    |w| {
                        w.add(&mac, parsed.device_id, parsed.kem_pub, consent)?;
                        w.card(&mac, parsed.device_id, parsed.net_pub, &parsed.device_name)?;
                        Ok::<_, Error>(())
                    },
                    |_, _| Ok(()),
                )
                .unwrap();

            let welcome = PairWelcome {
                v: INVITE_VERSION,
                inviter: mac.id().to_string(),
                inviter_name: "Work Mac".into(),
                vaults: vec![VaultWelcome::from_vault(&mac_vault, None, Some(cfg_bg))],
            };
            publish_welcome(&store_bg, &invite_bg, &welcome).await
        })
    });

    let joined_list = phone
        .accept_qr_invite(qr_uri, vec![vid_str], NOW + 10)
        .unwrap();
    responder.join().unwrap().unwrap();
    assert_eq!(joined_list.len(), 1);
    let joined = &joined_list[0];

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
fn multi_vault_qr_pairing_supports_subset_selection_mixed_remotes_and_all_or_nothing_verification()
{
    let (mailbox_store, mailbox_cfg) = mem_remote("qr-multi-mailbox");
    let (_sync_store, sync_cfg) = mem_remote("qr-multi-sync-r2");
    let mac = Author::new(DeviceKeys::from_seed(&[0x51; 32]), NOW * 1000);
    let mac_id = mac.id();

    let (mut v_personal, _) = Vault::create(
        &RecoverySecret::from_bytes([0x52; 32]),
        &mac,
        "personal",
        "Work Mac",
    )
    .unwrap();
    let (mut v_work, _) = Vault::create(
        &RecoverySecret::from_bytes([0x53; 32]),
        &mac,
        "work",
        "Work Mac",
    )
    .unwrap();
    let (v_infra, _) = Vault::create(
        &RecoverySecret::from_bytes([0x54; 32]),
        &mac,
        "infra",
        "Work Mac",
    )
    .unwrap();

    for (v, title, user) in [
        (&mut v_personal, "Bank", "sam"),
        (&mut v_work, "GitHub", "ops"),
    ] {
        v.transact(
            |w| {
                w.create_item(
                    &mac,
                    "login",
                    Some(title.into()),
                    vec![
                        ("username".into(), Field::new(FieldType::Text, user)),
                        (
                            "password".into(),
                            Field::new(FieldType::Secret, "pw-strong-123"),
                        ),
                    ],
                )
            },
            |_, _| Ok::<_, Error>(()),
        )
        .unwrap();
    }

    let id_personal = v_personal.id().to_string();
    let id_work = v_work.id().to_string();

    let invite = QrInvite::generate(
        v_personal.id(),
        PairTransport::Remote {
            config: mailbox_cfg,
        },
        NOW,
        INVITE_TTL_SECS,
    )
    .unwrap();
    let qr_uri = invite.encode().unwrap().to_string();

    let offer = PairOffer {
        v: INVITE_VERSION,
        inviter: mac.id().to_string(),
        inviter_name: "Work Mac".into(),
        issued_unix: NOW,
        expires_unix: invite.expires_unix,
        vaults: vec![
            VaultOffer::from_vault(&v_personal, true),
            VaultOffer::from_vault(&v_work, false),
            VaultOffer::from_vault(&v_infra, false),
        ],
    };
    crate::remote::run_async(publish_offer(&mailbox_store, &invite, &offer)).unwrap();

    let phone_dir = tempfile::tempdir().unwrap();
    let phone = test_session(phone_dir.path(), "Sam's iPhone");

    // Input validation: empty, duplicates, unknown vault IDs are rejected before network PUT.
    assert!(matches!(
        phone.accept_qr_invite(qr_uri.clone(), vec![], NOW + 1),
        Err(MobileError::InvalidInput { .. })
    ));
    assert!(matches!(
        phone.accept_qr_invite(
            qr_uri.clone(),
            vec![id_personal.clone(), id_personal.clone()],
            NOW + 1
        ),
        Err(MobileError::InvalidInput { .. })
    ));
    let unknown_id = VaultId::from_bytes([0xee; 32]).to_string();
    assert!(matches!(
        phone.accept_qr_invite(qr_uri.clone(), vec![unknown_id], NOW + 1),
        Err(MobileError::InvalidInput { .. })
    ));
    assert!(
        crate::remote::run_async(async {
            Ok(mailbox_store
                .get(&invite.join_path(), None)
                .await
                .unwrap()
                .is_none())
        })
        .unwrap(),
        "invalid selection must fail before writing .j"
    );

    // Inspect preview lists all 3 vaults in order with accurate flags.
    let preview = phone.inspect_qr_invite(qr_uri.clone(), NOW + 2).unwrap();
    assert_eq!(preview.vaults.len(), 3);
    assert_eq!(preview.vaults[0].name, "personal");
    assert!(preview.vaults[0].has_remote);
    assert!(!preview.vaults[0].already_joined);
    assert_eq!(preview.vaults[1].name, "work");
    assert!(!preview.vaults[1].has_remote);
    assert_eq!(preview.vaults[2].name, "infra");
    assert_eq!(preview.fingerprint, invite.fingerprint());

    // Select subset [work, personal] (out of order relative to offer!).
    let store_bg = mailbox_store.clone();
    let invite_bg = invite.clone();
    let sync_cfg_bg = sync_cfg.clone();
    let responder = std::thread::spawn(move || {
        crate::remote::run_async(async move {
            let join = loop {
                if let Some(j) = fetch_join(&store_bg, &invite_bg).await? {
                    break j;
                }
                tokio::time::sleep(std::time::Duration::from_millis(15)).await;
            };
            let parsed = join.parse()?;
            assert_eq!(parsed.vault_consents.len(), 2);
            for (vid, consent) in parsed.vault_consents {
                assert!(consent.verify(&vid, &mac.id(), &parsed.device_id, &parsed.kem_pub));
                let target = if vid == v_personal.id() {
                    &mut v_personal
                } else if vid == v_work.id() {
                    &mut v_work
                } else {
                    panic!("unexpected vault consent {vid}");
                };
                target
                    .transact(
                        |w| {
                            w.add(&mac, parsed.device_id, parsed.kem_pub, consent)?;
                            w.card(&mac, parsed.device_id, parsed.net_pub, &parsed.device_name)?;
                            Ok::<_, Error>(())
                        },
                        |_, _| Ok(()),
                    )
                    .unwrap();
            }
            let welcome = PairWelcome {
                v: INVITE_VERSION,
                inviter: mac.id().to_string(),
                inviter_name: "Work Mac".into(),
                vaults: vec![
                    VaultWelcome::from_vault(&v_personal, None, Some(sync_cfg_bg)),
                    VaultWelcome::from_vault(&v_work, None, None),
                ],
            };
            publish_welcome(&store_bg, &invite_bg, &welcome).await
        })
    });

    let joined = phone
        .accept_qr_invite(qr_uri, vec![id_work.clone(), id_personal.clone()], NOW + 5)
        .unwrap();
    responder.join().unwrap().unwrap();

    assert_eq!(joined.len(), 2);
    assert_eq!(joined[0].name, "work");
    assert!(!joined[0].has_remote);
    assert_eq!(joined[0].generation, Some(1));
    assert_eq!(joined[1].name, "personal");
    assert!(joined[1].has_remote);
    assert_eq!(joined[1].generation, Some(1));
    assert!(phone.get_remote(Some("work".into())).unwrap().is_none());
    let rem_info = phone.get_remote(Some("personal".into())).unwrap().unwrap();
    assert!(rem_info.url.contains("qr-multi-sync-r2"));

    // Subsequent inspect marks `personal` and `work` as `already_joined = true` and `infra` as `false`!
    let (store2, cfg2) = mem_remote("qr-multi-second-scan");
    let invite2 = QrInvite::generate(
        v_infra.id(),
        PairTransport::Remote { config: cfg2 },
        NOW + 10,
        INVITE_TTL_SECS,
    )
    .unwrap();
    let offer2 = PairOffer {
        v: INVITE_VERSION,
        inviter: mac_id.to_string(),
        inviter_name: "Work Mac".into(),
        issued_unix: NOW + 10,
        expires_unix: invite2.expires_unix,
        vaults: vec![
            VaultOffer::from_vault(&v_infra, false),
            VaultOffer {
                vault: id_personal.clone(),
                ..offer.vaults[0].clone()
            },
        ],
    };
    crate::remote::run_async(publish_offer(&store2, &invite2, &offer2)).unwrap();
    let qr2 = invite2.encode().unwrap().to_string();
    let preview2 = phone.inspect_qr_invite(qr2.clone(), NOW + 11).unwrap();
    assert!(!preview2.vaults[0].already_joined);
    assert!(preview2.vaults[1].already_joined);
    assert!(matches!(
        phone.accept_qr_invite(qr2, vec![id_personal], NOW + 12),
        Err(MobileError::Conflict { .. })
    ));
}

#[test]
fn multi_vault_all_or_nothing_rejects_partial_or_forged_second_vault_before_any_disk_write() {
    let (store, cfg) = mem_remote("qr-multi-all-or-nothing");
    let mac_a = Author::new(DeviceKeys::from_seed(&[0x61; 32]), NOW * 1000);
    let mac_b_keys = DeviceKeys::from_seed(&[0x62; 32]);
    let mac_b = Author::new(DeviceKeys::from_seed(&[0x62; 32]), NOW * 1000);

    let (mut vault1, _) = Vault::create(
        &RecoverySecret::from_bytes([0x63; 32]),
        &mac_a,
        "personal",
        "Mac A",
    )
    .unwrap();
    let (mut vault2, _) = Vault::create(
        &RecoverySecret::from_bytes([0x64; 32]),
        &mac_a,
        "work",
        "Mac A",
    )
    .unwrap();
    // Admit Mac B to vault2 so Mac B can author an unauthorized-by-inviter Add on vault2!
    let b_consent = sign_join_consent(&mac_b_keys, &vault2.id(), &mac_a.id());
    vault2
        .transact(
            |w| {
                w.add(&mac_a, mac_b.id(), mac_b_keys.kem_public(), b_consent)?;
                w.card(&mac_a, mac_b.id(), mac_b_keys.net_public(), "Mac B")?;
                Ok::<_, Error>(())
            },
            |_, _| Ok(()),
        )
        .unwrap();

    let id1 = vault1.id().to_string();
    let id2 = vault2.id().to_string();
    let invite = QrInvite::generate(
        vault1.id(),
        PairTransport::Remote { config: cfg },
        NOW,
        INVITE_TTL_SECS,
    )
    .unwrap();
    let offer = PairOffer {
        v: INVITE_VERSION,
        inviter: mac_a.id().to_string(),
        inviter_name: "Mac A".into(),
        issued_unix: NOW,
        expires_unix: invite.expires_unix,
        vaults: vec![
            VaultOffer::from_vault(&vault1, false),
            VaultOffer::from_vault(&vault2, false),
        ],
    };
    crate::remote::run_async(publish_offer(&store, &invite, &offer)).unwrap();

    let phone_dir = tempfile::tempdir().unwrap();
    let phone = test_session(phone_dir.path(), "Phone");
    let qr_uri = invite.encode().unwrap().to_string();

    // Vault 1 is validly admitted by Mac A, while Vault 2 is NOT admitted at all in welcome!
    let store_bg = store.clone();
    let invite_bg = invite.clone();
    let responder = std::thread::spawn(move || {
        crate::remote::run_async(async move {
            let join = loop {
                if let Some(j) = fetch_join(&store_bg, &invite_bg).await? {
                    break j;
                }
                tokio::time::sleep(std::time::Duration::from_millis(15)).await;
            };
            let parsed = join.parse()?;
            let (_, c1) = parsed
                .vault_consents
                .into_iter()
                .find(|(v, _)| *v == vault1.id())
                .unwrap();
            vault1
                .transact(
                    |w| {
                        w.add(&mac_a, parsed.device_id, parsed.kem_pub, c1)?;
                        w.card(
                            &mac_a,
                            parsed.device_id,
                            parsed.net_pub,
                            &parsed.device_name,
                        )?;
                        Ok::<_, Error>(())
                    },
                    |_, _| Ok(()),
                )
                .unwrap();

            // Send welcome containing valid vault1 + unadmitted vault2!
            let bad_welcome = PairWelcome {
                v: INVITE_VERSION,
                inviter: mac_a.id().to_string(),
                inviter_name: "Mac A".into(),
                vaults: vec![
                    VaultWelcome::from_vault(&vault1, None, None),
                    VaultWelcome::from_vault(&vault2, None, None),
                ],
            };
            publish_welcome(&store_bg, &invite_bg, &bad_welcome).await
        })
    });

    let err = phone
        .accept_qr_invite(qr_uri, vec![id1, id2], NOW + 2)
        .unwrap_err();
    responder.join().unwrap().unwrap();
    assert!(matches!(err, MobileError::Forbidden { .. }), "got {err:?}");
    // All-or-nothing: EVEN valid vault1 MUST NOT be written to disk!
    assert!(phone.list_vaults().unwrap().is_empty());
    assert!(!phone_dir.path().join("v").exists());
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
    let vid_str = vault.id().to_string();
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
        inviter: mac_a.id().to_string(),
        inviter_name: "Mac A".into(),
        issued_unix: NOW,
        expires_unix: NOW + 60,
        vaults: vec![VaultOffer::from_vault(&vault, true)],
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
            let parsed = join.parse()?;
            let (_, consent) = parsed.vault_consents.into_iter().next().unwrap();
            vault
                .transact(
                    |w| {
                        w.add(&mac_a, parsed.device_id, parsed.kem_pub, consent)?;
                        w.card(
                            &mac_a,
                            parsed.device_id,
                            parsed.net_pub,
                            &parsed.device_name,
                        )?;
                        Ok::<_, Error>(())
                    },
                    |_, _| Ok(()),
                )
                .unwrap();
            let bad_welcome = PairWelcome {
                v: INVITE_VERSION,
                inviter: mac_b.id().to_string(),
                inviter_name: "Mac B".into(),
                vaults: vec![VaultWelcome::from_vault(&vault, None, Some(cfg))],
            };
            publish_welcome(&store_bg, &invite_bg, &bad_welcome).await
        })
    });

    let err = phone
        .accept_qr_invite(uri, vec![vid_str], NOW + 2)
        .unwrap_err();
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
    let vid_str = vault.id().to_string();
    struct ResetPause(VaultId);
    impl Drop for ResetPause {
        fn drop(&mut self) {
            set_post_verify_pause_ms_for_test(self.0, 0);
        }
    }
    let _reset = ResetPause(vault.id());

    // 1. Store persists `.j` on PUT and drops the HTTP response ->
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
        inviter: mac.id().to_string(),
        inviter_name: "Work Mac".into(),
        issued_unix: NOW,
        expires_unix: NOW + 60,
        vaults: vec![VaultOffer::from_vault(&vault, true)],
    };
    crate::remote::run_async(publish_offer(&faulty, &invite1, &offer1)).unwrap();
    faulty.lose_put_responses(1);

    let phone_dir = tempfile::tempdir().unwrap();
    let phone = test_session(phone_dir.path(), "iPhone");
    let err_drop = phone
        .accept_qr_invite(
            invite1.encode().unwrap().to_string(),
            vec![vid_str.clone()],
            NOW + 1,
        )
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

    // 2. Explicit `AlreadyExists` on `.j` MUST NOT delete `.j` or `.o`!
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
        .accept_qr_invite(
            invite2.encode().unwrap().to_string(),
            vec![vid_str.clone()],
            NOW + 1,
        )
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

    // 3. Deadline / expiry crossed AFTER welcome GET + verification and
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
            let parsed = join.parse()?;
            let (_, consent) = parsed.vault_consents.into_iter().next().unwrap();
            vault
                .transact(
                    |w| {
                        w.add(&mac, parsed.device_id, parsed.kem_pub, consent)?;
                        w.card(&mac, parsed.device_id, parsed.net_pub, &parsed.device_name)?;
                        Ok::<_, Error>(())
                    },
                    |_, _| Ok(()),
                )
                .unwrap();
            let welcome = PairWelcome {
                v: INVITE_VERSION,
                inviter: mac.id().to_string(),
                inviter_name: "Work Mac".into(),
                vaults: vec![VaultWelcome::from_vault(&vault, None, Some(cfg))],
            };
            publish_welcome(&faulty_bg, &invite3_bg, &welcome).await
        })
    });

    let err_late = phone
        .accept_qr_invite(invite3.encode().unwrap().to_string(), vec![vid_str], NOW)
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
    let vid_str = vault.id().to_string();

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
        inviter: mac.id().to_string(),
        inviter_name: "Work Mac".into(),
        issued_unix: NOW,
        expires_unix,
        vaults: vec![VaultOffer::from_vault(&vault, true)],
    };
    let offer1 = make_offer(invite1.expires_unix);
    crate::remote::run_async(publish_offer(&store1, &invite1, &offer1)).unwrap();

    let dir1 = tempfile::tempdir().unwrap();
    let phone1 = test_session(dir1.path(), "Phone 1");
    let p1_bg = phone1.clone();
    let qr1 = invite1.encode().unwrap().to_string();
    let vid1 = vid_str.clone();
    let join_thread = std::thread::spawn(move || p1_bg.accept_qr_invite(qr1, vec![vid1], NOW));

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
        .accept_qr_invite(
            invite2.encode().unwrap().to_string(),
            vec![vid_str.clone()],
            NOW,
        )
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
        .accept_qr_invite(invite3.encode().unwrap().to_string(), vec![vid_str], NOW)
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

#[test]
fn offer_sealed_for_different_invite_id_or_primary_vault_fails_aead_aad() {
    let (store, cfg) = mem_remote("qr-aad-binding");
    let mac = Author::new(DeviceKeys::from_seed(&[0xa1; 32]), NOW * 1000);
    let (vault, _) = Vault::create(
        &RecoverySecret::from_bytes([0xa2; 32]),
        &mac,
        "team",
        "Work Mac",
    )
    .unwrap();

    let invite_a = QrInvite::generate(
        vault.id(),
        PairTransport::Remote {
            config: cfg.clone(),
        },
        NOW,
        INVITE_TTL_SECS,
    )
    .unwrap();
    let mut invite_b = invite_a.clone();
    invite_b.invite_id[0] ^= 0xff; // Same key + primary_vault, different invite_id!

    let offer = PairOffer {
        v: INVITE_VERSION,
        inviter: mac.id().to_string(),
        inviter_name: "Work Mac".into(),
        issued_unix: NOW,
        expires_unix: invite_a.expires_unix,
        vaults: vec![VaultOffer::from_vault(&vault, true)],
    };
    // Publish offer sealed with invite_a's AAD, then copy its bytes to invite_b's offer path!
    crate::remote::run_async(async {
        publish_offer(&store, &invite_a, &offer).await.unwrap();
        let bytes = store
            .get(&invite_a.offer_path(), None)
            .await
            .unwrap()
            .unwrap();
        store
            .put(&invite_b.offer_path(), &bytes, true)
            .await
            .unwrap();
        Ok(())
    })
    .unwrap();

    let dir = tempfile::tempdir().unwrap();
    let phone = test_session(dir.path(), "Phone");
    let err = phone
        .inspect_qr_invite(invite_b.encode().unwrap().to_string(), NOW + 1)
        .unwrap_err();
    assert!(matches!(err, MobileError::Forbidden { .. }), "got {err:?}");
}
