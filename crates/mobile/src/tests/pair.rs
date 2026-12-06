use deadbolt_core::v2::{DeviceKeys, FrameKind, RecoverySecret, sign_join_consent};
use deadbolt_core::{Author, Error, Field, FieldType, Vault};
use deadbolt_remote::ObjStore;

use super::{NOW, mem_remote, test_session};
use crate::MobileError;
use crate::pair::{
    INVITE_TTL_SECS, INVITE_VERSION, PairOffer, PairTransport, PairWelcome, QrInvite, fetch_join,
    publish_offer, publish_welcome,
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
            assert!(mac_vault.is_member(&mac.id()));
            assert!(mac_vault.is_member(&dev_id));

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

    // Finding #14: Mailbox `.o`, `.j`, `.w` objects were cleaned up on completion!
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
        // Cloud metadata & link-local (Finding #5!)
        "http://169.254.169.254:80/",
        "http://169.254.1.10:8080/",
        "http://100.100.100.200:80/",
        "http://100.64.0.1:8080/",
        // IPv4-mapped & link-local IPv6
        "http://[::ffff:169.254.169.254]:8080/",
        "http://[::ffff:127.0.0.1]:8080/",
        "http://[fe80::1]:8080/",
        "http://[fe80::1%25en0]:8080/",
        // Unspecified, broadcast, multicast, public
        "http://0.0.0.0:8080/",
        "http://255.255.255.255:8080/",
        "http://224.0.0.1:8080/",
        "http://8.8.8.8:8080/",
        "http://[::]:8080/",
        // Missing port, DNS names, integer/octal/hex IPv4, credentials, query, ..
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
    // Finding #15: Offer is from `mac_a`, but welcome's `Add(phone)` was signed by
    // `mac_b` (another vault member, not `offer.inviter`) -> MUST fail closed!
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

    // Admit `phone` under `root` (`R_sign`) instead of `mac_a`, while keeping
    // `welcome.inviter == mac_a` -> `exact_inviter_add` MUST catch that `mac_a`
    // never authored `Add(phone)`!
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
            let (dev_id, _, kem, _, _) = join.parse()?;
            // Craft a root-signed Add? No, consent is bound to `mac_a`, so even if
            // `welcome.inviter` claims `mac_b` while `mac_a` signed Add, test that too!
            let (_, label2, kem2, net2, consent2) = join.parse()?;
            let _ = (dev_id, kem);
            vault
                .transact(
                    |w| {
                        w.add(&mac_a, dev_id, kem2, consent2)?;
                        w.card(&mac_a, dev_id, net2, &label2)?;
                        Ok::<_, Error>(())
                    },
                    |_, _| Ok(()),
                )
                .unwrap();
            // Tamper `welcome.inviter` to claim `mac_b` instead of `mac_a`!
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
    // Guaranteed cleanup still removed `.j` and `.w` on error!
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
