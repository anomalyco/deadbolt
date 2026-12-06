use deadbolt_core::v2::{DeviceKeys, FrameKind, RecoverySecret};
use deadbolt_core::{Author, Error, Field, FieldType, Vault};

use super::{NOW, mem_remote, test_session};
use crate::MobileError;
use crate::pair::{
    INVITE_TTL_SECS, INVITE_VERSION, PairOffer, PairTransport, PairWelcome, QrInvite, fetch_join,
    publish_offer, publish_welcome,
};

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
                            Field::new(FieldType::Text, "ops@anomaly.co"),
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
    let qr_uri = invite.encode().unwrap();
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

    // 1. inspect_qr_invite verifies lineage & fingerprint with ZERO vault files written!
    let preview = phone.inspect_qr_invite(qr_uri.clone(), NOW + 5).unwrap();
    assert_eq!(preview.vault_name, "team");
    assert_eq!(preview.inviter_name, "Work Mac");
    assert_eq!(preview.fingerprint, invite.fingerprint());
    assert!(!phone_dir.path().join("v").exists());

    // 2. Expired QR is rejected before network or disk writes.
    assert!(matches!(
        phone.inspect_qr_invite(qr_uri.clone(), NOW + INVITE_TTL_SECS),
        Err(MobileError::Expired { .. })
    ));

    // 3. Background responder simulates Mac daemon admitting phone as soon as `.j` lands.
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
            // Existing Mac member stays an active member (never `recover`)!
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

    let items = phone
        .list_items(None, Vec::new(), None, Vec::new(), false, false)
        .unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].label, "Cloudflare");
}

#[test]
fn forged_inviter_lineage_and_public_lan_urls_are_rejected_without_persisting() {
    // Public IP in LanHttp QR is refused immediately.
    let bad_lan = QrInvite::generate(
        deadbolt_core::VaultId::from_bytes([7; 32]),
        PairTransport::LanHttp {
            url: "http://8.8.8.8:8080/".into(),
        },
        NOW,
        60,
    );
    assert!(matches!(bad_lan, Err(MobileError::InvalidInput { .. })));

    // Forged inviter not in vault's recovery lineage is rejected before consent or disk write!
    let (store, cfg) = mem_remote("qr-pair-forged");
    let real_author = Author::new(DeviceKeys::from_seed(&[0x41; 32]), NOW * 1000);
    let attacker = DeviceKeys::from_seed(&[0x99; 32]);
    let (vault, _) = Vault::create(
        &RecoverySecret::from_bytes([0x42; 32]),
        &real_author,
        "personal",
        "Mac",
    )
    .unwrap();

    let invite = QrInvite::generate(
        vault.id(),
        PairTransport::Remote { config: cfg },
        NOW,
        INVITE_TTL_SECS,
    )
    .unwrap();
    let forged_offer = PairOffer {
        v: INVITE_VERSION,
        vault: vault.id().to_string(),
        vault_name: "personal".into(),
        // Attacker claims to be the inviter using real vault's member frames!
        inviter: attacker.device_id().to_string(),
        inviter_name: "Attacker".into(),
        issued_unix: NOW,
        expires_unix: NOW + 60,
        member_frames: vault
            .frames()
            .filter(|f| f.header().kind == FrameKind::Member)
            .map(|f| f.encode())
            .collect(),
    };
    crate::remote::run_async(publish_offer(&store, &invite, &forged_offer)).unwrap();

    let phone_dir = tempfile::tempdir().unwrap();
    let phone = test_session(phone_dir.path(), "iPhone");
    let uri = invite.encode().unwrap();

    assert!(matches!(
        phone.inspect_qr_invite(uri.clone(), NOW + 1),
        Err(MobileError::Forbidden { .. })
    ));
    assert!(matches!(
        phone.accept_qr_invite(uri, NOW + 1),
        Err(MobileError::Forbidden { .. })
    ));
    assert!(phone.list_vaults().unwrap().is_empty());
    assert!(!phone_dir.path().join("v").exists());
}
