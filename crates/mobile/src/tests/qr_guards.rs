use deadbolt_core::v2::{DeviceKeys, Frame, FrameKind, LogKind, Pack, RecoverySecret};
use deadbolt_core::{Author, Error, Field, FieldType, Vault};
use deadbolt_remote::ObjStore;

use super::{NOW, mem_remote, test_session};
use crate::pair::{
    INVITE_TTL_SECS, INVITE_VERSION, MAX_JOIN_BYTES, MAX_OFFER_BYTES, MAX_QR_PAYLOAD_BYTES,
    PairOffer, PairTransport, PairWelcome, QrInvite, VaultOffer, VaultWelcome, fetch_join,
    publish_offer, publish_welcome,
};
use crate::types::MobileError;

fn write_test_login(vault: &mut Vault, author: &Author, seed: u8, title: &str) -> Vec<Frame> {
    let mut made_out = Vec::new();
    vault
        .transact(
            |w| {
                w.create_item(
                    author,
                    "login",
                    Some(title.into()),
                    vec![(
                        "password".into(),
                        Field::new(FieldType::Secret, format!("pw-{seed}")),
                    )],
                )
            },
            |_, made| {
                made_out.extend(made.iter().map(|f| (*f).clone()));
                Ok::<_, Error>(())
            },
        )
        .unwrap();
    made_out
}

fn make_checkpoint(
    vault: &mut Vault,
    author: &Author,
) -> (deadbolt_core::v2::FrameId, Pack, Vec<u8>) {
    let mut out_pack: Option<Pack> = None;
    let mut out_sealed = Vec::new();
    let mut ckpt_frames = Vec::new();
    vault
        .transact(
            |w| {
                w.checkpoint(author, |pack, site| {
                    let input =
                        deadbolt_viewer::pack_input(pack, site, 1).map_err(|e| e.to_string())?;
                    let enc = deadbolt_pack::pack::encode(&input, site.key.as_bytes())
                        .map_err(|e| e.to_string())?;
                    out_pack = Some(pack.clone());
                    out_sealed = enc.bytes.clone();
                    Ok(enc.bytes)
                })
            },
            |_, made| {
                ckpt_frames.extend(made.iter().map(|f| (*f).clone()));
                Ok::<_, Error>(())
            },
        )
        .unwrap();
    (ckpt_frames[0].id(), out_pack.unwrap(), out_sealed)
}

#[test]
fn qr_decode_cap_base64_wire_format_and_oversized_envelope_rejection() {
    // 1. QrInvite::decode rejects inputs exceeding MAX_QR_PAYLOAD_BYTES before base64 decode.
    let huge = format!("dbjoin1:{}", "A".repeat(MAX_QR_PAYLOAD_BYTES));
    let err = QrInvite::decode(&huge).unwrap_err();
    assert!(
        matches!(&err, MobileError::InvalidInput { message } if message.contains("exceeds maximum length")),
        "expected length cap InvalidInput, got {err:?}"
    );

    // 2. VaultOffer and VaultWelcome encode binary Vec<u8> fields as base64url strings, not integer arrays.
    let mac = Author::new(DeviceKeys::from_seed(&[0xb1; 32]), NOW * 1000);
    let root = RecoverySecret::from_bytes([0xb2; 32]);
    let (mut vault, _) = Vault::create(&root, &mac, "personal", "Work Mac").unwrap();
    write_test_login(&mut vault, &mac, 1, "Example");
    let (c1_id, _, c1_sealed) = make_checkpoint(&mut vault, &mac);

    let vo = VaultOffer::from_vault(&vault, false);
    let vo_json = serde_json::to_string(&vo).unwrap();
    let vo_val: serde_json::Value = serde_json::from_str(&vo_json).unwrap();
    assert!(
        vo_val["member_frames"][0].is_string(),
        "member_frames must serialize as base64 strings, got {vo_json}"
    );
    let vo_rt: VaultOffer = serde_json::from_str(&vo_json).unwrap();
    assert_eq!(vo_rt.member_frames, vo.member_frames);

    let vw = VaultWelcome::from_vault(&vault, Some((c1_id.to_string(), c1_sealed.clone())), None);
    let vw_json = serde_json::to_string(&vw).unwrap();
    let vw_val: serde_json::Value = serde_json::from_str(&vw_json).unwrap();
    assert!(vw_val["member_frames"][0].is_string());
    assert!(vw_val["tail_frames"][0].is_string());
    assert!(vw_val["base_pack"][1].is_string());
    let vw_rt: VaultWelcome = serde_json::from_str(&vw_json).unwrap();
    assert_eq!(vw_rt.base_pack, Some((c1_id.to_string(), c1_sealed)));
    assert_eq!(vw_rt.tail_frames, vw.tail_frames);

    // 3. Oversized `.j` and `.o` objects fail with an explicit size-limit error instead of AEAD MAC failure.
    let (store, cfg) = mem_remote("qr-pair-oversized-caps");
    let invite = QrInvite::generate(
        vault.id(),
        PairTransport::Remote { config: cfg },
        NOW,
        INVITE_TTL_SECS,
    )
    .unwrap();
    crate::remote::run_async(async {
        store
            .put(
                &invite.join_path(),
                &vec![0x41u8; (MAX_JOIN_BYTES as usize) + 1],
                true,
            )
            .await
            .unwrap();
        let Err(join_err) = fetch_join(&store, &invite).await else {
            panic!("expected oversized .j to be rejected");
        };
        assert!(
            matches!(&join_err, MobileError::InvalidInput { message } if message.contains("exceeds maximum size")),
            "expected explicit size-limit error on oversized .j, got {join_err:?}"
        );

        store
            .put(
                &invite.offer_path(),
                &vec![0x42u8; (MAX_OFFER_BYTES as usize) + 1],
                true,
            )
            .await
            .unwrap();
        Ok(())
    })
    .unwrap();

    let phone_dir = tempfile::tempdir().unwrap();
    let phone = test_session(phone_dir.path(), "iPhone");
    let offer_err = phone
        .inspect_qr_invite(invite.encode().unwrap().to_string(), NOW + 1)
        .unwrap_err();
    assert!(
        matches!(&offer_err, MobileError::InvalidInput { message } if message.contains("exceeds maximum size")),
        "expected explicit size-limit error on oversized .o, got {offer_err:?}"
    );
}

#[test]
fn welcome_with_base_pack_c1_and_incomplete_newer_checkpoint_c2_is_rejected() {
    let (store, cfg) = mem_remote("qr-pair-c1-c2-gap");
    let mac = Author::new(DeviceKeys::from_seed(&[0xc1; 32]), NOW * 1000);
    let root = RecoverySecret::from_bytes([0xc2; 32]);
    let (mut vault, _) = Vault::create(&root, &mac, "team", "Work Mac").unwrap();
    let vid_str = vault.id().to_string();

    // Write item 1, create checkpoint C1, and adopt C1 as the installed base.
    write_test_login(&mut vault, &mac, 1, "Before C1");
    let (c1_id, c1_pack, c1_sealed) = make_checkpoint(&mut vault, &mac);
    vault.set_base(c1_id, c1_pack);

    // Write intermediate tail frames between C1 and C2, then create newer undisputed checkpoint C2
    // WITHOUT replacing C1 as the welcome's `base_pack`.
    let mid_a = write_test_login(&mut vault, &mac, 2, "Between C1 and C2 (A)");
    let mid_b = write_test_login(&mut vault, &mac, 3, "Between C1 and C2 (B)");
    let omitted_ids: std::collections::HashSet<_> =
        mid_a.iter().chain(mid_b.iter()).map(Frame::id).collect();
    let (_c2_id, _c2_pack, _c2_sealed) = make_checkpoint(&mut vault, &mac);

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
        inviter: mac.id().to_string(),
        inviter_name: "Work Mac".into(),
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
                tokio::time::sleep(std::time::Duration::from_millis(15)).await;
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

            // Build a malformed VaultWelcome that supplies C1's valid base_pack and C2's
            // checkpoint frame, but strips the intermediate tail frames between C1 and C2!
            let member_frames = vault
                .frames()
                .filter(|f| f.header().kind == FrameKind::Member)
                .map(Frame::encode)
                .collect();
            let gapped_tail_frames = vault
                .frames()
                .filter(|f| {
                    let h = f.header();
                    h.kind.log_kind() == LogKind::Data && !omitted_ids.contains(&f.id())
                })
                .map(Frame::encode)
                .collect();
            let bad_vw = VaultWelcome {
                vault: vault.id().to_string(),
                vault_name: vault.name().to_owned(),
                member_frames,
                base_pack: Some((c1_id.to_string(), c1_sealed)),
                tail_frames: gapped_tail_frames,
                proofs: Vec::new(),
                remote_config: Some(cfg),
            };
            publish_welcome(
                &store_bg,
                &invite_bg,
                &PairWelcome {
                    v: INVITE_VERSION,
                    inviter: mac.id().to_string(),
                    inviter_name: "Work Mac".into(),
                    vaults: vec![bad_vw],
                },
            )
            .await
        })
    });

    let err = phone
        .accept_qr_invite(uri, vec![vid_str], NOW + 1)
        .unwrap_err();
    responder.join().unwrap().unwrap();
    assert!(
        matches!(&err, MobileError::Forbidden { message } if message.contains("undisputed checkpoint")),
        "expected Forbidden for missing tail frames below C2, got {err:?}"
    );
    assert!(phone.list_vaults().unwrap().is_empty());
    assert!(!phone_dir.path().join("v").exists());
}
