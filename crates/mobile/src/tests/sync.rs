use std::path::Path;

use deadbolt_pack::FsBlocks;
use deadbolt_viewer::{OutboxMutation, PackViewer, ViewerKeyBundle, queue_save};
use p256::ecdsa::Signature;
use p256::ecdsa::signature::Verifier;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{NOW, field, mem_remote, test_session};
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

    // Calling repack_for_autofill again with zero changes reuses gen-1.pack!
    let repack_same = session.repack_for_autofill(None, NOW + 60).unwrap();
    assert_eq!(repack_same.generation, 1);
    assert_eq!(repack_same.expires_unix, NOW + 60 + VIEWER_BUNDLE_TTL_SECS);

    // Simulate DeadboltAutoFill.appex opening gen-1.pack lock-free while app is open!
    let bundle1 = ViewerKeyBundle::decode(&repack1.bundle).unwrap();
    let viewer1 = PackViewer::open_dir(Path::new(&created.vault.vault_dir), &bundle1, NOW).unwrap();
    assert_eq!(
        viewer1
            .lookup_site("https://acme.example.com")
            .unwrap()
            .len(),
        1
    );

    let blocks = FsBlocks::open(Path::new(&created.vault.vault_dir)).unwrap();
    let kem = deadbolt_core::v2::KemPublic::from_bytes(*viewer1.device_kem());

    // Queue 1: SaveLogin from AutoFill extension.
    queue_save(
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

    // Queue 2: SavePasskey generated inside Viewer (`prepare_passkey`).
    let key = deadbolt_core::webauthn::generate().unwrap();
    let pk_verify = verifying_key_from_pkcs8(&key.private_key);
    let attested =
        deadbolt_core::webauthn::attest("github.com", &key.credential_id, &key.private_key, true)
            .unwrap();
    assert!(!attested.attestation_object.is_empty());
    let chosen_passkey_id = "0123456789abcdef0123456789abcdef".to_owned();
    queue_save(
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

    // Queue 3: TouchUsed.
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

    // Foreground app runs sync_and_repack: drains all 3 outbox files -> commits DBF2 -> writes gen-2.pack!
    let report = session.sync_and_repack(None, NOW + 120).unwrap();
    assert_eq!(report.drained_outbox, 3);
    assert_eq!(report.rejected_outbox, 0);
    let repack2 = report.repack.unwrap();
    assert_eq!(repack2.generation, 2);
    assert_eq!(repack2.item_count, 3);

    // Verify SavePasskey preserved its exact item_id and signs valid ES256 assertions in gen-2.pack!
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

fn verifying_key_from_pkcs8(der: &[u8]) -> p256::ecdsa::VerifyingKey {
    use p256::pkcs8::DecodePrivateKey;
    *p256::ecdsa::SigningKey::from_pkcs8_der(der)
        .unwrap()
        .verifying_key()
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

    // Disaster recovery onto a brand-new replacement phone using 24 words + remote!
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

    let detail = b.get_item(None, items_b[0].id.clone(), false).unwrap();
    assert_eq!(
        detail
            .fields
            .iter()
            .find(|f| f.name == "credential")
            .unwrap()
            .value,
        "sk-live-secret-12345"
    );
}
