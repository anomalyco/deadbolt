use deadbolt_core::v2::{DeviceKeys, RecoverySecret};
use deadbolt_core::{Author, Error, Field, FieldType, Vault, webauthn};
use deadbolt_pack::{FsBlocks, MemBlocks, pack};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::pkcs8::DecodePrivateKey;
use sha2::{Digest, Sha256};

use super::{EXPIRES, NOW, bundle_for, device_kem, item_id, write_pack};
use crate::ffi::{OutboxPasskeyRequest, ViewerHandle};
use crate::reader::NewViewerPasskey;
use crate::{OutboxMutation, PackViewer, ViewerError, ViewerKeyBundle, drain_outbox, pack_input};

fn real_passkey_pack(
    blocks: &impl deadbolt_pack::Blocks,
) -> (ViewerKeyBundle, String, VerifyingKey, Vec<u8>, Vec<u8>) {
    let author = Author::new(DeviceKeys::from_seed(&[81; 32]), NOW * 1000);
    let (mut vault, _) = Vault::create(
        &RecoverySecret::from_bytes([82; 32]),
        &author,
        "viewer",
        "iphone",
    )
    .unwrap();
    let generated = webauthn::generate().unwrap();
    let signing = SigningKey::from_pkcs8_der(&generated.private_key).unwrap();
    let verifying = *signing.verifying_key();
    let cred_id = generated.credential_id.clone();
    let user_handle = b"user-handle-42".to_vec();
    let fields = vec![
        (
            "rp-id".into(),
            Field::new(FieldType::Text, "github.com".to_owned()),
        ),
        (
            "username".into(),
            Field::new(FieldType::Text, "octocat".to_owned()),
        ),
        (
            "credential-id".into(),
            Field::new(FieldType::Text, webauthn::b64(&cred_id)),
        ),
        (
            "user-handle".into(),
            Field::new(FieldType::Text, webauthn::b64(&user_handle)),
        ),
        (
            "private-key".into(),
            Field::new(FieldType::Secret, webauthn::b64(&generated.private_key)),
        ),
    ];
    let (id, _) = vault
        .transact(
            |w| w.create_item(&author, "passkey", Some("GitHub".into()), fields),
            |_, _| Ok::<_, Error>(()),
        )
        .unwrap();
    let mut bundle = None;
    vault
        .transact(
            |w| {
                w.checkpoint(&author, |core, site| {
                    let input = pack_input(core, site, 1).map_err(|e| e.to_string())?;
                    let summary = pack::write(blocks, "gen-1.pack", &input, site.key.as_bytes())
                        .map_err(|e| e.to_string())?;
                    bundle = Some(ViewerKeyBundle::derive_for_pack(
                        &site.key,
                        &summary.header,
                        &device_kem().public_key(),
                        EXPIRES,
                    ));
                    Ok(Vec::new())
                })
            },
            |_, _| Ok::<_, Error>(()),
        )
        .unwrap();
    (
        bundle.unwrap(),
        id.to_string(),
        verifying,
        cred_id,
        user_handle,
    )
}

#[test]
fn sign_passkey_verifies_with_p256_and_queues_touch_used() {
    let dir = tempfile::tempdir().unwrap();
    let blocks = FsBlocks::open(dir.path()).unwrap();
    let (bundle, id, verifying, cred_id, user_handle) = real_passkey_pack(&blocks);

    let handle = ViewerHandle::open(
        dir.path().to_str().unwrap().to_owned(),
        bundle.encode().to_vec(),
        NOW,
    )
    .unwrap();
    assert_eq!(handle.expires_unix(), EXPIRES);

    let hits = handle.list().unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].passkey_rp_id.as_deref(), Some("github.com"));
    assert_eq!(
        hits[0].passkey_credential_id.as_deref(),
        Some(cred_id.as_slice())
    );
    assert_eq!(
        hits[0].passkey_user_handle.as_deref(),
        Some(user_handle.as_slice())
    );

    let client_hash = [0x42u8; 32];
    for verified in [false, true] {
        let assertion = handle
            .sign_passkey(
                id.clone(),
                "GitHub.COM".into(),
                client_hash.to_vec(),
                verified,
                NOW * 1000 + u64::from(verified),
            )
            .unwrap();
        assert_eq!(assertion.credential_id, cred_id);
        assert_eq!(assertion.user_handle, user_handle);
        assert_eq!(assertion.authenticator_data.len(), 37);
        assert_eq!(
            &assertion.authenticator_data[..32],
            Sha256::digest(b"github.com").as_slice()
        );
        let flags = assertion.authenticator_data[32];
        assert_ne!(flags & 0x01, 0, "UP must be set");
        assert_eq!((flags & 0x04) != 0, verified, "UV must track verified");

        let mut signed_msg = assertion.authenticator_data.clone();
        signed_msg.extend_from_slice(&client_hash);
        let sig = Signature::from_der(&assertion.signature).unwrap();
        verifying.verify(&signed_msg, &sig).unwrap();
    }

    // TouchUsed entries were queued into outbox/ and open cleanly with D_kem.
    let mut touched = Vec::new();
    let drained = drain_outbox(&blocks, &bundle.vault, &device_kem(), |_, m| {
        if let OutboxMutation::TouchUsed { item_id, used_unix } = m {
            touched.push((item_id, used_unix));
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(drained.applied.len(), 2);
    assert_eq!(touched, vec![(id.clone(), NOW), (id, NOW)]);
}

#[test]
fn sign_passkey_rejects_rp_mismatch_bad_hash_non_passkey_and_expiry() {
    let blocks = MemBlocks::new();
    let (bundle, id, _, _, _) = real_passkey_pack(&blocks);
    let viewer = PackViewer::open(&blocks, &bundle, NOW)
        .unwrap()
        .with_clock(|| NOW);

    // Wrong RP ID (subdomain and unrelated domain both rejected).
    for wrong_rp in ["gist.github.com", "evil.com", "github.io", ""] {
        assert!(
            matches!(
                viewer.sign_passkey(&id, wrong_rp, &[0x11; 32], true),
                Err(ViewerError::InvalidInput { .. })
            ),
            "{wrong_rp} must be rejected"
        );
    }

    // Wrong client_data_hash length.
    for bad_len in [0usize, 16, 31, 33, 64] {
        assert!(matches!(
            viewer.sign_passkey(&id, "github.com", &vec![0u8; bad_len], true),
            Err(ViewerError::InvalidInput { .. })
        ));
    }

    // Non-passkey login item rejected.
    let login_blocks = MemBlocks::new();
    let login_bundle = bundle_for(&write_pack(&login_blocks, 5, 1));
    let login_viewer = PackViewer::open(&login_blocks, &login_bundle, NOW)
        .unwrap()
        .with_clock(|| NOW);
    assert!(matches!(
        login_viewer.sign_passkey(&item_id(1), "site-1.com", &[0x22; 32], true),
        Err(ViewerError::InvalidInput { .. })
    ));

    // Expired bundle rejected before signing.
    let expired_viewer = PackViewer::open(&blocks, &bundle, NOW)
        .unwrap()
        .with_clock(|| EXPIRES);
    assert_eq!(
        expired_viewer
            .sign_passkey(&id, "github.com", &[0x11; 32], true)
            .unwrap_err(),
        ViewerError::Expired {
            expires_unix: EXPIRES
        }
    );
    assert_eq!(
        expired_viewer.list().unwrap_err(),
        ViewerError::Expired {
            expires_unix: EXPIRES
        }
    );
}

#[test]
fn create_passkey_seals_dbox_entry_and_builds_valid_attestation() {
    let dir = tempfile::tempdir().unwrap();
    let blocks = FsBlocks::open(dir.path()).unwrap();
    let (bundle, _, _, existing_cred, _) = real_passkey_pack(&blocks);

    let handle = ViewerHandle::open(
        dir.path().to_str().unwrap().to_owned(),
        bundle.encode().to_vec(),
        NOW,
    )
    .unwrap();

    // Excluded existing credential_id is rejected before writing anything.
    let excluded_err = handle
        .create_passkey(
            OutboxPasskeyRequest {
                rp_id: "github.com".into(),
                username: "octocat".into(),
                user_handle: b"uid-1".to_vec(),
                client_data_hash: vec![0xaa; 32],
                display_name: Some("The Octocat".into()),
                title: Some("GitHub Passkey".into()),
                exclude_credentials: vec![existing_cred],
            },
            true,
            NOW * 1000,
        )
        .unwrap_err();
    assert!(matches!(excluded_err, ViewerError::InvalidInput { .. }));

    // Fresh registration succeeds, writes DBOX SavePasskey, and returns valid CBOR attestation.
    let created = handle
        .create_passkey(
            OutboxPasskeyRequest {
                rp_id: "Example.COM".into(),
                username: "alice@example.com".into(),
                user_handle: b"user-alice-id".to_vec(),
                client_data_hash: vec![0xbb; 32],
                display_name: Some("Alice".into()),
                title: Some("Example".into()),
                exclude_credentials: Vec::new(),
            },
            true,
            NOW * 1000 + 5,
        )
        .unwrap();
    assert_eq!(created.credential_id.len(), 16);
    assert_eq!(created.item_id.len(), 32);
    // Canonical CBOR header for `{ "fmt": "none", "attStmt": {}, "authData": <bytes> }`.
    assert!(
        created
            .attestation_object
            .starts_with(b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData")
    );

    // Open the sealed DBOX entry with D_kem and verify the stored PKCS#8 private key
    // matches the public key inside the returned attestation object!
    let mut saved = Vec::new();
    let drained = drain_outbox(&blocks, &bundle.vault, &device_kem(), |_, m| {
        saved.push(m);
        Ok(())
    })
    .unwrap();
    assert_eq!(drained.applied.len(), 1);
    let OutboxMutation::SavePasskey {
        item_id,
        rp_id,
        user_name,
        display_name,
        user_handle,
        credential_id,
        private_key,
        title,
    } = &saved[0]
    else {
        panic!("expected SavePasskey");
    };
    assert_eq!(item_id.as_deref(), Some(created.item_id.as_str()));
    assert_eq!(rp_id, "example.com");
    assert_eq!(user_name, "alice@example.com");
    assert_eq!(display_name.as_deref(), Some("Alice"));
    assert_eq!(webauthn::unb64(user_handle).unwrap(), b"user-alice-id");
    assert_eq!(
        webauthn::unb64(credential_id).unwrap(),
        created.credential_id
    );
    assert_eq!(title.as_deref(), Some("Example"));

    let pk_der = webauthn::unb64(private_key).unwrap();
    let rebuilt = webauthn::attest("example.com", &created.credential_id, &pk_der, true).unwrap();
    assert_eq!(rebuilt.attestation_object, created.attestation_object);

    // Expired bundle refuses prepare_passkey.
    let mem = MemBlocks::new();
    let (mbundle, ..) = real_passkey_pack(&mem);
    let expired = PackViewer::open(&mem, &mbundle, NOW)
        .unwrap()
        .with_clock(|| EXPIRES);
    assert_eq!(
        expired
            .prepare_passkey(NewViewerPasskey {
                rp_id: "example.com",
                username: "alice",
                display_name: None,
                user_handle: b"uid",
                client_data_hash: &[0xcc; 32],
                exclude_credentials: &[],
                title: None,
                verified: true,
            })
            .unwrap_err(),
        ViewerError::Expired {
            expires_unix: EXPIRES
        }
    );
}

#[test]
fn list_and_totp_code_report_sorted_hits_and_remaining_seconds() {
    let blocks = MemBlocks::new();
    let bundle = bundle_for(&write_pack(&blocks, 15, 1));
    let viewer = PackViewer::open(&blocks, &bundle, NOW)
        .unwrap()
        .with_clock(|| NOW);

    let listed = viewer.list().unwrap();
    assert_eq!(listed.len(), 15);
    assert!(
        listed
            .windows(2)
            .all(|w| w[0].title.to_lowercase() <= w[1].title.to_lowercase())
    );

    // Item 3 has TOTP ("JBSWY3DPEHPK3PXP", 30-second period).
    let at_59 = viewer.totp_code(&item_id(3), 59).unwrap().unwrap();
    assert_eq!(at_59.code.len(), 6);
    assert_eq!(at_59.period, 30);
    assert_eq!(at_59.remaining_secs, 1);

    let at_60 = viewer.totp_code(&item_id(3), 60).unwrap().unwrap();
    assert_eq!(at_60.period, 30);
    assert_eq!(at_60.remaining_secs, 30);
    assert_ne!(at_59.code, at_60.code);

    // Item 4 has no TOTP.
    assert_eq!(viewer.totp_code(&item_id(4), NOW).unwrap(), None);
}
