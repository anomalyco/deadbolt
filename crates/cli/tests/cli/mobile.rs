//! `deadbolt mobile export`: the vault, sealed to a phone's key, opens on
//! that phone with the viewer and nowhere else.

use deadbolt_core::v2::KemSecret;
use deadbolt_pack::{Blocks, MemBlocks};
use deadbolt_viewer::{PackViewer, open_export, phone_key_fingerprint, phone_key_text};

use super::*;

#[test]
fn an_export_opens_only_on_the_phone_it_was_sealed_to() {
    let a = Device::new();
    a.run(&["init", "--device-name", "alpha"]);
    new(
        &a,
        &[
            "login",
            "username=sam",
            "url=github.com",
            "password=hunter2",
            "otp=JBSWY3DPEHPK3PXP",
        ],
    );
    new(&a, &["note", "notes=not for the phone"]);

    let phone = KemSecret::from_bytes(&[7; 32]);
    let key = phone_key_text(&phone.public_key());
    let err = a.fail(&["mobile", "export", "--to", &key[..key.len() - 1]]);
    assert!(err.contains("phone key"), "{err}");

    let path = a.path("personal.dbmobile");
    let out = a.run(&[
        "mobile",
        "export",
        "--to",
        &key,
        "-o",
        path.to_str().unwrap(),
        "--json",
    ]);
    let reply: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(
        reply["fingerprint"],
        phone_key_fingerprint(&phone.public_key())
    );
    let err = a.fail(&[
        "mobile",
        "export",
        "--to",
        &key,
        "-o",
        path.to_str().unwrap(),
    ]);
    assert!(err.contains("exists"), "never replaces a file: {err}");

    let bytes = std::fs::read(&path).unwrap();
    assert!(open_export(&KemSecret::from_bytes(&[8; 32]), &bytes).is_err());
    let opened = open_export(&phone, &bytes).unwrap();
    assert_eq!(Some(opened.header.generation), reply["generation"].as_u64());
    assert_eq!(
        Some(opened.bundle.expires_unix),
        reply["expires_unix"].as_u64()
    );
    let blocks = MemBlocks::new();
    let name = format!("gen-{}.pack", opened.header.generation);
    blocks.create_new(&name, opened.pack).unwrap();
    let now = opened.bundle.expires_unix - 60;
    let viewer = PackViewer::open(&blocks, &opened.bundle, now).unwrap();
    let hits = viewer.list().unwrap();
    assert_eq!(hits.len(), 1, "logins and passkeys only: {hits:?}");
    assert_eq!(hits[0].username.as_deref(), Some("sam"));
    assert!(hits[0].has_totp);
    let secret = viewer.fill_secret(&hits[0].item_id).unwrap();
    assert_eq!(
        secret.password.as_deref().map(String::as_str),
        Some("hunter2")
    );
}
