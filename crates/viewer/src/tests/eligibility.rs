use deadbolt_core::v2::{DeviceKeys, RecoverySecret};
use deadbolt_core::{Author, Change, DataOp, Error, Field, FieldType, Vault};
use deadbolt_pack::{MemBlocks, PackItem, PackReader, pack};

use super::NOW;
use crate::{PackViewer, ViewerError, item_key, pack_input, site_key};

fn fixture(
    kind: &str,
    name: Option<&str>,
    url: Option<&str>,
    deleted: bool,
) -> (MemBlocks, crate::ViewerKeyBundle, String) {
    let author = Author::new(DeviceKeys::from_seed(&[51; 32]), NOW * 1000);
    let (mut vault, _) = Vault::create(
        &RecoverySecret::from_bytes([52; 32]),
        &author,
        "viewer",
        "test",
    )
    .unwrap();
    let mut fields = vec![
        ("username".into(), Field::new(FieldType::Text, "alex")),
        ("password".into(), Field::new(FieldType::Secret, "root-pw")),
    ];
    if let Some(url) = url {
        fields.push(("url".into(), Field::new(FieldType::Url, url)));
    }
    if kind == "api" {
        fields.push((
            "credential".into(),
            Field::new(FieldType::Secret, "api-key"),
        ));
    }
    if kind == "passkey" {
        for (field, value) in [
            ("rp-id", "other.com"),
            ("credential-id", "cred"),
            ("user-handle", "handle"),
        ] {
            fields.push((field.into(), Field::new(FieldType::Text, value)));
        }
        fields.push(("private-key".into(), Field::new(FieldType::Secret, "pkcs8")));
    }
    let (id, _) = vault
        .transact(
            |w| w.create_item(&author, kind, name.map(str::to_owned), fields),
            |_, _| Ok::<_, Error>(()),
        )
        .unwrap();
    if deleted {
        vault
            .transact(
                |w| {
                    w.write(
                        &author,
                        vec![DataOp::Edit {
                            item: id,
                            change: Change::Delete { at: Some(NOW) },
                        }],
                    )
                },
                |_, _| Ok::<_, Error>(()),
            )
            .unwrap();
    }
    let blocks = MemBlocks::new();
    let mut bundle = None;
    vault
        .transact(
            |w| {
                w.checkpoint(&author, |core, site| {
                    let input = pack_input(core, site, 1).map_err(|e| e.to_string())?;
                    let summary = pack::write(&blocks, "gen-1.pack", &input, site.key.as_bytes())
                        .map_err(|e| e.to_string())?;
                    bundle = Some(crate::ViewerKeyBundle::derive_for_pack(
                        &site.key,
                        &summary.header,
                        &super::device_kem().public_key(),
                        super::EXPIRES,
                    ));
                    Ok(Vec::new())
                })
            },
            |_, _| Ok::<_, Error>(()),
        )
        .unwrap();
    (
        blocks,
        bundle.unwrap(),
        deadbolt_pack::names::hex(id.as_bytes()),
    )
}

#[test]
fn deleted_and_non_autofill_items_are_never_indexed_or_decrypted() {
    for (kind, deleted) in [
        ("login", true),
        ("server", false),
        ("api", false),
        ("database", false),
        ("wifi", false),
        ("membership", false),
    ] {
        let (blocks, bundle, id) =
            fixture(kind, Some("Hidden"), Some("https://example.com"), deleted);
        let keys = bundle.pack_keys();
        let reader = PackReader::open(&blocks, "gen-1.pack").unwrap();
        let index = reader.read_index(&keys).unwrap();
        assert!(
            index
                .lookup_by_key(&keys, &site_key("example.com"))
                .is_empty(),
            "{kind}"
        );
        let parsed = deadbolt_core::ItemId::from_hex(&id).unwrap();
        let item = index.lookup_by_key(&keys, &item_key(parsed.as_bytes()))[0];
        // The secret exists but is corrupt: rejecting eligibility must precede reading it.
        blocks.flip_bit("gen-1.pack", item.secret.off as usize + 40, 3);
        let viewer = PackViewer::open(&blocks, &bundle, NOW)
            .unwrap()
            .with_clock(|| NOW);
        assert!(viewer.lookup_site("example.com").unwrap().is_empty());
        assert_eq!(viewer.lookup_item(&id).unwrap(), None);
        blocks.take_reads();
        assert_eq!(
            viewer.fill_secret(&id),
            Err(ViewerError::NotFound),
            "{kind}"
        );
        let reads = blocks.take_reads();
        assert_eq!(reads.len(), 1);
        assert_eq!(reads[0].offset, item.head.off);
    }
}

/// Two Heads filed under the live item's id key, the deleted one first by
/// offset: both a fill and a lookup skip the dead Head instead of failing on
/// it or answering `None`.
#[test]
fn fill_and_lookup_skip_a_deleted_head_ahead_of_the_live_one() {
    let author = Author::new(DeviceKeys::from_seed(&[61; 32]), NOW * 1000);
    let (mut vault, _) = Vault::create(
        &RecoverySecret::from_bytes([62; 32]),
        &author,
        "viewer",
        "test",
    )
    .unwrap();
    let fields = |password: &str| {
        vec![
            ("username".into(), Field::new(FieldType::Text, "alex")),
            ("password".into(), Field::new(FieldType::Secret, password)),
            (
                "url".into(),
                Field::new(FieldType::Url, "https://example.com/login"),
            ),
        ]
    };
    let (dead, _) = vault
        .transact(
            |w| w.create_item(&author, "login", Some("Gone".into()), fields("dead-pw")),
            |_, _| Ok::<_, Error>(()),
        )
        .unwrap();
    let (live, _) = vault
        .transact(
            |w| w.create_item(&author, "login", Some("Live".into()), fields("live-pw")),
            |_, _| Ok::<_, Error>(()),
        )
        .unwrap();
    vault
        .transact(
            |w| {
                w.write(
                    &author,
                    vec![DataOp::Edit {
                        item: dead,
                        change: Change::Delete { at: Some(NOW) },
                    }],
                )
            },
            |_, _| Ok::<_, Error>(()),
        )
        .unwrap();

    let blocks = MemBlocks::new();
    let mut bundle = None;
    vault
        .transact(
            |w| {
                w.checkpoint(&author, |core, site| {
                    let mut input = pack_input(core, site, 1).map_err(|e| e.to_string())?;
                    let dead_key = item_key(dead.as_bytes());
                    let live_key = item_key(live.as_bytes());
                    let at = input
                        .items
                        .iter()
                        .position(|item| item.keys.contains(&dead_key))
                        .ok_or("no deleted item")?;
                    let dead_item = input.items.remove(at);
                    let at = input
                        .items
                        .iter()
                        .position(|item| item.keys.contains(&live_key))
                        .ok_or("no live item")?;
                    let live_item = input.items.remove(at);
                    input.items = vec![
                        PackItem {
                            keys: vec![live_key.clone()],
                            head: dead_item.head,
                            secret: dead_item.secret,
                        },
                        PackItem {
                            keys: vec![live_key],
                            head: live_item.head,
                            secret: live_item.secret,
                        },
                    ];
                    let summary = pack::write(&blocks, "gen-1.pack", &input, site.key.as_bytes())
                        .map_err(|e| e.to_string())?;
                    bundle = Some(crate::ViewerKeyBundle::derive_for_pack(
                        &site.key,
                        &summary.header,
                        &super::device_kem().public_key(),
                        super::EXPIRES,
                    ));
                    Ok(Vec::new())
                })
            },
            |_, _| Ok::<_, Error>(()),
        )
        .unwrap();

    let viewer = PackViewer::open(&blocks, &bundle.unwrap(), NOW)
        .unwrap()
        .with_clock(|| NOW);
    let id = deadbolt_pack::names::hex(live.as_bytes());
    assert_eq!(
        viewer.lookup_item(&id).unwrap().map(|hit| hit.title),
        Some("Live".to_owned())
    );
    let secret = viewer.fill_secret(&id).unwrap();
    assert_eq!(
        secret.password.as_deref().map(String::as_str),
        Some("live-pw")
    );
}

#[test]
fn unnamed_logins_use_the_url_host_then_username() {
    for name in [None, Some("Example")] {
        let (blocks, bundle, id) =
            fixture("login", name, Some("https://www.example.com/login"), false);
        let viewer = PackViewer::open(&blocks, &bundle, NOW)
            .unwrap()
            .with_clock(|| NOW);
        assert_eq!(
            viewer.lookup_site("example.com").unwrap()[0].title,
            name.unwrap_or("example.com")
        );
        assert_eq!(
            viewer.lookup_item(&id).unwrap().unwrap().title,
            name.unwrap_or("example.com")
        );
    }
    let (blocks, bundle, id) = fixture("login", None, None, false);
    let viewer = PackViewer::open(&blocks, &bundle, NOW)
        .unwrap()
        .with_clock(|| NOW);
    assert_eq!(viewer.lookup_item(&id).unwrap().unwrap().title, "alex");
}

#[test]
fn passkeys_match_only_their_relying_party_even_with_a_saved_url() {
    let (blocks, bundle, id) = fixture("passkey", None, Some("https://example.com"), false);
    let reader = PackReader::open(&blocks, "gen-1.pack").unwrap();
    let keys = bundle.pack_keys();
    assert!(
        reader
            .read_index(&keys)
            .unwrap()
            .lookup_by_key(&keys, &site_key("example.com"))
            .is_empty()
    );
    let viewer = PackViewer::open(&blocks, &bundle, NOW)
        .unwrap()
        .with_clock(|| NOW);
    assert!(viewer.lookup_site("example.com").unwrap().is_empty());
    assert_eq!(viewer.lookup_rp("other.com").unwrap()[0].title, "other.com");
    assert!(viewer.fill_secret(&id).unwrap().passkey.is_some());
}

#[test]
fn a_login_is_offered_on_a_site_sharing_its_credentials_one_way() {
    // Apple's list: twitter.com's logins are offered on x.com, never the reverse.
    let (blocks, bundle, id) = fixture("login", Some("T"), Some("https://twitter.com"), false);
    let viewer = PackViewer::open(&blocks, &bundle, NOW)
        .unwrap()
        .with_clock(|| NOW);
    assert_eq!(viewer.lookup_site("https://x.com").unwrap()[0].item_id, id);
    assert_eq!(
        viewer.lookup_site("https://twitter.com").unwrap()[0].item_id,
        id
    );
    assert!(viewer.lookup_site("https://envato.com").unwrap().is_empty());

    let (blocks, bundle, _) = fixture("login", Some("X"), Some("https://x.com"), false);
    let viewer = PackViewer::open(&blocks, &bundle, NOW)
        .unwrap()
        .with_clock(|| NOW);
    assert!(
        viewer
            .lookup_site("https://twitter.com")
            .unwrap()
            .is_empty()
    );
}

#[test]
fn the_field_named_otp_wins_over_an_earlier_field_of_that_kind() {
    let author = Author::new(DeviceKeys::from_seed(&[71; 32]), NOW * 1000);
    let (mut vault, _) = Vault::create(
        &RecoverySecret::from_bytes([72; 32]),
        &author,
        "viewer",
        "test",
    )
    .unwrap();
    // "a-one-time" sorts first, so only core's name rule can pick "otp".
    let fields = vec![
        (
            "a-one-time".into(),
            Field::new(FieldType::Otp, "JBSWY3DPEHPK3PXP"),
        ),
        ("otp".into(), Field::new(FieldType::Otp, "GEZDGNBVGY3TQOJQ")),
        ("password".into(), Field::new(FieldType::Secret, "pw")),
        (
            "url".into(),
            Field::new(FieldType::Url, "https://example.com"),
        ),
    ];
    let (id, _) = vault
        .transact(
            |w| w.create_item(&author, "login", Some("Otp".into()), fields),
            |_, _| Ok::<_, Error>(()),
        )
        .unwrap();
    let blocks = MemBlocks::new();
    let mut bundle = None;
    vault
        .transact(
            |w| {
                w.checkpoint(&author, |core, site| {
                    let input = pack_input(core, site, 1).map_err(|e| e.to_string())?;
                    let summary = pack::write(&blocks, "gen-1.pack", &input, site.key.as_bytes())
                        .map_err(|e| e.to_string())?;
                    bundle = Some(crate::ViewerKeyBundle::derive_for_pack(
                        &site.key,
                        &summary.header,
                        &super::device_kem().public_key(),
                        super::EXPIRES,
                    ));
                    Ok(Vec::new())
                })
            },
            |_, _| Ok::<_, Error>(()),
        )
        .unwrap();
    let viewer = PackViewer::open(&blocks, &bundle.unwrap(), NOW)
        .unwrap()
        .with_clock(|| NOW);
    let secret = viewer
        .fill_secret(&deadbolt_pack::names::hex(id.as_bytes()))
        .unwrap();
    assert_eq!(
        secret.totp.as_deref().map(String::as_str),
        Some("GEZDGNBVGY3TQOJQ")
    );
}

#[test]
fn a_passkey_without_a_relying_party_still_does_not_index_urls() {
    let with_login = super::core_pack(2);
    let url = with_login
        .state
        .items
        .values()
        .find_map(|item| item.fields.get("url"))
        .unwrap()
        .clone();
    let mut core = super::core_pack(1);
    let item = core.state.items.values_mut().next().unwrap();
    item.fields.insert("url".into(), url);
    item.fields.remove("@name");
    item.fields.remove("rp-id");
    let records = core.split().unwrap();
    let head = deadbolt_core::v2::pack::ItemHead::decode(&records.items[0].head).unwrap();
    let hit = crate::ViewerHit::from_head(&head).unwrap();
    assert_eq!(hit.title, "user0@example.com");
    assert_eq!(
        crate::item::keys_of(head.id.as_bytes(), Some(&hit)).unwrap(),
        [item_key(head.id.as_bytes())]
    );
}

#[test]
fn heads_with_a_push_field_have_no_autofill_keys() {
    use deadbolt_core::PushRegistration;
    use deadbolt_core::v2::pack::ItemHead;

    let author = Author::new(DeviceKeys::from_seed(&[73; 32]), NOW * 1000);
    let (mut vault, _) =
        Vault::create(&RecoverySecret::from_bytes([74; 32]), &author, "v", "t").unwrap();
    for (i, field_type) in [(0, FieldType::Text), (1, FieldType::Secret)] {
        let mut op = super::create(i);
        let DataOp::Create { fields, .. } = &mut op else {
            unreachable!()
        };
        fields.insert(
            PushRegistration::FIELD.into(),
            Field::new(field_type, "reserved"),
        );
        vault
            .transact(|w| w.create_items(&author, [op]), |_, _| Ok::<_, Error>(()))
            .unwrap();
    }
    vault
        .transact(
            |w| {
                w.checkpoint(&author, |core, site| {
                    let input = pack_input(core, site, 1).unwrap();
                    assert_eq!(input.items.len(), 2);
                    for item in input.items {
                        let head = ItemHead::decode(&item.head).unwrap();
                        assert_eq!(item.keys, [item_key(head.id.as_bytes())]);
                        assert!(crate::ViewerHit::from_head(&head).is_none());
                    }
                    Ok(Vec::new())
                })
            },
            |_, _| Ok::<_, Error>(()),
        )
        .unwrap();
}
