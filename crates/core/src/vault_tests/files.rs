//! Items projected without file contents: what a listing, a tag list, a
//! health memo or autofill reads must be identical, and only the megabytes
//! are left behind.

use crate::listing::{detail, label, searchable};
use crate::vault::testing::{author, vault};
use crate::{DataOp, Field, FieldType};

/// A file field holding `bytes` zeroes, named `name`.
fn attachment(name: &str, bytes: usize) -> Field {
    Field::new(
        FieldType::File,
        crate::item::file_value(name, &vec![0u8; bytes]).to_string(),
    )
}

fn text(name: &str, value: &str) -> (String, Field) {
    (name.into(), Field::new(FieldType::Text, value))
}

#[test]
fn a_projection_without_files_reads_the_same_and_keeps_each_size() {
    const SCAN: usize = 64 * 1024;
    const RECEIPT: usize = 4096;
    let secret = author(9);
    let (mut v, _) = vault(&secret, "personal");

    v.create_item_with(
        &secret,
        "document",
        Some("Passport scan".into()),
        [("file".into(), attachment("passport.png", SCAN))],
        false,
        ["travel".to_string()],
    )
    .unwrap();
    v.create_item_with(
        &secret,
        "login",
        Some("Bank".into()),
        [
            (
                "url".into(),
                Field::new(FieldType::Url, "https://bank.example.com"),
            ),
            text("username", "alex"),
            (
                "password".into(),
                Field::new(FieldType::Secret, "Vq7#mRz2!pKx9"),
            ),
            ("receipt".into(), attachment("receipt.pdf", RECEIPT)),
        ],
        true,
        ["work".to_string(), "work/bank".to_string()],
    )
    .unwrap();
    let (gone, _) = v
        .create_item(
            &secret,
            "document",
            Some("Old scan".into()),
            [("file".into(), attachment("old.png", 1024))],
        )
        .unwrap();
    v.write(&secret, vec![DataOp::delete(gone)]).unwrap();

    let whole = v.items();
    let lean = v.items_without_files();
    assert_eq!(whole.len(), 2);
    assert_eq!(lean.len(), whole.len());
    for (full, light) in whole.iter().zip(&lean) {
        assert_eq!(full.id, light.id);
        assert_eq!(full.kind, light.kind);
        assert_eq!(full.name, light.name);
        assert_eq!(full.favorite, light.favorite);
        assert_eq!(full.tags, light.tags);
        assert_eq!(full.password_entry, light.password_entry);
        assert_eq!(full.password_changed, light.password_changed);
        assert_eq!(full.ignored, light.ignored);
        assert_eq!(full.deleted, light.deleted);
        // Everything a client reads from one is the same.
        assert_eq!(label(full), label(light));
        assert_eq!(detail(full), detail(light));
        assert_eq!(searchable(full), searchable(light));
        for (name, field) in &full.fields {
            if field.kind != FieldType::File {
                assert_eq!(light.fields[name].value, field.value, "{name}");
                continue;
            }
            // The name stays, the contents go, the size is kept.
            let (file_name, contents) = crate::item::file_parts(&field.value);
            assert!(contents.is_some(), "{name} holds its contents whole");
            assert_eq!(light.fields[name].value.as_str(), file_name, "{name}");
            let size = if name == "receipt" { RECEIPT } else { SCAN };
            assert_eq!(full.file_size(name), Some(size), "{name}");
            assert_eq!(light.file_size(name), Some(size), "{name}");
            assert_eq!(light.file_sizes[name.as_str()], size, "{name}");
        }
        assert!(full.file_sizes.is_empty(), "a whole item needs no sizes");
    }
    // A path that only needs one item's whole contents asks for it by id.
    let scan = whole.iter().find(|i| i.kind == "document").unwrap();
    let light = v.item(&scan.id).unwrap();
    assert_eq!(light, *scan);
    assert_eq!(v.item(&gone).unwrap().file_size("file"), Some(1024));
}

#[test]
fn kinds_tags_and_deleted_items_project_without_touching_other_items() {
    let secret = author(10);
    let (mut v, _) = vault(&secret, "personal");
    for (kind, name) in [
        ("login", "Bank"),
        ("document", "Scan"),
        ("note", "Recipe"),
        ("login", "Mail"),
    ] {
        v.create_item_with(
            &secret,
            kind,
            Some(name.into()),
            [("file".into(), attachment(name, 2048))],
            false,
            [format!("tag-{name}")],
        )
        .unwrap();
    }

    let mut logins: Vec<String> = v
        .iter_items_of_kind("login")
        .map(|i| i.name.unwrap_or_default())
        .collect();
    logins.sort();
    assert_eq!(logins, ["Bank", "Mail"]);
    let documents: Vec<_> = v.iter_items_of_kind("document").collect();
    assert_eq!(documents.len(), 1);
    assert_eq!(documents[0].file_size("file"), Some(2048));

    // Tags alone, in id order, exactly what each item holds.
    let lean = v.items_without_files();
    let sets: Vec<_> = v.iter_tags().collect();
    assert_eq!(
        sets,
        lean.iter().map(|i| i.tags.clone()).collect::<Vec<_>>()
    );
    assert!(sets.iter().all(|t| t.len() == 1));

    // Deleted items list the same either way, without their contents.
    let scan = documents[0].id;
    v.write(&secret, vec![DataOp::delete(scan)]).unwrap();
    let full = v.deleted();
    let light = v.deleted_without_files();
    assert_eq!(full.len(), 1);
    assert_eq!(light.len(), 1);
    assert_eq!(full[0].at, light[0].at);
    assert_eq!(full[0].item.id, light[0].item.id);
    assert_eq!(detail(&full[0].item), Some("2.0 KB".to_string()));
    assert_eq!(detail(&full[0].item), detail(&light[0].item));
    assert_eq!(light[0].item.file_size("file"), Some(2048));
    assert_eq!(lean.len(), 4, "nothing live was lost");
}

#[test]
fn attachments_named_like_plain_fields_read_the_same_projected() {
    const SPEC: usize = 4096;
    let secret = author(11);
    let (mut v, _) = vault(&secret, "personal");
    // `name` and `url` are fields other kinds read by name. On an identity
    // they are extra fields, so an attachment can take either: the whole item
    // then holds a payload where the lean one holds the file's name.
    let (identity, _) = v
        .create_item_with(
            &secret,
            "identity",
            None,
            [
                ("name".into(), attachment("passport.png", SPEC)),
                ("url".into(), attachment("files.example.com", SPEC)),
            ],
            false,
            ["travel".to_string()],
        )
        .unwrap();
    // A document's label comes from its own `file`, and only while that field
    // really holds a file.
    let (scan, _) = v
        .create_item_with(
            &secret,
            "document",
            None,
            [("file".into(), attachment("scan.png", SPEC))],
            false,
            Vec::<String>::new(),
        )
        .unwrap();
    for id in [identity, scan] {
        let whole = v.item(&id).unwrap();
        let lean = v.item_without_files(&id).unwrap();
        assert_eq!(label(&whole), label(&lean), "{id}");
        assert_eq!(detail(&whole), detail(&lean), "{id}");
        assert_eq!(searchable(&whole), searchable(&lean), "{id}");
    }
    assert_eq!(label(&v.item_without_files(&scan).unwrap()), "scan.png");
}
