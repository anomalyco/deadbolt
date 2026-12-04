use deadbolt_core::v2::KemSecret;
use deadbolt_pack::{Blocks, MemBlocks};

use super::{NOW, bundle_for, head, write_pack};
use crate::{
    PackViewer, ViewerError, open_export, parse_phone_key, phone_key_fingerprint, phone_key_text,
    seal_export,
};

fn phone() -> KemSecret {
    KemSecret::from_bytes(&[7; 32])
}

/// A pack of `items` items, its bundle, and the export sealed to `phone()`.
fn export(items: usize) -> (Vec<u8>, crate::ViewerKeyBundle, Vec<u8>) {
    let blocks = MemBlocks::new();
    let summary = write_pack(&blocks, items, 2);
    let pack = blocks.read_all("gen-2.pack").unwrap();
    let bundle = bundle_for(&summary);
    let sealed = seal_export(&bundle, &phone().public_key(), &pack).unwrap();
    (pack, bundle, sealed)
}

#[test]
fn a_phone_key_reads_back_and_refuses_a_typo() {
    let public = phone().public_key();
    let text = phone_key_text(&public);
    assert!(text.starts_with("dbphone1"));
    assert_eq!(text.len(), 8 + 56);
    assert_eq!(parse_phone_key(&text).unwrap(), public);
    // Case, spaces and dashes are the person's, not the key's.
    let spaced = format!(" {}-{} ", text[..20].to_uppercase(), &text[20..]);
    assert_eq!(parse_phone_key(&spaced).unwrap(), public);

    let mut typo = text.clone().into_bytes();
    typo[30] = if typo[30] == b'a' { b'b' } else { b'a' };
    let typo = String::from_utf8(typo).unwrap();
    assert!(matches!(
        parse_phone_key(&typo),
        Err(ViewerError::InvalidInput { .. })
    ));
    for bad in ["", "dbphone1", &text[8..], &text[..text.len() - 1]] {
        assert!(parse_phone_key(bad).is_err(), "{bad:?}");
    }
    let fingerprint = phone_key_fingerprint(&public);
    assert_eq!(fingerprint.len(), 9);
    assert_ne!(
        fingerprint,
        phone_key_fingerprint(&KemSecret::from_bytes(&[8; 32]).public_key())
    );
}

#[test]
fn the_phone_opens_the_pack_and_bundle_the_desktop_sealed() {
    let (pack, bundle, sealed) = export(20);
    let opened = open_export(&phone(), &sealed).unwrap();
    assert_eq!(opened.bundle, bundle);
    assert_eq!(opened.pack, &pack[..]);
    assert_eq!(opened.header.generation, 2);

    let blocks = MemBlocks::new();
    blocks.create_new("gen-2.pack", opened.pack).unwrap();
    let viewer = PackViewer::open(&blocks, &opened.bundle, NOW)
        .unwrap()
        .with_clock(|| NOW);
    let mut expected: Vec<_> = (0..20).map(head).collect();
    expected.sort_by_key(|hit| hit.title.to_lowercase());
    assert_eq!(viewer.list().unwrap(), expected);
}

#[test]
fn only_the_phone_it_was_sealed_to_opens_an_export() {
    let (_, _, sealed) = export(3);
    assert!(matches!(
        open_export(&KemSecret::from_bytes(&[8; 32]), &sealed),
        Err(ViewerError::WrongKey)
    ));
}

#[test]
fn an_altered_export_is_refused() {
    let (_, _, sealed) = export(3);
    // Every part: the prefix, the wrap, the nonce, the sealed bundle, and
    // the pack (whose hash the AAD carries).
    for at in [0, 5, 6, 90, 120, 200, sealed.len() - 1] {
        let mut bad = sealed.clone();
        bad[at] ^= 1;
        assert!(open_export(&phone(), &bad).is_err(), "byte {at}");
    }
    for len in [0, 10, 300] {
        assert!(
            open_export(&phone(), &sealed[..len]).is_err(),
            "{len} bytes"
        );
    }
}

#[test]
fn a_bundle_is_sealed_only_with_the_pack_it_opens() {
    let blocks = MemBlocks::new();
    let one = bundle_for(&write_pack(&blocks, 3, 1));
    write_pack(&blocks, 4, 2);
    let other = blocks.read_all("gen-2.pack").unwrap();
    assert!(matches!(
        seal_export(&one, &phone().public_key(), &other),
        Err(ViewerError::Corrupt { .. })
    ));
}
