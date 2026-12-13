use deadbolt_core::v2::KemSecret;
use deadbolt_pack::objects::list_outbox;
use deadbolt_pack::{Blocks, MemBlocks};
use zeroize::Zeroizing;

use super::{VAULT, device_kem, item_id};
use crate::{OutboxMutation, ViewerError, drain_outbox, open_entry, queue_save};

fn login(password: &str) -> OutboxMutation {
    OutboxMutation::SaveLogin {
        target_item_id: None,
        url: "https://example.com/login".into(),
        username: "alex@example.com".into(),
        password: Zeroizing::new(password.into()),
        title: Some("Example".into()),
    }
}

fn queue(blocks: &MemBlocks, mutation: &OutboxMutation) -> String {
    queue_save(
        blocks,
        &VAULT,
        &device_kem().public_key(),
        mutation,
        super::NOW * 1000,
    )
    .unwrap()
}

#[test]
fn legacy_save_login_has_no_update_target() {
    let json = r#"{"op":"save_login","url":"https://example.com/login","username":"alex@example.com","password":"pw","title":"Example"}"#;
    assert_eq!(
        serde_json::from_str::<OutboxMutation>(json).unwrap(),
        login("pw")
    );
}

#[test]
fn the_app_drains_what_the_viewer_queued() {
    let blocks = MemBlocks::new();
    let mutations = [
        login("hunter2"),
        OutboxMutation::SavePasskey {
            item_id: None,
            rp_id: "example.com".into(),
            user_name: "alex".into(),
            display_name: None,
            user_handle: "aGFuZGxl".into(),
            credential_id: "Y3JlZA".into(),
            private_key: Zeroizing::new("cGtjczg".into()),
            title: None,
        },
        OutboxMutation::TouchUsed {
            item_id: item_id(3),
            used_unix: 1_800_000_000,
        },
    ];
    let mut names: Vec<String> = mutations.iter().map(|m| queue(&blocks, m)).collect();
    names.sort();
    for name in &names {
        assert!(
            name.starts_with("outbox/") && name.ends_with(".wrap"),
            "{name}"
        );
        // Sealed: the password is nowhere in the bytes.
        let bytes = blocks.file(name).unwrap();
        assert!(!bytes.windows(7).any(|w| w == b"hunter2"));
    }
    assert_eq!(list_outbox(&blocks).unwrap(), names);

    let mut seen = Vec::new();
    let drained = drain_outbox(&blocks, &VAULT, &device_kem(), |name, mutation| {
        seen.push((name.to_owned(), mutation));
        Ok(())
    })
    .unwrap();
    assert_eq!(drained.applied, names);
    assert!(drained.rejected.is_empty());
    assert!(list_outbox(&blocks).unwrap().is_empty());
    let mut got: Vec<OutboxMutation> = seen.into_iter().map(|(_, m)| m).collect();
    for want in &mutations {
        let at = got.iter().position(|m| m == want).unwrap();
        got.remove(at);
    }
    assert!(got.is_empty());
}

#[test]
fn only_the_apps_kem_secret_opens_an_entry() {
    let blocks = MemBlocks::new();
    let name = queue(&blocks, &login("hunter2"));
    let entry = blocks.file(&name).unwrap();
    let other = KemSecret::from_bytes(&[8; 32]);
    assert_eq!(
        open_entry(&VAULT, &other, &name, &entry).unwrap_err(),
        ViewerError::WrongKey
    );
    let drained = drain_outbox(&blocks, &VAULT, &other, |_, _| panic!("applied")).unwrap();
    assert_eq!(drained.rejected.len(), 1);
    // Left on disk for the right key.
    assert_eq!(list_outbox(&blocks).unwrap(), std::slice::from_ref(&name));
    assert_eq!(
        open_entry(&VAULT, &device_kem(), &name, &entry).unwrap(),
        login("hunter2")
    );
}

#[test]
fn altered_moved_or_misfiled_entries_never_open() {
    let blocks = MemBlocks::new();
    let name = queue(&blocks, &login("hunter2"));
    let entry = blocks.file(&name).unwrap();
    let kem = device_kem();
    let len = entry.len();
    // The suite, the wrap's ephemeral key and ciphertext, the nonce, the body.
    for at in [5, 6, 40, 90, 100, 130, len - 1] {
        let mut bad = entry.clone();
        bad[at] ^= 1;
        assert_eq!(
            open_entry(&VAULT, &kem, &name, &bad).unwrap_err(),
            ViewerError::WrongKey,
            "flip at {at}"
        );
    }
    for at in [0, 4] {
        let mut bad = entry.clone();
        bad[at] ^= 1;
        assert!(matches!(
            open_entry(&VAULT, &kem, &name, &bad),
            Err(ViewerError::Corrupt { .. })
        ));
    }
    assert!(matches!(
        open_entry(&VAULT, &kem, &name, &entry[..50]),
        Err(ViewerError::Corrupt { .. })
    ));
    // A copy under another name is not a second save.
    let copy = format!("outbox/{}.wrap", "0".repeat(32));
    assert_eq!(
        open_entry(&VAULT, &kem, &copy, &entry).unwrap_err(),
        ViewerError::WrongKey
    );
    assert!(matches!(
        open_entry(&VAULT, &kem, "outbox/x.wrap", &entry),
        Err(ViewerError::Corrupt { .. })
    ));
    // Nor is it another vault's.
    assert_eq!(
        open_entry(&[0xee; 32], &kem, &name, &entry).unwrap_err(),
        ViewerError::WrongKey
    );
}

#[test]
fn padding_hides_a_passwords_length() {
    let blocks = MemBlocks::new();
    let short = queue(&blocks, &login("a"));
    let long = queue(&blocks, &login(&"b".repeat(64)));
    assert_eq!(
        blocks.file(&short).unwrap().len(),
        blocks.file(&long).unwrap().len()
    );
}

#[test]
fn a_failed_apply_keeps_the_entry_queued() {
    let blocks = MemBlocks::new();
    let name = queue(&blocks, &login("hunter2"));
    let failed = drain_outbox(&blocks, &VAULT, &device_kem(), |_, _| {
        Err(ViewerError::invalid("vault locked"))
    });
    assert!(failed.is_err());
    assert_eq!(list_outbox(&blocks).unwrap(), [name]);
    assert!(blocks.delete("outbox/missing.wrap").is_ok());
}

#[test]
fn oversized_mutations_are_refused() {
    let blocks = MemBlocks::new();
    let huge = login(&"x".repeat(crate::outbox::MAX_MUTATION_LEN));
    assert!(matches!(
        queue_save(
            &blocks,
            &VAULT,
            &device_kem().public_key(),
            &huge,
            super::NOW * 1000
        ),
        Err(ViewerError::InvalidInput { .. })
    ));
    assert!(list_outbox(&blocks).unwrap().is_empty());
}

#[test]
fn debug_leaves_secrets_out() {
    let shown = format!("{:?}", login("hunter2"));
    assert!(!shown.contains("hunter2") && shown.contains("alex@example.com"));
}

#[test]
fn mutations_drain_in_chronological_order() {
    let blocks = MemBlocks::new();
    let times = [
        0xfe,
        0xff,
        0x100,
        0xffff,
        0x10000,
        super::NOW * 1000,
        (1 << 48) - 1,
    ];
    let mut expected = Vec::new();
    let mut names = Vec::new();
    for now_ms in times {
        let mutation = login(&format!("password-{now_ms}"));
        let name = queue_save(
            &blocks,
            &VAULT,
            &device_kem().public_key(),
            &mutation,
            now_ms,
        )
        .unwrap();
        assert!(name.starts_with(&format!("outbox/{now_ms:012x}")));
        names.push(name);
        expected.push(mutation);
    }
    assert_eq!(list_outbox(&blocks).unwrap(), names);
    let mut replayed = Vec::new();
    let drained = drain_outbox(&blocks, &VAULT, &device_kem(), |_, mutation| {
        replayed.push(mutation);
        Ok(())
    })
    .unwrap();
    assert_eq!(replayed, expected);
    assert_eq!(drained.applied, names);
    assert!(drained.rejected.is_empty());
    assert!(list_outbox(&blocks).unwrap().is_empty());
}

#[test]
fn an_out_of_range_timestamp_is_not_silently_truncated() {
    let blocks = MemBlocks::new();
    assert!(matches!(
        queue_save(
            &blocks,
            &VAULT,
            &device_kem().public_key(),
            &login("pw"),
            1 << 48
        ),
        Err(ViewerError::InvalidInput { .. })
    ));
    assert!(list_outbox(&blocks).unwrap().is_empty());
}

#[test]
fn drain_outbox_rejects_out_of_bounds_entries_without_reading_bytes() {
    let blocks = MemBlocks::new();
    let too_small = format!("outbox/{}.wrap", "1".repeat(32));
    let too_big = format!("outbox/{}.wrap", "2".repeat(32));
    blocks
        .create_new(&too_small, &[0u8; crate::outbox::BODY_OFF - 1])
        .unwrap();
    blocks
        .create_new(&too_big, &vec![0u8; crate::outbox::MAX_ENTRY_LEN + 1])
        .unwrap();
    blocks.take_reads();

    let drained = drain_outbox(&blocks, &VAULT, &device_kem(), |_, _| {
        panic!("out-of-bounds entry must not apply")
    })
    .unwrap();
    assert!(drained.applied.is_empty());
    assert_eq!(drained.rejected.len(), 2);
    assert!(
        drained
            .rejected
            .iter()
            .all(|(_, err)| matches!(err, ViewerError::Corrupt { .. }))
    );
    assert!(
        blocks.take_reads().is_empty(),
        "drain_outbox must check size before reading file bytes"
    );
}

#[test]
fn read_entry_and_drain_outbox_skip_not_found_from_size() {
    use deadbolt_pack::BlockReader;
    use deadbolt_pack::blocks::{MemLock, MemReader};

    struct VanishingSizeReader(MemReader, String);
    impl BlockReader for VanishingSizeReader {
        fn size(&self) -> deadbolt_pack::Result<u64> {
            Err(deadbolt_pack::Error::NotFound {
                name: self.1.clone(),
            })
        }
        fn read_range(&self, offset: u64, len: usize) -> deadbolt_pack::Result<Vec<u8>> {
            self.0.read_range(offset, len)
        }
        fn read_all(&self) -> deadbolt_pack::Result<Vec<u8>> {
            self.0.read_all()
        }
    }

    struct VanishingBlocks(MemBlocks);
    impl Blocks for VanishingBlocks {
        type Reader = VanishingSizeReader;
        type Lock = MemLock;
        fn create_new(&self, name: &str, bytes: &[u8]) -> deadbolt_pack::Result<()> {
            self.0.create_new(name, bytes)
        }
        fn append_sync(&self, name: &str, bytes: &[u8]) -> deadbolt_pack::Result<u64> {
            self.0.append_sync(name, bytes)
        }
        fn open_read(&self, name: &str) -> deadbolt_pack::Result<Self::Reader> {
            Ok(VanishingSizeReader(
                self.0.open_read(name)?,
                name.to_owned(),
            ))
        }
        fn list_prefix(&self, prefix: &str) -> deadbolt_pack::Result<Vec<String>> {
            self.0.list_prefix(prefix)
        }
        fn delete(&self, name: &str) -> deadbolt_pack::Result<bool> {
            self.0.delete(name)
        }
        fn truncate_tail(&self, name: &str, len: u64) -> deadbolt_pack::Result<()> {
            self.0.truncate_tail(name, len)
        }
        fn try_lock_writer(&self) -> deadbolt_pack::Result<Self::Lock> {
            self.0.try_lock_writer()
        }
    }

    let inner = MemBlocks::new();
    let name = queue(&inner, &login("pw"));
    let vanishing = VanishingBlocks(inner.clone());
    assert_eq!(crate::read_entry(&vanishing, &name).unwrap(), None);
    let drained = drain_outbox(&vanishing, &VAULT, &device_kem(), |_, _| {
        panic!("vanished entry must not apply")
    })
    .unwrap();
    assert!(drained.applied.is_empty());
    assert!(drained.rejected.is_empty());
    assert_eq!(
        crate::read_entry(&inner, &name).unwrap(),
        Some(inner.file(&name).unwrap())
    );
}
