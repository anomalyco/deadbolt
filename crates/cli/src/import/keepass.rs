//! Importing a KeePass `.kdbx` database. `Database::open` decrypts the
//! container (Passbolt exports KDBX 3.1; KeePassXC writes 4.x), and this maps
//! its groups and entries to deadbolt items.
//!
//! Nothing here prints a value: a value that does not fit its field is counted
//! as a warning, and an entry that cannot be imported never stops the others.

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use deadbolt_core::FieldType;
use keepass::db::{EntryRef, GroupRef, Value};
use keepass::{Database, DatabaseKey};

use super::{ATTACHMENT, BAD_OTP, BAD_VALUE, Builder, Imported, Summary, item_name, tags};
use crate::protocol::{ImportReport, ImportSource};

/// KeePass 2.x's signature: `9AA2D903 B54BFB67`, little endian.
const SIGNATURE: [u8; 8] = [0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5];

/// Whether `path` starts like a KeePass 2.x database.
pub fn is_kdbx(path: &Path) -> bool {
    use std::io::Read;

    let mut magic = [0; SIGNATURE.len()];
    std::fs::File::open(path)
        .is_ok_and(|mut file| file.read_exact(&mut magic).is_ok() && magic == SIGNATURE)
}

/// Opens `path` with `passphrase` (empty when the database has none) and
/// `key_file`, when the database protects it with one, and maps every group
/// and entry: a group becomes a tag, and an entry a login.
pub fn import(
    path: &Path,
    passphrase: &str,
    key_file: Option<&Path>,
) -> Result<(Vec<Imported>, ImportReport)> {
    if passphrase.is_empty() && key_file.is_none() {
        bail!("the database needs a passphrase or a key file");
    }
    // A key file alone is a complete key: `with_password("")` would add an
    // empty password element and never open the database.
    let mut key = DatabaseKey::new();
    if !passphrase.is_empty() {
        key = key.with_password(passphrase);
    }
    if let Some(path) = key_file {
        let mut file = std::fs::File::open(path)
            .with_context(|| format!("opening the key file {}", path.display()))?;
        key = key
            .with_keyfile(&mut file)
            .with_context(|| format!("reading the key file {}", path.display()))?;
    }
    let mut file =
        std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let database = Database::open(&mut file, key).map_err(|error| match error {
        keepass::error::DatabaseOpenError::Key(_)
        | keepass::error::DatabaseOpenError::Cryptography(_) => {
            anyhow!("the database did not open: wrong passphrase or key file")
        }
        error => anyhow!("{error}"),
    })?;
    // The recycle bin's entries were deleted: they are not part of the export.
    let recycle_bin = database.meta.recyclebin_uuid.map(|id| id.to_string());
    let mut summary = Summary::new(ImportSource::Keepass);
    let mut items = Vec::new();
    walk(
        database.root(),
        &mut Vec::new(),
        recycle_bin.as_deref(),
        &mut items,
        &mut summary,
        true,
    );
    Ok((items, summary.report()))
}

fn walk(
    group: GroupRef<'_>,
    path: &mut Vec<String>,
    recycle_bin: Option<&str>,
    items: &mut Vec<Imported>,
    summary: &mut Summary,
    root: bool,
) {
    if recycle_bin.is_some_and(|id| group.id().uuid().to_string() == id) {
        return;
    }
    // The root group is the database itself, not a folder: its name is not a
    // tag (Passbolt calls it "passbolt export").
    let name = group.name.trim();
    let pushed = !root && !name.is_empty();
    if pushed {
        path.push(name.to_string());
    }
    for entry in group.entries() {
        if let Some(item) = map_entry(&entry, path, summary) {
            items.push(item);
        }
    }
    for child in group.groups() {
        walk(child, path, recycle_bin, items, summary, false);
    }
    if pushed {
        path.pop();
    }
}

fn map_entry(entry: &EntryRef<'_>, path: &[String], summary: &mut Summary) -> Option<Imported> {
    let mut builder = Builder::new("login");
    builder.known_or_extra(
        "username",
        entry.get_username().map(str::to_string),
        BAD_VALUE,
        summary,
    );
    builder.known_or_extra(
        "password",
        entry.get_password().map(str::to_string),
        BAD_VALUE,
        summary,
    );
    builder.urls(entry.get_url().map(str::to_string), summary);
    builder.known_or_extra(
        "notes",
        entry.get("Notes").map(str::to_string),
        BAD_VALUE,
        summary,
    );
    builder.known_or_extra("otp", otp(entry), BAD_OTP, summary);

    for (name, field) in &entry.fields {
        if is_standard(name) {
            continue;
        }
        let Some(value) = entry.get(name) else {
            continue;
        };
        let kind = match field {
            Value::Protected(_) => FieldType::Secret,
            Value::Unprotected(_) => FieldType::Text,
        };
        builder.extra(&super::field_name(name), kind, value.to_string());
    }

    let mut item = builder.finish(
        "login",
        item_name(entry.get_title().map(str::to_string)),
        summary,
    )?;
    item.tags = entry_tags(path, &entry.tags);
    summary.add(&item);
    let attachments = entry.attachments().count();
    if attachments > 0 {
        summary.drop_some(ATTACHMENT, attachments);
    }
    Some(item)
}

/// A KeePass entry's fields that became deadbolt fields of their own, so they
/// are not also kept as extra ones.
fn is_standard(name: &str) -> bool {
    matches!(
        name,
        "Title" | "UserName" | "Password" | "URL" | "Notes" | "otp"
    ) || name.starts_with("TimeOtp-")
}

/// The entry's own tags and the group it is in, as `Work/AWS` for a subgroup:
/// the root group is the database's name, not a folder, so `path` never
/// starts with it.
fn entry_tags(path: &[String], own: &[String]) -> BTreeSet<String> {
    let mut raw: Vec<String> = own.to_vec();
    if !path.is_empty() {
        raw.push(path.join("/"));
    }
    tags::collect(raw)
}

/// The entry's one-time password as an `otpauth://` URI: KeePassXC's `otp`
/// field when it has one, else the `TimeOtp-*` fields. A value deadbolt cannot
/// read is kept as an extra field, counted, rather than dropped.
fn otp(entry: &EntryRef<'_>) -> Option<String> {
    if let Some(value) = entry.get("otp") {
        return Some(value.to_string());
    }
    let secret: String = entry
        .get("TimeOtp-Secret-Base32")?
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let algorithm = entry.get("TimeOtp-Algorithm").map_or("SHA1", algorithm);
    let digits = entry.get("TimeOtp-Length").unwrap_or("6");
    let period = entry.get("TimeOtp-Period").unwrap_or("30");
    Some(format!(
        "otpauth://totp/deadbolt?secret={}&algorithm={}&digits={}&period={}",
        secret.replace('=', "%3D"),
        algorithm,
        digits,
        period
    ))
}

/// KeePass names its algorithms `HMAC-SHA-n`; deadbolt knows `SHA-n`.
fn algorithm(value: &str) -> &str {
    match value.to_ascii_uppercase().replace(['-', '_'], "").as_str() {
        "HMACSHA1" | "SHA1" => "SHA1",
        "HMACSHA256" | "SHA256" => "SHA256",
        "HMACSHA512" | "SHA512" => "SHA512",
        _ => value,
    }
}

#[allow(clippy::unwrap_used)]
#[cfg(test)]
mod tests {
    use super::*;

    fn database() -> Database {
        Database::new()
    }

    fn entry(group: &mut keepass::db::GroupMut<'_>, title: &str) {
        let mut entry = group.add_entry();
        entry.set_unprotected("Title", title);
    }

    #[test]
    fn maps_a_login_with_its_one_time_password() {
        let mut database = database();
        {
            let mut root = database.root_mut();
            let mut entry = root.add_entry();
            entry.set_unprotected("Title", "Example");
            entry.set_unprotected("UserName", "sam");
            entry.set_protected("Password", "hunter2");
            entry.set_unprotected("URL", "https://example.com/login");
            entry.set_unprotected("Notes", "line one\nline two");
            entry.set_protected("TimeOtp-Secret-Base32", "JBSWY3DPEHPK3PXP");
            entry.set_unprotected("TimeOtp-Algorithm", "HMAC-SHA-1");
            entry.set_unprotected("TimeOtp-Length", "6");
            entry.set_unprotected("TimeOtp-Period", "30");
        }

        let (items, report) = import_database(&database);
        assert_eq!(report.new.get("login"), Some(&1));
        let item = &items[0];
        assert_eq!(item.name.as_deref(), Some("Example"));
        assert_eq!(item.fields["username"].value.as_str(), "sam");
        assert_eq!(item.fields["password"].value.as_str(), "hunter2");
        assert_eq!(
            item.fields["url"].value.as_str(),
            "https://example.com/login"
        );
        assert_eq!(item.fields["notes"].value.as_str(), "line one\nline two");
        assert!(
            deadbolt_core::totp::Totp::parse(&item.fields["otp"].value).is_ok(),
            "the otp field must be a TOTP deadbolt reads"
        );
        assert!(item.tags.is_empty());
    }

    #[test]
    fn a_subgroup_becomes_a_tag() {
        let mut database = database();
        {
            let mut root = database.root_mut();
            let mut work = root.add_group();
            work.name = "Work".into();
            entry(&mut work, "Mail");
        }

        let (items, _) = import_database(&database);
        assert_eq!(
            items[0].tags.iter().collect::<Vec<_>>(),
            vec!["Work"],
            "the root group is the database's name, not a tag"
        );
    }

    #[test]
    fn a_bad_one_time_password_is_kept_and_counted() {
        let mut database = database();
        {
            let mut root = database.root_mut();
            let mut entry = root.add_entry();
            entry.set_unprotected("Title", "Broken");
            entry.set_unprotected("TimeOtp-Secret-Base32", "not base32!");
        }

        let (items, report) = import_database(&database);
        assert_eq!(items.len(), 1);
        assert!(report.warnings.iter().any(|t| t.one.contains("one-time")));
    }

    #[test]
    fn attachments_are_counted_and_left_out() {
        let mut database = database();
        {
            let mut root = database.root_mut();
            let mut entry = root.add_entry();
            entry.set_unprotected("Title", "With a file");
            entry.add_attachment("a.txt", Value::Unprotected(b"hello".to_vec()));
        }

        let (_, report) = import_database(&database);
        assert!(report.dropped.iter().any(|t| t.one == "attachment"));
    }

    #[test]
    fn opens_a_password_protected_database() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.kdbx");
        let mut database = database();
        {
            let mut root = database.root_mut();
            let mut entry = root.add_entry();
            entry.set_unprotected("Title", "Saved");
            entry.set_protected("Password", "hunter2");
        }
        database
            .save(
                &mut std::fs::File::create(&path).unwrap(),
                DatabaseKey::new().with_password("pw"),
            )
            .unwrap();

        let (items, report) = import(&path, "pw", None).unwrap();
        assert_eq!(report.new.get("login"), Some(&1));
        assert_eq!(items[0].name.as_deref(), Some("Saved"));
        assert_eq!(items[0].fields["password"].value.as_str(), "hunter2");
    }

    #[test]
    fn opens_a_keyfile_only_database() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("test.key");
        std::fs::write(&key_path, [7u8; 32]).unwrap();
        let path = dir.path().join("test.kdbx");
        let mut database = database();
        {
            let mut root = database.root_mut();
            let mut entry = root.add_entry();
            entry.set_unprotected("Title", "Saved");
            entry.set_protected("Password", "hunter2");
        }
        let mut key_file = std::fs::File::open(&key_path).unwrap();
        database
            .save(
                &mut std::fs::File::create(&path).unwrap(),
                DatabaseKey::new().with_keyfile(&mut key_file).unwrap(),
            )
            .unwrap();

        let (items, report) = import(&path, "", Some(&key_path)).unwrap();
        assert_eq!(report.new.get("login"), Some(&1));
        assert_eq!(items[0].name.as_deref(), Some("Saved"));
        assert_eq!(items[0].fields["password"].value.as_str(), "hunter2");
    }

    #[test]
    fn opens_a_database_with_a_passphrase_and_a_key_file() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("test.key");
        std::fs::write(&key_path, [7u8; 32]).unwrap();
        let path = dir.path().join("test.kdbx");
        let mut database = database();
        {
            let mut root = database.root_mut();
            let mut entry = root.add_entry();
            entry.set_unprotected("Title", "Saved");
            entry.set_protected("Password", "hunter2");
        }
        let mut key_file = std::fs::File::open(&key_path).unwrap();
        database
            .save(
                &mut std::fs::File::create(&path).unwrap(),
                DatabaseKey::new()
                    .with_password("pw")
                    .with_keyfile(&mut key_file)
                    .unwrap(),
            )
            .unwrap();

        let (items, report) = import(&path, "pw", Some(&key_path)).unwrap();
        assert_eq!(report.new.get("login"), Some(&1));
        assert_eq!(items[0].fields["password"].value.as_str(), "hunter2");
    }

    #[test]
    fn an_empty_passphrase_needs_a_key_file() {
        let error = import(Path::new("missing.kdbx"), "", None).err().unwrap();
        assert!(
            error
                .to_string()
                .contains("needs a passphrase or a key file")
        );
    }

    #[test]
    fn a_wrong_passphrase_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.kdbx");
        let database = database();
        database
            .save(
                &mut std::fs::File::create(&path).unwrap(),
                DatabaseKey::new().with_password("pw"),
            )
            .unwrap();

        let error = import(&path, "wrong", None).err().unwrap();
        assert!(error.to_string().contains("wrong passphrase"));
    }

    #[test]
    fn the_recycle_bin_is_left_out() {
        let mut database = database();
        let id = {
            let mut root = database.root_mut();
            let mut bin = root.add_group();
            bin.name = "Recycle Bin".into();
            entry(&mut bin, "Deleted");
            bin.id().uuid()
        };
        database.meta.recyclebin_uuid = Some(id);

        let (items, _) = import_database(&database);
        assert!(items.is_empty());
    }

    fn import_database(database: &Database) -> (Vec<Imported>, ImportReport) {
        let recycle_bin = database.meta.recyclebin_uuid.map(|id| id.to_string());
        let mut summary = Summary::new(ImportSource::Keepass);
        let mut items = Vec::new();
        walk(
            database.root(),
            &mut Vec::new(),
            recycle_bin.as_deref(),
            &mut items,
            &mut summary,
            true,
        );
        (items, summary.report())
    }
}
