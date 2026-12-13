//! Import plans: maps another password manager's export, in memory, to the
//! items a vault would create. Nothing here logs or keeps the file, no error
//! message quotes a value from it, and every problem is only counted.
//!
//! Formats are told apart from the bytes: Bitwarden's unencrypted JSON,
//! 1Password's 1PUX `export.data` JSON, or an RFC 4180 CSV export from Apple
//! Passwords, 1Password, Bitwarden, Chrome, Firefox or any app whose header
//! names its columns. `FileImport.swift` on iOS reads the same formats with
//! the same aliases, so both platforms plan the same import.

mod bitwarden;
mod csv;
mod onepassword;

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;

use deadbolt_core::totp::Totp;
use serde_json::Value;

use crate::types::{MobileError, MobileFieldInput};

/// Bigger than any real password export.
pub(crate) const MAX_BYTES: usize = 50 * 1024 * 1024;
/// Far more than any real export; what is past it is left out and counted.
pub(crate) const MAX_ITEMS: usize = 100_000;
/// Far more custom fields than any real item has; the rest are left out so an
/// item with a million fields can't hang or exhaust memory.
pub(crate) const MAX_FIELDS_PER_ITEM: usize = 128;

pub(crate) const EMPTY_FILE: &str = "That file is empty.";
pub(crate) const TOO_BIG: &str = "That file is too big to be a password export.";
pub(crate) const UNREADABLE: &str = "That file isn't text Deadbolt can read.";
pub(crate) const ENCRYPTED: &str =
    "That Bitwarden export is encrypted. Export an unencrypted JSON file to import it.";
pub(crate) const UNKNOWN_JSON: &str =
    "Deadbolt can read Bitwarden JSON and 1Password exports. For other apps, export a CSV file.";
pub(crate) const NO_COLUMNS: &str = "That CSV file has no header row naming its columns.";

/// A passkey an import found, with its raw WebAuthn material. Validation
/// (relying party, lengths, the PKCS#8 P-256 key and duplicates) happens
/// where the item is created, not here.
#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct MobileImportPasskey {
    pub rp_id: String,
    pub user_name: String,
    pub user_handle: Vec<u8>,
    pub credential_id: Vec<u8>,
    pub private_key_pkcs8: Vec<u8>,
    pub display_name: Option<String>,
    pub title: Option<String>,
}

impl fmt::Debug for MobileImportPasskey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MobileImportPasskey")
            .field("rp_id", &self.rp_id)
            .field("user_name", &self.user_name)
            .field("user_handle_len", &self.user_handle.len())
            .field("credential_id_len", &self.credential_id.len())
            .field("private_key_pkcs8", &"<redacted>")
            .field("display_name", &self.display_name)
            .field("title", &self.title)
            .finish()
    }
}

/// One item an import would create, as `createItem` (or the passkey import)
/// takes it, and the passkey beside it when it is one.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct MobileImportItem {
    pub kind: String,
    pub name: Option<String>,
    pub fields: Vec<MobileFieldInput>,
    pub favorite: bool,
    pub tags: Vec<String>,
    pub passkey: Option<MobileImportPasskey>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct MobileImportKindCount {
    pub kind: String,
    pub count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct MobileImportSkip {
    pub reason: String,
    pub count: u32,
}

/// What a file offered: the items to create, how many of each kind, and what
/// was left out on the way.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct MobileImportPlan {
    pub source: String,
    pub items: Vec<MobileImportItem>,
    pub kind_counts: Vec<MobileImportKindCount>,
    pub skipped: Vec<MobileImportSkip>,
}

/// Reads an export in memory and maps it. At most [`MAX_BYTES`] is read;
/// a bigger file is refused before anything is decoded.
#[cfg_attr(feature = "ffi", uniffi::export)]
pub fn mobile_parse_import(data: Vec<u8>) -> Result<MobileImportPlan, MobileError> {
    if data.len() > MAX_BYTES {
        return Err(invalid(TOO_BIG));
    }
    let Some(first) = first_significant_byte(&data) else {
        return Err(invalid(EMPTY_FILE));
    };
    let text = decode_text(&data)?;
    if first == b'{' || first == b'[' {
        parse_json(&text)
    } else {
        csv::plan(text.strip_prefix('\u{feff}').unwrap_or(&text))
    }
}

fn parse_json(text: &str) -> Result<MobileImportPlan, MobileError> {
    // Untyped first: a typed error could quote a value from the file.
    let root: Value = serde_json::from_str(text).map_err(|_| invalid(UNKNOWN_JSON))?;
    if root.get("encrypted").and_then(Value::as_bool) == Some(true)
        || root.get("encKeyValidation_DO_NOT_EDIT").is_some()
    {
        return Err(invalid(ENCRYPTED));
    }
    if root.get("accounts").and_then(Value::as_array).is_some() {
        return Ok(onepassword::plan(&root));
    }
    if root.get("items").and_then(Value::as_array).is_some() {
        return Ok(bitwarden::plan(&root));
    }
    Err(invalid(UNKNOWN_JSON))
}

pub(crate) fn invalid(message: &str) -> MobileError {
    MobileError::InvalidInput {
        message: message.to_string(),
    }
}

/// The first byte after a byte-order mark that isn't whitespace or a UTF-16
/// zero byte; `None` for a blank file.
fn first_significant_byte(data: &[u8]) -> Option<u8> {
    let rest = data
        .strip_prefix(&[0xEF, 0xBB, 0xBF][..])
        .or_else(|| data.strip_prefix(&[0xFF, 0xFE][..]))
        .or_else(|| data.strip_prefix(&[0xFE, 0xFF][..]))
        .unwrap_or(data);
    rest.iter()
        .copied()
        .find(|byte| !matches!(byte, 0x00 | 0x09 | 0x0A | 0x0D | 0x20))
}

/// UTF-8 with or without a BOM, UTF-16 with its BOM, else Windows-1252.
fn decode_text(data: &[u8]) -> Result<String, MobileError> {
    if let Some(rest) = data.strip_prefix(&[0xFF, 0xFE][..]) {
        return decode_utf16(rest, true);
    }
    if let Some(rest) = data.strip_prefix(&[0xFE, 0xFF][..]) {
        return decode_utf16(rest, false);
    }
    let rest = data.strip_prefix(&[0xEF, 0xBB, 0xBF][..]).unwrap_or(data);
    Ok(match std::str::from_utf8(rest) {
        Ok(text) => text.to_string(),
        Err(_) => windows_1252(rest),
    })
}

fn decode_utf16(data: &[u8], little_endian: bool) -> Result<String, MobileError> {
    if !data.len().is_multiple_of(2) {
        return Err(invalid(UNREADABLE));
    }
    let units: Vec<u16> = data
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            if little_endian {
                u16::from_le_bytes(*pair)
            } else {
                u16::from_be_bytes(*pair)
            }
        })
        .collect();
    String::from_utf16(&units).map_err(|_| invalid(UNREADABLE))
}

/// Windows-1252's five undefined bytes stay control characters, as in
/// Foundation's `.windowsCP1252`.
const CP1252: [char; 32] = [
    '\u{20AC}', '\u{0081}', '\u{201A}', '\u{0192}', '\u{201E}', '\u{2026}', '\u{2020}', '\u{2021}',
    '\u{02C6}', '\u{2030}', '\u{0160}', '\u{2039}', '\u{0152}', '\u{008D}', '\u{017D}', '\u{008F}',
    '\u{0090}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}', '\u{2022}', '\u{2013}', '\u{2014}',
    '\u{02DC}', '\u{2122}', '\u{0161}', '\u{203A}', '\u{0153}', '\u{009D}', '\u{017E}', '\u{0178}',
];

fn windows_1252(data: &[u8]) -> String {
    data.iter()
        .map(|&byte| match byte {
            0x80..=0x9F => CP1252[usize::from(byte - 0x80)],
            _ => char::from(byte),
        })
        .collect()
}

/// A reason something was left out, singular and plural.
pub(crate) type Reason = (&'static str, &'static str);

pub(crate) const EMPTY_ITEM: Reason = ("empty item", "empty items");
pub(crate) const ARCHIVED: Reason = ("archived item", "archived items");
pub(crate) const TRASHED: Reason = ("deleted item", "deleted items");
pub(crate) const UNKNOWN_TYPE: Reason = (
    "item of a type Deadbolt doesn't have",
    "items of types Deadbolt doesn't have",
);
pub(crate) const COLUMN: Reason = ("unrecognized column", "unrecognized columns");
pub(crate) const BAD_OTP: Reason = (
    "one-time password that isn't a time-based code, kept as a field",
    "one-time passwords that aren't time-based codes, kept as fields",
);
pub(crate) const CARD_NUMBER: Reason = (
    "card without a valid number",
    "cards without a valid number",
);
pub(crate) const SSH_KEY: Reason = (
    "SSH key without a private key",
    "SSH keys without a private key",
);
pub(crate) const PASSKEY_ALGORITHM: Reason = (
    "passkey that isn't ECDSA P-256",
    "passkeys that aren't ECDSA P-256",
);
pub(crate) const PASSKEY_INVALID: Reason = ("incomplete passkey", "incomplete passkeys");
pub(crate) const LINKED_FIELD: Reason = ("linked field", "linked fields");
pub(crate) const HISTORY: Reason = ("item's password history", "items' password history");
pub(crate) const NEVER_URI: Reason = (
    "website Bitwarden never fills",
    "websites Bitwarden never fills",
);
pub(crate) const ATTACHMENT: Reason = ("attachment", "attachments");
pub(crate) const OVER_LIMIT: Reason = ("item past the import limit", "items past the import limit");

/// Maps an export to items, counting what it skipped; [`Plan::finish`]
/// orders the counts and applies the item limit.
pub(crate) struct Plan {
    source: &'static str,
    items: Vec<MobileImportItem>,
    skipped: BTreeMap<&'static str, ((&'static str, &'static str), u32)>,
}

impl Plan {
    pub(crate) fn new(source: &'static str) -> Self {
        Self {
            source,
            items: Vec::new(),
            skipped: BTreeMap::new(),
        }
    }

    pub(crate) fn skip(&mut self, reason: Reason, count: usize) {
        if count == 0 {
            return;
        }
        let count = u32::try_from(count).unwrap_or(u32::MAX);
        let entry = self.skipped.entry(reason.0).or_insert((reason, 0));
        entry.1 = entry.1.saturating_add(count);
    }

    pub(crate) fn push(&mut self, item: MobileImportItem) {
        self.items.push(item);
    }

    pub(crate) fn finish(mut self) -> MobileImportPlan {
        if self.items.len() > MAX_ITEMS {
            let excess = self.items.len() - MAX_ITEMS;
            self.items.truncate(MAX_ITEMS);
            self.skip(OVER_LIMIT, excess);
        }
        let mut counts: BTreeMap<&str, u32> = BTreeMap::new();
        for item in &self.items {
            let count = counts.entry(item.kind.as_str()).or_default();
            *count = count.saturating_add(1);
        }
        let mut kind_counts: Vec<MobileImportKindCount> = counts
            .into_iter()
            .map(|(kind, count)| MobileImportKindCount {
                kind: kind.to_string(),
                count,
            })
            .collect();
        kind_counts.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.kind.cmp(&b.kind)));
        let mut skipped: Vec<MobileImportSkip> = self
            .skipped
            .into_values()
            .map(|((one, many), count)| MobileImportSkip {
                reason: reason_text(count, one, many),
                count,
            })
            .collect();
        skipped.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.reason.cmp(&b.reason)));
        MobileImportPlan {
            source: self.source.to_string(),
            items: self.items,
            kind_counts,
            skipped,
        }
    }
}

fn reason_text(count: u32, one: &str, many: &str) -> String {
    if count == 1 {
        format!("{count} {one}")
    } else {
        format!("{count} {many}")
    }
}

/// Builds one item's fields, skipping blanks and repeats. A known field gets
/// no kind, so the item's schema types it; an extra field says its own.
pub(crate) struct Builder {
    kind: &'static str,
    pub(crate) name: Option<String>,
    pub(crate) fields: Vec<MobileFieldInput>,
    /// Every name in `fields`, so a new one is checked in constant time.
    taken: HashSet<String>,
    /// Custom fields added, kept at or under `MAX_FIELDS_PER_ITEM`.
    extras: usize,
    pub(crate) favorite: bool,
    pub(crate) tags: Vec<String>,
}

impl Builder {
    pub(crate) fn new(kind: &'static str, name: Option<String>) -> Self {
        Self {
            kind,
            name: item_name(name),
            fields: Vec::new(),
            taken: HashSet::new(),
            extras: 0,
            favorite: false,
            tags: Vec::new(),
        }
    }

    pub(crate) fn set(&mut self, name: &str, raw: Option<String>) {
        let Some(value) = raw.and_then(|raw| value(raw, keeps_spacing(name))) else {
            return;
        };
        if !self.taken.insert(name.to_string()) {
            return;
        }
        self.fields.push(MobileFieldInput {
            name: name.to_string(),
            value,
            kind: None,
        });
    }

    /// A field the schema doesn't know (a custom field, a second website),
    /// under a clean, unused name. Past `MAX_FIELDS_PER_ITEM` it is dropped.
    pub(crate) fn extra(&mut self, label: &str, raw: Option<String>, kind: &str) {
        if self.extras >= MAX_FIELDS_PER_ITEM {
            return;
        }
        let Some(value) = raw.and_then(|raw| value(raw, kind == "secret" || kind == "note")) else {
            return;
        };
        let name = unique(&field_name(label), &self.taken);
        self.taken.insert(name.clone());
        self.extras += 1;
        self.fields.push(MobileFieldInput {
            name,
            value,
            kind: Some(kind.to_string()),
        });
    }

    /// Every website after the first, as `url-2`, `url-3`, ...; one already
    /// added is left out.
    pub(crate) fn urls(&mut self, list: impl IntoIterator<Item = String>) {
        let mut seen = BTreeSet::new();
        for raw in list {
            let Some(url) = value(raw, false) else {
                continue;
            };
            if !seen.insert(url.to_lowercase()) {
                continue;
            }
            if self.taken.contains("url") {
                self.extra("url", Some(url), "url");
            } else {
                self.taken.insert("url".to_string());
                self.fields.push(MobileFieldInput {
                    name: "url".to_string(),
                    value: url,
                    kind: None,
                });
            }
        }
    }

    /// A one-time password: a TOTP URI or setup key goes in `otp`; anything
    /// else (HOTP, Steam) stays as a secret extra field. `false` when the
    /// value wasn't a time-based code.
    pub(crate) fn otp(&mut self, raw: Option<String>) -> bool {
        let Some(otp) = raw.and_then(|raw| value(raw, false)) else {
            return true;
        };
        let valid = if otp.contains("://") {
            Totp::parse(&otp).is_ok()
        } else {
            is_setup_key(&otp) && Totp::parse(&otp).is_ok()
        };
        if valid && !self.taken.contains("otp") {
            self.set("otp", Some(otp));
            return true;
        }
        self.extra("otp", Some(otp), "secret");
        false
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }

    pub(crate) fn finish(self) -> MobileImportItem {
        MobileImportItem {
            kind: self.kind.to_string(),
            name: self.name,
            fields: self.fields,
            favorite: self.favorite,
            tags: self.tags,
            passkey: None,
        }
    }
}

/// Trimmed, or as typed for secrets and notes; `None` when blank.
fn value(raw: String, keeps_spacing: bool) -> Option<String> {
    if raw.trim().is_empty() {
        return None;
    }
    Some(if keeps_spacing {
        raw
    } else {
        raw.trim().to_string()
    })
}

/// Known fields whose value is secret or multiline, so spacing is kept as
/// the export typed it.
fn keeps_spacing(name: &str) -> bool {
    matches!(
        name,
        "notes"
            | "password"
            | "number"
            | "cvv"
            | "pin"
            | "private-key"
            | "passphrase"
            | "credential"
            | "recovery-phrase"
            | "national-id"
            | "passport"
            | "license"
            | "account-number"
            | "routing-number"
            | "iban"
            | "swift"
            | "license-key"
            | "connection-string"
    )
}

/// An item name: no direction controls, control characters as spaces, at
/// most 128 characters.
pub(crate) fn item_name(raw: Option<String>) -> Option<String> {
    let raw = raw?;
    let name: String = raw
        .chars()
        .filter(|c| !is_bidi(*c))
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(128)
        .collect();
    let name = name.trim().to_string();
    (!name.is_empty()).then_some(name)
}

/// Tags as the vault takes them: no `#`, no direction controls, single
/// spaces, no empty `/` segments, case-deduplicated, at most 128 characters.
pub(crate) fn clean_tags(raw: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for tag in raw {
        let visible: String = tag.chars().filter(|c| !is_bidi(*c)).collect();
        let body = visible.trim().trim_start_matches('#');
        let segments: Vec<String> = body
            .split('/')
            .map(|part| {
                part.split(|c: char| c.is_whitespace() || c.is_control())
                    .filter(|word| !word.is_empty())
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .filter(|segment| !segment.is_empty())
            .collect();
        let clean = segments.join("/");
        if clean.is_empty() || clean.chars().count() > 128 {
            continue;
        }
        if seen.insert(clean.to_lowercase()) {
            out.push(clean);
        }
    }
    out
}

/// A field name from another app: lowercase letters, digits, `-` and `_`,
/// starting with a letter, at most 64 characters.
pub(crate) fn field_name(raw: &str) -> String {
    let mut out = String::new();
    for c in raw.to_lowercase().chars() {
        if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' {
            out.push(c);
        } else if (c.is_whitespace() || c.is_ascii_punctuation()) && !out.ends_with('-') {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-');
    let mut name = if trimmed.is_empty() {
        "field".to_string()
    } else {
        trimmed.to_string()
    };
    if !name.chars().next().is_some_and(|c| c.is_ascii_lowercase()) {
        name = format!("field-{name}");
    }
    name.chars()
        .take(64)
        .collect::<String>()
        .trim_end_matches('-')
        .to_string()
}

/// `base`, else `base-2`, `base-3`, ... whichever isn't taken.
pub(crate) fn unique(base: &str, taken: &HashSet<String>) -> String {
    if !taken.contains(base) {
        return base.to_string();
    }
    for n in 2..=u32::MAX {
        let suffix = format!("-{n}");
        let keep = 64usize.saturating_sub(suffix.len());
        let name = format!("{}{suffix}", truncate(base, keep));
        if !taken.contains(&name) {
            return name;
        }
    }
    truncate(base, 64).to_string()
}

fn truncate(text: &str, max: usize) -> String {
    text.chars()
        .take(max)
        .collect::<String>()
        .trim_end_matches('-')
        .to_string()
}

/// A base32 setup key, as another app stores a code's secret.
fn is_setup_key(raw: &str) -> bool {
    let body: String = raw
        .chars()
        .filter(|c| !matches!(c, ' ' | '=' | '-'))
        .collect();
    body.chars().count() >= 16
        && body
            .chars()
            .all(|c| c.is_ascii_alphabetic() || ('2'..='7').contains(&c))
}

/// A JSON scalar as text; numbers and booleans too. Blank is `None`.
pub(crate) fn scalar(value: &Value) -> Option<String> {
    match value {
        Value::String(text) if !text.trim().is_empty() => Some(text.clone()),
        Value::Bool(flag) => Some(flag.to_string()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

/// A string value; numbers and booleans as text. Empty and missing are `None`.
pub(crate) fn text(value: &Value, key: &str) -> Option<String> {
    match value.get(key)? {
        Value::String(text) if !text.is_empty() => Some(text.clone()),
        Value::Bool(flag) => Some(flag.to_string()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

pub(crate) fn array<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    value
        .get(key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

pub(crate) fn number(value: &Value, key: &str) -> Option<i64> {
    match value.get(key)? {
        Value::Number(number) => number.as_i64(),
        Value::String(text) => text.trim().parse().ok(),
        _ => None,
    }
}

/// `true`, `1`, `yes`, `y`, `x`, `on`.
pub(crate) fn flag(raw: Option<&str>) -> bool {
    raw.map(|value| value.trim().to_ascii_lowercase())
        .is_some_and(|value| matches!(value.as_str(), "true" | "1" | "yes" | "y" | "x" | "on"))
}

/// `M/YY`, `MM/YYYY` and the like as `YYYY-MM`, if they form one.
pub(crate) fn month(month: &str, year: &str) -> Option<String> {
    let month_text = month.trim();
    let year_text = year.trim();
    let month: u32 = month_text
        .bytes()
        .all(|byte| byte.is_ascii_digit())
        .then(|| month_text.parse().ok())
        .flatten()
        .filter(|month| (1..=12).contains(month))?;
    if !year_text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let year: u32 = year_text.parse().ok()?;
    let year = match year_text.len() {
        2 => 2000 + year,
        4 => year,
        _ => return None,
    };
    Some(format!("{year:04}-{month:02}"))
}

/// Base64 or base64url, padded or not.
pub(crate) fn base64_decode(raw: &str) -> Option<Vec<u8>> {
    let mut text = raw.trim().replace('-', "+").replace('_', "/");
    while text.ends_with('=') {
        text.pop();
    }
    if text.is_empty() {
        return Some(Vec::new());
    }
    data_encoding::BASE64_NOPAD.decode(text.as_bytes()).ok()
}

fn is_bidi(c: char) -> bool {
    matches!(
        c,
        '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}' | '\u{061C}'
    )
}
#[cfg(test)]
mod tests {
    use super::*;

    fn parse(data: Vec<u8>) -> Result<MobileImportPlan, MobileError> {
        mobile_parse_import(data)
    }

    fn utf16(text: &str, little_endian: bool) -> Vec<u8> {
        let mut bytes = if little_endian {
            vec![0xFF, 0xFE]
        } else {
            vec![0xFE, 0xFF]
        };
        for unit in text.encode_utf16() {
            bytes.extend_from_slice(&if little_endian {
                unit.to_le_bytes()
            } else {
                unit.to_be_bytes()
            });
        }
        bytes
    }

    fn item(kind: &str, name: &str) -> MobileImportItem {
        MobileImportItem {
            kind: kind.to_string(),
            name: Some(name.to_string()),
            fields: Vec::new(),
            favorite: false,
            tags: Vec::new(),
            passkey: None,
        }
    }

    #[test]
    fn rejects_empty_and_oversized_files() {
        for data in [Vec::new(), b" \n\t\r ".to_vec()] {
            assert_eq!(parse(data).unwrap_err(), invalid(EMPTY_FILE));
        }
        let error = parse(vec![b'{'; MAX_BYTES + 1]).unwrap_err();
        assert_eq!(error, invalid(TOO_BIG));
    }

    #[test]
    fn reads_utf16_with_a_byte_order_mark() {
        let csv = "Title,URL,Username,Password,Notes,OTPAUTH\nSite,https://site.example,sam,pw,,\n";
        let plan = parse(utf16(csv, true)).unwrap();
        assert_eq!(plan.source, "Apple Passwords CSV");
        assert_eq!(plan.items[0].name.as_deref(), Some("Site"));
        assert_eq!(
            plan.items[0]
                .fields
                .iter()
                .map(|field| (field.name.as_str(), field.value.as_str()))
                .collect::<Vec<_>>(),
            [
                ("username", "sam"),
                ("password", "pw"),
                ("url", "https://site.example"),
            ]
        );
        let json = r#"{"items": [{"type": 2, "name": "A note", "notes": "body"}]}"#;
        let plan = parse(utf16(json, false)).unwrap();
        assert_eq!(plan.source, "Bitwarden JSON");
        assert_eq!(plan.items[0].kind, "note");
        assert_eq!(plan.items[0].fields[0].value, "body");
    }

    #[test]
    fn reads_utf8_with_a_byte_order_mark() {
        let mut csv = vec![0xEF, 0xBB, 0xBF];
        csv.extend_from_slice(b"name,password\nSite,pw\n");
        let plan = parse(csv).unwrap();
        assert_eq!(plan.items[0].name.as_deref(), Some("Site"));
        let mut json = vec![0xEF, 0xBB, 0xBF];
        json.extend_from_slice(br#"{"items": []}"#);
        let plan = parse(json).unwrap();
        assert_eq!(plan.source, "Bitwarden JSON");
        assert!(plan.items.is_empty());
    }

    #[test]
    fn falls_back_to_windows_1252() {
        let plan = parse(b"name,password\nCaf\xE9,pw\n".to_vec()).unwrap();
        assert_eq!(plan.items[0].name.as_deref(), Some("Café"));
        let plan = parse(b"name,password\nQuote \x93x\x94,pw\n".to_vec()).unwrap();
        assert_eq!(
            plan.items[0].name.as_deref(),
            Some("Quote \u{201c}x\u{201d}")
        );
    }

    #[test]
    fn unknown_and_malformed_json_say_what_is_supported() {
        for data in [
            br#"{"hunter2": 1}"#.to_vec(),
            br#"{"items": [{"login": {"password": "hunter2"#.to_vec(),
            b"[1, 2]".to_vec(),
        ] {
            let error = parse(data).unwrap_err();
            assert_eq!(error, invalid(UNKNOWN_JSON));
            assert!(!format!("{error}").contains("hunter2"));
        }
    }

    #[test]
    fn encrypted_exports_are_refused_with_the_import_hint() {
        for data in [
            br#"{"encrypted": true, "items": []}"#.to_vec(),
            br#"{"encKeyValidation_DO_NOT_EDIT": "x", "items": []}"#.to_vec(),
        ] {
            assert_eq!(parse(data).unwrap_err(), invalid(ENCRYPTED));
        }
    }

    #[test]
    fn kind_counts_are_ordered_by_count_then_kind() {
        let mut plan = Plan::new("CSV file");
        for name in ["a", "b", "c"] {
            plan.push(item("login", name));
        }
        for name in ["d", "e"] {
            plan.push(item("note", name));
        }
        plan.push(item("card", "f"));
        plan.push(item("api", "g"));
        let plan = plan.finish();
        assert_eq!(
            plan.kind_counts,
            [
                MobileImportKindCount {
                    kind: "login".into(),
                    count: 3,
                },
                MobileImportKindCount {
                    kind: "note".into(),
                    count: 2,
                },
                MobileImportKindCount {
                    kind: "api".into(),
                    count: 1,
                },
                MobileImportKindCount {
                    kind: "card".into(),
                    count: 1,
                },
            ]
        );
    }

    #[test]
    fn skipped_reasons_aggregate_and_pluralize() {
        let mut plan = Plan::new("CSV file");
        plan.skip(ARCHIVED, 1);
        plan.skip(ARCHIVED, 2);
        plan.skip(EMPTY_ITEM, 1);
        plan.skip(ATTACHMENT, 0);
        let plan = plan.finish();
        assert_eq!(
            plan.skipped,
            [
                MobileImportSkip {
                    reason: "3 archived items".into(),
                    count: 3,
                },
                MobileImportSkip {
                    reason: "1 empty item".into(),
                    count: 1,
                },
            ]
        );
    }

    #[test]
    fn items_past_the_limit_are_left_out_and_counted() {
        let mut plan = Plan::new("CSV file");
        for _ in 0..MAX_ITEMS + 2 {
            plan.push(item("login", "site"));
        }
        let plan = plan.finish();
        assert_eq!(plan.items.len(), MAX_ITEMS);
        assert_eq!(
            plan.skipped,
            [MobileImportSkip {
                reason: "2 items past the import limit".into(),
                count: 2,
            }]
        );
    }

    #[test]
    fn a_passkey_debug_redacts_its_private_key() {
        let passkey = MobileImportPasskey {
            rp_id: "example.com".into(),
            user_name: "alex".into(),
            user_handle: b"alex".to_vec(),
            credential_id: vec![1, 2, 3, 4],
            private_key_pkcs8: vec![9, 8, 7, 6],
            display_name: Some("Alex".into()),
            title: Some("Example".into()),
        };
        let debug = format!("{passkey:?}");
        assert!(debug.contains("<redacted>"), "{debug}");
        assert!(!debug.contains("9, 8, 7, 6"), "{debug}");
        let item = MobileImportItem {
            kind: "passkey".into(),
            name: Some("Example".into()),
            fields: vec![],
            favorite: false,
            tags: vec![],
            passkey: Some(passkey),
        };
        let debug = format!("{item:?}");
        assert!(!debug.contains("9, 8, 7, 6"), "{debug}");
    }

    #[test]
    fn custom_fields_stop_at_the_item_limit() {
        let mut builder = Builder::new("login", None);
        for n in 0..(MAX_FIELDS_PER_ITEM + 64) {
            builder.extra(&format!("Field {n}"), Some(format!("v{n}")), "text");
        }
        assert_eq!(builder.fields.len(), MAX_FIELDS_PER_ITEM);
        let names: HashSet<&str> = builder.fields.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names.len(), MAX_FIELDS_PER_ITEM);
        assert_eq!(builder.taken.len(), MAX_FIELDS_PER_ITEM);
        let fields: Vec<String> = (0..1_000)
            .map(|n| format!(r#"{{"name": "Field {n}", "value": "v{n}", "type": 0}}"#))
            .collect();
        let json = format!(
            r#"{{"items": [{{"type": 1, "name": "Big", "fields": [{}]}}]}}"#,
            fields.join(", ")
        );
        let plan = parse(json.into_bytes()).unwrap();
        assert_eq!(plan.items[0].fields.len(), MAX_FIELDS_PER_ITEM);
        assert_eq!(plan.items[0].fields[0].name, "field-0");
    }

    #[test]
    fn names_take_bidi_controls_out_and_tags_are_clean() {
        assert_eq!(
            item_name(Some("pay\u{202E}pal\u{2066}.example".into())).as_deref(),
            Some("paypal.example")
        );
        assert_eq!(item_name(Some("   ".into())), None);
        assert_eq!(
            item_name(Some("x".repeat(200))).unwrap().chars().count(),
            128
        );
        assert_eq!(
            clean_tags([
                "  #Work  ".to_string(),
                "work".to_string(),
                "Dev/IoT".to_string(),
                "#".to_string(),
                "a//b".to_string(),
            ]),
            ["Work", "Dev/IoT", "a/b"]
        );
    }

    #[test]
    fn field_names_avoid_collisions() {
        for (raw, expected) in [
            ("Recovery Code", "recovery-code"),
            ("  API--Key!! ", "api-key"),
            ("snake_case", "snake_case"),
            ("2FA", "field-2fa"),
            ("_x", "field-_x"),
            ("Pässwort", "psswort"),
            ("???", "field"),
            ("", "field"),
        ] {
            assert_eq!(field_name(raw), expected, "{raw:?}");
        }
        let taken: HashSet<String> = ["password", "x", "x-2"].map(String::from).into();
        assert_eq!(unique("password", &taken), "password-2");
        assert_eq!(unique("x", &taken), "x-3");
        assert_eq!(unique("y", &taken), "y");
        let long = "a".repeat(64);
        let taken: HashSet<String> = [long.clone()].into();
        assert_eq!(unique(&long, &taken), format!("{}-2", "a".repeat(62)));
    }

    #[test]
    fn months_and_base64_forms() {
        assert_eq!(month("4", "27"), Some("2027-04".into()));
        assert_eq!(month(" 04 ", " 2031 "), Some("2031-04".into()));
        for (month_text, year_text) in [("13", "2031"), ("+1", "2031"), ("1", "203"), ("x", "27")] {
            assert_eq!(
                month(month_text, year_text),
                None,
                "{month_text}/{year_text}"
            );
        }
        assert_eq!(base64_decode("AQID"), Some(vec![1, 2, 3]));
        assert_eq!(base64_decode("AQID===="), Some(vec![1, 2, 3]));
        assert_eq!(base64_decode("-_8"), Some(vec![0xfb, 0xff]));
        assert_eq!(base64_decode(""), Some(Vec::new()));
        assert_eq!(base64_decode("not base64!"), None);
    }
}
