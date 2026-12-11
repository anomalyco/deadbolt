//! Bitwarden's unencrypted JSON export: logins with their passkeys, secure
//! notes, cards, identities and SSH keys, folders as tags. Read untyped, so a
//! malformed value never shows up in an error message.

use std::collections::HashMap;

use serde_json::Value;
use zeroize::Zeroizing;

use super::{
    ATTACHMENT, BAD_OTP, Builder, CARD_NUMBER, EMPTY_ITEM, HISTORY, LINKED_FIELD, MobileImportItem,
    MobileImportPasskey, MobileImportPlan, NEVER_URI, PASSKEY_ALGORITHM, PASSKEY_INVALID, Plan,
    SSH_KEY, TRASHED, UNKNOWN_TYPE, array, base64_decode, clean_tags, item_name, number, text,
};

pub(crate) fn plan(root: &Value) -> MobileImportPlan {
    let mut plan = Plan::new("Bitwarden JSON");
    let mut folders = HashMap::new();
    for folder in array(root, "folders") {
        if let (Some(id), Some(name)) = (text(folder, "id"), text(folder, "name")) {
            folders.insert(id, name);
        }
    }
    for raw in array(root, "items") {
        // Whatever its type, an item in Bitwarden's trash is gone: importing
        // it would resurrect something the person deleted.
        if raw
            .get("deletedDate")
            .is_some_and(|deleted| !deleted.is_null())
        {
            plan.skip(TRASHED, 1);
            continue;
        }
        let favorite = raw
            .get("favorite")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let folder = text(raw, "folderId").and_then(|id| folders.get(&id).cloned());
        let tags = clean_tags(folder);
        let mut made = match number(raw, "type") {
            Some(1) => login(raw, &mut plan),
            Some(2) => vec![note(raw, &mut plan)],
            Some(3) => card(raw, &mut plan),
            Some(4) => vec![identity(raw, &mut plan)],
            Some(5) => ssh(raw, &mut plan),
            _ => {
                plan.skip(UNKNOWN_TYPE, 1);
                continue;
            }
        };
        plan.skip(ATTACHMENT, array(raw, "attachments").len());
        for item in &mut made {
            item.favorite = favorite;
            item.tags = tags.clone();
        }
        let made_count = made.len();
        let kept: Vec<MobileImportItem> = made
            .into_iter()
            .filter(|item| !item.fields.is_empty() || item.name.is_some() || item.passkey.is_some())
            .collect();
        plan.skip(EMPTY_ITEM, made_count - kept.len());
        for item in kept {
            plan.push(item);
        }
    }
    plan.finish()
}

fn login(item: &Value, plan: &mut Plan) -> Vec<MobileImportItem> {
    let login = item.get("login").unwrap_or(&Value::Null);
    let mut builder = Builder::new("login", text(item, "name"));
    builder.set("username", text(login, "username"));
    builder.set("password", text(login, "password"));
    // Bitwarden's match rules 4 (regex) and 5 (never) name a URI to match by
    // pattern or never to fill: neither is a URL Deadbolt can store and fill.
    let uris = array(login, "uris");
    let mut urls = Vec::new();
    let mut never = 0;
    for uri in uris {
        if matches!(number(uri, "match"), Some(4 | 5)) {
            never += 1;
        } else if let Some(url) = text(uri, "uri") {
            urls.push(url);
        }
    }
    plan.skip(NEVER_URI, never);
    builder.urls(urls);
    if !builder.otp(text(login, "totp")) {
        plan.skip(BAD_OTP, 1);
    }
    builder.set("notes", text(item, "notes"));
    custom_fields(item, &mut builder, plan);
    let keys = array(login, "fido2Credentials");
    let mut passkeys = Vec::new();
    for key in keys {
        match passkey(key, text(item, "name")) {
            Ok(item) => passkeys.push(item),
            Err(reason) => plan.skip(reason, 1),
        }
    }
    let mut made = Vec::new();
    // A passkey-only item becomes just its passkeys.
    if !(builder.is_empty() && !keys.is_empty()) {
        made.push(builder.finish());
    }
    made.extend(passkeys);
    if !array(item, "passwordHistory").is_empty() {
        plan.skip(HISTORY, 1);
    }
    made
}

fn note(item: &Value, plan: &mut Plan) -> MobileImportItem {
    let mut builder = Builder::new("note", text(item, "name"));
    builder.set("notes", text(item, "notes"));
    custom_fields(item, &mut builder, plan);
    builder.finish()
}

fn card(item: &Value, plan: &mut Plan) -> Vec<MobileImportItem> {
    let card = item.get("card").unwrap_or(&Value::Null);
    let number = text(card, "number")
        .map(|number| {
            number
                .chars()
                .filter(|c| !c.is_whitespace() && *c != '-')
                .collect::<String>()
        })
        .filter(|number| {
            (12..=19).contains(&number.chars().count())
                && number.chars().all(|c| c.is_ascii_digit())
        });
    let Some(number) = number else {
        plan.skip(CARD_NUMBER, 1);
        return Vec::new();
    };
    let mut builder = Builder::new("card", text(item, "name"));
    builder.set("number", Some(number));
    builder.set("cardholder", text(card, "cardholderName"));
    builder.set("brand", text(card, "brand"));
    builder.set("cvv", text(card, "code"));
    if let (Some(month), Some(year)) = (text(card, "expMonth"), text(card, "expYear"))
        && let Some(expiry) = expiry(&month, &year)
    {
        builder.set("expiry", Some(expiry));
    }
    builder.set("notes", text(item, "notes"));
    custom_fields(item, &mut builder, plan);
    vec![builder.finish()]
}

fn expiry(month: &str, year: &str) -> Option<String> {
    let month: u32 = month.trim().parse().ok()?;
    let year: u32 = year.trim().parse().ok()?;
    let year = if year < 100 { 2000 + year } else { year };
    Some(format!("{year:04}-{month:02}"))
}

fn identity(item: &Value, plan: &mut Plan) -> MobileImportItem {
    let identity = item.get("identity").unwrap_or(&Value::Null);
    let mut builder = Builder::new("identity", text(item, "name"));
    for (from, to) in [
        ("title", "honorific"),
        ("firstName", "given-name"),
        ("middleName", "additional-name"),
        ("lastName", "family-name"),
        ("company", "organization"),
        ("email", "email"),
        ("phone", "phone"),
        ("address1", "address-line1"),
        ("address2", "address-line2"),
        ("address3", "address-line3"),
        ("city", "city"),
        ("state", "region"),
        ("postalCode", "postal-code"),
        ("country", "country"),
        ("ssn", "national-id"),
        ("passportNumber", "passport"),
        ("licenseNumber", "license"),
    ] {
        builder.set(to, text(identity, from));
    }
    builder.extra("username", text(identity, "username"), "text");
    builder.set("notes", text(item, "notes"));
    custom_fields(item, &mut builder, plan);
    builder.finish()
}

fn ssh(item: &Value, plan: &mut Plan) -> Vec<MobileImportItem> {
    let key = item.get("sshKey").unwrap_or(&Value::Null);
    let Some(private) = text(key, "privateKey").filter(|key| !key.trim().is_empty()) else {
        plan.skip(SSH_KEY, 1);
        return Vec::new();
    };
    let mut builder = Builder::new("ssh", text(item, "name"));
    builder.set("private-key", Some(private));
    builder.set("public-key", text(key, "publicKey"));
    builder.set("fingerprint", text(key, "keyFingerprint"));
    builder.set("notes", text(item, "notes"));
    custom_fields(item, &mut builder, plan);
    vec![builder.finish()]
}

/// Custom fields: hidden ones as secrets, linked ones dropped.
fn custom_fields(item: &Value, builder: &mut Builder, plan: &mut Plan) {
    for field in array(item, "fields") {
        let kind = number(field, "type").unwrap_or(0);
        if kind == 3 {
            plan.skip(LINKED_FIELD, 1);
            continue;
        }
        let Some(value) = text(field, "value") else {
            continue;
        };
        let name = text(field, "name").unwrap_or_default();
        builder.extra(
            &name,
            Some(value),
            if kind == 1 { "secret" } else { "text" },
        );
    }
}

fn passkey(key: &Value, name: Option<String>) -> Result<MobileImportItem, super::Reason> {
    if text(key, "keyType").as_deref() != Some("public-key")
        || text(key, "keyAlgorithm").as_deref() != Some("ECDSA")
        || text(key, "keyCurve").as_deref() != Some("P-256")
    {
        return Err(PASSKEY_ALGORITHM);
    }
    let rp_id = text(key, "rpId")
        .map(|rp| rp.trim().to_string())
        .filter(|rp| !rp.is_empty())
        .ok_or(PASSKEY_INVALID)?;
    let credential_id = text(key, "credentialId")
        .and_then(|raw| credential_id(&raw))
        .ok_or(PASSKEY_INVALID)?;
    let user_handle = text(key, "userHandle")
        .and_then(|raw| base64_decode(&raw))
        .filter(|handle| !handle.is_empty())
        .ok_or(PASSKEY_INVALID)?;
    let encoded = Zeroizing::new(text(key, "keyValue").ok_or(PASSKEY_INVALID)?);
    let private_key_pkcs8 = base64_decode(&encoded)
        .filter(|der| !der.is_empty())
        .ok_or(PASSKEY_INVALID)?;
    let name = item_name(name);
    Ok(MobileImportItem {
        kind: "passkey".to_string(),
        name: name.clone(),
        fields: Vec::new(),
        favorite: false,
        tags: Vec::new(),
        passkey: Some(MobileImportPasskey {
            rp_id,
            user_name: text(key, "userName").unwrap_or_default(),
            user_handle,
            credential_id,
            private_key_pkcs8,
            display_name: text(key, "userDisplayName"),
            title: name,
        }),
    })
}

/// Bitwarden writes credential ids as a UUID or `b64.`-prefixed base64url.
fn credential_id(raw: &str) -> Option<Vec<u8>> {
    let raw = raw.trim();
    let bytes = if let Some(encoded) = raw.strip_prefix("b64.") {
        base64_decode(encoded)?
    } else if raw.len() == 36 && raw.as_bytes().get(8) == Some(&b'-') {
        uuid_bytes(raw)?
    } else {
        base64_decode(raw)?
    };
    // WebAuthn's longest credential id is 1023 bytes.
    (!bytes.is_empty() && bytes.len() <= 1023).then_some(bytes)
}

fn uuid_bytes(raw: &str) -> Option<Vec<u8>> {
    if raw.len() != 36 {
        return None;
    }
    for index in [8, 13, 18, 23] {
        if raw.as_bytes().get(index) != Some(&b'-') {
            return None;
        }
    }
    let mut bytes = Vec::with_capacity(16);
    for part in raw.split('-') {
        if !part.len().is_multiple_of(2) {
            return None;
        }
        for index in (0..part.len()).step_by(2) {
            bytes.push(u8::from_str_radix(part.get(index..index + 2)?, 16).ok()?);
        }
    }
    (bytes.len() == 16).then_some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::import::mobile_parse_import;

    fn parse(text: &str) -> MobileImportPlan {
        mobile_parse_import(text.as_bytes().to_vec()).unwrap()
    }

    fn value<'a>(item: &'a MobileImportItem, name: &str) -> Option<&'a str> {
        item.fields
            .iter()
            .find(|field| field.name == name)
            .map(|field| field.value.as_str())
    }

    fn kinds(plan: &MobileImportPlan) -> Vec<(&str, Option<&str>)> {
        plan.items
            .iter()
            .map(|item| (item.kind.as_str(), item.name.as_deref()))
            .collect()
    }

    fn skip(plan: &MobileImportPlan, reason: &str) -> u32 {
        plan.skipped
            .iter()
            .find(|skip| skip.reason == reason)
            .map_or(0, |skip| skip.count)
    }

    fn import() -> MobileImportPlan {
        parse(
            r#"{
              "encrypted": false,
              "folders": [{"id": "f1", "name": "Work"}],
              "items": [
                {
                  "type": 1, "name": "GitHub", "favorite": true, "folderId": "f1",
                  "notes": "line one\nline two",
                  "login": {
                    "username": "sam", "password": "bw-pw",
                    "totp": "otpauth://totp/GitHub:sam?secret=JBSWY3DPEHPK3PXP",
                    "uris": [
                      {"uri": "https://github.com", "match": 0},
                      {"uri": "https://regex.example", "match": 4},
                      {"uri": "https://never.example", "match": 5}
                    ]
                  },
                  "fields": [
                    {"name": "Recovery", "value": "abc123", "type": 1},
                    {"name": "Linked", "value": "elsewhere", "type": 3},
                    {"name": "Plain", "value": "7", "type": 0}
                  ],
                  "passwordHistory": [{"lastUsedDate": "2025-01-01T00:00:00Z"}],
                  "attachments": [{"id": "a1"}]
                },
                {"type": 2, "name": "A note", "notes": "body text",
                 "fields": [{"name": "PIN", "value": "1234", "type": 1}]},
                {"type": 3, "name": "Visa", "card": {
                  "number": "4242 4242-4242 4242", "cardholderName": "Sam Rivera",
                  "brand": "Visa", "code": "321", "expMonth": "4", "expYear": "27"}},
                {"type": 3, "name": "Bad card", "card": {"number": "123"}},
                {"type": 4, "name": "Me", "identity": {
                  "title": "Dr", "firstName": "Sam", "middleName": "A", "lastName": "Rivera",
                  "company": "Acme", "email": "sam@example.com", "phone": "+1 555 0100",
                  "address1": "1 Main St", "address2": "Apt 2", "city": "Springfield",
                  "state": "IL", "postalCode": "12345", "country": "US",
                  "ssn": "123-45-6789", "passportNumber": "P1", "licenseNumber": "D1",
                  "username": "sam"}},
                {"type": 5, "name": "CI key", "sshKey": {
                  "privateKey": "-----BEGIN PRIVATE KEY-----",
                  "publicKey": "ssh-ed25519 AAAA", "keyFingerprint": "SHA256:abc"}},
                {"type": 5, "name": "No key", "sshKey": {}},
                {"type": 1, "name": "Deleted", "deletedDate": "2025-01-01T00:00:00Z",
                 "login": {"password": "gone"}},
                {"type": 6, "name": "Bank account"},
                {"type": 1, "name": "Passkey only", "login": {"fido2Credentials": [
                  {
                    "keyType": "public-key", "keyAlgorithm": "ECDSA", "keyCurve": "P-256",
                    "rpId": "example.com", "userName": "alex",
                    "userDisplayName": "Alex Rivera",
                    "credentialId": "00112233-4455-6677-8899-aabbccddeeff",
                    "userHandle": "YWxleA", "keyValue": "AQID"
                  },
                  {
                    "keyType": "public-key", "keyAlgorithm": "RSA", "keyCurve": "P-256",
                    "rpId": "example.com", "credentialId": "AQID", "userHandle": "YWxleA",
                    "keyValue": "AQID"
                  },
                  {
                    "keyType": "public-key", "keyAlgorithm": "ECDSA", "keyCurve": "P-256",
                    "rpId": "example.com", "credentialId": "AQID", "userHandle": "YWxleA",
                    "keyValue": "not base64!"
                  }
                ]}}
              ]
            }"#,
        )
    }

    #[test]
    fn maps_every_bitwarden_item_type() {
        let plan = import();
        assert_eq!(plan.source, "Bitwarden JSON");
        assert_eq!(
            kinds(&plan),
            [
                ("login", Some("GitHub")),
                ("note", Some("A note")),
                ("card", Some("Visa")),
                ("identity", Some("Me")),
                ("ssh", Some("CI key")),
                ("passkey", Some("Passkey only")),
            ]
        );
        let login = &plan.items[0];
        assert!(login.favorite);
        assert_eq!(login.tags, ["Work"]);
        assert_eq!(
            login
                .fields
                .iter()
                .map(|field| (
                    field.name.as_str(),
                    field.kind.as_deref(),
                    field.value.as_str()
                ))
                .collect::<Vec<_>>(),
            [
                ("username", None, "sam"),
                ("password", None, "bw-pw"),
                ("url", None, "https://github.com"),
                (
                    "otp",
                    None,
                    "otpauth://totp/GitHub:sam?secret=JBSWY3DPEHPK3PXP"
                ),
                ("notes", None, "line one\nline two"),
                ("recovery", Some("secret"), "abc123"),
                ("plain", Some("text"), "7"),
            ]
        );

        let note = &plan.items[1];
        assert_eq!(value(note, "notes"), Some("body text"));
        assert_eq!(
            note.fields
                .iter()
                .find(|field| field.name == "pin")
                .and_then(|field| field.kind.as_deref()),
            Some("secret")
        );

        let card = &plan.items[2];
        assert_eq!(value(card, "number"), Some("4242424242424242"));
        assert_eq!(value(card, "cardholder"), Some("Sam Rivera"));
        assert_eq!(value(card, "brand"), Some("Visa"));
        assert_eq!(value(card, "cvv"), Some("321"));
        assert_eq!(value(card, "expiry"), Some("2027-04"));

        let identity = &plan.items[3];
        for (name, expected) in [
            ("honorific", "Dr"),
            ("given-name", "Sam"),
            ("additional-name", "A"),
            ("family-name", "Rivera"),
            ("organization", "Acme"),
            ("email", "sam@example.com"),
            ("phone", "+1 555 0100"),
            ("address-line1", "1 Main St"),
            ("address-line2", "Apt 2"),
            ("city", "Springfield"),
            ("region", "IL"),
            ("postal-code", "12345"),
            ("country", "US"),
            ("national-id", "123-45-6789"),
            ("passport", "P1"),
            ("license", "D1"),
            ("username", "sam"),
        ] {
            assert_eq!(value(identity, name), Some(expected), "{name}");
        }

        let ssh = &plan.items[4];
        assert_eq!(
            value(ssh, "private-key"),
            Some("-----BEGIN PRIVATE KEY-----")
        );
        assert_eq!(value(ssh, "public-key"), Some("ssh-ed25519 AAAA"));
        assert_eq!(value(ssh, "fingerprint"), Some("SHA256:abc"));
    }

    #[test]
    fn counts_what_it_left_out_by_reason() {
        let plan = import();
        assert_eq!(skip(&plan, "2 websites Bitwarden never fills"), 2);
        assert_eq!(skip(&plan, "1 linked field"), 1);
        assert_eq!(skip(&plan, "1 item's password history"), 1);
        assert_eq!(skip(&plan, "1 attachment"), 1);
        assert_eq!(skip(&plan, "1 card without a valid number"), 1);
        assert_eq!(skip(&plan, "1 SSH key without a private key"), 1);
        assert_eq!(skip(&plan, "1 deleted item"), 1);
        assert_eq!(skip(&plan, "1 item of a type Deadbolt doesn't have"), 1);
        assert_eq!(skip(&plan, "1 passkey that isn't ECDSA P-256"), 1);
        assert_eq!(skip(&plan, "1 incomplete passkey"), 1);
        // A passkey-only login leaves no empty login behind.
        assert!(
            plan.items
                .iter()
                .all(|item| item.name.as_deref() != Some("Passkey only") || item.kind == "passkey")
        );
    }

    #[test]
    fn a_passkey_carries_its_raw_webauthn_material() {
        let plan = import();
        let passkey = plan.items[5].passkey.as_ref().unwrap();
        assert_eq!(passkey.rp_id, "example.com");
        assert_eq!(passkey.user_name, "alex");
        assert_eq!(passkey.user_handle, b"alex");
        assert_eq!(
            passkey.credential_id,
            [
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff
            ]
        );
        assert_eq!(passkey.private_key_pkcs8, [1, 2, 3]);
        assert_eq!(passkey.display_name.as_deref(), Some("Alex Rivera"));
        assert_eq!(passkey.title.as_deref(), Some("Passkey only"));
        assert_eq!(plan.items[5].name.as_deref(), Some("Passkey only"));
        assert!(plan.items[5].fields.is_empty());
    }

    #[test]
    fn decodes_credential_ids_in_every_form_bitwarden_writes() {
        let uuid = credential_id("00112233-4455-6677-8899-aabbccddeeff").unwrap();
        assert_eq!(uuid.len(), 16);
        assert_eq!(uuid[0], 0x00);
        assert_eq!(uuid[15], 0xff);
        assert_eq!(credential_id("b64.AQID").unwrap(), [1, 2, 3]);
        assert_eq!(credential_id("AQID").unwrap(), [1, 2, 3]);
        assert_eq!(credential_id("-_8").unwrap(), [0xfb, 0xff]);
        assert!(credential_id("").is_none());
        assert!(credential_id("not base64!").is_none());
        assert!(credential_id("00112233-4455-6677-8899-aabbccddeefg").is_none());
    }

    #[test]
    fn a_card_with_a_short_or_non_numeric_number_is_skipped() {
        let plan = parse(
            r#"{"items": [
              {"type": 3, "name": "Short", "card": {"number": "4111-1111-11"}},
              {"type": 3, "name": "Words", "card": {"number": "424242424242abcd"}},
              {"type": 3, "name": "Spaced", "card": {"number": " 4242 4242 4242 4242 "}}
            ]}"#,
        );
        assert_eq!(kinds(&plan), [("card", Some("Spaced"))]);
        assert_eq!(skip(&plan, "2 cards without a valid number"), 2);
    }

    #[test]
    fn a_totp_that_is_not_time_based_is_kept_as_a_secret_field() {
        let plan = parse(
            r#"{"items": [
              {"type": 1, "name": "HOTP",
               "login": {"totp": "otpauth://hotp/Site?secret=JBSWY3DPEHPK3PXP&counter=3"}},
              {"type": 1, "name": "Two",
               "login": {"totp": "JBSWY3DPEHPK3PXP", "password": "pw"}}
            ]}"#,
        );
        assert_eq!(
            plan.items[0]
                .fields
                .iter()
                .map(|field| (
                    field.name.as_str(),
                    field.kind.as_deref(),
                    field.value.as_str()
                ))
                .collect::<Vec<_>>(),
            [(
                "otp",
                Some("secret"),
                "otpauth://hotp/Site?secret=JBSWY3DPEHPK3PXP&counter=3"
            )]
        );
        assert_eq!(
            plan.items[1]
                .fields
                .iter()
                .map(|field| (field.name.as_str(), field.kind.as_deref()))
                .collect::<Vec<_>>(),
            [("password", None), ("otp", None)]
        );
        assert_eq!(
            skip(
                &plan,
                "1 one-time password that isn't a time-based code, kept as a field"
            ),
            1
        );
    }

    #[test]
    fn an_encrypted_export_is_refused() {
        let error = mobile_parse_import(
            br#"{"encrypted": true, "items": [{"type": 1, "name": "Hidden"}]}"#.to_vec(),
        )
        .unwrap_err();
        assert_eq!(
            error,
            crate::types::MobileError::InvalidInput {
                message: crate::import::ENCRYPTED.to_string()
            }
        );
    }
}
