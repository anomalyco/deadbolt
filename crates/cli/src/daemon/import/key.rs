//! What makes two items the same to an import, by content: an item with
//! no 1Password source the vault already has is a duplicate by this key.

use std::collections::BTreeMap;

use deadbolt_core::{Field, FieldType};
use deadbolt_engine::items::host;
use zeroize::Zeroize;

/// What makes two items the same to an import: a login's URL host,
/// username and password, a card's number, an SSH key's private key. A
/// login without a URL host (a database, a Wi-Fi network) is also told
/// apart by its name. A secure note or an identity is the same only with
/// the same name and every field the same. Wiped when dropped.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Key {
    Passkey {
        rp_id: String,
        credential_id: String,
    },
    Login {
        host: String,
        name: String,
        username: String,
        password: String,
    },
    Card {
        number: String,
    },
    Ssh {
        private_key: String,
    },
    /// Everything the item holds, as a digest of its field names and values
    /// and their total length: enough to tell two items apart without
    /// keeping a copy of every value (which would be another plaintext
    /// secret per imported item).
    Whole {
        kind: String,
        name: String,
        digest: [u8; 32],
        len: u64,
    },
}

impl Drop for Key {
    fn drop(&mut self) {
        match self {
            Self::Passkey {
                rp_id,
                credential_id,
            } => {
                rp_id.zeroize();
                credential_id.zeroize();
            }
            Self::Login {
                host,
                name,
                username,
                password,
            } => {
                host.zeroize();
                name.zeroize();
                username.zeroize();
                password.zeroize();
            }
            Self::Card { number } => number.zeroize(),
            Self::Ssh { private_key } => private_key.zeroize(),
            Self::Whole { kind, name, .. } => {
                kind.zeroize();
                name.zeroize();
            }
        }
    }
}

pub(super) fn key(kind: &str, name: Option<&str>, fields: &BTreeMap<String, Field>) -> Option<Key> {
    let value = |field| {
        fields
            .get(field)
            .map_or(String::new(), |f: &Field| f.value.to_string())
    };
    // A sign-in link is the import's own doing, not the item's content.
    let whole = || {
        // Length-prefixed, so no two different items hash alike: no value
        // or field name can shift a boundary.
        let mut hasher = blake3::Hasher::new();
        let mut len = 0u64;
        for (field, f) in fields
            .iter()
            .filter(|(field, _)| *field != "sign-in-account")
        {
            hasher.update(&(field.len() as u64).to_le_bytes());
            hasher.update(field.as_bytes());
            hasher.update(&(f.kind.as_str().len() as u64).to_le_bytes());
            hasher.update(f.kind.as_str().as_bytes());
            hasher.update(&(f.value.len() as u64).to_le_bytes());
            hasher.update(f.value.as_bytes());
            len += f.value.len() as u64;
        }
        Key::Whole {
            kind: kind.into(),
            name: name.unwrap_or_default().into(),
            digest: hasher.finalize().into(),
            len,
        }
    };
    match kind {
        "passkey" => {
            let rp_id = value("rp-id").to_ascii_lowercase();
            let credential_id = value("credential-id");
            (!rp_id.is_empty() && !credential_id.is_empty()).then_some(Key::Passkey {
                rp_id,
                credential_id,
            })
        }
        // A login without a password (a server, an API credential, an SSO
        // account) is told apart by all of it, not by host and username.
        "login" if !fields.contains_key("password") => Some(whole()),
        "login" => {
            let host = fields
                .get("url")
                .filter(|f| f.kind == FieldType::Url)
                .map(|f| host(&f.value))
                .unwrap_or_default();
            let name = if host.is_empty() {
                name.unwrap_or_default().to_string()
            } else {
                String::new()
            };
            Some(Key::Login {
                host,
                name,
                username: value("username"),
                password: value("password"),
            })
        }
        "card" => Some(Key::Card {
            number: value("number")
                .chars()
                .filter(char::is_ascii_digit)
                .collect(),
        }),
        "ssh" => Some(Key::Ssh {
            private_key: value("private-key").trim().to_string(),
        }),
        "note" | "identity" | "api" | "database" | "server" | "wifi" | "license" | "bank"
        | "document" | "passport" | "driver-license" | "membership" | "crypto" | "id-document" => {
            Some(whole())
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use deadbolt_core::{Field, FieldType};

    use super::{Key, key};

    fn fields(pairs: &[(&str, &str)]) -> BTreeMap<String, Field> {
        pairs
            .iter()
            .map(|(name, value)| ((*name).into(), Field::new(FieldType::Text, *value)))
            .collect()
    }

    #[test]
    fn passkey_reimport_deduplicates_by_rp_and_credential() {
        let first = fields(&[
            ("rp-id", "example.com"),
            ("credential-id", "YWJj"),
            ("username", "old"),
        ]);
        let mut changed = first.clone();
        changed.insert("username".into(), Field::new(FieldType::Text, "new"));
        let mut seen = std::collections::BTreeSet::new();
        assert!(seen.insert(key("passkey", Some("old title"), &first).unwrap()));
        assert!(!seen.insert(key("passkey", Some("new title"), &changed).unwrap()));
        changed.insert("rp-id".into(), Field::new(FieldType::Text, "EXAMPLE.COM"));
        assert!(!seen.insert(key("passkey", None, &changed).unwrap()));
        changed.insert("rp-id".into(), Field::new(FieldType::Text, "other.com"));
        assert!(seen.insert(key("passkey", None, &changed).unwrap()));
        assert!(key("passkey", None, &fields(&[])).is_none());
    }

    /// The whole-item key is a digest and a length, so two items are the
    /// same only when every field name and value is: no value can shift
    /// into its neighbour, and a sign-in link is not content.
    #[test]
    fn the_whole_key_is_a_digest_of_the_content() {
        let one = fields(&[("notes", "abcd"), ("pin", "efgh")]);
        let swapped = fields(&[("notes", "ab"), ("pin", "cdefgh")]);
        let renamed = fields(&[("notes", "abcd"), ("pin-2", "efgh")]);
        assert!(key("note", Some("x"), &one) == key("note", Some("x"), &one.clone()));
        assert!(key("note", Some("x"), &one) != key("note", Some("x"), &swapped));
        assert!(key("note", Some("x"), &one) != key("note", Some("x"), &renamed));
        assert!(key("note", Some("x"), &one) != key("note", Some("y"), &one.clone()));
        let mut linked = one.clone();
        linked.insert("sign-in-account".into(), Field::new(FieldType::Text, "id"));
        assert!(key("note", Some("x"), &linked) == key("note", Some("x"), &one));
        // Not the values themselves: the key only keeps a digest.
        let Key::Whole { len, .. } = key("note", Some("x"), &one).unwrap() else {
            panic!("a note is keyed whole");
        };
        assert_eq!(len, 8);
        // A login without a URL is told apart by its content, too.
        let login = fields(&[("username", "sam")]);
        assert!(key("login", Some("github"), &login) == key("login", Some("github"), &login));
        assert!(
            key("login", Some("github"), &login) != key("login", Some("gitlab"), &login.clone())
        );
    }
}
