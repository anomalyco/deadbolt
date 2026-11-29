//! The built-in item types: each type's known fields, which of them are
//! required, and the formats they follow (`super::Schema` and `super::Format`).
//!
//! An item may also carry extra fields of any type; these are the fields a
//! device knows how to name, check and show.

use super::{FieldType, Format, Schema, SchemaField};

const fn known(name: &'static str, kind: FieldType, required: bool) -> SchemaField {
    SchemaField {
        multiline: matches!(kind, FieldType::Note),
        name,
        kind,
        required,
        format: Format::Any,
    }
}

/// A secret that spans lines: a secure note's body, a private key.
const fn secret_lines(name: &'static str, required: bool) -> SchemaField {
    SchemaField {
        name,
        kind: FieldType::Secret,
        required,
        format: Format::Any,
        multiline: true,
    }
}

const fn digits(name: &'static str, required: bool, min: usize, max: usize) -> SchemaField {
    SchemaField {
        name,
        kind: FieldType::Secret,
        required,
        format: Format::Digits { min, max },
        multiline: false,
    }
}

/// A field of any type, not required.
const fn optional(name: &'static str, kind: FieldType) -> SchemaField {
    known(name, kind, false)
}

/// A plain text field with a format.
const fn formatted(name: &'static str, format: Format) -> SchemaField {
    SchemaField {
        name,
        kind: FieldType::Text,
        required: false,
        format,
        multiline: false,
    }
}

pub(super) static SCHEMAS: [Schema; 18] = [
    // `sign-in-with` names the provider of a "Sign in with Google" login
    // (`google`, `apple`, ...; see `deadbolt_client::protocol::sign_in_provider`)
    // and `sign-in-account` the login it signs in with, by id. Neither is
    // secret. See docs/autofill.md.
    Schema {
        kind: "login",
        fields: &[
            known("password", FieldType::Secret, false),
            known("username", FieldType::Text, false),
            known("url", FieldType::Url, false),
            known("otp", FieldType::Otp, false),
            known("notes", FieldType::Note, false),
            formatted("sign-in-with", Format::Line { max: 64 }),
            formatted("sign-in-account", Format::ItemRef),
            // A form the user taught it (see crate::site::recipe), as JSON.
            formatted("autofill-recipe", Format::Line { max: 512 }),
        ],
    },
    Schema {
        kind: "card",
        fields: &[
            digits("number", true, 12, 19),
            known("expiry", FieldType::Month, false),
            digits("cvv", false, 3, 4),
            known("cardholder", FieldType::Text, false),
            known("pin", FieldType::Secret, false),
            known("brand", FieldType::Text, false),
            known("notes", FieldType::Note, false),
            // An identity whose address is the card's billing address.
            formatted("billing", Format::ItemRef),
        ],
    },
    // A secure note: the name is its title, and its body is secret.
    Schema {
        kind: "note",
        fields: &[secret_lines("notes", false)],
    },
    Schema {
        kind: "ssh",
        fields: &[
            secret_lines("private-key", true),
            known("public-key", FieldType::Text, false),
            known("fingerprint", FieldType::Text, false),
            known("passphrase", FieldType::Secret, false),
            known("comment", FieldType::Text, false),
            known("notes", FieldType::Note, false),
        ],
    },
    // A person's details as forms ask for them, named after the HTML
    // autocomplete tokens: `city` is `address-level2` and `region`
    // `address-level1`. See docs/autofill.md, "Forms".
    Schema {
        kind: "identity",
        fields: &[
            known("honorific", FieldType::Text, false),
            known("given-name", FieldType::Text, false),
            known("additional-name", FieldType::Text, false),
            known("family-name", FieldType::Text, false),
            known("nickname", FieldType::Text, false),
            known("organization", FieldType::Text, false),
            known("job-title", FieldType::Text, false),
            known("email", FieldType::Email, false),
            formatted("phone", Format::Phone),
            known("address-line1", FieldType::Text, false),
            known("address-line2", FieldType::Text, false),
            known("address-line3", FieldType::Text, false),
            known("city", FieldType::Text, false),
            known("region", FieldType::Text, false),
            known("postal-code", FieldType::Text, false),
            formatted("country", Format::Country),
            known("birthday", FieldType::Date, false),
            known("national-id", FieldType::Secret, false),
            known("passport", FieldType::Secret, false),
            known("license", FieldType::Secret, false),
            known("notes", FieldType::Note, false),
        ],
    },
    // A WebAuthn passkey: an item of its own, found by relying party id
    // rather than URL. Binary values are base64url; the private key is a
    // PKCS#8 P-256 key that only the daemon reads (see docs/autofill.md).
    Schema {
        kind: "passkey",
        fields: &[
            known("rp-id", FieldType::Text, true),
            known("username", FieldType::Text, false),
            known("display-name", FieldType::Text, false),
            known("credential-id", FieldType::Text, true),
            known("user-handle", FieldType::Text, true),
            known("private-key", FieldType::Secret, true),
            known("created", FieldType::Date, false),
            known("notes", FieldType::Note, false),
        ],
    },
    // An API credential: a token or key and what it's for. `type` says how
    // it's used (bearer, basic, aws-access-key, ...), `username` is the key
    // id or account it goes with.
    Schema {
        kind: "api",
        fields: &[
            known("credential", FieldType::Secret, true),
            optional("username", FieldType::Text),
            optional("type", FieldType::Text),
            optional("url", FieldType::Url),
            optional("host", FieldType::Text),
            optional("environment", FieldType::Text),
            optional("expires", FieldType::Date),
            optional("notes", FieldType::Note),
        ],
    },
    Schema {
        kind: "database",
        fields: &[
            optional("type", FieldType::Text),
            optional("host", FieldType::Text),
            formatted("port", Format::Digits { min: 1, max: 5 }),
            optional("database", FieldType::Text),
            optional("username", FieldType::Text),
            optional("password", FieldType::Secret),
            optional("connection-string", FieldType::Secret),
            optional("notes", FieldType::Note),
        ],
    },
    Schema {
        kind: "server",
        fields: &[
            optional("url", FieldType::Url),
            optional("username", FieldType::Text),
            optional("password", FieldType::Secret),
            optional("admin-console", FieldType::Url),
            optional("notes", FieldType::Note),
        ],
    },
    Schema {
        kind: "wifi",
        fields: &[
            optional("ssid", FieldType::Text),
            optional("password", FieldType::Secret),
            optional("security", FieldType::Text),
            optional("notes", FieldType::Note),
        ],
    },
    // A software license.
    Schema {
        kind: "license",
        fields: &[
            optional("product", FieldType::Text),
            optional("version", FieldType::Text),
            secret_lines("license-key", false),
            optional("licensed-to", FieldType::Text),
            optional("email", FieldType::Email),
            optional("order-number", FieldType::Text),
            optional("purchased", FieldType::Date),
            optional("expires", FieldType::Date),
            optional("notes", FieldType::Note),
        ],
    },
    // A bank account.
    Schema {
        kind: "bank",
        fields: &[
            optional("bank", FieldType::Text),
            optional("account-holder", FieldType::Text),
            optional("account-number", FieldType::Secret),
            optional("routing-number", FieldType::Text),
            optional("iban", FieldType::Secret),
            optional("swift", FieldType::Text),
            optional("pin", FieldType::Secret),
            optional("notes", FieldType::Note),
        ],
    },
    // A file: its name travels in the value ([`file_value`]). Any other item
    // may carry files too, as extra fields of type file.
    Schema {
        kind: "document",
        fields: &[
            known("file", FieldType::File, true),
            optional("notes", FieldType::Note),
        ],
    },
    // Documents as 1Password models them. Their numbers are secret; their
    // countries are free text, as the documents print them.
    Schema {
        kind: "passport",
        fields: &[
            optional("full-name", FieldType::Text),
            optional("number", FieldType::Secret),
            optional("type", FieldType::Text),
            optional("issuing-country", FieldType::Text),
            optional("issuing-authority", FieldType::Text),
            optional("nationality", FieldType::Text),
            optional("sex", FieldType::Text),
            optional("birthday", FieldType::Date),
            optional("birthplace", FieldType::Text),
            optional("issued", FieldType::Date),
            optional("expires", FieldType::Date),
            optional("notes", FieldType::Note),
        ],
    },
    Schema {
        kind: "driver-license",
        fields: &[
            optional("full-name", FieldType::Text),
            optional("number", FieldType::Secret),
            optional("class", FieldType::Text),
            optional("conditions", FieldType::Text),
            optional("state", FieldType::Text),
            optional("country", FieldType::Text),
            optional("address", FieldType::Note),
            optional("birthday", FieldType::Date),
            optional("sex", FieldType::Text),
            optional("height", FieldType::Text),
            optional("expires", FieldType::Month),
            optional("notes", FieldType::Note),
        ],
    },
    Schema {
        kind: "membership",
        fields: &[
            optional("organization", FieldType::Text),
            optional("member-name", FieldType::Text),
            optional("member-id", FieldType::Secret),
            optional("pin", FieldType::Secret),
            optional("url", FieldType::Url),
            formatted("phone", Format::Phone),
            optional("member-since", FieldType::Month),
            optional("expires", FieldType::Month),
            optional("notes", FieldType::Note),
        ],
    },
    // A cryptocurrency wallet.
    Schema {
        kind: "crypto",
        fields: &[
            secret_lines("recovery-phrase", false),
            optional("password", FieldType::Secret),
            optional("address", FieldType::Text),
            optional("network", FieldType::Text),
            optional("notes", FieldType::Note),
        ],
    },
    // Another identity document: a social security number, a national ID
    // card, a residence permit; `type` says which.
    Schema {
        kind: "id-document",
        fields: &[
            optional("full-name", FieldType::Text),
            optional("number", FieldType::Secret),
            optional("type", FieldType::Text),
            optional("country", FieldType::Text),
            optional("issued", FieldType::Date),
            optional("expires", FieldType::Date),
            optional("notes", FieldType::Note),
        ],
    },
];
