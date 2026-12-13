//! 1Password's 1PUX export: the `export.data` JSON inside the `.1pux` zip
//! (`{accounts: [{vaults: [{attrs, items: [...]}]}]}`). Items from every
//! account and vault go into the one target vault; a vault's name becomes a
//! tag unless it is "Private" or "Personal".

use serde_json::Value;

use super::{
    ARCHIVED, ATTACHMENT, BAD_OTP, Builder, CARD_NUMBER, HISTORY, LINKED_FIELD, MobileImportItem,
    MobileImportPlan, Plan, SSH_KEY, UNKNOWN_TYPE, array, clean_tags, month, number, scalar, text,
};

pub(crate) fn plan(root: &Value) -> MobileImportPlan {
    let mut plan = Plan::new("1Password");
    for account in array(root, "accounts") {
        for vault in array(account, "vaults") {
            let vault_name = vault.get("attrs").and_then(|attrs| text(attrs, "name"));
            for entry in array(vault, "items") {
                if let Some(item) = map_item(entry, vault_name.as_deref(), &mut plan) {
                    plan.push(item);
                }
            }
        }
    }
    plan.finish()
}

fn map_item(value: &Value, vault: Option<&str>, plan: &mut Plan) -> Option<MobileImportItem> {
    if text(value, "state").as_deref() == Some("archived") {
        plan.skip(ARCHIVED, 1);
        return None;
    }
    let details = value.get("details").unwrap_or(&Value::Null);
    let overview = value.get("overview").unwrap_or(&Value::Null);
    let entries = Entries::new(details);
    let (references, files) = (entries.references, entries.files);
    let category = text(value, "categoryUuid").unwrap_or_default();
    let mut mapped = match category.as_str() {
        "001" | "005" => login(details, overview, entries, plan)?,
        "002" => card(details, overview, entries, plan)?,
        "003" | "006" | "104" | "107" | "111" | "113" => note(details, overview, entries),
        "004" => identity(details, overview, entries),
        "114" => ssh(details, overview, entries, plan)?,
        other => match typed_kind(other) {
            Some((kind, map)) => typed(details, overview, entries, kind, map),
            None => {
                plan.skip(UNKNOWN_TYPE, 1);
                return None;
            }
        },
    };
    plan.skip(LINKED_FIELD, references);
    plan.skip(ATTACHMENT, files);
    let mut tags: Vec<String> = array(overview, "tags").iter().filter_map(scalar).collect();
    if let Some(vault) = vault {
        let vault = vault.trim();
        if !vault.is_empty()
            && !vault.eq_ignore_ascii_case("Private")
            && !vault.eq_ignore_ascii_case("Personal")
        {
            tags.push(vault.to_string());
        }
    }
    mapped.favorite = number(value, "favIndex").is_some_and(|index| index > 0);
    mapped.tags = clean_tags(tags);
    if !array(details, "passwordHistory").is_empty() {
        plan.skip(HISTORY, 1);
    }
    Some(mapped)
}

/// A field of an item, from `loginFields` or a section, with its value as
/// text. `key` is the value's type: a section value's key (`concealed`,
/// `totp`, `monthYear`, ...), or `concealed`/`string` for login fields.
struct Entry {
    title: String,
    id: String,
    key: String,
    designation: Option<String>,
    value: String,
}

impl Entry {
    fn is(&self, name: &str) -> bool {
        self.id.eq_ignore_ascii_case(name) || self.title.eq_ignore_ascii_case(name)
    }

    fn kind(&self) -> &'static str {
        match self.key.as_str() {
            "concealed" | "totp" | "creditCardNumber" | "sshKey" => "secret",
            "url" => "url",
            _ => "text",
        }
    }

    fn is_totp(&self) -> bool {
        self.key == "totp" || self.id.starts_with("TOTP_")
    }
}

/// An item's fields, and how many were references to other items or files,
/// which are not imported.
struct Entries {
    entries: Vec<Entry>,
    references: usize,
    files: usize,
}

impl Entries {
    fn new(details: &Value) -> Self {
        let mut out = Self {
            entries: Vec::new(),
            references: 0,
            files: 0,
        };
        for field in array(details, "loginFields") {
            let Some(value) = text(field, "value") else {
                continue;
            };
            let secret = text(field, "fieldType").as_deref() == Some("P");
            out.entries.push(Entry {
                title: text(field, "name").unwrap_or_default(),
                id: text(field, "id").unwrap_or_default(),
                key: if secret { "concealed" } else { "string" }.to_string(),
                designation: text(field, "designation"),
                value,
            });
        }
        for section in array(details, "sections") {
            let section_title = text(section, "title").unwrap_or_default();
            for field in array(section, "fields") {
                let Some((key, value)) = field
                    .get("value")
                    .and_then(Value::as_object)
                    .and_then(|object| object.iter().next())
                else {
                    continue;
                };
                match key.as_str() {
                    "reference" => {
                        out.references += 1;
                        continue;
                    }
                    "file" => {
                        out.files += 1;
                        continue;
                    }
                    "ssoLogin" => continue,
                    _ => {}
                }
                let Some(value) = section_value(key, value) else {
                    continue;
                };
                out.entries.push(Entry {
                    title: text(field, "title").unwrap_or_else(|| section_title.clone()),
                    id: text(field, "id").unwrap_or_default(),
                    key: key.clone(),
                    designation: None,
                    value,
                });
            }
        }
        out
    }

    /// Removes and returns the first field `pick` chooses.
    fn take(&mut self, pick: impl Fn(&Entry) -> bool) -> Option<String> {
        let at = self.entries.iter().position(pick)?;
        Some(self.entries.remove(at).value)
    }

    fn take_id(&mut self, id: &str) -> Option<String> {
        self.take(|entry| entry.id == id)
    }

    /// The rest become extra fields, named by their titles, or as further
    /// websites when the field is one.
    fn extras(self, builder: &mut Builder) {
        for entry in self.entries {
            if entry.key == "url" {
                builder.urls([entry.value]);
            } else {
                let base = if entry.title.is_empty() {
                    entry.id.as_str()
                } else {
                    entry.title.as_str()
                };
                let kind = entry.kind();
                builder.extra(base, Some(entry.value), kind);
            }
        }
    }
}

/// A section field's value as text. Files and references have none.
fn section_value(key: &str, value: &Value) -> Option<String> {
    match key {
        "file" | "reference" | "ssoLogin" => None,
        "email" if value.is_object() => text(value, "email_address"),
        // The top-level key's format varies; the metadata's is PKCS#8 PEM.
        "sshKey" if value.is_object() => value
            .get("metadata")
            .and_then(|metadata| text(metadata, "privateKey"))
            .or_else(|| text(value, "privateKey")),
        "address" if value.is_object() => address(value),
        "monthYear" => match value {
            Value::Number(number) => number.as_i64().map(month_year).or_else(|| scalar(value)),
            _ => scalar(value),
        },
        _ => scalar(value),
    }
}

/// `YYYYMM` as `YYYY-MM`, or the number as text if it isn't one.
fn month_year(value: i64) -> String {
    let month = value % 100;
    let year = value / 100;
    if (1..=12).contains(&month) && year >= 0 {
        format!("{year:04}-{month:02}")
    } else {
        value.to_string()
    }
}

fn address(value: &Value) -> Option<String> {
    let parts: Vec<String> = [
        text(value, "street"),
        text(value, "city"),
        text(value, "state"),
        text(value, "zip"),
        text(value, "country"),
    ]
    .into_iter()
    .flatten()
    .filter(|part| !part.trim().is_empty())
    .collect();
    (!parts.is_empty()).then(|| parts.join("\n"))
}

fn overview_urls(overview: &Value) -> Vec<String> {
    let mut urls = Vec::new();
    if let Some(url) = text(overview, "url") {
        urls.push(url);
    }
    for entry in array(overview, "urls") {
        if let Some(url) = text(entry, "url") {
            urls.push(url);
        }
    }
    urls
}

fn login(
    details: &Value,
    overview: &Value,
    mut entries: Entries,
    plan: &mut Plan,
) -> Option<MobileImportItem> {
    let password = entries
        .take(|entry| entry.designation.as_deref() == Some("password"))
        .or_else(|| text(details, "password"))
        .or_else(|| entries.take(|entry| entry.designation.is_none() && entry.is("password")))
        .or_else(|| entries.take(|entry| entry.designation.is_none() && entry.is("credential")))
        .or_else(|| {
            entries.take(|entry| entry.designation.is_none() && entry.is("wireless_password"))
        });
    let mut builder = Builder::new("login", text(overview, "title"));
    builder.set("password", password);
    let username = entries
        .take(|entry| entry.designation.as_deref() == Some("username"))
        .or_else(|| entries.take(|entry| entry.designation.is_none() && entry.is("username")));
    builder.set("username", username);
    if !builder.otp(entries.take(|entry| entry.is_totp())) {
        plan.skip(BAD_OTP, 1);
    }
    builder.set("notes", text(details, "notesPlain"));
    builder.urls(overview_urls(overview));
    entries.extras(&mut builder);
    Some(builder.finish())
}

fn card(
    details: &Value,
    overview: &Value,
    mut entries: Entries,
    plan: &mut Plan,
) -> Option<MobileImportItem> {
    let number = entries
        .take(|entry| entry.id == "ccnum")
        .map(|number| {
            number
                .chars()
                .filter(|c| !c.is_whitespace() && !matches!(c, '-' | '.'))
                .collect::<String>()
        })
        .filter(|number| !number.is_empty());
    let Some(number) = number else {
        plan.skip(CARD_NUMBER, 1);
        return None;
    };
    if !(12..=19).contains(&number.chars().count()) || !number.chars().all(|c| c.is_ascii_digit()) {
        plan.skip(CARD_NUMBER, 1);
        return None;
    }
    let mut builder = Builder::new("card", text(overview, "title"));
    builder.set("number", Some(number));
    builder.set(
        "cvv",
        entries
            .take(|entry| entry.id == "cvv")
            .map(|cvv| cvv.trim().to_string()),
    );
    builder.set(
        "expiry",
        entries.take(|entry| entry.id == "expiry").map(|value| {
            let normalized = value
                .split_once('/')
                .and_then(|(month, year)| month_of(month, year));
            normalized.unwrap_or(value)
        }),
    );
    builder.set("cardholder", entries.take_id("cardholder"));
    builder.set("brand", entries.take(|entry| entry.id == "type").map(brand));
    builder.set("pin", entries.take_id("pin"));
    builder.set("notes", text(details, "notesPlain"));
    builder.urls(overview_urls(overview));
    entries.extras(&mut builder);
    Some(builder.finish())
}

/// A card expiry, `MM/YY` or `MM/YYYY`.
fn month_of(month_text: &str, year_text: &str) -> Option<String> {
    month(month_text, year_text)
}

fn brand(code: String) -> String {
    let name = match code.to_ascii_lowercase().as_str() {
        "visa" => "Visa",
        "mc" | "mastercard" => "Mastercard",
        "amex" => "American Express",
        "discover" => "Discover",
        "diners" => "Diners Club",
        "jcb" => "JCB",
        "maestro" => "Maestro",
        "unionpay" => "UnionPay",
        _ => return code,
    };
    name.to_string()
}

fn note(details: &Value, overview: &Value, entries: Entries) -> MobileImportItem {
    let mut builder = Builder::new("note", text(overview, "title"));
    builder.set("notes", text(details, "notesPlain"));
    builder.urls(overview_urls(overview));
    entries.extras(&mut builder);
    builder.finish()
}

/// An item's address field (`address`), as given.
fn identity_address(details: &Value) -> Option<&Value> {
    array(details, "sections")
        .iter()
        .flat_map(|section| array(section, "fields"))
        .filter(|field| text(field, "id").as_deref() == Some("address"))
        .find_map(|field| field.get("value")?.get("address"))
}

fn identity(details: &Value, overview: &Value, mut entries: Entries) -> MobileImportItem {
    let mut builder = Builder::new("identity", text(overview, "title"));
    builder.set("given-name", entries.take_id("firstname"));
    builder.set("additional-name", entries.take_id("initial"));
    builder.set("family-name", entries.take_id("lastname"));
    builder.set("organization", entries.take_id("company"));
    builder.set("job-title", entries.take_id("jobtitle"));
    builder.set("birthday", entries.take_id("birthdate"));
    let phone = entries
        .take_id("defphone")
        .or_else(|| entries.take_id("cellphone"))
        .or_else(|| entries.take_id("homephone"))
        .or_else(|| entries.take_id("busphone"));
    builder.set("phone", phone);
    builder.set("email", entries.take_id("email"));
    if let Some(address) = identity_address(details) {
        entries.take(|entry| entry.id == "address");
        if address.is_object() {
            builder.set("address-line1", text(address, "street"));
            builder.set("city", text(address, "city"));
            builder.set("region", text(address, "state"));
            builder.set("postal-code", text(address, "zip"));
            builder.set("country", text(address, "country"));
        } else if let Some(line) = scalar(address) {
            builder.set("address-line1", Some(line));
        }
    }
    builder.set("notes", text(details, "notesPlain"));
    builder.urls(overview_urls(overview));
    entries.extras(&mut builder);
    builder.finish()
}

fn ssh(
    details: &Value,
    overview: &Value,
    mut entries: Entries,
    plan: &mut Plan,
) -> Option<MobileImportItem> {
    let Some(private) = entries.take(|entry| entry.key == "sshKey") else {
        plan.skip(SSH_KEY, 1);
        return None;
    };
    let mut builder = Builder::new("ssh", text(overview, "title"));
    builder.set("private-key", Some(private));
    builder.set(
        "public-key",
        entries.take(|entry| entry.is("public_key") || entry.is("public key")),
    );
    builder.set("fingerprint", entries.take(|entry| entry.is("fingerprint")));
    builder.set(
        "passphrase",
        entries.take(|entry| entry.is("passphrase") || entry.is("password")),
    );
    builder.set("comment", entries.take(|entry| entry.is("comment")));
    builder.set("notes", text(details, "notesPlain"));
    builder.urls(overview_urls(overview));
    entries.extras(&mut builder);
    Some(builder.finish())
}

/// Which of a 1Password category's fields (by id, else title, any case) fill
/// a type's known fields here, in the order taken.
type FieldMap = &'static [(&'static str, &'static [&'static str])];

fn typed_kind(category: &str) -> Option<(&'static str, FieldMap)> {
    Some(match category {
        "112" => (
            "api",
            &[
                ("credential", &["credential"]),
                ("username", &["username"]),
                ("type", &["type"]),
                ("host", &["hostname"]),
                ("expires", &["expires"]),
            ],
        ),
        "102" => (
            "database",
            &[
                ("type", &["database_type", "type"]),
                ("host", &["hostname", "server"]),
                ("port", &["port"]),
                ("database", &["database"]),
                ("username", &["username"]),
                ("password", &["password"]),
                (
                    "connection-string",
                    &["connection_string", "connection string"],
                ),
            ],
        ),
        "110" => (
            "server",
            &[
                ("url", &["url"]),
                ("username", &["username"]),
                ("password", &["password"]),
                ("admin-console", &["admin_console_url", "admin console url"]),
            ],
        ),
        "109" => (
            "wifi",
            &[
                ("ssid", &["network_name", "network name"]),
                (
                    "password",
                    &["wireless_password", "wireless network password"],
                ),
                ("security", &["wireless_security", "security"]),
            ],
        ),
        "100" => (
            "license",
            &[
                ("version", &["product_version", "version"]),
                ("license-key", &["reg_code", "license key"]),
                ("licensed-to", &["reg_name", "licensed to"]),
                ("email", &["reg_email", "registered email"]),
                ("order-number", &["order_number", "order number"]),
                ("purchased", &["order_date", "purchase date"]),
            ],
        ),
        "101" => (
            "bank",
            &[
                ("bank", &["bankName", "bank name"]),
                ("account-holder", &["owner", "name on account"]),
                ("account-number", &["accountNo", "account number"]),
                ("routing-number", &["routingNo", "routing number"]),
                ("iban", &["iban"]),
                ("swift", &["swift"]),
                ("pin", &["telephonePin", "pin"]),
            ],
        ),
        "106" => (
            "passport",
            &[
                ("full-name", &["fullname", "full name"]),
                ("number", &["number"]),
                ("type", &["type"]),
                ("issuing-country", &["issuing_country", "issuing country"]),
                (
                    "issuing-authority",
                    &["issuing_authority", "issuing authority"],
                ),
                ("nationality", &["nationality"]),
                ("sex", &["sex"]),
                ("birthday", &["birthdate", "date of birth"]),
                ("birthplace", &["birthplace", "place of birth"]),
                ("issued", &["issue_date", "issued on"]),
                ("expires", &["expiry_date", "expiry date"]),
            ],
        ),
        "103" => (
            "driver-license",
            &[
                ("full-name", &["fullname", "full name"]),
                ("number", &["number"]),
                ("class", &["class"]),
                ("conditions", &["conditions"]),
                ("state", &["state"]),
                ("country", &["country"]),
                ("address", &["address"]),
                ("birthday", &["birthdate", "date of birth"]),
                ("sex", &["sex"]),
                ("height", &["height"]),
                ("expires", &["expiry_date", "expiry date"]),
            ],
        ),
        "105" => (
            "membership",
            &[
                ("organization", &["org_name", "group"]),
                ("member-name", &["member_name", "member name"]),
                ("member-id", &["membership_no", "member id"]),
                ("pin", &["pin"]),
                ("url", &["website"]),
                ("phone", &["phone", "telephone"]),
                ("member-since", &["member_since", "member since"]),
                ("expires", &["expiry_date", "expiry date"]),
            ],
        ),
        "115" => (
            "crypto",
            &[
                (
                    "recovery-phrase",
                    &["recoveryPhrase", "recovery phrase", "seed phrase"],
                ),
                ("password", &["password"]),
                ("address", &["walletAddress", "wallet address", "address"]),
            ],
        ),
        "108" => (
            "id-document",
            &[("full-name", &["name"]), ("number", &["number"])],
        ),
        _ => return None,
    })
}

fn typed(
    details: &Value,
    overview: &Value,
    mut entries: Entries,
    kind: &'static str,
    map: FieldMap,
) -> MobileImportItem {
    let mut builder = Builder::new(kind, text(overview, "title"));
    for (field, names) in map {
        let value = entries.take(|entry| names.iter().any(|name| entry.is(name)));
        if *field == "url" {
            builder.urls(value);
        } else {
            builder.set(field, value);
        }
    }
    builder.set("notes", text(details, "notesPlain"));
    builder.urls(overview_urls(overview));
    entries.extras(&mut builder);
    builder.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::import::mobile_parse_import;

    const EXPORT: &str = r##"{
      "accounts": [{
        "attrs": {"uuid": "USERUSERUSERUSERUSERUSERUS", "name": "Sam Rivera"},
        "vaults": [
          {"attrs": {"uuid": "v1", "name": "Private", "type": "P"}, "items": [
            {
              "uuid": "item1", "favIndex": 1, "state": "active", "categoryUuid": "001",
              "details": {
                "loginFields": [
                  {"value": "sam@example.com", "id": "", "name": "email", "fieldType": "E", "designation": "username"},
                  {"value": "op-pw", "id": "", "name": "password", "fieldType": "P", "designation": "password"}
                ],
                "notesPlain": "work account",
                "sections": [{"title": "Security", "fields": [
                  {"title": "one-time password", "id": "TOTP_abc", "value": {"totp": "otpauth://totp/GitHub:sam?secret=JBSWY3DPEHPK3PXP"}},
                  {"title": "Recovery codes", "id": "f1", "value": {"concealed": "op-recovery"}},
                  {"title": "status page", "id": "f8", "value": {"url": "https://status.example"}},
                  {"title": "other login", "id": "f6", "value": {"reference": "item9"}},
                  {"title": "recovery file", "id": "f10", "value": {"file": {"documentId": "doc1", "fileName": "recovery.pdf"}}}
                ]}],
                "passwordHistory": [{"value": "older"}]
              },
              "overview": {"title": "GitHub", "url": "https://github.com", "urls": [{"url": "gist.github.com"}], "tags": ["work", "#dev", "Dev"]}
            },
            {"uuid": "item2", "state": "archived", "categoryUuid": "001", "details": {}, "overview": {"title": "Old site"}},
            {"uuid": "item3", "state": "active", "categoryUuid": "003", "details": {"notesPlain": "a note"}, "overview": {"title": "A note", "tags": ["home"]}}
          ]},
          {"attrs": {"uuid": "v2", "name": "Shared", "type": "U"}, "items": [
            {
              "uuid": "item4", "state": "active", "categoryUuid": "002",
              "details": {"sections": [{"title": "Card", "fields": [
                {"title": "number", "id": "ccnum", "value": {"string": "4242 4242 4242 4242"}},
                {"title": "cvv", "id": "cvv", "value": {"concealed": "321"}},
                {"title": "expiry", "id": "expiry", "value": {"string": "4/27"}},
                {"title": "cardholder", "id": "cardholder", "value": {"string": "Sam Rivera"}},
                {"title": "type", "id": "type", "value": {"string": "visa"}}
              ]}]},
              "overview": {"title": "Visa"}
            },
            {
              "uuid": "item5", "state": "active", "categoryUuid": "004",
              "details": {"sections": [{"title": "ID", "fields": [
                {"title": "first", "id": "firstname", "value": {"string": "Sam"}},
                {"title": "last", "id": "lastname", "value": {"string": "Rivera"}},
                {"title": "email", "id": "email", "value": {"string": "sam@example.com"}},
                {"title": "address", "id": "address", "value": {"address": {"street": "1 Main St", "city": "Springfield", "state": "IL", "zip": "12345", "country": "us"}}}
              ]}]},
              "overview": {"title": "Me"}
            },
            {
              "uuid": "item6", "state": "active", "categoryUuid": "114",
              "details": {"sections": [{"title": "Key", "fields": [
                {"title": "private key", "id": "key", "value": {"sshKey": "-----BEGIN PRIVATE KEY-----"}},
                {"title": "public key", "id": "pub", "value": {"string": "ssh-ed25519 AAAA"}}
              ]}]},
              "overview": {"title": "CI key"}
            },
            {
              "uuid": "item7", "state": "active", "categoryUuid": "112",
              "details": {"loginFields": [
                {"name": "credential", "fieldType": "P", "value": "op-api-key"},
                {"name": "username", "fieldType": "T", "value": "deploy-bot"}
              ]},
              "overview": {"title": "Deploy API"}
            },
            {
              "uuid": "item8", "state": "active", "categoryUuid": "109",
              "details": {"loginFields": [
                {"name": "network_name", "fieldType": "T", "value": "Garage"},
                {"name": "wireless_password", "fieldType": "P", "value": "wifi-pw"}
              ]},
              "overview": {"title": "WiFi"}
            },
            {"uuid": "item9", "state": "active", "categoryUuid": "999", "details": {}, "overview": {"title": "Mystery"}}
          ]}
        ]
      }]
    }"##;

    fn parse(text: &str) -> MobileImportPlan {
        mobile_parse_import(text.as_bytes().to_vec()).unwrap()
    }

    fn value<'a>(item: &'a MobileImportItem, name: &str) -> Option<&'a str> {
        item.fields
            .iter()
            .find(|field| field.name == name)
            .map(|field| field.value.as_str())
    }

    fn skip(plan: &MobileImportPlan, reason: &str) -> u32 {
        plan.skipped
            .iter()
            .find(|skip| skip.reason == reason)
            .map_or(0, |skip| skip.count)
    }

    #[test]
    fn maps_a_1pux_export() {
        let plan = parse(EXPORT);
        assert_eq!(plan.source, "1Password");
        assert_eq!(
            plan.items
                .iter()
                .map(|item| (item.kind.as_str(), item.name.as_deref()))
                .collect::<Vec<_>>(),
            [
                ("login", Some("GitHub")),
                ("note", Some("A note")),
                ("card", Some("Visa")),
                ("identity", Some("Me")),
                ("ssh", Some("CI key")),
                ("api", Some("Deploy API")),
                ("wifi", Some("WiFi")),
            ]
        );
        let github = &plan.items[0];
        assert!(github.favorite);
        // The Private vault adds no tag; "#dev" and "Dev" deduplicate.
        assert_eq!(github.tags, ["work", "dev"]);
        assert_eq!(
            github
                .fields
                .iter()
                .map(|field| (
                    field.name.as_str(),
                    field.kind.as_deref(),
                    field.value.as_str()
                ))
                .collect::<Vec<_>>(),
            [
                ("password", None, "op-pw"),
                ("username", None, "sam@example.com"),
                (
                    "otp",
                    None,
                    "otpauth://totp/GitHub:sam?secret=JBSWY3DPEHPK3PXP"
                ),
                ("notes", None, "work account"),
                ("url", None, "https://github.com"),
                ("url-2", Some("url"), "gist.github.com"),
                ("recovery-codes", Some("secret"), "op-recovery"),
                ("url-3", Some("url"), "https://status.example"),
            ]
        );
        let note = &plan.items[1];
        assert_eq!(note.tags, ["home"]);
        assert_eq!(value(note, "notes"), Some("a note"));
        let card = &plan.items[2];
        assert_eq!(card.tags, ["Shared"]);
        assert_eq!(value(card, "number"), Some("4242424242424242"));
        assert_eq!(value(card, "cvv"), Some("321"));
        assert_eq!(value(card, "expiry"), Some("2027-04"));
        assert_eq!(value(card, "cardholder"), Some("Sam Rivera"));
        assert_eq!(value(card, "brand"), Some("Visa"));
        let identity = &plan.items[3];
        for (name, expected) in [
            ("given-name", "Sam"),
            ("family-name", "Rivera"),
            ("email", "sam@example.com"),
            ("address-line1", "1 Main St"),
            ("city", "Springfield"),
            ("region", "IL"),
            ("postal-code", "12345"),
            ("country", "us"),
        ] {
            assert_eq!(value(identity, name), Some(expected), "{name}");
        }
        let ssh = &plan.items[4];
        assert_eq!(
            value(ssh, "private-key"),
            Some("-----BEGIN PRIVATE KEY-----")
        );
        assert_eq!(value(ssh, "public-key"), Some("ssh-ed25519 AAAA"));
        let api = &plan.items[5];
        assert_eq!(value(api, "credential"), Some("op-api-key"));
        assert_eq!(value(api, "username"), Some("deploy-bot"));
        let wifi = &plan.items[6];
        assert_eq!(value(wifi, "ssid"), Some("Garage"));
        assert_eq!(value(wifi, "password"), Some("wifi-pw"));
    }

    #[test]
    fn counts_archived_unknown_linked_and_attachments() {
        let plan = parse(EXPORT);
        assert_eq!(skip(&plan, "1 archived item"), 1);
        assert_eq!(skip(&plan, "1 item of a type Deadbolt doesn't have"), 1);
        assert_eq!(skip(&plan, "1 linked field"), 1);
        assert_eq!(skip(&plan, "1 attachment"), 1);
        assert_eq!(skip(&plan, "1 item's password history"), 1);
        assert_eq!(
            plan.kind_counts
                .iter()
                .map(|count| (count.kind.as_str(), count.count))
                .collect::<Vec<_>>(),
            [
                ("api", 1),
                ("card", 1),
                ("identity", 1),
                ("login", 1),
                ("note", 1),
                ("ssh", 1),
                ("wifi", 1),
            ]
        );
    }

    #[test]
    fn a_card_without_a_valid_number_is_skipped() {
        let plan = parse(
            r#"{"accounts": [{"vaults": [{"attrs": {"name": "Private"}, "items": [
              {"state": "active", "categoryUuid": "002",
               "details": {"sections": [{"fields": [{"title": "n", "id": "ccnum", "value": {"string": "123"}}]}]},
               "overview": {"title": "Bad"}}
            ]}]}]}"#,
        );
        assert!(plan.items.is_empty());
        assert_eq!(skip(&plan, "1 card without a valid number"), 1);
    }

    #[test]
    fn a_1pux_section_value_types_are_read() {
        let plan = parse(
            r#"{"accounts": [{"vaults": [{"attrs": {"name": "Personal"}, "items": [
              {"state": "active", "categoryUuid": "001", "details": {
                "loginFields": [{"name": "password", "fieldType": "P", "designation": "password", "value": "pw"}],
                "sections": [{"title": "More", "fields": [
                  {"title": "renews", "id": "f1", "value": {"monthYear": 202812}},
                  {"title": "backup", "id": "f2", "value": {"email": {"email_address": "backup@example.com"}}},
                  {"title": "home", "id": "f3", "value": {"address": {"street": "1 Main St", "city": "Springfield", "zip": "12345"}}},
                  {"title": "unknown", "id": "f4", "value": {"string": "plain"}}
                ]}]
              }, "overview": {"title": "Site"}}
            ]}]}]}"#,
        );
        let item = &plan.items[0];
        assert!(item.tags.is_empty());
        assert_eq!(value(item, "renews"), Some("2028-12"));
        assert_eq!(value(item, "backup"), Some("backup@example.com"));
        assert_eq!(value(item, "home"), Some("1 Main St\nSpringfield\n12345"));
        assert_eq!(value(item, "unknown"), Some("plain"));
    }
}
