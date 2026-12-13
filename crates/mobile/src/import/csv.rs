//! CSV exports, each app's columns found by name: Apple Passwords, 1Password,
//! Bitwarden, Chrome, Firefox or any app whose header names its columns.
//! Rows are RFC 4180: quoted fields, doubled quotes, line breaks inside a
//! quoted field, and a `,`, `;` or tab separator when the header uses one.

use std::collections::{BTreeMap, BTreeSet};

use super::{
    ARCHIVED, BAD_OTP, Builder, COLUMN, EMPTY_FILE, EMPTY_ITEM, MobileImportPlan, NO_COLUMNS, Plan,
    UNKNOWN_TYPE, clean_tags, flag, invalid,
};
use crate::types::MobileError;

/// Logical columns and the header names apps use for them.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Column {
    Title,
    Url,
    Username,
    Password,
    Notes,
    Otp,
    Favorite,
    Tags,
    Folder,
    Archived,
    Type,
    Fields,
}

const ALL: [Column; 12] = [
    Column::Title,
    Column::Url,
    Column::Username,
    Column::Password,
    Column::Notes,
    Column::Otp,
    Column::Favorite,
    Column::Tags,
    Column::Folder,
    Column::Archived,
    Column::Type,
    Column::Fields,
];

impl Column {
    /// The likeliest name first: "username" over "email".
    fn names(self) -> &'static [&'static str] {
        match self {
            Self::Title => &[
                "title",
                "name",
                "account",
                "item",
                "entry",
                "service",
                "item name",
            ],
            Self::Url => &[
                "url",
                "urls",
                "website",
                "web site",
                "login_uri",
                "login uri",
                "uri",
                "login url",
                "site",
                "address",
            ],
            Self::Username => &[
                "username",
                "login_username",
                "user",
                "user name",
                "login",
                "login name",
                "email",
                "e-mail",
                "email address",
            ],
            Self::Password => &["password", "login_password", "pass", "passwd"],
            Self::Notes => &["notes", "note", "comments", "comment", "extra"],
            Self::Otp => &[
                "otpauth",
                "otp",
                "totp",
                "login_totp",
                "one-time password",
                "2fa",
                "mfa",
                "authenticator",
            ],
            Self::Favorite => &["favorite", "favourite", "fav"],
            Self::Tags => &["tags", "tag", "labels"],
            Self::Folder => &["folder", "grouping", "group", "category", "collection"],
            Self::Archived => &["archived"],
            Self::Type => &["type"],
            Self::Fields => &["fields"],
        }
    }
}

/// Columns no app needs back, ignored without a word (Firefox's and
/// Bitwarden's bookkeeping).
const IGNORED: &[&str] = &[
    "httprealm",
    "formactionorigin",
    "guid",
    "timecreated",
    "timelastused",
    "timepasswordchanged",
    "reprompt",
    "id",
    "created",
    "modified",
    "lastmodified",
    "last modified",
    "last used",
];

pub(crate) fn plan(text: &str) -> Result<MobileImportPlan, MobileError> {
    let mut rows = rows(text);
    if rows.is_empty() {
        return Err(invalid(EMPTY_FILE));
    }
    let header: Vec<String> = rows
        .remove(0)
        .iter()
        .map(|name| name.trim().to_lowercase())
        .collect();
    let mut columns: BTreeMap<Column, usize> = BTreeMap::new();
    for column in ALL {
        let taken: BTreeSet<usize> = columns.values().copied().collect();
        let found = column.names().iter().find_map(|name| {
            header
                .iter()
                .enumerate()
                .find(|(index, cell)| cell.as_str() == *name && !taken.contains(index))
                .map(|(index, _)| index)
        });
        if let Some(index) = found {
            columns.insert(column, index);
        }
    }
    if !columns.contains_key(&Column::Password)
        && !columns.contains_key(&Column::Username)
        && !columns.contains_key(&Column::Otp)
    {
        return Err(invalid(NO_COLUMNS));
    }
    let mut plan = Plan::new(source(&header));
    let used: BTreeSet<usize> = columns.values().copied().collect();
    let unknown = header
        .iter()
        .enumerate()
        .filter(|(index, name)| {
            !used.contains(index)
                && !name.is_empty()
                && !IGNORED.contains(&name.as_str())
                && rows
                    .iter()
                    .any(|row| row.get(*index).is_some_and(|cell| !cell.is_empty()))
        })
        .count();
    plan.skip(COLUMN, unknown);
    let bitwarden = header.iter().any(|name| name == "login_uri");
    for row in rows {
        let cell = |column: Column| cell(&row, &columns, column);
        if flag(cell(Column::Archived).as_deref()) {
            plan.skip(ARCHIVED, 1);
            continue;
        }
        let kind = cell(Column::Type).map(|value| value.to_lowercase());
        let mut tags: Vec<String> = cell(Column::Tags)
            .map(|value| value.split([',', ';']).map(str::to_string).collect())
            .unwrap_or_default();
        tags.extend(cell(Column::Folder));
        let tags = clean_tags(tags);
        let urls: Vec<String> = match cell(Column::Url) {
            Some(url) if bitwarden => url
                .split(',')
                .map(|part| part.trim().to_string())
                .filter(|part| !part.is_empty())
                .collect(),
            Some(url) => vec![url],
            None => Vec::new(),
        };
        let note = kind
            .as_deref()
            .is_some_and(|kind| matches!(kind, "note" | "securenote" | "secure note"));
        let mut builder = if note {
            let mut builder = Builder::new("note", cell(Column::Title));
            builder.set("notes", cell(Column::Notes));
            builder
        } else if let Some(kind) = kind.as_deref()
            && !matches!(kind, "login" | "")
        {
            plan.skip(UNKNOWN_TYPE, 1);
            continue;
        } else {
            let name = cell(Column::Title)
                .or_else(|| urls.first().and_then(|url| host(url)))
                .or_else(|| cell(Column::Username));
            let mut builder = Builder::new("login", name);
            builder.set("username", cell(Column::Username));
            builder.set("password", cell(Column::Password));
            builder.urls(urls);
            if !builder.otp(cell(Column::Otp)) {
                plan.skip(BAD_OTP, 1);
            }
            builder.set("notes", cell(Column::Notes));
            builder
        };
        // Bitwarden's custom fields: "name: value", one per line.
        if let Some(fields) = cell(Column::Fields) {
            for line in fields.split(['\n', '\r']) {
                if let Some((name, value)) = line.split_once(':') {
                    builder.extra(name, Some(value.trim().to_string()), "text");
                }
            }
        }
        builder.favorite = flag(cell(Column::Favorite).as_deref());
        builder.tags = tags;
        if builder.is_empty() && builder.name.is_none() {
            plan.skip(EMPTY_ITEM, 1);
        } else {
            plan.push(builder.finish());
        }
    }
    Ok(plan.finish())
}

fn cell(row: &[String], columns: &BTreeMap<Column, usize>, column: Column) -> Option<String> {
    let index = *columns.get(&column)?;
    let raw = row.get(index)?;
    super::value(
        raw.clone(),
        matches!(column, Column::Password | Column::Notes),
    )
}

/// Which app the columns say made the file.
fn source(header: &[String]) -> &'static str {
    let has = |name: &str| header.iter().any(|cell| cell == name);
    let is = |names: &[&str]| {
        header.len() == names.len() && header.iter().zip(names).all(|(cell, name)| cell == name)
    };
    if has("login_uri") {
        return "Bitwarden CSV";
    }
    if has("formactionorigin") {
        return "Firefox CSV";
    }
    if is(&["title", "url", "username", "password", "notes", "otpauth"]) {
        return "Apple Passwords CSV";
    }
    if has("otpauth") && (has("archived") || has("tags")) {
        return "1Password CSV";
    }
    if header.first().is_some_and(|name| name == "name") && has("url") && has("password") {
        return "Chrome CSV";
    }
    "CSV file"
}

/// A site's host, lowercase, without `www.`: from a URL or a bare domain.
fn host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let parsed = url::Url::parse(trimmed)
        .ok()
        .filter(|url| url.host_str().is_some())
        .or_else(|| url::Url::parse(&format!("https://{trimmed}")).ok())?;
    let host = parsed.host_str()?.to_lowercase();
    if !host.contains('.') {
        return None;
    }
    Some(host.strip_prefix("www.").unwrap_or(&host).to_string())
}

/// RFC 4180 rows: quoted fields, doubled quotes, line breaks inside quotes,
/// CRLF or LF, and a `;` or tab separator when the header uses one.
fn rows(text: &str) -> Vec<Vec<String>> {
    let header: String = text
        .chars()
        .take_while(|c| !matches!(c, '\n' | '\r'))
        .collect();
    let count = |separator: char| header.matches(separator).count();
    let (comma, semicolon, tab) = (count(','), count(';'), count('\t'));
    let separator = if semicolon > comma && semicolon >= tab {
        ';'
    } else if tab > comma && tab > semicolon {
        '\t'
    } else {
        ','
    };
    let chars: Vec<char> = text.chars().collect();
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut index = 0;
    while index < chars.len() {
        let c = chars[index];
        if quoted {
            if c == '"' {
                if chars.get(index + 1) == Some(&'"') {
                    field.push('"');
                    index += 2;
                    continue;
                }
                quoted = false;
                index += 1;
                continue;
            }
            field.push(c);
            index += 1;
            continue;
        }
        if c == '"' && field.is_empty() {
            quoted = true;
        } else if c == separator {
            row.push(std::mem::take(&mut field));
        } else if c == '\n' || c == '\r' {
            if c == '\r' && chars.get(index + 1) == Some(&'\n') {
                index += 1;
            }
            row.push(std::mem::take(&mut field));
            if !(row.len() == 1 && row[0].is_empty()) {
                rows.push(std::mem::take(&mut row));
            } else {
                row.clear();
            }
        } else {
            field.push(c);
        }
        index += 1;
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        if !(row.len() == 1 && row[0].is_empty()) {
            rows.push(row);
        }
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::import::mobile_parse_import;

    fn parse(text: &str) -> MobileImportPlan {
        mobile_parse_import(text.as_bytes().to_vec()).unwrap()
    }

    fn fields(item: &super::super::MobileImportItem) -> Vec<(&str, Option<&str>, &str)> {
        item.fields
            .iter()
            .map(|field| {
                (
                    field.name.as_str(),
                    field.kind.as_deref(),
                    field.value.as_str(),
                )
            })
            .collect()
    }

    fn skipped(plan: &MobileImportPlan) -> Vec<(String, u32)> {
        plan.skipped
            .iter()
            .map(|skip| (skip.reason.clone(), skip.count))
            .collect()
    }

    #[test]
    fn maps_an_apple_passwords_export_with_quotes_and_newlines() {
        let export = "Title,URL,Username,Password,Notes,OTPAuth\n\
example.com (sam),https://example.com/login,sam,\"apple,pw,1\",\"line one\nline two, with \"\"quotes\"\"\",otpauth://totp/Example:sam?secret=JBSWY3DPEHPK3PXP\n\
Site,site.example,,apple-pw-2,,JBSWY3DPEHPK3PXP\n\
No password,https://nopw.example,someone,,,\n\
,,,apple-pw-3,,\n\
,,,,,\n";
        let plan = parse(export);
        assert_eq!(plan.source, "Apple Passwords CSV");
        assert_eq!(plan.items.len(), 4);
        assert_eq!(plan.items[0].name.as_deref(), Some("example.com (sam)"));
        assert_eq!(
            fields(&plan.items[0]),
            [
                ("username", None, "sam"),
                ("password", None, "apple,pw,1"),
                ("url", None, "https://example.com/login"),
                (
                    "otp",
                    None,
                    "otpauth://totp/Example:sam?secret=JBSWY3DPEHPK3PXP"
                ),
                ("notes", None, "line one\nline two, with \"quotes\""),
            ]
        );
        assert_eq!(
            fields(&plan.items[1]),
            [
                ("password", None, "apple-pw-2"),
                ("url", None, "site.example"),
                ("otp", None, "JBSWY3DPEHPK3PXP"),
            ]
        );
        assert_eq!(
            fields(&plan.items[2]),
            [
                ("username", None, "someone"),
                ("url", None, "https://nopw.example"),
            ]
        );
        assert_eq!(plan.items[3].name, None);
        assert_eq!(fields(&plan.items[3]), [("password", None, "apple-pw-3")]);
        assert_eq!(
            plan.kind_counts,
            [super::super::MobileImportKindCount {
                kind: "login".into(),
                count: 4,
            }]
        );
    }

    #[test]
    fn maps_a_1password_csv_export() {
        let export = "Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\n\
GitHub,https://github.com,sam,op-csv-pw,,true,false,\"work,dev\",a note\n\
Old,https://old.example,sam,op-old-pw,,false,true,,\n";
        let plan = parse(export);
        assert_eq!(plan.source, "1Password CSV");
        assert_eq!(plan.items.len(), 1);
        assert!(plan.items[0].favorite);
        assert_eq!(plan.items[0].tags, ["work", "dev"]);
        assert_eq!(
            fields(&plan.items[0]),
            [
                ("username", None, "sam"),
                ("password", None, "op-csv-pw"),
                ("url", None, "https://github.com"),
                ("notes", None, "a note"),
            ]
        );
        assert_eq!(skipped(&plan), [("1 archived item".to_string(), 1)]);
    }

    #[test]
    fn maps_a_bitwarden_csv_with_urls_fields_and_notes() {
        let export = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
Work,1,login,GitHub,\"two\nlines\",\"recovery: abc123\napi key:xyz\",0,\"https://github.com,https://gist.github.com\",sam,bw-pw,otpauth://totp/GitHub:sam?secret=JBSWY3DPEHPK3PXP\n\
Work,0,note,A note,body text,,0,,,,\n\
,0,note,Secure Note,body,,0,,,,\n\
,0,card,Visa,card notes,,0,,,,\n\
,0,identity,Me,,,0,,,,\n\
,,,Empty,,,0,,,,\n";
        let plan = parse(export);
        assert_eq!(plan.source, "Bitwarden CSV");
        assert_eq!(
            plan.items
                .iter()
                .map(|item| (item.kind.as_str(), item.name.as_deref()))
                .collect::<Vec<_>>(),
            [
                ("login", Some("GitHub")),
                ("note", Some("A note")),
                ("note", Some("Secure Note")),
                ("login", Some("Empty")),
            ]
        );
        let login = &plan.items[0];
        assert!(login.favorite);
        assert_eq!(login.tags, ["Work"]);
        assert_eq!(
            fields(login),
            [
                ("username", None, "sam"),
                ("password", None, "bw-pw"),
                ("url", None, "https://github.com"),
                ("url-2", Some("url"), "https://gist.github.com"),
                (
                    "otp",
                    None,
                    "otpauth://totp/GitHub:sam?secret=JBSWY3DPEHPK3PXP"
                ),
                ("notes", None, "two\nlines"),
                ("recovery", Some("text"), "abc123"),
                ("api-key", Some("text"), "xyz"),
            ]
        );
        assert_eq!(fields(&plan.items[1]), [("notes", None, "body text")]);
        assert_eq!(
            skipped(&plan),
            [("2 items of types Deadbolt doesn't have".to_string(), 2)]
        );
    }

    #[test]
    fn maps_chrome_and_firefox_exports_and_names_unknown_columns() {
        let chrome = "name,url,username,password,note\r\n\
Example,https://example.com/,sam,chrome-pw,\r\n\
,android://abc@com.example.app/,,chrome-pw-2,hi\r\n";
        let plan = parse(chrome);
        assert_eq!(plan.source, "Chrome CSV");
        assert_eq!(plan.items.len(), 2);
        assert_eq!(
            fields(&plan.items[1]),
            [
                ("password", None, "chrome-pw-2"),
                ("url", None, "android://abc@com.example.app/"),
                ("notes", None, "hi"),
            ]
        );
        let firefox = "\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\"\n\
\"https://example.com\",\"sam\",\"ff-pw\",,\"https://example.com\",\"{abc}\",\"1700000000000\"\n";
        let plan = parse(firefox);
        assert_eq!(plan.source, "Firefox CSV");
        // Firefox's own bookkeeping columns are ignored without a word.
        assert!(plan.skipped.is_empty());
        assert_eq!(plan.items.len(), 1);
    }

    #[test]
    fn detects_semicolons_and_tabs_and_prefers_username_over_email() {
        let plan = parse("email;username;password\nsam@example.com;sam;pw\n");
        assert_eq!(plan.source, "CSV file");
        assert_eq!(
            fields(&plan.items[0]),
            [("username", None, "sam"), ("password", None, "pw"),]
        );
        let plan = parse("Title\tURL\tPassword\nSite\thttps://site.example\tpw\t\n");
        assert_eq!(plan.items.len(), 1);
        assert_eq!(plan.items[0].name.as_deref(), Some("Site"));
        assert_eq!(plan.items[0].fields.len(), 2);
    }

    #[test]
    fn a_non_totp_one_time_password_is_kept_as_a_secret_field() {
        let plan = parse(
            "name,password,otpauth\n\
Site,pw,otpauth://hotp/Site?secret=JBSWY3DPEHPK3PXP&counter=3\n",
        );
        assert_eq!(
            fields(&plan.items[0]),
            [
                ("password", None, "pw"),
                (
                    "otp",
                    Some("secret"),
                    "otpauth://hotp/Site?secret=JBSWY3DPEHPK3PXP&counter=3"
                ),
            ]
        );
        assert_eq!(
            skipped(&plan),
            [(
                "1 one-time password that isn't a time-based code, kept as a field".to_string(),
                1
            )]
        );
    }

    #[test]
    fn a_csv_with_no_recognizable_columns_is_refused_without_values() {
        let error = mobile_parse_import(b"hunter2,swordfish\nx,y\n".to_vec()).unwrap_err();
        assert_eq!(
            error,
            MobileError::InvalidInput {
                message: NO_COLUMNS.to_string(),
            }
        );
        let error = format!("{error}");
        assert!(!error.contains("hunter2"));
    }

    #[test]
    fn a_header_alone_makes_an_empty_plan() {
        let plan = parse("Title,URL,Username,Password,Notes,OTPAuth\n");
        assert!(plan.items.is_empty());
        assert!(plan.kind_counts.is_empty());
        assert!(plan.skipped.is_empty());
    }

    #[test]
    fn host_accepts_bare_domains_and_rejects_localhost() {
        assert_eq!(
            host("https://www.Example.com/x"),
            Some("example.com".into())
        );
        assert_eq!(host("example.com"), Some("example.com".into()));
        assert_eq!(host("http://localhost:8080"), None);
        assert_eq!(host(""), None);
    }
}
