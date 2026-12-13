//! CSV exports: Apple Passwords', 1Password's, and any other with
//! recognizable columns, such as a browser's. Rows are logins.

use std::collections::BTreeSet;

use anyhow::{Result, anyhow, bail};

use super::{ARCHIVED, BAD_OTP, Builder, COLUMN, Imported, SUPPORTED, Summary, item_name, tags};
use crate::protocol::ImportSource;

/// Apple Passwords' header (macOS 15+, and Safari's before it).
const APPLE: &str = "Title,URL,Username,Password,Notes,OTPAuth";
/// 1Password 8's CSV header.
const ONEPASSWORD: &str = "Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes";

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Column {
    Title,
    Url,
    Username,
    Password,
    Notes,
    Otp,
    Favorite,
    Archived,
    Tags,
    Other,
}

impl Column {
    fn of(header: &str) -> Self {
        match header.trim().to_lowercase().as_str() {
            "title" | "name" => Self::Title,
            "url" | "website" | "web site" | "login_uri" => Self::Url,
            "username" | "login" | "login_username" | "account" | "login name" => Self::Username,
            "password" | "login_password" => Self::Password,
            "notes" | "note" | "comments" => Self::Notes,
            "otpauth" | "totp" | "login_totp" => Self::Otp,
            "favorite" => Self::Favorite,
            "archived" => Self::Archived,
            "tags" => Self::Tags,
            _ => Self::Other,
        }
    }
}

/// A row's values, by column. Empty values are left out.
#[derive(Default)]
struct Row {
    title: Option<String>,
    urls: Vec<String>,
    username: Option<String>,
    password: Option<String>,
    notes: Option<String>,
    otps: Vec<String>,
    favorite: bool,
    archived: bool,
    tags: Vec<String>,
    empty: bool,
}

fn truthy(value: &str) -> bool {
    ["true", "yes", "1"]
        .iter()
        .any(|t| value.trim().eq_ignore_ascii_case(t))
}

/// A CSV error by position only: the csv crate's could quote a value.
fn error(error: &::csv::Error) -> anyhow::Error {
    match error.position() {
        Some(position) => anyhow!("unreadable CSV at line {}; {SUPPORTED}", position.line()),
        None => anyhow!("unreadable CSV; {SUPPORTED}"),
    }
}

/// Maps a CSV export.
pub fn export(text: &str) -> Result<(Vec<Imported>, Summary)> {
    let mut reader = ::csv::ReaderBuilder::new()
        .flexible(true)
        .from_reader(text.as_bytes());
    let headers = reader.headers().map_err(|e| error(&e))?.clone();
    let header = headers.iter().map(str::trim).collect::<Vec<_>>().join(",");
    let source = match header.as_str() {
        APPLE => ImportSource::ApplePasswords,
        ONEPASSWORD => ImportSource::OnePassword,
        _ => ImportSource::Csv,
    };
    let mut seen = BTreeSet::new();
    let columns: Vec<Column> = headers
        .iter()
        .map(|h| match Column::of(h) {
            column @ (Column::Url | Column::Otp) => column,
            column if seen.insert(column) => column,
            _ => Column::Other,
        })
        .collect();
    if !columns.contains(&Column::Password) {
        bail!("not a known CSV export: it has no password column; {SUPPORTED}");
    }
    let mut summary = Summary::new(source);
    let mut used = vec![false; columns.len()];
    let mut record = ::csv::StringRecord::new();
    let mut out = Vec::new();
    while reader.read_record(&mut record).map_err(|e| error(&e))? {
        let mut row = Row {
            empty: true,
            ..Row::default()
        };
        for (i, value) in record.iter().enumerate() {
            if value.trim().is_empty() {
                continue;
            }
            row.empty = false;
            let column = columns.get(i).copied().unwrap_or(Column::Other);
            let trimmed = || Some(value.trim().to_string());
            match column {
                Column::Title => row.title = trimmed(),
                Column::Url => row.urls.push(value.trim().into()),
                Column::Username => row.username = trimmed(),
                Column::Password => row.password = Some(value.into()),
                Column::Notes => row.notes = Some(value.replace("\r\n", "\n")),
                Column::Otp => row.otps.push(value.trim().into()),
                Column::Favorite => row.favorite = truthy(value),
                Column::Archived => row.archived = truthy(value),
                Column::Tags => {
                    row.tags = value.split([',', ';']).map(|t| t.trim().into()).collect()
                }
                Column::Other => {
                    if let Some(used) = used.get_mut(i) {
                        *used = true;
                    }
                }
            }
        }
        if row.empty {
            continue;
        }
        if row.archived {
            summary.skip(ARCHIVED);
            continue;
        }
        let favorite = row.favorite;
        let row_tags = std::mem::take(&mut row.tags);
        let Some(mut item) = login(row, &mut summary) else {
            continue;
        };
        item.favorite = favorite;
        item.tags = tags::collect(row_tags);
        summary.add(&item);
        out.push(item);
    }
    let unused = columns
        .iter()
        .zip(&used)
        .filter(|(c, used)| **c == Column::Other && **used)
        .count();
    summary.drop_some(COLUMN, unused);
    Ok((out, summary))
}

/// A login from a row; `None` if it is empty or invalid.
fn login(row: Row, summary: &mut Summary) -> Option<Imported> {
    let mut b = Builder::new("login");
    b.known("password", row.password);
    b.known("username", row.username);
    // The first is `otp`; any others become extra fields.
    for otp in row.otps {
        b.known_or_extra("otp", Some(otp), BAD_OTP, summary);
    }
    b.known("notes", row.notes);
    b.urls(row.urls, summary);
    b.finish("login", item_name(row.title), summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::import::parse;
    use crate::import::tests::{fields, lines};

    #[test]
    fn keepass_csv_headers_and_crlf_notes_are_imported() {
        let csv = "Title,Account,Password,Web Site,Comments\r\n\
                   Example,alice,s3cr3t,https://example.com,\"line1\r\nline2\"\r\n\
                   Second,bob,p@ss,https://two.example,\"a\r\nb\"\r\n";
        let (items, _) = export(csv).unwrap();
        assert_eq!(items.len(), 2);
        let f0 = fields(&items[0]);
        assert!(f0.iter().any(|&(k, _, v)| k == "username" && v == "alice"));
        assert!(f0.iter().any(|&(k, _, v)| k == "password" && v == "s3cr3t"));
        assert!(
            f0.iter()
                .any(|&(k, _, v)| k == "notes" && v == "line1\nline2")
        );
        assert!(
            f0.iter()
                .any(|&(k, _, v)| k == "url" && v == "https://example.com")
        );

        let csv2 = "Title,Login Name,Password,Web Site,Comments\r\nApp,carol,pw1,https://app.test,note\r\n";
        let (items2, _) = export(csv2).unwrap();
        assert!(
            fields(&items2[0])
                .iter()
                .any(|&(k, _, v)| k == "username" && v == "carol")
        );
    }

    #[test]
    fn maps_an_apple_passwords_export() {
        let export = "Title,URL,Username,Password,Notes,OTPAuth
example.com (sam),https://example.com/login,sam,\"apple,pw,1\",\"line one
line two, with \"\"quotes\"\"\",otpauth://totp/Example:sam?secret=JBSWY3DPEHPK3PXP
Site,site.example,,apple-pw-2,,JBSWY3DPEHPK3PXP
No password,https://nopw.example,someone,,,
,,,apple-pw-3,,
,,,,,
";
        let (items, report) = parse(export).unwrap();
        assert_eq!(report.source, ImportSource::ApplePasswords);
        assert_eq!(items.len(), 4);
        assert_eq!(items[0].name.as_deref(), Some("example.com (sam)"));
        assert_eq!(
            fields(&items[0]),
            [
                ("notes", "note", "line one\nline two, with \"quotes\""),
                (
                    "otp",
                    "otp",
                    "otpauth://totp/Example:sam?secret=JBSWY3DPEHPK3PXP"
                ),
                ("password", "secret", "apple,pw,1"),
                ("url", "url", "https://example.com/login"),
                ("username", "text", "sam"),
            ]
        );
        assert_eq!(
            fields(&items[1]),
            [
                ("otp", "otp", "JBSWY3DPEHPK3PXP"),
                ("password", "secret", "apple-pw-2"),
                ("url", "url", "https://site.example"),
            ]
        );
        // A login needs no password.
        assert_eq!(
            fields(&items[2]),
            [
                ("url", "url", "https://nopw.example"),
                ("username", "text", "someone"),
            ]
        );
        assert_eq!(items[3].name, None);
        assert_eq!(fields(&items[3]), [("password", "secret", "apple-pw-3")]);
        assert_eq!(
            lines(&report),
            ["imported 4 from Apple Passwords (logins 4, cards 0)"]
        );
    }

    #[test]
    fn maps_a_1password_csv_export() {
        let export = "Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes
GitHub,https://github.com,sam,op-csv-pw,,true,false,\"work,dev\",a note
Old,https://old.example,sam,op-old-pw,,false,true,,
";
        let (items, report) = parse(export).unwrap();
        assert_eq!(report.source, ImportSource::OnePassword);
        assert_eq!(
            fields(&items[0]),
            [
                ("notes", "note", "a note"),
                ("password", "secret", "op-csv-pw"),
                ("url", "url", "https://github.com"),
                ("username", "text", "sam"),
            ]
        );
        assert!(items[0].favorite);
        assert_eq!(
            items[0].tags,
            ["dev".to_string(), "work".to_string()].into()
        );
        assert_eq!(
            lines(&report),
            [
                "imported 1 from 1Password (logins 1, cards 0)",
                "skipped 1 archived item",
            ]
        );
    }

    #[test]
    fn maps_browser_exports() {
        let chrome = "name,url,username,password,note\r\n\
            Example,https://example.com/,sam,chrome-pw,\r\n\
            ,android://abc@com.example.app/,,chrome-pw-2,hi\r\n";
        let (items, report) = parse(chrome).unwrap();
        assert_eq!(report.source, ImportSource::Csv);
        assert_eq!(
            fields(&items[0]),
            [
                ("password", "secret", "chrome-pw"),
                ("url", "url", "https://example.com/"),
                ("username", "text", "sam"),
            ]
        );
        assert_eq!(
            fields(&items[1]),
            [
                ("notes", "note", "hi"),
                ("password", "secret", "chrome-pw-2"),
                ("url", "url", "android://abc@com.example.app/"),
            ]
        );
        assert_eq!(lines(&report), ["imported 2 from CSV (logins 2, cards 0)"]);
        let firefox = "\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\"
\"https://example.com\",\"sam\",\"ff-pw\",,\"https://example.com\",\"{abc}\",\"1700000000000\"
";
        let (items, report) = parse(firefox).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(
            lines(&report),
            [
                "imported 1 from CSV (logins 1, cards 0)",
                "dropped: 3 unrecognized columns",
            ]
        );
    }

    #[test]
    fn a_second_one_time_password_is_kept_as_an_extra_secret() {
        let export = "name,password,otpauth,totp\n\
            Site,pw,otpauth://totp/Site?secret=JBSWY3DPEHPK3PXP,KRSXG5CTMVRXEZLU\n\
            Other,pw-2,, KRSXG5CTMVRXEZLU \n";
        let (items, report) = parse(export).unwrap();
        assert_eq!(
            fields(&items[0]),
            [
                ("otp", "otp", "otpauth://totp/Site?secret=JBSWY3DPEHPK3PXP"),
                ("otp-2", "secret", "KRSXG5CTMVRXEZLU"),
                ("password", "secret", "pw"),
            ]
        );
        assert_eq!(
            fields(&items[1]),
            [
                ("otp", "otp", "KRSXG5CTMVRXEZLU"),
                ("password", "secret", "pw-2")
            ]
        );
        assert_eq!(lines(&report), ["imported 2 from CSV (logins 2, cards 0)"]);
    }

    #[test]
    fn errors_name_no_values() {
        let error = format!("{:#}", parse("hunter2,swordfish\n").err().unwrap());
        assert!(error.contains("no password column"), "{error}");
        assert!(!error.contains("hunter2"), "{error}");
    }
}
