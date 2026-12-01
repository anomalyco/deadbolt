use super::*;
use crate::import::{MirrorVersion, digest};
use deadbolt_engine::items::list;
use serde_json::json;

fn words(query: &str) -> Vec<String> {
    query.split(' ').map(String::from).collect()
}

fn loaded(dir: &std::path::Path) -> Loaded {
    let params = crate::disk::KdfParams {
        m_cost_kib: 64,
        t_cost: 1,
        p_cost: 1,
    };
    let mut loaded = Loaded::setup(dir, b"test", "test", params).unwrap();
    loaded.create_vault("personal").unwrap();
    loaded
}

fn import(s: &mut Loaded, export: &str, apply: bool) -> ImportReport {
    super::import(s, None, crate::import::parse(export).unwrap(), apply, false)
        .unwrap()
        .0
}

fn count(s: &Loaded) -> usize {
    let vault = s.resolve(None).unwrap();
    s.vault(&vault).items().len()
}

#[test]
fn imports_skip_duplicates_and_a_dry_run_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = loaded(dir.path());
    let export = "name,url,username,password\n\
        GitHub,https://github.com/login,sam,pw-1\n\
        GitHub again,https://www.GitHub.com/,sam,pw-1\n\
        Other user,https://github.com,alex,pw-1\n\
        New password,https://github.com,sam,pw-2\n\
        No url,,sam,pw-1\n\
        No url again,not a url,sam,pw-1\n\
        Prod DB,,postgres,pg-pw\n\
        Staging DB,,postgres,pg-pw\n\
        Prod DB,,postgres,pg-pw\n\
        ,,postgres,pg-pw\n\
        ,,postgres,pg-pw\n";
    let report = import(&mut s, export, false);
    assert_eq!((report.count("login"), report.duplicates), (8, 3));
    assert_eq!(count(&s), 0);
    let report = import(&mut s, export, true);
    assert_eq!((report.count("login"), report.duplicates), (8, 3));
    assert_eq!(count(&s), 8);
    let again = import(&mut s, export, true);
    assert_eq!((again.count("login"), again.duplicates), (0, 11));
    assert_eq!(
        again.lines(true)[..2],
        [
            "imported 0 from CSV (logins 0, cards 0)",
            "skipped 11 duplicates",
        ]
    );
    assert_eq!(count(&s), 8);
}

/// A 1PUX with "Sign in with" logins: one linked to an account later
/// in the export, one without a link, one linked to an item not in it.
fn sign_in_export(with_account: bool, with_rest: bool) -> String {
    let sso = |uuid: &str, title: &str, url: &str, value: &str| {
        format!(
            r#"{{"uuid": "{uuid}", "state": "active", "categoryUuid": "001", "updatedAt": 1,
              "details": {{"sections": [{{"title": "", "fields": [
                {{"title": "", "id": "sso", "value": {{"ssoLogin": {value}}}}}]}}]}},
              "overview": {{"title": "{title}", "url": "{url}"}}}}"#
        )
    };
    let mut items = Vec::new();
    if with_rest {
        items.push(sso(
            "notion",
            "Notion",
            "https://www.notion.so",
            r#"{"provider": "google", "item": {"itemUuid": "gacct", "vaultUuid": "v1"}}"#,
        ));
        items.push(sso(
            "figma",
            "Figma",
            "https://figma.com",
            r#"{"provider": "twitter"}"#,
        ));
        items.push(sso(
            "linear",
            "Linear",
            "https://linear.app",
            r#"{"provider": "github", "item": {"itemUuid": "gone", "vaultUuid": "v1"}}"#,
        ));
    }
    if with_account {
        items.push(
            r#"{"uuid": "gacct", "state": "active", "categoryUuid": "001", "updatedAt": 1,
              "details": {"loginFields": [
                {"value": "sam@gmail.com", "designation": "username"},
                {"value": "google-pw", "fieldType": "P", "designation": "password"}]},
              "overview": {"title": "Google", "url": "https://accounts.google.com"}}"#
                .to_string(),
        );
    }
    format!(
        r#"{{"accounts": [{{"attrs": {{"uuid": "USER"}}, "vaults": [{{"attrs": {{"uuid": "v1"}}, "items": [{}]}}]}}]}}"#,
        items.join(",")
    )
}

#[test]
fn sign_in_methods_are_kept_and_linked_to_their_accounts() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = loaded(dir.path());
    let export = sign_in_export(true, true);
    let report = import(&mut s, &export, false);
    let lines = [
        "kept 3 sign-in methods (GitHub 1, Google 1, X 1)",
        "linked 1 to their accounts",
        "warning: 1 sign-in method links to an account not in this export (kept without the link)",
    ];
    assert_eq!(report.lines(false)[1..], lines);
    assert_eq!(count(&s), 0);
    let report = import(&mut s, &export, true);
    assert_eq!(report.lines(true)[1..], lines);
    let vault = s.resolve(None).unwrap();
    let named = |s: &Loaded, name: &str| {
        s.vault(&vault)
            .items()
            .into_iter()
            .find(|i| i.name.as_deref() == Some(name))
            .unwrap()
    };
    let google = named(&s, "Google");
    let notion = named(&s, "Notion");
    let value = |item: &Item, field: &str| item.fields.get(field).map(|f| f.value.to_string());
    assert_eq!(value(&notion, "sign-in-with").as_deref(), Some("google"));
    assert_eq!(
        value(&notion, "sign-in-account"),
        Some(hex(google.id.as_bytes()))
    );
    assert_eq!(value(&notion, "password"), None);
    // Its source still records the digest of the item as it is.
    let version = MirrorVersion::parse(&notion.source.as_ref().unwrap().version).unwrap();
    assert_eq!(
        version.digest,
        digest(
            &notion.kind,
            notion.name.as_deref(),
            &notion.fields,
            notion.favorite,
            &notion.tags,
        )
    );
    let figma = named(&s, "Figma");
    assert_eq!(value(&figma, "sign-in-with").as_deref(), Some("x"));
    assert_eq!(value(&named(&s, "Linear"), "sign-in-account"), None);
    let listed = list(&s, None, &words("notion"), None, false).unwrap();
    assert_eq!(listed[0].detail.as_deref(), Some("Sign in with Google"));
    // The link is not content: importing again adds nothing.
    let again = import(&mut s, &export, true);
    assert_eq!((again.total(), again.duplicates), (0, 4));
    assert_eq!(again.lines(true)[1..], ["skipped 4 duplicates"]);
    assert_eq!(count(&s), 4);
}

/// An account imported before, and so a duplicate now, is linked to.
#[test]
fn sign_in_methods_link_to_an_account_already_here() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = loaded(dir.path());
    import(&mut s, &sign_in_export(true, false), true);
    let report = import(&mut s, &sign_in_export(true, true), true);
    assert_eq!((report.total(), report.duplicates), (3, 1));
    assert_eq!(report.sign_in.linked, 1);
    let vault = s.resolve(None).unwrap();
    let items = s.vault(&vault).items();
    let google = items
        .iter()
        .find(|i| i.name.as_deref() == Some("Google"))
        .unwrap();
    let notion = items
        .iter()
        .find(|i| i.name.as_deref() == Some("Notion"))
        .unwrap();
    assert_eq!(
        notion.fields["sign-in-account"].value.as_str(),
        hex(google.id.as_bytes())
    );
}

#[test]
fn cards_are_the_same_by_number() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = loaded(dir.path());
    let vault = s.resolve(None).unwrap();
    let fields = vec![(
        "number".to_string(),
        Field::new(FieldType::Secret, "4242424242424242"),
    )];
    s.update(vault, |v, secret| {
        v.create_items(secret, [DataOp::create("card", None, fields)])?;
        Ok(())
    })
    .unwrap();
    let export = r#"{"encrypted": false, "items": [
        {"type": 3, "name": "Visa", "card": {"number": "4242 4242 4242 4242", "code": "123"}},
        {"type": 3, "name": "Amex", "card": {"number": "378282246310005"}},
        {"type": 3, "name": "Amex", "card": {"number": "3782-822463-10005"}}
    ]}"#;
    let report = import(&mut s, export, true);
    assert_eq!((report.count("card"), report.duplicates), (1, 2));
    assert_eq!(count(&s), 2);
}

#[test]
fn notes_ssh_keys_and_identities_import_once() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = loaded(dir.path());
    let export = r#"{"encrypted": false, "items": [
        {"type": 2, "name": "Alarm", "notes": "code 1234"},
        {"type": 2, "name": "Alarm", "notes": "code 1234"},
        {"type": 2, "name": "Alarm", "notes": "code 5678"},
        {"type": 5, "name": "Deploy", "sshKey": {"privateKey": "-----BEGIN KEY-----\nabc\n"}},
        {"type": 5, "name": "Deploy copy", "sshKey": {"privateKey": "-----BEGIN KEY-----\nabc"}},
        {"type": 4, "name": "Me", "identity": {"firstName": "Sam", "email": "sam@example.com"}},
        {"type": 4, "name": "Me", "identity": {"firstName": "Sam", "email": "sam@example.com"}}
    ]}"#;
    let report = import(&mut s, export, true);
    assert_eq!(
        (report.counts(), report.duplicates),
        (vec![("note", 2), ("ssh", 1), ("identity", 1)], 3)
    );
    assert_eq!(count(&s), 4);
    let again = import(&mut s, export, true);
    assert_eq!((again.total(), again.duplicates), (0, 7));
    assert_eq!(count(&s), 4);
}

#[test]
fn logins_without_a_password_are_the_same_only_when_whole() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = loaded(dir.path());
    let export = r#"{"encrypted": false, "items": [
        {"type": 1, "name": "Prod DB", "login": {"username": "admin", "uris": [{"uri": "https://db.example.com"}]},
         "fields": [{"name": "port", "value": "5432", "type": 0}]},
        {"type": 1, "name": "Prod DB", "login": {"username": "admin", "uris": [{"uri": "https://db.example.com"}]},
         "fields": [{"name": "port", "value": "5433", "type": 0}]},
        {"type": 1, "name": "Prod DB", "login": {"username": "admin", "uris": [{"uri": "https://db.example.com"}]},
         "fields": [{"name": "port", "value": "5432", "type": 0}]}
    ]}"#;
    let report = import(&mut s, export, true);
    assert_eq!((report.count("login"), report.duplicates), (2, 1));
    assert_eq!(count(&s), 2);
    let again = import(&mut s, export, true);
    assert_eq!((again.total(), again.duplicates), (0, 3));
}

/// A 1PUX export of these vaults: (uuid, name, items).
fn onepux(vaults: &[(&str, &str, Vec<serde_json::Value>)]) -> String {
    let vaults: Vec<_> = vaults
        .iter()
        .map(|(id, name, items)| json!({"attrs": {"uuid": id, "name": name}, "items": items}))
        .collect();
    json!({"accounts": [{"attrs": {"uuid": "USER"}, "vaults": vaults}]}).to_string()
}

/// A 1PUX login with its password, extra fields (title, value) and tags,
/// last changed at `updated`.
fn login(
    uuid: &str,
    title: &str,
    password: &str,
    updated: i64,
    fields: &[(&str, &str)],
    tags: &[&str],
) -> serde_json::Value {
    let fields: Vec<_> = fields
        .iter()
        .map(|(title, value)| json!({"title": title, "id": title, "value": {"string": value}}))
        .collect();
    json!({"uuid": uuid, "state": "active", "categoryUuid": "001", "updatedAt": updated,
        "details": {"loginFields": [
            {"value": "sam", "designation": "username"},
            {"value": password, "fieldType": "P", "designation": "password"}],
          "sections": [{"title": "", "fields": fields}]},
        "overview": {"title": title, "url": format!("https://{uuid}.example"), "tags": tags}})
}

/// A 1PUX "Sign in with Google" login linked to 1Password item `account`.
fn sso(uuid: &str, title: &str, updated: i64, account: (&str, &str)) -> serde_json::Value {
    json!({"uuid": uuid, "state": "active", "categoryUuid": "001", "updatedAt": updated,
        "details": {"sections": [{"title": "", "fields": [{"title": "", "id": "sso", "value": {"ssoLogin":
            {"provider": "google", "item": {"vaultUuid": account.0, "itemUuid": account.1}}}}]}]},
        "overview": {"title": title, "url": format!("https://{uuid}.example")}})
}

fn import_1pux(s: &mut Loaded, export: &str, apply: bool) -> ImportReport {
    import(s, export, apply)
}

fn by_vault(s: &mut Loaded, export: &str, apply: bool) -> (ImportReport, Vec<Created>) {
    super::import(s, None, crate::import::parse(export).unwrap(), apply, true).unwrap()
}

/// The item named `name` in vault `vault` (the default one if `None`).
fn named(s: &Loaded, vault: Option<&str>, name: &str) -> Item {
    let vault = s.resolve(vault).unwrap();
    s.vault(&vault)
        .items()
        .into_iter()
        .find(|i| i.name.as_deref() == Some(name))
        .unwrap_or_else(|| panic!("{name} is in the vault"))
}

fn value(item: &Item, field: &str) -> Option<String> {
    item.fields.get(field).map(|f| f.value.to_string())
}

/// The item's source records the digest of the item as it is, and when
/// 1Password last changed it.
fn assert_recorded(item: &Item, updated: i64) {
    let version = MirrorVersion::parse(&item.source.as_ref().unwrap().version).unwrap();
    assert_eq!(version.updated, updated, "{:?}", item.name);
    assert_eq!(
        version.digest,
        digest(
            &item.kind,
            item.name.as_deref(),
            &item.fields,
            item.favorite,
            &item.tags
        ),
        "{:?}",
        item.name
    );
}

const V1: i64 = 1_700_000_000;
const V2: i64 = 1_710_000_000;

fn first_export() -> String {
    let github = login(
        "gh",
        "GitHub",
        "pw-1",
        V1,
        &[("pin", "1111"), ("recovery", "r-1")],
        &["work"],
    );
    let google = login("gacct", "Google", "google-pw", V1, &[], &[]);
    let notion = sso("notion", "Notion", V1, ("v1", "gacct"));
    onepux(&[("v1", "Personal", vec![github, google, notion])])
}

/// GitHub's title, password, fields, favorite and tags changed, and
/// Notion's title; Google didn't.
fn second_export() -> String {
    let mut github = login(
        "gh",
        "GitHub (work)",
        "pw-2",
        V2,
        &[("pin", "2222"), ("backup", "b-1")],
        &["dev"],
    );
    github["favIndex"] = json!(1);
    let google = login("gacct", "Google", "google-pw", V1, &[], &[]);
    let notion = sso("notion", "Notion HQ", V2, ("v1", "gacct"));
    onepux(&[("v1", "Personal", vec![github, google, notion])])
}

#[test]
fn a_1password_item_changed_since_is_updated_in_place() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = loaded(dir.path());
    let first = import_1pux(&mut s, &first_export(), true);
    assert_eq!((first.total(), first.sign_in.linked), (3, 1));
    let again = import_1pux(&mut s, &first_export(), true);
    assert_eq!(
        (again.total(), again.updated_total(), again.duplicates),
        (0, 0, 3)
    );
    let github = named(&s, None, "GitHub");
    let google = named(&s, None, "Google");
    let notion = named(&s, None, "Notion");

    let preview = import_1pux(&mut s, &second_export(), false);
    assert_eq!(
        (preview.total(), preview.updated_total(), preview.duplicates),
        (0, 2, 1)
    );
    assert_eq!(
        preview.lines(false)[..3],
        [
            "dry run: would import 0 from 1Password (logins 0, cards 0)",
            "dry run: would update 2 in place (logins 2)",
            "skipped 1 duplicate",
        ]
    );
    assert_eq!(
        named(&s, None, "GitHub").fields,
        github.fields,
        "a dry run writes nothing"
    );

    let report = import_1pux(&mut s, &second_export(), true);
    assert_eq!(report.updated, [("login".to_string(), 2)].into());
    assert_eq!((report.total(), report.duplicates), (0, 1));
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    assert_eq!(count(&s), 3);
    let updated = named(&s, None, "GitHub (work)");
    assert_eq!(updated.id, github.id);
    assert_eq!(value(&updated, "password").as_deref(), Some("pw-2"));
    assert_eq!(value(&updated, "pin").as_deref(), Some("2222"));
    assert_eq!(value(&updated, "backup").as_deref(), Some("b-1"));
    assert_eq!(value(&updated, "recovery"), None);
    assert!(updated.favorite);
    assert_eq!(updated.tags, ["dev".to_string()].into());
    assert_recorded(&updated, V2);
    // The sign-in method keeps its link to the account.
    let renamed = named(&s, None, "Notion HQ");
    assert_eq!(renamed.id, notion.id);
    assert_eq!(
        value(&renamed, "sign-in-account"),
        Some(hex(google.id.as_bytes()))
    );
    assert_recorded(&renamed, V2);

    // Importing it again, or the older export, changes nothing.
    for export in [second_export(), first_export()] {
        let again = import_1pux(&mut s, &export, true);
        assert_eq!(
            (again.total(), again.updated_total(), again.duplicates),
            (0, 0, 3)
        );
        assert!(again.warnings.is_empty());
    }
    assert_eq!(named(&s, None, "GitHub (work)").fields, updated.fields);
}

#[test]
fn an_item_edited_here_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = loaded(dir.path());
    import_1pux(&mut s, &first_export(), true);
    let github = named(&s, None, "GitHub");
    let vault = s.resolve(None).unwrap();
    let mine = Field::new(FieldType::Secret, "mine");
    s.update(vault, |v, secret| {
        v.write(secret, vec![DataOp::set(github.id, "password", mine)])?;
        Ok(())
    })
    .unwrap();
    // 1Password didn't change it: kept, quietly.
    let report = import_1pux(&mut s, &first_export(), true);
    assert_eq!((report.updated_total(), report.duplicates), (0, 3));
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    // Both did: kept, with a warning. Notion changed only in 1Password.
    let report = import_1pux(&mut s, &second_export(), true);
    assert_eq!((report.updated_total(), report.duplicates), (1, 1));
    assert_eq!(
        report.lines(true)[3..],
        ["warning: 1 item edited in both Deadbolt and 1Password (kept Deadbolt's copy)"]
    );
    let kept = named(&s, None, "GitHub");
    assert_eq!(value(&kept, "password").as_deref(), Some("mine"));
    assert_eq!(value(&kept, "recovery").as_deref(), Some("r-1"));
}

#[test]
fn an_item_that_changed_type_in_1password_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = loaded(dir.path());
    import_1pux(&mut s, &first_export(), true);
    let note = json!({"uuid": "gh", "state": "active", "categoryUuid": "003", "updatedAt": V2,
        "details": {"notesPlain": "now a note"}, "overview": {"title": "GitHub"}});
    let report = import_1pux(&mut s, &onepux(&[("v1", "Personal", vec![note])]), true);
    assert_eq!(
        (report.total(), report.updated_total(), report.duplicates),
        (0, 0, 0)
    );
    assert_eq!(
        report.lines(true)[1..],
        ["warning: 1 item changed type in 1Password (kept the one here)"]
    );
    assert_eq!(named(&s, None, "GitHub").kind, "login");
    assert_eq!(count(&s), 3);
}

#[test]
fn an_export_repeating_an_item_imports_it_once() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = loaded(dir.path());
    let a = login("gh", "GitHub", "pw-1", V1, &[], &[]);
    let b = login("gh", "GitHub", "pw-2", V2, &[], &[]);
    let report = import_1pux(&mut s, &onepux(&[("v1", "Personal", vec![a, b])]), true);
    assert_eq!((report.total(), report.duplicates), (1, 1));
}

/// Personal goes into personal; Anomaly and Automation are created. Notion,
/// in Personal, signs in with a Google account in Anomaly, created later
/// in the import; Deploy, in Automation, with the same one, created before.
#[test]
fn by_vault_imports_each_vault_into_its_own() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = loaded(dir.path());
    let export = onepux(&[
        (
            "v1",
            "Personal",
            vec![sso("notion", "Notion", V1, ("v2", "gacct"))],
        ),
        (
            "v2",
            "Anomaly",
            vec![
                login("gacct", "Google", "google-pw", V1, &[], &[]),
                login("gh", "GitHub", "pw-1", V1, &[], &[]),
            ],
        ),
        (
            "v3",
            "Automation",
            vec![sso("deploy", "Deploy", V1, ("v2", "gacct"))],
        ),
    ]);
    let vaults = |r: &ImportReport| -> Vec<(String, bool, usize, usize, usize)> {
        r.vaults
            .iter()
            .map(|v| (v.name.clone(), v.created, v.new, v.updated, v.duplicates))
            .collect()
    };
    let (preview, created) = by_vault(&mut s, &export, false);
    assert!(created.is_empty());
    assert_eq!(s.vaults.len(), 1, "a dry run creates no vault");
    assert_eq!(
        vaults(&preview),
        [
            ("personal".into(), false, 1, 0, 0),
            ("anomaly".into(), true, 2, 0, 0),
            ("automation".into(), true, 1, 0, 0),
        ]
    );
    assert_eq!(
        preview.lines(false)[1..4],
        [
            "  personal: 1 new",
            "  anomaly (would create vault): 2 new",
            "  automation (would create vault): 1 new",
        ]
    );
    assert_eq!(preview.sign_in.linked, 2);

    let (report, created) = by_vault(&mut s, &export, true);
    assert_eq!(vaults(&report), vaults(&preview));
    let names: Vec<&str> = created.iter().map(|(id, _)| s.vault(id).name()).collect();
    assert_eq!(names, ["anomaly", "automation"]);
    assert!(
        created
            .iter()
            .all(|(_, words)| words.split(' ').count() == 24)
    );
    let google = named(&s, Some("anomaly"), "Google");
    for (vault, name) in [("personal", "Notion"), ("automation", "Deploy")] {
        let item = named(&s, Some(vault), name);
        assert_eq!(
            value(&item, "sign-in-account"),
            Some(hex(google.id.as_bytes())),
            "{name}"
        );
        assert_recorded(&item, V1);
    }

    let (again, created) = by_vault(&mut s, &export, true);
    assert!(created.is_empty());
    assert_eq!(
        (again.total(), again.updated_total(), again.duplicates),
        (0, 0, 4)
    );
    assert_eq!(
        vaults(&again),
        [
            ("personal".into(), false, 0, 0, 1),
            ("anomaly".into(), false, 0, 0, 2),
            ("automation".into(), false, 0, 0, 1),
        ]
    );
    assert_eq!(s.vaults.len(), 3);
}

#[test]
fn by_vault_needs_a_1pux() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = loaded(dir.path());
    let csv =
        crate::import::parse("name,url,username,password\nGitHub,https://github.com,sam,pw\n")
            .unwrap();
    let error = super::import(&mut s, None, csv, false, true).err().unwrap();
    assert!(
        error
            .to_string()
            .contains("--by-vault needs a 1Password .1pux export"),
        "{error}"
    );
    let export = crate::import::parse(&first_export()).unwrap();
    let error = super::import(&mut s, Some("personal"), export, false, true)
        .err()
        .unwrap();
    assert!(error.to_string().contains("leave out --vault"), "{error}");
    assert_eq!(count(&s), 0);
}

#[test]
fn vault_names_are_valid_here() {
    for (theirs, ours) in [
        ("Personal", "personal"),
        ("Shared Family", "shared-family"),
        ("2FA codes", "vault-2fa-codes"),
        ("Work / AWS", "work-aws"),
        ("!!!", "vault"),
        ("snake_case", "snake_case"),
    ] {
        assert_eq!(vault_name(theirs), ours);
        assert!(deadbolt_core::valid_name(ours), "{ours}");
    }
    assert_eq!(vault_name(&"a".repeat(100)).len(), 64);
}
