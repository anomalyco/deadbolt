use std::collections::BTreeMap;

use crate::health::{
    Finding, FindingKind, IGNORE_ALWAYS, MAX_REUSED_PEERS, PassphraseStrength, RiskLevel,
    SiteBreach, WeakReason, build_memo, change_password_url, check_weak, directory, evaluate,
    hibp_key_of, hibp_parts, item_fingerprint, passphrase_strength,
};
use crate::vault::testing::{author, vault as new_vault};
use crate::{DataOp, Field, FieldType, Item, Vault};

const REUSE_KEY: [u8; 32] = [0x11; 32];
const HIBP_KEY: [u8; 32] = [0x22; 32];

fn memos_for(vault: &Vault) -> Vec<crate::health::ItemMemo> {
    let vid = vault.id().to_string();
    let vname = vault.name();
    vault
        .items()
        .iter()
        .map(|item| build_memo(&REUSE_KEY, &HIBP_KEY, &vid, vname, item, None))
        .collect()
}

#[test]
fn non_password_secrets_and_pins_never_trigger_password_health() {
    let secret = author(1);
    let (mut vault, _) = new_vault(&secret, "personal");
    let ops = vec![
        DataOp::create(
            "card",
            Some("Visa".into()),
            [
                (
                    "number".into(),
                    Field::new(FieldType::Secret, "4242424242424242"),
                ),
                ("pin".into(), Field::new(FieldType::Secret, "1234")),
                ("cvv".into(), Field::new(FieldType::Secret, "123")),
            ],
        ),
        DataOp::create(
            "bank",
            Some("Checking".into()),
            [
                (
                    "account-number".into(),
                    Field::new(FieldType::Secret, "00012345"),
                ),
                ("pin".into(), Field::new(FieldType::Secret, "0000")),
            ],
        ),
        DataOp::create(
            "membership",
            Some("Library".into()),
            [
                ("member-id".into(), Field::new(FieldType::Secret, "12345")),
                ("pin".into(), Field::new(FieldType::Secret, "1234")),
            ],
        ),
        DataOp::create(
            "api",
            Some("Short token".into()),
            [("credential".into(), Field::new(FieldType::Secret, "1234"))],
        ),
        DataOp::create(
            "note",
            Some("Door code".into()),
            [("notes".into(), Field::new(FieldType::Secret, "1234"))],
        ),
        DataOp::create(
            "crypto",
            Some("Wallet".into()),
            [(
                "recovery-phrase".into(),
                Field::new(FieldType::Secret, "password"),
            )],
        ),
        // Extra secret field `pin` on a login whose real password is strong.
        DataOp::create(
            "login",
            Some("Brokerage".into()),
            [
                (
                    "password".into(),
                    Field::new(FieldType::Secret, "Vq7#mRz2!pKx9@wLt4&nBe8"),
                ),
                ("pin".into(), Field::new(FieldType::Secret, "1234")),
            ],
        ),
    ];
    vault.create_items(&secret, ops).unwrap();

    let memos = memos_for(&vault);
    let mut breached = BTreeMap::new();
    breached.insert(hibp_key_of(&HIBP_KEY, "1234"), 9_000_000);
    let (counts, items) = evaluate(&memos, None, &breached, None);
    assert_eq!(counts.risk_items, 0, "{items:?}");
    assert!(items.is_empty(), "{items:?}");
}

#[test]
fn zxcvbn_catches_common_context_and_pattern_passwords_and_passes_generated() {
    assert_eq!(
        check_weak("pw123", &[]).map(|w| w.reason),
        Some(WeakReason::TooShort)
    );
    assert_eq!(
        check_weak("P@ssw0rd", &[]).map(|w| w.reason),
        Some(WeakReason::Common)
    );
    assert_eq!(
        check_weak("qwertyuiop", &[]).map(|w| w.reason),
        Some(WeakReason::Common)
    );
    assert_eq!(
        check_weak("alexgithub24", &["alex", "github"]).map(|w| w.reason),
        Some(WeakReason::Context)
    );

    for _ in 0..20 {
        let generated = crate::password::generate(24, true).unwrap();
        assert_eq!(check_weak(&generated, &["github", "alex"]), None);
    }

    assert_eq!(passphrase_strength("short"), PassphraseStrength::TooShort);
    assert_eq!(passphrase_strength("hunter22"), PassphraseStrength::Weak);
    assert_eq!(
        passphrase_strength("aaaaaaaaaaaaaaaaaaaaaaaa"),
        PassphraseStrength::Weak
    );
    assert_eq!(
        passphrase_strength("velvet-orbit-lantern-spruce"),
        PassphraseStrength::Strong
    );
}

#[test]
fn reuse_collapses_same_account_and_shared_domains_but_flags_distinct_accounts() {
    let secret = author(2);
    let (mut personal, _) = new_vault(&secret, "personal");
    let (mut work, _) = new_vault(&secret, "work");
    let shared_pw = "Vq7#mRz2!pKx9@wLt4&nBe8";
    let dup_pw = "Kp9$xLm4@qRt7!wNz2&vBc6";

    personal
        .create_items(
            &secret,
            [
                // Same account across github.com and gist.github.com -> NOT reused.
                DataOp::create(
                    "login",
                    Some("GitHub".into()),
                    [
                        (
                            "url".into(),
                            Field::new(FieldType::Url, "https://github.com"),
                        ),
                        ("username".into(), Field::new(FieldType::Text, "alex")),
                        ("password".into(), Field::new(FieldType::Secret, dup_pw)),
                    ],
                ),
                DataOp::create(
                    "login",
                    Some("GitHub Gist".into()),
                    [
                        (
                            "url".into(),
                            Field::new(FieldType::Url, "https://gist.github.com"),
                        ),
                        ("username".into(), Field::new(FieldType::Text, "Alex")),
                        ("password".into(), Field::new(FieldType::Secret, dup_pw)),
                    ],
                ),
                // Same account across shared-credentials group (envato.com + themeforest.net) -> NOT reused.
                DataOp::create(
                    "login",
                    Some("Envato".into()),
                    [
                        (
                            "url".into(),
                            Field::new(FieldType::Url, "https://envato.com"),
                        ),
                        ("username".into(), Field::new(FieldType::Text, "alex")),
                        (
                            "password".into(),
                            Field::new(FieldType::Secret, "Zn4!mQp8#rTv2@xLw9&kBc5"),
                        ),
                    ],
                ),
                DataOp::create(
                    "login",
                    Some("ThemeForest".into()),
                    [
                        (
                            "url".into(),
                            Field::new(FieldType::Url, "https://themeforest.net"),
                        ),
                        ("username".into(), Field::new(FieldType::Text, "alex")),
                        (
                            "password".into(),
                            Field::new(FieldType::Secret, "Zn4!mQp8#rTv2@xLw9&kBc5"),
                        ),
                    ],
                ),
                // Reused across personal login and work database -> FLAGGED.
                DataOp::create(
                    "login",
                    Some("Linear".into()),
                    [
                        (
                            "url".into(),
                            Field::new(FieldType::Url, "https://linear.app"),
                        ),
                        ("username".into(), Field::new(FieldType::Text, "alex")),
                        ("password".into(), Field::new(FieldType::Secret, shared_pw)),
                    ],
                ),
                // Two Wi-Fi bands sharing a router password -> NOT reused.
                DataOp::create(
                    "wifi",
                    Some("Home 2.4G".into()),
                    [
                        ("ssid".into(), Field::new(FieldType::Text, "Home-24")),
                        (
                            "password".into(),
                            Field::new(FieldType::Secret, "Rt8#vBn3!pQm9@xLz5&wKc2"),
                        ),
                    ],
                ),
                DataOp::create(
                    "wifi",
                    Some("Home 5G".into()),
                    [
                        ("ssid".into(), Field::new(FieldType::Text, "Home-5")),
                        (
                            "password".into(),
                            Field::new(FieldType::Secret, "Rt8#vBn3!pQm9@xLz5&wKc2"),
                        ),
                    ],
                ),
            ],
        )
        .unwrap();

    work.create_item(
        &secret,
        "database",
        Some("Staging DB".into()),
        [("password".into(), Field::new(FieldType::Secret, shared_pw))],
    )
    .unwrap();

    let mut memos = memos_for(&personal);
    memos.extend(memos_for(&work));

    let (counts, items) = evaluate(
        &memos,
        Some(&personal.id().to_string()),
        &BTreeMap::new(),
        None,
    );
    assert_eq!(counts.reused, 1, "{items:?}");
    let linear = items.iter().find(|i| i.label == "Linear").unwrap();
    assert_eq!(linear.risk, Some(RiskLevel::Danger));
    assert!(linear.findings.iter().any(|f| matches!(
        f,
        Finding::Reused { count: 2, others } if others.len() == 1 && others[0].label == "Staging DB"
    )));
}

#[test]
fn directory_rollups_match_google_and_apple_and_passkeys_satisfy_2fa() {
    assert!(directory::tfa_for_url("https://accounts.google.com").is_some());
    // Apple ID uses device/SMS prompts and passkeys rather than RFC-6238 TOTP,
    // so it is in `passkeys` (rolled up from `appleid.apple.com`) and not `2fa`.
    assert!(directory::tfa_for_url("https://apple.com").is_none());
    assert!(directory::passkey_for_url("https://apple.com").is_some());
    assert!(directory::tfa_for_url("https://github.com/login").is_some());
    assert!(directory::passkey_for_url("https://github.com").is_some());
    assert!(change_password_url("https://adobe.com").is_some());

    let secret = author(3);
    let (mut vault, _) = new_vault(&secret, "personal");
    let (gh_id, _) = vault
        .create_item(
            &secret,
            "login",
            Some("GitHub".into()),
            [
                (
                    "url".into(),
                    Field::new(FieldType::Url, "https://github.com"),
                ),
                ("username".into(), Field::new(FieldType::Text, "alex")),
                (
                    "password".into(),
                    Field::new(FieldType::Secret, "Vq7#mRz2!pKx9@wLt4&nBe8"),
                ),
            ],
        )
        .unwrap();
    // SSO login (`sign-in-with`) should never nag about missing 2FA or password.
    vault
        .create_item(
            &secret,
            "login",
            Some("Notion".into()),
            [
                (
                    "url".into(),
                    Field::new(FieldType::Url, "https://notion.so"),
                ),
                ("sign-in-with".into(), Field::new(FieldType::Text, "google")),
            ],
        )
        .unwrap();

    let memos = memos_for(&vault);
    let (counts, items) = evaluate(&memos, None, &BTreeMap::new(), None);
    assert_eq!(counts.risk_items, 0);
    assert_eq!(counts.missing_two_factor, 1);
    assert_eq!(counts.passkeys_available, 1);
    assert!(!items.iter().any(|i| i.label == "Notion"));

    // Adding a passkey for github.com + alex clears both MissingTwoFactor and PasskeyAvailable.
    vault
        .create_item(
            &secret,
            "passkey",
            None,
            [
                ("rp-id".into(), Field::new(FieldType::Text, "github.com")),
                ("username".into(), Field::new(FieldType::Text, "alex")),
                ("credential-id".into(), Field::new(FieldType::Text, "cred1")),
                ("user-handle".into(), Field::new(FieldType::Text, "user1")),
                ("private-key".into(), Field::new(FieldType::Secret, "pk1")),
            ],
        )
        .unwrap();
    let _ = gh_id;
    let memos = memos_for(&vault);
    let (counts, _) = evaluate(&memos, None, &BTreeMap::new(), None);
    assert_eq!(counts.missing_two_factor, 0);
    assert_eq!(counts.passkeys_available, 0);
}

#[test]
fn breach_dates_and_synced_ignores_lapse_automatically_when_password_changes() {
    let secret = author(4);
    let (mut vault, _) = new_vault(&secret, "personal");
    let (id, _) = vault
        .create_item(
            &secret,
            "login",
            Some("Example".into()),
            [
                (
                    "url".into(),
                    Field::new(FieldType::Url, "https://breached.example.com"),
                ),
                ("password".into(), Field::new(FieldType::Secret, "hunter22")),
            ],
        )
        .unwrap();
    vault
        .write(
            &secret,
            vec![DataOp::password_changed(id, Some("2020-01-01".into()))],
        )
        .unwrap();

    let mut extra_breaches = BTreeMap::new();
    extra_breaches.insert(
        "breached.example.com".into(),
        SiteBreach {
            domain: "breached.example.com".into(),
            title: "Example Corp".into(),
            date: "2020-05-15".into(),
            added: "2020-06-01".into(),
        },
    );

    let item: Item = vault.item(&id).unwrap();
    let pw_entry = item.password_entry.unwrap();

    let memos = memos_for(&vault);
    let (counts, _) = evaluate(&memos, None, &BTreeMap::new(), Some(&extra_breaches));
    assert_eq!(
        (counts.site_breach, counts.weak, counts.risk_items),
        (1, 1, 1)
    );

    // Ignore Weak bound to current password_entry, and MissingTwoFactor item-wide.
    vault
        .write(
            &secret,
            vec![
                DataOp::ignore(id, FindingKind::Weak.as_str(), Some(pw_entry)),
                DataOp::ignore(id, FindingKind::SiteBreach.as_str(), Some(pw_entry)),
                DataOp::ignore(
                    id,
                    FindingKind::MissingTwoFactor.as_str(),
                    Some(IGNORE_ALWAYS),
                ),
            ],
        )
        .unwrap();

    let memos = memos_for(&vault);
    let (counts, items) = evaluate(&memos, None, &BTreeMap::new(), Some(&extra_breaches));
    assert_eq!(
        (
            counts.weak,
            counts.site_breach,
            counts.risk_items,
            counts.ignored
        ),
        (0, 0, 0, 2)
    );
    assert_eq!(items[0].ignored.len(), 2);

    // Changing the password to another weak password gives a new entry hash ->
    // the Weak ignore lapses automatically, while stamping a post-breach date
    // clears SiteBreach.
    vault
        .write(
            &secret,
            vec![
                DataOp::set(id, "password", Field::new(FieldType::Secret, "monkey123")),
                DataOp::password_changed(id, Some("2026-10-30".into())),
            ],
        )
        .unwrap();

    let memos = memos_for(&vault);
    let (counts, _) = evaluate(&memos, None, &BTreeMap::new(), Some(&extra_breaches));
    assert_eq!(
        (
            counts.weak,
            counts.site_breach,
            counts.risk_items,
            counts.ignored
        ),
        (1, 0, 1, 0)
    );
}

/// A memo and a finding read no file contents: an item with a large
/// attachment fingerprints and evaluates exactly as it does without one.
#[test]
fn attachments_never_change_a_fingerprint_or_a_finding() {
    let secret = author(8);
    let (mut vault, _) = new_vault(&secret, "personal");
    let file = |name: &str, bytes: usize| {
        Field::new(
            FieldType::File,
            crate::item::file_value(name, &vec![0u8; bytes]).to_string(),
        )
    };
    let shared = "Rt8#vBn3!pQm9@xLz5&wKc2";
    vault
        .create_item(
            &secret,
            "login",
            Some("Bank".into()),
            [
                (
                    "url".into(),
                    Field::new(FieldType::Url, "https://bank.example.com"),
                ),
                ("username".into(), Field::new(FieldType::Text, "alex")),
                ("password".into(), Field::new(FieldType::Secret, shared)),
                ("receipt".into(), file("receipt.pdf", 512 * 1024)),
            ],
        )
        .unwrap();
    vault
        .create_item(
            &secret,
            "login",
            Some("Store".into()),
            [
                (
                    "url".into(),
                    Field::new(FieldType::Url, "https://store.example.com"),
                ),
                ("username".into(), Field::new(FieldType::Text, "alex")),
                ("password".into(), Field::new(FieldType::Secret, shared)),
            ],
        )
        .unwrap();
    vault
        .create_item(
            &secret,
            "document",
            Some("Scan".into()),
            [("file".into(), file("scan.png", 1024 * 1024))],
        )
        .unwrap();

    let whole = vault.items();
    let lean = vault.items_without_files();
    assert!(
        whole.iter().any(|i| i
            .fields
            .values()
            .any(|f| f.kind == FieldType::File && f.value.len() > 1000)),
        "the vault really holds attachments"
    );
    let vid = vault.id().to_string();
    let name = vault.name();
    let memos = |items: &[Item]| -> Vec<_> {
        items
            .iter()
            .map(|item| build_memo(&REUSE_KEY, &HIBP_KEY, &vid, name, item, None))
            .collect()
    };
    let (a, b) = (memos(&whole), memos(&lean));
    assert_eq!(
        a.iter().map(|m| m.fingerprint).collect::<Vec<_>>(),
        b.iter().map(|m| m.fingerprint).collect::<Vec<_>>()
    );
    assert_eq!(
        a.iter()
            .map(|m| (m.id.clone(), m.label.clone(), m.detail.clone()))
            .collect::<Vec<_>>(),
        b.iter()
            .map(|m| (m.id.clone(), m.label.clone(), m.detail.clone()))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        evaluate(&a, None, &BTreeMap::new(), None),
        evaluate(&b, None, &BTreeMap::new(), None)
    );
    let scan = b.iter().find(|m| m.kind == "document").unwrap();
    assert_eq!(scan.detail.as_deref(), Some("1.0 MB"));
}

/// A password shared by fifty items names twenty of them per finding, not
/// all forty-nine: `count` stays exact and the peers stay bounded, so the
/// report is linear in items rather than quadratic.
#[test]
fn a_widely_reused_password_caps_its_peers_and_keeps_the_exact_count() {
    let secret = author(6);
    let (mut vault, _) = new_vault(&secret, "personal");
    let ops: Vec<DataOp> = (0..50)
        .map(|i| {
            DataOp::create(
                "database",
                Some(format!("DB {i:02}")),
                [
                    (
                        "host".into(),
                        Field::new(FieldType::Text, format!("db-{i}.example.com")),
                    ),
                    (
                        "password".into(),
                        Field::new(FieldType::Secret, "Rt8#vBn3!pQm9@xLz5&wKc2"),
                    ),
                ],
            )
        })
        .collect();
    vault.create_items(&secret, ops).unwrap();
    assert_eq!(vault.items_without_files().len(), 50);

    let memos = memos_for(&vault);
    let (counts, items) = evaluate(&memos, None, &BTreeMap::new(), None);
    assert_eq!(counts.reused, 50);
    assert_eq!(items.len(), 50);
    for item in &items {
        let Finding::Reused { count, others } = &item.findings[0] else {
            panic!("{:?} is not a reuse finding", item.findings);
        };
        assert_eq!(*count, 50, "{}", item.label);
        assert_eq!(others.len(), MAX_REUSED_PEERS, "{}", item.label);
        assert!(others.iter().all(|o| o.id != item.id), "{}", item.label);
        // The kept peers are the alphabetically first ones, deterministically.
        assert!(
            others.windows(2).all(|w| w[0].label <= w[1].label),
            "{}",
            item.label
        );
    }
    assert!(items[0].findings[0].summary().ends_with("and 48 others"));
}

#[test]
fn hibp_parts_match_sha1_test_vector_and_incremental_fingerprints_hold() {
    // SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
    let (prefix, suffix, key) = hibp_parts(&HIBP_KEY, "password");
    assert_eq!(&prefix, b"5BAA6");
    assert_eq!(&*suffix, b"1E4C9B93F3F0682250B6CF8331B7EE68FD8");
    assert_eq!(key, hibp_key_of(&HIBP_KEY, "password"));

    let secret = author(5);
    let (mut vault, _) = new_vault(&secret, "personal");
    let ops: Vec<DataOp> = (0..500)
        .map(|i| {
            DataOp::create(
                "login",
                Some(format!("Site {i}")),
                [
                    (
                        "url".into(),
                        Field::new(FieldType::Url, format!("https://site-{i}.example.com")),
                    ),
                    (
                        "password".into(),
                        Field::new(FieldType::Secret, format!("Vq7#mRz2!pKx9@wLt4&{i:04}")),
                    ),
                ],
            )
        })
        .collect();
    let (ids, _) = vault.create_items(&secret, ops).unwrap();
    let before: BTreeMap<_, _> = vault
        .items()
        .into_iter()
        .map(|it| (it.id, item_fingerprint(&REUSE_KEY, "personal", &it)))
        .collect();

    vault
        .write(
            &secret,
            vec![DataOp::set(
                ids[0],
                "password",
                Field::new(FieldType::Secret, "Changed-Strong-99!#xK2m"),
            )],
        )
        .unwrap();

    let changed = vault
        .items()
        .into_iter()
        .filter(|it| before.get(&it.id) != Some(&item_fingerprint(&REUSE_KEY, "personal", it)))
        .count();
    assert_eq!(changed, 1, "only the 1 edited item changes fingerprint");
}

/// Worst first: an item with a finding sorts before one with none, whatever
/// their labels, so a stamped, strong login never leads the list.
#[test]
fn items_with_a_finding_sort_before_clean_items() {
    let secret = author(12);
    let (mut vault, _) = new_vault(&secret, "personal");
    let (clean, _) = vault
        .create_item(
            &secret,
            "login",
            Some("Alpha".into()),
            [
                (
                    "url".into(),
                    Field::new(FieldType::Url, "https://alpha.example.com"),
                ),
                (
                    "password".into(),
                    Field::new(FieldType::Secret, "Rt8#vBn3!pQm9@xLz5&wKc2"),
                ),
            ],
        )
        .unwrap();
    vault
        .write(
            &secret,
            vec![DataOp::password_changed(clean, Some("2026-11-01".into()))],
        )
        .unwrap();
    vault
        .create_item(
            &secret,
            "login",
            Some("Zulu".into()),
            [
                (
                    "url".into(),
                    Field::new(FieldType::Url, "https://zulu.example.com"),
                ),
                ("password".into(), Field::new(FieldType::Secret, "hunter22")),
            ],
        )
        .unwrap();

    let memos = memos_for(&vault);
    let (_, items) = evaluate(&memos, None, &BTreeMap::new(), None);
    let listed: Vec<(&str, bool)> = items
        .iter()
        .map(|ih| (ih.label.as_str(), ih.findings.is_empty()))
        .collect();
    assert_eq!(listed, [("Zulu", false), ("Alpha", true)]);
}
