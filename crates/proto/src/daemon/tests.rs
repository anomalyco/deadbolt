use super::*;

fn wiped_on_drop<T: ZeroizeOnDrop>() {}

/// Values are wiped as fields drop.
#[test]
fn field_values_are_wiped() {
    wiped_on_drop::<FieldInput>();
    wiped_on_drop::<FieldInfo>();
    let mut input = FieldInput {
        name: "password".into(),
        kind: None,
        value: "hunter22".into(),
    };
    input.zeroize();
    assert!(input.value.is_empty());
}

#[test]
fn field_debug_redacts_values() {
    let input = FieldInput {
        name: "password".into(),
        kind: None,
        value: "private-marker".into(),
    };
    let info = FieldInfo {
        name: "notes".into(),
        kind: "secret".into(),
        value: "private-marker".into(),
    };
    for debug in [format!("{input:?}"), format!("{info:?}")] {
        assert!(debug.contains("<redacted>"), "{debug}");
        assert!(!debug.contains("private-marker"), "{debug}");
    }
}

#[test]
fn sign_in_providers_are_ids_or_one_line() {
    for (text, id) in [
        ("google", "google"),
        ("Google", "google"),
        ("Sign in with GitHub", "github"),
        ("twitter", "x"),
        (" Linked In ", "linkedin"),
        ("Acme\tcorp\nSSO ", "Acme corp SSO"),
    ] {
        assert_eq!(sign_in_provider(text).as_deref(), Some(id), "{text:?}");
    }
    assert_eq!(sign_in_provider(" \n"), None);
    assert_eq!(
        sign_in_provider(&"é".repeat(100)).unwrap().chars().count(),
        64
    );
    assert_eq!(
        (sign_in_name("github"), sign_in_name("Acme")),
        ("GitHub", "Acme")
    );
}

#[test]
fn import_reports_read_as_lines() {
    let tally = |count, one: &str, many: &str| Tally {
        count,
        one: one.into(),
        many: many.into(),
    };
    let report = ImportReport {
        source: ImportSource::OnePassword,
        new: [("login".into(), 3), ("card".into(), 1)].into(),
        duplicates: 2,
        skipped: vec![tally(1, "secure note", "secure notes")],
        warnings: vec![tally(2, "URL kept as text", "URLs kept as text")],
        dropped: vec![tally(1, "favorite", "favorites"), tally(3, "tag", "tags")],
        sign_in: SignInCounts {
            providers: [
                ("google".into(), 2),
                ("x".into(), 1),
                ("Acme SSO".into(), 2),
            ]
            .into(),
            linked: 3,
        },
        updated: BTreeMap::new(),
        vaults: Vec::new(),
    };
    assert_eq!(
        report.lines(true),
        [
            "imported 4 from 1Password (logins 3, cards 1)",
            "kept 5 sign-in methods (Acme SSO 2, Google 2, X 1)",
            "linked 3 to their accounts",
            "skipped 2 duplicates",
            "skipped 1 secure note",
            "warning: 2 URLs kept as text",
            "dropped: 1 favorite, 3 tags",
        ]
    );
    let kinds = ImportReport {
        source: ImportSource::Bitwarden,
        new: [
            ("identity".into(), 1),
            ("note".into(), 2),
            ("ssh".into(), 1),
            ("future".into(), 1),
        ]
        .into(),
        duplicates: 0,
        skipped: vec![],
        warnings: vec![],
        dropped: vec![],
        sign_in: SignInCounts::default(),
        updated: BTreeMap::new(),
        vaults: Vec::new(),
    };
    assert_eq!(
        kinds.lines(true),
        [
            "imported 5 from Bitwarden (logins 0, cards 0, secure notes 2, SSH keys 1, identities 1, future 1)"
        ]
    );
    assert_eq!(
        kinds.counts(),
        [("note", 2), ("ssh", 1), ("identity", 1), ("future", 1)]
    );
    assert_eq!(
        (noun("ssh", 1), noun("identity", 2)),
        ("SSH key", "identities")
    );
    let empty = ImportReport {
        source: ImportSource::ApplePasswords,
        new: BTreeMap::new(),
        duplicates: 1,
        skipped: vec![],
        warnings: vec![],
        dropped: vec![],
        sign_in: SignInCounts::default(),
        updated: BTreeMap::new(),
        vaults: Vec::new(),
    };
    assert_eq!(
        empty.lines(false),
        [
            "dry run: would import 0 from Apple Passwords (logins 0, cards 0)",
            "skipped 1 duplicate",
        ]
    );
    let json = serde_json::to_string(&Reply::Import {
        report: empty,
        created: Vec::new(),
    })
    .unwrap();
    assert!(json.contains(r#""source":"apple-passwords""#), "{json}");
    assert!(!json.contains("created"), "{json}");
}

/// A re-import's updates and a `by_vault` import's vaults read as lines too.
#[test]
fn import_reports_say_what_was_updated_and_where() {
    let vault = |name: &str, created, new, updated, duplicates| ImportVaultReport {
        name: name.into(),
        created,
        new,
        updated,
        duplicates,
    };
    let report = ImportReport {
        source: ImportSource::OnePassword,
        new: [("login".into(), 8)].into(),
        duplicates: 40,
        skipped: vec![],
        warnings: vec![],
        dropped: vec![],
        sign_in: SignInCounts::default(),
        updated: [("login".into(), 2), ("card".into(), 1)].into(),
        vaults: vec![
            vault("personal", false, 0, 3, 40),
            vault("anomaly", true, 8, 0, 0),
            vault("empty", false, 0, 0, 0),
        ],
    };
    assert_eq!(report.updated_total(), 3);
    assert_eq!(
        report.lines(true),
        [
            "imported 8 from 1Password (logins 8, cards 0)",
            "updated 3 in place (logins 2, cards 1)",
            "  personal: 3 updated, 40 unchanged",
            "  anomaly (new vault): 8 new",
            "  empty: nothing to import",
            "skipped 40 duplicates",
        ]
    );
    assert_eq!(
        report.lines(false)[1..4],
        [
            "dry run: would update 3 in place (logins 2, cards 1)",
            "  personal: 3 updated, 40 unchanged",
            "  anomaly (would create vault): 8 new",
        ]
    );
}

#[test]
fn app_activate_and_its_replies_are_flat_json_lines() {
    let request = serde_json::to_string(&Request {
        v: PROTOCOL_VERSION,
        trace: None,
        profile: None,
        command: Command::AppActivate {
            token: Some("launcher-token".into()),
        },
    })
    .unwrap();
    assert_eq!(
        request,
        format!(r#"{{"v":{PROTOCOL_VERSION},"cmd":"app-activate","token":"launcher-token"}}"#)
    );
    let replies = [
        (
            Reply::Activated,
            r#"{"type":"ok","reply":{"reply":"activated"}}"#,
        ),
        (Reply::NoApp, r#"{"type":"ok","reply":{"reply":"no-app"}}"#),
    ];
    for (reply, json) in replies {
        let line = serde_json::to_string(&Message::Ok { reply }).unwrap();
        assert_eq!(line, json);
    }
}

#[test]
fn watch_round_trips_as_flat_json_lines() {
    let request = serde_json::to_string(&Request {
        v: PROTOCOL_VERSION,
        trace: None,
        profile: None,
        command: Command::Watch { app: true },
    })
    .unwrap();
    assert_eq!(
        request,
        format!(r#"{{"v":{PROTOCOL_VERSION},"cmd":"watch","app":true}}"#)
    );
    assert!(matches!(
        serde_json::from_str::<Request>(&request).unwrap().command,
        Command::Watch { app: true }
    ));
    let changes = [
        (Change::Watching, r#"{"type":"change","change":"watching"}"#),
        (Change::Locked, r#"{"type":"change","change":"locked"}"#),
        (Change::Unlocked, r#"{"type":"change","change":"unlocked"}"#),
        (Change::Vaults, r#"{"type":"change","change":"vaults"}"#),
        (
            Change::Items { vault: "ab".into() },
            r#"{"type":"change","change":"items","vault":"ab"}"#,
        ),
        (
            Change::Devices { vault: "ab".into() },
            r#"{"type":"change","change":"devices","vault":"ab"}"#,
        ),
        (Change::Activity, r#"{"type":"change","change":"activity"}"#),
        (Change::Resync, r#"{"type":"change","change":"resync"}"#),
        (Change::Stopping, r#"{"type":"change","change":"stopping"}"#),
        (
            Change::Activate {
                token: Some("t".into()),
            },
            r#"{"type":"change","change":"activate","token":"t"}"#,
        ),
        (
            Change::Activate { token: None },
            r#"{"type":"change","change":"activate","token":null}"#,
        ),
    ];
    for (change, json) in changes {
        let line = serde_json::to_string(&Message::Change {
            change: change.clone(),
        })
        .unwrap();
        assert_eq!(line, json);
        match serde_json::from_str::<Message>(&line).unwrap() {
            Message::Change { change: back } => assert_eq!(back, change),
            other => panic!("expected a change, got {other:?}"),
        }
    }
}

/// A status request reads the same to daemons of every protocol.
#[test]
fn a_status_request_is_just_its_version_and_command() {
    let line = serde_json::to_string(&Request {
        v: PROTOCOL_VERSION,
        trace: None,
        profile: None,
        command: Command::Status,
    })
    .unwrap();
    assert_eq!(
        line,
        format!(r#"{{"v":{PROTOCOL_VERSION},"cmd":"status"}}"#)
    );
}

#[test]
fn an_item_set_carries_its_unset_fields() {
    let command = Command::ItemSet {
        vault: None,
        query: vec!["a".into()],
        fields: Vec::new(),
        name: None,
        unset: vec!["notes".into()],
        favorite: None,
        add_tags: Vec::new(),
        remove_tags: Vec::new(),
    };
    let line = serde_json::to_string(&command).unwrap();
    assert!(line.contains(r#""unset":["notes"]"#), "{line}");
    match serde_json::from_str::<Command>(&line).unwrap() {
        Command::ItemSet { unset, .. } => assert_eq!(unset, ["notes"]),
        other => panic!("expected item-set, got {other:?}"),
    }
    // An older client's item-set, without unset, is refused.
    let old = r#"{"cmd":"item-set","vault":null,"query":["a"],"fields":[],"name":"x"}"#;
    assert!(serde_json::from_str::<Command>(old).is_err());
}

#[test]
fn generate_round_trips() {
    let request = serde_json::to_string(&Request {
        v: PROTOCOL_VERSION,
        trace: None,
        profile: None,
        command: Command::Generate {
            length: 20,
            symbols: false,
            url: None,
        },
    })
    .unwrap();
    assert!(
        request.ends_with(r#""cmd":"generate","length":20,"symbols":false}"#),
        "{request}"
    );
    assert!(matches!(
        serde_json::from_str::<Request>(&request).unwrap().command,
        Command::Generate {
            length: 20,
            symbols: false,
            url: None,
        }
    ));
    let reply = serde_json::to_string(&Message::Ok {
        reply: Reply::Password {
            password: Secret::new("hunter2hunter2"),
        },
    })
    .unwrap();
    assert_eq!(
        reply,
        r#"{"type":"ok","reply":{"reply":"password","password":"hunter2hunter2"}}"#
    );
    match serde_json::from_str::<Message>(&reply).unwrap() {
        Message::Ok {
            reply: Reply::Password { password },
        } => assert_eq!(password.expose(), "hunter2hunter2"),
        other => panic!("expected a password, got {other:?}"),
    }
    let password = Reply::Password {
        password: Secret::new("hunter2hunter2"),
    };
    assert!(!format!("{password:?}").contains("hunter2"));
}

#[test]
fn a_form_fill_names_its_kind_as_before() {
    for (kind, name) in [(FormKind::Identity, "identity"), (FormKind::Card, "card")] {
        let reply = serde_json::to_value(Reply::FormFill {
            kind,
            title: "t".into(),
            values: BTreeMap::new(),
            verified: false,
        })
        .unwrap();
        assert_eq!(reply["kind"], name);
        assert_eq!(FormKind::of(name), Some(kind));
        let back: Reply = serde_json::from_value(reply).unwrap();
        assert!(matches!(back, Reply::FormFill { kind: k, .. } if k == kind));
    }
    assert_eq!(FormKind::of("login"), None);
}

/// Secrets of the client's go only to a checked daemon; a code, a page
/// look-up or a send is no use, and waiting on someone else isn't busy.
#[test]
fn every_command_has_a_policy() {
    let import = Command::Import {
        vault: None,
        export: Secret::new("csv"),
        files: Vec::new(),
        apply: false,
        by_vault: false,
    };
    let inspect = Command::SshInspect {
        private_key: Secret::new("key"),
        passphrase: None,
        comment: None,
    };
    assert!(import.carries_client_secret() && inspect.carries_client_secret());
    assert!(!inspect.policy().keepalive);
    // A passkey ceremony carries a secret of the client's only with the
    // passphrase: Touch ID asks for none.
    let get = |passphrase| Command::PasskeyGet {
        origin: "https://example.com".into(),
        rp_id: None,
        passkey: LoginRef {
            vault: "ab".repeat(32),
            item: "cd".repeat(16),
        },
        challenge: "Y2hhbGxlbmdl".into(),
        verify: Verify::Required,
        passphrase,
    };
    assert!(get(Some(Secret::new("hunter22"))).carries_client_secret());
    let unverified = get(None);
    assert!(!unverified.carries_client_secret());
    assert!(unverified.policy().keepalive && unverified.policy().busy);
    let code = Command::ItemCode {
        vault: None,
        query: Vec::new(),
    };
    assert_eq!(
        code.policy(),
        Policy {
            keepalive: false,
            busy: true,
            client_secret: false
        }
    );
    let wait = Command::SendWait { id: "x".into() };
    assert!(!wait.policy().busy && !wait.policy().keepalive);
    assert!(!Command::Status.policy().busy);
    assert!(Command::VaultList.policy().keepalive);
    assert!(!Command::VaultList.carries_client_secret());
    // Settings changes are use, and a field left out keeps its setting:
    // `Some(0)` is how "never" travels.
    let settings: Command = serde_json::from_str(
        r#"{"cmd":"settings-set","unlock_timeout_secs":0,"lock_on_sleep":false,"lock_on_screen_lock":false}"#,
    )
    .unwrap();
    assert!(matches!(
        settings,
        Command::SettingsSet {
            unlock_timeout_secs: Some(0),
            lock_on_sleep: Some(false),
            lock_on_screen_lock: Some(false),
            clipboard_clear_secs: None,
            unlock_method: None,
            passphrase_after_secs: None,
        }
    ));
    assert!(settings.policy().keepalive && settings.policy().busy);
    assert!(!settings.carries_client_secret());
    let empty: Command = serde_json::from_str(r#"{"cmd":"settings-set"}"#).unwrap();
    assert!(matches!(
        empty,
        Command::SettingsSet {
            unlock_timeout_secs: None,
            lock_on_sleep: None,
            lock_on_screen_lock: None,
            clipboard_clear_secs: None,
            unlock_method: None,
            passphrase_after_secs: None,
        }
    ));
    let method: Command = serde_json::from_str(
        r#"{"cmd":"settings-set","unlock_method":"device-session","passphrase_after_secs":28800}"#,
    )
    .unwrap();
    assert!(matches!(
        method,
        Command::SettingsSet {
            unlock_method: Some(UnlockMethod::DeviceSession),
            passphrase_after_secs: Some(28_800),
            ..
        }
    ));

    // Writes and page submissions carry the client's own secrets too: the
    // ones that use the vault count as use, a page look-up or a send doesn't.
    let site = || "https://example.com".to_string();
    let password = || PagePassword::Typed(Secret::new("hunter22"));
    for (command, keepalive) in [
        (
            Command::ItemNew {
                vault: None,
                kind: "login".into(),
                name: None,
                fields: Vec::new(),
                favorite: false,
                tags: Vec::new(),
            },
            true,
        ),
        (
            Command::ItemSet {
                vault: None,
                query: Vec::new(),
                fields: Vec::new(),
                name: None,
                unset: Vec::new(),
                favorite: None,
                add_tags: Vec::new(),
                remove_tags: Vec::new(),
            },
            true,
        ),
        (
            Command::SiteSave {
                origin: site(),
                login: None,
                title: "t".into(),
                url: site(),
                username: "alex".into(),
                password: password(),
            },
            true,
        ),
        (
            Command::RunUntaint {
                run: Secret::new("run"),
            },
            true,
        ),
        (
            Command::SiteCheck {
                origin: site(),
                username: None,
                password: password(),
            },
            false,
        ),
        (
            Command::SendCreate {
                secret: Secret::new("send"),
                sealed: String::new(),
                opens: 1,
                ttl_secs: 60,
                label: "l".into(),
            },
            false,
        ),
    ] {
        assert!(command.carries_client_secret(), "{command:?}");
        assert_eq!(command.policy().keepalive, keepalive, "{command:?}");
    }

    // The passphrase and the export are secrets of the client's too, and
    // Debug leaves them out.
    let setup = Command::Setup {
        passphrase: Secret::new("hunter22"),
        device_name: "laptop".into(),
    };
    assert!(setup.carries_client_secret());
    assert!(!format!("{setup:?}").contains("hunter22"));
}

/// A client's span joins the daemon's trace through `Request.trace`: the
/// ids round-trip, a request without one is the plain line, and a malformed
/// parent is refused rather than becoming trace id zero.
#[test]
fn a_trace_parent_round_trips_and_stays_optional() {
    let parent = TraceParent::new(0x0af7651916cd43dd8448eb211c80319c, 0xb7ad6b7169203331);
    assert_eq!(parent.trace_id, "0af7651916cd43dd8448eb211c80319c");
    assert_eq!(parent.span_id, "b7ad6b7169203331");
    assert_eq!(
        parent.parts(),
        Some((0x0af7651916cd43dd8448eb211c80319c, 0xb7ad6b7169203331))
    );

    let request = serde_json::to_string(&Request {
        v: PROTOCOL_VERSION,
        trace: Some(parent.clone()),
        profile: None,
        command: Command::Status,
    })
    .unwrap();
    let back: Request = serde_json::from_str(&request).unwrap();
    assert_eq!(back.trace, Some(parent));
    assert_eq!(back.command.name(), "status");

    // No trace in, no field out: an older build reads the same line.
    let plain = serde_json::to_string(&Request {
        v: PROTOCOL_VERSION,
        trace: None,
        profile: None,
        command: Command::Status,
    })
    .unwrap();
    assert_eq!(
        plain,
        format!(r#"{{"v":{PROTOCOL_VERSION},"cmd":"status"}}"#)
    );
    assert!(
        serde_json::from_str::<Request>(&plain)
            .unwrap()
            .trace
            .is_none()
    );

    for (trace_id, span_id) in [
        ("0", "b7ad6b7169203331"),
        ("0af7651916cd43dd8448eb211c80319c", "0"),
        ("0af7651916cd43dd8448eb211c8031", "b7ad6b7169203331"),
        ("not-hex", "b7ad6b7169203331"),
    ] {
        let bad = TraceParent {
            trace_id: trace_id.into(),
            span_id: span_id.into(),
        };
        assert_eq!(bad.parts(), None, "{bad:?}");
    }
}

/// Names in logs and traces are the wire's own.
#[test]
fn names_match_the_wire() {
    for code in [
        ErrorCode::Locked,
        ErrorCode::NotInitialized,
        ErrorCode::NotFound,
        ErrorCode::DomainMismatch,
        ErrorCode::Exists,
        ErrorCode::Version,
        ErrorCode::Weak,
        ErrorCode::WrongPassphrase,
        ErrorCode::Forbidden,
        ErrorCode::RateLimited,
        ErrorCode::InteractionRequired,
        ErrorCode::Cancelled,
        ErrorCode::NotEnrolled,
        ErrorCode::Failed,
    ] {
        assert_eq!(serde_json::to_value(code).unwrap(), code.name());
    }
    for class in [
        CallerClass::App,
        CallerClass::BrowserHost,
        CallerClass::AutoFill,
        CallerClass::Caller,
    ] {
        assert_eq!(serde_json::to_value(class).unwrap(), class.name());
    }
    for json in [
        r#"{"cmd":"status"}"#,
        r#"{"cmd":"vault-list"}"#,
        r#"{"cmd":"touch-id-set","enabled":true}"#,
        r#"{"cmd":"settings-set","unlock_timeout_secs":null}"#,
        r#"{"cmd":"unlock","passphrase":"hunter22","timeout_secs":null}"#,
        r#"{"cmd":"autofill-status"}"#,
        r#"{"cmd":"send-list"}"#,
        r#"{"cmd":"browser-enroll"}"#,
        r#"{"cmd":"browser-profile"}"#,
        r#"{"cmd":"browser-forget","id":"ab12"}"#,
    ] {
        let command: Command = serde_json::from_str(json).unwrap();
        let tag = serde_json::from_str::<serde_json::Value>(json).unwrap()["cmd"].clone();
        assert_eq!(tag, command.name(), "{json}");
    }
}

/// A login's ref is `<vault>:<item>` in lowercase hex, and nothing else parses.
#[test]
fn a_login_ref_is_its_vault_and_item_in_lowercase_hex() {
    let vault = "ab".repeat(32);
    let item = "cd".repeat(16);
    let text = format!("{vault}:{item}");
    let login: LoginRef = text.parse().unwrap();
    assert_eq!(
        login,
        LoginRef {
            vault: vault.clone(),
            item: item.clone()
        }
    );
    assert_eq!(login.to_string(), text);
    for bad in [
        String::new(),
        ":".into(),
        vault.clone(),
        format!("{vault}:"),
        format!(":{item}"),
        format!("{vault}:{}", &item[2..]),
        format!("{vault}:{vault}"),
        format!("{item}:{vault}"),
        format!("{}:{item}", vault.to_uppercase()),
        format!("{vault}:{}", item.to_uppercase()),
        format!("{vault}:{item}:{item}"),
        format!(" {vault}:{item}"),
        format!("{vault}:{item}\n"),
        format!("{}g:{item}", &vault[1..]),
    ] {
        assert_eq!(bad.parse::<LoginRef>(), Err(InvalidLoginRef), "{bad:?}");
    }
}

#[test]
fn qr_ready_event_redacts_uri_in_debug_and_roundtrips_json() {
    let ev = Event::QrReady(Box::new(QrReadyEvent {
        uri: Secret::new("dbjoin1:super-secret-key"),
        fingerprint: "a1b2c3d4".into(),
        transport_label: "Local Wi-Fi".into(),
        listen_hint: "Same Wi-Fi · 192.168.1.42:51234".into(),
        vaults: vec!["personal".into(), "work".into()],
        total_member_vaults: 3,
        expires_unix: 1_800_000_300,
    }));
    let dbg = format!("{ev:?}");
    assert!(dbg.contains("<redacted>"));
    assert!(!dbg.contains("super-secret-key"));
    let json = serde_json::to_string(&Message::Event { event: ev }).unwrap();
    let decoded: Message = serde_json::from_str(&json).unwrap();
    let Message::Event {
        event: Event::QrReady(ready),
    } = decoded
    else {
        panic!("expected QrReady");
    };
    assert_eq!(ready.fingerprint, "a1b2c3d4");
    assert_eq!(ready.vaults, ["personal", "work"]);
}
