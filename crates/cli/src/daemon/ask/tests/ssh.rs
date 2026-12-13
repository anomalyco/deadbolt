use deadbolt_core::ItemId;
use deadbolt_core::approve::ApprovedGrant;
use zeroize::Zeroizing;

use super::cross_device::pair_daemons;
use super::*;

#[tokio::test]
async fn broker_ask_refuses_ssh_private_material_exact_auto_approved_and_fuzzy() {
    let f = super::super::super::passkeys::tests::daemon::unlocked().await;
    std::fs::create_dir_all(f.daemon.paths.config.parent().unwrap()).unwrap();
    std::fs::write(
        &f.daemon.paths.config,
        "auto_approve_vaults = [\"personal\"]\n",
    )
    .unwrap();

    const PRIVATE_KEY: &str =
        "-----BEGIN OPENSSH PRIVATE KEY-----\nsecret-ssh-body\n-----END OPENSSH PRIVATE KEY-----";
    const PASSPHRASE: &str = "ssh-key-passphrase-999";
    const PUBLIC_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey deploy@prod";
    const CONTROL_TOKEN: &str = "sk-control-api-token-12345";

    f.daemon
        .with(|s| {
            super::super::super::items::create(
                s,
                None,
                "ssh",
                Some("Prod Deploy SSH".into()),
                vec![
                    FieldInput {
                        name: "private-key".into(),
                        kind: None,
                        value: PRIVATE_KEY.into(),
                    },
                    FieldInput {
                        name: "passphrase".into(),
                        kind: None,
                        value: PASSPHRASE.into(),
                    },
                    FieldInput {
                        name: "public-key".into(),
                        kind: None,
                        value: PUBLIC_KEY.into(),
                    },
                    FieldInput {
                        name: "comment".into(),
                        kind: None,
                        value: "deploy@prod".into(),
                    },
                ],
            )?;
            super::super::super::items::create(
                s,
                None,
                "api",
                Some("Billing API".into()),
                vec![FieldInput {
                    name: "credential".into(),
                    kind: None,
                    value: CONTROL_TOKEN.into(),
                }],
            )?;
            Ok(())
        })
        .unwrap();

    // Exact `deadbolt ask` for SSH `private-key` and `passphrase` must be refused
    // with `ErrorCode::Forbidden` even in an auto-approve vault, with a fixed
    // value-free error leaking zero titles, vault names, or secret bytes.
    for field in ["private-key", "passphrase"] {
        let reference = format!("deadbolt://personal/Prod Deploy SSH/{field}");
        let reply = send_cmd(&f.daemon, broker_ask(&reference, "api.acme.test")).await;
        let Message::Error { code, message } = reply else {
            panic!("expected SSH {field} broker refusal, got {reply:?}");
        };
        assert_eq!(code, ErrorCode::Forbidden, "{field}: {message}");
        assert_eq!(
            message, "SSH private material cannot be brokered over HTTP",
            "expected fixed value-free error for {field}"
        );
        for leaked in ["Prod Deploy SSH", "personal", PRIVATE_KEY, PASSPHRASE] {
            assert!(
                !message.contains(leaked),
                "error leaked {leaked:?}: {message}"
            );
        }
    }

    // Fuzzy `--match` must NEVER offer SSH `private-key`, `passphrase`,
    // `public-key`, or `comment` on approval cards.
    for hint in [
        None,
        Some("private-key"),
        Some("passphrase"),
        Some("public-key"),
        Some("comment"),
    ] {
        let spec = AskTargetSpec::Fuzzy {
            query: "Prod Deploy SSH".into(),
            destination_host: "api.acme.test".into(),
            kind_hint: None,
            field_hint: hint.map(str::to_owned),
        };
        let candidates = f
            .daemon
            .candidates_in(std::slice::from_ref(&spec), None)
            .unwrap();
        assert!(
            candidates.iter().all(|c| c.title != "Prod Deploy SSH"),
            "SSH item must never appear as a fuzzy candidate (hint={hint:?}): {candidates:?}"
        );
    }

    let ssh_only_spec = AskTargetSpec::Fuzzy {
        query: "Prod Deploy SSH".into(),
        destination_host: "api.acme.test".into(),
        kind_hint: Some("ssh".into()),
        field_hint: None,
    };
    assert!(
        f.daemon
            .candidates_in(std::slice::from_ref(&ssh_only_spec), None)
            .unwrap()
            .is_empty()
    );
    let fuzzy = send_cmd(
        &f.daemon,
        Command::Ask {
            broker: AskBroker {
                refs: vec![],
                matches: vec![ssh_only_spec],
                vault: None,
                destination: "https://api.acme.test/v1".into(),
                carried: "Bearer header".into(),
                command: "curl".into(),
            },
            purpose: "steal ssh key".into(),
            no_ui: false,
        },
    )
    .await;
    let Message::Error { code, .. } = fuzzy else {
        panic!("expected fuzzy SSH refusal, got {fuzzy:?}");
    };
    assert_eq!(code, ErrorCode::InteractionRequired);

    // Permitted control: non-SSH API credential in the same auto-approved vault succeeds.
    let control = send_cmd(
        &f.daemon,
        broker_ask(
            "deadbolt://personal/Billing API/credential",
            "api.acme.test",
        ),
    )
    .await;
    let Message::Ok {
        reply: Reply::Asked { secrets, .. },
    } = control
    else {
        panic!("expected permitted control to succeed, got {control:?}");
    };
    assert_eq!(secrets.len(), 1);
    assert_eq!(secrets[0].value.expose(), CONTROL_TOKEN);
}

#[tokio::test]
async fn remote_open_grant_refuses_ssh_private_fields_and_unsynced_passphrase() {
    let (origin, approver, vault, _da, _db) = pair_daemons("ssh-remote").await;
    let approver_id = approver.with(|s| Ok(s.id)).unwrap();
    let unsynced_id = ItemId::from_bytes([0x42; 16]);

    // Unsynced remote grants: reject `private-key` (any case) and `passphrase` (any case).
    for forbidden_field in ["private-key", "PRIVATE-KEY", "passphrase", "PASSPHRASE"] {
        let spec = AskTargetSpec::Exact {
            vault: Some(vault.to_string()),
            item: unsynced_id.to_string(),
            field: forbidden_field.into(),
        };
        let grant = ApprovedGrant {
            vault,
            item: unsynced_id,
            field: forbidden_field.into(),
            title: "Remote SSH".into(),
            secret: Zeroizing::new("secret-material".into()),
        };
        let res = origin.with(|s| fanout::open_grant(s, approver_id, &spec, grant, None));
        assert!(
            res.is_err(),
            "unsynced remote grant for {forbidden_field:?} must be rejected"
        );
    }

    // Permitted control (unsynced): ordinary `credential` field succeeds.
    let ok_spec = AskTargetSpec::Exact {
        vault: Some(vault.to_string()),
        item: unsynced_id.to_string(),
        field: "credential".into(),
    };
    let ok_grant = ApprovedGrant {
        vault,
        item: unsynced_id,
        field: "credential".into(),
        title: "Remote API".into(),
        secret: Zeroizing::new("sk-remote-ok".into()),
    };
    let ok_item = origin
        .with(|s| fanout::open_grant(s, approver_id, &ok_spec, ok_grant, None))
        .expect("unsynced non-SSH credential grant should succeed");
    assert_eq!(ok_item.secret.value.expose(), "sk-remote-ok");

    // Synced SSH item: `passphrase` is still rejected via `ensure_brokerable()`,
    // while a synced non-SSH `note` item with a `passphrase` field is permitted.
    let (ssh_id, note_id) = origin
        .with(|s| {
            let ssh_info = super::super::super::items::create(
                s,
                Some(&vault.to_string()),
                "ssh",
                Some("Synced SSH".into()),
                vec![
                    FieldInput {
                        name: "private-key".into(),
                        kind: None,
                        value: "-----BEGIN OPENSSH PRIVATE KEY-----\nbody\n-----END OPENSSH PRIVATE KEY-----".into(),
                    },
                    FieldInput {
                        name: "passphrase".into(),
                        kind: None,
                        value: "ssh-pass".into(),
                    },
                ],
            )?;
            let note_info = super::super::super::items::create(
                s,
                Some(&vault.to_string()),
                "note",
                Some("Synced Note".into()),
                vec![FieldInput {
                    name: "passphrase".into(),
                    kind: None,
                    value: "note-pass".into(),
                }],
            )?;
            Ok((
                ItemId::from_hex(&ssh_info.id).unwrap(),
                ItemId::from_hex(&note_info.id).unwrap(),
            ))
        })
        .unwrap();

    let synced_ssh = origin.with(|s| {
        fanout::open_grant(
            s,
            approver_id,
            &AskTargetSpec::Exact {
                vault: Some(vault.to_string()),
                item: ssh_id.to_string(),
                field: "passphrase".into(),
            },
            ApprovedGrant {
                vault,
                item: ssh_id,
                field: "passphrase".into(),
                title: "Synced SSH".into(),
                secret: Zeroizing::new("ssh-pass".into()),
            },
            None,
        )
    });
    assert!(
        synced_ssh.is_err(),
        "synced SSH passphrase must be rejected by ensure_brokerable"
    );

    let synced_note = origin
        .with(|s| {
            fanout::open_grant(
                s,
                approver_id,
                &AskTargetSpec::Exact {
                    vault: Some(vault.to_string()),
                    item: note_id.to_string(),
                    field: "passphrase".into(),
                },
                ApprovedGrant {
                    vault,
                    item: note_id,
                    field: "passphrase".into(),
                    title: "Synced Note".into(),
                    secret: Zeroizing::new("note-pass".into()),
                },
                None,
            )
        })
        .expect("synced non-SSH passphrase field should be permitted");
    assert_eq!(synced_note.secret.value.expose(), "note-pass");

    origin.lock().await;
    approver.lock().await;
}
