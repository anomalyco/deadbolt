use std::process::Command;

use super::{NOW, PASS, field, test_session};
use crate::{
    MobileError, MobileSession, mobile_biometric_token, mobile_check_passphrase_strength,
    mobile_clear_biometric, mobile_generate_password, mobile_generate_ssh_key,
    mobile_is_initialized, mobile_item_schemas,
};

#[test]
fn mobile_stays_free_of_iroh_net_and_desktop_gui_deps() {
    let output = Command::new(env!("CARGO"))
        .args([
            "tree",
            "-p",
            "deadbolt-mobile",
            "--edges",
            "normal",
            "--prefix",
            "none",
            "--locked",
        ])
        .output()
        .expect("cargo tree");
    assert!(output.status.success());
    let crates: Vec<String> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .filter_map(|l| l.split_whitespace().next().map(str::to_owned))
        .collect();
    for forbidden in ["iroh", "deadbolt-net", "netwatch", "rune", "wgpu", "redb"] {
        assert!(
            !crates.iter().any(|c| c == forbidden),
            "deadbolt-mobile pulled forbidden dependency `{forbidden}`"
        );
    }
}

#[test]
fn setup_biometric_lock_zeroization_and_item_crud_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().display().to_string();
    assert!(!mobile_is_initialized(path.clone()));

    let weak = mobile_check_passphrase_strength("123456".into());
    assert!(!weak.valid);
    let strong = mobile_check_passphrase_strength(PASS.into());
    assert!(strong.valid);

    let schemas = mobile_item_schemas();
    assert_eq!(schemas.len(), 18);
    assert_eq!(schemas[0].kind, "login");

    let generated_pw =
        mobile_generate_password(24, true, Some("https://github.com".into())).unwrap();
    assert_eq!(generated_pw.len(), 24);

    let generated_ssh =
        mobile_generate_ssh_key("ed25519".into(), Some("iphone-key".into())).unwrap();
    assert!(generated_ssh.public_key.starts_with("ssh-ed25519 "));
    assert!(generated_ssh.fingerprint.starts_with("SHA256:"));

    let session = test_session(dir.path(), "Sam's iPhone");
    assert!(mobile_is_initialized(path.clone()));
    assert!(!session.is_locked());
    assert_eq!(session.device_name().unwrap(), "Sam's iPhone");
    assert!(session.check_passphrase(PASS.into()).unwrap());
    assert!(
        !session
            .check_passphrase("wrong-passphrase-123".into())
            .unwrap()
    );

    // Create vault + items across multiple schemas.
    let created = session.create_vault("personal".into()).unwrap();
    assert_eq!(created.vault.name, "personal");
    assert_eq!(created.recovery_kit.split_whitespace().count(), 24);

    let login = session
        .create_item(
            None,
            "login".into(),
            Some("GitHub".into()),
            vec![
                field("username", "octocat"),
                field("password", "hunter2"),
                field("url", "github.com/login"),
                field("otp", "JBSWY3DPEHPK3PXP"),
            ],
            true,
            vec!["work/dev".into()],
        )
        .unwrap();
    assert_eq!(login.label, "GitHub");
    assert!(login.has_totp);
    assert!(login.favorite);

    let totp = session
        .item_totp(None, login.id.clone(), NOW * 1000)
        .unwrap();
    assert_eq!(totp.code.len(), 6);
    assert_eq!(totp.period, 30);

    let _reused_login = session
        .create_item(
            None,
            "login".into(),
            Some("GitLab".into()),
            vec![
                field("username", "octocat"),
                field("password", "hunter2"),
                field("url", "https://gitlab.com"),
            ],
            false,
            Vec::new(),
        )
        .unwrap();

    let ssh_item = session
        .create_item(
            None,
            "ssh".into(),
            Some("Deploy Key".into()),
            vec![field("private-key", &generated_ssh.private_key)],
            false,
            Vec::new(),
        )
        .unwrap();
    assert!(ssh_item.fields.iter().any(|f| f.name == "fingerprint"));

    let _note_item = session
        .create_item(
            None,
            "note".into(),
            Some("Recovery Notes".into()),
            vec![field("notes", "top secret multi-line\nnote")],
            false,
            Vec::new(),
        )
        .unwrap();

    // Password health catches weak + reused `hunter2` and supports ignoring.
    let health = session.health_report(None).unwrap();
    assert!(health.counts.weak >= 2);
    assert!(health.counts.reused >= 2);
    let after_ignore = session
        .ignore_health_finding(None, login.id.clone(), "weak".into(), true)
        .unwrap();
    assert_eq!(after_ignore.counts.weak, health.counts.weak - 1);

    // Update, delete to trash, and restore.
    let updated = session
        .update_item(
            None,
            login.id.clone(),
            Some("GitHub Enterprise".into()),
            vec![field("username", "sam")],
            Vec::new(),
            Some(false),
            vec!["infra".into()],
            vec!["work/dev".into()],
        )
        .unwrap();
    assert_eq!(updated.label, "GitHub Enterprise");
    assert_eq!(updated.tags, vec!["infra"]);
    assert_eq!(session.list_tags(None).unwrap().len(), 1);

    session.delete_item(None, login.id.clone()).unwrap();
    assert_eq!(
        session
            .list_items(None, Vec::new(), None, Vec::new(), false, true)
            .unwrap()
            .len(),
        1
    );
    let restored = session.restore_item(None, login.id.clone()).unwrap();
    assert_eq!(restored.id, login.id);

    // Enroll Face ID biometric slot, then deterministically lock!
    let enrolled = session
        .enroll_biometric(b"lacontext-domain-state-v1".to_vec())
        .unwrap();
    assert_eq!(enrolled.wrapping_key.len(), 32);

    session.lock();
    assert!(session.is_locked());
    assert_eq!(session.list_vaults().unwrap_err(), MobileError::Locked);
    assert_eq!(
        session.get_item(None, login.id.clone(), false).unwrap_err(),
        MobileError::Locked
    );

    // Token readable while locked; wrong biometric key rejected; real key unlocks!
    assert_eq!(
        mobile_biometric_token(path.clone()).unwrap().as_deref(),
        Some(b"lacontext-domain-state-v1".as_slice())
    );
    assert_eq!(
        MobileSession::unlock_biometric(path.clone(), vec![0xaa; 32])
            .err()
            .unwrap(),
        MobileError::InvalidBiometric
    );
    let bio_unlocked =
        MobileSession::unlock_biometric(path.clone(), enrolled.wrapping_key).unwrap();
    assert_eq!(bio_unlocked.list_vaults().unwrap().len(), 1);
    bio_unlocked.lock();

    // Clear biometric while locked, then unlock with passphrase.
    assert!(mobile_clear_biometric(path.clone()).unwrap());
    assert_eq!(mobile_biometric_token(path.clone()).unwrap(), None);
    assert_eq!(
        MobileSession::unlock_passphrase(path.clone(), "wrong".into())
            .err()
            .unwrap(),
        MobileError::WrongPassphrase
    );
    let pw_unlocked = MobileSession::unlock_passphrase(path, PASS.into()).unwrap();
    let fetched = pw_unlocked.get_item(None, login.id, false).unwrap();
    assert_eq!(fetched.label, "GitHub Enterprise");
}
