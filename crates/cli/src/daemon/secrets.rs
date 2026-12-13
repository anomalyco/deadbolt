//! `resolve` for commands (`docs/secrets.md`): which callers may, and in
//! what form a value may leave ([`deadbolt_engine::secrets`] finds them).

use anyhow::{Result, anyhow, bail};
use deadbolt_engine::secrets::{Found, lookup, named, reference_of};

use super::connection::Conversation;
use super::{Daemon, ErrorCode, fail};
use crate::protocol::{CallerClass, CallerInfo, Purpose, Reference, Reply};

/// The most references one `resolve` names.
const MAX_REFS: usize = 256;

/// The SSH private halves among `found`, as vault, item id and field: what
/// a Touch ID prompt for exporting them was about.
fn ssh_exports(found: &[Found]) -> Vec<(&str, &str, &str)> {
    found
        .iter()
        .filter(|f| f.ssh_private)
        .map(|f| {
            (
                f.secret.vault.as_str(),
                f.secret.item.as_str(),
                f.secret.field.as_str(),
            )
        })
        .collect()
}

/// The SSH keys among `found` whose private half would leave, as a Touch ID
/// prompt names them: the one title, or the first and how many more. A key
/// is a vault's item, so two keys that share a title are two.
fn ssh_export_title(found: &[Found]) -> String {
    let mut keys: Vec<(&str, &str)> = Vec::new();
    let mut titles: Vec<&str> = Vec::new();
    for secret in found.iter().filter(|f| f.ssh_private).map(|f| &f.secret) {
        let key = (secret.vault.as_str(), secret.item.as_str());
        if !keys.contains(&key) {
            keys.push(key);
            titles.push(&secret.title);
        }
    }
    match titles.as_slice() {
        [] => String::new(),
        [one] => (*one).to_string(),
        [first, rest @ ..] => format!("{first} and {} more", rest.len()),
    }
}

impl Daemon {
    /// Answers `resolve`: the values `refs` name, for `purpose`. An SSH
    /// key's private key or passphrase leaves as it does through `ItemGet`:
    /// after Touch ID, each time, when it is on, for anyone but the app.
    pub(super) async fn resolve(
        &self,
        caller: &CallerInfo,
        conv: &Conversation,
        refs: &[String],
        purpose: Purpose,
    ) -> Result<Reply> {
        if refs.is_empty() {
            bail!("name at least one reference");
        }
        if refs.len() > MAX_REFS {
            bail!("at most {MAX_REFS} references at once");
        }
        let parsed = refs
            .iter()
            .map(|r| Reference::parse(r).map_err(|e| anyhow!(e)))
            .collect::<Result<Vec<Reference>>>()?;
        if matches!(
            caller.class,
            CallerClass::BrowserHost | CallerClass::AutoFill
        ) {
            return Err(fail(
                ErrorCode::Forbidden,
                "this caller doesn't resolve references",
            ));
        }
        let look = || -> Result<Vec<Found>> {
            let found = self.with(|s| {
                let now = crate::config::wall_clock();
                parsed
                    .iter()
                    .map(|r| lookup(s, r, now))
                    .collect::<Result<Vec<_>>>()
            })?;
            // A file goes only into a file `inject` writes; an environment
            // variable or a printed value is text.
            if purpose != Purpose::Inject
                && let Some(file) = found.iter().map(|f| &f.secret).find(|f| f.file)
            {
                let use_ = if purpose == Purpose::Run {
                    "`deadbolt run` puts values in the environment, which can't hold a file"
                } else {
                    "`deadbolt read` (and `inject` to stdout) print text"
                };
                return Err(fail(
                    ErrorCode::Failed,
                    format!(
                        "{} is a file: {use_}. Write it out with `deadbolt inject -o FILE` from a template that is only {{{{ {} }}}}, or `deadbolt get -o FILE`",
                        named(file),
                        reference_of(file)
                    ),
                ));
            }
            Ok(found)
        };
        let mut found = look()?;
        if found.iter().any(|f| f.ssh_private) && self.asks_before_ssh_export(caller) {
            self.confirm_ssh_export(caller, conv, &ssh_export_title(&found))
                .await?;
            // The prompt was up for as long as the user took. Answer with
            // what the references name now (the store may have locked), and
            // only if that is still what the prompt was about: a title
            // moved to another key meanwhile gets no answer.
            let fresh = look()?;
            if ssh_exports(&fresh) != ssh_exports(&found) {
                return Err(fail(
                    ErrorCode::Cancelled,
                    "an item changed while waiting for Touch ID; try again",
                ));
            }
            found = fresh;
        }
        Ok(Reply::Secrets {
            secrets: found.into_iter().map(|f| f.secret).collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::time::Duration;

    use deadbolt_core::totp::Totp;

    use deadbolt_engine::secrets::find;

    #[cfg(unix)]
    use super::super::caller;
    use super::super::session::Loaded;
    use crate::client::DaemonError;
    use crate::protocol::{Command, FieldInput};

    const NOW: u64 = 1_800_000_000;
    const OTP: &str = "JBSWY3DPEHPK3PXP";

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

    fn new(s: &mut Loaded, kind: &str, name: &str, fields: &[(&str, &str)]) -> String {
        let inputs = fields
            .iter()
            .map(|(name, value)| FieldInput {
                name: (*name).into(),
                kind: None,
                value: (*value).into(),
            })
            .collect();
        super::super::items::create(s, None, kind, Some(name.into()), inputs)
            .unwrap()
            .id
    }

    fn r(text: &str) -> Reference {
        Reference::parse(text).unwrap()
    }

    fn code(error: &anyhow::Error) -> Option<ErrorCode> {
        error.downcast_ref::<DaemonError>().map(|e| e.code)
    }

    #[test]
    fn references_find_one_item_by_title_or_short_id() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = loaded(dir.path());
        let github = new(
            &mut s,
            "login",
            "GitHub",
            &[("password", "hunter2"), ("token", "ghp_1"), ("otp", OTP)],
        );
        let at = Duration::from_secs(NOW);
        let found = find(&s, &r("deadbolt://personal/github/token"), at).unwrap();
        assert_eq!(found.value.expose(), "ghp_1");
        assert_eq!(
            (found.vault.as_str(), found.title.as_str()),
            ("personal", "GitHub")
        );
        assert_eq!(found.item, github);
        let by_id = format!("deadbolt://{}/password", &github[..6]);
        assert_eq!(find(&s, &r(&by_id), at).unwrap().value.expose(), "hunter2");
        // A one-time password gives its current code.
        let otp = find(&s, &r("deadbolt://GitHub/otp"), at).unwrap();
        let expected = Totp::parse(OTP).unwrap().code(NOW);
        assert_eq!(otp.value.expose(), expected);

        // A missing field lists the field names, never values.
        let error = find(&s, &r("deadbolt://GitHub/tokn"), at).err().unwrap();
        assert_eq!(code(&error), Some(ErrorCode::NotFound));
        let message = error.to_string();
        assert!(message.contains("otp, password, token"), "{message}");
        assert!(!message.contains("hunter2"), "{message}");
        // Search words aren't titles: "Git" names nothing.
        assert_eq!(
            code(&find(&s, &r("deadbolt://Git/token"), at).err().unwrap()),
            Some(ErrorCode::NotFound)
        );
        assert!(find(&s, &r("deadbolt://work/GitHub/token"), at).is_err());

        // Two items with one title: an error listing both by short id.
        let other = new(&mut s, "login", "GitHub", &[("password", "other")]);
        let error = find(&s, &r("deadbolt://GitHub/password"), at)
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("names 2 items"), "{error}");
        assert!(
            error.contains(&github[..4]) && error.contains(&other[..4]),
            "{error}"
        );
        assert!(!error.contains("hunter2"), "{error}");
    }

    /// Any caller gets what it names while unlocked, whoever it is, for
    /// every purpose; only the browser host and
    /// macOS AutoFill, which never resolve references, are refused.
    #[tokio::test]
    async fn any_caller_resolves_while_unlocked() {
        let f = super::super::passkeys::tests::daemon::unlocked().await;
        let (conv, _closed) = super::super::passkeys::tests::daemon::conversation();
        f.daemon
            .with(|s| {
                new(s, "login", "GitHub", &[("token", "t0k3n")]);
                Ok(())
            })
            .unwrap();
        let refs = ["deadbolt://GitHub/token".to_string()];
        let callers = [
            CallerInfo::unverified("incomplete parent chain"),
            CallerInfo {
                identified: true,
                ..CallerInfo::unverified("zsh › deadbolt")
            },
        ];
        for caller in &callers {
            for purpose in [Purpose::Run, Purpose::Inject, Purpose::Read] {
                for _ in 0..30 {
                    let Reply::Secrets { secrets } = f
                        .daemon
                        .resolve(caller, &conv, &refs, purpose)
                        .await
                        .unwrap()
                    else {
                        panic!("expected secrets");
                    };
                    assert_eq!(secrets[0].value.expose(), "t0k3n");
                }
            }
        }
        for class in [CallerClass::BrowserHost, CallerClass::AutoFill] {
            let mut caller = CallerInfo::unverified("host");
            caller.identified = true;
            caller.class = class;
            let error = f
                .daemon
                .resolve(&caller, &conv, &refs, Purpose::Run)
                .await
                .unwrap_err();
            assert_eq!(code(&error), Some(ErrorCode::Forbidden));
        }
    }

    /// A reference to an SSH key's private key or passphrase is the same
    /// export as `get --field private-key`: Touch ID each time while it is
    /// on, for every purpose, for anyone but the app. Its public fields, and
    /// a field of that name on an item that is no SSH key, ask nothing.
    #[tokio::test]
    async fn resolving_an_ssh_private_key_asks_touch_id_each_time() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use super::super::biometric;
        use zeroize::Zeroizing;

        let f = super::super::passkeys::tests::daemon::unlocked().await;
        let (conv, _closed) = super::super::passkeys::tests::daemon::conversation();
        let key = deadbolt_engine::ssh_keys::generate(
            deadbolt_engine::ssh_keys::KeyKind::Ed25519,
            Some("me@laptop"),
        )
        .unwrap();
        f.daemon
            .with(|s| {
                new(
                    s,
                    "ssh",
                    "Deploy",
                    &[
                        ("private-key", key.private_key.as_str()),
                        ("passphrase", "opens-it"),
                    ],
                );
                new(s, "login", "Notes", &[("private-key", "not-an-ssh-key")]);
                Ok(())
            })
            .unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let (unseal, seen) = (f.key, calls.clone());
        *f.daemon.biometric_hook.lock().unwrap() = Some(Arc::new(move |_| {
            seen.fetch_add(1, Ordering::SeqCst);
            Ok(Zeroizing::new(unseal))
        }));
        let caller = CallerInfo {
            identified: true,
            ..CallerInfo::unverified("zsh › deadbolt")
        };
        let one = |reference: &str| vec![reference.to_string()];
        let value = |reply: Reply| {
            let Reply::Secrets { secrets } = reply else {
                panic!("expected secrets");
            };
            secrets[0].value.expose().to_string()
        };

        // Each purpose, each time: one prompt per resolve.
        let private = one("deadbolt://Deploy/private-key");
        for (n, purpose) in [Purpose::Read, Purpose::Run, Purpose::Inject]
            .into_iter()
            .enumerate()
        {
            let reply = f.daemon.resolve(&caller, &conv, &private, purpose).await;
            assert_eq!(value(reply.unwrap()), *key.private_key);
            assert_eq!(calls.load(Ordering::SeqCst), n + 1, "{purpose:?} asks");
        }
        let passphrase = one("deadbolt://Deploy/passphrase");
        let reply = f
            .daemon
            .resolve(&caller, &conv, &passphrase, Purpose::Read)
            .await;
        assert_eq!(value(reply.unwrap()), "opens-it");
        assert_eq!(calls.load(Ordering::SeqCst), 4, "the passphrase asks too");

        // What isn't an SSH key's private half asks nothing.
        for reference in [
            "deadbolt://Deploy/public-key",
            "deadbolt://Deploy/fingerprint",
            "deadbolt://Notes/private-key",
        ] {
            let reply = f
                .daemon
                .resolve(&caller, &conv, &one(reference), Purpose::Read)
                .await;
            assert!(reply.is_ok(), "{reference}");
        }
        assert_eq!(calls.load(Ordering::SeqCst), 4);

        // One prompt covers a batch, and a cancel answers none of it: not
        // even the fields that needed no prompt.
        let batch = vec![
            "deadbolt://Notes/private-key".to_string(),
            "deadbolt://Deploy/private-key".to_string(),
            "deadbolt://Deploy/passphrase".to_string(),
        ];
        let reply = f.daemon.resolve(&caller, &conv, &batch, Purpose::Run).await;
        assert!(reply.is_ok());
        assert_eq!(calls.load(Ordering::SeqCst), 5);
        *f.daemon.biometric_hook.lock().unwrap() =
            Some(Arc::new(|_| Err(biometric::UnlockError::Cancelled)));
        for refs in [&private, &passphrase, &batch] {
            let error = f
                .daemon
                .resolve(&caller, &conv, refs, Purpose::Read)
                .await
                .unwrap_err();
            assert_eq!(code(&error), Some(ErrorCode::Cancelled), "{error:#}");
        }

        // On macOS the app shows the key in its own window without prompting;
        // on Windows `CallerClass::App` is NOT exempt and still requires verification.
        let mut app = caller.clone();
        app.class = CallerClass::App;
        #[cfg(not(windows))]
        {
            *f.daemon.biometric_hook.lock().unwrap() = Some(Arc::new(|_| unreachable!()));
            let reply = f.daemon.resolve(&app, &conv, &private, Purpose::Read).await;
            assert_eq!(value(reply.unwrap()), *key.private_key);
        }
        #[cfg(windows)]
        {
            let before = calls.load(Ordering::SeqCst);
            let app_calls = calls.clone();
            let app_key = f.key;
            *f.daemon.biometric_hook.lock().unwrap() = Some(Arc::new(move |_| {
                app_calls.fetch_add(1, Ordering::SeqCst);
                Ok(Zeroizing::new(app_key))
            }));
            let reply = f.daemon.resolve(&app, &conv, &private, Purpose::Read).await;
            assert_eq!(value(reply.unwrap()), *key.private_key);
            assert_eq!(calls.load(Ordering::SeqCst), before + 1);
        }
        // With Touch ID off there is nothing to ask with, as for `get`.
        crate::config::set_touch_id(&f.daemon.paths.config, false).unwrap();
        let reply = f
            .daemon
            .resolve(&caller, &conv, &private, Purpose::Read)
            .await;
        assert_eq!(value(reply.unwrap()), *key.private_key);
    }

    /// A prompt counts the keys that would leave, each a vault's item: its
    /// two private fields are one key, and two keys that share a title in
    /// two vaults are two, which used to read as one.
    #[test]
    fn a_prompt_counts_ssh_keys_not_their_titles() {
        use crate::protocol::{ResolvedSecret, Secret};

        let found = |vault: &str, item: &str, title: &str, field: &str| Found {
            secret: ResolvedSecret {
                vault: vault.into(),
                item: item.into(),
                title: title.into(),
                field: field.into(),
                value: Secret::new("value"),
                file: false,
            },
            ssh_private: field != "public-key",
            otp: false,
        };
        assert_eq!(ssh_export_title(&[]), "");
        let one = [
            found("personal", "a1", "Deploy", "private-key"),
            found("personal", "a1", "Deploy", "passphrase"),
            found("personal", "c3", "Laptop", "public-key"),
        ];
        assert_eq!(ssh_export_title(&one), "Deploy");
        let namesakes = [
            found("personal", "a1", "Deploy", "private-key"),
            found("work", "b2", "Deploy", "private-key"),
        ];
        assert_eq!(ssh_export_title(&namesakes), "Deploy and 1 more");
        let three = [
            found("personal", "a1", "Deploy", "private-key"),
            found("work", "b2", "Deploy", "passphrase"),
            found("work", "c3", "Laptop", "private-key"),
        ];
        assert_eq!(ssh_export_title(&three), "Deploy and 2 more");

        // What a prompt was about is the vault's item too: the same item id
        // and field in another vault is not what was agreed to.
        let here = [found("personal", "a1", "Deploy", "private-key")];
        let there = [found("work", "a1", "Deploy", "private-key")];
        assert_eq!(
            ssh_exports(&one),
            [
                ("personal", "a1", "private-key"),
                ("personal", "a1", "passphrase")
            ]
        );
        assert_ne!(ssh_exports(&here), ssh_exports(&there));
    }

    /// The prompt names the key it read. A title that names another key by
    /// the time the user agrees gets no answer: the agreement was for the
    /// first one.
    #[tokio::test]
    async fn an_ssh_key_swapped_under_the_prompt_is_not_exported() {
        use std::sync::Arc;

        use zeroize::Zeroizing;

        let f = super::super::passkeys::tests::daemon::unlocked().await;
        let (conv, _closed) = super::super::passkeys::tests::daemon::conversation();
        let generate = || {
            deadbolt_engine::ssh_keys::generate(deadbolt_engine::ssh_keys::KeyKind::Ed25519, None)
                .unwrap()
        };
        let (shown, other) = (generate(), generate());
        let first = f
            .daemon
            .with(|s| {
                Ok(new(
                    s,
                    "ssh",
                    "Deploy",
                    &[("private-key", shown.private_key.as_str())],
                ))
            })
            .unwrap();
        // While the sheet is up, "Deploy" comes to name another key.
        let (daemon, unseal) = (f.daemon.clone(), f.key);
        let other_key = other.private_key.to_string();
        *f.daemon.biometric_hook.lock().unwrap() = Some(Arc::new(move |_| {
            daemon
                .with(|s| {
                    super::super::items::remove(s, None, std::slice::from_ref(&first))?;
                    new(s, "ssh", "Deploy", &[("private-key", other_key.as_str())]);
                    Ok(())
                })
                .unwrap();
            Ok(Zeroizing::new(unseal))
        }));
        let caller = CallerInfo {
            identified: true,
            ..CallerInfo::unverified("zsh › deadbolt")
        };
        let refs = ["deadbolt://Deploy/private-key".to_string()];
        let error = f
            .daemon
            .resolve(&caller, &conv, &refs, Purpose::Read)
            .await
            .unwrap_err();
        assert_eq!(code(&error), Some(ErrorCode::Cancelled), "{error:#}");
        assert!(error.to_string().contains("changed"), "{error:#}");
    }

    #[tokio::test]
    async fn item_get_refuses_ssh_export_if_item_changes_during_touch_id() {
        use std::sync::Arc;

        use zeroize::Zeroizing;

        let f = super::super::passkeys::tests::daemon::unlocked().await;
        let (conv, _closed) = super::super::passkeys::tests::daemon::conversation();
        let generate = || {
            deadbolt_engine::ssh_keys::generate(deadbolt_engine::ssh_keys::KeyKind::Ed25519, None)
                .unwrap()
        };
        let (shown, other) = (generate(), generate());
        let first = f
            .daemon
            .with(|s| {
                Ok(new(
                    s,
                    "ssh",
                    "Deploy",
                    &[("private-key", shown.private_key.as_str())],
                ))
            })
            .unwrap();
        let (daemon, unseal) = (f.daemon.clone(), f.key);
        let other_key = other.private_key.to_string();
        *f.daemon.biometric_hook.lock().unwrap() = Some(Arc::new(move |_| {
            daemon
                .with(|s| {
                    super::super::items::remove(s, None, std::slice::from_ref(&first))?;
                    new(s, "ssh", "Deploy", &[("private-key", other_key.as_str())]);
                    Ok(())
                })
                .unwrap();
            Ok(Zeroizing::new(unseal))
        }));
        let caller = CallerInfo {
            identified: true,
            ..CallerInfo::unverified("zsh › deadbolt")
        };
        let ctx = super::super::commands::ReqCtx {
            conv: &conv,
            caller: &caller,
            can_show_kits: true,
            profile: None,
            trace: None,
            socket: "control",
        };
        let error = f
            .daemon
            .clone()
            .dispatch(
                Command::ItemGet {
                    vault: None,
                    query: vec!["Deploy".into()],
                    otp: false,
                    ssh_private: true,
                    files: vec![],
                    deleted: false,
                },
                &ctx,
            )
            .await
            .unwrap_err();
        assert_eq!(code(&error), Some(ErrorCode::Cancelled), "{error:#}");
        assert!(error.to_string().contains("changed"), "{error:#}");
    }

    /// The socket identifies the process that connected, not whoever later
    /// writes the request. A peer that exited before it was identified is a
    /// caller like any other, and gets what any caller gets.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[tokio::test]
    async fn answer_identifies_each_class_and_serves_unidentified_callers() {
        use super::super::macos_autofill::SocketKind;
        use crate::protocol::{Fill, LoginRef, PROTOCOL_VERSION, Request};
        use deadbolt_client::peer::{APP_ID, AUTOFILL_ID, DAEMON_ID, Peer, Process};
        use tokio::{net::UnixListener, process::Command as Child, time::timeout};

        let f = super::super::passkeys::tests::daemon::unlocked().await;
        let (conv, _closed) = super::super::passkeys::tests::daemon::conversation();
        let origin = "https://example.com";
        let login = f
            .daemon
            .with(|s| {
                Ok(LoginRef {
                    vault: s.resolve(None)?.to_string(),
                    item: new(
                        s,
                        "login",
                        "GitHub",
                        &[("url", origin), ("password", "fixture-pw")],
                    ),
                })
            })
            .unwrap();
        let fill = Command::SiteFill {
            origin: origin.into(),
            login,
            want: vec![Fill::Password],
        };
        let get = Command::ItemGet {
            vault: None,
            query: vec!["GitHub".into()],
            otp: false,
            ssh_private: false,
            files: vec![],
            deleted: false,
        };
        let answer = async |peer, command, socket| {
            f.daemon
                .clone()
                .answer(
                    socket,
                    Ok(peer),
                    Request {
                        v: PROTOCOL_VERSION,
                        trace: None,
                        profile: None,
                        command,
                    },
                    &conv,
                )
                .await
                .0
        };

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s");
        let listener = UnixListener::bind(&path).unwrap();
        let mut child = Child::new("python3").args(["-c", "import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.recv(1)"]).arg(path).kill_on_drop(true).spawn().unwrap();
        let wait = Duration::from_secs(10);
        let (stream, _) = timeout(wait, listener.accept()).await.unwrap().unwrap();
        let exited = Peer::of(&stream).unwrap();
        assert!(f.daemon.callers.identify(Ok(exited)).identified);
        drop(stream);
        // The connecting process is dead but its pid has not been reaped.
        use rustix::process::{Pid, WaitIdOptions, waitid};
        waitid(
            rustix::process::WaitId::Pid(Pid::from_raw(exited.pid as i32).unwrap()),
            WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
        )
        .unwrap();
        assert!(
            !f.daemon.callers.identify(Ok(exited)).identified,
            "a zombie is not a live peer"
        );
        assert!(
            timeout(wait, child.wait())
                .await
                .unwrap()
                .unwrap()
                .success()
        );
        assert!(matches!(
            answer(exited, get.clone(), SocketKind::Control)
                .await
                .unwrap(),
            Reply::Item { .. }
        ));
        assert!(matches!(
            answer(exited, fill.clone(), SocketKind::Control)
                .await
                .unwrap(),
            Reply::SiteFill { .. }
        ));

        let terminal = Process {
            ancestry_complete: true,
            ..Default::default()
        };
        for ((peer, info), class, command, socket) in [
            (
                caller::tests::signed(DAEMON_ID, terminal.clone()),
                CallerClass::Caller,
                get.clone(),
                SocketKind::Control,
            ),
            (
                caller::tests::signed(APP_ID, terminal.clone()),
                CallerClass::App,
                get,
                SocketKind::Control,
            ),
            (
                caller::tests::signed_host(vec![caller::tests::chrome()]),
                CallerClass::BrowserHost,
                fill,
                SocketKind::Control,
            ),
            (
                caller::tests::signed(AUTOFILL_ID, terminal),
                CallerClass::AutoFill,
                Command::AutofillIdentities,
                SocketKind::AutoFill,
            ),
        ] {
            assert!(info.identified);
            assert_eq!(info.class, class);
            f.daemon.callers.cache_for_test(peer, info);
            let answered = answer(peer, command, socket).await;
            if class == CallerClass::BrowserHost {
                // Identified, and held to an enrolled browser profile
                // (daemon/browser.rs), which this request names none of.
                let error = answered.unwrap_err();
                assert_eq!(crate::client::code(&error), Some(ErrorCode::NotEnrolled));
            } else {
                answered.unwrap();
            }
        }
    }
}
